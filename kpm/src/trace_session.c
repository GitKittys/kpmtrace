/*
 * trace_session.c — 追踪目标（uid）表 + 纯命令分发（trace_dispatch）
 *
 * 按 uid 匹配追踪目标（不是按 pid/tgid）：Android 给一个 app 的主进程和它自己
 * fork 出来的子进程分配同一个 uid，按 uid 匹配天然覆盖整个进程树，不需要在 fork
 * 时做任何传播。
 * 已知例外：isolated process 会拿到不同 uid，覆盖不到，是已知限制。
 *
 * 本文件不含任何 KPM hook 类型，是纯内核 C 代码（除了 compat_copy_to_user/
 * compat_strncpy_from_user 这两个 KernelPatch 提供的用户拷贝原语）——trace_hook.c
 * 收到 prctl 命令后只调 trace_dispatch，与 hook 层解耦。
 */

#include <compiler.h>
#include <kallsyms.h>
#include <kputils.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <stdint.h>

#include "trace.h"
#include "trace_task.h"

#define TRACE_MAX_TARGETS 16

struct trace_target_slot {
  uint32_t uid;
  int used;
  /* 有几个会话 attach 了这个 uid。2026-11 之前没有计数：两个会话追同一个 uid（比如都
   * 追 root 进程）时，先退出的那个 detach 会把目标摘掉，另一个会话从此收不到任何事件
   * （真机复现：断点照样触发，但"uid 不在追踪表"不上报）。 */
  int refs;
};

static struct trace_target_slot g_targets[TRACE_MAX_TARGETS];
static volatile int g_tbl_lock = 0;

/* --regs/--mem-read 打开后，HWBP/SWBP 事件带完整寄存器快照。 */
volatile int trace_reg_capture = 0;
/* 引用计数：--regs/--mem-read 可能是多个会话同时开的，退出时只能减自己的引用，
 * 不能把别人的快照关掉。2026-12-11 真机复现：两个 --regs 会话，先退出的那个
 * SET_REG_CAPTURE(0) 之后，另一个会话的命中全部变成“没有寄存器快照”（如果旧会话
 * 是 SIGTERM 清理晚了一步，新会话刚打开就被旧会话关掉）。kill -9 的会话不会减
 * 引用，捕获保持开——只是每次命中多拷 264B，属于 leak-tolerant。 */
static volatile int g_reg_capture_ref = 0;

static void reg_capture_update(int on) {
  int old, new;
  do {
    old = __atomic_load_n(&g_reg_capture_ref, __ATOMIC_RELAXED);
    new = on ? old + 1 : (old > 0 ? old - 1 : 0);
  } while (!__atomic_compare_exchange_n(&g_reg_capture_ref, &old, new, 0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED));
  __atomic_store_n(&trace_reg_capture, new > 0 ? 1 : 0, __ATOMIC_RELEASE);
  if ((old == 0) != (new == 0))
    pr_info("trace: reg_capture %s (ref=%d)\n", new > 0 ? "on" : "off", new);
}
static volatile uint32_t g_hit_seq = 0;

uint32_t trace_next_hit_seq(void) {
  return __atomic_add_fetch(&g_hit_seq, 1, __ATOMIC_RELAXED);
}

/* KernelPatch 只导出 compat_strncpy_from_user（遇 NUL 停），条件结构体是二进制，
 * 里面有 0 字节，不能拿它拷。跟 trace_syscall.c 一样按符号解析 __arch_copy_from_user
 * （标准内核语义：返回未拷贝字节数，0=成功）。prctl 分发在进程上下文，可以安全拷贝。 */
static int (*p_copy_from_user)(void *to, const void __user *from, unsigned long n) = NULL;
static int copy_cond_from_user(struct trace_bp_cond *dst, const void __user *src, int n) {
  if (!p_copy_from_user)
    p_copy_from_user = (typeof(p_copy_from_user))kallsyms_lookup_name("__arch_copy_from_user");
  if (!p_copy_from_user)
    p_copy_from_user = (typeof(p_copy_from_user))kallsyms_lookup_name("_copy_from_user");
  if (!p_copy_from_user)
    return -38;
  return p_copy_from_user(dst, src, (unsigned long)n) ? -14 : 0;
}

/* 目标表变更很少（用户主动 attach/detach），查找也就 16 个槽位，用会阻塞的自旋锁
 * 足够便宜；本文件里所有函数都在普通进程上下文调用（prctl 分发/ioctl hook 的
 * before 回调），不是异常上下文，可以安全自旋等待，不需要 trylock。 */
/* 2026-11：持锁期间屏蔽本 CPU 中断。trace_target_is_traced 会在硬件断点 overflow
 * handler（异常上下文、关抢占）里被调用并在这把锁上自旋；持锁的一方是 syscall hook/
 * prctl（普通进程上下文），之前不关抢占，持锁者被调度走时异常上下文那边只能干等它
 * 再被调度回来。屏蔽中断后持锁者不会被抢占，等待时间就是一次查表的时长。同一 CPU
 * 上不会嵌套：硬件断点/BRK 只在 EL0 触发，持锁时 CPU 在内核态。 */
static inline unsigned long tbl_lock(void) {
  int tmp;
  unsigned long flags;
  asm volatile("mrs %0, daif\n"
               "msr daifset, #3\n"
               : "=r"(flags)
               :
               : "memory");
  asm volatile("1: ldaxr %w0, [%1]\n"
               "   cbnz  %w0, 1b\n"
               "   stxr  %w0, %w2, [%1]\n"
               "   cbnz  %w0, 1b\n"
               : "=&r"(tmp)
               : "r"(&g_tbl_lock), "r"(1)
               : "memory");
  return flags;
}
static inline void tbl_unlock(unsigned long flags) {
  asm volatile("stlr wzr, [%0]\n" : : "r"(&g_tbl_lock) : "memory");
  asm volatile("msr daif, %0" : : "r"(flags) : "memory");
}

int trace_target_add(uint32_t uid) {
  int i, free_slot = -1;
  unsigned long _tf = tbl_lock();
  for (i = 0; i < TRACE_MAX_TARGETS; i++) {
    if (g_targets[i].used && g_targets[i].uid == uid) {
      g_targets[i].refs++;
      tbl_unlock(_tf);
      return 0; /* 已经有别的会话在追踪：只加计数 */
    }
    if (!g_targets[i].used && free_slot < 0)
      free_slot = i;
  }
  if (free_slot < 0) {
    tbl_unlock(_tf);
    return -28; /* -ENOSPC */
  }
  g_targets[free_slot].uid = uid;
  g_targets[free_slot].used = 1;
  g_targets[free_slot].refs = 1;
  tbl_unlock(_tf);
  pr_info("trace: attach uid=%u\n", uid);
  return 0;
}

int trace_target_del(uint32_t uid) {
  int i;
  unsigned long _tf = tbl_lock();
  if (uid == TRACE_DETACH_ALL) {
    for (i = 0; i < TRACE_MAX_TARGETS; i++)
      g_targets[i].used = 0;
    tbl_unlock(_tf);
    pr_info("trace: detach all\n");
    return 0;
  }
  for (i = 0; i < TRACE_MAX_TARGETS; i++) {
    if (g_targets[i].used && g_targets[i].uid == uid) {
      int left = --g_targets[i].refs;
      if (left <= 0)
        g_targets[i].used = 0;
      tbl_unlock(_tf);
      if (left <= 0)
        pr_info("trace: detach uid=%u\n", uid);
      else
        pr_info("trace: detach uid=%u（还有 %d 个会话在追踪，保留）\n", uid, left);
      return 0;
    }
  }
  tbl_unlock(_tf);
  return -2; /* -ENOENT */
}

int trace_target_is_traced(uint32_t uid) {
  int i, hit = 0;
  unsigned long _tf = tbl_lock();
  for (i = 0; i < TRACE_MAX_TARGETS; i++) {
    if (g_targets[i].used && g_targets[i].uid == uid) {
      hit = 1;
      break;
    }
  }
  tbl_unlock(_tf);
  return hit;
}

int trace_target_list(uint32_t *out, int max) {
  int i, n = 0;
  unsigned long _tf = tbl_lock();
  for (i = 0; i < TRACE_MAX_TARGETS && n < max; i++) {
    if (g_targets[i].used)
      out[n++] = g_targets[i].uid;
  }
  tbl_unlock(_tf);
  return n;
}

int trace_target_count(void) {
  int i, n = 0;
  unsigned long _tf = tbl_lock();
  for (i = 0; i < TRACE_MAX_TARGETS; i++)
    if (g_targets[i].used)
      n++;
  tbl_unlock(_tf);
  return n;
}

/* ============================================================
 *  tgid 白名单（TRACE_CMD_PID_ADD/PID_CLEAR）：uid 命中之后再按进程收窄一次。
 *  热路径（binder ioctl/syscall hook）每次都会查，所以先读一个无锁计数，表为空时
 *  不碰锁直接放行——这是默认状态，不能让没用这个功能的会话多付一次加锁的代价。
 * ============================================================ */

#define TRACE_MAX_PIDS 16
/* 每条记录带上这个进程的 uid（PID_ADD 时从 task_struct 读出来）。只有 uid 相同的事件
 * 才受这张表约束：表里没有某个 uid 的记录时，这个 uid 的事件不被收窄。2026-11 之前表是
 * 全局的，一个会话加了 -P，同时在跑的另一个（追别的 uid、没加 -P）会话的事件也被筛掉。 */
static int32_t g_pids[TRACE_MAX_PIDS];
static uint32_t g_pid_uid[TRACE_MAX_PIDS];
static volatile int g_pid_n = 0;

static int trace_pid_filter_add(int32_t tgid) {
  int i;
  int32_t uid;
  struct task_struct *task;
  if (tgid <= 0)
    return -22; /* -EINVAL */
  task = trace_find_task(tgid); /* 锁外：可能睡眠 */
  if (!task)
    return -3; /* -ESRCH */
  uid = trace_task_uid(task);
  if (uid < 0)
    return -22;
  unsigned long _tf = tbl_lock();
  for (i = 0; i < g_pid_n; i++) {
    if (g_pids[i] == tgid) {
      tbl_unlock(_tf);
      return 0;
    }
  }
  if (g_pid_n >= TRACE_MAX_PIDS) {
    tbl_unlock(_tf);
    return -28; /* -ENOSPC */
  }
  g_pids[g_pid_n] = tgid;
  g_pid_uid[g_pid_n] = (uint32_t)uid;
  __atomic_store_n(&g_pid_n, g_pid_n + 1, __ATOMIC_RELEASE);
  tbl_unlock(_tf);
  pr_info("trace: pid_filter add tgid=%d\n", tgid);
  return 0;
}

static int trace_pid_filter_del(int32_t tgid) {
  int i, found = 0;
  unsigned long _tf = tbl_lock();
  for (i = 0; i < g_pid_n; i++) {
    if (g_pids[i] == tgid) {
      g_pids[i] = g_pids[g_pid_n - 1];
      g_pid_uid[i] = g_pid_uid[g_pid_n - 1];
      __atomic_store_n(&g_pid_n, g_pid_n - 1, __ATOMIC_RELEASE);
      found = 1;
      break;
    }
  }
  tbl_unlock(_tf);
  return found ? 0 : -2; /* -ENOENT */
}

static int trace_pid_filter_clear(void) {
  unsigned long _tf = tbl_lock();
  __atomic_store_n(&g_pid_n, 0, __ATOMIC_RELEASE);
  tbl_unlock(_tf);
  return 0;
}

int trace_pid_filter_ok(uint32_t uid, int32_t tgid) {
  int i, hit = 0, any_for_uid = 0;
  unsigned long f;
  if (__atomic_load_n(&g_pid_n, __ATOMIC_ACQUIRE) == 0)
    return 1;
  f = tbl_lock();
  for (i = 0; i < g_pid_n; i++) {
    if (g_pid_uid[i] != uid)
      continue;
    any_for_uid = 1;
    if (g_pids[i] == tgid) {
      hit = 1;
      break;
    }
  }
  tbl_unlock(f);
  return any_for_uid ? hit : 1;
}

int trace_pid_filter_count(void) {
  return __atomic_load_n(&g_pid_n, __ATOMIC_ACQUIRE);
}

/* ============================================================
 *  关键词过滤表：固定槽位数组 + 子串匹配 + 黑名单/仅显示两种模式。
 *  跟目标表共用 tbl_lock，都是低频写的会话配置状态，没必要分两把锁。
 * ============================================================ */

#define TRACE_MAX_FILTERS 16
#define TRACE_FILTER_PATTERN_MAX 64

static char g_filters[TRACE_MAX_FILTERS][TRACE_FILTER_PATTERN_MAX];
static uint32_t g_filter_code[TRACE_MAX_FILTERS]; /* 0=不限方法号，见 trace.h 的注释 */
static int g_filter_used[TRACE_MAX_FILTERS];
static uint32_t g_filter_mode = TRACE_FILTER_MODE_BLACKLIST;

/* 朴素子串查找：pattern/token 都很短（<=64B），没必要用更复杂的算法。 */
static int kcontains(const char *hay, const char *needle) {
  const char *h, *n, *start;
  if (!hay || !needle || !*needle)
    return 0;
  for (start = hay; *start; start++) {
    h = start;
    n = needle;
    while (*h && *n && *h == *n) {
      h++;
      n++;
    }
    if (!*n)
      return 1;
  }
  return 0;
}

int trace_filter_add(const char __user *user_pattern, uint32_t code) {
  int i;
  char pat[TRACE_FILTER_PATTERN_MAX];
  long len;
  unsigned long _tf;
  if (!user_pattern)
    return -22; /* -EINVAL */
  /* 用户内存拷贝放在锁外（锁内屏蔽了中断，不碰用户内存）。 */
  len = compat_strncpy_from_user(pat, user_pattern, TRACE_FILTER_PATTERN_MAX - 1);
  if (len <= 0)
    return -22; /* -EINVAL */
  pat[len] = '\0';
  _tf = tbl_lock();
  for (i = 0; i < TRACE_MAX_FILTERS; i++) {
    if (!g_filter_used[i]) {
      memcpy(g_filters[i], pat, TRACE_FILTER_PATTERN_MAX);
      g_filter_code[i] = code;
      g_filter_used[i] = 1;
      tbl_unlock(_tf);
      if (code)
        pr_info("trace: filter_add \"%s\" code=%u\n", g_filters[i], code);
      else
        pr_info("trace: filter_add \"%s\"\n", g_filters[i]);
      return 0;
    }
  }
  tbl_unlock(_tf);
  return -28; /* -ENOSPC */
}

int trace_filter_clear(void) {
  int i;
  unsigned long _tf = tbl_lock();
  for (i = 0; i < TRACE_MAX_FILTERS; i++)
    g_filter_used[i] = 0;
  tbl_unlock(_tf);
  pr_info("trace: filter_clear\n");
  return 0;
}

int trace_filter_set_mode(uint32_t mode) {
  if (mode != TRACE_FILTER_MODE_BLACKLIST && mode != TRACE_FILTER_MODE_ONLY)
    return -22; /* -EINVAL */
  unsigned long _tf = tbl_lock();
  g_filter_mode = mode;
  tbl_unlock(_tf);
  return 0;
}

/* 返回 1=保留该事件，0=丢弃。一个关键词都没加时无条件保留（两种 mode 都是），
 * 避免用户先设了 mode=only 忘了加关键词导致意外看不到任何输出。code 是这次
 * 事件的方法号（CALL_OUT/CALL_IN 有意义，REPLY_* 传 0——见 trace.h 的注释，
 * 那两种方向的 code 判断交给 server 端处理），某条规则的 g_filter_code[i]==0
 * 表示这条规则不限方法号，只看 token 子串。 */
int trace_filter_match(const char *token, uint32_t code) {
  int i, hit = 0, any = 0;
  unsigned long _tf = tbl_lock();
  for (i = 0; i < TRACE_MAX_FILTERS; i++) {
    if (!g_filter_used[i])
      continue;
    any = 1;
    if (kcontains(token, g_filters[i]) && (g_filter_code[i] == 0 || g_filter_code[i] == code)) {
      hit = 1;
      break;
    }
  }
  {
    uint32_t mode = g_filter_mode;
    tbl_unlock(_tf);
    if (!any)
      return 1;
    return (mode == TRACE_FILTER_MODE_ONLY) ? hit : !hit;
  }
}

static int trace_filter_count(void) {
  int i, n = 0;
  unsigned long _tf = tbl_lock();
  for (i = 0; i < TRACE_MAX_FILTERS; i++)
    if (g_filter_used[i])
      n++;
  tbl_unlock(_tf);
  return n;
}

/* 内部/外部过滤开关：跟关键词过滤是独立维度，见 trace.h::TRACE_CMD_FILTER_EXTERNAL_ONLY
 * 的详细注释（只能覆盖 CALL_IN/REPLY_IN/REPLY_OUT 三个方向，CALL_OUT 天生无法判断）。
 * 判断逻辑（读 sender_euid、REPLY_OUT 的 lastcaller 推导）在 trace_binder.c 里做，
 * 这里只存一个全局开关，跟 g_filter_mode 共用同一把锁。 */
static int g_filter_external_only = 0;

int trace_filter_set_external_only(int on) {
  unsigned long _tf = tbl_lock();
  g_filter_external_only = on ? 1 : 0;
  tbl_unlock(_tf);
  return 0;
}

int trace_filter_external_only(void) {
  int v;
  unsigned long _tf = tbl_lock();
  v = g_filter_external_only;
  tbl_unlock(_tf);
  return v;
}

static long dispatch_list_targets(unsigned long p1, unsigned long p2) {
  uint32_t buf[TRACE_MAX_TARGETS];
  int n;
  int max = (int)p2;
  if (max <= 0 || max > TRACE_MAX_TARGETS)
    max = TRACE_MAX_TARGETS;
  n = trace_target_list(buf, max);
  if (n > 0 && p1) {
    int rc = compat_copy_to_user((void __user *)p1, buf, n * (int)sizeof(uint32_t));
    if (rc != n * (int)sizeof(uint32_t))
      return -14; /* -EFAULT */
  }
  return n;
}

static long dispatch_status(unsigned long p1) {
  struct trace_status st;
  if (!p1)
    return -22; /* -EINVAL */
  memset(&st, 0, sizeof(st));
  st.target_count = (uint32_t)trace_target_count();
  st.event_overflow = trace_event_overflow_count();
  trace_target_list(st.targets, TRACE_MAX_TARGETS);
  st.filter_count = (uint32_t)trace_filter_count();
  st.filter_mode = g_filter_mode;
  st.wp_count = trace_hwbp_count();
  st.syscall_enabled_count = (uint32_t)trace_syscall_enabled_count();
  trace_syscall_enabled_list(st.syscall_enabled_nrs, 16);
  st.filter_external_only = (uint32_t)trace_filter_external_only();
  st.bp_hw_count = trace_hwbp_bp_count();
  st.bp_sw_count = trace_swbp_count();
  st.ring_capacity = trace_event_capacity();
  st.ring_used = trace_event_used();
  st.pid_filter_count = (uint32_t)trace_pid_filter_count();
  st.wp_task_regs = trace_hwbp_task_regs();
  if (compat_copy_to_user((void __user *)p1, &st, sizeof(st)) != (int)sizeof(st))
    return -14; /* -EFAULT */
  return 0;
}

long trace_dispatch(unsigned long cmd, unsigned long p1, unsigned long p2, unsigned long p3) {
  switch (cmd) {
  case TRACE_CMD_PING:
    return TRACE_ACK;
  case TRACE_CMD_ATTACH:
    return trace_target_add((uint32_t)p1);
  case TRACE_CMD_DETACH:
    return trace_target_del((uint32_t)p1);
  case TRACE_CMD_LIST_TARGETS:
    return dispatch_list_targets(p1, p2);
  case TRACE_CMD_FILTER_ADD:
    return trace_filter_add((const char __user *)p1, (uint32_t)p2);
  case TRACE_CMD_FILTER_CLEAR:
    return trace_filter_clear();
  case TRACE_CMD_FILTER_MODE:
    return trace_filter_set_mode((uint32_t)p1);
  case TRACE_CMD_FILTER_EXTERNAL_ONLY:
    return trace_filter_set_external_only((int)p1);
  case TRACE_CMD_PID_ADD:
    return trace_pid_filter_add((int32_t)p1);
  case TRACE_CMD_PID_CLEAR:
    return trace_pid_filter_clear();
  case TRACE_CMD_PID_DEL:
    return trace_pid_filter_del((int32_t)p1);
  case TRACE_CMD_HWBP_SET_WP:
    /* p2 = (tid<<32)|pid（tid=0 即主线程），p3 = (len<<4)|rw（len<=8,rw<=3，4 位够装），
     * bit8=defer（先注册不生成事件，等 BP_COND 挂条件后解除）。 */
    return trace_hwbp_set_wp(p1, (int)(uint32_t)p2, (int)(uint32_t)(p2 >> 32), (int)((p3 >> 4) & 0xf),
                             (int)(p3 & 0xf), (int)((p3 >> 8) & 1), (int)((p3 >> 9) & 1));
  case TRACE_CMD_HWBP_DEL_WP:
    return trace_hwbp_del_wp(p1, (int)(uint32_t)p2);
  case TRACE_CMD_HWBP_CLEAR:
    trace_hwbp_clear();
    return 0;
  case TRACE_CMD_BP_SET: {
    int defer = (p3 & TRACE_BP_DEFER) ? 1 : 0;
    int reset = (p3 & TRACE_BP_RESET) ? 1 : 0;
    if ((uint32_t)(p3 & 0xff) == TRACE_BP_MODE_SW)
      return trace_swbp_set_bp(p1, (int)(uint32_t)p2, defer, reset); /* 改共享代码页，天然覆盖全部线程 */
    return trace_hwbp_set_bp(p1, (int)(uint32_t)p2, (int)(uint32_t)(p2 >> 32), defer, reset);
  }
  case TRACE_CMD_BP_DEL: {
    /* DEL 不携带 mode（协议上没有必要——用户不用记住当初用哪种模式下的断点），
     * 两张表各自只认自己的 addr+pid，试一遍即可，不会误删对方。 */
    long rc = trace_hwbp_del_bp(p1, (int)(uint32_t)p2);
    if (rc == -2 /* -ENOENT，hw 表没有 */)
      rc = trace_swbp_del_bp(p1, (int)(uint32_t)p2);
    return rc;
  }
  case TRACE_CMD_BP_CLEAR:
    trace_hwbp_clear_bp();
    trace_swbp_clear();
    return 0;
  case TRACE_CMD_BP_STATS: {
    struct trace_bp_stat buf[TRACE_MAX_BP_STATS];
    int n = trace_hwbp_stats(buf, TRACE_MAX_BP_STATS);
    int sw;
    if (n < 0)
      return n;
    sw = trace_swbp_stats(buf + n, TRACE_MAX_BP_STATS - n);
    if (sw > 0)
      n += sw;
    if (n > 0 && p1 &&
        compat_copy_to_user((void __user *)p1, buf, n * (int)sizeof(buf[0])) != n * (int)sizeof(buf[0]))
      return -14;
    return n;
  }
  case TRACE_CMD_BP_COND: {
    struct trace_bp_cond c;
    int rc;
    if (!p1 || (int)p2 != (int)sizeof(c))
      return -22;
    rc = copy_cond_from_user(&c, (const void __user *)p1, (int)sizeof(c));
    if (rc)
      return rc;
    if (c.is_exec) {
      long rc = trace_hwbp_set_cond(&c);
      if (rc == -2) /* hw 表没有就试软件断点表 */
        rc = trace_swbp_set_cond(&c);
      return rc;
    }
    return trace_hwbp_set_cond(&c);
  }
  case TRACE_CMD_SET_REG_CAPTURE:
    reg_capture_update((int)p1 ? 1 : 0);
    return 0;
  case TRACE_CMD_REAP_DEAD:
    return trace_hwbp_reap_dead() + trace_swbp_reap_dead();
  case TRACE_CMD_SYSCALL_ENABLE:
    return trace_syscall_enable((uint32_t)p1);
  case TRACE_CMD_SYSCALL_DISABLE:
    return trace_syscall_disable((uint32_t)p1);
  case TRACE_CMD_SYSCALL_CLEAR:
    trace_syscall_clear();
    return 0;
  case TRACE_CMD_POLL_EVENT:
    return trace_event_poll((void *)p1);
  case TRACE_CMD_POLL_BATCH:
    return trace_event_poll_batch((void *)p1, p2);
  case TRACE_CMD_STATUS:
    return dispatch_status(p1);
  default:
    return -38; /* -ENOSYS */
  }
}
