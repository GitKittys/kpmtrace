/*
 * trace_hwbp.c — 硬件读写观察点：注册/命中/删除
 *
 * 注册/槽位表/"关门"drain 保护。命中语义是"只记录+自动继续"（不冻结线程、不等
 * 外部 continue），但"自动继续"本身**必须**经过禁点→单步跨越触发指令→复点这套
 * 流程，直接返回不行。
 *
 * 🔴 2026-09-02 真机验证记录：最初假设"ARM64 数据观察点在内存访问完成后才报异常，
 * PC 已越过触发指令，命中后直接返回就能正常继续"——**这个假设是错的**，真机测试
 * 单次逻辑内存访问在同一 PC 上触发了 126,697 次重复调试异常（约 6 秒内），线程没有
 * 永久卡死（靠调度器抢占之类的机制最终还是跑完了），但这种行为不可用（CPU 浪费、
 * 环形缓冲区被灌爆）。修复：命中后必须做"disable→单步跨越→re-arm"，不包含交互式
 * 冻结等外部 continue 的 task_work/schedule_timeout_interruptible/wake_up_process
 * 机制——本项目不需要冻结语义，disable→单步→re-arm 全程可以在异常上下文里同步
 * 完成，不需要睡眠等待。
 *
 * 2026-11 按线程注册：perf 硬件断点绑定的是单个 task_struct（线程），只挂主线程会
 * 漏掉进程里已经存在的其它线程（inherit=1 只覆盖注册之后新建的线程）。现在 server
 * 枚举 /proc/<pid>/task/ 逐线程 SET，内核一张 g_reg[] 表记录每条按线程的物理注册，
 * 同一个 (类型,addr,pid[,rw]) 算一个逻辑断点、占一个配额。
 *
 * 2026-11 命中必跨越：只要 overflow handler 被调用，就说明这是我们注册的（或从我们
 * 注册的事件继承下来的）硬件断点，不管表里能不能匹配到都要 disable→单步→re-arm——
 * 之前匹配不到就直接返回，而 inherit=1 的子线程命中时 bp 指针是子事件、按指针匹配
 * 不上，会掉进"不跨越"分支，重现 126,697 次重复触发的问题。表匹配只决定"报不报
 * 事件、报成哪个地址"，不再决定"跨不跨越"。
 *
 * ⚠ overflow handler / step_hook 都是异常上下文：只读寄存器快照、只碰内核内部
 * 数据结构（perf_event 指针、硬件调试寄存器），绝不在这里做
 * copy_from_user/access_process_vm——栈回溯留给用户态 server 用 process_vm_readv
 * 做，异常上下文里碰用户内存可能缺页。
 */

#include <asm/current.h>
#include <compiler.h>
#include <kallsyms.h>
#include <kputils.h>
#include <linux/err.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <stddef.h>
#include <stdint.h>

#include "trace.h"
#include "trace_hwbp.h"
#include "trace_kabi.h"
#include "trace_task.h"

static struct perf_event *(*p_register_user_hw_breakpoint)(
    struct perf_event_attr *attr, perf_overflow_handler_t triggered, void *context,
    struct task_struct *tsk) = NULL;
static void (*p_unregister_hw_breakpoint)(struct perf_event *bp) = NULL;

/* ---- 单步跨越所需的符号 ---- */
static int (*p_arch_install_hw_breakpoint)(struct perf_event *) = NULL;
static void (*p_arch_uninstall_hw_breakpoint)(struct perf_event *) = NULL;
static void (*p_register_step_hook)(struct trace_step_hook *) = NULL;
static void *p_debug_hook_lock = NULL;
static void (*p_raw_write_lock)(void *) = NULL;
static void (*p_raw_write_unlock)(void *) = NULL;
static int (*p_set_cpus_allowed_ptr)(struct task_struct *, const void *) = NULL;
static int *p_cpu_number = NULL;
static void *p_cpu_online_mask = NULL;
static int g_step_registered = 0;

/* 逻辑上限（每个进程）：ARM64 每个线程一般有 4 个数据观察点寄存器(WRP)、6 个执行
 * 断点寄存器(BRP)，两个银行互不占用。同一个逻辑断点在每个线程上各占该线程的一个
 * 寄存器，所以逻辑上限就等于每线程的物理上限。 */
#define TRACE_MAX_WP 4
#define TRACE_MAX_BP 6
/* 按线程的物理注册总数上限（观察点+执行断点共用一张表）。一个 60 线程的 app 下 2 个
 * 观察点就要 120 条，按这个量级留余量；满了 SET 返回 -ENOSPC，server 会报出只挂上
 * 了多少个线程。 */
#define TRACE_HW_REGS_MAX 256

struct trace_hw_reg {
  volatile int used;
  int is_exec; /* 0=读写观察点 1=硬件执行断点 */
  unsigned long addr;
  int pid; /* tgid。地址是进程相关的，判重/匹配都要带上 */
  int tid;
  int len; /* 仅观察点：HW_BREAKPOINT_LEN_* 编码值 */
  int rw;  /* 仅观察点：HW_BREAKPOINT_R/W/RW */
  /* 注册时用的 task。trace_find_task 拿到的引用从不 put（leak-tolerant），所以这个
   * 指针在本模块生命周期内不会被别的 task 复用，删除时拿它跟"当前这个 tid 对应的
   * task"比较，就能区分"线程还在"和"线程已退出、tid 被新线程复用"。 */
  struct task_struct *task;
  struct perf_event *bp;
  int logical;       /* 对应的 g_bpl[] 槽位，-1 表示没有 */
  volatile int armed; /* 这条按线程注册当前是否装在本线程的硬件槽里 */
};
static struct trace_hw_reg g_reg[TRACE_HW_REGS_MAX];

/* 逻辑断点统计（addr+pid 一组，覆盖该断点在该进程所有线程上的注册）。
 * 统计字段用原子加，overflow handler 里不需要锁。 */
#define TRACE_MAX_LOGICAL 16
struct trace_bp_logical {
  volatile int used;
  unsigned long addr;
  int pid;
  int is_exec;
  int rw;
  volatile unsigned int seq;
  volatile unsigned int hits;
  volatile unsigned int reported;
  volatile unsigned int suppressed;
  volatile unsigned int rearm_fail;
  volatile unsigned int filtered;
  int has_cond;
  int deferred;
  struct trace_bp_cond cond;
};
static struct trace_bp_logical g_bpl[TRACE_MAX_LOGICAL];
/* 当前有多少条按线程注册处于"已卸下、等待重装"状态。为 0 时单步处理完不必扫描 g_reg。 */
static volatile int g_disarmed = 0;
static volatile int g_rearm_errs = 0;

static volatile int g_wp_lock = 0;
static inline void wp_lock(void) {
  int tmp;
  asm volatile("1: ldaxr %w0, [%1]\n"
               "   cbnz  %w0, 1b\n"
               "   stxr  %w0, %w2, [%1]\n"
               "   cbnz  %w0, 1b\n"
               : "=&r"(tmp)
               : "r"(&g_wp_lock), "r"(1)
               : "memory");
}
static inline void wp_unlock(void) {
  asm volatile("stlr wzr, [%0]\n" : : "r"(&g_wp_lock) : "memory");
}

static inline int wp_valid(struct perf_event *bp) {
  return bp && !IS_ERR(bp);
}

/*
 * ---- 单步跨越状态表：命中断点后"正在跨越"的线程，跟 g_reg[]（已注册的断点）是两张
 * 不同的表——同一时刻可能有多个线程各自在不同 CPU 上跨越同一个或不同的断点。
 */
#define TRACE_MAX_STEPPING 64 /* 按线程注册后多个线程可能同时命中，留足余量 */

struct trace_stepping_slot {
  volatile int used;
  struct task_struct *task;
  struct perf_event *bp;
  int cpu;
  int logical;
};
static struct trace_stepping_slot g_step[TRACE_MAX_STEPPING];

/* 2026-11：跨越表不再用一把 trylock 保护。之前多个线程同时命中时 trylock 会失败：
 * overflow handler 里失败 = 这次不跨越（重复报一条事件，真机测到一次 2ms 内的重复
 * 命中）；step handler 里失败更糟——查不到自己的槽，被当成"不是我们安排的单步"，
 * 断点不复点、在途计数不释放，而且释放路径在 trylock 失败后照样 unlock，会解掉别的
 * CPU 持有的锁。现在：
 *   - 占槽：逐槽 CAS used 0→1，无锁、不会因为别人持锁而失败；占到后再填 task/bp。
 *   - 查槽：无锁扫描 used && task==current。一个线程自己的槽是它在本 CPU 的异常上下文
 *     里写好之后才 eret 回用户态去单步的，step 异常到来时一定看得到；别的线程正在
 *     填的槽，task 要么还是释放时清成的 NULL、要么是那个线程自己，都不会误匹配。
 *   - 释放：只有槽的主人会释放，先清 task/bp，最后 release 语义写 used=0。 */
static int logical_find_locked(int is_exec, unsigned long addr, int pid, int rw) {
  int i;
  for (i = 0; i < TRACE_MAX_LOGICAL; i++) {
    if (g_bpl[i].used && g_bpl[i].is_exec == is_exec && g_bpl[i].addr == addr && g_bpl[i].pid == pid &&
        (is_exec || g_bpl[i].rw == rw))
      return i;
  }
  return -1;
}

static int logical_get_or_create_locked(int is_exec, unsigned long addr, int pid, int rw, int *created) {
  int i = logical_find_locked(is_exec, addr, pid, rw);
  if (created)
    *created = 0;
  if (i >= 0)
    return i;
  for (i = 0; i < TRACE_MAX_LOGICAL; i++) {
    if (!g_bpl[i].used) {
      memset((void *)&g_bpl[i], 0, sizeof(g_bpl[i]));
      g_bpl[i].addr = addr;
      g_bpl[i].pid = pid;
      g_bpl[i].is_exec = is_exec;
      g_bpl[i].rw = rw;
      g_bpl[i].used = 1;
      if (created)
        *created = 1;
      return i;
    }
  }
  return -1;
}

static void logical_maybe_free_locked(int idx) {
  int i;
  if (idx < 0 || idx >= TRACE_MAX_LOGICAL || !g_bpl[idx].used)
    return;
  for (i = 0; i < TRACE_HW_REGS_MAX; i++)
    if (g_reg[i].used && g_reg[i].logical == idx)
      return;
  memset((void *)&g_bpl[idx], 0, sizeof(g_bpl[idx]));
}

static int find_reg_by_bp(struct perf_event *bp) {
  int i;
  for (i = 0; i < TRACE_HW_REGS_MAX; i++)
    if (g_reg[i].used && g_reg[i].bp == bp)
      return i;
  return -1;
}

/* 补偿重装：单步完成后，除了当前断点，还把这个线程上所有"标记为已卸下"的断点重新
 * 装回去。正常路径下 g_disarmed 为 0，不扫描表；只有重装失败（例如 perf 槽位暂时
 * 不可用）才会留下待修复项，下一次单步时再试。 */
static void repair_disarmed_for_current(void) {
  int i;
  if (__atomic_load_n(&g_disarmed, __ATOMIC_ACQUIRE) <= 0)
    return;
  for (i = 0; i < TRACE_HW_REGS_MAX; i++) {
    int r;
    if (!g_reg[i].used || g_reg[i].armed || g_reg[i].task != current || !wp_valid(g_reg[i].bp))
      continue;
    r = p_arch_install_hw_breakpoint ? p_arch_install_hw_breakpoint(g_reg[i].bp) : -1;
    if (r == 0) {
      g_reg[i].armed = 1;
      __atomic_sub_fetch(&g_disarmed, 1, __ATOMIC_ACQ_REL);
    } else if (g_reg[i].logical >= 0 && g_bpl[g_reg[i].logical].used) {
      __atomic_add_fetch(&g_bpl[g_reg[i].logical].rearm_fail, 1, __ATOMIC_RELAXED);
    }
  }
}

static int step_claim(struct perf_event *bp, int logical) {
  int i;
  for (i = 0; i < TRACE_MAX_STEPPING; i++) {
    int expected = 0;
    if (__atomic_compare_exchange_n(&g_step[i].used, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
      g_step[i].cpu = -1;
      g_step[i].bp = bp;
      g_step[i].logical = logical;
      __atomic_store_n(&g_step[i].task, current, __ATOMIC_RELEASE);
      return i;
    }
  }
  return -1;
}

static int step_find_current(void) {
  int i;
  for (i = 0; i < TRACE_MAX_STEPPING; i++) {
    if (__atomic_load_n(&g_step[i].used, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&g_step[i].task, __ATOMIC_ACQUIRE) == current)
      return i;
  }
  return -1;
}

static void step_release(int idx) {
  __atomic_store_n(&g_step[idx].task, (struct task_struct *)NULL, __ATOMIC_RELAXED);
  g_step[idx].bp = NULL;
  __atomic_store_n(&g_step[idx].used, 0, __ATOMIC_RELEASE);
}

/* ---- MDSCR.SS 单步位 + CPU 钉/解钉 ---- */
static inline void force_set_mdscr_ss(void) {
  uint64_t v;
  asm volatile("mrs %0, mdscr_el1" : "=r"(v));
  v |= 1;
  asm volatile("msr mdscr_el1, %0" ::"r"(v));
  asm volatile("isb");
}
static inline void force_clear_mdscr_ss(void) {
  uint64_t v;
  asm volatile("mrs %0, mdscr_el1" : "=r"(v));
  if (v & 1) {
    v &= ~(uint64_t)1;
    asm volatile("msr mdscr_el1, %0" ::"r"(v));
    asm volatile("isb");
  }
}

#define TRACE_CPUMASK_LONGS 4
static inline int cur_cpu_id(void) {
  unsigned long off;
  if (!p_cpu_number)
    return 0;
  asm volatile("mrs %0, tpidr_el1" : "=r"(off));
  return *(int *)((char *)p_cpu_number + off);
}
static int pin_cpu(struct task_struct *t) {
  unsigned long mask[TRACE_CPUMASK_LONGS] = {0};
  int cpu;
  if (!p_set_cpus_allowed_ptr || !p_cpu_number)
    return -1;
  cpu = cur_cpu_id();
  mask[cpu / 64] = 1UL << (cpu % 64);
  if (p_set_cpus_allowed_ptr(t, mask) == 0)
    return cpu;
  return -1;
}
static void unpin_cpu(struct task_struct *t) {
  if (!p_set_cpus_allowed_ptr)
    return;
  if (p_cpu_online_mask) {
    p_set_cpus_allowed_ptr(t, p_cpu_online_mask);
  } else {
    unsigned long mask[TRACE_CPUMASK_LONGS];
    memset(mask, 0xff, sizeof(mask));
    p_set_cpus_allowed_ptr(t, mask);
  }
}

/* "关门"保护：DEL 先清表（新命中不再匹配）→ drain 等在途 overflow handler 排空
 * → 再 unregister，避免在途 handler 还在用 bp 时就被释放。 */
static volatile int g_wp_inflight = 0;
static inline void inflight_enter(void) {
  __atomic_add_fetch(&g_wp_inflight, 1, __ATOMIC_SEQ_CST);
}
static inline void inflight_leave(void) {
  __atomic_sub_fetch(&g_wp_inflight, 1, __ATOMIC_SEQ_CST);
}
static inline int inflight_count(void) {
  return __atomic_load_n(&g_wp_inflight, __ATOMIC_SEQ_CST);
}
static void wp_drain(void) {
  long guard = 4000000; /* 有界等待，绝不无限自旋，达上限就放行（宁可极小概率残留） */
  asm volatile("dmb ish" ::: "memory");
  while (inflight_count() > 0 && --guard > 0)
    asm volatile("yield" ::: "memory");
  if (guard <= 0)
    pr_warn("trace_hwbp: drain 超时，仍有 %d 个在途命中/跨越（放行继续）\n", inflight_count());
}

/* ---- 单步跨越完成：step_hook（异常上下文，register_user_step_hook 回调） ---- */
static int trace_step_handler(struct pt_regs *regs, unsigned int esr) {
  int idx;
  (void)esr;

  if (!trace_user_mode(regs))
    return TRACE_HOOK_ERROR;

  idx = step_find_current();

  if (idx < 0) {
    /* 不是我们安排的单步：清位防扩散，HANDLED 避免误发 SIGTRAP。 */
    regs->pstate &= ~TRACE_SPSR_SS;
    return TRACE_HOOK_HANDLED;
  }

  force_clear_mdscr_ss();
  regs->pstate &= ~TRACE_SPSR_SS;
  /* 复点：触发指令已经跨过去了，把硬件断点重新装回去。**检查返回值**：装不回去
   * 意味着这个断点在这个线程上从此不会再命中，必须计数并留待下一次单步补偿。 */
  if (p_arch_install_hw_breakpoint && g_step[idx].bp) {
    int rc = p_arch_install_hw_breakpoint(g_step[idx].bp);
    if (rc == 0) {
      int r = find_reg_by_bp(g_step[idx].bp);
      if (r >= 0 && !g_reg[r].armed) {
        g_reg[r].armed = 1;
        __atomic_sub_fetch(&g_disarmed, 1, __ATOMIC_ACQ_REL);
      }
    } else {
      int lidx = g_step[idx].logical;
      if (lidx >= 0 && g_bpl[lidx].used)
        __atomic_add_fetch(&g_bpl[lidx].rearm_fail, 1, __ATOMIC_RELAXED);
      if ((__atomic_add_fetch(&g_rearm_errs, 1, __ATOMIC_RELAXED) & 63) == 1)
        pr_err("trace_hwbp: re-arm failed rc=%d (累计 %d 次)，该断点在本线程暂停命中\n", rc,
               g_rearm_errs);
    }
  }
  repair_disarmed_for_current();
  unpin_cpu(current);

  step_release(idx);

  /* 配对 overflow handler 里为这次单步保留的在途计数——直到复点完成，del/clear 的
   * wp_drain 才可以把这个 bp 真正 unregister 掉，否则会在跨越过程中 UAF。 */
  inflight_leave();
  return TRACE_HOOK_HANDLED;
}

static struct trace_step_hook g_step_hook = {.fn = trace_step_handler};

/* ---- 命中匹配（异常上下文，无锁只读表；表项的写入都在进程上下文的 wp_lock 下，
 * 这里读到半更新的表项最坏是错报/漏报一条事件，不影响跨越本身） ---- */
static inline uint64_t read_far_el1(void) {
  uint64_t v;
  asm volatile("mrs %0, far_el1" : "=r"(v));
  return v;
}

/* 观察点：先按 bp 指针精确匹配（命中的是我们直接注册的那条）；匹配不到说明是
 * inherit=1 继承出来的子事件，退回按 tgid 找本进程的观察点，多个候选时用 FAR_EL1
 * （数据观察点异常时硬件填入的访问地址）挑落在观察范围里的那个。FAR 只当提示用：
 * 架构允许报告的地址落在访问所在的对齐块内任意位置，所以按 8 字节对齐比较。 */
static int match_wp_hit(struct perf_event *bp, int32_t tgid) {
  int i, first = -1, ncand = 0;
  uint64_t far;

  for (i = 0; i < TRACE_HW_REGS_MAX; i++)
    if (g_reg[i].used && !g_reg[i].is_exec && g_reg[i].bp == bp)
      return i;

  for (i = 0; i < TRACE_HW_REGS_MAX; i++) {
    if (g_reg[i].used && !g_reg[i].is_exec && g_reg[i].pid == tgid) {
      if (first < 0)
        first = i;
      ncand++;
    }
  }
  if (ncand == 0) {
    /* fork 子进程：perf inherit 让子进程继承了这条事件，但子进程的 tgid 不在注册表
     * 里（表里只有父进程的线程）。按 uid 追踪的语义应该覆盖同 uid 的 fork 子进程，
     * 且 fork 时子进程的地址布局跟父进程相同，所以用 FAR_EL1 在所有观察点里找
     * 落在访问范围内的条目；全表只有一个观察点时直接归给它。多个候选且 FAR 对不上
     * 时宁可不上报，不猜。 */
    int only = -1, count = 0;
    far = read_far_el1() & ~(uint64_t)7;
    for (i = 0; i < TRACE_HW_REGS_MAX; i++) {
      uint64_t lo, hi;
      if (!g_reg[i].used || g_reg[i].is_exec)
        continue;
      count++;
      if (only < 0)
        only = i;
      lo = (uint64_t)g_reg[i].addr & ~(uint64_t)7;
      hi = (uint64_t)g_reg[i].addr + 8;
      if (far >= lo && far < hi)
        return i;
    }
    return (count == 1) ? only : -1;
  }
  if (ncand <= 1)
    return first;
  far = read_far_el1() & ~(uint64_t)7;
  for (i = 0; i < TRACE_HW_REGS_MAX; i++) {
    if (g_reg[i].used && !g_reg[i].is_exec && g_reg[i].pid == tgid) {
      uint64_t lo = (uint64_t)g_reg[i].addr & ~(uint64_t)7;
      uint64_t hi = (uint64_t)g_reg[i].addr + 8;
      if (far >= lo && far < hi)
        return i;
    }
  }
  return first;
}

/* 执行断点：按 pc==addr 匹配（子线程继承的事件 bp 指针不同，pc 不受影响），优先同
 * 进程的表项。 */
static int match_bp_hit(uint64_t pc, int32_t tgid) {
  int i, any = -1;
  for (i = 0; i < TRACE_HW_REGS_MAX; i++) {
    if (g_reg[i].used && g_reg[i].is_exec && g_reg[i].addr == pc) {
      if (g_reg[i].pid == tgid)
        return i;
      if (any < 0)
        any = i;
    }
  }
  return any;
}

/* ---- overflow handler 公共部分（命中线程自己的上下文，异常态，不可睡/不可碰用户内存） ---- */
static int cond_match(const struct trace_bp_cond *c, struct pt_regs *regs) {
  uint64_t v, mask = c->mask ? c->mask : ~(uint64_t)0;

  if (c->reg <= 30)
    v = regs->regs[c->reg];
  else if (c->reg == TRACE_COND_REG_SP)
    v = regs->sp;
  else if (c->reg == TRACE_COND_REG_PC)
    v = regs->pc;
  else
    return 0;
  if (c->width == 32)
    v = (uint32_t)v;
  v &= mask;
  switch (c->op) {
  case TRACE_COND_OP_EQ:
    return v == c->value;
  case TRACE_COND_OP_NE:
    return v != c->value;
  case TRACE_COND_OP_GT:
    return v > c->value;
  case TRACE_COND_OP_LT:
    return v < c->value;
  case TRACE_COND_OP_GE:
    return v >= c->value;
  case TRACE_COND_OP_LE:
    return v <= c->value;
  default:
    return 0;
  }
}

static void capture_regs_snapshot(struct trace_event *ev, struct pt_regs *regs) {
  struct trace_reg_snapshot *s = (struct trace_reg_snapshot *)ev->payload;
  int i;
  if (!trace_reg_capture || sizeof(*s) > TRACE_PAYLOAD_MAX)
    return;
  for (i = 0; i <= 30; i++)
    s->x[i] = regs->regs[i];
  s->sp = regs->sp;
  s->pc = regs->pc;
  ev->payload_len = (uint32_t)sizeof(*s);
  ev->flags |= TRACE_HWBP_FLAG_REGS;
}

static void hw_hit_common(struct perf_event *bp, struct pt_regs *regs, int is_exec) {
  int matched = -1;
  int step_slot = -1;
  int32_t tgid = -1, tid = -1;
  uint32_t uid;
  struct trace_bp_logical *lg = NULL;

  if (!regs)
    return;

  trace_current_pid_tid(&tgid, &tid);

  /* 重投递：这个线程已经有一个跨越在进行（上一次命中后我们手动 uninstall 了断点、
   * 置了单步，但它返回用户态之前被调度走了；perf 在切换时自己 del/add 了一遍这个
   * 事件，add 又把断点装回去，于是同一条指令还没执行就又触发一次）。认出来：再
   * uninstall 一次，沿用原来的槽重新置单步。**计入 hits/seq 但计入 suppressed**，
   * 这样 server 看到 seq 跳跃时能知道是"被抑制的命中"而不是"硬件没触发"。 */
  {
    int prev = step_find_current();
    if (prev >= 0 && g_step[prev].bp == bp && p_arch_uninstall_hw_breakpoint) {
      int m = is_exec ? match_bp_hit(regs->pc, tgid) : match_wp_hit(bp, tgid);
      if (m >= 0 && g_reg[m].logical >= 0 && g_bpl[g_reg[m].logical].used) {
        lg = &g_bpl[g_reg[m].logical];
        __atomic_add_fetch(&lg->seq, 1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&lg->hits, 1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&lg->suppressed, 1, __ATOMIC_RELAXED);
      }
      p_arch_uninstall_hw_breakpoint(bp);
      g_step[prev].bp = bp;
      g_step[prev].cpu = pin_cpu(current);
      regs->pstate |= TRACE_SPSR_SS;
      force_set_mdscr_ss();
      return;
    }
  }

  /* 先登记在途，再读表——跟 wp_drain 的"先清表再 drain"握手。这个在途标记要一直
   * 保持到单步跨越+复点全部做完（step_hook 里才 leave），否则 del 可能在跨越过程中
   * 把 bp unregister 掉，造成 UAF。 */
  inflight_enter();

  uid = (uint32_t)current_uid();
  if (trace_target_is_traced(uid)) {
    struct trace_event ev;
    unsigned int seq = 0, suppressed = 0, rearm_fail = 0;

    matched = is_exec ? match_bp_hit(regs->pc, tgid) : match_wp_hit(bp, tgid);
    if (matched >= 0) {
      int allow = 1;
      if (g_reg[matched].logical >= 0 && g_bpl[g_reg[matched].logical].used) {
        lg = &g_bpl[g_reg[matched].logical];
        __atomic_add_fetch(&lg->hits, 1, __ATOMIC_RELAXED);
        if (lg->deferred) {
          __atomic_add_fetch(&lg->filtered, 1, __ATOMIC_RELAXED);
          allow = 0;
        } else if (lg->has_cond && !cond_match(&lg->cond, regs)) {
          __atomic_add_fetch(&lg->filtered, 1, __ATOMIC_RELAXED);
          allow = 0;
        }
        if (allow && !trace_pid_filter_ok(uid, tgid)) {
          /* -P 是精确 tgid：fork 子进程继承出来的事件在 -P 下应被挡住（同 binder/
           * syscall 路径的语义）；计入 filtered，避免统计里误显示成丢报。 */
          if (lg)
            __atomic_add_fetch(&lg->filtered, 1, __ATOMIC_RELAXED);
          allow = 0;
        }
        if (allow) {
          seq = __atomic_add_fetch(&lg->seq, 1, __ATOMIC_RELAXED);
          suppressed = __atomic_load_n(&lg->suppressed, __ATOMIC_RELAXED);
          rearm_fail = __atomic_load_n(&lg->rearm_fail, __ATOMIC_RELAXED);
        }
      }
      if (allow) {
        memset(&ev, 0, sizeof(ev));
        ev.kind = TRACE_EV_HWBP_HIT;
        ev.uid = uid;
        ev.pid = tgid;
        ev.tid = tid;
        ev.handle = (uint64_t)g_reg[matched].addr;
        if (is_exec) {
          ev.code = HW_BREAKPOINT_X;
          ev.flags = 0;
        } else {
          int bl = g_reg[matched].len;
          ev.code = (uint32_t)g_reg[matched].rw;
          ev.flags = (bl == HW_BREAKPOINT_LEN_8)   ? 8u
                     : (bl == HW_BREAKPOINT_LEN_4) ? 4u
                     : (bl == HW_BREAKPOINT_LEN_2) ? 2u
                                                   : 1u;
        }
        ev.pc = regs->pc;
        ev.sp = regs->sp;
        ev.fp = regs->regs[29];
        ev.sys_args[0] = regs->regs[30]; /* LR */
        ev.sys_args[1] = seq;
        ev.sys_args[2] = suppressed;
        ev.sys_args[3] = rearm_fail;
        ev.sys_args[4] = trace_next_hit_seq();
        capture_regs_snapshot(&ev, regs);
        if (trace_event_push(&ev) && lg)
          __atomic_add_fetch(&lg->reported, 1, __ATOMIC_RELAXED);
      }
      /* 这条是直接注册在本线程上的事件时才跟踪 armed；继承出来的子事件没有表项。 */
      if (g_reg[matched].bp == bp && g_reg[matched].armed) {
        g_reg[matched].armed = 0;
        __atomic_add_fetch(&g_disarmed, 1, __ATOMIC_ACQ_REL);
      }
    }
  }

  if (p_arch_uninstall_hw_breakpoint && g_step_registered)
    step_slot = step_claim(bp, matched >= 0 ? g_reg[matched].logical : -1);

  if (step_slot >= 0) {
    p_arch_uninstall_hw_breakpoint(bp);
    g_step[step_slot].cpu = pin_cpu(current);
    regs->pstate |= TRACE_SPSR_SS;
    force_set_mdscr_ss();
    /* 在途计数留给 step_hook 里的 inflight_leave() 释放。 */
  } else {
    inflight_leave();
  }
}

static void trace_wp_overflow(struct perf_event *bp, struct perf_sample_data *data, struct pt_regs *regs) {
  (void)data;
  hw_hit_common(bp, regs, 0);
}

static void trace_bp_overflow(struct perf_event *bp, struct perf_sample_data *data, struct pt_regs *regs) {
  (void)data;
  hw_hit_common(bp, regs, 1);
}

/* ---- 注册/删除 ---- */

static int len_to_bl(int len) {
  if (len >= 8)
    return HW_BREAKPOINT_LEN_8;
  if (len >= 4)
    return HW_BREAKPOINT_LEN_4;
  if (len >= 2)
    return HW_BREAKPOINT_LEN_2;
  return HW_BREAKPOINT_LEN_1;
}

static int same_logical(const struct trace_hw_reg *r, int is_exec, unsigned long addr, int pid, int rw) {
  return r->used && r->is_exec == is_exec && r->addr == addr && r->pid == pid && (is_exec || r->rw == rw);
}

/* 统计不同的逻辑断点数（同类型，按 (addr,pid[,rw]) 去重），pid<0 表示所有进程。
 * 调用方持 wp_lock。 */
static int count_logical_locked(int is_exec, int pid) {
  int i, j, n = 0;
  for (i = 0; i < TRACE_HW_REGS_MAX; i++) {
    int dup = 0;
    if (!g_reg[i].used || g_reg[i].is_exec != is_exec)
      continue;
    if (pid >= 0 && g_reg[i].pid != pid)
      continue;
    for (j = 0; j < i; j++) {
      if (same_logical(&g_reg[j], is_exec, g_reg[i].addr, g_reg[i].pid, g_reg[i].rw)) {
        dup = 1;
        break;
      }
    }
    if (!dup)
      n++;
  }
  return n;
}

static long do_hw_register(int is_exec, unsigned long addr, int pid, int tid, int bl, int rw, int defer,
                           int reset) {
  struct task_struct *task;
  struct perf_event_attr attr;
  struct perf_event *bp;
  int slot = -1, exists_logical = 0, limit, logical = -1, created = 0;
  int stale_slot = -1;
  int i;
  int32_t tgid;

  if (!p_register_user_hw_breakpoint)
    return -38; /* -ENOSYS */
  if (!addr || pid <= 0)
    return -22; /* -EINVAL */
  if (!is_exec && rw != HW_BREAKPOINT_R && rw != HW_BREAKPOINT_W && rw != HW_BREAKPOINT_RW)
    return -22;
  if (tid <= 0)
    tid = pid;

  task = trace_find_task(tid);
  if (!task)
    return -3; /* -ESRCH */
  tgid = trace_task_tgid(task);
  if (tgid >= 0 && tgid != pid)
    return -22; /* tid 不属于这个进程 */

  limit = is_exec ? TRACE_MAX_BP : TRACE_MAX_WP;
  wp_lock();
  logical = logical_get_or_create_locked(is_exec, addr, pid, rw, &created);
  if (logical < 0) {
    wp_unlock();
    return -28; /* -ENOSPC：逻辑统计表满 */
  }
  if (reset) {
    /* 新一次 SET：把上一次会话（可能是 kill -9 留下的）的 cond/deferred/计数全部
     * 清零，否则旧条件会继续过滤新会话，或者旧 deferred 让新断点永不上报。 */
    g_bpl[logical].seq = 0;
    g_bpl[logical].hits = 0;
    g_bpl[logical].reported = 0;
    g_bpl[logical].suppressed = 0;
    g_bpl[logical].rearm_fail = 0;
    g_bpl[logical].filtered = 0;
    g_bpl[logical].has_cond = 0;
    memset(&g_bpl[logical].cond, 0, sizeof(g_bpl[logical].cond));
    g_bpl[logical].deferred = defer ? 1 : 0;
  } else if (created) {
    g_bpl[logical].deferred = defer ? 1 : 0;
  }
  for (i = 0; i < TRACE_HW_REGS_MAX; i++) {
    if (same_logical(&g_reg[i], is_exec, addr, pid, rw)) {
      exists_logical = 1;
      if (g_reg[i].tid == tid) {
        if (g_reg[i].task == task) {
          wp_unlock();
          return 0; /* 同一个 task，真的已经挂过，幂等 */
        }
        /* tid 被新线程复用了：旧 perf event 已随旧 task 退出而失效，不能把它当
         * "已挂过"，否则新线程永远收不到断点。复用这个槽，覆盖成新 task。 */
        stale_slot = i;
      }
    }
  }
  if (!exists_logical && count_logical_locked(is_exec, pid) >= limit) {
    logical_maybe_free_locked(logical);
    wp_unlock();
    return -28; /* -ENOSPC：逻辑断点数到上限 */
  }
  if (stale_slot >= 0) {
    slot = stale_slot;
    if (!g_reg[slot].armed)
      __atomic_sub_fetch(&g_disarmed, 1, __ATOMIC_ACQ_REL);
  } else {
    for (i = 0; i < TRACE_HW_REGS_MAX; i++) {
      if (!g_reg[i].used) {
        slot = i;
        break;
      }
    }
  }
  if (slot >= 0) {
    g_reg[slot].used = 1;
    g_reg[slot].is_exec = is_exec;
    g_reg[slot].addr = addr;
    g_reg[slot].pid = pid;
    g_reg[slot].tid = tid;
    g_reg[slot].len = bl;
    g_reg[slot].rw = rw;
    g_reg[slot].task = task;
    g_reg[slot].bp = NULL; /* 旧 bp 即使还在也属于已退出的 task，不 unregister，按项目一贯的 leak-tolerant 处理 */
    g_reg[slot].logical = logical;
    g_reg[slot].armed = 0;
  }
  wp_unlock();
  if (slot < 0) {
    wp_lock();
    logical_maybe_free_locked(logical);
    wp_unlock();
    return -28; /* -ENOSPC：按线程注册表满 */
  }

  memset(&attr, 0, sizeof(attr));
  attr.type = PERF_TYPE_BREAKPOINT;
  attr.size = sizeof(attr);
  attr.pinned = 1;
  attr.sample_period = 1;
  attr.bp_type = is_exec ? HW_BREAKPOINT_X : rw;
  attr.bp_addr = addr;
  attr.bp_len = is_exec ? HW_BREAKPOINT_LEN_4 : bl; /* ARM64 指令定长 4 字节 */
  attr.exclude_kernel = 1;
  attr.disabled = 0;
  attr.inherit = 1; /* 这个线程之后创建的线程自动继承 */

  bp = p_register_user_hw_breakpoint(&attr, is_exec ? trace_bp_overflow : trace_wp_overflow, NULL, task);
  if (IS_ERR_OR_NULL(bp)) {
    long err = bp ? PTR_ERR(bp) : -14;
    wp_lock();
    g_reg[slot].used = 0;
    logical_maybe_free_locked(logical);
    wp_unlock();
    pr_err("trace_hwbp: register %s at 0x%lx pid=%d tid=%d failed: %ld\n", is_exec ? "bp" : "wp", addr, pid,
           tid, err);
    return err ? err : -14;
  }

  g_reg[slot].bp = bp;
  g_reg[slot].armed = 1;
  return 0;
}

long trace_hwbp_set_wp(unsigned long addr, int pid, int tid, int len, int rw, int defer, int reset) {
  long rc = do_hw_register(0, addr, pid, tid, len_to_bl(len), rw, defer, reset);
  if (rc == 0 && (tid <= 0 || tid == pid))
    pr_info("trace_hwbp: set wp at 0x%lx pid=%d len=%d rw=%d%s%s\n", addr, pid, len, rw,
            defer ? " (defer)" : "", reset ? " (reset)" : "");
  return rc;
}

long trace_hwbp_set_bp(unsigned long addr, int pid, int tid, int defer, int reset) {
  long rc = do_hw_register(1, addr, pid, tid, HW_BREAKPOINT_LEN_4, 0, defer, reset);
  if (rc == 0 && (tid <= 0 || tid == pid))
    pr_info("trace_hwbp: set bp(hw) at 0x%lx pid=%d%s%s\n", addr, pid, defer ? " (defer)" : "",
            reset ? " (reset)" : "");
  return rc;
}

/* 挂条件并解除 defer。必须在 SET 之后调用；条件只碰 pt_regs，命中路径里不会缺页。 */
long trace_hwbp_set_cond(const struct trace_bp_cond *c) {
  int i, found = -1;
  if (!c)
    return -22;
  wp_lock();
  for (i = 0; i < TRACE_MAX_LOGICAL; i++) {
    if (g_bpl[i].used && g_bpl[i].is_exec == (int)c->is_exec && g_bpl[i].addr == c->addr &&
        g_bpl[i].pid == c->pid && (c->is_exec || g_bpl[i].rw == (int)c->rw)) {
      found = i;
      break;
    }
  }
  if (found >= 0) {
    g_bpl[found].cond = *c;
    g_bpl[found].has_cond = 1;
    g_bpl[found].deferred = 0;
  }
  wp_unlock();
  return found >= 0 ? 0 : -2; /* -ENOENT */
}

/* 摘下一条注册：表项已经在锁内清掉（新命中不再匹配），这里锁外 drain + unregister。
 *
 * 线程已退出（或 tid 已被新线程复用）时不调 unregister，只丢掉指针——沿用 2026-09-03
 * 真机验证过的保守做法（当时按"perf 在 task 退出时会自动释放 per-task 事件，再
 * unregister 就是 UAF"处理）。注意：按上游 kernel/events/core.c 的
 * perf_event_exit_event()，没有 parent 的顶层事件在 task 退出时只是被摘下、状态置为
 * EXIT 并保留，要等持有者自己 release——如果这个读法对，跳过 unregister 实际是泄漏
 * 一个 perf_event，而不是避免 UAF。两种情况下"跳过"都不会崩，所以先保持保守，
 * 改成"总是 unregister"之前需要对照目标设备的内核源码确认。 */
static void release_reg(struct perf_event *bp, int tid, struct task_struct *task, unsigned long addr) {
  if (!wp_valid(bp))
    return;
  if (trace_find_task(tid) == task) {
    wp_drain(); /* 等在途 overflow handler/单步跨越排空 */
    if (p_unregister_hw_breakpoint)
      p_unregister_hw_breakpoint(bp); /* 锁外调用，可能睡眠 */
  } else {
    pr_info("trace_hwbp: 0x%lx tid=%d 线程已退出，跳过 unregister\n", addr, tid);
  }
}

/* 删除匹配条件的所有按线程注册，返回删掉的条数。一次只在锁内摘一条、锁外释放，
 * 避免在内核栈上开一个能装下全部表项的数组。match_pid<0 表示不限进程，
 * match_addr==0 表示不限地址。 */
static int remove_regs(int is_exec, unsigned long match_addr, int match_pid) {
  int removed = 0;
  for (;;) {
    struct perf_event *bp = NULL;
    struct task_struct *task = NULL;
    unsigned long addr = 0;
    int tid = 0, i, found = 0;

    wp_lock();
    for (i = 0; i < TRACE_HW_REGS_MAX; i++) {
      struct trace_hw_reg *r = &g_reg[i];
      if (!r->used || r->is_exec != is_exec)
        continue;
      if (match_addr && r->addr != match_addr)
        continue;
      if (match_pid >= 0 && r->pid != match_pid)
        continue;
      bp = r->bp;
      task = r->task;
      tid = r->tid;
      addr = r->addr;
      if (!r->armed)
        __atomic_sub_fetch(&g_disarmed, 1, __ATOMIC_ACQ_REL);
      r->used = 0;
      r->bp = NULL;
      r->task = NULL;
      logical_maybe_free_locked(r->logical);
      found = 1;
      break;
    }
    wp_unlock();
    if (!found)
      break;
    release_reg(bp, tid, task, addr);
    removed++;
  }
  return removed;
}

long trace_hwbp_del_wp(unsigned long addr, int pid) {
  int n;
  if (!addr)
    return -22;
  n = remove_regs(0, addr, pid);
  if (!n)
    return -2; /* -ENOENT */
  pr_info("trace_hwbp: del wp at 0x%lx pid=%d (%d thread regs)\n", addr, pid, n);
  return 0;
}

void trace_hwbp_clear(void) {
  int n = remove_regs(0, 0, -1);
  if (n)
    pr_info("trace_hwbp: clear wp (%d thread regs)\n", n);
}

long trace_hwbp_del_bp(unsigned long addr, int pid) {
  int n;
  if (!addr)
    return -22;
  n = remove_regs(1, addr, pid);
  if (!n)
    return -2; /* -ENOENT，交给 trace_session.c 去试软件断点表 */
  pr_info("trace_hwbp: del bp(hw) at 0x%lx pid=%d (%d thread regs)\n", addr, pid, n);
  return 0;
}

void trace_hwbp_clear_bp(void) {
  int n = remove_regs(1, 0, -1);
  if (n)
    pr_info("trace_hwbp: clear bp(hw) (%d thread regs)\n", n);
}

uint32_t trace_hwbp_count(void) {
  uint32_t n;
  wp_lock();
  n = (uint32_t)count_logical_locked(0, -1);
  wp_unlock();
  return n;
}

int trace_hwbp_stats(struct trace_bp_stat *out, int max) {
  int i, n = 0;
  if (!out || max <= 0)
    return -22;
  wp_lock();
  for (i = 0; i < TRACE_MAX_LOGICAL && n < max; i++) {
    if (!g_bpl[i].used)
      continue;
    memset(&out[n], 0, sizeof(out[n]));
    out[n].addr = g_bpl[i].addr;
    out[n].pid = g_bpl[i].pid;
    out[n].is_exec = (uint32_t)g_bpl[i].is_exec;
    out[n].rw = (uint32_t)(g_bpl[i].is_exec ? HW_BREAKPOINT_X : g_bpl[i].rw);
    out[n].seq = __atomic_load_n(&g_bpl[i].seq, __ATOMIC_RELAXED);
    out[n].hits = __atomic_load_n(&g_bpl[i].hits, __ATOMIC_RELAXED);
    out[n].reported = __atomic_load_n(&g_bpl[i].reported, __ATOMIC_RELAXED);
    out[n].suppressed = __atomic_load_n(&g_bpl[i].suppressed, __ATOMIC_RELAXED);
    out[n].rearm_fail = __atomic_load_n(&g_bpl[i].rearm_fail, __ATOMIC_RELAXED);
    out[n].filtered = __atomic_load_n(&g_bpl[i].filtered, __ATOMIC_RELAXED);
    n++;
  }
  wp_unlock();
  return n;
}

uint32_t trace_hwbp_bp_count(void) {
  uint32_t n;
  wp_lock();
  n = (uint32_t)count_logical_locked(1, -1);
  wp_unlock();
  return n;
}

/* 回收已退出/已被复用的 tid：只清表项和逻辑断点计数，不 unregister 旧 bp
 *（task 已经没了，per-task perf event 由内核处理；沿用 leak-tolerant）。
 * 探活在锁外做（find_get_task_by_vpid 会拿 task 引用，不适合放 spinlock 里）。 */
int trace_hwbp_reap_dead(void) {
  int i, n = 0;
  for (i = 0; i < TRACE_HW_REGS_MAX; i++) {
    struct task_struct *task;
    int tid, logical, armed;
    unsigned long addr;
    wp_lock();
    if (!g_reg[i].used) {
      wp_unlock();
      continue;
    }
    task = g_reg[i].task;
    tid = g_reg[i].tid;
    logical = g_reg[i].logical;
    armed = g_reg[i].armed;
    addr = g_reg[i].addr;
    wp_unlock();

    if (trace_task_alive(task, tid))
      continue;

    wp_lock();
    if (g_reg[i].used && g_reg[i].task == task && g_reg[i].tid == tid && g_reg[i].addr == addr &&
        g_reg[i].logical == logical) {
      if (!armed)
        __atomic_sub_fetch(&g_disarmed, 1, __ATOMIC_ACQ_REL);
      g_reg[i].used = 0;
      g_reg[i].bp = NULL;
      g_reg[i].task = NULL;
      logical_maybe_free_locked(logical);
      n++;
    }
    wp_unlock();
  }
  return n;
}

uint32_t trace_hwbp_task_regs(void) {
  int i;
  uint32_t n = 0;
  wp_lock();
  for (i = 0; i < TRACE_HW_REGS_MAX; i++)
    if (g_reg[i].used)
      n++;
  wp_unlock();
  return n;
}

/* ---- step_hook 无 sync 卸载（避免 synchronize_rcu 在 KPM 卸载的 rcu 上下文里
 * 死锁，手动摘链表节点代替调用可能内部 synchronize_rcu 的官方 unregister）---- */
static void step_hook_list_del(void) {
  struct trace_list_head *prev = g_step_hook.node.prev;
  struct trace_list_head *next = g_step_hook.node.next;
  if (!prev || !next || prev == &g_step_hook.node || next == &g_step_hook.node)
    return;
  next->prev = prev;
  prev->next = next;
  g_step_hook.node.next = &g_step_hook.node;
  g_step_hook.node.prev = &g_step_hook.node;
}
static void step_unregister_no_sync(void) {
  if (!g_step_registered)
    return;
  if (p_debug_hook_lock && p_raw_write_lock && p_raw_write_unlock) {
    p_raw_write_lock(p_debug_hook_lock);
    step_hook_list_del();
    p_raw_write_unlock(p_debug_hook_lock);
  } else {
    step_hook_list_del();
  }
  g_step_registered = 0;
}

void trace_hwbp_install(void) {
  memset(g_reg, 0, sizeof(g_reg));
  memset(g_bpl, 0, sizeof(g_bpl));
  memset(g_step, 0, sizeof(g_step));
  g_disarmed = 0;
  g_rearm_errs = 0;
  g_wp_lock = 0;
  g_wp_inflight = 0;
  g_step_registered = 0;

  p_register_user_hw_breakpoint =
      (typeof(p_register_user_hw_breakpoint))kallsyms_lookup_name("register_user_hw_breakpoint");
  p_unregister_hw_breakpoint =
      (typeof(p_unregister_hw_breakpoint))kallsyms_lookup_name("unregister_hw_breakpoint");
  if (!p_register_user_hw_breakpoint || !p_unregister_hw_breakpoint)
    pr_err("trace_hwbp: hw breakpoint symbols missing (reg=%px unreg=%px)\n",
           p_register_user_hw_breakpoint, p_unregister_hw_breakpoint);
  else
    pr_info("trace_hwbp: installed\n");

  /* 单步跨越所需符号，缺了就退化成"不跨越直接返回"（老的重触发风险），不影响事件
   * 上报本身。 */
  p_arch_install_hw_breakpoint = (typeof(p_arch_install_hw_breakpoint))
      kallsyms_lookup_name("arch_install_hw_breakpoint");
  p_arch_uninstall_hw_breakpoint = (typeof(p_arch_uninstall_hw_breakpoint))
      kallsyms_lookup_name("arch_uninstall_hw_breakpoint");
  p_register_step_hook =
      (typeof(p_register_step_hook))kallsyms_lookup_name("register_user_step_hook");
  if (!p_register_step_hook)
    p_register_step_hook =
        (typeof(p_register_step_hook))kallsyms_lookup_name("register_step_hook");
  p_debug_hook_lock = (void *)kallsyms_lookup_name("debug_hook_lock");
  p_raw_write_lock = (typeof(p_raw_write_lock))kallsyms_lookup_name("_raw_write_lock");
  p_raw_write_unlock = (typeof(p_raw_write_unlock))kallsyms_lookup_name("_raw_write_unlock");
  p_set_cpus_allowed_ptr =
      (typeof(p_set_cpus_allowed_ptr))kallsyms_lookup_name("set_cpus_allowed_ptr");
  p_cpu_number = (int *)kallsyms_lookup_name("cpu_number");
  p_cpu_online_mask = (void *)kallsyms_lookup_name("__cpu_online_mask");

  if (!p_arch_install_hw_breakpoint || !p_arch_uninstall_hw_breakpoint ||
      !p_register_step_hook) {
    pr_err("trace_hwbp: step-over symbols missing (install=%px uninstall=%px "
           "step_hook=%px), watchpoints will NOT step-over — retrigger storms "
           "possible on real hits\n",
           p_arch_install_hw_breakpoint, p_arch_uninstall_hw_breakpoint,
           p_register_step_hook);
    return;
  }

  g_step_hook.node.next = &g_step_hook.node;
  g_step_hook.node.prev = &g_step_hook.node;
  p_register_step_hook(&g_step_hook);
  g_step_registered = 1;
  pr_info("trace_hwbp: step-over installed (arch_ins=%px arch_uni=%px step_hook=%px)\n",
          p_arch_install_hw_breakpoint, p_arch_uninstall_hw_breakpoint, p_register_step_hook);
}

void trace_hwbp_uninstall(void) {
  trace_hwbp_clear();    /* del/clear 内部已 wp_drain，此时所有在途单步跨越都已经走完 */
  trace_hwbp_clear_bp(); /* 执行断点同理清空 */
  if (g_step_registered)
    step_unregister_no_sync();
  force_clear_mdscr_ss(); /* 清当前 CPU 残留单步位 */
  pr_info("trace_hwbp: uninstalled\n");
}
