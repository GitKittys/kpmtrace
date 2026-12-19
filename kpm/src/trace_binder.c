/*
 * trace_binder.c — ioctl(BINDER_WRITE_READ) 拦截：解析 + 分类 + 生成事件
 *
 * hook 点在 syscall 边界（__NR_ioctl），不进 binder 驱动内部函数——理由、真实
 * ioctl 及 BC_ / BR_ 常量、已验证的结构体见 binder_uapi.h。
 *
 * ⚠ 严格只读：只 __arch_copy_from_user 读，从不写用户内存/parcel 内容。直接改写
 * binder 缓冲区会破坏内核持有的指针/引用计数，导致 Oops/重启，这里不能碰。
 *
 * 过滤顺序（从便宜到贵）：cmd == BINDER_WRITE_READ → current_uid() 命中追踪表
 * → tgid 白名单（TRACE_CMD_PID_ADD，表空时不生效）→ 才做 copy_from_user。
 * 非目标 uid 的每次 ioctl 都在第二步之前返回。
 */

#include <asm/current.h>
#include <compiler.h>
#include <kallsyms.h>
#include <kputils.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <stddef.h>
#include <stdint.h>
#include <syscall.h>

#include "binder_uapi.h"
#include "trace.h"
#include "trace_task.h"

/* 写/读缓冲的扫描上限（已真机验证的预算）：栈缓冲，不 vmalloc。单条事务的 parcel
 * 直接拷进事件自己的 payload[TRACE_PAYLOAD_MAX]，不再另开一块栈缓冲。 */
#define TRACE_WB_STACK 2048u

static int (*p_arch_copy_from_user)(void *to, const void __user *from, unsigned long n) = NULL;
static uint64_t (*p_ktime_get_real_ns)(void) = NULL; /* 墙钟纳秒（自 Unix epoch），不是单调时钟 */

/* ---- 内部/外部过滤用的辅助状态：per-tid "上一次是谁调用了我"缓存 ----
 * 只为推导 REPLY_OUT 该算内部还是外部（binder 线程模型保证"处理一次被调用"和
 * "回复这次调用"是同一个线程/tid，读到 CALL_IN 时记一下发起方 sender_euid，
 * REPLY_OUT 时取出来判断），不是完整的请求/响应配对逻辑——配对本身仍然是 server
 * 端的职责（见 pairing.c），这里只是为了内外过滤这一个目的多存的一点点状态。
 * 本文件内所有函数都在普通进程上下文调用（ioctl hook 的 before/after），不是
 * 异常上下文，用会阻塞的自旋锁足够便宜，跟 trace_session.c 的 tbl_lock 同一套写法。 */
#define TRACE_LASTCALLER_MAX 32
struct trace_lastcaller_slot {
  int used;
  int32_t tid;
  uint32_t caller_uid;
};
static struct trace_lastcaller_slot g_lastcaller[TRACE_LASTCALLER_MAX];
static volatile int g_lastcaller_lock = 0;

static inline void lastcaller_lock(void) {
  int tmp;
  asm volatile("1: ldaxr %w0, [%1]\n"
               "   cbnz  %w0, 1b\n"
               "   stxr  %w0, %w2, [%1]\n"
               "   cbnz  %w0, 1b\n"
               : "=&r"(tmp)
               : "r"(&g_lastcaller_lock), "r"(1)
               : "memory");
}
static inline void lastcaller_unlock(void) {
  asm volatile("stlr wzr, [%0]\n" : : "r"(&g_lastcaller_lock) : "memory");
}

static void lastcaller_set(int32_t tid, uint32_t caller_uid) {
  int i, free_slot = -1;
  lastcaller_lock();
  for (i = 0; i < TRACE_LASTCALLER_MAX; i++) {
    if (g_lastcaller[i].used && g_lastcaller[i].tid == tid) {
      g_lastcaller[i].caller_uid = caller_uid;
      lastcaller_unlock();
      return;
    }
    if (!g_lastcaller[i].used && free_slot < 0)
      free_slot = i;
  }
  /* 表满：踢掉槽 0——这只是个过滤用的尽力而为缓存，不是关键路径的正确性保证，
   * 判断内外偶尔失手（本该过滤的没过滤掉）不会伤到任何东西，不值得为一个更聪明
   * 的淘汰策略加复杂度（现实中并发被调用的 binder 线程数远小于 32，几乎不会真的
   * 撞上表满）。 */
  if (free_slot < 0)
    free_slot = 0;
  g_lastcaller[free_slot].used = 1;
  g_lastcaller[free_slot].tid = tid;
  g_lastcaller[free_slot].caller_uid = caller_uid;
  lastcaller_unlock();
}

/* 取出并清空——一次 CALL_IN 只配一次 REPLY_OUT，取完这层关联就没意义了，清掉
 * 让槽位能被复用，避免陈旧值被下一次不相关的 REPLY_OUT 误用。 */
static int lastcaller_take(int32_t tid, uint32_t *out_uid) {
  int i;
  lastcaller_lock();
  for (i = 0; i < TRACE_LASTCALLER_MAX; i++) {
    if (g_lastcaller[i].used && g_lastcaller[i].tid == tid) {
      *out_uid = g_lastcaller[i].caller_uid;
      g_lastcaller[i].used = 0;
      lastcaller_unlock();
      return 1;
    }
  }
  lastcaller_unlock();
  return 0;
}

void trace_binder_install(void) {
  memset(g_lastcaller, 0, sizeof(g_lastcaller));
  g_lastcaller_lock = 0;

  p_arch_copy_from_user = (typeof(p_arch_copy_from_user))kallsyms_lookup_name("__arch_copy_from_user");
  p_ktime_get_real_ns = (typeof(p_ktime_get_real_ns))kallsyms_lookup_name("ktime_get_real_ns");

  if (!p_arch_copy_from_user)
    pr_err("trace_binder: __arch_copy_from_user not resolved, binder trace disabled\n");
  if (!p_ktime_get_real_ns)
    pr_warn("trace_binder: ktime_get_real_ns not resolved, ts_ns will read 0 (server 会退回用收包时间)\n");
}

static void emit_txn_event(uint32_t kind, uint32_t uid, int32_t pid, int32_t tid,
                           const struct binder_transaction_data_k *td) {
  struct trace_event ev;

  /* 内部/外部过滤：判断放在最前面，命中就在做任何 copy_from_user/parcel 解析之前
   * 直接返回——过滤顺序"从便宜到贵"，见文件头注释。CALL_IN 直接读内核验证过的
   * sender_euid；REPLY_OUT 借用同一线程上一次 CALL_IN 记录的发起方 uid
   * （lastcaller_take）；CALL_OUT/REPLY_IN 交给 server 配对后判断，见
   * trace.h::TRACE_CMD_FILTER_EXTERNAL_ONLY 的注释。
   * lastcaller_set 是无条件记的（不看过滤开关是否开着），避免"过滤中途才打开"
   * 时因为没记录到而漏判。 */
  if (kind == TRACE_EV_CALL_IN) {
    lastcaller_set(tid, td->sender_euid);
    if (trace_filter_external_only() && td->sender_euid == uid)
      return;
  } else if (kind == TRACE_EV_REPLY_OUT) {
    if (trace_filter_external_only()) {
      uint32_t caller_uid;
      if (lastcaller_take(tid, &caller_uid) && caller_uid == uid)
        return;
    }
  }
  /* REPLY_IN 不在内核里丢：server 要靠它带回的 sender_euid 决定配对的 CALL_OUT
   * 是内部还是外部，见 trace.h::TRACE_CMD_FILTER_EXTERNAL_ONLY 的分工说明。 */

  memset(&ev, 0, sizeof(ev));
  ev.kind = kind;
  ev.uid = uid;
  ev.pid = pid;
  ev.tid = tid;
  ev.ts_ns = p_ktime_get_real_ns ? p_ktime_get_real_ns() : 0;
  /* CALL_OUT 是我们自己发起的 BC_TRANSACTION，union 里有效的是 handle（远端对象句柄）；
   * CALL_IN 是 driver 派发的 BR_TRANSACTION，union 里 driver 填的是 ptr（本地对象指针/
   * cookie），不是 handle——两个字段语义不同，不能都读 target.handle。 */
  if (kind == TRACE_EV_CALL_OUT)
    ev.handle = (uint64_t)td->target.handle;
  else if (kind == TRACE_EV_CALL_IN)
    ev.handle = (uint64_t)td->target.ptr;
  else
    ev.handle = 0;
  ev.code = td->code;
  ev.flags = td->flags;
  ev.data_size = (uint32_t)td->data_size;
  if (kind == TRACE_EV_CALL_IN || kind == TRACE_EV_REPLY_IN) {
    ev.sender_pid = td->sender_pid;
    ev.sender_euid = td->sender_euid;
  }

  if (td->data.buffer && td->data_size > 0 && p_arch_copy_from_user) {
    uint32_t plen = (uint32_t)td->data_size;
    if (plen > TRACE_PAYLOAD_MAX)
      plen = TRACE_PAYLOAD_MAX;
    if (!p_arch_copy_from_user(ev.payload, (void __user *)(uintptr_t)td->data.buffer, plen)) {
      /* interface token 只存在于请求里（writeInterfaceToken）。回复不提取：回复开头也
       * 可能有字符串（INTERFACE 事务的回复就是接口描述符本身，普通 AIDL 回复的字符串
       * 返回值也可能落在前 64 字节），提取出来会被关键词过滤当成 token 误筛掉——真机
       * 上表现为 -o/-f 开着时某些请求有、回复没了（2026-11-15 发现）。 */
      if (kind == TRACE_EV_CALL_OUT || kind == TRACE_EV_CALL_IN)
        trace_extract_interface_token(ev.payload, plen, ev.token, sizeof(ev.token));
      ev.payload_len = plen;
      ev.truncated = (plen < (uint32_t)td->data_size) ? 1 : 0;
    }
  }

  /* 关键词过滤放在源头：不匹配就不占环形队列带宽，用户态 server 根本看不到这条。
   * 对没解出 token 的事件（比如回复包一般没有 token），永远放行——过滤只筛
   * "认识名字的" 事件，不该误伤配对用的回复事件。ev.code 对 CALL_OUT/CALL_IN
   * 是真实方法号，REPLY_* 传自己的 ev.code 意义不大（回复不重复方法号）但反正
   * 那两种方向的 token 通常也是空的，走不到这条判断，不影响。 */
  if (ev.token[0] != '\0' && !trace_filter_match(ev.token, ev.code))
    return;

  trace_event_push(&ev);
}

/* 同步调用以失败告终（对端死亡/事务失败/对端冻结）：没有 parcel，只报是哪个 BR_*，
 * server 拿它弹出挂起的 CALL_OUT 并显示失败原因。不受关键词过滤影响（跟普通回复一样
 * 没有 token），也不受 -x 影响（driver 没给发送方信息）。 */
static void emit_reply_err(uint32_t uid, int32_t pid, int32_t tid, uint32_t br_cmd) {
  struct trace_event ev;

  memset(&ev, 0, sizeof(ev));
  ev.kind = TRACE_EV_REPLY_ERR;
  ev.uid = uid;
  ev.pid = pid;
  ev.tid = tid;
  ev.ts_ns = p_ktime_get_real_ns ? p_ktime_get_real_ns() : 0;
  ev.code = br_cmd;
  trace_event_push(&ev);
}

static void scan_write_buffer(uint32_t uid, int32_t pid, int32_t tid, buptr_t wb, bsize_t wsz) {
  uint8_t kw[TRACE_WB_STACK];
  uint32_t total, off;

  if (!wb || wsz == 0 || !p_arch_copy_from_user)
    return;
  total = (uint32_t)wsz;
  if (total > TRACE_WB_STACK)
    total = TRACE_WB_STACK;
  if (p_arch_copy_from_user(kw, (void __user *)(uintptr_t)wb, total))
    return;

  off = 0;
  while (off + 4 <= total) {
    uint32_t cmd = *(uint32_t *)(kw + off);
    int dsz = bc_cmd_data_size(cmd);
    if (dsz < 0)
      break; /* 遇到不认识的 BC_*，不猜，直接停止这次扫描 */
    if (off + 4 + (uint32_t)dsz > total)
      break;

    if (cmd == BC_TRANSACTION || cmd == BC_TRANSACTION_SG) {
      emit_txn_event(TRACE_EV_CALL_OUT, uid, pid, tid,
                     (const struct binder_transaction_data_k *)(kw + off + 4));
    } else if (cmd == BC_REPLY || cmd == BC_REPLY_SG) {
      emit_txn_event(TRACE_EV_REPLY_OUT, uid, pid, tid,
                     (const struct binder_transaction_data_k *)(kw + off + 4));
    }
    off += 4 + (uint32_t)dsz;
  }
}

static void scan_read_buffer(uint32_t uid, int32_t pid, int32_t tid, buptr_t rb, bsize_t rsz) {
  uint8_t kr[TRACE_WB_STACK];
  uint32_t total, off;

  if (!rb || rsz == 0 || !p_arch_copy_from_user)
    return;
  total = (uint32_t)rsz;
  if (total > TRACE_WB_STACK)
    total = TRACE_WB_STACK;
  if (p_arch_copy_from_user(kr, (void __user *)(uintptr_t)rb, total))
    return;

  off = 0;
  while (off + 4 <= total) {
    uint32_t cmd = *(uint32_t *)(kr + off);
    int dsz = br_cmd_data_size(cmd);
    if (dsz < 0)
      break; /* 遇到不认识的 BR_*，同样不猜，直接停止 */
    if (off + 4 + (uint32_t)dsz > total)
      break;

    if (cmd == BR_TRANSACTION || cmd == BR_TRANSACTION_SEC_CTX) {
      /* SEC_CTX 变体前 64 字节跟普通 binder_transaction_data 布局一致，只是尾巴多
       * 一个 secctx 指针（本版本不解码它），按同一个结构体读前 64 字节即可。 */
      emit_txn_event(TRACE_EV_CALL_IN, uid, pid, tid,
                     (const struct binder_transaction_data_k *)(kr + off + 4));
    } else if (cmd == BR_REPLY) {
      emit_txn_event(TRACE_EV_REPLY_IN, uid, pid, tid,
                     (const struct binder_transaction_data_k *)(kr + off + 4));
    } else if (cmd == BR_DEAD_REPLY || cmd == BR_FAILED_REPLY || cmd == BR_FROZEN_REPLY) {
      emit_reply_err(uid, pid, tid, cmd);
    }
    off += 4 + (uint32_t)dsz;
  }
}

/* before：应用正在提交 write_buffer（BC_TRANSACTION/BC_REPLY 等），这是出站方向。 */
void trace_binder_before(void *hook_fargs, void *udata) {
  hook_fargs3_t *args = (hook_fargs3_t *)hook_fargs;
  uint32_t cmd;
  void __user *uarg;
  uint32_t uid;
  int32_t pid, tid;
  struct binder_write_read_k bwr;

  (void)udata;
  cmd = (uint32_t)syscall_argn(args, 1);
  if (cmd != BINDER_WRITE_READ)
    return;
  uarg = (void __user *)syscall_argn(args, 2);
  if (!uarg || !p_arch_copy_from_user)
    return;

  uid = (uint32_t)current_uid();
  if (!trace_target_is_traced(uid))
    return;

  trace_current_pid_tid(&pid, &tid);
  if (!trace_pid_filter_ok(uid, pid))
    return;

  if (p_arch_copy_from_user(&bwr, uarg, sizeof(bwr)))
    return;

  scan_write_buffer(uid, pid, tid, bwr.write_buffer, bwr.write_size);
}

/* after：真实 ioctl 已经跑完，内核把 BR_TRANSACTION/BR_REPLY 等写进了 read_buffer，
 * 这是入站方向。重新从 uarg 读一遍 struct，拿更新后的 read_consumed。 */
void trace_binder_after(void *hook_fargs, void *udata) {
  hook_fargs3_t *args = (hook_fargs3_t *)hook_fargs;
  uint32_t cmd;
  void __user *uarg;
  uint32_t uid;
  int32_t pid, tid;
  struct binder_write_read_k bwr;

  (void)udata;
  cmd = (uint32_t)syscall_argn(args, 1);
  if (cmd != BINDER_WRITE_READ)
    return;
  uarg = (void __user *)syscall_argn(args, 2);
  if (!uarg || !p_arch_copy_from_user)
    return;

  uid = (uint32_t)current_uid();
  if (!trace_target_is_traced(uid))
    return;

  trace_current_pid_tid(&pid, &tid);
  if (!trace_pid_filter_ok(uid, pid))
    return;

  if (p_arch_copy_from_user(&bwr, uarg, sizeof(bwr)))
    return;
  if (bwr.read_consumed == 0)
    return;

  scan_read_buffer(uid, pid, tid, bwr.read_buffer, bwr.read_consumed);
}
