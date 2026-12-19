/*
 * trace_ptrace.c — ptrace 硬件调试寄存器虚拟化（★ KPM hook 耦合）
 *
 * 目标判定按本项目的"uid 表"（trace_target_is_traced），跟整体追踪模型一致。
 *
 * 【为什么】检测程序常用 ptrace 读/写硬件调试寄存器来检查是否已设置硬件断点：
 *   ① GETREGSET 读当前断点看有没有；② SETREGSET 占满 4 个槽位看能不能；③ 写一批再读回
 *   比对；④ 故意设超上限看是否回 -ENOSPC。我们用 register_user_hw_breakpoint 下的
 *   观察点**不进 ptrace 的软件数组**，① 天然看不到；但 ②③④ 是"占用/计数"——占了
 *   真实物理槽会导致 app 占不满、计数对不上，从而暴露"有人在用硬件调试资源"。
 *
 * 【怎么做】before-hook 拦 ptrace，只处理「对已追踪 uid 的目标线程」的 HWBP
 * GETREGSET/SETREGSET：SET 存进 per-tid 虚拟寄存器表、绝不碰真 CPU；GET 把虚拟表内容填回去。
 * 其它一切 ptrace 请求/非目标线程一律放行（不设 skip_origin）。
 */

#include <asm/current.h>
#include <compiler.h>
#include <hook.h>
#include <kallsyms.h>
#include <kpmodule.h>
#include <kputils.h>
#include <linux/printk.h>
#include <stddef.h>
#include <stdint.h>
#include <syscall.h>
#include <uapi/asm-generic/unistd.h>

#include "trace.h"
#include "trace_task.h"

#define TRACE_PTRACE_GETREGSET 0x4204
#define TRACE_PTRACE_SETREGSET 0x4205
#define TRACE_NT_ARM_HW_BREAK 0x402
#define TRACE_NT_ARM_HW_WATCH 0x403
#define TRACE_ENOSPC 28

/* ARM64 硬件调试寄存器物理上限 */
#define TRACE_PT_BRPS 6
#define TRACE_PT_WRPS 4
#define TRACE_PT_NREG 16 /* regset 最多容纳 16 组 */
/* GETREGSET 回的 dbg_info：高位=调试架构版本，低字节=寄存器个数。
 * 真机实测值 HW_BREAK=0x906(6个)/HW_WATCH=0x904(4个)，换设备核对版本位。 */
#define TRACE_PT_BRK_INFO 0x906
#define TRACE_PT_WP_INFO 0x904

static int (*p_arch_copy_from_user)(void *to, const void __user *from, unsigned long n) = NULL;

struct trace_pt_iovec {
  uint64_t base; /* void __user * */
  uint64_t len;
};
/* struct user_hwdebug_state（arm64）：8 头 + 16 组 {u64 addr; u32 ctrl; u32 pad} = 264B */
struct trace_pt_hwdebug {
  uint32_t dbg_info;
  uint32_t pad;
  struct {
    uint64_t addr;
    uint32_t ctrl;
    uint32_t pad2;
  } regs[TRACE_PT_NREG];
};

struct trace_pt_hwreg {
  uint64_t addr;
  uint32_t ctrl;
};
struct trace_pt_ledger {
  volatile int used;
  int tid;
  int brk_count;
  int wp_count;
  struct trace_pt_hwreg brk[TRACE_PT_NREG];
  struct trace_pt_hwreg wp[TRACE_PT_NREG];
};
#define TRACE_PT_NLEDGER 64
static struct trace_pt_ledger g_ledger[TRACE_PT_NLEDGER];

static volatile int g_pt_lock = 0;
static inline void pt_lock(void) {
  int tmp;
  asm volatile("1: ldaxr %w0, [%1]\n"
               "   cbnz  %w0, 1b\n"
               "   stxr  %w0, %w2, [%1]\n"
               "   cbnz  %w0, 1b\n"
               : "=&r"(tmp)
               : "r"(&g_pt_lock), "r"(1)
               : "memory");
}
static inline void pt_unlock(void) {
  asm volatile("stlr wzr, [%0]\n" : : "r"(&g_pt_lock) : "memory");
}

static struct trace_pt_ledger *ledger_find_or_create(int tid) {
  int i;
  struct trace_pt_ledger *slot = NULL;
  for (i = 0; i < TRACE_PT_NLEDGER; i++)
    if (g_ledger[i].used && g_ledger[i].tid == tid)
      return &g_ledger[i];
  for (i = 0; i < TRACE_PT_NLEDGER; i++) {
    if (!g_ledger[i].used) {
      int j;
      slot = &g_ledger[i];
      slot->used = 1;
      slot->tid = tid;
      slot->brk_count = 0;
      slot->wp_count = 0;
      for (j = 0; j < TRACE_PT_NREG; j++) {
        slot->brk[j].addr = 0;
        slot->brk[j].ctrl = 0;
        slot->wp[j].addr = 0;
        slot->wp[j].ctrl = 0;
      }
      return slot;
    }
  }
  return NULL; /* 账本满：放行(不虚拟化) */
}

/* 被 ptrace 的 tid 是不是我们已追踪 uid 的线程。 */
static int tid_is_target(int tid) {
  struct task_struct *task;
  int32_t uid;
  if (tid <= 0)
    return 0;
  task = trace_find_task(tid); /* leak-tolerant，路径极冷 */
  if (!task)
    return 0;
  uid = trace_task_uid(task);
  if (uid < 0)
    return 0;
  return trace_target_is_traced((uint32_t)uid);
}

static void trace_ptrace_before(hook_fargs4_t *args, void *udata) {
  long request, note;
  int tid, is_break, max;
  struct trace_pt_iovec iov;
  struct trace_pt_ledger *L;
  struct trace_pt_hwreg *regs;
  int *count;

  (void)udata;
  request = (long)syscall_argn(args, 0);
  if (request != TRACE_PTRACE_GETREGSET && request != TRACE_PTRACE_SETREGSET)
    return;
  note = (long)syscall_argn(args, 2); /* regset 请求里 addr 参数当 note 类型用 */
  if (note != TRACE_NT_ARM_HW_BREAK && note != TRACE_NT_ARM_HW_WATCH)
    return;
  tid = (int)syscall_argn(args, 1);
  if (!tid_is_target(tid))
    return;
  if (!p_arch_copy_from_user)
    return;

  if (p_arch_copy_from_user(&iov, (const void __user *)(uintptr_t)syscall_argn(args, 3), sizeof(iov)) != 0)
    return;
  if (!iov.base)
    return;

  is_break = (note == TRACE_NT_ARM_HW_BREAK);
  max = is_break ? TRACE_PT_BRPS : TRACE_PT_WRPS;

  pt_lock();
  L = ledger_find_or_create(tid);
  if (!L) {
    pt_unlock();
    return;
  }
  regs = is_break ? L->brk : L->wp;
  count = is_break ? &L->brk_count : &L->wp_count;

  if (request == TRACE_PTRACE_SETREGSET) {
    struct trace_pt_hwdebug hd;
    uint64_t clen = iov.len < sizeof(hd) ? iov.len : sizeof(hd);
    int nreg, i, cnt;
    if (p_arch_copy_from_user(&hd, (const void __user *)(uintptr_t)iov.base, clen) != 0) {
      pt_unlock();
      return;
    }
    nreg = (clen >= 8) ? (int)((clen - 8) / 16) : 0;
    if (nreg > TRACE_PT_NREG)
      nreg = TRACE_PT_NREG;
    cnt = 0;
    for (i = 0; i < nreg; i++) {
      regs[i].addr = hd.regs[i].addr;
      regs[i].ctrl = hd.regs[i].ctrl;
      if (hd.regs[i].addr != 0)
        cnt++;
    }
    *count = cnt;
    pt_unlock();
    args->ret = (cnt > max) ? (uint64_t)(-TRACE_ENOSPC) : 0;
    args->skip_origin = 1;
  } else {
    struct trace_pt_hwdebug hd;
    uint64_t wlen;
    int i;
    for (i = 0; i < TRACE_PT_NREG; i++) {
      hd.regs[i].addr = (i < *count) ? regs[i].addr : 0;
      hd.regs[i].ctrl = (i < *count) ? regs[i].ctrl : 0;
      hd.regs[i].pad2 = 0;
    }
    pt_unlock();
    hd.dbg_info = is_break ? TRACE_PT_BRK_INFO : TRACE_PT_WP_INFO;
    hd.pad = 0;
    wlen = 8 + (uint64_t)max * 16;
    if (wlen > iov.len)
      wlen = iov.len;
    if (compat_copy_to_user((void __user *)(uintptr_t)iov.base, &hd, (int)wlen) == (int)wlen) {
      iov.len = wlen;
      compat_copy_to_user((void __user *)(uintptr_t)(syscall_argn(args, 3)), &iov, sizeof(iov));
      args->ret = 0;
    } else {
      args->ret = (uint64_t)(-14); /* -EFAULT */
    }
    args->skip_origin = 1;
  }
}

static int g_ptrace_hooked = 0;

void trace_ptrace_install(void) {
  int i;
  hook_err_t err;
  for (i = 0; i < TRACE_PT_NLEDGER; i++)
    g_ledger[i].used = 0;
  g_pt_lock = 0;
  p_arch_copy_from_user = (typeof(p_arch_copy_from_user))kallsyms_lookup_name("__arch_copy_from_user");
  err = hook_syscalln(__NR_ptrace, 4, trace_ptrace_before, NULL, NULL);
  if (!err) {
    g_ptrace_hooked = 1;
    pr_info("trace_ptrace: virtual-ledger hook installed\n");
  } else {
    pr_err("trace_ptrace: hook install failed %d\n", err);
  }
}

void trace_ptrace_uninstall(void) {
  if (g_ptrace_hooked) {
    unhook_syscalln(__NR_ptrace, trace_ptrace_before, NULL);
    g_ptrace_hooked = 0;
  }
}
