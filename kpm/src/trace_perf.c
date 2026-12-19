/*
 * trace_perf.c — 硬件断点检测适配：perf_event_open 虚拟化（★ KPM hook 耦合）
 *
 * 目标判定按本项目的"uid 表"（trace_target_is_traced），跟整体追踪模型一致。
 *
 * 【为什么】ARM64 上用户态申请硬件断点槽只有两条路：① ptrace SETREGSET（已由
 * trace_ptrace.c 虚拟化）；② perf_event_open(PERF_TYPE_BREAKPOINT)（本文件）。
 * 检测程序常用②占满全部硬件调试寄存器来限制调试器，只处理①不够，必须两条都处理，
 * 才是不依赖时序的通用处理。
 *
 * 【怎么做】before-hook 拦 perf_event_open，只处理「已追踪 uid 的进程」发起的
 * HWBP 类事件：把用户 attr 的 type 从 BREAKPOINT(5) 替换成 SOFTWARE(1)/
 * config=SW_DUMMY(9) 再放行——内核创建一个无害的 dummy 软件事件（不占硬件断点槽），
 * 调用方拿到有效 fd 并收到成功返回，物理断点槽位仍可供追踪器使用。非 BREAKPOINT 类型/非目标进程
 * 一律放行，不改 attr、不 skip_origin。
 *
 * 【已知边界】若目标真的用这个断点（设在自己代码上等它触发），改成 dummy 会让它
 * 不触发，可能被"主动触发"检测发现——占满全部槽位型（只占不用）被无害化即可，跟
 * trace_ptrace.c 是同一类边界。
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

/* perf_event_attr 关键字段偏移（arm64/通用，稳定 ABI）：
 *   type   @0  (u32) —— PERF_TYPE_*
 *   config @8  (u64) —— 软件事件时 = PERF_COUNT_SW_* */
#define TRACE_PERF_OFF_TYPE 0
#define TRACE_PERF_OFF_CONFIG 8

#define TRACE_PERF_TYPE_BREAKPOINT 5
#define TRACE_PERF_TYPE_SOFTWARE 1
#define TRACE_PERF_COUNT_SW_DUMMY 9

static int (*p_arch_copy_from_user)(void *to, const void __user *from, unsigned long n) = NULL;
static volatile int g_perf_virtualized = 0;

/* 虚拟化要把用户 attr 的 type/config 改掉再放行；syscall 返回后必须恢复，否则目标
 * 程序读回自己的 attr 会看到 SOFTWARE 而不是 BREAKPOINT——一个很简单的自检就能
 * 发现"attr 被改过"。before 里按 current+attr 指针存原始值，after 里写回。
 * before/after 都在进程上下文；这张表的锁只在查/存时短暂持有。 */
#define TRACE_PERF_SAVED_MAX 64
struct trace_perf_saved {
  volatile int used;
  struct task_struct *task;
  const void __user *attr;
  uint32_t type;
  uint64_t config;
};
static struct trace_perf_saved g_perf_saved[TRACE_PERF_SAVED_MAX];
static volatile int g_perf_saved_lock;

static inline unsigned long ps_lock(void) {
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
               : "r"(&g_perf_saved_lock), "r"(1)
               : "memory");
  return flags;
}
static inline void ps_unlock(unsigned long flags) {
  asm volatile("stlr wzr, [%0]\n" : : "r"(&g_perf_saved_lock) : "memory");
  asm volatile("msr daif, %0\n" : : "r"(flags) : "memory");
}

static struct trace_perf_saved *saved_claim(struct task_struct *task, const void __user *attr,
                                            uint32_t type, uint64_t config) {
  int i;
  struct trace_perf_saved *s = NULL;
  unsigned long flags = ps_lock();
  for (i = 0; i < TRACE_PERF_SAVED_MAX; i++)
    if (!g_perf_saved[i].used) {
      s = &g_perf_saved[i];
      break;
    }
  if (s) {
    s->task = task;
    s->attr = attr;
    s->type = type;
    s->config = config;
    s->used = 1;
  }
  ps_unlock(flags);
  return s;
}

static void saved_drop(struct task_struct *task, const void __user *attr) {
  int i;
  unsigned long flags = ps_lock();
  for (i = 0; i < TRACE_PERF_SAVED_MAX; i++)
    if (g_perf_saved[i].used && g_perf_saved[i].task == task && g_perf_saved[i].attr == attr) {
      g_perf_saved[i].used = 0;
      break;
    }
  ps_unlock(flags);
}

/* syscall 返回后把 attr 恢复原样；非我们改过的调用在表里查不到，直接跳过。 */
static void trace_perf_after(hook_fargs5_t *args, void *udata) {
  const void __user *attr;
  uint32_t otype = 0;
  uint64_t ocfg = 0;
  int found = 0, i;
  unsigned long flags;

  (void)udata;
  attr = (const void __user *)(uintptr_t)syscall_argn(args, 0);
  if (!attr)
    return;
  flags = ps_lock();
  for (i = 0; i < TRACE_PERF_SAVED_MAX; i++)
    if (g_perf_saved[i].used && g_perf_saved[i].task == current && g_perf_saved[i].attr == attr) {
      otype = g_perf_saved[i].type;
      ocfg = g_perf_saved[i].config;
      g_perf_saved[i].used = 0;
      found = 1;
      break;
    }
  ps_unlock(flags);
  if (!found)
    return;
  compat_copy_to_user((void __user *)((char *)(uintptr_t)attr + TRACE_PERF_OFF_TYPE), &otype,
                      sizeof(otype));
  compat_copy_to_user((void __user *)((char *)(uintptr_t)attr + TRACE_PERF_OFF_CONFIG), &ocfg,
                      sizeof(ocfg));
}

/* perf_event_open(struct perf_event_attr *attr, pid_t pid, int cpu, int group_fd,
 * unsigned long flags) —— 5 参。 */
static void trace_perf_before(hook_fargs5_t *args, void *udata) {
  const void __user *attr;
  uint32_t type;
  uint64_t orig_cfg = 0;
  uint32_t sw_type = TRACE_PERF_TYPE_SOFTWARE;
  uint64_t sw_cfg = TRACE_PERF_COUNT_SW_DUMMY;
  int off;

  (void)udata;
  attr = (const void __user *)(uintptr_t)syscall_argn(args, 0);
  if (!attr || !p_arch_copy_from_user)
    return;

  if (p_arch_copy_from_user(&type, (const char __user *)attr + TRACE_PERF_OFF_TYPE, sizeof(type)) != 0)
    return;
  if (type != TRACE_PERF_TYPE_BREAKPOINT)
    return;

  if (!trace_target_is_traced((uint32_t)current_uid()))
    return;

  if (p_arch_copy_from_user(&orig_cfg, (const char __user *)attr + TRACE_PERF_OFF_CONFIG,
                            sizeof(orig_cfg)) != 0)
    return;
  /* 先登记原始值；表满就不虚拟化（不改 attr，保证不会留下改过的副本）。 */
  if (!saved_claim(current, attr, type, orig_cfg))
    return;

  off = TRACE_PERF_OFF_TYPE;
  if (compat_copy_to_user((void __user *)((char *)(uintptr_t)attr + off), &sw_type,
                          sizeof(sw_type)) != (int)sizeof(sw_type)) {
    saved_drop(current, attr);
    return; /* 写不动：放行，宁可不虚拟化也不破坏调用 */
  }
  off = TRACE_PERF_OFF_CONFIG;
  if (compat_copy_to_user((void __user *)((char *)(uintptr_t)attr + off), &sw_cfg,
                          sizeof(sw_cfg)) != (int)sizeof(sw_cfg)) {
    /* type 已经改了一半：恢复后放行。 */
    off = TRACE_PERF_OFF_TYPE;
    compat_copy_to_user((void __user *)((char *)(uintptr_t)attr + off), &type, sizeof(type));
    saved_drop(current, attr);
    return;
  }
  /* 不 skip_origin：让真 perf_event_open 带改后的 attr 跑，返回真实有效 fd。
   * after 里恢复用户 attr（否则目标读回 attr 能看出被改过）。 */
  g_perf_virtualized++;
  pr_info("trace_perf: virtualized HWBP perf_event_open -> SW_DUMMY (uid=%u, total=%d)\n", current_uid(),
          g_perf_virtualized);
}

static int g_perf_hooked = 0;

void trace_perf_install(void) {
  hook_err_t err;
  p_arch_copy_from_user = (typeof(p_arch_copy_from_user))kallsyms_lookup_name("__arch_copy_from_user");
  err = hook_syscalln(__NR_perf_event_open, 5, trace_perf_before, trace_perf_after, NULL);
  if (!err) {
    g_perf_hooked = 1;
    pr_info("trace_perf: HWBP virtual-ledger hook installed\n");
  } else {
    pr_err("trace_perf: hook install failed %d\n", err);
  }
}

void trace_perf_uninstall(void) {
  if (g_perf_hooked) {
    unhook_syscalln(__NR_perf_event_open, trace_perf_before, trace_perf_after);
    g_perf_hooked = 0;
  }
}
