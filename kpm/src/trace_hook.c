/*
 * trace_hook.c — 唯一碰 KPM hook API 的文件（"命令/数据怎么进来"）
 *
 * 两个 hook，共用这一个文件安装/卸载：
 *   1. __NR_prctl + TRACE_PRCTL_MAGIC：控制通道（server -> trace_dispatch）
 *   2. __NR_ioctl：binder 数据面（trace_binder_before/after）
 *
 * 本文件只做"取参数 -> 调纯逻辑层"，不含任何追踪语义；trace_dispatch/trace_binder_*
 * 都是不依赖 KPM hook 类型的纯内核 C 代码。
 */

#include <compiler.h>
#include <hook.h>
#include <kpmodule.h>
#include <kputils.h>
#include <linux/printk.h>
#include <syscall.h>
#include <uapi/asm-generic/unistd.h>

#include "trace.h"

static int g_prctl_hooked = 0;
static int g_ioctl_hooked = 0;

/* prctl 的 before 回调：暗号不符一律不设 skip_origin、原样放行，跟其它已加载 KPM
 * 的 prctl hook 共存不冲突。 */
static void trace_prctl_before(hook_fargs5_t *args, void *udata) {
  int option;
  unsigned long cmd, p1, p2, p3;

  (void)udata;
  option = (int)syscall_argn(args, 0);
  if (option != TRACE_PRCTL_MAGIC)
    return;

  cmd = (unsigned long)syscall_argn(args, 1);
  p1 = (unsigned long)syscall_argn(args, 2);
  p2 = (unsigned long)syscall_argn(args, 3);
  p3 = (unsigned long)syscall_argn(args, 4);

  args->ret = trace_dispatch(cmd, p1, p2, p3);
  args->skip_origin = 1;
}

void trace_hook_install(void) {
  hook_err_t err;

  err = hook_syscalln(__NR_prctl, 5, trace_prctl_before, NULL, NULL);
  if (!err) {
    g_prctl_hooked = 1;
    pr_info("kpm-trace: prctl channel installed (magic=%x)\n", TRACE_PRCTL_MAGIC);
  } else {
    pr_err("kpm-trace: prctl hook install failed %d\n", err);
  }

  err = hook_syscalln(__NR_ioctl, 3, trace_binder_before, trace_binder_after, NULL);
  if (!err) {
    g_ioctl_hooked = 1;
    pr_info("kpm-trace: ioctl(binder) hook installed\n");
  } else {
    pr_err("kpm-trace: ioctl hook install failed %d\n", err);
  }
}

void trace_hook_uninstall(void) {
  if (g_ioctl_hooked) {
    unhook_syscalln(__NR_ioctl, trace_binder_before, trace_binder_after);
    g_ioctl_hooked = 0;
  }
  if (g_prctl_hooked) {
    unhook_syscalln(__NR_prctl, trace_prctl_before, NULL);
    g_prctl_hooked = 0;
  }
}
