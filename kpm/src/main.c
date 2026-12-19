/*
 * main.c — kpm-trace 模块生命周期入口
 *
 * 装载顺序：
 *   0. trace_event_install   —— 事件环形队列（vmalloc 大队列，失败退回静态小队列）
 *   1. trace_task_install    —— 共享符号解析(pid/tid/task 查找)，其它模块都要用
 *   2. trace_binder_install  —— binder 数据面用到的符号
 *   3. trace_hwbp_install    —— 硬件观察点/执行断点 API 符号
 *   4. trace_hook_install    —— prctl 控制通道 + ioctl(binder) 数据面 hook
 *   5. trace_ptrace_install/trace_perf_install —— 反反硬件断点检测 hook
 *   6. trace_syscall_install —— 通用 syscall 追踪（Phase 3），config 表登记的全部
 *      syscall 无条件 hook 好，默认全部 disabled，运行时靠 prctl 命令开关
 *   7. trace_swbp_install    —— 软件（BRK patch）执行断点，跟硬件执行断点是
 *      TRACE_CMD_BP_* 同一命令族的另一种 mode，见 trace_swbp.c
 * 卸载顺序相反：先摘所有 hook（不再有新事件/新占坑请求进来），再清观察点/状态。
 */

#include <compiler.h>
#include <kpmodule.h>
#include <kputils.h>
#include <linux/printk.h>

#include "trace.h"
#include "trace_task.h"

KPM_NAME("kpm-trace");
KPM_VERSION("0.4.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("kpm-trace");
KPM_DESCRIPTION("binder ioctl trace + hw watchpoints + anti-anti-hwbp-detection + generic "
               "syscall trace, per-uid attach via prctl channel");

void trace_install(void) {
  trace_event_install();
  trace_task_install();
  trace_binder_install();
  trace_hwbp_install();
  trace_hook_install();
  trace_ptrace_install();
  trace_perf_install();
  trace_syscall_install();
  trace_swbp_install();
}

void trace_uninstall(void) {
  trace_swbp_uninstall();
  trace_syscall_uninstall();
  trace_perf_uninstall();
  trace_ptrace_uninstall();
  trace_hook_uninstall();
  trace_hwbp_uninstall();
  trace_event_uninstall();
}

static long kpm_trace_init(const char *args, const char *event, void *__user reserved) {
  (void)args;
  (void)event;
  (void)reserved;
  trace_install();
  pr_info("kpm-trace: init done\n");
  return 0;
}

/* 健康检查回显：实时命令走 prctl 魔数通道，KPM_CTL0 只留一个 "ok"。 */
static long kpm_trace_control0(const char *args, char *__user out_msg, int outlen) {
  char echo[4] = "ok";
  (void)args;
  (void)outlen;
  compat_copy_to_user(out_msg, echo, sizeof(echo));
  return 0;
}

static long kpm_trace_control1(void *a1, void *a2, void *a3) {
  (void)a1;
  (void)a2;
  (void)a3;
  return 0;
}

static long kpm_trace_exit(void *__user reserved) {
  (void)reserved;
  trace_uninstall();
  pr_info("kpm-trace: exit done\n");
  return 0;
}

KPM_INIT(kpm_trace_init);
KPM_CTL0(kpm_trace_control0);
KPM_CTL1(kpm_trace_control1);
KPM_EXIT(kpm_trace_exit);
