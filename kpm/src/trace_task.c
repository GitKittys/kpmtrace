/*
 * trace_task.c — 共享的任务/pid/tid 解析实现
 */

#include <asm/current.h>
#include <compiler.h>
#include <kallsyms.h>
#include <linux/printk.h>
#include <stddef.h>
#include <stdint.h>

#include "trace_kabi.h"
#include "trace_task.h"

enum trace_pid_type { TRACE_PIDTYPE_PID = 0, TRACE_PIDTYPE_TGID = 1 };
struct pid_namespace;

static pid_t (*p_task_pid_nr_ns)(struct task_struct *task, int type, struct pid_namespace *ns) = NULL;
static struct task_struct *(*p_find_get_task_by_vpid)(pid_t nr) = NULL;
static void (*p_put_task_struct)(struct task_struct *task) = NULL;

void trace_task_install(void) {
  p_task_pid_nr_ns = (typeof(p_task_pid_nr_ns))kallsyms_lookup_name("__task_pid_nr_ns");
  p_find_get_task_by_vpid = (typeof(p_find_get_task_by_vpid))kallsyms_lookup_name("find_get_task_by_vpid");
  p_put_task_struct = (typeof(p_put_task_struct))kallsyms_lookup_name("put_task_struct");

  if (!p_task_pid_nr_ns)
    pr_warn("trace_task: __task_pid_nr_ns not resolved, pid/tid will read -1\n");
  if (!p_find_get_task_by_vpid)
    pr_warn("trace_task: find_get_task_by_vpid not resolved, tid->task lookup disabled\n");
  if (!p_put_task_struct)
    pr_warn("trace_task: put_task_struct not resolved, reap probes will leak task refs\n");
}

void trace_current_pid_tid(int32_t *out_pid, int32_t *out_tid) {
  if (!p_task_pid_nr_ns) {
    *out_pid = -1;
    *out_tid = -1;
    return;
  }
  *out_pid = p_task_pid_nr_ns(current, TRACE_PIDTYPE_TGID, 0);
  *out_tid = p_task_pid_nr_ns(current, TRACE_PIDTYPE_PID, 0);
}

struct task_struct *trace_find_task(int tid) {
  if (!p_find_get_task_by_vpid || tid <= 0)
    return NULL;
  return p_find_get_task_by_vpid((pid_t)tid); /* leak-tolerant：不 put */
}

/* 只用于 reap：探测完把自己拿到的引用放掉，避免每次回收都泄漏一个 task 引用。 */
int trace_task_alive(struct task_struct *expect, int tid) {
  struct task_struct *t;
  int same;
  if (!p_find_get_task_by_vpid || tid <= 0 || !expect)
    return 0;
  t = p_find_get_task_by_vpid((pid_t)tid);
  same = (t == expect);
  if (t && p_put_task_struct)
    p_put_task_struct(t);
  return same;
}

int32_t trace_task_tgid(struct task_struct *task) {
  if (!p_task_pid_nr_ns || !task)
    return -1;
  return p_task_pid_nr_ns(task, TRACE_PIDTYPE_TGID, 0);
}

int32_t trace_task_uid(struct task_struct *task) {
  return trace_kabi_task_uid(task);
}
