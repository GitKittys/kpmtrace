/*
 * trace_ipc.c — server 与 kpm-trace 之间的唯一桥梁
 *
 * 每个动作封成一次 prctl(TRACE_PRCTL_MAGIC, cmd, p1, p2, p3) 调用。
 */

#include <string.h>
#include <sys/prctl.h>

#include "trace_ipc.h"

static long trace_call(long cmd, long p1, long p2, long p3) {
  return prctl(TRACE_PRCTL_MAGIC, cmd, p1, p2, p3);
}

int trace_ipc_ping(void) {
  return trace_call(TRACE_CMD_PING, 0, 0, 0) == TRACE_ACK ? 1 : 0;
}

int trace_ipc_attach(uint32_t uid) {
  long rc = trace_call(TRACE_CMD_ATTACH, (long)uid, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_detach(uint32_t uid) {
  long rc = trace_call(TRACE_CMD_DETACH, (long)uid, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_list_targets(uint32_t *out, int max) {
  return (int)trace_call(TRACE_CMD_LIST_TARGETS, (long)(uintptr_t)out, max, 0);
}

int trace_ipc_filter_add(const char *keyword, uint32_t code) {
  long rc = trace_call(TRACE_CMD_FILTER_ADD, (long)(uintptr_t)keyword, (long)code, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_filter_clear(void) {
  long rc = trace_call(TRACE_CMD_FILTER_CLEAR, 0, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_filter_mode(uint32_t mode) {
  long rc = trace_call(TRACE_CMD_FILTER_MODE, (long)mode, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_filter_external_only(int on) {
  long rc = trace_call(TRACE_CMD_FILTER_EXTERNAL_ONLY, on ? 1 : 0, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_pid_add(int tgid) {
  long rc = trace_call(TRACE_CMD_PID_ADD, (long)tgid, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_pid_del(int tgid) {
  long rc = trace_call(TRACE_CMD_PID_DEL, (long)tgid, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_pid_clear(void) {
  long rc = trace_call(TRACE_CMD_PID_CLEAR, 0, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_status(struct trace_status *out) {
  long rc = trace_call(TRACE_CMD_STATUS, (long)(uintptr_t)out, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_poll_event(struct trace_event *ev) {
  return (int)trace_call(TRACE_CMD_POLL_EVENT, (long)(uintptr_t)ev, 0, 0);
}

int trace_ipc_poll_batch(struct trace_event *evs, int max) {
  return (int)trace_call(TRACE_CMD_POLL_BATCH, (long)(uintptr_t)evs, (long)max, 0);
}

/* p2 = (tid<<32)|pid，跟内核 trace_session.c 的解包方式对齐，改一边记得改另一边。 */
static long pid_tid_arg(int pid, int tid) {
  return (long)(((uint64_t)(uint32_t)tid << 32) | (uint64_t)(uint32_t)pid);
}

int trace_ipc_hwbp_set_wp(uint64_t addr, int pid, int tid, int len, int rw, int defer, int reset) {
  /* p3 = (len<<4)|rw，bit8=defer，bit9=reset，跟内核 trace_session.c 对齐。 */
  long p3 = ((long)len << 4) | (long)rw | (defer ? (long)TRACE_BP_DEFER : 0) |
            (reset ? (long)TRACE_BP_RESET : 0);
  long rc = trace_call(TRACE_CMD_HWBP_SET_WP, (long)addr, pid_tid_arg(pid, tid), p3);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_hwbp_del_wp(uint64_t addr, int pid) {
  long rc = trace_call(TRACE_CMD_HWBP_DEL_WP, (long)addr, pid, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_hwbp_clear(void) {
  long rc = trace_call(TRACE_CMD_HWBP_CLEAR, 0, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_bp_set(uint64_t addr, int pid, int tid, uint32_t mode, int defer, int reset) {
  long rc = trace_call(TRACE_CMD_BP_SET, (long)addr, pid_tid_arg(pid, tid),
                       (long)mode | (defer ? (long)TRACE_BP_DEFER : 0) |
                           (reset ? (long)TRACE_BP_RESET : 0));
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_bp_cond(const struct trace_bp_cond *c) {
  return (int)trace_call(TRACE_CMD_BP_COND, (long)(uintptr_t)c, (long)sizeof(*c), 0);
}

int trace_ipc_set_reg_capture(int on) {
  return (int)trace_call(TRACE_CMD_SET_REG_CAPTURE, on ? 1 : 0, 0, 0);
}

int trace_ipc_reap_dead(void) {
  return (int)trace_call(TRACE_CMD_REAP_DEAD, 0, 0, 0);
}

int trace_ipc_bp_del(uint64_t addr, int pid) {
  long rc = trace_call(TRACE_CMD_BP_DEL, (long)addr, pid, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_bp_stats(struct trace_bp_stat *out, int max) {
  return (int)trace_call(TRACE_CMD_BP_STATS, (long)(uintptr_t)out, (long)max, 0);
}

int trace_ipc_bp_clear(void) {
  long rc = trace_call(TRACE_CMD_BP_CLEAR, 0, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_syscall_enable(uint32_t nr) {
  long rc = trace_call(TRACE_CMD_SYSCALL_ENABLE, (long)nr, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_syscall_disable(uint32_t nr) {
  long rc = trace_call(TRACE_CMD_SYSCALL_DISABLE, (long)nr, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}

int trace_ipc_syscall_clear(void) {
  long rc = trace_call(TRACE_CMD_SYSCALL_CLEAR, 0, 0, 0);
  return rc == 0 ? 0 : (int)rc;
}
