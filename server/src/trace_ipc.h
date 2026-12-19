#ifndef _TRACE_IPC_H_
#define _TRACE_IPC_H_

#include <stdint.h>

#include "trace_proto.h"

/* 每个函数对应一次 prctl(TRACE_PRCTL_MAGIC, cmd, ...) 调用，替代直接裸调 prctl。 */
int trace_ipc_ping(void);                                  /* 1=KPM 已加载, 0=没有/版本不对 */
int trace_ipc_attach(uint32_t uid);                         /* 0=成功 */
int trace_ipc_detach(uint32_t uid);                         /* uid==TRACE_DETACH_ALL 表示全部 */
int trace_ipc_list_targets(uint32_t *out, int max);         /* 返回实际目标数，<0=错误 */
int trace_ipc_filter_add(const char *keyword, uint32_t code); /* code=0 表示不限方法号；0=成功 */
int trace_ipc_filter_clear(void);                            /* 0=成功 */
int trace_ipc_filter_mode(uint32_t mode);                    /* 0=成功 */
/* 内部/外部过滤：内核过滤 CALL_IN/REPLY_OUT，CALL_OUT/REPLY_IN 由 pairing.c 配对后判断。 */
int trace_ipc_filter_external_only(int on);                   /* 0=成功 */
int trace_ipc_pid_add(int tgid);                              /* 0=成功 */
int trace_ipc_pid_clear(void);                                /* 0=成功 */
int trace_ipc_pid_del(int tgid);                              /* 0=成功 */
int trace_ipc_status(struct trace_status *out);             /* 0=成功 */
int trace_ipc_poll_event(struct trace_event *ev);           /* 1=取到一条, 0=空, <0=错误 */
/* 批量取：返回取到的条数（0=空），<0=错误（老版本内核模块不认这个命令时返回 -ENOSYS）。 */
int trace_ipc_poll_batch(struct trace_event *evs, int max);

/* 硬件读写观察点。addr/pid 都必须精确匹配（地址是进程相关的），rw 用
 * TRACE_HW_BREAKPOINT_R/W/RW，len 是 1/2/4/8 字节。tid=0 表示主线程；要覆盖整个
 * 进程，对 /proc/<pid>/task/ 下每个 tid 各调一次。 */
int trace_ipc_hwbp_set_wp(uint64_t addr, int pid, int tid, int len, int rw, int defer, int reset); /* 0=成功 */
int trace_ipc_hwbp_del_wp(uint64_t addr, int pid);                  /* 0=成功 */
int trace_ipc_hwbp_clear(void);                                     /* 0=成功 */

/* 执行断点：mode=TRACE_BP_MODE_HW（默认，寄存器级）或 TRACE_BP_MODE_SW（BRK patch）。
 * defer=1 时先注册不生成事件，等 trace_ipc_bp_cond 挂上条件后再解除。 */
int trace_ipc_bp_set(uint64_t addr, int pid, int tid, uint32_t mode, int defer, int reset); /* 0=成功；SW 模式忽略 tid */
int trace_ipc_bp_del(uint64_t addr, int pid);                /* 0=成功 */
int trace_ipc_bp_clear(void);                                /* 0=成功 */
int trace_ipc_bp_stats(struct trace_bp_stat *out, int max);  /* 返回条数/-errno */
int trace_ipc_bp_cond(const struct trace_bp_cond *c);        /* 0=成功 */
int trace_ipc_set_reg_capture(int on);                       /* 0=成功 */
int trace_ipc_reap_dead(void);                               /* 返回回收的注册条数/-errno */

/* 通用 syscall 追踪（Phase 3）。nr 必须是内核表里登记过的 syscall 号，不在表里
 * 返回 -ENOENT。 */
int trace_ipc_syscall_enable(uint32_t nr);  /* 0=成功 */
int trace_ipc_syscall_disable(uint32_t nr); /* 0=成功 */
int trace_ipc_syscall_clear(void);          /* 0=成功 */

#endif /* _TRACE_IPC_H_ */
