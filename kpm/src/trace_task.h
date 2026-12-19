/*
 * trace_task.h — 共享的任务/pid/tid 解析（trace_binder.c、trace_hwbp.c、
 * trace_ptrace.c 都要用，抽出来避免每个文件各自重复 kallsyms_lookup_name）。
 */

#ifndef _KPM_TRACE_TASK_H_
#define _KPM_TRACE_TASK_H_

#include <stdint.h>

struct task_struct;

/* 解析 __task_pid_nr_ns / find_get_task_by_vpid，main.c 的 trace_install 早期调一次。 */
void trace_task_install(void);

/* current 的 (pid,tid)（pid=tgid，tid=线程自己的 pid_vnr）。符号没解出来时都写 -1。 */
void trace_current_pid_tid(int32_t *out_pid, int32_t *out_tid);

/* 按 tid 找 task_struct*，leak-tolerant（不 put：目标退出后我方仍持有旧引用是
 * 安全的，用已释放的引用才是真正致命的）。找不到/符号没解出来返回 NULL。 */
struct task_struct *trace_find_task(int tid);

/* 判断 tid 现在是否仍对应 expect 这个 task（用于回收已退出/被复用的断点注册）。
 * 内部自己 put 掉探测时拿到的引用（put_task_struct 解析不到时会退化成泄漏，
 * 只在 reap 时调用，频率低）。 */
int trace_task_alive(struct task_struct *expect, int tid);

/* 取任意 task_struct* 的 tgid（所属进程号），符号没解出来返回 -1。 */
int32_t trace_task_tgid(struct task_struct *task);

/* 取任意 task_struct* 的 uid，包一层 trace_kabi_task_uid，失败返回 -1。 */
int32_t trace_task_uid(struct task_struct *task);

#endif /* _KPM_TRACE_TASK_H_ */
