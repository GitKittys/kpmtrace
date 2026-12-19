/*
 * trace_kabi.h — "抄自内核/抄自 KernelPatch" 的结构体隔离层
 *
 * `struct task_struct_offset`/`struct cred_offset` 是 KernelPatch **官方自己维护**
 * 的机制：kpimg 启动时动态探测目标内核的 task_struct/cred 字段偏移，算出来存在这两
 * 个全局变量里（定义见 KernelPatch 完整源码树的
 * linux/include/linux/{sched.h,cred.h} + linux/patch/ksyms/task_cred.c），本身不是
 * 我们猜的、也不是手工维护的"每个内核版本一张偏移表"（那种更脆弱）。
 *
 * KP_DIR/kernel 这份拷贝里没有 `linux/` 子树，没法直接 `#include <linux/sched.h>`
 * 拿到官方声明，这里手动照抄字段布局 + extern 声明——只要 KPM 加载时这两个符号名
 * 能被模块加载器解析到（跟 `hook_syscalln`/`current_uid()` 那些 KernelPatch 提供的
 * extern 符号是同一套解析机制，不是 kallsyms_lookup_name），字段偏移就是对的。
 * 真机验证过。
 */

#ifndef _KPM_TRACE_KABI_H_
#define _KPM_TRACE_KABI_H_

#include <stdint.h>

struct task_struct_offset {
  int16_t pid_offset;
  int16_t tgid_offset;
  int16_t thread_pid_offset;
  int16_t ptracer_cred_offset;
  int16_t real_cred_offset;
  int16_t cred_offset;
  int16_t comm_offset;
  int16_t fs_offset;
  int16_t files_offset;
  int16_t loginuid_offset;
  int16_t sessionid_offset;
  int16_t seccomp_offset;
  int16_t security_offset;
  int16_t stack_offset;
  int16_t tasks_offset;
  int16_t mm_offset;
  int16_t active_mm_offset;
};
extern struct task_struct_offset task_struct_offset;

struct cred_offset {
  int16_t usage_offset;
  int16_t subscribers_offset;
  int16_t magic_offset;

  int16_t uid_offset;
  int16_t gid_offset;
  int16_t suid_offset;
  int16_t sgid_offset;
  int16_t euid_offset;
  int16_t egid_offset;
  int16_t fsuid_offset;
  int16_t fsgid_offset;
  int16_t securebits_offset;
  int16_t cap_inheritable_offset;
  int16_t cap_permitted_offset;
  int16_t cap_effective_offset;
  int16_t cap_bset_offset;
  int16_t cap_ambient_offset;

  int16_t user_offset;
  int16_t user_ns_offset;
  int16_t ucounts_offset;
  int16_t group_info_offset;

  int16_t session_keyring_offset;
  int16_t process_keyring_offset;
  int16_t thread_keyring_offset;
  int16_t request_key_auth_offset;

  int16_t security_offset;

  int16_t rcu_offset;
};
extern struct cred_offset cred_offset;

struct task_struct;
struct cred;

/* 取任意 task_struct* 的 real uid。current_uid()（kputils.h）只能取"当前进程自己"
 * 的 uid，ptrace/perf hook 里需要取"被操作的另一个任务"的 uid，只能这样读字段。
 * 偏移是 0（未初始化/探测失败）时返回 -1，调用方要检查。 */
static inline int32_t trace_kabi_task_uid(struct task_struct *task) {
  struct cred *cred;
  if (!task || task_struct_offset.cred_offset == 0 || cred_offset.uid_offset == 0)
    return -1;
  cred = *(struct cred **)((uintptr_t)task + task_struct_offset.cred_offset);
  if (!cred)
    return -1;
  return *(int32_t *)((uintptr_t)cred + cred_offset.uid_offset);
}

/*
 * ---- 单步钩子（硬件观察点"禁点→单步跨越→复点"要用）----
 *
 * arm64 内核用 `struct step_hook`（挂在全局链表上，`register_user_step_hook` 注册）
 * 接收"单步完成"异常；这些结构体/常量是内核私有、KPM 头文件没暴露，只能照抄内存布局。
 */
struct trace_list_head {
  struct trace_list_head *next, *prev;
};

struct pt_regs;
struct trace_step_hook {
  struct trace_list_head node;
  int (*fn)(struct pt_regs *regs, unsigned int esr);
};

#define TRACE_HOOK_HANDLED 0
#define TRACE_HOOK_ERROR 1

#define TRACE_SPSR_SS (1UL << 21) /* SPSR.SS：异常返回后单步一条指令 */
#define TRACE_PSR_MODE_MASK 0xfUL /* pstate 低4位=异常级别；EL0t=0 即用户态 */

#define trace_user_mode(regs) (((regs)->pstate & TRACE_PSR_MODE_MASK) == 0)

/*
 * ---- BRK 断点钩子（软件执行断点要用）----
 *
 * arch/arm64/include/asm/debug-monitors.h 里 `struct break_hook` 跟上面的
 * `struct step_hook` 是同一个文件里的姊妹结构体，同样挂在链表上（`user_break_hook`/
 * `kernel_break_hook` 两条独立链表，共用同一把 `debug_hook_lock`），
 * `register_user_break_hook` 注册后，内核收到 EL0 来源的 BRK #imm 异常时按
 * `imm`/`mask` 匹配链表项、调用其 `fn`——跟 kprobes 使用 `kernel_break_hook`
 * 是同一套基础设施，我们用 `user_break_hook` 只处理用户态来源的 BRK，互不干扰。
 * 没有本机头文件可核对，字段布局照 mainline 长期稳定的样子重建，真机验证前
 * 按"未经本机源码确认"对待，见 trace_swbp.c 文件头。
 */
struct trace_break_hook {
  struct trace_list_head node;
  int (*fn)(struct pt_regs *regs, unsigned int esr);
  uint16_t imm;
  uint16_t mask; /* 跟 imm 比较时忽略的位，0=要求 imm 完全匹配 */
};

#endif /* _KPM_TRACE_KABI_H_ */
