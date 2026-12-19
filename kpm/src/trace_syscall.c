/*
 * trace_syscall.c — 通用 syscall 追踪（Phase 3）
 *
 * config 表驱动：一张表（g_table[]）登记要追踪哪些 syscall、每个参数怎么解析，
 * 每一项声明 nr/narg/在 before 还是 after 读参数/最多 4 个参数怎么解析（字符串指针
 * or 数值）。只有 ONE 通用 before 回调 + ONE 通用 after 回调，每个 syscall 注册时把
 * 自己的表项地址当 udata 传进去（这正是 hook_syscalln 的 udata 参数存在的意义），
 * 回调里查表决定怎么解析——参数的语义（这是路径字符串还是数值）由表描述，不是由
 * 函数体里的代码结构决定。这个"多个 hook 点共用同一对 before/after 函数、靠 udata
 * 区分"的手法是 KernelPatch 自己的 patch/ksyms/execv.c 同款（__NR_execve 和
 * __NR_execveat 共用同一对 before_execve/after_execv，udata 传各自的 nr）。
 *
 * 每个表项要么 hook_before 要么 hook_after，不会两个都要（execve 这类可能不返回的
 * 调用适合在 before 记参数；openat/statx 这类关心
 * 返回值的适合在 after 一次性带上 ret）——没有实现"同一次调用 before+after 各发
 * 一个事件再配对"，这是刻意的简化：不需要为 syscall trace 再造一遍 binder 那套
 * LIFO 配对逻辑，一次调用一条事件，够用。
 *
 * 运行时开关是"表里哪些项当前 enabled"，不是动态 hook_syscalln/unhook_syscalll——
 * install 时把表里全部 syscall 无条件 hook 好（哪个都不漏），回调里第一件事就是
 * 查 enabled 位，不是目标就立刻返回（比 uid 检查还便宜，先判它）。这样运行时
 * enable/disable 只是翻一个 bit，没有运行时增删 hook 的复杂度和风险。
 *
 * PC/SP/FP 快照（供 server 端 -k/--stack 可选打印调用栈）复用了跟 HWBP_HIT 事件
 * 同一套 server 端 process_vm_readv 帧指针回溯代码，内核侧从 pt_regs 里读
 * pc/sp/x29（has_syscall_wrapper 为真时，
 * hook_fargs 的 args[0] 就是那次系统调用的 struct pt_regs*，syscall.h::syscall_args
 * 已经在用同一个手法取参数寄存器，这里只是多读 pc/sp/x29），没有引入任何新符号
 * 解析、不碰用户内存，风险跟原来的 binder hook 一个级别（纯 hook_syscalln）。
 */

#include <asm/current.h>
#include <compiler.h>
#include <hook.h>
#include <kallsyms.h>
#include <kputils.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <stdint.h>
#include <syscall.h>
#include <uapi/asm-generic/unistd.h>

#include "trace.h"
#include "trace_task.h"

enum trace_arg_kind {
  TRACE_ARG_NONE = 0,
  TRACE_ARG_STR, /* 用户态字符串指针，compat_strncpy_from_user 有界拷贝 */
  TRACE_ARG_NUM, /* 数值参数原样传数值，server 端按参数名决定显示方式 */
  /* 用户态 char *argv[]（execve 的第 2 个参数）：逐个读指针、逐个有界拷字符串，在一个
   * 字符串槽位里 NUL 分隔紧凑存放，最多 TRACE_SYS_ARGV_MAX 个，放不下的截掉并在末尾
   * 追加一个 "..." 元素表示截断。只用于 before 型表项（execve 成功后旧地址空间就没了）。 */
  TRACE_ARG_ARGV,
  /* 用户态 struct sockaddr *，长度取**下一个参数**（connect/bind 的 (addr, addrlen) 是
   * 相邻的，表里只有这两项用它）。槽位里先放 uint16 长度，后面跟原始字节，server 解码
   * AF_INET/AF_INET6/AF_UNIX。 */
  TRACE_ARG_SOCKADDR,
};

/* arm64 系统调用参数在 x0–x5，最多 6 个；之前只留 4 个槽位，mmap 的 fd/offset、
     * sendto 的目的地址等都被截断了。 */
#define TRACE_SYS_MAX_SLOTS 6
#define TRACE_SYS_MAX_STRS 2 /* 非 NUM 参数（STR/ARGV/SOCKADDR）最多 2 个，各占一个槽位 */
#define TRACE_SYS_STR_MAX TRACE_SYS_STR_SLOT /* 256 = TRACE_PAYLOAD_MAX(512) / 2 */
#define TRACE_SYS_ARGV_MAX 16

struct trace_syscall_point {
  int nr;
  int narg;
  int hook_after; /* 0=before 型（execve 这类可能不返回的调用，只记参数）
                    * 1=after 型（openat 这类关心返回值，记参数+ret） */
  const char *name;
  uint8_t arg_kind[TRACE_SYS_MAX_SLOTS];
  volatile int enabled; /* 运行时开关，默认 0（不追踪），prctl 命令切换 */
  /* after 型但带非数值参数（openat 的 path 等）时，字符串必须在 before 里拷：
   * after 回调执行时 syscall 已经跑完，另一个线程可能已经把用户缓冲区释放/复用，
   * 真机上表现为 path="" 或只剩后半截。字符串暂存在 g_pending[]，after 再取。
   * 放在结构体末尾，表里的位置初始化器不受影响。 */
  int capture_before;
};

/* narg 按各 syscall 的 POSIX/Linux 签名确定；__NR_* 常量来自 KernelPatch 自带的
 * linux/include/uapi/asm-generic/unistd.h（arm64 uapi，ABI 稳定值）。 */
static struct trace_syscall_point g_table[] = {
    {__NR_openat, 4, 1, "openat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_faccessat, 3, 0, "faccessat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_execve, 3, 0, "execve", {TRACE_ARG_STR, TRACE_ARG_ARGV, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_execveat, 4, 0, "execveat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_ARGV, TRACE_ARG_NONE}, 0},
    {__NR_statx, 5, 1, "statx", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR3264_fstatat, 4, 1, "fstatat",
     {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_readlinkat, 4, 0, "readlinkat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_mkdirat, 3, 0, "mkdirat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR3264_truncate, 2, 0, "truncate", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_chdir, 1, 0, "chdir", {TRACE_ARG_STR, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_getxattr, 4, 0, "getxattr", {TRACE_ARG_STR, TRACE_ARG_STR, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_ptrace, 4, 0, "ptrace", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},

    /* ---- 下面是 Android app 安全研究相关的扩展 syscall 集合，narg/参数含义按各自
     * 真实 POSIX/Linux 签名手写。跳过
     * futex/epoll_pwait/clock_gettime/gettimeofday/sched_yield/clock_nanosleep
     * 这几个极端高频、对安全研究没价值的调度/计时类（arm64 上没有独立的
     * nanosleep，走的就是 clock_nanosleep），也跳过 POSIX 消息队列/SysV IPC/
     * io_uring 的 open_tree 系/landlock/keyctl 这类桌面向、Android app 几乎
     * 不会用到的（真实触发概率低、参数签名的置信度也较低，没有在设备上
     * 逐项核对）。__NR_ioctl/__NR_prctl/__NR_perf_event_open 不在这里加——
     * 分别已经被 trace_binder.c（binder 数据面）、trace_hook.c（本项目自己的
     * 控制通道）、trace_perf.c（检测适配虚拟化）各自 hook 了，重复 hook 同一个
     * nr 会跟已有逻辑冲突。 */
    {__NR_setxattr, 5, 0, "setxattr", {TRACE_ARG_STR, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_lsetxattr, 5, 0, "lsetxattr", {TRACE_ARG_STR, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_fsetxattr, 5, 0, "fsetxattr", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_lgetxattr, 4, 1, "lgetxattr", {TRACE_ARG_STR, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_fgetxattr, 4, 1, "fgetxattr", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_listxattr, 3, 1, "listxattr", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_llistxattr, 3, 1, "llistxattr", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_flistxattr, 3, 1, "flistxattr", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_removexattr, 2, 0, "removexattr", {TRACE_ARG_STR, TRACE_ARG_STR, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_lremovexattr, 2, 0, "lremovexattr", {TRACE_ARG_STR, TRACE_ARG_STR, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_fremovexattr, 2, 0, "fremovexattr", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_getcwd, 2, 1, "getcwd", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_eventfd2, 2, 1, "eventfd2", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_epoll_create1, 1, 1, "epoll_create1", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_epoll_ctl, 4, 0, "epoll_ctl", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_dup, 1, 1, "dup", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_dup3, 3, 1, "dup3", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR3264_fcntl, 3, 1, "fcntl", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_inotify_init1, 1, 1, "inotify_init1", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_inotify_add_watch, 3, 1, "inotify_add_watch", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_inotify_rm_watch, 2, 1, "inotify_rm_watch", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_ioprio_set, 3, 0, "ioprio_set", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_ioprio_get, 2, 1, "ioprio_get", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_flock, 2, 0, "flock", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_mknodat, 4, 0, "mknodat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_unlinkat, 3, 0, "unlinkat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_symlinkat, 3, 0, "symlinkat", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NONE}, 0},
    {__NR_linkat, 4, 0, "linkat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_STR}, 0},
    {__NR_renameat, 4, 0, "renameat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_STR}, 0},
    {__NR_umount2, 2, 0, "umount2", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_mount, 5, 0, "mount", {TRACE_ARG_STR, TRACE_ARG_STR, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_pivot_root, 2, 0, "pivot_root", {TRACE_ARG_STR, TRACE_ARG_STR, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR3264_statfs, 2, 1, "statfs", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR3264_fstatfs, 2, 1, "fstatfs", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR3264_ftruncate, 2, 0, "ftruncate", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_fallocate, 4, 0, "fallocate", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_fchdir, 1, 0, "fchdir", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_chroot, 1, 0, "chroot", {TRACE_ARG_STR, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_fchmod, 2, 0, "fchmod", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_fchmodat, 3, 0, "fchmodat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_fchownat, 4, 0, "fchownat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_fchown, 3, 0, "fchown", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_close, 1, 0, "close", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_close_range, 3, 1, "close_range", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_pipe2, 2, 1, "pipe2", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_getdents64, 3, 1, "getdents64", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR3264_lseek, 3, 1, "lseek", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_read, 3, 1, "read", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_write, 3, 1, "write", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_readv, 3, 1, "readv", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_writev, 3, 1, "writev", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_pread64, 4, 1, "pread64", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_preadv, 5, 1, "preadv", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_preadv2, 6, 1, "preadv2",
     {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_pwrite64, 4, 1, "pwrite64", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR3264_sendfile, 4, 1, "sendfile", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_signalfd4, 4, 1, "signalfd4", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR3264_fstat, 2, 1, "fstat", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_sync, 0, 0, "sync", {TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_fsync, 1, 0, "fsync", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_fdatasync, 1, 0, "fdatasync", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_timerfd_create, 2, 1, "timerfd_create", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_timerfd_settime, 4, 0, "timerfd_settime", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_timerfd_gettime, 2, 1, "timerfd_gettime", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_utimensat, 4, 0, "utimensat", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_acct, 1, 0, "acct", {TRACE_ARG_STR, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_capget, 2, 1, "capget", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_capset, 2, 0, "capset", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_personality, 1, 0, "personality", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_exit, 1, 0, "exit", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_exit_group, 1, 0, "exit_group", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_waitid, 5, 1, "waitid", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_set_tid_address, 1, 1, "set_tid_address", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_unshare, 1, 0, "unshare", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_getitimer, 2, 1, "getitimer", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setitimer, 3, 0, "setitimer", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_init_module, 3, 0, "init_module", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NONE}, 0},
    {__NR_delete_module, 2, 0, "delete_module", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_clock_settime, 2, 0, "clock_settime", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_clock_settime64, 2, 0, "clock_settime64", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_syslog, 3, 0, "syslog", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_kill, 2, 0, "kill", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_tkill, 2, 0, "tkill", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_tgkill, 3, 0, "tgkill", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_rt_sigaction, 4, 0, "rt_sigaction", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_rt_sigprocmask, 4, 0, "rt_sigprocmask", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_rt_sigqueueinfo, 3, 0, "rt_sigqueueinfo", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_setpriority, 3, 0, "setpriority", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_getpriority, 2, 1, "getpriority", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_reboot, 4, 0, "reboot", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_setregid, 2, 0, "setregid", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setgid, 1, 0, "setgid", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setreuid, 2, 0, "setreuid", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setuid, 1, 0, "setuid", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setresuid, 3, 0, "setresuid", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_setresgid, 3, 0, "setresgid", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_setfsuid, 1, 0, "setfsuid", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setfsgid, 1, 0, "setfsgid", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setpgid, 2, 0, "setpgid", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setsid, 0, 1, "setsid", {TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setgroups, 2, 0, "setgroups", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_sethostname, 2, 0, "sethostname", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setdomainname, 2, 0, "setdomainname", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_setrlimit, 2, 0, "setrlimit", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_umask, 1, 1, "umask", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_settimeofday, 2, 0, "settimeofday", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_socket, 3, 1, "socket", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_socketpair, 4, 1, "socketpair", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_bind, 3, 0, "bind", {TRACE_ARG_NUM, TRACE_ARG_SOCKADDR, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_listen, 2, 0, "listen", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_accept, 3, 1, "accept", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_connect, 3, 0, "connect", {TRACE_ARG_NUM, TRACE_ARG_SOCKADDR, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_sendto, 6, 1, "sendto", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_recvfrom, 6, 1, "recvfrom", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_setsockopt, 5, 0, "setsockopt", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_shutdown, 2, 0, "shutdown", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_sendmsg, 3, 1, "sendmsg", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_recvmsg, 3, 1, "recvmsg", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_brk, 1, 1, "brk", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_munmap, 2, 0, "munmap", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_mremap, 5, 1, "mremap", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_clone, 5, 1, "clone", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR3264_mmap, 6, 1, "mmap", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_swapon, 2, 0, "swapon", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_swapoff, 1, 0, "swapoff", {TRACE_ARG_STR, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_mprotect, 3, 0, "mprotect", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_madvise, 3, 0, "madvise", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_accept4, 4, 1, "accept4", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_wait4, 4, 1, "wait4", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_setns, 2, 0, "setns", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_process_vm_readv, 6, 1, "process_vm_readv", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_process_vm_writev, 6, 1, "process_vm_writev", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_kcmp, 5, 1, "kcmp", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_finit_module, 3, 0, "finit_module", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_renameat2, 5, 0, "renameat2", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM}, 0},
    {__NR_seccomp, 3, 0, "seccomp", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_getrandom, 3, 1, "getrandom", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_memfd_create, 2, 1, "memfd_create", {TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_bpf, 3, 0, "bpf", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE}, 0},
    {__NR_userfaultfd, 1, 1, "userfaultfd", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_timerfd_gettime64, 2, 1, "timerfd_gettime64", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_timerfd_settime64, 4, 0, "timerfd_settime64", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_utimensat_time64, 4, 0, "utimensat_time64", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_pidfd_send_signal, 4, 0, "pidfd_send_signal", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_io_uring_setup, 2, 0, "io_uring_setup", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_io_uring_enter, 6, 0, "io_uring_enter", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_io_uring_register, 4, 0, "io_uring_register", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_pidfd_open, 2, 1, "pidfd_open", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_clone3, 2, 1, "clone3", {TRACE_ARG_NUM, TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
    {__NR_openat2, 4, 1, "openat2", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_faccessat2, 4, 0, "faccessat2", {TRACE_ARG_NUM, TRACE_ARG_STR, TRACE_ARG_NUM, TRACE_ARG_NUM}, 0},
    {__NR_memfd_secret, 1, 1, "memfd_secret", {TRACE_ARG_NUM, TRACE_ARG_NONE, TRACE_ARG_NONE, TRACE_ARG_NONE}, 0},
};
#define TRACE_TABLE_N ((int)(sizeof(g_table) / sizeof(g_table[0])))

/* has_syscall_wrapper 为真时 hook_fargs 的 args[0] 是那次调用的 struct pt_regs*
 * （syscall.h::syscall_args 已经在用同一个手法取参数寄存器）。为假时没有寄存器
 * 可读，pc/sp/fp 都填 0——server 端
 * 栈回溯拿到全 0 会直接回溯不出东西，不会崩，只是没有调用栈可看。 */
static void get_user_regs(void *hook_fargs, uint64_t *pc, uint64_t *sp, uint64_t *fp) {
  struct pt_regs *regs;
  if (!has_syscall_wrapper) {
    *pc = *sp = *fp = 0;
    return;
  }
  regs = (struct pt_regs *)((hook_fargs0_t *)hook_fargs)->args[0];
  *pc = regs->pc;
  *sp = regs->sp;
  *fp = regs->regs[29];
}

static int (*p_copy_from_user)(void *to, const void __user *from, unsigned long n) = NULL; /* 返回未拷贝字节数 */

/* argv：dst 是一个 cap 字节的槽位（调用方已清零）。字符串 NUL 分隔紧凑存放，空字符串
 * （连续两个 NUL）表示结束。 */
static void copy_argv(char *dst, int cap, const void __user *uargv) {
  int o = 0, k;

  if (!uargv || !p_copy_from_user)
    return;
  for (k = 0; k < TRACE_SYS_ARGV_MAX; k++) {
    uint64_t up = 0;
    long n;

    if (p_copy_from_user(&up, (const char __user *)uargv + k * 8, 8))
      break;
    if (!up)
      return; /* 正常结束 */
    if (o >= cap - 5)
      break; /* 放不下了，按截断处理 */
    n = compat_strncpy_from_user(dst + o, (const char __user *)(uintptr_t)up, cap - 5 - o);
    if (n < 0)
      break;
    /* 返回值语义随实现不同：strncpy_from_user_nofault 返回的长度**含**结尾 NUL，
     * strncpy_from_user 不含（真机上踩到：按"不含"处理时参数之间多出一个空串，
     * 渲染端把空串当列表结束，只显示了 argv[0]）。不依赖返回值，自己数实际长度。 */
    {
      int len = 0;
      while (len < (int)n && dst[o + len])
        len++;
      dst[o + len] = '\0';
      o += len + 1;
    }
  }
  /* 截断/读失败：追加 "..." 元素（预留了 4 字节 + 结尾 NUL） */
  if (o <= cap - 5) {
    memcpy(dst + o, "...", 4);
  }
  dst[cap - 1] = '\0';
}

static void copy_sockaddr(uint8_t *dst, int cap, const void __user *uaddr, uint64_t ulen) {
  uint32_t len = (uint32_t)ulen;
  if (!uaddr || !p_copy_from_user || ulen == 0)
    return;
  if (len > (uint32_t)(cap - 2))
    len = (uint32_t)(cap - 2);
  if (p_copy_from_user(dst + 2, uaddr, len))
    return; /* 读失败：长度保持 0 */
  dst[0] = (uint8_t)(len & 0xff);
  dst[1] = (uint8_t)(len >> 8);
}

/* ============================================================
 *  非数值参数的暂存（before 拷、after 用）
 *
 *  after 型 syscall 的字符串参数在 after 回调里已经可能失效（syscall 跑完，别的
 *  线程可能释放/复用了缓冲区）。所以在 before 里按上限拷进 per-tid 槽，after 只
 *  取返回值并合并。槽按 (tid, nr) 唯一：一个线程同一时刻只会在一个 syscall 里。
 * ============================================================ */
#define TRACE_PENDING_MAX 32
struct trace_pending {
  volatile int used;
  int32_t tid;
  int nr;
  int nstr;
  char slots[TRACE_SYS_MAX_STRS][TRACE_SYS_STR_MAX];
};
static struct trace_pending g_pending[TRACE_PENDING_MAX];
static volatile int g_pending_lock = 0;
static int g_pending_rr = 0;

static inline unsigned long pending_lock(void) {
  unsigned long flags;
  int tmp;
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
               : "r"(&g_pending_lock), "r"(1)
               : "memory");
  return flags;
}
static inline void pending_unlock(unsigned long flags) {
  asm volatile("stlr wzr, [%0]\n" : : "r"(&g_pending_lock) : "memory");
  asm volatile("msr daif, %0" : : "r"(flags) : "memory");
}

/* 用户内存拷贝放到锁外：先拷到栈上，再加锁搬进槽。 */
static void pending_put(int nr, int32_t tid, int nstr, char slots[TRACE_SYS_MAX_STRS][TRACE_SYS_STR_MAX]) {
  unsigned long f;
  int i, slot = -1;

  f = pending_lock();
  for (i = 0; i < TRACE_PENDING_MAX; i++) {
    if (g_pending[i].used && g_pending[i].tid == tid && g_pending[i].nr == nr) {
      slot = i;
      break;
    }
  }
  if (slot < 0) {
    for (i = 0; i < TRACE_PENDING_MAX; i++) {
      if (!g_pending[i].used) {
        slot = i;
        break;
      }
    }
  }
  if (slot < 0) {
    slot = g_pending_rr;
    g_pending_rr = (g_pending_rr + 1) % TRACE_PENDING_MAX;
  }
  g_pending[slot].used = 1;
  g_pending[slot].tid = tid;
  g_pending[slot].nr = nr;
  g_pending[slot].nstr = nstr;
  for (i = 0; i < nstr; i++)
    memcpy(g_pending[slot].slots[i], slots[i], TRACE_SYS_STR_MAX);
  pending_unlock(f);
}

/* 返回 1=取到（内容拷到 out），0=没有。取完即释放槽。 */
static int pending_take(int nr, int32_t tid, int *out_nstr,
                        char out[TRACE_SYS_MAX_STRS][TRACE_SYS_STR_MAX]) {
  unsigned long f;
  int i, hit = -1;

  f = pending_lock();
  for (i = 0; i < TRACE_PENDING_MAX; i++) {
    if (g_pending[i].used && g_pending[i].tid == tid && g_pending[i].nr == nr) {
      hit = i;
      break;
    }
  }
  if (hit >= 0) {
    int j;
    *out_nstr = g_pending[hit].nstr;
    for (j = 0; j < *out_nstr; j++)
      memcpy(out[j], g_pending[hit].slots[j], TRACE_SYS_STR_MAX);
    g_pending[hit].used = 0;
  }
  pending_unlock(f);
  return hit >= 0;
}

/* 按表里声明的顺序把非 NUM 参数拷进槽位；返回用掉的槽位数。 */
static int capture_str_args(struct trace_syscall_point *pt, void *hook_fargs,
                            char slots[TRACE_SYS_MAX_STRS][TRACE_SYS_STR_MAX]) {
  int i, str_idx = 0;

  memset(slots, 0, TRACE_SYS_MAX_STRS * TRACE_SYS_STR_MAX);
  for (i = 0; i < pt->narg && i < TRACE_SYS_MAX_SLOTS; i++) {
    uint8_t kind = pt->arg_kind[i];
    char *dst;
    const char __user *uptr;

    if (kind != TRACE_ARG_STR && kind != TRACE_ARG_ARGV && kind != TRACE_ARG_SOCKADDR)
      continue;
    if (str_idx >= TRACE_SYS_MAX_STRS)
      break;
    uptr = (const char __user *)syscall_argn(hook_fargs, i);
    dst = slots[str_idx];
    if (kind == TRACE_ARG_STR) {
      long n = 0;
      if (uptr)
        n = compat_strncpy_from_user(dst, uptr, TRACE_SYS_STR_MAX - 1);
      if (n <= 0)
        dst[0] = '\0';
      else
        dst[n] = '\0';
    } else if (kind == TRACE_ARG_ARGV) {
      copy_argv(dst, TRACE_SYS_STR_MAX, uptr);
    } else {
      uint64_t ulen = (i + 1 < TRACE_SYS_MAX_SLOTS) ? syscall_argn(hook_fargs, i + 1) : 0;
      copy_sockaddr((uint8_t *)dst, TRACE_SYS_STR_MAX, uptr, ulen);
    }
    str_idx++;
  }
  return str_idx;
}

static void emit_syscall_event(struct trace_syscall_point *pt, void *hook_fargs, int have_ret,
                               const char (*cached)[TRACE_SYS_STR_MAX], int cached_nstr) {
  struct trace_event ev;
  uint32_t uid;
  int i, num_idx = 0;

  uid = (uint32_t)current_uid();
  if (!trace_target_is_traced(uid))
    return;

  memset(&ev, 0, sizeof(ev));
  trace_current_pid_tid(&ev.pid, &ev.tid);
  if (!trace_pid_filter_ok(uid, ev.pid))
    return;
  ev.kind = TRACE_EV_SYSCALL;
  ev.uid = uid;
  ev.code = (uint32_t)pt->nr;
  if (have_ret)
    ev.handle = ((hook_fargs0_t *)hook_fargs)->ret; /* server 端按 int64_t 解读 */
  get_user_regs(hook_fargs, &ev.pc, &ev.sp, &ev.fp);

  if (cached && cached_nstr > 0) {
    for (i = 0; i < cached_nstr && i < TRACE_SYS_MAX_STRS; i++)
      memcpy((char *)ev.payload + i * TRACE_SYS_STR_MAX, cached[i], TRACE_SYS_STR_MAX);
    ev.payload_len = (uint32_t)(cached_nstr * TRACE_SYS_STR_MAX);
  } else {
    int n = capture_str_args(pt, hook_fargs, (char(*)[TRACE_SYS_STR_MAX])ev.payload);
    ev.payload_len = (uint32_t)(n * TRACE_SYS_STR_MAX);
  }

  for (i = 0; i < pt->narg && i < TRACE_SYS_MAX_SLOTS; i++) {
    if (pt->arg_kind[i] != TRACE_ARG_NUM)
      continue;
    if (num_idx >= TRACE_SYS_MAX_SLOTS)
      break;
    ev.sys_args[num_idx++] = syscall_argn(hook_fargs, i);
  }

  trace_event_push(&ev);
}

/* exec 通知：不受 pt->enabled 限制，也不改 syscall 语义。server 收到后删旧断点、
 * 等新镜像起来再按 模块+偏移 重新解析。路径只在用户态进程上下文里拷（before 回调
 * 不是异常上下文）。 */
static void emit_exec_probe(struct trace_syscall_point *pt, void *hook_fargs) {
  struct trace_event ev;
  const char __user *upath;
  int argi;
  long n;
  int32_t pid, tid;
  uint32_t uid;

  uid = (uint32_t)current_uid();
  if (!trace_target_is_traced(uid))
    return;
  trace_current_pid_tid(&pid, &tid);
  if (!trace_pid_filter_ok(uid, pid))
    return;
  argi = (pt->nr == __NR_execve) ? 0 : 1;
  upath = (const char __user *)syscall_argn(hook_fargs, argi);
  memset(&ev, 0, sizeof(ev));
  ev.kind = TRACE_EV_EXEC;
  ev.uid = uid;
  ev.pid = pid;
  ev.tid = tid;
  get_user_regs(hook_fargs, &ev.pc, &ev.sp, &ev.fp);
  if (upath) {
    n = compat_strncpy_from_user((char *)ev.payload, upath, TRACE_PAYLOAD_MAX - 1);
    if (n > 0) {
      if (n > TRACE_PAYLOAD_MAX - 1)
        n = TRACE_PAYLOAD_MAX - 1;
      ev.payload[n] = '\0';
      ev.payload_len = (uint32_t)n;
    }
  }
  trace_event_push(&ev);
}

/* before 型：参数和事件都在 before 生成（execve 这类可能不返回）。 */
static void trace_syscall_before(void *hook_fargs, void *udata) {
  struct trace_syscall_point *pt = (struct trace_syscall_point *)udata;
  if (!pt)
    return;
  if (pt->nr == __NR_execve || pt->nr == __NR_execveat)
    emit_exec_probe(pt, hook_fargs);
  if (!pt->enabled)
    return;
  emit_syscall_event(pt, hook_fargs, 0, NULL, 0);
}

/* after 型 + 带非数值参数：before 只暂存字符串，不生成事件。 */
static void trace_syscall_capture_before(void *hook_fargs, void *udata) {
  struct trace_syscall_point *pt = (struct trace_syscall_point *)udata;
  char tmp[TRACE_SYS_MAX_STRS][TRACE_SYS_STR_MAX];
  int32_t pid, tid;
  uint32_t uid;
  int nstr;

  if (!pt || !pt->enabled)
    return;
  uid = (uint32_t)current_uid();
  if (!trace_target_is_traced(uid))
    return;
  trace_current_pid_tid(&pid, &tid);
  if (!trace_pid_filter_ok(uid, pid))
    return;
  nstr = capture_str_args(pt, hook_fargs, tmp);
  if (nstr > 0)
    pending_put(pt->nr, tid, nstr, tmp);
}

/* 通用回调：after 型。先取暂存槽（无论是否还 enabled，都要释放），再生成事件。 */
static void trace_syscall_after(void *hook_fargs, void *udata) {
  struct trace_syscall_point *pt = (struct trace_syscall_point *)udata;
  char cached[TRACE_SYS_MAX_STRS][TRACE_SYS_STR_MAX];
  int32_t pid, tid;
  int nstr = 0, have;

  if (!pt)
    return;
  trace_current_pid_tid(&pid, &tid);
  have = pending_take(pt->nr, tid, &nstr, cached);
  if (!pt->enabled)
    return;
  emit_syscall_event(pt, hook_fargs, 1, have ? (const char(*)[TRACE_SYS_STR_MAX])cached : NULL,
                     have ? nstr : 0);
}

void trace_syscall_install(void) {
  int i, ok = 0;

  memset(g_pending, 0, sizeof(g_pending));
  p_copy_from_user = (typeof(p_copy_from_user))kallsyms_lookup_name("__arch_copy_from_user");
  if (!p_copy_from_user)
    pr_warn("trace_syscall: __arch_copy_from_user not resolved, argv/sockaddr 参数将为空\n");

  for (i = 0; i < TRACE_TABLE_N; i++) {
    struct trace_syscall_point *pt = &g_table[i];
    void *before = NULL, *after = NULL;
    hook_err_t err;

    pt->enabled = 0;
    pt->capture_before = 0;
    if (!pt->hook_after) {
      before = (void *)trace_syscall_before;
    } else {
      int k;
      after = (void *)trace_syscall_after;
      for (k = 0; k < pt->narg && k < TRACE_SYS_MAX_SLOTS; k++)
        if (pt->arg_kind[k] == TRACE_ARG_STR || pt->arg_kind[k] == TRACE_ARG_ARGV ||
            pt->arg_kind[k] == TRACE_ARG_SOCKADDR)
          pt->capture_before = 1;
      if (pt->capture_before)
        before = (void *)trace_syscall_capture_before;
    }
    err = hook_syscalln(pt->nr, pt->narg, before, after, pt);
    if (!err) {
      ok++;
    } else {
      pr_err("trace_syscall: hook nr=%d(%s) failed %d\n", pt->nr, pt->name, err);
    }
  }
  pr_info("trace_syscall: installed %d/%d syscalls (all disabled by default)\n", ok, TRACE_TABLE_N);
}

void trace_syscall_uninstall(void) {
  int i;
  for (i = 0; i < TRACE_TABLE_N; i++) {
    struct trace_syscall_point *pt = &g_table[i];
    void *before = NULL, *after = NULL;
    if (!pt->hook_after) {
      before = (void *)trace_syscall_before;
    } else {
      after = (void *)trace_syscall_after;
      if (pt->capture_before)
        before = (void *)trace_syscall_capture_before;
    }
    unhook_syscalln(pt->nr, before, after);
  }
  pr_info("trace_syscall: uninstalled\n");
}

long trace_syscall_enable(uint32_t nr) {
  int i;
  for (i = 0; i < TRACE_TABLE_N; i++) {
    if ((uint32_t)g_table[i].nr == nr) {
      g_table[i].enabled = 1;
      pr_info("trace_syscall: enable nr=%u(%s)\n", nr, g_table[i].name);
      return 0;
    }
  }
  return -2; /* -ENOENT：不在编译进的表里，不是任意 syscall 号都能开 */
}

long trace_syscall_disable(uint32_t nr) {
  int i;
  for (i = 0; i < TRACE_TABLE_N; i++) {
    if ((uint32_t)g_table[i].nr == nr) {
      g_table[i].enabled = 0;
      return 0;
    }
  }
  return -2;
}

void trace_syscall_clear(void) {
  int i;
  for (i = 0; i < TRACE_TABLE_N; i++)
    g_table[i].enabled = 0;
}

int trace_syscall_enabled_list(uint32_t *out, int max) {
  int i, n = 0;
  for (i = 0; i < TRACE_TABLE_N && n < max; i++)
    if (g_table[i].enabled)
      out[n++] = (uint32_t)g_table[i].nr;
  return n;
}

int trace_syscall_enabled_count(void) {
  int i, n = 0;
  for (i = 0; i < TRACE_TABLE_N; i++)
    if (g_table[i].enabled)
      n++;
  return n;
}
