/*
 * trace_syscall_table.h — server 侧的通用 syscall 追踪镜像表（Phase 3）
 *
 * 必须和内核 kpm/src/trace_syscall.c 的 g_table[] 逐项一致（nr/name/hook_after/
 * arg_kind 顺序）——同 trace_proto.h 镜像 trace.h 的约定，改一边记得改另一边，
 * 见 trace_proto.h 文件头注释。多出来的 arg_name[] 是纯展示用的参数名，内核那边
 * 不需要（它只按位置消费 arg_kind[]，不关心名字），所以两边表不是完全对称的镜像，
 * 是"内核只留功能性描述，server 额外加展示用的名字"，这个不对称是刻意的。
 *
 * nr 是 arm64 uapi 稳定值（来自 KernelPatch 自带的
 * linux/include/uapi/asm-generic/unistd.h，跟内核里 __NR_* 宏展开出来的数值
 * 完全一致，ABI 冻结不会变），这里直接写数字而不是 #include 内核头——server 是
 * 普通 NDK 用户态构建，没有那棵内核头文件树可用。
 */

#ifndef _TRACE_SYSCALL_TABLE_H_
#define _TRACE_SYSCALL_TABLE_H_

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* 跟内核 trace_syscall.c::enum trace_arg_kind 数值一致。ARGV/SOCKADDR 的槽位格式见那边注释。 */
enum { TS_ARG_NONE = 0, TS_ARG_STR = 1, TS_ARG_NUM = 2, TS_ARG_ARGV = 3, TS_ARG_SOCKADDR = 4 };
/* arm64 系统调用最多 6 个参数（x0–x5）。 */
#define TS_MAX_SLOTS 6

struct trace_syscall_desc {
  int nr;
  const char *name;
  int hook_after; /* 0=before(只有参数，没有 ret)  1=after(参数+ret) */
  uint8_t arg_kind[TS_MAX_SLOTS];
  const char *arg_name[TS_MAX_SLOTS]; /* 纯展示用，跟 arg_kind 一一对应，NONE 槽位为 NULL */
};

static const struct trace_syscall_desc TRACE_SYSCALL_TABLE[] = {
    {56, "openat", 1, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM}, {"dfd", "path", "flags", "mode"}},
    {48, "faccessat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE}, {"dfd", "path", "mode", NULL}},
    {221, "execve", 0, {TS_ARG_STR, TS_ARG_ARGV, TS_ARG_NONE, TS_ARG_NONE}, {"path", "argv", NULL, NULL}},
    {281, "execveat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_ARGV, TS_ARG_NONE}, {"dfd", "path", "argv", NULL}},
    {291, "statx", 1, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"dfd", "path", "flags", "mask", "statxbuf", NULL}},
    {79, "fstatat", 1, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM}, {"dfd", "path", "statbuf", "flags"}},
    {78, "readlinkat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NONE, TS_ARG_NONE}, {"dfd", "path", NULL, NULL}},
    {34, "mkdirat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE}, {"dfd", "path", "mode", NULL}},
    {45, "truncate", 0, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"path", "length", NULL, NULL}},
    {49, "chdir", 0, {TS_ARG_STR, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"path", NULL, NULL, NULL}},
    {8, "getxattr", 0, {TS_ARG_STR, TS_ARG_STR, TS_ARG_NONE, TS_ARG_NONE}, {"path", "name", NULL, NULL}},
    {117, "ptrace", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"request", "pid", "addr", "data"}},

    /* ---- Android 安全研究相关的扩展 syscall 集合：nr 数值按内核头文件
     * （linux/include/uapi/asm-generic/unistd.h）核对，参数签名按各 syscall 的
     * POSIX/Linux 声明核对，跟 kpm/src/trace_syscall.c 的 g_table[] 逐项对应。 */
    {5, "setxattr", 0, {TS_ARG_STR, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"path", "name", "value", "size", "flags", NULL}},
    {6, "lsetxattr", 0, {TS_ARG_STR, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"path", "name", "value", "size", "flags", NULL}},
    {7, "fsetxattr", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "name", "value", "size", "flags", NULL}},
    {9, "lgetxattr", 1, {TS_ARG_STR, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM}, {"path", "name", "size", "ret"}},
    {10, "fgetxattr", 1, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "name", "size", "ret"}},
    {11, "listxattr", 1, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"path", "size", "ret", NULL}},
    {12, "llistxattr", 1, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"path", "size", "ret", NULL}},
    {13, "flistxattr", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "size", "ret", NULL}},
    {14, "removexattr", 0, {TS_ARG_STR, TS_ARG_STR, TS_ARG_NONE, TS_ARG_NONE}, {"path", "name", NULL, NULL}},
    {15, "lremovexattr", 0, {TS_ARG_STR, TS_ARG_STR, TS_ARG_NONE, TS_ARG_NONE}, {"path", "name", NULL, NULL}},
    {16, "fremovexattr", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "name", NULL, NULL}},
    {17, "getcwd", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"buf", "size", NULL, NULL}},
    {19, "eventfd2", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"initval", "flags", NULL, NULL}},
    {20, "epoll_create1", 1, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"flags", NULL, NULL, NULL}},
    {21, "epoll_ctl", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"epfd", "op", "fd", "event"}},
    {23, "dup", 1, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"fd", NULL, NULL, NULL}},
    {24, "dup3", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "newfd", "flags", NULL}},
    {25, "fcntl", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "cmd", "arg", NULL}},
    {26, "inotify_init1", 1, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"flags", NULL, NULL, NULL}},
    {27, "inotify_add_watch", 1, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "path", "mask", NULL}},
    {28, "inotify_rm_watch", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "wd", NULL, NULL}},
    {30, "ioprio_set", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"which", "who", "ioprio", NULL}},
    {31, "ioprio_get", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"which", "who", NULL, NULL}},
    {32, "flock", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "op", NULL, NULL}},
    {33, "mknodat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM}, {"dfd", "path", "mode", "dev"}},
    {35, "unlinkat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE}, {"dfd", "path", "flags", NULL}},
    {36, "symlinkat", 0, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_STR, TS_ARG_NONE}, {"target", "newdfd", "linkpath", NULL}},
    {37, "linkat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_STR}, {"olddfd", "oldpath", "newdfd", "newpath"}},
    {38, "renameat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_STR}, {"olddfd", "oldpath", "newdfd", "newpath"}},
    {39, "umount2", 0, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"target", "flags", NULL, NULL}},
    {40, "mount", 0, {TS_ARG_STR, TS_ARG_STR, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"source", "target", "fstype", "flags", "data", NULL}},
    {41, "pivot_root", 0, {TS_ARG_STR, TS_ARG_STR, TS_ARG_NONE, TS_ARG_NONE}, {"new_root", "put_old", NULL, NULL}},
    {43, "statfs", 1, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"path", "buf", NULL, NULL}},
    {44, "fstatfs", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "buf", NULL, NULL}},
    {46, "ftruncate", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "length", NULL, NULL}},
    {47, "fallocate", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "mode", "offset", "len"}},
    {50, "fchdir", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"fd", NULL, NULL, NULL}},
    {51, "chroot", 0, {TS_ARG_STR, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"path", NULL, NULL, NULL}},
    {52, "fchmod", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "mode", NULL, NULL}},
    {53, "fchmodat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE}, {"dfd", "path", "mode", NULL}},
    {54, "fchownat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM}, {"dfd", "path", "uid", "gid"}},
    {55, "fchown", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "uid", "gid", NULL}},
    {57, "close", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"fd", NULL, NULL, NULL}},
    {436, "close_range", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"first", "last", "flags", NULL}},
    {59, "pipe2", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"pipefd", "flags", NULL, NULL}},
    {61, "getdents64", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "buf", "count", NULL}},
    {62, "lseek", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "offset", "whence", NULL}},
    {63, "read", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "buf", "count", NULL}},
    {64, "write", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "buf", "count", NULL}},
    {65, "readv", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "iov", "iovcnt", NULL}},
    {66, "writev", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "iov", "iovcnt", NULL}},
    {67, "pread64", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "buf", "count", "offset"}},
    {69, "preadv", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "iov", "iovcnt", "pos_l", "pos_h"}},
    {286, "preadv2", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "iov", "iovcnt", "pos_l", "pos_h", "rwf"}},
    {68, "pwrite64", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "buf", "count", "offset"}},
    {71, "sendfile", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"out_fd", "in_fd", "offset", "count"}},
    {74, "signalfd4", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "mask", "sizemask", "flags"}},
    {80, "fstat", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "buf", NULL, NULL}},
    {81, "sync", 0, {TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {NULL, NULL, NULL, NULL}},
    {82, "fsync", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"fd", NULL, NULL, NULL}},
    {83, "fdatasync", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"fd", NULL, NULL, NULL}},
    {85, "timerfd_create", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"clockid", "flags", NULL, NULL}},
    {86, "timerfd_settime", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "flags", "new_value", "old_value"}},
    {87, "timerfd_gettime", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "curr_value", NULL, NULL}},
    {88, "utimensat", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM}, {"dfd", "path", "times", "flags"}},
    {89, "acct", 0, {TS_ARG_STR, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"path", NULL, NULL, NULL}},
    {90, "capget", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"hdrp", "datap", NULL, NULL}},
    {91, "capset", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"hdrp", "datap", NULL, NULL}},
    {92, "personality", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"persona", NULL, NULL, NULL}},
    {93, "exit", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"status", NULL, NULL, NULL}},
    {94, "exit_group", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"status", NULL, NULL, NULL}},
    {95, "waitid", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"which", "pid", "infop", "options", "rusage", NULL}},
    {96, "set_tid_address", 1, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"tidptr", NULL, NULL, NULL}},
    {97, "unshare", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"flags", NULL, NULL, NULL}},
    {102, "getitimer", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"which", "curr_value", NULL, NULL}},
    {103, "setitimer", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"which", "new_value", "old_value", NULL}},
    {105, "init_module", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_STR, TS_ARG_NONE}, {"umod", "len", "uargs", NULL}},
    {106, "delete_module", 0, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"name", "flags", NULL, NULL}},
    {112, "clock_settime", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"clockid", "tp", NULL, NULL}},
    {404, "clock_settime64", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"clockid", "tp", NULL, NULL}},
    {116, "syslog", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"type", "buf", "len", NULL}},
    {129, "kill", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"pid", "sig", NULL, NULL}},
    {130, "tkill", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"tid", "sig", NULL, NULL}},
    {131, "tgkill", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"tgid", "tid", "sig", NULL}},
    {134, "rt_sigaction", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"sig", "act", "oldact", NULL}},
    {135, "rt_sigprocmask", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"how", "set", "oldset", NULL}},
    {138, "rt_sigqueueinfo", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"tgid", "sig", "info", NULL}},
    {140, "setpriority", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"which", "who", "prio", NULL}},
    {141, "getpriority", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"which", "who", NULL, NULL}},
    {142, "reboot", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"magic1", "magic2", "cmd", "arg"}},
    {143, "setregid", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"rgid", "egid", NULL, NULL}},
    {144, "setgid", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"gid", NULL, NULL, NULL}},
    {145, "setreuid", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"ruid", "euid", NULL, NULL}},
    {146, "setuid", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"uid", NULL, NULL, NULL}},
    {147, "setresuid", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"ruid", "euid", "suid", NULL}},
    {149, "setresgid", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"rgid", "egid", "sgid", NULL}},
    {151, "setfsuid", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"uid", NULL, NULL, NULL}},
    {152, "setfsgid", 0, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"gid", NULL, NULL, NULL}},
    {154, "setpgid", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"pid", "pgid", NULL, NULL}},
    {157, "setsid", 1, {TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {NULL, NULL, NULL, NULL}},
    {159, "setgroups", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"size", "list", NULL, NULL}},
    {161, "sethostname", 0, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"name", "len", NULL, NULL}},
    {162, "setdomainname", 0, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"name", "len", NULL, NULL}},
    {164, "setrlimit", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"resource", "rlim", NULL, NULL}},
    {166, "umask", 1, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"mask", NULL, NULL, NULL}},
    {170, "settimeofday", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"tv", "tz", NULL, NULL}},
    {198, "socket", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"domain", "type", "protocol", NULL}},
    {199, "socketpair", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"domain", "type", "protocol", "sv"}},
    {200, "bind", 0, {TS_ARG_NUM, TS_ARG_SOCKADDR, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "addr", "addrlen", NULL}},
    {201, "listen", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "backlog", NULL, NULL}},
    {202, "accept", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "addr", "addrlen", NULL}},
    {203, "connect", 0, {TS_ARG_NUM, TS_ARG_SOCKADDR, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "addr", "addrlen", NULL}},
    {206, "sendto", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "buf", "len", "flags", "dest_addr", "addrlen"}},
    {207, "recvfrom", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "buf", "len", "flags", "src_addr", "addrlen"}},
    {208, "setsockopt", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "level", "optname", "optval", "optlen", NULL}},
    {210, "shutdown", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "how", NULL, NULL}},
    {211, "sendmsg", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "msg", "flags", NULL}},
    {212, "recvmsg", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "msg", "flags", NULL}},
    {214, "brk", 1, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"addr", NULL, NULL, NULL}},
    {215, "munmap", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"addr", "len", NULL, NULL}},
    {216, "mremap", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"old_addr", "old_len", "new_len", "flags", "new_addr", NULL}},
    {220, "clone", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"flags", "stack", "parent_tid", "child_tid", "tls", NULL}},
    {222, "mmap", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"addr", "len", "prot", "flags", "fd", "offset"}},
    {224, "swapon", 0, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"path", "flags", NULL, NULL}},
    {225, "swapoff", 0, {TS_ARG_STR, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"path", NULL, NULL, NULL}},
    {226, "mprotect", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"addr", "len", "prot", NULL}},
    {233, "madvise", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"addr", "len", "advice", NULL}},
    {242, "accept4", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "addr", "addrlen", "flags"}},
    {260, "wait4", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"pid", "status", "options", "rusage"}},
    {268, "setns", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "nstype", NULL, NULL}},
    {270, "process_vm_readv", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"pid", "local_iov", "liovcnt", "remote_iov", "riovcnt", "flags"}},
    {271, "process_vm_writev", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"pid", "local_iov", "liovcnt", "remote_iov", "riovcnt", "flags"}},
    {272, "kcmp", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"pid1", "pid2", "type", "idx1", "idx2", NULL}},
    {273, "finit_module", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE}, {"fd", "param_values", "flags", NULL}},
    {276, "renameat2", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE}, {"olddfd", "oldpath", "newdfd", "newpath", "flags", NULL}},
    {277, "seccomp", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"operation", "flags", "args", NULL}},
    {278, "getrandom", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"buf", "buflen", "flags", NULL}},
    {279, "memfd_create", 1, {TS_ARG_STR, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"name", "flags", NULL, NULL}},
    {280, "bpf", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE}, {"cmd", "attr", "size", NULL}},
    {282, "userfaultfd", 1, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"flags", NULL, NULL, NULL}},
    {410, "timerfd_gettime64", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"fd", "curr_value", NULL, NULL}},
    {411, "timerfd_settime64", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "flags", "new_value", "old_value"}},
    {412, "utimensat_time64", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM}, {"dfd", "path", "times", "flags"}},
    {424, "pidfd_send_signal", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"pidfd", "sig", "info", "flags"}},
    {425, "io_uring_setup", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"entries", "params", NULL, NULL}},
    {426, "io_uring_enter", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "to_submit", "min_complete", "flags", "sig", "sigsz"}},
    {427, "io_uring_register", 0, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NUM}, {"fd", "opcode", "arg", "nr_args"}},
    {434, "pidfd_open", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"pid", "flags", NULL, NULL}},
    {435, "clone3", 1, {TS_ARG_NUM, TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE}, {"cl_args", "size", NULL, NULL}},
    {437, "openat2", 1, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM}, {"dfd", "path", "how", "size"}},
    {439, "faccessat2", 0, {TS_ARG_NUM, TS_ARG_STR, TS_ARG_NUM, TS_ARG_NUM}, {"dfd", "path", "mode", "flags"}},
    {447, "memfd_secret", 1, {TS_ARG_NUM, TS_ARG_NONE, TS_ARG_NONE, TS_ARG_NONE}, {"flags", NULL, NULL, NULL}},
};
#define TRACE_SYSCALL_TABLE_N ((int)(sizeof(TRACE_SYSCALL_TABLE) / sizeof(TRACE_SYSCALL_TABLE[0])))

static inline const struct trace_syscall_desc *trace_syscall_by_nr(uint32_t nr) {
  int i;
  for (i = 0; i < TRACE_SYSCALL_TABLE_N; i++)
    if ((uint32_t)TRACE_SYSCALL_TABLE[i].nr == nr)
      return &TRACE_SYSCALL_TABLE[i];
  return NULL;
}

static inline const struct trace_syscall_desc *trace_syscall_by_name(const char *name) {
  int i;
  for (i = 0; i < TRACE_SYSCALL_TABLE_N; i++)
    if (!strcmp(TRACE_SYSCALL_TABLE[i].name, name))
      return &TRACE_SYSCALL_TABLE[i];
  return NULL;
}

#endif /* _TRACE_SYSCALL_TABLE_H_ */
