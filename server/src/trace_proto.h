/*
 * trace_proto.h — server 侧的协议镜像
 *
 * 内核那份权威定义在 kpm/src/trace.h（纯 stdint 类型、不依赖任何 KPM 头，本可以直接
 * 两边共用，但两侧各自维护一份，改协议格式的
 * 同一次改动里手动把两份都改掉，避免以后内核目录结构变动时 server 的构建被动牵连）。
 * 字段必须和 kpm/src/trace.h 逐字节对齐，改一边记得改另一边。
 */

#ifndef _TRACE_PROTO_H_
#define _TRACE_PROTO_H_

#include <stdint.h>

#define TRACE_PRCTL_MAGIC 0x42545200
#define TRACE_ACK 0x4B505442L

#define TRACE_CMD_PING 0
#define TRACE_CMD_ATTACH 1
#define TRACE_CMD_DETACH 2
#define TRACE_DETACH_ALL 0xFFFFFFFFu /* DETACH 的 p1 取这个值表示全部；uid=0 就是 root 本身 */
#define TRACE_CMD_LIST_TARGETS 3
/* p2=方法号（AIDL method code，0=不限），可选叠加在关键词子串匹配上，精确锁定
 * "这个服务的这一个方法"——见 kpm/src/trace.h 的详细注释。 */
#define TRACE_CMD_FILTER_ADD 10
#define TRACE_CMD_FILTER_CLEAR 11
#define TRACE_CMD_FILTER_MODE 12
#define TRACE_FILTER_MODE_BLACKLIST 0
#define TRACE_FILTER_MODE_ONLY 1

/* 内部/外部过滤：只能覆盖 CALL_IN/REPLY_IN/REPLY_OUT 三个方向，CALL_OUT（自己主动
 * 发起调用）在发起的那一刻还不知道对方是谁，不受影响、永远会打印——binder 协议
 * 本身的信息不对称，不是实现偷懒，详见 kpm/src/trace.h 的注释。 */
#define TRACE_CMD_FILTER_EXTERNAL_ONLY 13

/* 进程（tgid）白名单：uid 命中后再按 tgid 收窄，表空时不生效。见 kpm/src/trace.h。 */
#define TRACE_CMD_PID_ADD 14
#define TRACE_CMD_PID_CLEAR 15
#define TRACE_CMD_PID_DEL 16

/* 硬件读写观察点，见 kpm/src/trace.h 里对应命令的详细注释。SET 的 p2 =
 * ((uint64_t)tid << 32) | pid（tid=0 表示主线程），server 逐线程 SET 一遍；DEL 的
 * p2 只要 pid，一次删掉所有线程上的注册。 */
#define TRACE_CMD_HWBP_SET_WP 20
#define TRACE_CMD_HWBP_DEL_WP 21
#define TRACE_CMD_HWBP_CLEAR 22

/* 执行断点（区别于上面的读写观察点），p3=mode 选机制，见 kpm/src/trace.h 的详细
 * 注释（inherit=1 时子线程命中是独立子 perf_event，硬件断点按 pc 而非 bp 指针匹配）。 */
#define TRACE_CMD_BP_SET 23
#define TRACE_CMD_BP_DEL 24
#define TRACE_CMD_BP_CLEAR 25
#define TRACE_CMD_BP_STATS 26 /* p1=struct trace_bp_stat[], p2=max -> n */
#define TRACE_MAX_BP_STATS 16

#define TRACE_BP_MODE_HW 0
#define TRACE_BP_MODE_SW 1

/* 通用 syscall 追踪（Phase 3）。nr 必须是内核 trace_syscall.c::g_table[] 里登记过的
 * syscall 号，见 trace_syscall_table.h 的镜像表——不是任意 syscall 号都能开。 */
#define TRACE_CMD_SYSCALL_ENABLE 30
#define TRACE_CMD_SYSCALL_DISABLE 31
#define TRACE_CMD_SYSCALL_CLEAR 32

#define TRACE_CMD_POLL_EVENT 50
#define TRACE_CMD_STATUS 51
#define TRACE_CMD_POLL_BATCH 52 /* p1=struct trace_event[] 用户缓冲, p2=max -> 取到的条数 */

#define TRACE_EV_NONE 0
#define TRACE_EV_CALL_OUT 1
#define TRACE_EV_REPLY_IN 2
#define TRACE_EV_CALL_IN 3
#define TRACE_EV_REPLY_OUT 4
#define TRACE_EV_HWBP_HIT 5
#define TRACE_EV_SYSCALL 6
#define TRACE_EV_REPLY_ERR 7 /* 自己发起的同步调用失败：code = BR_DEAD_REPLY/FAILED_REPLY/FROZEN_REPLY */
#define TRACE_EV_EXEC 8      /* execve/execveat 入口通知；payload=路径字符串 */

#define TRACE_TOKEN_MAX 64
#define TRACE_PAYLOAD_MAX 512
#define TRACE_SYS_STR_SLOT 256 /* syscall 事件 payload 里每个非数值参数的槽位大小 */

/* REPLY_ERR 事件 code 字段的取值（binder uapi 的 BR_* 命令值）。 */
#define TRACE_BR_DEAD_REPLY 0x00007205u
#define TRACE_BR_FAILED_REPLY 0x00007211u
#define TRACE_BR_FROZEN_REPLY 0x00007212u

#define TRACE_TF_ONE_WAY 0x01u
#define TRACE_TF_STATUS_CODE 0x08u /* 回复 parcel 只有一个 int32 status_t（不是正常的 AIDL 回复） */

/* HWBP_HIT 事件 code 字段：1/2/3/4=HW_BREAKPOINT_R/W/RW/X，5=软件 BRK 断点。 */
#define TRACE_BP_CODE_SW 5u

/* HW_BREAKPOINT_* 跟内核 trace_hwbp.h 里的枚举值必须一致（perf_event uapi 稳定值，
 * 不是我们自己定的）。server 端下发 SET_WP 时用它拼 p3 的 rw 半字节。 */
#define TRACE_HW_BREAKPOINT_R 1
#define TRACE_HW_BREAKPOINT_W 2
#define TRACE_HW_BREAKPOINT_RW 3
#define TRACE_HW_BREAKPOINT_X 4 /* 硬件执行断点，HWBP_HIT 事件 code 字段的取值之一 */

struct trace_event {
  uint32_t kind;
  uint32_t uid;
  int32_t pid;
  int32_t tid;
  uint64_t ts_ns;
  /* CALL_OUT=远端 handle，CALL_IN=本地对象 ptr/cookie，HWBP_HIT=被监视地址，
   * REPLY_* 无效。 */
  uint64_t handle;
  /* binder：AIDL 方法 code。HWBP_HIT：HW_BREAKPOINT_R/W/RW。 */
  uint32_t code;
  /* binder：TF_ONE_WAY 等 flags 位。HWBP_HIT：观察点长度（字节）。 */
  uint32_t flags;
  uint32_t data_size;
  uint32_t payload_len;
  uint32_t truncated;
  /* HWBP_HIT 专用寄存器快照：pc=命中指令地址，sp=栈指针，fp=x29 帧指针。
   * server 端拿 fp/pc 配合 process_vm_readv 在用户态做帧指针链式回溯（内核侧异常
   * 上下文不碰用户内存，见 kpm/src/trace.h）。binder 事件不使用。 */
  uint64_t pc;
  uint64_t sp;
  uint64_t fp;
  /* HWBP_HIT：sys_args[0] = 命中时的 LR(x30)。
   * SYSCALL 事件专用：数值型参数原始值，顺序跟 trace_syscall_table.h 的 arg_kind[]
   * 按声明顺序一一对应（跳过 STR 槽位）。其它事件不使用，恒为 0。 */
  uint64_t sys_args[6];
  /* binder：driver 填的发送方 pid/euid。CALL_IN/REPLY_IN 有效，同步 CALL_IN 才有 pid。 */
  int32_t sender_pid;
  uint32_t sender_euid;
  char token[TRACE_TOKEN_MAX];
  /* binder：parcel 原始字节预览（从偏移 0 开始）。SYSCALL：复用同一块内存装最多 2 个
   * 非数值参数，每个固定 TRACE_SYS_STR_SLOT 字节槽位，按 arg_kind[] 里非 NUM 参数出现
   * 顺序摆放（STR=NUL 结尾字符串，ARGV=NUL 分隔列表，SOCKADDR=u16 长度+原始字节）。 */
  uint8_t payload[TRACE_PAYLOAD_MAX];
};

/* 跟 kpm/src/trace.h 的 struct trace_bp_stat 逐字节一致。 */
struct trace_bp_stat {
  uint64_t addr;
  int32_t pid;
  uint32_t is_exec;
  uint32_t rw;
  uint32_t seq;
  uint32_t hits;
  uint32_t reported;
  uint32_t suppressed;
  uint32_t rearm_fail;
  uint32_t filtered;
};

#define TRACE_CMD_BP_COND 27
#define TRACE_CMD_SET_REG_CAPTURE 28
#define TRACE_CMD_REAP_DEAD 29
#define TRACE_COND_OP_EQ 0
#define TRACE_COND_OP_NE 1
#define TRACE_COND_OP_GT 2
#define TRACE_COND_OP_LT 3
#define TRACE_COND_OP_GE 4
#define TRACE_COND_OP_LE 5
#define TRACE_COND_REG_SP 31
#define TRACE_COND_REG_PC 32
struct trace_bp_cond {
  uint64_t addr;
  int32_t pid;
  uint32_t is_exec;
  uint32_t rw;
  uint32_t reg;
  uint32_t width;
  uint32_t op;
  uint64_t mask;
  uint64_t value;
};

#define TRACE_HWBP_FLAG_REGS 0x100u
struct trace_reg_snapshot {
  uint64_t x[31];
  uint64_t sp;
  uint64_t pc;
};
#define TRACE_BP_DEFER 0x100u
#define TRACE_BP_RESET 0x200u

struct trace_status {
  uint32_t target_count;
  uint32_t event_overflow;
  uint32_t targets[16];
  uint32_t filter_count;
  uint32_t filter_mode;
  uint32_t wp_count;
  uint32_t syscall_enabled_count;
  uint32_t syscall_enabled_nrs[16];
  uint32_t filter_external_only;
  uint32_t bp_hw_count;
  uint32_t bp_sw_count;
  uint32_t ring_capacity;
  uint32_t ring_used;
  uint32_t pid_filter_count;
  uint32_t wp_task_regs;
};

#endif /* _TRACE_PROTO_H_ */
