/*
 * trace.h — kpm-trace：prctl 控制通道协议 + 内核模块内部共享声明
 *
 * 通道约定：
 *   用户态 server 调 prctl(TRACE_PRCTL_MAGIC, cmd, p1, p2, p3) 与内核对话。
 *   魔数不匹配的 prctl 调用一律不设 skip_origin、原样放行，与其它已加载 KPM
 *   共存不冲突。
 */

#ifndef _KPM_TRACE_H_
#define _KPM_TRACE_H_

#include <stdint.h>

/* prctl option 魔数：'BTR\0'（Binder TRace）。 */
#define TRACE_PRCTL_MAGIC 0x42545200

/* PING 的应答，证明本 KPM 在。 */
#define TRACE_ACK 0x4B505442L /* 'KPTB' */

/* ---- 子命令（cmd = syscall_argn(args,1)）---- */
#define TRACE_CMD_PING 0        /* -> TRACE_ACK */
#define TRACE_CMD_ATTACH 1      /* p1=uid                       -> 0/-errno */
/* p1=uid；TRACE_DETACH_ALL(0xFFFFFFFF) 表示全部。2026-11 之前用 0 表示全部，跟
 * "追踪 root(uid=0)" 冲突：追 uid=0 的会话退出时 detach(0) 会把别的会话的目标一起清掉。 */
#define TRACE_CMD_DETACH 2      /* p1=uid / TRACE_DETACH_ALL       -> 0 */
#define TRACE_DETACH_ALL 0xFFFFFFFFu
#define TRACE_CMD_LIST_TARGETS 3 /* p1=user_buf(uint32_t[]),p2=max -> 实际目标数 */

/* 关键词过滤：对解出的 interface token 做子串匹配，命中即按 mode 决定丢/留；
 * p2=code 可选叠加"必须还得是这个方法号"（0=不限，匹配任意 code，是老行为）——
 * 一个服务里方法很多时，光按服务名过滤还是会把所有方法都留下来，加上 code 能
 * 精确到"只要这一个方法"。过滤采用黑名单/仅显示两种模式，放在内核侧、事件产生的源头
 * 就做掉，不占环形队列带宽。
 * ⚠ code 过滤只对 CALL_OUT/CALL_IN 有效（这两种事件的 code 是真实方法号）；
 * REPLY_IN/REPLY_OUT 本身不带有意义的 code（binder 回复不重复方法号），所以
 * 配对不上的回复在过滤开着时一律交给 server 端的静默丢弃逻辑处理（见
 * server/src/pairing.c 的 g_filter_active），不是在内核里对回复做 code 判断。 */
#define TRACE_CMD_FILTER_ADD 10   /* p1=user keyword ptr(以NUL结尾), p2=code(0=不限) -> 0/-errno */
#define TRACE_CMD_FILTER_CLEAR 11 /* -> 0 */
#define TRACE_CMD_FILTER_MODE 12  /* p1=TRACE_FILTER_MODE_*         -> 0/-errno */

#define TRACE_FILTER_MODE_BLACKLIST 0 /* 命中关键词的事件被丢弃（默认） */
#define TRACE_FILTER_MODE_ONLY 1      /* 只保留命中关键词的事件；一个关键词都没加时不丢弃任何事件 */

/* 内部/外部过滤：跟同一 uid 下别的进程（比如自己 fork 出来的子进程/isolated 进程）
 * 通信的 binder 事件，跟真正对外部服务的通信分开看。判定依据是 binder 驱动填的
 * `sender_euid`（内核验证过、不可伪造），跟关键词过滤是两个独立维度，AND 关系
 * 叠加，不是互相替代。
 *
 * 分工（2026-11 调整）：
 *   - 内核侧过滤 `CALL_IN`（读 `sender_euid`）和 `REPLY_OUT`（借用同一线程上一次
 *     `CALL_IN` 记录的发起方 uid，binder 线程模型保证"处理被调用"和"回复"是同一
 *     个 tid，见 trace_binder.c 的 lastcaller 缓存）。
 *   - `CALL_OUT`/`REPLY_IN` 交给 server：发起调用那一刻只有本地 handle，对方是谁要等
 *     `REPLY_IN` 带回 `sender_euid` 才知道。所以内核**不再丢弃** `REPLY_IN`（事件里
 *     带上 sender_euid），server 把 `CALL_OUT` 暂存到回复到达，再决定这一对是显示
 *     还是一起丢掉。单向调用（`TF_ONE_WAY`）永远没有回复，仍然无法判断，照常显示。 */
#define TRACE_CMD_FILTER_EXTERNAL_ONLY 13 /* p1=0/1（关/开） -> 0/-errno */

/* 进程（tgid）白名单：uid 命中之后再按 tgid 收窄一次。表为空时不生效（老行为：
 * 同 uid 的所有进程都追踪）；表非空时只有 tgid 在表里的进程产生 binder/syscall
 * 事件。用途：追踪 uid=0/1000 这类大量系统进程共享的 uid 时，只看指定进程，不被
 * netd/vold/system_server 的流量淹没。只做精确 tgid 匹配，不自动包含子进程（内核
 * 侧没有 fork 传播，子进程要看就把它的 pid 也加进来）。 */
#define TRACE_CMD_PID_ADD 14   /* p1=tgid -> 0/-errno */
#define TRACE_CMD_PID_CLEAR 15 /* -> 0 */
#define TRACE_CMD_PID_DEL 16   /* p1=tgid -> 0/-ENOENT（server 退出时只撤自己加的，不清别的会话的） */

#define TRACE_CMD_POLL_EVENT 50 /* p1=user_event_buf             -> 1/0/-errno */
#define TRACE_CMD_STATUS 51     /* p1=user_status_buf             -> 0/-errno */
/* 批量取事件：一次 prctl 最多取 p2 条，连续写到 p1 指向的 struct trace_event 数组。
 * 返回实际取到的条数（0=队列空）或 -errno。单条 POLL_EVENT 保留做兼容。 */
#define TRACE_CMD_POLL_BATCH 52 /* p1=user_event_array, p2=max -> n/-errno */

/* 硬件读写观察点（Phase 2）。命中语义是"只记录+
 * 自动继续"，不冻结线程；"自动继续"内部仍然要走 disable→单步→re-arm（真机验证过
 * 不跨越会在同一 PC 上重复触发，见 trace_hwbp.c 文件头）。
 *
 * 虚拟地址只在某一个具体进程里有意义，所以 SET 必须带 pid。perf 硬件断点是
 * **按线程**挂的（register_user_hw_breakpoint 绑定一个 task_struct），只挂主线程
 * 会漏掉进程里已经存在的其它线程，所以 p2 的高 32 位可以带 tid：
 *   p2 = ((uint64_t)tid << 32) | (uint32_t)pid    tid=0 表示 tid=pid（只挂主线程，老行为）
 * server 枚举 /proc/<pid>/task/ 把每个线程都 SET 一遍；同一个 (addr,pid) 在内核里
 * 算一个逻辑观察点（占一个配额），每个线程一条物理注册。注册之后新建的线程靠
 * inherit=1 从创建它的线程继承。DEL/CLEAR 按 (addr,pid) 一次删掉所有线程上的注册。 */
#define TRACE_CMD_HWBP_SET_WP 20 /* p1=addr, p2=(tid<<32)|pid, p3=(len<<4)|rw -> 0/-errno */
#define TRACE_CMD_HWBP_DEL_WP 21 /* p1=addr, p2=pid（删该进程所有线程上的这个观察点） -> 0/-errno */
#define TRACE_CMD_HWBP_CLEAR 22  /* -> 0 */

/* 执行断点（区别于上面的读写观察点）：命中语义同观察点，只记录+自动继续。
 * p3=mode 选机制：
 *   TRACE_BP_MODE_HW（默认）：HW_BREAKPOINT_X，寄存器级，独立的执行断点槽位表
 *     （ARM64 执行断点/数据观察点是两个独立的物理寄存器银行），跨越逻辑跟观察点共用。
 *     同样按线程挂，p2 编码同 HWBP_SET_WP。
 *   TRACE_BP_MODE_SW：BRK 指令 patch，见 trace_swbp.c。改的是进程共享的代码页，
 *     天然覆盖所有线程，忽略 p2 的 tid 部分。 */
#define TRACE_CMD_BP_SET 23   /* p1=addr, p2=(tid<<32)|pid, p3=mode(TRACE_BP_MODE_*) -> 0/-errno */
#define TRACE_CMD_BP_DEL 24   /* p1=addr, p2=pid                          -> 0/-errno */
#define TRACE_CMD_BP_CLEAR 25 /* 清空 hw+sw 全部执行断点                   -> 0 */
/* 每个逻辑断点（addr+pid）的累计计数，用来判断"硬件触发了但没上报"发生在哪一段。
 * p1=用户 struct trace_bp_stat 数组，p2=max；返回写入条数。hits 在每次硬件命中时 +1，
 * reported 是实际 push 进队列的次数，suppressed 是命中被当成重投递/过滤掉的次数，
 * rearm_fail 是单步后重新安装硬件断点失败的次数。seq 是原子分配的命中序号，多线程
 * 下事件到达可能乱序，不能用 seq 跳跃判断丢报；真正的 missing 用
 * hits - reported - suppressed - filtered 计算。 */
#define TRACE_CMD_BP_STATS 26
#define TRACE_MAX_BP_STATS 16
struct trace_bp_stat {
  uint64_t addr;
  int32_t pid;
  uint32_t is_exec; /* 0=数据观察点 1=执行断点 */
  uint32_t rw;      /* 观察点方向；执行断点为 HW_BREAKPOINT_X */
  uint32_t seq;     /* 硬件命中序号（含未上报的命中） */
  uint32_t hits;
  uint32_t reported;
  uint32_t suppressed;
  uint32_t rearm_fail;
  uint32_t filtered; /* 被 deferred/条件表达式挡掉、没有生成事件的命中 */
};

/* 条件断点：命中时在异常上下文里用寄存器值求值（只碰 pt_regs，不碰用户内存）。
 * 先在 SET 时带 TRACE_BP_DEFER 注册（不生成事件），再用本命令挂条件并解除 defer，
 * 避免"注册完成到条件生效"之间的一小段窗口误报。p1=用户态 struct trace_bp_cond*，
 * p2=sizeof。返回 0/-ENOENT（没有对应的 addr+pid 断点）。 */
#define TRACE_CMD_BP_COND 27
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
  uint32_t is_exec; /* 1=执行断点 0=观察点 */
  uint32_t rw;      /* 观察点方向（R/W/RW）；执行断点忽略 */
  uint32_t reg;     /* 0..30=x0..x30，TRACE_COND_REG_SP/PC */
  uint32_t width;   /* 32 或 64（w 寄存器按 32 位比较） */
  uint32_t op;      /* TRACE_COND_OP_* */
  uint64_t mask;    /* 先 & mask 再比较；0 按全 1 处理 */
  uint64_t value;
};

/* 寄存器快照采集开关（--regs / --mem-read 打开）。打开后 HWBP/SWBP 事件把
 * struct trace_reg_snapshot 放进 payload，payload_len=sizeof，并在事件 flags 里
 * 置 TRACE_HWBP_FLAG_REGS。默认关：热观察点每次命中多拷 264B 不值得。 */
#define TRACE_CMD_SET_REG_CAPTURE 28 /* p1=0/1 -> 0 */
/* 回收已退出/已被复用的任务在 g_reg/g_swbp 里的注册（不碰存活任务，不需要 -R）。
 * server 启动时调用一次；返回回收条数。 */
#define TRACE_CMD_REAP_DEAD 29
#define TRACE_HWBP_FLAG_REGS 0x100u
struct trace_reg_snapshot {
  uint64_t x[31]; /* x0..x30（x29=fp，x30=lr） */
  uint64_t sp;
  uint64_t pc;
};

#define TRACE_BP_MODE_HW 0
#define TRACE_BP_MODE_SW 1
/* 跟 mode 一起按位 OR 进 SET 的 p3：先注册但暂不生成事件，等 BP_COND 到达。 */
#define TRACE_BP_DEFER 0x100u
/* 同上，bit9：这次 SET 是"新会话/新一次设置"，把该逻辑断点残留的 cond/deferred/
 * seq/hits/filtered 全部清零。server 对每个 -e/-w 条目的第一个线程带这个标志，
 * 避免上一次会话被 kill -9 留下的条件继续过滤新会话。 */
#define TRACE_BP_RESET 0x200u

/* 通用 syscall 追踪（Phase 3）。跟 binder 追踪
 * 共享同一套 uid 目标表——这里只控制"编译进内核的固定表里，哪些 syscall 当前处于
 * 开启状态"，不是任意 syscall 号都能加：只有 trace_syscall.c::g_table[] 里登记过
 * 的才认（nr 不在表里返回 -ENOENT），这是刻意的范围限制（config 表驱动、不是
 * kallsyms 动态挂任意函数），细节见 trace_syscall.c 文件头注释。 */
#define TRACE_CMD_SYSCALL_ENABLE 30  /* p1=nr（必须是表里已登记的 syscall 号）-> 0/-errno */
#define TRACE_CMD_SYSCALL_DISABLE 31 /* p1=nr                                -> 0/-errno */
#define TRACE_CMD_SYSCALL_CLEAR 32   /* 全部关闭                              -> 0 */

/* 事件类型：都是站在"被追踪进程"角度描述的方向。 */
#define TRACE_EV_NONE 0
#define TRACE_EV_CALL_OUT 1  /* 本进程发起调用：写 BC_TRANSACTION */
#define TRACE_EV_REPLY_IN 2  /* 收到自己发起调用的回复：读 BR_REPLY */
#define TRACE_EV_CALL_IN 3   /* 收到别人发起的调用：读 BR_TRANSACTION */
#define TRACE_EV_REPLY_OUT 4 /* 回复别人的调用：写 BC_REPLY */
#define TRACE_EV_HWBP_HIT 5  /* 硬件读写观察点命中 */
#define TRACE_EV_SYSCALL 6   /* 通用 syscall 追踪命中（Phase 3） */
/* 自己发起的调用以失败告终：读到 BR_DEAD_REPLY/BR_FAILED_REPLY/BR_FROZEN_REPLY
 * （对端进程已死/事务失败/对端被冻结）。code 存的是那个 BR_* 命令值，server 用它
 * 跟挂起的 CALL_OUT 配对并显示失败原因——不发这个事件的话，失败的调用只有 "->"
 * 没有 "<-"，server 的挂起表里还会留一条永远配不上的残项。 */
#define TRACE_EV_REPLY_ERR 7
/* execve/execveat 入口通知（2026-12）：即使没有 -c execve 也会发，server 用它
 * 在目标 exec 后把旧地址断点删掉、等新镜像起来按 模块+偏移 重新解析并设置。
 * payload 是 exec 路径（NUL 结尾，可能截断）。 */
#define TRACE_EV_EXEC 8

#define TRACE_TOKEN_MAX 64
/* binder parcel 预览上限。512B 够看完多数 AIDL 请求和中小型回复；更大的照样截断并
 * 标记 truncated。syscall 事件复用这块内存放 2 个字符串参数，各 256B。 */
#define TRACE_PAYLOAD_MAX 512
#define TRACE_SYS_STR_SLOT 256

/* 单向标记，对应 binder_transaction_data.flags 里的 TF_ONE_WAY 位 (0x01)。 */
#define TRACE_TF_ONE_WAY 0x01u

/* HWBP_HIT 事件 code 字段：1/2/3/4 是 HW_BREAKPOINT_R/W/RW/X（跟 trace_hwbp.h 的
 * enum 数值一致，直接复用，不需要转换）；5 是软件 BRK 断点，硬件枚举里没有这个
 * 值，专门另分配一个不冲突的数字。 */
#define TRACE_BP_CODE_SW 5u

struct trace_event {
  uint32_t kind; /* TRACE_EV_* */
  uint32_t uid;
  int32_t pid; /* tgid */
  int32_t tid;
  uint64_t ts_ns;
  /* CALL_OUT 存 target.handle（远端对象句柄）；CALL_IN 存 target.ptr（本地对象
   * 指针/cookie，driver 填的是 ptr 不是 handle，两者含义不同不能混用同一字段读法，
   * 见 trace_binder.c::emit_txn_event）；HWBP_HIT 存被监视的地址；REPLY_* 不携带
   * 有效值。 */
  uint64_t handle;
  /* binder 事件：AIDL 方法 code。HWBP_HIT：HW_BREAKPOINT_R/W/RW（命中的是哪种
   * 观察点，不区分本次具体是读还是写——RW 观察点想分清读写需要注册两个独立的
   * R-only/W-only 观察点）；命中的是执行断点时为 HW_BREAKPOINT_X(4)
   * （硬件执行断点）或 TRACE_BP_CODE_SW(5)（软件 BRK 断点），server 端按这个区分
   * 渲染成"观察点"还是"断点"。 */
  uint32_t code;
  /* binder 事件：TF_ONE_WAY 等 flags 位。HWBP_HIT：观察点长度（1/2/4/8 字节）。 */
  uint32_t flags;
  uint32_t data_size;   /* parcel 完整大小（可能超过下面捕获的预览）；HWBP_HIT 不使用 */
  uint32_t payload_len; /* payload[] 里实际有效的字节数；HWBP_HIT 不使用 */
  uint32_t truncated;   /* 1 = payload 被截断（超出 TRACE_PAYLOAD_MAX）；HWBP_HIT 不使用 */
  /* HWBP_HIT 专用：命中时的寄存器快照，只在异常上下文同步读、不碰用户内存。
   * pc=触发指令地址，sp=栈指针，fp=x29 帧指针——server 端拿 fp/pc 用
   * process_vm_readv 在用户态做帧指针链式回溯，内核不碰用户内存（异常上下文不能做
   * copy_from_user）。binder 事件
   * 不使用，恒为 0。 */
  uint64_t pc;
  uint64_t sp;
  uint64_t fp;
  /* HWBP_HIT：sys_args[0] = 命中时的 LR(x30)。断点下在函数入口时，直接调用者的返回
   * 地址还在 LR 里、没有压栈，帧指针回溯会跳过它。
   * HWBP_HIT 诊断：[1]=该逻辑断点的命中序号 seq、[2]=当前 suppressed（同指令重投递，
   * 认出后不重复上报）、[3]=当前 rearm_fail（单步后重新安装失败次数）、
   * [4]=模块全局命中序号（跨断点单调递增，server 打印 gseq，用来在会话内钉顺序）。
   * SYSCALL 事件专用：数值型参数原始值（哪个槽位对应哪个语义由 trace_syscall.c 的
   * g_table[]/server 端镜像表 arg_kind[] 描述，按声明顺序消费——kernel/server 两边
   * 各自维护一份同顺序的表，见 trace_syscall.c 文件头注释）。其它事件不使用，恒为 0。 */
  uint64_t sys_args[6]; /* 最多 6 个数值参数（arm64 系统调用 x0–x5） */
  /* binder 事件：driver 填的发送方信息（binder_transaction_data.sender_pid/
   * sender_euid，内核验证过、不可伪造）。CALL_IN/REPLY_IN 有效；同步调用的 CALL_IN
   * 才有 sender_pid（单向调用和回复里 driver 填 0）。CALL_OUT/REPLY_OUT 恒为 0。
   * server 用 REPLY_IN 的 sender_euid 补齐 -x 对 CALL_OUT 方向的内外判断。 */
  int32_t sender_pid;
  uint32_t sender_euid;
  char token[TRACE_TOKEN_MAX]; /* 解出的 interface token，取不到则空串；HWBP_HIT/SYSCALL 不使用 */
  /* binder：parcel 原始字节预览（从 parcel 偏移 0 开始）。SYSCALL：复用同一块内存装
   * 最多 2 个参数，每个固定 TRACE_SYS_STR_SLOT 字节槽位，按 arg_kind[] 里非 NUM 参数
   * （STR/ARGV/SOCKADDR）出现的顺序摆放，格式见 trace_syscall.c。HWBP_HIT：置了
   * TRACE_HWBP_FLAG_REGS 时放 struct trace_reg_snapshot（否则不使用）。 */
  uint8_t payload[TRACE_PAYLOAD_MAX];
};

/* POLL_EVENT / STATUS 用的丢弃计数，跟 status 一起给 kpmctl 展示。 */
struct trace_status {
  uint32_t target_count;
  uint32_t event_overflow; /* 环形队列因满/抢锁失败丢弃的事件数 */
  uint32_t targets[16];    /* 当前登记的 uid，最多展示 16 个 */
  uint32_t filter_count;
  uint32_t filter_mode; /* TRACE_FILTER_MODE_* */
  uint32_t wp_count;    /* 当前已注册的硬件观察点数 */
  uint32_t syscall_enabled_count;
  uint32_t syscall_enabled_nrs[16]; /* 当前开启的 syscall 号，最多展示 16 个 */
  uint32_t filter_external_only; /* TRACE_CMD_FILTER_EXTERNAL_ONLY 当前是否开启 */
  uint32_t bp_hw_count; /* 当前已注册的硬件执行断点数 */
  uint32_t bp_sw_count; /* 当前已注册的软件执行断点数 */
  uint32_t ring_capacity; /* 环形队列槽数（vmalloc 成功时为大容量，失败退回静态小队列） */
  uint32_t ring_used;     /* 当前队列里积压的事件数 */
  uint32_t pid_filter_count; /* TRACE_CMD_PID_ADD 登记的 tgid 数（0=不按进程收窄） */
  uint32_t wp_task_regs;  /* 观察点+硬件执行断点的按线程物理注册总数 */
};

/* ============================================================
 *  内核模块内部共享声明
 * ============================================================ */

/* trace_event.c：命中事件环形队列。 */
int trace_event_push(const struct trace_event *ev);
long trace_event_poll(void *user_event_buf);
void trace_event_reset(void);
uint32_t trace_event_overflow_count(void);
long trace_event_poll_batch(void *user_event_array, unsigned long max);
void trace_event_install(void);   /* 分配大容量队列（模块加载时一次性，不在热路径） */
void trace_event_uninstall(void);
uint32_t trace_event_capacity(void);
uint32_t trace_event_used(void);

/* trace_session.c：追踪目标（uid 表）+ 命令分发。 */
int trace_target_add(uint32_t uid);
int trace_target_del(uint32_t uid);  /* uid==TRACE_DETACH_ALL 清空全部 */
int trace_target_is_traced(uint32_t uid);
int trace_target_list(uint32_t *out, int max);
int trace_target_count(void);
/* tgid 白名单，见 TRACE_CMD_PID_ADD。只约束跟登记进程同 uid 的事件；表为空或表里
 * 没有这个 uid 的记录时恒返回 1。 */
int trace_pid_filter_ok(uint32_t uid, int32_t tgid);
int trace_pid_filter_count(void);

/* trace_session.c：关键词过滤表（跟目标表共享同一个文件/同一把锁，都是低频写的
 * 会话配置状态）。trace_filter_match 在 trace_binder.c 的 emit 路径上调用，返回
 * 1=保留该事件，0=按当前 mode 丢弃。 */
int trace_filter_add(const char *user_pattern, uint32_t code); /* 实际是用户态指针，trace.h 不依赖 compiler.h 的 __user 注解；code=0 表示不限方法号 */
int trace_filter_clear(void);
int trace_filter_set_mode(uint32_t mode);
int trace_filter_match(const char *token, uint32_t code);

/* 内部/外部过滤开关，见 TRACE_CMD_FILTER_EXTERNAL_ONLY 的详细注释。判断逻辑本身
 * （读 sender_euid/lastcaller 推导）在 trace_binder.c，这里只是全局开关的存取。 */
int trace_filter_set_external_only(int on);
int trace_filter_external_only(void);

long trace_dispatch(unsigned long cmd, unsigned long p1, unsigned long p2, unsigned long p3);

/* trace_binder.c：ioctl(BINDER_WRITE_READ) 拦截逻辑。 */
void trace_binder_install(void); /* 解析所需内核符号，不装 hook（hook 装在 trace_hook.c） */
void trace_binder_before(void *hook_fargs, void *udata);
void trace_binder_after(void *hook_fargs, void *udata);

/* trace_parcel.c：parcel 里的 interface token 解码。 */
int trace_extract_interface_token(const uint8_t *kbuf, uint32_t len, char *out, uint32_t outsz);

/* trace_session.c：--regs/--mem-read 的全局开关 + 跨断点全局命中序号。 */
extern volatile int trace_reg_capture;
uint32_t trace_next_hit_seq(void);

/* trace_hwbp.c：硬件读写观察点。install 解析 register/unregister_user_hw_breakpoint
 * 符号；set/del/clear 是 prctl 分发的命令实现；uninstall 在 KPM 卸载时清空所有已注册
 * 观察点。命中不冻结线程，overflow handler 里直接生成 TRACE_EV_HWBP_HIT 事件。 */
void trace_hwbp_install(void);
void trace_hwbp_uninstall(void);
long trace_hwbp_set_wp(unsigned long addr, int pid, int tid, int len, int rw, int defer, int reset);
long trace_hwbp_del_wp(unsigned long addr, int pid);
void trace_hwbp_clear(void);
uint32_t trace_hwbp_count(void);
/* 硬件执行断点：跟上面的读写观察点是各自独立的槽位表（ARM64 执行断点/数据观察点
 * 是两个独立的物理寄存器银行，不共用配额），但复用同一套单步跨越基础设施
 * （g_step[]/step_hook/pin_cpu 等，本来就是"disable→单步→re-arm"这个通用操作，
 * 跟具体是哪张表无关），命中匹配方式按 pc 不按 bp 指针，见 trace_hwbp.c 文件头。 */
long trace_hwbp_set_bp(unsigned long addr, int pid, int tid, int defer, int reset);
uint32_t trace_hwbp_task_regs(void);
long trace_hwbp_del_bp(unsigned long addr, int pid);
void trace_hwbp_clear_bp(void);
uint32_t trace_hwbp_bp_count(void);
int trace_hwbp_stats(struct trace_bp_stat *out, int max);
long trace_hwbp_set_cond(const struct trace_bp_cond *c);
int trace_hwbp_reap_dead(void);

/* trace_swbp.c：软件执行断点（BRK 指令 patch）。跟硬件断点是同一个 TRACE_CMD_BP_*
 * 命令族的另一种 mode，各自独立的槽位表，DEL/CLEAR 需要知道原先是哪种 mode 注册的
 * 才能路由到对的实现——trace_session.c 里两种都试一遍即可（各自只认自己表里的
 * addr+pid，不会误删对方的）。 */
void trace_swbp_install(void);
void trace_swbp_uninstall(void);
long trace_swbp_set_bp(unsigned long addr, int pid, int defer, int reset);
long trace_swbp_del_bp(unsigned long addr, int pid);
void trace_swbp_clear(void);
uint32_t trace_swbp_count(void);
int trace_swbp_stats(struct trace_bp_stat *out, int max);
long trace_swbp_set_cond(const struct trace_bp_cond *c);
int trace_swbp_reap_dead(void);

/* trace_syscall.c：通用 syscall 追踪（Phase 3，★ KPM hook 耦合层，用 hook_syscalln）。
 * config 表驱动，install 时把表里登记的全部 syscall 无条件 hook 好（哪个都不会漏），
 * 运行时靠 enable/disable 切换的是"要不要真的生成事件"，不动态增删 hook——避免
 * 运行时 hook_syscalln/unhook_syscalln 的额外复杂度，见 trace_syscall.c 文件头。 */
void trace_syscall_install(void);
void trace_syscall_uninstall(void);
long trace_syscall_enable(uint32_t nr);  /* nr 不在表里 -> -ENOENT */
long trace_syscall_disable(uint32_t nr);
void trace_syscall_clear(void);
int trace_syscall_enabled_list(uint32_t *out, int max);
int trace_syscall_enabled_count(void);

/* trace_ptrace.c / trace_perf.c：反反硬件断点检测（★ KPM hook 耦合层，用
 * hook_syscalln）。只虚拟化已追踪 uid 的线程/进程，其它一律放行。 */
void trace_ptrace_install(void);
void trace_ptrace_uninstall(void);
void trace_perf_install(void);
void trace_perf_uninstall(void);

/* trace_hook.c：唯一碰 KPM hook API 的文件（binder/控制通道两个 hook）。
 * trace_ptrace.c/trace_perf.c 各自管自己的 hook 安装/卸载，不经过这里——它们跟
 * binder hook 不共享同一套分发逻辑，混在一个文件里没有实际解耦收益。 */
void trace_hook_install(void);
void trace_hook_uninstall(void);

/* 模块生命周期（main.c 调用）。 */
void trace_install(void);
void trace_uninstall(void);

#endif /* _KPM_TRACE_H_ */
