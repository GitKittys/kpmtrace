# prctl 协议

`server` 通过 `prctl(TRACE_PRCTL_MAGIC, cmd, p1, p2, p3)` 与内核模块通信。
魔数不匹配的调用一律不设 `skip_origin`、原样放行，不影响其它已加载 KPM。

权威定义：`kpm/src/trace.h`（内核）、`server/src/trace_proto.h`（server 镜像，
字段需逐字节对齐）。改协议的同一次改动要把两边一起改。

```
TRACE_PRCTL_MAGIC = 0x42545200   ('BTR\0')
TRACE_ACK         = 0x4B505442   ('KPTB'，PING 的应答)
```

## 命令表

| cmd | 名称 | p1 | p2 | p3 | 返回 |
|---|---|---|---|---|---|
| 0 | `PING` | — | — | — | `TRACE_ACK` |
| 1 | `ATTACH` | uid | — | — | 0/-errno |
| 2 | `DETACH` | uid（`0xFFFFFFFF`=全部；2026-11 之前是 0=全部，跟追踪 root 冲突） | — | — | 0 |
| 3 | `LIST_TARGETS` | `uint32_t[]` 用户缓冲 | max | — | 实际目标数 |
| 10 | `FILTER_ADD` | 关键词指针（NUL 结尾） | 方法号（0=不限） | — | 0/-errno |
| 11 | `FILTER_CLEAR` | — | — | — | 0 |
| 12 | `FILTER_MODE` | `TRACE_FILTER_MODE_*` | — | — | 0/-errno |
| 13 | `FILTER_EXTERNAL_ONLY` | 0/1 | — | — | 0/-errno |
| 14 | `PID_ADD` | tgid（uid 命中后再按进程收窄，表空不生效） | — | — | 0/-errno |
| 15 | `PID_CLEAR` | — | — | — | 0 |
| 16 | `PID_DEL` | tgid | — | — | 0/-ENOENT |
| 20 | `HWBP_SET_WP` | addr | `(tid<<32)\|pid`（tid=0 即主线程） | `(len<<4)\|rw` | 0/-errno |
| 21 | `HWBP_DEL_WP` | addr | pid（删该进程所有线程上的注册） | — | 0/-errno |
| 22 | `HWBP_CLEAR` | — | — | — | 0 |
| 23 | `BP_SET` | addr | `(tid<<32)\|pid`（SW 模式忽略 tid） | `TRACE_BP_MODE_*` | 0/-errno |
| 24 | `BP_DEL` | addr | pid | — | 0/-errno |
| 25 | `BP_CLEAR` | — | — | — | 0 |
| 26 | `BP_STATS` | `struct trace_bp_stat[]` 用户缓冲 | max（≤16） | — | 实际写入条数/-errno |
| 27 | `BP_COND` | `struct trace_bp_cond*` 用户缓冲 | sizeof | — | 0/-ENOENT |
| 28 | `SET_REG_CAPTURE` | 0/1 | — | — | 0 |
| 29 | `REAP_DEAD` | — | — | — | 回收的注册条数 |
| 30 | `SYSCALL_ENABLE` | nr（须在 `g_table[]` 中） | — | — | 0/-errno |
| 31 | `SYSCALL_DISABLE` | nr | — | — | 0/-errno |
| 32 | `SYSCALL_CLEAR` | — | — | — | 0 |
| 50 | `POLL_EVENT` | `struct trace_event*` 用户缓冲 | — | — | 1=有事件/0=无/-errno |
| 51 | `STATUS` | `struct trace_status*` 用户缓冲 | — | — | 0/-errno |
| 52 | `POLL_BATCH` | `struct trace_event[]` 用户缓冲 | max（≤256） | — | 取到的条数/-errno |

`TRACE_FILTER_MODE_BLACKLIST=0`（命中即丢弃，默认）、`TRACE_FILTER_MODE_ONLY=1`
（只保留命中的；一个关键词都没加时不丢弃任何事件）。

`HW_BREAKPOINT_R=1 / W=2 / RW=3 / X=4`（perf_event uapi 稳定值，非自定义）。

`TRACE_BP_MODE_HW=0`（默认，寄存器级 `HW_BREAKPOINT_X`，独立于 `HWBP_SET_WP` 用的
观察点槽位表，ARM64 执行断点/数据观察点是两个独立物理寄存器银行）、
`TRACE_BP_MODE_SW=1`（BRK 指令原地 patch，不占硬件槽位，见下面已知限制）。
`BP_DEL` 不携带 mode——两张表各自只认自己的 addr+pid，内核侧会都试一遍，不需要
调用方记住当初用哪种模式设的。

**断点计数（2026-12）**：每个逻辑断点（硬件 `g_bpl[]` 最多 16 个；软件断点槽位
`g_swbp[]` 最多 8 个，单独维护同口径计数）单独累计
`seq`/`hits`/`reported`/`suppressed`/`rearm_fail`/`filtered`，`BP_STATS` 先填
硬件再填软件（软件条目的 `rw=TRACE_BP_CODE_SW(5)`，`suppressed` 是 BRK 重投递）：

```c
struct trace_bp_stat {
  uint64_t addr;
  int32_t  pid;
  uint32_t is_exec;       /* 1=执行断点，0=数据观察点 */
  uint32_t rw;            /* HW_BREAKPOINT_R/W/RW/X 或 TRACE_BP_CODE_SW */
  uint32_t seq;           /* 已分配的命中序号（含被抑制的重投递） */
  uint32_t hits;          /* 硬件实际触发次数 = reported + suppressed（正常情况下） */
  uint32_t reported;      /* 真正 push 进事件队列的次数 */
  uint32_t suppressed;    /* 同一条指令的重投递，认出后不再重复上报 */
  uint32_t rearm_fail;    /* 单步跨越后重新安装失败的次数（已尝试补偿重装） */
  uint32_t filtered;      /* 被 deferred/条件表达式挡掉、没有生成事件的命中 */
};
```

**条件断点（2026-12）**：`BP_SET`/`HWBP_SET_WP` 的 p3 可以带 `TRACE_BP_DEFER(0x100)`，
先注册但不生成事件；随后用 `BP_COND` 挂条件并解除 defer，避免"注册到条件生效"之间
的窗口误报。p3 还可以带 `TRACE_BP_RESET(0x200)`：server 对每个断点条目的第一个成功
注册带这个位，内核清空该逻辑断点遗留的 cond/deferred/计数（上一次会话被 kill -9
时不会有机会 DEL，不 reset 会让旧条件继续过滤新会话）。条件只在异常上下文的
`pt_regs` 上求值（不碰用户内存）：

```c
struct trace_bp_cond {
  uint64_t addr;
  int32_t  pid;
  uint32_t is_exec;  /* 1=执行断点 0=观察点 */
  uint32_t rw;       /* 观察点方向；执行断点忽略 */
  uint32_t reg;      /* 0..30=x0..x30，31=sp，32=pc */
  uint32_t width;    /* 32（wN）或 64 */
  uint32_t op;       /* == != > < >= <= */
  uint64_t mask;     /* 先 & mask 再比较；0 按全 1 */
  uint64_t value;
};
```

`BP_STATS.filtered` 计数被条件挡掉的命中，所以正常情况下
`hits == reported + suppressed + filtered`。

**寄存器快照（2026-12）**：`SET_REG_CAPTURE(1)` 后，HWBP/SWBP 事件把
`struct trace_reg_snapshot { uint64_t x[31]; uint64_t sp, pc; }` 放进 `payload`，
`payload_len=sizeof`，并在 `flags` 里置 `TRACE_HWBP_FLAG_REGS(0x100)`。观察点的
`flags` 低 8 位仍然是长度，server 取长度时要 `& 0xff`。默认关闭：热观察点每次多拷
264B 不值得。

`hits > reported + suppressed + filtered` 说明有命中没有进队列（通常是队列满/抢锁失败
丢弃，server 的 `ring_dropped=` 会同时增加）；`hits == 0` 说明断点一次都没在硬件上
触发——断点只装在了 attach 时枚举到的线程上，新线程靠 `inherit=1` 覆盖，同 uid 的
其它进程、attach 前就已存在的子进程都不在范围内，也可能只是代码没走到。
**`seq` 不能按到达顺序用来判丢报**：多线程下 seq 原子分配、事件入队可能乱序，
被抑制的重投递也消耗 seq 但不产生事件；真正的 missing 用
`hits - reported - suppressed - filtered` 算（server 退出统计的 `missing=`）。

**硬件断点按线程挂**（2026-11）：perf 硬件断点绑定单个线程，只挂主线程会漏掉进程里
已存在的其它线程。server 枚举 `/proc/<pid>/task/` 对每个 tid 各发一次 `HWBP_SET_WP`/
`BP_SET(HW)`；内核把同一个 `(类型, addr, pid[, rw])` 算作一个逻辑断点（占一个配额：
观察点每进程 4 个、执行断点每进程 6 个），每个线程一条物理注册（总表 256 条）。
注册之后新建的线程靠 `inherit=1` 从创建它的线程继承。`DEL`/`CLEAR` 按 `(addr, pid)`
一次删掉所有线程上的注册。

## 已知限制（协议语义，非实现缺陷）

- **断点注册跟 task 绑定**：硬件断点记录 `(tid, task_struct*)`，tid 被新线程复用时
  按 task 指针判断并重新注册；软件断点槽也存 task，pid 复用会重新 patch 新进程页。
  `EXEC(8)` 事件让 server 在目标 exec 后撤掉旧地址断点、按新镜像重新解析并重设
  （`--after` 的 A/B 也按原始 spec 重解析）；只跟进 `target_pid` 自己的 exec，
  子进程 exec 不自动跟进（断点本来就是按 target pid 挂的）。
- 上一个 server 被 kill -9 后留下的、本会话没有重新设置的断点仍会触发；server
  启动只警告，确定是残留时用 `-R` 清空。`TRACE_BP_RESET` 只清"本会话重新设置的
  同一个逻辑断点"的状态。
- 条件断点只支持寄存器表达式，不支持内存条件；命中过滤不改单步跨越流程。
- `REAP_DEAD` 只回收 tid/pid 已经不存在（或被复用）的注册，用
  `find_get_task_by_vpid` + `task_struct*` 比对判断；存活任务上的旧地址断点
  （例如目标一直活着、server 被 kill -9、exec 后基址变了）不会被回收，仍需 `-R`。

- **内核状态全局共享**：目标表、关键词过滤表、进程表、断点表、syscall 开关、事件队列都只有
  一份。目标表是引用计数的（两个会话 attach 同一个 uid，最后一个 detach 才摘）；进程表每条带
  uid，只约束同 uid 的事件；关键词过滤表和事件队列没有归属——两个 server 同时跑会互相筛、
  互相分走事件。server 退出时只撤自己设的（按 addr+pid 删断点、只关自己开的 syscall、
  `PID_DEL` 自己的 tgid、自己设过过滤才清过滤表）。

- `FILTER_ADD` 的方法号（p2）只对 `CALL_OUT`/`CALL_IN` 事件生效——这两种事件才带
  真实 AIDL 方法号；`REPLY_*` 本身不重复方法号，配对不上的回复交由 server 端
  `g_filter_active` 静默丢弃处理，不是内核对回复做 code 判断。
- `FILTER_EXTERNAL_ONLY`：内核过滤 `CALL_IN`（读 `sender_euid`）和 `REPLY_OUT`
  （借同线程上一次 `CALL_IN` 的发起方）。`REPLY_IN` 内核不再丢弃，而是带上
  `sender_euid` 交给 server；server 把同步 `CALL_OUT` 暂存到回复到达再决定显示还是
  丢弃。单向调用没有回复，仍无法判断内外。
- `HWBP_SET_WP`/`HWBP_DEL_WP` 的 addr 是目标进程地址空间内的值，与 pid 强绑定，
  同一数值地址在不同进程下是不同内存，SET/DEL 都要求 addr+pid 精确匹配。
- `SYSCALL_ENABLE`/`DISABLE` 的 nr 必须是 `trace_syscall.c::g_table[]` 里编译期
  登记过的，不支持任意 syscall 号（config 表驱动，不是运行时任意挂 hook）。
- `BP_SET(mode=SW)` 会真实修改目标进程一条指令的 4 字节内容（patch 一条
  `BRK #TRACE_SWBP_IMM`），命中时在原地做"恢复原指令→单步跨过→重新写回 BRK"，
  不产生任何新内存/VMA；`mode=HW` 零内存修改但受 ARM64 物理执行断点槽位限制
  （一般 6 个，跟 `HWBP_SET_WP` 用的数据观察点槽位是独立的物理寄存器银行，
  互不占用）。

## `struct trace_event`（事件，`POLL_EVENT` 返回一条）

```c
struct trace_event {
  uint32_t kind;        /* TRACE_EV_* */
  uint32_t uid;
  int32_t  pid;          /* tgid */
  int32_t  tid;
  uint64_t ts_ns;
  uint64_t handle;       /* 语义按 kind 区分，见下表 */
  uint32_t code;         /* binder: AIDL 方法号；HWBP_HIT: HW_BREAKPOINT_R/W/RW/X，
                            或 TRACE_BP_CODE_SW(5)=软件断点 */
  uint32_t flags;        /* binder: TF_ONE_WAY 等位；HWBP_HIT 观察点(R/W/RW): 长度(字节)；
                            HWBP_HIT 执行断点(X/SW): 不使用，恒为 0 */
  uint32_t data_size;    /* parcel 完整大小（可能超过 payload 预览） */
  uint32_t payload_len;  /* payload[] 实际有效字节数 */
  uint32_t truncated;    /* 1=payload 被截断 */
  uint64_t pc, sp, fp;    /* 仅 HWBP_HIT/SYSCALL(-k) 使用，寄存器快照 */
  uint64_t sys_args[6];   /* SYSCALL：最多 6 个数值参数（arm64 x0–x5）；
                            HWBP_HIT：sys_args[0]=LR(x30)、[1]=seq、[2]=suppressed、
                            [3]=rearm_fail、[4]=模块全局命中序号 */
  int32_t  sender_pid;    /* binder：driver 填的发送方 pid（同步 CALL_IN 才有） */
  uint32_t sender_euid;   /* binder：driver 填的发送方 euid（CALL_IN/REPLY_IN） */
  char     token[64];     /* 解出的 interface token，取不到为空串 */
  uint8_t  payload[512];  /* 语义按 kind 区分，见下表；HWBP_HIT 置 REGS 标志时放寄存器快照 */
};                        /* sizeof = 712（sys_args 扩到 6 之后；内核 gcc 与 NDK clang 实测一致） */
```

`kind`（`TRACE_EV_*`，站在被追踪进程角度）：

| kind | 值 | 含义 | `handle` | `payload` |
|---|---|---|---|---|
| `CALL_OUT` | 1 | 本进程发起调用（写 `BC_TRANSACTION`） | 远端 handle | parcel 预览（从偏移 0 开始） |
| `REPLY_IN` | 2 | 收到自己发起调用的回复（读 `BR_REPLY`） | 无效 | parcel 预览 |
| `CALL_IN` | 3 | 收到别人发起的调用（读 `BR_TRANSACTION`） | 本地对象 ptr/cookie | parcel 预览 |
| `REPLY_OUT` | 4 | 回复别人的调用（写 `BC_REPLY`） | 无效 | parcel 预览 |
| `HWBP_HIT` | 5 | 硬件读写观察点命中 | 被监视地址 | 不使用 |
| `SYSCALL` | 6 | 通用 syscall 追踪命中 | 返回值（after 型） | 最多 2 个非数值参数，每个固定 256B 槽位，按 `arg_kind[]` 里非 NUM 参数出现顺序摆放 |
| `REPLY_ERR` | 7 | 自己发起的同步调用失败 | 不使用 | 不使用；`code` = `BR_DEAD_REPLY`(0x7205)/`BR_FAILED_REPLY`(0x7211)/`BR_FROZEN_REPLY`(0x7212) |
| `EXEC` | 8 | 目标进程进入 execve/execveat（不受 `-c execve` 开关影响） | 不使用 | exec 路径字符串（NUL 结尾，可能截断）；server 用它撤旧断点并在新镜像上重设 |

`SYSCALL` 事件的数值参数在 `sys_args[6]`，槽位含义由内核
`trace_syscall.c::g_table[]` 与 server `trace_syscall_table.h` 两边同顺序的
`arg_kind[]` 描述，按声明顺序消费（跳过非 NUM 槽位）。表项按 `narg` 遍历，最多 6 个：

2026-12 之前槽位只有 4 个，`mmap` 的 `fd`/`offset`、`sendto` 的目的地址、`clone` 的
`tls` 等都被截断。现在 `sys_args` 和内核/server 两张表的 `arg_kind`/`arg_name` 都是
6 槽位，下列 syscall 已补全：`mmap`(6)、`sendto`/`recvfrom`/`process_vm_readv`/
`process_vm_writev`/`io_uring_enter`(6)、`statx`/`setxattr`/`lsetxattr`/`fsetxattr`/
`mount`/`waitid`/`setsockopt`/`mremap`/`clone`/`kcmp`/`renameat2`(5)。

| kind | 值 | 槽位格式 |
|---|---|---|
| `NONE` | 0 | — |
| `STR` | 1 | NUL 结尾字符串 |
| `NUM` | 2 | 不占槽位，值在 `sys_args[]` |
| `ARGV` | 3 | `char *argv[]`：NUL 分隔紧凑存放，空串结束，最多 16 个，截断时末尾追加 `"..."` |
| `SOCKADDR` | 4 | `uint16` 长度 + 原始 sockaddr 字节；长度取自**下一个参数**（connect/bind 的 addrlen） |

## `struct trace_status`（`STATUS` 返回）

```c
struct trace_status {
  uint32_t target_count;
  uint32_t event_overflow;         /* 环形队列因满/抢锁失败丢弃的事件数 */
  uint32_t targets[16];            /* 当前登记的 uid，最多展示 16 个 */
  uint32_t filter_count;
  uint32_t filter_mode;            /* TRACE_FILTER_MODE_* */
  uint32_t wp_count;               /* 当前已注册的硬件观察点数 */
  uint32_t syscall_enabled_count;
  uint32_t syscall_enabled_nrs[16];
  uint32_t filter_external_only;
  uint32_t bp_hw_count;            /* 硬件执行断点逻辑数 */
  uint32_t bp_sw_count;            /* 软件执行断点数 */
  uint32_t ring_capacity;          /* 环形队列槽数（vmalloc 成功 1024，失败退回 64） */
  uint32_t ring_used;              /* 当前积压 */
  uint32_t pid_filter_count;       /* PID_ADD 登记的 tgid 数 */
  uint32_t wp_task_regs;           /* 观察点+硬件执行断点的按线程物理注册总数 */
};                                 /* sizeof = 180 */
```

`ts_ns`：生产者没填的事件由 `trace_event_push` 入队时补（`ktime_get_real_ns`）。

`event_overflow` 是模块加载以来的累计值；server 在 attach 时记基线，`-s` 显示本次会话
的 `ring_dropped=` 并在括号里附累计值。断点事件另有逐断点计数（`BP_STATS`），能区分
“硬件没触发”（`hits=0`）、“入队丢弃”（`hits > reported + suppressed`）和正常上报。
