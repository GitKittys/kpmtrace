# 输出格式

权威实现：`server/src/pairing.c`（渲染）、`server/src/main.c`（CLI）。

## CLI 参数

| 参数 | 作用 |
|---|---|
| `-p <pid>` | 按 pid 解出 uid 并追踪（覆盖其 fork 子进程） |
| `-P <pid>` | 只看这个进程（可重复）：uid 命中后再按 tgid 收窄；精确匹配，不含子进程；binder/syscall/断点/观察点事件都按这个表过滤（断点被挡下的命中计入 `filtered`）；没给 `-p/-n` 时第一个 `-P` 兼作 `-p` |
| `-n <包名>` | 按包名解出 uid；优先读 `packages.list`，app 不需要已在运行 |
| `-o <服务名>[:<方法号>]` | 只看这个 interface token（子串匹配），等价于 `-f <服务名> -m only`；可加 `:方法号` 精确锁定单个 AIDL 方法；可重复 |
| `-f <关键词>[:<方法号>]` | 子串过滤，可重复（最多 16 个） |
| `-m only` | 过滤模式改"仅显示命中"（默认黑名单）；传了 `-o` 自动生效 |
| `-b decoded` | body 用启发式字段解析；默认 `hex`（逐字节 hexdump） |
| `-w <地址>:<长度>:<r\|w\|rw>` | 硬件读写观察点，可重复（最多 4 个）；长度只能 1/2/4/8；挂到目标进程的每个线程 |
| `-e <地址>[:hw\|:sw]` | 执行断点，可重复（最多 8 个）；默认 `:hw`（寄存器级，每线程挂一份，受 ARM64 物理槽位限制，一般 6 个），`:sw` 换成 BRK 指令原地 patch（不占硬件槽位，天然覆盖所有线程） |
| 地址写法 | `-w`/`-e` 的地址可以是十六进制绝对地址，也可以是 `<模块文件名>+<偏移>`（如 `libfoo.so+0x1234`），偏移按 IDA 里相对加载基址的地址；在 `/proc/<pid>/maps` 里找文件偏移为 0 的那段映射当基址 |
| `-c <syscall名或nr>` | 追踪该 syscall，可重复；只认内核表登记过的 |
| `-a` | 一次性开启表内全部 syscall |
| `-X <syscall名或nr>` | 排除该 syscall，一般配合 `-a`；按命令行出现顺序生效，可与 `-c`/`-a` 混用 |
| `-k` | syscall 命中时附带调用栈（帧指针回溯）；观察点/执行断点命中本身就会输出 `lr` 与帧回溯 |
| `-x` | binder 内部/外部过滤，只看跨 uid 的通信；自己发起的同步调用请求行会等回复到了再和回复一起打印（内部的一起丢掉），单向调用照常显示 |
| `-l` | 退出时打印本次观察到的接口+方法号目录（去重+命中次数） |
| `-R` | 开局清空内核里全部过滤规则/进程过滤/断点/syscall 开关；默认不清，开局发现别的会话的配置只打警告 |
| `-s` | 每 5 秒打印一次 status（满负荷时也打），退出时再打一次；`ring_dropped=` 是本次会话丢弃数，括号里是模块累计；退出时还打每个断点的 `断点统计` |

## Binder 事件：请求/响应配对

同一线程的调用按 (pid,tid) LIFO 栈配对，一次调用打两行：

```
[HH:MM:SS.ffffff] <进程名>(pid=P,tid=T) -> <token>#<code> (handle=H)
    request: <N>B
      <hexdump 或 decoded>
[HH:MM:SS.ffffff] <进程名>(pid=P,tid=T) <- <token>#<code> (<耗时>ms)
    response: <N>B
      <hexdump 或 decoded>
```

- `<token>` 解不出时先查 handle 表（见下），还查不到才显示 `(unknown-interface)`。
- 回复行带 `from uid=N`（driver 填的发送方 euid）；被调用行带 `from pid=P uid=N`。
- **handle 表**：旁路观察发给 servicemanager 的查询（请求里的服务名 + 回复里的
  `flat_binder_object` handle）和 `INTERFACE` 事务的回复（接口描述符），建
  `(pid, handle) → 服务名/接口名`。命中时 headline 显示成
  `android.content.pm.IPackageManager[svc=package]#9`，没有 token 的
  `pm`/`cmd` 调用显示成 `[svc=package]#SHELL_CMD`。attach 之前就拿到的 handle 查不到。
- **回复结果**：带 `TF_STATUS_CODE` 的回复显示成 `status=-74 (UNKNOWN_TRANSACTION)`；
  AIDL 回复开头是已知异常码且后面跟合法 String16 时，额外打一行
  `⚠ 异常: SecurityException: "..."`。
- **调用失败**：`BR_DEAD_REPLY`/`BR_FAILED_REPLY`/`BR_FROZEN_REPLY` 显示成
  `<- iface#code (调用失败, x.xxxms)` + `失败: DEAD_REPLY（对端进程已退出）`。
- `<code>` 优先显示已知保留事务号的友好名字（见下），否则显示十进制数字。
- 单向调用（`TF_ONE_WAY`）没有回复，单独一行标注，不留在配对栈上等待。
- 过滤（`-o`/`-f`）开启时，配对不上的回复（`unmatched`）静默丢弃，不打印——
  几乎必然是对应请求已被内核侧过滤掉，不是真配对失败；未开过滤时如实打印
  `unmatched`。

## body 渲染：`-b hex`（默认）

经典 hexdump，偏移 + 十六进制 + ASCII 侧栏，逐字节精确，不做任何猜测：

```
0000: 1a 00 00 00 61 00 6e 00  64 00 72 00 6f 00 69 00  |....a.n.d.r.o.i.|
```

## body 渲染：`-b decoded`

逐 4 字节对齐扫描，按以下顺序贪心识别每个位置：

1. **String16**：`int32 字符数 + UTF-16LE 内容 + pad-to-4`，无结尾符
   （`writeInterfaceToken`/`writeString16` 用）。
2. **String8**：`int32 字节数 + UTF-8/ASCII 内容 + pad-to-4`，无结尾符（部分
   Parcelable 内部字段用，比原生 AOSP `writeString8` 编码更紧凑）。
3. 都不满足 → 当 `int32` 打印。

字符串长度前缀 `<=0` 一律不识别为字符串（直接走 int32 分支）——`String16` 长度
前缀为 0 与整型值 0 位模式相同，二选一时选更常见的整型语义。

跳过重复：请求体开头如果匹配到 `StrictMode` 头（见下）+ 紧随其后的
interface token，二者不再重复打印（headline 已经显示过 token 一次）。

整段扫描到 0 个字符串字段且长度 ≥32B 时自动回退为 hexdump（大概率是真正的二进制
内容，贪心解析没有意义）。

**已知局限**：启发式解析没有 schema，非随机结构化二进制内容可能被误判成字符串，
一旦误判会带偏同一行后续所有字段的扫描位置，且外观仍"像"解析成功——需要核对
具体内容时用 `-b hex`。`flat_binder_object`/字节数组/float 现在都当裸
int32/hex 打印，不算错但不算"识别出类型"。

### StrictMode 头（自动跳过，不受 `-b` 开关影响识别本身，只影响是否展示）

现代 `Parcel::writeInterfaceToken()` 在真正的 token 前会写一个固定 12 字节头：

```
int32 策略掩码          （不同调用不同，如 0x80000000/0xc2000004）
int32 workSource uid    （通常为 -1）
int32 固定标记          0x53595354  ("TSYS")
```

`decode_parcel_fields` 靠固定标记 `0x53595354` 定位这个头，用于确定 token 应该
从哪个偏移开始跳过——不是偏移 0，是这个头之后。识别不到就退回偏移 0。

## 保留事务号（协议级，与具体接口无关）

`fmt_code()` 把以下常量渲染成友好名字，其余原样显示数字。编码规则是 AOSP
`IBinder.h` 的 `B_PACK_CHARS('_',c1,c2,c3)`：

| 名字 | 值 |
|---|---|
| `PING` | `0x5F504E47` |
| `DUMP` | `0x5F444D50` |
| `SHELL_CMD` | `0x5F434D44` |
| `INTERFACE` | `0x5F4E5446` |
| `SYSPROPS` | `0x5F535052` |
| `EXTENSION` | `0x5F455854` |
| `TWEET` | `0x5F545754` |
| `LIKE` | `0x5F4C494B` |

## `SHELL_COMMAND_TRANSACTION` 专用解析

不受 `-b` 开关影响，两种模式下都生效（固定格式，非启发式）。布局：

```
3 × binder_fd_object（stdin/stdout/stderr，各 24B：type(4)+flags(4)+fd(8,union)+cookie(8)）
int32 argc
argc 个字符串参数，普通 String16 编码：
  int32 字符数 + UTF-16LE 内容 + 2B UTF-16 NUL 结尾符 + pad-to-4
  （2026-11 更正：所有 String16 都带这个结尾符，并不是 writeString16Vector 特有；
   通用解码器之前漏算了它，偶数长度字符串后面会多出一个 `0` 字段，已修）
```

渲染为一行：`shell command: <参数用空格连接>`。

## 通用 syscall 事件

`mmap` 会额外做三件事（2026-12）：

- 采集并显示 `fd`（第 5 个参数）和 `offset`（第 6 个）；
- `prot`/`flags` 解成符号名（`mprotect` 的 `prot`、`mremap` 的 `flags` 同样解码）；
- 文件映射解析目标路径：先读 `/proc/<pid>/fd/<fd>`；读不到（app 常在 mmap 返回后
  立刻 close fd）就按返回地址直接扫 `/proc/<pid>/maps`（文件映射通常是 `r--p`，
  可能不在回溯命中的可执行段里，所以单独扫）。两路都失败会标
  `(fd=N 已关闭，且 maps 里看不到该映射)`，不猜。

```
[01:31:51.355497] demo_mmap(pid=26550,tid=26550) mmap(addr=0 len=0x2000 prot=PROT_READ flags=MAP_PRIVATE fd=3 offset=0) = 0x7d0d1e9000 -> "/apex/com.android.runtime/lib64/bionic/libc.so"
[01:32:02.664699] com.android.settings(pid=14665,tid=14665) mmap(addr=0 len=0x926 prot=PROT_READ flags=MAP_SHARED fd=56 offset=0x20a5000) = 0x70427f3000 -> "/system/framework/framework-res.apk"
mprotect(addr=0x7d0d1eb000 len=0x1000 prot=PROT_READ|PROT_EXEC)
mmap(addr=0 len=0xffffffffffffffff prot=PROT_READ flags=MAP_PRIVATE|MAP_ANONYMOUS fd=-1 offset=0) = -ENOMEM
```

匿名映射（`MAP_ANONYMOUS` 或 `fd<0`）不解析路径；`MAP_SHARED`/`MAP_PRIVATE` 直接体现
在 flags 里。`fd` 是进程私有编号，审计时连 `pid` 一起看。


一次调用一条事件，无配对：

```
[HH:MM:SS.ffffff] <进程名>(pid=P,tid=T) <syscall名>(<参数按声明顺序>)          # hook_before 型
[HH:MM:SS.ffffff] <进程名>(pid=P,tid=T) <syscall名>(<参数>) = <返回值>          # hook_after 型
```

- 参数名来自 server 端 `trace_syscall_table.h` 的 `arg_name[]`，纯展示用。
- 数值参数：`fd`/`pid`/`sig`/`uid` 这类按有符号十进制，`dfd` 认 `AT_FDCWD`，其余十六进制。
- `execve`/`execveat` 带完整 argv：`argv=["ls", "-la", "/data/local/tmp"]`（最多 16 个，
  截断时末尾出现 `"..."`）。
- `connect`/`bind` 解出地址：`addr=1.1.1.1:80`、`addr=[::ffff:1.2.3.4]:443`、
  `addr=unix:/dev/socket/fwmarkd`、`addr=unix:@abstract_name`。
- 返回值默认十进制；失败时（-4095..-1）显示 errno 名，如 `= -ENOENT`；
  `mmap`/`mremap`/`brk` 成功时按十六进制地址显示。

示例（真机）：

```
[16:09:31.096859] toybox(pid=16171,tid=16171) execve(path="/system/bin/toybox" argv=["toybox", "nc", "-w", "1", "1.1.1.1", "80"])
[16:02:10.694183] pid-15126(pid=15126,tid=15126) connect(fd=3 addr=1.1.1.1:80 addrlen=0x10)
[16:02:10.674704] cat(pid=15124,tid=15124) openat(dfd=AT_FDCWD path="/nonexistent_file_xyz" flags=0x80000 mode=(未使用)) = -ENOENT(-2)
[16:02:11.112345] cat(pid=15124,tid=15124) openat(dfd=AT_FDCWD path="/data/local/tmp/newfile" flags=0x241 mode=0644) = 3
[16:02:11.113001] cat(pid=15124,tid=15124) read(fd=3 buf=0x7f... count=4096 [fd=3 -> /data/local/tmp/newfile]) = 4096
```

失败返回值同时给 errno 名和数字（`-ENOENT(-2)`）。`read/pread64/preadv/preadv2/
fstat/fstatat/lseek` 会按 fd 表追加 `[fd=N -> /path]`：`openat/openat2` 成功登记、
`dup/dup3` 继承、`close/close_range` 清除；表里没有时退回 `/proc/<pid>/fd/<fd>`
（fd 还开着就能解析）。fd 表只在对应 syscall 被 `-c` 开启时才能更新，所以只想看
read 路径时建议同时开 `-c openat`。

`mode` 按八进制显示（如 `0644`）。不带 `O_CREAT`/`O_TMPFILE` 时内核/程序
根本不使用 x3，那个寄存器里是任意值，渲染成 `mode=(未使用)`，不要当成解析错位。
`flags` 仍是十六进制原始值。

字符串参数（含 `path`、`argv`、sockaddr）在**内核命中 syscall 的那一刻**就按
上限拷进事件体（`before` hook 里做，`after` 型 syscall 用 per-tid 暂存表带到
返回时），不是等 server 收到事件再去读用户内存——后者会在缓冲区已释放/改写后
读到空串或截尾（`path=""`、`path="map"` 这类）。因此路径完整性不受目标进程
改缓冲区影响；超过单参数 256B 槽位的部分仍会截断，这是事件体固定大小的代价。

## 硬件观察点 / 执行断点命中

一次命中一条事件，无配对：

```
[HH:MM:SS.ffffff] <进程名>(pid=P,tid=T) HWBP-<R|W|RW> addr=0xADDR len=NB pc=0xPC sp=0xSP seq=N 抑制=K 重装失败=R   # -w
[HH:MM:SS.ffffff] <进程名>(pid=P,tid=T) BP-<HW|SW> addr=0xADDR pc=0xPC sp=0xSP seq=N 抑制=K 重装失败=R             # -e
```

数据观察点按 `code` 字段（`HW_BREAKPOINT_R/W/RW`）渲染 `R`/`W`/`RW`，带 `len=`；
执行断点按 `code` 是 `HW_BREAKPOINT_X` 还是 `TRACE_BP_CODE_SW` 渲染成 `BP-HW`/
`BP-SW`，没有 `len=`（执行断点长度恒为一条指令，不是可配置的观察窗口）。两种
`addr` 语义不同：观察点是被监视的内存地址，执行断点是设置断点的代码地址（命中时
`addr == pc`，因为执行断点在指令**执行前**触发）。

尾部四个诊断字段只在非零时出现：

- `seq=N`：这个逻辑断点的命中序号。多线程下 seq 是原子分配的，事件入队/到达顺序
  可能乱序，**不要按到达顺序判断丢报**；`抑制=K` 也会消耗 seq 但不产生事件。
  真正的丢失看退出统计里的 `missing=M`（`hits - reported - suppressed - filtered`），
  这是内核计数器的权威口径。
- `抑制=K`：同一条指令的重投递（perf 在上下文切换时把断点自己装回去导致），内核
  认出后不再重复上报，但计入序号。属于正常现象，不代表丢失。
- `重装失败=R`：单步跨越后 `arch_install_hw_breakpoint` 失败并已尝试补偿的次数。

会话退出时对每个逻辑断点各打一行总结（stderr）：

```
[kpm-trace] 断点统计 exec addr=0x21994c pid=10656 seq=6 hits=6 reported=6 suppressed=0 rearm_fail=0 filtered=0 missing=0（无损...）
[kpm-trace] 断点统计 exec addr=0x219960 pid=10656：本次 0 次硬件命中（断点已注册，但没有注册到执行该地址的线程/进程；...）
```

`hits > reported + suppressed + filtered` 说明命中在入队时被丢弃；`hits=0` 说明硬件
一次都没触发——断点只装在 attach 时枚举到的线程上，新线程靠 `inherit=1` 覆盖，同
uid 的其它进程、attach 前就已存在的子进程都不在范围内。`filtered` 是被条件断点
（`--when`）或 defer 窗口挡掉的命中，属于正常过滤。

### 断点增强输出（`--regs` / `--mem-read` / `--when` / `--after`）

```
[time] demo_chain(pid=4286,tid=4286) BP-HW addr=0x21994c pc=0x21994c sp=0x7ffce47c80 gseq=1 seq=1
      x0  = 0x0000000000000000
      x1  = 0x0000007ffce47c48  [stack]+0x1fc48
      ...
      sp  = 0x0000007ffce47c80  [stack]+0x1fc80
      pc  = 0x000000000021994c  demo_chain+0x1994c
      mem[sp = 0x7ffce47c80] 64B:
      0000: c0 7c e4 fc 7f 00 00 00  18 a4 21 00 00 00 00 00  |.|........!.....|
        @ [stack]+0x1fc80
```

- `--regs` 打 `x0..x30/sp/pc`；每个值如果落在某个映射里，同一行附
  `模块名+偏移`（`demo_chain+0x1994c`，基址取同一文件最低映射起点，跟
  `-e 模块+偏移` 的解析规则一致）、`[stack]+0x..`、`[anon]+0x..`；
  内核只在异常上下文读 `pt_regs`，不碰用户内存。**执行断点**是指令执行前，
  **数据观察点**是访问完成后（perf 语义），所以同一地址两种断点看到的寄存器状态
  不同。
- `--mem-read '<expr>:<len>'` 在 server 收到事件后用 `process_vm_readv` 读，
  所以是"命中后几毫秒"的值，不是原子快照；失败打 `读取失败: <errno>` 并继续。
- `--when` 挡掉的命中不打印，只在退出统计里以 `filtered=N` 出现。
- `--after` 在 A 命中时打印 `已启用 B`，B 采样满 N 次打印 `自动停用`；
  B 在 A 命中前完全不注册，所以之前不会有 B 的事件。
- `-w` 命中额外打 `值: 0x..`：`:w` 附 `（上次采样=..）`，`:r` 只有当前值，
  `:rw` 明确标注无法区分本次读/写。首次命中前 server 会在注册时采一次基线。

## `-k` 调用栈（syscall 与 HWBP/断点共用）

断点/观察点命中额外打一行 `lr  pc=...`（命中时的 x30）：断点在函数入口时它就是直接调用者，
下面的帧指针链会跳过它；断点在函数中间时 LR 可能已被改写，仅供参考。

命中事件下方每帧一行，`process_vm_readv` + AAPCS64 帧指针链式回溯，
`/proc/<pid>/maps` 标注"so + 偏移"。偏移和 `--regs`/`--mem-read`/`-e 模块+偏移`
用同一套规则（模块基址 = 同一文件最低映射起点），看到 `foo.so+0x1234` 可以直接拿来
下断点；2026-12-11 之前这里按"段起点 + 文件偏移"算，PIE 会少一页（`+0x19a0`
显示成 `+0x9a0`），非 PIE 差得更多（`+0x1994c` 显示成 `+0x1894c`）：

```
      #00 pc=0xADDR (lib.so+0xOFFSET)
      #01 pc=0xADDR (?)
```

**已知局限**：依赖标准帧指针（x29）链，动态链接器（`linker64`）等不维护帧指针
的代码路径会产生明显不合理的垃圾帧（如 `pc=0x2`），肉眼可辨认但不保真。已有
"fp 必须单调递增"防御只防死循环，防不住"看着合理的垃圾帧"。

## `-l` 目录导出

退出时打印本次观察到的 `(interface token, 方法号)` 组合，去重+命中次数：

```
<token>:<方法号>  (命中 N 次，例如 pid=P)
```

用于配合 `-o`/`-f` 的 `:方法号` 语法精确锁定后续追踪目标；只能列出实际观察到
的组合，无法枚举全部（AIDL 方法名不传到线路上，只有数字方法号，且未观察到的
调用不会出现）。
