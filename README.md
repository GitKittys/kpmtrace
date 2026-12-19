# kpmtrace

基于 [KernelPatch](https://github.com/bmax121/KernelPatch)（KPM）的 Android 内核级追踪工具，运行于已 root 的 ARM64 设备。以 KPM 内核模块配合用户态命令行程序，按 uid 追踪目标进程及其子进程。

## 功能

- **Binder IPC**：请求/响应配对、interface token 与方法号提取、保留事务号与 shell command 解析、调用失败与 AIDL 异常解码
- **过滤**：接口名子串、精确 AIDL 方法号（`-o svc:code`）、黑名单/仅显示、跨 uid 过滤（`-x`）、按进程收窄（`-P`）、方法号目录导出（`-l`）
- **通用 syscall**：164 个表驱动 syscall，`-c` 开启、`-a` 全开 + `-X` 排除；路径、argv、sockaddr 在内核命中时采集；errno 注解；`mmap` 显示 fd、offset、权限与目标文件；fd → 路径注解
- **硬件读写观察点**：`-w addr:len:r|w|rw`，按线程注册；支持 `模块+偏移`、fork 子进程命中、值回读与调用栈
- **执行断点**：`-e addr[:hw|:sw]`，硬件执行断点与 BRK 软件断点；命中只记录并自动继续，不中断目标线程
- **断点增强**：`--regs` 寄存器快照、`--mem-read` 命中读内存、`--when` 条件断点、`--after` 时序链、exec 后自动重设
- **诊断统计**：逐断点 `hits/reported/suppressed/filtered/missing` 计数、队列丢弃计数、会话状态输出
- **硬件调试请求虚拟化**：对目标进程自身的硬件调试寄存器读写与 `perf_event_open` 断点槽位申请返回虚拟结果，不占用真实硬件槽位
- **安全约束**：Binder 数据面只读；异常上下文不访问用户内存；事件队列有界

## 演示

![功能演示](docs/demo.gif)

*动画基于 ARM64 / Android 15 / kernel 6.1 实测输出整理。*

### APK 文件访问 · 文件打开 · Binder IPC

![追踪示例：APK 文件访问、文件打开与 Binder IPC](docs/demo_file_binder.gif)

- **base.apk 文件访问**：`openat` 打开 `base.apk`（fd 103/104）；`mmap` 映射 fd 76（asset）与 fd 104（`0xc139140` 全量），事件带 fd 路径注解。
- **文件打开追踪**：`/proc/self/status`、`/proc/self/maps` 的 `openat`/`read` 与 fd 路径注解；应用私有目录下 MMKV 存储文件（`/data/data/<包名>/files/mmkv/...`）的打开与读取。
- **Binder IPC**：`IPackageManager#53`（请求含目标包名 → 响应返回对应包名）与 `#3`（请求参数含 64，响应在 `-b decoded` 下解码出包名、split 配置、版本信息）的请求/响应配对、耗时与解码结果。

## 环境要求

- ARM64 Android 设备（Android 15 / kernel 6.1 验证），已解锁并刷入 KernelSU + KernelPatch
- 内核模块构建：KernelPatch 源码（需 `kernel/base`、`kernel/include`、`kernel/patch` 目录，路径仅使用 ASCII 字符）与 `aarch64-none-elf-gcc`
- 用户态程序构建：Android NDK（r27，使用 `aarch64-linux-android35-clang`）
- 硬件观察点、执行断点与检测适配依赖目标内核的 `perf_event`、硬件断点支持及 KernelPatch 导出的符号

> **版本匹配**：内核模块与 `kpm-trace-server` 必须使用同一版本构建。事件结构体为 712 字节，混用新旧版本会导致字段错位或缓冲区越界。
>
> **更新内核模块**：不要在设备运行期间热卸载 KPM。KernelPatch 的 `fp_hook_unwrap()` 摘除 syscall 链后会立即释放 hook 链内存（上游标注 `// todo: unsafe`），若此时有任务停留在 hook 中会触发 Oops 或重启。请更新 `/data/adb/kpm/` 下的模块文件后重启设备，或停止目标应用后再操作。

## 构建

### 内核模块 `kpm-trace.kpm`

```sh
cd kpm
make KP_DIR=/path/to/kernelpatch \
     TARGET_COMPILE=/path/to/toolchain/bin/aarch64-none-elf-
# 产出 kpm/kpm-trace.kpm
```

`TARGET_COMPILE` 默认为 `aarch64-none-elf-`，可将其加入 `PATH` 或通过命令行指定。

### 用户态程序 `kpm-trace-server`

```sh
cd server/src
make NDK=/path/to/android-ndk-r27
# 非 Windows 宿主额外指定 HOST_TAG=linux-x86_64 或 darwin-x86_64
# 产出 server/src/kpm-trace-server（静态链接）
```

## 部署

```powershell
adb push kpm/kpm-trace.kpm /sdcard/Download/kpm-trace.kpm
adb shell sync
adb shell "su -c 'ksud kpm load /sdcard/Download/kpm-trace.kpm'"

adb push server/src/kpm-trace-server /data/local/tmp/
adb shell chmod +x /data/local/tmp/kpm-trace-server
```

- 确认加载：`adb shell "su -c 'ksud kpm list'"`
- 以 root 运行：`adb shell "su -c '/data/local/tmp/kpm-trace-server -p <pid>'"`
- KPM 不跨重启保留，重启后需重新加载（部分 KernelSU/KernelPatch 环境会自动加载 `/data/adb/kpm/` 下的模块）

## 快速开始

```sh
# 按 pid 追踪（按 uid 自动覆盖 fork 子进程）
kpm-trace-server -p <pid>

# 按包名追踪（应用尚未启动也可先 attach）
kpm-trace-server -n com.example.app

# 只看某个服务或某个 AIDL 方法
kpm-trace-server -p <pid> -o android.content.pm.IPackageManager:9

# 列出某个服务实际被调用的方法号
kpm-trace-server -p <pid> -o android.content.pm.IPackageManager -l

# 追踪 syscall 与 mmap 目标文件
kpm-trace-server -p <pid> -P <pid> -c openat -c mmap -c read -c execve

# 8 字节读写观察点
kpm-trace-server -p <pid> -w libfoo.so+0x4c008:8:rw

# 硬件执行断点，输出寄存器与栈顶内存
kpm-trace-server -p <pid> -e libfoo.so+0x1234 --regs --mem-read 'sp:64'

# 仅在 w0 == 3 时上报
kpm-trace-server -p <pid> -e libfoo.so+0x1234 --when 'w0==3'

# 过滤同 uid 进程间通信，仅显示跨 uid 调用
kpm-trace-server -p <pid> -x
```

## 功能演示

以下输出来自 ARM64 / Android 15 / kernel 6.1 实测，部分内容有截断或合并。示例中的 `demo_watch`、`demo_chain`、`demo_mmap`、`raw_client` 为测试程序名，不随仓库提供；使用时替换为目标模块名与实际地址即可。当前版本会在帧回溯前输出一行 `lr pc=...`（命中时的 x30），示例中从略。

### 1. Binder IPC 配对

```sh
kpm-trace-server -p <pid>
```

```text
[23:22:19.664045] service(pid=21347,tid=21347) -> android.os.IServiceManager#3 (handle=0)
    request: 108B
      0000: 00 00 00 80 ff ff ff ff  54 53 59 53 1a 00 00 00  |........TSYS....|
      ...
[23:22:19.668124] service(pid=21347,tid=21347) <- android.os.IServiceManager#3 (4.079ms)
```

- 接口名由 parcel 内的 interface token 提取；无法提取时查询 handle → 服务名表（来自 servicemanager 查询回复与 `INTERFACE` 事务），如 `[svc=package]#SHELL_CMD`
- 同一线程的调用按 `(pid, tid)` LIFO 配对，响应行显示耗时

**字段解析模式**（默认 hexdump；`-b decoded` 启发式解析 String16/String8）：

```sh
kpm-trace-server -n com.android.settings -o android.content.pm.IPackageManager:9 -b decoded
```

```text
request: 140B "com.android.settings" 128 0 0
```

**保留事务号与 shell command 解析**（`-b` 开关不影响）：

```text
[20:00:44.918206] cmd(pid=3382,tid=3382) -> (unknown-interface)#PING (handle=0)
    request: (empty, 0B)
[20:00:44.919802] cmd(pid=3382,tid=3382) -> (unknown-interface)#SHELL_CMD (handle=1)
    request: 172B shell command: list packages
```

**调用失败与 AIDL 异常**：

```text
[..] raw_client(pid=..,tid=..) -> (unknown-interface)#1 (handle=9999)
[..] raw_client(pid=..,tid=..) <- (unknown-interface)#1 (调用失败, 0.286ms)
    失败: FAILED_REPLY
    ⚠ 异常: NullPointerException: "uriString"
```

**跨 uid 过滤（`-x`）**：`CALL_IN`/`REPLY_IN` 按 `sender_euid` 判断；同步 `CALL_OUT` 暂存到回复到达后决定是否输出；单向调用无回复，仍会显示。

### 2. 过滤与方法号目录

```sh
# 列出观察到的 接口:方法号 目录
kpm-trace-server -n com.android.settings -o android.content.pm.IPackageManager -l
```

```text
android.content.pm.IPackageManager:9  (命中 42 次，例如 pid=1746)
android.content.pm.IPackageManager:32 (命中 50 次，例如 pid=27905)
...
```

```sh
# 精确锁定单个方法
kpm-trace-server -n com.android.settings -o android.content.pm.IPackageManager:9
```

过滤开启时，配对不上的回复会被静默丢弃；`-o`/`-f` 的方法号仅匹配 `CALL_OUT`/`CALL_IN`，配对的回复跟随请求显示。

### 3. 通用 syscall 追踪

```sh
kpm-trace-server -p <pid> -c openat -c execve -c chdir
```

```text
[16:09:31.096859] toybox(pid=16171,tid=16171) execve(path="/system/bin/toybox" argv=["toybox", "nc", "-w", "1", "1.1.1.1", "80"])
[16:02:11.112345] cat(pid=15124,tid=15124) openat(dfd=AT_FDCWD path="/data/local/tmp/newfile" flags=0x241 mode=0644) = 3
[01:29:47.323598] /system/bin/sh(pid=8099,tid=8099) chdir(path="/data/local/tmp")
```

```text
[16:02:10.694183] pid-15126(pid=15126,tid=15126) connect(fd=3 addr=1.1.1.1:80 addrlen=0x10)
[16:02:10.674704] cat(pid=15124,tid=15124) openat(dfd=AT_FDCWD path="/nonexistent_file_xyz" flags=0x80000 mode=(未使用)) = -ENOENT(-2)
[16:02:11.113001] cat(pid=15124,tid=15124) read(fd=3 buf=0x7f... count=4096 [fd=3 -> /data/local/tmp/newfile]) = 4096
```

- 字符串参数在内核命中 syscall 时复制到事件中，不受目标进程随后复用缓冲区影响
- 失败返回值同时显示 errno 名称与数字，如 `-ENOENT(-2)`
- `openat` 的 `mode` 按八进制显示；未使用 `O_CREAT`/`O_TMPFILE` 时显示 `mode=(未使用)`

**mmap 审计**：

```sh
kpm-trace-server -p <pid> -P <pid> -c mmap
```

```text
[01:31:51.355497] demo_mmap(pid=26550,tid=26550) mmap(addr=0 len=0x2000 prot=PROT_READ flags=MAP_PRIVATE fd=3 offset=0) = 0x7d0d1e9000 -> "/apex/com.android.runtime/lib64/bionic/libc.so"
[01:31:52.759298] demo_mmap(pid=26550,tid=26550) mmap(addr=0 len=0x1000 prot=PROT_READ|PROT_WRITE flags=MAP_SHARED|MAP_ANONYMOUS fd=-1 offset=0) = 0x7afc10e000
[01:32:02.664699] com.android.settings(pid=14665,tid=14665) mmap(addr=0 len=0x926 prot=PROT_READ flags=MAP_SHARED fd=56 offset=0x20a5000) = 0x70427f3000 -> "/system/framework/framework-res.apk"
```

- `prot`/`flags` 解码为符号名；目标路径先读 `/proc/<pid>/fd/<fd>`，fd 已关闭时按返回地址扫描 `/proc/<pid>/maps`；匿名映射不解析路径

**全量开启与排除**：

```sh
kpm-trace-server -p <pid> -a -X mmap -X mprotect -X munmap
```

`-a` 开启表内全部 164 个 syscall，`-X` 按命令行顺序排除，可与 `-c` 混用。高频调度/计时类 syscall（`futex`、`epoll_pwait`、`clock_gettime` 等）未纳入。

**调用栈（`-k`）**：syscall 命中时输出帧指针回溯；观察点与执行断点命中默认输出 `lr` 与回溯。回溯依赖 x29 链，`linker64` 等不维护帧指针的路径可能出现无效帧。

### 4. 硬件读写观察点（`-w`）

```sh
kpm-trace-server -p <pid> -w libfoo.so+0x4c008:8:rw
```

```text
[21:40:56.364638] /data/local/tmp/demo_watch(pid=11204,tid=11204) HWBP-RW addr=0x26c008 len=8B pc=0x21996c sp=0x7fc5ea1b50
      #00 pc=0x21996c (demo_watch+0x1996c)
      值: 0x2222（上次采样=0x1111；RW 无法区分本次读/写）
```

- 地址支持十六进制绝对地址或 `模块+偏移`（与 IDA 加载基址语义一致）
- 自动注册到目标进程每个线程；attach 后 fork 的子进程继承断点并正常上报
- `:r` 仅命中读，`:w` 仅命中写，`:rw` 两者均命中；长度支持 1/2/4/8 字节
- 命中后自动执行 disable → 单步跨越 → re-arm，避免在同一 PC 重复触发

### 5. 执行断点（`-e`）

**硬件执行断点（默认 `:hw`）**：寄存器级，不修改目标内存，按线程注册：

```sh
kpm-trace-server -p <pid> -e demo_watch+0x1996c
```

```text
[22:37:57.499804] /data/local/tmp/demo_watch(pid=8701,tid=8701) BP-HW addr=0x21996c pc=0x21996c sp=0x7fd845d470
      #00 pc=0x21996c (demo_watch+0x1996c)
```

**软件执行断点（`:sw`）**：在目标地址写入 `BRK #imm`，不占硬件断点槽位，覆盖所有线程，但会修改代码页（触发 COW）：

```sh
kpm-trace-server -p <pid> -e demo_watch+0x1996c:sw
```

```text
[22:39:07.249430] /data/local/tmp/demo_watch(pid=8865,tid=8865) BP-SW addr=0x21996c pc=0x21996c sp=0x7fc6e9b4b0
      #00 pc=0x21996c (demo_watch+0x1996c)
```

- 命中只记录并自动继续，不冻结线程
- 软件断点的 BRK 与单步回调处于 `preempt_disable()` 原子上下文，用户内存读写全部移到 `task_work`
- 软件断点会留下页表、异常计数与内核态时间等可观测特征；对未知或会自校验代码页的目标优先使用 `:hw`
- 目标 `execve/execveat` 时内核发送 `EXEC` 通知，server 撤销旧地址断点，待新镜像映射出 `模块+偏移`（最长 4 秒）后重新注册；`--when` 与 `--after` 一并更新（仅跟进目标 pid 自身的 exec）

### 6. 断点增强

**寄存器快照（`--regs`）**：

```sh
kpm-trace-server -p <pid> -e demo_chain+0x1994c --regs
```

```text
[time] demo_chain(pid=4286,tid=4286) BP-HW addr=0x21994c pc=0x21994c sp=0x7ffce47c80 gseq=1 seq=1
      x0  = 0x0000000000000000
      x1  = 0x0000007ffce47c48  [stack]+0x1fc48
      ...
      sp  = 0x0000007ffce47c80  [stack]+0x1fc80
      pc  = 0x000000000021994c  demo_chain+0x1994c
```

寄存器值落在映射中时附带 `模块+偏移`、`[stack]+0x..` 或 `[anon]+0x..`。快照在内核异常上下文中读取 `pt_regs`，采集开关按会话引用计数管理。

**命中读内存（`--mem-read`）**：

```sh
kpm-trace-server -p <pid> -e libfoo.so+0x1234 --regs --mem-read 'sp:64' --mem-read 'x0:32'
```

```text
[time] libfoo(pid=..,tid=..) BP-HW addr=0x... pc=0x... sp=0x... gseq=.. seq=..
      mem[sp = 0x7ffce47c80] 64B:
      0000: c0 7c e4 fc 7f 00 00 00  18 a4 21 00 00 00 00 00  |.|........!.....|
        @ [stack]+0x1fc80
```

- 表达式支持 `xN`/`wN`/`sp`/`pc`（可加 `+0x10`/`-0x10`）、`模块名+偏移`、绝对地址；长度 1..256，最多 4 条
- 读取在 server 收到事件后通过 `process_vm_readv` 完成，是命中后数毫秒的值，不是原子快照；失败时输出 errno 并继续
- `模块名+偏移` 在 exec 后按新基址重解析；attach 时尚未 `dlopen` 的模块会在 30 秒内重试

**条件断点（`--when`）**：

```sh
# 仅在 w0 == 3 时上报；其余命中仍执行单步跨越，只是不生成事件
kpm-trace-server -p <pid> -e libfoo.so+0x1234 --when 'w0==3'
```

- 支持 `== != > < >= <=` 与 `&mask`，如 `--when 'w8&0xf0==0x20'`
- 寄存器可写 `xN`（64 位）、`wN`（低 32 位）、`sp` 或 `pc`；表达式允许空格
- 条件在异常上下文中对 `pt_regs` 求值，不访问用户内存；被过滤的命中计入 `filtered`

**时序链（`--after`）**：

```sh
# A 首次命中后注册 B，B 采样 3 次后自动停用
kpm-trace-server -p <pid> -e demo_chain+0x1994c -e demo_chain+0x19960 \
    --after 'demo_chain+0x1994c:demo_chain+0x19960:3'
```

```text
[kpm-trace] --after: A=0x21994c 命中，已启用 B=0x219960 [hw]（采样 3 次后停）
...
[kpm-trace] --after: B=0x219960 已采样 3 次，自动停用
```

- B 在 A 首次命中前不注册；地址须为 `-e`/`-w` 中出现过的地址，也接受 `'A:arm B'` 写法
- A 与 B 不能相同（单点过滤请用 `--when`）；与 `--when` 同时使用时 B 沿用同一条件

### 7. 诊断统计

每个逻辑断点维护独立计数器，事件带每断点 `seq` 与模块全局 `gseq`：

```text
[kpm-trace] 断点统计 exec addr=0x21994c pid=10656 seq=6 hits=6 reported=6 suppressed=0 rearm_fail=0 filtered=0 missing=0（无损）
```

- `hits`：实际触发次数（含被过滤与抑制的命中）
- `reported`：成功入队的事件数
- `suppressed`：同一指令的重投递（perf 在上下文切换时重装断点导致），不重复上报
- `filtered`：被 `--when` 或 defer 窗口过滤的命中
- `missing = hits - reported - suppressed - filtered`：入队丢弃
- `hits=0` 表示断点未在硬件上触发
- `-s` 定时输出状态，`ring_dropped=` 为本会话队列丢弃数

多线程下 `seq` 原子分配，事件到达可能乱序，请以退出统计的 `missing=` 判断是否丢失。

### 8. 硬件调试请求虚拟化

对被追踪 uid 的进程，内核会拦截其自身的硬件调试请求并返回虚拟结果：

- **ptrace 调试寄存器读写**：拦截 `PTRACE_GETREGSET` / `PTRACE_SETREGSET`（`NT_ARM_HW_BREAK` / `NT_ARM_HW_WATCH`），写入 per-tid 虚拟寄存器表，读取从该表返回，不触碰真实硬件调试寄存器
- **`perf_event_open(PERF_TYPE_BREAKPOINT)`**：内核实际创建 `PERF_TYPE_SOFTWARE` / `SW_DUMMY` 事件并返回有效 fd，不占用物理断点槽位；syscall 返回后恢复调用方 `attr` 的 `type` / `config`

本工具不通过 ptrace 设置硬件断点：`-w` / `-e :hw` 使用内核 perf 硬件断点，`-e :sw` 使用 BRK 指令 patch。若目标依赖自己设置的硬件断点被触发，替换为 dummy 事件后不会触发。

## 参数速查

### 目标选择（必选其一）

| 选项 | 说明 |
| --- | --- |
| `-p <pid>` | 按 pid 查 uid 并追踪，覆盖同 uid 的 fork 子进程 |
| `-n <包名>` | 从 `/data/system/packages.list` 查 uid，不要求应用已启动；读不到时回退到扫描 `/proc` |
| `-P <pid>` | 仅显示指定 tgid（可重复）；精确匹配，不含子进程；未给 `-p`/`-n` 时第一个 `-P` 同时作为 `-p` |

### Binder 过滤与渲染

| 选项 | 说明 |
| --- | --- |
| `-o <token>[:<code>]` | 仅显示该 interface token（子串匹配），可附加方法号；等价 `-f ... -m only`；可重复 |
| `-f <token>[:<code>]` | 子串过滤（最多 16 个） |
| `-m only` | 仅显示命中项；传 `-o` 时自动启用 |
| `-x` | 仅显示跨 uid 通信，过滤同 uid 进程间流量 |
| `-l` | 退出时输出 `token:方法号` 目录及命中次数 |
| `-b hex\|decoded` | body 渲染：默认 hexdump；`decoded` 为启发式字段解析 |

### syscall 追踪

| 选项 | 说明 |
| --- | --- |
| `-c <name\|nr>` | 开启指定 syscall（可重复），仅支持表内 164 个 |
| `-a` | 开启全部 syscall |
| `-X <name\|nr>` | 排除指定 syscall，按命令行顺序生效，可与 `-c`/`-a` 混用 |
| `-k` | syscall 命中时输出帧指针调用栈 |

### 观察点与断点

| 选项 | 说明 |
| --- | --- |
| `-w <addr>:<len>:<r\|w\|rw>` | 硬件读写观察点，最多 4 个；长度 1/2/4/8；自动注册到每个线程，支持 fork 子进程 |
| `-e <addr>[:hw\|:sw]` | 执行断点，最多 8 个；默认 `:hw`（物理槽位一般 6 个），`:sw` 使用 BRK patch |
| `--regs` | 输出 `x0..x30/sp/pc` 及模块/段归属 |
| `--mem-read '<expr>:<len>'` | 读取命中点内存（最多 4 条） |
| `--when '<expr>'` | 条件断点：支持 `xN/wN/sp/pc`、比较运算与 `&mask` |
| `--after 'A:B[:N]'` | A 首次命中后注册 B，B 采样 N 次后自动停用 |

地址写法为 `<module>+<offset>` 或十六进制绝对地址，偏移以同一文件最低映射起点为基址（与 IDA 加载基址一致）。`-e`/`-w` 的目标需已在运行；`--mem-read` 的模块地址支持延迟重试。

### 其他

| 选项 | 说明 |
| --- | --- |
| `-s` | 定时输出 status（含 `ring_dropped=`） |
| `-R` | 启动时清空内核中残留的过滤、进程、断点与 syscall 配置 |

## 输出与协议文档

- [docs/protocol.md](docs/protocol.md)：prctl 命令表、`trace_event`、`trace_bp_stat`、`trace_bp_cond` 等结构体布局
- [docs/output-format.md](docs/output-format.md)：CLI 参数、输出格式、统计字段与回溯规则

## 已知限制

1. **单会话优先**：过滤表、事件队列、syscall 开关与断点表在内核中全局共享。两个 server 同时运行会互相分走事件，建议同一时间只运行一个；被 `kill -9` 的会话残留状态可用 `-R` 清理
2. **isolated process**：使用独立 uid，按 uid 追踪无法覆盖
3. **软件断点**：`:sw` 会触发代码页 COW，并可在页表、PMU 异常计数、内核态时间等位置观察到；多线程密集命中同一地址时存在极窄的漏报窗口。对未知或会自校验代码页的目标优先使用 `:hw`
4. **帧指针回溯**：依赖 x29 链，`linker64` 等不维护帧指针的路径可能出现无效帧
5. **`-b decoded` 启发式解析**：没有 AIDL 方法签名表，对结构化二进制内容可能误判；精确核对请用默认 `-b hex`
6. **shell command 事务**：`pm`/`cmd`/`dumpsys` 等调用没有标准 interface token，`-o` 无法匹配；可通过 `#SHELL_CMD` 与 `shell command:` 行识别参数
7. **内核框架限制**：更新内核模块时不要热卸载；KPM 不跨重启保留
8. **高频场景**：事件队列容量与渲染速度有限，突发大量事件时可能丢弃；以 `ring_dropped=` 与断点 `missing=` 为准。高频调度/计时类 syscall 未纳入追踪表
