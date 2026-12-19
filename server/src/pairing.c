/*
 * pairing.c — 请求/响应配对 + 人类可读渲染
 *
 * 内核只吐方向明确的原始事件（CALL_OUT/REPLY_IN/CALL_IN/REPLY_OUT），配对逻辑放
 * 在这里做，不在内核重复一遍——事件的字段定义见 docs/protocol.md。
 *
 * 配对结构：按 (tid, 方向) 的 LIFO——同一线程发起的调用可以嵌套（服务 A 处理请求时
 * 又同步调用了服务 B），所以要挑"同 tid 同方向里最近一次 push 的"，不是随便一条。
 *
 * body 渲染有两种模式（-b hex|decoded，默认 hex）：
 *   - hex（默认）：经典 hexdump 格式（偏移 + 十六进制 + ASCII 侧栏，仿 `hexdump -C`/
 *     `xxd`），逐字节精确、不做任何猜测。默认选它是因为下面的 decoded 模式有个
 *     结构性的坑：它是没有 AIDL 方法签名的启发式贪心解析，对结构化但非随机的二进制
 *     内容（app 和自己的 isolated 进程之间传的自定义协议头/位图/protobuf 这类，不是
 *     加密/压缩后的高熵数据）有实际的假阳性风险——一旦某个 4 字节位置被误判成
 *     String16，从那里开始整行后续字段的切分位置就带偏了，而且外观上还是"像"解析
 *     成功了，不会主动报错。hexdump 是按字节展示，不存在"猜错一次带偏后面所有内容"
 *     这回事，看着略笨但绝不会说谎。
 *   - decoded（`-b decoded` 显式开启）：逐 4 字节对齐扫描 payload，贪心识别两种
 *     字符串编码——String16（跟 trace_extract_interface_token 同一个算法，只是从
 *     "只扫前 64 字节找 token"扩展成"扫整个 body"，`Parcel.writeString()`/
 *     `writeInterfaceToken()` 用这个）和 String8（真机测试
 *     PackageManagerService 真实响应时发现的第二种编码，`int32 字节数前缀 + 原始
 *     UTF-8 字节 + 4 字节对齐补齐，不带 NUL`，见 `try_string8_at` 注释），其余非
 *     字符串的 4 字节当 int32 打印。对典型的字符串/整数参数的 AIDL 调用能省事很多
 *     （直接看到 "SurfaceFlinger"/"com.android.settings" 这种参数），但如上所说
 *     不保真，想用就手动开，不再是默认行为。
 * 两种都不做：真正按 AIDL 方法签名的逐字段类型标注（那需要一份"接口名+code ->
 * 参数类型列表"的映射表，超出这两种模式能做到的范围）。
 */

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "pairing.h"
#include "trace_syscall_table.h"

/* bionic 的 <sys/uio.h> 在这个 NDK 版本里没有暴露 process_vm_readv 的原型（这个
 * syscall 从 Linux 3.2/API 23 起就有，符号在 libc.so 里是真实存在的，只是头文件
 * 声明没跟上），手动声明一份，签名跟 man 7 process_vm_readv 一致。 */
extern ssize_t process_vm_readv(pid_t pid, const struct iovec *local_iov, unsigned long liovcnt,
                                const struct iovec *remote_iov, unsigned long riovcnt,
                                unsigned long flags);

#define PENDING_MAX 512
#define DIR_OUTBOUND 0 /* CALL_OUT -> 等 REPLY_IN */
#define DIR_INBOUND 1  /* CALL_IN -> 等 REPLY_OUT */

struct pending_entry {
  int in_use;
  uint64_t seq;
  int direction;
  int32_t pid, tid;
  uint32_t code;
  uint64_t ts_ns;
  char token[TRACE_TOKEN_MAX];
  /* -x 打开时，CALL_OUT 先不打印、整条暂存在这里，等 REPLY_IN 带回 sender_euid 再决定
   * 这一对是显示还是一起丢掉（见 g_external_only 的注释）。 */
  int deferred;
  struct trace_event req;
  /* 发给 servicemanager 的查询：解出来的服务名，回复里取到 handle 后登记进 handle 表。 */
  char svc_query[64];
  /* 这次调用是 INTERFACE_TRANSACTION：回复里是对端的接口描述符字符串。 */
  int interface_query;
  uint64_t target_handle;
};

static struct pending_entry g_pending[PENDING_MAX];
static uint64_t g_seq_counter = 0;

static void print_deferred_request(const struct pending_entry *e, const char *note);

#define NAME_CACHE_MAX 256
struct name_cache_entry {
  int32_t pid;
  char name[128];
};
static struct name_cache_entry g_name_cache[NAME_CACHE_MAX];
static int g_name_cache_n = 0;

static const char *proc_name(int32_t pid) {
  int i;
  FILE *f;
  char path[64];
  static char scratch[128];
  size_t n;

  for (i = 0; i < g_name_cache_n; i++)
    if (g_name_cache[i].pid == pid)
      return g_name_cache[i].name;

  scratch[0] = '\0';
  snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
  f = fopen(path, "r");
  if (f) {
    n = fread(scratch, 1, sizeof(scratch) - 1, f);
    fclose(f);
    scratch[n] = '\0'; /* cmdline 是 NUL 分隔的 argv，第一段就是进程名 */
  }
  if (scratch[0] == '\0')
    snprintf(scratch, sizeof(scratch), "pid-%d", pid);

  /* 满了按轮转覆盖最旧的一条（之前满 64 个就不再缓存，之后每个新 pid 的每条事件都要
   * 重新 fopen /proc/<pid>/cmdline，长时间追踪时成了 server 吞吐瓶颈）。 */
  {
    static int next_slot = 0;
    int slot;
    if (g_name_cache_n < NAME_CACHE_MAX) {
      slot = g_name_cache_n++;
    } else {
      slot = next_slot;
      next_slot = (next_slot + 1) % NAME_CACHE_MAX;
    }
    g_name_cache[slot].pid = pid;
    strncpy(g_name_cache[slot].name, scratch, sizeof(g_name_cache[slot].name) - 1);
    g_name_cache[slot].name[sizeof(g_name_cache[slot].name) - 1] = '\0';
  }
  return scratch;
}

/* 单向调用（TF_ONE_WAY）永远没有回复，不能入挂起表：入表的话它会一直占着槽位，
 * 而且同一线程之后一条"追踪开始前就发起、回复才到"的 unmatched 回复会按 LIFO 把它
 * 错配出来，显示成一对根本不相干的请求/回复。返回入表的条目，单向调用返回 NULL。 */
static struct pending_entry *push_pending(int direction, const struct trace_event *ev) {
  int i;
  if (ev->flags & TRACE_TF_ONE_WAY)
    return NULL;
  for (;;) {
    for (i = 0; i < PENDING_MAX; i++) {
      if (!g_pending[i].in_use) {
        struct pending_entry *e = &g_pending[i];
        memset(e, 0, sizeof(*e));
        e->in_use = 1;
        e->seq = ++g_seq_counter;
        e->direction = direction;
        e->pid = ev->pid;
        e->tid = ev->tid;
        e->code = ev->code;
        e->ts_ns = ev->ts_ns;
        e->target_handle = ev->handle;
        strncpy(e->token, ev->token, TRACE_TOKEN_MAX - 1);
        e->token[TRACE_TOKEN_MAX - 1] = '\0';
        e->req = *ev;
        return e;
      }
    }
    /* 池子满了：丢最旧的一条腾位置，打印提示而不是悄悄不记录。被丢的如果是 -x 暂存
     * 的请求，先把它打印出来，不能让它无声消失。 */
    {
      int oldest = -1;
      uint64_t oldest_seq = 0;
      for (i = 0; i < PENDING_MAX; i++) {
        if (g_pending[i].in_use && (oldest < 0 || g_pending[i].seq < oldest_seq)) {
          oldest_seq = g_pending[i].seq;
          oldest = i;
        }
      }
      if (oldest < 0)
        return NULL;
      fprintf(stderr, "[kpm-trace] pending 池已满(%d)，丢弃最旧的一条挂起调用\n", PENDING_MAX);
      if (g_pending[oldest].deferred)
        print_deferred_request(&g_pending[oldest], "（挂起表满被挤出，没等到回复）");
      g_pending[oldest].in_use = 0;
    }
  }
}

/* 找同 tid、同方向、序号最大（最近一次 push）的条目——LIFO 配对。 */
static int pop_pending(int direction, int32_t tid, struct pending_entry *out) {
  int i, best = -1;
  uint64_t best_seq = 0;
  for (i = 0; i < PENDING_MAX; i++) {
    if (g_pending[i].in_use && g_pending[i].direction == direction && g_pending[i].tid == tid) {
      if (best < 0 || g_pending[i].seq > best_seq) {
        best = i;
        best_seq = g_pending[i].seq;
      }
    }
  }
  if (best < 0)
    return 0;
  *out = g_pending[best];
  g_pending[best].in_use = 0;
  return 1;
}

static void fmt_time(uint64_t ts_ns, char *buf, size_t bufsz) {
  time_t sec;
  uint32_t usec;
  struct tm tmv;

  if (ts_ns == 0) {
    /* 内核符号没解出来时的兜底：用收包时间代替，不是真实触发时间。 */
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    ts_ns = (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
  }
  sec = (time_t)(ts_ns / 1000000000ULL);
  usec = (uint32_t)((ts_ns % 1000000000ULL) / 1000ULL);
  localtime_r(&sec, &tmv);
  snprintf(buf, bufsz, "%02d:%02d:%02d.%06u", tmv.tm_hour, tmv.tm_min, tmv.tm_sec, usec);
}

enum body_mode { BODY_MODE_HEX = 0, BODY_MODE_DECODED = 1 };
static int g_body_mode = BODY_MODE_HEX; /* 默认 hexdump，理由见文件头注释 */

void pairing_set_body_mode(int decoded) {
  g_body_mode = decoded ? BODY_MODE_DECODED : BODY_MODE_HEX;
}

#define DECODE_MAX_FIELDS 16

/* 字符串字段在 parcel 里占多少字节（含 4 字节长度前缀）。
 *   String16：Parcel::writeString16 写 int32 字符数 + (字符数+1)*2 字节（**带 2 字节
 *   UTF-16 NUL 结尾**）再补齐到 4 字节；String8 同理带 1 字节 NUL。
 * 2026-11 之前这里漏算了结尾 NUL：奇数长度时补齐恰好把它吞进去，看不出问题；偶数
 * 长度时少算 4 字节，下一个字段从 NUL 那个全零字（显示成多余的 `0`）开始读——
 * 之前文档示例里 `request: 140B 0 "com.android.phone" ...` 开头那个 0 就是它
 * （"android.content.pm.IPackageManager" 34 个字符，偶数）。SHELL_CMD 解析用的
 * try_string16_nulterm_at 算对了，当时以为那是 writeString16Vector 的特殊格式，
 * 其实就是普通 String16。 */
static inline uint32_t str16_advance(int32_t slen) {
  return 4u + ((((uint32_t)slen + 1u) * 2u + 3u) & ~3u);
}
static inline uint32_t str8_advance(int32_t slen) {
  return 4u + (((uint32_t)slen + 1u + 3u) & ~3u);
}

/* 在 off 处试探性解析一个 String16 字段：int32 长度前缀 + 该长度个 UTF-16LE 码元，
 * 校验全部可打印 ASCII。跟 trace_parcel.c::trace_extract_interface_token 是同一个
 * 算法，这里从"只看前 64 字节"放宽成"整个 body 任意位置都试"。成功则 *out_slen
 * 是字符数（可以是 0，代表合法的空字符串）。 */
static int try_string16_at(const uint8_t *data, uint32_t len, uint32_t off, int32_t *out_slen) {
  int32_t slen;
  uint32_t j, bytes;
  const uint8_t *s;

  if (off + 4 > len)
    return 0;
  slen = *(const int32_t *)(data + off);
  /* slen<=0 一起拒：0 的位模式（4 字节全 0）和 int32(0) 完全相同，没法靠字节区分
   * "空字符串"和"数值 0"——数值 0（状态码/flag/计数）在真实 parcel 里极常见，
   * 空字符串相对少见，宁可把两者都当数字打印，也不要让满屏的合法 0 都显示成 ""。
   * （已用随机数据模型验证过这条取舍）。 */
  if (slen <= 0 || slen > 256)
    return 0;
  bytes = (uint32_t)slen * 2u;
  if (off + 4 + bytes > len)
    return 0;
  s = data + off + 4;
  for (j = 0; j < (uint32_t)slen; j++) {
    uint8_t lo = s[j * 2], hi = s[j * 2 + 1];
    if (hi != 0 || lo < 0x20 || lo > 0x7e)
      return 0;
  }
  *out_slen = slen;
  return 1;
}

/* 在 off 处试探性解析一个 String8 字段：int32 长度前缀（**字节数**，不是字符数）+
 * 该长度个原始 UTF-8/ASCII 字节 + 补齐到 4 字节对齐，不带 NUL 结尾——这是真机
 * 测试时在 PackageManagerService 的真实响应里发现的第二种字符串编码（不是
 * Parcel.writeString()/writeInterfaceToken() 用的 String16，猜测是内部
 * Parcelable.writeToParcel 走的 writeString8 或类似的紧凑编码），跟 String16
 * 长得像（都是"int32 长度前缀 + 数据 + 4 字节对齐"）但每字符只占 1 字节、没有
 * UTF-16 那种隔一个字节就是 0 的模式，之前的 try_string16_at 认不出来，会把
 * 这类响应整个判定成"没有 String16 字段"回退成十六进制——能看到数据（十六进制
 * 侧栏里其实是可读的），但 decoded 模式没能把它解出来。
 * 字节布局在真机上核对过（`com.android.phone.PhoneApp`/`com.android.settings`
 * 这类真实包名，长度前缀等于确切字节数，紧跟着补齐字节，没有 NUL 终止符）。 */
static int try_string8_at(const uint8_t *data, uint32_t len, uint32_t off, int32_t *out_slen) {
  int32_t slen;
  uint32_t j;
  const uint8_t *s;

  if (off + 4 > len)
    return 0;
  slen = *(const int32_t *)(data + off);
  if (slen <= 0 || slen > 256) /* 同 String16 的经验上限和"0 不算合法字符串"取舍 */
    return 0;
  if (off + 4 + (uint32_t)slen > len)
    return 0;
  s = data + off + 4;
  for (j = 0; j < (uint32_t)slen; j++) {
    uint8_t c = s[j];
    if (c < 0x20 || c > 0x7e)
      return 0; /* 必须全部可打印 ASCII，非 ASCII/控制字符一律拒绝识别 */
  }
  *out_slen = slen;
  return 1;
}

/* 逐 4 字节对齐扫描 payload，贪心识别 String16/String8、其余当 int32/十六进制打印，
 * 拼成一行 `"str1" 42 0xdeadbeef "str2" ...`，最多 DECODE_MAX_FIELDS 个字段。
 * skip_token：CALL_OUT/CALL_IN 的 payload 从 offset 0 开始就是 interface token
 * 本身（我们没有把它从预览里摘掉），headline 已经打印过一次了，这里认出"开头第一个
 * 字段就是它"就跳过不重复打印，避免 "service_name -> android.os.IFoo#1" 后面
 * body 又跟一遍 "android.os.IFoo"。回复事件 skip_token 传空串，不跳过任何东西。
 *
 * 返回识别出的字符串字段个数（String16+String8 一起计）——调用方用它判断"这段
 * payload 看起来到底像不像 AIDL 常见的字符串/整数参数"，不像的话（比如 app 跟
 * 自己的 isolated 进程之间传输真正的二进制内容：加密块、压缩数据、序列化的
 * protobuf）就该整体回退成十六进制，而不是硬啃出一整行看似合理其实全是误判的
 * 十进制数字——见 print_body。
 *
 * ⚠ 这不是万能解药：只能兜住"整段完全没有字符串"的极端情况。如果二进制内容里恰好
 * 有一处 4 字节对齐的位置巧合地"看起来像"字符串长度前缀+可打印内容（对结构化但非
 * 随机的二进制，这种巧合不算罕见，String8 判定条件比 String16 更宽松——只要求
 * 每字节可打印 ASCII，不要求隔一个字节是 0，理论上误判概率比 String16 更高一点），
 * 那次误判会把后续所有字段的扫描位置带偏，这一条日志行看起来仍然"像"解析成功了，
 * 但从那个位置起全是错的——目前没有更好的通用解法（没有 schema 就没法 100% 确定
 * 切分点），真要核对就切 `-b hex`。 */
/* Android 每次 AIDL 调用，`Parcel::writeInterfaceToken()` 会在真正的 interface
 * token 字符串**前面**先写一个固定 12 字节的 StrictMode 头：
 *   int32 策略掩码（不同调用不一样，比如 0x80000000/0xc2000004/0xc0000034 都见过）
 *   int32 workSource uid（观察到的基本都是 -1）
 *   int32 固定标记 0x53595354（ASCII "TSYS"，这个值不变，是识别这个头部的关键）
 * 不是某个具体服务专属的格式，是 Parcel 序列化本身通用的写法——已在多个
 * `android.os.IServiceManager` 与 `IPackageManager` 调用中观察到同一个字节模式
 * （逐字节核对过）。之前 `skip_token` 只在偏移 0 处
 * 试探 token，因为没考虑到这个头部，实际数据里 token 几乎从来不在偏移 0（都在
 * 偏移 12），所以一直没生效——headline 已经打过一次服务名，body 里还会跟着把
 * 这 4 个字段（策略掩码/workSource/标记/token 本身）重复打一遍，纯噪音。
 * 返回识别出的头部字节数（找到就是 12），找不到返回 0（老实退回偏移 0 试探，
 * 兼容万一某次调用没有这个头的情况，不强行假设它一定存在）。 */
#define TRACE_STRICT_MODE_MARKER 0x53595354u /* "TSYS" */

static uint32_t skip_strict_mode_header(const uint8_t *data, uint32_t len) {
  uint32_t marker;
  if (len < 12)
    return 0;
  marker = *(const uint32_t *)(data + 8);
  return (marker == TRACE_STRICT_MODE_MARKER) ? 12u : 0u;
}

static int decode_parcel_fields(const uint8_t *data, uint32_t len, const char *skip_token, char *out,
                                size_t outsz) {
  uint32_t off = 0;
  size_t o = 0;
  int fields = 0;
  int wrote_any = 0;
  int string_fields = 0;

  if (outsz == 0)
    return 0;
  out[0] = '\0';

  if (skip_token && skip_token[0]) {
    uint32_t try_off = skip_strict_mode_header(data, len);
    int32_t slen;
    /* data+4 是 UTF-16LE（每字符 2 字节，低字节=ASCII 字符，高字节=0），skip_token
     * 是普通 ASCII C 字符串——不能直接 memcmp，要按 UTF-16 步长逐字符比。 */
    if (try_string16_at(data, len, try_off, &slen) && (uint32_t)slen == strlen(skip_token)) {
      uint32_t k;
      int match = 1;
      for (k = 0; k < (uint32_t)slen; k++) {
        if (data[try_off + 4 + k * 2] != (uint8_t)skip_token[k]) {
          match = 0;
          break;
        }
      }
      if (match)
        off = try_off + str16_advance(slen);
    }
  }

  while (off + 4 <= len && fields < DECODE_MAX_FIELDS && o + 8 < outsz) {
    int32_t slen;

    if (wrote_any)
      out[o++] = ' ';

    if (try_string16_at(data, len, off, &slen)) {
      uint32_t k;
      out[o++] = '"';
      for (k = 0; k < (uint32_t)slen && o + 2 < outsz; k++)
        out[o++] = (char)data[off + 4 + k * 2];
      if (o + 1 < outsz)
        out[o++] = '"';
      off += str16_advance(slen);
      string_fields++;
    } else if (try_string8_at(data, len, off, &slen)) {
      uint32_t k;
      out[o++] = '"';
      for (k = 0; k < (uint32_t)slen && o + 2 < outsz; k++)
        out[o++] = (char)data[off + 4 + k];
      if (o + 1 < outsz)
        out[o++] = '"';
      off += str8_advance(slen);
      string_fields++;
    } else {
      int32_t word = *(const int32_t *)(data + off);
      int n;
      if (word >= -1000000 && word <= 1000000)
        n = snprintf(out + o, outsz - o, "%d", word);
      else
        n = snprintf(out + o, outsz - o, "0x%08x", (uint32_t)word);
      if (n > 0)
        o += (size_t)n < outsz - o ? (size_t)n : outsz - o - 1;
      off += 4;
    }
    out[o < outsz ? o : outsz - 1] = '\0';
    wrote_any = 1;
    fields++;
  }
  if (off < len && o + 5 < outsz)
    snprintf(out + o, outsz - o, " ...");
  if (!wrote_any)
    snprintf(out, outsz, "(empty)");
  return string_fields;
}

/* ============================================================
 *  已知、稳定不变格式的事务号——不属于某个具体服务，是 libbinder 协议层面通用的
 *  保留事务（跟哪个接口无关，所有 BpBinder 都认），常量来自 AOSP
 *  frameworks/native/libs/binder/include/binder/IBinder.h 的
 *  B_PACK_CHARS('_',c1,c2,c3) 编码规则，真机已经验证过 PING(0x5F504E47) 和
 *  SHELL_COMMAND(0x5F434D44，`pm`/`cmd` 走的就是这个)。这类 code 显示成友好
 *  名字而不是一串跟接口无关的大数字，减少噪音。
 * ============================================================ */
#define TRACE_CODE_PING 0x5F504E47u         /* '_','P','N','G' */
#define TRACE_CODE_DUMP 0x5F444D50u         /* '_','D','M','P' */
#define TRACE_CODE_SHELL_COMMAND 0x5F434D44u /* '_','C','M','D'，真机验证过 */
#define TRACE_CODE_INTERFACE 0x5F4E5446u    /* '_','N','T','F'，真机验证过 */
#define TRACE_CODE_SYSPROPS 0x5F535052u     /* '_','S','P','R' */
#define TRACE_CODE_EXTENSION 0x5F455854u    /* '_','E','X','T' */
/* AOSP IBinder.h 里留的两个彩蛋，数值按同一套 B_PACK_CHARS 规则算出来的，没有
 * 真机撞见过，但算法跟已验证的 PING/SHELL_CMD/INTERFACE 是同一个，可信度高。 */
#define TRACE_CODE_TWEET 0x5F545754u        /* '_','T','W','T' */
#define TRACE_CODE_LIKE 0x5F4C494Bu         /* '_','L','I','K' */

static const char *well_known_code_name(uint32_t code) {
  switch (code) {
  case TRACE_CODE_PING:
    return "PING";
  case TRACE_CODE_DUMP:
    return "DUMP";
  case TRACE_CODE_SHELL_COMMAND:
    return "SHELL_CMD";
  case TRACE_CODE_INTERFACE:
    return "INTERFACE";
  case TRACE_CODE_SYSPROPS:
    return "SYSPROPS";
  case TRACE_CODE_EXTENSION:
    return "EXTENSION";
  case TRACE_CODE_TWEET:
    return "TWEET";
  case TRACE_CODE_LIKE:
    return "LIKE";
  default:
    return NULL;
  }
}

/* 打印方法号：认识的保留事务显示友好名字，不认识的（也就是绝大多数真正的 AIDL
 * 方法号，比如 IPackageManager#9）还是老老实实打数字——这条不是猜的，是 libbinder
 * 协议层面固定编码，不会因为接口不同而变化，真机验证过 PING/SHELL_CMD 两个。 */
static void fmt_code(char *buf, size_t bufsz, uint32_t code) {
  const char *name = well_known_code_name(code);
  if (name)
    snprintf(buf, bufsz, "%s", name);
  else
    snprintf(buf, bufsz, "%u", code);
}

/* ============================================================
 *  SHELL_COMMAND_TRANSACTION 专用参数解析——`pm`/`cmd` 这类走 shell command
 *  机制的调用，之前发现它们的 interface token 提取不到（parcel 最前面是三个
 *  文件描述符对象，不是字符串），只能回退十六进制、看着一堆噪音。但这个事务号
 *  的 parcel 布局是固定的、真机核对过字节（Python 手动解析过真实抓到的数据）：
 *    3 个 24 字节的 binder_fd_object（stdin/stdout/stderr，各自
 *    type(4B)+flags(4B)+fd(8B,联合体里只用低 32 位)+cookie(8B)）
 *    + int32 argc
 *    + argc 个字符串参数——**跟通用 decode_parcel_fields 认的 String16 格式不
 *      一样**：这里每个字符串除了 `int32 字符数前缀 + UTF-16LE 内容` 之外还带一个
 *      2 字节 UTF-16 NUL 结尾符再补齐到 4 字节对齐（`Parcel::writeString16Vector`
 *      的约定，跟 `writeInterfaceToken`/普通 `writeString16` 单个字符串没有这个
 *      额外的结尾符不一样，两种格式混在一起会解析错位，所以这里单独写一个函数，
 *      不复用 `try_string16_at`）。
 *    + 后面还有 shellCallback/resultReceiver 两个 binder 引用（这次没有解码，
 *      对读懂"调用的是什么命令"没有帮助，跳过）。 */
static int try_string16_nulterm_at(const uint8_t *data, uint32_t len, uint32_t off, int32_t *out_slen,
                                   uint32_t *out_advance) {
  int32_t slen;
  uint32_t j, bytes, advance;
  const uint8_t *s;

  if (off + 4 > len)
    return 0;
  slen = *(const int32_t *)(data + off);
  if (slen < 0 || slen > 256)
    return 0;
  bytes = (uint32_t)slen * 2u;
  if (off + 4 + bytes > len)
    return 0;
  s = data + off + 4;
  for (j = 0; j < (uint32_t)slen; j++) {
    uint8_t lo = s[j * 2], hi = s[j * 2 + 1];
    if (hi != 0 || lo < 0x20 || lo > 0x7e)
      return 0;
  }
  *out_slen = slen;
  advance = 4 + bytes + 2u; /* +2：UTF-16 NUL 结尾符 */
  *out_advance = (advance + 3u) & ~3u;
  return 1;
}

#define SHELL_CMD_FD_OBJ_SIZE 24u /* type(4)+flags(4)+fd联合体(8)+cookie(8) */
#define SHELL_CMD_NUM_FDS 3u      /* stdin/stdout/stderr */

/* 成功返回 1，把解出的参数拼成一行（"list packages" 这种）写进 out；解不出来
 * （数据太短/字段不合法，比如版本差异导致布局变了）返回 0，调用方退回老的
 * hex/decoded 逻辑，不强行凑一个可能错误的结果。 */
static int try_format_shell_command(const uint8_t *data, uint32_t len, char *out, size_t outsz) {
  uint32_t off = SHELL_CMD_FD_OBJ_SIZE * SHELL_CMD_NUM_FDS;
  int32_t argc, i;
  size_t o = 0;

  if (off + 4 > len)
    return 0;
  argc = *(const int32_t *)(data + off);
  if (argc < 0 || argc > 64) /* shell 命令参数不会离谱地多，防止误判成合法数据 */
    return 0;
  off += 4;

  if (outsz == 0)
    return 0;
  out[0] = '\0';
  for (i = 0; i < argc; i++) {
    int32_t slen;
    uint32_t advance, k;

    if (!try_string16_nulterm_at(data, len, off, &slen, &advance))
      return 0; /* 布局跟预期不符，老实认输，别硬凑 */
    if (i > 0 && o + 1 < outsz)
      out[o++] = ' ';
    for (k = 0; k < (uint32_t)slen && o + 1 < outsz; k++)
      out[o++] = (char)data[off + 4 + k * 2];
    out[o < outsz ? o : outsz - 1] = '\0';
    off += advance;
  }
  return 1;
}

/* 经典 hexdump 格式：偏移 + 十六进制（8 字节一组空一格）+ ASCII 侧栏，仿
 * `hexdump -C`/`xxd`。逐字节精确展示，不做任何"猜这是什么类型"的判断，所以不存在
 * decoded 模式那种"猜错一次带偏后面所有内容"的风险。payload 已经是内核侧按
 * TRACE_PAYLOAD_MAX(512B) 截断过的预览，这里全部打出来（最多 32 行）。 */
static void print_hex(const char *label, const struct trace_event *ev, const char *note) {
  uint32_t i, j, n = ev->payload_len;

  printf("    %s: %uB%s%s\n", label, ev->data_size, ev->truncated ? " 截断" : "", note ? note : "");
  for (i = 0; i < n; i += 16) {
    uint32_t rowlen = (n - i < 16) ? (n - i) : 16;

    printf("      %04x:", i);
    for (j = 0; j < 16; j++) {
      if (j == 8)
        printf(" ");
      if (j < rowlen)
        printf(" %02x", ev->payload[i + j]);
      else
        printf("   ");
    }
    printf("  |");
    for (j = 0; j < rowlen; j++) {
      unsigned char c = ev->payload[i + j];
      putchar(isprint(c) ? (int)c : '.');
    }
    printf("|\n");
  }
}

/* request/response 的 body：hex 模式（默认）给逐字节精确的 hexdump，decoded 模式
 * （`-b decoded` 显式开启）给一行启发式解析后的字段列表，label 是 "request"/
 * "response"。
 *
 * decoded 模式下如果整段扫描一个 String16 字段都没找到、且长度不算太小（够得上
 * "一两个整数参数"之外的量级），自动回退成十六进制——这段大概率是 app 跟自己的
 * isolated 进程之间传的真正二进制内容（加密块/压缩数据/序列化对象），硬凑一行
 * "看起来像解析成功"其实全是猜的十进制数字没有意义，不如老实给十六进制。阈值
 * 32B 是为了不误伤"两三个整数参数、没有字符串"这种同样常见、但本来就该显示成
 * 十进制的正常调用——纯粹的经验取舍，不是精确判定。 */
#define DECODE_BINARY_FALLBACK_MIN_LEN 32u

/* ============================================================
 *  回复的结果解码（2026-11）
 *
 *  1. TF_STATUS_CODE：driver 标了这个 flag 的回复，parcel 里只有一个 int32 status_t
 *     （对端在 onTransact 返回了错误，比如 UNKNOWN_TRANSACTION/PERMISSION_DENIED），
 *     不是正常的 AIDL 回复内容。
 *  2. AIDL 异常头：Java/C++ AIDL 生成的回复第一个 int32 是异常码（Parcel.writeException/
 *     writeNoException），非 0 时后面跟一个 String16 消息。只在"异常码在已知集合里
 *     且后面紧跟一个合法 String16（或 -1 表示 null 字符串）"时才认，避免把普通整数
 *     回复误报成异常——手写 Parcel 的 native 服务回复不一定有这个头。
 * ============================================================ */
static const char *status_t_name(int32_t st) {
  switch (st) {
  case 0: return "OK";
  case -1: return "PERMISSION_DENIED";
  case -2: return "NAME_NOT_FOUND";
  case -11: return "WOULD_BLOCK";
  case -12: return "NO_MEMORY";
  case -17: return "ALREADY_EXISTS";
  case -19: return "NO_INIT";
  case -22: return "BAD_VALUE";
  case -32: return "DEAD_OBJECT";
  case -38: return "INVALID_OPERATION";
  case -61: return "NOT_ENOUGH_DATA";
  case -74: return "UNKNOWN_TRANSACTION";
  case -75: return "BAD_INDEX";
  case -110: return "TIMED_OUT";
  case (int32_t)0x80000000: return "UNKNOWN_ERROR";
  case (int32_t)0x80000001: return "BAD_TYPE";
  case (int32_t)0x80000002: return "FAILED_TRANSACTION";
  case (int32_t)0x80000007: return "FDS_NOT_ALLOWED";
  case (int32_t)0x80000008: return "UNEXPECTED_NULL";
  default: return NULL;
  }
}

static const char *aidl_exception_name(int32_t code) {
  switch (code) {
  case -1: return "SecurityException";
  case -2: return "BadParcelableException";
  case -3: return "IllegalArgumentException";
  case -4: return "NullPointerException";
  case -5: return "IllegalStateException";
  case -6: return "NetworkOnMainThreadException";
  case -7: return "UnsupportedOperationException";
  case -8: return "ServiceSpecificException";
  case -9: return "ParcelableException";
  case -129: return "TransactionFailedException";
  default: return NULL;
  }
}

/* 认出 AIDL 异常头就把一行描述写进 out 返回 1，认不出返回 0。 */
static int try_decode_aidl_exception(const uint8_t *data, uint32_t len, char *out, size_t outsz) {
  int32_t code, slen;
  const char *name;
  size_t o;

  if (len < 8)
    return 0;
  code = *(const int32_t *)data;
  name = aidl_exception_name(code);
  if (!name)
    return 0;
  slen = *(const int32_t *)(data + 4);
  if (slen == -1) {
    snprintf(out, outsz, "%s（无消息）", name);
    return 1;
  }
  if (!try_string16_at(data, len, 4, &slen))
    return 0;
  o = (size_t)snprintf(out, outsz, "%s: \"", name);
  {
    uint32_t k;
    for (k = 0; k < (uint32_t)slen && o + 2 < outsz; k++)
      out[o++] = (char)data[8 + k * 2];
  }
  if (o + 1 < outsz)
    out[o++] = '"';
  out[o < outsz ? o : outsz - 1] = '\0';
  if (code == -8) { /* ServiceSpecificException 后面还有一个 int32 错误码 */
    uint32_t after = 4 + str16_advance(slen);
    if (after + 4 <= len && o + 24 < outsz)
      snprintf(out + o, outsz - o, " errorCode=%d", *(const int32_t *)(data + after));
  }
  return 1;
}

/* ============================================================
 *  handle → 服务名/接口名 表（2026-11）
 *
 *  binder handle 只是进程内部的编号，本身没有名字；interface token 解不出来的调用
 *  （pm/cmd 走的 SHELL_COMMAND_TRANSACTION、PING/INTERFACE 这类保留事务、HIDL）
 *  headline 只能显示 (unknown-interface)。这里旁路观察两类回复建一张表：
 *    - 发给 handle 0（servicemanager）的 getService/checkService 类查询：请求里有服务名
 *      String16，回复里有一个 flat_binder_object（type=BINDER_TYPE_HANDLE），取出它的
 *      handle 号登记 (pid, handle) → 服务名。
 *    - INTERFACE_TRANSACTION（'_NTF'）：回复就是对端的接口描述符 String16，登记
 *      (pid, handle) → 接口名。
 *  局限：attach 之前就已经拿到的 handle 观察不到；handle 被释放后复用给别的对象时
 *  表里的名字会过期（概率低，没有做失效处理）。按方法号判断"是不是查询"会随 Android
 *  版本变化，所以这里不看方法号，只看"发给 handle 0 + 请求里有服务名 + 回复里有
 *  handle 对象"这个结构。
 * ============================================================ */
#define TRACE_BINDER_TYPE_HANDLE 0x73682a85u /* B_PACK_CHARS('s','h','*',0x85) */
#define HANDLE_MAP_MAX 512

struct handle_name {
  int32_t pid;
  uint32_t handle;
  char svc[64];
  char iface[TRACE_TOKEN_MAX];
};
static struct handle_name g_hmap[HANDLE_MAP_MAX];
static int g_hmap_n = 0;

static struct handle_name *hmap_find(int32_t pid, uint32_t handle) {
  int i;
  for (i = 0; i < g_hmap_n; i++)
    if (g_hmap[i].pid == pid && g_hmap[i].handle == handle)
      return &g_hmap[i];
  return NULL;
}

static struct handle_name *hmap_get(int32_t pid, uint32_t handle) {
  struct handle_name *h = hmap_find(pid, handle);
  if (h)
    return h;
  if (g_hmap_n >= HANDLE_MAP_MAX)
    g_hmap_n = 0; /* 满了从头覆盖：只是显示用的缓存，丢旧条目不影响正确性 */
  h = &g_hmap[g_hmap_n++];
  memset(h, 0, sizeof(*h));
  h->pid = pid;
  h->handle = handle;
  return h;
}

/* 把 String16 拷成 ASCII C 字符串。 */
static void copy_string16(const uint8_t *data, uint32_t off, int32_t slen, char *out, size_t outsz) {
  uint32_t k;
  for (k = 0; k < (uint32_t)slen && k + 1 < outsz; k++)
    out[k] = (char)data[off + 4 + k * 2];
  out[k < outsz ? k : outsz - 1] = '\0';
}

/* CALL_OUT 到 handle 0：跳过 StrictMode 头和 interface token，取下一个 String16 当服务名。 */
static void sm_extract_query(const struct trace_event *ev, char *out, size_t outsz) {
  uint32_t off = skip_strict_mode_header(ev->payload, ev->payload_len);
  int32_t slen;

  out[0] = '\0';
  if (ev->handle != 0 || !strstr(ev->token, "IServiceManager"))
    return;
  if (!try_string16_at(ev->payload, ev->payload_len, off, &slen))
    return;
  off += str16_advance(slen); /* 跳过 token 本身 */
  if (!try_string16_at(ev->payload, ev->payload_len, off, &slen))
    return;
  copy_string16(ev->payload, off, slen, out, outsz);
}

/* servicemanager 的回复里找第一个 handle 类型的 flat_binder_object（type,flags,handle,cookie）。 */
static int sm_reply_find_handle(const struct trace_event *ev, uint32_t *out_handle) {
  uint32_t off;
  for (off = 0; off + 16 <= ev->payload_len; off += 4) {
    if (*(const uint32_t *)(ev->payload + off) == TRACE_BINDER_TYPE_HANDLE) {
      *out_handle = *(const uint32_t *)(ev->payload + off + 8);
      return 1;
    }
  }
  return 0;
}

/* 回复到达时更新 handle 表。 */
static void hmap_learn_from_reply(const struct pending_entry *req, const struct trace_event *reply) {
  if (req->svc_query[0]) {
    uint32_t h;
    if (sm_reply_find_handle(reply, &h)) {
      struct handle_name *e = hmap_get(req->pid, h);
      strncpy(e->svc, req->svc_query, sizeof(e->svc) - 1);
      e->svc[sizeof(e->svc) - 1] = '\0';
    }
  } else if (req->interface_query) {
    int32_t slen;
    if (try_string16_at(reply->payload, reply->payload_len, 0, &slen)) {
      struct handle_name *e = hmap_get(req->pid, (uint32_t)req->target_handle);
      copy_string16(reply->payload, 0, slen, e->iface, sizeof(e->iface));
    }
  }
}

/* CALL_OUT 的目标名字：token 优先；没有 token 就查 handle 表。buf 写成
 * "android.os.IFoo" / "android.os.IFoo[svc=foo]" / "[svc=foo]" 之一，都没有返回 NULL。 */
static const char *call_target_name(const struct trace_event *ev, char *buf, size_t bufsz) {
  const struct handle_name *h = hmap_find(ev->pid, (uint32_t)ev->handle);
  const char *iface = ev->token[0] ? ev->token : (h && h->iface[0] ? h->iface : NULL);

  if (h && h->svc[0]) {
    if (iface)
      snprintf(buf, bufsz, "%s[svc=%s]", iface, h->svc);
    else
      snprintf(buf, bufsz, "[svc=%s]", h->svc);
    return buf;
  }
  if (iface) {
    snprintf(buf, bufsz, "%s", iface);
    return buf;
  }
  return NULL;
}

static void print_body(const char *label, const struct trace_event *ev) {
  char text[160];
  int string_fields;

  if (ev->payload_len == 0) {
    printf("    %s: (empty, %uB)\n", label, ev->data_size);
    return;
  }

  if (!strcmp(label, "response")) {
    char exc[160];
    if ((ev->flags & TRACE_TF_STATUS_CODE) && ev->payload_len >= 4) {
      int32_t st = *(const int32_t *)ev->payload;
      const char *nm = status_t_name(st);
      printf("    %s: status=%d%s%s%s（对端 onTransact 返回错误，不是正常回复内容）\n", label, st, nm ? " (" : "",
             nm ? nm : "", nm ? ")" : "");
      return;
    }
    if (try_decode_aidl_exception(ev->payload, ev->payload_len, exc, sizeof(exc)))
      printf("    ⚠ 异常: %s\n", exc);
  }

  /* SHELL_COMMAND_TRANSACTION（`pm`/`cmd` 走的那个）用专用解析，不管 -b hex 还是
   * decoded 都优先用它——这不是启发式猜测，是已经真机核对过字节的固定格式，
   * 比通用 hex/decoded 都更准确、更干净，没必要藏在 -b decoded 开关后面。
   * 只对 request 生效（参数在这个方向），response 那边这个事务号本身就没什么
   * 有意义的内容（通常是个 int32 状态码），走老逻辑就够。 */
  if (!strcmp(label, "request") && ev->code == TRACE_CODE_SHELL_COMMAND &&
      try_format_shell_command(ev->payload, ev->payload_len, text, sizeof(text))) {
    printf("    %s: %uB%s shell command: %s\n", label, ev->data_size, ev->truncated ? " 截断" : "", text);
    return;
  }

  if (g_body_mode == BODY_MODE_HEX) {
    print_hex(label, ev, "");
    return;
  }

  string_fields = decode_parcel_fields(ev->payload, ev->payload_len, ev->token, text, sizeof(text));
  if (string_fields == 0 && ev->payload_len >= DECODE_BINARY_FALLBACK_MIN_LEN) {
    print_hex(label, ev, "（无 String16 字段，判断为二进制内容，回退十六进制）");
    return;
  }
  printf("    %s: %uB%s %s\n", label, ev->data_size, ev->truncated ? " 截断" : "", text);
}

/* token 有可能没解出来（interface token 提取失败，或者这本来就是一条回复——回复
 * 包一般不带 token，靠配对到的请求补）。统一在这里给个占位，不要让人看到空字符串。 */
static const char *token_or_placeholder(const char *token) {
  return (token && token[0]) ? token : "(unknown-interface)";
}

/* ============================================================
 *  硬件观察点命中的渲染：寄存器快照 + 用户态栈回溯
 *
 * 内核侧只给了 pc/sp/fp（异常上下文不能碰用户内存，见 kpm/src/trace.h）。
 * 真正的帧指针链式回溯放在这里、用 process_vm_readv
 * （标准 syscall，root 能读任意进程内存）在普通进程上下文里做——比在内核态做
 * 用户栈回溯更安全，也更简单（不用管内核版本相关的 f_path_offset）。
 * ============================================================ */

#define BT_MAX_FRAMES 16

/* AAPCS64 约定：每个栈帧开头是 [prev_fp][saved_lr]，帧指针链单向递增（栈往低地址
 * 增长，调用链上更早的帧 fp 更大）。frames[0] 永远是命中时的 pc 本身。 */
static int backtrace_capture(pid_t pid, uint64_t start_fp, uint64_t start_pc, uint64_t *frames,
                             int max_frames) {
  uint64_t fp = start_fp;
  int n = 0;

  if (max_frames <= 0)
    return 0;
  frames[n++] = start_pc;

  while (n < max_frames && fp && (fp & 0x7) == 0) {
    uint64_t buf[2]; /* buf[0]=prev fp, buf[1]=saved lr */
    struct iovec local = {buf, sizeof(buf)};
    struct iovec remote = {(void *)(uintptr_t)fp, sizeof(buf)};
    ssize_t r = process_vm_readv(pid, &local, 1, &remote, 1, 0);

    if (r != (ssize_t)sizeof(buf))
      break; /* 读不到（栈尾/权限/地址不对）：链到此为止 */
    if (buf[1] == 0)
      break; /* 返回地址为空：链断了 */
    frames[n++] = buf[1];
    if (buf[0] <= fp)
      break; /* fp 没有单调前进：防止畸形/被破坏的栈导致死循环 */
    fp = buf[0];
  }
  return n;
}

/* 每个逻辑断点的上报序号缓存：seq 由内核在每次硬件命中时递增（含被抑制的），
 * 事件带回的 seq 不连续就说明有命中没上报。 */
/* 注：不再按事件到达顺序计算 seq 空洞。多线程下 seq 是原子分配的，事件入队/到达
 * 顺序可能乱序，而"抑制的重投递"也会消耗 seq 但不产生事件；按到达顺序算会把这两类
 * 正常情况误报成"丢报"（真机多线程压测里出现过 缺82 / ring_dropped=0 / 抑制=68）。
 * 丢失以退出时 BP_STATS 的权威计数为准：missing = hits - reported - suppressed -
 * filtered（main.c 的断点统计行）。seq 只用于关联/定位。 */

/* ============================================================
 *  命中时的寄存器快照 / 内存读取 / 观察点值（--regs、--mem-read、-w 值回读）
 *
 *  所有用户内存读取都在 server 进程里用 process_vm_readv 做（普通进程上下文），
 *  不在内核异常上下文碰用户内存。时间上比命中晚几毫秒，目标可能已经继续执行，
 *  所以这些值是"命中后立即采样的近似值"，做状态判定够用，不能当作原子快照。
 * ============================================================ */
static int g_show_regs = 0;
#define PAIRING_MAX_MEM_READ 4
static struct pairing_mem_read g_mem_reads[PAIRING_MAX_MEM_READ];
static int g_mem_read_n = 0;

void pairing_set_show_regs(int on) {
  g_show_regs = on;
}

void pairing_set_mem_reads(const struct pairing_mem_read *r, int n) {
  if (n > PAIRING_MAX_MEM_READ)
    n = PAIRING_MAX_MEM_READ;
  if (n > 0)
    memcpy(g_mem_reads, r, (size_t)n * sizeof(r[0]));
  g_mem_read_n = n;
}

/* 完整 maps 缓存：--regs 的模块归属和 --mem-read 的 模块+偏移 都要看所有映射，
 * 不能复用回溯用的"只收可执行段"缓存。500ms 同 pid 复用，避免热观察点每条命中
 * 重读几千行 maps。 */
struct pairing_full_map {
  uint64_t start, end, off;
  char name[256];
};
static struct pairing_full_map *g_fmaps = NULL;
static int g_fmaps_n = 0, g_fmaps_cap = 0;
static pid_t g_fmaps_pid = 0;
static uint64_t g_fmaps_ms = 0;

static uint64_t mono_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void full_maps_reload(pid_t pid) {
  char path[64], line[1024];
  FILE *f;
  uint64_t now = mono_ms();

  if (pid == g_fmaps_pid && g_fmaps && now - g_fmaps_ms < 500)
    return;
  g_fmaps_n = 0;
  g_fmaps_pid = pid;
  g_fmaps_ms = now;
  snprintf(path, sizeof(path), "/proc/%d/maps", pid);
  f = fopen(path, "r");
  if (!f)
    return;
  while (fgets(line, sizeof(line), f)) {
    unsigned long start, end, off, inode;
    char perms[8], dev[16];
    int consumed = 0;
    if (sscanf(line, "%lx-%lx %7s %lx %15s %lu %n", &start, &end, perms, &off, dev, &inode,
               &consumed) < 6)
      continue;
    if (consumed <= 0)
      continue;
    {
      char *name = line + consumed;
      char *nl;
      while (*name == ' ')
        name++;
      nl = strchr(name, '\n');
      if (nl)
        *nl = '\0';
      if (g_fmaps_n >= g_fmaps_cap) {
        int ncap = g_fmaps_cap ? g_fmaps_cap * 2 : 256;
        struct pairing_full_map *p = realloc(g_fmaps, (size_t)ncap * sizeof(*p));
        if (!p)
          break;
        g_fmaps = p;
        g_fmaps_cap = ncap;
      }
      g_fmaps[g_fmaps_n].start = start;
      g_fmaps[g_fmaps_n].end = end;
      g_fmaps[g_fmaps_n].off = off;
      snprintf(g_fmaps[g_fmaps_n].name, sizeof(g_fmaps[g_fmaps_n].name), "%s", name);
      g_fmaps_n++;    }
  }
  fclose(f);
}

static const char *path_base(const char *p) {
  const char *s = strrchr(p, '/');
  return s ? s + 1 : p;
}

/* 同一个文件可能有多个段映射（Android linker 常把多个段都按文件偏移 0 映射），
 * 模块基址要取该文件所有映射里最低的 start，而不是用 start - file_off 推。 */
static uint64_t module_lowest_start(const char *name) {
  uint64_t lo = 0;
  int i, found = 0;
  for (i = 0; i < g_fmaps_n; i++) {
    if (strcmp(g_fmaps[i].name, name))
      continue;
    if (!found || g_fmaps[i].start < lo) {
      lo = g_fmaps[i].start;
      found = 1;
    }
  }
  return found ? lo : 0;
}

/* v 落在哪个映射里；返回 1 并写 "文件名+0x偏移"（偏移相对文件/模块基址）。 */
static int resolve_value(pid_t pid, uint64_t v, char *out, size_t outsz) {
  int lo = 0, hi, found = -1;
  full_maps_reload(pid);
  hi = g_fmaps_n - 1;
  while (lo <= hi) {
    int mid = lo + (hi - lo) / 2;
    if (v < g_fmaps[mid].start)
      hi = mid - 1;
    else if (v >= g_fmaps[mid].end)
      lo = mid + 1;
    else {
      found = mid;
      break;
    }
  }
  if (found >= 0) {
    struct pairing_full_map *m = &g_fmaps[found];
    if (m->name[0] == '/') {
      uint64_t base = module_lowest_start(m->name);
      if (base && v >= base)
        snprintf(out, outsz, "%s+0x%llx", path_base(m->name), (unsigned long long)(v - base));
      else
        snprintf(out, outsz, "%s+0x%llx", path_base(m->name),
                 (unsigned long long)(v - m->start + m->off));
    } else if (m->name[0]) {
      snprintf(out, outsz, "%s+0x%llx", m->name, (unsigned long long)(v - m->start));
    } else {
      snprintf(out, outsz, "[anon]+0x%llx", (unsigned long long)(v - m->start));
    }
    return 1;
  }
  out[0] = '\0';
  return 0;
}

static uint64_t snapshot_reg(const struct trace_reg_snapshot *s, int reg) {
  if (reg >= 0 && reg <= 30)
    return s->x[reg];
  if (reg == TRACE_COND_REG_SP)
    return s->sp;
  if (reg == TRACE_COND_REG_PC)
    return s->pc;
  return 0;
}

static void reg_label(int reg, uint32_t width, char *out, size_t n) {
  if (reg >= 0 && reg <= 30)
    snprintf(out, n, "%c%d", width == 32 ? 'w' : 'x', reg);
  else if (reg == TRACE_COND_REG_SP)
    snprintf(out, n, "sp");
  else
    snprintf(out, n, "pc");
}

static ssize_t read_remote(pid_t pid, uint64_t addr, void *buf, size_t len) {
  struct iovec local, remote;
  ssize_t n;
  local.iov_base = buf;
  local.iov_len = len;
  remote.iov_base = (void *)(uintptr_t)addr;
  remote.iov_len = len;
  n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
  return n;
}

static void print_hexdump_block(const uint8_t *buf, int len) {
  int i, j;
  for (i = 0; i < len; i += 16) {
    printf("      %04x:", i);
    for (j = 0; j < 16; j++) {
      if (i + j < len)
        printf(" %02x", buf[i + j]);
      else
        printf("   ");
      if (j == 7)
        printf(" ");
    }
    printf("  |");
    for (j = 0; j < 16 && i + j < len; j++) {
      unsigned char c = buf[i + j];
      printf("%c", c >= 0x20 && c < 0x7f ? c : '.');
    }
    printf("|\n");
  }
}

static const struct trace_reg_snapshot *event_regs(const struct trace_event *ev) {
  if (!(ev->flags & TRACE_HWBP_FLAG_REGS) || ev->payload_len < sizeof(struct trace_reg_snapshot))
    return NULL;
  return (const struct trace_reg_snapshot *)ev->payload;
}

static void print_regs_snapshot(const struct trace_event *ev) {
  const struct trace_reg_snapshot *s;
  int i;
  char attr[224];

  if (!g_show_regs)
    return;
  s = event_regs(ev);
  if (!s) {
    printf("      regs: 没有寄存器快照（内核模块版本不匹配，或 --regs 未打开采集）\n");
    return;
  }
  for (i = 0; i <= 30; i++) {
    resolve_value(ev->pid, s->x[i], attr, sizeof(attr));
    printf("      x%-2d = 0x%016llx%s%s\n", i, (unsigned long long)s->x[i], attr[0] ? "  " : "", attr);
  }
  resolve_value(ev->pid, s->sp, attr, sizeof(attr));
  printf("      sp  = 0x%016llx%s%s\n", (unsigned long long)s->sp, attr[0] ? "  " : "", attr);
  resolve_value(ev->pid, s->pc, attr, sizeof(attr));
  printf("      pc  = 0x%016llx%s%s\n", (unsigned long long)s->pc, attr[0] ? "  " : "", attr);
}

static void print_mem_reads(const struct trace_event *ev) {
  const struct trace_reg_snapshot *s;
  int i;

  if (g_mem_read_n <= 0)
    return;
  s = event_regs(ev);
  for (i = 0; i < g_mem_read_n; i++) {
    struct pairing_mem_read *r = &g_mem_reads[i];
    uint64_t addr;
    char label[32], attr[224], buf[256];
    ssize_t n;

    if (r->is_reg) {
      char offbuf[32] = "";
      if (!s) {
        printf("      mem-read #%d: 没有寄存器快照\n", i);
        continue;
      }
      reg_label(r->reg, r->width, label, sizeof(label));
      addr = snapshot_reg(s, r->reg);
      if (r->width == 32)
        addr = (uint32_t)addr;
      addr += (uint64_t)r->addend;
      if (r->addend > 0)
        snprintf(offbuf, sizeof(offbuf), "+0x%llx", (unsigned long long)r->addend);
      else if (r->addend < 0)
        snprintf(offbuf, sizeof(offbuf), "-0x%llx", (unsigned long long)(-r->addend));
      printf("      mem[%s%s = 0x%llx] %uB:\n", label, offbuf, (unsigned long long)addr, r->len);
    } else {
      addr = r->addr;
      printf("      mem[0x%llx] %uB:\n", (unsigned long long)addr, r->len);
    }
    n = read_remote(ev->pid, addr, buf, r->len);
    if (n < 0) {
      printf("        读取失败: %s\n", strerror(errno));
      continue;
    }
    if ((uint32_t)n < r->len)
      printf("        只读到 %zd/%u 字节\n", n, r->len);
    print_hexdump_block((const uint8_t *)buf, (int)n);
    if (resolve_value(ev->pid, addr, attr, sizeof(attr)))
      printf("        @ %s\n", attr);
  }
}

/* 观察点值回读：perf 在访问完成后才报，所以"旧值"只能靠上一次采样缓存。
 * 纯 W 观察点（-w :w）每次都是写，旧值=上次采样（注册时先采一次基线）；
 * R 只打当前值；RW 无法区分本次是读还是写，标"上次采样"避免误导。 */
struct pairing_wp_val {
  int used;
  int pid;
  uint64_t addr;
  uint32_t len;
  uint64_t val;
  int have;
};
static struct pairing_wp_val g_wpv[8];

static struct pairing_wp_val *wp_val_slot(int pid, uint64_t addr, uint32_t len, int create) {
  int i, free_i = -1;
  for (i = 0; i < 8; i++) {
    if (g_wpv[i].used && g_wpv[i].pid == pid && g_wpv[i].addr == addr && g_wpv[i].len == len)
      return &g_wpv[i];
    if (!g_wpv[i].used && free_i < 0)
      free_i = i;
  }
  if (!create || free_i < 0)
    return NULL;
  g_wpv[free_i].used = 1;
  g_wpv[free_i].pid = pid;
  g_wpv[free_i].addr = addr;
  g_wpv[free_i].len = len;
  g_wpv[free_i].have = 0;
  return &g_wpv[free_i];
}

static uint64_t masked_val(const uint8_t *b, uint32_t len) {
  uint64_t v = 0;
  uint32_t i;
  for (i = 0; i < len && i < 8; i++)
    v |= (uint64_t)b[i] << (i * 8);
  return v;
}

void pairing_prime_wp(int pid, uint64_t addr, uint32_t len) {
  struct pairing_wp_val *s = wp_val_slot(pid, addr, len, 1);
  uint8_t b[8];
  ssize_t n;
  if (!s || len == 0 || len > 8)
    return;
  n = read_remote(pid, addr, b, len);
  if (n == (ssize_t)len) {
    s->val = masked_val(b, len);
    s->have = 1;
  }
}

static void print_wp_value(const struct trace_event *ev) {
  uint32_t len = ev->flags & 0xff;
  uint8_t b[8];
  ssize_t n;
  struct pairing_wp_val *s;
  uint64_t v;

  if (ev->code == TRACE_HW_BREAKPOINT_X || ev->code == TRACE_BP_CODE_SW || len == 0 || len > 8)
    return;
  s = wp_val_slot(ev->pid, ev->handle, len, 1);
  n = read_remote(ev->pid, ev->handle, b, len);
  if (n != (ssize_t)len) {
    printf("      值: 读取失败 (%s)\n", n < 0 ? strerror(errno) : "短读");
    return;
  }
  v = masked_val(b, len);
  if (ev->code == TRACE_HW_BREAKPOINT_W) {
    printf("      值: %#llx", (unsigned long long)v);
    if (s && s->have)
      printf("（上次采样=%#llx）", (unsigned long long)s->val);
    else
      printf("（还没有基线）");
    printf("\n");
  } else if (ev->code == TRACE_HW_BREAKPOINT_R) {
    printf("      值: %#llx\n", (unsigned long long)v);
  } else if (s && s->have) {
    printf("      值: %#llx（上次采样=%#llx；RW 无法区分本次读/写）\n", (unsigned long long)v,
           (unsigned long long)s->val);
  } else {
    printf("      值: %#llx（RW 无法区分本次读/写）\n", (unsigned long long)v);
  }
  if (s) {
    s->val = v;
    s->have = 1;
  }
}

static void print_hwbp_hit(const struct trace_event *ev) {
  char tbuf[32];
  const char *pname = proc_name(ev->pid);
  uint64_t frames[BT_MAX_FRAMES];
  int nframes, i;

  char extra[160];
  uint32_t seq = (uint32_t)ev->sys_args[1];
  uint32_t supp = (uint32_t)ev->sys_args[2];
  uint32_t rf = (uint32_t)ev->sys_args[3];
  uint32_t gseq = (uint32_t)ev->sys_args[4];
  size_t xo = 0;

  fmt_time(ev->ts_ns, tbuf, sizeof(tbuf));
  extra[0] = '\0';
  if (gseq)
    xo += (size_t)snprintf(extra + xo, sizeof(extra) - xo, " gseq=%u", gseq);
  if (seq) {
    xo += (size_t)snprintf(extra + xo, sizeof(extra) - xo, " seq=%u", seq);
    if (supp)
      xo += (size_t)snprintf(extra + xo, sizeof(extra) - xo, " 抑制=%u", supp);
    if (rf)
      xo += (size_t)snprintf(extra + xo, sizeof(extra) - xo, " 重装失败=%u", rf);
  }

  if (ev->code == TRACE_HW_BREAKPOINT_X || ev->code == TRACE_BP_CODE_SW) {
    /* 执行断点：没有 len/读写方向的概念，跟观察点分开渲染。 */
    const char *mode_name = ev->code == TRACE_BP_CODE_SW ? "SW" : "HW";
    printf("[%s] %s(pid=%d,tid=%d) BP-%s addr=%#llx pc=%#llx sp=%#llx%s\n", tbuf, pname, ev->pid, ev->tid,
           mode_name, (unsigned long long)ev->handle, (unsigned long long)ev->pc,
           (unsigned long long)ev->sp, extra);
  } else {
    const char *rw_name = (ev->code == TRACE_HW_BREAKPOINT_R)
                              ? "R"
                              : (ev->code == TRACE_HW_BREAKPOINT_W)
                                    ? "W"
                                    : (ev->code == TRACE_HW_BREAKPOINT_RW) ? "RW" : "?";
    printf("[%s] %s(pid=%d,tid=%d) HWBP-%s addr=%#llx len=%uB pc=%#llx sp=%#llx%s\n", tbuf, pname, ev->pid,
           ev->tid, rw_name, (unsigned long long)ev->handle, ev->flags & 0xffu, (unsigned long long)ev->pc,
           (unsigned long long)ev->sp, extra);
  }

  print_wp_value(ev);
  print_regs_snapshot(ev);
  print_mem_reads(ev);

  /* 地址归属统一走 resolve_value（模块基址 = 同一文件最低映射起点，即 `-e 模块+偏移`
   * 的语义）。旧实现按"段起点 + 文件偏移"算，跟 resolve_addr/resolve_value 差一截：
   * PIE 的多个 LOAD 按各自 p_offset 映射时会少算一页（+0x19a0 显示成 +0x9a0），
   * 非 PIE 的可执行文件差得更多（+0x1994c 显示成 +0x1894c）。拿回溯里的偏移直接
   * 下断点会解析到错误地址。 */
  if (ev->sys_args[0]) {
    char lb[256];
    if (resolve_value(ev->pid, ev->sys_args[0], lb, sizeof(lb)))
      printf("      lr  pc=%#llx (%s)\n", (unsigned long long)ev->sys_args[0], lb);
    else
      printf("      lr  pc=%#llx (?)\n", (unsigned long long)ev->sys_args[0]);
  }
  nframes = backtrace_capture(ev->pid, ev->fp, ev->pc, frames, BT_MAX_FRAMES);
  for (i = 0; i < nframes; i++) {
    char lb[256];
    if (resolve_value(ev->pid, frames[i], lb, sizeof(lb)))
      printf("      #%02d pc=%#llx (%s)\n", i, (unsigned long long)frames[i], lb);
    else
      printf("      #%02d pc=%#llx (?)\n", i, (unsigned long long)frames[i]);
  }
}

/* ============================================================
 *  通用 syscall 追踪命中的渲染（Phase 3）
 *
 * 一次调用一条事件，没有 binder 那套请求/响应配对——kernel 端要么在 before 记
 * 参数（execve 这类可能不返回的调用），要么在 after 记参数+ret（openat 这类关心
 * 返回值的调用），见 kpm/src/trace_syscall.c 文件头注释，这里只管照着镜像表把
 * 已经拿到的原始值排版出来。
 * ============================================================ */

static int g_print_stack = 0; /* -k，默认关闭 */

void pairing_set_print_stack(int on) {
  g_print_stack = on;
}

/* 关键词过滤（-o/-f）开着的时候，"unmatched" 回复几乎肯定是配对不上的噪音——
 * 不是真的丢包，是配对的那条请求在内核侧就被过滤掉了（回复事件本身没有 token
 * 可查，内核只能无条件放行，见 kpm/src/trace.h 的说明）。
 * 真机测试过（追踪 uid=1000 只看 IPackageManager）：6541 行里 913 行是这种
 * 跟目标接口毫无关系的 unmatched 回复（其它系统服务/HAL 自己的回复），过滤开着
 * 时直接不打印这些，噪音降得下去；过滤没开时这个值恒为 0，不影响原有行为
 * （unmatched 仍然如实打印，不隐藏真正的配对失败）。 */
static int g_filter_active = 0;

void pairing_set_filter_active(int on) {
  g_filter_active = on;
}

/* errno 名字：只列 syscall 追踪里常见的，没列到的显示数字。 */
static const char *errno_name(int e) {
  switch (e) {
  case 1: return "EPERM";
  case 2: return "ENOENT";
  case 3: return "ESRCH";
  case 4: return "EINTR";
  case 5: return "EIO";
  case 9: return "EBADF";
  case 10: return "ECHILD";
  case 11: return "EAGAIN";
  case 12: return "ENOMEM";
  case 13: return "EACCES";
  case 14: return "EFAULT";
  case 16: return "EBUSY";
  case 17: return "EEXIST";
  case 18: return "EXDEV";
  case 20: return "ENOTDIR";
  case 21: return "EISDIR";
  case 22: return "EINVAL";
  case 24: return "EMFILE";
  case 25: return "ENOTTY";
  case 28: return "ENOSPC";
  case 30: return "EROFS";
  case 32: return "EPIPE";
  case 34: return "ERANGE";
  case 36: return "ENAMETOOLONG";
  case 38: return "ENOSYS";
  case 39: return "ENOTEMPTY";
  case 40: return "ELOOP";
  case 61: return "ENODATA";
  case 95: return "EOPNOTSUPP";
  case 97: return "EAFNOSUPPORT";
  case 98: return "EADDRINUSE";
  case 101: return "ENETUNREACH";
  case 103: return "ECONNABORTED";
  case 104: return "ECONNRESET";
  case 110: return "ETIMEDOUT";
  case 111: return "ECONNREFUSED";
  case 113: return "EHOSTUNREACH";
  case 115: return "EINPROGRESS";
  default: return NULL;
  }
}

/* 这些参数名按有符号十进制显示（fd/pid/信号/uid 之类），其余数值参数按十六进制。
 * dfd 额外认 AT_FDCWD(-100)。 */
static int arg_is_decimal(const char *name) {
  static const char *const dec_names[] = {"fd", "oldfd", "newfd", "pid", "tid", "tgid", "sig", "uid", "gid",
                                          "ruid", "euid", "suid", "rgid", "egid", "sgid", "pidfd", "epfd",
                                          "olddfd", "newdfd", "count", "nfds", NULL};
  int i;
  for (i = 0; dec_names[i]; i++)
    if (!strcmp(name, dec_names[i]))
      return 1;
  return 0;
}

static int fmt_num_arg(char *out, size_t outsz, const char *name, uint64_t v) {
  if (!strcmp(name, "dfd") || !strcmp(name, "olddfd") || !strcmp(name, "newdfd")) {
    if ((int32_t)v == -100)
      return snprintf(out, outsz, "%s=AT_FDCWD", name);
    return snprintf(out, outsz, "%s=%d", name, (int32_t)v);
  }
  if (arg_is_decimal(name))
    return snprintf(out, outsz, "%s=%d", name, (int32_t)v);
  return snprintf(out, outsz, "%s=%#llx", name, (unsigned long long)v);
}

/* argv 槽位：NUL 分隔，空串结束。含空格/为空的参数加引号。 */
static int fmt_argv_arg(char *out, size_t outsz, const char *name, const char *slot) {
  size_t o = 0;
  int off = 0, first = 1, n;

  n = snprintf(out, outsz, "%s=[", name);
  if (n < 0)
    return 0;
  o = (size_t)n < outsz ? (size_t)n : outsz - 1;
  while (off < TRACE_SYS_STR_SLOT && slot[off] && o + 4 < outsz) {
    const char *a = slot + off;
    size_t alen = strnlen(a, (size_t)(TRACE_SYS_STR_SLOT - off));
    n = snprintf(out + o, outsz - o, "%s\"%.*s\"", first ? "" : ", ", (int)alen, a);
    if (n > 0)
      o += (size_t)n < outsz - o ? (size_t)n : outsz - o - 1;
    first = 0;
    off += (int)alen + 1;
  }
  if (o + 2 < outsz) {
    out[o++] = ']';
    out[o] = '\0';
  }
  return (int)o;
}

/* sockaddr 槽位：uint16 长度 + 原始字节。认 AF_UNIX(1)/AF_INET(2)/AF_INET6(10)。 */
static int fmt_sockaddr_arg(char *out, size_t outsz, const char *name, const uint8_t *slot) {
  uint32_t len = (uint32_t)slot[0] | ((uint32_t)slot[1] << 8);
  const uint8_t *sa = slot + 2;
  uint16_t family;

  if (len < 2)
    return snprintf(out, outsz, "%s=?", name);
  family = (uint16_t)(sa[0] | (sa[1] << 8));
  if (family == 2 && len >= 8) {
    return snprintf(out, outsz, "%s=%u.%u.%u.%u:%u", name, sa[4], sa[5], sa[6], sa[7],
                    (unsigned)((sa[2] << 8) | sa[3]));
  }
  if (family == 10 && len >= 24) {
    char ip[64];
    size_t o = 0;
    int i;
    /* IPv4-mapped（::ffff:a.b.c.d）直接显示成 IPv4，DNS/连接里非常常见 */
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (!memcmp(sa + 8, mapped, 12))
      return snprintf(out, outsz, "%s=[::ffff:%u.%u.%u.%u]:%u", name, sa[20], sa[21], sa[22], sa[23],
                      (unsigned)((sa[2] << 8) | sa[3]));
    for (i = 0; i < 8; i++) {
      int n = snprintf(ip + o, sizeof(ip) - o, "%s%x", i ? ":" : "", (unsigned)((sa[8 + i * 2] << 8) | sa[9 + i * 2]));
      if (n > 0)
        o += (size_t)n;
    }
    return snprintf(out, outsz, "%s=[%s]:%u", name, ip, (unsigned)((sa[2] << 8) | sa[3]));
  }
  if (family == 1) {
    /* sun_path：普通路径以 NUL 结尾；抽象命名空间首字节是 NUL，显示成 @name */
    const char *path = (const char *)sa + 2;
    uint32_t plen = len > 2 ? len - 2 : 0;
    if (plen == 0)
      return snprintf(out, outsz, "%s=unix:(unnamed)", name);
    if (path[0] == '\0')
      return snprintf(out, outsz, "%s=unix:@%.*s", name, (int)strnlen(path + 1, plen - 1), path + 1);
    return snprintf(out, outsz, "%s=unix:%.*s", name, (int)strnlen(path, plen), path);
  }
  return snprintf(out, outsz, "%s=family%u(%uB)", name, family, len);
}

/* ============================================================
 *  mmap 参数解码（2026-12）
 *
 *  mmap 是审计"谁映射了什么文件"的关键点，但 6 个参数里只有前 4 个以前被采集，fd 和
 *  offset 根本不在事件里。槽位扩到 6 之后，这里把 prot/flags 解成符号名，并对文件
 *  映射解析出目标路径：
 *    - 先读 /proc/<pid>/fd/<fd> 符号链接（root 可读；app 在 mmap 返回后通常会立刻
 *      close fd，所以经常读不到）；
 *    - 读不到就用返回值地址查 /proc/<pid>/maps——事件产生在 syscall 返回之后，映射
 *      此时已经存在。maps 缓存过期时强制重读一次。
 *  两路都失败就老实标"未解析"，不猜。
 * ============================================================ */
#define MMAP_MAP_SHARED 0x01u
#define MMAP_MAP_PRIVATE 0x02u
#define MMAP_MAP_FIXED 0x10u
#define MMAP_MAP_ANONYMOUS 0x20u
#define MMAP_MAP_GROWSDOWN 0x0100u
#define MMAP_MAP_DENYWRITE 0x0800u
#define MMAP_MAP_EXECUTABLE 0x1000u
#define MMAP_MAP_LOCKED 0x2000u
#define MMAP_MAP_NORESERVE 0x4000u
#define MMAP_MAP_POPULATE 0x8000u
#define MMAP_MAP_NONBLOCK 0x10000u
#define MMAP_MAP_STACK 0x20000u
#define MMAP_MAP_HUGETLB 0x40000u
#define MMAP_MAP_SYNC 0x80000u
#define MMAP_MAP_FIXED_NOREPLACE 0x100000u
#define MMAP_MAP_UNINITIALIZED 0x4000000u

#define PROT_READ_BIT 0x1u
#define PROT_WRITE_BIT 0x2u
#define PROT_EXEC_BIT 0x4u
#define PROT_SEM_BIT 0x8u
#define PROT_MTE_BIT 0x20u
#define PROT_GROWSDOWN_BIT 0x01000000u
#define PROT_GROWSUP_BIT 0x02000000u

/* openat 的 mode 只在带 O_CREAT / O_TMPFILE 时有意义；其它情况下 x3 寄存器里是调用者
 * 留下的垃圾值（真机见过 0x7fcad95338 这种指针样子的数）。 */
#define OPEN_O_CREAT 0x40u
#define OPEN_O_TMPFILE 0x410000u

struct bit_name {
  uint64_t bit;
  const char *name;
};

static int fmt_bits(uint64_t v, const struct bit_name *t, int n, const char *zero_name, char *out,
                    size_t outsz) {
  size_t o = 0;
  uint64_t left = v;
  int i, first = 1;

  out[0] = '\0';
  if (v == 0 && zero_name) {
    snprintf(out, outsz, "%s", zero_name);
    return (int)strlen(out);
  }
  for (i = 0; i < n; i++) {
    if (!(v & t[i].bit))
      continue;
    left &= ~t[i].bit;
    if (!first && o + 1 < outsz)
      out[o++] = '|';
    o += (size_t)snprintf(out + o, outsz - o, "%s", t[i].name);
    first = 0;
    if (o >= outsz)
      break;
  }
  if (left && o + 12 < outsz)
    snprintf(out + o, outsz - o, "%s0x%llx", first ? "" : "|", (unsigned long long)left);
  if (first && !left)
    snprintf(out, outsz, "0");
  return (int)strlen(out);
}

static void fmt_prot(uint64_t v, char *out, size_t outsz) {
  static const struct bit_name t[] = {{PROT_READ_BIT, "PROT_READ"},
           {PROT_WRITE_BIT, "PROT_WRITE"},
           {PROT_EXEC_BIT, "PROT_EXEC"},
           {PROT_SEM_BIT, "PROT_SEM"},
           {PROT_MTE_BIT, "PROT_MTE"},
           {PROT_GROWSDOWN_BIT, "PROT_GROWSDOWN"},
           {PROT_GROWSUP_BIT, "PROT_GROWSUP"}};
  fmt_bits(v, t, (int)(sizeof(t) / sizeof(t[0])), "PROT_NONE", out, outsz);
}

static void fmt_mmap_flags(uint64_t v, char *out, size_t outsz) {
  static const struct bit_name t[] = {{MMAP_MAP_FIXED, "MAP_FIXED"},
           {MMAP_MAP_ANONYMOUS, "MAP_ANONYMOUS"},
           {MMAP_MAP_GROWSDOWN, "MAP_GROWSDOWN"},
           {MMAP_MAP_DENYWRITE, "MAP_DENYWRITE"},
           {MMAP_MAP_EXECUTABLE, "MAP_EXECUTABLE"},
           {MMAP_MAP_LOCKED, "MAP_LOCKED"},
           {MMAP_MAP_NORESERVE, "MAP_NORESERVE"},
           {MMAP_MAP_POPULATE, "MAP_POPULATE"},
           {MMAP_MAP_NONBLOCK, "MAP_NONBLOCK"},
           {MMAP_MAP_STACK, "MAP_STACK"},
           {MMAP_MAP_HUGETLB, "MAP_HUGETLB"},
           {MMAP_MAP_SYNC, "MAP_SYNC"},
           {MMAP_MAP_FIXED_NOREPLACE, "MAP_FIXED_NOREPLACE"},
           {MMAP_MAP_UNINITIALIZED, "MAP_UNINITIALIZED"}};
  size_t o = 0;

  /* 低 2 位是共享类型：0x3 不是 SHARED|PRIVATE，而是 MAP_SHARED_VALIDATE。 */
  if ((v & 0x3u) == 0x3u) {
    o = (size_t)snprintf(out, outsz, "MAP_SHARED_VALIDATE");
    v &= ~(uint64_t)0x3u;
  } else if (v & MMAP_MAP_SHARED) {
    o = (size_t)snprintf(out, outsz, "MAP_SHARED");
    v &= ~(uint64_t)MMAP_MAP_SHARED;
  } else if (v & MMAP_MAP_PRIVATE) {
    o = (size_t)snprintf(out, outsz, "MAP_PRIVATE");
    v &= ~(uint64_t)MMAP_MAP_PRIVATE;
  } else {
    o = (size_t)snprintf(out, outsz, "0");
  }
  if (v && o < outsz - 1) {
    char rest[160];
    fmt_bits(v, t, (int)(sizeof(t) / sizeof(t[0])), NULL, rest, sizeof(rest));
    snprintf(out + o, outsz - o, "|%s", rest);
  }
}

static void fmt_mremap_flags(uint64_t v, char *out, size_t outsz) {
  static const struct bit_name t[] = {{1, "MREMAP_MAYMOVE"}, {2, "MREMAP_FIXED"}, {4, "MREMAP_DONTUNMAP"}};
  fmt_bits(v, t, (int)(sizeof(t) / sizeof(t[0])), "0", out, outsz);
}

/* 按地址在 /proc/<pid>/maps 里找映射的文件。
 * 不复用回溯用 maps 缓存：那个缓存只收可执行段（为了修真实 app 里 maps 文件过大的问题），
 * 而 mmap 的 PROT_READ 文件映射通常是 r--p，不在缓存里。这里直接扫文件，只对
 * 文件映射（fd >= 0 且非 MAP_ANONYMOUS）调用，频率低。 */
static int maps_path_by_addr(pid_t pid, uint64_t addr, char *out, size_t outsz) {
  char path[64], line[1024];
  FILE *f;
  int found = 0;

  snprintf(path, sizeof(path), "/proc/%d/maps", pid);
  f = fopen(path, "r");
  if (!f)
    return 0;
  while (fgets(line, sizeof(line), f)) {
    unsigned long start, end, off;
    char name[300];
    name[0] = '\0';
    if (sscanf(line, "%lx-%lx %*s %lx %*x:%*x %*d %299[^\n]", &start, &end, &off, name) < 3)
      continue;
    if (addr < start || addr >= end)
      continue;
    {
      const char *nm = name;
      while (*nm == ' ')
        nm++;
      if (*nm) {
        snprintf(out, outsz, "%s", nm);
        found = 1;
      }
    }
    break; /* 地址落在某一段里就结束：没有名字说明是匿名段 */
  }
  fclose(f);
  return found;
}

/* ---- fd -> 路径表（syscall 事件注解） ----
 * openat/openat2 成功登记，dup/dup3 继承，close/close_range 清除；读不到时退回
 * /proc/<pid>/fd/<fd> 的符号链接（目标进程还没被追踪到 openat 时也能工作，只要
 * fd 还开着）。表满时轮转覆盖最早的位置，不阻止新 fd 登记。 */
#define FD_TABLE_MAX 512
struct fd_table_ent {
  int used;
  int pid;
  int fd;
  char path[256];
};
static struct fd_table_ent g_fdt[FD_TABLE_MAX];
static int g_fdt_rr = 0;

static struct fd_table_ent *fd_find(int pid, int fd) {
  int i;
  for (i = 0; i < FD_TABLE_MAX; i++)
    if (g_fdt[i].used && g_fdt[i].pid == pid && g_fdt[i].fd == fd)
      return &g_fdt[i];
  return NULL;
}

static void fdtab_set(int pid, int fd, const char *path) {
  struct fd_table_ent *e;
  int i;
  if (fd < 0 || !path || !path[0])
    return;
  e = fd_find(pid, fd);
  if (!e) {
    for (i = 0; i < FD_TABLE_MAX; i++)
      if (!g_fdt[i].used) {
        e = &g_fdt[i];
        break;
      }
    if (!e) {
      e = &g_fdt[g_fdt_rr];
      g_fdt_rr = (g_fdt_rr + 1) % FD_TABLE_MAX;
    }
    e->used = 1;
    e->pid = pid;
    e->fd = fd;
  }
  snprintf(e->path, sizeof(e->path), "%s", path);
}

static void fd_del(int pid, int fd) {
  struct fd_table_ent *e = fd_find(pid, fd);
  if (e)
    e->used = 0;
}

static void fd_del_range(int pid, uint32_t first, uint32_t last) {
  int i;
  for (i = 0; i < FD_TABLE_MAX; i++)
    if (g_fdt[i].used && g_fdt[i].pid == pid && (uint32_t)g_fdt[i].fd >= first &&
        (uint32_t)g_fdt[i].fd <= last)
      g_fdt[i].used = 0;
}

static void fd_copy(int pid, int oldfd, int newfd) {
  struct fd_table_ent *e = fd_find(pid, oldfd);
  if (e)
    fdtab_set(pid, newfd, e->path);
}

static int fd_path(int pid, int fd, char *out, size_t outsz) {
  struct fd_table_ent *e;
  char link[64], buf[512];
  ssize_t n;
  /* /proc 是实时真值，优先于表：fd 被关闭后复用给别的文件、但 close 事件没被
   * 开启/漏掉时，表里的旧路径会错标；readlink 成功就一定用当前指向。 */
  snprintf(link, sizeof(link), "/proc/%d/fd/%d", pid, fd);
  n = readlink(link, buf, sizeof(buf) - 1);
  if (n > 0) {
    buf[n] = '\0';
    snprintf(out, outsz, "%s", buf);
    return 1;
  }
  e = fd_find(pid, fd);
  if (e) {
    snprintf(out, outsz, "%s", e->path);
    return 1;
  }
  return 0;
}

/* 在渲染前更新表：同一批事件里 open 之后紧接着 read 也能注解到。 */
static void fd_table_observe(const struct trace_event *ev, const struct trace_syscall_desc *d) {
  int64_t ret = (int64_t)ev->handle;
  if (!d)
    return;
  if (!strcmp(d->name, "openat") || !strcmp(d->name, "openat2")) {
    if (ret >= 0)
      fdtab_set(ev->pid, (int)ret, (const char *)ev->payload);
  } else if (!strcmp(d->name, "dup")) {
    if (ret >= 0)
      fd_copy(ev->pid, (int)ev->sys_args[0], (int)ret);
  } else if (!strcmp(d->name, "dup3")) {
    if (ret >= 0)
      fd_copy(ev->pid, (int)ev->sys_args[0], (int)ev->sys_args[1]);
  } else if (!strcmp(d->name, "close")) {
    if (ret == 0)
      fd_del(ev->pid, (int)ev->sys_args[0]);
  } else if (!strcmp(d->name, "close_range")) {
    if (ret == 0)
      fd_del_range(ev->pid, (uint32_t)ev->sys_args[0], (uint32_t)ev->sys_args[1]);
  }
}

/* 文件映射的目标路径。返回 1=解析到。 */
static int mmap_resolve_path(pid_t pid, int32_t fd, uint64_t map_addr, char *out, size_t outsz) {
  char link[64], buf[512];
  ssize_t n;

  out[0] = '\0';
  if (fd >= 0) {
    snprintf(link, sizeof(link), "/proc/%d/fd/%d", pid, fd);
    n = readlink(link, buf, sizeof(buf) - 1);
    if (n > 0) {
      buf[n] = '\0';
      snprintf(out, outsz, "%s", buf);
      return 1;
    }
  }
  if (fd >= 0 && fd_path(pid, fd, out, outsz))
    return 1;
  if (map_addr)
    return maps_path_by_addr(pid, map_addr, out, outsz);
  return 0;
}

void pairing_invalidate_pid(int32_t pid) {
  int i;
  if (g_fmaps_pid == pid) {
    g_fmaps_n = 0;
    g_fmaps_pid = 0;
    g_fmaps_ms = 0;
  }
  for (i = 0; i < FD_TABLE_MAX; i++)
    if (g_fdt[i].used && g_fdt[i].pid == pid)
      g_fdt[i].used = 0;
  for (i = 0; i < 8; i++)
    if (g_wpv[i].used && g_wpv[i].pid == pid)
      g_wpv[i].used = 0;
  for (i = 0; i < g_hmap_n; i++)
    if (g_hmap[i].pid == pid)
      g_hmap[i].pid = -1; /* 失效；hmap_find 按精确 pid 匹配，不会再命中 */
}

static void print_syscall_event(const struct trace_event *ev) {
  char tbuf[32];
  const char *pname = proc_name(ev->pid);
  const struct trace_syscall_desc *d = trace_syscall_by_nr(ev->code);
  char line[2048];
  size_t o = 0;
  int i, str_idx = 0, num_idx = 0;

  fmt_time(ev->ts_ns, tbuf, sizeof(tbuf));

  if (!d) {
    /* 内核表和 server 表理论上应该同步；真出现不同步（漏改了一边），诚实报出原始
     * nr，而不是假装认识它、瞎编一个名字。 */
    printf("[%s] %s(pid=%d,tid=%d) syscall#%u（server 表里没登记，跟内核表不同步？）\n", tbuf, pname,
           ev->pid, ev->tid, ev->code);
      return;
  }

  line[0] = '\0';
  if (!strcmp(d->name, "execve") || !strcmp(d->name, "execveat"))
    pairing_invalidate_pid(ev->pid);
  fd_table_observe(ev, d);
  int is_mmap = !strcmp(d->name, "mmap");
  int is_mprotect = !strcmp(d->name, "mprotect");
  int is_mremap = !strcmp(d->name, "mremap");
  int is_openat = !strcmp(d->name, "openat");
  uint64_t open_flags = 0;
  int have_open_flags = 0;
  char pathnote[600];
  pathnote[0] = '\0';

  for (i = 0; i < TS_MAX_SLOTS; i++) {
    uint8_t kind = d->arg_kind[i];
    int n;

    if (kind == TS_ARG_NONE)
      continue;
    if (o > 0 && o + 1 < sizeof(line)) {
      line[o++] = ' ';
      line[o] = '\0';
    }
    if (kind == TS_ARG_NUM) {
      const char *nm = d->arg_name[i];
      uint64_t v = ev->sys_args[num_idx];
      if ((is_mmap || is_mprotect) && nm && !strcmp(nm, "prot")) {
        char pb[160];
        fmt_prot(v, pb, sizeof(pb));
        n = snprintf(line + o, sizeof(line) - o, "%s=%s", nm, pb);
      } else if (is_mmap && nm && !strcmp(nm, "flags")) {
        char fb[256];
        fmt_mmap_flags(v, fb, sizeof(fb));
        n = snprintf(line + o, sizeof(line) - o, "%s=%s", nm, fb);
      } else if (is_mremap && nm && !strcmp(nm, "flags")) {
        char fb[96];
        fmt_mremap_flags(v, fb, sizeof(fb));
        n = snprintf(line + o, sizeof(line) - o, "%s=%s", nm, fb);
      } else if (is_openat && nm && !strcmp(nm, "flags")) {
        open_flags = v;
        have_open_flags = 1;
        n = fmt_num_arg(line + o, sizeof(line) - o, nm, v);
      } else if (nm && !strcmp(nm, "mode")) {
        if (is_openat && have_open_flags && !(open_flags & (OPEN_O_CREAT | OPEN_O_TMPFILE)))
          n = snprintf(line + o, sizeof(line) - o, "%s=(未使用)", nm);
        else
          n = snprintf(line + o, sizeof(line) - o, "%s=0%o", nm, (unsigned)v);
      } else {
        n = fmt_num_arg(line + o, sizeof(line) - o, nm, v);
      }
      num_idx++;
    } else {
      const char *slot = (str_idx < 2) ? (const char *)ev->payload + str_idx * TRACE_SYS_STR_SLOT : "";
      if (str_idx >= 2)
        n = snprintf(line + o, sizeof(line) - o, "%s=?", d->arg_name[i]);
      else if (kind == TS_ARG_ARGV)
        n = fmt_argv_arg(line + o, sizeof(line) - o, d->arg_name[i], slot);
      else if (kind == TS_ARG_SOCKADDR)
        n = fmt_sockaddr_arg(line + o, sizeof(line) - o, d->arg_name[i], (const uint8_t *)slot);
      else
        n = snprintf(line + o, sizeof(line) - o, "%s=\"%.*s\"", d->arg_name[i], TRACE_SYS_STR_SLOT, slot);
      str_idx++;
    }
    if (n > 0)
      o += (size_t)n < sizeof(line) - o ? (size_t)n : sizeof(line) - o - 1;
  }

  /* fd -> 路径注解：read、pread64/preadv、fstat/fstatat、lseek 的第一个参数就是 fd。 */
  if (!strcmp(d->name, "read") || !strcmp(d->name, "pread64") || !strcmp(d->name, "preadv") ||
      !strcmp(d->name, "preadv2") || !strcmp(d->name, "fstat") || !strcmp(d->name, "fstatat") ||
      !strcmp(d->name, "lseek")) {
    int fd = (int)ev->sys_args[0];
    char fp[512];
    if (fd >= 0 && fd_path(ev->pid, fd, fp, sizeof(fp))) {
      size_t lo = strlen(line);
      snprintf(line + lo, sizeof(line) - lo, " [fd=%d -> %s]", fd, fp);
    }
  }

  if (d->hook_after) {
    int64_t ret = (int64_t)ev->handle;
    /* mmap 成功：解析这次映射的目标文件（匿名映射不需要）。fd 在 sys_args[4]，
     * 返回地址在 handle；解析失败就诚实标注。 */
    if (is_mmap && ret >= 0) {
      uint64_t fl = ev->sys_args[3];
      int32_t fd = (int32_t)ev->sys_args[4];
      char path[512];
      if (!(fl & MMAP_MAP_ANONYMOUS) && fd >= 0) {
        if (mmap_resolve_path(ev->pid, fd, ev->handle, path, sizeof(path)))
          snprintf(pathnote, sizeof(pathnote), " -> \"%s\"", path);
        else
          snprintf(pathnote, sizeof(pathnote), " -> (fd=%d 已关闭，且 maps 里看不到该映射)", fd);
      }
    }
    /* mmap/mremap/brk 返回的是内存地址，按十六进制显示（真机测 mmap 时发现十进制地址
     * 没法读）。其它 syscall 失败时内核返回 -errno（-4095..-1），显示成 errno 名。 */
    if (!strcmp(d->name, "mmap") || !strcmp(d->name, "mremap") || !strcmp(d->name, "brk")) {
      if (ret < 0 && ret >= -4095) {
        const char *en = errno_name((int)-ret);
        printf("[%s] %s(pid=%d,tid=%d) %s(%s) = -%s(%lld)\n", tbuf, pname, ev->pid, ev->tid, d->name, line,
               en ? en : "?", (long long)ret);
      } else {
        printf("[%s] %s(pid=%d,tid=%d) %s(%s) = %#llx%s\n", tbuf, pname, ev->pid, ev->tid, d->name, line,
               (unsigned long long)ev->handle, pathnote);
      }
    } else if (ret < 0 && ret >= -4095) {
      const char *en = errno_name((int)-ret);
      if (en)
        printf("[%s] %s(pid=%d,tid=%d) %s(%s) = -%s(%lld)\n", tbuf, pname, ev->pid, ev->tid, d->name, line,
               en, (long long)ret);
      else
        printf("[%s] %s(pid=%d,tid=%d) %s(%s) = %lld\n", tbuf, pname, ev->pid, ev->tid, d->name, line,
               (long long)ret);
    } else {
      printf("[%s] %s(pid=%d,tid=%d) %s(%s) = %lld\n", tbuf, pname, ev->pid, ev->tid, d->name, line,
             (long long)ret);
    }
  } else {
    printf("[%s] %s(pid=%d,tid=%d) %s(%s)\n", tbuf, pname, ev->pid, ev->tid, d->name, line);
  }

  if (g_print_stack) {
    uint64_t frames[BT_MAX_FRAMES];
    int nframes = backtrace_capture(ev->pid, ev->fp, ev->pc, frames, BT_MAX_FRAMES);
    int j;
    for (j = 0; j < nframes; j++) {
      char lb[256];
      if (resolve_value(ev->pid, frames[j], lb, sizeof(lb)))
        printf("      #%02d pc=%#llx (%s)\n", j, (unsigned long long)frames[j], lb);
      else
        printf("      #%02d pc=%#llx (?)\n", j, (unsigned long long)frames[j]);
    }
  }
}

/* 排除 server 自己产生的流量——设计上要求排除自己 server 进程的流量，否则会
 * 自己追踪自己产生反馈放大：server 以 uid=0 运行，
 * 本身也会被自己下发的 uid=0 追踪命中；-k 打开时渲染一条命中事件会调用
 * full_maps_reload()->fopen("/proc/<pid>/maps")，这个 fopen 本身是一次 openat 系统调用，
 * 如果 openat 恰好也在追踪范围内，就会被自己再次命中，再次触发 full_maps_reload，
 * 无限放大——真机上几秒内炸出六万多条自产事件，虽然没有让设备失控（用户空间
 * 死循环，不是内核态），但会把手机 CPU 占满、把环形队列刷屏，必须堵住。
 * 在这里统一挡（而不是在每个 print_xxx 里分别挡）：不管事件类型是什么，只要
 * pid 是我们自己，直接丢弃，不渲染、不做任何可能触发新 syscall 的操作（backtrace/
 * proc_name 之类）。 */
static int event_is_from_self(const struct trace_event *ev) {
  static pid_t self_pid = 0;
  if (self_pid == 0)
    self_pid = getpid();
  return ev->pid == (int32_t)self_pid;
}

/* ============================================================
 *  "见过哪些 接口+方法号" 目录（-l）
 *
 * AIDL 方法名字不会真的传到 binder 线路上（只传数字方法号，名字只存在于编译时
 * 生成的客户端/服务端桩代码里），没法凭空"列出所有服务的所有方法名"。这里做的
 * 是退而求其次、但实际有用的版本：追踪过程中把实际观察到的
 * (interface token, 方法号) 组合去重累计下来，退出时（或按需）导出——先跑一段
 * 广泛的追踪认出感兴趣的服务与方法号，再用 -o <token>:<code>
 * 精确锁定，跟 -o/-f 的 :方法号 语法是配套的两个功能。
 * 只登记 CALL_OUT/CALL_IN（这两种事件才带有意义的方法号），REPLY_* 不登记
 * （回复不重复方法号，见 kpm/src/trace.h 的说明）。 */
#define CATALOG_MAX 256
struct catalog_entry {
  char token[TRACE_TOKEN_MAX];
  uint32_t code;
  uint32_t hits;
  int32_t example_pid;
};
static struct catalog_entry g_catalog[CATALOG_MAX];
static int g_catalog_n = 0;
static int g_catalog_enabled = 0; /* -l */

void pairing_set_catalog_enabled(int on) {
  g_catalog_enabled = on;
}

static void catalog_record(const struct trace_event *ev) {
  int i;

  if (!g_catalog_enabled || !ev->token[0])
    return;
  for (i = 0; i < g_catalog_n; i++) {
    if (g_catalog[i].code == ev->code && !strcmp(g_catalog[i].token, ev->token)) {
      g_catalog[i].hits++;
      return;
    }
  }
  if (g_catalog_n < CATALOG_MAX) {
    struct catalog_entry *e = &g_catalog[g_catalog_n++];
    strncpy(e->token, ev->token, TRACE_TOKEN_MAX - 1);
    e->token[TRACE_TOKEN_MAX - 1] = '\0';
    e->code = ev->code;
    e->hits = 1;
    e->example_pid = ev->pid;
  }
  /* 表满：已经登记的组合继续计数，新组合不再登记——够用的近似，一次追踪会话里
   * 实际见到的不同 (接口,方法号) 组合数一般到不了 256，真撞上了也不是致命问题，
   * 只是目录不完整，不影响追踪本身。 */
}

void pairing_print_catalog(void) {
  int i;

  if (!g_catalog_enabled)
    return;
  fprintf(stderr, "[kpm-trace] 本次观察到 %d 种 接口+方法号 组合：\n", g_catalog_n);
  for (i = 0; i < g_catalog_n; i++) {
    fprintf(stderr, "  %s:%u  (命中 %u 次，例如 pid=%d)\n", g_catalog[i].token, g_catalog[i].code,
            g_catalog[i].hits, g_catalog[i].example_pid);
  }
}

/* ============================================================
 *  -x（内部/外部过滤）的 CALL_OUT 方向（2026-11）
 *
 * 内核只能过滤 CALL_IN/REPLY_OUT：自己发起调用的那一刻只有本地 handle，不知道对端
 * 是谁。现在内核不再丢 REPLY_IN，而是把 driver 填的 sender_euid 带上来；这里把同步
 * CALL_OUT 暂存（deferred）到它的 REPLY_IN/REPLY_ERR 到达：
 *   - REPLY_IN.sender_euid == 自己的 uid → 内部调用，请求和回复一起丢掉；
 *   - 否则先补打暂存的请求，再打回复。
 * 代价：开 -x 时同步调用的请求行要等回复到了才出现，嵌套调用的输出顺序会变成"按
 * 回复完成的顺序"。单向调用没有回复，照常立即显示（仍然无法判断内外）。
 * ============================================================ */
static int g_external_only = 0;

void pairing_set_external_only(int on) {
  g_external_only = on;
}

/* ============================================================
 *  server 侧补充过滤（2026-11）
 *
 * 内核的 -o/-f 只能筛"解出了 token 的事件"，没有 token 的请求（SHELL_CMD/PING/
 * INTERFACE/HIDL）一律放行。handle 表能给其中一部分补上名字，这里对这部分再按同样的
 * 关键词/方法号规则筛一次；handle 表里也查不到名字的，仍然放行（不知道是什么就不丢）。
 * ============================================================ */
#define SRV_FILTER_MAX 16
static struct {
  char pattern[64];
  uint32_t code;
} g_srv_filters[SRV_FILTER_MAX];
static int g_srv_filter_n = 0;
static int g_srv_filter_only = 0;

void pairing_add_filter(const char *pattern, uint32_t code) {
  if (g_srv_filter_n >= SRV_FILTER_MAX || !pattern)
    return;
  strncpy(g_srv_filters[g_srv_filter_n].pattern, pattern, sizeof(g_srv_filters[0].pattern) - 1);
  g_srv_filters[g_srv_filter_n].pattern[sizeof(g_srv_filters[0].pattern) - 1] = '\0';
  g_srv_filters[g_srv_filter_n].code = code;
  g_srv_filter_n++;
}

void pairing_set_filter_only(int only) {
  g_srv_filter_only = only;
}

/* 返回 1=按过滤规则应当丢弃。只对"没有 token、但 handle 表里查到了名字"的请求生效。 */
static int srv_filter_drop(const struct trace_event *ev) {
  const struct handle_name *h;
  int i, hit = 0;

  if (g_srv_filter_n == 0 || ev->token[0])
    return 0;
  if (ev->kind != TRACE_EV_CALL_OUT)
    return 0; /* CALL_IN 的 handle 字段是本地对象指针，不是 handle，查不了表 */
  h = hmap_find(ev->pid, (uint32_t)ev->handle);
  if (!h || (!h->svc[0] && !h->iface[0]))
    return 0;
  for (i = 0; i < g_srv_filter_n; i++) {
    int name_hit = (h->iface[0] && strstr(h->iface, g_srv_filters[i].pattern)) ||
                   (h->svc[0] && strstr(h->svc, g_srv_filters[i].pattern));
    if (name_hit && (g_srv_filters[i].code == 0 || g_srv_filters[i].code == ev->code)) {
      hit = 1;
      break;
    }
  }
  return g_srv_filter_only ? !hit : hit;
}

static const char *reply_err_name(uint32_t br) {
  switch (br) {
  case TRACE_BR_DEAD_REPLY:
    return "DEAD_REPLY（对端进程已退出）";
  case TRACE_BR_FAILED_REPLY:
    return "FAILED_REPLY（事务投递失败）";
  case TRACE_BR_FROZEN_REPLY:
    return "FROZEN_REPLY（对端进程处于冻结状态）";
  default:
    return "未知失败";
  }
}

static void print_call_out_line(const struct trace_event *ev, const char *note) {
  char tbuf[32], codebuf[16], namebuf[160];
  const char *name = call_target_name(ev, namebuf, sizeof(namebuf));

  fmt_time(ev->ts_ns, tbuf, sizeof(tbuf));
  fmt_code(codebuf, sizeof(codebuf), ev->code);
  printf("[%s] %s(pid=%d,tid=%d) -> %s#%s (handle=%llu%s)%s\n", tbuf, proc_name(ev->pid), ev->pid, ev->tid,
         name ? name : "(unknown-interface)", codebuf, (unsigned long long)ev->handle,
         (ev->flags & TRACE_TF_ONE_WAY) ? ",ONEWAY" : "", note ? note : "");
  print_body("request", ev);
}

static void print_deferred_request(const struct pending_entry *e, const char *note) {
  print_call_out_line(&e->req, note);
}

/* 退出时补打还在暂存的请求（-x 打开、回复一直没到的同步调用）。 */
void pairing_flush_pending(void) {
  int i;
  for (i = 0; i < PENDING_MAX; i++) {
    if (g_pending[i].in_use && g_pending[i].deferred) {
      print_deferred_request(&g_pending[i], "（追踪结束时仍未收到回复）");
      g_pending[i].in_use = 0;
    }
  }
}

static void reply_headline(const char *tbuf, const char *pname, const struct trace_event *ev,
                           const struct pending_entry *req, const char *arrow, const char *extra) {
  char codebuf[16], namebuf[160];
  const char *name = call_target_name(&req->req, namebuf, sizeof(namebuf));
  double ms = (req->ts_ns && ev->ts_ns >= req->ts_ns) ? (double)(ev->ts_ns - req->ts_ns) / 1e6 : -1.0;

  if (!name)
    name = token_or_placeholder(req->token);
  fmt_code(codebuf, sizeof(codebuf), req->code);
  if (ms >= 0)
    printf("[%s] %s(pid=%d,tid=%d) %s %s#%s (%s%.3fms)\n", tbuf, pname, ev->pid, ev->tid, arrow, name, codebuf,
           extra ? extra : "", ms);
  else
    printf("[%s] %s(pid=%d,tid=%d) %s %s#%s%s%s%s\n", tbuf, pname, ev->pid, ev->tid, arrow, name, codebuf,
           extra ? " (" : "", extra ? extra : "", extra ? ")" : "");
}

void pairing_handle_event(const struct trace_event *ev) {
  char tbuf[32];
  const char *pname;

  if (event_is_from_self(ev))
    return;

  pname = proc_name(ev->pid);
  fmt_time(ev->ts_ns, tbuf, sizeof(tbuf));

  switch (ev->kind) {
  case TRACE_EV_CALL_OUT: {
    struct pending_entry *e;

    if (srv_filter_drop(ev))
      break;
    e = push_pending(DIR_OUTBOUND, ev);
    catalog_record(ev);
    if (e) {
      sm_extract_query(ev, e->svc_query, sizeof(e->svc_query));
      e->interface_query = (ev->code == TRACE_CODE_INTERFACE);
    }
    if (e && g_external_only) {
      e->deferred = 1; /* 等回复决定内外，见 g_external_only 的注释 */
      break;
    }
    print_call_out_line(ev, NULL);
    break;
  }

  case TRACE_EV_REPLY_IN: {
    struct pending_entry req;
    if (pop_pending(DIR_OUTBOUND, ev->tid, &req)) {
      char extra[48];
      hmap_learn_from_reply(&req, ev);
      if (g_external_only && ev->sender_euid == ev->uid)
        break; /* 内部调用：暂存的请求和这条回复一起丢掉 */
      if (req.deferred)
        print_deferred_request(&req, NULL);
      snprintf(extra, sizeof(extra), "from uid=%u, ", ev->sender_euid);
      reply_headline(tbuf, pname, ev, &req, "<-", extra);
      print_body("response", ev);
    } else if (!g_filter_active) {
      if (g_external_only && ev->sender_euid == ev->uid)
        break;
      printf("[%s] %s(pid=%d,tid=%d) <- reply from uid=%u (unmatched，可能是追踪开始前就发起的调用)\n", tbuf,
             pname, ev->pid, ev->tid, ev->sender_euid);
      print_body("response", ev);
    }
    /* g_filter_active 时静默丢弃：几乎必是被过滤掉的请求的回复，不是真配对失败。 */
    break;
  }

  case TRACE_EV_REPLY_ERR: {
    struct pending_entry req;
    if (pop_pending(DIR_OUTBOUND, ev->tid, &req)) {
      if (req.deferred)
        print_deferred_request(&req, NULL);
      reply_headline(tbuf, pname, ev, &req, "<-", "调用失败, ");
      printf("    失败: %s\n", reply_err_name(ev->code));
    } else if (!g_filter_active) {
      printf("[%s] %s(pid=%d,tid=%d) <- 调用失败 (unmatched): %s\n", tbuf, pname, ev->pid, ev->tid,
             reply_err_name(ev->code));
    }
    break;
  }

  case TRACE_EV_CALL_IN: {
    char codebuf[16], from[48];
    push_pending(DIR_INBOUND, ev);
    catalog_record(ev);
    fmt_code(codebuf, sizeof(codebuf), ev->code);
    if (ev->sender_pid > 0)
      snprintf(from, sizeof(from), "from pid=%d uid=%u", ev->sender_pid, ev->sender_euid);
    else
      snprintf(from, sizeof(from), "from uid=%u", ev->sender_euid);
    printf("[%s] %s(pid=%d,tid=%d) <- %s#%s (被调用,%s,local_obj=%#llx%s)\n", tbuf, pname, ev->pid, ev->tid,
           token_or_placeholder(ev->token), codebuf, from, (unsigned long long)ev->handle,
           (ev->flags & TRACE_TF_ONE_WAY) ? ",ONEWAY" : "");
    print_body("request", ev);
    break;
  }

  case TRACE_EV_REPLY_OUT: {
    struct pending_entry req;
    if (pop_pending(DIR_INBOUND, ev->tid, &req)) {
      reply_headline(tbuf, pname, ev, &req, "->", "被调用回复, ");
      print_body("response", ev);
    } else if (!g_filter_active) {
      printf("[%s] %s(pid=%d,tid=%d) -> reply (unmatched)\n", tbuf, pname, ev->pid, ev->tid);
      print_body("response", ev);
    }
    /* g_filter_active 时静默丢弃，理由同 REPLY_IN 分支。 */
    break;
  }

  case TRACE_EV_HWBP_HIT:
    print_hwbp_hit(ev);
    return;

  case TRACE_EV_SYSCALL:
    print_syscall_event(ev);
    return;

  default:
    break;
  }

}
