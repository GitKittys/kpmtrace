#ifndef _PAIRING_H_
#define _PAIRING_H_

#include "trace_proto.h"

/* 喂一条从 kpm 拿到的原始事件：按 (pid,tid,方向) 做 LIFO 配对，命中就打印
 * 完整的"请求 -> 回复"两行；配对不上（比如追踪开始前就已经挂起的调用）就单独打印
 * 一行并标注 unmatched。人类可读格式见 docs/output-format.md。 */
void pairing_handle_event(const struct trace_event *ev);

/* body 渲染模式：decoded=0（默认）打印 hexdump（偏移+十六进制+ASCII 侧栏，逐字节
 * 精确、不猜任何类型）；decoded=1 打印启发式解析后的字段（String16 贪心识别，
 * 其余当 int32）——对典型字符串/整数参数的调用更好读，但对结构化二进制内容有
 * 误判风险，默认不开，见 pairing.c 文件头注释。main.c 的 -b 参数调这个。 */
void pairing_set_body_mode(int decoded);

/* SYSCALL 事件命中时要不要顺带打印调用栈（process_vm_readv 帧指针回溯，跟
 * HWBP_HIT 复用同一套回溯代码）。main.c 的 -k 参数调这个，默认关闭。 */
void pairing_set_print_stack(int on);

/* 关键词过滤（-o/-f）开着时，无法配对的回复事件（没有 token 可查，内核只能无
 * 条件放行）几乎必是被过滤掉的请求的回复，不是真配对失败——开着时静默丢弃，
 * 不再打印 "unmatched"，见 pairing.c 里 g_filter_active 的注释。main.c 在
 * cli_filter_n>0（用了 -o/-f）时调这个。 */
void pairing_set_filter_active(int on);

/* "见过哪些 接口+方法号" 目录（-l）：追踪过程中把观察到的 (interface token,
 * 方法号) 组合去重累计，pairing_print_catalog 在退出时导出——只有 -l 开着才
 * 记录/打印，跟 -o/-f 的 :方法号 语法是配套功能，见 pairing.c 文件内注释。 */
void pairing_set_catalog_enabled(int on);
void pairing_print_catalog(void);

/* -x：同步 CALL_OUT 暂存到回复到达，按回复带回的 sender_euid 判断内外后再决定打印
 * 还是丢弃（内核那边只能过滤 CALL_IN/REPLY_OUT）。 */
void pairing_set_external_only(int on);

/* server 侧补充过滤：对没有 token、但 handle 表里查得到名字的请求，按同一套
 * 关键词/方法号规则再筛一次。main.c 把 -o/-f 的规则同步一份过来。 */
void pairing_add_filter(const char *pattern, uint32_t code);
void pairing_set_filter_only(int only);

/* 退出前调用：把 -x 暂存、一直没等到回复的请求补打出来。 */
void pairing_flush_pending(void);
/* --regs：命中时打印 x0..x30/sp/pc，并对每个值标注所属模块/匿名段。 */
void pairing_set_show_regs(int on);

/* --mem-read：命中时按表达式读目标内存。is_reg=1 时地址=regs[reg]+addend；
 * is_reg=0 时地址=addr。len 上限 256。最多 4 条。 */
struct pairing_mem_read {
  int is_reg;
  int reg;         /* 0..30，31=sp，32=pc */
  uint32_t width;  /* 32（wN）或 64（xN/sp/pc） */
  int64_t addend;
  uint64_t addr;
  uint32_t len;
};
void pairing_set_mem_reads(const struct pairing_mem_read *r, int n);

/* -w 设置成功后调用一次：读当前值作为"旧值"基线，第一次写命中能显示 old -> new。 */
void pairing_prime_wp(int pid, uint64_t addr, uint32_t len);

/* execve/execveat 时清掉该 pid 的地址空间相关缓存（maps、fd 表、观察点值、
 * binder handle 表）——exec 之后这些都是旧镜像的状态，不刷新会误标。 */
void pairing_invalidate_pid(int32_t pid);

#endif /* _PAIRING_H_ */
