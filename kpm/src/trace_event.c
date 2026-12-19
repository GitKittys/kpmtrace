/*
 * trace_event.c — 命中事件环形队列（binder/syscall/硬件断点共用）
 *
 * 并发模型：
 *   - 生产者（syscall hook、硬件断点 overflow handler、BRK handler）用 trylock，抢不到
 *     时做**有界**重试（TRACE_EV_PUSH_TRIES 次，每次一条 yield 指令），仍抢不到才丢弃
 *     并计数。不做无界自旋：本锁不关抢占，持锁的生产者可能被同 CPU 上的另一个生产者
 *     抢占，无界自旋在那种情况下会一直等到时间片用完；有界重试最坏只是丢一条事件。
 *     重试主要是为了多核同时产生事件时不再"一碰撞就丢"（只有 trylock 时，两个 CPU
 *     同时 push 必丢一条）。
 *   - 消费者（prctl POLL_EVENT/POLL_BATCH，进程上下文）用普通自旋锁，锁内只把一条事件
 *     拷到栈局部变量再挪 tail，放锁后再 compat_copy_to_user（可能睡眠，不能在持锁区间做）。
 *
 * 容量：模块加载时 vmalloc 一块大队列（TRACE_EV_BIG 槽），这是加载期一次性分配，不在
 * hook 热路径——"hook 回调里不 vmalloc"那条规矩针对的是每次
 * 事件都分配。vmalloc 符号解析失败/分配失败时退回静态小队列（TRACE_EV_SMALL 槽），
 * 功能不受影响，只是更容易丢。KPM 自身的 .bss 来自 KernelPatch 的 TLSF 内存池，容量
 * 有限，所以大队列不放 .bss。
 */

#include <compiler.h>
#include <kallsyms.h>
#include <kpmodule.h>
#include <kputils.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <stddef.h>
#include <stdint.h>

#include "trace.h"

#define TRACE_EV_SMALL 64
#define TRACE_EV_BIG 1024
#define TRACE_EV_PUSH_TRIES 4096

static struct trace_event g_ev_small[TRACE_EV_SMALL];
static struct trace_event *g_ev = g_ev_small;
static int g_ev_cap = TRACE_EV_SMALL;
static int g_ev_is_big = 0;

static volatile int g_ev_head;
static volatile int g_ev_tail;
static volatile int g_ev_count;
static volatile unsigned int g_ev_overflow;

static void *(*p_vmalloc)(unsigned long size) = NULL;
static uint64_t (*p_ktime_get_real_ns)(void) = NULL;
static void (*p_vfree)(const void *addr) = NULL;

static volatile int g_ev_lock = 0;

static inline void ev_lock(void) {
  int tmp;
  asm volatile("1: ldaxr %w0, [%1]\n"
               "   cbnz  %w0, 1b\n"
               "   stxr  %w0, %w2, [%1]\n"
               "   cbnz  %w0, 1b\n"
               : "=&r"(tmp)
               : "r"(&g_ev_lock), "r"(1)
               : "memory");
}
static inline void ev_unlock(void) {
  asm volatile("stlr wzr, [%0]\n" : : "r"(&g_ev_lock) : "memory");
}

static inline int ev_trylock(void) {
  unsigned int fail, tmp;
  asm volatile("   mov   %w0, #1\n"
               "   ldaxr %w1, [%2]\n"
               "   cbnz  %w1, 1f\n"
               "   stxr  %w1, %w3, [%2]\n"
               "   cbnz  %w1, 1f\n"
               "   mov   %w0, #0\n"
               "1:\n"
               : "=&r"(fail), "=&r"(tmp)
               : "r"(&g_ev_lock), "r"(1)
               : "memory");
  return fail == 0;
}

/* 临界区内屏蔽本 CPU 中断（直接改 DAIF，不依赖 local_irq_save 的实现细节）。
 * 2026-11-15 真机：执行断点 8 轮测试里有一轮丢了 2 条事件（队列几乎是空的），原因是
 * 这把锁不关抢占——持锁的消费者（server 的 prctl，普通进程上下文）在拷 696 字节的
 * 中途被调度走，别的 CPU 上的生产者 256 次重试几微秒就用完、只能丢弃。屏蔽中断后
 * 持锁者不会被时钟中断抢占，临界区只有一次结构体拷贝，时长有界。拷给用户态的
 * compat_copy_to_user（可能缺页睡眠）始终在锁外、中断已恢复之后做。 */
static inline unsigned long ev_irq_save(void) {
  unsigned long flags;
  asm volatile("mrs %0, daif\n"
               "msr daifset, #3\n"
               : "=r"(flags)
               :
               : "memory");
  return flags;
}
static inline void ev_irq_restore(unsigned long flags) {
  asm volatile("msr daif, %0" : : "r"(flags) : "memory");
}

void trace_event_reset(void) {
  unsigned long flags = ev_irq_save();
  ev_lock();
  g_ev_head = 0;
  g_ev_tail = 0;
  g_ev_count = 0;
  g_ev_overflow = 0;
  ev_unlock();
  ev_irq_restore(flags);
}

void trace_event_install(void) {
  struct trace_event *big = NULL;

  p_ktime_get_real_ns = (typeof(p_ktime_get_real_ns))kallsyms_lookup_name("ktime_get_real_ns");
  p_vmalloc = (typeof(p_vmalloc))kallsyms_lookup_name("vmalloc");
  p_vfree = (typeof(p_vfree))kallsyms_lookup_name("vfree");
  if (p_vmalloc && p_vfree)
    big = (struct trace_event *)p_vmalloc((unsigned long)TRACE_EV_BIG * sizeof(struct trace_event));

  {
  unsigned long flags = ev_irq_save();
  ev_lock();
  if (big) {
    g_ev = big;
    g_ev_cap = TRACE_EV_BIG;
    g_ev_is_big = 1;
  } else {
    g_ev = g_ev_small;
    g_ev_cap = TRACE_EV_SMALL;
    g_ev_is_big = 0;
  }
  g_ev_head = g_ev_tail = g_ev_count = 0;
  g_ev_overflow = 0;
  ev_unlock();
  ev_irq_restore(flags);
  }

  if (big)
    pr_info("trace_event: ring %d slots x %d B (vmalloc)\n", TRACE_EV_BIG, (int)sizeof(struct trace_event));
  else
    pr_warn("trace_event: vmalloc unavailable (vmalloc=%px vfree=%px), fallback ring %d slots\n", p_vmalloc,
            p_vfree, TRACE_EV_SMALL);
}

/* 卸载：持锁切回静态队列——生产者只在持锁时读写 g_ev，拿到锁就说明没有生产者正在
 * 往大队列里拷数据；切换之后再锁外 vfree。 */
void trace_event_uninstall(void) {
  struct trace_event *old = NULL;
  unsigned long flags = ev_irq_save();

  ev_lock();
  if (g_ev_is_big) {
    old = g_ev;
    g_ev = g_ev_small;
    g_ev_cap = TRACE_EV_SMALL;
    g_ev_is_big = 0;
  }
  g_ev_head = g_ev_tail = g_ev_count = 0;
  ev_unlock();
  ev_irq_restore(flags);

  if (old && p_vfree)
    p_vfree(old);
}

/* 生产者：hook/异常上下文调用，非阻塞，有界重试后失败即丢。 */
int trace_event_push(const struct trace_event *ev) {
  int tries = TRACE_EV_PUSH_TRIES;
  /* 生产者没填时间戳的（硬件/软件断点、syscall 事件一直没填，2026-11 之前 server 只能
   * 用收包时间代替——队列积压或被下一个会话读到时时间就是错的）统一在这里补。
   * ktime_get_real_ns 是 seqcount 读，异常上下文里调用安全（断点只在 EL0 触发，不会
   * 打断内核里的 timekeeping 写者）。锁外取，不占临界区。 */
  uint64_t now = (!ev->ts_ns && p_ktime_get_real_ns) ? p_ktime_get_real_ns() : 0;
  unsigned long flags = ev_irq_save();

  while (!ev_trylock()) {
    if (--tries <= 0) {
      ev_irq_restore(flags);
      __atomic_add_fetch(&g_ev_overflow, 1, __ATOMIC_RELAXED);
      return 0;
    }
    asm volatile("yield" ::: "memory");
  }
  if (g_ev_count < g_ev_cap) {
    g_ev[g_ev_head] = *ev;
    if (now)
      g_ev[g_ev_head].ts_ns = now;
    g_ev_head = (g_ev_head + 1) % g_ev_cap;
    g_ev_count++;
    ev_unlock();
    ev_irq_restore(flags);
    return 1;
  }
  g_ev_overflow++;
  ev_unlock();
  ev_irq_restore(flags);
  return 0;
}

static int pop_one(struct trace_event *local) {
  int have = 0;
  unsigned long flags = ev_irq_save();
  ev_lock();
  if (g_ev_count > 0) {
    *local = g_ev[g_ev_tail];
    g_ev_tail = (g_ev_tail + 1) % g_ev_cap;
    g_ev_count--;
    have = 1;
  }
  ev_unlock();
  ev_irq_restore(flags);
  return have;
}

/* 消费者：进程上下文调用。user_event_buf 指向 server 地址空间的 struct trace_event。
 * 返回 1=取到一条，0=队列空，负=错误。 */
long trace_event_poll(void *user_event_buf) {
  struct trace_event local; /* 内核栈 16K 装得下，不用 static（并发 poll 会互相踩） */

  if (!user_event_buf)
    return -22; /* -EINVAL */
  if (!pop_one(&local))
    return 0;
  if (compat_copy_to_user((void __user *)user_event_buf, &local, sizeof(local)) != (int)sizeof(local))
    return -14; /* -EFAULT */
  return 1;
}

/* 批量版：最多取 max 条，逐条"持锁取到栈上→放锁→拷给用户"，一次 prctl 排空一批，
 * 省掉每条事件一次 syscall 往返。拷贝失败时已经取出的那条丢弃并返回已成功的条数
 * （一条都没成功则返回 -EFAULT）。 */
long trace_event_poll_batch(void *user_event_array, unsigned long max) {
  struct trace_event local;
  unsigned long n = 0;

  if (!user_event_array || max == 0)
    return -22; /* -EINVAL */
  if (max > 256)
    max = 256;
  while (n < max) {
    char __user *dst = (char __user *)user_event_array + n * sizeof(struct trace_event);
    if (!pop_one(&local))
      break;
    if (compat_copy_to_user((void __user *)dst, &local, sizeof(local)) != (int)sizeof(local))
      return n ? (long)n : -14; /* -EFAULT */
    n++;
  }
  return (long)n;
}

uint32_t trace_event_overflow_count(void) {
  return g_ev_overflow;
}

uint32_t trace_event_capacity(void) {
  return (uint32_t)g_ev_cap;
}

uint32_t trace_event_used(void) {
  return (uint32_t)g_ev_count;
}
