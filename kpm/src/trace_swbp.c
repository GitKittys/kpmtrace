/*
 * trace_swbp.c — 软件执行断点（BRK 指令 patch）
 *
 * 跟硬件执行断点（trace_hwbp.c 的 g_bp[]，HW_BREAKPOINT_X）是同一个 TRACE_CMD_BP_*
 * 命令族的另一种 mode（TRACE_BP_MODE_SW）：不占 ARM64 物理执行断点槽位（一般只有 6
 * 个），理论数量不受限，代价是要真实修改目标进程一条指令的 4 字节内容。
 *
 * 机制：往目标地址写入 `BRK #TRACE_SWBP_IMM`（一个我们自己专属、内核里不会有别的
 * 使用者会撞到的 16 位立即数），通过 `register_user_break_hook` 挂一个只处理 EL0
 * 来源 BRK 异常的钩子——内核按 imm 精确匹配才会调用我们的回调，不是我们这个 imm
 * 的 BRK（编译器插桩/别的调试器/kprobes 用的是内核态的 kernel_break_hook，跟这里
 * 用户态的 user_break_hook 是两条独立链表，天然不冲突）根本不会走到这里。
 *
 * ⚠ 回调上下文（2026-11 更正）：`register_user_break_hook`/step_hook 的回调都在
 * do_debug_exception 里被调用，进入前 debug_exception_enter() 已经 preempt_disable()，
 * 是**原子上下文，不能睡眠**。2026-09 版本据"BRK 跟缺页同属 EL0 同步异常、应当可以
 * 睡眠"的推断在回调里直接 access_process_vm，2026-11 多线程真机测试触发了
 * "BUG: scheduling while atomic"。现在回调里只改寄存器/内核数据，用户内存读写全部
 * 挪到 task_work（返回用户态前、进程上下文）里做，见下面"2026-11 重写"一节。
 *
 * gup_flags（FOLL_WRITE=0x01, FOLL_FORCE=0x10）同样没有本机头文件可核对，是
 * mainline Linux 长期稳定、ptrace POKETEXT 一直在用的值，按项目既定的"从架构知识
 * 重建、真机验证"套路对待（跟 task_struct_offset/perf_event_attr/HW_BREAKPOINT_*
 * 这些已经这样做过的先例一致）。
 *
 * patch 的独占性：`access_process_vm` 的 FOLL_WRITE 会触发 COW（如果该页还没被
 * 私有化过），新页只属于被 patch 的这一个进程，其它进程哪怕映射同一份共享库文件
 * 也看不到这次改动——这是 ptrace POKETEXT 几十年来的标准行为，不是我们发明的。
 *
 * 单步跨越（命中→恢复原指令→单步→重新写回 BRK）刻意跟 trace_hwbp.c 的
 * g_step[]/step_hook 完全独立（自己的表、自己的 step_hook 注册），不复用/不碰
 * 硬件断点跨越代码。
 *
 * 已知的固有局限：恢复原指令到重新写回 BRK 之间，同一进程里别的线程执行到这个地址
 * 不会触发（原地 patch 方案本身的窗口，不做 XOL 跳板就消除不了，而 XOL 需要在目标
 * 进程里另开可执行内存，这是之前明确不采用的方向）。多线程密集命中同一地址时会漏报。
 */

#include <asm/current.h>
#include <compiler.h>
#include <kallsyms.h>
#include <kputils.h>
#include <linux/err.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <stddef.h>
#include <stdint.h>
#include <syscall.h> /* struct pt_regs 的完整定义链在这里，trace_hwbp.h 也是靠它 */

#include "trace.h"
#include "trace_kabi.h"
#include "trace_task.h"

/* BRK #imm16 编码：AARCH64_BREAK_MON(0xd4200000) | (imm16<<5)，跟内核自己生成
 * BRK 指令用的是同一条公式。imm 选一个跟内核已知用途（kprobes 用 0x004 这类小
 * 数字）明显不同范围的值。 */
#define TRACE_SWBP_IMM 0x4254u
#define TRACE_SWBP_INSN (0xd4200000u | ((TRACE_SWBP_IMM & 0xffffu) << 5))

#define TRACE_FOLL_WRITE 0x01u
#define TRACE_FOLL_FORCE 0x10u

static void (*p_register_user_break_hook)(struct trace_break_hook *) = NULL;
static void *p_debug_hook_lock = NULL;
static void (*p_raw_write_lock)(void *) = NULL;
static void (*p_raw_write_unlock)(void *) = NULL;
static long (*p_access_process_vm)(struct task_struct *tsk, unsigned long addr, void *buf, int len,
                                   unsigned int gup_flags) = NULL;
static int (*p_set_cpus_allowed_ptr)(struct task_struct *, const void *) = NULL;
static int *p_cpu_number = NULL;
static void *p_cpu_online_mask = NULL;

static int g_break_hook_registered = 0;

#define TRACE_MAX_SWBP 8
struct trace_swbp_slot {
  volatile int used;
  unsigned long addr;
  int pid;
  struct task_struct *task; /* 设置时的进程；pid 复用后指针会变，用来识别陈旧槽位 */
  uint32_t orig_insn;
  int deferred;  /* SET 时带 TRACE_BP_DEFER，等 COND 到达才上报 */
  int has_cond;
  struct trace_bp_cond cond;
  /* 跟硬件断点同口径的每断点计数，server 的 seq 空洞检测/退出统计都认。 */
  volatile unsigned int seq;
  volatile unsigned int hits;
  volatile unsigned int reported;
  volatile unsigned int filtered;
  volatile unsigned int suppressed;
};
static struct trace_swbp_slot g_swbp[TRACE_MAX_SWBP];

/* 已删除断点的原指令记录：DEL/CLEAR/REAP 清表后，fork 出来的子进程可能还保留着
 * 带 BRK 的 COW 页（fork 发生在断点生效期间，子进程继承的是打过 patch 的页）。
 * 子进程稍后执行到这个地址时，(addr,pid) 表项已经没了——没有原指令就无法写回，
 * 而 DEL 只会恢复目标进程自己的页，子进程会无限重入 BRK（真机 2026-12-11 复现：
 * stime 每秒涨 ~92 ticks，且不再产生任何事件）。这里按地址记住最近删除的若干条
 * (addr, orig)，命中查不到任何表项时用它做 FIXUP（只恢复当前进程、不跨越、
 * 不写回 BRK）。查找从最新一条往前，DEL 竞态窗口里刚记下的条目一定命中。 */
#define TRACE_SWBP_RETIRED_MAX 256
struct trace_swbp_retired {
  unsigned long addr;
  uint32_t orig_insn;
};
static struct trace_swbp_retired g_swbp_retired[TRACE_SWBP_RETIRED_MAX];
static unsigned int g_swbp_retired_rr;

static void swbp_retire_locked(unsigned long addr, uint32_t orig) {
  if (!orig || orig == TRACE_SWBP_INSN)
    return;
  g_swbp_retired[g_swbp_retired_rr].addr = addr;
  g_swbp_retired[g_swbp_retired_rr].orig_insn = orig;
  g_swbp_retired_rr = (g_swbp_retired_rr + 1) % TRACE_SWBP_RETIRED_MAX;
}

static int swbp_retired_lookup_locked(unsigned long addr, uint32_t *orig) {
  unsigned int i, idx;
  for (i = 0; i < TRACE_SWBP_RETIRED_MAX; i++) {
    idx = (g_swbp_retired_rr + TRACE_SWBP_RETIRED_MAX - 1 - i) % TRACE_SWBP_RETIRED_MAX;
    if (g_swbp_retired[idx].addr == addr) {
      *orig = g_swbp_retired[idx].orig_insn;
      return 1;
    }
  }
  return 0;
}

static volatile int g_swbp_lock = 0;
static inline void swbp_lock(void) {
  int tmp;
  asm volatile("1: ldaxr %w0, [%1]\n"
               "   cbnz  %w0, 1b\n"
               "   stxr  %w0, %w2, [%1]\n"
               "   cbnz  %w0, 1b\n"
               : "=&r"(tmp)
               : "r"(&g_swbp_lock), "r"(1)
               : "memory");
}
static inline void swbp_unlock(void) {
  asm volatile("stlr wzr, [%0]\n" : : "r"(&g_swbp_lock) : "memory");
}

/* ---- 在途命中计数（同 trace_hwbp.c 的关门 drain 手法，独立一份，不共用） ---- */
static volatile int g_swbp_inflight = 0;
static inline void swbp_inflight_enter(void) {
  __atomic_add_fetch(&g_swbp_inflight, 1, __ATOMIC_SEQ_CST);
}
static inline void swbp_inflight_leave(void) {
  __atomic_sub_fetch(&g_swbp_inflight, 1, __ATOMIC_SEQ_CST);
}
static inline int swbp_inflight_count(void) {
  return __atomic_load_n(&g_swbp_inflight, __ATOMIC_SEQ_CST);
}
static void swbp_drain(void) {
  long guard = 4000000;
  asm volatile("dmb ish" ::: "memory");
  while (swbp_inflight_count() > 0 && --guard > 0)
    asm volatile("yield" ::: "memory");
  if (guard <= 0)
    pr_warn("trace_swbp: drain 超时，仍有 %d 个在途命中/跨越（放行继续）\n", swbp_inflight_count());
}

/* ---- MDSCR.SS 单步位 + CPU 钉/解钉，照抄 trace_hwbp.c 的手法，独立一份 ---- */
static inline void force_set_mdscr_ss(void) {
  uint64_t v;
  asm volatile("mrs %0, mdscr_el1" : "=r"(v));
  v |= 1;
  asm volatile("msr mdscr_el1, %0" ::"r"(v));
  asm volatile("isb");
}
static inline void force_clear_mdscr_ss(void) {
  uint64_t v;
  asm volatile("mrs %0, mdscr_el1" : "=r"(v));
  if (v & 1) {
    v &= ~(uint64_t)1;
    asm volatile("msr mdscr_el1, %0" ::"r"(v));
    asm volatile("isb");
  }
}

#define TRACE_CPUMASK_LONGS 4
static inline int cur_cpu_id(void) {
  unsigned long off;
  if (!p_cpu_number)
    return 0;
  asm volatile("mrs %0, tpidr_el1" : "=r"(off));
  return *(int *)((char *)p_cpu_number + off);
}
static int swbp_pin_cpu(struct task_struct *t) {
  unsigned long mask[TRACE_CPUMASK_LONGS] = {0};
  int cpu;
  if (!p_set_cpus_allowed_ptr || !p_cpu_number)
    return -1;
  cpu = cur_cpu_id();
  mask[cpu / 64] = 1UL << (cpu % 64);
  if (p_set_cpus_allowed_ptr(t, mask) == 0)
    return cpu;
  return -1;
}
static void swbp_unpin_cpu(struct task_struct *t) {
  if (!p_set_cpus_allowed_ptr)
    return;
  if (p_cpu_online_mask) {
    p_set_cpus_allowed_ptr(t, p_cpu_online_mask);
  } else {
    unsigned long mask[TRACE_CPUMASK_LONGS];
    memset(mask, 0xff, sizeof(mask));
    p_set_cpus_allowed_ptr(t, mask);
  }
}

/* ============================================================
 *  2026-11 重写：所有用户内存读写挪出调试异常，改在 task_work 里做
 *
 *  硬件机制说明：arm64 6.1 的调试异常（BRK/单步都算）走
 *  do_debug_exception → debug_exception_enter → preempt_disable()，回调运行在
 *  **关抢占**的原子上下文里。早期实现在 BRK/单步回调里直接 access_process_vm，多线程
 *  同时命中同一页时 access_process_vm 内部的 set_page_dirty_lock → __folio_lock 睡眠，
 *  dmesg 报 "BUG: scheduling while atomic"。单线程测试时恰好没有走到睡眠路径，
 *  "EL0 同步异常里可以 access_process_vm"这个推断是错的。
 *
 *  现在的流程（每个正在跨越的线程占一个 g_swbp_step[] 槽，槽里带一个 task_work 回调头）：
 *    BRK 命中（原子）：匹配表项 → 占槽 → 上报事件 → regs->pstate 置 SS → task_work_add
 *      (TWA_RESUME) → 返回。不碰用户内存。
 *    task_work[RESTORE]（返回用户态前、进程上下文、可睡）：写回原指令 → 钉 CPU →
 *      置 MDSCR.SS → 返回用户态单步执行原指令。
 *    单步完成（原子）：清 SS → 槽改成 REARM 阶段 → 再 task_work_add → 返回。
 *    task_work[REARM]（进程上下文）：表项还在才重新写回 BRK → 解钉 → 释放槽 → 在途计数-1。
 *
 *  其它修正：
 *   - 跨越槽用 CAS 占/无锁查（同 trace_hwbp.c），不再因为别的线程持锁而"抢不到槽"——
 *     旧实现抢不到槽时已经恢复了原指令又不会再写回 BRK，断点静默失效（真机多线程测试
 *     里只命中了 2/2/2 次就是这个）。
 *   - 表里查不到（DEL 竞态窗口，或者 fork 出来的子进程继承了被 patch 过的页）：不再
 *     pc += 4 跳过一条指令（会悄悄改变目标程序的执行），而是：同地址还有表项 → 用它记的
 *     原指令在当前进程写回（FIXUP，只恢复、不跨越、不再写回 BRK）；连同地址的表项都没有
 *     → pc 不变直接返回，等 DEL 把原指令写回后重新执行。
 *   - DEL/CLEAR 先清表、再等在途跨越全部走完（REARM 看到表项已删就不会复活 BRK）、最后
 *     写回原指令。
 *   - 卸载时 task_work_cancel 掉还没跑的回调（回调函数在本模块里，模块卸载后再跑就是
 *     执行已释放的代码）。
 * ============================================================ */

struct trace_cb_head { /* 镜像 struct callback_head，布局 {next, func} 多年未变 */
  struct trace_cb_head *next;
  void (*func)(struct trace_cb_head *head);
};
#define TRACE_TWA_RESUME 1 /* enum task_work_notify_mode: TWA_RESUME */

static int (*p_task_work_add)(struct task_struct *task, struct trace_cb_head *work, int notify) = NULL;
static struct trace_cb_head *(*p_task_work_cancel)(struct task_struct *task, void (*func)(struct trace_cb_head *)) =
    NULL;

enum { SWBP_PHASE_RESTORE = 1, SWBP_PHASE_REARM = 2, SWBP_PHASE_FIXUP = 3 };

#define TRACE_MAX_SWBP_STEPPING 64
struct trace_swbp_step_slot {
  struct trace_cb_head work; /* 必须是第一个成员：回调里按指针强转回槽 */
  volatile int used;
  struct task_struct *task;
  unsigned long addr;
  int pid;            /* 命中进程，REARM 时用来确认表项还在 */
  uint32_t orig_insn; /* 命中时从表项里拷出来，task_work 里写回 */
  int phase;
  int cpu;
};
static struct trace_swbp_step_slot g_swbp_step[TRACE_MAX_SWBP_STEPPING];

static int swbp_step_claim(void) {
  int i;
  for (i = 0; i < TRACE_MAX_SWBP_STEPPING; i++) {
    int expected = 0;
    if (__atomic_compare_exchange_n(&g_swbp_step[i].used, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
      return i;
  }
  return -1;
}

static int swbp_step_find_current(void) {
  int i;
  for (i = 0; i < TRACE_MAX_SWBP_STEPPING; i++) {
    if (__atomic_load_n(&g_swbp_step[i].used, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&g_swbp_step[i].task, __ATOMIC_ACQUIRE) == current &&
        g_swbp_step[i].phase == SWBP_PHASE_RESTORE)
      return i;
  }
  return -1;
}

static void swbp_step_release(int idx) {
  __atomic_store_n(&g_swbp_step[idx].task, (struct task_struct *)NULL, __ATOMIC_RELAXED);
  g_swbp_step[idx].phase = 0;
  __atomic_store_n(&g_swbp_step[idx].used, 0, __ATOMIC_RELEASE);
}

/* 原子上下文里查表：有界 trylock，抢不到返回 -1（调用方按"稍后重试"处理）。 */
static inline int swbp_trylock(void) {
  unsigned int fail, tmp;
  asm volatile("   mov   %w0, #1\n"
               "   ldaxr %w1, [%2]\n"
               "   cbnz  %w1, 1f\n"
               "   stxr  %w1, %w3, [%2]\n"
               "   cbnz  %w1, 1f\n"
               "   mov   %w0, #0\n"
               "1:\n"
               : "=&r"(fail), "=&r"(tmp)
               : "r"(&g_swbp_lock), "r"(1)
               : "memory");
  return fail == 0;
}

static int swbp_lock_bounded(void) {
  int tries = 4096;
  while (!swbp_trylock()) {
    if (--tries <= 0)
      return 0;
    asm volatile("yield" ::: "memory");
  }
  return 1;
}

/* 表项是否还在（REARM 时确认没有被 DEL 掉）。进程上下文调用，可以阻塞加锁。 */
static int swbp_entry_alive(unsigned long addr, int pid) {
  int i, alive = 0;
  swbp_lock();
  for (i = 0; i < TRACE_MAX_SWBP; i++) {
    if (g_swbp[i].used && g_swbp[i].addr == addr && g_swbp[i].pid == pid) {
      alive = 1;
      break;
    }
  }
  swbp_unlock();
  return alive;
}

/* ---- task_work 回调：进程上下文，可以睡眠，用户内存读写都在这里做 ---- */
static void swbp_task_work_fn(struct trace_cb_head *head) {
  struct trace_swbp_step_slot *s = (struct trace_swbp_step_slot *)head;
  int idx = (int)(s - g_swbp_step);

  if (s->phase == SWBP_PHASE_RESTORE) {
    uint32_t orig = s->orig_insn;
    if (p_access_process_vm)
      p_access_process_vm(current, s->addr, &orig, 4, TRACE_FOLL_WRITE | TRACE_FOLL_FORCE);
    /* 先钉 CPU 再置 MDSCR.SS：MDSCR 是每 CPU 寄存器，必须在之后 eret 的那个 CPU 上置。
     * 进程上下文里 set_cpus_allowed_ptr 必要时会把我们迁到目标 CPU 再返回。 */
    s->cpu = swbp_pin_cpu(current);
    force_set_mdscr_ss();
    /* 槽和在途计数留给单步完成后的 REARM 释放。 */
    return;
  }

  if (s->phase == SWBP_PHASE_REARM) {
    uint32_t insn = TRACE_SWBP_INSN;
    if (p_access_process_vm && swbp_entry_alive(s->addr, s->pid))
      p_access_process_vm(current, s->addr, &insn, 4, TRACE_FOLL_WRITE | TRACE_FOLL_FORCE);
    swbp_unpin_cpu(current);
  } else if (s->phase == SWBP_PHASE_FIXUP) {
    uint32_t orig = s->orig_insn;
    if (p_access_process_vm)
      p_access_process_vm(current, s->addr, &orig, 4, TRACE_FOLL_WRITE | TRACE_FOLL_FORCE);
  }
  swbp_step_release(idx);
  swbp_inflight_leave();
}

/* ---- 单步完成（调试异常，原子上下文，不碰用户内存） ---- */
static int trace_swbp_step_handler(struct pt_regs *regs, unsigned int esr) {
  int idx;
  struct trace_swbp_step_slot *s;
  (void)esr;

  if (!trace_user_mode(regs))
    return TRACE_HOOK_ERROR;

  idx = swbp_step_find_current();
  if (idx < 0) {
    /* 不是我们安排的单步（可能是 trace_hwbp.c 那边的），交给下一个 step_hook。 */
    return TRACE_HOOK_ERROR;
  }
  s = &g_swbp_step[idx];

  force_clear_mdscr_ss();
  regs->pstate &= ~TRACE_SPSR_SS;

  s->phase = SWBP_PHASE_REARM;
  s->work.next = NULL;
  s->work.func = swbp_task_work_fn;
  if (!p_task_work_add || p_task_work_add(current, &s->work, TRACE_TWA_RESUME)) {
    /* 排不上回调（线程正在退出）：没法写回 BRK，断点在这个进程里退化成原指令（安全），
     * 释放槽和在途计数。解钉在这里做：目标掩码包含当前 CPU，不会触发迁移/睡眠。 */
    swbp_unpin_cpu(current);
    swbp_step_release(idx);
    swbp_inflight_leave();
  }
  return TRACE_HOOK_HANDLED;
}

static struct trace_step_hook g_swbp_step_hook = {.fn = trace_swbp_step_handler};

static int swbp_cond_match(const struct trace_bp_cond *c, struct pt_regs *regs) {
  uint64_t v, mask = c->mask ? c->mask : ~(uint64_t)0;
  if (c->reg <= 30)
    v = regs->regs[c->reg];
  else if (c->reg == TRACE_COND_REG_SP)
    v = regs->sp;
  else if (c->reg == TRACE_COND_REG_PC)
    v = regs->pc;
  else
    return 0;
  if (c->width == 32)
    v = (uint32_t)v;
  v &= mask;
  switch (c->op) {
  case TRACE_COND_OP_EQ: return v == c->value;
  case TRACE_COND_OP_NE: return v != c->value;
  case TRACE_COND_OP_GT: return v > c->value;
  case TRACE_COND_OP_LT: return v < c->value;
  case TRACE_COND_OP_GE: return v >= c->value;
  case TRACE_COND_OP_LE: return v <= c->value;
  default: return 0;
  }
}

/* ---- BRK 命中（调试异常，原子上下文，不碰用户内存） ---- */
static int trace_swbp_break_handler(struct pt_regs *regs, unsigned int esr) {
  int i, matched = -1, same_addr = -1, slot;
  int pid, tid;
  int deferred = 0, has_cond = 0, retired = 0;
  struct trace_bp_cond cond;
  uint32_t uid, orig = 0;
  struct trace_swbp_step_slot *s;
  (void)esr;

  if (!trace_user_mode(regs))
    return TRACE_HOOK_ERROR; /* 内核态 BRK（理论上不会用我们的 imm）不归我们管 */

  trace_current_pid_tid(&pid, &tid);

  if (!swbp_lock_bounded())
    return TRACE_HOOK_HANDLED; /* 表锁被长时间占着：pc 不变，返回后重新执行 BRK 再试 */
  for (i = 0; i < TRACE_MAX_SWBP; i++) {
    if (!g_swbp[i].used || g_swbp[i].addr != regs->pc)
      continue;
    if (g_swbp[i].pid == pid) {
      matched = i;
      orig = g_swbp[i].orig_insn;
      deferred = g_swbp[i].deferred;
      has_cond = g_swbp[i].has_cond;
      cond = g_swbp[i].cond;
      __atomic_add_fetch(&g_swbp[i].hits, 1, __ATOMIC_RELAXED);
      break;
    }
    if (same_addr < 0) {
      same_addr = i;
      orig = g_swbp[i].orig_insn;
    }
  }
  swbp_unlock();

  if (matched < 0 && same_addr < 0)
    retired = swbp_retired_lookup_locked(regs->pc, &orig);
  swbp_unlock();

  if (matched < 0 && same_addr < 0 && !retired) {
    /* 表里没有、近期删除记录里也没有：执行页里残留着我们的 BRK 但来源不明
     * （旧模块实例，或 256 条记录已被淘汰）。pc 不变会无限重入 BRK，把线程
     * 永远钉在异常里；交给内核默认处理（SIGTRAP），至少不会静默占死 CPU。
     * 正常的 DEL 竞态和 fork 子进程都会命中上面的 retired 记录，不会走到这里。 */
    return TRACE_HOOK_ERROR;
  }

  /* 本线程已经有一个处于 RESTORE 阶段的槽：说明它刚恢复完原指令、还没来得及执行，
   * 别的线程的 REARM 就把 BRK 写了回去，它又撞上了 BRK（真机多线程测试里表现为某个
   * 线程多报一次命中）。这是同一次逻辑执行，复用原来的槽重新排一次 RESTORE，不重复
   * 上报、不重复计在途——否则旧槽永远停在 RESTORE 阶段，槽和在途计数都泄漏，泄漏够多
   * 槽满之后目标线程会一直卡在 BRK 上重试。 */
  slot = swbp_step_find_current();
  if (slot >= 0 && g_swbp_step[slot].addr == regs->pc) {
    s = &g_swbp_step[slot];
    if (matched >= 0)
      __atomic_add_fetch(&g_swbp[matched].suppressed, 1, __ATOMIC_RELAXED);
    s->orig_insn = orig;
    s->work.next = NULL;
    s->work.func = swbp_task_work_fn;
    regs->pstate |= TRACE_SPSR_SS;
    if (!p_task_work_add || p_task_work_add(current, &s->work, TRACE_TWA_RESUME)) {
      regs->pstate &= ~TRACE_SPSR_SS;
      swbp_unpin_cpu(current); /* 掩码含当前 CPU，不会迁移/睡眠 */
      swbp_step_release(slot);
      swbp_inflight_leave();
    }
    return TRACE_HOOK_HANDLED;
  }

  slot = swbp_step_claim();
  if (slot < 0)
    return TRACE_HOOK_HANDLED; /* 跨越槽满：pc 不变，重新执行 BRK 再试（不丢断点、不上报重复事件） */
  s = &g_swbp_step[slot];
  s->addr = regs->pc;
  s->pid = pid;
  s->orig_insn = orig;
  s->cpu = -1;
  s->work.next = NULL;
  s->work.func = swbp_task_work_fn;

  if (matched < 0) {
    /* 同地址只有别的进程的表项：典型是 fork 出来的子进程继承了被 patch 的页。只在当前
     * 进程写回原指令，不跨越、不上报、不再写回 BRK。 */
    s->phase = SWBP_PHASE_FIXUP;
  } else {
    s->phase = SWBP_PHASE_RESTORE;
    regs->pstate |= TRACE_SPSR_SS; /* 返回用户态后单步一条指令（MDSCR.SS 在 task_work 里置） */
  }
  __atomic_store_n(&s->task, current, __ATOMIC_RELEASE);

  swbp_inflight_enter();
  if (!p_task_work_add || p_task_work_add(current, &s->work, TRACE_TWA_RESUME)) {
    regs->pstate &= ~TRACE_SPSR_SS;
    swbp_step_release(slot);
    swbp_inflight_leave();
    return TRACE_HOOK_HANDLED; /* 线程正在退出，不会再回用户态 */
  }

  if (matched >= 0) {
    uid = (uint32_t)current_uid();
    int allow = 1;
    if (deferred)
      allow = 0;
    else if (has_cond && !swbp_cond_match(&cond, regs))
      allow = 0;
    if (allow && !trace_pid_filter_ok(uid, pid))
      allow = 0;
    if (!allow)
      __atomic_add_fetch(&g_swbp[matched].filtered, 1, __ATOMIC_RELAXED);
    if (allow && trace_target_is_traced(uid)) {
      struct trace_event ev;
      unsigned int seq = __atomic_add_fetch(&g_swbp[matched].seq, 1, __ATOMIC_RELAXED);
      memset(&ev, 0, sizeof(ev));
      ev.kind = TRACE_EV_HWBP_HIT;
      ev.uid = uid;
      ev.pid = pid;
      ev.tid = tid;
      ev.handle = (uint64_t)regs->pc;
      ev.code = TRACE_BP_CODE_SW;
      ev.pc = regs->pc;
      ev.sp = regs->sp;
      ev.fp = regs->regs[29];
      ev.sys_args[0] = regs->regs[30]; /* LR，同 trace_hwbp.c */
      ev.sys_args[1] = seq;
      ev.sys_args[4] = trace_next_hit_seq();
      if (trace_reg_capture && sizeof(struct trace_reg_snapshot) <= TRACE_PAYLOAD_MAX) {
        struct trace_reg_snapshot *rs = (struct trace_reg_snapshot *)ev.payload;
        int r;
        for (r = 0; r <= 30; r++)
          rs->x[r] = regs->regs[r];
        rs->sp = regs->sp;
        rs->pc = regs->pc;
        ev.payload_len = (uint32_t)sizeof(*rs);
        ev.flags |= TRACE_HWBP_FLAG_REGS;
      }
      if (trace_event_push(&ev))
        __atomic_add_fetch(&g_swbp[matched].reported, 1, __ATOMIC_RELAXED);
    }
  }
  return TRACE_HOOK_HANDLED;
}

static struct trace_break_hook g_break_hook = {.fn = trace_swbp_break_handler,
                                               .imm = TRACE_SWBP_IMM,
                                               .mask = 0};

int trace_swbp_reap_dead(void) {
  int i, n = 0;
  for (i = 0; i < TRACE_MAX_SWBP; i++) {
    struct task_struct *task;
    int pid;
    unsigned long addr;
    swbp_lock();
    if (!g_swbp[i].used) {
      swbp_unlock();
      continue;
    }
    task = g_swbp[i].task;
    pid = g_swbp[i].pid;
    addr = g_swbp[i].addr;
    swbp_unlock();

    if (trace_task_alive(task, pid))
      continue;

    swbp_lock();
    if (g_swbp[i].used && g_swbp[i].task == task && g_swbp[i].pid == pid && g_swbp[i].addr == addr) {
      swbp_retire_locked(addr, g_swbp[i].orig_insn); /* 任务死了，fork 子进程可能还留着 BRK 页 */
      g_swbp[i].used = 0; /* 进程已经没了，不碰用户内存、不恢复原指令 */
      n++;
    }
    swbp_unlock();
  }
  return n;
}

/* 卸载兜底：drain 超时后还没跑的回调撤掉（回调函数在本模块里）。 */
static void swbp_cancel_pending_work(void) {
  int i;
  if (!p_task_work_cancel)
    return;
  for (i = 0; i < TRACE_MAX_SWBP_STEPPING; i++) {
    struct task_struct *t = __atomic_load_n(&g_swbp_step[i].task, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&g_swbp_step[i].used, __ATOMIC_ACQUIRE) && t)
      while (p_task_work_cancel(t, swbp_task_work_fn))
        ;
  }
}

/* ---- 注册/删除 ---- */

long trace_swbp_set_bp(unsigned long addr, int pid, int defer, int reset) {
  struct task_struct *task;
  uint32_t orig;
  uint32_t insn = TRACE_SWBP_INSN;
  long rc;
  int slot = -1, i, stale = 0;

  if (!g_break_hook_registered || !p_access_process_vm)
    return -38; /* -ENOSYS，符号没解析到 / 钩子没装上 */
  if (!addr)
    return -22; /* -EINVAL */
  if (addr & 0x3)
    return -22; /* ARM64 指令必须 4 字节对齐 */

  task = trace_find_task(pid);
  if (!task)
    return -3; /* -ESRCH */

  swbp_lock();
  for (i = 0; i < TRACE_MAX_SWBP; i++) {
    if (g_swbp[i].used && g_swbp[i].addr == addr && g_swbp[i].pid == pid) {
      if (g_swbp[i].task == task) {
        if (reset) {
          g_swbp[i].deferred = defer ? 1 : 0;
          g_swbp[i].has_cond = 0;
          g_swbp[i].seq = 0;
          g_swbp[i].hits = 0;
          g_swbp[i].reported = 0;
          g_swbp[i].filtered = 0;
          g_swbp[i].suppressed = 0;
        }
        swbp_unlock();
        return 0; /* 同一个 task，真的已经挂过，幂等 */
      }
      /* pid 复用：旧进程的页已经不在了，这个槽位要重新 patch 新进程的代码页。 */
      slot = i;
      stale = 1;
      break;
    }
  }
  if (slot < 0) {
    for (i = 0; i < TRACE_MAX_SWBP; i++) {
      if (!g_swbp[i].used) {
        slot = i;
        g_swbp[i].used = 1;
        g_swbp[i].addr = addr;
        g_swbp[i].pid = pid;
        g_swbp[i].task = task;
        g_swbp[i].orig_insn = 0;
        g_swbp[i].deferred = defer ? 1 : 0;
        g_swbp[i].has_cond = 0;
        g_swbp[i].seq = 0;
        g_swbp[i].hits = 0;
        g_swbp[i].reported = 0;
        g_swbp[i].filtered = 0;
        g_swbp[i].suppressed = 0;
        break;
      }
    }
  } else if (stale) {
    swbp_retire_locked(g_swbp[slot].addr, g_swbp[slot].orig_insn);
    g_swbp[slot].task = task;
    g_swbp[slot].orig_insn = 0;
    g_swbp[slot].deferred = defer ? 1 : 0;
    g_swbp[slot].has_cond = 0;
    g_swbp[slot].seq = 0;
    g_swbp[slot].hits = 0;
    g_swbp[slot].reported = 0;
    g_swbp[slot].filtered = 0;
    g_swbp[slot].suppressed = 0;
  }
  swbp_unlock();
  if (slot < 0)
    return -28; /* -ENOSPC */

  /* 先读原指令（只读可执行页允许普通读，不需要 FORCE）。 */
  rc = p_access_process_vm(task, addr, &orig, 4, 0);
  if (rc != 4) {
    swbp_lock();
    g_swbp[slot].used = 0;
    swbp_unlock();
    pr_err("trace_swbp: read orig insn at 0x%lx pid=%d failed rc=%ld\n", addr, pid, rc);
    return -14; /* -EFAULT */
  }

  /* 写入 BRK：目标页通常是只读可执行（无 PROT_WRITE），需要 FOLL_FORCE 在写保护页
   * 上完成写入，效果同 ptrace POKETEXT，见文件头。 */
  rc = p_access_process_vm(task, addr, &insn, 4, TRACE_FOLL_WRITE | TRACE_FOLL_FORCE);
  if (rc != 4) {
    swbp_lock();
    g_swbp[slot].used = 0;
    swbp_unlock();
    pr_err("trace_swbp: patch BRK at 0x%lx pid=%d failed rc=%ld\n", addr, pid, rc);
    return -14;
  }

  swbp_lock();
  g_swbp[slot].orig_insn = orig;
  swbp_unlock();

  pr_info("trace_swbp: set bp(sw) at 0x%lx pid=%d orig_insn=0x%08x (slot %d)\n", addr, pid, orig, slot);
  return 0;
}

/* DEL/CLEAR 时只在"当前指令确实是我们写进去的 BRK"时才写回原指令。
 * execve 后新镜像的同一个地址可能已经是别的指令，盲目写回旧 orig 会破坏新镜像；
 * 正常 DEL 的 REARM 窗口里也可能已经被恢复成原指令，此时跳过即可。 */
static void swbp_restore_safe(struct task_struct *task, unsigned long addr, uint32_t orig) {
  uint32_t cur = 0;
  long n;
  if (!task || !p_access_process_vm)
    return;
  n = p_access_process_vm(task, addr, &cur, 4, 0);
  if (n == 4 && cur == TRACE_SWBP_INSN) {
    p_access_process_vm(task, addr, &orig, 4, TRACE_FOLL_WRITE | TRACE_FOLL_FORCE);
    pr_info("trace_swbp: del bp(sw) at 0x%lx，已恢复原指令\n", addr);
  } else {
    pr_info("trace_swbp: del bp(sw) at 0x%lx：当前指令 0x%08x 不是我们的 BRK，跳过恢复（exec/已被恢复）\n",
            addr, cur);
  }
}

long trace_swbp_del_bp(unsigned long addr, int pid) {
  int i, found = -1;
  uint32_t orig = 0;
  struct task_struct *task;

  swbp_lock();
  for (i = 0; i < TRACE_MAX_SWBP; i++) {
    if (g_swbp[i].used && g_swbp[i].addr == addr && g_swbp[i].pid == pid) {
      found = i;
      orig = g_swbp[i].orig_insn;
      swbp_retire_locked(addr, orig);
      g_swbp[i].used = 0; /* 关入口：新命中不再认这个地址 */
      break;
    }
  }
  swbp_unlock();

  if (found < 0)
    return -2; /* -ENOENT */

  swbp_drain(); /* 等在途命中（含各自的单步跨越+重新写 BRK）全部走完 */

  task = trace_find_task(pid);
  if (task && p_access_process_vm) {
    swbp_restore_safe(task, addr, orig);
  } else {
    pr_info("trace_swbp: del bp(sw) at 0x%lx pid=%d：进程已退出，跳过恢复\n", addr, pid);
  }
  return 0;
}

long trace_swbp_set_cond(const struct trace_bp_cond *c) {
  int i, found = -1;
  if (!c || !c->is_exec)
    return -22;
  swbp_lock();
  for (i = 0; i < TRACE_MAX_SWBP; i++) {
    if (g_swbp[i].used && g_swbp[i].addr == c->addr && g_swbp[i].pid == c->pid) {
      found = i;
      break;
    }
  }
  if (found >= 0) {
    g_swbp[found].cond = *c;
    g_swbp[found].has_cond = 1;
    g_swbp[found].deferred = 0;
  }
  swbp_unlock();
  return found >= 0 ? 0 : -2;
}

void trace_swbp_clear(void) {
  int i;
  for (i = 0; i < TRACE_MAX_SWBP; i++) {
    int active = 0;
    unsigned long addr = 0;
    int pid = 0;
    uint32_t orig = 0;
    struct task_struct *task;

    swbp_lock();
    if (g_swbp[i].used) {
      active = 1;
      addr = g_swbp[i].addr;
      pid = g_swbp[i].pid;
      orig = g_swbp[i].orig_insn;
      swbp_retire_locked(addr, orig);
      g_swbp[i].used = 0;
    }
    swbp_unlock();

    if (!active)
      continue;

    swbp_drain();
    task = trace_find_task(pid);
    if (task)
      swbp_restore_safe(task, addr, orig);
  }
}

uint32_t trace_swbp_count(void) {
  int i;
  uint32_t n = 0;
  swbp_lock();
  for (i = 0; i < TRACE_MAX_SWBP; i++)
    if (g_swbp[i].used)
      n++;
  swbp_unlock();
  return n;
}

/* 跟 trace_hwbp_stats 合并输出（dispatch 里 HW 先填、SW 接着填），字段语义一致。 */
int trace_swbp_stats(struct trace_bp_stat *out, int max) {
  int i, n = 0;
  if (!out || max <= 0)
    return -22;
  swbp_lock();
  for (i = 0; i < TRACE_MAX_SWBP && n < max; i++) {
    if (!g_swbp[i].used)
      continue;
    memset(&out[n], 0, sizeof(out[n]));
    out[n].addr = g_swbp[i].addr;
    out[n].pid = g_swbp[i].pid;
    out[n].is_exec = 1;
    out[n].rw = TRACE_BP_CODE_SW;
    out[n].seq = __atomic_load_n(&g_swbp[i].seq, __ATOMIC_RELAXED);
    out[n].hits = __atomic_load_n(&g_swbp[i].hits, __ATOMIC_RELAXED);
    out[n].reported = __atomic_load_n(&g_swbp[i].reported, __ATOMIC_RELAXED);
    out[n].suppressed = __atomic_load_n(&g_swbp[i].suppressed, __ATOMIC_RELAXED);
    out[n].rearm_fail = 0;
    out[n].filtered = __atomic_load_n(&g_swbp[i].filtered, __ATOMIC_RELAXED);
    n++;
  }
  swbp_unlock();
  return n;
}

/* ---- 卸载：break_hook/step_hook 都用手动摘链表节点，不调用可能内部走
 * synchronize_rcu 的官方 unregister（同 trace_hwbp.c 的 step_unregister_no_sync
 * 手法，避免 KPM 卸载上下文里潜在死锁），两个钩子共用同一把 debug_hook_lock。 ---- */
static void hook_list_del(struct trace_list_head *node) {
  struct trace_list_head *prev = node->prev;
  struct trace_list_head *next = node->next;
  if (!prev || !next || prev == node || next == node)
    return;
  next->prev = prev;
  prev->next = next;
  node->next = node;
  node->prev = node;
}
static void unregister_no_sync(void) {
  if (p_debug_hook_lock && p_raw_write_lock && p_raw_write_unlock) {
    p_raw_write_lock(p_debug_hook_lock);
    hook_list_del(&g_break_hook.node);
    hook_list_del(&g_swbp_step_hook.node);
    p_raw_write_unlock(p_debug_hook_lock);
  } else {
    hook_list_del(&g_break_hook.node);
    hook_list_del(&g_swbp_step_hook.node);
  }
}

void trace_swbp_install(void) {
  memset(g_swbp, 0, sizeof(g_swbp));
  memset(g_swbp_step, 0, sizeof(g_swbp_step));
  g_swbp_lock = 0;
  g_swbp_inflight = 0;
  g_break_hook_registered = 0;
  p_task_work_add = (typeof(p_task_work_add))kallsyms_lookup_name("task_work_add");
  p_task_work_cancel = (typeof(p_task_work_cancel))kallsyms_lookup_name("task_work_cancel");

  p_register_user_break_hook =
      (typeof(p_register_user_break_hook))kallsyms_lookup_name("register_user_break_hook");
  p_access_process_vm = (typeof(p_access_process_vm))kallsyms_lookup_name("access_process_vm");
  p_debug_hook_lock = (void *)kallsyms_lookup_name("debug_hook_lock");
  p_raw_write_lock = (typeof(p_raw_write_lock))kallsyms_lookup_name("_raw_write_lock");
  p_raw_write_unlock = (typeof(p_raw_write_unlock))kallsyms_lookup_name("_raw_write_unlock");
  p_set_cpus_allowed_ptr =
      (typeof(p_set_cpus_allowed_ptr))kallsyms_lookup_name("set_cpus_allowed_ptr");
  p_cpu_number = (int *)kallsyms_lookup_name("cpu_number");
  p_cpu_online_mask = (void *)kallsyms_lookup_name("__cpu_online_mask");

  if (!p_register_user_break_hook || !p_access_process_vm || !p_set_cpus_allowed_ptr ||
      !p_cpu_number || !p_task_work_add || !p_task_work_cancel) {
    pr_err("trace_swbp: symbols missing (break_hook=%px accessvm=%px cpus_allowed=%px "
           "cpu_number=%px task_work_add=%px task_work_cancel=%px)，软件断点禁用\n",
           p_register_user_break_hook, p_access_process_vm, p_set_cpus_allowed_ptr, p_cpu_number,
           p_task_work_add, p_task_work_cancel);
    return;
  }

  g_break_hook.node.next = &g_break_hook.node;
  g_break_hook.node.prev = &g_break_hook.node;
  g_swbp_step_hook.node.next = &g_swbp_step_hook.node;
  g_swbp_step_hook.node.prev = &g_swbp_step_hook.node;

  p_register_user_break_hook(&g_break_hook);
  /* register_user_step_hook 跟 trace_hwbp.c 用的是同一个符号，这里独立再解析
   * 一次（不共用 trace_hwbp.c 的文件静态变量），保持两个文件互不依赖。 */
  {
    void (*reg_step)(struct trace_step_hook *) =
        (void (*)(struct trace_step_hook *))kallsyms_lookup_name("register_user_step_hook");
    if (!reg_step)
      reg_step = (void (*)(struct trace_step_hook *))kallsyms_lookup_name("register_step_hook");
    if (reg_step) {
      reg_step(&g_swbp_step_hook);
    } else {
      pr_err("trace_swbp: register_user_step_hook 符号缺失，软件断点禁用\n");
      return;
    }
  }

  g_break_hook_registered = 1;
  pr_info("trace_swbp: installed (imm=0x%x)\n", TRACE_SWBP_IMM);
}

void trace_swbp_uninstall(void) {
  trace_swbp_clear(); /* 内部已 swbp_drain：正常情况下所有在途跨越（含 task_work）都已走完 */
  if (g_break_hook_registered) {
    unregister_no_sync();
    g_break_hook_registered = 0;
  }
  swbp_cancel_pending_work(); /* drain 超时的兜底：撤掉还没跑的回调，避免卸载后执行已释放代码 */
  force_clear_mdscr_ss();
  pr_info("trace_swbp: uninstalled\n");
}
