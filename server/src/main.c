/*
 * main.c — kpm-trace-server：手机端 root 常驻进程
 *
 * 用法：
 *   kpm-trace-server -p <pid>          按 pid 找到它的 uid 并追踪（含它自己 fork 的子进程）
 *   kpm-trace-server -n <包名>          按包名解出 uid 并追踪——app 不需要已经在运行，
 *                                      见 resolve_uid_by_packages_list 的注释
 *
 * 按 uid 而不是 pid 追踪：Android 给一个 app 的主进程和它自己 fork 的子进程分配
 * 同一个 uid，内核那边天然覆盖整个进程树。已知例外：isolated process 用不同 uid，
 * 本版本覆盖不到。
 */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "pairing.h"
#include "trace_ipc.h"
#include "trace_syscall_table.h"

static volatile sig_atomic_t g_stop = 0;
static uint32_t g_attached_uid = 0;
/* kill -9 的上一个会话会在全局事件队列里留下 attach 之前的事件；新会话的 --regs
 * 没法给它们补寄存器快照，渲染出来就成了误导性的“没有寄存器快照”。记录 attach
 * 时刻的真实时间，只在本会话开头 10 秒内丢掉时间戳早于 attach 的事件（本会话
 * 产生的事件时间一定晚于 attach）；10 秒后不再过滤，避免墙钟回拨误伤。 */
static uint64_t g_attach_wall_ns = 0;
static uint64_t g_attach_mono_ms = 0;
static uint64_t g_pre_attach_events = 0;
static int g_have_attached = 0;

static void on_signal(int sig) {
  (void)sig;
  g_stop = 1;
}

static int read_uid_of_pid(int pid, uint32_t *out_uid) {
  char path[64];
  FILE *f;
  char line[256];
  int found = 0;

  snprintf(path, sizeof(path), "/proc/%d/status", pid);
  f = fopen(path, "r");
  if (!f)
    return -1;
  while (fgets(line, sizeof(line), f)) {
    if (!strncmp(line, "Uid:", 4)) {
      unsigned long uid;
      if (sscanf(line + 4, "%lu", &uid) == 1) {
        *out_uid = (uint32_t)uid;
        found = 1;
      }
      break;
    }
  }
  fclose(f);
  return found ? 0 : -1;
}

/* /data/system/packages.list 是 PackageManagerService 落盘的"包名 -> uid"映射表
 * （root 才能读，空格分隔："<pkg> <uid> <debuggable> <dataDir> <seinfo> <gids> ..."，
 * 这个路径和字段顺序从很早的 Android 版本起就没变过）。用它按包名解 uid**不要求
 * app 正在运行**——可以在 app 启动之前就 attach 好，app 一启动它的第一次 binder
 * 调用就已经在追踪范围内，没有"先等进程出现再 attach"之间的时间窗口，也不用写
 * 轮询 /proc 的等待循环：内核那边是纯按 uid 匹配（trace_target_is_traced），跟
 * "这个 uid 现在有没有活着的进程"完全无关，先登记、后启动一样生效。 */
static int resolve_uid_by_packages_list(const char *pkg, uint32_t *out_uid) {
  FILE *f;
  char line[512];
  int found = 0;

  f = fopen("/data/system/packages.list", "r");
  if (!f)
    return -1;
  while (fgets(line, sizeof(line), f)) {
    char name[256];
    unsigned long uid;
    if (sscanf(line, "%255s %lu", name, &uid) == 2 && !strcmp(name, pkg)) {
      *out_uid = (uint32_t)uid;
      found = 1;
      break;
    }
  }
  fclose(f);
  return found ? 0 : -1;
}

/* 兜底：packages.list 读不到时（权限异常/路径在某些设备上不一样）退回按 /proc
 * 扫正在运行的进程找 pid，再从 pid 读 uid——这条路要求 app 已经启动。 */
static int find_pid_by_package(const char *pkg) {
  DIR *d;
  struct dirent *de;
  int found_pid = -1;

  d = opendir("/proc");
  if (!d)
    return -1;

  while ((de = readdir(d)) != NULL) {
    int pid;
    char path[64];
    FILE *f;
    char cmdline[256];
    size_t n;
    const char *p;

    if (!isdigit((unsigned char)de->d_name[0]))
      continue;
    pid = atoi(de->d_name);

    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    f = fopen(path, "r");
    if (!f)
      continue;
    n = fread(cmdline, 1, sizeof(cmdline) - 1, f);
    fclose(f);
    if (n == 0)
      continue;
    cmdline[n] = '\0';

    p = cmdline; /* cmdline 是 NUL 分隔的 argv，第一段就是进程名 */
    if (!strcmp(p, pkg)) {
      found_pid = pid;
      break;
    }
  }
  closedir(d);
  return found_pid;
}

/* 内核的 event_overflow 是模块加载以来的累计值；attach 时记一个基线，status 里显示
 * 本次会话丢了多少（括号里附累计值）。 */
static uint32_t g_overflow_base = 0;

static void capture_overflow_base(void) {
  struct trace_status st;
  if (trace_ipc_status(&st) == 0)
    g_overflow_base = st.event_overflow;
}

static void print_status(void) {
  struct trace_status st;
  int rc = trace_ipc_status(&st);
  if (rc != 0) {
    fprintf(stderr, "[kpm-trace] status query failed rc=%d\n", rc);
    return;
  }
  fprintf(stderr,
          "[kpm-trace] targets=%u pids=%u ring_dropped=%u (模块累计 %u) ring=%u/%u filters=%u filter_mode=%s "
          "watchpoints=%u bp_hw=%u (thread_regs=%u) bp_sw=%u syscalls=%u external_only=%s\n",
          st.target_count, st.pid_filter_count, st.event_overflow - g_overflow_base, st.event_overflow,
          st.ring_used, st.ring_capacity,
          st.filter_count, st.filter_mode == TRACE_FILTER_MODE_ONLY ? "only" : "blacklist", st.wp_count,
          st.bp_hw_count, st.wp_task_regs, st.bp_sw_count, st.syscall_enabled_count,
          st.filter_external_only ? "on" : "off");
}

/* 地址写法：十六进制绝对地址（"0x7f8a1b2c00"），或者 "<模块名>+<偏移>"
 * （"libfoo.so+0x1234"）。后者在目标进程的 /proc/<pid>/maps 里找文件名匹配、文件偏移
 * 为 0 的那段映射当加载基址，再加上偏移——偏移就是 IDA 里看到的"相对加载基址的地址"
 * （vaddr），不是文件偏移。模块名按完整文件名匹配（路径以 "/<模块名>" 结尾），也可以
 * 写完整路径。解析要等知道目标 pid 之后才能做，命令行阶段只保存原始字符串。
 * 返回 0=成功，-1=格式不对，-2=读不到 maps，-3=maps 里找不到这个模块。 */
static int resolve_addr(int pid, const char *spec, uint64_t *out) {
  const char *plus = strrchr(spec, '+');
  char *endp;

  if (!plus) {
    unsigned long long v = strtoull(spec, &endp, 16);
    if (endp == spec || *endp)
      return -1;
    *out = (uint64_t)v;
    return 0;
  }
  {
    char mod[256], path[64], line[512];
    unsigned long long off = strtoull(plus + 1, &endp, 16);
    size_t mlen = (size_t)(plus - spec);
    FILE *f;
    int found = 0;

    if (endp == plus + 1 || *endp || mlen == 0 || mlen >= sizeof(mod))
      return -1;
    memcpy(mod, spec, mlen);
    mod[mlen] = '\0';
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    f = fopen(path, "r");
    if (!f)
      return -2;
    while (fgets(line, sizeof(line), f)) {
      unsigned long long start, foff;
      char name[300];
      size_t nlen;
      name[0] = '\0';
      if (sscanf(line, "%llx-%*llx %*s %llx %*x:%*x %*d %299[^\n]", &start, &foff, name) < 3)
        continue;
      nlen = strlen(name);
      if (foff != 0 || nlen < mlen || strcmp(name + nlen - mlen, mod))
        continue;
      if (nlen > mlen && name[nlen - mlen - 1] != '/')
        continue; /* 只按完整文件名匹配，"foo.so" 不匹配 "libfoo.so" */
      *out = (uint64_t)start + (uint64_t)off;
      found = 1;
      break;
    }
    fclose(f);
    return found ? 0 : -3;
  }
}

static const char *resolve_err_str(int rr) {
  return rr == -3 ? "maps 里找不到这个模块（还没加载？）" : rr == -2 ? "读不到 maps" : "格式不对";
}

/* 解析 "-w" 的参数：<地址>:<长度1/2/4/8>:<r|w|rw>，例如 "0x7f8a1b2c00:8:rw" 或
 * "libfoo.so+0x1234:4:w"。地址部分原样保存，attach 之后再 resolve_addr。 */
static int parse_watch_arg(const char *arg, char *addr_spec, size_t specsz, int *out_len, int *out_rw) {
  const char *c2 = strrchr(arg, ':');
  const char *c1;
  int len;

  if (!c2 || c2 == arg)
    return -1;
  for (c1 = c2 - 1; c1 > arg && *c1 != ':'; c1--)
    ;
  if (c1 == arg || *c1 != ':' || (size_t)(c1 - arg) >= specsz)
    return -1;
  memcpy(addr_spec, arg, (size_t)(c1 - arg));
  addr_spec[c1 - arg] = '\0';
  len = atoi(c1 + 1);
  if (len != 1 && len != 2 && len != 4 && len != 8)
    return -1;
  *out_len = len;
  if (!strcmp(c2 + 1, "r"))
    *out_rw = TRACE_HW_BREAKPOINT_R;
  else if (!strcmp(c2 + 1, "w"))
    *out_rw = TRACE_HW_BREAKPOINT_W;
  else if (!strcmp(c2 + 1, "rw"))
    *out_rw = TRACE_HW_BREAKPOINT_RW;
  else
    return -1;
  return 0;
}

/* 解析 "-e" 的参数：<地址>[:hw|:sw]，地址写法同 -w。不写机制默认 hw（硬件执行断点，
 * 寄存器级、零内存修改，但受 ARM64 物理槽位限制）；:sw 换成软件断点（BRK 指令
 * patch，不占硬件槽位，但要真实修改目标进程的一条指令）。 */
static int parse_bp_arg(const char *arg, char *addr_spec, size_t specsz, uint32_t *out_mode) {
  const char *colon = strrchr(arg, ':');
  size_t alen = strlen(arg);

  *out_mode = TRACE_BP_MODE_HW;
  if (colon) {
    if (!strcmp(colon + 1, "sw"))
      *out_mode = TRACE_BP_MODE_SW;
    else if (strcmp(colon + 1, "hw"))
      return -1;
    alen = (size_t)(colon - arg);
  }
  if (alen == 0 || alen >= specsz)
    return -1;
  memcpy(addr_spec, arg, alen);
  addr_spec[alen] = '\0';
  return 0;
}

/* 列出进程的全部线程 tid（/proc/<pid>/task/）。硬件断点是按线程挂的，要覆盖整个进程
 * 就得每个线程挂一次。读不到时至少返回主线程。 */
static int list_tids(int pid, int *out, int max) {
  char path[64];
  DIR *d;
  struct dirent *de;
  int n = 0;

  snprintf(path, sizeof(path), "/proc/%d/task", pid);
  d = opendir(path);
  if (d) {
    while ((de = readdir(d)) != NULL && n < max) {
      if (isdigit((unsigned char)de->d_name[0]))
        out[n++] = atoi(de->d_name);
    }
    closedir(d);
  }
  if (n == 0 && max > 0)
    out[n++] = pid;
  return n;
}

/* 解析 "-o"/"-f" 的参数：<关键词>[:<方法号>]，方法号可选，不写就是老行为（只按
 * 服务名子串匹配，不限方法）；写了就精确锁定"这个服务的这一个方法"，比如
 * "android.content.pm.IPackageManager:9"。方法号支持十进制或 0x 十六进制
 * （strtoul base=0 自动识别）。直接在 argv 指向的字符串里原地截断关键词部分
 * （C CLI 解析的常见做法，argv 内容本来就是本进程私有的可写内存）。 */
static void parse_filter_arg(char *arg, const char **out_pattern, uint32_t *out_code) {
  char *colon = strrchr(arg, ':');
  *out_pattern = arg;
  *out_code = 0;
  if (colon && colon[1]) {
    char *endp;
    unsigned long v = strtoul(colon + 1, &endp, 0);
    if (*endp == '\0') {
      *colon = '\0';
      *out_code = (uint32_t)v;
    }
  }
}

static int g_show_status = 0;
static uint64_t g_foreign_events = 0;

/* 本会话自己往内核里设过的东西。内核状态是全局的（目标表/过滤表/进程表/断点表/
 * syscall 开关），退出时只撤自己设的——之前一刀切全清，2026-11-15 真机上碰到另一个
 * server 同时在跑，双方互相清掉了对方的断点、syscall 开关和过滤规则。 */
#define OWN_MAX 16
static struct {
  uint64_t addr;
  int pid;
} g_own_wp[OWN_MAX], g_own_bp[OWN_MAX];
static int g_own_wp_n = 0, g_own_bp_n = 0;
static uint32_t g_own_sc[TRACE_SYSCALL_TABLE_N];
static int g_own_sc_n = 0;
static int g_own_pids[OWN_MAX];
static int g_own_pid_n = 0;
static int g_own_filters = 0;
static int g_own_ext = 0;
static int g_own_reg_capture = 0;

#define MAX_CLI_FILTERS 16
#define MAX_CLI_WATCHES 4
#define MAX_CLI_BPS 8
#define MAX_CLI_PIDS 16
#define MAX_TIDS 1024
#define POLL_BATCH_N 64

struct cli_watch_cfg {
  char spec[160];
  uint64_t addr;
  int len, rw;
  int deferred;
};
struct cli_bp_cfg {
  char spec[160];
  uint64_t addr;
  uint32_t mode;
  int deferred;
};

/* exec 后重设断点的状态（exec_rearm_*）。指向 main 里的配置数组。 */
static struct cli_watch_cfg *g_r_watches;
static int *g_r_watch_n;
static struct cli_bp_cfg *g_r_bps;
static int *g_r_bp_n;
static int g_r_pid = -1;
static int g_r_active = 0;
static uint64_t g_r_next_ms = 0, g_r_deadline_ms = 0;
static uint8_t g_r_wdone[MAX_CLI_WATCHES], g_r_bdone[MAX_CLI_BPS];

/* --after A:B[:N]：A 命中后把 B 装上，B 命中 N 次后自动删掉。B 一开始完全不注册，
 * 所以 A 之前不会有 B 的事件（比"先注册再用条件屏蔽"更干净）。 */
#define MAX_CHAINS 4
struct cli_chain {
  int used, armed, stopped;
  uint64_t a_addr, b_addr;
  char a_spec[160], b_spec[160]; /* exec 后按新镜像重新解析 */
  int a_is_exec, b_is_exec;
  uint32_t b_mode;
  int b_len, b_rw;
  unsigned b_hits, b_limit;
};
static struct cli_chain g_chains[MAX_CHAINS];
static int g_chain_n = 0;
static int g_chain_pid = -1;
static int g_cli_cond_active = 0;
static struct trace_bp_cond g_cli_cond;

static void chain_own_bp_add(uint64_t addr) {
  int i;
  for (i = 0; i < g_own_bp_n; i++)
    if (g_own_bp[i].addr == addr && g_own_bp[i].pid == g_chain_pid)
      return;
  if (g_own_bp_n < OWN_MAX) {
    g_own_bp[g_own_bp_n].addr = addr;
    g_own_bp[g_own_bp_n].pid = g_chain_pid;
    g_own_bp_n++;
  }
}

static void chain_own_wp_add(uint64_t addr) {
  int i;
  for (i = 0; i < g_own_wp_n; i++)
    if (g_own_wp[i].addr == addr && g_own_wp[i].pid == g_chain_pid)
      return;
  if (g_own_wp_n < OWN_MAX) {
    g_own_wp[g_own_wp_n].addr = addr;
    g_own_wp[g_own_wp_n].pid = g_chain_pid;
    g_own_wp_n++;
  }
}

static void chain_arm_b(struct cli_chain *c) {
  enum { CHAIN_MAX_TIDS = 1024 };
  static int tids[CHAIN_MAX_TIDS];
  int n = list_tids(g_chain_pid, tids, CHAIN_MAX_TIDS);
  int t, ok = 0, last = 0;
  int defer = g_cli_cond_active ? 1 : 0;

  if (c->b_is_exec && c->b_mode == TRACE_BP_MODE_SW) {
    int rc = trace_ipc_bp_set(c->b_addr, g_chain_pid, 0, TRACE_BP_MODE_SW, defer, 1);
    if (rc == 0) {
      chain_own_bp_add(c->b_addr);
      ok = 1;
    } else {
      last = rc;
    }
  } else if (c->b_is_exec) {
    int reset_done = 0;
    for (t = 0; t < n; t++) {
      int rc = trace_ipc_bp_set(c->b_addr, g_chain_pid, tids[t], TRACE_BP_MODE_HW, defer, !reset_done);
      if (rc == 0) {
        ok++;
        reset_done = 1;
      } else {
        last = rc;
      }
    }
    if (ok)
      chain_own_bp_add(c->b_addr);
  } else {
    int reset_done = 0;
    for (t = 0; t < n; t++) {
      int rc = trace_ipc_hwbp_set_wp(c->b_addr, g_chain_pid, tids[t], c->b_len, c->b_rw, defer,
                                     !reset_done);
      if (rc == 0) {
        ok++;
        reset_done = 1;
      } else {
        last = rc;
      }
    }
    if (ok)
      chain_own_wp_add(c->b_addr);
    if (ok)
      pairing_prime_wp(g_chain_pid, c->b_addr, (uint32_t)c->b_len);
  }
  if (ok && g_cli_cond_active) {
    struct trace_bp_cond cc = g_cli_cond;
    cc.addr = c->b_addr;
    cc.pid = g_chain_pid;
    cc.is_exec = c->b_is_exec ? 1 : 0;
    cc.rw = c->b_is_exec ? 0 : (uint32_t)c->b_rw;
    if (trace_ipc_bp_cond(&cc) != 0) {
      fprintf(stderr, "[kpm-trace] --after: B=%#llx 挂 --when 条件失败\n",
              (unsigned long long)c->b_addr);
      ok = 0;
      last = -1;
    }
  }
  if (ok) {
    c->armed = 1;
    fprintf(stderr, "[kpm-trace] --after: A=%#llx 命中，已启用 B=%#llx%s（采样 %u 次后停）\n",
            (unsigned long long)c->a_addr, (unsigned long long)c->b_addr,
            c->b_is_exec ? (c->b_mode == TRACE_BP_MODE_SW ? " [sw]" : " [hw]") : " [watch]",
            c->b_limit);
  } else {
    c->stopped = 1;
    fprintf(stderr, "[kpm-trace] --after: 启用 B=%#llx 失败 rc=%d，链条停止\n",
            (unsigned long long)c->b_addr, last);
  }
}

static void chain_on_hit(const struct trace_event *ev) {
  int i;
  int is_exec;
  if (ev->kind != TRACE_EV_HWBP_HIT)
    return;
  is_exec = ev->code == TRACE_HW_BREAKPOINT_X || ev->code == TRACE_BP_CODE_SW;
  for (i = 0; i < g_chain_n; i++) {
    struct cli_chain *c = &g_chains[i];
    if (!c->used || c->stopped)
      continue;
    if (!c->armed) {
      if (ev->handle == c->a_addr && is_exec == c->a_is_exec)
        chain_arm_b(c);
      continue;
    }
    if (ev->handle != c->b_addr || is_exec != c->b_is_exec)
      continue;
    c->b_hits++;
    if (c->b_hits >= c->b_limit) {
      if (c->b_is_exec)
        trace_ipc_bp_del(c->b_addr, g_chain_pid);
      else
        trace_ipc_hwbp_del_wp(c->b_addr, g_chain_pid);
      c->stopped = 1;
      fprintf(stderr, "[kpm-trace] --after: B=%#llx 已采样 %u 次，自动停用\n",
              (unsigned long long)c->b_addr, c->b_hits);
    }
  }
}

static void own_sc_add(uint32_t nr) {
  int i;
  for (i = 0; i < g_own_sc_n; i++)
    if (g_own_sc[i] == nr)
      return;
  if (g_own_sc_n < TRACE_SYSCALL_TABLE_N)
    g_own_sc[g_own_sc_n++] = nr;
}

static void own_sc_del(uint32_t nr) {
  int i;
  for (i = 0; i < g_own_sc_n; i++) {
    if (g_own_sc[i] == nr) {
      g_own_sc[i] = g_own_sc[--g_own_sc_n];
      return;
    }
  }
}

static uint64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

/* ============================================================
 * exec 后重设断点
 *
 * 内核在 execve/execveat 入口发 TRACE_EV_EXEC（不受 -c execve 开关影响）。
 * 这个通知发生在旧镜像里，所以此时撤 SW BRK 是安全的；随后等新镜像把目标模块
 * 映射好，再按 模块+偏移 重新解析、重新设置。绝对地址原样重设（执行断点不要求
 * 地址已映射；SW 会失败重试直到映射出现）。最多等 4 秒，超时给警告不阻塞会话。
 * ============================================================ */
static void rearm_own_bp_add(uint64_t addr) {
  int i;
  for (i = 0; i < g_own_bp_n; i++)
    if (g_own_bp[i].addr == addr && g_own_bp[i].pid == g_r_pid)
      return;
  if (g_own_bp_n < OWN_MAX) {
    g_own_bp[g_own_bp_n].addr = addr;
    g_own_bp[g_own_bp_n].pid = g_r_pid;
    g_own_bp_n++;
  }
}

static void rearm_own_wp_add(uint64_t addr) {
  int i;
  for (i = 0; i < g_own_wp_n; i++)
    if (g_own_wp[i].addr == addr && g_own_wp[i].pid == g_r_pid)
      return;
  if (g_own_wp_n < OWN_MAX) {
    g_own_wp[g_own_wp_n].addr = addr;
    g_own_wp[g_own_wp_n].pid = g_r_pid;
    g_own_wp_n++;
  }
}

static void rearm_apply_cond(uint64_t addr, int is_exec, int rw) {
  struct trace_bp_cond cc;
  if (!g_cli_cond_active)
    return;
  cc = g_cli_cond;
  cc.addr = addr;
  cc.pid = g_r_pid;
  cc.is_exec = is_exec ? 1 : 0;
  cc.rw = is_exec ? 0 : (uint32_t)rw;
  if (trace_ipc_bp_cond(&cc) != 0)
    fprintf(stderr, "[kpm-trace] exec 重设：addr=%#llx 挂 --when 条件失败\n",
            (unsigned long long)addr);
}

/* exec 会删掉旧地址的逻辑断点，它的 hits/reported 统计也随之消失；删除前打一份，
 * 用权威口径（missing = hits - reported - suppressed - filtered）看旧镜像有没有真丢。 */
static void dump_bp_stats_before_exec(int pid) {
  struct trace_bp_stat bs[TRACE_MAX_BP_STATS];
  int n = trace_ipc_bp_stats(bs, TRACE_MAX_BP_STATS), i;
  for (i = 0; i < n; i++) {
    unsigned acc;
    if (bs[i].pid != pid)
      continue;
    acc = bs[i].reported + bs[i].suppressed + bs[i].filtered;
    fprintf(stderr,
            "[kpm-trace] exec 前断点统计 %s addr=%#llx hits=%u reported=%u suppressed=%u "
            "filtered=%u missing=%u\n",
            bs[i].is_exec ? "exec" : "watch", (unsigned long long)bs[i].addr, bs[i].hits,
            bs[i].reported, bs[i].suppressed, bs[i].filtered, bs[i].hits > acc ? bs[i].hits - acc : 0);
  }
}

static void exec_rearm_start(int pid) {
  int i, j;
  if (!g_r_watches || !g_r_watch_n || !g_r_bps || !g_r_bp_n)
    return;
  if (pid != g_r_pid || (*g_r_watch_n == 0 && *g_r_bp_n == 0))
    return;

  dump_bp_stats_before_exec(pid);

  /* 先撤掉本 pid 的所有旧注册：exec 通知发生在旧镜像里，SW 此时恢复是安全的。 */
  for (i = 0; i < g_own_wp_n; i++)
    if (g_own_wp[i].pid == pid)
      trace_ipc_hwbp_del_wp(g_own_wp[i].addr, pid);
  for (i = 0, j = 0; i < g_own_wp_n; i++)
    if (g_own_wp[i].pid != pid)
      g_own_wp[j++] = g_own_wp[i];
  g_own_wp_n = j;

  for (i = 0; i < g_own_bp_n; i++)
    if (g_own_bp[i].pid == pid)
      trace_ipc_bp_del(g_own_bp[i].addr, pid);
  for (i = 0, j = 0; i < g_own_bp_n; i++)
    if (g_own_bp[i].pid != pid)
      g_own_bp[j++] = g_own_bp[i];
  g_own_bp_n = j;

  /* 链条回到未触发状态；B 仍然按 deferred 不注册，等 A 在新镜像里再命中。 */
  for (i = 0; i < g_chain_n; i++) {
    g_chains[i].armed = 0;
    g_chains[i].stopped = 0;
    g_chains[i].b_hits = 0;
  }
  memset(g_r_wdone, 0, sizeof(g_r_wdone));
  memset(g_r_bdone, 0, sizeof(g_r_bdone));
  g_r_active = 1;
  g_r_next_ms = now_ms() + 80;
  g_r_deadline_ms = now_ms() + 4000;
  fprintf(stderr, "[kpm-trace] exec pid=%d：已撤旧地址断点，等新镜像后重设\n", pid);
}

static void exec_rearm_tick(void) {
  enum { REARM_TIDS = 1024 };
  static int tids[REARM_TIDS];
  uint64_t now;
  int i, t, ntid, all = 1;

  if (!g_r_active)
    return;
  now = now_ms();
  if (now < g_r_next_ms)
    return;
  ntid = list_tids(g_r_pid, tids, REARM_TIDS);
  if (ntid <= 0) {
    if (now >= g_r_deadline_ms)
      g_r_active = 0;
    else
      g_r_next_ms = now + 100;
    return;
  }

  /* --after 的 A/B 地址也可能随新镜像基址变化，按原始 spec 重新解析。 */
  for (i = 0; i < g_chain_n; i++) {
    uint64_t aa = 0, bb = 0;
    if (!g_chains[i].used)
      continue;
    if (resolve_addr(g_r_pid, g_chains[i].a_spec, &aa) != 0 ||
        resolve_addr(g_r_pid, g_chains[i].b_spec, &bb) != 0) {
      all = 0;
      continue;
    }
    g_chains[i].a_addr = aa;
    g_chains[i].b_addr = bb;
  }

  for (i = 0; i < *g_r_watch_n; i++) {
    struct cli_watch_cfg *w = &g_r_watches[i];
    uint64_t a = 0;
    int ok = 0, last = 0, reset_done = 0;
    if (w->deferred || g_r_wdone[i])
      continue;
    if (resolve_addr(g_r_pid, w->spec, &a) != 0) {
      all = 0;
      continue;
    }
    for (t = 0; t < ntid; t++) {
      int rc = trace_ipc_hwbp_set_wp(a, g_r_pid, tids[t], w->len, w->rw, g_cli_cond_active ? 1 : 0,
                                     !reset_done);
      if (rc == 0) {
        ok++;
        reset_done = 1;
      } else {
        last = rc;
      }
    }
    if (ok) {
      w->addr = a;
      rearm_own_wp_add(a);
      rearm_apply_cond(a, 0, w->rw);
      pairing_prime_wp(g_r_pid, a, (uint32_t)w->len);
      g_r_wdone[i] = 1;
    } else {
      all = 0;
      if (now >= g_r_deadline_ms)
        fprintf(stderr, "[kpm-trace] exec 重设：观察点 %s 失败 rc=%d\n", w->spec, last);
    }
  }

  for (i = 0; i < *g_r_bp_n; i++) {
    struct cli_bp_cfg *b = &g_r_bps[i];
    uint64_t a = 0;
    int ok = 0, last = 0, reset_done = 0;
    if (b->deferred || g_r_bdone[i])
      continue;
    if (resolve_addr(g_r_pid, b->spec, &a) != 0) {
      all = 0;
      continue;
    }
    if (b->mode == TRACE_BP_MODE_SW) {
      int rc = trace_ipc_bp_set(a, g_r_pid, 0, TRACE_BP_MODE_SW, g_cli_cond_active ? 1 : 0, 1);
      if (rc == 0)
        ok = 1;
      else
        last = rc;
    } else {
      for (t = 0; t < ntid; t++) {
        int rc = trace_ipc_bp_set(a, g_r_pid, tids[t], TRACE_BP_MODE_HW, g_cli_cond_active ? 1 : 0,
                                  !reset_done);
        if (rc == 0) {
          ok++;
          reset_done = 1;
        } else {
          last = rc;
        }
      }
    }
    if (ok) {
      b->addr = a;
      rearm_own_bp_add(a);
      rearm_apply_cond(a, 1, 0);
      g_r_bdone[i] = 1;
    } else {
      all = 0;
      if (now >= g_r_deadline_ms)
        fprintf(stderr, "[kpm-trace] exec 重设：断点 %s 失败 rc=%d\n", b->spec, last);
    }
  }

  if (all) {
    g_r_active = 0;
    fprintf(stderr, "[kpm-trace] exec 重设完成：新镜像上的断点已恢复\n");
  } else if (now >= g_r_deadline_ms) {
    g_r_active = 0;
    fprintf(stderr, "[kpm-trace] exec 重设超时：部分 模块+偏移 还没映射（4s）；"
                    "该断点保持未设状态，可重新 attach\n");
  } else {
    g_r_next_ms = now + 100;
  }
}

static void cleanup_and_exit(int code) {
  pairing_flush_pending();
  fflush(stdout);
  {
    /* 硬件断点统计：hits 是硬件实际触发次数（含被重投递/过滤抑制的），reported 是
     * 真正 push 进队列的次数。两者不等、或 seq 有跳跃，就说明有命中没有上报；
     * rearm_fail 非零说明断点单步后没能装回去（已尝试补偿重装）。 */
    struct trace_bp_stat bs[TRACE_MAX_BP_STATS];
    int n = trace_ipc_bp_stats(bs, TRACE_MAX_BP_STATS), i;
    for (i = 0; i < n; i++) {
      /* 每个断点都打一行：hits=0 是最容易被误读成"丢报"的情况，实际是硬件一次都没
       * 触发——断点只装在了 attach 时枚举到的线程上（新线程靠 inherit 覆盖，但同 uid
       * 的其它进程、attach 前就存在的子进程都不在范围内），或者代码根本没走到。 */
      if (bs[i].hits == 0) {
        fprintf(stderr,
                "[kpm-trace] 断点统计 %s addr=%#llx pid=%d：本次 0 次硬件命中（断点已注册，但"
                "没有注册到执行该地址的线程/进程；新线程靠 inherit 覆盖，同 uid 的其它进程或 "
                "attach 前已存在的子进程不在范围内，也可能是代码没走到）\n",
                bs[i].is_exec ? "exec" : "watch", (unsigned long long)bs[i].addr, bs[i].pid);
        continue;
      }
      fprintf(stderr,
              "[kpm-trace] 断点统计 %s addr=%#llx pid=%d seq=%u hits=%u reported=%u "
              "suppressed=%u rearm_fail=%u filtered=%u missing=%u%s\n",
              bs[i].is_exec ? "exec" : "watch", (unsigned long long)bs[i].addr, bs[i].pid, bs[i].seq,
              bs[i].hits, bs[i].reported, bs[i].suppressed, bs[i].rearm_fail, bs[i].filtered,
              bs[i].hits > bs[i].reported + bs[i].suppressed + bs[i].filtered
                  ? bs[i].hits - bs[i].reported - bs[i].suppressed - bs[i].filtered
                  : 0,
              (bs[i].hits == bs[i].reported + bs[i].suppressed + bs[i].filtered && !bs[i].rearm_fail)
                  ? "（无损：suppressed 是同指令重投递，filtered 是条件/延迟未上报）"
                  : "");
    }
  }
  if (g_foreign_events)
    fprintf(stderr,
            "[kpm-trace] 忽略了 %llu 条不属于本会话目标 uid 的事件（另一个会话在同时运行；事件队列是"
            "共享的，那个会话也会因此少收到这些事件）\n",
            (unsigned long long)g_foreign_events);
  if (g_pre_attach_events)
    fprintf(stderr, "[kpm-trace] 丢弃了 %llu 条 attach 之前的残留事件（上一个会话被强杀留下的）\n",
            (unsigned long long)g_pre_attach_events);
  if (g_show_status)
    print_status(); /* 最后一次：整场会话的丢弃总数 */
  pairing_print_catalog(); /* -l 开着才会真的打印，见 pairing.c */
  {
    int i;
    for (i = 0; i < g_own_wp_n; i++)
      trace_ipc_hwbp_del_wp(g_own_wp[i].addr, g_own_wp[i].pid);
    for (i = 0; i < g_own_bp_n; i++)
      trace_ipc_bp_del(g_own_bp[i].addr, g_own_bp[i].pid);
    for (i = 0; i < g_own_sc_n; i++)
      trace_ipc_syscall_disable(g_own_sc[i]);
    for (i = 0; i < g_own_pid_n; i++)
      trace_ipc_pid_del(g_own_pids[i]);
  }
  if (g_own_ext)
    trace_ipc_filter_external_only(0);
  if (g_own_reg_capture)
    trace_ipc_set_reg_capture(0);
  /* 关键词过滤表是全局一张、没有归属的，只能整张清：只在本会话设过规则时清（之前
   * 退出时根本不清，上一次 -o 的"仅显示"规则会留在内核里，筛掉下一次会话的输出）。 */
  if (g_own_filters) {
    trace_ipc_filter_clear();
    trace_ipc_filter_mode(TRACE_FILTER_MODE_BLACKLIST);
  }
  if (g_have_attached) {
    trace_ipc_detach(g_attached_uid);
    fprintf(stderr, "[kpm-trace] detach uid=%u, exiting\n", g_attached_uid);
  }
  exit(code);
}

static void print_syscall_list(void) {
  int i;
  fprintf(stderr, "  支持的 syscall（内核编译进的固定表，不支持任意 syscall 号）：");
  for (i = 0; i < TRACE_SYSCALL_TABLE_N; i++)
    fprintf(stderr, "%s%s", i == 0 ? "" : ",", TRACE_SYSCALL_TABLE[i].name);
  fprintf(stderr, "\n");
}

static void usage(const char *argv0) {
  fprintf(stderr,
          "用法: %s -p <pid> | -n <包名> | -P <pid>... [-s] [-o <服务名>]... [-f <关键词>]... [-m only]\n"
          "  -p <pid>   按 pid 解出 uid 并追踪（覆盖它自己 fork 的子进程）\n"
          "  -P <pid>   只看这个进程（可重复传多个）：uid 命中之后再按进程号收窄，\n"
          "             追踪 root(uid=0)/system(uid=1000) 这类很多进程共享的 uid 时\n"
          "             用它屏蔽其它进程。精确匹配，不自动包含子进程。没给 -p/-n 时\n"
          "             第一个 -P 的 pid 同时当 -p 用\n"
          "  -n <包名>  按包名解出 uid 并追踪（先查 /data/system/packages.list，\n"
          "             app 不需要已经在运行——先 attach 好，等它启动自动追踪；\n"
          "             查不到再退回扫 /proc 里正在运行的进程，那条路要求已启动）\n"
          "  -o <服务名>[:<方法号>] 只看这个 interface token（子串匹配），可重复传\n"
          "             多个——等价于 -f <服务名> -f <服务名2> -m only，专门为了\n"
          "             降噪，比如只想看 android.os.IServiceManager 的通信就传它；\n"
          "             加 :方法号 精确锁定这个服务的这一个 AIDL 方法（十进制或\n"
          "             0x 十六进制都行），比如 -o android.content.pm.IPackageManager:9\n"
          "             只看 IPackageManager 的第 9 号方法。只对 CALL_OUT/CALL_IN\n"
          "             生效（这两种事件才带真实方法号），配对的回复自动一起显示；\n"
          "             想知道有哪些 服务:方法号 组合可以传，先跑一遍 -l 看看\n"
          "  -f <关键词>[:<方法号>] 对 interface token 做子串过滤，可重复传多个\n"
          "             （最多 16 个），方法号语法同 -o\n"
          "  -m only    过滤模式改成\"仅显示命中的\"（默认是\"命中的丢弃，黑名单\"；\n"
          "             传了 -o 会自动变成 only，不用再手动加这个）\n"
          "  -b decoded request/response body 打印启发式解析后的字段（贪心识别\n"
          "             String16，其余当 int32；对结构化二进制内容有误判风险）。\n"
          "             默认是逐字节精确的 hexdump（偏移+十六进制+ASCII 侧栏）\n"
          "  -w <地址>:<长度>:<r|w|rw>  下一个硬件读写观察点，可重复传多个（最多 4 个，\n"
          "             ARM64 每线程物理槽上限）。会挂到目标进程的每一个线程上。\n"
          "             地址可以是十六进制绝对地址，也可以写成 <模块名>+<偏移>\n"
          "             （偏移按 IDA 里的相对加载基址）；要求目标已经在跑；长度只能是\n"
          "             1/2/4/8。命中只记录+自动继续，不是调试器语义，见 README.md。\n"
          "             例：-w 0x7f8a1b2c00:8:rw   -w libfoo.so+0x4c010:4:w\n"
          "  -e <地址>[:hw|:sw] 下一个执行断点（跟 -w 观察点是两回事——观察点盯的是\n"
          "             内存访问，断点盯的是这条指令被执行），可重复传多个（最多 8 个）。\n"
          "             默认 :hw（硬件执行断点，寄存器级、零内存修改，但受 ARM64\n"
          "             物理槽位限制，一般 6 个）；:sw 换成软件断点（BRK 指令 patch，\n"
          "             不占硬件槽位，但要真实改一条指令的字节，见 README.md）。\n"
          "             命中只记录+自动继续，不是调试器语义；要求目标已经在跑，\n"
          "             同 -w。硬件模式挂到每个线程，地址写法同 -w。\n"
          "             例：-e 0x7f8a1b2c00 / -e libfoo.so+0x1234:sw\n"
          "  -c <syscall名或nr> 追踪这个 syscall（可重复传多个，同时监视——比如\n"
          "             -c openat -c execve -c ptrace），只认内核表里登记过的名字/号，\n"
          "             不支持任意 syscall\n"
          "  -a         一次性开启内核表里全部 syscall（不用挨个敲 -c），配合 -X 排除\n"
          "             不想看的几个——比如 -a -X mmap -X mprotect 表示\"全开，但排除\n"
          "             这两个\"。跟 -c 一样，按命令行出现顺序依次生效，可以混用\n"
          "  -X <syscall名或nr> 排除这个 syscall（可重复传多个），一般跟 -a 搭配用，\n"
          "             单独用没有意义（默认本来就没开）\n"
          "  -k         syscall 命中时顺带打印调用栈（跟 -w 的回溯是同一套 process_vm_readv\n"
          "             帧指针链式回溯），默认关闭——没有 -c 就没有 syscall 事件，这个选项\n"
          "             不生效\n"
          "  -x         binder 内部/外部过滤：只看跟\"别的 uid\"（真正的外部服务）之间的\n"
          "             通信，屏蔽同 uid 下别的进程（自己 fork 出来干活的子进程/未来\n"
          "             支持的 isolated 进程）之间的内部通信。只能覆盖被调用/收到回复/\n"
          "             回复别人这 3 个方向——自己主动发起调用（CALL_OUT 的 request 行）\n"
          "             在发起的那一刻还不知道对方是谁，不受这个开关影响，仍然会打印，\n"
          "             这是 binder 协议本身的信息不对称。现在自己发起的同步调用也能\n"
          "             判断：请求行会等回复到了再一起打印（内部的一起丢掉），只有\n"
          "             单向调用(ONEWAY)仍然无法判断、照常显示\n"
          "  -l         退出时打印本次追踪过程中观察到的所有 接口+方法号 组合（去重、\n"
          "             带命中次数），AIDL 方法名不会传到线路上，只能看到数字方法号，\n"
          "             但足够拿去配合 -o/-f 的 :方法号 语法精确锁定某个具体调用\n"

          "  -R         开局清空内核里全部过滤规则/进程过滤/断点/syscall 开关（内核状态是全局的，\n"
          "             默认不清，以免影响同时在跑的别的会话；确定是 kill -9 留下的残留时用）\n"
          "  --regs     断点/观察点命中时打印完整寄存器快照 x0..x30/sp/pc，每个值附所属\n"
          "             模块/匿名段（libfoo.so+0x1234、[anon:...]+0x..）。需要新内核模块。\n"
          "  --mem-read <expr>:<len>  命中时按表达式读目标内存（只读，失败不中断会话），\n"
          "             可重复最多 4 条。expr：xN、wN、sp、pc（可加 +0x10）、模块名+偏移、\n"
          "             绝对地址。例：--mem-read 'x0:64' --mem-read 'sp+0x20:32'。\n"
          "             读发生在 server 收到事件后（命中后几毫秒），不是原子快照。\n"
          "  --when '<expr>'  条件断点：只上报满足条件的命中（其余照样单步跨越、不生成事件）。\n"
          "             支持 == != > < >= <= 和 &掩码，寄存器可写 xN/wN/sp/pc。\n"
          "             例：--when 'w8==0x1234'、--when 'x1>=0x7000000000'、\n"
          "             --when 'w8&0xf0==0x20'。有多个断点时条件应用到全部。\n"
          "  --after 'A:B[:N]'  A 命中后自动启用 B（B 先不注册），B 采样 N 次（默认 1）后\n"
          "             自动停。A/B 用 -e/-w 里的地址；也接受 'A:arm B' 写法。最多 4 条。\n"
          "  -s         每隔几秒打印一次 status。ring_dropped 是本次会话因队列满/抢锁失败\n"
          "             丢弃的事件数，不含\"命中但生成事件前就被抑制\"的情况（那部分看\n"
          "             退出时的断点统计）；另外显示目标数/过滤规则数/断点数/syscall 数\n",
          argv0);
  print_syscall_list();
}

/* ---- 新增长选项的解析辅助（--when / --mem-read） ---- */

/* 解析寄存器名（x0..x30 / w0..w30 / sp / pc），返回消耗的字符数，0=不认识。 */
static int parse_reg_name(const char *s, int *reg, uint32_t *width) {
  if (!strncmp(s, "sp", 2)) {
    *reg = TRACE_COND_REG_SP;
    *width = 64;
    return 2;
  }
  if (!strncmp(s, "pc", 2)) {
    *reg = TRACE_COND_REG_PC;
    *width = 64;
    return 2;
  }
  if ((s[0] == 'x' || s[0] == 'w') && isdigit((unsigned char)s[1])) {
    char *end = NULL;
    long n = strtol(s + 1, &end, 10);
    if (n < 0 || n > 30 || !end)
      return 0;
    *reg = (int)n;
    *width = s[0] == 'w' ? 32 : 64;
    return (int)(end - s);
  }
  return 0;
}

/* 'w8&0xf0==0x20'、'x0!=0'、'x1>=0x7000000000' */
static int parse_cond_expr(const char *expr, struct trace_bp_cond *out) {
  char left[64], valbuf[64];
  const char *opstr = NULL;
  size_t llen, i;
  uint32_t op = 0;
  int consumed, reg;
  uint32_t width;
  uint64_t mask = 0, value;
  char *amp, *end = NULL;

  memset(out, 0, sizeof(*out));
  {
    static const struct {
      const char *s;
      uint32_t op;
    } ops[] = {{"==", TRACE_COND_OP_EQ}, {"!=", TRACE_COND_OP_NE}, {">=", TRACE_COND_OP_GE},
               {"<=", TRACE_COND_OP_LE}, {">", TRACE_COND_OP_GT},  {"<", TRACE_COND_OP_LT}};
    for (i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
      opstr = strstr(expr, ops[i].s);
      if (opstr) {
        op = ops[i].op;
        break;
      }
    }
  }
  if (!opstr)
    return -1;
  llen = (size_t)(opstr - expr);
  if (llen == 0 || llen >= sizeof(left))
    return -1;
  memcpy(left, expr, llen);
  while (llen > 0 && isspace((unsigned char)left[llen - 1]))
    llen--;
  left[llen] = '\0';
  amp = strchr(left, '&');
  if (amp) {
    char *ms;
    size_t mlen;
    *amp = '\0';
    llen = strlen(left);
    while (llen > 0 && isspace((unsigned char)left[llen - 1]))
      left[--llen] = '\0';
    ms = amp + 1;
    while (isspace((unsigned char)*ms))
      ms++;
    mlen = strlen(ms);
    while (mlen > 0 && isspace((unsigned char)ms[mlen - 1]))
      ms[--mlen] = '\0';
    mask = strtoull(ms, &end, 0);
    if (end == ms || *end)
      return -1;
  }
  {
    char *lp = left;
    while (isspace((unsigned char)*lp))
      lp++;
    consumed = parse_reg_name(lp, &reg, &width);
    if (consumed <= 0 || lp[consumed] != '\0')
      return -1;
  }
  {
    const char *num = opstr + ((op == TRACE_COND_OP_EQ || op == TRACE_COND_OP_NE ||
                                op == TRACE_COND_OP_GE || op == TRACE_COND_OP_LE) ? 2 : 1);
    size_t nlen;
    while (isspace((unsigned char)*num))
      num++;
    nlen = strlen(num);
    if (nlen == 0 || nlen >= sizeof(valbuf))
      return -1;
    memcpy(valbuf, num, nlen + 1);
    while (nlen > 0 && isspace((unsigned char)valbuf[nlen - 1]))
      valbuf[--nlen] = '\0';
    value = strtoull(valbuf, &end, 0);
    if (end == valbuf || *end)
      return -1;
  }
  out->reg = (uint32_t)reg;
  out->width = width;
  out->op = op;
  out->mask = mask;
  out->value = value;
  return 0;
}

/* '<expr>:<len>'；expr 支持 xN / wN / sp / pc（可带 +0x..），模块名+偏移，绝对地址。 */
static int parse_mem_read_spec(const char *spec, int pid, struct pairing_mem_read *out, int *is_module) {
  const char *colon = strrchr(spec, ':');
  char expr[160], *end = NULL;
  unsigned long len;
  size_t elen;
  int consumed, reg;
  uint32_t width = 64;

  if (is_module)
    *is_module = 0;
  if (!colon)
    return -1;
  elen = (size_t)(colon - spec);
  if (elen == 0 || elen >= sizeof(expr))
    return -1;
  memcpy(expr, spec, elen);
  expr[elen] = '\0';
  len = strtoul(colon + 1, &end, 0);
  if (end == colon + 1)
    return -1;
  while (isspace((unsigned char)*end))
    end++;
  if (*end)
    return -1;
  while (elen > 0 && isspace((unsigned char)expr[elen - 1]))
    expr[--elen] = '\0';
  if (len == 0 || len > 256)
    return -1;

  memset(out, 0, sizeof(*out));
  out->len = (uint32_t)len;
  consumed = parse_reg_name(expr, &reg, &width);
  if (consumed > 0) {
    const char *p = expr + consumed;
    int64_t addend = 0;
    while (isspace((unsigned char)*p))
      p++;
    if (*p == '+' || *p == '-') {
      int neg = *p == '-';
      char *e2 = NULL;
      unsigned long long v;
      p++;
      while (isspace((unsigned char)*p))
        p++;
      v = strtoull(p, &e2, 0);
      if (e2 == p || *e2)
        return -1;
      addend = neg ? -(int64_t)v : (int64_t)v;
    } else if (*p) {
      return -1;
    }
    out->is_reg = 1;
    out->reg = reg;
    out->width = width;
    out->addend = addend;
    return 0;
  }
  if (!strncmp(expr, "0x", 2) || isdigit((unsigned char)expr[0])) {
    uint64_t a = strtoull(expr, &end, 0);
    if (end == expr || *end)
      return -1;
    out->addr = a;
    return 0;
  }
  {
    uint64_t a = 0;
    if (is_module)
      *is_module = 1;
    if (resolve_addr(pid, expr, &a) != 0)
      return -2; /* 模块还没映射（或名字不对）：跟语法错误分开，稍后可以重试 */
    out->addr = a;
    return 0;
  }
}

/* ============================================================
 * --mem-read 的模块地址重解析
 *
 * 模块类表达式（libfoo.so+0x1234）在启动时解析成绝对地址。两个场景会失效：
 *   ① 目标 exec 后 PIE 基址变了，旧绝对地址指向已经拆掉的旧镜像；
 *   ② 表达式里的 so 在 attach 时还没 dlopen（启动解析直接失败，之前会永久丢掉）。
 * 所以模块类条目保留原始字符串，exec 时先全部撤掉，等新镜像映射出来后按 100ms
 * 重试（最多 4 秒）；启动时解析失败的按 500ms 重试（最多 30 秒，覆盖常见的
 * 启动后再加载插件）。寄存器/绝对地址条目不受影响，重建时会原样加回去。
 * ============================================================ */
#define CLI_MEM_READ_MAX 4
static int g_mr_spec_module[CLI_MEM_READ_MAX];
static unsigned int g_mr_active_mask;
static int g_mr_retry_active;
static int g_mr_pending;
static uint64_t g_mr_next_try_ms;
static uint64_t g_mr_deadline_ms;

static void mem_read_rebuild(const char specs[][128], int n, int pid, int verbose) {
  struct pairing_mem_read mr[CLI_MEM_READ_MAX];
  unsigned int mask = 0;
  int m = 0, i, unresolved = 0;

  for (i = 0; i < n && i < CLI_MEM_READ_MAX; i++) {
    struct pairing_mem_read tmp;
    int is_module = 0;
    int rc = parse_mem_read_spec(specs[i], pid, &tmp, &is_module);
    if (rc == 0) {
      mr[m++] = tmp;
      mask |= 1u << i;
      if (verbose && !(g_mr_active_mask & (1u << i)))
        fprintf(stderr, "[kpm-trace] --mem-read \"%s\" 已生效\n", specs[i]);
    } else if (rc == -2) {
      unresolved++;
      if (verbose && (g_mr_active_mask & (1u << i)))
        fprintf(stderr, "[kpm-trace] --mem-read \"%s\" 暂时停用（模块不在 maps 里）\n", specs[i]);
    } else if (verbose && (g_mr_active_mask & (1u << i))) {
      fprintf(stderr, "[kpm-trace] --mem-read \"%s\" 解析失败，停用\n", specs[i]);
    }
  }
  if (mask != g_mr_active_mask) {
    pairing_set_mem_reads(mr, m);
    g_mr_active_mask = mask;
  }
  g_mr_pending = unresolved;
}

static void mem_read_tick(const char specs[][128], int n, int pid) {
  uint64_t now;
  if (n <= 0 || !g_mr_retry_active)
    return;
  now = now_ms();
  if (now < g_mr_next_try_ms)
    return;
  mem_read_rebuild(specs, n, pid, 1);
  if (g_mr_pending <= 0) {
    g_mr_retry_active = 0;
    return;
  }
  if (now >= g_mr_deadline_ms) {
    fprintf(stderr, "[kpm-trace] --mem-read 还有 %d 条模块地址没解析出来，停止重试\n", g_mr_pending);
    g_mr_retry_active = 0;
    return;
  }
  g_mr_next_try_ms = now + 100;
}

static void mem_read_on_exec(void) {
  int i, any = 0;
  for (i = 0; i < CLI_MEM_READ_MAX; i++)
    if (g_mr_spec_module[i]) {
      any = 1;
      break;
    }
  if (!any)
    return;
  /* 新镜像可能还没换页表/还没映射模块：先按"全部撤掉"处理，绝不拿旧基址去读。 */
  pairing_set_mem_reads(NULL, 0);
  g_mr_active_mask = 0;
  g_mr_retry_active = 1;
  g_mr_pending = 1;
  g_mr_next_try_ms = now_ms() + 80;
  g_mr_deadline_ms = now_ms() + 4000;
}

int main(int argc, char **argv) {
  int opt;
  int target_pid = -1;
  const char *target_pkg = NULL;
  int show_status = 0;
  uint32_t uid;
  uint64_t last_status_ms = 0;
  struct {
    const char *pattern;
    uint32_t code; /* 0=不限方法号，见 parse_filter_arg */
  } cli_filters[MAX_CLI_FILTERS];
  int cli_filter_n = 0;
  int filter_only = 0;
  int body_decoded = 0;
  struct cli_watch_cfg cli_watches[MAX_CLI_WATCHES];
  int cli_watch_n = 0;
  struct cli_bp_cfg cli_bps[MAX_CLI_BPS];
  int cli_bp_n = 0;
  int cli_pids[MAX_CLI_PIDS];
  int cli_pid_n = 0;
  /* syscall 开关动作，按命令行参数出现的先后顺序记录、按顺序回放——这样
   * `-a`（全开）、`-c <name>`（开一个）、`-X <name>`（排除一个，一般跟 -a 搭配）
   * 可以自由混用，比如 `-a -X mmap -c ptrace` 表示"全开，但排除 mmap"（ptrace
   * 反正已经被 -a 开了，重复开一次无副作用）。每个 syscall 表项最多出现一次
   * 动作用不上，直接给个足够大的上限（全开 + 少量排除/单开，不会真的撞上限）。 */
  enum { SC_ACTION_ALL, SC_ACTION_ENABLE, SC_ACTION_EXCLUDE };
  struct {
    int action;
    uint32_t nr; /* SC_ACTION_ALL 时不使用 */
  } cli_sc_actions[TRACE_SYSCALL_TABLE_N + MAX_CLI_FILTERS];
  int cli_sc_action_n = 0;
  int print_stack = 0;
  int external_only = 0;
  int catalog_enabled = 0;
  int reset_all = 0;
  int show_regs = 0;
  char cli_mem_read_spec[4][128];
  int cli_mem_read_n = 0;
  int cli_cond_set = 0;
  struct trace_bp_cond cli_cond;
  char cli_after_spec[4][320];
  int cli_after_n = 0;

  enum { OPT_REGS = 1000, OPT_MEM_READ, OPT_WHEN, OPT_AFTER };
  static const struct option longopts[] = {{"regs", no_argument, NULL, OPT_REGS},
                                           {"mem-read", required_argument, NULL, OPT_MEM_READ},
                                           {"when", required_argument, NULL, OPT_WHEN},
                                           {"after", required_argument, NULL, OPT_AFTER},
                                           {NULL, 0, NULL, 0}};

  memset(&cli_cond, 0, sizeof(cli_cond));
  while ((opt = getopt_long(argc, argv, "p:P:n:so:f:m:b:w:e:c:X:akxlRh", longopts, NULL)) != -1) {
    switch (opt) {
    case 'p':
      target_pid = atoi(optarg);
      break;
    case 'P':
      if (cli_pid_n < MAX_CLI_PIDS && atoi(optarg) > 0)
        cli_pids[cli_pid_n++] = atoi(optarg);
      else
        fprintf(stderr, "[kpm-trace] -P \"%s\" 无效或超过 %d 个，忽略\n", optarg, MAX_CLI_PIDS);
      break;
    case 'n':
      target_pkg = optarg;
      break;
    case 's':
      show_status = 1;
      g_show_status = 1;
      break;
    case 'o':
      if (cli_filter_n < MAX_CLI_FILTERS) {
        parse_filter_arg(optarg, &cli_filters[cli_filter_n].pattern, &cli_filters[cli_filter_n].code);
        cli_filter_n++;
      } else {
        fprintf(stderr, "[kpm-trace] -o 超过 %d 个，忽略多余的\n", MAX_CLI_FILTERS);
      }
      filter_only = 1; /* -o 是"只看这个服务"的语义，跟 -m only 是同一件事 */
      break;
    case 'f':
      if (cli_filter_n < MAX_CLI_FILTERS) {
        parse_filter_arg(optarg, &cli_filters[cli_filter_n].pattern, &cli_filters[cli_filter_n].code);
        cli_filter_n++;
      } else {
        fprintf(stderr, "[kpm-trace] -f 超过 %d 个，忽略多余的\n", MAX_CLI_FILTERS);
      }
      break;
    case 'm':
      if (!strcmp(optarg, "only"))
        filter_only = 1;
      else if (strcmp(optarg, "blacklist"))
        fprintf(stderr, "[kpm-trace] -m 未知模式 \"%s\"，按 blacklist 处理\n", optarg);
      break;
    case 'b':
      if (!strcmp(optarg, "decoded"))
        body_decoded = 1;
      else if (strcmp(optarg, "hex"))
        fprintf(stderr, "[kpm-trace] -b 未知模式 \"%s\"，按 hex 处理\n", optarg);
      break;
    case 'w':
      if (cli_watch_n >= MAX_CLI_WATCHES) {
        fprintf(stderr, "[kpm-trace] -w 超过 %d 个（ARM64 物理槽上限），忽略多余的\n", MAX_CLI_WATCHES);
        break;
      }
      if (parse_watch_arg(optarg, cli_watches[cli_watch_n].spec, sizeof(cli_watches[0].spec),
                          &cli_watches[cli_watch_n].len, &cli_watches[cli_watch_n].rw) != 0) {
        fprintf(stderr, "[kpm-trace] -w \"%s\" 格式不对，应为 <地址>:<1|2|4|8>:<r|w|rw>\n", optarg);
        return 1;
      }
      cli_watches[cli_watch_n].deferred = 0;
      cli_watch_n++;
      break;
    case 'e':
      if (cli_bp_n >= MAX_CLI_BPS) {
        fprintf(stderr, "[kpm-trace] -e 超过 %d 个，忽略多余的\n", MAX_CLI_BPS);
        break;
      }
      if (parse_bp_arg(optarg, cli_bps[cli_bp_n].spec, sizeof(cli_bps[0].spec), &cli_bps[cli_bp_n].mode) != 0) {
        fprintf(stderr, "[kpm-trace] -e \"%s\" 格式不对，应为 <地址>[:hw|:sw]\n", optarg);
        return 1;
      }
      cli_bps[cli_bp_n].deferred = 0;
      cli_bp_n++;
      break;
    case 'c': {
      const struct trace_syscall_desc *d = NULL;
      char *endp;
      long nr = strtol(optarg, &endp, 10);

      if (*optarg && !*endp)
        d = trace_syscall_by_nr((uint32_t)nr); /* 纯数字：按 nr 查 */
      else
        d = trace_syscall_by_name(optarg); /* 否则按名字查 */

      if (!d) {
        fprintf(stderr, "[kpm-trace] -c \"%s\" 不是已知的 syscall\n", optarg);
        print_syscall_list();
        return 1;
      }
      if (cli_sc_action_n < (int)(sizeof(cli_sc_actions) / sizeof(cli_sc_actions[0]))) {
        cli_sc_actions[cli_sc_action_n].action = SC_ACTION_ENABLE;
        cli_sc_actions[cli_sc_action_n].nr = (uint32_t)d->nr;
        cli_sc_action_n++;
      }
      break;
    }
    case 'X': {
      const struct trace_syscall_desc *d = NULL;
      char *endp;
      long nr = strtol(optarg, &endp, 10);

      if (*optarg && !*endp)
        d = trace_syscall_by_nr((uint32_t)nr);
      else
        d = trace_syscall_by_name(optarg);

      if (!d) {
        fprintf(stderr, "[kpm-trace] -X \"%s\" 不是已知的 syscall\n", optarg);
        print_syscall_list();
        return 1;
      }
      if (cli_sc_action_n < (int)(sizeof(cli_sc_actions) / sizeof(cli_sc_actions[0]))) {
        cli_sc_actions[cli_sc_action_n].action = SC_ACTION_EXCLUDE;
        cli_sc_actions[cli_sc_action_n].nr = (uint32_t)d->nr;
        cli_sc_action_n++;
      }
      break;
    }
    case 'a':
      if (cli_sc_action_n < (int)(sizeof(cli_sc_actions) / sizeof(cli_sc_actions[0]))) {
        cli_sc_actions[cli_sc_action_n].action = SC_ACTION_ALL;
        cli_sc_action_n++;
      }
      break;
    case 'k':
      print_stack = 1;
      break;
    case 'x':
      external_only = 1;
      break;
    case 'l':
      catalog_enabled = 1;
      break;
    case 'R':
      reset_all = 1;
      break;
    case OPT_REGS:
      show_regs = 1;
      break;
    case OPT_MEM_READ:
      if (cli_mem_read_n < 4)
        snprintf(cli_mem_read_spec[cli_mem_read_n++], sizeof(cli_mem_read_spec[0]), "%s", optarg);
      else
        fprintf(stderr, "[kpm-trace] --mem-read 超过 4 条，忽略多余的\n");
      break;
    case OPT_WHEN:
      if (parse_cond_expr(optarg, &cli_cond) != 0) {
        fprintf(stderr,
                "[kpm-trace] --when \"%s\" 格式不对，例：'w8==0x1234'、'x0!=0'、"
                "'x1>=0x7000000000'、'w8&0xf0==0x20'\n",
                optarg);
        return 1;
      }
      cli_cond_set = 1;
      break;
    case OPT_AFTER:
      if (cli_after_n < 4)
        snprintf(cli_after_spec[cli_after_n++], sizeof(cli_after_spec[0]), "%s", optarg);
      else
        fprintf(stderr, "[kpm-trace] --after 超过 4 条，忽略多余的\n");
      break;
    default:
      usage(argv[0]);
      return 1;
    }
  }

  if (target_pid < 0 && !target_pkg && cli_pid_n > 0)
    target_pid = cli_pids[0];
  if (target_pid < 0 && !target_pkg) {
    usage(argv[0]);
    return 1;
  }

  pairing_set_body_mode(body_decoded);
  pairing_set_print_stack(print_stack);
  pairing_set_catalog_enabled(catalog_enabled);

  if (!trace_ipc_ping()) {
    fprintf(stderr, "[kpm-trace] PING 失败：kpm-trace.kpm 没加载，或者 prctl 魔数不对\n");
    return 1;
  }

  if (target_pkg) {
    /* 优先走 packages.list：不要求 app 正在运行，可以提前 attach 好等它启动。
     * 读不到（权限异常/设备上路径不一样）才退回 /proc 扫正在运行的进程。 */
    if (resolve_uid_by_packages_list(target_pkg, &uid) == 0) {
      fprintf(stderr, "[kpm-trace] 包名 \"%s\" -> uid=%u（从 packages.list 解出，不要求已在运行）\n",
              target_pkg, uid);
    } else {
      target_pid = find_pid_by_package(target_pkg);
      if (target_pid < 0) {
        fprintf(stderr,
                "[kpm-trace] 包名 \"%s\" 解析失败：packages.list 读不到，/proc 里也没有正在运行的匹配进程\n",
                target_pkg);
        return 1;
      }
      if (read_uid_of_pid(target_pid, &uid) != 0) {
        fprintf(stderr, "[kpm-trace] 读不到 pid=%d 的 uid（进程不存在？没权限？）\n", target_pid);
        return 1;
      }
      fprintf(stderr, "[kpm-trace] 包名 \"%s\" -> pid=%d -> uid=%u（从运行中的进程解出）\n", target_pkg,
              target_pid, uid);
    }
  } else if (read_uid_of_pid(target_pid, &uid) != 0) {
    fprintf(stderr, "[kpm-trace] 读不到 pid=%d 的 uid（进程不存在？没权限？）\n", target_pid);
    return 1;
  }

  {
    /* 事件队列是内核里全局一个。没有别的会话在追踪时，先把上一个会话剩下的事件排空
     * 丢掉——2026-11-15 真机：上一个会话队列满着退出，下一个会话开头打印了几百条
     * 上一个会话的断点命中。有别的会话时不排（会把人家的事件吞掉）。 */
    struct trace_status st0;
    if (trace_ipc_status(&st0) == 0 && st0.target_count == 0 && st0.ring_used > 0) {
      static struct trace_event junk[64];
      int n, total = 0;
      while ((n = trace_ipc_poll_batch(junk, 64)) > 0)
        total += n;
      fprintf(stderr, "[kpm-trace] 丢弃了内核队列里上一个会话残留的 %d 条事件\n", total);
    }
  }
  g_r_watches = cli_watches;
  g_r_watch_n = &cli_watch_n;
  g_r_bps = cli_bps;
  g_r_bp_n = &cli_bp_n;
  g_r_pid = target_pid;
  {
    int rc = trace_ipc_attach(uid);
    if (rc != 0) {
      fprintf(stderr, "[kpm-trace] attach uid=%u 失败 rc=%d\n", uid, rc);
      return 1;
    }
  }
  g_attached_uid = uid;
  g_have_attached = 1;
  {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    g_attach_wall_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    g_attach_mono_ms = now_ms();
  }
  capture_overflow_base();
  {
    int reaped = trace_ipc_reap_dead();
    if (reaped > 0)
      fprintf(stderr, "[kpm-trace] 回收了 %d 条已退出/已复用任务的断点注册\n", reaped);
  }
  if (target_pid < 0)
    fprintf(stderr, "[kpm-trace] attached uid=%u（等应用启动，一起来就自动开始追踪，Ctrl-C 结束）\n", uid);
  else
    fprintf(stderr, "[kpm-trace] attached pid=%d uid=%u，开始追踪（Ctrl-C 结束）\n", target_pid, uid);

  /* 内核状态是全局的。开局不再自动清（会清掉同时在跑的别的会话的配置），而是检查
   * 一下：已经有别人的过滤规则/进程过滤/内外过滤/其它追踪目标，就提示出来——它们会
   * 影响本次输出。确定是上一个 server 被 kill -9 留下的残留，加 -R 显式全清。 */
  if (reset_all) {
    trace_ipc_filter_clear();
    trace_ipc_filter_mode(TRACE_FILTER_MODE_BLACKLIST);
    trace_ipc_filter_external_only(0);
    trace_ipc_pid_clear();
    trace_ipc_hwbp_clear();
    trace_ipc_bp_clear();
    trace_ipc_syscall_clear();
    /* 目标表是引用计数的：被 kill -9 的 server 留下的计数也一并清掉，再把自己挂回去。 */
    trace_ipc_detach(TRACE_DETACH_ALL);
    trace_ipc_attach(g_attached_uid);
    fprintf(stderr, "[kpm-trace] -R：已清空内核里全部追踪目标/过滤规则/进程过滤/断点/syscall 开关\n");
  } else {
    struct trace_status st;
    if (trace_ipc_status(&st) == 0 &&
        (st.filter_count || st.pid_filter_count || st.filter_external_only || st.target_count > 1 ||
         st.syscall_enabled_count || st.wp_count || st.bp_hw_count || st.bp_sw_count)) {
      fprintf(stderr,
              "[kpm-trace] ⚠ 内核里已有别的配置：targets=%u filters=%u pids=%u external_only=%u syscalls=%u "
              "watchpoints=%u bp_hw=%u bp_sw=%u。可能有另一个 kpm-trace-server 正在运行（过滤/进程表/"
              "syscall 开关是全局共享的，会影响本次输出）；如果确定是残留，用 -R 清空\n",
              st.target_count, st.filter_count, st.pid_filter_count, st.filter_external_only,
              st.syscall_enabled_count, st.wp_count, st.bp_hw_count, st.bp_sw_count);
    }
  }

  if (cli_filter_n > 0) {
    int i;
    for (i = 0; i < cli_filter_n; i++) {
      int rc = trace_ipc_filter_add(cli_filters[i].pattern, cli_filters[i].code);
      if (rc != 0)
        fprintf(stderr, "[kpm-trace] filter_add \"%s\"%s%u 失败 rc=%d\n", cli_filters[i].pattern,
                cli_filters[i].code ? ":" : "", cli_filters[i].code, rc);
      else if (cli_filters[i].code)
        fprintf(stderr, "[kpm-trace] 过滤规则 \"%s\" 精确锁定方法号 %u\n", cli_filters[i].pattern,
                cli_filters[i].code);
    }
    trace_ipc_filter_mode(filter_only ? TRACE_FILTER_MODE_ONLY : TRACE_FILTER_MODE_BLACKLIST);
    g_own_filters = 1;
    for (i = 0; i < cli_filter_n; i++)
      pairing_add_filter(cli_filters[i].pattern, cli_filters[i].code);
    pairing_set_filter_only(filter_only);
    pairing_set_filter_active(1); /* 过滤开着时，配不上对的回复静默丢弃，见 pairing.c 注释 */
    fprintf(stderr, "[kpm-trace] 过滤：%d 个关键词，模式=%s\n", cli_filter_n,
            filter_only ? "only" : "blacklist");
  }

  if (cli_pid_n > 0) {
    int i;
    for (i = 0; i < cli_pid_n; i++) {
      int rc = trace_ipc_pid_add(cli_pids[i]);
      if (rc != 0) {
        fprintf(stderr, "[kpm-trace] 进程过滤 pid=%d 失败 rc=%d（内核模块版本太旧？）\n", cli_pids[i], rc);
      } else {
        fprintf(stderr, "[kpm-trace] 进程过滤：只看 pid=%d\n", cli_pids[i]);
        if (g_own_pid_n < OWN_MAX)
          g_own_pids[g_own_pid_n++] = cli_pids[i];
      }
    }
  }

  if (external_only) {
    int rc = trace_ipc_filter_external_only(1);
    if (rc != 0) {
      fprintf(stderr, "[kpm-trace] 开启内外过滤失败 rc=%d\n", rc);
    } else {
      g_own_ext = 1;
      pairing_set_external_only(1);
      fprintf(stderr,
              "[kpm-trace] 内外过滤已开启：屏蔽同 uid 内部通信。自己发起的同步调用要等回复到了"
              "才能判断，请求行会跟回复一起出现；单向调用无法判断，照常显示\n");
    }
  }

  g_cli_cond_active = cli_cond_set;
  g_cli_cond = cli_cond;
  if (target_pid >= 0) {
    int i;
    /* 先把 -w/-e 的地址都解析出来，--after 靠地址匹配 A/B。解析失败留给下面原有的
     * 设置循环报具体错误。 */
    for (i = 0; i < cli_watch_n; i++) {
      uint64_t a;
      if (resolve_addr(target_pid, cli_watches[i].spec, &a) == 0)
        cli_watches[i].addr = a;
    }
    for (i = 0; i < cli_bp_n; i++) {
      uint64_t a;
      if (resolve_addr(target_pid, cli_bps[i].spec, &a) == 0)
        cli_bps[i].addr = a;
    }

    if (cli_mem_read_n > 0) {
      for (i = 0; i < cli_mem_read_n; i++) {
        int is_module = 0;
        struct pairing_mem_read tmp;
        int rc = parse_mem_read_spec(cli_mem_read_spec[i], target_pid, &tmp, &is_module);
        g_mr_spec_module[i] = is_module;
        if (rc == -2) {
          fprintf(stderr, "[kpm-trace] --mem-read \"%s\"：模块还没映射，稍后自动重试\n",
                  cli_mem_read_spec[i]);
        } else if (rc != 0) {
          fprintf(stderr,
                  "[kpm-trace] --mem-read \"%s\" 格式不对，例：'x0:64'、'sp+0x20:32'、"
                  "'libfoo.so+0x1234:16'、'0x7f00000000:8'\n",
                  cli_mem_read_spec[i]);
        }
      }
      mem_read_rebuild(cli_mem_read_spec, cli_mem_read_n, target_pid, 0);
      if (g_mr_pending > 0) {
        g_mr_retry_active = 1;
        g_mr_next_try_ms = now_ms() + 500;
        g_mr_deadline_ms = now_ms() + 30000;
      }
    }
    if (show_regs)
      pairing_set_show_regs(1);
    if (show_regs || cli_mem_read_n > 0) {
      int rc = trace_ipc_set_reg_capture(1);
      if (rc == 0)
        g_own_reg_capture = 1;
      else
        fprintf(stderr, "[kpm-trace] 开启寄存器快照失败 rc=%d（内核模块版本太旧？）\n", rc);
    }

    if (cli_after_n > 0) {
      g_chain_pid = target_pid;
      for (i = 0; i < cli_after_n && g_chain_n < MAX_CHAINS; i++) {
        char buf[320], *right, *sep, *lastc;
        uint64_t a_addr = 0, b_addr = 0;
        unsigned limit = 1;
        int ai = -1, bi = -1, k, a_is_exec = 0, b_is_exec = 0;

        snprintf(buf, sizeof(buf), "%s", cli_after_spec[i]);
        sep = strchr(buf, ':');
        if (!sep) {
          fprintf(stderr, "[kpm-trace] --after \"%s\" 格式不对，应为 'A:B[:N]'（A/B 是 -e/-w 里的地址）\n",
                  cli_after_spec[i]);
          continue;
        }
        *sep = '\0';
        {
          char *ae = sep;
          while (ae > buf && isspace((unsigned char)ae[-1]))
            *--ae = '\0';
        }
        right = sep + 1;
        while (*right == ' ')
          right++;
        if (!strncmp(right, "arm ", 4))
          right += 4;
        {
          char *re = right + strlen(right);
          while (re > right && isspace((unsigned char)re[-1]))
            *--re = '\0';
        }
        lastc = strrchr(right, ':');
        if (lastc && lastc[1]) {
          char *end = NULL;
          unsigned long v = strtoul(lastc + 1, &end, 0);
          if (end && *end == '\0') {
            *lastc = '\0';
            limit = v ? (unsigned)v : ~0u;
          }
        }
        {
          /* 去掉 ":N" 后 B 末尾可能还剩空格（"0x... : 2"）。 */
          char *re = right + strlen(right);
          while (re > right && isspace((unsigned char)re[-1]))
            *--re = '\0';
        }
        if (resolve_addr(target_pid, buf, &a_addr) != 0 ||
            resolve_addr(target_pid, right, &b_addr) != 0) {
          fprintf(stderr, "[kpm-trace] --after \"%s\"：A/B 地址解析失败\n", cli_after_spec[i]);
          continue;
        }
        for (k = 0; k < cli_bp_n; k++)
          if (!cli_bps[k].deferred && cli_bps[k].addr == a_addr) {
            ai = k;
            a_is_exec = 1;
            break;
          }
        for (k = 0; k < cli_watch_n && ai < 0; k++)
          if (!cli_watches[k].deferred && cli_watches[k].addr == a_addr) {
            ai = k;
            break;
          }
        for (k = 0; k < cli_bp_n; k++)
          if (!cli_bps[k].deferred && cli_bps[k].addr == b_addr) {
            bi = k;
            b_is_exec = 1;
            break;
          }
        for (k = 0; k < cli_watch_n && bi < 0; k++)
          if (!cli_watches[k].deferred && cli_watches[k].addr == b_addr) {
            bi = k;
            break;
          }
        if (bi < 0) {
          fprintf(stderr, "[kpm-trace] --after：B=%#llx 不在 -e/-w 的断点里\n",
                  (unsigned long long)b_addr);
          continue;
        }
        if (a_addr == b_addr) {
          fprintf(stderr,
                  "[kpm-trace] --after：A 和 B 是同一个地址（%#llx），没有「先后」关系；"
                  "只采样同一个地址用 --when 过滤\n",
                  (unsigned long long)a_addr);
          continue;
        }
        if (ai < 0) {
          fprintf(stderr, "[kpm-trace] --after：A=%#llx 不在 -e/-w 的断点里\n",
                  (unsigned long long)a_addr);
          continue;
        }
        {
          struct cli_chain *c = &g_chains[g_chain_n++];
          c->used = 1;
          c->a_addr = a_addr;
          c->b_addr = b_addr;
          snprintf(c->a_spec, sizeof(c->a_spec), "%s", buf);
          snprintf(c->b_spec, sizeof(c->b_spec), "%s", right);
          c->a_is_exec = a_is_exec;
          c->b_is_exec = b_is_exec;
          c->b_limit = limit;
          if (b_is_exec) {
            c->b_mode = cli_bps[bi].mode;
            cli_bps[bi].deferred = 1;
          } else {
            c->b_len = cli_watches[bi].len;
            c->b_rw = cli_watches[bi].rw;
            cli_watches[bi].deferred = 1;
          }
          fprintf(stderr,
                  "[kpm-trace] --after：A=%#llx %s -> B=%#llx %s，采样 %u 次（B 在 A 命中前不注册）\n",
                  (unsigned long long)c->a_addr, c->a_is_exec ? "[exec]" : "[watch]",
                  (unsigned long long)c->b_addr, c->b_is_exec ? "[exec]" : "[watch]", c->b_limit);
        }
      }
    }
  } else if (show_regs || cli_mem_read_n > 0 || cli_after_n > 0) {
    fprintf(stderr, "[kpm-trace] --regs/--mem-read/--after 需要具体的运行中目标进程（-p 或 -n 解出）\n");
  }

  if (cli_watch_n > 0 || cli_bp_n > 0) {
    /* 观察点/断点是进程地址空间相关的，必须有一个具体的、已经存在的目标 pid——
     * 不像 uid 追踪能"先登记等应用启动"，见 kpm/src/trace.h 里 SET_WP 的注释。
     * 硬件断点按线程挂：枚举 /proc/<pid>/task/ 把每个线程都挂一遍，之后新建的线程
     * 靠 inherit 从创建它的线程继承。 */
    if (target_pid < 0) {
      fprintf(stderr,
              "[kpm-trace] -w/-e 需要目标进程已经在运行（-p 指定的 pid，或 -n 解出的实际 pid），"
              "当前是按包名提前 attach、进程还没起来，跳过设置观察点/断点\n");
    } else {
      static int tids[MAX_TIDS];
      int ntid = list_tids(target_pid, tids, MAX_TIDS);
      int i, t;

      for (i = 0; i < cli_watch_n; i++) {
        int ok = 0, last_rc = 0, reset_done = 0;
        int rr;
        if (cli_watches[i].deferred)
          continue; /* --after 的 B：等 A 命中再装 */
        rr = resolve_addr(target_pid, cli_watches[i].spec, &cli_watches[i].addr);
        if (rr != 0) {
          fprintf(stderr, "[kpm-trace] 观察点地址 \"%s\" 解析失败：%s\n", cli_watches[i].spec, resolve_err_str(rr));
          continue;
        }
        for (t = 0; t < ntid; t++) {
          int rc = trace_ipc_hwbp_set_wp(cli_watches[i].addr, target_pid, tids[t], cli_watches[i].len,
                                         cli_watches[i].rw, cli_cond_set ? 1 : 0, !reset_done);
          if (rc == 0) {
            ok++;
            reset_done = 1;
          } else {
            last_rc = rc;
          }
        }
        if (ok > 0 && g_own_wp_n < OWN_MAX) {
          g_own_wp[g_own_wp_n].addr = cli_watches[i].addr;
          g_own_wp[g_own_wp_n].pid = target_pid;
          g_own_wp_n++;
        }
        if (ok == 0)
          fprintf(stderr, "[kpm-trace] 设观察点 %s=%#llx 失败 rc=%d\n", cli_watches[i].spec,
                  (unsigned long long)cli_watches[i].addr, last_rc);
        else
          fprintf(stderr, "[kpm-trace] 观察点 %s=%#llx len=%d rw=%d 已设置到 %d/%d 个线程%s\n",
                  cli_watches[i].spec, (unsigned long long)cli_watches[i].addr, cli_watches[i].len,
                  cli_watches[i].rw, ok, ntid, ok < ntid ? "（部分线程失败：已退出或注册表满）" : "");
        if (ok > 0 && cli_cond_set) {
          struct trace_bp_cond cc = cli_cond;
          cc.addr = cli_watches[i].addr;
          cc.pid = target_pid;
          cc.is_exec = 0;
          cc.rw = (uint32_t)cli_watches[i].rw;
          if (trace_ipc_bp_cond(&cc) != 0)
            fprintf(stderr, "[kpm-trace] 观察点 %s 挂 --when 条件失败（断点仍处于 defer，不会上报）\n",
                    cli_watches[i].spec);
        }
        if (ok > 0)
          pairing_prime_wp(target_pid, cli_watches[i].addr, (uint32_t)cli_watches[i].len);
      }

      for (i = 0; i < cli_bp_n; i++) {
        int rr;
        if (cli_bps[i].deferred)
          continue; /* --after 的 B：等 A 命中再装 */
        rr = resolve_addr(target_pid, cli_bps[i].spec, &cli_bps[i].addr);
        if (rr != 0) {
          fprintf(stderr, "[kpm-trace] 断点地址 \"%s\" 解析失败：%s\n", cli_bps[i].spec, resolve_err_str(rr));
          continue;
        }
        if (cli_bps[i].mode == TRACE_BP_MODE_SW) {
          /* 软件断点改的是进程共享的代码页，一次就覆盖所有线程 */
          static int sw_warned = 0;
          int rc;
          if (!sw_warned) {
            fprintf(stderr,
                    "[kpm-trace] ⚠ 软件断点会把 4 字节 BRK 写进进程的共享代码页；带代码页自校验/"
                    "完整性检查的目标可能检测到并自行退出。未知目标优先用 :hw（不修改内存）\n");
            sw_warned = 1;
          }
          rc = trace_ipc_bp_set(cli_bps[i].addr, target_pid, 0, cli_bps[i].mode, cli_cond_set ? 1 : 0, 1);
          if (rc == 0 && g_own_bp_n < OWN_MAX) {
            g_own_bp[g_own_bp_n].addr = cli_bps[i].addr;
            g_own_bp[g_own_bp_n].pid = target_pid;
            g_own_bp_n++;
          }
          if (rc != 0)
            fprintf(stderr, "[kpm-trace] 设断点(sw) %s=%#llx 失败 rc=%d\n", cli_bps[i].spec,
                    (unsigned long long)cli_bps[i].addr, rc);
          else
            fprintf(stderr, "[kpm-trace] 断点(sw) %s=%#llx 已设置\n", cli_bps[i].spec,
                    (unsigned long long)cli_bps[i].addr);
          if (rc == 0 && cli_cond_set) {
            struct trace_bp_cond cc = cli_cond;
            cc.addr = cli_bps[i].addr;
            cc.pid = target_pid;
            cc.is_exec = 1;
            if (trace_ipc_bp_cond(&cc) != 0)
              fprintf(stderr, "[kpm-trace] 断点(sw) %s 挂 --when 条件失败（仍处于 defer）\n",
                      cli_bps[i].spec);
          }
        } else {
          int ok = 0, last_rc = 0, reset_done = 0;
          for (t = 0; t < ntid; t++) {
            int rc = trace_ipc_bp_set(cli_bps[i].addr, target_pid, tids[t], cli_bps[i].mode,
                                      cli_cond_set ? 1 : 0, !reset_done);
            if (rc == 0) {
              ok++;
              reset_done = 1;
            } else {
              last_rc = rc;
            }
          }
          if (ok > 0 && g_own_bp_n < OWN_MAX) {
            g_own_bp[g_own_bp_n].addr = cli_bps[i].addr;
            g_own_bp[g_own_bp_n].pid = target_pid;
            g_own_bp_n++;
          }
          if (ok == 0)
            fprintf(stderr, "[kpm-trace] 设断点(hw) %s=%#llx 失败 rc=%d\n", cli_bps[i].spec,
                    (unsigned long long)cli_bps[i].addr, last_rc);
          else
            fprintf(stderr, "[kpm-trace] 断点(hw) %s=%#llx 已设置到 %d/%d 个线程%s\n", cli_bps[i].spec,
                    (unsigned long long)cli_bps[i].addr, ok, ntid,
                    ok < ntid ? "（部分线程失败：已退出或注册表满）" : "");
          if (ok > 0 && cli_cond_set) {
            struct trace_bp_cond cc = cli_cond;
            cc.addr = cli_bps[i].addr;
            cc.pid = target_pid;
            cc.is_exec = 1;
            if (trace_ipc_bp_cond(&cc) != 0)
              fprintf(stderr, "[kpm-trace] 断点(hw) %s 挂 --when 条件失败（仍处于 defer）\n",
                      cli_bps[i].spec);
          }
        }
      }
    }
  }

  if (cli_sc_action_n > 0) {
    int i;
    for (i = 0; i < cli_sc_action_n; i++) {
      if (cli_sc_actions[i].action == SC_ACTION_ALL) {
        int j, ok = 0;
        for (j = 0; j < TRACE_SYSCALL_TABLE_N; j++)
          if (trace_ipc_syscall_enable((uint32_t)TRACE_SYSCALL_TABLE[j].nr) == 0) {
            ok++;
            own_sc_add((uint32_t)TRACE_SYSCALL_TABLE[j].nr);
          }
        fprintf(stderr, "[kpm-trace] -a 全开：%d/%d 个 syscall 已开启\n", ok, TRACE_SYSCALL_TABLE_N);
      } else if (cli_sc_actions[i].action == SC_ACTION_ENABLE) {
        const struct trace_syscall_desc *d = trace_syscall_by_nr(cli_sc_actions[i].nr);
        int rc = trace_ipc_syscall_enable(cli_sc_actions[i].nr);
        if (rc == 0)
          own_sc_add(cli_sc_actions[i].nr);
        if (rc != 0)
          fprintf(stderr, "[kpm-trace] 开启 syscall %s(nr=%u) 失败 rc=%d\n", d ? d->name : "?",
                  cli_sc_actions[i].nr, rc);
        else
          fprintf(stderr, "[kpm-trace] 开启 syscall %s(nr=%u)%s\n", d ? d->name : "?", cli_sc_actions[i].nr,
                  print_stack ? "，命中时打印调用栈" : "");
      } else { /* SC_ACTION_EXCLUDE */
        const struct trace_syscall_desc *d = trace_syscall_by_nr(cli_sc_actions[i].nr);
        int rc = trace_ipc_syscall_disable(cli_sc_actions[i].nr);
        own_sc_del(cli_sc_actions[i].nr);
        if (rc != 0)
          fprintf(stderr, "[kpm-trace] 排除 syscall %s(nr=%u) 失败 rc=%d\n", d ? d->name : "?",
                  cli_sc_actions[i].nr, rc);
        else
          fprintf(stderr, "[kpm-trace] 排除 syscall %s(nr=%u)\n", d ? d->name : "?", cli_sc_actions[i].nr);
      }
    }
  }

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  {
    /* 批量取事件：一次 prctl 排空最多 POLL_BATCH_N 条；老版本内核模块不认这个命令
     * （-ENOSYS）时退回逐条 POLL_EVENT。 */
    static struct trace_event evs[POLL_BATCH_N];
    int use_batch = 1;

    while (!g_stop) {
      int rc, i;

      if (use_batch) {
        rc = trace_ipc_poll_batch(evs, POLL_BATCH_N);
        if (rc == -38 /* -ENOSYS */) {
          use_batch = 0;
          continue;
        }
      } else {
        rc = trace_ipc_poll_event(&evs[0]);
      }

      if (rc > 0) {
        for (i = 0; i < rc; i++) {
          /* attach 之前就在队列里的事件是上一个会话（通常是 kill -9）的残留：
           * 本会话的 --regs 没参与它们的采集，渲染出来只会是误导性的
           * “没有寄存器快照”。开头 10 秒内按真实时间戳丢掉。 */
          if (g_attach_wall_ns && evs[i].ts_ns && evs[i].ts_ns < g_attach_wall_ns &&
              now_ms() - g_attach_mono_ms < 10000) {
            g_pre_attach_events++;
            continue;
          }
          /* 队列是全局共享的：同时有别的会话在跑时会读到它们目标的事件，不打印，只计数。 */
          if (evs[i].uid != g_attached_uid) {
            g_foreign_events++;
            continue;
          }
          if (evs[i].kind == TRACE_EV_EXEC) {
            if (evs[i].pid == target_pid) {
              fprintf(stderr, "[kpm-trace] exec pid=%d path=\"%.*s\"\n", evs[i].pid,
                      (int)evs[i].payload_len, (const char *)evs[i].payload);
              pairing_invalidate_pid(evs[i].pid);
              exec_rearm_start(evs[i].pid);
              mem_read_on_exec();
            }
            continue;
          }
          chain_on_hit(&evs[i]);
          pairing_handle_event(&evs[i]);
        }
        /* 每批刷一次输出，不再每条事件 fflush 一次（输出重定向到文件时那是每条事件
         * 一次 write syscall，满负荷时成了吞吐瓶颈）。 */
        fflush(stdout);
        exec_rearm_tick();
        mem_read_tick(cli_mem_read_spec, cli_mem_read_n, target_pid);
        /* 有事件就紧接着再取，尽快把突发的一批事件排空；status 按时间打，不再只在
         * 队列空闲时才打——之前满负荷时（最需要看丢弃数的时候）一次都打不出来。 */
        if (show_status && now_ms() - last_status_ms >= 5000) {
          print_status();
          last_status_ms = now_ms();
        }
        continue;
      } else if (rc < 0) {
        fprintf(stderr, "[kpm-trace] poll_event 出错 rc=%d\n", rc);
        usleep(50 * 1000);
        continue;
      }

      /* 队列空：小睡一下，别把 CPU 占满 */
      usleep(2 * 1000);
      exec_rearm_tick();
      mem_read_tick(cli_mem_read_spec, cli_mem_read_n, target_pid);
      if (show_status && now_ms() - last_status_ms >= 5000) {
        print_status();
        last_status_ms = now_ms();
      }
    }
  }

  cleanup_and_exit(0);
  return 0;
}
