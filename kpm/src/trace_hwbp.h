/*
 * trace_hwbp.h — 硬件断点底层定义（perf_event_attr + 常量）
 *
 * 已真机验证的内核结构体镜像。register_user_hw_breakpoint
 * 要求传入与内核一致布局的 struct perf_event_attr（attr.size = sizeof(attr) 供内核
 * 前后兼容校验），故完整保留字段，不可删减/重排。
 */

#ifndef _KPM_TRACE_HWBP_H_
#define _KPM_TRACE_HWBP_H_

#include <syscall.h>

struct perf_event_attr {
  __u32 type;
  __u32 size;
  __u64 config;
  union {
    __u64 sample_period;
    __u64 sample_freq;
  };
  __u64 sample_type;
  __u64 read_format;
  __u64 disabled : 1, inherit : 1, pinned : 1, exclusive : 1, exclude_user : 1,
      exclude_kernel : 1, exclude_hv : 1, exclude_idle : 1, mmap : 1, comm : 1,
      freq : 1, inherit_stat : 1, enable_on_exec : 1, task : 1, watermark : 1,
      precise_ip : 2, mmap_data : 1, sample_id_all : 1, exclude_host : 1,
      exclude_guest : 1, exclude_callchain_kernel : 1, exclude_callchain_user : 1,
      mmap2 : 1, comm_exec : 1, use_clockid : 1, context_switch : 1,
      write_backward : 1, namespaces : 1, ksymbol : 1, bpf_event : 1,
      aux_output : 1, cgroup : 1, text_poke : 1, build_id : 1,
      inherit_thread : 1, remove_on_exec : 1, sigtrap : 1, __reserved_1 : 26;
  union {
    __u32 wakeup_events;
    __u32 wakeup_watermark;
  };
  __u32 bp_type;
  union {
    __u64 bp_addr;
    __u64 kprobe_func;
    __u64 uprobe_path;
    __u64 config1;
  };
  union {
    __u64 bp_len;
    __u64 kprobe_addr;
    __u64 probe_offset;
    __u64 config2;
  };
  __u64 branch_sample_type;
  __u64 sample_regs_user;
  __u32 sample_stack_user;
  __s32 clockid;
  __u64 sample_regs_intr;
  __u32 aux_watermark;
  __u16 sample_max_stack;
  __u16 __reserved_2;
  __u32 aux_sample_size;
  __u32 __reserved_3;
  __u64 sig_data;
};

enum perf_type_id {
  PERF_TYPE_HARDWARE = 0,
  PERF_TYPE_SOFTWARE = 1,
  PERF_TYPE_TRACEPOINT = 2,
  PERF_TYPE_HW_CACHE = 3,
  PERF_TYPE_RAW = 4,
  PERF_TYPE_BREAKPOINT = 5,
};

/* HW_BREAKPOINT 长度与类型 */
enum {
  HW_BREAKPOINT_LEN_1 = 1,
  HW_BREAKPOINT_LEN_2 = 2,
  HW_BREAKPOINT_LEN_4 = 4,
  HW_BREAKPOINT_LEN_8 = 8,
};
enum {
  HW_BREAKPOINT_EMPTY = 0,
  HW_BREAKPOINT_R = 1,
  HW_BREAKPOINT_W = 2,
  HW_BREAKPOINT_RW = HW_BREAKPOINT_R | HW_BREAKPOINT_W,
  HW_BREAKPOINT_X = 4,
};

#define PERF_COUNT_SW_DUMMY 9 /* 什么都不数的占位软件事件，trace_perf.c 替换用 */

struct perf_event;
struct perf_sample_data;
struct task_struct;

typedef void (*perf_overflow_handler_t)(struct perf_event *,
                                        struct perf_sample_data *,
                                        struct pt_regs *regs);

#endif /* _KPM_TRACE_HWBP_H_ */
