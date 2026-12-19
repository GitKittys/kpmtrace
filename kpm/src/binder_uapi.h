/*
 * binder_uapi.h — binder ioctl 协议常量 + 最小结构体（"抄自内核"隔离层）
 *
 * KPM 编译时链接不到内核 uapi 头（KP_DIR/kernel 下没有 linux/ 树），这里的常量
 * 和结构体是设备验证过的最小子集（BINDER_WRITE_READ、BC_* 一族及常用 BR_* 一族），
 * 其余按 _IOC(dir,type,nr,size) 编码规则（type='r'=0x72，struct binder_transaction_data
 * 固定 64 字节，跟 BC_TRANSACTION 的 0x40406300 反推出的 size 一致）从 AOSP
 * binder.h 的 nr 编号推导。6.12+ 才新增的冻结通知命令（见下方注释）未在 6.1 内核上
 * 核对，登记它们只是为了扫描遇到时能跳过，不漏掉同一次读取里排在后面的命令。
 */

#ifndef _KPM_TRACE_BINDER_UAPI_H_
#define _KPM_TRACE_BINDER_UAPI_H_

#include <stdint.h>

/* ioctl cmd（已真机验证）。 */
#define BINDER_WRITE_READ 0xC0306201u

/* transaction_flags（binder_transaction_data.flags）。 */
#define TF_ONE_WAY 0x01u
#define TF_ROOT_OBJECT 0x04u
#define TF_STATUS_CODE 0x08u
#define TF_ACCEPT_FDS 0x10u

/* ---- BC_*：用户态写进 write_buffer 的命令（已真机验证） ---- */
#define BC_TRANSACTION 0x40406300u
#define BC_REPLY 0x40406301u
#define BC_FREE_BUFFER 0x40086303u
#define BC_INCREFS 0x40046304u
#define BC_ACQUIRE 0x40046305u
#define BC_RELEASE 0x40046306u
#define BC_DECREFS 0x40046307u
#define BC_INCREFS_DONE 0x40106308u
#define BC_ACQUIRE_DONE 0x40106309u
#define BC_REGISTER_LOOPER 0x630bu
#define BC_ENTER_LOOPER 0x630cu
#define BC_EXIT_LOOPER 0x630du
#define BC_REQUEST_DEATH_NOTIFICATION 0x400c630eu
#define BC_CLEAR_DEATH_NOTIFICATION 0x400c630fu
#define BC_DEAD_BINDER_DONE 0x40086310u
#define BC_TRANSACTION_SG 0x40486311u
#define BC_REPLY_SG 0x40486312u
/* 较新内核（6.12+/Android 16）加的冻结通知一族，按 _IOW('c',nr,size) 规则推出，
 * 没有在 6.1 内核上核对过（6.1 内核不会出现）。登记它们只是为了扫描遇到时能
 * 跳过去，而不是停手漏掉同一次 write 里排在后面的 BC_TRANSACTION。
 * struct binder_handle_cookie 是 packed {u32 handle; u64 cookie} = 12B。 */
#define BC_REQUEST_FREEZE_NOTIFICATION 0x400c6313u
#define BC_CLEAR_FREEZE_NOTIFICATION 0x400c6314u
#define BC_FREEZE_NOTIFICATION_DONE 0x40086315u

/* ---- BR_*：内核写进 read_buffer 的回执（机械推导，见文件头注释） ---- */
#define BR_ERROR 0x80047200u
#define BR_OK 0x00007201u
#define BR_TRANSACTION 0x80407202u
#define BR_REPLY 0x80407203u
#define BR_ACQUIRE_RESULT 0x80047204u
#define BR_DEAD_REPLY 0x00007205u
#define BR_TRANSACTION_COMPLETE 0x00007206u
/* _IOR('r',7..10,struct binder_ptr_cookie)，size=16 → 0x8010720x。2026-11 之前这里
 * 写成了 0x8100720x（size 字段误为 0x100），真实的 BR_INCREFS 等命令认不出来，
 * 扫描一遇到就停手，同一次读取里排在它后面的 BR_TRANSACTION/BR_REPLY 会被漏掉。 */
#define BR_INCREFS 0x80107207u
#define BR_ACQUIRE 0x80107208u
#define BR_RELEASE 0x80107209u
#define BR_DECREFS 0x8010720Au
#define BR_NOOP 0x0000720Cu
#define BR_SPAWN_LOOPER 0x0000720Du
#define BR_FINISHED 0x0000720Eu
#define BR_DEAD_BINDER 0x8008720Fu
#define BR_CLEAR_DEATH_NOTIFICATION_DONE 0x80087210u
#define BR_FAILED_REPLY 0x00007211u
/* 以下按 _IO/_IOR('r',nr,size) 规则推出，跟上面已核对过的 BR_* 同一套编码，需要真机
 * dmesg/抓包核对：
 *   BR_FROZEN_REPLY(18)：同步调用的对端进程处于冻结状态（Android 11+ cached app
 *     freezer），调用失败。
 *   BR_ONEWAY_SPAM_SUSPECT(19)：单向调用被判为刷屏嫌疑，代替 BR_TRANSACTION_COMPLETE。
 *   BR_TRANSACTION_PENDING_FROZEN(20)：单向调用的对端被冻结，事务排队待处理。
 *   BR_FROZEN_BINDER(21)/BR_CLEAR_FREEZE_NOTIFICATION_DONE(22)：6.12+ 冻结通知。
 *     struct binder_frozen_state_info = {u64 cookie; u32 is_frozen; u32 reserved} = 16B。 */
#define BR_FROZEN_REPLY 0x00007212u
#define BR_ONEWAY_SPAM_SUSPECT 0x00007213u
#define BR_TRANSACTION_PENDING_FROZEN 0x00007214u
#define BR_FROZEN_BINDER 0x80107215u
#define BR_CLEAR_FREEZE_NOTIFICATION_DONE 0x80087216u
/* struct binder_transaction_data_secctx = binder_transaction_data(64B) + 一个
 * trailing binder_uintptr_t secctx(8B) = 72B。同 nr=2、不同 size，跟 BR_TRANSACTION
 * 是两个不同的 cmd 值。多数现代内核（CONFIG_ANDROID_BINDER_IPC_SELINUX，Android 12+
 * 常见配置）对"收到的调用"发的是这个而不是普通 BR_TRANSACTION——不认这个命令会导致
 * CALL_IN（被调用）在这类设备上完全识别不到，扫描一遇到它就以为是"未知命令"停手。 */
#define BR_TRANSACTION_SEC_CTX 0x80487202u
#define BTD_SECCTX_SIZE 72u

typedef uint64_t bsize_t;
typedef uint64_t buptr_t; /* 用户态指针一律按 u64 传，避免 32/64 歧义 */

struct binder_write_read_k {
  bsize_t write_size;
  bsize_t write_consumed;
  buptr_t write_buffer;
  bsize_t read_size;
  bsize_t read_consumed;
  buptr_t read_buffer;
};

struct binder_transaction_data_k {
  union {
    uint32_t handle;
    buptr_t ptr;
  } target;
  buptr_t cookie;
  uint32_t code;
  uint32_t flags;
  int32_t sender_pid;
  uint32_t sender_euid;
  bsize_t data_size;
  bsize_t offsets_size;
  struct {
    buptr_t buffer;
    buptr_t offsets;
  } data;
};

#define BTD_SIZE 64u    /* sizeof(struct binder_transaction_data_k) */
#define BTD_SG_SIZE 72u /* BC_TRANSACTION_SG/BC_REPLY_SG 多一个 buffers_size 字段 */

/* 写方向（用户 -> 内核）命令的定长 payload 大小，<0 表示未知/不支持，遇到就停止扫描
 * 而不是猜测。 */
static inline int bc_cmd_data_size(uint32_t cmd) {
  switch (cmd) {
  case BC_REGISTER_LOOPER:
  case BC_ENTER_LOOPER:
  case BC_EXIT_LOOPER:
    return 0;
  case BC_INCREFS:
  case BC_ACQUIRE:
  case BC_RELEASE:
  case BC_DECREFS:
    return 4;
  case BC_FREE_BUFFER:
  case BC_DEAD_BINDER_DONE:
  case BC_FREEZE_NOTIFICATION_DONE:
    return 8;
  case BC_REQUEST_DEATH_NOTIFICATION:
  case BC_CLEAR_DEATH_NOTIFICATION:
  case BC_REQUEST_FREEZE_NOTIFICATION:
  case BC_CLEAR_FREEZE_NOTIFICATION:
    return 12;
  case BC_INCREFS_DONE:
  case BC_ACQUIRE_DONE:
    return 16;
  case BC_TRANSACTION:
  case BC_REPLY:
    return (int)BTD_SIZE;
  case BC_TRANSACTION_SG:
  case BC_REPLY_SG:
    return (int)BTD_SG_SIZE;
  default:
    return -1;
  }
}

/* 读方向（内核 -> 用户）命令的定长 payload 大小，<0 表示未知/不支持。 */
static inline int br_cmd_data_size(uint32_t cmd) {
  switch (cmd) {
  case BR_OK:
  case BR_DEAD_REPLY:
  case BR_TRANSACTION_COMPLETE:
  case BR_NOOP:
  case BR_SPAWN_LOOPER:
  case BR_FINISHED:
  case BR_FAILED_REPLY:
  case BR_FROZEN_REPLY:
  case BR_ONEWAY_SPAM_SUSPECT:
  case BR_TRANSACTION_PENDING_FROZEN:
    return 0;
  case BR_ERROR:
  case BR_ACQUIRE_RESULT:
    return 4;
  case BR_DEAD_BINDER:
  case BR_CLEAR_DEATH_NOTIFICATION_DONE:
  case BR_CLEAR_FREEZE_NOTIFICATION_DONE:
    return 8;
  case BR_INCREFS:
  case BR_ACQUIRE:
  case BR_RELEASE:
  case BR_DECREFS:
  case BR_FROZEN_BINDER:
    return 16;
  case BR_TRANSACTION:
  case BR_REPLY:
    return (int)BTD_SIZE;
  case BR_TRANSACTION_SEC_CTX:
    return (int)BTD_SECCTX_SIZE;
  default:
    return -1;
  }
}

#endif /* _KPM_TRACE_BINDER_UAPI_H_ */
