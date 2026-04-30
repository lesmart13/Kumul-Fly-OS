/*
 * ipc.h — Minimal IPC envelope and endpoint dispatcher skeleton
 */

#ifndef IPC_H
#define IPC_H

#include "types.h"
#include "update.h"
#include "immutfs.h"
#include "ecosystem.h"
#include "devx.h"
#include "uix.h"
#include "assistant.h"
#include "ai_privacy.h"
#include "fs.h"
#include "fs_snap.h"
#include "mm_policy.h"
#include "netserv.h"
#include "ai_learn.h"
#include "hal.h"
#include "usermode.h"

#define IPC_MAX_PAYLOAD 128

/* Endpoint IDs */
#define IPC_EP_SESSION 0x2001
#define IPC_EP_UPDATE  0x2002
#define IPC_EP_ECOSYS  0x2003
#define IPC_EP_DEVX    0x2004
#define IPC_EP_UIX     0x2005
#define IPC_EP_ASSIST  0x2006
#define IPC_EP_AIPRIV  0x2007
#define IPC_EP_FS       0x2008
#define IPC_EP_MMPOL    0x2009  /* memory management policy endpoint        */
#define IPC_EP_NETSERV  0x200A  /* network service endpoint                  */
#define IPC_EP_AI_LEARN 0x200B  /* AI user behavior learning endpoint        */
#define IPC_EP_HAL      0x200C  /* hardware abstraction layer endpoint       */
#define IPC_EP_USERMODE 0x200D  /* user-mode process and ELF endpoint        */

/* Filesystem endpoint operations */
#define IPC_FS_OP_CREATE         FS_OP_CREATE
#define IPC_FS_OP_READ_META      FS_OP_READ_META
#define IPC_FS_OP_STATS          FS_OP_STATS
#define IPC_FS_OP_JOURNAL_STATUS FS_OP_JOURNAL_STATUS
#define IPC_FS_OP_CHECKPOINT     FS_OP_CHECKPOINT
#define IPC_FS_OP_RECOVER        FS_OP_RECOVER
#define IPC_FS_OP_COMPACT        FS_OP_COMPACT
#define IPC_FS_OP_WRITE_META     FS_OP_WRITE_META
#define IPC_FS_OP_SNAPSHOT       FS_OP_SNAPSHOT
#define IPC_FS_OP_CLONE_SNAP     FS_OP_CLONE_SNAP
#define IPC_FS_OP_MERKLE_VERIFY  FS_OP_MERKLE_VERIFY
#define IPC_FS_OP_FILE_KEY       FS_OP_FILE_KEY

/* MM policy endpoint operations */
#define IPC_MMPOL_OP_STATS          0x01u
#define IPC_MMPOL_OP_SET_PRESSURE   0x02u
#define IPC_MMPOL_OP_ADD_CONTRACT   0x03u
#define IPC_MMPOL_OP_FULFIL         0x04u

/* Network service endpoint operations */
#define IPC_NET_OP_OPEN_FLOW   NET_OP_OPEN_FLOW
#define IPC_NET_OP_CLOSE_FLOW  NET_OP_CLOSE_FLOW
#define IPC_NET_OP_SEND        NET_OP_SEND
#define IPC_NET_OP_RECV        NET_OP_RECV
#define IPC_NET_OP_STATS       NET_OP_STATS

/* AI learn endpoint operations */
#define IPC_AI_LEARN_OP_RECORD      AI_LEARN_OP_RECORD
#define IPC_AI_LEARN_OP_PREDICT     AI_LEARN_OP_PREDICT
#define IPC_AI_LEARN_OP_SET_OPTOUT  AI_LEARN_OP_SET_OPTOUT
#define IPC_AI_LEARN_OP_NOTIF_QUERY AI_LEARN_OP_NOTIF_QUERY
#define IPC_AI_LEARN_OP_STATS       AI_LEARN_OP_STATS

/* HAL endpoint operations */
#define IPC_HAL_OP_DEV_OPEN      HAL_OP_DEV_OPEN
#define IPC_HAL_OP_DEV_READ      HAL_OP_DEV_READ
#define IPC_HAL_OP_DEV_WRITE     HAL_OP_DEV_WRITE
#define IPC_HAL_OP_DEV_IOCTL     HAL_OP_DEV_IOCTL
#define IPC_HAL_OP_IRQ_REGISTER  HAL_OP_IRQ_REGISTER
#define IPC_HAL_OP_TIMER_TICK    HAL_OP_TIMER_TICK
#define IPC_HAL_OP_SLEEP_MS      HAL_OP_SLEEP_MS
#define IPC_HAL_OP_DMA_ALLOC     HAL_OP_DMA_ALLOC
#define IPC_HAL_OP_DMA_FREE      HAL_OP_DMA_FREE
#define IPC_HAL_OP_STATS         HAL_OP_STATS

/* User-mode endpoint operations */
#define IPC_USERMODE_OP_EXEC    USERMODE_OP_EXEC
#define IPC_USERMODE_OP_STATUS  USERMODE_OP_STATUS
#define IPC_USERMODE_OP_EXIT    USERMODE_OP_EXIT
#define IPC_USERMODE_OP_INFO    USERMODE_OP_INFO
#define IPC_USERMODE_OP_SUSPEND USERMODE_OP_SUSPEND
#define IPC_USERMODE_OP_RESUME  USERMODE_OP_RESUME

/* Session endpoint operations */
#define IPC_SESSION_OP_SAVE 0x01
#define IPC_SESSION_OP_LOAD 0x02

/* Update endpoint operations */
#define IPC_UPDATE_OP_ACTIVE_SLOT 0x01
#define IPC_UPDATE_OP_IMMUT_STATUS 0x02
#define IPC_UPDATE_OP_MAINT_STATUS UPDATE_QUERY_MAINT_STATUS
#define IPC_UPDATE_OP_APPLY_PATCH  UPDATE_APPLY_BACKGROUND_PATCH
#define IPC_UPDATE_OP_ROLLBACK_MODULE UPDATE_ROLLBACK_MODULE
#define IPC_UPDATE_OP_MODULE_VERSION UPDATE_QUERY_MODULE_VERSION

/* Ecosystem endpoint operations */
#define IPC_ECOSYS_OP_STATUS 0x01
#define IPC_ECOSYS_OP_POLICY_GET 0x02
#define IPC_ECOSYS_OP_POLICY_SET 0x03
#define IPC_ECOSYS_OP_POLICY_ROLLBACK 0x04

/* Developer ecosystem endpoint operations */
#define IPC_DEVX_OP_STATUS         0x01
#define IPC_DEVX_OP_PKG_INSTALL    0x10
#define IPC_DEVX_OP_PKG_UPDATE     0x11
#define IPC_DEVX_OP_PKG_REMOVE     0x12
#define IPC_DEVX_OP_API_REGISTER   0x20
#define IPC_DEVX_OP_API_CALL       0x21
#define IPC_DEVX_OP_COMPAT_LAUNCH  0x30

/* UI/UX endpoint operations */
#define IPC_UIX_OP_STATUS               UIX_QUERY_STATUS
#define IPC_UIX_OP_POLICY_GET           UIX_QUERY_POLICY
#define IPC_UIX_OP_POLICY_SET           UIX_SET_POLICY
#define IPC_UIX_OP_POLICY_ROLLBACK      UIX_ROLLBACK_POLICY
#define IPC_UIX_OP_FEED_USAGE           UIX_FEED_USAGE
#define IPC_UIX_OP_INPUT_EVENT          UIX_INPUT_EVENT
#define IPC_UIX_OP_LAYOUT_APPLY         UIX_LAYOUT_APPLY
#define IPC_UIX_OP_ACCESSIBILITY_PROBE  UIX_ACCESSIBILITY_PROBE

/* Assistant endpoint operations */
#define IPC_ASSIST_OP_STATUS         ASSISTANT_QUERY_STATUS
#define IPC_ASSIST_OP_EXEC_INTENT    ASSISTANT_EXEC_INTENT

/* AI privacy endpoint operations */
#define IPC_AIPRIV_OP_POLICY_GET     AI_PRIVACY_QUERY_POLICY
#define IPC_AIPRIV_OP_POLICY_SET     AI_PRIVACY_SET_POLICY

/* AI containment scope masks (endpoint-selective deny controls). */
#define IPC_AI_SCOPE_SESSION (1u << 0)
#define IPC_AI_SCOPE_UPDATE  (1u << 1)
#define IPC_AI_SCOPE_ECOSYS  (1u << 2)
#define IPC_AI_SCOPE_DEVX    (1u << 3)
#define IPC_AI_SCOPE_UIX     (1u << 4)
#define IPC_AI_SCOPE_ASSIST  (1u << 5)
#define IPC_AI_SCOPE_AIPRIV  (1u << 6)
#define IPC_AI_SCOPE_ALL     (IPC_AI_SCOPE_SESSION | IPC_AI_SCOPE_UPDATE | IPC_AI_SCOPE_ECOSYS | IPC_AI_SCOPE_DEVX | IPC_AI_SCOPE_UIX | IPC_AI_SCOPE_ASSIST | IPC_AI_SCOPE_AIPRIV)

/* IPC audit detail reason codes (encoded in AUDIT_IPC detail field). */
#define IPC_AUDIT_SUCCESS      0x01
#define IPC_AUDIT_ABI_MISMATCH 0x02
#define IPC_AUDIT_BAD_PAYLOAD  0x03
#define IPC_AUDIT_REPLAY       0x04
#define IPC_AUDIT_POLICY_MISS  0x05
#define IPC_AUDIT_AUTH_FAIL    0x06
#define IPC_AUDIT_THROTTLE     0x07
#define IPC_AUDIT_CONTAIN      0x08
#define IPC_AUDIT_TRUST_DENY   0x09
#define IPC_AUDIT_SANDBOX_DENY 0x0A

#define IPC_AUDIT_DETAIL(reason, endpoint, op) \
    ((((u32)(reason) & 0xFFu) << 24) | (((u32)(endpoint) & 0xFFFu) << 12) | ((u32)(op) & 0xFFFu))

#define IPC_AUDIT_REASON(detail) (((detail) >> 24) & 0xFFu)

#define IPC_REASON_MAX 11

typedef struct {
    u32 total_calls;
    u32 reason_counts[IPC_REASON_MAX];
} ipc_stats_t;

typedef struct {
    u32 abi_version;
    u32 endpoint_id;
    u32 op_id;
    u32 caller_pid;
    u32 cap_index;
    u32 nonce;
    u32 flags;
    u32 payload_len;
    u8 payload[IPC_MAX_PAYLOAD];
} ipc_msg_t;

typedef struct {
    u32 nonce;
    int status;
    u32 payload_len;
    u8 payload[IPC_MAX_PAYLOAD];
} ipc_resp_t;

typedef struct {
    u32 session_id;
    u32 app_hash;
    u32 state_hash;
} ipc_session_save_req_t;

typedef struct {
    u32 session_id;
} ipc_session_load_req_t;

typedef struct {
    u32 active_slot;
} ipc_update_slot_resp_t;

typedef struct {
    immutfs_stats_t stats;
    immutfs_event_t last_event;
} ipc_update_immut_resp_t;

typedef struct {
    update_maint_status_t status;
} ipc_update_maint_resp_t;

typedef struct {
    update_patch_req_t req;
} ipc_update_patch_req_t;

typedef struct {
    update_patch_result_t result;
} ipc_update_patch_resp_t;

typedef struct {
    u32 module_id;
} ipc_update_module_req_t;

typedef struct {
    u32 module_id;
    u32 module_version;
} ipc_update_module_resp_t;

typedef struct {
    ecosystem_status_t status;
} ipc_ecosys_status_resp_t;

typedef struct {
    ecosystem_policy_t policy;
} ipc_ecosys_policy_req_t;

typedef struct {
    ecosystem_policy_t policy;
} ipc_ecosys_policy_resp_t;

typedef struct {
    devx_status_t status;
} ipc_devx_status_resp_t;

typedef struct {
    uix_status_t status;
} ipc_uix_status_resp_t;

typedef struct {
    uix_policy_t policy;
} ipc_uix_policy_req_t;

typedef struct {
    uix_policy_t policy;
} ipc_uix_policy_resp_t;

typedef struct {
    assistant_status_t status;
} ipc_assist_status_resp_t;

typedef struct {
    assistant_intent_req_t req;
} ipc_assist_intent_req_t;

typedef struct {
    assistant_decision_t decision;
} ipc_assist_intent_resp_t;

typedef struct {
    ai_privacy_policy_t policy;
} ipc_aipriv_policy_req_t;

typedef struct {
    ai_privacy_policy_t policy;
} ipc_aipriv_policy_resp_t;

typedef struct {
    u32 parent_id;
    u32 flags;
} ipc_fs_create_req_t;

typedef struct {
    u32 obj_id;
} ipc_fs_create_resp_t;

typedef struct {
    u32 obj_id;
} ipc_fs_read_meta_req_t;

typedef struct {
    u32 obj_id;
    u32 size_hint;
} ipc_fs_write_meta_req_t;

typedef struct {
    fs_obj_t obj;
} ipc_fs_read_meta_resp_t;

typedef struct {
    fs_stats_t stats;
} ipc_fs_stats_resp_t;

typedef struct {
    fs_journal_stats_t jstats;
} ipc_fs_journal_status_resp_t;

typedef struct {
    u32 replay_applied;
    u32 rejected_tail;
} ipc_fs_recover_resp_t;

/* M17 FS snapshot IPC structs */
typedef struct { u32 parent_snap_id; } ipc_fs_snap_req_t;
typedef struct { u32 snap_id;        } ipc_fs_snap_resp_t;
typedef struct { u32 src_snap_id;    } ipc_fs_clone_req_t;
typedef struct { u32 snap_id;        } ipc_fs_clone_resp_t;
typedef struct { u32 expected_root;  } ipc_fs_merkle_verify_req_t;
typedef struct { u32 merkle_root; u32 ok; } ipc_fs_merkle_verify_resp_t;
typedef struct { u32 obj_id;         } ipc_fs_file_key_req_t;
typedef struct { u32 key_id;         } ipc_fs_file_key_resp_t;

/* M18 MM policy IPC structs */
typedef struct { mm_policy_stats_t stats; } ipc_mmpol_stats_resp_t;
typedef struct { u32 level;               } ipc_mmpol_set_pressure_req_t;
typedef struct { u32 pid; u32 budget_kb;  } ipc_mmpol_contract_req_t;
typedef struct { u32 pid; u32 reclaimed_kb; } ipc_mmpol_fulfil_req_t;

/* M19 net service IPC structs */
typedef struct { u32 flow_id;            } ipc_net_open_resp_t;
typedef struct { u32 flow_id;            } ipc_net_close_req_t;
typedef struct { u32 flow_id; u32 data;  } ipc_net_send_req_t;
typedef struct { u32 flow_id;            } ipc_net_recv_req_t;
typedef struct { u32 data;               } ipc_net_recv_resp_t;
typedef struct { netserv_stats_t stats;  } ipc_net_stats_resp_t;

/* M20 AI learn IPC structs */
typedef struct { u32 app_id;                    } ipc_ai_learn_record_req_t;
typedef struct { u32 app_id;                    } ipc_ai_learn_predict_req_t;
typedef struct { u32 next_app_id;               } ipc_ai_learn_predict_resp_t;
typedef struct { u32 domain_mask; u32 enabled;  } ipc_ai_learn_optout_req_t;
typedef struct { u32 backoff_ms;                } ipc_ai_learn_notif_resp_t;
typedef struct { ai_learn_stats_t stats;        } ipc_ai_learn_stats_resp_t;

/* M21 HAL IPC structs */
typedef struct { u32 device_id; } ipc_hal_dev_open_req_t;
typedef struct { u32 handle;    } ipc_hal_dev_open_resp_t;
typedef struct { u32 handle; u32 len; } ipc_hal_dev_io_req_t;
typedef struct { u32 handle; u32 cmd; u32 arg; } ipc_hal_dev_ioctl_req_t;
typedef struct { u32 irq; } ipc_hal_irq_register_req_t;
typedef struct { u32 ms; } ipc_hal_sleep_req_t;
typedef struct { u32 size; } ipc_hal_dma_alloc_req_t;
typedef struct { u32 addr; } ipc_hal_dma_free_req_t;
typedef struct { hal_dma_buffer_t buf; } ipc_hal_dma_alloc_resp_t;
typedef struct { hal_stats_t stats; } ipc_hal_stats_resp_t;

/* M22 User-mode IPC structs */
typedef struct { usermode_exec_req_t req; } ipc_usermode_exec_req_t;
typedef struct { usermode_exec_resp_t resp; } ipc_usermode_exec_resp_t;
typedef struct { u32 proc_id; } ipc_usermode_exit_req_t;
typedef struct { u32 proc_id; } ipc_usermode_suspend_req_t;
typedef struct { u32 proc_id; } ipc_usermode_resume_req_t;
typedef struct { u32 proc_id; } ipc_usermode_info_req_t;
typedef struct { usermode_proc_info_t info; } ipc_usermode_info_resp_t;
typedef struct { usermode_stats_t stats; } ipc_usermode_stats_resp_t;

void ipc_init(void);
int ipc_send(const ipc_msg_t *msg, ipc_resp_t *resp);
int ipc_recv(ipc_msg_t *msg_out);
void ipc_get_stats(ipc_stats_t *out);
void ipc_ai_set_throttle(u32 pid, u8 enabled);
void ipc_ai_set_contain(u32 pid, u8 enabled, u32 endpoint_mask);

#endif /* IPC_H */
