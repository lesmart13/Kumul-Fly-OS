/*
 * ipc.c — Minimal IPC envelope and endpoint dispatcher skeleton
 */

#include "ipc.h"
#include "syscall.h"
#include "cap.h"
#include "audit.h"
#include "ai_telemetry.h"
#include "session.h"
#include "update.h"
#include "immutfs.h"
#include "ecosystem.h"
#include "devx.h"
#include "uix.h"
#include "assistant.h"
#include "ai_privacy.h"
#include "fs.h"
#include "trust.h"
#include "sandbox.h"

#define IPC_NONCE_TRACK_SLOTS 16
#define IPC_AI_CTRL_SLOTS 16

static int ipc_ready = 0;

typedef int (*ipc_endpoint_handler_t)(const ipc_msg_t *msg, ipc_resp_t *resp);

typedef struct {
    u32 endpoint_id;
    ipc_endpoint_handler_t handler;
} ipc_endpoint_desc_t;

typedef struct {
    u32 endpoint_id;
    u32 op_id;
    u8 required_cap_type;
    u8 required_rights;
} ipc_policy_desc_t;

typedef struct {
    u32 caller_pid;
    u32 endpoint_id;
    u32 nonce;
    u8 valid;
    u8 _pad[3];
} ipc_nonce_track_t;

static ipc_nonce_track_t nonce_tracks[IPC_NONCE_TRACK_SLOTS];
static ipc_stats_t ipc_stats;

typedef struct {
    u32 pid;
    u32 gate_counter;
    u32 endpoint_mask;
    u8 active;
    u8 _pad[3];
} ipc_ai_ctrl_t;

static ipc_ai_ctrl_t throttle_controls[IPC_AI_CTRL_SLOTS];
static ipc_ai_ctrl_t contain_controls[IPC_AI_CTRL_SLOTS];

static ipc_ai_ctrl_t *ipc_ai_find_or_alloc(ipc_ai_ctrl_t *table, u32 pid) {
    int free_idx = -1;

    for (int i = 0; i < IPC_AI_CTRL_SLOTS; i++) {
        if (table[i].active && table[i].pid == pid) {
            return &table[i];
        }
        if (!table[i].active && free_idx < 0) {
            free_idx = i;
        }
    }

    if (free_idx < 0) {
        free_idx = (int)(pid % IPC_AI_CTRL_SLOTS);
    }
    table[free_idx].pid = pid;
    table[free_idx].gate_counter = 0;
    table[free_idx].endpoint_mask = IPC_AI_SCOPE_ALL;
    table[free_idx].active = 0;
    table[free_idx]._pad[0] = 0;
    table[free_idx]._pad[1] = 0;
    table[free_idx]._pad[2] = 0;
    return &table[free_idx];
}

static u32 ipc_endpoint_to_scope(u32 endpoint_id) {
    if (endpoint_id == IPC_EP_SESSION) {
        return IPC_AI_SCOPE_SESSION;
    }
    if (endpoint_id == IPC_EP_UPDATE) {
        return IPC_AI_SCOPE_UPDATE;
    }
    if (endpoint_id == IPC_EP_ECOSYS) {
        return IPC_AI_SCOPE_ECOSYS;
    }
    if (endpoint_id == IPC_EP_DEVX) {
        return IPC_AI_SCOPE_DEVX;
    }
    if (endpoint_id == IPC_EP_UIX) {
        return IPC_AI_SCOPE_UIX;
    }
    if (endpoint_id == IPC_EP_ASSIST) {
        return IPC_AI_SCOPE_ASSIST;
    }
    if (endpoint_id == IPC_EP_AIPRIV) {
        return IPC_AI_SCOPE_AIPRIV;
    }
    if (endpoint_id == IPC_EP_FS) {
        return IPC_AI_SCOPE_AIPRIV;
    }
    return 0;
}

static int ipc_ai_contains_pid(const ipc_ai_ctrl_t *table, u32 pid, u32 endpoint_id) {
    u32 endpoint_scope = ipc_endpoint_to_scope(endpoint_id);

    for (int i = 0; i < IPC_AI_CTRL_SLOTS; i++) {
        if (table[i].active && table[i].pid == pid &&
            ((table[i].endpoint_mask & endpoint_scope) != 0)) {
            return 1;
        }
    }
    return 0;
}

static int ipc_ai_should_throttle(u32 pid) {
    ipc_ai_ctrl_t *slot = ipc_ai_find_or_alloc(throttle_controls, pid);
    if (!slot || !slot->active) {
        return 0;
    }
    slot->gate_counter++;
    return (slot->gate_counter & 1u) != 0;
}

void ipc_ai_set_throttle(u32 pid, u8 enabled) {
    ipc_ai_ctrl_t *slot = ipc_ai_find_or_alloc(throttle_controls, pid);
    if (!slot) {
        return;
    }
    slot->active = enabled ? 1 : 0;
    slot->gate_counter = 0;
}

void ipc_ai_set_contain(u32 pid, u8 enabled, u32 endpoint_mask) {
    ipc_ai_ctrl_t *slot = ipc_ai_find_or_alloc(contain_controls, pid);
    if (!slot) {
        return;
    }
    slot->active = enabled ? 1 : 0;
    slot->endpoint_mask = endpoint_mask;
}

static int ipc_reject_with_reason(const ipc_msg_t *msg, u8 reason, int rc) {
    if (reason < IPC_REASON_MAX) { ipc_stats.reason_counts[reason]++; }
    ai_telemetry_emit(AI_TELEM_SRC_IPC, reason, msg->caller_pid, msg->endpoint_id, msg->op_id);
    audit_record(AUDIT_IPC, msg->caller_pid, msg->endpoint_id,
                 IPC_AUDIT_DETAIL(reason, msg->endpoint_id, msg->op_id));
    return rc;
}

void ipc_init(void) {
    for (u32 i = 0; i < IPC_NONCE_TRACK_SLOTS; i++) {
        nonce_tracks[i].caller_pid = 0;
        nonce_tracks[i].endpoint_id = 0;
        nonce_tracks[i].nonce = 0;
        nonce_tracks[i].valid = 0;
        nonce_tracks[i]._pad[0] = 0;
        nonce_tracks[i]._pad[1] = 0;
        nonce_tracks[i]._pad[2] = 0;
    }
    ipc_stats.total_calls = 0;
    for (u32 i = 0; i < IPC_REASON_MAX; i++) {
        ipc_stats.reason_counts[i] = 0;
    }
    for (u32 i = 0; i < IPC_AI_CTRL_SLOTS; i++) {
        throttle_controls[i].pid = 0;
        throttle_controls[i].gate_counter = 0;
        throttle_controls[i].endpoint_mask = IPC_AI_SCOPE_ALL;
        throttle_controls[i].active = 0;
        throttle_controls[i]._pad[0] = 0;
        throttle_controls[i]._pad[1] = 0;
        throttle_controls[i]._pad[2] = 0;

        contain_controls[i].pid = 0;
        contain_controls[i].gate_counter = 0;
        contain_controls[i].endpoint_mask = IPC_AI_SCOPE_ALL;
        contain_controls[i].active = 0;
        contain_controls[i]._pad[0] = 0;
        contain_controls[i]._pad[1] = 0;
        contain_controls[i]._pad[2] = 0;
    }
    ipc_ready = 1;
}

void ipc_get_stats(ipc_stats_t *out) {
    if (!out) {
        return;
    }
    *out = ipc_stats;
}

static int ipc_nonce_replay_check_and_update(const ipc_msg_t *msg) {
    int free_slot = -1;

    for (int i = 0; i < IPC_NONCE_TRACK_SLOTS; i++) {
        if (!nonce_tracks[i].valid) {
            if (free_slot < 0) {
                free_slot = i;
            }
            continue;
        }

        if (nonce_tracks[i].caller_pid == msg->caller_pid &&
            nonce_tracks[i].endpoint_id == msg->endpoint_id)
        {
            if (nonce_tracks[i].nonce == msg->nonce) {
                return 0;
            }
            nonce_tracks[i].nonce = msg->nonce;
            return 1;
        }
    }

    if (free_slot < 0) {
        /* Deterministic fallback replacement for constrained prototype. */
        free_slot = (int)(msg->caller_pid % IPC_NONCE_TRACK_SLOTS);
    }
    nonce_tracks[free_slot].caller_pid = msg->caller_pid;
    nonce_tracks[free_slot].endpoint_id = msg->endpoint_id;
    nonce_tracks[free_slot].nonce = msg->nonce;
    nonce_tracks[free_slot].valid = 1;
    return 1;
}

static int ipc_handle_session(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_SESSION_OP_SAVE) {
        const ipc_session_save_req_t *req;
        if (msg->payload_len < sizeof(ipc_session_save_req_t)) {
            return KUMUL_ERR_INVAL;
        }

        req = (const ipc_session_save_req_t *)msg->payload;
        return session_save(req->session_id, msg->caller_pid,
                            req->app_hash, req->state_hash,
                            audit_tick());
    }

    if (msg->op_id == IPC_SESSION_OP_LOAD) {
        const ipc_session_load_req_t *req;
        session_blob_t blob;
        int rc;

        if (msg->payload_len < sizeof(ipc_session_load_req_t)) {
            return KUMUL_ERR_INVAL;
        }

        req = (const ipc_session_load_req_t *)msg->payload;
        rc = session_load(req->session_id, msg->caller_pid, &blob);
        if (rc != 0) {
            return KUMUL_ERR_NOENT;
        }

        if (sizeof(blob) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(blob);
        *(session_blob_t *)resp->payload = blob;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

static int ipc_handle_update(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_UPDATE_OP_ACTIVE_SLOT) {
        ipc_update_slot_resp_t out;

        out.active_slot = (u32)update_active_slot();
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_update_slot_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_UPDATE_OP_IMMUT_STATUS) {
        ipc_update_immut_resp_t out;

        immutfs_get_stats(&out.stats);
        immutfs_get_last_event(&out.last_event);
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_update_immut_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_UPDATE_OP_MAINT_STATUS) {
        ipc_update_maint_resp_t out;

        if (update_query_maint_status(&out.status) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_update_maint_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_UPDATE_OP_APPLY_PATCH) {
        const ipc_update_patch_req_t *req;
        ipc_update_patch_resp_t out;

        if (msg->payload_len < sizeof(ipc_update_patch_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_update_patch_req_t *)msg->payload;
        if (update_apply_background_patch(&req->req, &out.result) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_update_patch_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_UPDATE_OP_ROLLBACK_MODULE) {
        const ipc_update_module_req_t *req;

        if (msg->payload_len < sizeof(ipc_update_module_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_update_module_req_t *)msg->payload;
        return (update_rollback_module(req->module_id) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    if (msg->op_id == IPC_UPDATE_OP_MODULE_VERSION) {
        const ipc_update_module_req_t *req;
        ipc_update_module_resp_t out;

        if (msg->payload_len < sizeof(ipc_update_module_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_update_module_req_t *)msg->payload;
        if (update_query_module_version(req->module_id, &out.module_version) != 0) {
            return KUMUL_ERR_INVAL;
        }
        out.module_id = req->module_id;
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_update_module_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

static int ipc_handle_ecosys(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_ECOSYS_OP_STATUS) {
        ipc_ecosys_status_resp_t out;
        if (ecosystem_query_status(&out.status) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_ecosys_status_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_ECOSYS_OP_POLICY_GET) {
        ipc_ecosys_policy_resp_t out;
        if (ecosystem_query_policy(&out.policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_ecosys_policy_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_ECOSYS_OP_POLICY_SET) {
        const ipc_ecosys_policy_req_t *req;
        ipc_ecosys_policy_resp_t out;

        if (msg->payload_len < sizeof(ipc_ecosys_policy_req_t)) {
            return KUMUL_ERR_INVAL;
        }

        req = (const ipc_ecosys_policy_req_t *)msg->payload;
        if (ecosystem_set_policy(&req->policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (ecosystem_query_policy(&out.policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_ecosys_policy_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_ECOSYS_OP_POLICY_ROLLBACK) {
        ipc_ecosys_policy_resp_t out;

        if (ecosystem_rollback_policy() != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (ecosystem_query_policy(&out.policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_ecosys_policy_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

static int ipc_handle_devx(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_DEVX_OP_STATUS) {
        ipc_devx_status_resp_t out;
        if (devx_query_status(&out.status) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_devx_status_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_DEVX_OP_PKG_INSTALL ||
        msg->op_id == IPC_DEVX_OP_PKG_UPDATE) {
        const devx_pkg_req_t *req;
        if (msg->payload_len < sizeof(devx_pkg_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const devx_pkg_req_t *)msg->payload;
        if (msg->op_id == IPC_DEVX_OP_PKG_INSTALL) {
            return (devx_pkg_install(req->pkg_id, req->version, req->manifest_hash) == 0)
                ? KUMUL_OK : KUMUL_ERR_INVAL;
        }
        return (devx_pkg_update(req->pkg_id, req->version, req->manifest_hash) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    if (msg->op_id == IPC_DEVX_OP_PKG_REMOVE) {
        if (msg->payload_len < sizeof(u32)) {
            return KUMUL_ERR_INVAL;
        }
        return (devx_pkg_remove(*(const u32 *)msg->payload) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    if (msg->op_id == IPC_DEVX_OP_API_REGISTER ||
        msg->op_id == IPC_DEVX_OP_API_CALL) {
        const devx_api_req_t *req;
        if (msg->payload_len < sizeof(devx_api_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const devx_api_req_t *)msg->payload;
        if (msg->op_id == IPC_DEVX_OP_API_REGISTER) {
            return (devx_api_register(req->api_id, req->ver_major, req->ver_minor) == 0)
                ? KUMUL_OK : KUMUL_ERR_INVAL;
        }
        return (devx_api_call(req->api_id, req->ver_major) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    if (msg->op_id == IPC_DEVX_OP_COMPAT_LAUNCH) {
        const devx_compat_req_t *req;
        if (msg->payload_len < sizeof(devx_compat_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const devx_compat_req_t *)msg->payload;
        return (devx_compat_launch(req->target, req->app_hash) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    return KUMUL_ERR_INVAL;
}

static int ipc_handle_uix(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_UIX_OP_STATUS) {
        ipc_uix_status_resp_t out;
        if (uix_query_status(&out.status) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_uix_status_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_UIX_OP_POLICY_GET) {
        ipc_uix_policy_resp_t out;
        if (uix_query_policy(&out.policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_uix_policy_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_UIX_OP_POLICY_SET) {
        const ipc_uix_policy_req_t *req;
        ipc_uix_policy_resp_t out;

        if (msg->payload_len < sizeof(ipc_uix_policy_req_t)) {
            return KUMUL_ERR_INVAL;
        }

        req = (const ipc_uix_policy_req_t *)msg->payload;
        if (uix_set_policy(&req->policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (uix_query_policy(&out.policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_uix_policy_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_UIX_OP_POLICY_ROLLBACK) {
        ipc_uix_policy_resp_t out;
        if (uix_rollback_policy() != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (uix_query_policy(&out.policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_uix_policy_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_UIX_OP_FEED_USAGE) {
        if (msg->payload_len < sizeof(uix_usage_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        return (uix_feed_usage((const uix_usage_req_t *)msg->payload) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    if (msg->op_id == IPC_UIX_OP_INPUT_EVENT) {
        const uix_input_req_t *req;
        if (msg->payload_len < sizeof(uix_input_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const uix_input_req_t *)msg->payload;
        return (uix_input_event(req->modality, req->intent_hash) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    if (msg->op_id == IPC_UIX_OP_LAYOUT_APPLY) {
        if (msg->payload_len < sizeof(uix_layout_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        return (uix_layout_apply((const uix_layout_req_t *)msg->payload) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    if (msg->op_id == IPC_UIX_OP_ACCESSIBILITY_PROBE) {
        if (msg->payload_len < sizeof(uix_access_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        return (uix_accessibility_probe((const uix_access_req_t *)msg->payload) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    return KUMUL_ERR_INVAL;
}

static int ipc_handle_assist(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_ASSIST_OP_STATUS) {
        ipc_assist_status_resp_t out;
        if (assistant_query_status(&out.status) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_assist_status_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_ASSIST_OP_EXEC_INTENT) {
        const ipc_assist_intent_req_t *req;
        ipc_assist_intent_resp_t out;

        if (msg->payload_len < sizeof(ipc_assist_intent_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_assist_intent_req_t *)msg->payload;
        if (assistant_execute_intent(&req->req, &out.decision) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_assist_intent_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

static int ipc_handle_aipriv(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_AIPRIV_OP_POLICY_GET) {
        ipc_aipriv_policy_resp_t out;
        if (ai_privacy_get_policy(&out.policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_aipriv_policy_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_AIPRIV_OP_POLICY_SET) {
        const ipc_aipriv_policy_req_t *req;
        ipc_aipriv_policy_resp_t out;

        if (msg->payload_len < sizeof(ipc_aipriv_policy_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_aipriv_policy_req_t *)msg->payload;
        if (ai_privacy_set_policy(&req->policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (ai_privacy_get_policy(&out.policy) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_aipriv_policy_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

static int ipc_handle_fs(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_FS_OP_CREATE) {
        const ipc_fs_create_req_t *req;
        ipc_fs_create_resp_t out;

        if (msg->payload_len < sizeof(ipc_fs_create_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_fs_create_req_t *)msg->payload;
        if (fs_create(req->parent_id, req->flags, &out.obj_id) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_fs_create_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_READ_META) {
        const ipc_fs_read_meta_req_t *req;
        ipc_fs_read_meta_resp_t out;

        if (msg->payload_len < sizeof(ipc_fs_read_meta_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_fs_read_meta_req_t *)msg->payload;
        if (fs_read_meta(req->obj_id, &out.obj) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_fs_read_meta_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_WRITE_META) {
        const ipc_fs_write_meta_req_t *req;

        if (msg->payload_len < sizeof(ipc_fs_write_meta_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_fs_write_meta_req_t *)msg->payload;
        if (fs_write_meta(req->obj_id, req->size_hint) != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_STATS) {
        ipc_fs_stats_resp_t out;
        fs_get_stats(&out.stats);
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_fs_stats_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_JOURNAL_STATUS) {
        ipc_fs_journal_status_resp_t out;
        fs_journal_get_stats(&out.jstats);
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_fs_journal_status_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_CHECKPOINT) {
        if (fs_checkpoint() != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_RECOVER) {
        ipc_fs_recover_resp_t out;

        if (fs_recover(&out.replay_applied, &out.rejected_tail) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = sizeof(out);
        *(ipc_fs_recover_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_COMPACT) {
        if (fs_compact() != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_SNAPSHOT) {
        const ipc_fs_snap_req_t *req;
        ipc_fs_snap_resp_t out;

        if (msg->payload_len < sizeof(ipc_fs_snap_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_fs_snap_req_t *)msg->payload;
        if (fs_snap_create(req->parent_snap_id, &out.snap_id) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_fs_snap_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_CLONE_SNAP) {
        const ipc_fs_clone_req_t *req;
        ipc_fs_clone_resp_t out;

        if (msg->payload_len < sizeof(ipc_fs_clone_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_fs_clone_req_t *)msg->payload;
        if (fs_snap_clone(req->src_snap_id, &out.snap_id) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_fs_clone_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_MERKLE_VERIFY) {
        const ipc_fs_merkle_verify_req_t *req;
        ipc_fs_merkle_verify_resp_t out;

        if (msg->payload_len < sizeof(ipc_fs_merkle_verify_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_fs_merkle_verify_req_t *)msg->payload;
        out.merkle_root = fs_snap_merkle_compute();
        out.ok = (fs_snap_merkle_verify(req->expected_root) == 0) ? 1u : 0u;
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_fs_merkle_verify_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_FS_OP_FILE_KEY) {
        const ipc_fs_file_key_req_t *req;
        ipc_fs_file_key_resp_t out;

        if (msg->payload_len < sizeof(ipc_fs_file_key_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_fs_file_key_req_t *)msg->payload;
        if (fs_snap_alloc_file_key(req->obj_id, &out.key_id) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_fs_file_key_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

/* ── M18 MM policy handler ──────────────────────────────────────────────── */
static int ipc_handle_mmpol(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_MMPOL_OP_STATS) {
        ipc_mmpol_stats_resp_t out;
        mm_policy_get_stats(&out.stats);
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_mmpol_stats_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_MMPOL_OP_SET_PRESSURE) {
        const ipc_mmpol_set_pressure_req_t *req;
        if (msg->payload_len < sizeof(ipc_mmpol_set_pressure_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_mmpol_set_pressure_req_t *)msg->payload;
        mm_policy_set_pressure(req->level);
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_MMPOL_OP_ADD_CONTRACT) {
        const ipc_mmpol_contract_req_t *req;
        if (msg->payload_len < sizeof(ipc_mmpol_contract_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_mmpol_contract_req_t *)msg->payload;
        if (mm_policy_add_reclaim_contract(req->pid, req->budget_kb) != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_MMPOL_OP_FULFIL) {
        const ipc_mmpol_fulfil_req_t *req;
        if (msg->payload_len < sizeof(ipc_mmpol_fulfil_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_mmpol_fulfil_req_t *)msg->payload;
        if (mm_policy_fulfil_reclaim(req->pid, req->reclaimed_kb) != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

/* ── M19 Network service handler ────────────────────────────────────────── */
static int ipc_handle_netserv(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_NET_OP_OPEN_FLOW) {
        ipc_net_open_resp_t out;
        if (netserv_open_flow(msg->cap_index, &out.flow_id) != 0) {
            return KUMUL_ERR_NOCAP;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_net_open_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_NET_OP_CLOSE_FLOW) {
        const ipc_net_close_req_t *req;
        if (msg->payload_len < sizeof(ipc_net_close_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_net_close_req_t *)msg->payload;
        if (netserv_close_flow(req->flow_id) != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_NET_OP_SEND) {
        const ipc_net_send_req_t *req;
        if (msg->payload_len < sizeof(ipc_net_send_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_net_send_req_t *)msg->payload;
        if (netserv_send(req->flow_id, req->data) != 0) {
            return KUMUL_ERR_NOMEM;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_NET_OP_RECV) {
        const ipc_net_recv_req_t *req;
        ipc_net_recv_resp_t out;
        if (msg->payload_len < sizeof(ipc_net_recv_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_net_recv_req_t *)msg->payload;
        if (netserv_recv(req->flow_id, &out.data) != 0) {
            return KUMUL_ERR_NOENT;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_net_recv_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_NET_OP_STATS) {
        ipc_net_stats_resp_t out;
        netserv_get_stats(&out.stats);
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_net_stats_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

/* ── M20 AI learn handler ───────────────────────────────────────────────── */
static int ipc_handle_ai_learn(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_AI_LEARN_OP_RECORD) {
        const ipc_ai_learn_record_req_t *req;
        if (msg->payload_len < sizeof(ipc_ai_learn_record_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_ai_learn_record_req_t *)msg->payload;
        if (ai_learn_record_launch(req->app_id) != 0) {
            return KUMUL_ERR_NOCAP;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_AI_LEARN_OP_PREDICT) {
        const ipc_ai_learn_predict_req_t *req;
        ipc_ai_learn_predict_resp_t out;
        if (msg->payload_len < sizeof(ipc_ai_learn_predict_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_ai_learn_predict_req_t *)msg->payload;
        if (ai_learn_predict_next(req->app_id, &out.next_app_id) != 0) {
            return KUMUL_ERR_NOENT;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_ai_learn_predict_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_AI_LEARN_OP_SET_OPTOUT) {
        const ipc_ai_learn_optout_req_t *req;
        if (msg->payload_len < sizeof(ipc_ai_learn_optout_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_ai_learn_optout_req_t *)msg->payload;
        ai_learn_set_optout(req->domain_mask, req->enabled);
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_AI_LEARN_OP_NOTIF_QUERY) {
        ipc_ai_learn_notif_resp_t out;
        if (ai_learn_notify_adjust(&out.backoff_ms) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_ai_learn_notif_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_AI_LEARN_OP_STATS) {
        ipc_ai_learn_stats_resp_t out;
        ai_learn_get_stats(&out.stats);
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_ai_learn_stats_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

/* ── M21 HAL handler ─────────────────────────────────────────────────────── */
static int ipc_handle_hal(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_HAL_OP_DEV_OPEN) {
        const ipc_hal_dev_open_req_t *req;
        ipc_hal_dev_open_resp_t out;
        if (msg->payload_len < sizeof(ipc_hal_dev_open_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_hal_dev_open_req_t *)msg->payload;
        if (hal_device_open(req->device_id, msg->caller_pid, msg->cap_index, &out.handle) != 0) {
            return KUMUL_ERR_NOCAP;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_hal_dev_open_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_HAL_OP_DEV_READ) {
        const ipc_hal_dev_io_req_t *req;
        if (msg->payload_len < sizeof(ipc_hal_dev_io_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_hal_dev_io_req_t *)msg->payload;
        if (hal_device_read(req->handle, (void *)resp->payload, req->len,
                            msg->caller_pid, msg->cap_index) != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = req->len;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_HAL_OP_DEV_WRITE) {
        const ipc_hal_dev_io_req_t *req;
        if (msg->payload_len < sizeof(ipc_hal_dev_io_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_hal_dev_io_req_t *)msg->payload;
        if (hal_device_write(req->handle, msg->payload, req->len,
                             msg->caller_pid, msg->cap_index) != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_HAL_OP_DEV_IOCTL) {
        const ipc_hal_dev_ioctl_req_t *req;
        if (msg->payload_len < sizeof(ipc_hal_dev_ioctl_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_hal_dev_ioctl_req_t *)msg->payload;
        if (hal_device_ioctl(req->handle, req->cmd, (void *)req->arg,
                             msg->caller_pid, msg->cap_index) != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_HAL_OP_IRQ_REGISTER) {
        const ipc_hal_irq_register_req_t *req;
        if (msg->payload_len < sizeof(ipc_hal_irq_register_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_hal_irq_register_req_t *)msg->payload;
        if (hal_irq_register(req->irq, (hal_irq_handler_t)0, (void *)0,
                             msg->caller_pid, msg->cap_index) != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_HAL_OP_TIMER_TICK) {
        hal_timer_tick();
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_HAL_OP_SLEEP_MS) {
        const ipc_hal_sleep_req_t *req;
        if (msg->payload_len < sizeof(ipc_hal_sleep_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_hal_sleep_req_t *)msg->payload;
        if (hal_sleep_ms(req->ms) != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_HAL_OP_DMA_ALLOC) {
        const ipc_hal_dma_alloc_req_t *req;
        ipc_hal_dma_alloc_resp_t out;
        if (msg->payload_len < sizeof(ipc_hal_dma_alloc_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_hal_dma_alloc_req_t *)msg->payload;
        if (hal_dma_alloc(req->size, &out.buf) != 0) {
            return KUMUL_ERR_NOMEM;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_hal_dma_alloc_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_HAL_OP_DMA_FREE) {
        const ipc_hal_dma_free_req_t *req;
        if (msg->payload_len < sizeof(ipc_hal_dma_free_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_hal_dma_free_req_t *)msg->payload;
        if (hal_dma_free(req->addr) != 0) {
            return KUMUL_ERR_INVAL;
        }
        resp->payload_len = 0u;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_HAL_OP_STATS) {
        ipc_hal_stats_resp_t out;
        hal_get_stats(&out.stats);
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_hal_stats_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

/* ── M22 User-mode handler ──────────────────────────────────────────────── */
static int ipc_handle_usermode(const ipc_msg_t *msg, ipc_resp_t *resp) {
    if (msg->op_id == IPC_USERMODE_OP_EXEC) {
        const ipc_usermode_exec_req_t *req;
        ipc_usermode_exec_resp_t out;

        if (msg->payload_len < sizeof(ipc_usermode_exec_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_usermode_exec_req_t *)msg->payload;
        if (usermode_exec(msg->caller_pid, msg->cap_index, &req->req, &out.resp) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_usermode_exec_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_USERMODE_OP_STATUS) {
        ipc_usermode_stats_resp_t out;
        usermode_get_stats(&out.stats);
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_usermode_stats_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    if (msg->op_id == IPC_USERMODE_OP_EXIT) {
        const ipc_usermode_exit_req_t *req;
        if (msg->payload_len < sizeof(ipc_usermode_exit_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_usermode_exit_req_t *)msg->payload;
        return (usermode_exit(msg->caller_pid, req->proc_id) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    if (msg->op_id == IPC_USERMODE_OP_SUSPEND) {
        const ipc_usermode_suspend_req_t *req;
        if (msg->payload_len < sizeof(ipc_usermode_suspend_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_usermode_suspend_req_t *)msg->payload;
        return (usermode_suspend(msg->caller_pid, req->proc_id) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    if (msg->op_id == IPC_USERMODE_OP_RESUME) {
        const ipc_usermode_resume_req_t *req;
        if (msg->payload_len < sizeof(ipc_usermode_resume_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_usermode_resume_req_t *)msg->payload;
        return (usermode_resume(msg->caller_pid, req->proc_id) == 0)
            ? KUMUL_OK : KUMUL_ERR_INVAL;
    }

    if (msg->op_id == IPC_USERMODE_OP_INFO) {
        const ipc_usermode_info_req_t *req;
        ipc_usermode_info_resp_t out;
        if (msg->payload_len < sizeof(ipc_usermode_info_req_t)) {
            return KUMUL_ERR_INVAL;
        }
        req = (const ipc_usermode_info_req_t *)msg->payload;
        if (usermode_query_proc(req->proc_id, &out.info) != 0) {
            return KUMUL_ERR_INVAL;
        }
        if (sizeof(out) > IPC_MAX_PAYLOAD) { return KUMUL_ERR_NOMEM; }
        resp->payload_len = sizeof(out);
        *(ipc_usermode_info_resp_t *)resp->payload = out;
        return KUMUL_OK;
    }

    return KUMUL_ERR_INVAL;
}

static const ipc_endpoint_desc_t ipc_endpoints[] = {
    { IPC_EP_SESSION, ipc_handle_session },
    { IPC_EP_UPDATE, ipc_handle_update },
    { IPC_EP_ECOSYS, ipc_handle_ecosys },
    { IPC_EP_DEVX, ipc_handle_devx },
    { IPC_EP_UIX, ipc_handle_uix },
    { IPC_EP_ASSIST, ipc_handle_assist },
    { IPC_EP_AIPRIV, ipc_handle_aipriv },
    { IPC_EP_FS,      ipc_handle_fs },
    { IPC_EP_MMPOL,   ipc_handle_mmpol },
    { IPC_EP_NETSERV, ipc_handle_netserv },
    { IPC_EP_AI_LEARN, ipc_handle_ai_learn },
    { IPC_EP_HAL, ipc_handle_hal },
    { IPC_EP_USERMODE, ipc_handle_usermode },
};

static const ipc_policy_desc_t ipc_policies[] = {
    { IPC_EP_SESSION, IPC_SESSION_OP_SAVE, CAP_SESSION, CAP_RIGHT_WRITE },
    { IPC_EP_SESSION, IPC_SESSION_OP_LOAD, CAP_SESSION, CAP_RIGHT_READ },
    { IPC_EP_UPDATE, IPC_UPDATE_OP_ACTIVE_SLOT, CAP_UPDATE, CAP_RIGHT_READ },
    { IPC_EP_UPDATE, IPC_UPDATE_OP_IMMUT_STATUS, CAP_UPDATE, CAP_RIGHT_READ },
    { IPC_EP_UPDATE, IPC_UPDATE_OP_MAINT_STATUS, CAP_UPDATE, CAP_RIGHT_READ },
    { IPC_EP_UPDATE, IPC_UPDATE_OP_APPLY_PATCH, CAP_UPDATE, CAP_RIGHT_WRITE },
    { IPC_EP_UPDATE, IPC_UPDATE_OP_ROLLBACK_MODULE, CAP_UPDATE, CAP_RIGHT_WRITE },
    { IPC_EP_UPDATE, IPC_UPDATE_OP_MODULE_VERSION, CAP_UPDATE, CAP_RIGHT_READ },
    { IPC_EP_ECOSYS, IPC_ECOSYS_OP_STATUS, CAP_HYBRID, CAP_RIGHT_READ },
    { IPC_EP_ECOSYS, IPC_ECOSYS_OP_POLICY_GET, CAP_HYBRID, CAP_RIGHT_READ },
    { IPC_EP_ECOSYS, IPC_ECOSYS_OP_POLICY_SET, CAP_HYBRID, CAP_RIGHT_WRITE },
    { IPC_EP_ECOSYS, IPC_ECOSYS_OP_POLICY_ROLLBACK, CAP_HYBRID, CAP_RIGHT_WRITE },
    { IPC_EP_DEVX, IPC_DEVX_OP_STATUS, CAP_DEVX, CAP_RIGHT_READ },
    { IPC_EP_DEVX, IPC_DEVX_OP_PKG_INSTALL, CAP_DEVX, CAP_RIGHT_WRITE },
    { IPC_EP_DEVX, IPC_DEVX_OP_PKG_UPDATE, CAP_DEVX, CAP_RIGHT_WRITE },
    { IPC_EP_DEVX, IPC_DEVX_OP_PKG_REMOVE, CAP_DEVX, CAP_RIGHT_WRITE },
    { IPC_EP_DEVX, IPC_DEVX_OP_API_REGISTER, CAP_DEVX, CAP_RIGHT_WRITE },
    { IPC_EP_DEVX, IPC_DEVX_OP_API_CALL, CAP_DEVX, CAP_RIGHT_WRITE },
    { IPC_EP_DEVX, IPC_DEVX_OP_COMPAT_LAUNCH, CAP_DEVX, CAP_RIGHT_WRITE },
    { IPC_EP_UIX, IPC_UIX_OP_STATUS, CAP_UIX, CAP_RIGHT_READ },
    { IPC_EP_UIX, IPC_UIX_OP_POLICY_GET, CAP_UIX, CAP_RIGHT_READ },
    { IPC_EP_UIX, IPC_UIX_OP_POLICY_SET, CAP_UIX, CAP_RIGHT_WRITE },
    { IPC_EP_UIX, IPC_UIX_OP_POLICY_ROLLBACK, CAP_UIX, CAP_RIGHT_WRITE },
    { IPC_EP_UIX, IPC_UIX_OP_FEED_USAGE, CAP_UIX, CAP_RIGHT_WRITE },
    { IPC_EP_UIX, IPC_UIX_OP_INPUT_EVENT, CAP_UIX, CAP_RIGHT_WRITE },
    { IPC_EP_UIX, IPC_UIX_OP_LAYOUT_APPLY, CAP_UIX, CAP_RIGHT_WRITE },
    { IPC_EP_UIX, IPC_UIX_OP_ACCESSIBILITY_PROBE, CAP_UIX, CAP_RIGHT_WRITE },
    { IPC_EP_ASSIST, IPC_ASSIST_OP_STATUS, CAP_ASSISTANT, CAP_RIGHT_READ },
    { IPC_EP_ASSIST, IPC_ASSIST_OP_EXEC_INTENT, CAP_ASSISTANT, CAP_RIGHT_WRITE },
    { IPC_EP_AIPRIV, IPC_AIPRIV_OP_POLICY_GET, CAP_AI_POLICY, CAP_RIGHT_READ },
    { IPC_EP_AIPRIV, IPC_AIPRIV_OP_POLICY_SET, CAP_AI_POLICY, CAP_RIGHT_WRITE },
    { IPC_EP_FS, IPC_FS_OP_CREATE, CAP_FS, CAP_RIGHT_WRITE },
    { IPC_EP_FS, IPC_FS_OP_READ_META, CAP_FS, CAP_RIGHT_READ },
    { IPC_EP_FS, IPC_FS_OP_WRITE_META, CAP_FS, CAP_RIGHT_WRITE },
    { IPC_EP_FS, IPC_FS_OP_STATS, CAP_FS, CAP_RIGHT_READ },
    { IPC_EP_FS, IPC_FS_OP_JOURNAL_STATUS, CAP_FS, CAP_RIGHT_READ },
    { IPC_EP_FS, IPC_FS_OP_CHECKPOINT, CAP_FS, CAP_RIGHT_WRITE },
    { IPC_EP_FS, IPC_FS_OP_RECOVER, CAP_FS, CAP_RIGHT_READ },
    { IPC_EP_FS, IPC_FS_OP_COMPACT, CAP_FS, CAP_RIGHT_WRITE },
    { IPC_EP_FS, IPC_FS_OP_SNAPSHOT,       CAP_FS, CAP_RIGHT_WRITE },
    { IPC_EP_FS, IPC_FS_OP_CLONE_SNAP,     CAP_FS, CAP_RIGHT_WRITE },
    { IPC_EP_FS, IPC_FS_OP_MERKLE_VERIFY,  CAP_FS, CAP_RIGHT_READ  },
    { IPC_EP_FS, IPC_FS_OP_FILE_KEY,       CAP_FS, CAP_RIGHT_WRITE },
    { IPC_EP_MMPOL,   IPC_MMPOL_OP_STATS,        CAP_MM_POLICY, CAP_RIGHT_READ  },
    { IPC_EP_MMPOL,   IPC_MMPOL_OP_SET_PRESSURE, CAP_MM_POLICY, CAP_RIGHT_WRITE },
    { IPC_EP_MMPOL,   IPC_MMPOL_OP_ADD_CONTRACT, CAP_MM_POLICY, CAP_RIGHT_WRITE },
    { IPC_EP_MMPOL,   IPC_MMPOL_OP_FULFIL,       CAP_MM_POLICY, CAP_RIGHT_WRITE },
    { IPC_EP_NETSERV, IPC_NET_OP_OPEN_FLOW,  CAP_NETSERV, CAP_RIGHT_WRITE },
    { IPC_EP_NETSERV, IPC_NET_OP_CLOSE_FLOW, CAP_NETSERV, CAP_RIGHT_WRITE },
    { IPC_EP_NETSERV, IPC_NET_OP_SEND,       CAP_NETSERV, CAP_RIGHT_WRITE },
    { IPC_EP_NETSERV, IPC_NET_OP_RECV,       CAP_NETSERV, CAP_RIGHT_READ  },
    { IPC_EP_NETSERV, IPC_NET_OP_STATS,      CAP_NETSERV, CAP_RIGHT_READ  },
    { IPC_EP_AI_LEARN, IPC_AI_LEARN_OP_RECORD,      CAP_AI_LEARN, CAP_RIGHT_WRITE },
    { IPC_EP_AI_LEARN, IPC_AI_LEARN_OP_PREDICT,     CAP_AI_LEARN, CAP_RIGHT_READ  },
    { IPC_EP_AI_LEARN, IPC_AI_LEARN_OP_SET_OPTOUT,  CAP_AI_LEARN, CAP_RIGHT_WRITE },
    { IPC_EP_AI_LEARN, IPC_AI_LEARN_OP_NOTIF_QUERY, CAP_AI_LEARN, CAP_RIGHT_READ  },
    { IPC_EP_AI_LEARN, IPC_AI_LEARN_OP_STATS,       CAP_AI_LEARN, CAP_RIGHT_READ  },
    { IPC_EP_HAL, IPC_HAL_OP_DEV_OPEN,     CAP_DEVICE, CAP_RIGHT_READ  },
    { IPC_EP_HAL, IPC_HAL_OP_DEV_READ,     CAP_DEVICE, CAP_RIGHT_READ  },
    { IPC_EP_HAL, IPC_HAL_OP_DEV_WRITE,    CAP_DEVICE, CAP_RIGHT_WRITE },
    { IPC_EP_HAL, IPC_HAL_OP_DEV_IOCTL,    CAP_DEVICE, CAP_RIGHT_WRITE },
    { IPC_EP_HAL, IPC_HAL_OP_IRQ_REGISTER, CAP_DEVICE, CAP_RIGHT_WRITE },
    { IPC_EP_HAL, IPC_HAL_OP_TIMER_TICK,   CAP_DEVICE, CAP_RIGHT_WRITE },
    { IPC_EP_HAL, IPC_HAL_OP_SLEEP_MS,     CAP_DEVICE, CAP_RIGHT_WRITE },
    { IPC_EP_HAL, IPC_HAL_OP_DMA_ALLOC,    CAP_DEVICE, CAP_RIGHT_WRITE },
    { IPC_EP_HAL, IPC_HAL_OP_DMA_FREE,     CAP_DEVICE, CAP_RIGHT_WRITE },
    { IPC_EP_HAL, IPC_HAL_OP_STATS,        CAP_DEVICE, CAP_RIGHT_READ  },
    { IPC_EP_USERMODE, IPC_USERMODE_OP_EXEC,   CAP_USERMODE, CAP_RIGHT_EXEC  },
    { IPC_EP_USERMODE, IPC_USERMODE_OP_STATUS, CAP_USERMODE, CAP_RIGHT_READ  },
    { IPC_EP_USERMODE, IPC_USERMODE_OP_EXIT,   CAP_USERMODE, CAP_RIGHT_WRITE },
    { IPC_EP_USERMODE, IPC_USERMODE_OP_SUSPEND, CAP_USERMODE, CAP_RIGHT_WRITE },
    { IPC_EP_USERMODE, IPC_USERMODE_OP_RESUME,  CAP_USERMODE, CAP_RIGHT_WRITE },
    { IPC_EP_USERMODE, IPC_USERMODE_OP_INFO,   CAP_USERMODE, CAP_RIGHT_READ  },
};

#define IPC_ENDPOINT_COUNT (sizeof(ipc_endpoints) / sizeof(ipc_endpoints[0]))
#define IPC_POLICY_COUNT (sizeof(ipc_policies) / sizeof(ipc_policies[0]))

static int ipc_dispatch_endpoint(const ipc_msg_t *msg, ipc_resp_t *resp) {
    for (u32 i = 0; i < IPC_ENDPOINT_COUNT; i++) {
        if (ipc_endpoints[i].endpoint_id == msg->endpoint_id) {
            return ipc_endpoints[i].handler(msg, resp);
        }
    }
    return KUMUL_ERR_NOENT;
}

static int ipc_check_policy_and_auth(const ipc_msg_t *msg) {
    for (u32 i = 0; i < IPC_POLICY_COUNT; i++) {
        if (ipc_policies[i].endpoint_id == msg->endpoint_id &&
            ipc_policies[i].op_id == msg->op_id)
        {
            if (!cap_check_typed((int)msg->cap_index,
                                 msg->caller_pid,
                                 ipc_policies[i].required_rights,
                                 ipc_policies[i].required_cap_type))
            {
                audit_record(AUDIT_CAP_DENY, msg->caller_pid, msg->cap_index, msg->op_id);
                return KUMUL_ERR_NOCAP;
            }
            return KUMUL_OK;
        }
    }
    return KUMUL_ERR_INVAL;
}

int ipc_send(const ipc_msg_t *msg, ipc_resp_t *resp) {
    int rc;
    int trust_enforce;
    u8 reason;
    u32 trust_reason = 0;

    ipc_stats.total_calls++;

    if (!ipc_ready) {
        return KUMUL_ERR_INVAL;
    }
    if (!msg || !resp) {
        return KUMUL_ERR_INVAL;
    }
    if (msg->abi_version != KUMUL_ABI_VERSION) {
        return ipc_reject_with_reason(msg, IPC_AUDIT_ABI_MISMATCH, KUMUL_ERR_ABI);
    }
    if (msg->payload_len > IPC_MAX_PAYLOAD) {
        return ipc_reject_with_reason(msg, IPC_AUDIT_BAD_PAYLOAD, KUMUL_ERR_INVAL);
    }
    if (!sandbox_check_endpoint(msg->caller_pid, msg->endpoint_id)) {
        return ipc_reject_with_reason(msg, IPC_AUDIT_SANDBOX_DENY, KUMUL_ERR_NOCAP);
    }
    if (!trust_attest_request(msg->caller_pid,
                              (int)msg->cap_index,
                              msg->endpoint_id,
                              msg->op_id,
                              msg->nonce,
                              &trust_reason)) {
        (void)trust_reason;
        return ipc_reject_with_reason(msg, IPC_AUDIT_TRUST_DENY, KUMUL_ERR_NOCAP);
    }
    trust_enforce = trust_enforce_request(msg->caller_pid);
    if (trust_enforce == TRUST_ENFORCE_DENY) {
        return ipc_reject_with_reason(msg, IPC_AUDIT_TRUST_DENY, KUMUL_ERR_NOCAP);
    }
    if (trust_enforce == TRUST_ENFORCE_THROTTLE) {
        return ipc_reject_with_reason(msg, IPC_AUDIT_THROTTLE, KUMUL_ERR_INVAL);
    }
    if (ipc_ai_contains_pid(contain_controls, msg->caller_pid, msg->endpoint_id)) {
        return ipc_reject_with_reason(msg, IPC_AUDIT_CONTAIN, KUMUL_ERR_NOCAP);
    }
    if (ipc_ai_should_throttle(msg->caller_pid)) {
        return ipc_reject_with_reason(msg, IPC_AUDIT_THROTTLE, KUMUL_ERR_INVAL);
    }
    if (!ipc_nonce_replay_check_and_update(msg)) {
        return ipc_reject_with_reason(msg, IPC_AUDIT_REPLAY, KUMUL_ERR_INVAL);
    }

    rc = ipc_check_policy_and_auth(msg);
    if (rc != KUMUL_OK) {
        reason = (rc == KUMUL_ERR_NOCAP) ? IPC_AUDIT_AUTH_FAIL : IPC_AUDIT_POLICY_MISS;
        return ipc_reject_with_reason(msg, reason, rc);
    }

    resp->nonce = msg->nonce;
    resp->status = KUMUL_ERR_INVAL;
    resp->payload_len = 0;

    rc = ipc_dispatch_endpoint(msg, resp);

    resp->status = rc;
    reason = IPC_AUDIT_SUCCESS;
    (void)ipc_reject_with_reason(msg, reason, rc);
    return rc;
}

int ipc_recv(ipc_msg_t *msg_out) {
    (void)msg_out;
    return KUMUL_ERR_NOENT;
}
