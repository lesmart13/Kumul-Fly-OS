/*
 * syscall.c — Stable versioned capability ABI dispatch
 * Closes gaps: Fragmentation, developer UX, cross-device continuity
 */

#include "syscall.h"
#include "cap.h"
#include "audit.h"
#include "sched.h"
#include "ai_infer.h"
#include "session.h"
#include "update.h"
#include "ipc.h"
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
#include "uaccess.h"

/* Forward declarations */
extern int  cap_mint(u8, u8, u16, u32, u32, u32, u32);
extern int  cap_exercise(int, u32, u8);
extern int  cap_check_typed(int, u32, u8, u8);
extern void cap_revoke(int, u32);
extern u32  sched_spawn(u8, u32, u32);
extern void sched_exit(u32);
extern void sched_block(u32);
extern void sched_unblock(u32);
extern int  ai_infer_query(u8, const ai_feature_vec_t *, ai_response_t *, u32);
extern int  session_save(u32, u32, u32, u32, u32);
extern int  session_load(u32, u32, session_blob_t *);
extern u8   update_active_slot(void);
extern int  update_query_immut_status(immutfs_stats_t *, immutfs_event_t *);
extern int  update_query_maint_status(update_maint_status_t *);
extern int  update_apply_background_patch(const update_patch_req_t *, update_patch_result_t *);
extern int  update_rollback_module(u32);
extern int  update_query_module_version(u32, u32 *);
extern u32  audit_tick(void);
extern int  ipc_send(const ipc_msg_t *, ipc_resp_t *);
extern int  ipc_recv(ipc_msg_t *);
extern int  ecosystem_query_status(ecosystem_status_t *);
extern int  ecosystem_query_policy(ecosystem_policy_t *);
extern int  ecosystem_set_policy(const ecosystem_policy_t *);
extern int  ecosystem_rollback_policy(void);
extern int  devx_query_status(devx_status_t *);
extern int  devx_pkg_install(u32, u32, u32);
extern int  devx_pkg_update(u32, u32, u32);
extern int  devx_pkg_remove(u32);
extern int  devx_api_register(u32, u32, u32);
extern int  devx_api_call(u32, u32);
extern int  devx_compat_launch(u8, u32);
extern int  uix_query_status(uix_status_t *);
extern int  uix_query_policy(uix_policy_t *);
extern int  uix_set_policy(const uix_policy_t *);
extern int  uix_rollback_policy(void);
extern int  uix_feed_usage(const uix_usage_req_t *);
extern int  uix_input_event(u32, u32);
extern int  uix_layout_apply(const uix_layout_req_t *);
extern int  uix_accessibility_probe(const uix_access_req_t *);
extern int  assistant_query_status(assistant_status_t *);
extern int  assistant_execute_intent(const assistant_intent_req_t *, assistant_decision_t *);
extern int  ai_privacy_get_policy(ai_privacy_policy_t *);
extern int  ai_privacy_set_policy(const ai_privacy_policy_t *);
extern int  fs_create(u32, u32, u32 *);
extern int  fs_read_meta(u32, fs_obj_t *);
extern int  fs_write_meta(u32, u32);
extern int  fs_checkpoint(void);
extern int  fs_recover(u32 *, u32 *);
extern int  fs_compact(void);
extern void fs_get_stats(fs_stats_t *);
extern int  usermode_exec(u32, u32, const usermode_exec_req_t *, usermode_exec_resp_t *);
extern int  usermode_exit(u32, u32);
extern int  usermode_suspend(u32, u32);
extern int  usermode_resume(u32, u32);
extern int  usermode_query_proc(u32, usermode_proc_info_t *);
extern void usermode_get_stats(usermode_stats_t *);

static int sc_ready = 0;

static void sc_copy_bytes(void *dst, const void *src, u32 len) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (u32 i = 0; i < len; i++) {
        d[i] = s[i];
    }
}

static int sc_read_ptr(const syscall_frame_t *frame, u32 ptr, void *dst, u32 len) {
    if (ptr == 0u || !dst) {
        return -1;
    }

    if (frame->caller_pid == 0u) {
        sc_copy_bytes(dst, (const void *)(unsigned long)ptr, len);
        return 0;
    }

    return copy_from_user(dst, (const void *)(unsigned long)ptr, len);
}

static int sc_write_ptr(const syscall_frame_t *frame, u32 ptr, const void *src, u32 len) {
    if (ptr == 0u || !src) {
        return -1;
    }

    if (frame->caller_pid == 0u) {
        sc_copy_bytes((void *)(unsigned long)ptr, src, len);
        return 0;
    }

    return copy_to_user((void *)(unsigned long)ptr, src, len);
}

void syscall_init(void) {
    sc_ready = 1;
}

int syscall_dispatch(syscall_frame_t *frame) {
    if (!frame) { return KUMUL_ERR_INVAL; }

    /* ABI version gate — closes fragmentation gap */
    if (frame->abi_version != KUMUL_ABI_VERSION) {
        audit_record(AUDIT_CAP_DENY, frame->caller_pid,
                     frame->syscall_num, frame->abi_version);
        return KUMUL_ERR_ABI;
    }

    /* Capability rights vary by syscall family. */
    u8 required_right = CAP_RIGHT_EXEC;
    u8 required_type = CAP_NULL;
    switch (frame->syscall_num) {
        case SYS_AUDIT_DUMP:
        case SYS_SESSION_LOAD:
            required_right = CAP_RIGHT_READ;
            break;
        case SYS_UPDATE_SLOT:
            if (frame->arg0 == UPDATE_QUERY_ACTIVE_SLOT ||
                frame->arg0 == UPDATE_QUERY_IMMUT_STATUS ||
                frame->arg0 == UPDATE_QUERY_MAINT_STATUS ||
                frame->arg0 == UPDATE_QUERY_MODULE_VERSION) {
                required_right = CAP_RIGHT_READ;
            } else {
                required_right = CAP_RIGHT_WRITE;
            }
            break;
        case SYS_ECOSYSTEM:
            if (frame->arg0 == ECOSYSTEM_SET_POLICY ||
                frame->arg0 == ECOSYSTEM_ROLLBACK_POLICY) {
                required_right = CAP_RIGHT_WRITE;
            } else {
                required_right = CAP_RIGHT_READ;
            }
            break;
        case SYS_DEVX:
            if (frame->arg0 == DEVX_QUERY_STATUS) {
                required_right = CAP_RIGHT_READ;
            } else {
                required_right = CAP_RIGHT_WRITE;
            }
            break;
        case SYS_UIX:
            if (frame->arg0 == UIX_QUERY_STATUS ||
                frame->arg0 == UIX_QUERY_POLICY) {
                required_right = CAP_RIGHT_READ;
            } else {
                required_right = CAP_RIGHT_WRITE;
            }
            break;
        case SYS_ASSISTANT:
            if (frame->arg0 == ASSISTANT_QUERY_STATUS) {
                required_right = CAP_RIGHT_READ;
            } else {
                required_right = CAP_RIGHT_WRITE;
            }
            break;
        case SYS_AI_PRIVACY:
            if (frame->arg0 == AI_PRIVACY_QUERY_POLICY) {
                required_right = CAP_RIGHT_READ;
            } else {
                required_right = CAP_RIGHT_WRITE;
            }
            break;
        case SYS_FS:
            if (frame->arg0 == FS_OP_CREATE ||
                frame->arg0 == FS_OP_CHECKPOINT ||
                frame->arg0 == FS_OP_COMPACT) {
                required_right = CAP_RIGHT_WRITE;
            } else {
                required_right = CAP_RIGHT_READ;
            }
            required_right = (frame->arg0 == FS_OP_WRITE_META) ? CAP_RIGHT_WRITE : required_right;
            break;
        case SYS_FS_SNAP:
            if (frame->arg0 == FS_OP_SNAPSHOT ||
                frame->arg0 == FS_OP_CLONE_SNAP ||
                frame->arg0 == FS_OP_FILE_KEY) {
                required_right = CAP_RIGHT_WRITE;
            } else {
                required_right = CAP_RIGHT_READ;
            }
            break;
        case SYS_MM_POLICY:
            required_right = (frame->arg0 == 0x01u) ? CAP_RIGHT_READ : CAP_RIGHT_WRITE;
            break;
        case SYS_NETSERV:
            if (frame->arg0 == NET_OP_RECV || frame->arg0 == NET_OP_STATS) {
                required_right = CAP_RIGHT_READ;
            } else {
                required_right = CAP_RIGHT_WRITE;
            }
            break;
        case SYS_AI_LEARN:
            if (frame->arg0 == AI_LEARN_OP_PREDICT || frame->arg0 == AI_LEARN_OP_NOTIF_QUERY
                || frame->arg0 == AI_LEARN_OP_STATS) {
                required_right = CAP_RIGHT_READ;
            } else {
                required_right = CAP_RIGHT_WRITE;
            }
            break;
        case SYS_HAL:
            if (frame->arg0 == HAL_OP_DEV_READ ||
                frame->arg0 == HAL_OP_STATS) {
                required_right = CAP_RIGHT_READ;
            } else {
                required_right = CAP_RIGHT_WRITE;
            }
            break;
        case SYS_USERMODE:
            required_type = CAP_USERMODE;
            if (frame->arg0 == USERMODE_OP_STATUS ||
                frame->arg0 == USERMODE_OP_INFO) {
                required_right = CAP_RIGHT_READ;
            } else if (frame->arg0 == USERMODE_OP_EXEC) {
                required_right = CAP_RIGHT_EXEC;
            } else {
                required_right = CAP_RIGHT_WRITE;
            }
            break;
        case SYS_COMPOSITOR:
        case SYS_SESSION_SAVE:
            required_right = CAP_RIGHT_WRITE;
            break;
        default:
            required_right = CAP_RIGHT_EXEC;
            break;
    }

    if ((required_type != CAP_NULL &&
         !cap_check_typed((int)frame->cap_index, frame->caller_pid, required_right, required_type)) ||
        (required_type == CAP_NULL &&
         !cap_check((int)frame->cap_index, frame->caller_pid, required_right))) {
        audit_record(AUDIT_CAP_DENY, frame->caller_pid,
                     frame->syscall_num, frame->cap_index);
        return KUMUL_ERR_NOCAP;
    }

    switch (frame->syscall_num) {

        case SYS_CAP_MINT: {
            int idx = cap_mint((u8)frame->arg0,  /* type   */
                               (u8)frame->arg1,  /* rights */
                               (u16)0xFFFF,      /* unlimited uses */
                               0, 0,
                               frame->caller_pid,
                               0xFFFFFFFF);      /* never expires */
            return (idx >= 0) ? idx : KUMUL_ERR_NOMEM;
        }

        case SYS_CAP_EXERCISE:
            return cap_exercise((int)frame->arg0, frame->caller_pid,
                                (u8)frame->arg1);

        case SYS_CAP_REVOKE:
            cap_revoke((int)frame->arg0, frame->caller_pid);
            return KUMUL_OK;

        case SYS_TASK_SPAWN: {
            u32 pid = sched_spawn((u8)frame->arg0, frame->arg1, frame->arg2);
            return (pid > 0) ? (int)pid : KUMUL_ERR_NOMEM;
        }

        case SYS_TASK_EXIT:
            sched_exit(frame->caller_pid);
            return KUMUL_OK;

        case SYS_TASK_BLOCK:
            sched_block(frame->caller_pid);
            return KUMUL_OK;

        case SYS_TASK_UNBLOCK:
            sched_unblock(frame->arg0);
            return KUMUL_OK;

        case SYS_AI_QUERY: {
            ai_feature_vec_t fv;
            ai_response_t out;
            int rc;

            if (sc_read_ptr(frame, frame->arg1, &fv, sizeof(fv)) != 0) {
                return KUMUL_ERR_INVAL;
            }

            rc = ai_infer_query((u8)frame->arg0, &fv, &out, frame->caller_pid);
            if (rc != 0) {
                return rc;
            }

            if (sc_write_ptr(frame, frame->arg2, &out, sizeof(out)) != 0) {
                return KUMUL_ERR_INVAL;
            }
            return KUMUL_OK;
        }

        case SYS_SESSION_SAVE:
            /* arg0 = session_id, arg1 = app_hash, arg2 = state_hash */
            return session_save(frame->arg0, frame->caller_pid,
                                frame->arg1, frame->arg2,
                                audit_tick());

        case SYS_SESSION_LOAD: {
            /* arg0 = session_id, arg1 = out session_blob_t* */
            session_blob_t out;
            int rc = session_load(frame->arg0, frame->caller_pid, &out);
            if (rc != 0) {
                return rc;
            }
            return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                ? KUMUL_OK
                : KUMUL_ERR_INVAL;
        }

        case SYS_UPDATE_SLOT:
            if (frame->arg0 == UPDATE_QUERY_ACTIVE_SLOT) {
                u32 out = (u32)update_active_slot();
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK
                    : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UPDATE_QUERY_IMMUT_STATUS) {
                immutfs_stats_t stats_out;
                immutfs_event_t event_out;

                if (update_query_immut_status(&stats_out, &event_out) != 0) {
                    return KUMUL_ERR_INVAL;
                }

                if (sc_write_ptr(frame, frame->arg1, &stats_out, sizeof(stats_out)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg2, &event_out, sizeof(event_out)) == 0)
                    ? KUMUL_OK
                    : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UPDATE_QUERY_MAINT_STATUS) {
                update_maint_status_t out;
                if (update_query_maint_status(&out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK
                    : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UPDATE_APPLY_BACKGROUND_PATCH) {
                update_patch_req_t req;
                update_patch_result_t out;
                if (sc_read_ptr(frame, frame->arg1, &req, sizeof(req)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                if (update_apply_background_patch(&req, &out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg2, &out, sizeof(out)) == 0)
                    ? KUMUL_OK
                    : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UPDATE_ROLLBACK_MODULE) {
                return (update_rollback_module(frame->arg1) == 0)
                    ? KUMUL_OK
                    : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UPDATE_QUERY_MODULE_VERSION) {
                u32 out = 0u;
                if (update_query_module_version(frame->arg1, &out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg2, &out, sizeof(out)) == 0)
                    ? KUMUL_OK
                    : KUMUL_ERR_INVAL;
            }

            return KUMUL_ERR_INVAL;

        case SYS_IPC_SEND: {
            ipc_msg_t msg;
            ipc_resp_t resp;
            int rc;
            if (sc_read_ptr(frame, frame->arg0, &msg, sizeof(msg)) != 0) {
                return KUMUL_ERR_INVAL;
            }
            rc = ipc_send(&msg, &resp);
            if (rc != KUMUL_OK) {
                return rc;
            }
            return (sc_write_ptr(frame, frame->arg1, &resp, sizeof(resp)) == 0)
                ? KUMUL_OK
                : KUMUL_ERR_INVAL;
        }

        case SYS_IPC_RECV: {
            ipc_msg_t msg_out;
            int rc = ipc_recv(&msg_out);
            if (rc != KUMUL_OK) {
                return rc;
            }
            return (sc_write_ptr(frame, frame->arg0, &msg_out, sizeof(msg_out)) == 0)
                ? KUMUL_OK
                : KUMUL_ERR_INVAL;
        }

        case SYS_ECOSYSTEM:
            if (frame->arg0 == ECOSYSTEM_QUERY_STATUS) {
                ecosystem_status_t out;
                if (ecosystem_query_status(&out) != 0)
                    return KUMUL_ERR_INVAL;
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK
                    : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == ECOSYSTEM_QUERY_POLICY) {
                ecosystem_policy_t out;
                if (ecosystem_query_policy(&out) != 0)
                    return KUMUL_ERR_INVAL;
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK
                    : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == ECOSYSTEM_SET_POLICY) {
                ecosystem_policy_t in;
                if (sc_read_ptr(frame, frame->arg1, &in, sizeof(in)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (ecosystem_set_policy(&in) == 0)
                    ? KUMUL_OK
                    : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == ECOSYSTEM_ROLLBACK_POLICY) {
                return (ecosystem_rollback_policy() == 0)
                    ? KUMUL_OK
                    : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        case SYS_DEVX:
            if (frame->arg0 == DEVX_QUERY_STATUS) {
                devx_status_t out;
                if (devx_query_status(&out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == DEVX_OP_PKG_INSTALL ||
                frame->arg0 == DEVX_OP_PKG_UPDATE) {
                devx_pkg_req_t req;
                if (sc_read_ptr(frame, frame->arg1, &req, sizeof(req)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                if (frame->arg0 == DEVX_OP_PKG_INSTALL) {
                    return (devx_pkg_install(req.pkg_id, req.version, req.manifest_hash) == 0)
                        ? KUMUL_OK : KUMUL_ERR_INVAL;
                }
                return (devx_pkg_update(req.pkg_id, req.version, req.manifest_hash) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == DEVX_OP_PKG_REMOVE) {
                u32 pkg_id = frame->arg1;
                return (devx_pkg_remove(pkg_id) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == DEVX_OP_API_REGISTER ||
                frame->arg0 == DEVX_OP_API_CALL) {
                devx_api_req_t req;
                if (sc_read_ptr(frame, frame->arg1, &req, sizeof(req)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                if (frame->arg0 == DEVX_OP_API_REGISTER) {
                    return (devx_api_register(req.api_id, req.ver_major, req.ver_minor) == 0)
                        ? KUMUL_OK : KUMUL_ERR_INVAL;
                }
                return (devx_api_call(req.api_id, req.ver_major) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == DEVX_OP_COMPAT_LAUNCH) {
                devx_compat_req_t req;
                if (sc_read_ptr(frame, frame->arg1, &req, sizeof(req)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (devx_compat_launch(req.target, req.app_hash) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        case SYS_UIX:
            if (frame->arg0 == UIX_QUERY_STATUS) {
                uix_status_t out;
                if (uix_query_status(&out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UIX_QUERY_POLICY) {
                uix_policy_t out;
                if (uix_query_policy(&out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UIX_SET_POLICY) {
                uix_policy_t in;
                if (sc_read_ptr(frame, frame->arg1, &in, sizeof(in)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (uix_set_policy(&in) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UIX_ROLLBACK_POLICY) {
                return (uix_rollback_policy() == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UIX_FEED_USAGE) {
                uix_usage_req_t req;
                if (sc_read_ptr(frame, frame->arg1, &req, sizeof(req)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (uix_feed_usage(&req) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UIX_INPUT_EVENT) {
                uix_input_req_t req;
                if (sc_read_ptr(frame, frame->arg1, &req, sizeof(req)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (uix_input_event(req.modality, req.intent_hash) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UIX_LAYOUT_APPLY) {
                uix_layout_req_t req;
                if (sc_read_ptr(frame, frame->arg1, &req, sizeof(req)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (uix_layout_apply(&req) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == UIX_ACCESSIBILITY_PROBE) {
                uix_access_req_t req;
                if (sc_read_ptr(frame, frame->arg1, &req, sizeof(req)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (uix_accessibility_probe(&req) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        case SYS_ASSISTANT:
            if (frame->arg0 == ASSISTANT_QUERY_STATUS) {
                assistant_status_t out;
                if (assistant_query_status(&out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == ASSISTANT_EXEC_INTENT) {
                assistant_intent_req_t req;
                assistant_decision_t out;
                int rc;
                if (sc_read_ptr(frame, frame->arg1, &req, sizeof(req)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                rc = assistant_execute_intent(&req, &out);
                if (sc_write_ptr(frame, frame->arg2, &out, sizeof(out)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (rc == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        case SYS_AI_PRIVACY:
            if (frame->arg0 == AI_PRIVACY_QUERY_POLICY) {
                ai_privacy_policy_t out;
                if (ai_privacy_get_policy(&out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == AI_PRIVACY_SET_POLICY) {
                ai_privacy_policy_t in;
                if (sc_read_ptr(frame, frame->arg1, &in, sizeof(in)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (ai_privacy_set_policy(&in) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        case SYS_FS:
            if (frame->arg0 == FS_OP_CREATE) {
                u32 out_id = 0u;
                u32 parent_id = frame->arg2;
                if (fs_create(parent_id, 0u, &out_id) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg1, &out_id, sizeof(out_id)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == FS_OP_READ_META) {
                u32 obj_id = frame->arg2;
                fs_obj_t out;
                if (fs_read_meta(obj_id, &out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == FS_OP_WRITE_META) {
                u32 obj_id = frame->arg1;
                u32 size_hint = frame->arg2;
                return (fs_write_meta(obj_id, size_hint) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == FS_OP_STATS) {
                fs_stats_t out;
                fs_get_stats(&out);
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == FS_OP_CHECKPOINT) {
                return (fs_checkpoint() == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == FS_OP_RECOVER) {
                u32 replay_applied_out = 0u;
                u32 rejected_tail_out = 0u;
                int rc = fs_recover(&replay_applied_out, &rejected_tail_out);
                if (sc_write_ptr(frame, frame->arg1, &replay_applied_out, sizeof(replay_applied_out)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                if (sc_write_ptr(frame, frame->arg2, &rejected_tail_out, sizeof(rejected_tail_out)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (rc == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }

            if (frame->arg0 == FS_OP_COMPACT) {
                return (fs_compact() == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        case SYS_FS_SNAP:
            if (frame->arg0 == FS_OP_SNAPSHOT) {
                u32 out_snap = 0u;
                if (fs_snap_create(frame->arg2, &out_snap) != 0) { return KUMUL_ERR_INVAL; }
                return (sc_write_ptr(frame, frame->arg1, &out_snap, sizeof(out_snap)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == FS_OP_CLONE_SNAP) {
                u32 out_snap = 0u;
                if (fs_snap_clone(frame->arg2, &out_snap) != 0) { return KUMUL_ERR_INVAL; }
                return (sc_write_ptr(frame, frame->arg1, &out_snap, sizeof(out_snap)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == FS_OP_MERKLE_VERIFY) {
                return (fs_snap_merkle_verify(frame->arg1) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == FS_OP_FILE_KEY) {
                u32 key_id = 0u;
                if (fs_snap_alloc_file_key(frame->arg2, &key_id) != 0) { return KUMUL_ERR_INVAL; }
                return (sc_write_ptr(frame, frame->arg1, &key_id, sizeof(key_id)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        case SYS_MM_POLICY:
            if (frame->arg0 == 0x01u) { /* MMPOL_STATS */
                mm_policy_stats_t out;
                mm_policy_get_stats(&out);
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == 0x02u) { /* SET_PRESSURE */
                mm_policy_set_pressure(frame->arg1);
                return KUMUL_OK;
            }
            if (frame->arg0 == 0x03u) { /* CHECK_GUARD */
                return mm_policy_check_guard(frame->arg1);
            }
            if (frame->arg0 == 0x04u) { /* CHECK_WX */
                return mm_policy_check_wx((u8)frame->arg1);
            }
            return KUMUL_ERR_INVAL;

        case SYS_NETSERV:
            if (frame->arg0 == NET_OP_OPEN_FLOW) {
                u32 out_fid = 0u;
                if (netserv_open_flow(frame->cap_index, &out_fid) != 0) {
                    return KUMUL_ERR_NOCAP;
                }
                return (sc_write_ptr(frame, frame->arg1, &out_fid, sizeof(out_fid)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == NET_OP_CLOSE_FLOW) {
                return (netserv_close_flow(frame->arg1) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == NET_OP_SEND) {
                return (netserv_send(frame->arg1, frame->arg2) == 0) ? KUMUL_OK : KUMUL_ERR_NOMEM;
            }
            if (frame->arg0 == NET_OP_RECV) {
                u32 out_data = 0u;
                if (netserv_recv(frame->arg2, &out_data) != 0) {
                    return KUMUL_ERR_NOENT;
                }
                return (sc_write_ptr(frame, frame->arg1, &out_data, sizeof(out_data)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == NET_OP_STATS) {
                netserv_stats_t out;
                netserv_get_stats(&out);
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        case SYS_AI_LEARN:
            if (frame->arg0 == AI_LEARN_OP_RECORD) {
                return (ai_learn_record_launch(frame->arg1) == 0) ? KUMUL_OK : KUMUL_ERR_NOCAP;
            }
            if (frame->arg0 == AI_LEARN_OP_PREDICT) {
                u32 out = 0u;
                if (ai_learn_predict_next(frame->arg2, &out) != 0) {
                    return KUMUL_ERR_NOENT;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == AI_LEARN_OP_SET_OPTOUT) {
                return (ai_learn_set_optout(frame->arg1, frame->arg2) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == AI_LEARN_OP_NOTIF_QUERY) {
                u32 out = 0u;
                if (ai_learn_notify_adjust(&out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == AI_LEARN_OP_STATS) {
                ai_learn_stats_t out;
                ai_learn_get_stats(&out);
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        case SYS_HAL:
            if (frame->arg0 == HAL_OP_DEV_OPEN) {
                u32 out_handle = 0u;
                if (hal_device_open(frame->arg2, frame->caller_pid, frame->cap_index, &out_handle) != 0) {
                    return KUMUL_ERR_NOCAP;
                }
                return (sc_write_ptr(frame, frame->arg1, &out_handle, sizeof(out_handle)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_NOCAP;
            }
            if (frame->arg0 == HAL_OP_DEV_READ) {
                u32 data = 0u;
                if (hal_device_read(frame->arg1, &data, 4u,
                                    frame->caller_pid, frame->cap_index) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg2, &data, sizeof(data)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == HAL_OP_DEV_WRITE) {
                u32 data = 0u;
                if (sc_read_ptr(frame, frame->arg2, &data, sizeof(data)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (hal_device_write(frame->arg1, &data, 4u,
                                         frame->caller_pid, frame->cap_index) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == HAL_OP_DEV_IOCTL) {
                return (hal_device_ioctl(frame->arg1, frame->arg2, (void *)0,
                                         frame->caller_pid, frame->cap_index) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == HAL_OP_IRQ_REGISTER) {
                return (hal_irq_register(frame->arg1, (hal_irq_handler_t)0, (void *)0,
                                         frame->caller_pid, frame->cap_index) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == HAL_OP_TIMER_TICK) {
                hal_timer_tick();
                return KUMUL_OK;
            }
            if (frame->arg0 == HAL_OP_SLEEP_MS) {
                return (hal_sleep_ms(frame->arg1) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == HAL_OP_DMA_ALLOC) {
                hal_dma_buffer_t out;
                if (hal_dma_alloc(frame->arg2, &out) != 0) {
                    return KUMUL_ERR_NOMEM;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == HAL_OP_DMA_FREE) {
                return (hal_dma_free(frame->arg1) == 0) ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == HAL_OP_STATS) {
                hal_stats_t out;
                hal_get_stats(&out);
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        case SYS_USERMODE:
            if (frame->arg0 == USERMODE_OP_EXEC) {
                usermode_exec_req_t req;
                usermode_exec_resp_t out;
                if (sc_read_ptr(frame, frame->arg1, &req, sizeof(req)) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                if (usermode_exec(frame->caller_pid, frame->cap_index, &req, &out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg2, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == USERMODE_OP_STATUS) {
                usermode_stats_t out;
                usermode_get_stats(&out);
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == USERMODE_OP_EXIT) {
                return (usermode_exit(frame->caller_pid, frame->arg1) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == USERMODE_OP_SUSPEND) {
                return (usermode_suspend(frame->caller_pid, frame->arg1) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == USERMODE_OP_RESUME) {
                return (usermode_resume(frame->caller_pid, frame->arg1) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            if (frame->arg0 == USERMODE_OP_INFO) {
                usermode_proc_info_t out;
                if (usermode_query_proc(frame->arg2, &out) != 0) {
                    return KUMUL_ERR_INVAL;
                }
                return (sc_write_ptr(frame, frame->arg1, &out, sizeof(out)) == 0)
                    ? KUMUL_OK : KUMUL_ERR_INVAL;
            }
            return KUMUL_ERR_INVAL;

        default:
            return KUMUL_ERR_INVAL;
    }
}

/* ── VGA dump ────────────────────────────────────────────────────────────── */
#define SC2_VGA   ((volatile unsigned short *) 0xB8000)
#define SC2_W     80
#define SC2_H     25
#define SC2_CLR   0x07

static int sc2_row = 0, sc2_col = 0;
void syscall_set_cursor(int r, int c) { sc2_row = r; sc2_col = c; }

static void sc2_putc(char c) {
    if (c == '\n') { sc2_col = 0; sc2_row++; }
    else {
        SC2_VGA[sc2_row * SC2_W + sc2_col] =
            (unsigned short)((SC2_CLR << 8) | (unsigned char) c);
        if (++sc2_col >= SC2_W) { sc2_col = 0; sc2_row++; }
    }
    if (sc2_row >= SC2_H) { sc2_row = 0; }
}
static void sc2_str(const char *s) { for (; *s; s++) sc2_putc(*s); }
static void sc2_hex(u32 v) {
    const char *d = "0123456789ABCDEF";
    sc2_putc('0'); sc2_putc('x');
    for (int sh = 28; sh >= 0; sh -= 4) sc2_putc(d[(v >> sh) & 0xF]);
}

void syscall_dump(void) {
    sc2_str("=== KUMUL CAPABILITY ABI ===\n");
    sc2_str("  Version : "); sc2_hex(KUMUL_ABI_VERSION); sc2_str("\n");
    sc2_str("  SYS_MEM_MAP       "); sc2_hex(SYS_MEM_MAP);      sc2_str("\n");
    sc2_str("  SYS_CAP_MINT      "); sc2_hex(SYS_CAP_MINT);     sc2_str("\n");
    sc2_str("  SYS_TASK_SPAWN    "); sc2_hex(SYS_TASK_SPAWN);   sc2_str("\n");
    sc2_str("  SYS_AI_QUERY      "); sc2_hex(SYS_AI_QUERY);     sc2_str("\n");
    sc2_str("  SYS_UPDATE_SLOT   "); sc2_hex(SYS_UPDATE_SLOT);  sc2_str("\n");
    sc2_str("  SYS_COMPOSITOR    "); sc2_hex(SYS_COMPOSITOR);   sc2_str("\n");
    sc2_str("  SYS_HW_PROBE      "); sc2_hex(SYS_HW_PROBE);     sc2_str("\n");
    sc2_str("  SYS_SESSION_SAVE  "); sc2_hex(SYS_SESSION_SAVE); sc2_str("\n");
    sc2_str("  SYS_ASSISTANT     "); sc2_hex(SYS_ASSISTANT);    sc2_str("\n");
    sc2_str("  SYS_AI_PRIVACY    "); sc2_hex(SYS_AI_PRIVACY);   sc2_str("\n");
    sc2_str("  SYS_FS            "); sc2_hex(SYS_FS);           sc2_str("\n");
    sc2_str("  SYS_FS_SNAP       "); sc2_hex(SYS_FS_SNAP);      sc2_str("\n");
    sc2_str("  SYS_MM_POLICY     "); sc2_hex(SYS_MM_POLICY);    sc2_str("\n");
    sc2_str("  SYS_NETSERV       "); sc2_hex(SYS_NETSERV);      sc2_str("\n");
    sc2_str("  SYS_AI_LEARN      "); sc2_hex(SYS_AI_LEARN);     sc2_str("\n");
    sc2_str("  SYS_HAL           "); sc2_hex(SYS_HAL);          sc2_str("\n");
    sc2_str("  SYS_USERMODE      "); sc2_hex(SYS_USERMODE);     sc2_str("\n");
}
