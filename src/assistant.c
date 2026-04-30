/*
 * assistant.c — M9 OS-level assistant core service
 */

#include "assistant.h"
#include "audit.h"
#include "ai_privacy.h"
#include "update.h"

static assistant_status_t assistant_stats;

void assistant_init(void) {
    assistant_stats.checks = 0;
    assistant_stats.approved = 0;
    assistant_stats.denied = 0;
    assistant_stats.dry_runs = 0;
    assistant_stats.executed = 0;
}

int assistant_query_status(assistant_status_t *out) {
    if (!out) {
        return -1;
    }
    *out = assistant_stats;
    return 0;
}

int assistant_execute_intent(const assistant_intent_req_t *req, assistant_decision_t *out) {
    update_maint_status_t maint;

    if (!req || !out) {
        return -1;
    }

    out->policy = ASSISTANT_POLICY_DENY;
    out->reason = ASSISTANT_REASON_UNKNOWN_INTENT;
    out->confidence = 0;
    out->dry_run = req->dry_run ? 1u : 0u;
    out->executed = 0;

    assistant_stats.checks++;

    if (ai_privacy_check(AI_PRIV_DOMAIN_ASSISTANT, 0u) != 0) {
        out->reason = ASSISTANT_REASON_PRIVACY_DENY;
        assistant_stats.denied++;
        audit_record(AUDIT_ASSISTANT, 0, req->intent_id, 0x50525659u); /* PRVY */
        return -1;
    }

    if (req->intent_id == ASSISTANT_INTENT_UPDATE_SUMMARY) {
        out->policy = ASSISTANT_POLICY_ALLOW;
        out->reason = req->dry_run ? ASSISTANT_REASON_DRY_RUN : ASSISTANT_REASON_ALLOWED;
        out->confidence = 220u;

        if (req->dry_run) {
            assistant_stats.dry_runs++;
        } else {
            if (update_query_maint_status(&maint) != 0) {
                out->policy = ASSISTANT_POLICY_DENY;
                out->reason = ASSISTANT_REASON_EXEC_FAIL;
                out->confidence = 80u;
                assistant_stats.denied++;
                audit_record(AUDIT_ASSISTANT, 0, req->intent_id, 0x44454E59u); /* DENY */
                return -1;
            }
            out->executed = 1u;
            assistant_stats.executed++;
        }

        assistant_stats.approved++;
        audit_record(AUDIT_ASSISTANT, 0, req->intent_id,
                     req->dry_run ? 0x4452594Eu : 0x414C4C57u); /* DRYN / ALLW */
        return 0;
    }

    if (req->intent_id == ASSISTANT_INTENT_ROLLBACK_MODULE) {
        out->policy = ASSISTANT_POLICY_ALLOW;
        out->reason = req->dry_run ? ASSISTANT_REASON_DRY_RUN : ASSISTANT_REASON_ALLOWED;
        out->confidence = 200u;

        if (req->dry_run) {
            assistant_stats.dry_runs++;
        } else {
            if (update_rollback_module(req->target_id) != 0) {
                out->policy = ASSISTANT_POLICY_DENY;
                out->reason = ASSISTANT_REASON_EXEC_FAIL;
                out->confidence = 70u;
                assistant_stats.denied++;
                audit_record(AUDIT_ASSISTANT, 0, req->intent_id, 0x45525246u); /* ERRF */
                return -1;
            }
            out->executed = 1u;
            assistant_stats.executed++;
        }

        assistant_stats.approved++;
        audit_record(AUDIT_ASSISTANT, 0, req->intent_id,
                     req->dry_run ? 0x4452594Eu : 0x52424B4Du); /* DRYN / RBKM */
        return 0;
    }

    if (req->intent_id == ASSISTANT_INTENT_DEBUG_DIAG) {
        out->policy = ASSISTANT_POLICY_DENY;
        out->reason = ASSISTANT_REASON_PRIVILEGED_DENY;
        out->confidence = 250u;
        assistant_stats.denied++;
        audit_record(AUDIT_ASSISTANT, 0, req->intent_id, 0x50524956u); /* PRIV */
        return -1;
    }

    assistant_stats.denied++;
    audit_record(AUDIT_ASSISTANT, 0, req->intent_id, 0x554E4B4Eu); /* UNKN */
    return -1;
}
