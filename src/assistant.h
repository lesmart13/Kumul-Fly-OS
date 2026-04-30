/*
 * assistant.h — M9 OS-level assistant core service
 */

#ifndef ASSISTANT_H
#define ASSISTANT_H

#include "types.h"

#define ASSISTANT_QUERY_STATUS 0x01
#define ASSISTANT_EXEC_INTENT  0x10

#define ASSISTANT_INTENT_UPDATE_SUMMARY   0x01
#define ASSISTANT_INTENT_ROLLBACK_MODULE  0x02
#define ASSISTANT_INTENT_DEBUG_DIAG       0x03

#define ASSISTANT_POLICY_ALLOW 1u
#define ASSISTANT_POLICY_DENY  0u

#define ASSISTANT_REASON_ALLOWED         0x00
#define ASSISTANT_REASON_DRY_RUN         0x01
#define ASSISTANT_REASON_UNKNOWN_INTENT  0x02
#define ASSISTANT_REASON_PRIVILEGED_DENY 0x03
#define ASSISTANT_REASON_EXEC_FAIL       0x04
#define ASSISTANT_REASON_PRIVACY_DENY    0x05

typedef struct {
    u32 intent_id;
    u32 target_id;
    u32 dry_run;
} assistant_intent_req_t;

typedef struct {
    u32 policy;
    u32 reason;
    u32 confidence;
    u32 dry_run;
    u32 executed;
} assistant_decision_t;

typedef struct {
    u32 checks;
    u32 approved;
    u32 denied;
    u32 dry_runs;
    u32 executed;
} assistant_status_t;

void assistant_init(void);
int assistant_query_status(assistant_status_t *out);
int assistant_execute_intent(const assistant_intent_req_t *req, assistant_decision_t *out);

#endif /* ASSISTANT_H */
