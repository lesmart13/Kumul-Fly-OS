/*
 * ai_security.h — Online anomaly scoring and response tiering
 */

#ifndef AI_SECURITY_H
#define AI_SECURITY_H

#include "types.h"
#include "ipc.h"

#define AI_SEC_TIER_OBSERVE  0
#define AI_SEC_TIER_THROTTLE 1
#define AI_SEC_TIER_CONTAIN  2

#define AI_SEC_POLICY_BALANCED 0
#define AI_SEC_POLICY_REPLAY   1
#define AI_SEC_POLICY_AUTHFAIL 2
#define AI_SEC_POLICY_PAYLOAD  3

typedef struct {
    u8 score;
    u8 tier;
    u8 policy_class;
    u8 _pad;
    u32 scope_mask;
    u32 replay_count;
    u32 authfail_count;
    u32 bad_payload_count;
} ai_security_result_t;

typedef struct {
    u32 observe_actions;
    u32 throttle_actions;
    u32 contain_actions;
    u32 decay_to_throttle;
    u32 decay_to_observe;
    u32 scope_session_actions;
    u32 scope_update_actions;
    u32 scope_all_actions;
    u32 adaptive_window_raise;
    u32 adaptive_window_lower;
} ai_security_stats_t;

void ai_security_init(void);
void ai_security_analyze_ipc(const ipc_stats_t *st, ai_security_result_t *out, u32 caller_pid);
void ai_security_apply_tier(u32 caller_pid, u8 tier);
void ai_security_apply_tier_scoped(u32 caller_pid, u8 tier, u32 endpoint_scope_mask);
void ai_security_apply_tier_policy(u32 caller_pid, u8 tier, u32 endpoint_scope_mask, u8 policy_class);
void ai_security_feedback(u32 caller_pid, u8 score);
void ai_security_get_stats(ai_security_stats_t *out);

#endif /* AI_SECURITY_H */
