/*
 * ai_security.c — Lightweight online anomaly scoring for IPC behavior.
 */

#include "ai_security.h"
#include "audit.h"

#define AI_SEC_PID_SLOTS 16
#define AI_SEC_STABLE_SCORE_MAX 2

typedef struct {
    u32 pid;
    u8 active;
    u8 tier;
    u8 policy_class;
    u8 stable_ticks;
    u8 offense_streak;
    u8 decay_window_extra;
    u8 _pad;
} ai_sec_pid_state_t;

static ai_security_stats_t ai_sec_stats;
static ai_sec_pid_state_t ai_sec_states[AI_SEC_PID_SLOTS];

static u8 clamp_u8(u32 v) {
    return (v > 255u) ? 255u : (u8)v;
}

static u8 ai_security_pick_tier(u8 score, u8 policy_class) {
    u8 throttle_at = 8;
    u8 contain_at = 15;

    if (policy_class == AI_SEC_POLICY_REPLAY) {
        throttle_at = 10;
        contain_at = 20;
    } else if (policy_class == AI_SEC_POLICY_AUTHFAIL) {
        throttle_at = 6;
        contain_at = 12;
    } else if (policy_class == AI_SEC_POLICY_PAYLOAD) {
        throttle_at = 8;
        contain_at = 14;
    }

    if (score >= contain_at) {
        return AI_SEC_TIER_CONTAIN;
    }
    if (score >= throttle_at) {
        return AI_SEC_TIER_THROTTLE;
    }
    return AI_SEC_TIER_OBSERVE;
}

static u8 ai_security_decay_window(u8 policy_class, u8 current_tier) {
    if (current_tier >= AI_SEC_TIER_CONTAIN) {
        if (policy_class == AI_SEC_POLICY_REPLAY) {
            return 3;
        }
        if (policy_class == AI_SEC_POLICY_PAYLOAD) {
            return 2;
        }
        return 1;
    }

    if (current_tier >= AI_SEC_TIER_THROTTLE) {
        if (policy_class == AI_SEC_POLICY_REPLAY) {
            return 2;
        }
        return 1;
    }

    return 1;
}

static u8 ai_security_max_window_extra(u8 policy_class) {
    if (policy_class == AI_SEC_POLICY_REPLAY) {
        return 2;
    }
    /* Authfail, Payload, Balanced all max at +1 */
    return 1;
}

void ai_security_init(void) {
    ai_sec_stats.observe_actions = 0;
    ai_sec_stats.throttle_actions = 0;
    ai_sec_stats.contain_actions = 0;
    ai_sec_stats.decay_to_throttle = 0;
    ai_sec_stats.decay_to_observe = 0;
    ai_sec_stats.scope_session_actions = 0;
    ai_sec_stats.scope_update_actions = 0;
    ai_sec_stats.scope_all_actions = 0;
    ai_sec_stats.adaptive_window_raise = 0;
    ai_sec_stats.adaptive_window_lower = 0;

    for (u32 i = 0; i < AI_SEC_PID_SLOTS; i++) {
        ai_sec_states[i].pid = 0;
        ai_sec_states[i].active = 0;
        ai_sec_states[i].tier = AI_SEC_TIER_OBSERVE;
        ai_sec_states[i].policy_class = AI_SEC_POLICY_BALANCED;
        ai_sec_states[i].stable_ticks = 0;
        ai_sec_states[i].offense_streak = 0;
        ai_sec_states[i].decay_window_extra = 0;
        ai_sec_states[i]._pad = 0;
    }
}

static ai_sec_pid_state_t *ai_sec_find_or_alloc(u32 pid) {
    int free_idx = -1;

    for (int i = 0; i < AI_SEC_PID_SLOTS; i++) {
        if (ai_sec_states[i].active && ai_sec_states[i].pid == pid) {
            return &ai_sec_states[i];
        }
        if (!ai_sec_states[i].active && free_idx < 0) {
            free_idx = i;
        }
    }

    if (free_idx < 0) {
        free_idx = (int)(pid % AI_SEC_PID_SLOTS);
    }
    ai_sec_states[free_idx].pid = pid;
    ai_sec_states[free_idx].active = 1;
    ai_sec_states[free_idx].tier = AI_SEC_TIER_OBSERVE;
    ai_sec_states[free_idx].policy_class = AI_SEC_POLICY_BALANCED;
    ai_sec_states[free_idx].stable_ticks = 0;
    ai_sec_states[free_idx].offense_streak = 0;
    ai_sec_states[free_idx].decay_window_extra = 0;
    ai_sec_states[free_idx]._pad = 0;
    return &ai_sec_states[free_idx];
}

static void ai_security_program_controls(u32 caller_pid, u8 tier, u32 endpoint_scope_mask) {
    if (tier >= AI_SEC_TIER_CONTAIN) {
        ipc_ai_set_throttle(caller_pid, 0);
        ipc_ai_set_contain(caller_pid, 1, endpoint_scope_mask);
    } else if (tier >= AI_SEC_TIER_THROTTLE) {
        ipc_ai_set_contain(caller_pid, 0, IPC_AI_SCOPE_ALL);
        ipc_ai_set_throttle(caller_pid, 1);
    } else {
        ipc_ai_set_contain(caller_pid, 0, IPC_AI_SCOPE_ALL);
        ipc_ai_set_throttle(caller_pid, 0);
    }
}

static void ai_security_select_scope(const ai_security_result_t *local,
                                     u32 *scope_mask,
                                     u8 *policy_class)
{
    if (!local || !scope_mask || !policy_class) {
        return;
    }

    if (local->authfail_count > local->replay_count &&
        local->authfail_count >= local->bad_payload_count)
    {
        *scope_mask = IPC_AI_SCOPE_SESSION;
        *policy_class = AI_SEC_POLICY_AUTHFAIL;
        return;
    }

    if (local->replay_count > local->authfail_count &&
        local->replay_count >= local->bad_payload_count)
    {
        *scope_mask = IPC_AI_SCOPE_UPDATE;
        *policy_class = AI_SEC_POLICY_REPLAY;
        return;
    }

    if (local->bad_payload_count > local->authfail_count &&
        local->bad_payload_count > local->replay_count)
    {
        *scope_mask = IPC_AI_SCOPE_ALL;
        *policy_class = AI_SEC_POLICY_PAYLOAD;
        return;
    }

    *scope_mask = IPC_AI_SCOPE_ALL;
    *policy_class = AI_SEC_POLICY_BALANCED;
}

void ai_security_analyze_ipc(const ipc_stats_t *st, ai_security_result_t *out, u32 caller_pid) {
    ai_security_result_t local;
    u32 weighted;

    if (!st || !out) {
        return;
    }

    local.replay_count = st->reason_counts[IPC_AUDIT_REPLAY];
    local.authfail_count = st->reason_counts[IPC_AUDIT_AUTH_FAIL];
    local.bad_payload_count = st->reason_counts[IPC_AUDIT_BAD_PAYLOAD];

    /*
     * Weighted risk heuristic:
     * replay = 3, authfail = 5, bad payload = 4.
     */
    weighted = (local.replay_count * 3u)
        + (local.authfail_count * 5u)
        + (local.bad_payload_count * 4u);
    local.score = clamp_u8(weighted);

    local.tier = AI_SEC_TIER_OBSERVE;
    local._pad = 0;
    local.scope_mask = IPC_AI_SCOPE_ALL;
    local.policy_class = AI_SEC_POLICY_BALANCED;
    ai_security_select_scope(&local, &local.scope_mask, &local.policy_class);
    local.tier = ai_security_pick_tier(local.score, local.policy_class);

    *out = local;

    audit_record(AUDIT_AI_SECURITY,
                 caller_pid,
                 0,
                 ((u32)local.score << 8) | (u32)local.tier);
}

void ai_security_apply_tier(u32 caller_pid, u8 tier) {
    ai_security_apply_tier_policy(caller_pid, tier, IPC_AI_SCOPE_ALL, AI_SEC_POLICY_BALANCED);
}

void ai_security_apply_tier_scoped(u32 caller_pid, u8 tier, u32 endpoint_scope_mask) {
    ai_security_apply_tier_policy(caller_pid, tier, endpoint_scope_mask, AI_SEC_POLICY_BALANCED);
}

void ai_security_apply_tier_policy(u32 caller_pid, u8 tier, u32 endpoint_scope_mask, u8 policy_class) {
    ai_sec_pid_state_t *state;
    u8 max_window_extra;

    state = ai_sec_find_or_alloc(caller_pid);
    if (state) {
        state->tier = tier;
        state->policy_class = policy_class;
        state->stable_ticks = 0;

        if (tier >= AI_SEC_TIER_THROTTLE) {
            if (state->offense_streak < 255) {
                state->offense_streak++;
            }
            max_window_extra = ai_security_max_window_extra(policy_class);
            if (state->offense_streak >= 2 && state->decay_window_extra < max_window_extra) {
                state->decay_window_extra++;
                ai_sec_stats.adaptive_window_raise++;
            }
        } else {
            state->offense_streak = 0;
            if (state->decay_window_extra > 0) {
                state->decay_window_extra--;
                ai_sec_stats.adaptive_window_lower++;
            }
        }
    }

    if (endpoint_scope_mask == IPC_AI_SCOPE_SESSION) {
        ai_sec_stats.scope_session_actions++;
    } else if (endpoint_scope_mask == IPC_AI_SCOPE_UPDATE) {
        ai_sec_stats.scope_update_actions++;
    } else {
        ai_sec_stats.scope_all_actions++;
    }

    if (tier >= AI_SEC_TIER_CONTAIN) {
        ai_security_program_controls(caller_pid, AI_SEC_TIER_CONTAIN, endpoint_scope_mask);
        ai_sec_stats.contain_actions++;
    } else if (tier >= AI_SEC_TIER_THROTTLE) {
        ai_security_program_controls(caller_pid, AI_SEC_TIER_THROTTLE, endpoint_scope_mask);
        ai_sec_stats.throttle_actions++;
    } else {
        ai_security_program_controls(caller_pid, AI_SEC_TIER_OBSERVE, endpoint_scope_mask);
        ai_sec_stats.observe_actions++;
    }

    audit_record(AUDIT_AI_SECURITY,
                 caller_pid,
                 0,
                 (0xA5000000u | (u32)(tier & 0xFFu)));
}

void ai_security_feedback(u32 caller_pid, u8 score) {
    ai_sec_pid_state_t *state = ai_sec_find_or_alloc(caller_pid);
    u8 needed_stable;

    if (!state) {
        return;
    }

    if (score > AI_SEC_STABLE_SCORE_MAX) {
        state->stable_ticks = 0;
        return;
    }

    state->stable_ticks++;
    if (state->stable_ticks == 0) {
        state->stable_ticks = 1;
    }

    needed_stable = ai_security_decay_window(state->policy_class, state->tier);
    needed_stable = (u8)(needed_stable + state->decay_window_extra);
    if (state->stable_ticks < needed_stable) {
        return;
    }

    if (state->tier >= AI_SEC_TIER_CONTAIN) {
        state->tier = AI_SEC_TIER_THROTTLE;
        state->stable_ticks = 0;
        state->offense_streak = 0;
        ai_sec_stats.decay_to_throttle++;
        ai_sec_stats.throttle_actions++;
    } else if (state->tier >= AI_SEC_TIER_THROTTLE) {
        state->tier = AI_SEC_TIER_OBSERVE;
        state->stable_ticks = 0;
        state->offense_streak = 0;
        ai_sec_stats.decay_to_observe++;
        ai_sec_stats.observe_actions++;
    }

    if (state->decay_window_extra > 0) {
        state->decay_window_extra--;
        ai_sec_stats.adaptive_window_lower++;
    }

    ai_security_program_controls(caller_pid, state->tier, IPC_AI_SCOPE_ALL);
    audit_record(AUDIT_AI_SECURITY,
                 caller_pid,
                 0,
                 (0xA6000000u | (u32)(state->tier & 0xFFu)));
}

void ai_security_get_stats(ai_security_stats_t *out) {
    if (!out) {
        return;
    }
    *out = ai_sec_stats;
}
