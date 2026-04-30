/*
 * trust.c - Zero-trust attestation context for privileged request paths
 */

#include "trust.h"
#include "audit.h"
#include "cap.h"

#define TRUST_SLOTS 32

typedef struct {
    u32 pid;
    u32 last_endpoint;
    u32 last_op;
    u32 last_nonce;
    u8 active;
    u8 state;
    u8 deny_count;
    u8 good_streak;
    u32 gate_counter;
} trust_ctx_t;

static trust_ctx_t trust_ctx[TRUST_SLOTS];
static trust_stats_t trust_stats;

static void trust_reset_stats(void) {
    trust_stats.checks = 0;
    trust_stats.denied = 0;
    trust_stats.transitions_to_constrained = 0;
    trust_stats.transitions_to_quarantined = 0;
    trust_stats.transitions_to_revoked = 0;
    trust_stats.state_trusted = 0;
    trust_stats.state_constrained = 0;
    trust_stats.state_quarantined = 0;
    trust_stats.state_revoked = 0;
}

static trust_ctx_t *trust_find_or_alloc(u32 pid) {
    int free_idx = -1;

    for (int i = 0; i < TRUST_SLOTS; i++) {
        if (trust_ctx[i].active && trust_ctx[i].pid == pid) {
            return &trust_ctx[i];
        }
        if (!trust_ctx[i].active && free_idx < 0) {
            free_idx = i;
        }
    }

    if (free_idx < 0) {
        free_idx = (int)(pid % TRUST_SLOTS);
    }

    trust_ctx[free_idx].pid = pid;
    trust_ctx[free_idx].last_endpoint = 0;
    trust_ctx[free_idx].last_op = 0;
    trust_ctx[free_idx].last_nonce = 0;
    trust_ctx[free_idx].active = 1;
    trust_ctx[free_idx].state = TRUST_STATE_TRUSTED;
    trust_ctx[free_idx].deny_count = 0;
    trust_ctx[free_idx].good_streak = 0;
    trust_ctx[free_idx].gate_counter = 0;
    return &trust_ctx[free_idx];
}

static void trust_transition_state(trust_ctx_t *ctx, u8 new_state) {
    if (!ctx || ctx->state == new_state) {
        return;
    }

    if (new_state == TRUST_STATE_CONSTRAINED) {
        trust_stats.transitions_to_constrained++;
    } else if (new_state == TRUST_STATE_QUARANTINED) {
        trust_stats.transitions_to_quarantined++;
    } else if (new_state == TRUST_STATE_REVOKED) {
        trust_stats.transitions_to_revoked++;
    }
    ctx->state = new_state;
}

static void trust_note_deny(trust_ctx_t *ctx, u32 endpoint_id, u32 op_id, u32 reason) {
    u32 detail;

    if (!ctx) {
        return;
    }

    trust_stats.denied++;
    ctx->good_streak = 0;
    if (ctx->deny_count < 255) {
        ctx->deny_count++;
    }

    if (ctx->deny_count >= 8) {
        trust_transition_state(ctx, TRUST_STATE_REVOKED);
    } else if (ctx->deny_count >= 5) {
        trust_transition_state(ctx, TRUST_STATE_QUARANTINED);
    } else if (ctx->deny_count >= 3) {
        trust_transition_state(ctx, TRUST_STATE_CONSTRAINED);
    }

    detail = (((reason & 0xFFu) << 24)
            | (((u32)ctx->state & 0xFFu) << 16)
            | ((endpoint_id & 0xFFu) << 8)
            | (op_id & 0xFFu));
    audit_record(AUDIT_TRUST, ctx->pid, 0, detail);
}

static void trust_note_success(trust_ctx_t *ctx, u32 endpoint_id, u32 op_id) {
    u32 detail;

    if (!ctx) {
        return;
    }

    if (ctx->good_streak < 255) {
        ctx->good_streak++;
    }

    if (ctx->good_streak >= 4) {
        if (ctx->state == TRUST_STATE_QUARANTINED) {
            trust_transition_state(ctx, TRUST_STATE_CONSTRAINED);
        } else if (ctx->state == TRUST_STATE_CONSTRAINED) {
            trust_transition_state(ctx, TRUST_STATE_TRUSTED);
        }
        if (ctx->deny_count > 0) {
            ctx->deny_count--;
        }
        ctx->good_streak = 0;
    }

    detail = (((u32)ctx->state & 0xFFu) << 16)
           | ((endpoint_id & 0xFFu) << 8)
           | (op_id & 0xFFu);
    audit_record(AUDIT_TRUST, ctx->pid, 0, detail);
}

void trust_init(void) {
    trust_reset_stats();
    for (u32 i = 0; i < TRUST_SLOTS; i++) {
        trust_ctx[i].pid = 0;
        trust_ctx[i].last_endpoint = 0;
        trust_ctx[i].last_op = 0;
        trust_ctx[i].last_nonce = 0;
        trust_ctx[i].active = 0;
        trust_ctx[i].state = TRUST_STATE_TRUSTED;
        trust_ctx[i].deny_count = 0;
        trust_ctx[i].good_streak = 0;
        trust_ctx[i].gate_counter = 0;
    }
}

int trust_attest_request(u32 pid,
                         int cap_index,
                         u32 endpoint_id,
                         u32 op_id,
                         u32 nonce,
                         u32 *deny_reason_out)
{
    trust_ctx_t *ctx = trust_find_or_alloc(pid);

    if (deny_reason_out) {
        *deny_reason_out = 0;
    }

    if (!ctx) {
        if (deny_reason_out) {
            *deny_reason_out = TRUST_DENY_REVOKED_STATE;
        }
        return 0;
    }

    trust_stats.checks++;

    if (ctx->state == TRUST_STATE_REVOKED) {
        if (deny_reason_out) {
            *deny_reason_out = TRUST_DENY_REVOKED_STATE;
        }
        trust_note_deny(ctx, endpoint_id, op_id, TRUST_DENY_REVOKED_STATE);
        return 0;
    }

    if (nonce == 0) {
        if (deny_reason_out) {
            *deny_reason_out = TRUST_DENY_ZERO_NONCE;
        }
        trust_note_deny(ctx, endpoint_id, op_id, TRUST_DENY_ZERO_NONCE);
        return 0;
    }

    if (!cap_has_valid_ttl(cap_index, pid)) {
        if (deny_reason_out) {
            *deny_reason_out = TRUST_DENY_CAP_TTL;
        }
        trust_note_deny(ctx, endpoint_id, op_id, TRUST_DENY_CAP_TTL);
        return 0;
    }

    ctx->last_endpoint = endpoint_id;
    ctx->last_op = op_id;
    ctx->last_nonce = nonce;
    trust_note_success(ctx, endpoint_id, op_id);
    return 1;
}

int trust_enforce_request(u32 pid) {
    trust_ctx_t *ctx = trust_find_or_alloc(pid);

    if (!ctx) {
        return TRUST_ENFORCE_DENY;
    }

    if (ctx->state == TRUST_STATE_REVOKED ||
        ctx->state == TRUST_STATE_QUARANTINED) {
        return TRUST_ENFORCE_DENY;
    }

    if (ctx->state == TRUST_STATE_CONSTRAINED) {
        ctx->gate_counter++;
        if ((ctx->gate_counter & 1u) != 0) {
            return TRUST_ENFORCE_THROTTLE;
        }
    }

    return TRUST_ENFORCE_ALLOW;
}

void trust_get_stats(trust_stats_t *out) {
    if (!out) {
        return;
    }

    trust_stats.state_trusted = 0;
    trust_stats.state_constrained = 0;
    trust_stats.state_quarantined = 0;
    trust_stats.state_revoked = 0;

    for (u32 i = 0; i < TRUST_SLOTS; i++) {
        if (!trust_ctx[i].active) {
            continue;
        }
        if (trust_ctx[i].state == TRUST_STATE_TRUSTED) {
            trust_stats.state_trusted++;
        } else if (trust_ctx[i].state == TRUST_STATE_CONSTRAINED) {
            trust_stats.state_constrained++;
        } else if (trust_ctx[i].state == TRUST_STATE_QUARANTINED) {
            trust_stats.state_quarantined++;
        } else {
            trust_stats.state_revoked++;
        }
    }

    *out = trust_stats;
}