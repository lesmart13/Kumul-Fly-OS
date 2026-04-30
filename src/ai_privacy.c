/*
 * ai_privacy.c — M10 privacy-preserving AI policy engine
 */

#include "ai_privacy.h"
#include "audit.h"

static ai_privacy_policy_t ai_privacy_policy;
static ai_privacy_stats_t ai_privacy_stats;

void ai_privacy_init(void) {
    ai_privacy_policy.feature_only_required = 1u;
    ai_privacy_policy.raw_export_blocked = 1u;
    ai_privacy_policy.domain_opt_out_mask = 0u;

    ai_privacy_stats.checks = 0u;
    ai_privacy_stats.blocked_raw = 0u;
    ai_privacy_stats.blocked_optout = 0u;
    ai_privacy_stats.allowed_feature = 0u;
}

int ai_privacy_set_policy(const ai_privacy_policy_t *in) {
    if (!in) {
        return -1;
    }
    if (in->feature_only_required > 1u || in->raw_export_blocked > 1u) {
        return -1;
    }

    ai_privacy_policy = *in;
    ai_privacy_policy.domain_opt_out_mask &= AI_PRIV_DOMAIN_ALL;
    audit_record(AUDIT_AI_PRIV, 0, 0, 0x504F4C59u); /* POLY */
    return 0;
}

int ai_privacy_get_policy(ai_privacy_policy_t *out) {
    if (!out) {
        return -1;
    }
    *out = ai_privacy_policy;
    return 0;
}

int ai_privacy_check(u32 domain, u32 is_raw) {
    ai_privacy_stats.checks++;

    if ((domain & ai_privacy_policy.domain_opt_out_mask) != 0u) {
        ai_privacy_stats.blocked_optout++;
        audit_record(AUDIT_AI_PRIV, 0, domain, 0x4F50544Fu); /* OPTO */
        return -1;
    }

    if (is_raw && ai_privacy_policy.raw_export_blocked) {
        ai_privacy_stats.blocked_raw++;
        audit_record(AUDIT_AI_PRIV, 0, domain, 0x52415742u); /* RAWB */
        return -1;
    }

    ai_privacy_stats.allowed_feature++;
    audit_record(AUDIT_AI_PRIV, 0, domain, 0x46454154u); /* FEAT */
    return 0;
}

void ai_privacy_get_stats(ai_privacy_stats_t *out) {
    if (!out) {
        return;
    }
    *out = ai_privacy_stats;
}
