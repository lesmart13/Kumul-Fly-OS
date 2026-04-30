/*
 * ai_privacy.h — M10 privacy-preserving AI policy engine
 */

#ifndef AI_PRIVACY_H
#define AI_PRIVACY_H

#include "types.h"

#define AI_PRIVACY_QUERY_POLICY 0x01
#define AI_PRIVACY_SET_POLICY   0x02

#define AI_PRIV_DOMAIN_INFER      (1u << 0)
#define AI_PRIV_DOMAIN_TELEM      (1u << 1)
#define AI_PRIV_DOMAIN_ASSISTANT  (1u << 2)
#define AI_PRIV_DOMAIN_ALL        (AI_PRIV_DOMAIN_INFER | AI_PRIV_DOMAIN_TELEM | AI_PRIV_DOMAIN_ASSISTANT)

typedef struct {
    u32 feature_only_required;
    u32 raw_export_blocked;
    u32 domain_opt_out_mask;
} ai_privacy_policy_t;

typedef struct {
    u32 checks;
    u32 blocked_raw;
    u32 blocked_optout;
    u32 allowed_feature;
} ai_privacy_stats_t;

void ai_privacy_init(void);
int ai_privacy_set_policy(const ai_privacy_policy_t *in);
int ai_privacy_get_policy(ai_privacy_policy_t *out);
int ai_privacy_check(u32 domain, u32 is_raw);
void ai_privacy_get_stats(ai_privacy_stats_t *out);

#endif /* AI_PRIVACY_H */
