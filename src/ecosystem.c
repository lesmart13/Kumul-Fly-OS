/*
 * ecosystem.c — Phase 5 ecosystem status aggregator
 */

#include "ecosystem.h"

int ecosystem_query_status(ecosystem_status_t *out)
{
    if (!out) {
        return -1;
    }

    platform_get_profile(&out->platform);
    apprt_get_stats(&out->apprt);
    devlink_get_stats(&out->devlink);
    hybrid_get_stats(&out->hybrid);
    return 0;
}

int ecosystem_query_policy(ecosystem_policy_t *out)
{
    if (!out) {
        return -1;
    }
    hybrid_get_policy(&out->hybrid);
    return 0;
}

int ecosystem_set_policy(const ecosystem_policy_t *in)
{
    if (!in) {
        return -1;
    }
    return hybrid_set_policy(&in->hybrid);
}

int ecosystem_rollback_policy(void)
{
    return hybrid_rollback_policy();
}
