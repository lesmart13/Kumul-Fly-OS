/*
 * ecosystem.h — Phase 5 ecosystem status control plane
 *
 * Aggregates cross-platform runtime state so user-space can query one stable
 * structure via direct syscall or IPC endpoint.
 */

#ifndef ECOSYSTEM_H
#define ECOSYSTEM_H

#include "types.h"
#include "platform.h"
#include "apprt.h"
#include "devlink.h"
#include "hybrid.h"

#define ECOSYSTEM_QUERY_STATUS  0x01
#define ECOSYSTEM_QUERY_POLICY  0x02
#define ECOSYSTEM_SET_POLICY    0x03
#define ECOSYSTEM_ROLLBACK_POLICY 0x04

typedef struct {
    platform_profile_t platform;
    apprt_stats_t apprt;
    devlink_stats_t devlink;
    hybrid_stats_t hybrid;
} ecosystem_status_t;

typedef struct {
    hybrid_policy_t hybrid;
} ecosystem_policy_t;

int ecosystem_query_status(ecosystem_status_t *out);
int ecosystem_query_policy(ecosystem_policy_t *out);
int ecosystem_set_policy(const ecosystem_policy_t *in);
int ecosystem_rollback_policy(void);

#endif /* ECOSYSTEM_H */
