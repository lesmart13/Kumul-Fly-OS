/*
 * trust.h - Zero-trust attestation context for privileged request paths
 */

#ifndef TRUST_H
#define TRUST_H

#include "types.h"

#define TRUST_STATE_TRUSTED     0
#define TRUST_STATE_CONSTRAINED 1
#define TRUST_STATE_QUARANTINED 2
#define TRUST_STATE_REVOKED     3

#define TRUST_DENY_ZERO_NONCE      1
#define TRUST_DENY_CAP_TTL         2
#define TRUST_DENY_REPLAY_CONTEXT  3
#define TRUST_DENY_REVOKED_STATE   4

#define TRUST_ENFORCE_ALLOW    0
#define TRUST_ENFORCE_THROTTLE 1
#define TRUST_ENFORCE_DENY     2

typedef struct {
    u32 checks;
    u32 denied;
    u32 transitions_to_constrained;
    u32 transitions_to_quarantined;
    u32 transitions_to_revoked;
    u32 state_trusted;
    u32 state_constrained;
    u32 state_quarantined;
    u32 state_revoked;
} trust_stats_t;

void trust_init(void);
int trust_attest_request(u32 pid,
                         int cap_index,
                         u32 endpoint_id,
                         u32 op_id,
                         u32 nonce,
                         u32 *deny_reason_out);
int trust_enforce_request(u32 pid);
void trust_get_stats(trust_stats_t *out);

#endif /* TRUST_H */