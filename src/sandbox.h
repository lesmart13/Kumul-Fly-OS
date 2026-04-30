/*
 * sandbox.h - Strict endpoint sandbox policy checks
 */

#ifndef SANDBOX_H
#define SANDBOX_H

#include "types.h"

#define SANDBOX_EP_SESSION (1u << 0)
#define SANDBOX_EP_UPDATE  (1u << 1)
#define SANDBOX_EP_ALL     (SANDBOX_EP_SESSION | SANDBOX_EP_UPDATE)

typedef struct {
    u32 endpoint_checks;
    u32 endpoint_denied;
    u32 endpoint_allowed;
} sandbox_stats_t;

void sandbox_init(void);
void sandbox_set_endpoint_allowlist(u32 pid, u32 endpoint_mask);
int sandbox_check_endpoint(u32 pid, u32 endpoint_id);
void sandbox_get_stats(sandbox_stats_t *out);

#endif /* SANDBOX_H */