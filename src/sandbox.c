/*
 * sandbox.c - Strict endpoint sandbox policy checks
 */

#include "sandbox.h"
#include "ipc.h"

#define SANDBOX_PID_SLOTS 32

typedef struct {
    u32 pid;
    u32 endpoint_mask;
    u8 active;
    u8 _pad[3];
} sandbox_pid_policy_t;

static sandbox_pid_policy_t sandbox_policies[SANDBOX_PID_SLOTS];
static sandbox_stats_t sandbox_stats;

static sandbox_pid_policy_t *sandbox_find_or_alloc(u32 pid) {
    int free_idx = -1;

    for (int i = 0; i < SANDBOX_PID_SLOTS; i++) {
        if (sandbox_policies[i].active && sandbox_policies[i].pid == pid) {
            return &sandbox_policies[i];
        }
        if (!sandbox_policies[i].active && free_idx < 0) {
            free_idx = i;
        }
    }

    if (free_idx < 0) {
        free_idx = (int)(pid % SANDBOX_PID_SLOTS);
    }

    sandbox_policies[free_idx].pid = pid;
    sandbox_policies[free_idx].endpoint_mask = SANDBOX_EP_ALL;
    sandbox_policies[free_idx].active = 1;
    sandbox_policies[free_idx]._pad[0] = 0;
    sandbox_policies[free_idx]._pad[1] = 0;
    sandbox_policies[free_idx]._pad[2] = 0;
    return &sandbox_policies[free_idx];
}

static u32 sandbox_endpoint_to_mask(u32 endpoint_id) {
    if (endpoint_id == IPC_EP_SESSION) {
        return SANDBOX_EP_SESSION;
    }
    if (endpoint_id == IPC_EP_UPDATE) {
        return SANDBOX_EP_UPDATE;
    }
    return 0;
}

void sandbox_init(void) {
    sandbox_stats.endpoint_checks = 0;
    sandbox_stats.endpoint_denied = 0;
    sandbox_stats.endpoint_allowed = 0;

    for (u32 i = 0; i < SANDBOX_PID_SLOTS; i++) {
        sandbox_policies[i].pid = 0;
        sandbox_policies[i].endpoint_mask = SANDBOX_EP_ALL;
        sandbox_policies[i].active = 0;
        sandbox_policies[i]._pad[0] = 0;
        sandbox_policies[i]._pad[1] = 0;
        sandbox_policies[i]._pad[2] = 0;
    }
}

void sandbox_set_endpoint_allowlist(u32 pid, u32 endpoint_mask) {
    sandbox_pid_policy_t *slot = sandbox_find_or_alloc(pid);
    if (!slot) {
        return;
    }
    slot->endpoint_mask = endpoint_mask;
}

int sandbox_check_endpoint(u32 pid, u32 endpoint_id) {
    sandbox_pid_policy_t *slot;
    u32 needed_mask;

    /* Kernel caller is exempt from sandbox endpoint restrictions. */
    if (pid == 0) {
        return 1;
    }

    sandbox_stats.endpoint_checks++;

    slot = sandbox_find_or_alloc(pid);
    if (!slot) {
        sandbox_stats.endpoint_denied++;
        return 0;
    }

    needed_mask = sandbox_endpoint_to_mask(endpoint_id);
    if (needed_mask == 0) {
        sandbox_stats.endpoint_denied++;
        return 0;
    }

    if ((slot->endpoint_mask & needed_mask) == 0) {
        sandbox_stats.endpoint_denied++;
        return 0;
    }

    sandbox_stats.endpoint_allowed++;
    return 1;
}

void sandbox_get_stats(sandbox_stats_t *out) {
    if (!out) {
        return;
    }
    *out = sandbox_stats;
}