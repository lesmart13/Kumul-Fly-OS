/*
 * cap.c — Capability token system implementation
 * Closes gap: Security (privilege escalation / ambient authority)
 */

#include "cap.h"
#include "audit.h"
#include "types.h"

/* Forward declaration — provided in kernel.c */
extern u32 kernel_tick_count;

/* ── Global capability table ─────────────────────────────────────────────── */
static cap_t cap_table[CAP_TABLE_SIZE];
static u32   next_token_id = 1;

u32 cap_current_tick(void) {
    return kernel_tick_count;
}

void cap_init(void) {
    for (int i = 0; i < CAP_TABLE_SIZE; i++) {
        cap_table[i].type      = CAP_NULL;
        cap_table[i].rights    = 0;
        cap_table[i].uses_left = 0;
        cap_table[i].arg0      = 0;
        cap_table[i].arg1      = 0;
        cap_table[i].owner_pid = 0;
        cap_table[i].expiry_ticks = CAP_EXPIRY_NEVER;
        cap_table[i].token_id  = 0;
    }
}

int cap_mint(u8 type, u8 rights, u16 uses, u32 arg0, u32 arg1,
             u32 owner_pid, u32 expiry_ticks)
{
    for (int i = 0; i < CAP_TABLE_SIZE; i++) {
        if (cap_table[i].type == CAP_NULL) {
            cap_table[i].type         = type;
            cap_table[i].rights       = rights;
            cap_table[i].uses_left    = uses;
            cap_table[i].arg0         = arg0;
            cap_table[i].arg1         = arg1;
            cap_table[i].owner_pid    = owner_pid;
            cap_table[i].expiry_ticks = expiry_ticks;
            cap_table[i].token_id     = next_token_id++;

            audit_record(AUDIT_CAP_MINT, owner_pid, cap_table[i].token_id,
                         (u32)type);
            return i;
        }
    }
    return -1; /* table full */
}

int cap_check(int index, u32 pid, u8 required_rights) {
    if (index < 0 || index >= CAP_TABLE_SIZE) {
        return 0;
    }
    cap_t *c = &cap_table[index];

    if (c->type == CAP_NULL) {
        return 0;
    }
    if (c->owner_pid != pid && pid != 0 /* kernel bypass */) {
        return 0;
    }
    if ((c->rights & required_rights) != required_rights) {
        return 0;
    }
    if (c->expiry_ticks != CAP_EXPIRY_NEVER &&
        cap_current_tick() > c->expiry_ticks) {
        /* Expired — auto-revoke */
        c->type = CAP_NULL;
        audit_record(AUDIT_CAP_EXPIRE, pid, c->token_id, 0);
        return 0;
    }
    if (c->uses_left != CAP_USES_UNLIMITED && c->uses_left == 0) {
        return 0;
    }
    return 1;
}

int cap_has_valid_ttl(int index, u32 pid) {
    if (index < 0 || index >= CAP_TABLE_SIZE) {
        return 0;
    }

    /* rights=0 means ownership + expiry are still enforced by cap_check */
    return cap_check(index, pid, 0);
}

int cap_check_typed(int index, u32 pid, u8 required_rights, u8 required_type) {
    if (!cap_check(index, pid, required_rights)) {
        return 0;
    }
    if (index < 0 || index >= CAP_TABLE_SIZE) {
        return 0;
    }
    return cap_table[index].type == required_type;
}

int cap_exercise(int index, u32 pid, u8 rights) {
    if (!cap_check(index, pid, rights)) {
        audit_record(AUDIT_CAP_DENY, pid, (u32)index, (u32)rights);
        return -1;
    }
    cap_t *c = &cap_table[index];
    if (c->uses_left != CAP_USES_UNLIMITED) {
        c->uses_left--;
    }
    audit_record(AUDIT_CAP_USE, pid, c->token_id, (u32)rights);
    return 0;
}

void cap_revoke(int index, u32 pid) {
    if (index < 0 || index >= CAP_TABLE_SIZE) {
        return;
    }
    cap_t *c = &cap_table[index];
    if (pid != 0 && c->owner_pid != pid) {
        audit_record(AUDIT_CAP_DENY, pid, c->token_id, CAP_RIGHT_REVOKE);
        return;
    }
    audit_record(AUDIT_CAP_REVOKE, pid, c->token_id, 0);
    c->type      = CAP_NULL;
    c->rights    = 0;
    c->uses_left = 0;
    c->arg0      = 0;
    c->arg1      = 0;
    c->owner_pid = 0;
    c->token_id  = 0;
}
