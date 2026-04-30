/*
 * session.c — Cross-device continuity session store
 */

#include "session.h"
#include "audit.h"
#include "keymgr.h"

typedef struct {
    u32 session_id;
    u32 owner_pid;
    u32 key_id;
    session_blob_t shadow;
    u8  shadow_valid;
    u8  shadow_pad[3];
    u32 app_hash_ct;
    u32 app_hash_tag;
    u32 state_hash_ct;
    u32 state_hash_tag;
    u32 last_tick_ct;
    u32 last_tick_tag;
    u32 version;
    u8  valid;
    u8  _pad[3];
} session_store_t;

static session_store_t sessions[SESSION_MAX_ENTRIES];

#define SESSION_NONCE_APP   0x53110001u
#define SESSION_NONCE_STATE 0x53110002u
#define SESSION_NONCE_TICK  0x53110003u

static u32 session_nonce_for(const session_store_t *entry, u32 salt) {
    return entry->session_id ^ entry->owner_pid ^ entry->version ^ salt;
}

static int session_encode(session_store_t *entry, u32 app_hash, u32 state_hash, u32 tick) {
    if (!entry) {
        return -1;
    }

    keymgr_wrap_u32(app_hash,
                    session_nonce_for(entry, SESSION_NONCE_APP),
                    &entry->app_hash_ct,
                    &entry->app_hash_tag);
    keymgr_wrap_u32(state_hash,
                    session_nonce_for(entry, SESSION_NONCE_STATE),
                    &entry->state_hash_ct,
                    &entry->state_hash_tag);
    keymgr_wrap_u32(tick,
                    session_nonce_for(entry, SESSION_NONCE_TICK),
                    &entry->last_tick_ct,
                    &entry->last_tick_tag);
    entry->key_id = keymgr_active_key_id();
    return 0;
}

static int session_decode(const session_store_t *entry, session_blob_t *out) {
    u32 app_hash = 0;
    u32 state_hash = 0;
    u32 last_tick = 0;

    if (!entry || !out || !entry->valid) {
        return -1;
    }

    if (keymgr_unwrap_u32_with_key(entry->app_hash_ct,
                                   session_nonce_for(entry, SESSION_NONCE_APP),
                                   entry->app_hash_tag,
                                   entry->key_id,
                                   &app_hash) != 0) {
        return -1;
    }
    if (keymgr_unwrap_u32_with_key(entry->state_hash_ct,
                                   session_nonce_for(entry, SESSION_NONCE_STATE),
                                   entry->state_hash_tag,
                                   entry->key_id,
                                   &state_hash) != 0) {
        return -1;
    }
    if (keymgr_unwrap_u32_with_key(entry->last_tick_ct,
                                   session_nonce_for(entry, SESSION_NONCE_TICK),
                                   entry->last_tick_tag,
                                   entry->key_id,
                                   &last_tick) != 0) {
        return -1;
    }

    out->session_id = entry->session_id;
    out->owner_pid = entry->owner_pid;
    out->app_hash = app_hash;
    out->state_hash = state_hash;
    out->last_tick = last_tick;
    out->valid = entry->valid;
    out->_pad[0] = 0;
    out->_pad[1] = 0;
    out->_pad[2] = 0;
    return 0;
}

void session_init(void) {
    for (u32 i = 0; i < SESSION_MAX_ENTRIES; i++) {
        sessions[i].session_id = 0;
        sessions[i].owner_pid = 0;
        sessions[i].key_id = 0;
        sessions[i].shadow.session_id = 0;
        sessions[i].shadow.owner_pid = 0;
        sessions[i].shadow.app_hash = 0;
        sessions[i].shadow.state_hash = 0;
        sessions[i].shadow.last_tick = 0;
        sessions[i].shadow.valid = 0;
        sessions[i].shadow._pad[0] = 0;
        sessions[i].shadow._pad[1] = 0;
        sessions[i].shadow._pad[2] = 0;
        sessions[i].shadow_valid = 0;
        sessions[i].shadow_pad[0] = 0;
        sessions[i].shadow_pad[1] = 0;
        sessions[i].shadow_pad[2] = 0;
        sessions[i].app_hash_ct = 0;
        sessions[i].app_hash_tag = 0;
        sessions[i].state_hash_ct = 0;
        sessions[i].state_hash_tag = 0;
        sessions[i].last_tick_ct = 0;
        sessions[i].last_tick_tag = 0;
        sessions[i].version = 0;
        sessions[i].valid = 0;
        sessions[i]._pad[0] = 0;
        sessions[i]._pad[1] = 0;
        sessions[i]._pad[2] = 0;
    }
}

int session_save(u32 session_id, u32 owner_pid,
                 u32 app_hash, u32 state_hash, u32 tick)
{
    session_blob_t current;

    if (session_id == 0) {
        return -1;
    }

    for (u32 i = 0; i < SESSION_MAX_ENTRIES; i++) {
        if (sessions[i].valid && sessions[i].session_id == session_id &&
            sessions[i].owner_pid == owner_pid) {
            if (session_decode(&sessions[i], &current) != 0) {
                return -3;
            }
            if (tick < current.last_tick) {
                return -3;
            }
            sessions[i].version++;
            if (session_encode(&sessions[i], app_hash, state_hash, tick) != 0) {
                return -3;
            }
            sessions[i].shadow.session_id = session_id;
            sessions[i].shadow.owner_pid = owner_pid;
            sessions[i].shadow.app_hash = app_hash;
            sessions[i].shadow.state_hash = state_hash;
            sessions[i].shadow.last_tick = tick;
            sessions[i].shadow.valid = 1;
            sessions[i].shadow._pad[0] = 0;
            sessions[i].shadow._pad[1] = 0;
            sessions[i].shadow._pad[2] = 0;
            sessions[i].shadow_valid = 1;
            audit_record(AUDIT_SESSION, owner_pid, session_id, 0x53415645u); /* SAVE */
            return 0;
        }
    }

    for (u32 i = 0; i < SESSION_MAX_ENTRIES; i++) {
        if (!sessions[i].valid) {
            sessions[i].session_id = session_id;
            sessions[i].owner_pid = owner_pid;
            sessions[i].version = 1;
            if (session_encode(&sessions[i], app_hash, state_hash, tick) != 0) {
                return -3;
            }
            sessions[i].valid = 1;
            sessions[i].shadow.session_id = session_id;
            sessions[i].shadow.owner_pid = owner_pid;
            sessions[i].shadow.app_hash = app_hash;
            sessions[i].shadow.state_hash = state_hash;
            sessions[i].shadow.last_tick = tick;
            sessions[i].shadow.valid = 1;
            sessions[i].shadow._pad[0] = 0;
            sessions[i].shadow._pad[1] = 0;
            sessions[i].shadow._pad[2] = 0;
            sessions[i].shadow_valid = 1;
            audit_record(AUDIT_SESSION, owner_pid, session_id, 0x53415645u); /* SAVE */
            return 0;
        }
    }

    return -2;
}

int session_load(u32 session_id, u32 owner_pid, session_blob_t *out) {
    if (!out || session_id == 0) {
        return -1;
    }

    for (u32 i = 0; i < SESSION_MAX_ENTRIES; i++) {
        if (sessions[i].valid && sessions[i].session_id == session_id &&
            sessions[i].owner_pid == owner_pid) {
            if (session_decode(&sessions[i], out) != 0) {
                return -3;
            }
            audit_record(AUDIT_SESSION, owner_pid, session_id, 0x4C4F4144u); /* LOAD */
            return 0;
        }
    }

    return -3;
}

int session_debug_corrupt(u32 session_id, u32 owner_pid, u32 field_mask) {
    for (u32 i = 0; i < SESSION_MAX_ENTRIES; i++) {
        if (sessions[i].valid && sessions[i].session_id == session_id &&
            sessions[i].owner_pid == owner_pid) {
            if ((field_mask & SESSION_DEBUG_CORRUPT_APP) != 0) {
                sessions[i].app_hash_tag ^= 0x1u;
            }
            if ((field_mask & SESSION_DEBUG_CORRUPT_STATE) != 0) {
                sessions[i].state_hash_tag ^= 0x1u;
            }
            if ((field_mask & SESSION_DEBUG_CORRUPT_TICK) != 0) {
                sessions[i].last_tick_tag ^= 0x1u;
            }
            return 0;
        }
    }

    return -1;
}

u32 session_integrity_scan(void) {
    session_blob_t blob;
    u32 bad = 0;

    for (u32 i = 0; i < SESSION_MAX_ENTRIES; i++) {
        if (!sessions[i].valid) {
            continue;
        }
        if (session_decode(&sessions[i], &blob) != 0) {
            bad++;
        }
    }

    return bad;
}

int session_repair(u32 session_id, u32 owner_pid) {
    for (u32 i = 0; i < SESSION_MAX_ENTRIES; i++) {
        if (sessions[i].valid && sessions[i].session_id == session_id &&
            sessions[i].owner_pid == owner_pid) {
            if (!sessions[i].shadow_valid || !sessions[i].shadow.valid) {
                return -1;
            }
            sessions[i].version++;
            if (session_encode(&sessions[i],
                               sessions[i].shadow.app_hash,
                               sessions[i].shadow.state_hash,
                               sessions[i].shadow.last_tick) != 0) {
                return -1;
            }
            audit_record(AUDIT_HEAL, owner_pid, session_id, 0x53485250u); /* SHRP */
            return 0;
        }
    }

    return -1;
}

u32 session_repair_all(void) {
    u32 repaired = 0;

    for (u32 i = 0; i < SESSION_MAX_ENTRIES; i++) {
        session_blob_t blob;

        if (!sessions[i].valid) {
            continue;
        }
        if (session_decode(&sessions[i], &blob) == 0) {
            continue;
        }
        if (session_repair(sessions[i].session_id, sessions[i].owner_pid) == 0) {
            repaired++;
        }
    }

    return repaired;
}

#define SSN_VGA ((volatile unsigned short *)0xB8000)
#define SSN_W 80
#define SSN_H 25
#define SSN_COLOR 0x0B

static int srow = 0;
static int scol = 0;

void session_set_cursor(int row, int col) {
    srow = row;
    scol = col;
}

static void sput(char c) {
    if (c == '\n') {
        scol = 0;
        srow++;
    } else {
        SSN_VGA[srow * SSN_W + scol] = (unsigned short)((SSN_COLOR << 8) | (unsigned char)c);
        scol++;
        if (scol >= SSN_W) {
            scol = 0;
            srow++;
        }
    }
    if (srow >= SSN_H) {
        srow = 0;
    }
}

static void sstr(const char *s) {
    for (; *s; s++) {
        sput(*s);
    }
}

static void shex(u32 v) {
    const char *d = "0123456789ABCDEF";
    sput('0');
    sput('x');
    for (int sh = 28; sh >= 0; sh -= 4) {
        sput(d[(v >> sh) & 0xF]);
    }
}

void session_dump(void) {
    session_blob_t blob;

    sstr("=== SESSION STORE ===\n");
    for (u32 i = 0; i < SESSION_MAX_ENTRIES; i++) {
        if (!sessions[i].valid) {
            continue;
        }
        if (session_decode(&sessions[i], &blob) != 0) {
            sstr("  SID=");
            shex(sessions[i].session_id);
            sstr(" PID=");
            shex(sessions[i].owner_pid);
            sstr(" TAMPERED\n");
            continue;
        }
        sstr("  SID=");
        shex(blob.session_id);
        sstr(" PID=");
        shex(blob.owner_pid);
        sstr(" APP=");
        shex(blob.app_hash);
        sstr(" STATE=");
        shex(blob.state_hash);
        sstr("\n");
    }
}