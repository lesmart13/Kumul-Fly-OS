/*
 * session.h — Cross-device continuity session store
 * Closes gap: Session continuity across devices and reboots.
 */

#ifndef SESSION_H
#define SESSION_H

#include "types.h"

#define SESSION_MAX_ENTRIES 32

typedef struct {
    u32 session_id;
    u32 owner_pid;
    u32 app_hash;
    u32 state_hash;
    u32 last_tick;
    u8  valid;
    u8  _pad[3];
} session_blob_t;

void session_init(void);
int session_save(u32 session_id, u32 owner_pid,
                 u32 app_hash, u32 state_hash, u32 tick);
int session_load(u32 session_id, u32 owner_pid, session_blob_t *out);
int session_debug_corrupt(u32 session_id, u32 owner_pid, u32 field_mask);
u32 session_integrity_scan(void);
int session_repair(u32 session_id, u32 owner_pid);
u32 session_repair_all(void);
void session_dump(void);
void session_set_cursor(int row, int col);

#define SESSION_DEBUG_CORRUPT_APP   (1u << 0)
#define SESSION_DEBUG_CORRUPT_STATE (1u << 1)
#define SESSION_DEBUG_CORRUPT_TICK  (1u << 2)

#endif /* SESSION_H */