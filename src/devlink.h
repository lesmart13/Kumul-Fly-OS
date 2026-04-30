/*
 * devlink.h — Device-to-Device Session Continuity Link
 *
 * Manages live links between devices so that session state can be
 * synchronized and migrated without the user noticing the transition.
 * Each link binds a session to a (src_class, dst_class) device pair and
 * carries a monotonic migration token to prevent replay of stale hand-offs.
 */

#ifndef DEVLINK_H
#define DEVLINK_H

#include "types.h"

#define DEVLINK_MAX_LINKS  8

/* ── Link states ─────────────────────────────────────────────────────────── */
#define DEVLINK_STATE_EMPTY      0x00   /* slot unused                         */
#define DEVLINK_STATE_PENDING    0x01   /* created, waiting for peer           */
#define DEVLINK_STATE_ACTIVE     0x02   /* both sides confirmed, syncing       */
#define DEVLINK_STATE_MIGRATING  0x03   /* in-flight destination change        */
#define DEVLINK_STATE_CLOSED     0x04   /* gracefully closed                   */

/* ── Link entry ──────────────────────────────────────────────────────────── */
typedef struct {
    u32 link_id;
    u32 session_id;
    u8  src_class;        /* PLATFORM_CLASS_* where the session originated     */
    u8  dst_class;        /* PLATFORM_CLASS_* of the remote device             */
    u8  state;            /* DEVLINK_STATE_*                                   */
    u8  _pad;
    u32 migration_token;  /* monotonic counter; advances on each migration     */
    u32 tick_created;
    u32 tick_last_sync;
    u32 sync_count;
} devlink_entry_t;

/* ── Aggregate stats ─────────────────────────────────────────────────────── */
typedef struct {
    u32 links_created;
    u32 migrations;
    u32 sync_events;
    u32 failed;
    u32 active_count;
} devlink_stats_t;

void devlink_init(void);
int  devlink_open(u32 link_id, u32 session_id, u8 src_class, u8 dst_class);
int  devlink_sync(u32 link_id, u32 payload_hash);
int  devlink_migrate(u32 link_id, u8 new_dst_class, u32 migration_token);
int  devlink_close(u32 link_id);
void devlink_get_stats(devlink_stats_t *out);

#endif /* DEVLINK_H */
