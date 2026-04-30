/*
 * apprt.h — Unified App Runtime
 *
 * Provides a platform-agnostic lifecycle manager for applications that run
 * across Desktop, Mobile, Web, and IoT class targets.  Each app slot tracks
 * its execution state and can be suspended, resumed, or migrated to a
 * different platform class without losing identity.
 */

#ifndef APPRT_H
#define APPRT_H

#include "types.h"

#define APPRT_MAX_APPS  16

/* ── App lifecycle states ─────────────────────────────────────────────────── */
#define APPRT_STATE_EMPTY      0x00   /* slot unused                           */
#define APPRT_STATE_LOADING    0x01   /* binary/manifest being verified        */
#define APPRT_STATE_RUNNING    0x02   /* actively executing                    */
#define APPRT_STATE_SUSPENDED  0x03   /* checkpointed, not running             */
#define APPRT_STATE_MIGRATING  0x04   /* in-flight cross-platform hand-off     */
#define APPRT_STATE_ERROR      0x05   /* unrecoverable launch/runtime error    */

/* ── App entry ────────────────────────────────────────────────────────────── */
typedef struct {
    u32 app_id;
    u32 owner_pid;
    u8  state;             /* APPRT_STATE_*                                    */
    u8  platform_class;    /* PLATFORM_CLASS_* of the executing target         */
    u8  _pad[2];
    u32 exec_hash;         /* content hash of the app bundle / manifest        */
    u32 tick_started;
    u32 tick_last_active;
    u32 migrate_count;
} apprt_entry_t;

/* ── Aggregate stats ─────────────────────────────────────────────────────── */
typedef struct {
    u32 total_launched;
    u32 active_count;
    u32 suspended_count;
    u32 migrated;
    u32 errors;
} apprt_stats_t;

void apprt_init(void);
int  apprt_launch(u32 app_id, u32 owner_pid, u32 exec_hash);
int  apprt_suspend(u32 app_id);
int  apprt_resume(u32 app_id);
int  apprt_migrate(u32 app_id, u8 target_platform_class);
void apprt_get_stats(apprt_stats_t *out);

#endif /* APPRT_H */
