/*
 * apprt.c — Unified App Runtime implementation
 *
 * Apps follow the lifecycle:
 *   EMPTY → LOADING → RUNNING ⇄ SUSPENDED
 *                          ↓
 *                      MIGRATING → RUNNING (new platform class)
 *                          ↓
 *                        ERROR
 */

#include "apprt.h"
#include "platform.h"
#include "audit.h"

static apprt_entry_t apps[APPRT_MAX_APPS];
static u32 app_count = 0;
static apprt_stats_t art_stats;
static u32 g_tick = 0;

static void tick(void) { g_tick++; }

void apprt_init(void)
{
    u32 i;
    for (i = 0; i < APPRT_MAX_APPS; i++) {
        apps[i].app_id           = 0;
        apps[i].owner_pid        = 0;
        apps[i].state            = APPRT_STATE_EMPTY;
        apps[i].platform_class   = 0;
        apps[i]._pad[0]          = 0;
        apps[i]._pad[1]          = 0;
        apps[i].exec_hash        = 0;
        apps[i].tick_started     = 0;
        apps[i].tick_last_active = 0;
        apps[i].migrate_count    = 0;
    }
    app_count                 = 0;
    art_stats.total_launched  = 0;
    art_stats.active_count    = 0;
    art_stats.suspended_count = 0;
    art_stats.migrated        = 0;
    art_stats.errors          = 0;
    g_tick                    = 0;
}

static apprt_entry_t *find_app(u32 app_id)
{
    u32 i;
    for (i = 0; i < app_count; i++) {
        if (apps[i].app_id == app_id &&
            apps[i].state  != APPRT_STATE_EMPTY) {
            return &apps[i];
        }
    }
    return (apprt_entry_t *)0;
}

static void recount(void)
{
    u32 i, active = 0, suspended = 0;
    for (i = 0; i < app_count; i++) {
        if (apps[i].state == APPRT_STATE_RUNNING)   active++;
        if (apps[i].state == APPRT_STATE_SUSPENDED) suspended++;
    }
    art_stats.active_count    = active;
    art_stats.suspended_count = suspended;
}

int apprt_launch(u32 app_id, u32 owner_pid, u32 exec_hash)
{
    apprt_entry_t *s;
    if (app_count >= APPRT_MAX_APPS) return -1;
    if (find_app(app_id) != (apprt_entry_t *)0) return -1;

    tick();
    s = &apps[app_count++];
    s->app_id           = app_id;
    s->owner_pid        = owner_pid;
    s->state            = APPRT_STATE_LOADING;
    s->platform_class   = platform_class();
    s->_pad[0]          = 0;
    s->_pad[1]          = 0;
    s->exec_hash        = exec_hash;
    s->tick_started     = g_tick;
    s->tick_last_active = g_tick;
    s->migrate_count    = 0;

    /* LOADING → RUNNING: manifest verified deterministically in this prototype */
    s->state = APPRT_STATE_RUNNING;
    art_stats.total_launched++;
    recount();
    audit_record(AUDIT_APPRT, app_id, owner_pid, exec_hash);
    return 0;
}

int apprt_suspend(u32 app_id)
{
    apprt_entry_t *s = find_app(app_id);
    if (!s)                               return -1;
    if (s->state != APPRT_STATE_RUNNING)  return -1;

    tick();
    s->state            = APPRT_STATE_SUSPENDED;
    s->tick_last_active = g_tick;
    recount();
    audit_record(AUDIT_APPRT, app_id,
                 (u32)APPRT_STATE_SUSPENDED, s->platform_class);
    return 0;
}

int apprt_resume(u32 app_id)
{
    apprt_entry_t *s = find_app(app_id);
    if (!s)                                  return -1;
    if (s->state != APPRT_STATE_SUSPENDED)   return -1;

    tick();
    s->state            = APPRT_STATE_RUNNING;
    s->tick_last_active = g_tick;
    recount();
    audit_record(AUDIT_APPRT, app_id,
                 (u32)APPRT_STATE_RUNNING, s->platform_class);
    return 0;
}

int apprt_migrate(u32 app_id, u8 target_platform_class)
{
    apprt_entry_t *s = find_app(app_id);
    if (!s) return -1;
    if (s->state != APPRT_STATE_RUNNING &&
        s->state != APPRT_STATE_SUSPENDED) return -1;

    tick();
    s->state          = APPRT_STATE_MIGRATING;
    s->platform_class = target_platform_class;
    s->migrate_count++;

    /* Hand-off always succeeds in this prototype */
    s->state            = APPRT_STATE_RUNNING;
    s->tick_last_active = g_tick;
    art_stats.migrated++;
    recount();
    audit_record(AUDIT_APPRT, app_id,
                 0x4D470000u | (u32)target_platform_class, /* 'MG'+class */
                 s->exec_hash);
    return 0;
}

void apprt_get_stats(apprt_stats_t *out)
{
    if (!out) return;
    recount();
    *out = art_stats;
}
