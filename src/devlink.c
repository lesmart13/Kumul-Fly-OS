/*
 * devlink.c — Device-to-Device Session Continuity implementation
 *
 * Link lifecycle:
 *   EMPTY → ACTIVE (open)
 *   ACTIVE → MIGRATING → ACTIVE (migrate with advancing token)
 *   ACTIVE → CLOSED (close)
 *
 * Migration tokens must advance monotonically to prevent replay attacks.
 */

#include "devlink.h"
#include "audit.h"

static devlink_entry_t links[DEVLINK_MAX_LINKS];
static u32 link_count = 0;
static devlink_stats_t dl_stats;
static u32 g_tick = 0;

static void dl_tick(void) { g_tick++; }

void devlink_init(void)
{
    u32 i;
    for (i = 0; i < DEVLINK_MAX_LINKS; i++) {
        links[i].link_id         = 0;
        links[i].session_id      = 0;
        links[i].src_class       = 0;
        links[i].dst_class       = 0;
        links[i].state           = DEVLINK_STATE_EMPTY;
        links[i]._pad            = 0;
        links[i].migration_token = 0;
        links[i].tick_created    = 0;
        links[i].tick_last_sync  = 0;
        links[i].sync_count      = 0;
    }
    link_count             = 0;
    dl_stats.links_created = 0;
    dl_stats.migrations    = 0;
    dl_stats.sync_events   = 0;
    dl_stats.failed        = 0;
    dl_stats.active_count  = 0;
    g_tick                 = 0;
}

static devlink_entry_t *find_link(u32 link_id)
{
    u32 i;
    for (i = 0; i < link_count; i++) {
        if (links[i].link_id == link_id &&
            links[i].state   != DEVLINK_STATE_EMPTY &&
            links[i].state   != DEVLINK_STATE_CLOSED) {
            return &links[i];
        }
    }
    return (devlink_entry_t *)0;
}

static void recount(void)
{
    u32 i, active = 0;
    for (i = 0; i < link_count; i++) {
        if (links[i].state == DEVLINK_STATE_ACTIVE) active++;
    }
    dl_stats.active_count = active;
}

int devlink_open(u32 link_id, u32 session_id, u8 src_class, u8 dst_class)
{
    devlink_entry_t *l;
    if (link_count >= DEVLINK_MAX_LINKS) return -1;
    if (find_link(link_id) != (devlink_entry_t *)0) return -1;

    dl_tick();
    l = &links[link_count++];
    l->link_id         = link_id;
    l->session_id      = session_id;
    l->src_class       = src_class;
    l->dst_class       = dst_class;
    l->state           = DEVLINK_STATE_ACTIVE;
    l->_pad            = 0;
    l->migration_token = 0;
    l->tick_created    = g_tick;
    l->tick_last_sync  = g_tick;
    l->sync_count      = 0;
    dl_stats.links_created++;
    recount();
    audit_record(AUDIT_DEVLINK, link_id, session_id,
                 ((u32)src_class << 8) | (u32)dst_class);
    return 0;
}

int devlink_sync(u32 link_id, u32 payload_hash)
{
    devlink_entry_t *l = find_link(link_id);
    if (!l) return -1;
    if (l->state != DEVLINK_STATE_ACTIVE) return -1;

    dl_tick();
    l->tick_last_sync = g_tick;
    l->sync_count++;
    dl_stats.sync_events++;
    audit_record(AUDIT_DEVLINK, link_id, payload_hash, 0x53594E43u /* SYNC */);
    return 0;
}

int devlink_migrate(u32 link_id, u8 new_dst_class, u32 migration_token)
{
    devlink_entry_t *l = find_link(link_id);
    if (!l) return -1;
    if (l->state != DEVLINK_STATE_ACTIVE) return -1;

    /* Anti-replay: token must strictly advance */
    if (migration_token <= l->migration_token) {
        dl_stats.failed++;
        return -1;
    }

    dl_tick();
    l->state           = DEVLINK_STATE_MIGRATING;
    l->dst_class       = new_dst_class;
    l->migration_token = migration_token;
    l->tick_last_sync  = g_tick;

    /* Completes immediately in this prototype */
    l->state = DEVLINK_STATE_ACTIVE;
    dl_stats.migrations++;
    recount();
    audit_record(AUDIT_DEVLINK, link_id,
                 0x4D470000u | (u32)new_dst_class, /* 'MG' + class */
                 migration_token);
    return 0;
}

int devlink_close(u32 link_id)
{
    devlink_entry_t *l = find_link(link_id);
    if (!l) return -1;

    dl_tick();
    l->state = DEVLINK_STATE_CLOSED;
    recount();
    audit_record(AUDIT_DEVLINK, link_id, 0x434C5345u /* CLSE */, 0);
    return 0;
}

void devlink_get_stats(devlink_stats_t *out)
{
    if (!out) return;
    recount();
    *out = dl_stats;
}
