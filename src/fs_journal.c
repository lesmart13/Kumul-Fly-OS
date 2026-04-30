/*
 * fs_journal.c - M4 Filesystem v1: append-only metadata journal with hash chain
 */

#include "fs_journal.h"
#include "fs_obj.h"
#include "audit.h"

static fs_journal_entry_t fs_journal[FS_JOURNAL_MAX];
static fs_journal_stats_t fs_journal_stats;
static u32                fs_journal_count;

static u32 journal_hash(u32 seq, u32 obj_id, u32 op,
                        u32 prev_hash, u32 p0, u32 p1);

static int fs_journal_apply_entry(const fs_journal_entry_t *entry) {
    if (!entry) {
        return -1;
    }

    if (entry->op == FS_JRNL_OP_CREATE) {
        return fs_obj_apply_create(entry->obj_id, entry->payload[0], entry->payload[1]);
    }
    if (entry->op == FS_JRNL_OP_WRITE) {
        return fs_obj_set_size_hint(entry->obj_id, entry->payload[0]);
    }
    if (entry->op == FS_JRNL_OP_BUMP) {
        return fs_obj_bump_version(entry->obj_id);
    }
    if (entry->op == FS_JRNL_OP_SNAP) {
        return fs_obj_set_version(entry->obj_id, entry->payload[1]);
    }
    return 0;
}

static void fs_journal_rehash_from_zero(void) {
    u32 i;
    u32 prev_hash = 0u;

    for (i = 0u; i < fs_journal_count; i++) {
        fs_journal[i].seq = i + 1u;
        fs_journal[i].prev_hash = prev_hash;
        fs_journal[i].hash = journal_hash(fs_journal[i].seq,
                                          fs_journal[i].obj_id,
                                          fs_journal[i].op,
                                          fs_journal[i].prev_hash,
                                          fs_journal[i].payload[0],
                                          fs_journal[i].payload[1]);
        prev_hash = fs_journal[i].hash;
    }

    fs_journal_stats.entries = fs_journal_count;
    fs_journal_stats.tail_hash = (fs_journal_count > 0u) ?
                                  fs_journal[fs_journal_count - 1u].hash : 0u;
}

static int fs_journal_compact_internal(int retention_trigger) {
    u32 start;
    u32 removed;
    u32 i;

    if (fs_journal_count == 0u) {
        return 0;
    }

    if (fs_journal_stats.checkpoint_seq == 0u ||
        fs_journal_stats.checkpoint_seq > fs_journal_count) {
        return -1;
    }

    start = fs_journal_stats.checkpoint_seq - 1u;
    removed = start;

    if (removed == 0u) {
        return 0;
    }

    for (i = start; i < fs_journal_count; i++) {
        fs_journal[i - start] = fs_journal[i];
    }
    fs_journal_count -= start;
    fs_journal_rehash_from_zero();

    fs_journal_stats.compact_runs++;
    fs_journal_stats.compacted_entries += removed;
    fs_journal_stats.checkpoint_seq = (fs_journal_count > 0u) ? 1u : 0u;
    fs_journal_stats.replay_rejected_tail = 0u;
    if (retention_trigger) {
        fs_journal_stats.retention_triggers++;
    }

    audit_record(AUDIT_FS, 0, removed, retention_trigger ? 0x52544E54u : 0x434F4D50u); /* RTNT or COMP */
    return 0;
}

static int fs_journal_maybe_retain(u32 incoming_entries) {
    u32 projected_entries;
    u32 removable_entries;

    projected_entries = fs_journal_count + incoming_entries;
    if (projected_entries < FS_JOURNAL_COMPACT_WATERMARK) {
        return 0;
    }
    if (fs_journal_stats.checkpoint_seq <= 1u) {
        return 0;
    }

    removable_entries = fs_journal_stats.checkpoint_seq - 1u;
    if (removable_entries < FS_JOURNAL_RETAIN_MIN) {
        return 0;
    }

    return fs_journal_compact_internal(1);
}

/* XOR-rotate hash over all entry fields */
static u32 journal_hash(u32 seq, u32 obj_id, u32 op,
                         u32 prev_hash, u32 p0, u32 p1)
{
    u32 h = prev_hash ^ 0x9E3779B9u;
    h ^= seq;
    h  = (h << 5) | (h >> 27);
    h ^= obj_id;
    h  = (h << 5) | (h >> 27);
    h ^= op;
    h  = (h << 5) | (h >> 27);
    h ^= p0;
    h  = (h << 5) | (h >> 27);
    h ^= p1;
    h  = (h << 5) | (h >> 27);
    return h;
}

void fs_journal_init(void) {
    u32 i;
    for (i = 0u; i < FS_JOURNAL_MAX; i++) {
        fs_journal[i].seq        = 0u;
        fs_journal[i].obj_id     = 0u;
        fs_journal[i].op         = 0u;
        fs_journal[i].prev_hash  = 0u;
        fs_journal[i].payload[0] = 0u;
        fs_journal[i].payload[1] = 0u;
        fs_journal[i].hash       = 0u;
    }
    fs_journal_count           = 0u;
    fs_journal_stats.entries   = 0u;
    fs_journal_stats.replayed  = 0u;
    fs_journal_stats.replay_rejected_tail = 0u;
    fs_journal_stats.replay_applied = 0u;
    fs_journal_stats.chain_ok  = 0u;
    fs_journal_stats.tail_hash = 0u;
    fs_journal_stats.checkpoint_seq = 0u;
    fs_journal_stats.compact_runs = 0u;
    fs_journal_stats.compacted_entries = 0u;
    fs_journal_stats.retention_triggers = 0u;
    fs_journal_stats.simulated_crash_truncations = 0u;
    fs_journal_stats.simulated_corruptions = 0u;

    audit_record(AUDIT_FS, 0, 0, 0x4A524E4Cu); /* JRNL */
}

int fs_journal_append(u32 obj_id, u32 op, u32 p0, u32 p1) {
    fs_journal_entry_t *e;
    u32 seq;
    u32 prev_hash;

    if (fs_journal_maybe_retain(1u) != 0) {
        return -1;
    }

    if (fs_journal_count >= (u32)FS_JOURNAL_MAX) {
        return -1;
    }

    seq       = fs_journal_count + 1u;
    prev_hash = (fs_journal_count > 0u) ?
                fs_journal[fs_journal_count - 1u].hash : 0u;

    e = &fs_journal[fs_journal_count];
    e->seq        = seq;
    e->obj_id     = obj_id;
    e->op         = op;
    e->prev_hash  = prev_hash;
    e->payload[0] = p0;
    e->payload[1] = p1;
    e->hash       = journal_hash(seq, obj_id, op, prev_hash, p0, p1);

    fs_journal_count++;
    fs_journal_stats.entries   = fs_journal_count;
    fs_journal_stats.tail_hash = e->hash;

    audit_record(AUDIT_FS, 0, obj_id, op);
    return 0;
}

int fs_journal_verify_chain(void) {
    u32 i;
    u32 expected_prev = 0u;

    for (i = 0u; i < fs_journal_count; i++) {
        fs_journal_entry_t *e = &fs_journal[i];
        u32 expected_hash = journal_hash(e->seq, e->obj_id, e->op,
                                         expected_prev,
                                         e->payload[0], e->payload[1]);
        if (e->prev_hash != expected_prev || e->hash != expected_hash) {
            fs_journal_stats.chain_ok = 0u;
            return -1;
        }
        expected_prev = e->hash;
    }
    fs_journal_stats.chain_ok = 1u;
    return 0;
}

int fs_journal_replay(u32 *obj_count_out) {
    u32 i;
    u32 count = 0u;
    u32 apply_start = 0u;
    u32 expected_prev = 0u;
    fs_obj_stats_t obj_stats;
    int use_checkpoint = 0;

    fs_journal_stats.replay_rejected_tail = 0u;
    fs_journal_stats.replay_applied = 0u;

    if (fs_journal_stats.checkpoint_seq > 0u && fs_obj_has_checkpoint()) {
        if (fs_obj_restore_checkpoint() != 0) {
            return -1;
        }
        use_checkpoint = 1;
        apply_start = fs_journal_stats.checkpoint_seq;
    } else {
        fs_obj_reset_runtime();
    }

    for (i = 0u; i < fs_journal_count; i++) {
        u32 expected_hash;

        expected_hash = journal_hash(fs_journal[i].seq,
                                     fs_journal[i].obj_id,
                                     fs_journal[i].op,
                                     expected_prev,
                                     fs_journal[i].payload[0],
                                     fs_journal[i].payload[1]);
        if (fs_journal[i].prev_hash != expected_prev ||
            fs_journal[i].hash != expected_hash) {
            fs_journal_stats.replay_rejected_tail = fs_journal_count - i;
            break;
        }

        if (i >= apply_start) {
            if (fs_journal_apply_entry(&fs_journal[i]) != 0) {
                fs_journal_stats.replay_rejected_tail = fs_journal_count - i;
                break;
            }
            fs_journal_stats.replay_applied++;
        }

        expected_prev = fs_journal[i].hash;
    }

    if (use_checkpoint && fs_journal_stats.replay_rejected_tail > 0u) {
        (void)fs_obj_restore_checkpoint();
    }

    fs_obj_get_stats(&obj_stats);
    count = obj_stats.active;
    fs_journal_stats.replayed = count;
    if (obj_count_out) {
        *obj_count_out = count;
    }

    audit_record(AUDIT_FS, 0, count,
                 (fs_journal_stats.replay_rejected_tail > 0u) ?
                 0x52504641u : 0x52504C59u); /* RPFA or RPLY */
    return (fs_journal_stats.replay_rejected_tail > 0u) ? -1 : 0;
}

int fs_journal_checkpoint(void) {
    fs_obj_t root;

    if (fs_obj_bump_version(1u) != 0) {
        return -1;
    }
    if (fs_obj_get_snapshot_root(&root) != 0) {
        return -1;
    }
    if (fs_journal_append(root.obj_id, FS_JRNL_OP_SNAP, 0u, root.version) != 0) {
        return -1;
    }
    if (fs_obj_capture_checkpoint() != 0) {
        return -1;
    }
    fs_journal_stats.checkpoint_seq = fs_journal_count;
    audit_record(AUDIT_FS, 0, fs_journal_stats.checkpoint_seq, 0x43484B50u); /* CHKP */
    return 0;
}

int fs_journal_compact(void) {
    return fs_journal_compact_internal(0);
}

int fs_journal_simulate_truncate_tail(u32 keep_entries) {
    if (keep_entries > fs_journal_count) {
        keep_entries = fs_journal_count;
    }
    fs_journal_count = keep_entries;
    fs_journal_stats.simulated_crash_truncations++;
    fs_journal_rehash_from_zero();

    if (fs_journal_stats.checkpoint_seq > fs_journal_count) {
        fs_journal_stats.checkpoint_seq = fs_journal_count;
    }

    audit_record(AUDIT_FS, 0, keep_entries, 0x5452554Eu); /* TRUN */
    return 0;
}

int fs_journal_simulate_corrupt_tail(void) {
    if (fs_journal_count == 0u) {
        return -1;
    }
    fs_journal[fs_journal_count - 1u].hash ^= 0x1u;
    fs_journal_stats.simulated_corruptions++;
    fs_journal_stats.tail_hash = fs_journal[fs_journal_count - 1u].hash;
    audit_record(AUDIT_FS, 0, fs_journal_count, 0x43525550u); /* CRUP */
    return 0;
}

int fs_journal_get_entry(u32 idx, fs_journal_entry_t *out) {
    if (!out || idx >= fs_journal_count) {
        return -1;
    }
    *out = fs_journal[idx];
    return 0;
}

void fs_journal_get_stats(fs_journal_stats_t *out) {
    if (!out) {
        return;
    }
    *out = fs_journal_stats;
}
