/*
 * fs.c - M4 Filesystem v1 skeleton: top-level FS API
 */

#include "fs.h"
#include "audit.h"

void fs_init(void) {
    fs_obj_init();
    fs_journal_init();

    /* Record initial snapshot root in journal */
    (void)fs_journal_append(1u, FS_JRNL_OP_SNAP, 0u, 1u);

    audit_record(AUDIT_FS, 0, 0, 0x46534954u); /* FSIT (init) */
}

int fs_create(u32 parent_id, u32 flags, u32 *out_id) {
    u32 new_id = 0u;

    if (!out_id) {
        return -1;
    }
    if (fs_obj_alloc(parent_id, flags, &new_id) != 0) {
        return -1;
    }
    if (fs_journal_append(new_id, FS_JRNL_OP_CREATE, parent_id, flags) != 0) {
        return -1;
    }
    *out_id = new_id;
    return 0;
}

int fs_read_meta(u32 obj_id, fs_obj_t *out) {
    if (!out) {
        return -1;
    }
    return fs_obj_get(obj_id, out);
}

int fs_write_meta(u32 obj_id, u32 size_hint) {
    if (fs_obj_set_size_hint(obj_id, size_hint) != 0) {
        return -1;
    }
    if (fs_journal_append(obj_id, FS_JRNL_OP_WRITE, size_hint, 0u) != 0) {
        return -1;
    }
    return 0;
}

int fs_checkpoint(void) {
    return fs_journal_checkpoint();
}

int fs_recover(u32 *replay_applied_out, u32 *rejected_tail_out) {
    fs_journal_stats_t st;
    int rc;

    rc = fs_journal_replay(0);
    fs_journal_get_stats(&st);

    if (replay_applied_out) {
        *replay_applied_out = st.replay_applied;
    }
    if (rejected_tail_out) {
        *rejected_tail_out = st.replay_rejected_tail;
    }
    return rc;
}

int fs_compact(void) {
    return fs_journal_compact();
}

void fs_get_stats(fs_stats_t *out) {
    fs_obj_stats_t     obj_stats;
    fs_journal_stats_t jrnl_stats;

    if (!out) {
        return;
    }
    fs_obj_get_stats(&obj_stats);
    fs_journal_get_stats(&jrnl_stats);

    out->obj_total        = obj_stats.total_alloc;
    out->obj_active       = obj_stats.active;
    out->journal_entries  = jrnl_stats.entries;
    out->journal_chain_ok = jrnl_stats.chain_ok;
    out->journal_replay_applied = jrnl_stats.replay_applied;
    out->journal_replay_rejected_tail = jrnl_stats.replay_rejected_tail;
    out->journal_checkpoint_seq = jrnl_stats.checkpoint_seq;
    out->journal_compact_runs = jrnl_stats.compact_runs;
    out->journal_compacted_entries = jrnl_stats.compacted_entries;
    out->journal_retention_triggers = jrnl_stats.retention_triggers;
    out->snapshot_root_id = obj_stats.snapshot_root_id;
    out->snapshot_version = obj_stats.snapshot_version;
}
