/*
 * fs_journal.h - M4 Filesystem v1: append-only metadata journal with hash chain
 */

#ifndef FS_JOURNAL_H
#define FS_JOURNAL_H

#include "types.h"

#define FS_JOURNAL_MAX     128
#define FS_JOURNAL_RETAIN_MIN 16u
#define FS_JOURNAL_COMPACT_WATERMARK (FS_JOURNAL_MAX - 8u)

/* Journal operation codes */
#define FS_JRNL_OP_CREATE  0x01u   /* object creation */
#define FS_JRNL_OP_WRITE   0x02u   /* metadata write */
#define FS_JRNL_OP_BUMP    0x03u   /* version bump */
#define FS_JRNL_OP_SNAP    0x04u   /* snapshot commit */

typedef struct {
    u32 seq;         /* monotonic sequence number */
    u32 obj_id;      /* target object ID */
    u32 op;          /* FS_JRNL_OP_* */
    u32 prev_hash;   /* hash of previous entry */
    u32 payload[2];  /* operation-specific data */
    u32 hash;        /* hash of this entry */
} fs_journal_entry_t;

typedef struct {
    u32 entries;
    u32 replayed;
    u32 replay_rejected_tail;
    u32 replay_applied;
    u32 chain_ok;
    u32 tail_hash;
    u32 checkpoint_seq;
    u32 compact_runs;
    u32 compacted_entries;
    u32 retention_triggers;
    u32 simulated_crash_truncations;
    u32 simulated_corruptions;
} fs_journal_stats_t;

void fs_journal_init(void);
int  fs_journal_append(u32 obj_id, u32 op, u32 p0, u32 p1);
int  fs_journal_verify_chain(void);
int  fs_journal_replay(u32 *obj_count_out);
int  fs_journal_checkpoint(void);
int  fs_journal_compact(void);
int  fs_journal_simulate_truncate_tail(u32 keep_entries);
int  fs_journal_simulate_corrupt_tail(void);
int  fs_journal_get_entry(u32 idx, fs_journal_entry_t *out);
void fs_journal_get_stats(fs_journal_stats_t *out);

#endif /* FS_JOURNAL_H */
