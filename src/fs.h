/*
 * fs.h - M4 Filesystem v1 skeleton: top-level FS API
 */

#ifndef FS_H
#define FS_H

#include "types.h"
#include "fs_obj.h"
#include "fs_journal.h"

/* FS operation codes (used by syscall and IPC surfaces) */
#define FS_OP_CREATE          0x01u
#define FS_OP_READ_META       0x02u
#define FS_OP_STATS           0x03u
#define FS_OP_JOURNAL_STATUS  0x04u
#define FS_OP_CHECKPOINT      0x05u
#define FS_OP_RECOVER         0x06u
#define FS_OP_COMPACT         0x07u
#define FS_OP_WRITE_META      0x08u
#define FS_OP_SNAPSHOT        0x09u  /* CoW snapshot create                  */
#define FS_OP_CLONE_SNAP      0x0Au  /* snapshot clone                       */
#define FS_OP_MERKLE_VERIFY   0x0Bu  /* Merkle root verify                   */
#define FS_OP_FILE_KEY        0x0Cu  /* allocate per-file encryption key     */

typedef struct {
    u32 obj_total;
    u32 obj_active;
    u32 journal_entries;
    u32 journal_chain_ok;
    u32 journal_replay_applied;
    u32 journal_replay_rejected_tail;
    u32 journal_checkpoint_seq;
    u32 journal_compact_runs;
    u32 journal_compacted_entries;
    u32 journal_retention_triggers;
    u32 snapshot_root_id;
    u32 snapshot_version;
} fs_stats_t;

void fs_init(void);
int  fs_create(u32 parent_id, u32 flags, u32 *out_id);
int  fs_read_meta(u32 obj_id, fs_obj_t *out);
int  fs_write_meta(u32 obj_id, u32 size_hint);
int  fs_checkpoint(void);
int  fs_recover(u32 *replay_applied_out, u32 *rejected_tail_out);
int  fs_compact(void);
void fs_get_stats(fs_stats_t *out);

#endif /* FS_H */
