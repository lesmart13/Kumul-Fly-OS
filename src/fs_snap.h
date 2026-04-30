/*
 * fs_snap.h — M17 Filesystem CoW Snapshots and Merkle Data Integrity
 *
 * Provides:
 *  - Copy-on-write snapshot creation with parent lineage
 *  - Snapshot cloning (independent CoW reference point)
 *  - Merkle root computation over live object map
 *  - Merkle tamper verification
 *  - Per-file encryption key allocation (wrapped via keymgr)
 */

#ifndef FS_SNAP_H
#define FS_SNAP_H

#include "types.h"
#include "fs_obj.h"

#define FS_SNAP_MAX             8u    /* max concurrent snapshots            */
#define FS_SNAP_PRIVACY_RAW_MAX 64u   /* max payload bytes allowed raw       */

/* Snapshot flags */
#define FS_SNAP_FLAG_ACTIVE  (1u << 0)  /* slot is live                     */
#define FS_SNAP_FLAG_CLONE   (1u << 1)  /* created as a CoW clone            */

typedef struct {
    u32 snap_id;        /* unique monotonic ID                               */
    u32 parent_id;      /* parent snapshot (0 = root)                        */
    u32 root_obj_id;    /* object map root at time of snapshot               */
    u32 version;        /* monotonic snapshot version                        */
    u32 flags;          /* FS_SNAP_FLAG_*                                    */
    u32 merkle_root;    /* hash chain over all live objects at snap time     */
    u32 key_id;         /* active keymgr key_id at snapshot time             */
} fs_snap_t;

typedef struct {
    u32 snapshots_created;
    u32 clones_created;
    u32 merkle_computes;
    u32 merkle_ok;
    u32 merkle_tamper_detected;
    u32 file_keys_allocated;
    u32 file_key_wraps;
    u32 file_key_unwraps;
} fs_snap_stats_t;

void fs_snap_init(void);
int  fs_snap_create(u32 parent_snap_id, u32 *out_snap_id);
int  fs_snap_clone(u32 src_snap_id, u32 *out_snap_id);
int  fs_snap_get(u32 snap_id, fs_snap_t *out);
u32  fs_snap_merkle_compute(void);
int  fs_snap_merkle_verify(u32 expected_root);
int  fs_snap_alloc_file_key(u32 obj_id, u32 *out_key_id);
void fs_snap_get_stats(fs_snap_stats_t *out);

#endif /* FS_SNAP_H */
