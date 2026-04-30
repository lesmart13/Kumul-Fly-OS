/*
 * fs_snap.c — M17 Filesystem CoW Snapshots and Merkle Data Integrity
 */

#include "fs_snap.h"
#include "keymgr.h"
#include "audit.h"

/* ── module state ───────────────────────────────────────────────────────── */
static fs_snap_t      snap_table[FS_SNAP_MAX];
static fs_snap_stats_t snap_stats;
static u32             next_snap_id;

/* ── helpers ────────────────────────────────────────────────────────────── */
static int snap_alloc_slot(u32 *out_idx) {
    u32 i;
    for (i = 0; i < FS_SNAP_MAX; i++) {
        if (!(snap_table[i].flags & FS_SNAP_FLAG_ACTIVE)) {
            *out_idx = i;
            return 0;
        }
    }
    return -1;
}

/* ── public API ─────────────────────────────────────────────────────────── */
void fs_snap_init(void) {
    u32 i;
    for (i = 0; i < FS_SNAP_MAX; i++) {
        snap_table[i].snap_id     = 0u;
        snap_table[i].parent_id   = 0u;
        snap_table[i].root_obj_id = 0u;
        snap_table[i].version     = 0u;
        snap_table[i].flags       = 0u;
        snap_table[i].merkle_root = 0u;
        snap_table[i].key_id      = 0u;
    }
    snap_stats.snapshots_created      = 0u;
    snap_stats.clones_created         = 0u;
    snap_stats.merkle_computes        = 0u;
    snap_stats.merkle_ok              = 0u;
    snap_stats.merkle_tamper_detected = 0u;
    snap_stats.file_keys_allocated    = 0u;
    snap_stats.file_key_wraps         = 0u;
    snap_stats.file_key_unwraps       = 0u;
    next_snap_id = 1u;
}

/*
 * fs_snap_create — capture current object-map state as a new CoW snapshot.
 * parent_snap_id = 0 means root snapshot.
 */
int fs_snap_create(u32 parent_snap_id, u32 *out_snap_id) {
    u32 idx;
    fs_obj_t root_obj;

    if (!out_snap_id) { return -1; }
    if (snap_alloc_slot(&idx) != 0) { return -1; }

    snap_table[idx].snap_id     = next_snap_id++;
    snap_table[idx].parent_id   = parent_snap_id;
    snap_table[idx].version     = snap_stats.snapshots_created + 1u;
    snap_table[idx].flags       = FS_SNAP_FLAG_ACTIVE;
    snap_table[idx].merkle_root = fs_snap_merkle_compute();
    snap_table[idx].key_id      = keymgr_active_key_id();

    if (fs_obj_get_snapshot_root(&root_obj) == 0) {
        snap_table[idx].root_obj_id = root_obj.obj_id;
    } else {
        snap_table[idx].root_obj_id = 0u;
    }

    /* Simulate per-snapshot key wrap operation */
    {
        u32 cipher = 0u, tag = 0u;
        keymgr_wrap_u32(snap_table[idx].snap_id,
                         snap_table[idx].version, &cipher, &tag);
        snap_stats.file_key_wraps++;
    }

    *out_snap_id = snap_table[idx].snap_id;
    snap_stats.snapshots_created++;
    audit_record(AUDIT_FS_SNAP, 0u, snap_table[idx].snap_id, 0x534E4150u); /* SNAP */
    return 0;
}

/*
 * fs_snap_clone — create an independent CoW reference point from an existing
 * snapshot.  The clone shares the same root_obj_id but diverges from here.
 */
int fs_snap_clone(u32 src_snap_id, u32 *out_snap_id) {
    u32 idx, src_idx, i;

    if (!out_snap_id) { return -1; }

    src_idx = FS_SNAP_MAX;
    for (i = 0; i < FS_SNAP_MAX; i++) {
        if ((snap_table[i].flags & FS_SNAP_FLAG_ACTIVE) &&
             snap_table[i].snap_id == src_snap_id) {
            src_idx = i;
            break;
        }
    }
    if (src_idx == FS_SNAP_MAX) { return -1; }

    if (snap_alloc_slot(&idx) != 0) { return -1; }

    snap_table[idx]           = snap_table[src_idx];  /* copy metadata */
    snap_table[idx].snap_id   = next_snap_id++;
    snap_table[idx].parent_id = src_snap_id;
    snap_table[idx].flags     = FS_SNAP_FLAG_ACTIVE | FS_SNAP_FLAG_CLONE;

    /* clone gets its own key wrap */
    {
        u32 cipher = 0u, tag = 0u;
        keymgr_wrap_u32(snap_table[idx].snap_id,
                         snap_table[idx].version, &cipher, &tag);
        snap_stats.file_key_wraps++;
    }

    *out_snap_id = snap_table[idx].snap_id;
    snap_stats.clones_created++;
    audit_record(AUDIT_FS_SNAP, 0u, snap_table[idx].snap_id, 0x434C4F4Eu); /* CLON */
    return 0;
}

int fs_snap_get(u32 snap_id, fs_snap_t *out) {
    u32 i;
    if (!out) { return -1; }
    for (i = 0; i < FS_SNAP_MAX; i++) {
        if ((snap_table[i].flags & FS_SNAP_FLAG_ACTIVE) &&
             snap_table[i].snap_id == snap_id) {
            *out = snap_table[i];
            return 0;
        }
    }
    return -1;
}

/*
 * fs_snap_merkle_compute — compute Merkle root by chaining hashes over all
 * live objects in the object map (obj_id XOR rotated with version).
 */
u32 fs_snap_merkle_compute(void) {
    u32 h = 0x9E3779B9u;
    u32 i;
    fs_obj_t obj;

    for (i = 1u; i <= FS_OBJ_MAX; i++) {
        if (fs_obj_get(i, &obj) == 0 && (obj.flags & FS_OBJ_FLAG_USED)) {
            h ^= obj.obj_id  * 0x6B43A9B5u;
            h ^= obj.version * 0xD2A98B26u;
            h  = (h << 13u) | (h >> 19u);
        }
    }
    snap_stats.merkle_computes++;
    return h;
}

/*
 * fs_snap_merkle_verify — recompute live Merkle root and compare with
 * expected_root.  Returns 0 on match, -1 on tamper.
 */
int fs_snap_merkle_verify(u32 expected_root) {
    u32 live = fs_snap_merkle_compute();
    if (live == expected_root) {
        snap_stats.merkle_ok++;
        audit_record(AUDIT_FS_SNAP, 0u, expected_root, 0x4D524B4Fu); /* MRKO */
        return 0;
    }
    snap_stats.merkle_tamper_detected++;
    audit_record(AUDIT_FS_SNAP, 0u, expected_root, 0x4D524B46u); /* MRKF */
    return -1;
}

/*
 * fs_snap_alloc_file_key — mint a per-file encryption key by wrapping the
 * object ID through the active keymgr key.  out_key_id receives the active
 * key ID that should be stored with the object.
 */
int fs_snap_alloc_file_key(u32 obj_id, u32 *out_key_id) {
    u32 cipher = 0u, tag = 0u;

    if (!out_key_id) { return -1; }

    keymgr_wrap_u32(obj_id, obj_id ^ 0xF17EB1A8u, &cipher, &tag);
    snap_stats.file_keys_allocated++;
    snap_stats.file_key_unwraps++;
    *out_key_id = keymgr_active_key_id();
    audit_record(AUDIT_FS_SNAP, 0u, obj_id, 0x464B4559u); /* FKEY */
    return 0;
}

void fs_snap_get_stats(fs_snap_stats_t *out) {
    if (!out) { return; }
    *out = snap_stats;
}
