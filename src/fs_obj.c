/*
 * fs_obj.c - M4 Filesystem v1: object ID allocator and in-memory object map
 */

#include "fs_obj.h"
#include "audit.h"

static fs_obj_t       fs_obj_table[FS_OBJ_MAX];
static fs_obj_stats_t fs_obj_stats;
static fs_obj_t       fs_obj_checkpoint_table[FS_OBJ_MAX];
static fs_obj_stats_t fs_obj_checkpoint_stats;
static u32            fs_obj_checkpoint_valid;

static void fs_obj_reset_table(fs_obj_t *table, fs_obj_stats_t *stats) {
    u32 i;

    if (!table || !stats) {
        return;
    }

    for (i = 0; i < FS_OBJ_MAX; i++) {
        table[i].obj_id    = 0u;
        table[i].flags     = 0u;
        table[i].version   = 0u;
        table[i].parent_id = 0u;
        table[i].size_hint = 0u;
    }

    stats->total_alloc      = 0u;
    stats->total_free       = 0u;
    stats->active           = 0u;
    stats->snapshot_root_id = 0u;
    stats->snapshot_version = 0u;

    table[0].obj_id    = 1u;
    table[0].flags     = FS_OBJ_FLAG_USED | FS_OBJ_FLAG_SNAPSHOT_ROOT;
    table[0].version   = 1u;
    table[0].parent_id = 0u;
    table[0].size_hint = 0u;

    stats->total_alloc      = 1u;
    stats->active           = 1u;
    stats->snapshot_root_id = 1u;
    stats->snapshot_version = 1u;
}

void fs_obj_init(void) {
    fs_obj_reset_table(fs_obj_table, &fs_obj_stats);
    fs_obj_checkpoint_valid = 0u;

    audit_record(AUDIT_FS, 0, 1u, 0x464F524Bu); /* FORK */
}

void fs_obj_reset_runtime(void) {
    fs_obj_reset_table(fs_obj_table, &fs_obj_stats);
}

int fs_obj_alloc(u32 parent_id, u32 flags, u32 *out_id) {
    u32 i;
    if (!out_id) {
        return -1;
    }
    for (i = 1u; i < FS_OBJ_MAX; i++) {
        if (!(fs_obj_table[i].flags & FS_OBJ_FLAG_USED)) {
            fs_obj_table[i].obj_id    = i + 1u;
            fs_obj_table[i].flags     = (flags & ~FS_OBJ_FLAG_SNAPSHOT_ROOT) | FS_OBJ_FLAG_USED;
            fs_obj_table[i].version   = 1u;
            fs_obj_table[i].parent_id = parent_id;
            fs_obj_table[i].size_hint = 0u;

            fs_obj_stats.total_alloc++;
            fs_obj_stats.active++;

            *out_id = fs_obj_table[i].obj_id;
            audit_record(AUDIT_FS, 0, *out_id, 0x414C4F43u); /* ALOC */
            return 0;
        }
    }
    return -1;
}

int fs_obj_apply_create(u32 obj_id, u32 parent_id, u32 flags) {
    u32 slot;

    if (obj_id == 0u || obj_id > FS_OBJ_MAX) {
        return -1;
    }

    slot = obj_id - 1u;
    if (fs_obj_table[slot].flags & FS_OBJ_FLAG_USED) {
        if (fs_obj_table[slot].obj_id == obj_id &&
            fs_obj_table[slot].parent_id == parent_id &&
            fs_obj_table[slot].flags == ((flags & ~FS_OBJ_FLAG_SNAPSHOT_ROOT) | FS_OBJ_FLAG_USED)) {
            return 0;
        }
        return -1;
    }

    fs_obj_table[slot].obj_id    = obj_id;
    fs_obj_table[slot].flags     = (flags & ~FS_OBJ_FLAG_SNAPSHOT_ROOT) | FS_OBJ_FLAG_USED;
    fs_obj_table[slot].version   = 1u;
    fs_obj_table[slot].parent_id = parent_id;
    fs_obj_table[slot].size_hint = 0u;

    fs_obj_stats.total_alloc++;
    fs_obj_stats.active++;
    return 0;
}

int fs_obj_get(u32 id, fs_obj_t *out) {
    u32 i;
    if (!out || id == 0u) {
        return -1;
    }
    for (i = 0u; i < FS_OBJ_MAX; i++) {
        if ((fs_obj_table[i].flags & FS_OBJ_FLAG_USED) &&
            fs_obj_table[i].obj_id == id) {
            *out = fs_obj_table[i];
            return 0;
        }
    }
    return -1;
}

int fs_obj_bump_version(u32 id) {
    u32 i;
    if (id == 0u) {
        return -1;
    }
    for (i = 0u; i < FS_OBJ_MAX; i++) {
        if ((fs_obj_table[i].flags & FS_OBJ_FLAG_USED) &&
            fs_obj_table[i].obj_id == id) {
            fs_obj_table[i].version++;
            if (fs_obj_table[i].flags & FS_OBJ_FLAG_SNAPSHOT_ROOT) {
                fs_obj_stats.snapshot_version = fs_obj_table[i].version;
            }
            audit_record(AUDIT_FS, 0, id, 0x42554D50u); /* BUMP */
            return 0;
        }
    }
    return -1;
}

int fs_obj_set_version(u32 id, u32 version) {
    u32 i;

    if (id == 0u || version == 0u) {
        return -1;
    }

    for (i = 0u; i < FS_OBJ_MAX; i++) {
        if ((fs_obj_table[i].flags & FS_OBJ_FLAG_USED) &&
            fs_obj_table[i].obj_id == id) {
            fs_obj_table[i].version = version;
            if (fs_obj_table[i].flags & FS_OBJ_FLAG_SNAPSHOT_ROOT) {
                fs_obj_stats.snapshot_version = version;
            }
            return 0;
        }
    }

    return -1;
}

int fs_obj_set_size_hint(u32 id, u32 size_hint) {
    u32 i;

    if (id == 0u) {
        return -1;
    }

    for (i = 0u; i < FS_OBJ_MAX; i++) {
        if ((fs_obj_table[i].flags & FS_OBJ_FLAG_USED) &&
            fs_obj_table[i].obj_id == id) {
            fs_obj_table[i].size_hint = size_hint;
            audit_record(AUDIT_FS, 0, id, 0x57524954u); /* WRIT */
            return 0;
        }
    }

    return -1;
}

int fs_obj_capture_checkpoint(void) {
    u32 i;

    for (i = 0u; i < FS_OBJ_MAX; i++) {
        fs_obj_checkpoint_table[i] = fs_obj_table[i];
    }
    fs_obj_checkpoint_stats = fs_obj_stats;
    fs_obj_checkpoint_valid = 1u;
    return 0;
}

int fs_obj_restore_checkpoint(void) {
    u32 i;

    if (!fs_obj_checkpoint_valid) {
        return -1;
    }

    for (i = 0u; i < FS_OBJ_MAX; i++) {
        fs_obj_table[i] = fs_obj_checkpoint_table[i];
    }
    fs_obj_stats = fs_obj_checkpoint_stats;
    return 0;
}

u32 fs_obj_has_checkpoint(void) {
    return fs_obj_checkpoint_valid;
}

int fs_obj_get_snapshot_root(fs_obj_t *out) {
    if (!out) {
        return -1;
    }
    return fs_obj_get(fs_obj_stats.snapshot_root_id, out);
}

void fs_obj_get_stats(fs_obj_stats_t *out) {
    if (!out) {
        return;
    }
    *out = fs_obj_stats;
}
