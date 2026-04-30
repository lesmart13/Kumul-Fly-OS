/*
 * fs_obj.h - M4 Filesystem v1: object ID allocator and in-memory object map
 */

#ifndef FS_OBJ_H
#define FS_OBJ_H

#include "types.h"

#define FS_OBJ_MAX              64

/* Object flags */
#define FS_OBJ_FLAG_USED          (1u << 0)
#define FS_OBJ_FLAG_SNAPSHOT_ROOT (1u << 1)
#define FS_OBJ_FLAG_READONLY      (1u << 2)

typedef struct {
    u32 obj_id;
    u32 flags;
    u32 version;
    u32 parent_id;
    u32 size_hint;
} fs_obj_t;

typedef struct {
    u32 total_alloc;
    u32 total_free;
    u32 active;
    u32 snapshot_root_id;
    u32 snapshot_version;
} fs_obj_stats_t;

void fs_obj_init(void);
void fs_obj_reset_runtime(void);
int  fs_obj_alloc(u32 parent_id, u32 flags, u32 *out_id);
int  fs_obj_apply_create(u32 obj_id, u32 parent_id, u32 flags);
int  fs_obj_get(u32 id, fs_obj_t *out);
int  fs_obj_bump_version(u32 id);
int  fs_obj_set_version(u32 id, u32 version);
int  fs_obj_set_size_hint(u32 id, u32 size_hint);
int  fs_obj_capture_checkpoint(void);
int  fs_obj_restore_checkpoint(void);
u32  fs_obj_has_checkpoint(void);
int  fs_obj_get_snapshot_root(fs_obj_t *out);
void fs_obj_get_stats(fs_obj_stats_t *out);

#endif /* FS_OBJ_H */
