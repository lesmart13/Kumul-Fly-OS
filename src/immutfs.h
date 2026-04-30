/*
 * immutfs.h - Immutable core runtime guard and overlay accounting
 */

#ifndef IMMUTFS_H
#define IMMUTFS_H

#include "types.h"

#define IMMUT_ASSET_KERNEL  0x01
#define IMMUT_ASSET_BOOT    0x02
#define IMMUT_ASSET_POLICY  0x03
#define IMMUT_ASSET_LOG     0x04
#define IMMUT_ASSET_CACHE   0x05
#define IMMUT_ASSET_APPDATA 0x06

#define IMMUT_OVERLAY_LOG     (1u << 0)
#define IMMUT_OVERLAY_CACHE   (1u << 1)
#define IMMUT_OVERLAY_APPDATA (1u << 2)
#define IMMUT_OVERLAY_ALL     (IMMUT_OVERLAY_LOG | IMMUT_OVERLAY_CACHE | IMMUT_OVERLAY_APPDATA)

#define IMMUT_ROOT_PARENT_SLOT 0xFFu

typedef struct {
    u32 guard_checks;
    u32 guard_denied;
    u32 overlay_writes;
    u32 slot_verifies;
    u32 slot_verify_failures;
    u32 manifest_verifies;
    u32 manifest_failures;
    u32 manifest_structure_failures;
    u32 manifest_seal_failures;
    u32 rollbacks;
    u32 active_slot;
    u32 overlay_mask;
} immutfs_stats_t;

#define IMMUT_SEAL_CORRUPT_CIPHERTEXT (1u << 0)
#define IMMUT_SEAL_CORRUPT_TAG        (1u << 1)
#define IMMUT_SEAL_CORRUPT_KEYID      (1u << 2)

#define IMMUT_EVENT_NONE              0
#define IMMUT_EVENT_VERIFY_OK         1
#define IMMUT_EVENT_FAIL_STRUCTURE    2
#define IMMUT_EVENT_FAIL_SEAL         3
#define IMMUT_EVENT_ROLLBACK          4

typedef struct {
    u8 event_code;
    u8 slot_index;
    u8 aux_slot;
    u8 _pad;
    u32 detail0;
    u32 detail1;
} immutfs_event_t;

void immutfs_init(void);
void immutfs_set_overlay_mask(u32 overlay_mask);
int immutfs_guard_write(u8 asset_class);
void immutfs_stage_slot_manifest(u8 slot_index,
                                 u32 image_size,
                                 u32 crc32,
                                 u32 ver_maj,
                                 u32 ver_min,
                                 u32 ver_patch,
                                 u8 parent_slot,
                                 u32 parent_ver_maj,
                                 u32 parent_ver_min,
                                 u32 parent_ver_patch);
int immutfs_verify_slot_manifest(u8 slot_index,
                                 u32 image_size,
                                 u32 crc32,
                                 u32 ver_maj,
                                 u32 ver_min,
                                 u32 ver_patch,
                                 u8 parent_slot,
                                 u32 parent_ver_maj,
                                 u32 parent_ver_min,
                                 u32 parent_ver_patch);
int immutfs_debug_corrupt_manifest(u8 slot_index, u8 asset_class);
int immutfs_debug_corrupt_seal(u8 slot_index, u32 field_mask);
void immutfs_note_slot_verify(int ok);
void immutfs_note_rollback(u8 failed_slot, u8 restored_slot);
void immutfs_note_active_slot(u8 slot_index);
void immutfs_get_stats(immutfs_stats_t *out);
void immutfs_get_last_event(immutfs_event_t *out);

#endif /* IMMUTFS_H */