/*
 * immutfs.c - Immutable core runtime guard and overlay accounting
 */

#include "immutfs.h"
#include "audit.h"
#include "crypto_stub.h"
#include "keymgr.h"

static immutfs_stats_t immutfs_stats;
static immutfs_event_t immutfs_last_event;

typedef struct {
    u8 slot_index;
    u8 valid;
    u8 parent_slot;
    u8 generation;
    u8 _pad[2];
    u32 image_size;
    u32 crc32;
    u32 version_major;
    u32 version_minor;
    u32 version_patch;
    u32 parent_version_major;
    u32 parent_version_minor;
    u32 parent_version_patch;
    u32 kernel_hash;
    u32 boot_hash;
    u32 policy_hash;
    u32 manifest_tag;
    u32 manifest_key_id;
    u32 seal_ciphertext;
    u32 seal_tag;
} immutfs_manifest_t;

static immutfs_manifest_t immutfs_manifests[2];

static u32 immutfs_overlay_for_asset(u8 asset_class) {
    if (asset_class == IMMUT_ASSET_LOG) {
        return IMMUT_OVERLAY_LOG;
    }
    if (asset_class == IMMUT_ASSET_CACHE) {
        return IMMUT_OVERLAY_CACHE;
    }
    if (asset_class == IMMUT_ASSET_APPDATA) {
        return IMMUT_OVERLAY_APPDATA;
    }
    return 0;
}

static u32 immutfs_expected_hash(u8 slot_index,
                                 u8 asset_class,
                                 u32 image_size,
                                 u32 crc32,
                                 u32 ver_maj,
                                 u32 ver_min,
                                 u32 ver_patch) {
    u32 version_word = ((ver_maj & 0x3FFu) << 22)
                     | ((ver_min & 0x7FFu) << 11)
                     | (ver_patch & 0x7FFu);

    return crypto_mix32(((u32)slot_index << 24) | ((u32)asset_class << 16) | (image_size & 0xFFFFu),
                        crc32,
                        version_word ^ 0x1AA75F5u);
}

static u32 immutfs_seal_nonce(const immutfs_manifest_t *manifest) {
    u32 version_word;

    if (!manifest) {
        return 0;
    }

    version_word = ((manifest->version_major & 0x3FFu) << 22)
                 | ((manifest->version_minor & 0x7FFu) << 11)
                 | (manifest->version_patch & 0x7FFu);
    return ((u32)manifest->slot_index << 24)
         ^ ((u32)manifest->parent_slot << 16)
         ^ version_word
            ^ 0x1CEA1123u;
}

static u32 immutfs_manifest_tag(const immutfs_manifest_t *manifest) {
    u32 version_word;
    u32 parent_word;

    if (!manifest) {
        return 0;
    }

    version_word = ((manifest->version_major & 0x3FFu) << 22)
                 | ((manifest->version_minor & 0x7FFu) << 11)
                 | (manifest->version_patch & 0x7FFu);
    parent_word = ((manifest->parent_version_major & 0x3FFu) << 22)
                | ((manifest->parent_version_minor & 0x7FFu) << 11)
                | (manifest->parent_version_patch & 0x7FFu);

    return crypto_mix32(((u32)manifest->slot_index << 24)
                        | ((u32)manifest->parent_slot << 16)
                        | ((u32)manifest->generation << 8)
                        | (manifest->valid & 0xFFu),
                        manifest->kernel_hash ^ manifest->boot_hash ^ manifest->policy_hash ^ version_word,
                        manifest->image_size ^ manifest->crc32 ^ parent_word ^ 0x1BADA55Eu);
}

static u32 *immutfs_manifest_field(immutfs_manifest_t *manifest, u8 asset_class) {
    if (!manifest) {
        return (u32 *)0;
    }
    if (asset_class == IMMUT_ASSET_KERNEL) {
        return &manifest->kernel_hash;
    }
    if (asset_class == IMMUT_ASSET_BOOT) {
        return &manifest->boot_hash;
    }
    if (asset_class == IMMUT_ASSET_POLICY) {
        return &manifest->policy_hash;
    }
    return (u32 *)0;
}

static void immutfs_set_last_event(u8 event_code,
                                   u8 slot_index,
                                   u8 aux_slot,
                                   u32 detail0,
                                   u32 detail1) {
    immutfs_last_event.event_code = event_code;
    immutfs_last_event.slot_index = slot_index;
    immutfs_last_event.aux_slot = aux_slot;
    immutfs_last_event._pad = 0;
    immutfs_last_event.detail0 = detail0;
    immutfs_last_event.detail1 = detail1;
}

void immutfs_init(void) {
    immutfs_stats.guard_checks = 0;
    immutfs_stats.guard_denied = 0;
    immutfs_stats.overlay_writes = 0;
    immutfs_stats.slot_verifies = 0;
    immutfs_stats.slot_verify_failures = 0;
    immutfs_stats.manifest_verifies = 0;
    immutfs_stats.manifest_failures = 0;
    immutfs_stats.manifest_structure_failures = 0;
    immutfs_stats.manifest_seal_failures = 0;
    immutfs_stats.rollbacks = 0;
    immutfs_stats.active_slot = 0;
    immutfs_stats.overlay_mask = IMMUT_OVERLAY_ALL;
    immutfs_set_last_event(IMMUT_EVENT_NONE, 0, 0, 0, 0);

    for (u32 i = 0; i < 2; i++) {
        immutfs_manifests[i].slot_index = (u8)i;
        immutfs_manifests[i].valid = 0;
        immutfs_manifests[i].parent_slot = IMMUT_ROOT_PARENT_SLOT;
        immutfs_manifests[i].generation = 0;
        immutfs_manifests[i]._pad[0] = 0;
        immutfs_manifests[i]._pad[1] = 0;
        immutfs_manifests[i].image_size = 0;
        immutfs_manifests[i].crc32 = 0;
        immutfs_manifests[i].version_major = 0;
        immutfs_manifests[i].version_minor = 0;
        immutfs_manifests[i].version_patch = 0;
        immutfs_manifests[i].parent_version_major = 0;
        immutfs_manifests[i].parent_version_minor = 0;
        immutfs_manifests[i].parent_version_patch = 0;
        immutfs_manifests[i].kernel_hash = 0;
        immutfs_manifests[i].boot_hash = 0;
        immutfs_manifests[i].policy_hash = 0;
        immutfs_manifests[i].manifest_tag = 0;
        immutfs_manifests[i].manifest_key_id = 0;
        immutfs_manifests[i].seal_ciphertext = 0;
        immutfs_manifests[i].seal_tag = 0;
    }
}

void immutfs_set_overlay_mask(u32 overlay_mask) {
    immutfs_stats.overlay_mask = overlay_mask & IMMUT_OVERLAY_ALL;
}

int immutfs_guard_write(u8 asset_class) {
    u32 overlay_mask = immutfs_overlay_for_asset(asset_class);

    immutfs_stats.guard_checks++;
    if (overlay_mask == 0 || (immutfs_stats.overlay_mask & overlay_mask) == 0) {
        immutfs_stats.guard_denied++;
        audit_record(AUDIT_IMMUT, 0, asset_class, 0x44454E59u); /* DENY */
        return -1;
    }

    immutfs_stats.overlay_writes++;
    audit_record(AUDIT_IMMUT, 0, asset_class, 0x414C4C57u); /* ALLW */
    return 0;
}

void immutfs_stage_slot_manifest(u8 slot_index,
                                 u32 image_size,
                                 u32 crc32,
                                 u32 ver_maj,
                                 u32 ver_min,
                                 u32 ver_patch,
                                 u8 parent_slot,
                                 u32 parent_ver_maj,
                                 u32 parent_ver_min,
                                 u32 parent_ver_patch) {
    if (slot_index > 1) {
        return;
    }

    immutfs_manifests[slot_index].slot_index = slot_index;
    immutfs_manifests[slot_index].valid = 1;
    immutfs_manifests[slot_index].parent_slot = parent_slot;
    immutfs_manifests[slot_index].generation = (parent_slot == IMMUT_ROOT_PARENT_SLOT) ? 0 : (u8)(slot_index + 1);
    immutfs_manifests[slot_index].image_size = image_size;
    immutfs_manifests[slot_index].crc32 = crc32;
    immutfs_manifests[slot_index].version_major = ver_maj;
    immutfs_manifests[slot_index].version_minor = ver_min;
    immutfs_manifests[slot_index].version_patch = ver_patch;
    immutfs_manifests[slot_index].parent_version_major = parent_ver_maj;
    immutfs_manifests[slot_index].parent_version_minor = parent_ver_min;
    immutfs_manifests[slot_index].parent_version_patch = parent_ver_patch;
    immutfs_manifests[slot_index].kernel_hash = immutfs_expected_hash(slot_index,
                                                                      IMMUT_ASSET_KERNEL,
                                                                      image_size,
                                                                      crc32,
                                                                      ver_maj,
                                                                      ver_min,
                                                                      ver_patch);
    immutfs_manifests[slot_index].boot_hash = immutfs_expected_hash(slot_index,
                                                                    IMMUT_ASSET_BOOT,
                                                                    image_size,
                                                                    crc32,
                                                                    ver_maj,
                                                                    ver_min,
                                                                    ver_patch);
    immutfs_manifests[slot_index].policy_hash = immutfs_expected_hash(slot_index,
                                                                      IMMUT_ASSET_POLICY,
                                                                      image_size,
                                                                      crc32,
                                                                      ver_maj,
                                                                      ver_min,
                                                                      ver_patch);
    immutfs_manifests[slot_index].manifest_tag = immutfs_manifest_tag(&immutfs_manifests[slot_index]);
    immutfs_manifests[slot_index].manifest_key_id = keymgr_active_key_id();
    keymgr_wrap_u32(immutfs_manifests[slot_index].manifest_tag,
                    immutfs_seal_nonce(&immutfs_manifests[slot_index]),
                    &immutfs_manifests[slot_index].seal_ciphertext,
                    &immutfs_manifests[slot_index].seal_tag);
}

int immutfs_verify_slot_manifest(u8 slot_index,
                                 u32 image_size,
                                 u32 crc32,
                                 u32 ver_maj,
                                 u32 ver_min,
                                 u32 ver_patch,
                                 u8 parent_slot,
                                 u32 parent_ver_maj,
                                 u32 parent_ver_min,
                                 u32 parent_ver_patch) {
    immutfs_manifest_t *manifest;
    u32 unsealed_tag = 0;

    if (slot_index > 1) {
        return -1;
    }

    manifest = &immutfs_manifests[slot_index];
    immutfs_stats.manifest_verifies++;
    if (!manifest->valid ||
        manifest->slot_index != slot_index ||
        manifest->image_size != image_size ||
        manifest->crc32 != crc32 ||
        manifest->version_major != ver_maj ||
        manifest->version_minor != ver_min ||
        manifest->version_patch != ver_patch ||
        manifest->parent_slot != parent_slot ||
        manifest->parent_version_major != parent_ver_maj ||
        manifest->parent_version_minor != parent_ver_min ||
        manifest->parent_version_patch != parent_ver_patch ||
        manifest->kernel_hash != immutfs_expected_hash(slot_index, IMMUT_ASSET_KERNEL, image_size, crc32, ver_maj, ver_min, ver_patch) ||
        manifest->boot_hash != immutfs_expected_hash(slot_index, IMMUT_ASSET_BOOT, image_size, crc32, ver_maj, ver_min, ver_patch) ||
        manifest->policy_hash != immutfs_expected_hash(slot_index, IMMUT_ASSET_POLICY, image_size, crc32, ver_maj, ver_min, ver_patch) ||
        manifest->manifest_tag != immutfs_manifest_tag(manifest)) {
        immutfs_stats.manifest_failures++;
        immutfs_stats.manifest_structure_failures++;
        immutfs_set_last_event(IMMUT_EVENT_FAIL_STRUCTURE,
                               slot_index,
                               parent_slot,
                               manifest->manifest_tag,
                               manifest->policy_hash);
        audit_record(AUDIT_IMMUT, 0, slot_index, 0x4D464149u); /* MFAI */
        return -1;
    }

    if (keymgr_unwrap_u32_with_key(manifest->seal_ciphertext,
                                   immutfs_seal_nonce(manifest),
                                   manifest->seal_tag,
                                   manifest->manifest_key_id,
                                   &unsealed_tag) != 0 ||
        unsealed_tag != manifest->manifest_tag) {
        immutfs_stats.manifest_failures++;
        immutfs_stats.manifest_seal_failures++;
        immutfs_set_last_event(IMMUT_EVENT_FAIL_SEAL,
                               slot_index,
                               parent_slot,
                               manifest->manifest_key_id,
                               manifest->seal_tag);
        audit_record(AUDIT_IMMUT, 0, slot_index, 0x4D534641u); /* MSFA */
        return -1;
    }

    immutfs_set_last_event(IMMUT_EVENT_VERIFY_OK,
                           slot_index,
                           parent_slot,
                           manifest->manifest_key_id,
                           manifest->manifest_tag);
    audit_record(AUDIT_IMMUT, 0, slot_index, 0x4D564552u); /* MVER */
    return 0;
}

int immutfs_debug_corrupt_manifest(u8 slot_index, u8 asset_class) {
    u32 *field;

    if (slot_index > 1) {
        return -1;
    }

    field = immutfs_manifest_field(&immutfs_manifests[slot_index], asset_class);
    if (!field) {
        return -1;
    }

    *field ^= 0x1u;
    return 0;
}

int immutfs_debug_corrupt_seal(u8 slot_index, u32 field_mask) {
    if (slot_index > 1) {
        return -1;
    }

    if ((field_mask & IMMUT_SEAL_CORRUPT_CIPHERTEXT) != 0) {
        immutfs_manifests[slot_index].seal_ciphertext ^= 0x1u;
    }
    if ((field_mask & IMMUT_SEAL_CORRUPT_TAG) != 0) {
        immutfs_manifests[slot_index].seal_tag ^= 0x1u;
    }
    if ((field_mask & IMMUT_SEAL_CORRUPT_KEYID) != 0) {
        immutfs_manifests[slot_index].manifest_key_id ^= 0x1u;
    }

    return 0;
}

void immutfs_note_slot_verify(int ok) {
    immutfs_stats.slot_verifies++;
    if (!ok) {
        immutfs_stats.slot_verify_failures++;
    }
    audit_record(AUDIT_IMMUT, 0, immutfs_stats.active_slot,
                 ok ? 0x56455249u : 0x56465249u); /* VERI / VFRI */
}

void immutfs_note_rollback(u8 failed_slot, u8 restored_slot) {
    immutfs_stats.rollbacks++;
    immutfs_stats.active_slot = restored_slot;
    immutfs_set_last_event(IMMUT_EVENT_ROLLBACK,
                           failed_slot,
                           restored_slot,
                           immutfs_stats.manifest_structure_failures,
                           immutfs_stats.manifest_seal_failures);
    audit_record(AUDIT_IMMUT, 0,
                 ((u32)failed_slot << 8) | (u32)restored_slot,
                 0x524F4C42u); /* ROLB */
}

void immutfs_note_active_slot(u8 slot_index) {
    immutfs_stats.active_slot = slot_index;
    audit_record(AUDIT_IMMUT, 0, slot_index, 0x41435456u); /* ACTV */
}

void immutfs_get_stats(immutfs_stats_t *out) {
    if (!out) {
        return;
    }
    *out = immutfs_stats;
}

void immutfs_get_last_event(immutfs_event_t *out) {
    if (!out) {
        return;
    }
    *out = immutfs_last_event;
}