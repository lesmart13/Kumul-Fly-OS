/*
 * update.c — A/B boot slot manager
 * Closes gap: Update mechanism (atomic, rollback-capable, offline)
 */

#include "update.h"
#include "audit.h"
#include "immutfs.h"
#include "keymgr.h"
#include "ai_infer.h"

typedef struct {
    u8  index;
    u8  state;
    u8  boot_attempts;
    u8  _pad;
    u32 key_id;
    slot_desc_t shadow;
    u8  shadow_valid;
    u8  shadow_pad[3];
    u32 image_size_ct;
    u32 image_size_tag;
    u32 crc32_ct;
    u32 crc32_tag;
    u32 version_major_ct;
    u32 version_major_tag;
    u32 version_minor_ct;
    u32 version_minor_tag;
    u32 version_patch_ct;
    u32 version_patch_tag;
    u32 metadata_version;
} protected_slot_t;

static protected_slot_t slots[2];

typedef struct {
    u32 module_id;
    u32 version;
    u32 previous_version;
    u32 last_patch_hash;
    u8 active;
    u8 _pad[3];
} update_module_state_t;

static update_module_state_t update_modules[UPDATE_MAX_MODULES];
static update_maint_status_t update_maint_stats;

#define UPDATE_NONCE_SIZE        0x55010001u
#define UPDATE_NONCE_CRC         0x55010002u
#define UPDATE_NONCE_VER_MAJOR   0x55010003u
#define UPDATE_NONCE_VER_MINOR   0x55010004u
#define UPDATE_NONCE_VER_PATCH   0x55010005u

static u32 update_nonce_for(const protected_slot_t *slot, u32 salt) {
    return ((u32)slot->index << 24) ^ slot->metadata_version ^ salt;
}

static int update_encode_slot(protected_slot_t *slot,
                              u32 image_size,
                              u32 crc32,
                              u32 ver_maj,
                              u32 ver_min,
                              u32 ver_patch) {
    if (!slot) {
        return -1;
    }

    keymgr_wrap_u32(image_size,
                    update_nonce_for(slot, UPDATE_NONCE_SIZE),
                    &slot->image_size_ct,
                    &slot->image_size_tag);
    keymgr_wrap_u32(crc32,
                    update_nonce_for(slot, UPDATE_NONCE_CRC),
                    &slot->crc32_ct,
                    &slot->crc32_tag);
    keymgr_wrap_u32(ver_maj,
                    update_nonce_for(slot, UPDATE_NONCE_VER_MAJOR),
                    &slot->version_major_ct,
                    &slot->version_major_tag);
    keymgr_wrap_u32(ver_min,
                    update_nonce_for(slot, UPDATE_NONCE_VER_MINOR),
                    &slot->version_minor_ct,
                    &slot->version_minor_tag);
    keymgr_wrap_u32(ver_patch,
                    update_nonce_for(slot, UPDATE_NONCE_VER_PATCH),
                    &slot->version_patch_ct,
                    &slot->version_patch_tag);
    slot->key_id = keymgr_active_key_id();
    return 0;
}

static int update_decode_slot(const protected_slot_t *slot, slot_desc_t *out) {
    u32 image_size = 0;
    u32 crc32 = 0;
    u32 ver_maj = 0;
    u32 ver_min = 0;
    u32 ver_patch = 0;

    if (!slot || !out) {
        return -1;
    }

    if (keymgr_unwrap_u32_with_key(slot->image_size_ct,
                                   update_nonce_for(slot, UPDATE_NONCE_SIZE),
                                   slot->image_size_tag,
                                   slot->key_id,
                                   &image_size) != 0) {
        return -1;
    }
    if (keymgr_unwrap_u32_with_key(slot->crc32_ct,
                                   update_nonce_for(slot, UPDATE_NONCE_CRC),
                                   slot->crc32_tag,
                                   slot->key_id,
                                   &crc32) != 0) {
        return -1;
    }
    if (keymgr_unwrap_u32_with_key(slot->version_major_ct,
                                   update_nonce_for(slot, UPDATE_NONCE_VER_MAJOR),
                                   slot->version_major_tag,
                                   slot->key_id,
                                   &ver_maj) != 0) {
        return -1;
    }
    if (keymgr_unwrap_u32_with_key(slot->version_minor_ct,
                                   update_nonce_for(slot, UPDATE_NONCE_VER_MINOR),
                                   slot->version_minor_tag,
                                   slot->key_id,
                                   &ver_min) != 0) {
        return -1;
    }
    if (keymgr_unwrap_u32_with_key(slot->version_patch_ct,
                                   update_nonce_for(slot, UPDATE_NONCE_VER_PATCH),
                                   slot->version_patch_tag,
                                   slot->key_id,
                                   &ver_patch) != 0) {
        return -1;
    }

    out->index = slot->index;
    out->state = slot->state;
    out->boot_attempts = slot->boot_attempts;
    out->_pad = 0;
    out->image_size = image_size;
    out->crc32 = crc32;
    out->version_major = ver_maj;
    out->version_minor = ver_min;
    out->version_patch = ver_patch;
    return 0;
}

static int update_version_cmp(u32 maj_a, u32 min_a, u32 patch_a,
                              u32 maj_b, u32 min_b, u32 patch_b) {
    if (maj_a != maj_b) {
        return (maj_a > maj_b) ? 1 : -1;
    }
    if (min_a != min_b) {
        return (min_a > min_b) ? 1 : -1;
    }
    if (patch_a != patch_b) {
        return (patch_a > patch_b) ? 1 : -1;
    }
    return 0;
}

static int update_verify_slot_internal(u8 slot_index, const slot_desc_t *active_hint) {
    slot_desc_t slot;
    u8 parent_slot = IMMUT_ROOT_PARENT_SLOT;
    u32 parent_ver_maj = 0;
    u32 parent_ver_min = 0;
    u32 parent_ver_patch = 0;

    if (slot_index > 1) {
        return -1;
    }
    if (update_decode_slot(&slots[slot_index], &slot) != 0) {
        return -1;
    }
    if (slot.state != SLOT_STATE_PENDING && slot.state != SLOT_STATE_VALID && slot.state != SLOT_STATE_ACTIVE) {
        return -1;
    }
    if (slot.index != slot_index) {
        return -1;
    }
    if (slot.state != SLOT_STATE_ACTIVE && (slot.image_size == 0 || slot.crc32 == 0)) {
        return -1;
    }
    if (active_hint &&
        update_version_cmp(slot.version_major, slot.version_minor, slot.version_patch,
                           active_hint->version_major,
                           active_hint->version_minor,
                           active_hint->version_patch) < 0) {
        return -1;
    }

    if (active_hint) {
        parent_slot = active_hint->index;
        parent_ver_maj = active_hint->version_major;
        parent_ver_min = active_hint->version_minor;
        parent_ver_patch = active_hint->version_patch;
    }

    if (immutfs_verify_slot_manifest(slot_index,
                                     slot.image_size,
                                     slot.crc32,
                                     slot.version_major,
                                     slot.version_minor,
                                     slot.version_patch,
                                     parent_slot,
                                     parent_ver_maj,
                                     parent_ver_min,
                                     parent_ver_patch) != 0) {
        return -1;
    }

    return 0;
}

static update_module_state_t *update_find_module(u32 module_id) {
    for (u32 i = 0; i < UPDATE_MAX_MODULES; i++) {
        if (update_modules[i].active && update_modules[i].module_id == module_id) {
            return &update_modules[i];
        }
    }
    return (update_module_state_t *)0;
}

static update_module_state_t *update_find_or_alloc_module(u32 module_id) {
    update_module_state_t *slot = update_find_module(module_id);
    if (slot) {
        return slot;
    }

    for (u32 i = 0; i < UPDATE_MAX_MODULES; i++) {
        if (!update_modules[i].active) {
            update_modules[i].module_id = module_id;
            update_modules[i].version = 0;
            update_modules[i].previous_version = 0;
            update_modules[i].last_patch_hash = 0;
            update_modules[i].active = 1;
            update_modules[i]._pad[0] = 0;
            update_modules[i]._pad[1] = 0;
            update_modules[i]._pad[2] = 0;
            update_maint_stats.active_modules++;
            return &update_modules[i];
        }
    }

    return (update_module_state_t *)0;
}

static u32 update_ai_patch_score(const update_patch_req_t *req, u8 *anomaly_out) {
    ai_feature_vec_t fv;
    ai_response_t ar;
    u32 score;

    if (!req || !anomaly_out) {
        return 0;
    }

    fv.run_wait_ratio = (u8)((req->patch_size >> 8) & 0xFFu);
    fv.cache_miss_rate = (u8)(req->risk_hint & 0xFFu);
    fv.io_ratio = (u8)((req->module_id * 17u) & 0xFFu);
    fv.mem_pressure_pct = (u8)(req->patch_hash & 0xFFu);

    if (ai_infer_query(AI_QUERY_ANOMALY, &fv, &ar, 0) != 0) {
        *anomaly_out = 0xFFu;
        return 0xFFFFFFFFu;
    }

    *anomaly_out = ar.anomaly_score;
    score = (u32)ar.anomaly_score;
    score += (u32)(req->risk_hint & 0xFFu) / 4u;
    if (req->patch_size > 0x100000u) {
        score += 20u;
    }
    if (score > 255u) {
        score = 255u;
    }
    return score;
}

void update_init(void) {
    for (int i = 0; i < 2; i++) {
        slots[i].index          = (u8) i;
        slots[i].state          = SLOT_STATE_EMPTY;
        slots[i].boot_attempts  = 0;
        slots[i]._pad           = 0;
        slots[i].key_id = 0;
        slots[i].shadow.index = (u8)i;
        slots[i].shadow.state = SLOT_STATE_EMPTY;
        slots[i].shadow.boot_attempts = 0;
        slots[i].shadow._pad = 0;
        slots[i].shadow.image_size = 0;
        slots[i].shadow.crc32 = 0;
        slots[i].shadow.version_major = 0;
        slots[i].shadow.version_minor = 0;
        slots[i].shadow.version_patch = 0;
        slots[i].shadow_valid = 1;
        slots[i].shadow_pad[0] = 0;
        slots[i].shadow_pad[1] = 0;
        slots[i].shadow_pad[2] = 0;
        slots[i].image_size_ct = 0;
        slots[i].image_size_tag = 0;
        slots[i].crc32_ct = 0;
        slots[i].crc32_tag = 0;
        slots[i].version_major_ct = 0;
        slots[i].version_major_tag = 0;
        slots[i].version_minor_ct = 0;
        slots[i].version_minor_tag = 0;
        slots[i].version_patch_ct = 0;
        slots[i].version_patch_tag = 0;
        slots[i].metadata_version = 1;
        (void)update_encode_slot(&slots[i], 0, 0, 0, 0, 0);
        immutfs_stage_slot_manifest((u8)i, 0, 0, 0, 0, 0,
                                    IMMUT_ROOT_PARENT_SLOT, 0, 0, 0);
    }
    /* Slot A is always the factory default — mark VALID and ACTIVE */
    slots[0].state         = SLOT_STATE_ACTIVE;
    (void)update_encode_slot(&slots[0], 0, 0, 1, 0, 0);
    slots[0].shadow.index = 0;
    slots[0].shadow.state = SLOT_STATE_ACTIVE;
    slots[0].shadow.boot_attempts = 0;
    slots[0].shadow._pad = 0;
    slots[0].shadow.image_size = 0;
    slots[0].shadow.crc32 = 0;
    slots[0].shadow.version_major = 1;
    slots[0].shadow.version_minor = 0;
    slots[0].shadow.version_patch = 0;
    immutfs_stage_slot_manifest(0, 0, 0, 1, 0, 0,
                                IMMUT_ROOT_PARENT_SLOT, 0, 0, 0);
    immutfs_note_active_slot(0);

    for (u32 i = 0; i < UPDATE_MAX_MODULES; i++) {
        update_modules[i].module_id = 0;
        update_modules[i].version = 0;
        update_modules[i].previous_version = 0;
        update_modules[i].last_patch_hash = 0;
        update_modules[i].active = 0;
        update_modules[i]._pad[0] = 0;
        update_modules[i]._pad[1] = 0;
        update_modules[i]._pad[2] = 0;
    }

    update_maint_stats.background_apply_total = 0;
    update_maint_stats.background_apply_live = 0;
    update_maint_stats.background_apply_fail = 0;
    update_maint_stats.modular_apply_total = 0;
    update_maint_stats.rollback_total = 0;
    update_maint_stats.ai_test_pass = 0;
    update_maint_stats.ai_test_fail = 0;
    update_maint_stats.live_generation = 0;
    update_maint_stats.active_modules = 0;
}

int update_request_switch(u8 slot_index, u32 image_size, u32 crc32,
                          u32 ver_maj, u32 ver_min, u32 ver_patch,
                          u32 caller_pid)
{
    slot_desc_t active;

    if (slot_index > 1) {
        return -1;
    }
    if (update_slot_query(update_active_slot(), &active) != 0) {
        return -1;
    }
    if (slot_index == active.index) {
        return -1;
    }
    if (update_version_cmp(ver_maj, ver_min, ver_patch,
                           active.version_major,
                           active.version_minor,
                           active.version_patch) < 0) {
        return -1;
    }

    slots[slot_index].state          = SLOT_STATE_PENDING;
    slots[slot_index].boot_attempts  = 0;
    slots[slot_index].metadata_version++;
    if (update_encode_slot(&slots[slot_index], image_size, crc32,
                           ver_maj, ver_min, ver_patch) != 0) {
        return -1;
    }
    slots[slot_index].shadow.index = slot_index;
    slots[slot_index].shadow.state = SLOT_STATE_PENDING;
    slots[slot_index].shadow.boot_attempts = 0;
    slots[slot_index].shadow._pad = 0;
    slots[slot_index].shadow.image_size = image_size;
    slots[slot_index].shadow.crc32 = crc32;
    slots[slot_index].shadow.version_major = ver_maj;
    slots[slot_index].shadow.version_minor = ver_min;
    slots[slot_index].shadow.version_patch = ver_patch;
    slots[slot_index].shadow_valid = 1;
    immutfs_stage_slot_manifest(slot_index, image_size, crc32, ver_maj, ver_min, ver_patch,
                                active.index,
                                active.version_major,
                                active.version_minor,
                                active.version_patch);

    if (update_verify_slot_internal(slot_index, &active) != 0) {
        immutfs_note_slot_verify(0);
        slots[slot_index].state = SLOT_STATE_FAILED;
        if (slots[slot_index].shadow_valid) {
            slots[slot_index].shadow.state = SLOT_STATE_FAILED;
        }
        return -1;
    }
    immutfs_note_slot_verify(1);

    audit_record(AUDIT_UPDATE_SLOT, caller_pid, (u32) slot_index,
                 (ver_maj << 16) | (ver_min << 8) | ver_patch);
    return 0;
}

void update_boot_complete(int boot_ok) {
    for (int i = 0; i < 2; i++) {
        if (slots[i].state == SLOT_STATE_PENDING) {
            slots[i].boot_attempts++;
            if (boot_ok) {
                slot_desc_t active;
                slot_desc_t *active_ptr = (slot_desc_t *)0;

                if (slots[1 - i].state == SLOT_STATE_ACTIVE &&
                    update_decode_slot(&slots[1 - i], &active) == 0) {
                    active_ptr = &active;
                }
                if (update_verify_slot_internal((u8)i, active_ptr) != 0) {
                    immutfs_note_slot_verify(0);
                    slots[i].state = SLOT_STATE_FAILED;
                    if (slots[i].shadow_valid) {
                        slots[i].shadow.state = SLOT_STATE_FAILED;
                        slots[i].shadow.boot_attempts = slots[i].boot_attempts;
                    }
                    if (slots[1 - i].state == SLOT_STATE_VALID ||
                        slots[1 - i].state == SLOT_STATE_ACTIVE) {
                        slots[1 - i].state = SLOT_STATE_ACTIVE;
                        if (slots[1 - i].shadow_valid) {
                            slots[1 - i].shadow.state = SLOT_STATE_ACTIVE;
                        }
                        immutfs_note_rollback((u8)i, (u8)(1 - i));
                    }
                    audit_record(AUDIT_UPDATE_SLOT, 0, (u32)i, 0);
                    return;
                }
                immutfs_note_slot_verify(1);
                /* Success: activate new slot, retire old */
                slots[i].state = SLOT_STATE_ACTIVE;
                if (slots[i].shadow_valid) {
                    slots[i].shadow.state = SLOT_STATE_ACTIVE;
                    slots[i].shadow.boot_attempts = slots[i].boot_attempts;
                }
                int other = 1 - i;
                if (slots[other].state == SLOT_STATE_ACTIVE) {
                    slots[other].state = SLOT_STATE_VALID; /* rollback target */
                    if (slots[other].shadow_valid) {
                        slots[other].shadow.state = SLOT_STATE_VALID;
                    }
                }
                immutfs_note_active_slot((u8)i);
            } else {
                if (slots[i].boot_attempts >= UPDATE_MAX_BOOT_ATTEMPTS) {
                    slots[i].state = SLOT_STATE_FAILED;
                    if (slots[i].shadow_valid) {
                        slots[i].shadow.state = SLOT_STATE_FAILED;
                        slots[i].shadow.boot_attempts = slots[i].boot_attempts;
                    }
                    /* Auto-rollback: re-activate the other slot */
                    int other = 1 - i;
                    if (slots[other].state == SLOT_STATE_VALID ||
                        slots[other].state == SLOT_STATE_ACTIVE) {
                        slots[other].state = SLOT_STATE_ACTIVE;
                        if (slots[other].shadow_valid) {
                            slots[other].shadow.state = SLOT_STATE_ACTIVE;
                        }
                        immutfs_note_rollback((u8)i, (u8)other);
                    }
                }
            }
            audit_record(AUDIT_UPDATE_SLOT, 0, (u32) i, (u32) boot_ok);
            return;
        }
    }
}

u8 update_active_slot(void) {
    slot_desc_t slot;

    for (int i = 0; i < 2; i++) {
        if (slots[i].state == SLOT_STATE_ACTIVE && update_decode_slot(&slots[i], &slot) == 0) {
            return (u8) i;
        }
    }
    return 0;
}

int update_slot_query(u8 slot_index, slot_desc_t *out) {
    if (!out || slot_index > 1) {
        return -1;
    }

    return update_decode_slot(&slots[slot_index], out);
}

int update_query_immut_status(immutfs_stats_t *stats_out, immutfs_event_t *event_out) {
    if (!stats_out || !event_out) {
        return -1;
    }

    immutfs_get_stats(stats_out);
    immutfs_get_last_event(event_out);
    return 0;
}

int update_query_maint_status(update_maint_status_t *out) {
    if (!out) {
        return -1;
    }
    *out = update_maint_stats;
    return 0;
}

int update_apply_background_patch(const update_patch_req_t *req, update_patch_result_t *out) {
    update_module_state_t *module;
    u8 anomaly_score = 0;
    u32 ai_score;

    if (!req || !out) {
        return -1;
    }
    if (req->module_id == 0 || req->patch_hash == 0 || req->patch_size == 0) {
        return -1;
    }

    out->module_id = req->module_id;
    out->module_version = 0;
    out->ai_anomaly_score = 0;
    out->live_generation = update_maint_stats.live_generation;
    out->applied = 0;

    update_maint_stats.background_apply_total++;

    ai_score = update_ai_patch_score(req, &anomaly_score);
    out->ai_anomaly_score = ai_score;
    if (ai_score == 0xFFFFFFFFu || ai_score > 180u || req->risk_hint >= 240u) {
        update_maint_stats.ai_test_fail++;
        update_maint_stats.background_apply_fail++;
        audit_record(AUDIT_UPDATE_SLOT, 0, req->module_id,
                     0x4149464Cu); /* AIFL */
        return -1;
    }

    update_maint_stats.ai_test_pass++;
    module = update_find_or_alloc_module(req->module_id);
    if (!module) {
        update_maint_stats.background_apply_fail++;
        return -1;
    }

    module->previous_version = module->version;
    module->version++;
    module->last_patch_hash = req->patch_hash;

    update_maint_stats.background_apply_live++;
    update_maint_stats.modular_apply_total++;
    update_maint_stats.live_generation++;

    out->module_version = module->version;
    out->live_generation = update_maint_stats.live_generation;
    out->applied = 1;

    audit_record(AUDIT_UPDATE_SLOT, 0,
                 req->module_id,
                 0x42475054u); /* BGPT */
    (void)anomaly_score;
    return 0;
}

int update_rollback_module(u32 module_id) {
    update_module_state_t *module;

    if (module_id == 0) {
        return -1;
    }

    module = update_find_module(module_id);
    if (!module || module->version == 0 || module->previous_version == 0) {
        return -1;
    }

    module->version = module->previous_version;
    module->previous_version = (module->version > 1u) ? (module->version - 1u) : 0u;
    update_maint_stats.rollback_total++;
    update_maint_stats.live_generation++;

    audit_record(AUDIT_UPDATE_SLOT, 0,
                 module_id,
                 0x52424B4Du); /* RBKM */
    return 0;
}

int update_query_module_version(u32 module_id, u32 *version_out) {
    update_module_state_t *module;

    if (!version_out || module_id == 0) {
        return -1;
    }

    module = update_find_module(module_id);
    if (!module) {
        return -1;
    }
    *version_out = module->version;
    return 0;
}

int update_debug_corrupt(u8 slot_index, u32 field_mask) {
    if (slot_index > 1) {
        return -1;
    }

    if ((field_mask & UPDATE_DEBUG_CORRUPT_VERSION) != 0) {
        slots[slot_index].version_major_tag ^= 0x1u;
    }
    if ((field_mask & UPDATE_DEBUG_CORRUPT_CRC) != 0) {
        slots[slot_index].crc32_tag ^= 0x1u;
    }
    if ((field_mask & UPDATE_DEBUG_CORRUPT_SIZE) != 0) {
        slots[slot_index].image_size_tag ^= 0x1u;
    }
    return 0;
}

int update_verify_slot(u8 slot_index) {
    slot_desc_t active;
    slot_desc_t *active_ptr = (slot_desc_t *)0;
    u8 active_index = update_active_slot();
    int rc;

    if (slot_index != active_index && update_slot_query(active_index, &active) == 0) {
        active_ptr = &active;
    }

    rc = update_verify_slot_internal(slot_index, active_ptr);
    immutfs_note_slot_verify(rc == 0);
    return rc;
}

u32 update_integrity_scan(void) {
    slot_desc_t slot;
    u32 bad = 0;

    for (u8 i = 0; i < 2; i++) {
        if (slots[i].state == SLOT_STATE_EMPTY &&
            slots[i].shadow_valid &&
            slots[i].shadow.state == SLOT_STATE_EMPTY) {
            continue;
        }
        if (update_decode_slot(&slots[i], &slot) != 0) {
            bad++;
        }
    }

    return bad;
}

int update_repair_slot(u8 slot_index) {
    if (slot_index > 1 || !slots[slot_index].shadow_valid) {
        return -1;
    }

    slots[slot_index].state = slots[slot_index].shadow.state;
    slots[slot_index].boot_attempts = slots[slot_index].shadow.boot_attempts;
    slots[slot_index].metadata_version++;
    immutfs_stage_slot_manifest(slot_index,
                                slots[slot_index].shadow.image_size,
                                slots[slot_index].shadow.crc32,
                                slots[slot_index].shadow.version_major,
                                slots[slot_index].shadow.version_minor,
                                slots[slot_index].shadow.version_patch,
                                (u8)(1 - slot_index),
                                slots[1 - slot_index].shadow.version_major,
                                slots[1 - slot_index].shadow.version_minor,
                                slots[1 - slot_index].shadow.version_patch);
    if (update_encode_slot(&slots[slot_index],
                           slots[slot_index].shadow.image_size,
                           slots[slot_index].shadow.crc32,
                           slots[slot_index].shadow.version_major,
                           slots[slot_index].shadow.version_minor,
                           slots[slot_index].shadow.version_patch) != 0) {
        return -1;
    }

    audit_record(AUDIT_HEAL, 0, slot_index, 0x55505250u); /* UPRP */
    return 0;
}

u32 update_repair_all(void) {
    slot_desc_t slot;
    u32 repaired = 0;

    for (u8 i = 0; i < 2; i++) {
        if (update_decode_slot(&slots[i], &slot) == 0) {
            continue;
        }
        if (update_repair_slot(i) == 0) {
            repaired++;
        }
    }

    return repaired;
}

int update_force_rollback(u8 slot_index) {
    int other;

    if (slot_index > 1) {
        return -1;
    }

    other = 1 - (int)slot_index;
    slots[slot_index].state = SLOT_STATE_FAILED;
    if (slots[slot_index].shadow_valid) {
        slots[slot_index].shadow.state = SLOT_STATE_FAILED;
    }
    if (slots[other].state == SLOT_STATE_VALID || slots[other].state == SLOT_STATE_ACTIVE) {
        slots[other].state = SLOT_STATE_ACTIVE;
        if (slots[other].shadow_valid) {
            slots[other].shadow.state = SLOT_STATE_ACTIVE;
        }
        immutfs_note_rollback(slot_index, (u8)other);
        audit_record(AUDIT_HEAL, 0, slot_index, 0x55524F4Cu); /* UROL */
        return 0;
    }

    return -1;
}

/* ── VGA dump ────────────────────────────────────────────────────────────── */
#define UP_VGA  ((volatile unsigned short *) 0xB8000)
#define UP_W    80
#define UP_H    25
#define UP_CLR  0x09   /* bright-blue on black */

static int up_row = 0, up_col = 0;
void update_set_cursor(int r, int c) { up_row = r; up_col = c; }

static void up_putc(char c) {
    if (c == '\n') { up_col = 0; up_row++; }
    else {
        UP_VGA[up_row * UP_W + up_col] =
            (unsigned short)((UP_CLR << 8) | (unsigned char) c);
        if (++up_col >= UP_W) { up_col = 0; up_row++; }
    }
    if (up_row >= UP_H) { up_row = 0; }
}
static void up_str(const char *s) { for (; *s; s++) up_putc(*s); }
static void up_hex(u32 v) {
    const char *d = "0123456789ABCDEF";
    up_putc('0'); up_putc('x');
    for (int sh = 28; sh >= 0; sh -= 4) up_putc(d[(v >> sh) & 0xF]);
}
static void up_u8(u8 v) {
    const char *d = "0123456789ABCDEF";
    up_putc(d[v >> 4]); up_putc(d[v & 0xF]);
}

static const char *slot_state_str(u8 s) {
    switch (s) {
        case SLOT_STATE_EMPTY:   return "EMPTY  ";
        case SLOT_STATE_VALID:   return "VALID  ";
        case SLOT_STATE_PENDING: return "PENDING";
        case SLOT_STATE_ACTIVE:  return "ACTIVE ";
        case SLOT_STATE_FAILED:  return "FAILED ";
        default:                 return "UNKNOWN";
    }
}

void update_dump(void) {
    slot_desc_t slot;

    up_str("=== A/B SLOT TABLE ===\n");
    for (int i = 0; i < 2; i++) {
        if (update_decode_slot(&slots[i], &slot) != 0) {
            up_str("  Slot "); up_putc('A' + i);
            up_str(": TAMPERED\n");
            continue;
        }
        up_str("  Slot "); up_putc('A' + i);
        up_str(": "); up_str(slot_state_str(slot.state));
        up_str(" v"); up_u8((u8) slot.version_major);
        up_putc('.');   up_u8((u8) slot.version_minor);
        up_putc('.');   up_u8((u8) slot.version_patch);
        up_str(" tries="); up_u8(slot.boot_attempts);
        up_str(" crc="); up_hex(slot.crc32);
        up_str("\n");
    }
    up_str("  Active slot: "); up_putc('A' + update_active_slot());
    up_str("\n");
}
