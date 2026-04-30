/*
 * update.h — Immutable A/B boot slot system
 * Closes gaps:
 *   Update mechanism   — atomic, verified, rollback-capable updates
 *   Security           — system image is read-only; no partial-update state
 *   Offline-first      — update status is tracked on-device; no cloud needed
 */

#ifndef UPDATE_H
#define UPDATE_H

#include "types.h"
#include "immutfs.h"

/* ── Slot states ─────────────────────────────────────────────────────────── */
#define SLOT_STATE_EMPTY    0   /* no image present                           */
#define SLOT_STATE_VALID    1   /* image present and signature verified       */
#define SLOT_STATE_PENDING  2   /* new image written; activate on next boot   */
#define SLOT_STATE_ACTIVE   3   /* currently booted from this slot           */
#define SLOT_STATE_FAILED   4   /* boot failed; slot is quarantined           */

/* ── Slot descriptor ─────────────────────────────────────────────────────── */
typedef struct {
    u8  index;           /* 0 = slot A, 1 = slot B                          */
    u8  state;           /* SLOT_STATE_*                                     */
    u8  boot_attempts;   /* incremented on each boot try                     */
    u8  _pad;
    u32 image_size;      /* bytes                                            */
    u32 crc32;           /* image integrity check (CRC-32)                   */
    u32 version_major;
    u32 version_minor;
    u32 version_patch;
} slot_desc_t;

#define UPDATE_MAX_BOOT_ATTEMPTS 3

#define UPDATE_DEBUG_CORRUPT_VERSION (1u << 0)
#define UPDATE_DEBUG_CORRUPT_CRC     (1u << 1)
#define UPDATE_DEBUG_CORRUPT_SIZE    (1u << 2)

#define UPDATE_QUERY_ACTIVE_SLOT   0x01
#define UPDATE_QUERY_IMMUT_STATUS  0x02
#define UPDATE_QUERY_MAINT_STATUS  0x03
#define UPDATE_APPLY_BACKGROUND_PATCH 0x10
#define UPDATE_ROLLBACK_MODULE     0x11
#define UPDATE_QUERY_MODULE_VERSION 0x12

#define UPDATE_MAX_MODULES 8

typedef struct {
    u32 module_id;
    u32 patch_hash;
    u32 patch_size;
    u32 risk_hint;
} update_patch_req_t;

typedef struct {
    u32 module_id;
    u32 module_version;
    u32 ai_anomaly_score;
    u32 live_generation;
    u32 applied;
} update_patch_result_t;

typedef struct {
    u32 background_apply_total;
    u32 background_apply_live;
    u32 background_apply_fail;
    u32 modular_apply_total;
    u32 rollback_total;
    u32 ai_test_pass;
    u32 ai_test_fail;
    u32 live_generation;
    u32 active_modules;
} update_maint_status_t;

void update_init(void);

/*
 * Mark `slot_index` as PENDING (new image written).
 * The other slot becomes the rollback target.
 * Requires CAP_UPDATE — caller verifies before calling.
 */
int update_request_switch(u8 slot_index, u32 image_size, u32 crc32,
                          u32 ver_maj, u32 ver_min, u32 ver_patch,
                          u32 caller_pid);

/*
 * Called at boot to activate the PENDING slot (or roll back on failure).
 * `boot_ok` = 1 means the system reached userspace successfully.
 */
void update_boot_complete(int boot_ok);

/* Return the currently active slot (0 or 1). */
u8 update_active_slot(void);
int update_slot_query(u8 slot_index, slot_desc_t *out);
int update_query_immut_status(immutfs_stats_t *stats_out, immutfs_event_t *event_out);
int update_query_maint_status(update_maint_status_t *out);
int update_apply_background_patch(const update_patch_req_t *req, update_patch_result_t *out);
int update_rollback_module(u32 module_id);
int update_query_module_version(u32 module_id, u32 *version_out);
int update_debug_corrupt(u8 slot_index, u32 field_mask);
int update_verify_slot(u8 slot_index);
u32 update_integrity_scan(void);
int update_repair_slot(u8 slot_index);
u32 update_repair_all(void);
int update_force_rollback(u8 slot_index);

/* Print slot table to VGA. */
void update_dump(void);

#endif /* UPDATE_H */
