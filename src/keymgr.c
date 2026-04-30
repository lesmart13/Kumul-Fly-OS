/*
 * keymgr.c - In-kernel key manager for encrypted metadata prototype paths
 */

#include "keymgr.h"
#include "crypto_stub.h"

#define KEYMGR_MAX_KEYS 4

typedef struct {
    u32 key_id;
    u32 material;
    u8  valid;
    u8  _pad[3];
} keymgr_keyslot_t;

static keymgr_keyslot_t keymgr_keys[KEYMGR_MAX_KEYS];
static u32 keymgr_active_slot;
static keymgr_stats_t keymgr_stats;

static int keymgr_find_slot(u32 key_id) {
    for (int i = 0; i < KEYMGR_MAX_KEYS; i++) {
        if (keymgr_keys[i].valid && keymgr_keys[i].key_id == key_id) {
            return i;
        }
    }
    return -1;
}

static u32 keymgr_compute_tag(u32 ciphertext, u32 nonce, u32 key_id) {
    return crypto_mix32(ciphertext, nonce, key_id ^ 0xA5A5A5A5u);
}

void keymgr_init(void) {
    for (int i = 0; i < KEYMGR_MAX_KEYS; i++) {
        keymgr_keys[i].key_id = 0;
        keymgr_keys[i].material = 0;
        keymgr_keys[i].valid = 0;
        keymgr_keys[i]._pad[0] = 0;
        keymgr_keys[i]._pad[1] = 0;
        keymgr_keys[i]._pad[2] = 0;
    }
    keymgr_active_slot = 0;
    keymgr_keys[0].key_id = 1;
    keymgr_keys[0].material = 0x13579BDFu;
    keymgr_keys[0].valid = 1;

    keymgr_stats.active_key_id = 1;
    keymgr_stats.rotations = 0;
    keymgr_stats.wrap_ops = 0;
    keymgr_stats.unwrap_ops = 0;
    keymgr_stats.integrity_failures = 0;
}

void keymgr_rotate(void) {
    u32 next_key_id = keymgr_stats.active_key_id + 1;
    u32 next_slot = (keymgr_active_slot + 1u) % KEYMGR_MAX_KEYS;

    keymgr_stats.active_key_id++;
    keymgr_active_slot = next_slot;
    keymgr_keys[keymgr_active_slot].key_id = next_key_id;
    keymgr_keys[keymgr_active_slot].material = crypto_mix32(keymgr_keys[(keymgr_active_slot + KEYMGR_MAX_KEYS - 1u) % KEYMGR_MAX_KEYS].material,
                                                            next_key_id,
                                                            0x1F123BB5u);
    keymgr_keys[keymgr_active_slot].valid = 1;
    keymgr_stats.rotations++;
}

u32 keymgr_active_key_id(void) {
    return keymgr_stats.active_key_id;
}

void keymgr_wrap_u32(u32 plaintext, u32 nonce, u32 *ciphertext_out, u32 *tag_out) {
    u32 ciphertext;

    if (!ciphertext_out || !tag_out) {
        return;
    }

    ciphertext = crypto_xor_stream32(plaintext,
                                     keymgr_keys[keymgr_active_slot].material,
                                     nonce);
    *ciphertext_out = ciphertext;
    *tag_out = keymgr_compute_tag(ciphertext, nonce, keymgr_stats.active_key_id);
    keymgr_stats.wrap_ops++;
}

int keymgr_unwrap_u32(u32 ciphertext, u32 nonce, u32 tag, u32 *plaintext_out) {
    return keymgr_unwrap_u32_with_key(ciphertext, nonce, tag,
                                      keymgr_stats.active_key_id,
                                      plaintext_out);
}

int keymgr_unwrap_u32_with_key(u32 ciphertext, u32 nonce, u32 tag, u32 key_id,
                               u32 *plaintext_out) {
    u32 expected_tag;
    int slot_index;

    if (!plaintext_out) {
        return -1;
    }

    slot_index = keymgr_find_slot(key_id);
    if (slot_index < 0) {
        keymgr_stats.integrity_failures++;
        return -1;
    }

    expected_tag = keymgr_compute_tag(ciphertext, nonce, key_id);
    if (expected_tag != tag) {
        keymgr_stats.integrity_failures++;
        return -1;
    }

    *plaintext_out = crypto_xor_stream32(ciphertext,
                                         keymgr_keys[slot_index].material,
                                         nonce);
    keymgr_stats.unwrap_ops++;
    return 0;
}

void keymgr_get_stats(keymgr_stats_t *out) {
    if (!out) {
        return;
    }
    *out = keymgr_stats;
}
