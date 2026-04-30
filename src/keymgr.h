/*
 * keymgr.h - In-kernel key manager for encrypted metadata prototype paths
 */

#ifndef KEYMGR_H
#define KEYMGR_H

#include "types.h"

typedef struct {
    u32 active_key_id;
    u32 rotations;
    u32 wrap_ops;
    u32 unwrap_ops;
    u32 integrity_failures;
} keymgr_stats_t;

void keymgr_init(void);
void keymgr_rotate(void);
u32 keymgr_active_key_id(void);

void keymgr_wrap_u32(u32 plaintext, u32 nonce, u32 *ciphertext_out, u32 *tag_out);
int keymgr_unwrap_u32(u32 ciphertext, u32 nonce, u32 tag, u32 *plaintext_out);
int keymgr_unwrap_u32_with_key(u32 ciphertext, u32 nonce, u32 tag, u32 key_id,
                               u32 *plaintext_out);

void keymgr_get_stats(keymgr_stats_t *out);

#endif /* KEYMGR_H */
