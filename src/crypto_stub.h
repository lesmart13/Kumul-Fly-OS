/*
 * crypto_stub.h - Tiny deterministic crypto helpers for kernel prototype
 */

#ifndef CRYPTO_STUB_H
#define CRYPTO_STUB_H

#include "types.h"

u32 crypto_mix32(u32 v0, u32 v1, u32 v2);
u32 crypto_xor_stream32(u32 value, u32 key, u32 nonce);

#endif /* CRYPTO_STUB_H */
