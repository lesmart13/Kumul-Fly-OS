/*
 * crypto_stub.c - Tiny deterministic crypto helpers for kernel prototype
 */

#include "crypto_stub.h"

u32 crypto_mix32(u32 v0, u32 v1, u32 v2) {
    u32 x = v0 ^ 0x9E3779B9u;
    x ^= (v1 + 0x7F4A7C15u) + (x << 6) + (x >> 2);
    x ^= (v2 + 0x85EBCA6Bu) + (x << 6) + (x >> 2);
    x ^= (x >> 16);
    x *= 0x85EBCA6Bu;
    x ^= (x >> 13);
    x *= 0xC2B2AE35u;
    x ^= (x >> 16);
    return x;
}

u32 crypto_xor_stream32(u32 value, u32 key, u32 nonce) {
    u32 stream = crypto_mix32(key, nonce, 0xC0DEC0DEu);
    return value ^ stream;
}
