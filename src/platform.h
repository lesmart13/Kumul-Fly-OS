/*
 * platform.h — Platform identity and device class abstraction
 *
 * Provides a unified descriptor for the hardware environment so that the app
 * runtime, device linker, and hybrid scheduler can make class-appropriate
 * decisions without touching hardware directly.
 *
 * Supported classes: Desktop, Mobile, Web (WASM), IoT.
 */

#ifndef PLATFORM_H
#define PLATFORM_H

#include "types.h"

/* ── Platform classes ─────────────────────────────────────────────────────── */
#define PLATFORM_CLASS_UNKNOWN  0x00   /* not yet initialised                  */
#define PLATFORM_CLASS_DESKTOP  0x01   /* x86/ARM workstation or laptop        */
#define PLATFORM_CLASS_MOBILE   0x02   /* smartphone / tablet                  */
#define PLATFORM_CLASS_WEB      0x03   /* WASM / browser runtime               */
#define PLATFORM_CLASS_IOT      0x04   /* embedded / microcontroller           */

/* ── Capability flags (bitmask stored in platform_profile_t.cap_flags) ───── */
#define PLATFORM_CAP_DISPLAY    (1u << 0)   /* has a screen                   */
#define PLATFORM_CAP_NETWORK    (1u << 1)   /* has network connectivity        */
#define PLATFORM_CAP_SENSORS    (1u << 2)   /* has environmental sensors       */
#define PLATFORM_CAP_BATTERY    (1u << 3)   /* battery-powered device          */

/* ── Profile descriptor ──────────────────────────────────────────────────── */
typedef struct {
    u8  class;            /* PLATFORM_CLASS_*                                  */
    u8  cap_flags;        /* PLATFORM_CAP_* bitmask                            */
    u8  _pad[2];
    u32 compute_score;    /* normalised 0-100 (higher = more capable)          */
    u32 memory_kb;        /* usable RAM in kibibytes                           */
    u32 battery_level;    /* 0-100 %; 0xFF = not applicable (AC-powered)       */
} platform_profile_t;

/*
 * Register this boot's platform identity.
 * Must be called once, before apprt / devlink / hybrid modules are init'd.
 */
void platform_init(u8 class, u32 compute_score, u32 memory_kb,
                   u8 cap_flags, u32 battery_level);

/* Populate *out with the current platform profile. */
void platform_get_profile(platform_profile_t *out);

/* Quick accessors. */
u8  platform_class(void);
u32 platform_compute_score(void);

#endif /* PLATFORM_H */
