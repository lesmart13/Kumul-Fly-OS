/*
 * platform.c — Platform identity registry
 */

#include "platform.h"
#include "audit.h"

static platform_profile_t g_profile;
static int g_initialized = 0;

void platform_init(u8 class, u32 compute_score, u32 memory_kb,
                   u8 cap_flags, u32 battery_level)
{
    g_profile.class         = class;
    g_profile.cap_flags     = cap_flags;
    g_profile._pad[0]       = 0;
    g_profile._pad[1]       = 0;
    g_profile.compute_score = compute_score;
    g_profile.memory_kb     = memory_kb;
    g_profile.battery_level = battery_level;
    g_initialized           = 1;
    audit_record(AUDIT_PLATFORM, (u32)class, compute_score, memory_kb);
}

void platform_get_profile(platform_profile_t *out)
{
    if (!out) return;
    *out = g_profile;
}

u8 platform_class(void)
{
    return g_initialized ? g_profile.class : PLATFORM_CLASS_UNKNOWN;
}

u32 platform_compute_score(void)
{
    return g_initialized ? g_profile.compute_score : 0u;
}
