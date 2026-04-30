/*
 * uaccess.c - validated user-space copy functions
 */

#include "uaccess.h"

#include "sched.h"
#include "vmm.h"

static void uaccess_copy_bytes(void *dst, const void *src, u32 len) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (u32 i = 0; i < len; i++) {
        d[i] = s[i];
    }
}

static int uaccess_validate_user_ptr(const void *user_ptr, u32 len) {
    u32 pid = sched_current_pid();
    u32 *pd = (u32 *)(unsigned long)sched_current_page_directory();

    if (pid == 0u) {
        return 1;
    }

    if (!pd) {
        pd = vmm_active_directory();
    }

    return vmm_is_user_range_valid(pd, user_ptr, len);
}

int copy_from_user(void *dst, const void *user_src, u32 len) {
    if (!dst || !user_src) {
        return -1;
    }

    if (!uaccess_validate_user_ptr(user_src, len)) {
        return -1;
    }

    uaccess_copy_bytes(dst, user_src, len);
    return 0;
}

int copy_to_user(void *user_dst, const void *src, u32 len) {
    if (!user_dst || !src) {
        return -1;
    }

    if (!uaccess_validate_user_ptr(user_dst, len)) {
        return -1;
    }

    uaccess_copy_bytes(user_dst, src, len);
    return 0;
}
