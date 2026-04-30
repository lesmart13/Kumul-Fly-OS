/*
 * uaccess.h - safe user/kernel copy helpers
 */

#ifndef UACCESS_H
#define UACCESS_H

#include "types.h"

int copy_from_user(void *dst, const void *user_src, u32 len);
int copy_to_user(void *user_dst, const void *src, u32 len);

#endif /* UACCESS_H */
