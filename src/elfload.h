/*
 * elfload.h - M22 minimal ELF32 loader validation surface
 */

#ifndef ELFLOAD_H
#define ELFLOAD_H

#include "types.h"

#define ELFLOAD_MAX_SEGMENTS 8u

typedef struct {
    u32 entry;
    u32 segment_count;
    u32 total_file_bytes;
    u32 total_mem_bytes;
} elfload_info_t;

int elfload_validate(const void *image, u32 image_size, elfload_info_t *out);

#endif /* ELFLOAD_H */