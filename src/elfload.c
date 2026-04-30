/*
 * elfload.c - M22 minimal ELF32 loader validation
 */

#include "elfload.h"

#define ELF_MAGIC0 0x7Fu
#define ELF_MAGIC1 'E'
#define ELF_MAGIC2 'L'
#define ELF_MAGIC3 'F'

#define ELFCLASS32 1u
#define ELFDATA2LSB 1u

#define ET_EXEC 2u
#define ET_DYN  3u
#define EM_386  3u

#define PT_LOAD 1u

typedef struct {
    u8  e_ident[16];
    u16 e_type;
    u16 e_machine;
    u32 e_version;
    u32 e_entry;
    u32 e_phoff;
    u32 e_shoff;
    u32 e_flags;
    u16 e_ehsize;
    u16 e_phentsize;
    u16 e_phnum;
    u16 e_shentsize;
    u16 e_shnum;
    u16 e_shstrndx;
} __attribute__((packed)) elf32_ehdr_t;

typedef struct {
    u32 p_type;
    u32 p_offset;
    u32 p_vaddr;
    u32 p_paddr;
    u32 p_filesz;
    u32 p_memsz;
    u32 p_flags;
    u32 p_align;
} __attribute__((packed)) elf32_phdr_t;

int elfload_validate(const void *image, u32 image_size, elfload_info_t *out) {
    const elf32_ehdr_t *eh;
    const u8 *bytes = (const u8 *)image;
    u32 seg_count = 0u;
    u32 file_total = 0u;
    u32 mem_total = 0u;

    if (!image || image_size < (u32)sizeof(elf32_ehdr_t)) {
        return -1;
    }

    eh = (const elf32_ehdr_t *)image;
    if (eh->e_ident[0] != ELF_MAGIC0 ||
        eh->e_ident[1] != ELF_MAGIC1 ||
        eh->e_ident[2] != ELF_MAGIC2 ||
        eh->e_ident[3] != ELF_MAGIC3) {
        return -1;
    }
    if (eh->e_ident[4] != ELFCLASS32 || eh->e_ident[5] != ELFDATA2LSB) {
        return -1;
    }
    if ((eh->e_type != ET_EXEC && eh->e_type != ET_DYN) || eh->e_machine != EM_386) {
        return -1;
    }
    if (eh->e_phentsize != sizeof(elf32_phdr_t)) {
        return -1;
    }
    if (eh->e_phnum == 0u || eh->e_phnum > ELFLOAD_MAX_SEGMENTS) {
        return -1;
    }
    if (eh->e_phoff > image_size) {
        return -1;
    }
    if (eh->e_phoff + ((u32)eh->e_phnum * (u32)eh->e_phentsize) > image_size) {
        return -1;
    }

    for (u32 i = 0u; i < (u32)eh->e_phnum; i++) {
        const elf32_phdr_t *ph = (const elf32_phdr_t *)(bytes + eh->e_phoff + (i * sizeof(elf32_phdr_t)));
        if (ph->p_type != PT_LOAD) {
            continue;
        }
        if (ph->p_filesz > ph->p_memsz) {
            return -1;
        }
        if (ph->p_offset > image_size || ph->p_offset + ph->p_filesz > image_size) {
            return -1;
        }
        seg_count++;
        file_total += ph->p_filesz;
        mem_total += ph->p_memsz;
    }

    if (seg_count == 0u) {
        return -1;
    }

    if (out) {
        out->entry = eh->e_entry;
        out->segment_count = seg_count;
        out->total_file_bytes = file_total;
        out->total_mem_bytes = mem_total;
    }
    return 0;
}