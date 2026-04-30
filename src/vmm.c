/*
 * vmm.c — Virtual Memory Manager implementation
 * Closes gaps: Security (W^X, null-guard), Hardware abstraction
 */

#include "vmm.h"
#include "audit.h"
#include "types.h"

/* Forward declarations from kernel.c / heap */
extern unsigned int kernel_tick_count;

/* kmalloc_aligned is defined in kernel.c */
void *kmalloc_aligned(u32 size, u32 alignment);

/* ── Low-level CR helpers ────────────────────────────────────────────────── */
static u32 vmm_read_cr0(void) {
    u32 v;
    __asm__ volatile ("mov %%cr0, %0" : "=r"(v));
    return v;
}
static void vmm_write_cr0(u32 v) {
    __asm__ volatile ("mov %0, %%cr0" :: "r"(v));
}
static void vmm_write_cr3(u32 v) {
    __asm__ volatile ("mov %0, %%cr3" :: "r"(v) : "memory");
}
static void vmm_invlpg(void *addr) {
    __asm__ volatile ("invlpg (%0)" :: "r"(addr) : "memory");
}

/* ── Zero a u32 array ────────────────────────────────────────────────────── */
static void vmm_zero(u32 *p, u32 count) {
    for (u32 i = 0; i < count; i++) { p[i] = 0; }
}

static u32 *g_kernel_page_directory = (u32 *)0;
static u32 *g_active_page_directory = (u32 *)0;
static vmm_aspace_stats_t g_aspace_stats;

/* ── VGA print helpers (audit.c owns a_row/a_col; we use kernel print) ──── */
static void vmm_print_str(const char *s);
static void vmm_print_hex(u32 v);

/* ────────────────────────────────────────────────────────────────────────── */
void vmm_init(u32 *page_directory, u32 *first_page_table) {
    /*
     * Build identity map 0–4 MiB.
     *
     * W^X policy:
     *   Pages 0x00100000–0x002FFFFF (kernel text/rodata) → PRESENT only (no WRITE)
     *   Pages 0x00300000–0x003FFFFF (kernel data/stack)  → PRESENT | WRITE
     *   Page  0x00000000            → UNMAPPED (null guard)
     *
     * At this stage we use coarse 4-KiB granularity with a simple heuristic:
     *   frames 0..255  (0x00000000–0x000FFFFF)  low/BIOS  → PRESENT|WRITE
     *   frames 256..767 (0x00100000–0x002FFFFF) kernel img → PRESENT (no W)
     *   frames 768..1023 (0x00300000–0x003FFFFF) data heap → PRESENT|WRITE
     */
    for (u32 i = 0; i < 1024; i++) {
        u32 flags;
        if (i >= 256 && i < 768) {
            /* Kernel image region — code + rodata: present, not writable */
            flags = VMM_PRESENT;
        } else {
            /* Low memory, heap, stack: present + writable */
            flags = VMM_PRESENT | VMM_WRITE;
        }
        first_page_table[i] = (i * 0x1000) | flags;
    }

    /* Install page table 0 in directory */
    page_directory[0] = ((u32) first_page_table) | VMM_PRESENT | VMM_WRITE;

    /* Null-page guard: unmap VA 0x0 explicitly */
    first_page_table[0] = 0;
    vmm_invlpg((void *) 0x00000000);

    vmm_write_cr3((u32) page_directory);
    vmm_write_cr0(vmm_read_cr0() | 0x80000000u);
    g_kernel_page_directory = page_directory;
    g_active_page_directory = page_directory;
    g_aspace_stats.created_spaces = 0u;
    g_aspace_stats.destroyed_spaces = 0u;
    g_aspace_stats.destroyed_user_pdes = 0u;
    g_aspace_stats.destroyed_user_ptes = 0u;

    audit_record(AUDIT_MEM_FAULT, 0, 0, 0x00000000); /* log guard install  */
}

int vmm_map(u32 *page_directory, u32 virtual_addr, u32 physical_addr,
            u32 flags, u32 caller_pid)
{
    /* Never allow a mapping at VA 0 (null-page guard) */
    if (virtual_addr == 0) {
        audit_record(AUDIT_MEM_FAULT, caller_pid, 0, virtual_addr);
        return -1;
    }

    if ((flags & VMM_USER) && virtual_addr < VMM_USER_SPACE_BASE) {
        audit_record(AUDIT_MEM_FAULT, caller_pid, 0, virtual_addr);
        return -1;
    }

    if (!(flags & VMM_USER) && virtual_addr >= VMM_USER_SPACE_BASE) {
        audit_record(AUDIT_MEM_FAULT, caller_pid, 0, virtual_addr);
        return -1;
    }

    u32 pde_idx = (virtual_addr >> 22) & 0x3FF;
    u32 pte_idx = (virtual_addr >> 12) & 0x3FF;
    u32 *pt;

    if ((page_directory[pde_idx] & VMM_PRESENT) == 0) {
        pt = (u32 *) kmalloc_aligned(4096, 4096);
        if (!pt) { return -1; }
        vmm_zero(pt, 1024);
        page_directory[pde_idx] = ((u32) pt & VMM_FRAME_MASK)
                                  | VMM_PRESENT | VMM_WRITE
                                  | (flags & VMM_USER);
    } else {
        if ((flags & VMM_USER) && ((page_directory[pde_idx] & VMM_USER) == 0u)) {
            audit_record(AUDIT_MEM_FAULT, caller_pid, 0, virtual_addr);
            return -1;
        }
        if (!(flags & VMM_USER) && (page_directory[pde_idx] & VMM_USER)) {
            audit_record(AUDIT_MEM_FAULT, caller_pid, 0, virtual_addr);
            return -1;
        }
        pt = (u32 *) (page_directory[pde_idx] & VMM_FRAME_MASK);
    }

    pt[pte_idx] = (physical_addr & VMM_FRAME_MASK) | (flags & 0xFFF);
    vmm_invlpg((void *) virtual_addr);

    audit_record(AUDIT_MEM_FAULT, caller_pid, 0, virtual_addr);
    return 0;
}

u32 *vmm_kernel_directory(void) {
    return g_kernel_page_directory;
}

int vmm_map_user_page(u32 virtual_addr, u32 physical_addr, u8 writable, u32 caller_pid) {
    u32 flags = VMM_PRESENT | VMM_USER;
    if (writable) {
        flags |= VMM_WRITE;
    }

    if (!g_kernel_page_directory) {
        return -1;
    }

    return vmm_map(g_kernel_page_directory, virtual_addr, physical_addr, flags, caller_pid);
}

u32 *vmm_create_user_address_space(void) {
    u32 *pd;

    if (!g_kernel_page_directory) {
        return (u32 *)0;
    }

    pd = (u32 *)kmalloc_aligned(4096u, 4096u);
    if (!pd) {
        return (u32 *)0;
    }

    vmm_zero(pd, 1024u);

    for (u32 i = 0; i < (VMM_USER_SPACE_BASE >> 22); i++) {
        pd[i] = g_kernel_page_directory[i];
    }

    g_aspace_stats.created_spaces++;

    return pd;
}

int vmm_destroy_user_address_space(u32 *page_directory) {
    u32 user_pde_base;
    u32 pdes = 0u;
    u32 ptes = 0u;

    if (!page_directory) {
        return -1;
    }
    if (page_directory == g_kernel_page_directory) {
        return -1;
    }

    user_pde_base = (VMM_USER_SPACE_BASE >> 22);
    for (u32 i = user_pde_base; i < 1024u; i++) {
        u32 pde = page_directory[i];
        if ((pde & VMM_PRESENT) == 0u) {
            continue;
        }

        u32 *pt = (u32 *)(unsigned long)(pde & VMM_FRAME_MASK);
        for (u32 j = 0u; j < 1024u; j++) {
            if (pt[j] & VMM_PRESENT) {
                pt[j] = 0u;
                ptes++;
            }
        }

        page_directory[i] = 0u;
        pdes++;
    }

    if (g_active_page_directory == page_directory && g_kernel_page_directory) {
        vmm_switch_address_space(g_kernel_page_directory);
    }

    g_aspace_stats.destroyed_spaces++;
    g_aspace_stats.destroyed_user_pdes += pdes;
    g_aspace_stats.destroyed_user_ptes += ptes;
    return 0;
}

int vmm_map_user_page_in_as(u32 *page_directory,
                            u32 virtual_addr,
                            u32 physical_addr,
                            u8 writable,
                            u32 caller_pid) {
    u32 flags = VMM_PRESENT | VMM_USER;
    if (writable) {
        flags |= VMM_WRITE;
    }
    if (!page_directory) {
        return -1;
    }
    return vmm_map(page_directory, virtual_addr, physical_addr, flags, caller_pid);
}

void vmm_switch_address_space(u32 *page_directory) {
    if (!page_directory) {
        return;
    }
    vmm_write_cr3((u32)(unsigned long)page_directory);
    g_active_page_directory = page_directory;
}

u32 *vmm_active_directory(void) {
    if (g_active_page_directory) {
        return g_active_page_directory;
    }
    return g_kernel_page_directory;
}

int vmm_is_user_range_valid(u32 *page_directory, const void *user_ptr, u32 len) {
    u32 start;
    u32 end;
    u32 cur;

    if (!page_directory || !user_ptr) {
        return 0;
    }

    if (len == 0u) {
        return 1;
    }

    start = (u32)(unsigned long)user_ptr;
    if (start < VMM_USER_SPACE_BASE) {
        return 0;
    }

    end = start + len - 1u;
    if (end < start || end < VMM_USER_SPACE_BASE) {
        return 0;
    }

    for (cur = (start & 0xFFFFF000u); ; cur += 0x1000u) {
        if (vmm_translate(page_directory, cur) == 0u) {
            return 0;
        }
        if (cur >= (end & 0xFFFFF000u)) {
            break;
        }
        if (cur == 0xFFFFF000u) {
            return 0;
        }
    }

    return 1;
}

void vmm_get_aspace_stats(vmm_aspace_stats_t *out) {
    if (!out) {
        return;
    }
    *out = g_aspace_stats;
}

void vmm_unmap(u32 *page_directory, u32 virtual_addr) {
    u32 pde_idx = (virtual_addr >> 22) & 0x3FF;
    u32 pte_idx = (virtual_addr >> 12) & 0x3FF;

    if ((page_directory[pde_idx] & VMM_PRESENT) == 0) { return; }
    u32 *pt = (u32 *) (page_directory[pde_idx] & VMM_FRAME_MASK);
    pt[pte_idx] = 0;
    vmm_invlpg((void *) virtual_addr);
}

u32 vmm_translate(u32 *page_directory, u32 virtual_addr) {
    u32 pde_idx = (virtual_addr >> 22) & 0x3FF;
    u32 pte_idx = (virtual_addr >> 12) & 0x3FF;
    u32 offset  = virtual_addr & 0xFFF;

    if ((page_directory[pde_idx] & VMM_PRESENT) == 0) { return 0; }
    u32 *pt  = (u32 *) (page_directory[pde_idx] & VMM_FRAME_MASK);
    u32  pte = pt[pte_idx];
    if ((pte & VMM_PRESENT) == 0) { return 0; }
    return (pte & VMM_FRAME_MASK) | offset;
}

void vmm_check_wx(u32 *page_directory, u32 region_start, u32 region_end) {
    u32 violations = 0;

    for (u32 va = region_start; va < region_end; va += 0x1000) {
        u32 pde_idx = (va >> 22) & 0x3FF;
        u32 pte_idx = (va >> 12) & 0x3FF;
        if ((page_directory[pde_idx] & VMM_PRESENT) == 0) { continue; }
        u32 *pt  = (u32 *) (page_directory[pde_idx] & VMM_FRAME_MASK);
        u32  pte = pt[pte_idx];
        /*
         * x86 32-bit paging has no NX bit (that needs PAE + EFER.NXE).
         * We treat any WRITE page in the kernel text range as a violation.
         * (NX enforcement via PAE is a future milestone.)
         */
        if ((pte & VMM_PRESENT) && (pte & VMM_WRITE) &&
            va >= 0x00100000 && va < 0x00300000)
        {
            vmm_print_str("W^X VIOLATION at VA ");
            vmm_print_hex(va);
            vmm_print_str("\n");
            audit_record(AUDIT_MEM_FAULT, 0, 0, va);
            violations++;
        }
    }

    if (violations == 0) {
        vmm_print_str("W^X check PASSED (0 violations in kernel text)\n");
    }
}

/* ── Minimal VGA output ──────────────────────────────────────────────────── */
#define VGA_BUF2  ((volatile unsigned short *) 0xB8000)
#define VGA_W2    80
#define VGA_H2    25
#define VGA_COL2  0x0A   /* green on black for VMM messages */

static int v_row = 0;
static int v_col = 0;

void vmm_set_cursor(int row, int col) { v_row = row; v_col = col; }

static void vmm_putc(char c) {
    if (c == '\n') { v_col = 0; v_row++; }
    else {
        int idx = v_row * VGA_W2 + v_col;
        VGA_BUF2[idx] = (unsigned short)((VGA_COL2 << 8) | (unsigned char)c);
        v_col++;
        if (v_col >= VGA_W2) { v_col = 0; v_row++; }
    }
    if (v_row >= VGA_H2) { v_row = 0; }
}

static void vmm_print_str(const char *s) { for (; *s; s++) { vmm_putc(*s); } }

static void vmm_print_hex(u32 v) {
    const char *d = "0123456789ABCDEF";
    vmm_putc('0'); vmm_putc('x');
    for (int sh = 28; sh >= 0; sh -= 4) { vmm_putc(d[(v >> sh) & 0xF]); }
}
