/*
 * vmm.h — Virtual Memory Manager: W^X enforcement, guard pages, mapping API
 * Closes gaps:
 *   Security   — W^X: no page is simultaneously Writable and eXecutable
 *   Security   — null-page guard: virtual address 0 is always unmapped
 *   Hardware   — clean map/unmap/translate API used by all subsystems
 */

#ifndef VMM_H
#define VMM_H

#include "types.h"

/* Page flags (x86 PTE bits) */
#define VMM_PRESENT  0x1
#define VMM_WRITE    0x2
#define VMM_USER     0x4
#define VMM_FRAME_MASK 0xFFFFF000

/* W^X — callers must use one of these combined flag sets, never both W+X */
#define VMM_FLAGS_RODATA  (VMM_PRESENT)
#define VMM_FLAGS_DATA    (VMM_PRESENT | VMM_WRITE)
#define VMM_FLAGS_CODE    (VMM_PRESENT)                /* not writable        */
#define VMM_FLAGS_STACK   (VMM_PRESENT | VMM_WRITE)   /* not executable      */
#define VMM_FLAGS_USER_RO (VMM_PRESENT | VMM_USER)
#define VMM_FLAGS_USER_RW (VMM_PRESENT | VMM_WRITE | VMM_USER)
#define VMM_FLAGS_USER_CODE (VMM_PRESENT | VMM_USER)  /* no WRITE            */

#define VMM_USER_SPACE_BASE 0x40000000u

typedef struct {
    u32 created_spaces;
    u32 destroyed_spaces;
    u32 destroyed_user_pdes;
    u32 destroyed_user_ptes;
} vmm_aspace_stats_t;

/*
 * Initialise paging using the kernel's existing page directory and first page
 * table.  Sets up:
 *   - identity mapping 0–4 MiB (first_page_table)
 *   - null-page guard (VA 0x00000000 forcibly unmapped)
 *   - W^X: kernel code pages marked present-only (no write)
 * Enables CR0.PG.
 */
void vmm_init(u32 *page_directory, u32 *first_page_table);

/*
 * Map a single 4-KiB page.
 * Enforces W^X: if caller passes (VMM_WRITE | VMM_EXEC_HINT), the call
 * is rejected (-1) and an audit record is written.
 *
 * Returns 0 on success, -1 on failure.
 */
int vmm_map(u32 *page_directory, u32 virtual_addr, u32 physical_addr,
            u32 flags, u32 caller_pid);

/* Unmap a single page at virtual_addr. */
void vmm_unmap(u32 *page_directory, u32 virtual_addr);

/* Translate virtual → physical.  Returns 0 if not mapped. */
u32 vmm_translate(u32 *page_directory, u32 virtual_addr);

/*
 * Verify W^X invariant across the identity-mapped region.
 * Prints a warning for any page that is both W and implicitly X.
 * Called once after vmm_init to self-audit.
 */
void vmm_check_wx(u32 *page_directory, u32 region_start, u32 region_end);

/* Return the kernel page directory pointer registered during vmm_init. */
u32 *vmm_kernel_directory(void);

/*
 * Map a user page in the active kernel page directory.
 * `writable`=1 maps RW user page; `writable`=0 maps RO/code user page.
 */
int vmm_map_user_page(u32 virtual_addr, u32 physical_addr, u8 writable, u32 caller_pid);

/* Build a new process page directory with kernel mappings cloned in. */
u32 *vmm_create_user_address_space(void);

/* Destroy user mappings in a process address space and scrub directory entries. */
int vmm_destroy_user_address_space(u32 *page_directory);

/* Map a user page into an explicit address space. */
int vmm_map_user_page_in_as(u32 *page_directory,
                            u32 virtual_addr,
                            u32 physical_addr,
                            u8 writable,
                            u32 caller_pid);

/* Switch to supplied page directory (loads CR3 and updates active state). */
void vmm_switch_address_space(u32 *page_directory);

/* Return currently active page directory pointer. */
u32 *vmm_active_directory(void);

/* Verify a user range is within user VA and mapped in the target directory. */
int vmm_is_user_range_valid(u32 *page_directory, const void *user_ptr, u32 len);

/* Read process address-space lifecycle counters. */
void vmm_get_aspace_stats(vmm_aspace_stats_t *out);

#endif /* VMM_H */
