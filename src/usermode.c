/*
 * usermode.c - M22 user-mode process + ELF exec foundation
 */

#include "usermode.h"
#include "elfload.h"
#include "cap.h"
#include "audit.h"
#include "syscall.h"
#include "vmm.h"
#include "sched.h"
#include "serial.h"
#include "tss.h"

void *kmalloc_aligned(u32 size, u32 alignment);

extern void arch_enter_ring3(u32 entry_eip, u32 user_stack_top);

typedef struct {
    u32 proc_id;
    u32 owner_pid;
    u32 entry;
    u32 stack_top;
    u32 image_hash;
    u32 abi_version;
    u32 segment_count;
    u32 user_entry;
    u32 user_stack_top;
    u32 page_directory;
    u32 sched_pid;
    u32 kernel_stack_top;
    u8 state;
    u8 _pad[3];
} usermode_proc_t;

static usermode_proc_t procs[USERMODE_MAX_PROCS];
static usermode_stats_t stats;
static u32 next_proc_id;

static usermode_proc_t *usermode_find(u32 proc_id) {
    for (u32 i = 0u; i < USERMODE_MAX_PROCS; i++) {
        if (procs[i].state != USERMODE_STATE_FREE && procs[i].proc_id == proc_id) {
            return &procs[i];
        }
    }
    return (usermode_proc_t *)0;
}

static usermode_proc_t *usermode_alloc_slot(void) {
    for (u32 i = 0u; i < USERMODE_MAX_PROCS; i++) {
        if (procs[i].state == USERMODE_STATE_FREE || procs[i].state == USERMODE_STATE_EXITED) {
            return &procs[i];
        }
    }
    return (usermode_proc_t *)0;
}

static int usermode_map_pages(usermode_proc_t *slot,
                              const usermode_exec_req_t *req,
                              const elfload_info_t *elf,
                              u32 *page_directory) {
    u32 code_pa;
    u32 code_va;
    u32 stack_pa;
    u32 stack_va;
    u32 proc_slot;

    if (!slot || !req || !elf || !page_directory) {
        return -1;
    }

    proc_slot = (slot->proc_id & 0x0Fu);
    code_pa = req->image_ptr & 0xFFFFF000u;
    code_va = 0x40000000u + (proc_slot * 0x00200000u);
    stack_pa = (req->stack_top - 0x1000u) & 0xFFFFF000u;
    stack_va = code_va + 0x001FF000u;

    if (vmm_map_user_page_in_as(page_directory, code_va, code_pa, 0u, slot->owner_pid) != 0) {
        return -1;
    }
    if (vmm_map_user_page_in_as(page_directory, stack_va, stack_pa, 1u, slot->owner_pid) != 0) {
        return -1;
    }

    slot->user_entry = code_va + (elf->entry & 0xFFFu);
    slot->user_stack_top = stack_va + 0x1000u;
    return 0;
}

static void usermode_refresh_active(void) {
    u32 active = 0u;
    for (u32 i = 0u; i < USERMODE_MAX_PROCS; i++) {
        if (procs[i].state == USERMODE_STATE_RUNNING) {
            active++;
        }
    }
    stats.active = active;
    if (active > stats.active_peak) {
        stats.active_peak = active;
    }
}

void usermode_init(void) {
    for (u32 i = 0u; i < USERMODE_MAX_PROCS; i++) {
        procs[i].proc_id = 0u;
        procs[i].owner_pid = 0u;
        procs[i].entry = 0u;
        procs[i].stack_top = 0u;
        procs[i].image_hash = 0u;
        procs[i].abi_version = 0u;
        procs[i].segment_count = 0u;
        procs[i].user_entry = 0u;
        procs[i].user_stack_top = 0u;
        procs[i].page_directory = 0u;
        procs[i].sched_pid = 0u;
        procs[i].kernel_stack_top = 0u;
        procs[i].state = USERMODE_STATE_FREE;
        procs[i]._pad[0] = 0u;
        procs[i]._pad[1] = 0u;
        procs[i]._pad[2] = 0u;
    }

    stats.launches = 0u;
    stats.denied = 0u;
    stats.bad_elf = 0u;
    stats.exits = 0u;
    stats.active = 0u;
    stats.active_peak = 0u;
    next_proc_id = 1u;
}

int usermode_exec(u32 caller_pid, u32 cap_index,
                  const usermode_exec_req_t *req,
                  usermode_exec_resp_t *out) {
    usermode_proc_t *slot;
    elfload_info_t elf;
    u32 *process_pd;

    if (!req || !out || req->stack_top == 0u || req->image_ptr == 0u || req->image_size == 0u) {
        return -1;
    }
    if (req->abi_version != KUMUL_ABI_VERSION) {
        return -1;
    }
    if (!cap_check_typed((int)cap_index, caller_pid, CAP_RIGHT_EXEC, CAP_USERMODE)) {
        stats.denied++;
        audit_record(AUDIT_CAP_DENY, caller_pid, cap_index, USERMODE_OP_EXEC);
        return -2;
    }
    if (elfload_validate((const void *)req->image_ptr, req->image_size, &elf) != 0) {
        stats.bad_elf++;
        audit_record(AUDIT_USERMODE, caller_pid, 0u, 0x454C4646u); /* ELFF */
        return -1;
    }

    slot = usermode_alloc_slot();
    if (!slot) {
        return -1;
    }

    slot->proc_id = next_proc_id++;
    slot->owner_pid = caller_pid;
    slot->entry = elf.entry;
    slot->stack_top = req->stack_top;
    slot->image_hash = req->image_hash;
    slot->abi_version = req->abi_version;
    slot->segment_count = elf.segment_count;
    slot->user_entry = 0u;
    slot->user_stack_top = 0u;
    slot->page_directory = 0u;
    slot->sched_pid = 0u;
    slot->kernel_stack_top = 0u;
    slot->state = USERMODE_STATE_RUNNING;

    process_pd = vmm_create_user_address_space();
    if (!process_pd) {
        slot->state = USERMODE_STATE_FREE;
        return -1;
    }
    slot->page_directory = (u32)(unsigned long)process_pd;

    {
        u8 *kstack = (u8 *)kmalloc_aligned(4096u, 16u);
        if (kstack) {
            slot->kernel_stack_top = (u32)(unsigned long)kstack + 4096u;
        } else {
            slot->kernel_stack_top = 0x0009F000u;
        }
    }

    slot->sched_pid = sched_spawn(INTENT_INTERACTIVE, 0u, 128u);
    if (slot->sched_pid == 0u) {
        (void)vmm_destroy_user_address_space(process_pd);
        slot->page_directory = 0u;
        slot->state = USERMODE_STATE_FREE;
        return -1;
    }

    if (sched_set_page_directory(slot->sched_pid, (u32)(unsigned long)process_pd) != 0) {
        sched_exit(slot->sched_pid);
        slot->sched_pid = 0u;
        (void)vmm_destroy_user_address_space(process_pd);
        slot->page_directory = 0u;
        slot->state = USERMODE_STATE_FREE;
        return -1;
    }

    if (usermode_map_pages(slot, req, &elf, process_pd) != 0) {
        sched_exit(slot->sched_pid);
        slot->sched_pid = 0u;
        (void)vmm_destroy_user_address_space(process_pd);
        slot->page_directory = 0u;
        slot->state = USERMODE_STATE_FREE;
        return -1;
    }

    out->proc_id = slot->proc_id;
    stats.launches++;
    usermode_refresh_active();
    serial_write_str("[usermode] proc scheduled pid=");
    serial_write_dec(slot->sched_pid);
    serial_write_str("\n");
    audit_record(AUDIT_USERMODE, caller_pid, slot->proc_id,
                 ((elf.segment_count & 0xFFu) << 16) | (elf.entry & 0xFFFFu));
    return 0;
}

int usermode_enter_process(u32 caller_pid, u32 proc_id) {
    usermode_proc_t *p = usermode_find(proc_id);
    if (!p || p->state != USERMODE_STATE_RUNNING) {
        return -1;
    }
    if (p->owner_pid != caller_pid && caller_pid != 0u) {
        stats.denied++;
        audit_record(AUDIT_CAP_DENY, caller_pid, proc_id, USERMODE_OP_EXEC);
        return -2;
    }
    if (p->user_entry == 0u || p->user_stack_top == 0u) {
        return -1;
    }

    if (p->kernel_stack_top != 0u) {
        tss_set_kernel_stack(p->kernel_stack_top);
    }

    arch_enter_ring3(p->user_entry, p->user_stack_top);
    return 0;
}

int usermode_exit(u32 caller_pid, u32 proc_id) {
    usermode_proc_t *p = usermode_find(proc_id);
    if (!p || (p->state != USERMODE_STATE_RUNNING && p->state != USERMODE_STATE_PAUSED)) {
        return -1;
    }
    if (p->owner_pid != caller_pid && caller_pid != 0u) {
        stats.denied++;
        audit_record(AUDIT_CAP_DENY, caller_pid, proc_id, USERMODE_OP_EXIT);
        return -2;
    }

    p->state = USERMODE_STATE_EXITED;
    if (p->sched_pid != 0u) {
        sched_exit(p->sched_pid);
        p->sched_pid = 0u;
    }
    if (p->page_directory != 0u) {
        (void)vmm_destroy_user_address_space((u32 *)(unsigned long)p->page_directory);
        p->page_directory = 0u;
    }
    stats.exits++;
    usermode_refresh_active();
    audit_record(AUDIT_USERMODE, caller_pid, proc_id, 0x45584954u); /* EXIT */
    return 0;
}

int usermode_suspend(u32 caller_pid, u32 proc_id) {
    usermode_proc_t *p = usermode_find(proc_id);
    if (!p || p->state != USERMODE_STATE_RUNNING) {
        return -1;
    }
    if (p->owner_pid != caller_pid && caller_pid != 0u) {
        stats.denied++;
        audit_record(AUDIT_CAP_DENY, caller_pid, proc_id, USERMODE_OP_SUSPEND);
        return -2;
    }

    p->state = USERMODE_STATE_PAUSED;
    if (p->sched_pid != 0u) {
        sched_block(p->sched_pid);
    }
    usermode_refresh_active();
    audit_record(AUDIT_USERMODE, caller_pid, proc_id, 0x53555350u); /* SUSP */
    return 0;
}

int usermode_resume(u32 caller_pid, u32 proc_id) {
    usermode_proc_t *p = usermode_find(proc_id);
    if (!p || p->state != USERMODE_STATE_PAUSED) {
        return -1;
    }
    if (p->owner_pid != caller_pid && caller_pid != 0u) {
        stats.denied++;
        audit_record(AUDIT_CAP_DENY, caller_pid, proc_id, USERMODE_OP_RESUME);
        return -2;
    }

    p->state = USERMODE_STATE_RUNNING;
    if (p->sched_pid != 0u) {
        sched_unblock(p->sched_pid);
    }
    usermode_refresh_active();
    audit_record(AUDIT_USERMODE, caller_pid, proc_id, 0x5245534Du); /* RESM */
    return 0;
}

int usermode_query_proc(u32 proc_id, usermode_proc_info_t *out) {
    usermode_proc_t *p = usermode_find(proc_id);
    if (!p || !out) {
        return -1;
    }

    out->proc_id = p->proc_id;
    out->owner_pid = p->owner_pid;
    out->entry = p->entry;
    out->stack_top = p->stack_top;
    out->image_hash = p->image_hash;
    out->abi_version = p->abi_version;
    out->state = p->state;
    out->_pad[0] = 0u;
    out->_pad[1] = 0u;
    out->_pad[2] = 0u;
    return 0;
}

int usermode_query_ring3_context(u32 proc_id, u32 *entry_out, u32 *stack_top_out) {
    usermode_proc_t *p = usermode_find(proc_id);
    if (!p || !entry_out || !stack_top_out) {
        return -1;
    }

    *entry_out = p->user_entry;
    *stack_top_out = p->user_stack_top;
    return 0;
}

void usermode_get_stats(usermode_stats_t *out) {
    if (!out) {
        return;
    }
    usermode_refresh_active();
    *out = stats;
}