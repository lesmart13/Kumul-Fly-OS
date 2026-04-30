/*
 * usermode.h - M22 user-mode process + ELF exec foundation
 */

#ifndef USERMODE_H
#define USERMODE_H

#include "types.h"

#define USERMODE_MAX_PROCS 16u

#define USERMODE_STATE_FREE    0u
#define USERMODE_STATE_RUNNING 1u
#define USERMODE_STATE_EXITED  2u
#define USERMODE_STATE_PAUSED  3u

#define USERMODE_OP_EXEC   0x01u
#define USERMODE_OP_STATUS 0x02u
#define USERMODE_OP_EXIT   0x03u
#define USERMODE_OP_INFO   0x04u
#define USERMODE_OP_SUSPEND 0x05u
#define USERMODE_OP_RESUME  0x06u

typedef struct {
    u32 image_ptr;
    u32 image_size;
    u32 image_hash;
    u32 stack_top;
    u32 abi_version;
} usermode_exec_req_t;

typedef struct {
    u32 proc_id;
} usermode_exec_resp_t;

typedef struct {
    u32 launches;
    u32 denied;
    u32 bad_elf;
    u32 exits;
    u32 active;
    u32 active_peak;
} usermode_stats_t;

typedef struct {
    u32 proc_id;
    u32 owner_pid;
    u32 entry;
    u32 stack_top;
    u32 image_hash;
    u32 abi_version;
    u8 state;
    u8 _pad[3];
} usermode_proc_info_t;

void usermode_init(void);
int usermode_exec(u32 caller_pid, u32 cap_index,
                  const usermode_exec_req_t *req,
                  usermode_exec_resp_t *out);
int usermode_exit(u32 caller_pid, u32 proc_id);
int usermode_suspend(u32 caller_pid, u32 proc_id);
int usermode_resume(u32 caller_pid, u32 proc_id);
int usermode_enter_process(u32 caller_pid, u32 proc_id);
int usermode_query_proc(u32 proc_id, usermode_proc_info_t *out);
int usermode_query_ring3_context(u32 proc_id, u32 *entry_out, u32 *stack_top_out);
void usermode_get_stats(usermode_stats_t *out);

#endif /* USERMODE_H */