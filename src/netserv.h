/*
 * netserv.h — M19 Network Service Foundation
 *
 * Provides:
 *  - Capability-gated network flow management
 *  - Bounded per-flow packet queue
 *  - Rate-limiting with deterministic drop policy
 *  - Privacy gate: blocks raw payload export above threshold
 *  - IPC surface and telemetry
 */

#ifndef NETSERV_H
#define NETSERV_H

#include "types.h"

#define NETSERV_MAX_FLOWS       8u    /* concurrent network flows              */
#define NETSERV_PKT_QUEUE_SIZE  16u   /* packet slots per flow ring buffer     */
#define NETSERV_RATE_LIMIT      64u   /* max cumulative sends before drop      */
#define NETSERV_PRIVACY_RAW_MAX 32u   /* max raw payload bytes allowed         */

/* Flow states */
#define NETSERV_FLOW_CLOSED  0u
#define NETSERV_FLOW_OPEN    1u

/* IPC operation codes for IPC_EP_NETSERV */
#define NET_OP_OPEN_FLOW   0x01u
#define NET_OP_CLOSE_FLOW  0x02u
#define NET_OP_SEND        0x03u
#define NET_OP_RECV        0x04u
#define NET_OP_STATS       0x05u

typedef struct {
    u32 flow_id;
    u32 cap_id;
    u32 state;          /* NETSERV_FLOW_CLOSED / OPEN                        */
    u32 send_count;
    u32 recv_count;
    u32 drop_count;
    u32 pkt_buf[NETSERV_PKT_QUEUE_SIZE];
    u32 pkt_head;
    u32 pkt_tail;
    u32 pkt_count;
} netserv_flow_t;

typedef struct {
    u32 flows_created;
    u32 flows_denied;
    u32 total_sends;
    u32 total_recvs;
    u32 total_drops;
    u32 privacy_blocks;
} netserv_stats_t;

void netserv_init(void);
int  netserv_open_flow(u32 cap_id, u32 *out_flow_id);
int  netserv_close_flow(u32 flow_id);
int  netserv_send(u32 flow_id, u32 pkt_data);
int  netserv_recv(u32 flow_id, u32 *out_data);
int  netserv_privacy_check(u32 raw_byte_len);
void netserv_get_stats(netserv_stats_t *out);

#endif /* NETSERV_H */
