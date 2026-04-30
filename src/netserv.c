/*
 * netserv.c — M19 Network Service Foundation
 */

#include "netserv.h"
#include "cap.h"
#include "audit.h"

/* ── module state ───────────────────────────────────────────────────────── */
static netserv_flow_t netserv_flows[NETSERV_MAX_FLOWS];
static netserv_stats_t netserv_stats;
static u32 next_flow_id;

/* ── helpers ────────────────────────────────────────────────────────────── */
static netserv_flow_t *flow_find(u32 flow_id) {
    u32 i;
    for (i = 0u; i < NETSERV_MAX_FLOWS; i++) {
        if (netserv_flows[i].state == NETSERV_FLOW_OPEN &&
            netserv_flows[i].flow_id == flow_id) {
            return &netserv_flows[i];
        }
    }
    return (netserv_flow_t *)0;
}

static netserv_flow_t *flow_alloc(void) {
    u32 i;
    for (i = 0u; i < NETSERV_MAX_FLOWS; i++) {
        if (netserv_flows[i].state == NETSERV_FLOW_CLOSED) {
            return &netserv_flows[i];
        }
    }
    return (netserv_flow_t *)0;
}

/* ── init ────────────────────────────────────────────────────────────────── */
void netserv_init(void) {
    u32 i, j;
    for (i = 0u; i < NETSERV_MAX_FLOWS; i++) {
        netserv_flows[i].flow_id    = 0u;
        netserv_flows[i].cap_id     = 0u;
        netserv_flows[i].state      = NETSERV_FLOW_CLOSED;
        netserv_flows[i].send_count = 0u;
        netserv_flows[i].recv_count = 0u;
        netserv_flows[i].drop_count = 0u;
        netserv_flows[i].pkt_head   = 0u;
        netserv_flows[i].pkt_tail   = 0u;
        netserv_flows[i].pkt_count  = 0u;
        for (j = 0u; j < NETSERV_PKT_QUEUE_SIZE; j++) {
            netserv_flows[i].pkt_buf[j] = 0u;
        }
    }
    netserv_stats.flows_created   = 0u;
    netserv_stats.flows_denied    = 0u;
    netserv_stats.total_sends     = 0u;
    netserv_stats.total_recvs     = 0u;
    netserv_stats.total_drops     = 0u;
    netserv_stats.privacy_blocks  = 0u;
    next_flow_id = 1u;
}

/* ── public API ─────────────────────────────────────────────────────────── */

/*
 * netserv_open_flow — open a network flow.  cap_id must hold CAP_NET with
 * at least CAP_RIGHT_WRITE rights; callers without a valid cap get denied.
 */
int netserv_open_flow(u32 cap_id, u32 *out_flow_id) {
    netserv_flow_t *f;

    if (!out_flow_id) { return -1; }

    if (cap_id == 0u ||
        !cap_check_typed((int)cap_id, 0u, CAP_RIGHT_WRITE, CAP_NETSERV)) {
        netserv_stats.flows_denied++;
        audit_record(AUDIT_NETSERV, 0u, cap_id, 0x4E464C44u); /* NFLD */
        return -1;
    }

    f = flow_alloc();
    if (!f) {
        netserv_stats.flows_denied++;
        return -1;
    }

    f->flow_id    = next_flow_id++;
    f->cap_id     = cap_id;
    f->state      = NETSERV_FLOW_OPEN;
    f->send_count = 0u;
    f->recv_count = 0u;
    f->drop_count = 0u;
    f->pkt_head   = 0u;
    f->pkt_tail   = 0u;
    f->pkt_count  = 0u;

    *out_flow_id = f->flow_id;
    netserv_stats.flows_created++;
    audit_record(AUDIT_NETSERV, 0u, f->flow_id, 0x4E464C4Fu); /* NFLO */
    return 0;
}

int netserv_close_flow(u32 flow_id) {
    netserv_flow_t *f = flow_find(flow_id);
    if (!f) { return -1; }
    f->state = NETSERV_FLOW_CLOSED;
    audit_record(AUDIT_NETSERV, 0u, flow_id, 0x4E464C43u); /* NFLC */
    return 0;
}

/*
 * netserv_send — enqueue a packet to the flow's ring buffer.
 * Drops if rate limit exceeded or buffer full.
 */
int netserv_send(u32 flow_id, u32 pkt_data) {
    netserv_flow_t *f = flow_find(flow_id);
    if (!f) { return -1; }

    /* rate-limit enforcement */
    if (f->send_count >= NETSERV_RATE_LIMIT) {
        f->drop_count++;
        netserv_stats.total_drops++;
        audit_record(AUDIT_NETSERV, 0u, flow_id, 0x4E52544Cu); /* NRTL */
        return -1;
    }

    /* buffer full */
    if (f->pkt_count >= NETSERV_PKT_QUEUE_SIZE) {
        f->drop_count++;
        netserv_stats.total_drops++;
        return -1;
    }

    f->pkt_buf[f->pkt_tail] = pkt_data;
    f->pkt_tail = (f->pkt_tail + 1u) % NETSERV_PKT_QUEUE_SIZE;
    f->pkt_count++;
    f->send_count++;
    netserv_stats.total_sends++;
    return 0;
}

/*
 * netserv_recv — dequeue one packet from the flow's ring buffer.
 */
int netserv_recv(u32 flow_id, u32 *out_data) {
    netserv_flow_t *f;
    if (!out_data) { return -1; }
    f = flow_find(flow_id);
    if (!f) { return -1; }

    if (f->pkt_count == 0u) { return -1; }

    *out_data = f->pkt_buf[f->pkt_head];
    f->pkt_head = (f->pkt_head + 1u) % NETSERV_PKT_QUEUE_SIZE;
    f->pkt_count--;
    f->recv_count++;
    netserv_stats.total_recvs++;
    return 0;
}

/*
 * netserv_privacy_check — block raw payload exports above the privacy
 * threshold.  This enforces the AI no-raw-data guarantee at the network
 * service boundary.
 */
int netserv_privacy_check(u32 raw_byte_len) {
    if (raw_byte_len > NETSERV_PRIVACY_RAW_MAX) {
        netserv_stats.privacy_blocks++;
        audit_record(AUDIT_NETSERV, 0u, raw_byte_len, 0x4E505256u); /* NPRV */
        return -1;
    }
    return 0;
}

void netserv_get_stats(netserv_stats_t *out) {
    if (!out) { return; }
    *out = netserv_stats;
}
