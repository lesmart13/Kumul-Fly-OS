/*
 * audit.c — Immutable hash-chained kernel audit log implementation
 * Closes gap: Privacy / data ownership
 */

#include "audit.h"
#include "types.h"

/* Provided by kernel.c */
extern unsigned int kernel_tick_count;

/* ── Ring buffer ─────────────────────────────────────────────────────────── */
static audit_entry_t audit_log[AUDIT_LOG_CAPACITY];
static unsigned int  audit_head  = 0;   /* next write index (wraps)          */
static unsigned int  audit_total = 0;   /* total events ever recorded        */
static unsigned int  audit_chain = 0;   /* running XOR chain hash            */

void audit_init(void) {
    for (int i = 0; i < AUDIT_LOG_CAPACITY; i++) {
        audit_log[i].tick       = 0;
        audit_log[i].event      = 0;
        audit_log[i].pid        = 0;
        audit_log[i].token_id   = 0;
        audit_log[i].detail     = 0;
        audit_log[i].chain_hash = 0;
    }
    audit_head  = 0;
    audit_total = 0;
    audit_chain = 0;
}

u32 audit_tick(void) {
    return kernel_tick_count;
}

u32 audit_total_events(void) {
    return audit_total;
}

int audit_peek_last(audit_entry_t *out) {
    u32 idx;
    if (!out || audit_total == 0) {
        return -1;
    }
    idx = (audit_head + AUDIT_LOG_CAPACITY - 1) % AUDIT_LOG_CAPACITY;
    *out = audit_log[idx];
    return 0;
}

void audit_record(u8 event, u32 pid, u32 token_id, u32 detail) {
    audit_entry_t *e = &audit_log[audit_head];

    e->tick     = kernel_tick_count;
    e->event    = event;
    e->_pad[0]  = 0;
    e->_pad[1]  = 0;
    e->_pad[2]  = 0;
    e->pid      = pid;
    e->token_id = token_id;
    e->detail   = detail;

    /* Chain hash: XOR-fold previous hash with this entry's content words.
     * Simple but sufficient to detect in-place tampering for our bare-metal
     * stage.  A production OS would use a cryptographic construction.        */
    audit_chain ^= e->tick ^ (u32)event ^ pid ^ token_id ^ detail;
    e->chain_hash = audit_chain;

    audit_head = (audit_head + 1) % AUDIT_LOG_CAPACITY;
    audit_total++;
}

/* ── VGA helpers (forward-declared to avoid header dependency) ───────────── */
static void audit_print_str(const char *s);
static void audit_print_hex(u32 v);
static void audit_print_u8(u8 v);

void audit_dump(u32 count) {
    if (count > AUDIT_LOG_CAPACITY) {
        count = AUDIT_LOG_CAPACITY;
    }
    if (count > audit_total) {
        count = audit_total;
    }

    /* Walk backwards from head */
    unsigned int idx = (audit_head + AUDIT_LOG_CAPACITY - count) % AUDIT_LOG_CAPACITY;

    audit_print_str("=== AUDIT LOG (last ");
    audit_print_hex(count);
    audit_print_str(" events) ===\n");

    for (u32 i = 0; i < count; i++) {
        audit_entry_t *e = &audit_log[(idx + i) % AUDIT_LOG_CAPACITY];
        audit_print_str("  T=");
        audit_print_hex(e->tick);
        audit_print_str(" EV=0x");
        audit_print_u8(e->event);
        audit_print_str(" PID=");
        audit_print_hex(e->pid);
        audit_print_str(" TK=");
        audit_print_hex(e->token_id);
        audit_print_str(" D=");
        audit_print_hex(e->detail);
        audit_print_str(" H=");
        audit_print_hex(e->chain_hash);
        audit_print_str("\n");
    }
}

/* ── Minimal VGA output (duplicated here so audit.c is self-contained) ──── */
#define VGA_BUF   ((volatile unsigned short *) 0xB8000)
#define VGA_W     80
#define VGA_H     25
#define VGA_COLOR 0x0F   /* bright-white on black for audit output           */

static int a_row = 0;
static int a_col = 0;

/* These are set from kernel.c after it has done its own screen init. */
void audit_set_cursor(int row, int col) {
    a_row = row;
    a_col = col;
}

static void audit_putc(char c) {
    if (c == '\n') {
        a_col = 0;
        a_row++;
    } else {
        int idx = a_row * VGA_W + a_col;
        VGA_BUF[idx] = (unsigned short)((VGA_COLOR << 8) | (unsigned char)c);
        a_col++;
        if (a_col >= VGA_W) { a_col = 0; a_row++; }
    }
    if (a_row >= VGA_H) { a_row = 0; }
}

static void audit_print_str(const char *s) {
    for (; *s; s++) { audit_putc(*s); }
}

static void audit_print_hex(u32 v) {
    const char *d = "0123456789ABCDEF";
    audit_putc('0'); audit_putc('x');
    for (int sh = 28; sh >= 0; sh -= 4) {
        audit_putc(d[(v >> sh) & 0xF]);
    }
}

static void audit_print_u8(u8 v) {
    const char *d = "0123456789ABCDEF";
    audit_putc(d[(v >> 4) & 0xF]);
    audit_putc(d[v & 0xF]);
}
