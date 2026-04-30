/*
 * compositor.c — Kumul Compositor implementation
 * Closes gaps: UI/UX consistency, Security (no direct framebuffer access)
 */

#include "compositor.h"
#include "cap.h"
#include "audit.h"

/* ── State ───────────────────────────────────────────────────────────────── */
static scene_graph_t last_sg;
static int           last_sg_valid   = 0;
static u32           total_submits   = 0;
static u32           total_violations = 0;

void compositor_init(void) {
    last_sg_valid    = 0;
    total_submits    = 0;
    total_violations = 0;

    /* Zero the last scene graph */
    for (u32 i = 0; i < COMPOSITOR_MAX_NODES; i++) {
        last_sg.nodes[i].type = 0;
    }
}

/* ── Constraint checker ──────────────────────────────────────────────────── */

static int check_contrast(u32 fg, u32 bg) {
    /*
     * Luminance approximation (integer, no FPU):
     *   L = 0.2126 R + 0.7152 G + 0.0722 B
     * Encoded ×10000; ratio ×100 (COMP_MIN_CONTRAST = 450 → 4.5:1).
     * We use 8-bit channel values from the packed ARGB word.
     */
    u32 fr = (fg >> 16) & 0xFF;
    u32 fg_ = (fg >>  8) & 0xFF;
    u32 fb_ = (fg      ) & 0xFF;
    u32 br = (bg >> 16) & 0xFF;
    u32 bg_ = (bg >>  8) & 0xFF;
    u32 bb_ = (bg      ) & 0xFF;

    u32 lf = (2126 * fr + 7152 * fg_ + 722 * fb_) / 10000;
    u32 lb = (2126 * br + 7152 * bg_ + 722 * bb_) / 10000;

    /* ratio = (lighter + 5) / (darker + 5)  (WCAG formula, ×100) */
    u32 lighter = (lf > lb) ? lf : lb;
    u32 darker  = (lf > lb) ? lb : lf;
    u32 ratio100 = ((lighter + 5) * 100) / (darker + 5 ? darker + 5 : 1);
    return (int)(ratio100 >= (u32)COMP_MIN_CONTRAST);
}

int compositor_submit(const scene_graph_t *sg, u32 caller_pid, int cap_index) {
    if (!sg) { return -1; }

    /* Verify caller holds CAP_COMPOSITOR with WRITE right */
    if (!cap_check(cap_index, caller_pid, CAP_RIGHT_WRITE)) {
        audit_record(AUDIT_COMPOSITOR, caller_pid, 0, 0xBEEF);
        return -1;
    }

    u32 violations = 0;

    for (u32 i = 0; i < sg->node_count && i < COMPOSITOR_MAX_NODES; i++) {
        const sg_node_t *n = &sg->nodes[i];

        /* Rule 1: minimum touch target */
        if (n->type == SG_NODE_FOCUS &&
            (n->w < COMP_MIN_TOUCH_W || n->h < COMP_MIN_TOUCH_H))
        {
            violations++;
        }

        /* Rule 2: contrast ratio */
        if ((n->type == SG_NODE_TEXT || n->type == SG_NODE_RECT) &&
            !check_contrast(n->color_fg, n->color_bg))
        {
            violations++;
        }

        /* Rule 3: accessibility node must be present */
        if (n->a11y.label_hash == 0 && n->type != SG_NODE_RECT) {
            violations++;
        }
    }

    total_submits++;
    total_violations += violations;

    if (violations == 0) {
        /* Store a copy as the last valid scene graph */
        last_sg       = *sg;
        last_sg.owner_pid = caller_pid;
        last_sg_valid = 1;
        audit_record(AUDIT_COMPOSITOR, caller_pid, sg->node_count, 0);
    } else {
        audit_record(AUDIT_COMPOSITOR, caller_pid, sg->node_count, violations);
    }

    return (int) violations;
}

void compositor_get_stats(u32 *submits_out, u32 *violations_out) {
    if (submits_out) {
        *submits_out = total_submits;
    }
    if (violations_out) {
        *violations_out = total_violations;
    }
}

void compositor_render(void) {
    /* ── VGA text-mode approximation of compositor output ── */
#define CR_VGA  ((volatile unsigned short *) 0xB8000)
#define CR_W    80
#define CR_H    25

    if (!last_sg_valid) { return; }

    /* Clear with a dark-grey background */
    for (int i = 0; i < CR_W * CR_H; i++) {
        CR_VGA[i] = (unsigned short)(0x08 << 8 | ' ');
    }

    /* Render each node as a coloured VGA cell block (best approximation) */
    for (u32 i = 0; i < last_sg.node_count && i < COMPOSITOR_MAX_NODES; i++) {
        const sg_node_t *n = &last_sg.nodes[i];
        if (!n->type) { continue; }

        /* Map node position to VGA character grid (scale: 8px per cell) */
        int col_start = (int)(n->x / 8);
        int row_start = (int)(n->y / 8);
        int col_end   = col_start + (int)(n->w / 8);
        int row_end   = row_start + (int)(n->h / 8);

        if (col_start >= CR_W) { continue; }
        if (row_start >= CR_H) { continue; }
        if (col_end   > CR_W)  { col_end = CR_W; }
        if (row_end   > CR_H)  { row_end = CR_H; }

        u8 vga_attr = (n->type == SG_NODE_TEXT)  ? 0x0F :
                      (n->type == SG_NODE_FOCUS)  ? 0x3F :
                      (n->type == SG_NODE_IMAGE)  ? 0x6F : 0x17;

        char fill = (n->type == SG_NODE_TEXT) ? '#' :
                    (n->type == SG_NODE_FOCUS) ? '[' : ' ';

        for (int r = row_start; r < row_end; r++) {
            for (int c = col_start; c < col_end; c++) {
                CR_VGA[r * CR_W + c] = (unsigned short)((vga_attr << 8) | fill);
            }
        }
    }
}

/* ── VGA dump ────────────────────────────────────────────────────────────── */
#define COMP_D_VGA  ((volatile unsigned short *) 0xB8000)
#define COMP_D_W    80
#define COMP_D_H    25
#define COMP_D_CLR  0x06

static int cd_row = 0, cd_col = 0;
void compositor_set_cursor(int r, int c) { cd_row = r; cd_col = c; }

static void cd_putc(char ch) {
    if (ch == '\n') { cd_col = 0; cd_row++; }
    else {
        COMP_D_VGA[cd_row * COMP_D_W + cd_col] =
            (unsigned short)((COMP_D_CLR << 8) | (unsigned char) ch);
        if (++cd_col >= COMP_D_W) { cd_col = 0; cd_row++; }
    }
    if (cd_row >= COMP_D_H) { cd_row = 0; }
}
static void cd_str(const char *s) { for (; *s; s++) cd_putc(*s); }
static void cd_hex(u32 v) {
    const char *d = "0123456789ABCDEF";
    cd_putc('0'); cd_putc('x');
    for (int sh = 28; sh >= 0; sh -= 4) cd_putc(d[(v >> sh) & 0xF]);
}

void compositor_dump(void) {
    cd_str("=== COMPOSITOR ===\n");
    cd_str("  Submits    : "); cd_hex(total_submits);    cd_str("\n");
    cd_str("  Violations : "); cd_hex(total_violations); cd_str("\n");
    cd_str("  Last owner : "); cd_hex(last_sg.owner_pid); cd_str("\n");
    cd_str("  Last nodes : "); cd_hex(last_sg.node_count); cd_str("\n");
    cd_str("  Min touch  : "); cd_hex(COMP_MIN_TOUCH_W);
    cd_putc('x'); cd_hex(COMP_MIN_TOUCH_H); cd_str("px\n");
    cd_str("  Contrast   : WCAG 4.5:1 enforced\n");
    cd_str("  Framebuf   : kernel-owned (apps cannot write directly)\n");
}
