/*
 * compositor.h — Kumul Compositor protocol stub
 * Closes gaps:
 *   UI/UX consistency  — system-owned chrome, scene-graph IPC,
 *                         mandatory accessibility tree
 *   Security           — apps never get direct framebuffer access;
 *                         cannot spoof system UI
 */

#ifndef COMPOSITOR_H
#define COMPOSITOR_H

#include "types.h"

/* ── Scene-graph node types ──────────────────────────────────────────────── */
#define SG_NODE_RECT      0x01   /* filled rectangle                          */
#define SG_NODE_TEXT      0x02   /* UTF-8 text label                          */
#define SG_NODE_IMAGE     0x03   /* pixel buffer reference                    */
#define SG_NODE_CONTAINER 0x04   /* layout container (flex / stack)          */
#define SG_NODE_FOCUS     0x05   /* focusable interactive element             */

/* ── Layout constraints (enforced by compositor) ────────────────────────── */
#define COMP_MIN_TOUCH_W   44    /* minimum touch target width  (px)          */
#define COMP_MIN_TOUCH_H   44    /* minimum touch target height (px)          */
#define COMP_MIN_CONTRAST  450   /* WCAG 4.5:1 encoded as 450 (×100)          */

/* ── Accessibility node ──────────────────────────────────────────────────── */
typedef struct {
    u32 node_id;
    u8  role;           /* 0=generic, 1=button, 2=text, 3=input, 4=image    */
    u8  focusable;
    u8  visible;
    u8  _pad;
    u32 label_hash;     /* hash of accessible label text                     */
    u32 x, y, w, h;    /* bounding box                                       */
} a11y_node_t;

/* ── Scene-graph node ────────────────────────────────────────────────────── */
typedef struct {
    u8  type;           /* SG_NODE_* */
    u8  _pad[3];
    u32 x, y, w, h;
    u32 color_fg;       /* ARGB */
    u32 color_bg;       /* ARGB */
    u32 text_ptr;       /* virtual address of text (SG_NODE_TEXT only)       */
    a11y_node_t a11y;   /* mandatory accessibility node                      */
} sg_node_t;

#define COMPOSITOR_MAX_NODES 64

/* ── Submission frame ────────────────────────────────────────────────────── */
typedef struct {
    u32      owner_pid;
    u32      node_count;
    sg_node_t nodes[COMPOSITOR_MAX_NODES];
} scene_graph_t;

void compositor_init(void);

/*
 * Submit a scene graph from a process.
 * Compositor enforces:
 *   1. Minimum touch-target dimensions
 *   2. Minimum contrast ratio (checked against color fields)
 *   3. Each node has a non-null accessibility entry
 * Returns 0 on success, number of constraint violations on failure.
 */
int compositor_submit(const scene_graph_t *sg, u32 caller_pid,
                      int cap_index);

/* Return compositor submit and violation counters for performance telemetry. */
void compositor_get_stats(u32 *submits_out, u32 *violations_out);

/* Render the last submitted scene graph to VGA (text mode approximation). */
void compositor_render(void);

/* Print compositor stats. */
void compositor_dump(void);

#endif /* COMPOSITOR_H */
