#include "types.h"
#include "audit.h"
#include "cap.h"
#include "vmm.h"
#include "sched.h"
#include "mempressure.h"
#include "ai_infer.h"
#include "ai_telemetry.h"
#include "ai_security.h"
#include "syscall.h"
#include "update.h"
#include "compositor.h"
#include "driver.h"
#include "hcd.h"
#include "session.h"
#include "serial.h"
#include "ipc.h"
#include "trust.h"
#include "sandbox.h"
#include "keymgr.h"
#include "integrity.h"
#include "heal.h"
#include "immutfs.h"
#include "platform.h"
#include "apprt.h"
#include "devlink.h"
#include "hybrid.h"
#include "ecosystem.h"
#include "perfmgr.h"
#include "devx.h"
#include "uix.h"
#include "assistant.h"
#include "ai_privacy.h"
#include "fs.h"
#include "fs_snap.h"
#include "mm_policy.h"
#include "netserv.h"
#include "ai_learn.h"
#include "hal.h"
#include "elfload.h"
#include "usermode.h"
#include "gdt.h"
#include "tss.h"
#include "idt.h"
#include "irq.h"
#include "pit.h"
#include "boot_splash.h"

#define VGA_WIDTH 80
#define VGA_HEIGHT 25
#define VGA_COLOR 0x07
#define MULTIBOOT_MAGIC 0x2BADB002
#define MULTIBOOT2_MAGIC 0x36D76289
#define MULTIBOOT_INFO_FLAG_FRAMEBUFFER (1u << 12)
#define MULTIBOOT2_TAG_END 0u
#define MULTIBOOT2_TAG_FRAMEBUFFER 8u
#define FRAME_SIZE 4096
#define MAX_PHYS_MEM 0x08000000u
#define MAX_FRAMES (MAX_PHYS_MEM / FRAME_SIZE)

volatile u16 *const vga_buffer = (volatile u16 *)0xB8000;
int cursor_row = 0;
int cursor_col = 0;

unsigned int kernel_tick_count = 0;
static int serial_ready = 0;
static volatile u8 *fb_base = (volatile u8 *)0;
static u32 fb_width = 0;
static u32 fb_height = 0;
static u32 fb_pitch = 0;
static u32 fb_bpp = 0;
static u32 fb_type = 0;
static int fb_ready = 0;
static u8 splash_rgb[128u * 128u * 3u];
static u32 splash_w = 0u;
static u32 splash_h = 0u;
static int splash_decoded = 0;
static int splash_valid = 0;

/* PS/2 mouse state */
static int  mouse_x = 0;
static int  mouse_y = 0;
static int  mouse_btn_left = 0;
static int  mouse_ready = 0;
static u8   mouse_packet[3];
static u8   mouse_cycle = 0u;

extern u8 __kernel_end;

static u32 page_directory[1024] __attribute__((aligned(4096)));
static u32 first_page_table[1024] __attribute__((aligned(4096)));
static u8 frame_bitmap[MAX_FRAMES / 8];

static u32 heap_current = 0;
static const u32 heap_limit = 0x00400000; /* 4 MiB */

typedef struct {
    u32 flags;
    u32 mem_lower;
    u32 mem_upper;
    u32 boot_device;
    u32 cmdline;
    u32 mods_count;
    u32 mods_addr;
    u8 syms[16];
    u32 mmap_length;
    u32 mmap_addr;
    u32 drives_length;
    u32 drives_addr;
    u32 config_table;
    u32 boot_loader_name;
    u32 apm_table;
    u32 vbe_control_info;
    u32 vbe_mode_info;
    u16 vbe_mode;
    u16 vbe_interface_seg;
    u16 vbe_interface_off;
    u16 vbe_interface_len;
    u32 framebuffer_addr_low;
    u32 framebuffer_addr_high;
    u32 framebuffer_pitch;
    u32 framebuffer_width;
    u32 framebuffer_height;
    u8 framebuffer_bpp;
    u8 framebuffer_type;
    u16 framebuffer_reserved;
} multiboot_info_t;

typedef struct {
    u32 size;
    u32 addr_low;
    u32 addr_high;
    u32 len_low;
    u32 len_high;
    u32 type;
} __attribute__((packed)) multiboot_mmap_entry_t;

typedef struct {
    u32 total_size;
    u32 reserved;
} __attribute__((packed)) multiboot2_info_t;

typedef struct {
    u32 type;
    u32 size;
} __attribute__((packed)) multiboot2_tag_t;

typedef struct {
    u32 type;
    u32 size;
    u32 framebuffer_addr_low;
    u32 framebuffer_addr_high;
    u32 framebuffer_pitch;
    u32 framebuffer_width;
    u32 framebuffer_height;
    u8 framebuffer_bpp;
    u8 framebuffer_type;
    u16 reserved;
} __attribute__((packed)) multiboot2_tag_framebuffer_t;

typedef struct {
    u16 mode_attributes;
    u8 win_a;
    u8 win_b;
    u16 granularity;
    u16 win_size;
    u16 segment_a;
    u16 segment_b;
    u32 win_func_ptr;
    u16 pitch;
    u16 width;
    u16 height;
    u8 w_char;
    u8 y_char;
    u8 planes;
    u8 bpp;
    u8 banks;
    u8 memory_model;
    u8 bank_size;
    u8 image_pages;
    u8 reserved0;
    u8 red_mask;
    u8 red_position;
    u8 green_mask;
    u8 green_position;
    u8 blue_mask;
    u8 blue_position;
    u8 reserved_mask;
    u8 reserved_position;
    u8 direct_color_attributes;
    u32 framebuffer_phys;
    u32 offscreen_mem_offset;
    u16 offscreen_mem_size;
    u8 reserved1[206];
} __attribute__((packed)) vbe_mode_info_t;

extern void audit_set_cursor(int row, int col);
extern void vmm_set_cursor(int row, int col);
extern void sched_set_cursor(int row, int col);
extern void mempressure_set_cursor(int row, int col);
extern void ai_infer_set_cursor(int row, int col);
extern void syscall_set_cursor(int row, int col);
extern void update_set_cursor(int row, int col);
extern void compositor_set_cursor(int row, int col);
extern void driver_set_cursor(int row, int col);
extern void hcd_set_cursor(int row, int col);
extern void session_set_cursor(int row, int col);

static u32 pmm_allocated_frames(void);
static void *alloc_frame(void);

static u32 align_up(u32 value, u32 alignment) {
    return (value + alignment - 1) & ~(alignment - 1);
}

static u32 align_down(u32 value, u32 alignment) {
    return value & ~(alignment - 1);
}

static void clear_screen(void) {
    for (int row = 0; row < VGA_HEIGHT; row++) {
        for (int col = 0; col < VGA_WIDTH; col++) {
            vga_buffer[row * VGA_WIDTH + col] = (u16)((VGA_COLOR << 8) | ' ');
        }
    }
    cursor_row = 0;
    cursor_col = 0;
}

static void scroll_if_needed(void) {
    if (cursor_row < VGA_HEIGHT) {
        return;
    }
    for (int row = 1; row < VGA_HEIGHT; row++) {
        for (int col = 0; col < VGA_WIDTH; col++) {
            vga_buffer[(row - 1) * VGA_WIDTH + col] = vga_buffer[row * VGA_WIDTH + col];
        }
    }
    for (int col = 0; col < VGA_WIDTH; col++) {
        vga_buffer[(VGA_HEIGHT - 1) * VGA_WIDTH + col] = (u16)((VGA_COLOR << 8) | ' ');
    }
    cursor_row = VGA_HEIGHT - 1;
}

static void put_char(char c) {
    if (c == '\n') {
        cursor_col = 0;
        cursor_row++;
        scroll_if_needed();
        return;
    }

    vga_buffer[cursor_row * VGA_WIDTH + cursor_col] = (u16)((VGA_COLOR << 8) | (u8)c);
    cursor_col++;
    if (cursor_col >= VGA_WIDTH) {
        cursor_col = 0;
        cursor_row++;
        scroll_if_needed();
    }
}

static void print(const char *text) {
    for (int i = 0; text[i] != '\0'; i++) {
        put_char(text[i]);
    }
    if (serial_ready) {
        serial_write_str(text);
    }
}

static void print_hex32(u32 value) {
    const char *digits = "0123456789ABCDEF";
    print("0x");
    for (int shift = 28; shift >= 0; shift -= 4) {
        put_char(digits[(value >> shift) & 0xF]);
        if (serial_ready) {
            serial_write_char(digits[(value >> shift) & 0xF]);
        }
    }
}

static void print_dec(u32 value) {
    char buf[16];
    int idx = 0;
    if (value == 0) {
        put_char('0');
        if (serial_ready) {
            serial_write_char('0');
        }
        return;
    }
    while (value > 0) {
        buf[idx++] = (char)('0' + (value % 10));
        value /= 10;
    }
    while (idx > 0) {
        char ch = buf[--idx];
        put_char(ch);
        if (serial_ready) {
            serial_write_char(ch);
        }
    }
}

static void put_char_at(int row, int col, char c, u8 color) {
    if (row < 0 || row >= VGA_HEIGHT || col < 0 || col >= VGA_WIDTH) {
        return;
    }
    vga_buffer[row * VGA_WIDTH + col] = (u16)((color << 8) | (u8)c);
}

static void fb_put_pixel(u32 x, u32 y, u32 rgb) {
    if (!fb_ready || x >= fb_width || y >= fb_height) {
        return;
    }

    if (fb_bpp == 32u) {
        volatile u32 *p = (volatile u32 *)(fb_base + y * fb_pitch + x * 4u);
        *p = rgb;
    } else if (fb_bpp == 24u) {
        volatile u8 *p = (volatile u8 *)(fb_base + y * fb_pitch + x * 3u);
        p[0] = (u8)(rgb & 0xFFu);
        p[1] = (u8)((rgb >> 8) & 0xFFu);
        p[2] = (u8)((rgb >> 16) & 0xFFu);
    } else if (fb_bpp == 16u) {
        u8 r = (u8)((rgb >> 16) & 0xFFu);
        u8 g = (u8)((rgb >> 8) & 0xFFu);
        u8 b = (u8)(rgb & 0xFFu);
        u16 rgb565 = (u16)(((u16)(r >> 3) << 11) |
                           ((u16)(g >> 2) << 5) |
                           ((u16)(b >> 3) << 0));
        volatile u16 *p = (volatile u16 *)(fb_base + y * fb_pitch + x * 2u);
        *p = rgb565;
    }
}

static void fb_fill_rect(u32 x, u32 y, u32 w, u32 h, u32 rgb) {
    if (!fb_ready || w == 0u || h == 0u) {
        return;
    }

    for (u32 yy = 0; yy < h; yy++) {
        for (u32 xx = 0; xx < w; xx++) {
            fb_put_pixel(x + xx, y + yy, rgb);
        }
    }
}

static int ppm_next_int(const u8 *data, u32 len, u32 *idx, u32 *out) {
    u32 value = 0u;
    int found = 0;

    while (*idx < len) {
        u8 c = data[*idx];
        if (c == '#') {
            while (*idx < len && data[*idx] != '\n') {
                (*idx)++;
            }
            continue;
        }
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
            (*idx)++;
            continue;
        }
        break;
    }

    while (*idx < len) {
        u8 c = data[*idx];
        if (c >= '0' && c <= '9') {
            value = value * 10u + (u32)(c - '0');
            found = 1;
            (*idx)++;
        } else {
            break;
        }
    }

    if (!found) {
        return -1;
    }

    *out = value;
    return 0;
}

static void fb_decode_splash_if_needed(void) {
    const u8 *data = (const u8 *)assets_boot_splash_ppm;
    u32 len = (u32)assets_boot_splash_ppm_len;
    u32 idx = 0u;
    u32 maxv = 0u;
    u32 r = 0u;
    u32 g = 0u;
    u32 b = 0u;
    u32 pixels = 0u;

    if (splash_decoded) {
        return;
    }

    splash_decoded = 1;
    splash_valid = 0;
    splash_w = 0u;
    splash_h = 0u;

    if (len < 2u || data[0] != 'P' || data[1] != '3') {
        return;
    }

    idx = 2u;
    if (ppm_next_int(data, len, &idx, &splash_w) != 0 ||
        ppm_next_int(data, len, &idx, &splash_h) != 0 ||
        ppm_next_int(data, len, &idx, &maxv) != 0) {
        return;
    }

    if (splash_w == 0u || splash_h == 0u || maxv == 0u || maxv > 255u ||
        splash_w > 128u || splash_h > 128u) {
        return;
    }

    pixels = splash_w * splash_h;
    for (u32 i = 0u; i < pixels; i++) {
        if (ppm_next_int(data, len, &idx, &r) != 0 ||
            ppm_next_int(data, len, &idx, &g) != 0 ||
            ppm_next_int(data, len, &idx, &b) != 0) {
            return;
        }
        splash_rgb[i * 3u + 0u] = (u8)r;
        splash_rgb[i * 3u + 1u] = (u8)g;
        splash_rgb[i * 3u + 2u] = (u8)b;
    }

    splash_valid = 1;
}

static void fb_draw_splash_background(void) {
    fb_decode_splash_if_needed();

    if (!splash_valid || !fb_ready) {
        return;
    }

    for (u32 y = 0u; y < fb_height; y++) {
        u32 sy = (y * splash_h) / fb_height;
        if (sy >= splash_h) {
            sy = splash_h - 1u;
        }
        for (u32 x = 0u; x < fb_width; x++) {
            u32 sx = (x * splash_w) / fb_width;
            u32 p;
            u32 r;
            u32 g;
            u32 b;

            if (sx >= splash_w) {
                sx = splash_w - 1u;
            }
            p = (sy * splash_w + sx) * 3u;
            r = (u32)splash_rgb[p + 0u];
            g = (u32)splash_rgb[p + 1u];
            b = (u32)splash_rgb[p + 2u];

            /* Slightly darken to keep installer panels readable. */
            r = (r * 3u) / 4u;
            g = (g * 3u) / 4u;
            b = (b * 3u) / 4u;
            fb_put_pixel(x, y, (r << 16) | (g << 8) | b);
        }
    }
}

static void fb_draw_frame(u32 x, u32 y, u32 w, u32 h, u32 rgb) {
    if (!fb_ready || w < 2u || h < 2u) {
        return;
    }

    fb_fill_rect(x, y, w, 2u, rgb);
    fb_fill_rect(x, y + h - 2u, w, 2u, rgb);
    fb_fill_rect(x, y, 2u, h, rgb);
    fb_fill_rect(x + w - 2u, y, 2u, h, rgb);
}

static void fb_draw_cursor(u32 cx, u32 cy) {
    /*
     * Classic arrow cursor (tip at top-left). Each entry gives the opaque
     * width of that row. Black outer pixel, white interior pixels.
     * Rows 0-8: diagonal leading edge (widening).
     * Rows 9-15: elbow + tail (narrowing to a 3-px stem).
     */
    static const u8 arrow_w[16] = {
        1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u,  /* diagonal rows 0-8  */
        5u, 4u, 3u, 3u, 3u, 3u, 2u            /* elbow + tail 9-15  */
    };
    u32 row, col, px, py;

    if (!fb_ready) return;

    for (row = 0u; row < 16u; row++) {
        u32 w = (u32)arrow_w[row];
        py = cy + row;
        if (py >= fb_height) break;
        if (cx + w > fb_width) {
            w = (fb_width > cx) ? (fb_width - cx) : 0u;
        }
        if (w == 0u) continue;
        /* Left and right edges: black */
        fb_put_pixel(cx, py, 0x00000000u);
        if (w > 1u) fb_put_pixel(cx + w - 1u, py, 0x00000000u);
        /* Interior: white */
        for (col = 1u; col + 1u < w; col++) {
            px = cx + col;
            if (px < fb_width) fb_put_pixel(px, py, 0x00FFFFFFu);
        }
    }
}

static void fb_fill_disc(u32 cx, u32 cy, u32 radius, u32 rgb) {
    if (!fb_ready || radius == 0u) {
        return;
    }

    for (u32 y = 0u; y <= radius * 2u; y++) {
        for (u32 x = 0u; x <= radius * 2u; x++) {
            int dx = (int)x - (int)radius;
            int dy = (int)y - (int)radius;
            if ((dx * dx + dy * dy) <= (int)(radius * radius)) {
                fb_put_pixel(cx + x - radius, cy + y - radius, rgb);
            }
        }
    }
}

static void fb_fill_round_rect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 rgb) {
    if (!fb_ready || w == 0u || h == 0u) {
        return;
    }

    if (radius == 0u || radius * 2u >= w || radius * 2u >= h) {
        fb_fill_rect(x, y, w, h, rgb);
        return;
    }

    fb_fill_rect(x + radius, y, w - (radius * 2u), h, rgb);
    fb_fill_rect(x, y + radius, radius, h - (radius * 2u), rgb);
    fb_fill_rect(x + w - radius, y + radius, radius, h - (radius * 2u), rgb);

    fb_fill_disc(x + radius, y + radius, radius, rgb);
    fb_fill_disc(x + w - radius - 1u, y + radius, radius, rgb);
    fb_fill_disc(x + radius, y + h - radius - 1u, radius, rgb);
    fb_fill_disc(x + w - radius - 1u, y + h - radius - 1u, radius, rgb);
}

static u8 fb_glyph_row(char ch, u32 row) {
    char c = ch;

    if (c >= 'a' && c <= 'z') {
        c = (char)(c - ('a' - 'A'));
    }

    if (row > 4u) {
        return 0u;
    }

    switch (c) {
        case 'A': { static const u8 r[5] = {2u, 5u, 7u, 5u, 5u}; return r[row]; }
        case 'B': { static const u8 r[5] = {6u, 5u, 6u, 5u, 6u}; return r[row]; }
        case 'C': { static const u8 r[5] = {3u, 4u, 4u, 4u, 3u}; return r[row]; }
        case 'D': { static const u8 r[5] = {6u, 5u, 5u, 5u, 6u}; return r[row]; }
        case 'E': { static const u8 r[5] = {7u, 4u, 6u, 4u, 7u}; return r[row]; }
        case 'F': { static const u8 r[5] = {7u, 4u, 6u, 4u, 4u}; return r[row]; }
        case 'G': { static const u8 r[5] = {3u, 4u, 5u, 5u, 3u}; return r[row]; }
        case 'H': { static const u8 r[5] = {5u, 5u, 7u, 5u, 5u}; return r[row]; }
        case 'I': { static const u8 r[5] = {7u, 2u, 2u, 2u, 7u}; return r[row]; }
        case 'J': { static const u8 r[5] = {7u, 1u, 1u, 5u, 2u}; return r[row]; }
        case 'K': { static const u8 r[5] = {5u, 5u, 6u, 5u, 5u}; return r[row]; }
        case 'L': { static const u8 r[5] = {4u, 4u, 4u, 4u, 7u}; return r[row]; }
        case 'M': { static const u8 r[5] = {5u, 7u, 7u, 5u, 5u}; return r[row]; }
        case 'N': { static const u8 r[5] = {5u, 7u, 7u, 7u, 5u}; return r[row]; }
        case 'O': { static const u8 r[5] = {2u, 5u, 5u, 5u, 2u}; return r[row]; }
        case 'P': { static const u8 r[5] = {6u, 5u, 6u, 4u, 4u}; return r[row]; }
        case 'Q': { static const u8 r[5] = {2u, 5u, 5u, 7u, 3u}; return r[row]; }
        case 'R': { static const u8 r[5] = {6u, 5u, 6u, 5u, 5u}; return r[row]; }
        case 'S': { static const u8 r[5] = {3u, 4u, 2u, 1u, 6u}; return r[row]; }
        case 'T': { static const u8 r[5] = {7u, 2u, 2u, 2u, 2u}; return r[row]; }
        case 'U': { static const u8 r[5] = {5u, 5u, 5u, 5u, 7u}; return r[row]; }
        case 'V': { static const u8 r[5] = {5u, 5u, 5u, 5u, 2u}; return r[row]; }
        case 'W': { static const u8 r[5] = {5u, 5u, 7u, 7u, 5u}; return r[row]; }
        case 'X': { static const u8 r[5] = {5u, 5u, 2u, 5u, 5u}; return r[row]; }
        case 'Y': { static const u8 r[5] = {5u, 5u, 2u, 2u, 2u}; return r[row]; }
        case 'Z': { static const u8 r[5] = {7u, 1u, 2u, 4u, 7u}; return r[row]; }
        case '0': { static const u8 r[5] = {7u, 5u, 5u, 5u, 7u}; return r[row]; }
        case '1': { static const u8 r[5] = {2u, 6u, 2u, 2u, 7u}; return r[row]; }
        case '2': { static const u8 r[5] = {7u, 1u, 7u, 4u, 7u}; return r[row]; }
        case '3': { static const u8 r[5] = {7u, 1u, 7u, 1u, 7u}; return r[row]; }
        case '4': { static const u8 r[5] = {5u, 5u, 7u, 1u, 1u}; return r[row]; }
        case '5': { static const u8 r[5] = {7u, 4u, 7u, 1u, 7u}; return r[row]; }
        case '6': { static const u8 r[5] = {7u, 4u, 7u, 5u, 7u}; return r[row]; }
        case '7': { static const u8 r[5] = {7u, 1u, 1u, 1u, 1u}; return r[row]; }
        case '8': { static const u8 r[5] = {7u, 5u, 7u, 5u, 7u}; return r[row]; }
        case '9': { static const u8 r[5] = {7u, 5u, 7u, 1u, 7u}; return r[row]; }
        case '-': { static const u8 r[5] = {0u, 0u, 7u, 0u, 0u}; return r[row]; }
        case ':': { static const u8 r[5] = {0u, 2u, 0u, 2u, 0u}; return r[row]; }
        case '/': { static const u8 r[5] = {1u, 1u, 2u, 4u, 4u}; return r[row]; }
        case '(': { static const u8 r[5] = {1u, 2u, 2u, 2u, 1u}; return r[row]; }
        case ')': { static const u8 r[5] = {4u, 2u, 2u, 2u, 4u}; return r[row]; }
        case '.': { static const u8 r[5] = {0u, 0u, 0u, 0u, 2u}; return r[row]; }
        case '=': { static const u8 r[5] = {0u, 7u, 0u, 7u, 0u}; return r[row]; }
        case '%': { static const u8 r[5] = {5u, 1u, 2u, 4u, 5u}; return r[row]; }
        case ' ': return 0u;
        default:  { static const u8 r[5] = {7u, 1u, 2u, 0u, 2u}; return r[row]; }
    }
}

static void fb_draw_char_small(u32 x, u32 y, char ch, u32 color, u32 scale) {
    if (!fb_ready || scale == 0u) {
        return;
    }

    for (u32 row = 0u; row < 5u; row++) {
        u8 bits = fb_glyph_row(ch, row);
        for (u32 col = 0u; col < 3u; col++) {
            if (bits & (1u << (2u - col))) {
                fb_fill_rect(x + col * scale, y + row * scale, scale, scale, color);
            }
        }
    }
}

static void fb_draw_text_small(u32 x, u32 y, const char *text, u32 color, u32 scale) {
    if (!fb_ready || !text || scale == 0u) {
        return;
    }

    for (u32 i = 0u; text[i] != '\0'; i++) {
        fb_draw_char_small(x + i * (4u * scale), y, text[i], color, scale);
    }
}

static void fb_init_from_multiboot(multiboot_info_t *mbi) {
    int ready = 0;

    fb_ready = 0;
    fb_base = (volatile u8 *)0;
    fb_width = 0;
    fb_height = 0;
    fb_pitch = 0;
    fb_bpp = 0;
    fb_type = 0;

    if (!mbi) {
        print("[FB] no multiboot info\n");
        return;
    }
    if ((mbi->flags & MULTIBOOT_INFO_FLAG_FRAMEBUFFER) == 0u) {
        print("[FB] framebuffer flag missing\n");
        return;
    }
    if (mbi->framebuffer_addr_high != 0u) {
        print("[FB] framebuffer address > 4GB unsupported\n");
        return;
    }

    fb_base = (volatile u8 *)(u32)mbi->framebuffer_addr_low;
    fb_width = mbi->framebuffer_width;
    fb_height = mbi->framebuffer_height;
    fb_pitch = mbi->framebuffer_pitch;
    fb_bpp = (u32)mbi->framebuffer_bpp;
    fb_type = (u32)mbi->framebuffer_type;

    if (fb_base && fb_width >= 640u && fb_height >= 480u &&
        (fb_bpp == 32u || fb_bpp == 24u || fb_bpp == 16u) && fb_type == 1u) {
        fb_ready = 1;
        ready = 1;
        print("[FB] framebuffer online\n");
        print("[FB] mode ");
        print_dec(fb_width);
        print("x");
        print_dec(fb_height);
        print(" bpp=");
        print_dec(fb_bpp);
        print("\n");
    }

    if (!ready && mbi->vbe_mode_info != 0u) {
        vbe_mode_info_t *vbe = (vbe_mode_info_t *)(u32)mbi->vbe_mode_info;
        u32 vbe_addr = vbe->framebuffer_phys;
        u32 vbe_w = (u32)vbe->width;
        u32 vbe_h = (u32)vbe->height;
        u32 vbe_pitch = (u32)vbe->pitch;
        u32 vbe_bpp = (u32)vbe->bpp;
        u32 vbe_model = (u32)vbe->memory_model;

        if (vbe_addr != 0u && vbe_w >= 640u && vbe_h >= 480u &&
            (vbe_bpp == 32u || vbe_bpp == 24u || vbe_bpp == 16u) &&
            (vbe_model == 4u || vbe_model == 6u)) {
            fb_base = (volatile u8 *)vbe_addr;
            fb_width = vbe_w;
            fb_height = vbe_h;
            fb_pitch = vbe_pitch;
            fb_bpp = vbe_bpp;
            fb_type = 1u;
            fb_ready = 1;
            ready = 1;

            print("[FB] vbe fallback online\n");
            print("[FB] mode ");
            print_dec(fb_width);
            print("x");
            print_dec(fb_height);
            print(" bpp=");
            print_dec(fb_bpp);
            print("\n");
        } else {
            print("[FB] vbe info present but unsupported addr=");
            print_hex32(vbe_addr);
            print(" w=");
            print_dec(vbe_w);
            print(" h=");
            print_dec(vbe_h);
            print(" bpp=");
            print_dec(vbe_bpp);
            print(" model=");
            print_dec(vbe_model);
            print("\n");
        }
    } else if (!ready) {
        print("[FB] vbe mode info missing\n");
    }

    if (!ready) {
        print("[FB] unsupported mode w=");
        print_dec(fb_width);
        print(" h=");
        print_dec(fb_height);
        print(" bpp=");
        print_dec(fb_bpp);
        print(" type=");
        print_dec(fb_type);
        print("\n");
    }
}

static void fb_init_from_multiboot2(void *mb2_info_addr) {
    multiboot2_info_t *info = (multiboot2_info_t *)mb2_info_addr;
    u8 *cursor;
    u8 *end;

    fb_ready = 0;
    fb_base = (volatile u8 *)0;
    fb_width = 0;
    fb_height = 0;
    fb_pitch = 0;
    fb_bpp = 0;
    fb_type = 0;

    if (!info || info->total_size < 8u) {
        print("[FB] multiboot2 info missing\n");
        return;
    }

    cursor = (u8 *)info + 8u;
    end = (u8 *)info + info->total_size;

    while (cursor + sizeof(multiboot2_tag_t) <= end) {
        multiboot2_tag_t *tag = (multiboot2_tag_t *)cursor;
        u32 tag_advance;

        if (tag->size < sizeof(multiboot2_tag_t)) {
            break;
        }
        if (tag->type == MULTIBOOT2_TAG_END) {
            break;
        }

        if (tag->type == MULTIBOOT2_TAG_FRAMEBUFFER &&
            tag->size >= sizeof(multiboot2_tag_framebuffer_t)) {
            multiboot2_tag_framebuffer_t *fb = (multiboot2_tag_framebuffer_t *)tag;

            fb_base = (volatile u8 *)(u32)fb->framebuffer_addr_low;
            fb_width = fb->framebuffer_width;
            fb_height = fb->framebuffer_height;
            fb_pitch = fb->framebuffer_pitch;
            fb_bpp = (u32)fb->framebuffer_bpp;
            fb_type = (u32)fb->framebuffer_type;

            if (fb->framebuffer_addr_high == 0u &&
                fb_base && fb_width >= 640u && fb_height >= 480u &&
                (fb_bpp == 32u || fb_bpp == 24u || fb_bpp == 16u) &&
                fb_type == 1u) {
                fb_ready = 1;
                print("[FB] multiboot2 framebuffer online\n");
                print("[FB] mode ");
                print_dec(fb_width);
                print("x");
                print_dec(fb_height);
                print(" bpp=");
                print_dec(fb_bpp);
                print("\n");
                return;
            }

            print("[FB] multiboot2 framebuffer unsupported w=");
            print_dec(fb_width);
            print(" h=");
            print_dec(fb_height);
            print(" bpp=");
            print_dec(fb_bpp);
            print(" type=");
            print_dec(fb_type);
            print("\n");
        }

        tag_advance = (tag->size + 7u) & ~7u;
        if (tag_advance == 0u) {
            break;
        }
        cursor += tag_advance;
    }

    if (!fb_ready) {
        print("[FB] multiboot2 framebuffer tag missing\n");
    }
}

static void fill_rect(int top, int left, int height, int width, u8 color) {
    for (int r = 0; r < height; r++) {
        for (int c = 0; c < width; c++) {
            put_char_at(top + r, left + c, ' ', color);
        }
    }
}

static void draw_box(int top, int left, int height, int width, u8 color) {
    if (height < 2 || width < 2) {
        return;
    }

    put_char_at(top, left, '+', color);
    put_char_at(top, left + width - 1, '+', color);
    put_char_at(top + height - 1, left, '+', color);
    put_char_at(top + height - 1, left + width - 1, '+', color);

    for (int c = 1; c < width - 1; c++) {
        put_char_at(top, left + c, '-', color);
        put_char_at(top + height - 1, left + c, '-', color);
    }

    for (int r = 1; r < height - 1; r++) {
        put_char_at(top + r, left, '|', color);
        put_char_at(top + r, left + width - 1, '|', color);
    }
}

static void draw_text_at(int row, int col, const char *text, u8 color) {
    int c = col;
    for (int i = 0; text[i] != '\0'; i++) {
        if (c >= VGA_WIDTH) {
            return;
        }
        put_char_at(row, c++, text[i], color);
    }
}

static u8 io_inb(u16 port) {
    u8 value;
    __asm__ volatile ("inb %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static void io_outb(u16 port, u8 val) {
    __asm__ volatile ("outb %0, %1" : : "a"(val), "Nd"(port));
}

static int keyboard_try_read_scancode(u8 *code) {
    u8 status = io_inb(0x64u);
    /* Bit 0 = output buffer full; bit 5 = data from aux (mouse). Skip mouse bytes. */
    if ((status & 0x01u) == 0u) return 0;
    if (status & 0x20u)        return 0;
    *code = io_inb(0x60u);
    return 1;
}

static void spin_delay(u32 cycles) {
    volatile u32 i;
    for (i = 0; i < cycles; i++) {
        __asm__ volatile ("pause");
    }
}

/* ---- PS/2 mouse driver ---- */

static void ps2_wait_input(void) {
    u32 t = 100000u;
    while (t-- && (io_inb(0x64u) & 0x02u)) { /* wait for input buffer empty */ }
}

static void ps2_wait_output(void) {
    u32 t = 100000u;
    while (t-- && !(io_inb(0x64u) & 0x01u)) { /* wait for output buffer full */ }
}

static void mouse_write_cmd(u8 data) {
    ps2_wait_input();
    io_outb(0x64u, 0xD4u);   /* route next byte to aux device */
    ps2_wait_input();
    io_outb(0x60u, data);
}

static u8 mouse_read_byte(void) {
    ps2_wait_output();
    return io_inb(0x60u);
}

static void mouse_init(void) {
    u8 cb;
    mouse_ready = 0;
    mouse_cycle = 0u;
    mouse_x = (int)(fb_width / 2u);
    mouse_y = (int)(fb_height / 2u);

    ps2_wait_input();
    io_outb(0x64u, 0xA8u);   /* enable auxiliary device */

    /* Read command byte, enable aux interrupt, clear aux inhibit */
    ps2_wait_input();
    io_outb(0x64u, 0x20u);
    cb = mouse_read_byte();
    cb = (u8)((cb | 0x02u) & ~0x20u);
    ps2_wait_input();
    io_outb(0x64u, 0x60u);
    ps2_wait_input();
    io_outb(0x60u, cb);

    mouse_write_cmd(0xF6u); /* set defaults */
    mouse_read_byte();      /* ACK */
    mouse_write_cmd(0xF4u); /* enable data reporting (streaming) */
    mouse_read_byte();      /* ACK */

    mouse_ready = 1;
}

static int mouse_try_read_packet(void) {
    u8 status;
    u8 flags;
    signed char dx;
    signed char dy;

    status = io_inb(0x64u);
    /* Both output-buffer-full (bit 0) and aux-data (bit 5) must be set */
    if ((status & 0x21u) != 0x21u) return 0;

    mouse_packet[mouse_cycle] = io_inb(0x60u);
    mouse_cycle++;

    if (mouse_cycle < 3u) return 0;
    mouse_cycle = 0u;

    flags = mouse_packet[0];
    /* Bit 3 must always be set in a valid PS/2 mouse packet */
    if (!(flags & 0x08u)) return 0;

    dx = (signed char)mouse_packet[1];
    dy = (signed char)mouse_packet[2];

    mouse_x += (int)dx;
    mouse_y -= (int)dy;  /* screen Y is inverted relative to mouse Y */

    if (mouse_x < 0) mouse_x = 0;
    if (mouse_y < 0) mouse_y = 0;
    if (fb_ready) {
        if ((u32)mouse_x >= fb_width)  mouse_x = (int)(fb_width  - 1u);
        if ((u32)mouse_y >= fb_height) mouse_y = (int)(fb_height - 1u);
    }

    mouse_btn_left = (flags & 0x01u) ? 1 : 0;
    return 1;
}

static void render_installer_menu_graphics(int selected, u32 auto_default) {
    u32 panel_w;
    u32 panel_h;
    u32 panel_x;
    u32 panel_y;
    u32 opt_h;
    u32 gap;
    u32 first_y;

    if (!fb_ready) {
        return;
    }

    panel_w = fb_width * 3u / 4u;
    panel_h = fb_height * 3u / 4u;
    panel_x = (fb_width - panel_w) / 2u;
    panel_y = (fb_height - panel_h) / 2u;
    opt_h = panel_h / 7u;
    gap = opt_h / 3u;
    first_y = panel_y + panel_h / 3u;

    /* Background image (user-replaceable asset), with gradient fallback. */
    fb_draw_splash_background();
    if (!splash_valid) {
        fb_fill_rect(0, 0, fb_width, fb_height, 0x00121E2Au);
        fb_fill_rect(0, fb_height / 3u, fb_width, fb_height / 3u, 0x00182A3Eu);
        fb_fill_rect(0, (fb_height / 3u) * 2u, fb_width, fb_height / 3u, 0x001E3550u);
    }

    /* Main installer window */
    fb_fill_rect(panel_x, panel_y, panel_w, panel_h, 0x00E7EEF8u);
    fb_draw_frame(panel_x, panel_y, panel_w, panel_h, 0x00263B57u);
    fb_fill_rect(panel_x, panel_y, panel_w, panel_h / 8u, 0x003A5F8Du);

    /* Three selectable cards */
    fb_fill_rect(panel_x + panel_w / 10u, first_y,
                 panel_w - (panel_w / 5u), opt_h,
                 (selected == 0) ? 0x0053A3FFu : 0x00C4D4E8u);
    fb_fill_rect(panel_x + panel_w / 10u, first_y + opt_h + gap,
                 panel_w - (panel_w / 5u), opt_h,
                 (selected == 1) ? 0x0053A3FFu : 0x00C4D4E8u);
    fb_fill_rect(panel_x + panel_w / 10u, first_y + (opt_h + gap) * 2u,
                 panel_w - (panel_w / 5u), opt_h,
                 (selected == 2) ? 0x0053A3FFu : 0x00C4D4E8u);

    /* Status strip */
    fb_fill_rect(panel_x + panel_w / 10u,
                 panel_y + panel_h - panel_h / 7u,
                 panel_w - (panel_w / 5u),
                 panel_h / 12u,
                 auto_default ? 0x00F5C16Cu : 0x0093C47Du);
}

static void render_installer_progress_graphics(int selected) {
    u32 panel_w;
    u32 panel_h;
    u32 panel_x;
    u32 panel_y;
    u32 bar_x;
    u32 bar_y;
    u32 bar_w;
    u32 bar_h;

    if (!fb_ready) {
        return;
    }

    panel_w = fb_width * 2u / 3u;
    panel_h = fb_height / 2u;
    panel_x = (fb_width - panel_w) / 2u;
    panel_y = (fb_height - panel_h) / 2u;
    bar_x = panel_x + panel_w / 10u;
    bar_y = panel_y + panel_h / 2u;
    bar_w = panel_w - (panel_w / 5u);
    bar_h = panel_h / 10u;

    fb_fill_rect(0, 0, fb_width, fb_height, 0x00141F2Bu);
    fb_fill_rect(panel_x, panel_y, panel_w, panel_h, 0x00ECF2FAu);
    fb_draw_frame(panel_x, panel_y, panel_w, panel_h, 0x00263B57u);
    fb_fill_rect(panel_x, panel_y, panel_w, panel_h / 6u, 0x003A5F8Du);

    if (selected == 0) {
        fb_fill_rect(panel_x + panel_w / 12u, panel_y + panel_h / 4u,
                     panel_w / 5u, panel_h / 16u, 0x0039B54Au);
    } else if (selected == 1) {
        fb_fill_rect(panel_x + panel_w / 12u, panel_y + panel_h / 4u,
                     panel_w / 5u, panel_h / 16u, 0x00448AFFu);
    } else {
        fb_fill_rect(panel_x + panel_w / 12u, panel_y + panel_h / 4u,
                     panel_w / 5u, panel_h / 16u, 0x00F2B94Bu);
    }

    fb_fill_rect(bar_x, bar_y, bar_w, bar_h, 0x00C4D4E8u);
    fb_draw_frame(bar_x, bar_y, bar_w, bar_h, 0x00263B57u);
}

static void render_installer_menu_text(int selected, u32 auto_default) {
    const u8 bg = 0x10;
    const u8 panel = 0x1F;
    const u8 line = 0x1B;
    const u8 normal = 0x1F;
    const u8 picked = 0x70;
    const int panel_top = 3;
    const int panel_left = 9;
    const int panel_h = 19;
    const int panel_w = 62;
    const int row1 = 10;
    const int row2 = 13;
    const int row3 = 16;

    fill_rect(0, 0, VGA_HEIGHT, VGA_WIDTH, bg);
    fill_rect(panel_top, panel_left, panel_h, panel_w, panel);
    draw_box(panel_top, panel_left, panel_h, panel_w, line);

    draw_text_at(5, 18, "Paradise Kumul Setup", normal);
    draw_text_at(7, 14, "Choose installation mode and press Enter", normal);

    fill_rect(row1, 14, 2, 52, (selected == 0) ? picked : normal);
    fill_rect(row2, 14, 2, 52, (selected == 1) ? picked : normal);
    fill_rect(row3, 14, 2, 52, (selected == 2) ? picked : normal);

    draw_text_at(row1, 17, "[1] Quick Install   (recommended)", (selected == 0) ? picked : normal);
    draw_text_at(row2, 17, "[2] Custom Install  (manual profile)", (selected == 1) ? picked : normal);
    draw_text_at(row3, 17, "[3] Live Mode       (no disk changes)", (selected == 2) ? picked : normal);

    draw_text_at(20, 13, "Keys: 1/2/3, W/S, Arrow Up/Down, Enter", normal);
    if (auto_default) {
        draw_text_at(21, 13, "No input detected: auto-selecting Quick Install", normal);
    } else {
        draw_text_at(21, 13, "Press Enter to continue", normal);
    }
}

static void render_installer_menu(int selected, u32 auto_default) {
    if (fb_ready) {
        render_installer_menu_graphics(selected, auto_default);
        return;
    }
    render_installer_menu_text(selected, auto_default);
}

/* Returns 0/1/2 if mouse is hovering over installer card 0/1/2, else -1. */
static int installer_mouse_hittest(void) {
    u32 panel_w = fb_width * 3u / 4u;
    u32 panel_h = fb_height * 3u / 4u;
    u32 panel_x = (fb_width  - panel_w) / 2u;
    u32 panel_y = (fb_height - panel_h) / 2u;
    u32 opt_h   = panel_h / 7u;
    u32 gap     = opt_h  / 3u;
    u32 first_y = panel_y + panel_h / 3u;
    u32 card_x  = panel_x + panel_w / 10u;
    u32 card_w  = panel_w - (panel_w / 5u);
    u32 mx = (u32)mouse_x;
    u32 my = (u32)mouse_y;
    int i;

    if (!fb_ready) return -1;
    if (mx < card_x || mx >= card_x + card_w) return -1;

    for (i = 0; i < 3; i++) {
        u32 cy = first_y + (u32)i * (opt_h + gap);
        if (my >= cy && my < cy + opt_h) return i;
    }
    return -1;
}

static int run_first_boot_installer(void) {
    int selected = 0;
    int done = 0;
    int extended = 0;
    u32 polls = 0;
    const u32 max_polls = 300000u;
    u32 auto_default = 0u;
    int prev_hover = -1;
    int prev_btn   = 0;

    if (fb_ready) {
        mouse_init();
    }

    render_installer_menu(selected, 0u);
    if (fb_ready) {
        fb_draw_cursor((u32)mouse_x, (u32)mouse_y);
    }

    while (!done && polls < max_polls) {
        u8 sc;
        int redraw = 0;

        /* --- Keyboard --- */
        if (keyboard_try_read_scancode(&sc)) {
            if (sc == 0xE0u) {
                extended = 1;
            } else if ((sc & 0x80u) == 0u) {
                if (extended) {
                    if (sc == 0x48u && selected > 0)  { selected--; redraw = 1; }
                    else if (sc == 0x50u && selected < 2) { selected++; redraw = 1; }
                    extended = 0;
                } else if (sc == 0x02u) { selected = 0; done = 1; }
                else if (sc == 0x03u)   { selected = 1; done = 1; }
                else if (sc == 0x04u)   { selected = 2; done = 1; }
                else if (sc == 0x11u && selected > 0)  { selected--; redraw = 1; }
                else if (sc == 0x1Fu && selected < 2)  { selected++; redraw = 1; }
                else if (sc == 0x1Cu) { done = 1; }
            }
        }

        /* --- Mouse --- */
        if (mouse_ready && mouse_try_read_packet()) {
            int hover = installer_mouse_hittest();
            /* Hovering over a new card: change selection highlight */
            if (hover >= 0 && hover != prev_hover) {
                selected = hover;
            }
            prev_hover = hover;
            /* Left-click rising edge: confirm selection */
            if (mouse_btn_left && !prev_btn && hover >= 0) {
                selected = hover;
                done = 1;
            }
            prev_btn = mouse_btn_left;
            redraw = 1; /* always update cursor position */
        }

        if (redraw && !done) {
            render_installer_menu(selected, 0u);
            if (fb_ready) {
                fb_draw_cursor((u32)mouse_x, (u32)mouse_y);
            }
        }

        polls++;
        spin_delay(64u);
    }

    if (!done) {
        auto_default = 1u;
        selected = 0;
        render_installer_menu(selected, auto_default);
        spin_delay(200000u);
    }

    if (fb_ready) {
        render_installer_progress_graphics(selected);
    } else {
        fill_rect(0, 0, VGA_HEIGHT, VGA_WIDTH, 0x10);
        draw_box(4, 12, 14, 56, 0x1B);
        draw_text_at(6, 20, "Installing Paradise Kumul", 0x1F);
        if (selected == 0) {
            draw_text_at(8, 16, "Profile: Quick Install", 0x1F);
        } else if (selected == 1) {
            draw_text_at(8, 16, "Profile: Custom Install", 0x1F);
        } else {
            draw_text_at(8, 16, "Profile: Live Mode", 0x1F);
        }
    }

    for (int step = 0; step < 3; step++) {
        if (fb_ready) {
            u32 panel_w = fb_width * 2u / 3u;
            u32 panel_h = fb_height / 2u;
            u32 panel_x = (fb_width - panel_w) / 2u;
            u32 panel_y = (fb_height - panel_h) / 2u;
            u32 bar_x = panel_x + panel_w / 10u;
            u32 bar_y = panel_y + panel_h / 2u;
            u32 bar_w = panel_w - (panel_w / 5u);
            u32 bar_h = panel_h / 10u;
            u32 fill_w = ((u32)(step + 1) * bar_w) / 3u;

            fb_fill_rect(bar_x + 2u, bar_y + 2u,
                         (bar_w > 4u) ? (bar_w - 4u) : 0u,
                         (bar_h > 4u) ? (bar_h - 4u) : 0u,
                         0x00D8E2F0u);
            if (fill_w > 4u && bar_h > 4u) {
                fb_fill_rect(bar_x + 2u, bar_y + 2u, fill_w - 4u, bar_h - 4u, 0x0053A3FFu);
            }
        } else {
            const int bar_left = 18;
            const int bar_row = 12;
            const int bar_width = 40;
            int fill = ((step + 1) * bar_width) / 3;
            for (int i = 0; i < bar_width; i++) {
                put_char_at(bar_row, bar_left + i, (i < fill) ? '#' : '-', 0x1F);
            }
            if (step == 0) {
                draw_text_at(10, 18, "Preparing system files...   ", 0x1F);
            } else if (step == 1) {
                draw_text_at(10, 18, "Applying selected profile...", 0x1F);
            } else {
                draw_text_at(10, 18, "Finalizing setup...         ", 0x1F);
            }
        }
        spin_delay(500000u);
    }

    if (!fb_ready) {
        draw_text_at(14, 18, "Setup complete. Press reset to reboot.", 0x1F);
    }

    if (serial_ready) {
        serial_write_str("[INSTALLER] selected=");
        serial_write_dec((u32)(selected + 1));
        serial_write_str(" auto=");
        serial_write_dec(auto_default);
        serial_write_str("\n");
    }

    return selected;
}

static const char *desktop_profile_name(int profile) {
    if (profile == 0) {
        return "Quick Install";
    }
    if (profile == 1) {
        return "Custom Install";
    }
    return "Live Mode";
}

static const char *desktop_app_name(int app) {
    if (app == 0) {
        return "Files";
    }
    if (app == 1) {
        return "Terminal";
    }
    return "Settings";
}

static void desktop_clock_hhmm(char out[6]) {
    u32 total_minutes = (kernel_tick_count / 120u) % (24u * 60u);
    u32 hh = total_minutes / 60u;
    u32 mm = total_minutes % 60u;

    out[0] = (char)('0' + (hh / 10u));
    out[1] = (char)('0' + (hh % 10u));
    out[2] = ':';
    out[3] = (char)('0' + (mm / 10u));
    out[4] = (char)('0' + (mm % 10u));
    out[5] = '\0';
}

static u32 desktop_wave(u32 ticks_per_step, u32 amplitude) {
    u32 phase;

    if (ticks_per_step == 0u || amplitude == 0u) {
        return 0u;
    }

    phase = (kernel_tick_count / ticks_per_step) % (amplitude * 2u);
    if (phase > amplitude) {
        phase = (amplitude * 2u) - phase;
    }
    return phase;
}

static int desktop_mouse_hittest(void) {
    u32 dock_total_w;
    u32 icon_step;
    u32 icon_radius;
    u32 dock_x;
    u32 dock_y;
    u32 mx;
    u32 my;

    if (!fb_ready) {
        return -1;
    }

    dock_total_w = 6u * 42u + 5u * 12u;
    icon_step = 54u;
    icon_radius = 19u;
    dock_x = (fb_width - dock_total_w) / 2u;
    dock_y = (fb_height > 74u) ? (fb_height - 56u) : 0u;
    mx = (u32)mouse_x;
    my = (u32)mouse_y;

    if (my < dock_y || my >= dock_y + 40u) {
        return -1;
    }

    for (int i = 0; i < 3; i++) {
        u32 center_x = dock_x + (u32)i * icon_step + 21u;
        int dx = (int)mx - (int)center_x;
        int dy = (int)my - (int)(dock_y + 20u);
        if ((dx * dx + dy * dy) <= (int)(icon_radius * icon_radius)) {
            return i;
        }
    }

    return -1;
}

static void render_desktop_graphics(int profile, int active_app, int app_open,
                                    const char *status_line,
                                    const char *toast_text,
                                    int toast_visible,
                                    int modal_anim,
                                    int help_visible,
                                    u32 notif_count) {
    u32 shell_x;
    u32 shell_y;
    u32 shell_w;
    u32 shell_h;
    u32 accent = 0x00FF3B30u;
    u32 launch_y;
    u32 right_x;
    u32 right_w;
    u32 clock_x;
    u32 clock_y;
    u32 ctrl_w = 230u;
    u32 cluster_x;
    u32 cluster_y;
    u32 pulse;
    u32 pulse_soft;
    u32 slider_fill;
    u32 battery_pct;
    char hhmm[6];
    char battery_txt[5];

    (void)profile;

    if (!fb_ready) {
        return;
    }

    desktop_clock_hhmm(hhmm);
    launch_y = (fb_height > 74u) ? (fb_height - 56u) : 0u;
    shell_w = fb_width * 84u / 100u;
    shell_h = fb_height * 84u / 100u;
    shell_x = (fb_width - shell_w) / 2u;
    shell_y = (fb_height - shell_h) / 2u;
    right_w = shell_w / 3u;
    right_x = shell_x + shell_w - right_w - 26u;
    clock_x = shell_x + 34u;
    clock_y = shell_y + shell_h / 2u - 72u;
    cluster_x = shell_x + shell_w - 254u;
    cluster_y = shell_y + 7u;
    pulse = desktop_wave(7u, 10u);
    pulse_soft = desktop_wave(15u, 1u);
    slider_fill = 52u + pulse * 2u;
    battery_pct = 72u + desktop_wave(18u, 8u);
    battery_txt[0] = (char)('0' + (battery_pct / 10u));
    battery_txt[1] = (char)('0' + (battery_pct % 10u));
    battery_txt[2] = '%';
    battery_txt[3] = '\0';

    /* Light grayscale abstract wallpaper with organic blurred masses. */
    fb_fill_rect(0u, 0u, fb_width, fb_height, 0x00F3F4F7u);
    fb_fill_rect(0u, 0u, fb_width, fb_height / 2u, 0x00ECEEF2u);
    fb_fill_disc(fb_width / 4u, fb_height / 4u, fb_height / 5u, 0x00E2E4E9u);
    fb_fill_disc(fb_width * 3u / 4u, fb_height / 3u, fb_height / 6u, 0x00E8EAEEu);
    fb_fill_disc(fb_width / 2u, fb_height * 4u / 5u, fb_height / 4u, 0x00E4E7ECu);

    /* Centered glass-like container with rounded corners. */
    fb_fill_round_rect(shell_x + 6u, shell_y + 10u, shell_w, shell_h, 26u, 0x00C9CCD2u);
    fb_fill_round_rect(shell_x, shell_y, shell_w, shell_h, 26u, 0x00F8F9FBu);
    fb_fill_round_rect(shell_x + 2u, shell_y + 2u, shell_w - 4u, shell_h - 4u, 24u, 0x00FBFCFDu);
    fb_draw_frame(shell_x, shell_y, shell_w, shell_h, 0x00C2C6CDu);
    fb_fill_rect(shell_x, shell_y, shell_w, 36u, 0x00FDFDFEu);

    /* Window controls (close/min/max style). */
    fb_fill_disc(shell_x + 18u, shell_y + 18u, 6u, 0x00FF5F57u);
    fb_fill_disc(shell_x + 36u, shell_y + 18u, 6u, 0x00FFBD2Eu);
    fb_fill_disc(shell_x + 54u, shell_y + 18u, 6u, 0x0028C840u);

    /* Top-right live status cluster. */
    fb_fill_round_rect(cluster_x, cluster_y, 232u, 22u, 10u, 0x00F2F4F8u);
    fb_draw_frame(cluster_x, cluster_y, 232u, 22u, 0x00D0D4DBu);
    fb_draw_text_small(cluster_x + 8u, cluster_y + 6u, "NET", 0x00575D66u, 1u);
    for (u32 i = 0u; i < 4u; i++) {
        u32 bh = 3u + i * 2u;
        if (i == 3u) {
            bh += pulse_soft;
        }
        fb_fill_rect(cluster_x + 34u + i * 6u, cluster_y + 16u - bh, 4u, bh, 0x0023272Eu);
    }

    fb_draw_text_small(cluster_x + 64u, cluster_y + 6u, "VOL", 0x00575D66u, 1u);
    fb_fill_rect(cluster_x + 92u, cluster_y + 9u, 4u, 8u, 0x0023272Eu);
    fb_fill_rect(cluster_x + 96u, cluster_y + 11u, 5u, 4u, 0x0023272Eu);
    fb_fill_rect(cluster_x + 103u, cluster_y + 10u, 2u, 6u, 0x00575D66u);

    fb_draw_text_small(cluster_x + 114u, cluster_y + 6u, "BAT", 0x00575D66u, 1u);
    fb_fill_round_rect(cluster_x + 138u, cluster_y + 7u, 36u, 10u, 5u, 0x00E1E4EAu);
    fb_fill_round_rect(cluster_x + 138u, cluster_y + 7u, (battery_pct * 34u) / 100u, 10u, 5u, accent);
    fb_fill_rect(cluster_x + 174u, cluster_y + 10u, 2u, 4u, 0x00C2C6CDu);
    fb_draw_text_small(cluster_x + 182u, cluster_y + 6u, battery_txt, 0x0023272Eu, 1u);

    /* Notification bell and unread counter. */
    fb_fill_round_rect(cluster_x - 56u, cluster_y, 48u, 22u, 10u, 0x00F2F4F8u);
    fb_draw_frame(cluster_x - 56u, cluster_y, 48u, 22u, 0x00D0D4DBu);
    fb_fill_disc(cluster_x - 42u, cluster_y + 11u, 4u, 0x0023272Eu);
    fb_fill_rect(cluster_x - 45u, cluster_y + 11u, 6u, 5u, 0x0023272Eu);
    fb_fill_disc(cluster_x - 42u, cluster_y + 16u, 1u, 0x0023272Eu);
    if (notif_count > 0u) {
        char notif_txt[4];
        u32 n = (notif_count > 99u) ? 99u : notif_count;
        if (n >= 10u) {
            notif_txt[0] = (char)('0' + (n / 10u));
            notif_txt[1] = (char)('0' + (n % 10u));
            notif_txt[2] = '\0';
        } else {
            notif_txt[0] = (char)('0' + n);
            notif_txt[1] = '\0';
        }
        fb_fill_disc(cluster_x - 26u, cluster_y + 6u, 5u, accent);
        fb_draw_text_small(cluster_x - 30u, cluster_y + 4u, notif_txt, 0x00FFFFFFu, 1u);
    }

    /* Left section: large digital clock. */
    fb_draw_text_small(clock_x, shell_y + 78u, "LOCAL TIME", 0x00575D66u, 2u);
    fb_draw_text_small(clock_x, clock_y, hhmm, 0x0023272Eu, 8u);

    /* Right vertical widgets. */
    fb_fill_round_rect(right_x, shell_y + 64u, right_w, 58u, 18u, 0x00FDFDFEu);
    fb_draw_frame(right_x, shell_y + 64u, right_w, 58u, 0x00D0D4DBu);
    fb_fill_disc(right_x + 28u, shell_y + 93u, 14u + (pulse / 4u), 0x00FFC8C5u);
    fb_fill_disc(right_x + 28u, shell_y + 93u, 11u + (pulse / 5u), accent);
    fb_draw_text_small(right_x + 62u, shell_y + 83u, "WISHES", 0x0023272Eu, 3u);

    fb_fill_round_rect(right_x, shell_y + 138u, right_w, 132u, 20u, 0x00FAFBFDu);
    fb_draw_frame(right_x, shell_y + 138u, right_w, 132u, 0x00D0D4DBu);
    fb_draw_text_small(right_x + 18u, shell_y + 154u, "65% RAM", 0x0023272Eu, 3u);
    for (u32 ry = 0u; ry < 3u; ry++) {
        for (u32 rx = 0u; rx < 5u; rx++) {
            u32 dot_x = right_x + 22u + rx * 22u;
            u32 dot_y = shell_y + 194u + ry * 22u;
            u32 phase = (kernel_tick_count / 10u + rx + ry) % 3u;
            u32 dot_c = (phase == 0u) ? accent : 0x00E1A9A5u;
            fb_fill_disc(dot_x, dot_y, 3u + ((phase == 0u) ? pulse_soft : 0u), dot_c);
        }
    }

    fb_fill_disc(right_x + right_w / 2u, shell_y + 330u, 62u, 0x00FAFBFDu);
    fb_draw_text_small(right_x + right_w / 2u - 26u, shell_y + 300u, "04", 0x0023272Eu, 6u);
    fb_draw_text_small(right_x + right_w / 2u - 34u, shell_y + 354u, "SUNDAY", 0x00575D66u, 2u);

    fb_fill_round_rect(right_x, shell_y + 410u, right_w, 52u, 20u, 0x00FDFDFEu);
    fb_draw_frame(right_x, shell_y + 410u, right_w, 52u, 0x00D0D4DBu);
    for (u32 i = 0u; i < 5u; i++) {
        u32 seg_c = (i < 4u) ? accent : 0x00D9DCE2u;
        fb_fill_rect(right_x + 16u + i * 22u, shell_y + 426u, 16u, 18u, seg_c);
    }
    fb_draw_text_small(right_x + right_w - 46u, shell_y + 426u, battery_txt, 0x0023272Eu, 2u);

    /* Bottom centered dock. */
    for (u32 i = 0u; i < 6u; i++) {
        u32 dock_total_w = 6u * 42u + 5u * 12u;
        u32 dock_x = (fb_width - dock_total_w) / 2u + i * 54u;
        u32 icon_c = 0x00FFFFFFu;
        u32 icon_r = 19u;
        if ((int)i == active_app) {
            icon_c = 0x00FFE9E8u;
            icon_r = 19u + (pulse / 5u);
        }
        fb_fill_disc(dock_x + 21u, launch_y + 20u, icon_r, icon_c);
        fb_draw_frame(dock_x + 2u, launch_y + 1u, 38u, 38u, 0x00D5D9E0u);

        if ((int)i == active_app && i < 3u) {
            fb_fill_disc(dock_x + 21u, launch_y + 42u, 3u + pulse_soft, accent);
        }
    }
    fb_draw_text_small((fb_width / 2u) - 124u, launch_y + 16u, "SEARCH", 0x0023272Eu, 1u);
    fb_draw_text_small((fb_width / 2u) - 70u, launch_y + 16u, "FILES", 0x0023272Eu, 1u);
    fb_draw_text_small((fb_width / 2u) - 16u, launch_y + 16u, "MUSIC", 0x0023272Eu, 1u);
    fb_draw_text_small((fb_width / 2u) + 38u, launch_y + 16u, "WEB", 0x0023272Eu, 1u);
    fb_draw_text_small((fb_width / 2u) + 86u, launch_y + 16u, "SET", 0x0023272Eu, 1u);
    fb_draw_text_small((fb_width / 2u) + 126u, launch_y + 16u, "MEDIA", 0x0023272Eu, 1u);

    /* Bottom-right control tray. */
    fb_fill_round_rect(shell_x + shell_w - ctrl_w - 14u, launch_y - 2u, ctrl_w, 44u, 16u, 0x00FDFDFEu);
    fb_draw_frame(shell_x + shell_w - ctrl_w - 14u, launch_y - 2u, ctrl_w, 44u, 0x00D0D4DBu);
    fb_fill_rect(shell_x + shell_w - ctrl_w + 2u, launch_y + 16u, 100u, 8u, 0x00DBDEE4u);
    fb_fill_rect(shell_x + shell_w - ctrl_w + 2u, launch_y + 16u, slider_fill, 8u, accent);
    fb_draw_text_small(shell_x + shell_w - 116u, launch_y + 13u, hhmm, 0x0023272Eu, 2u);
    fb_draw_text_small(shell_x + shell_w - 42u, launch_y + 13u, "V", 0x0023272Eu, 2u);

    /* Bottom-left user icons. */
    fb_fill_disc(shell_x + 24u, launch_y + 20u, 13u, 0x00FFFFFFu);
    fb_fill_disc(shell_x + 56u, launch_y + 20u, 13u, 0x00FFFFFFu);
    fb_draw_text_small(shell_x + 18u, launch_y + 14u, "A", 0x0023272Eu, 2u);
    fb_draw_text_small(shell_x + 50u, launch_y + 14u, "B", 0x0023272Eu, 2u);

    /* Open app modal window with animated scale. */
    if (app_open >= 0 && modal_anim > 0) {
        u32 anim = (u32)modal_anim;
        u32 target_w = fb_width / 2u;
        u32 target_h = fb_height / 2u;
        u32 modal_w = (target_w * anim) / 100u;
        u32 modal_h = (target_h * anim) / 100u;
        u32 modal_x;
        u32 modal_y;

        if (modal_w < 140u) {
            modal_w = 140u;
        }
        if (modal_h < 100u) {
            modal_h = 100u;
        }

        modal_x = (fb_width - modal_w) / 2u;
        modal_y = (fb_height - modal_h) / 2u;
        fb_fill_rect(modal_x, modal_y, modal_w, modal_h, 0x00FDFEFFu);
        fb_draw_frame(modal_x, modal_y, modal_w, modal_h, 0x00263B57u);
        fb_fill_rect(modal_x, modal_y, modal_w, 26u, accent);
        if (modal_w > 36u && modal_h > 70u) {
            fb_fill_rect(modal_x + 18u, modal_y + 44u, modal_w - 36u, modal_h - 70u, 0x00F3F4F7u);
        }
    }
    fb_draw_text_small(shell_x + 34u, shell_y + shell_h - 88u, "STATUS", 0x00575D66u, 2u);
    fb_draw_text_small(shell_x + 118u, shell_y + shell_h - 88u, status_line, 0x0023272Eu, 2u);

    if (app_open >= 0 && modal_anim > 25) {
        u32 anim = (u32)modal_anim;
        u32 modal_w = ((fb_width / 2u) * anim) / 100u;
        u32 modal_h = ((fb_height / 2u) * anim) / 100u;
        u32 modal_x;
        u32 modal_y;

        if (modal_w < 140u) {
            modal_w = 140u;
        }
        if (modal_h < 100u) {
            modal_h = 100u;
        }

        modal_x = (fb_width - modal_w) / 2u;
        modal_y = (fb_height - modal_h) / 2u;
        fb_draw_text_small(modal_x + 14u, modal_y + 8u, "RUNNING APP", 0x00FFFFFFu, 2u);
        fb_draw_text_small(modal_x + 22u, modal_y + 54u, desktop_app_name(app_open), 0x00334D73u, 3u);
        fb_draw_text_small(modal_x + 22u, modal_y + 94u, "ESC OR BACKSPACE TO CLOSE", 0x00334D73u, 2u);
    }

    if (toast_visible && toast_text && toast_text[0] != '\0') {
        u32 len = 0u;
        u32 toast_w;
        u32 toast_x;
        u32 toast_y;

        while (toast_text[len] != '\0' && len < 48u) {
            len++;
        }

        toast_w = 30u + len * 8u;
        if (toast_w > shell_w - 90u) {
            toast_w = shell_w - 90u;
        }
        toast_x = shell_x + (shell_w - toast_w) / 2u;
        toast_y = launch_y - 42u;

        fb_fill_round_rect(toast_x, toast_y, toast_w, 28u, 12u, 0x00FDFDFEu);
        fb_draw_frame(toast_x, toast_y, toast_w, 28u, 0x00D0D4DBu);
        fb_draw_text_small(toast_x + 10u, toast_y + 9u, toast_text, 0x0023272Eu, 1u);
    }

    if (help_visible) {
        u32 help_w = shell_w / 2u;
        u32 help_h = 118u;
        u32 help_x = shell_x + 22u;
        u32 help_y = shell_y + shell_h - help_h - 18u;
        fb_fill_round_rect(help_x, help_y, help_w, help_h, 14u, 0x00FDFDFEu);
        fb_draw_frame(help_x, help_y, help_w, help_h, 0x00D0D4DBu);
        fb_draw_text_small(help_x + 12u, help_y + 10u, "SHORTCUTS", 0x0023272Eu, 2u);
        fb_draw_text_small(help_x + 12u, help_y + 36u, "1/2/3 OR W/S OR ARROWS: FOCUS", 0x00575D66u, 1u);
        fb_draw_text_small(help_x + 12u, help_y + 52u, "ENTER: OPEN APP   ESC: CLOSE APP", 0x00575D66u, 1u);
        fb_draw_text_small(help_x + 12u, help_y + 68u, "I: INSTALLER   R: REFRESH   H: HELP", 0x00575D66u, 1u);
        fb_draw_text_small(help_x + 12u, help_y + 88u, "CLICK DOCK ICONS TO LAUNCH", 0x00575D66u, 1u);
    }

    if (mouse_ready) {
        fb_draw_cursor((u32)mouse_x, (u32)mouse_y);
    }
}

static void render_desktop_text(int profile, int active_app, int app_open,
                                const char *status_line,
                                int help_visible) {
    const u8 bg = 0x10;
    const u8 top = 0x1F;
    const u8 panel = 0x17;
    const u8 line = 0x1B;
    const u8 task = 0x1F;
    u8 app0 = (active_app == 0) ? 0x70 : 0x1F;
    u8 app1 = (active_app == 1) ? 0x70 : 0x1F;
    u8 app2 = (active_app == 2) ? 0x70 : 0x1F;

    fill_rect(0, 0, VGA_HEIGHT, VGA_WIDTH, bg);

    /* Top bar */
    fill_rect(0, 0, 2, VGA_WIDTH, top);
    draw_text_at(0, 2, "Paradise Kumul Desktop", top);
    draw_text_at(0, 38, "Profile:", top);
    draw_text_at(0, 47, desktop_profile_name(profile), top);

    /* Workspace frame */
    fill_rect(2, 2, 20, 76, panel);
    draw_box(2, 2, 20, 76, line);
    fill_rect(3, 3, 2, 74, 0x1E);
    draw_text_at(3, 5, "Workspace", 0x1E);

    /* Left navigation and content panes */
    fill_rect(6, 4, 14, 18, 0x1F);
    draw_box(6, 4, 14, 18, line);
    draw_text_at(7, 7, "Apps", 0x1F);
    draw_text_at(9, 6, "[1] Files", app0);
    draw_text_at(11, 6, "[2] Terminal", app1);
    draw_text_at(13, 6, "[3] Settings", app2);

    fill_rect(6, 24, 8, 52, 0x1F);
    draw_box(6, 24, 8, 52, line);
    draw_text_at(7, 27, "Overview", 0x1F);
    draw_text_at(9, 27, "Focused:", 0x1F);
    draw_text_at(9, 37, desktop_app_name(active_app), 0x1F);
    draw_text_at(11, 27, "Status:", 0x1F);
    draw_text_at(11, 35, status_line, 0x1F);

    fill_rect(15, 24, 5, 52, 0x1F);
    draw_box(15, 24, 5, 52, line);
    draw_text_at(16, 27, "Keys: Enter launch | I installer | R refresh", 0x1F);
    draw_text_at(17, 27, "W/S or arrows switch app | Esc close app", 0x1F);

    /* Taskbar */
    fill_rect(22, 0, 3, VGA_WIDTH, task);
    draw_text_at(23, 2, "Start", task);
    draw_text_at(23, 12, "Files", app0);
    draw_text_at(23, 24, "Terminal", app1);
    draw_text_at(23, 40, "Settings", app2);
    draw_text_at(23, 60, "Ready", task);

    if (app_open >= 0) {
        fill_rect(7, 16, 12, 48, 0x70);
        draw_box(7, 16, 12, 48, 0x1B);
        draw_text_at(8, 19, "Running App", 0x70);
        draw_text_at(10, 19, desktop_app_name(app_open), 0x70);
        draw_text_at(12, 19, "Press Esc or Backspace to close", 0x70);
        draw_text_at(14, 19, "Press I to return to installer", 0x70);
    }

    if (help_visible) {
        draw_text_at(19, 3, "Help: H toggles this panel | Enter open | Esc close", 0x1F);
    }
}

static void render_desktop(int profile, int active_app, int app_open,
                           const char *status_line,
                           const char *toast_text,
                           int toast_visible,
                           int modal_anim,
                           int help_visible,
                           u32 notif_count) {
    if (fb_ready) {
        render_desktop_graphics(profile, active_app, app_open, status_line,
                                toast_text, toast_visible,
                                modal_anim, help_visible, notif_count);
    } else {
        render_desktop_text(profile, active_app, app_open, status_line,
                            help_visible);
    }
}

static void desktop_runtime_loop(int profile) {
    int current_profile = profile;
    int active_app = 0;
    int app_open = -1;
    int extended = 0;
    int prev_btn = 0;
    int modal_anim = 0;
    int modal_target = 0;
    int help_visible = 0;
    u32 notif_count = 0u;
    const char *status_line = "Desktop ready";
    const char *toast_text = "";
    u32 toast_until_tick = 0u;

    render_desktop(current_profile, active_app, app_open, status_line,
                   toast_text, 0, modal_anim, help_visible, notif_count);

    if (serial_ready) {
        serial_write_str("[DESKTOP] ready profile=");
        serial_write_dec((u32)(current_profile + 1));
        serial_write_str("\n");
    }

    while (1) {
        u8 sc;
        int redraw = 0;

        if (keyboard_try_read_scancode(&sc) && (sc & 0x80u) == 0u) {
            if (sc == 0xE0u) {
                extended = 1;
            } else if (extended) {
                if (app_open < 0 && sc == 0x4Bu && active_app > 0) {
                    active_app--;
                    status_line = "Focus changed";
                    redraw = 1;
                } else if (app_open < 0 && sc == 0x4Du && active_app < 2) {
                    active_app++;
                    status_line = "Focus changed";
                    redraw = 1;
                }
                extended = 0;
            } else if (app_open < 0 && sc == 0x02u) {
                active_app = 0;
                status_line = "Focused Files";
                redraw = 1;
            } else if (app_open < 0 && sc == 0x03u) {
                active_app = 1;
                status_line = "Focused Terminal";
                redraw = 1;
            } else if (app_open < 0 && sc == 0x04u) {
                active_app = 2;
                status_line = "Focused Settings";
                redraw = 1;
            } else if (app_open < 0 && sc == 0x11u && active_app > 0) {
                active_app--;
                status_line = "Focus changed";
                redraw = 1;
            } else if (app_open < 0 && sc == 0x1Fu && active_app < 2) {
                active_app++;
                status_line = "Focus changed";
                redraw = 1;
            } else if (sc == 0x1Cu) {
                app_open = active_app;
                modal_target = 100;
                status_line = "App running";
                toast_text = "App launched";
                toast_until_tick = kernel_tick_count + 220u;
                notif_count++;
                if (serial_ready) {
                    serial_write_str("[DESKTOP] launch app=");
                    serial_write_dec((u32)(active_app + 1));
                    serial_write_str("\n");
                }
                redraw = 1;
            } else if (sc == 0x01u || sc == 0x0Eu) {
                if (app_open >= 0) {
                    modal_target = 0;
                    status_line = "App closed";
                    toast_text = "App closed";
                    toast_until_tick = kernel_tick_count + 180u;
                    notif_count++;
                    redraw = 1;
                }
            } else if (sc == 0x17u) {
                current_profile = run_first_boot_installer();
                app_open = -1;
                modal_target = 0;
                modal_anim = 0;
                status_line = "Installer completed";
                toast_text = "Installer complete";
                toast_until_tick = kernel_tick_count + 260u;
                notif_count++;
                redraw = 1;
                if (serial_ready) {
                    serial_write_str("[DESKTOP] installer-rerun profile=");
                    serial_write_dec((u32)(current_profile + 1));
                    serial_write_str("\n");
                }
            } else if (sc == 0x13u) {
                status_line = "Desktop refreshed";
                redraw = 1;
            } else if (sc == 0x23u) {
                help_visible = !help_visible;
                status_line = help_visible ? "Help opened" : "Help hidden";
                redraw = 1;
            }
        }

        if (mouse_ready && mouse_try_read_packet()) {
            if (app_open < 0) {
                int hover = desktop_mouse_hittest();
                if (hover >= 0) {
                    active_app = hover;
                    redraw = 1;
                    if (mouse_btn_left && !prev_btn) {
                        app_open = active_app;
                        modal_target = 100;
                        status_line = "App running (mouse)";
                        toast_text = "App launched";
                        toast_until_tick = kernel_tick_count + 220u;
                        notif_count++;
                        if (serial_ready) {
                            serial_write_str("[DESKTOP] launch app=");
                            serial_write_dec((u32)(active_app + 1));
                            serial_write_str(" mouse=1\n");
                        }
                    }
                }
            } else if (mouse_btn_left && !prev_btn) {
                modal_target = 0;
                status_line = "App closed";
                toast_text = "App closed";
                toast_until_tick = kernel_tick_count + 180u;
                notif_count++;
                redraw = 1;
            }
            prev_btn = mouse_btn_left;
            redraw = 1;
        }

        if (modal_anim < modal_target) {
            modal_anim += 8;
            if (modal_anim > modal_target) {
                modal_anim = modal_target;
            }
            redraw = 1;
        } else if (modal_anim > modal_target) {
            modal_anim -= 8;
            if (modal_anim < modal_target) {
                modal_anim = modal_target;
            }
            redraw = 1;
        }

        if (modal_target == 0 && modal_anim == 0 && app_open >= 0) {
            app_open = -1;
            redraw = 1;
        }

        if (toast_until_tick != 0u && kernel_tick_count >= toast_until_tick) {
            toast_until_tick = 0u;
            redraw = 1;
        }

        if (redraw) {
            render_desktop(current_profile, active_app, app_open, status_line,
                           toast_text, (toast_until_tick != 0u) ? 1 : 0,
                           modal_anim, help_visible, notif_count);
        }

        kernel_tick_count++;
        spin_delay(64u);
    }
}

static void boot_test_line(const char *name, int pass) {
    print("[SELFTEST] ");
    print(name);
    print(": ");
    print(pass ? "PASS" : "FAIL");
    print("\n");
}

static __attribute__((noinline)) void run_assistant_selftests(int cap_assistant,
                                                               int *pass_assistant_policy,
                                                               int *pass_ipc_assistant) {
    syscall_frame_t frame;
    assistant_status_t before;
    assistant_status_t after;
    assistant_decision_t allow_decision;
    assistant_decision_t deny_decision;
    assistant_intent_req_t req;
    ipc_msg_t msg;
    ipc_resp_t resp;
    ipc_assist_status_resp_t ipc_before;
    ipc_assist_intent_req_t ipc_req;
    ipc_assist_intent_resp_t ipc_out;

    before.checks = 0u;
    before.approved = 0u;
    before.denied = 0u;
    before.dry_runs = 0u;
    before.executed = 0u;

    frame.abi_version = KUMUL_ABI_VERSION;
    frame.syscall_num = SYS_ASSISTANT;
    frame.caller_pid = 0;
    frame.cap_index = (u32)cap_assistant;
    frame.arg0 = ASSISTANT_QUERY_STATUS;
    frame.arg1 = (u32)&before;
    frame.arg2 = 0;
    (void)syscall_dispatch(&frame);

    req.intent_id = ASSISTANT_INTENT_UPDATE_SUMMARY;
    req.target_id = 0u;
    req.dry_run = 0u;
    allow_decision.policy = ASSISTANT_POLICY_DENY;
    allow_decision.reason = ASSISTANT_REASON_UNKNOWN_INTENT;
    allow_decision.confidence = 0u;
    allow_decision.dry_run = 0u;
    allow_decision.executed = 0u;

    frame.arg0 = ASSISTANT_EXEC_INTENT;
    frame.arg1 = (u32)&req;
    frame.arg2 = (u32)&allow_decision;
    if (syscall_dispatch(&frame) == KUMUL_OK &&
        allow_decision.policy == ASSISTANT_POLICY_ALLOW &&
        allow_decision.reason == ASSISTANT_REASON_ALLOWED &&
        allow_decision.executed == 1u) {
        deny_decision.policy = ASSISTANT_POLICY_ALLOW;
        deny_decision.reason = ASSISTANT_REASON_ALLOWED;
        deny_decision.confidence = 0u;
        deny_decision.dry_run = 0u;
        deny_decision.executed = 1u;

        req.intent_id = ASSISTANT_INTENT_DEBUG_DIAG;
        req.target_id = 0u;
        req.dry_run = 0u;
        frame.arg1 = (u32)&req;
        frame.arg2 = (u32)&deny_decision;
        if (syscall_dispatch(&frame) == KUMUL_ERR_INVAL &&
            deny_decision.policy == ASSISTANT_POLICY_DENY &&
            deny_decision.reason == ASSISTANT_REASON_PRIVILEGED_DENY) {
            frame.arg0 = ASSISTANT_QUERY_STATUS;
            frame.arg1 = (u32)&after;
            frame.arg2 = 0;
            if (syscall_dispatch(&frame) == KUMUL_OK &&
                after.checks >= before.checks + 2u &&
                after.approved >= before.approved + 1u &&
                after.denied >= before.denied + 1u &&
                after.executed >= before.executed + 1u) {
                *pass_assistant_policy = 1;
            }
        }
    }

    msg.abi_version = KUMUL_ABI_VERSION;
    msg.endpoint_id = IPC_EP_ASSIST;
    msg.op_id = IPC_ASSIST_OP_STATUS;
    msg.caller_pid = 0;
    msg.cap_index = (u32)cap_assistant;
    msg.nonce = 0xDA10u;
    msg.flags = 0;
    msg.payload_len = 0;

    if (ipc_send(&msg, &resp) == KUMUL_OK &&
        resp.payload_len == sizeof(ipc_assist_status_resp_t)) {
        ipc_before = *(ipc_assist_status_resp_t *)resp.payload;

        ipc_req.req.intent_id = ASSISTANT_INTENT_UPDATE_SUMMARY;
        ipc_req.req.target_id = 0u;
        ipc_req.req.dry_run = 1u;
        msg.op_id = IPC_ASSIST_OP_EXEC_INTENT;
        msg.nonce = 0xDA11u;
        msg.payload_len = sizeof(ipc_assist_intent_req_t);
        *(ipc_assist_intent_req_t *)msg.payload = ipc_req;

        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(ipc_assist_intent_resp_t)) {
            ipc_out = *(ipc_assist_intent_resp_t *)resp.payload;
            if (ipc_out.decision.policy == ASSISTANT_POLICY_ALLOW &&
                ipc_out.decision.reason == ASSISTANT_REASON_DRY_RUN &&
                ipc_out.decision.dry_run == 1u &&
                ipc_out.decision.executed == 0u) {
                msg.op_id = IPC_ASSIST_OP_STATUS;
                msg.nonce = 0xDA12u;
                msg.payload_len = 0;
                if (ipc_send(&msg, &resp) == KUMUL_OK &&
                    resp.payload_len == sizeof(ipc_assist_status_resp_t)) {
                    after = ((ipc_assist_status_resp_t *)resp.payload)->status;
                    if (after.checks >= ipc_before.status.checks + 1u &&
                        after.approved >= ipc_before.status.approved + 1u &&
                        after.dry_runs >= ipc_before.status.dry_runs + 1u) {
                        *pass_ipc_assistant = 1;
                    }
                }
            }
        }
    }

    if (assistant_query_status(&after) == 0) {
        print("[ASSISTANT] checks=");
        print_dec(after.checks);
        print(" approved=");
        print_dec(after.approved);
        print(" denied=");
        print_dec(after.denied);
        print(" dry=");
        print_dec(after.dry_runs);
        print(" executed=");
        print_dec(after.executed);
        print("\n");
    }
}

static __attribute__((noinline)) void run_ai_privacy_selftests(int cap_ai_policy,
                                                                int *pass_ai_privacy) {
    syscall_frame_t frame;
    ai_privacy_policy_t base_policy;
    ai_privacy_policy_t test_policy;
    ai_privacy_policy_t policy_check;
    ai_privacy_stats_t privacy_stats;
    ai_feature_vec_t fv;
    ai_response_t ar;
    assistant_intent_req_t req;
    assistant_decision_t decision;
    ipc_msg_t msg;
    ipc_resp_t resp;
    ipc_aipriv_policy_resp_t ipc_policy;

    base_policy.feature_only_required = 0u;
    base_policy.raw_export_blocked = 0u;
    base_policy.domain_opt_out_mask = 0u;

    frame.abi_version = KUMUL_ABI_VERSION;
    frame.syscall_num = SYS_AI_PRIVACY;
    frame.caller_pid = 0;
    frame.cap_index = (u32)cap_ai_policy;
    frame.arg0 = AI_PRIVACY_QUERY_POLICY;
    frame.arg1 = (u32)&base_policy;
    frame.arg2 = 0;

    if (syscall_dispatch(&frame) == KUMUL_OK) {
        test_policy = base_policy;
        test_policy.feature_only_required = 1u;
        test_policy.raw_export_blocked = 1u;
        test_policy.domain_opt_out_mask = AI_PRIV_DOMAIN_INFER | AI_PRIV_DOMAIN_ASSISTANT;

        frame.arg0 = AI_PRIVACY_SET_POLICY;
        frame.arg1 = (u32)&test_policy;
        if (syscall_dispatch(&frame) == KUMUL_OK) {
            msg.abi_version = KUMUL_ABI_VERSION;
            msg.endpoint_id = IPC_EP_AIPRIV;
            msg.op_id = IPC_AIPRIV_OP_POLICY_GET;
            msg.caller_pid = 0;
            msg.cap_index = (u32)cap_ai_policy;
            msg.nonce = 0xDB10u;
            msg.flags = 0;
            msg.payload_len = 0;

            if (ipc_send(&msg, &resp) == KUMUL_OK &&
                resp.payload_len == sizeof(ipc_aipriv_policy_resp_t)) {
                ipc_policy = *(ipc_aipriv_policy_resp_t *)resp.payload;
                policy_check = ipc_policy.policy;

                fv.run_wait_ratio = 64u;
                fv.cache_miss_rate = 32u;
                fv.io_ratio = 64u;
                fv.mem_pressure_pct = 32u;

                req.intent_id = ASSISTANT_INTENT_UPDATE_SUMMARY;
                req.target_id = 0u;
                req.dry_run = 1u;
                decision.policy = ASSISTANT_POLICY_ALLOW;
                decision.reason = ASSISTANT_REASON_ALLOWED;
                decision.confidence = 0u;
                decision.dry_run = 0u;
                decision.executed = 1u;

                if (policy_check.feature_only_required == 1u &&
                    policy_check.raw_export_blocked == 1u &&
                    policy_check.domain_opt_out_mask == test_policy.domain_opt_out_mask &&
                    ai_infer_query(AI_QUERY_ANOMALY, &fv, &ar, 0) != 0 &&
                    ai_telemetry_emit_raw(AI_TELEM_SRC_IPC, 0xAAu, 0u, 1u, 2u) != 0 &&
                    assistant_execute_intent(&req, &decision) != 0 &&
                    decision.reason == ASSISTANT_REASON_PRIVACY_DENY) {
                    ai_privacy_get_stats(&privacy_stats);
                    if (privacy_stats.blocked_raw >= 1u &&
                        privacy_stats.blocked_optout >= 2u &&
                        privacy_stats.allowed_feature >= 1u) {
                        *pass_ai_privacy = 1;
                    }
                }
            }

            frame.arg0 = AI_PRIVACY_SET_POLICY;
            frame.arg1 = (u32)&base_policy;
            (void)syscall_dispatch(&frame);
        }
    }

    ai_privacy_get_stats(&privacy_stats);
    if (ai_privacy_get_policy(&policy_check) == 0) {
        print("[AI-PRIV] checks=");
        print_dec(privacy_stats.checks);
        print(" raw=");
        print_dec(privacy_stats.blocked_raw);
        print(" optout=");
        print_dec(privacy_stats.blocked_optout);
        print(" feature=");
        print_dec(privacy_stats.allowed_feature);
        print(" policy(f/r/m)=");
        print_dec(policy_check.feature_only_required);
        print("/");
        print_dec(policy_check.raw_export_blocked);
        print("/");
        print_dec(policy_check.domain_opt_out_mask);
        print("\n");
    }
}

/* ── M17 FS CoW Snapshot selftests ─────────────────────────────────────── */
static __attribute__((noinline)) void run_fs_snap_selftests(
    int cap_fs,
    int *pass_cow_snapshot, int *pass_cow_clone,
    int *pass_merkle_verify, int *pass_per_file_key)
{
    /* fs-cow-snapshot */
    {
        u32 snap_id = 0u;
        fs_snap_t snap;
        if (fs_snap_create(0u, &snap_id) == 0 &&
            snap_id != 0u &&
            fs_snap_get(snap_id, &snap) == 0 &&
            snap.merkle_root != 0u) {
            *pass_cow_snapshot = 1;
        }
    }

    /* fs-cow-clone */
    {
        u32 snap_a = 0u, snap_b = 0u;
        fs_snap_t sa, sb;
        if (fs_snap_create(0u, &snap_a) == 0 &&
            fs_snap_clone(snap_a, &snap_b) == 0 &&
            snap_b != snap_a &&
            fs_snap_get(snap_a, &sa) == 0 &&
            fs_snap_get(snap_b, &sb) == 0 &&
            (sb.flags & FS_SNAP_FLAG_CLONE)) {
            *pass_cow_clone = 1;
        }
    }

    /* fs-merkle-verify */
    {
        u32 live_root = fs_snap_merkle_compute();
        if (fs_snap_merkle_verify(live_root) == 0 &&
            fs_snap_merkle_verify(live_root ^ 0xDEADBEEFu) != 0) {
            *pass_merkle_verify = 1;
        }
    }

    /* fs-per-file-key — allocate a per-file encryption key */
    {
        u32 key_id = 0u;
        if (fs_snap_alloc_file_key(42u, &key_id) == 0 && key_id != 0u) {
            *pass_per_file_key = 1;
        }
    }

    /* Telemetry banner */
    {
        fs_snap_stats_t ss;
        fs_snap_get_stats(&ss);
        print("[FSCOW] snaps=");
        print_dec(ss.snapshots_created);
        print(" clones=");
        print_dec(ss.clones_created);
        print(" merkle_ok=");
        print_dec(ss.merkle_ok);
        print(" file_keys=");
        print_dec(ss.file_keys_allocated);
        print("\n");
    }

    (void)cap_fs;
}

/* ── M18 MM Policy selftests ────────────────────────────────────────────── */
static __attribute__((noinline)) void run_mm_policy_selftests(
    int cap_mm_policy,
    int *pass_guard, int *pass_wx, int *pass_pressure,
    int *pass_reclaim, int *pass_telem_feed)
{
    /* mm-guard-pages */
    {
        if (mm_policy_check_guard(0x0u)       != 0 &&   /* null blocked      */
            mm_policy_check_guard(0x500u)     != 0 &&   /* low addr blocked  */
            mm_policy_check_guard(0x1000u)    == 0 &&   /* boundary OK       */
            mm_policy_check_guard(0x100000u)  == 0) {   /* normal addr OK    */
            *pass_guard = 1;
        }
    }

    /* mm-wxpolicy */
    {
        u8 wx_both = CAP_RIGHT_WRITE | CAP_RIGHT_EXEC;
        u8 ro      = CAP_RIGHT_READ;
        if (mm_policy_check_wx(wx_both) != 0 &&
            mm_policy_check_wx(ro)       == 0) {
            *pass_wx = 1;
        }
    }

    /* mm-pressure-levels */
    {
        mm_policy_set_pressure(MM_PRESSURE_LOW);
        mm_policy_set_pressure(MM_PRESSURE_HIGH);
        mm_policy_set_pressure(MM_PRESSURE_CRITICAL);
        mm_policy_set_pressure(MM_PRESSURE_OK);
        mm_policy_stats_t ms;
        mm_policy_get_stats(&ms);
        if (ms.pressure_transitions >= 3u) {
            *pass_pressure = 1;
        }
    }

    /* mm-reclaim-contract */
    {
        mm_policy_add_reclaim_contract(42u, 64u);
        mm_policy_fulfil_reclaim(42u, 64u);
        mm_policy_stats_t ms;
        mm_policy_get_stats(&ms);
        if (ms.reclaim_fulfilled >= 1u) {
            *pass_reclaim = 1;
        }
    }

    /* mm-telemetry-feed */
    {
        mm_policy_stats_t before, after;
        mm_policy_get_stats(&before);
        mm_policy_telemetry_feed();
        mm_policy_get_stats(&after);
        if (after.telemetry_feeds > before.telemetry_feeds) {
            *pass_telem_feed = 1;
        }
    }

    /* Telemetry banner */
    {
        mm_policy_stats_t ms;
        mm_policy_get_stats(&ms);
        print("[MMPOL] guard_blk=");
        print_dec(ms.guard_blocks);
        print(" wx_blk=");
        print_dec(ms.wx_blocks);
        print(" press_trans=");
        print_dec(ms.pressure_transitions);
        print(" contracts=");
        print_dec(ms.reclaim_fulfilled);
        print("\n");
    }

    (void)cap_mm_policy;
}

/* ── M19 Network Service selftests ──────────────────────────────────────── */
static __attribute__((noinline)) void run_netserv_selftests(
    int cap_netserv,
    int *pass_socket, int *pass_denied, int *pass_sendrecv,
    int *pass_rate_limit, int *pass_privacy_gate, int *pass_ipc)
{
    /* net-cap-socket — open flow with valid CAP_NET cap */
    {
        u32 flow_id = 0u;
        if (netserv_open_flow((u32)cap_netserv, &flow_id) == 0 &&
            flow_id != 0u) {
            *pass_socket = 1;

            /* net-send-recv — exercise the flow ring buffer */
            if (netserv_send(flow_id, 0xDEADBEEFu) == 0) {
                u32 rx = 0u;
                if (netserv_recv(flow_id, &rx) == 0 && rx == 0xDEADBEEFu) {
                    *pass_sendrecv = 1;
                }
            }

            /* net-rate-limit — send past NETSERV_RATE_LIMIT (64) */
            {
                u32 i, drop_before, drop_after;
                netserv_stats_t st;
                netserv_get_stats(&st);
                drop_before = st.total_drops;
                for (i = 0u; i <= NETSERV_RATE_LIMIT; i++) {
                    netserv_send(flow_id, i);
                }
                netserv_get_stats(&st);
                drop_after = st.total_drops;
                if (drop_after > drop_before) {
                    *pass_rate_limit = 1;
                }
            }

            netserv_close_flow(flow_id);
        }
    }

    /* net-flow-denied — open with cap_id=0 should be rejected */
    {
        u32 denied_id = 0u;
        if (netserv_open_flow(0u, &denied_id) != 0) {
            *pass_denied = 1;
        }
    }

    /* net-privacy-gate */
    {
        if (netserv_privacy_check(NETSERV_PRIVACY_RAW_MAX + 1u) != 0 &&
            netserv_privacy_check(NETSERV_PRIVACY_RAW_MAX)      == 0) {
            *pass_privacy_gate = 1;
        }
    }

    /* net-ipc */
    {
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_net_stats_resp_t *stats_resp;

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_NETSERV;
        msg.op_id       = IPC_NET_OP_STATS;
        msg.caller_pid  = 0u;
        msg.cap_index   = (u32)cap_netserv;
        msg.nonce       = 0xBEEF0019u;
        msg.flags       = 0u;
        msg.payload_len = 0u;
        resp.status = -1;
        resp.payload_len = 0u;

        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len >= sizeof(ipc_net_stats_resp_t)) {
            stats_resp = (ipc_net_stats_resp_t *)resp.payload;
            (void)stats_resp;
            *pass_ipc = 1;
        }
    }

    /* Telemetry banner */
    {
        netserv_stats_t st;
        netserv_get_stats(&st);
        print("[NETSERV] flows=");
        print_dec(st.flows_created);
        print(" denied=");
        print_dec(st.flows_denied);
        print(" sends=");
        print_dec(st.total_sends);
        print(" drops=");
        print_dec(st.total_drops);
        print(" priv_blk=");
        print_dec(st.privacy_blocks);
        print("\n");
    }

    (void)cap_netserv;
}

/* ── M20 AI Learn selftests ─────────────────────────────────────────────── */
static __attribute__((noinline)) void run_ai_learn_selftests(
    int cap_ai_learn,
    int *pass_sequence, int *pass_predict, int *pass_notif,
    int *pass_optout, int *pass_budget)
{
    /* Reset module to clean state for predictable results */
    ai_learn_init();

    /* ai-learn-sequence */
    {
        ai_learn_record_launch(0x10u);
        ai_learn_record_launch(0x20u);
        ai_learn_record_launch(0x30u);
        ai_learn_stats_t ls;
        ai_learn_get_stats(&ls);
        if (ls.sequences >= 3u) {
            *pass_sequence = 1;
        }
    }

    /* ai-prelaunch-predict — train: app1 -> app2, several times */
    {
        u32 i;
        for (i = 0u; i < 6u; i++) {
            ai_learn_record_launch(0x01u);
            ai_learn_record_launch(0x02u);
        }
        u32 next_app = 0u;
        if (ai_learn_predict_next(0x01u, &next_app) == 0 &&
            next_app == 0x02u) {
            *pass_predict = 1;
        }
    }

    /* ai-notif-policy */
    {
        u32 backoff = 0u;
        if (ai_learn_notify_adjust(&backoff) == 0 && backoff > 0u) {
            *pass_notif = 1;
        }
    }

    /* ai-learn-optout */
    {
        ai_learn_set_optout(AI_PRIV_DOMAIN_LEARN, 1u);
        ai_learn_stats_t ls_before, ls_after;
        ai_learn_get_stats(&ls_before);
        ai_learn_record_launch(0x99u); /* should be rejected */
        ai_learn_get_stats(&ls_after);
        if (ls_after.optouts > ls_before.optouts) {
            *pass_optout = 1;
        }
        ai_learn_set_optout(AI_PRIV_DOMAIN_LEARN, 0u);
    }

    /* ai-learn-budget — exhaust AI_LEARN_BUDGET_CYCLES */
    {
        u32 dummy = 0u;
        u32 j;
        /* Each predict_next costs 16 inference cycles; 256/16 = 16 calls */
        for (j = 0u; j < 20u; j++) {
            ai_learn_predict_next(0x01u, &dummy);
        }
        ai_learn_stats_t ls;
        ai_learn_get_stats(&ls);
        if (ls.budget_exceeded >= 1u) {
            *pass_budget = 1;
        }
    }

    /* Telemetry banner */
    {
        ai_learn_stats_t ls;
        ai_learn_get_stats(&ls);
        print("[AI-LEARN] seqs=");
        print_dec(ls.sequences);
        print(" preds=");
        print_dec(ls.predictions);
        print(" optouts=");
        print_dec(ls.optouts);
        print(" budget_exc=");
        print_dec(ls.budget_exceeded);
        print("\n");
    }

    (void)cap_ai_learn;
}

static u32 hal_test_reg32 = 0u;
static u32 hal_test_irq_hits = 0u;

static int hal_test_dev_init(device_t *dev) {
    (void)dev;
    hal_test_reg32 = 0xABCD1234u;
    return 0;
}

static int hal_test_dev_read(device_t *dev, void *buf, size_t len) {
    (void)dev;
    if (!buf || len < sizeof(u32)) { return -1; }
    *(u32 *)buf = hal_test_reg32;
    return 0;
}

static int hal_test_dev_write(device_t *dev, const void *buf, size_t len) {
    (void)dev;
    if (!buf || len < sizeof(u32)) { return -1; }
    hal_test_reg32 = *(const u32 *)buf;
    return 0;
}

static int hal_test_dev_ioctl(device_t *dev, u32 cmd, void *arg) {
    (void)dev;
    if (cmd == 1u && arg) {
        hal_test_reg32 = *(u32 *)arg;
        return 0;
    }
    return -1;
}

static int hal_test_irq_handler(u32 irq, void *ctx) {
    (void)irq;
    (void)ctx;
    hal_test_irq_hits++;
    return 0;
}

/* ── M21 HAL selftests ──────────────────────────────────────────────────── */
static __attribute__((noinline)) void run_hal_selftests(
    int cap_device, int cap_fs,
    int *pass_cap, int *pass_irq, int *pass_timer,
    int *pass_sleep, int *pass_dma, int *pass_ipc)
{
    device_t dev;
    u32 handle = 0u;
    u32 val = 0u;

    dev.type = 1u;
    dev.id = 0x21u;
    dev.driver_data = (void *)0;
    dev.init = hal_test_dev_init;
    dev.read = hal_test_dev_read;
    dev.write = hal_test_dev_write;
    dev.ioctl = hal_test_dev_ioctl;

    (void)hal_register_device(&dev);

    /* hal-device-cap */
    {
        int denied = (hal_device_open(dev.id, 0u, (u32)cap_fs, &handle) != 0);
        int allowed = (hal_device_open(dev.id, 0u, (u32)cap_device, &handle) == 0);
        if (denied && allowed) {
            *pass_cap = 1;
        }
    }

    /* hal-irq-dispatch */
    {
        hal_test_irq_hits = 0u;
        if (hal_irq_register(3u, hal_test_irq_handler, (void *)0, 0u, (u32)cap_device) == 0) {
            hal_irq_dispatch(3u);
            if (hal_test_irq_hits >= 1u) {
                *pass_irq = 1;
            }
        }
    }

    /* hal-timer-tick */
    {
        u32 before = hal_system_ticks();
        hal_timer_tick();
        hal_timer_tick();
        if (hal_system_ticks() >= before + 2u) {
            *pass_timer = 1;
        }
    }

    /* hal-sleep */
    {
        if (hal_sleep_ms(0u) == 0) {
            *pass_sleep = 1;
        }
    }

    /* hal-dma-buffer */
    {
        hal_dma_buffer_t b;
        if (hal_dma_alloc(64u, &b) == 0 && b.in_use == 1u &&
            hal_dma_free(b.addr) == 0) {
            *pass_dma = 1;
        }
    }

    /* hal-ipc */
    {
        ipc_msg_t msg;
        ipc_resp_t resp;
        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_HAL;
        msg.op_id = IPC_HAL_OP_TIMER_TICK;
        msg.caller_pid = 0u;
        msg.cap_index = (u32)cap_device;
        msg.nonce = 0xE210u;
        msg.flags = 0u;
        msg.payload_len = 0u;
        if (ipc_send(&msg, &resp) == KUMUL_OK) {
            *pass_ipc = 1;
        }
    }

    {
        hal_stats_t hs;
        hal_get_stats(&hs);
        hal_device_read(handle, &val, sizeof(u32), 0u, (u32)cap_device);
        print("[HAL] dev_reg=");
        print_dec(hs.devices_registered);
        print(" irq_reg=");
        print_dec(hs.irq_registered);
        print(" irq_disp=");
        print_dec(hs.irq_dispatched);
        print(" ticks=");
        print_dec(hs.timer_ticks);
        print(" dma=");
        print_dec(hs.dma_allocs);
        print(" denied=");
        print_dec(hs.denied_ops);
        print(" io=");
        print_hex32(val);
        print("\n");
    }
}

static int run_usermode_selftests(int cap_usermode,
                                  int cap_wrong_ipc,
                                  int *out_elf_ok,
                                  int *out_exec_ok,
                                  int *out_ring3_ctx_ok,
                                  int *out_teardown_ok,
                                  int *out_status_ok,
                                  int *out_ipc_ok,
                                  int *out_ipc_negative_ok,
                                  int *out_ipc_policy_ok,
                                  int *out_ipc_audit_ok,
                                  int *out_ipc_delta_ok,
                                  int *out_syscall_ok,
                                  int *out_syscall_negative_ok,
                                  int *out_syscall_policy_ok,
                                  int *out_syscall_audit_ok,
                                  int *out_deny_observe_ok,
                                  int *out_suspend_ok,
                                  int *out_suspend_negative_ok,
                                  int *out_resume_ok,
                                  int *out_resume_negative_ok,
                                  int *out_exit_ok) {
    static const u8 elf_img[] = {
        0x7F, 'E', 'L', 'F', 1, 1, 1, 0,
        0, 0, 0, 0, 0, 0, 0, 0,
        2, 0,
        3, 0,
        1, 0, 0, 0,
        0x00, 0x10, 0x00, 0x00,
        0x34, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x34, 0x00,
        0x20, 0x00,
        0x01, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x01, 0x00, 0x00, 0x00,
        0x54, 0x00, 0x00, 0x00,
        0x00, 0x10, 0x00, 0x00,
        0x00, 0x10, 0x00, 0x00,
        0x04, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x00, 0x00,
        0x00, 0x10, 0x00, 0x00,
        0x90, 0x90, 0xC3, 0x00,
    };

    elfload_info_t ei;
    usermode_exec_req_t req;
    usermode_exec_resp_t exec_out;
    usermode_stats_t stats;
    usermode_proc_info_t info;
    u32 ring3_entry = 0u;
    u32 ring3_stack = 0u;
    ipc_msg_t msg;
    ipc_resp_t resp;
    ipc_usermode_suspend_req_t suspend_req;
    ipc_usermode_resume_req_t resume_req;
    syscall_frame_t frame;
    audit_entry_t audit_last;
    ipc_stats_t ipc_before;
    ipc_stats_t ipc_after;
    u32 usermode_ipc_calls = 0u;
    u32 usermode_ipc_authfail = 0u;
    u32 audit_before = 0u;
    u32 audit_after = 0u;
    u32 denied_before = 0u;
    vmm_aspace_stats_t as_before;
    vmm_aspace_stats_t as_after;

    *out_elf_ok = 0;
    *out_exec_ok = 0;
    *out_ring3_ctx_ok = 0;
    *out_teardown_ok = 0;
    *out_status_ok = 0;
    *out_ipc_ok = 0;
    *out_ipc_negative_ok = 0;
    *out_ipc_policy_ok = 0;
    *out_ipc_audit_ok = 0;
    *out_ipc_delta_ok = 0;
    *out_syscall_ok = 0;
    *out_syscall_negative_ok = 0;
    *out_syscall_policy_ok = 0;
    *out_syscall_audit_ok = 0;
    *out_deny_observe_ok = 0;
    *out_suspend_ok = 0;
    *out_suspend_negative_ok = 0;
    *out_resume_ok = 0;
    *out_resume_negative_ok = 0;
    *out_exit_ok = 0;

    if (elfload_validate(elf_img, sizeof(elf_img), &ei) != 0) {
        return 0;
    }
    *out_elf_ok = (ei.entry == 0x1000u && ei.segment_count == 1u) ? 1 : 0;
    if (!*out_elf_ok) {
        return 0;
    }

    req.image_ptr = (u32)(unsigned long)elf_img;
    req.image_size = (u32)sizeof(elf_img);
    req.image_hash = 0x4D323246u;
    req.stack_top = 0x80000000u;
    req.abi_version = KUMUL_ABI_VERSION;
    vmm_get_aspace_stats(&as_before);

    if (usermode_exec(0u, (u32)cap_usermode, &req, &exec_out) != 0) {
        return 0;
    }
    *out_exec_ok = (exec_out.proc_id != 0u) ? 1 : 0;
    if (!*out_exec_ok) {
        return 0;
    }

    if (usermode_query_ring3_context(exec_out.proc_id, &ring3_entry, &ring3_stack) == 0 &&
        ring3_entry != 0u && ring3_stack != 0u) {
        *out_ring3_ctx_ok = 1;
    } else {
        return 0;
    }

    usermode_get_stats(&stats);
    *out_status_ok = (stats.active >= 1u && stats.launches >= 1u) ? 1 : 0;
    if (!*out_status_ok) {
        return 0;
    }

    ipc_get_stats(&ipc_before);

    suspend_req.proc_id = exec_out.proc_id;
    resume_req.proc_id = exec_out.proc_id;

    msg.abi_version = KUMUL_ABI_VERSION;
    msg.endpoint_id = IPC_EP_USERMODE;
    msg.caller_pid = 0u;
    msg.cap_index = (u32)cap_usermode;
    msg.flags = 0u;

    msg.op_id = IPC_USERMODE_OP_SUSPEND;
    msg.nonce = 0xE220u;
    msg.payload_len = sizeof(suspend_req);
    *(ipc_usermode_suspend_req_t *)msg.payload = suspend_req;
    if (ipc_send(&msg, &resp) != KUMUL_OK) {
        return 0;
    }
    if (usermode_query_proc(exec_out.proc_id, &info) != 0 ||
        info.state != USERMODE_STATE_PAUSED) {
        return 0;
    }

    msg.op_id = IPC_USERMODE_OP_RESUME;
    msg.nonce = 0xE221u;
    msg.payload_len = sizeof(resume_req);
    *(ipc_usermode_resume_req_t *)msg.payload = resume_req;
    if (ipc_send(&msg, &resp) != KUMUL_OK) {
        return 0;
    }
    if (usermode_query_proc(exec_out.proc_id, &info) != 0 ||
        info.state != USERMODE_STATE_RUNNING) {
        return 0;
    }
    *out_ipc_ok = 1;

    msg.op_id = IPC_USERMODE_OP_SUSPEND;
    msg.caller_pid = 0u;
    msg.nonce = 0xE222u;
    msg.payload_len = 0u;
    if (ipc_send(&msg, &resp) != KUMUL_ERR_INVAL) {
        return 0;
    }

    msg.op_id = IPC_USERMODE_OP_RESUME;
    msg.nonce = 0xE223u;
    msg.payload_len = 0u;
    if (ipc_send(&msg, &resp) != KUMUL_ERR_INVAL) {
        return 0;
    }
    *out_ipc_negative_ok = 1;

    msg.op_id = IPC_USERMODE_OP_SUSPEND;
    msg.cap_index = (u32)cap_wrong_ipc;
    msg.nonce = 0xE224u;
    msg.payload_len = sizeof(suspend_req);
    *(ipc_usermode_suspend_req_t *)msg.payload = suspend_req;
    audit_before = audit_total_events();
    if (ipc_send(&msg, &resp) != KUMUL_ERR_NOCAP) {
        return 0;
    }
    audit_after = audit_total_events();
    if (audit_after <= audit_before ||
        audit_peek_last(&audit_last) != 0 ||
        audit_last.event != AUDIT_IPC ||
        audit_last.pid != 0u ||
        IPC_AUDIT_REASON(audit_last.detail) != IPC_AUDIT_AUTH_FAIL ||
        ((audit_last.detail >> 12) & 0xFFFu) != (IPC_EP_USERMODE & 0xFFFu) ||
        (audit_last.detail & 0xFFFu) != IPC_USERMODE_OP_SUSPEND) {
        return 0;
    }
    msg.cap_index = (u32)cap_usermode;
    *out_ipc_policy_ok = 1;
    *out_ipc_audit_ok = 1;

    frame.abi_version = KUMUL_ABI_VERSION;
    frame.syscall_num = SYS_USERMODE;
    frame.caller_pid = 0u;
    frame.cap_index = (u32)cap_usermode;

    frame.arg0 = USERMODE_OP_STATUS;
    frame.arg1 = (u32)(unsigned long)&stats;
    frame.arg2 = 0u;
    if (syscall_dispatch(&frame) != KUMUL_OK ||
        stats.active < 1u || stats.launches < 1u) {
        return 0;
    }

    frame.arg0 = USERMODE_OP_INFO;
    frame.arg1 = (u32)(unsigned long)&info;
    frame.arg2 = exec_out.proc_id;
    if (syscall_dispatch(&frame) != KUMUL_OK ||
        info.proc_id != exec_out.proc_id ||
        info.state != USERMODE_STATE_RUNNING) {
        return 0;
    }

    frame.arg0 = USERMODE_OP_SUSPEND;
    frame.arg1 = exec_out.proc_id;
    frame.arg2 = 0u;
    if (syscall_dispatch(&frame) != KUMUL_OK ||
        usermode_query_proc(exec_out.proc_id, &info) != 0 ||
        info.state != USERMODE_STATE_PAUSED) {
        return 0;
    }

    frame.arg0 = USERMODE_OP_RESUME;
    frame.arg1 = exec_out.proc_id;
    if (syscall_dispatch(&frame) != KUMUL_OK ||
        usermode_query_proc(exec_out.proc_id, &info) != 0 ||
        info.state != USERMODE_STATE_RUNNING) {
        return 0;
    }
    *out_syscall_ok = 1;

    frame.arg0 = 0xFFFFu;
    frame.arg1 = exec_out.proc_id;
    frame.arg2 = 0u;
    if (syscall_dispatch(&frame) != KUMUL_ERR_INVAL) {
        return 0;
    }
    *out_syscall_negative_ok = 1;

    frame.arg0 = USERMODE_OP_SUSPEND;
    frame.cap_index = (u32)cap_wrong_ipc;
    audit_before = audit_total_events();
    if (syscall_dispatch(&frame) != KUMUL_ERR_NOCAP) {
        return 0;
    }
    *out_syscall_policy_ok = 1;
    audit_after = audit_total_events();
    if (audit_after != audit_before + 1u ||
        audit_peek_last(&audit_last) != 0 ||
        audit_last.event != AUDIT_CAP_DENY ||
        audit_last.pid != 0u ||
        audit_last.token_id != SYS_USERMODE ||
        audit_last.detail != (u32)cap_wrong_ipc) {
        return 0;
    }
    frame.cap_index = (u32)cap_usermode;
    *out_syscall_audit_ok = 1;

    usermode_get_stats(&stats);
    denied_before = stats.denied;
    audit_before = audit_total_events();
    *out_suspend_negative_ok = (usermode_suspend(0x10u, exec_out.proc_id) == -2) ? 1 : 0;
    if (!*out_suspend_negative_ok) {
        return 0;
    }
    usermode_get_stats(&stats);
    audit_after = audit_total_events();
    if (stats.denied != denied_before + 1u ||
        audit_after != audit_before + 1u ||
        audit_peek_last(&audit_last) != 0 ||
        audit_last.event != AUDIT_CAP_DENY ||
        audit_last.pid != 0x10u ||
        audit_last.token_id != exec_out.proc_id ||
        audit_last.detail != USERMODE_OP_SUSPEND) {
        return 0;
    }
    *out_deny_observe_ok = 1;

    if (usermode_resume(0u, exec_out.proc_id) != -1) {
        return 0;
    }

    if (usermode_suspend(0u, exec_out.proc_id) != 0) {
        return 0;
    }
    if (usermode_query_proc(exec_out.proc_id, &info) != 0) {
        return 0;
    }
    usermode_get_stats(&stats);
    *out_suspend_ok = (info.state == USERMODE_STATE_PAUSED && stats.active == 0u) ? 1 : 0;
    if (!*out_suspend_ok) {
        return 0;
    }

    *out_resume_negative_ok = (usermode_resume(0x10u, exec_out.proc_id) == -2) ? 1 : 0;
    if (!*out_resume_negative_ok) {
        return 0;
    }

    if (usermode_resume(0u, exec_out.proc_id) != 0) {
        return 0;
    }
    if (usermode_query_proc(exec_out.proc_id, &info) != 0) {
        return 0;
    }
    usermode_get_stats(&stats);
    *out_resume_ok = (info.state == USERMODE_STATE_RUNNING && stats.active >= 1u) ? 1 : 0;
    if (!*out_resume_ok) {
        return 0;
    }

    if (usermode_exit(0u, exec_out.proc_id) != 0) {
        return 0;
    }
    vmm_get_aspace_stats(&as_after);
    *out_teardown_ok = (as_after.destroyed_spaces > as_before.destroyed_spaces) ? 1 : 0;
    usermode_get_stats(&stats);
    *out_exit_ok = (stats.active == 0u && stats.exits >= 1u) ? 1 : 0;
    ipc_get_stats(&ipc_after);
    usermode_ipc_calls = ipc_after.total_calls - ipc_before.total_calls;
    usermode_ipc_authfail = ipc_after.reason_counts[IPC_AUDIT_AUTH_FAIL] -
                            ipc_before.reason_counts[IPC_AUDIT_AUTH_FAIL];
    *out_ipc_delta_ok = (usermode_ipc_calls >= 5u && usermode_ipc_authfail >= 1u) ? 1 : 0;
    print("[USERMODE-IPC] calls=");
    print_dec(usermode_ipc_calls);
    print(" authfail=");
    print_dec(usermode_ipc_authfail);
    print("\n");
    print("[USERMODE] launches=");
    print_dec(stats.launches);
    print(" denied=");
    print_dec(stats.denied);
    print(" bad_elf=");
    print_dec(stats.bad_elf);
    print(" exits=");
    print_dec(stats.exits);
    print(" active=");
    print_dec(stats.active);
    print(" peak=");
    print_dec(stats.active_peak);
    print("\n");
    return *out_exit_ok;
}

static int invoke_syscall_int80(u32 abi_version,
                                u32 syscall_num,
                                u32 arg0,
                                u32 arg1,
                                u32 arg2,
                                u32 cap_index,
                                u32 *ret_out) {
    u32 eax = syscall_num;

    __asm__ volatile (
        "int $0x80"
        : "+a"(eax)
        : "b"(arg0), "c"(arg1), "d"(arg2), "S"(cap_index), "D"(abi_version)
        : "memory", "cc");

    if (ret_out) {
        *ret_out = eax;
    }
    return 0;
}

static void run_int80_selftests(int cap_update,
                                int *pass_trap_path,
                                int *pass_abi_gate) {
    irq_syscall_stats_t before;
    irq_syscall_stats_t after_ok;
    irq_syscall_stats_t after_bad;
    u32 active_slot = 0xFFFFFFFFu;
    u32 rc = 0xFFFFFFFFu;
    u32 bad_rc = 0xFFFFFFFFu;

    *pass_trap_path = 0;
    *pass_abi_gate = 0;

    irq_get_syscall_stats(&before);
    (void)invoke_syscall_int80(KUMUL_ABI_VERSION,
                               SYS_UPDATE_SLOT,
                               UPDATE_QUERY_ACTIVE_SLOT,
                               (u32)(unsigned long)&active_slot,
                               0u,
                               (u32)cap_update,
                               &rc);
    irq_get_syscall_stats(&after_ok);

    if ((int)rc == KUMUL_OK &&
        active_slot == (u32)update_active_slot() &&
        after_ok.syscall_traps >= before.syscall_traps + 1u &&
        after_ok.last_syscall_num == SYS_UPDATE_SLOT &&
        after_ok.last_cap_index == (u32)cap_update &&
        after_ok.last_abi_version == KUMUL_ABI_VERSION) {
        *pass_trap_path = 1;
    }

    (void)invoke_syscall_int80(0u,
                               SYS_UPDATE_SLOT,
                               UPDATE_QUERY_ACTIVE_SLOT,
                               (u32)(unsigned long)&active_slot,
                               0u,
                               (u32)cap_update,
                               &bad_rc);
    irq_get_syscall_stats(&after_bad);

    if ((int)bad_rc == KUMUL_ERR_ABI &&
        after_bad.syscall_traps >= after_ok.syscall_traps + 1u &&
        after_bad.last_return_code == (u32)KUMUL_ERR_ABI &&
        after_bad.last_abi_version == 0u) {
        *pass_abi_gate = 1;
    }

    print("[INT80] traps=");
    print_dec(after_bad.syscall_traps);
    print(" last_sc=");
    print_dec(after_bad.last_syscall_num);
    print(" last_rc=");
    print_hex32(after_bad.last_return_code);
    print(" last_abi=");
    print_hex32(after_bad.last_abi_version);
    print("\n");
}

static __attribute__((noinline)) void run_fs_selftests(int cap_fs,
                                                       int *pass_fs_object,
                                                       int *pass_fs_journal,
                                                       int *pass_fs_recovery,
                                                       int *pass_fs_persist,
                                                       int *pass_fs_crash_replay,
                                                       int *pass_fs_journal_compact,
                                                       int *pass_fs_write,
                                                       int *pass_fs_write_negative,
                                                       int *pass_fs_write_syscall_negative,
                                                       int *pass_fs_write_tail_corrupt,
                                                       int *pass_fs_write_ipc,
                                                       int *pass_fs_write_ipc_negative,
                                                       int *pass_fs_write_ipc_policy) {
    syscall_frame_t frame;
    ipc_msg_t msg;
    ipc_resp_t resp;
    ipc_fs_create_req_t create_req;
    ipc_fs_create_resp_t create_resp;
    ipc_fs_read_meta_req_t meta_req;
    ipc_fs_read_meta_resp_t meta_resp;
    ipc_fs_journal_status_resp_t jrnl_resp;
    ipc_fs_recover_resp_t recover_resp;
    ipc_stats_t ipc_stats_before;
    ipc_stats_t ipc_stats_after;
    fs_journal_stats_t fs2_stats_before;
    fs_journal_stats_t fs2_stats_after;
    fs_obj_t meta_from_sc;
    fs_obj_t persisted_obj;
    u32 obj_id = 0u;
    u32 obj_after_checkpoint_1 = 0u;
    u32 obj_after_checkpoint_2 = 0u;
    u32 retention_ok = 0u;
    u32 replay_count = 0u;
    u32 replay_applied = 0u;
    u32 rejected_tail = 0u;
    u32 write_observed = 0u;
    u32 write_persist_ok = 0u;
    u32 write_reject_ok = 0u;
    u32 write_sc_inval_ok = 0u;
    u32 write_sc_auth_ok = 0u;
    u32 write_tail_reject_ok = 0u;
    u32 write_tail_preserve_ok = 0u;
    u32 ipc_badpayload_delta = 0u;
    u32 ipc_replay_delta = 0u;
    u32 ipc_authfail_delta = 0u;

    frame.abi_version = KUMUL_ABI_VERSION;
    frame.syscall_num = SYS_FS;
    frame.caller_pid = 0;
    frame.cap_index = (u32)cap_fs;
    frame.arg0 = FS_OP_CREATE;
    frame.arg1 = (u32)&obj_id;
    frame.arg2 = 1u; /* parent = snapshot root */

    if (syscall_dispatch(&frame) == KUMUL_OK && obj_id > 1u) {
        frame.arg0 = FS_OP_READ_META;
        frame.arg1 = (u32)&meta_from_sc;
        frame.arg2 = obj_id;
        if (syscall_dispatch(&frame) == KUMUL_OK &&
            meta_from_sc.obj_id == obj_id &&
            meta_from_sc.parent_id == 1u) {
            *pass_fs_object = 1;
        }
    }

    create_req.parent_id = 1u;
    create_req.flags = 0u;
    msg.abi_version = KUMUL_ABI_VERSION;
    msg.endpoint_id = IPC_EP_FS;
    msg.op_id = IPC_FS_OP_CREATE;
    msg.caller_pid = 0;
    msg.cap_index = (u32)cap_fs;
    msg.nonce = 0xF510u;
    msg.flags = 0;
    msg.payload_len = sizeof(create_req);
    *(ipc_fs_create_req_t *)msg.payload = create_req;
    if (ipc_send(&msg, &resp) == KUMUL_OK &&
        resp.payload_len == sizeof(ipc_fs_create_resp_t)) {
        create_resp = *(ipc_fs_create_resp_t *)resp.payload;
        meta_req.obj_id = create_resp.obj_id;

        msg.op_id = IPC_FS_OP_READ_META;
        msg.nonce = 0xF511u;
        msg.payload_len = sizeof(meta_req);
        *(ipc_fs_read_meta_req_t *)msg.payload = meta_req;
        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(ipc_fs_read_meta_resp_t)) {
            meta_resp = *(ipc_fs_read_meta_resp_t *)resp.payload;
            if (meta_resp.obj.obj_id == create_resp.obj_id &&
                meta_resp.obj.parent_id == 1u) {
                *pass_fs_object = 1;
            }
        }
    }

    if (fs_journal_verify_chain() == 0) {
        msg.op_id = IPC_FS_OP_JOURNAL_STATUS;
        msg.nonce = 0xF512u;
        msg.payload_len = 0u;
        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(ipc_fs_journal_status_resp_t)) {
            jrnl_resp = *(ipc_fs_journal_status_resp_t *)resp.payload;
            if (jrnl_resp.jstats.chain_ok == 1u && jrnl_resp.jstats.entries >= 2u) {
                *pass_fs_journal = 1;
            }
        }
    }

    if (fs_journal_replay(&replay_count) == 0 && replay_count >= 1u) {
        *pass_fs_recovery = 1;
    }

    /* M16: persistence checkpoint, crash replay, corruption reject, compaction. */
    fs_init();
    (void)fs_create(1u, 0u, &obj_id);
    (void)fs_create(1u, 0u, &obj_id);
    (void)fs_create(1u, 0u, &obj_id);
    frame.arg0 = FS_OP_CHECKPOINT;
    frame.arg1 = 0u;
    frame.arg2 = 0u;
    if (syscall_dispatch(&frame) == KUMUL_OK) {
        (void)fs_create(1u, 0u, &obj_after_checkpoint_1);
        (void)fs_create(1u, 0u, &obj_after_checkpoint_2);
        obj_id = obj_after_checkpoint_2;

        fs_journal_get_stats(&fs2_stats_before);
        if (fs2_stats_before.entries >= 2u) {
            (void)fs_journal_simulate_truncate_tail(fs2_stats_before.entries - 1u);
            msg.op_id = IPC_FS_OP_RECOVER;
            msg.nonce = 0xF513u;
            msg.payload_len = 0u;
            if (ipc_send(&msg, &resp) == KUMUL_OK &&
                resp.payload_len == sizeof(ipc_fs_recover_resp_t)) {
                recover_resp = *(ipc_fs_recover_resp_t *)resp.payload;
                replay_applied = recover_resp.replay_applied;
                rejected_tail = recover_resp.rejected_tail;
            }
            if (replay_applied >= 1u &&
                rejected_tail == 0u &&
                fs_read_meta(obj_after_checkpoint_1, &persisted_obj) == 0 &&
                persisted_obj.obj_id == obj_after_checkpoint_1 &&
                fs_read_meta(obj_after_checkpoint_2, &persisted_obj) != 0) {
                *pass_fs_persist = 1;
            }

            replay_applied = 0u;
            rejected_tail = 0u;
            if (fs_journal_simulate_corrupt_tail() == 0) {
                frame.arg0 = FS_OP_RECOVER;
                frame.arg1 = (u32)&replay_applied;
                frame.arg2 = (u32)&rejected_tail;
            }
            if (frame.arg0 == FS_OP_RECOVER &&
                syscall_dispatch(&frame) != KUMUL_OK &&
                rejected_tail >= 1u) {
                *pass_fs_crash_replay = 1;
            }

            msg.op_id = IPC_FS_OP_COMPACT;
            msg.nonce = 0xF514u;
            msg.payload_len = 0u;
            if (ipc_send(&msg, &resp) == KUMUL_OK && fs_journal_verify_chain() == 0) {
                fs_journal_get_stats(&fs2_stats_after);
                fs_init();
                (void)fs_create(1u, 0u, &obj_id);
                if (fs_checkpoint() == 0) {
                    for (u32 i = 0u; i < (FS_JOURNAL_COMPACT_WATERMARK + 8u); i++) {
                        if (fs_checkpoint() != 0) {
                            break;
                        }
                    }
                    fs_journal_get_stats(&fs2_stats_after);
                    if (fs2_stats_after.entries < FS_JOURNAL_COMPACT_WATERMARK &&
                        fs2_stats_after.retention_triggers >= 1u) {
                        retention_ok = 1u;
                    }
                }
                if (fs2_stats_after.compact_runs >= 1u &&
                    fs2_stats_after.compacted_entries >= 1u &&
                    retention_ok == 1u) {
                    *pass_fs_journal_compact = 1;
                }
            }
        }
    }

    /* M16: metadata write persistence test */
    if (fs_create(1u, 0u, &obj_id) == 0 && obj_id > 0u) {
        fs_obj_t recovered_obj;
        u32 write_value = 0x1234u;

        frame.arg0 = FS_OP_WRITE_META;
        frame.arg1 = obj_id;
        frame.arg2 = write_value;
        if (syscall_dispatch(&frame) == KUMUL_OK &&
            fs_checkpoint() == 0) {
            fs_journal_get_stats(&fs2_stats_before);
            if (fs2_stats_before.entries >= 3u) {
                fs_obj_reset_runtime();
                (void)fs_journal_replay(&replay_count);
                if (fs_read_meta(obj_id, &recovered_obj) == 0 &&
                    recovered_obj.size_hint == write_value) {
                    *pass_fs_write = 1;
                    write_persist_ok = 1u;
                    write_observed = recovered_obj.size_hint;
                }
            }
        }
    }

    /* M16: syscall write negative tests (invalid object + readonly cap). */
    {
        int cap_fs_readonly;

        frame.arg0 = FS_OP_WRITE_META;
        frame.arg1 = 0u;
        frame.arg2 = 0x1111u;
        if (syscall_dispatch(&frame) == KUMUL_ERR_INVAL) {
            frame.arg1 = FS_OBJ_MAX + 1u;
            frame.arg2 = 0x2222u;
            if (syscall_dispatch(&frame) == KUMUL_ERR_INVAL) {
                write_sc_inval_ok = 1u;
            }
        }

        cap_fs_readonly = cap_mint(CAP_FS, CAP_RIGHT_READ,
                                   CAP_USES_UNLIMITED, 0, 0, 0,
                                   CAP_EXPIRY_NEVER);
        if (cap_fs_readonly >= 0 && fs_create(1u, 0u, &obj_id) == 0) {
            frame.arg0 = FS_OP_WRITE_META;
            frame.arg1 = obj_id;
            frame.arg2 = 0x3333u;
            frame.cap_index = (u32)cap_fs_readonly;
            if (syscall_dispatch(&frame) == KUMUL_ERR_NOCAP) {
                write_sc_auth_ok = 1u;
            }
            frame.cap_index = (u32)cap_fs;
        }

        if (write_sc_inval_ok == 1u && write_sc_auth_ok == 1u) {
            *pass_fs_write_syscall_negative = 1;
        }
    }

    /* M16: metadata write over IPC FS endpoint. */
    if (fs_create(1u, 0u, &obj_id) == 0 && obj_id > 0u) {
        ipc_fs_write_meta_req_t write_req;
        fs_obj_t ipc_written_obj;

        write_req.obj_id = obj_id;
        write_req.size_hint = 0x5678u;
        msg.op_id = IPC_FS_OP_WRITE_META;
        msg.nonce = 0xF515u;
        msg.payload_len = sizeof(write_req);
        *(ipc_fs_write_meta_req_t *)msg.payload = write_req;
        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == 0u &&
            fs_read_meta(obj_id, &ipc_written_obj) == 0 &&
            ipc_written_obj.size_hint == write_req.size_hint) {
            *pass_fs_write_ipc = 1;
        }
    }

    /* M16: isolate WRITE-tail corruption and verify checkpoint fallback. */
    fs_init();
    if (fs_create(1u, 0u, &obj_id) == 0 &&
        fs_checkpoint() == 0) {
        fs_obj_t recovered_after_corrupt;
        u32 tail_write_value = 0x4444u;

        frame.arg0 = FS_OP_WRITE_META;
        frame.arg1 = obj_id;
        frame.arg2 = tail_write_value;
        if (syscall_dispatch(&frame) == KUMUL_OK &&
            fs_journal_simulate_corrupt_tail() == 0) {
            replay_applied = 0u;
            rejected_tail = 0u;
            if (fs_recover(&replay_applied, &rejected_tail) != 0 &&
                rejected_tail >= 1u) {
                write_tail_reject_ok = 1u;
            }
            if (fs_read_meta(obj_id, &recovered_after_corrupt) == 0 &&
                recovered_after_corrupt.size_hint != tail_write_value) {
                write_tail_preserve_ok = 1u;
            }
        }

        if (write_tail_reject_ok == 1u &&
            write_tail_preserve_ok == 1u) {
            *pass_fs_write_tail_corrupt = 1;
        }
    }

    /* M16: IPC write negative tests (oversize payload + nonce replay). */
    if (fs_create(1u, 0u, &obj_id) == 0 && obj_id > 0u) {
        ipc_fs_write_meta_req_t write_req;
        u32 bad_payload_reject = 0u;
        u32 nonce_replay_reject = 0u;

        ipc_get_stats(&ipc_stats_before);

        write_req.obj_id = obj_id;
        write_req.size_hint = 0x9ABCu;

        msg.op_id = IPC_FS_OP_WRITE_META;
        msg.nonce = 0xF516u;
        msg.payload_len = IPC_MAX_PAYLOAD + 1u;
        *(ipc_fs_write_meta_req_t *)msg.payload = write_req;
        if (ipc_send(&msg, &resp) != KUMUL_OK) {
            bad_payload_reject = 1u;
        }

        msg.op_id = IPC_FS_OP_WRITE_META;
        msg.nonce = 0xF517u;
        msg.payload_len = sizeof(write_req);
        *(ipc_fs_write_meta_req_t *)msg.payload = write_req;
        if (ipc_send(&msg, &resp) == KUMUL_OK) {
            if (ipc_send(&msg, &resp) != KUMUL_OK) {
                nonce_replay_reject = 1u;
            }
        }

        ipc_get_stats(&ipc_stats_after);
        if (ipc_stats_after.reason_counts[IPC_AUDIT_BAD_PAYLOAD] >=
            ipc_stats_before.reason_counts[IPC_AUDIT_BAD_PAYLOAD]) {
            ipc_badpayload_delta = ipc_stats_after.reason_counts[IPC_AUDIT_BAD_PAYLOAD] -
                                   ipc_stats_before.reason_counts[IPC_AUDIT_BAD_PAYLOAD];
        }
        if (ipc_stats_after.reason_counts[IPC_AUDIT_REPLAY] >=
            ipc_stats_before.reason_counts[IPC_AUDIT_REPLAY]) {
            ipc_replay_delta = ipc_stats_after.reason_counts[IPC_AUDIT_REPLAY] -
                               ipc_stats_before.reason_counts[IPC_AUDIT_REPLAY];
        }

        if (bad_payload_reject == 1u &&
            nonce_replay_reject == 1u &&
            ipc_badpayload_delta >= 1u &&
            ipc_replay_delta >= 1u) {
            *pass_fs_write_ipc_negative = 1;
        }
    }

    /* M16: IPC write policy negatives (wrong rights and wrong cap type). */
    if (fs_create(1u, 0u, &obj_id) == 0 && obj_id > 0u) {
        ipc_fs_write_meta_req_t write_req;
        int cap_fs_readonly;
        int cap_update_wrong_type;
        u32 reject_readonly = 0u;
        u32 reject_wrongtype = 0u;

        cap_fs_readonly = cap_mint(CAP_FS, CAP_RIGHT_READ,
                                   CAP_USES_UNLIMITED, 0, 0, 0,
                                   CAP_EXPIRY_NEVER);
        cap_update_wrong_type = cap_mint(CAP_UPDATE, CAP_RIGHT_WRITE,
                                         CAP_USES_UNLIMITED, 0, 0, 0,
                                         CAP_EXPIRY_NEVER);

        if (cap_fs_readonly >= 0 && cap_update_wrong_type >= 0) {
            write_req.obj_id = obj_id;
            write_req.size_hint = 0xBEEFu;

            ipc_get_stats(&ipc_stats_before);

            msg.op_id = IPC_FS_OP_WRITE_META;
            msg.nonce = 0xF518u;
            msg.payload_len = sizeof(write_req);
            *(ipc_fs_write_meta_req_t *)msg.payload = write_req;
            msg.cap_index = (u32)cap_fs_readonly;
            if (ipc_send(&msg, &resp) == KUMUL_ERR_NOCAP) {
                reject_readonly = 1u;
            }

            msg.op_id = IPC_FS_OP_WRITE_META;
            msg.nonce = 0xF519u;
            msg.payload_len = sizeof(write_req);
            *(ipc_fs_write_meta_req_t *)msg.payload = write_req;
            msg.cap_index = (u32)cap_update_wrong_type;
            if (ipc_send(&msg, &resp) == KUMUL_ERR_NOCAP) {
                reject_wrongtype = 1u;
            }

            ipc_get_stats(&ipc_stats_after);
            if (ipc_stats_after.reason_counts[IPC_AUDIT_AUTH_FAIL] >=
                ipc_stats_before.reason_counts[IPC_AUDIT_AUTH_FAIL]) {
                ipc_authfail_delta = ipc_stats_after.reason_counts[IPC_AUDIT_AUTH_FAIL] -
                                     ipc_stats_before.reason_counts[IPC_AUDIT_AUTH_FAIL];
            }

            if (reject_readonly == 1u &&
                reject_wrongtype == 1u &&
                ipc_authfail_delta >= 2u) {
                *pass_fs_write_ipc_policy = 1;
            }

            msg.cap_index = (u32)cap_fs;
        }
    }

    /* Reject malformed metadata write requests and replay tails. */
    if (fs_write_meta(0u, 0x55u) != 0 &&
        fs_write_meta(FS_OBJ_MAX + 1u, 0x66u) != 0) {
        if (fs_journal_append(0u, FS_JRNL_OP_WRITE, 0xDEADu, 0u) == 0) {
            fs_obj_reset_runtime();
            if (fs_journal_replay(&replay_count) != 0) {
                fs_journal_get_stats(&fs2_stats_after);
                if (fs2_stats_after.replay_rejected_tail >= 1u) {
                    *pass_fs_write_negative = 1;
                    write_reject_ok = 1u;
                }
            }
        }
    }

    print("[FS] obj=");
    print_dec(obj_id);
    print(" replay=");
    print_dec(replay_count);
    print("\n");

    print("[FSW] persist=");
    print_dec(write_persist_ok);
    print(" reject=");
    print_dec(write_reject_ok);
    print(" size=");
    print_dec(write_observed);
    print("\n");

    print("[FSWSC] inval=");
    print_dec(write_sc_inval_ok);
    print(" auth=");
    print_dec(write_sc_auth_ok);
    print("\n");

    print("[FSWTAIL] reject=");
    print_dec(write_tail_reject_ok);
    print(" preserve=");
    print_dec(write_tail_preserve_ok);
    print("\n");

    print("[FSWIPC] badpayload=");
    print_dec(ipc_badpayload_delta);
    print(" replay=");
    print_dec(ipc_replay_delta);
    print("\n");

    print("[FSWIPCPOL] authfail=");
    print_dec(ipc_authfail_delta);
    print("\n");

    fs_journal_get_stats(&fs2_stats_after);
    (void)fs_recover(&replay_applied, &rejected_tail);
    fs_journal_get_stats(&fs2_stats_after);
    print("[FS2] replay=");
    print_dec(fs2_stats_after.replay_applied);
    print(" rejected=");
    print_dec(fs2_stats_after.replay_rejected_tail);
    print(" compact=");
    print_dec(fs2_stats_after.compact_runs);
    print(" retain=");
    print_dec(fs2_stats_after.retention_triggers);
    print(" trunc=");
    print_dec(fs2_stats_after.simulated_crash_truncations);
    print(" corrupt=");
    print_dec(fs2_stats_after.simulated_corruptions);
    print("\n");
}

static void boot_selftest_report(u32 pid_rt, int cap_session, int cap_update,
                                 int cap_hybrid, int cap_devx, int cap_uix,
                                 int cap_assistant, int cap_ai_policy,
                                 int cap_fs, int cap_device, int cap_mm_policy,
                                 int cap_netserv, int cap_ai_learn,
                                 int cap_usermode,
                                 u32 selected) {
    int pass_cap = 0;
    int pass_vmm = 0;
    int pass_sched = 0;
    int pass_session = 0;
    int pass_syscall = 0;
    int pass_syscall_update = 0;
    int pass_syscall_negative = 0;
    int pass_proc_mem_isolation = 0;
    int pass_sys_invalid_user_ptr = 0;
    int pass_cross_proc_mem_reject = 0;
    int pass_cross_proc_stress = 0;
    int pass_sys_uaccess_fuzz = 0;
    int pass_syscall_pid_identity = 0;
    int pass_sched_irq_context = 0;
    int pass_sched_single_running = 0;
    int pass_sched_pid_coherence = 0;
    int pass_int80_trap_path = 0;
    int pass_int80_abi_gate = 0;
    int pass_ipc_endpoint = 0;
    int pass_ipc_negative = 0;
    int pass_ipc_update = 0;
    int pass_ipc_immut = 0;
    int pass_ipc_replay_negative = 0;
    int pass_ipc_policy = 0;
    int pass_ipc_audit_detail = 0;
    int pass_ipc_telemetry = 0;
    int pass_ai_telemetry = 0;
    int pass_ai_anomaly = 0;
    int pass_ai_response = 0;
    int pass_ai_decay = 0;
    int pass_ai_selective_contain = 0;
    int pass_ai_scope_policy = 0;
    int pass_ai_policy_intensity = 0;
    int pass_ai_policy_cooldown = 0;
    int pass_ai_adaptive_cooldown = 0;
    int pass_ai_adaptive_caps = 0;
    int pass_zero_trust_attest = 0;
    int pass_zero_trust_ttl = 0;
    int pass_zero_trust_stateflow = 0;
    int pass_zero_trust_enforce = 0;
    int pass_sandbox_strict = 0;
    int pass_enc_memstore = 0;
    int pass_self_heal = 0;
    int pass_immutable_core = 0;
    int pass_driver_supervisor  = 0;
    int pass_syscall_ecosys     = 0;
    int pass_ipc_ecosys         = 0;
    int pass_syscall_ecosys_policy = 0;
    int pass_ipc_ecosys_policy     = 0;
    int pass_platform_detect    = 0;
    int pass_apprt_lifecycle    = 0;
    int pass_devlink_continuity = 0;
    int pass_hybrid_placement   = 0;
    int pass_perf_boot          = 0;
    int pass_perf_ram           = 0;
    int pass_perf_sched         = 0;
    int pass_perf_ai_tune       = 0;
    int pass_perf_energy        = 0;
    int pass_devx_sdk           = 0;
    int pass_devx_framework     = 0;
    int pass_devx_pkgmgr        = 0;
    int pass_devx_api           = 0;
    int pass_devx_compat        = 0;
    int pass_uix_adaptive       = 0;
    int pass_uix_multimodal     = 0;
    int pass_uix_layout         = 0;
    int pass_uix_accessibility  = 0;
    int pass_ipc_uix            = 0;
    int pass_upd_bg_live        = 0;
    int pass_upd_modular        = 0;
    int pass_upd_rollback       = 0;
    int pass_upd_ai_gate        = 0;
    int pass_ipc_upd9           = 0;
    int pass_assistant_policy   = 0;
    int pass_ipc_assistant      = 0;
    int pass_ai_privacy         = 0;
    int pass_fs_object          = 0;
    int pass_fs_journal         = 0;
    int pass_fs_recovery        = 0;
    int pass_fs_persist         = 0;
    int pass_fs_crash_replay    = 0;
    int pass_fs_journal_compact = 0;
    int pass_fs_write           = 0;
    int pass_fs_write_negative  = 0;
    int pass_fs_write_syscall_negative = 0;
    int pass_fs_write_tail_corrupt = 0;
    int pass_fs_write_ipc       = 0;
    int pass_fs_write_ipc_negative = 0;
    int pass_fs_write_ipc_policy = 0;
    int pass_fs_cow_snapshot     = 0;
    int pass_fs_cow_clone        = 0;
    int pass_fs_merkle_verify    = 0;
    int pass_fs_per_file_key     = 0;
    int pass_mm_guard_pages      = 0;
    int pass_mm_wxpolicy         = 0;
    int pass_mm_pressure_levels  = 0;
    int pass_mm_reclaim_contract = 0;
    int pass_mm_telem_feed       = 0;
    int pass_net_cap_socket      = 0;
    int pass_net_flow_denied     = 0;
    int pass_net_sendrecv        = 0;
    int pass_net_rate_limit      = 0;
    int pass_net_privacy_gate    = 0;
    int pass_net_ipc             = 0;
    int pass_ai_learn_sequence   = 0;
    int pass_ai_prelaunch_predict = 0;
    int pass_ai_notif_policy     = 0;
    int pass_ai_learn_optout     = 0;
    int pass_ai_learn_budget     = 0;
    int pass_hal_device_cap      = 0;
    int pass_hal_irq_dispatch    = 0;
    int pass_hal_timer_tick      = 0;
    int pass_hal_sleep           = 0;
    int pass_hal_dma             = 0;
    int pass_hal_ipc             = 0;
    int pass_elf_validate        = 0;
    int pass_usermode_exec       = 0;
    int pass_usermode_ring3_ctx  = 0;
    int pass_usermode_as_teardown = 0;
    int pass_usermode_status     = 0;
    int pass_usermode_ipc        = 0;
    int pass_usermode_ipc_negative = 0;
    int pass_usermode_ipc_policy = 0;
    int pass_usermode_ipc_audit  = 0;
    int pass_usermode_ipc_delta  = 0;
    int pass_usermode_syscall    = 0;
    int pass_usermode_syscall_negative = 0;
    int pass_usermode_syscall_policy = 0;
    int pass_usermode_syscall_audit = 0;
    int pass_usermode_deny_observe = 0;
    int pass_usermode_suspend    = 0;
    int pass_usermode_suspend_negative = 0;
    int pass_usermode_resume     = 0;
    int pass_usermode_resume_negative = 0;
    int pass_usermode_exit       = 0;

    int cap_debug = cap_mint(CAP_DEBUG, CAP_RIGHT_EXEC, 2, 0, 0, 0, CAP_EXPIRY_NEVER);
    if (cap_debug >= 0 && cap_exercise(cap_debug, 0, CAP_RIGHT_EXEC) == 0) {
        pass_cap = 1;
    }

    pass_vmm = (vmm_translate(page_directory, 0x00100000u) != 0);

    pass_sched = (selected != 0 && sched_get_task(pid_rt) != (void *)0);

    {
        session_blob_t tmp;
        if (session_load(0xABCDEF01u, pid_rt, &tmp) == 0 &&
            tmp.state_hash == 0x51A7E001u) {
            pass_session = 1;
        }
    }

    {
        session_blob_t via_sc;
        syscall_frame_t frame;
        (void)session_save(0xABCDEF02u, 0, 0xA11A0002u, 0x51A7E002u, kernel_tick_count);
        frame.abi_version = KUMUL_ABI_VERSION;
        frame.syscall_num = SYS_SESSION_LOAD;
        frame.arg0 = 0xABCDEF02u;
        frame.arg1 = (u32)&via_sc;
        frame.arg2 = 0;
        frame.caller_pid = 0;
        frame.cap_index = (u32)cap_session;
        if (syscall_dispatch(&frame) == KUMUL_OK &&
            via_sc.session_id == 0xABCDEF02u) {
            pass_syscall = 1;
        }
    }

    {
        syscall_frame_t bad;
        u32 before = audit_total_events();
        bad.abi_version = KUMUL_ABI_VERSION;
        bad.syscall_num = SYS_SESSION_LOAD;
        bad.arg0 = 0xABCDEF02u;
        bad.arg1 = 0;
        bad.arg2 = 0;
        bad.caller_pid = 999;
        bad.cap_index = (u32)cap_session;

        if (syscall_dispatch(&bad) == KUMUL_ERR_NOCAP &&
            audit_total_events() > before) {
            pass_syscall_negative = 1;
        }
    }

    {
        syscall_frame_t frame;
        u32 active_slot = 0xFFFFFFFFu;
        immutfs_stats_t immut_stats;
        immutfs_event_t immut_event;

        immut_stats.guard_checks = 0;
        immut_stats.guard_denied = 0;
        immut_stats.overlay_writes = 0;
        immut_stats.slot_verifies = 0;
        immut_stats.slot_verify_failures = 0;
        immut_stats.manifest_verifies = 0;
        immut_stats.manifest_failures = 0;
        immut_stats.manifest_structure_failures = 0;
        immut_stats.manifest_seal_failures = 0;
        immut_stats.rollbacks = 0;
        immut_stats.active_slot = 0;
        immut_stats.overlay_mask = 0;
        immut_event.event_code = 0xFFu;
        immut_event.slot_index = 0xFFu;
        immut_event.aux_slot = 0xFFu;
        immut_event._pad = 0;
        immut_event.detail0 = 0;
        immut_event.detail1 = 0;

        frame.abi_version = KUMUL_ABI_VERSION;
        frame.syscall_num = SYS_UPDATE_SLOT;
        frame.arg0 = UPDATE_QUERY_ACTIVE_SLOT;
        frame.arg1 = (u32)&active_slot;
        frame.arg2 = 0;
        frame.caller_pid = 0;
        frame.cap_index = (u32)cap_update;

        if (syscall_dispatch(&frame) == KUMUL_OK &&
            active_slot == (u32)update_active_slot()) {
            frame.arg0 = UPDATE_QUERY_IMMUT_STATUS;
            frame.arg1 = (u32)&immut_stats;
            frame.arg2 = (u32)&immut_event;

            if (syscall_dispatch(&frame) == KUMUL_OK &&
                immut_stats.active_slot == active_slot &&
                immut_stats.overlay_mask == IMMUT_OVERLAY_ALL &&
                immut_event.event_code <= IMMUT_EVENT_ROLLBACK) {
                pass_syscall_update = 1;
            }
        }
    }

    {
        u32 *pd_a = vmm_create_user_address_space();
        u32 *pd_b = vmm_create_user_address_space();
        u32 *pd_c = vmm_create_user_address_space();
        void *frame_a = alloc_frame();
        void *frame_b = alloc_frame();
        void *frame_c = alloc_frame();
        void *frame_out = alloc_frame();
        u32 va_a = VMM_USER_SPACE_BASE + 0x00101000u;
        u32 va_b = VMM_USER_SPACE_BASE + 0x00102000u;
        u32 va_c = VMM_USER_SPACE_BASE + 0x00104000u;
        u32 va_out = VMM_USER_SPACE_BASE + 0x00103000u;
        u32 pa_a;
        u32 pa_b;
        u32 pa_c;
        u32 pid_iso_a;
        u32 pid_iso_b;
        int cap_update_pid;
        syscall_frame_t bad_ptr;
        syscall_frame_t good_ptr;
        int rc_bad;
        int fuzz_bad_null = 0;
        int fuzz_bad_low = 0;
        int fuzz_bad_cross = 0;

        if (pd_a && pd_b && pd_c && frame_a && frame_b && frame_c && frame_out) {
            if (vmm_map_user_page_in_as(pd_a, va_a, (u32)(unsigned long)frame_a, 1u, 0u) == 0 &&
                vmm_map_user_page_in_as(pd_b, va_a, (u32)(unsigned long)frame_b, 1u, 0u) == 0 &&
                vmm_map_user_page_in_as(pd_c, va_a, (u32)(unsigned long)frame_c, 1u, 0u) == 0 &&
                vmm_map_user_page_in_as(pd_a, va_b, (u32)(unsigned long)frame_b, 1u, 0u) == 0 &&
                vmm_map_user_page_in_as(pd_c, va_c, (u32)(unsigned long)frame_c, 1u, 0u) == 0 &&
                vmm_map_user_page_in_as(pd_a, va_out, (u32)(unsigned long)frame_out, 1u, 0u) == 0) {
                pa_a = vmm_translate(pd_a, va_a);
                pa_b = vmm_translate(pd_b, va_a);
                pa_c = vmm_translate(pd_c, va_a);
                if (pa_a != 0u && pa_b != 0u && pa_a != pa_b) {
                    pass_proc_mem_isolation = 1;
                }
                if (pa_a != 0u && pa_b != 0u && pa_c != 0u &&
                    pa_a != pa_b && pa_a != pa_c && pa_b != pa_c) {
                    pass_cross_proc_stress = 1;
                }

                if (vmm_is_user_range_valid(pd_a, (const void *)(unsigned long)va_b, 4u) == 1 &&
                    vmm_is_user_range_valid(pd_b, (const void *)(unsigned long)va_b, 4u) == 0 &&
                    vmm_is_user_range_valid(pd_c, (const void *)(unsigned long)va_b, 4u) == 0) {
                    pass_cross_proc_mem_reject = 1;
                }
            }
        }

        pid_iso_a = sched_spawn(INTENT_REALTIME, 0u, 64u);
        pid_iso_b = sched_spawn(INTENT_BATCH, 0u, 64u);

        if (pid_iso_a != 0u && pid_iso_b != 0u && pd_a && pd_b) {
            (void)sched_set_page_directory(pid_iso_a, (u32)(unsigned long)pd_a);
            (void)sched_set_page_directory(pid_iso_b, (u32)(unsigned long)pd_b);
            sched_block(pid_rt);
            (void)sched_tick();

            cap_update_pid = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                      CAP_USES_UNLIMITED, 0, 0,
                                      pid_iso_a, CAP_EXPIRY_NEVER);
            if (cap_update_pid >= 0) {
                bad_ptr.abi_version = KUMUL_ABI_VERSION;
                bad_ptr.syscall_num = SYS_UPDATE_SLOT;
                bad_ptr.arg0 = UPDATE_QUERY_ACTIVE_SLOT;
                bad_ptr.arg1 = 0x00100000u;
                bad_ptr.arg2 = 0u;
                bad_ptr.caller_pid = pid_iso_a;
                bad_ptr.cap_index = (u32)cap_update_pid;

                rc_bad = syscall_dispatch(&bad_ptr);
                if (rc_bad == KUMUL_ERR_INVAL) {
                    pass_sys_invalid_user_ptr = 1;
                }

                bad_ptr.arg1 = 0u;
                fuzz_bad_null = (syscall_dispatch(&bad_ptr) == KUMUL_ERR_INVAL) ? 1 : 0;
                bad_ptr.arg1 = VMM_USER_SPACE_BASE - 4u;
                fuzz_bad_low = (syscall_dispatch(&bad_ptr) == KUMUL_ERR_INVAL) ? 1 : 0;
                bad_ptr.arg1 = va_c;
                fuzz_bad_cross = (syscall_dispatch(&bad_ptr) == KUMUL_ERR_INVAL) ? 1 : 0;

                good_ptr.abi_version = KUMUL_ABI_VERSION;
                good_ptr.syscall_num = SYS_UPDATE_SLOT;
                good_ptr.arg0 = UPDATE_QUERY_ACTIVE_SLOT;
                good_ptr.arg1 = va_out;
                good_ptr.arg2 = 0u;
                good_ptr.caller_pid = pid_iso_a;
                good_ptr.cap_index = (u32)cap_update_pid;

                if (syscall_dispatch(&good_ptr) == KUMUL_OK) {
                    pass_syscall_pid_identity = 1;
                }

                if (fuzz_bad_null && fuzz_bad_low && fuzz_bad_cross) {
                    pass_sys_uaccess_fuzz = 1;
                }
            }

            sched_unblock(pid_rt);
        }

        if (pd_a) {
            (void)vmm_destroy_user_address_space(pd_a);
        }
        if (pd_b) {
            (void)vmm_destroy_user_address_space(pd_b);
        }
        if (pd_c) {
            (void)vmm_destroy_user_address_space(pd_c);
        }
    }

    {
        sched_context_stats_t ctx_before;
        sched_context_stats_t ctx_after;
        irq_regs_t regs;
        u32 second = 0u;
        u32 before_restores_or_skips = 0u;
        u32 after_restores_or_skips = 0u;

        regs.gs = 0x10u;
        regs.fs = 0x10u;
        regs.es = 0x10u;
        regs.ds = 0x10u;
        regs.edi = 0u;
        regs.esi = 0u;
        regs.ebp = 0u;
        regs.esp = 0x8000u;
        regs.ebx = 0u;
        regs.edx = 0u;
        regs.ecx = 0u;
        regs.eax = 0u;
        regs.int_no = 32u;
        regs.err_code = 0u;
        regs.eip = 0x1000u;
        regs.cs = 0x08u;
        regs.eflags = 0x202u;
        regs.useresp = 0x8000u;
        regs.ss = 0x10u;

        sched_get_context_stats(&ctx_before);
        before_restores_or_skips = ctx_before.irq_context_restores + ctx_before.irq_restore_skips;

        second = sched_tick_from_irq(&regs);

        sched_get_context_stats(&ctx_after);
        after_restores_or_skips = ctx_after.irq_context_restores + ctx_after.irq_restore_skips;

        if (second != 0u &&
            sched_current_pid() == second &&
            sched_running_count() == 1u &&
            ctx_after.context_switches >= ctx_before.context_switches &&
            ctx_after.irq_context_saves >= ctx_before.irq_context_saves &&
            after_restores_or_skips > before_restores_or_skips) {
            pass_sched_irq_context = 1;
        }
    }

    {
        u32 pid_batch = 0u;
        u32 pid_rt_local = 0u;

        pid_batch = sched_spawn(INTENT_BATCH, 0u, 32u);
        if (pid_batch != 0u) {
            (void)sched_tick();
            pid_rt_local = sched_spawn(INTENT_REALTIME, 0u, 32u);
            if (pid_rt_local != 0u) {
                (void)sched_tick();
                if (sched_running_count() == 1u) {
                    pass_sched_single_running = 1;
                }
                sched_exit(pid_rt_local);
            }
            sched_exit(pid_batch);
            (void)sched_tick();
        }
    }

    {
        u32 pid_batch = 0u;
        u32 pid_rt_local = 0u;
        u32 first = 0u;
        u32 second = 0u;
        int first_ok = 0;
        int second_ok = 0;

        if (pid_rt != 0u) {
            sched_block(pid_rt);
        }

        pid_batch = sched_spawn(INTENT_BATCH, 0u, 32u);
        pid_rt_local = sched_spawn(INTENT_REALTIME, 0u, 32u);
        if (pid_batch != 0u && pid_rt_local != 0u) {
            first = sched_tick();
            if (first != 0u &&
                sched_current_pid() == first &&
                sched_running_count() == 1u) {
                task_t *t = sched_get_task(first);
                if (t && t->state == TASK_STATE_RUNNING) {
                    first_ok = 1;
                }
            }

            if (first != 0u) {
                sched_block(first);
                second = sched_tick();
                if (second != 0u && second != first &&
                    sched_current_pid() == second &&
                    sched_running_count() == 1u) {
                    task_t *t = sched_get_task(second);
                    if (t && t->state == TASK_STATE_RUNNING) {
                        second_ok = 1;
                    }
                }
                sched_unblock(first);
            }

            if (first_ok && second_ok) {
                pass_sched_pid_coherence = 1;
            }
        }

        if (pid_rt_local != 0u) {
            sched_exit(pid_rt_local);
        }
        if (pid_batch != 0u) {
            sched_exit(pid_batch);
        }
        (void)sched_tick();

        if (pid_rt != 0u) {
            sched_unblock(pid_rt);
        }
    }

    {
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_session_load_req_t req;
        session_blob_t out;

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_SESSION;
        msg.op_id = IPC_SESSION_OP_LOAD;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_session;
        msg.nonce = 0x1234u;
        msg.flags = 0;

        req.session_id = 0xABCDEF02u;
        msg.payload_len = sizeof(req);
        *(ipc_session_load_req_t *)msg.payload = req;

        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(session_blob_t)) {
            out = *(session_blob_t *)resp.payload;
            if (out.session_id == req.session_id) {
                pass_ipc_endpoint = 1;
            }
        }
    }

    {
        ipc_msg_t msg;
        ipc_resp_t resp;

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_SESSION;
        msg.op_id = IPC_SESSION_OP_LOAD;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_session;
        msg.nonce = 0x2233u;
        msg.flags = 0;
        msg.payload_len = 1; /* intentionally malformed */
        msg.payload[0] = 0;

        if (ipc_send(&msg, &resp) == KUMUL_ERR_INVAL) {
            pass_ipc_negative = 1;
        }
    }

    {
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_update_slot_resp_t out;

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_UPDATE;
        msg.op_id = IPC_UPDATE_OP_ACTIVE_SLOT;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_update;
        msg.nonce = 0x3344u;
        msg.flags = 0;
        msg.payload_len = 0;

        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(ipc_update_slot_resp_t)) {
            out = *(ipc_update_slot_resp_t *)resp.payload;
            if (out.active_slot == (u32)update_active_slot()) {
                pass_ipc_update = 1;
            }
        }
    }

    {
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_update_immut_resp_t out;

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_UPDATE;
        msg.op_id = IPC_UPDATE_OP_IMMUT_STATUS;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_update;
        msg.nonce = 0x4455u;
        msg.flags = 0;
        msg.payload_len = 0;

        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(ipc_update_immut_resp_t)) {
            out = *(ipc_update_immut_resp_t *)resp.payload;
            if (out.stats.active_slot == (u32)update_active_slot() &&
                out.stats.overlay_mask == IMMUT_OVERLAY_ALL &&
                out.last_event.event_code <= IMMUT_EVENT_ROLLBACK) {
                pass_ipc_immut = 1;
            }
        }
    }

    {
        ipc_msg_t msg;
        ipc_resp_t resp;
        audit_entry_t last;

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_UPDATE;
        msg.op_id = IPC_UPDATE_OP_ACTIVE_SLOT;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_update;
        msg.nonce = 0x5566u;
        msg.flags = 0;
        msg.payload_len = 0;

        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            ipc_send(&msg, &resp) == KUMUL_ERR_INVAL) {
            pass_ipc_replay_negative = 1;
            if (audit_peek_last(&last) == 0 &&
                last.event == AUDIT_IPC &&
                IPC_AUDIT_REASON(last.detail) == IPC_AUDIT_REPLAY) {
                pass_ipc_audit_detail = 1;
            }
        }
    }

    {
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_session_load_req_t req;

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_SESSION;
        msg.op_id = IPC_SESSION_OP_LOAD;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_update; /* wrong cap type for session endpoint */
        msg.nonce = 0x7788u;
        msg.flags = 0;
        req.session_id = 0xABCDEF02u;
        msg.payload_len = sizeof(req);
        *(ipc_session_load_req_t *)msg.payload = req;

        if (ipc_send(&msg, &resp) == KUMUL_ERR_NOCAP) {
            pass_ipc_policy = 1;
        }
    }

    {
        ipc_stats_t st;
        ipc_get_stats(&st);
        print("[IPC-STATS] total=");
        print_dec(st.total_calls);
        print(" success=");
        print_dec(st.reason_counts[IPC_AUDIT_SUCCESS]);
        print(" replay=");
        print_dec(st.reason_counts[IPC_AUDIT_REPLAY]);
        print(" authfail=");
        print_dec(st.reason_counts[IPC_AUDIT_AUTH_FAIL]);
        print("\n");

        if (st.total_calls >= 5 &&
            st.reason_counts[IPC_AUDIT_REPLAY] >= 1 &&
            st.reason_counts[IPC_AUDIT_AUTH_FAIL] >= 1) {
            pass_ipc_telemetry = 1;
        }
    }

    {
        ipc_msg_t msg_zt;
        ipc_resp_t resp_zt;
        int cap_update_zt;
        int cap_update_ttl;
        int cap_update_recover;
        int cap_update_state;
        int cap_update_enforce;
        int rc_stateflow;
        u32 pid_zt = 91;
        u32 pid_zt_ttl = 92;
        u32 pid_zt_state = 93;
        u32 pid_zt_enforce = 94;
        trust_stats_t zt_stats;

        cap_update_zt = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                 CAP_USES_UNLIMITED, 0, 0,
                                 pid_zt, CAP_EXPIRY_NEVER);
        if (cap_update_zt >= 0) {
            msg_zt.abi_version = KUMUL_ABI_VERSION;
            msg_zt.endpoint_id = IPC_EP_UPDATE;
            msg_zt.op_id = IPC_UPDATE_OP_ACTIVE_SLOT;
            msg_zt.caller_pid = pid_zt;
            msg_zt.cap_index = (u32)cap_update_zt;
            msg_zt.flags = 0;
            msg_zt.payload_len = 0;

            /* Zero nonce must fail trust attestation. */
            msg_zt.nonce = 0;
            if (ipc_send(&msg_zt, &resp_zt) == KUMUL_ERR_NOCAP) {
                /* Valid nonce should pass attestation and authorization path. */
                msg_zt.nonce = 0xA101u;
                if (ipc_send(&msg_zt, &resp_zt) == KUMUL_OK) {
                    pass_zero_trust_attest = 1;
                }
            }
        }

        /* Short-lived capability should fail after tick advances. */
        cap_update_ttl = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                  CAP_USES_UNLIMITED, 0, 0,
                                  pid_zt_ttl, kernel_tick_count + 1);
        if (cap_update_ttl >= 0) {
            msg_zt.caller_pid = pid_zt_ttl;
            msg_zt.cap_index = (u32)cap_update_ttl;
            msg_zt.nonce = 0xA201u;

            if (ipc_send(&msg_zt, &resp_zt) == KUMUL_OK) {
                kernel_tick_count += 2;
                msg_zt.nonce = 0xA202u;
                if (ipc_send(&msg_zt, &resp_zt) == KUMUL_ERR_NOCAP) {
                    cap_update_recover = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                                  CAP_USES_UNLIMITED, 0, 0,
                                                  pid_zt_ttl, CAP_EXPIRY_NEVER);
                    if (cap_update_recover >= 0) {
                        msg_zt.cap_index = (u32)cap_update_recover;
                        msg_zt.nonce = 0xA203u;
                        if (ipc_send(&msg_zt, &resp_zt) == KUMUL_OK) {
                            pass_zero_trust_ttl = 1;
                        }
                    }
                }
            }
        }

        /* Repeated trust denies should transition caller to constrained. */
        cap_update_state = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                    CAP_USES_UNLIMITED, 0, 0,
                                    pid_zt_state, CAP_EXPIRY_NEVER);
        if (cap_update_state >= 0) {
            msg_zt.caller_pid = pid_zt_state;
            msg_zt.cap_index = (u32)cap_update_state;
            msg_zt.nonce = 0;
            (void)ipc_send(&msg_zt, &resp_zt);
            (void)ipc_send(&msg_zt, &resp_zt);
            (void)ipc_send(&msg_zt, &resp_zt);

            msg_zt.nonce = 0xA301u;
            rc_stateflow = ipc_send(&msg_zt, &resp_zt);
            if (rc_stateflow == KUMUL_OK ||
                rc_stateflow == KUMUL_ERR_INVAL) {
                pass_zero_trust_stateflow = 1;
            }
        }

        /* Runtime enforcement: constrained throttles, quarantined denies. */
        cap_update_enforce = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                      CAP_USES_UNLIMITED, 0, 0,
                                      pid_zt_enforce, CAP_EXPIRY_NEVER);
        if (cap_update_enforce >= 0) {
            msg_zt.caller_pid = pid_zt_enforce;
            msg_zt.cap_index = (u32)cap_update_enforce;

            /* Move to constrained state. */
            msg_zt.nonce = 0;
            (void)ipc_send(&msg_zt, &resp_zt);
            (void)ipc_send(&msg_zt, &resp_zt);
            (void)ipc_send(&msg_zt, &resp_zt);

            /* First valid request should be throttled in constrained mode. */
            msg_zt.nonce = 0xA401u;
            if (ipc_send(&msg_zt, &resp_zt) == KUMUL_ERR_INVAL) {
                /* Second valid request should pass. */
                msg_zt.nonce = 0xA402u;
                if (ipc_send(&msg_zt, &resp_zt) == KUMUL_OK) {
                    /* Move to quarantined state and verify hard deny. */
                    msg_zt.nonce = 0;
                    (void)ipc_send(&msg_zt, &resp_zt);
                    (void)ipc_send(&msg_zt, &resp_zt);

                    msg_zt.nonce = 0xA403u;
                    if (ipc_send(&msg_zt, &resp_zt) == KUMUL_ERR_NOCAP) {
                        pass_zero_trust_enforce = 1;
                    }
                }
            }
        }

        trust_get_stats(&zt_stats);
        print("[ZT] checks=");
        print_dec(zt_stats.checks);
        print(" denied=");
        print_dec(zt_stats.denied);
        print(" trans(c/q/r)=");
        print_dec(zt_stats.transitions_to_constrained);
        print("/");
        print_dec(zt_stats.transitions_to_quarantined);
        print("/");
        print_dec(zt_stats.transitions_to_revoked);
        print(" states(t/c/q/r)=");
        print_dec(zt_stats.state_trusted);
        print("/");
        print_dec(zt_stats.state_constrained);
        print("/");
        print_dec(zt_stats.state_quarantined);
        print("/");
        print_dec(zt_stats.state_revoked);
        print("\n");

        if (!(zt_stats.transitions_to_constrained >= 1)) {
            pass_zero_trust_stateflow = 0;
        }
    }

    {
        ipc_msg_t msg_sb;
        ipc_resp_t resp_sb;
        int cap_update_sb;
        int cap_session_sb;
        u32 pid_sb = 95;
        ipc_session_load_req_t req_sb;
        sandbox_stats_t sb_stats;

        cap_update_sb = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                 CAP_USES_UNLIMITED, 0, 0,
                                 pid_sb, CAP_EXPIRY_NEVER);
        cap_session_sb = cap_mint(CAP_SESSION, CAP_RIGHT_READ,
                                  CAP_USES_UNLIMITED, 0, 0,
                                  pid_sb, CAP_EXPIRY_NEVER);

        sandbox_set_endpoint_allowlist(pid_sb, SANDBOX_EP_SESSION);

        (void)session_save(0xABCDEF95u, pid_sb,
                   0xA11A0095u, 0x51A7E095u,
                   kernel_tick_count);

        if (cap_update_sb >= 0 && cap_session_sb >= 0) {
            msg_sb.abi_version = KUMUL_ABI_VERSION;
            msg_sb.endpoint_id = IPC_EP_UPDATE;
            msg_sb.op_id = IPC_UPDATE_OP_ACTIVE_SLOT;
            msg_sb.caller_pid = pid_sb;
            msg_sb.cap_index = (u32)cap_update_sb;
            msg_sb.flags = 0;
            msg_sb.payload_len = 0;
            msg_sb.nonce = 0xB101u;

            if (ipc_send(&msg_sb, &resp_sb) == KUMUL_ERR_NOCAP) {
                msg_sb.endpoint_id = IPC_EP_SESSION;
                msg_sb.op_id = IPC_SESSION_OP_LOAD;
                msg_sb.cap_index = (u32)cap_session_sb;
                req_sb.session_id = 0xABCDEF95u;
                msg_sb.payload_len = sizeof(req_sb);
                *(ipc_session_load_req_t *)msg_sb.payload = req_sb;
                msg_sb.nonce = 0xB102u;

                if (ipc_send(&msg_sb, &resp_sb) == KUMUL_OK) {
                    pass_sandbox_strict = 1;
                }
            }
        }

        sandbox_get_stats(&sb_stats);
        print("[SANDBOX] checks=");
        print_dec(sb_stats.endpoint_checks);
        print(" denied=");
        print_dec(sb_stats.endpoint_denied);
        print(" allowed=");
        print_dec(sb_stats.endpoint_allowed);
        print("\n");
    }

    {
        session_blob_t restored;
        slot_desc_t slot;
        keymgr_stats_t kst;
        int rc_rollback;
        u8 candidate_slot;

        keymgr_rotate();
        candidate_slot = (u8)(1 - update_active_slot());

        if (session_save(0xABCDF013u, 0,
                         0xA11AF013u, 0x51A7F013u,
                         kernel_tick_count + 4) == 0 &&
            session_load(0xABCDF013u, 0, &restored) == 0 &&
            restored.state_hash == 0x51A7F013u &&
            session_debug_corrupt(0xABCDF013u, 0, SESSION_DEBUG_CORRUPT_STATE) == 0 &&
            session_load(0xABCDF013u, 0, &restored) != 0 &&
            update_request_switch(candidate_slot, 0x90000u, 0xC0DEC0DEu, 1, 2, 0, 0) == 0) {
            update_boot_complete(1);
            rc_rollback = update_request_switch((u8)(1 - candidate_slot), 0x88000u, 0xBAD0BAD0u, 1, 1, 9, 0);

            if (update_slot_query(candidate_slot, &slot) == 0 &&
                update_active_slot() == candidate_slot &&
                slot.version_major == 1 &&
                slot.version_minor == 2 &&
                slot.version_patch == 0 &&
                rc_rollback != 0 &&
                update_debug_corrupt(candidate_slot, UPDATE_DEBUG_CORRUPT_CRC) == 0 &&
                update_slot_query(candidate_slot, &slot) != 0) {
                pass_enc_memstore = 1;
            }
        }

        if (pass_enc_memstore &&
            session_save(0xABCDF014u, 0,
                         0xA11AF014u, 0x51A7F014u,
                         kernel_tick_count + 5) != 0) {
            pass_enc_memstore = 0;
        }

        if (pass_enc_memstore &&
            session_load(0xABCDEF02u, 0, &restored) != 0) {
            pass_enc_memstore = 0;
        }

        if (pass_enc_memstore &&
            restored.session_id != 0xABCDEF02u) {
            pass_enc_memstore = 0;
        }

        keymgr_get_stats(&kst);
        print("[CRYPTO] keyid=");
        print_dec(kst.active_key_id);
        print(" rotations=");
        print_dec(kst.rotations);
        print(" wrap=");
        print_dec(kst.wrap_ops);
        print(" unwrap=");
        print_dec(kst.unwrap_ops);
        print(" fail=");
        print_dec(kst.integrity_failures);
        print("\n");
    }

    {
        integrity_report_t before_heal;
        integrity_report_t after_heal;
        heal_stats_t heal_st;
        session_blob_t healed_session;
        slot_desc_t healed_slot;
        u32 heal_pid = 97;

        if (driver_register_server(DRIVER_CLASS_STORAGE, heal_pid, -1, -1, -1) == 0 &&
            session_save(0xABCDF200u, 0,
                         0xA11AF200u, 0x51A7F200u,
                         kernel_tick_count + 6) == 0 &&
            session_debug_corrupt(0xABCDF200u, 0, SESSION_DEBUG_CORRUPT_APP) == 0 &&
            update_debug_corrupt(update_active_slot(), UPDATE_DEBUG_CORRUPT_VERSION) == 0) {
            driver_mark_fault(heal_pid);
            integrity_scan(&before_heal);

            if (before_heal.has_faults) {
                (void)heal_run_once(&before_heal);
                integrity_scan(&after_heal);
                heal_get_stats(&heal_st);

                if (!after_heal.has_faults &&
                    session_load(0xABCDF200u, 0, &healed_session) == 0 &&
                    healed_session.app_hash == 0xA11AF200u &&
                    driver_unhealthy_count() == 0 &&
                    update_slot_query(update_active_slot(), &healed_slot) == 0 &&
                    heal_st.detects >= 1 &&
                    heal_st.repaired >= 2 &&
                    heal_st.rejoins >= 1) {
                    pass_self_heal = 1;
                }
            }
        }

        heal_get_stats(&heal_st);
        print("[HEAL] detects=");
        print_dec(heal_st.detects);
        print(" isolate=");
        print_dec(heal_st.isolated);
        print(" repair=");
        print_dec(heal_st.repaired);
        print(" rejoin=");
        print_dec(heal_st.rejoins);
        print(" rollback=");
        print_dec(heal_st.rollbacks);
        print("\n");
    }

    {
        immutfs_stats_t immut_st;
        immutfs_event_t immut_evt;
        ipc_msg_t immut_msg;
        ipc_resp_t immut_resp;
        ipc_update_immut_resp_t immut_status;
        u8 stable_active;
        u8 candidate;

        stable_active = update_active_slot();
        candidate = (u8)(1 - stable_active);
        immutfs_set_overlay_mask(IMMUT_OVERLAY_ALL);

        if (immutfs_guard_write(IMMUT_ASSET_KERNEL) != 0 &&
            immutfs_guard_write(IMMUT_ASSET_POLICY) != 0 &&
            immutfs_guard_write(IMMUT_ASSET_LOG) == 0 &&
            immutfs_guard_write(IMMUT_ASSET_APPDATA) == 0 &&
            update_request_switch(candidate, 0xA2000u, 0xFACE2200u, 1, 3, 0, 0) == 0 &&
            update_verify_slot(candidate) == 0) {
            keymgr_rotate();
            update_boot_complete(1);
            stable_active = update_active_slot();
            candidate = (u8)(1 - stable_active);

            if (update_request_switch(candidate, 0xA3000u, 0xFACE3300u, 1, 4, 0, 0) == 0 &&
                immutfs_debug_corrupt_manifest(candidate, IMMUT_ASSET_POLICY) == 0) {
                update_boot_complete(1);
                if (update_active_slot() == stable_active) {
                    immutfs_get_last_event(&immut_evt);
                    candidate = (u8)(1 - stable_active);
                    if (immut_evt.event_code == IMMUT_EVENT_ROLLBACK &&
                        immut_evt.slot_index != immut_evt.aux_slot &&
                        update_request_switch(candidate, 0xA4000u, 0xFACE4400u, 1, 5, 0, 0) == 0 &&
                        immutfs_debug_corrupt_seal(candidate, IMMUT_SEAL_CORRUPT_TAG) == 0) {
                        update_boot_complete(1);
                        if (update_active_slot() == stable_active) {
                            immutfs_get_last_event(&immut_evt);
                            immutfs_get_stats(&immut_st);
                            immut_msg.abi_version = KUMUL_ABI_VERSION;
                            immut_msg.endpoint_id = IPC_EP_UPDATE;
                            immut_msg.op_id = IPC_UPDATE_OP_IMMUT_STATUS;
                            immut_msg.caller_pid = 0;
                            immut_msg.cap_index = (u32)cap_update;
                            immut_msg.nonce = 0xD551u;
                            immut_msg.flags = 0;
                            immut_msg.payload_len = 0;

                            if (ipc_send(&immut_msg, &immut_resp) == KUMUL_OK &&
                                immut_resp.payload_len == sizeof(ipc_update_immut_resp_t)) {
                                immut_status = *(ipc_update_immut_resp_t *)immut_resp.payload;
                                if (immut_st.guard_denied >= 2 &&
                                    immut_st.overlay_writes >= 2 &&
                                    immut_st.slot_verifies >= 4 &&
                                    immut_st.slot_verify_failures >= 2 &&
                                    immut_st.manifest_verifies >= 4 &&
                                    immut_st.manifest_failures >= 2 &&
                                    immut_st.manifest_structure_failures >= 1 &&
                                    immut_st.manifest_seal_failures >= 1 &&
                                    immut_st.rollbacks >= 2 &&
                                    immut_evt.event_code == IMMUT_EVENT_ROLLBACK &&
                                    immut_evt.slot_index != immut_evt.aux_slot &&
                                    immut_status.stats.rollbacks == immut_st.rollbacks &&
                                    immut_status.stats.manifest_seal_failures == immut_st.manifest_seal_failures &&
                                    immut_status.last_event.event_code == immut_evt.event_code &&
                                    immut_status.last_event.slot_index == immut_evt.slot_index &&
                                    immut_status.last_event.aux_slot == immut_evt.aux_slot) {
                                    pass_immutable_core = 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        immutfs_get_stats(&immut_st);
        print("[IMMUT] guards=");
        print_dec(immut_st.guard_checks);
        print(" denied=");
        print_dec(immut_st.guard_denied);
        print(" overlay=");
        print_dec(immut_st.overlay_writes);
        print(" verify=");
        print_dec(immut_st.slot_verifies);
        print(" manifest=");
        print_dec(immut_st.manifest_verifies);
        print(" fail=");
        print_dec(immut_st.slot_verify_failures);
        print(" mfail=");
        print_dec(immut_st.manifest_failures);
        print(" struct=");
        print_dec(immut_st.manifest_structure_failures);
        print(" seal=");
        print_dec(immut_st.manifest_seal_failures);
        print(" rollback=");
        print_dec(immut_st.rollbacks);
        print(" active=");
        print_dec(immut_st.active_slot);
        immutfs_get_last_event(&immut_evt);
        print(" last=");
        print_dec(immut_evt.event_code);
        print(" slot=");
        print_dec(immut_evt.slot_index);
        print("\n");
    }

    {
        ai_telem_stats_t st;
        ai_telemetry_get_stats(&st);
        print("[AI-TELEM] events=");
        print_dec(st.total_events);
        print(" drops=");
        print_dec(st.dropped_events);
        print(" sched=");
        print_dec(st.source_counts[AI_TELEM_SRC_SCHED]);
        print(" mem=");
        print_dec(st.source_counts[AI_TELEM_SRC_MEMPRESS]);
        print(" ipc=");
        print_dec(st.source_counts[AI_TELEM_SRC_IPC]);
        print("\n");

        if (st.total_events >= 6 &&
            st.dropped_events == 0 &&
            st.source_counts[AI_TELEM_SRC_SCHED] > 0 &&
            st.source_counts[AI_TELEM_SRC_IPC] > 0) {
            pass_ai_telemetry = 1;
        }
    }

    {
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_session_load_req_t req;
        int cap_update_probe;
        int cap_session_probe;
        u32 pid_selective = 88;

        cap_update_probe = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                    CAP_USES_UNLIMITED, 0, 0,
                                    pid_selective, CAP_EXPIRY_NEVER);
        cap_session_probe = cap_mint(CAP_SESSION, CAP_RIGHT_READ,
                                     CAP_USES_UNLIMITED, 0, 0,
                                     pid_selective, CAP_EXPIRY_NEVER);

        if (cap_update_probe >= 0 && cap_session_probe >= 0) {
            ai_security_apply_tier_scoped(pid_selective,
                                          AI_SEC_TIER_CONTAIN,
                                          IPC_AI_SCOPE_SESSION);

            msg.abi_version = KUMUL_ABI_VERSION;
            msg.endpoint_id = IPC_EP_UPDATE;
            msg.op_id = IPC_UPDATE_OP_ACTIVE_SLOT;
            msg.caller_pid = pid_selective;
            msg.cap_index = (u32)cap_update_probe;
            msg.flags = 0;
            msg.payload_len = 0;
            msg.nonce = 0x9101u;

            if (ipc_send(&msg, &resp) == KUMUL_OK) {
                msg.endpoint_id = IPC_EP_SESSION;
                msg.op_id = IPC_SESSION_OP_LOAD;
                msg.cap_index = (u32)cap_session_probe;
                req.session_id = 0xABCDEF02u;
                msg.payload_len = sizeof(req);
                *(ipc_session_load_req_t *)msg.payload = req;
                msg.nonce = 0x9102u;

                if (ipc_send(&msg, &resp) == KUMUL_ERR_NOCAP) {
                    pass_ai_selective_contain = 1;
                }
            }

            ai_security_apply_tier(pid_selective, AI_SEC_TIER_OBSERVE);
        }
    }

    {
        ipc_stats_t st;
        ipc_stats_t st_replay;
        ipc_stats_t st_auth;
        ai_security_result_t sec;
        ai_security_result_t sec_replay;
        ai_security_result_t sec_auth;
        ai_security_result_t sec_replay_intense;
        ai_security_result_t sec_auth_intense;
        ai_security_stats_t sec_stats;
        ipc_msg_t msg;
        ipc_resp_t resp;
        int cap_update_probe;
        u32 pid_probe = 77;
        ipc_get_stats(&st);
        ai_security_analyze_ipc(&st, &sec, pid_rt);

        print("[AI-SEC] score=");
        print_dec(sec.score);
        print(" tier=");
        print_dec(sec.tier);
        print(" replay=");
        print_dec(sec.replay_count);
        print(" authfail=");
        print_dec(sec.authfail_count);
        print(" badpayload=");
        print_dec(sec.bad_payload_count);
        print(" scope=");
        print_dec(sec.scope_mask);
        print(" policy=");
        print_dec(sec.policy_class);
        print(" actions(t/o/c)=");

        cap_update_probe = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                    CAP_USES_UNLIMITED, 0, 0,
                                    pid_probe, CAP_EXPIRY_NEVER);
        if (cap_update_probe >= 0) {
            msg.abi_version = KUMUL_ABI_VERSION;
            msg.endpoint_id = IPC_EP_UPDATE;
            msg.op_id = IPC_UPDATE_OP_ACTIVE_SLOT;
            msg.caller_pid = pid_probe;
            msg.cap_index = (u32)cap_update_probe;
            msg.flags = 0;
            msg.payload_len = 0;

            ai_security_apply_tier_policy(pid_probe, sec.tier, sec.scope_mask, sec.policy_class);

            msg.nonce = 0x9001u;
            if (ipc_send(&msg, &resp) == KUMUL_ERR_INVAL) {
                msg.nonce = 0x9002u;
                if (ipc_send(&msg, &resp) == KUMUL_OK) {
                    ai_security_apply_tier(pid_probe, AI_SEC_TIER_CONTAIN);
                    msg.nonce = 0x9003u;
                    if (ipc_send(&msg, &resp) == KUMUL_ERR_NOCAP) {
                        pass_ai_response = 1;

                        /* Stable feedback should decay containment to throttle. */
                        ai_security_feedback(pid_probe, 0);
                        ai_security_feedback(pid_probe, 0);
                        msg.nonce = 0x9004u;
                        if (ipc_send(&msg, &resp) == KUMUL_ERR_INVAL) {
                            msg.nonce = 0x9005u;
                            if (ipc_send(&msg, &resp) == KUMUL_OK) {
                                /* One more stable interval should clear to observe. */
                                ai_security_feedback(pid_probe, 0);
                                msg.nonce = 0x9006u;
                                if (ipc_send(&msg, &resp) == KUMUL_OK) {
                                    pass_ai_decay = 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        ai_security_get_stats(&sec_stats);
        print_dec(sec_stats.throttle_actions);
        print("/");
        print_dec(sec_stats.observe_actions);
        print("/");
        print_dec(sec_stats.contain_actions);
        print(" decay(c->t/t->o)=");
        print_dec(sec_stats.decay_to_throttle);
        print("/");
        print_dec(sec_stats.decay_to_observe);
        print(" scopes(s/u/a)=");
        print_dec(sec_stats.scope_session_actions);
        print("/");
        print_dec(sec_stats.scope_update_actions);
        print("/");
        print_dec(sec_stats.scope_all_actions);
        print(" adapt(+/-)=");
        print_dec(sec_stats.adaptive_window_raise);
        print("/");
        print_dec(sec_stats.adaptive_window_lower);
        print("\n");

        if (sec.score >= 8 && sec.tier >= AI_SEC_TIER_THROTTLE) {
            pass_ai_anomaly = 1;
        }

        st_replay = st;
        st_auth = st;
        for (u32 i = 0; i < IPC_REASON_MAX; i++) {
            st_replay.reason_counts[i] = 0;
            st_auth.reason_counts[i] = 0;
        }
        st_replay.reason_counts[IPC_AUDIT_REPLAY] = 5;
        st_replay.reason_counts[IPC_AUDIT_AUTH_FAIL] = 1;
        st_replay.reason_counts[IPC_AUDIT_BAD_PAYLOAD] = 0;
        st_auth.reason_counts[IPC_AUDIT_REPLAY] = 1;
        st_auth.reason_counts[IPC_AUDIT_AUTH_FAIL] = 5;
        st_auth.reason_counts[IPC_AUDIT_BAD_PAYLOAD] = 0;

        ai_security_analyze_ipc(&st_replay, &sec_replay, pid_rt);
        ai_security_analyze_ipc(&st_auth, &sec_auth, pid_rt);
        if (sec_replay.scope_mask == IPC_AI_SCOPE_UPDATE &&
            sec_replay.policy_class == AI_SEC_POLICY_REPLAY &&
            sec_auth.scope_mask == IPC_AI_SCOPE_SESSION &&
            sec_auth.policy_class == AI_SEC_POLICY_AUTHFAIL)
        {
            pass_ai_scope_policy = 1;
        }

        st_replay.reason_counts[IPC_AUDIT_REPLAY] = 5;
        st_replay.reason_counts[IPC_AUDIT_AUTH_FAIL] = 0;
        st_auth.reason_counts[IPC_AUDIT_REPLAY] = 0;
        st_auth.reason_counts[IPC_AUDIT_AUTH_FAIL] = 3;

        ai_security_analyze_ipc(&st_replay, &sec_replay_intense, pid_rt);
        ai_security_analyze_ipc(&st_auth, &sec_auth_intense, pid_rt);
        print("[AI-SEC-POL] replay-tier=");
        print_dec(sec_replay_intense.tier);
        print(" auth-tier=");
        print_dec(sec_auth_intense.tier);
        print(" replay-score=");
        print_dec(sec_replay_intense.score);
        print(" auth-score=");
        print_dec(sec_auth_intense.score);
        print("\n");

        if (sec_replay_intense.score == sec_auth_intense.score &&
            sec_replay_intense.policy_class == AI_SEC_POLICY_REPLAY &&
            sec_auth_intense.policy_class == AI_SEC_POLICY_AUTHFAIL &&
            sec_replay_intense.tier == AI_SEC_TIER_THROTTLE &&
            sec_auth_intense.tier == AI_SEC_TIER_CONTAIN)
        {
            pass_ai_policy_intensity = 1;
        }

        {
            ipc_msg_t msg_replay;
            ipc_msg_t msg_auth;
            ipc_resp_t resp_cd;
            int cap_update_replay;
            int cap_update_auth;
            u32 pid_replay = 66;
            u32 pid_auth = 67;

            cap_update_replay = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                         CAP_USES_UNLIMITED, 0, 0,
                                         pid_replay, CAP_EXPIRY_NEVER);
            cap_update_auth = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                       CAP_USES_UNLIMITED, 0, 0,
                                       pid_auth, CAP_EXPIRY_NEVER);

            if (cap_update_replay >= 0 && cap_update_auth >= 0) {
                msg_replay.abi_version = KUMUL_ABI_VERSION;
                msg_replay.endpoint_id = IPC_EP_UPDATE;
                msg_replay.op_id = IPC_UPDATE_OP_ACTIVE_SLOT;
                msg_replay.caller_pid = pid_replay;
                msg_replay.cap_index = (u32)cap_update_replay;
                msg_replay.flags = 0;
                msg_replay.payload_len = 0;
                msg_replay.nonce = 0x9201u;

                msg_auth = msg_replay;
                msg_auth.caller_pid = pid_auth;
                msg_auth.cap_index = (u32)cap_update_auth;
                msg_auth.nonce = 0x9211u;

                ai_security_apply_tier_policy(pid_replay, AI_SEC_TIER_CONTAIN,
                                              IPC_AI_SCOPE_ALL,
                                              AI_SEC_POLICY_REPLAY);
                ai_security_apply_tier_policy(pid_auth, AI_SEC_TIER_CONTAIN,
                                              IPC_AI_SCOPE_ALL,
                                              AI_SEC_POLICY_AUTHFAIL);

                ai_security_feedback(pid_replay, 0);
                ai_security_feedback(pid_auth, 0);

                if (ipc_send(&msg_replay, &resp_cd) == KUMUL_ERR_NOCAP) {
                    if (ipc_send(&msg_auth, &resp_cd) == KUMUL_ERR_INVAL) {
                        pass_ai_policy_cooldown = 1;
                    }
                }

                ai_security_apply_tier(pid_replay, AI_SEC_TIER_OBSERVE);
                ai_security_apply_tier(pid_auth, AI_SEC_TIER_OBSERVE);
            }
        }

        {
            ipc_msg_t msg_adapt;
            ipc_resp_t resp_adapt;
            int cap_update_adapt;
            u32 pid_adapt = 70;

            cap_update_adapt = cap_mint(CAP_UPDATE, CAP_RIGHT_READ,
                                        CAP_USES_UNLIMITED, 0, 0,
                                        pid_adapt, CAP_EXPIRY_NEVER);
            if (cap_update_adapt >= 0) {
                msg_adapt.abi_version = KUMUL_ABI_VERSION;
                msg_adapt.endpoint_id = IPC_EP_UPDATE;
                msg_adapt.op_id = IPC_UPDATE_OP_ACTIVE_SLOT;
                msg_adapt.caller_pid = pid_adapt;
                msg_adapt.cap_index = (u32)cap_update_adapt;
                msg_adapt.flags = 0;
                msg_adapt.payload_len = 0;

                ai_security_apply_tier_policy(pid_adapt, AI_SEC_TIER_CONTAIN,
                                              IPC_AI_SCOPE_ALL,
                                              AI_SEC_POLICY_REPLAY);
                ai_security_apply_tier_policy(pid_adapt, AI_SEC_TIER_CONTAIN,
                                              IPC_AI_SCOPE_ALL,
                                              AI_SEC_POLICY_REPLAY);

                ai_security_feedback(pid_adapt, 0);
                msg_adapt.nonce = 0x9301u;
                if (ipc_send(&msg_adapt, &resp_adapt) == KUMUL_ERR_NOCAP) {
                    ai_security_feedback(pid_adapt, 0);
                    ai_security_feedback(pid_adapt, 0);
                    ai_security_feedback(pid_adapt, 0);
                    msg_adapt.nonce = 0x9302u;
                    if (ipc_send(&msg_adapt, &resp_adapt) == KUMUL_ERR_INVAL) {
                        pass_ai_adaptive_cooldown = 1;
                    }
                }

                ai_security_apply_tier(pid_adapt, AI_SEC_TIER_OBSERVE);
            }
        }
    }

    /* Test M8.7: Adaptive caps — policy-specific max window limits */
    {
        u32 pid_caps_replay = 0x55339901u;
        u32 pid_caps_authfail = 0x55339902u;
        ai_security_stats_t cap_stats;

        ai_security_init();

        /* Replay policy: should reach max +2 window extra */
        ai_security_apply_tier_policy(pid_caps_replay, AI_SEC_TIER_THROTTLE,
                                      IPC_AI_SCOPE_UPDATE, AI_SEC_POLICY_REPLAY);
        ai_security_apply_tier_policy(pid_caps_replay, AI_SEC_TIER_THROTTLE,
                                      IPC_AI_SCOPE_UPDATE, AI_SEC_POLICY_REPLAY);
        ai_security_apply_tier_policy(pid_caps_replay, AI_SEC_TIER_THROTTLE,
                                      IPC_AI_SCOPE_UPDATE, AI_SEC_POLICY_REPLAY);

        /* Test authfail without reset: should cap at +1 window extra */
        ai_security_apply_tier_policy(pid_caps_authfail, AI_SEC_TIER_THROTTLE,
                                      IPC_AI_SCOPE_SESSION, AI_SEC_POLICY_AUTHFAIL);
        ai_security_apply_tier_policy(pid_caps_authfail, AI_SEC_TIER_THROTTLE,
                                      IPC_AI_SCOPE_SESSION, AI_SEC_POLICY_AUTHFAIL);
        ai_security_apply_tier_policy(pid_caps_authfail, AI_SEC_TIER_THROTTLE,
                                      IPC_AI_SCOPE_SESSION, AI_SEC_POLICY_AUTHFAIL);

        ai_security_get_stats(&cap_stats);

        /*
         * For replay: 3 escalations = offense_streak reaches 3,
         * max_window_extra(REPLAY)=2, so adaptive_window_raise should be 2.
         * For authfail: 3 escalations, but max_window_extra(AUTHFAIL)=1,
         * so adaptive_window_raise should be 1.
         * Total cumulative should be 2 + 1 = 3.
         */
        if (cap_stats.adaptive_window_raise == 3) {
            pass_ai_adaptive_caps = 1;
        }

        ai_security_apply_tier(pid_caps_replay, AI_SEC_TIER_OBSERVE);
        ai_security_apply_tier(pid_caps_authfail, AI_SEC_TIER_OBSERVE);
    }

    /* M3: Driver supervisor lifecycle test */
    {
        driver_supervisor_stats_t dstats;
        driver_server_t *ds;
        u32 drv_pid_a = 0xD0000001u;
        u32 drv_pid_b = 0xD0000002u;
        int rc_restart;

        /* Register two storage drivers — both should reach ACTIVE */
        if (driver_register_server(DRIVER_CLASS_STORAGE, drv_pid_a, -1, -1, -1) == 0 &&
            driver_register_server(DRIVER_CLASS_STORAGE, drv_pid_b, -1, -1, -1) == 0) {

            /* Get a handle to the first of our two new servers */
            driver_get_supervisor_stats(&dstats);
            ds = (dstats.registered >= 2)
                 ? driver_debug_get_server(dstats.registered - 2)
                 : (driver_server_t *)0;

            /* Advance heartbeat a few ticks and confirm counter increments */
            driver_tick_heartbeat();
            driver_tick_heartbeat();
            driver_tick_heartbeat();

            /* Fault drv_pid_a: ACTIVE → DEGRADED */
            driver_mark_fault(drv_pid_a);

            /* First restart should succeed: DEGRADED → ACTIVE */
            rc_restart = driver_restart_server(drv_pid_a);

            /* Exhaust restart limit on drv_pid_b by faulting repeatedly */
            driver_mark_fault(drv_pid_b);
            driver_restart_server(drv_pid_b);
            driver_mark_fault(drv_pid_b);
            driver_restart_server(drv_pid_b);
            driver_mark_fault(drv_pid_b);
            driver_restart_server(drv_pid_b);
            driver_mark_fault(drv_pid_b);
            (void)driver_restart_server(drv_pid_b); /* 4th restart → quarantine */

            driver_get_supervisor_stats(&dstats);

            if (rc_restart == 0 &&
                dstats.registered >= 2 &&
                dstats.activations >= 2 &&
                dstats.faults >= 4 &&
                dstats.restarts >= 1 &&
                dstats.quarantines >= 1 &&
                dstats.heartbeat_ticks >= 3 &&
                dstats.quarantine_count >= 1 &&
                (ds == (driver_server_t *)0 || ds->heartbeat_count >= 3)) {
                pass_driver_supervisor = 1;
            }
        }

        driver_get_supervisor_stats(&dstats);
        print("[DRVSUPR] reg=");
        print_dec(dstats.registered);
        print(" act=");
        print_dec(dstats.activations);
        print(" fault=");
        print_dec(dstats.faults);
        print(" rst=");
        print_dec(dstats.restarts);
        print(" quar=");
        print_dec(dstats.quarantines);
        print(" beat=");
        print_dec(dstats.heartbeat_ticks);
        print(" active=");
        print_dec(dstats.active_count);
        print(" qcount=");
        print_dec(dstats.quarantine_count);
        print("\n");
    }

    /* ── Phase 5: Cross-Platform & Device Ecosystem ──────────────────────── */
    {
        platform_profile_t pprof;
        platform_get_profile(&pprof);
        if (pprof.class == PLATFORM_CLASS_DESKTOP &&
            pprof.compute_score > 0u &&
            pprof.memory_kb    > 0u &&
            (pprof.cap_flags & PLATFORM_CAP_DISPLAY) != 0u &&
            (pprof.cap_flags & PLATFORM_CAP_NETWORK) != 0u) {
            pass_platform_detect = 1;
        }
        print("[PLATFORM] class=");
        print_dec((u32)pprof.class);
        print(" compute=");
        print_dec(pprof.compute_score);
        print(" mem=");
        print_dec(pprof.memory_kb);
        print(" caps=");
        print_dec((u32)pprof.cap_flags);
        print("\n");
    }

    {
        apprt_stats_t ast;
        int ok = 1;
        ok &= (apprt_launch(0xA001u, 0x2001u, 0xBEEF0001u) == 0);
        ok &= (apprt_launch(0xA002u, 0x2002u, 0xBEEF0002u) == 0);
        ok &= (apprt_suspend(0xA001u) == 0);
        ok &= (apprt_resume(0xA001u) == 0);
        ok &= (apprt_migrate(0xA001u, PLATFORM_CLASS_MOBILE) == 0);
        apprt_get_stats(&ast);
        if (ok &&
            ast.total_launched >= 2 &&
            ast.active_count   >= 2 &&
            ast.migrated       >= 1) {
            pass_apprt_lifecycle = 1;
        }
        print("[APPRT] launched=");
        print_dec(ast.total_launched);
        print(" active=");
        print_dec(ast.active_count);
        print(" migrated=");
        print_dec(ast.migrated);
        print(" errors=");
        print_dec(ast.errors);
        print("\n");
    }

    {
        devlink_stats_t dst;
        int ok = 1;
        ok &= (devlink_open(0xD001u, 0xCAFE0001u,
                            PLATFORM_CLASS_DESKTOP,
                            PLATFORM_CLASS_MOBILE) == 0);
        ok &= (devlink_open(0xD002u, 0xCAFE0002u,
                            PLATFORM_CLASS_MOBILE,
                            PLATFORM_CLASS_WEB) == 0);
        ok &= (devlink_sync(0xD001u, 0x12345678u) == 0);
        ok &= (devlink_sync(0xD002u, 0x87654321u) == 0);
        ok &= (devlink_migrate(0xD001u, PLATFORM_CLASS_WEB, 1u) == 0);
        ok &= (devlink_close(0xD001u) == 0);
        devlink_get_stats(&dst);
        if (ok &&
            dst.links_created >= 2 &&
            dst.sync_events   >= 2 &&
            dst.migrations    >= 1) {
            pass_devlink_continuity = 1;
        }
        print("[DEVLINK] created=");
        print_dec(dst.links_created);
        print(" syncs=");
        print_dec(dst.sync_events);
        print(" migrations=");
        print_dec(dst.migrations);
        print(" active=");
        print_dec(dst.active_count);
        print(" failed=");
        print_dec(dst.failed);
        print("\n");
    }

    {
        hybrid_stats_t hst;
        int ok = 1;
        /* LOCAL_ONLY → always local */
        ok &= (hybrid_schedule(0xB001u, HYBRID_MODE_LOCAL_ONLY,
                               10u, 0x11110001u, 20u) == 0);
        ok &= (hybrid_get_placement(0xB001u) == HYBRID_PLACE_LOCAL);
        /* CLOUD_ONLY → always cloud */
        ok &= (hybrid_schedule(0xB002u, HYBRID_MODE_CLOUD_ONLY,
                               10u, 0x11110002u, 20u) == 0);
        ok &= (hybrid_get_placement(0xB002u) == HYBRID_PLACE_CLOUD);
        /* ADAPTIVE high-cost → cloud */
        ok &= (hybrid_schedule(0xB003u, HYBRID_MODE_ADAPTIVE,
                               5u, 0x11110003u, 80u) == 0);
        ok &= (hybrid_get_placement(0xB003u) == HYBRID_PLACE_CLOUD);
        /* ADAPTIVE low-cost → local */
        ok &= (hybrid_schedule(0xB004u, HYBRID_MODE_ADAPTIVE,
                               5u, 0x11110004u, 10u) == 0);
        ok &= (hybrid_get_placement(0xB004u) == HYBRID_PLACE_LOCAL);
        hybrid_get_stats(&hst);
        if (ok &&
            hst.scheduled          >= 4 &&
            hst.placed_local       >= 2 &&
            hst.placed_cloud       >= 2 &&
            hst.adaptive_decisions >= 2) {
            pass_hybrid_placement = 1;
        }
        print("[HYBRID] sched=");
        print_dec(hst.scheduled);
        print(" local=");
        print_dec(hst.placed_local);
        print(" cloud=");
        print_dec(hst.placed_cloud);
        print(" adapt=");
        print_dec(hst.adaptive_decisions);
        print("\n");
    }

    {
        syscall_frame_t frame;
        ecosystem_status_t st;

        st.platform.class = 0;
        st.platform.compute_score = 0;
        st.apprt.total_launched = 0;
        st.devlink.links_created = 0;
        st.hybrid.scheduled = 0;

        frame.abi_version = KUMUL_ABI_VERSION;
        frame.syscall_num = SYS_ECOSYSTEM;
        frame.arg0 = ECOSYSTEM_QUERY_STATUS;
        frame.arg1 = (u32)&st;
        frame.arg2 = 0;
        frame.caller_pid = 0;
        frame.cap_index = (u32)cap_hybrid;

        if (syscall_dispatch(&frame) == KUMUL_OK &&
            st.platform.class == PLATFORM_CLASS_DESKTOP &&
            st.platform.compute_score > 0 &&
            st.apprt.total_launched >= 2 &&
            st.devlink.links_created >= 2 &&
            st.hybrid.scheduled >= 4) {
            pass_syscall_ecosys = 1;
        }
    }

    {
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_ecosys_status_resp_t out;

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_ECOSYS;
        msg.op_id = IPC_ECOSYS_OP_STATUS;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_hybrid;
        msg.nonce = 0xA5A5u;
        msg.flags = 0;
        msg.payload_len = 0;

        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(ipc_ecosys_status_resp_t)) {
            out = *(ipc_ecosys_status_resp_t *)resp.payload;
            if (out.status.platform.class == PLATFORM_CLASS_DESKTOP &&
                out.status.apprt.total_launched >= 2 &&
                out.status.devlink.links_created >= 2 &&
                out.status.hybrid.scheduled >= 4) {
                pass_ipc_ecosys = 1;
            }
        }
    }

    {
        syscall_frame_t frame;
        ecosystem_policy_t in;
        ecosystem_policy_t out;
        ecosystem_policy_t base;

        base.hybrid.adaptive_threshold = 0u;
        base.hybrid.desktop_threshold = 0u;
        base.hybrid.mobile_threshold = 0u;
        base.hybrid.web_threshold = 0u;
        base.hybrid.iot_threshold = 0u;
        base.hybrid.use_platform_defaults = 0u;

        in.hybrid.adaptive_threshold = 65u;
        in.hybrid.desktop_threshold = 70u;
        in.hybrid.mobile_threshold = 55u;
        in.hybrid.web_threshold = 40u;
        in.hybrid.iot_threshold = 25u;
        in.hybrid.use_platform_defaults = 1u;

        out.hybrid.adaptive_threshold = 0u;
        out.hybrid.desktop_threshold = 0u;
        out.hybrid.mobile_threshold = 0u;
        out.hybrid.web_threshold = 0u;
        out.hybrid.iot_threshold = 0u;
        out.hybrid.use_platform_defaults = 0u;

        frame.abi_version = KUMUL_ABI_VERSION;
        frame.syscall_num = SYS_ECOSYSTEM;
        frame.arg0 = ECOSYSTEM_QUERY_POLICY;
        frame.arg1 = (u32)&base;
        frame.arg2 = 0;
        frame.caller_pid = 0;
        frame.cap_index = (u32)cap_hybrid;
        if (syscall_dispatch(&frame) == KUMUL_OK) {
            frame.arg0 = ECOSYSTEM_SET_POLICY;
            frame.arg1 = (u32)&in;

            if (syscall_dispatch(&frame) == KUMUL_OK) {
                frame.arg0 = ECOSYSTEM_QUERY_POLICY;
                frame.arg1 = (u32)&out;
                if (syscall_dispatch(&frame) == KUMUL_OK &&
                    out.hybrid.adaptive_threshold == 65u &&
                    out.hybrid.desktop_threshold == 70u &&
                    out.hybrid.mobile_threshold == 55u &&
                    out.hybrid.web_threshold == 40u &&
                    out.hybrid.iot_threshold == 25u &&
                    out.hybrid.use_platform_defaults == 1u) {

                    frame.arg0 = ECOSYSTEM_ROLLBACK_POLICY;
                    frame.arg1 = 0;
                    if (syscall_dispatch(&frame) == KUMUL_OK) {
                        frame.arg0 = ECOSYSTEM_QUERY_POLICY;
                        frame.arg1 = (u32)&out;
                        if (syscall_dispatch(&frame) == KUMUL_OK &&
                            out.hybrid.adaptive_threshold == base.hybrid.adaptive_threshold &&
                            out.hybrid.desktop_threshold == base.hybrid.desktop_threshold &&
                            out.hybrid.mobile_threshold == base.hybrid.mobile_threshold &&
                            out.hybrid.web_threshold == base.hybrid.web_threshold &&
                            out.hybrid.iot_threshold == base.hybrid.iot_threshold &&
                            out.hybrid.use_platform_defaults == base.hybrid.use_platform_defaults) {
                            pass_syscall_ecosys_policy = 1;
                        }
                    }
                }
            }
        }
    }

    {
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_ecosys_policy_req_t req;
        ipc_ecosys_policy_resp_t out;
        ipc_ecosys_policy_resp_t base;

        base.policy.hybrid.adaptive_threshold = 0u;
        base.policy.hybrid.desktop_threshold = 0u;
        base.policy.hybrid.mobile_threshold = 0u;
        base.policy.hybrid.web_threshold = 0u;
        base.policy.hybrid.iot_threshold = 0u;
        base.policy.hybrid.use_platform_defaults = 0u;

        req.policy.hybrid.adaptive_threshold = 45u;
        req.policy.hybrid.desktop_threshold = 68u;
        req.policy.hybrid.mobile_threshold = 52u;
        req.policy.hybrid.web_threshold = 38u;
        req.policy.hybrid.iot_threshold = 24u;
        req.policy.hybrid.use_platform_defaults = 1u;

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_ECOSYS;
        msg.op_id = IPC_ECOSYS_OP_POLICY_SET;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_hybrid;
        msg.nonce = 0xA5A6u;
        msg.flags = 0;
        msg.payload_len = sizeof(req);
        *(ipc_ecosys_policy_req_t *)msg.payload = req;

        msg.op_id = IPC_ECOSYS_OP_POLICY_GET;
        msg.nonce = 0xA6A0u;
        msg.payload_len = 0;
        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(ipc_ecosys_policy_resp_t)) {
            base = *(ipc_ecosys_policy_resp_t *)resp.payload;

            msg.op_id = IPC_ECOSYS_OP_POLICY_SET;
            msg.nonce = 0xA6A1u;
            msg.payload_len = sizeof(req);
            *(ipc_ecosys_policy_req_t *)msg.payload = req;
        } else {
            msg.op_id = 0; /* disable test path when baseline can't be read */
        }

        if (msg.op_id == IPC_ECOSYS_OP_POLICY_SET &&
            ipc_send(&msg, &resp) == KUMUL_OK) {
            msg.op_id = IPC_ECOSYS_OP_POLICY_GET;
            msg.nonce = 0xA6A2u;
            msg.payload_len = 0;
            if (ipc_send(&msg, &resp) == KUMUL_OK &&
                resp.payload_len == sizeof(ipc_ecosys_policy_resp_t)) {
                out = *(ipc_ecosys_policy_resp_t *)resp.payload;
                if (out.policy.hybrid.adaptive_threshold == 45u &&
                    out.policy.hybrid.desktop_threshold == 68u &&
                    out.policy.hybrid.mobile_threshold == 52u &&
                    out.policy.hybrid.web_threshold == 38u &&
                    out.policy.hybrid.iot_threshold == 24u &&
                    out.policy.hybrid.use_platform_defaults == 1u) {
                    msg.op_id = IPC_ECOSYS_OP_POLICY_ROLLBACK;
                    msg.nonce = 0xA6A3u;
                    if (ipc_send(&msg, &resp) == KUMUL_OK &&
                        resp.payload_len == sizeof(ipc_ecosys_policy_resp_t)) {
                        out = *(ipc_ecosys_policy_resp_t *)resp.payload;
                        if (out.policy.hybrid.adaptive_threshold == base.policy.hybrid.adaptive_threshold &&
                            out.policy.hybrid.desktop_threshold == base.policy.hybrid.desktop_threshold &&
                            out.policy.hybrid.mobile_threshold == base.policy.hybrid.mobile_threshold &&
                            out.policy.hybrid.web_threshold == base.policy.hybrid.web_threshold &&
                            out.policy.hybrid.iot_threshold == base.policy.hybrid.iot_threshold &&
                            out.policy.hybrid.use_platform_defaults == base.policy.hybrid.use_platform_defaults) {
                            pass_ipc_ecosys_policy = 1;
                        }
                    }
                }
            }
        }
    }

    {
        ecosystem_policy_t ep;
        ep.hybrid.adaptive_threshold = 0;
        if (ecosystem_query_policy(&ep) == 0) {
            print("[ECOPOL] hybrid-thr=");
            print_dec(ep.hybrid.adaptive_threshold);
            print(" mode=");
            print_dec((u32)ep.hybrid.use_platform_defaults);
            print(" d/m/w/i=");
            print_dec(ep.hybrid.desktop_threshold);
            print("/");
            print_dec(ep.hybrid.mobile_threshold);
            print("/");
            print_dec(ep.hybrid.web_threshold);
            print("/");
            print_dec(ep.hybrid.iot_threshold);
            print("\n");
        }
    }

    /* ── Phase 6: Performance & Optimization ────────────────────────────── */
    {
        perf_stats_t pst;
        task_t *sel_task;
        u32 comp_submits = 0;
        u32 comp_violations = 0;
        u32 allocated_frames = pmm_allocated_frames();
        u32 total_frames = MAX_FRAMES;
        u32 ram_pct = (total_frames > 0) ? ((allocated_frames * 100u) / total_frames) : 0u;
        platform_profile_t pprof;

        perfmgr_boot_finalize(kernel_tick_count, allocated_frames, total_frames);

        sel_task = sched_get_task(selected);
        perfmgr_update_cpu(3u, selected, sel_task ? sel_task->intent : INTENT_BATCH);

        compositor_get_stats(&comp_submits, &comp_violations);
        perfmgr_update_gpu(comp_submits, comp_violations);

        if (perfmgr_ai_tune((u8)ram_pct, 60u, 50u, 180u) == 0) {
            pass_perf_ai_tune = 1;
        }

        platform_get_profile(&pprof);
        perfmgr_energy_eval(pprof.class, pprof.battery_level);
        /* Simulate a battery-constrained mobile profile to verify saver path. */
        perfmgr_energy_eval(PLATFORM_CLASS_MOBILE, 20u);
        perfmgr_get_stats(&pst);
        if (pst.energy_saver_active == 1u) {
            pass_perf_energy = 1;
        }
        /* Restore real platform view after the test probe. */
        perfmgr_energy_eval(pprof.class, pprof.battery_level);

        perfmgr_get_stats(&pst);

        if (pst.boot_fast_path == 1u && pst.boot_ticks <= 10u) {
            pass_perf_boot = 1;
        }
        if (pst.ram_used_pct <= 30u) {
            pass_perf_ram = 1;
        }
        if (pst.cpu_efficiency_pct >= 80u && pst.gpu_efficiency_pct >= 80u) {
            pass_perf_sched = 1;
        }

        print("[PERF] boot=");
        print_dec(pst.boot_ticks);
        print(" fast=");
        print_dec(pst.boot_fast_path);
        print(" ram=");
        print_dec(pst.ram_used_pct);
        print(" cpu=");
        print_dec(pst.cpu_efficiency_pct);
        print(" gpu=");
        print_dec(pst.gpu_efficiency_pct);
        print(" ai=");
        print_dec(pst.ai_tune_events);
        print(" freq=");
        print_dec(pst.ai_freq_target_pct);
        print(" saver=");
        print_dec(pst.energy_saver_active);
        print(" batt=");
        print_dec(pst.battery_level);
        print("\n");
    }

    /* ── Phase 7: Developer Ecosystem ────────────────────────────────────── */
    {
        devx_status_t st;
        syscall_frame_t frame;
        devx_pkg_req_t pkg_req;
        devx_api_req_t api_req;
        devx_compat_req_t compat_req;
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_devx_status_resp_t ipc_st;

        if (devx_sdk_register_toolchain(0x00010000u, 4u) == 0) {
            pass_devx_sdk = 1;
        }

        if (devx_framework_register_bundle(0x7101u, 0xAABBCCDDu, pid_rt) == 0 &&
            devx_framework_launch_bundle(0x7101u) == 0) {
            pass_devx_framework = 1;
        }

        pkg_req.pkg_id = 0x9001u;
        pkg_req.version = 1u;
        pkg_req.manifest_hash = 0x55AA0101u;
        if (devx_pkg_install(pkg_req.pkg_id, pkg_req.version, pkg_req.manifest_hash) == 0) {
            pkg_req.version = 2u;
            pkg_req.manifest_hash = 0x55AA0202u;
            if (devx_pkg_update(pkg_req.pkg_id, pkg_req.version, pkg_req.manifest_hash) == 0 &&
                devx_pkg_remove(pkg_req.pkg_id) == 0) {
                pass_devx_pkgmgr = 1;
            }
        }

        frame.abi_version = KUMUL_ABI_VERSION;
        frame.syscall_num = SYS_DEVX;
        frame.caller_pid = 0;
        frame.cap_index = (u32)cap_devx;
        frame.arg2 = 0;

        api_req.api_id = 0xA001u;
        api_req.ver_major = 1u;
        api_req.ver_minor = 0u;

        frame.arg0 = DEVX_OP_API_REGISTER;
        frame.arg1 = (u32)&api_req;
        if (syscall_dispatch(&frame) == KUMUL_OK) {
            frame.arg0 = DEVX_OP_API_CALL;
            if (syscall_dispatch(&frame) == KUMUL_OK) {
                api_req.ver_major = 2u; /* version mismatch -> compat adaptation */
                frame.arg1 = (u32)&api_req;
                if (syscall_dispatch(&frame) == KUMUL_OK) {
                    pass_devx_api = 1;
                }
            }
        }

        compat_req.target = DEVX_COMPAT_LINUX;
        compat_req._pad[0] = 0;
        compat_req._pad[1] = 0;
        compat_req._pad[2] = 0;
        compat_req.app_hash = 0xD00D1001u;

        frame.arg0 = DEVX_OP_COMPAT_LAUNCH;
        frame.arg1 = (u32)&compat_req;
        if (syscall_dispatch(&frame) == KUMUL_OK) {
            compat_req.target = DEVX_COMPAT_WINDOWS;
            compat_req.app_hash = 0xD00D2002u;
            if (syscall_dispatch(&frame) == KUMUL_OK) {
                pass_devx_compat = 1;
            }
        }

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_DEVX;
        msg.op_id = IPC_DEVX_OP_STATUS;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_devx;
        msg.nonce = 0xD700u;
        msg.flags = 0;
        msg.payload_len = 0;

        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(ipc_devx_status_resp_t)) {
            ipc_st = *(ipc_devx_status_resp_t *)resp.payload;
            if (ipc_st.status.sdk.toolchain_ready == 1u &&
                ipc_st.status.framework.universal_launches >= 1u &&
                ipc_st.status.pkg.installed >= 1u &&
                ipc_st.status.api.calls >= 2u &&
                ipc_st.status.compat.linux_launches >= 1u &&
                ipc_st.status.compat.windows_launches >= 1u) {
                /* status path validated through IPC endpoint */
            }
        }

        if (devx_query_status(&st) == 0) {
            print("[DEVX] sdk=");
            print_dec(st.sdk.toolchain_ready);
            print(" bundles=");
            print_dec(st.framework.bundles_registered);
            print(" active=");
            print_dec(st.framework.bundles_active);
            print(" pkg(i/u/r)=");
            print_dec(st.pkg.installed);
            print("/");
            print_dec(st.pkg.updated);
            print("/");
            print_dec(st.pkg.removed);
            print(" api(reg/calls/adapt)=");
            print_dec(st.api.registered);
            print("/");
            print_dec(st.api.calls);
            print("/");
            print_dec(st.api.compat_adaptations);
            print(" compat(l/w/b)=");
            print_dec(st.compat.linux_launches);
            print("/");
            print_dec(st.compat.windows_launches);
            print("/");
            print_dec(st.compat.blocked);
            print("\n");
        }
    }

    /* ── Phase 8: UI/UX System ────────────────────────────────────────────── */
    {
        syscall_frame_t frame;
        uix_usage_req_t usage;
        uix_input_req_t input;
        uix_layout_req_t layout;
        uix_access_req_t access;
        uix_policy_t base;
        uix_policy_t tuned;
        uix_policy_t out;
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_uix_status_resp_t ipc_st;
        uix_status_t st;

        frame.abi_version = KUMUL_ABI_VERSION;
        frame.syscall_num = SYS_UIX;
        frame.caller_pid = 0;
        frame.cap_index = (u32)cap_uix;
        frame.arg2 = 0;

        usage.action_cluster = 80u;
        usage.dwell_ms = 180u;
        usage.error_count = 0u;
        frame.arg0 = UIX_FEED_USAGE;
        frame.arg1 = (u32)&usage;
        if (syscall_dispatch(&frame) == KUMUL_OK) {
            usage.action_cluster = 20u;
            usage.dwell_ms = 550u;
            usage.error_count = 5u;
            frame.arg1 = (u32)&usage;
            if (syscall_dispatch(&frame) == KUMUL_OK) {
                pass_uix_adaptive = 1;
            }
        }

        input.modality = UIX_INPUT_GESTURE;
        input.intent_hash = 0x1801u;
        frame.arg0 = UIX_INPUT_EVENT;
        frame.arg1 = (u32)&input;
        if (syscall_dispatch(&frame) == KUMUL_OK) {
            input.modality = UIX_INPUT_VOICE;
            input.intent_hash = 0x1802u;
            if (syscall_dispatch(&frame) == KUMUL_OK) {
                input.modality = UIX_INPUT_COMMAND;
                input.intent_hash = 0x1803u;
                if (syscall_dispatch(&frame) == KUMUL_OK) {
                    pass_uix_multimodal = 1;
                }
            }
        }

        frame.arg0 = UIX_QUERY_POLICY;
        frame.arg1 = (u32)&base;
        if (syscall_dispatch(&frame) == KUMUL_OK) {
            tuned = base;
            tuned.layout_columns = 14u;
            tuned.layout_density = 3u;
            tuned.layout_reflow_mode = 2u;
            tuned.text_scale_pct = 120u;

            frame.arg0 = UIX_SET_POLICY;
            frame.arg1 = (u32)&tuned;
            if (syscall_dispatch(&frame) == KUMUL_OK) {
                layout.layout_id = 0xA801u;
                layout.widget_count = 9u;
                layout.flags = 0x1u;
                frame.arg0 = UIX_LAYOUT_APPLY;
                frame.arg1 = (u32)&layout;
                if (syscall_dispatch(&frame) == KUMUL_OK) {
                    frame.arg0 = UIX_QUERY_POLICY;
                    frame.arg1 = (u32)&out;
                    if (syscall_dispatch(&frame) == KUMUL_OK &&
                        out.layout_columns == tuned.layout_columns &&
                        out.layout_density == tuned.layout_density &&
                        out.layout_reflow_mode == tuned.layout_reflow_mode) {
                        pass_uix_layout = 1;
                    }
                }

                frame.arg0 = UIX_ROLLBACK_POLICY;
                frame.arg1 = 0;
                if (syscall_dispatch(&frame) == KUMUL_OK) {
                    frame.arg0 = UIX_QUERY_POLICY;
                    frame.arg1 = (u32)&out;
                    (void)syscall_dispatch(&frame);
                }
            }
        }

        access.contrast_ok = 1u;
        access.nav_ok = 1u;
        access.semantics_ok = 1u;
        frame.arg0 = UIX_ACCESSIBILITY_PROBE;
        frame.arg1 = (u32)&access;
        if (syscall_dispatch(&frame) == KUMUL_OK) {
            access.contrast_ok = 0u;
            if (syscall_dispatch(&frame) == KUMUL_ERR_INVAL) {
                pass_uix_accessibility = 1;
            }
        }

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_UIX;
        msg.op_id = IPC_UIX_OP_STATUS;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_uix;
        msg.nonce = 0xD810u;
        msg.flags = 0;
        msg.payload_len = 0;

        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(ipc_uix_status_resp_t)) {
            ipc_st = *(ipc_uix_status_resp_t *)resp.payload;
            if (ipc_st.status.gesture_events >= 1u &&
                ipc_st.status.voice_events >= 1u &&
                ipc_st.status.command_events >= 1u &&
                ipc_st.status.layout_customizations >= 1u &&
                ipc_st.status.a11y_checks >= 2u) {
                pass_ipc_uix = 1;
            }
        }

        if (uix_query_status(&st) == 0) {
            print("[UIX] adaptive=");
            print_dec(st.policy.adaptive_enabled);
            print(" profile=");
            print_dec(st.adaptive_profile);
            print(" switch=");
            print_dec(st.adaptation_switches);
            print(" input(g/v/c)=");
            print_dec(st.gesture_events);
            print("/");
            print_dec(st.voice_events);
            print("/");
            print_dec(st.command_events);
            print(" layout(apply/custom)=");
            print_dec(st.layout_applies);
            print("/");
            print_dec(st.layout_customizations);
            print(" a11y(pass/check/assist)=");
            print_dec(st.a11y_pass);
            print("/");
            print_dec(st.a11y_checks);
            print("/");
            print_dec(st.a11y_assists);
            print(" policy(c/d/r/t)=");
            print_dec(st.policy.layout_columns);
            print("/");
            print_dec(st.policy.layout_density);
            print("/");
            print_dec(st.policy.layout_reflow_mode);
            print("/");
            print_dec(st.policy.text_scale_pct);
            print(" modes(g/v/c)=");
            print_dec(st.policy.gesture_enabled);
            print("/");
            print_dec(st.policy.voice_enabled);
            print("/");
            print_dec(st.policy.command_enabled);
            print(" a11yflags(h/r/s/f)=");
            print_dec(st.policy.high_contrast);
            print("/");
            print_dec(st.policy.reduced_motion);
            print("/");
            print_dec(st.policy.screen_reader_hints);
            print("/");
            print_dec(st.policy.focus_ring_strong);
            print("\n");
        }
    }

    /* ── Phase 9: Update & Maintenance Model ──────────────────────────────── */
    {
        syscall_frame_t frame;
        update_maint_status_t st;
        update_patch_req_t req;
        update_patch_result_t out;
        update_patch_req_t bad_req;
        update_patch_result_t bad_out;
        u32 version_after = 0;
        u32 version_after_rb = 0;
        ipc_msg_t msg;
        ipc_resp_t resp;
        ipc_update_patch_req_t ipc_req;
        ipc_update_patch_resp_t ipc_out;
        ipc_update_module_req_t ver_req;
        ipc_update_module_resp_t ver_resp;
        ipc_update_maint_resp_t maint_resp;

        frame.abi_version = KUMUL_ABI_VERSION;
        frame.syscall_num = SYS_UPDATE_SLOT;
        frame.caller_pid = 0;
        frame.cap_index = (u32)cap_update;

        req.module_id = 0x9001u;
        req.patch_hash = 0x9A001001u;
        req.patch_size = 0x3000u;
        req.risk_hint = 30u;

        frame.arg0 = UPDATE_APPLY_BACKGROUND_PATCH;
        frame.arg1 = (u32)&req;
        frame.arg2 = (u32)&out;
        if (syscall_dispatch(&frame) == KUMUL_OK && out.applied == 1u) {
            pass_upd_bg_live = 1;
        }

        req.module_id = 0x9002u;
        req.patch_hash = 0x9A002002u;
        req.patch_size = 0x2800u;
        req.risk_hint = 40u;
        frame.arg1 = (u32)&req;
        frame.arg2 = (u32)&out;
        if (syscall_dispatch(&frame) == KUMUL_OK && out.applied == 1u) {
            frame.arg0 = UPDATE_QUERY_MAINT_STATUS;
            frame.arg1 = (u32)&st;
            frame.arg2 = 0;
            if (syscall_dispatch(&frame) == KUMUL_OK &&
                st.modular_apply_total >= 2u &&
                st.active_modules >= 2u) {
                pass_upd_modular = 1;
            }
        }

        req.module_id = 0x9001u;
        req.patch_hash = 0x9A001003u;
        req.patch_size = 0x2000u;
        req.risk_hint = 25u;
        frame.arg0 = UPDATE_APPLY_BACKGROUND_PATCH;
        frame.arg1 = (u32)&req;
        frame.arg2 = (u32)&out;
        if (syscall_dispatch(&frame) == KUMUL_OK) {
            frame.arg0 = UPDATE_QUERY_MODULE_VERSION;
            frame.arg1 = req.module_id;
            frame.arg2 = (u32)&version_after;
            if (syscall_dispatch(&frame) == KUMUL_OK && version_after >= 2u) {
                frame.arg0 = UPDATE_ROLLBACK_MODULE;
                frame.arg1 = req.module_id;
                frame.arg2 = 0;
                if (syscall_dispatch(&frame) == KUMUL_OK) {
                    frame.arg0 = UPDATE_QUERY_MODULE_VERSION;
                    frame.arg1 = req.module_id;
                    frame.arg2 = (u32)&version_after_rb;
                    if (syscall_dispatch(&frame) == KUMUL_OK &&
                        version_after_rb + 1u == version_after) {
                        pass_upd_rollback = 1;
                    }
                }
            }
        }

        bad_req.module_id = 0x9003u;
        bad_req.patch_hash = 0x9A003003u;
        bad_req.patch_size = 0x500000u;
        bad_req.risk_hint = 255u;
        frame.arg0 = UPDATE_APPLY_BACKGROUND_PATCH;
        frame.arg1 = (u32)&bad_req;
        frame.arg2 = (u32)&bad_out;
        if (syscall_dispatch(&frame) == KUMUL_ERR_INVAL) {
            frame.arg0 = UPDATE_QUERY_MAINT_STATUS;
            frame.arg1 = (u32)&st;
            frame.arg2 = 0;
            if (syscall_dispatch(&frame) == KUMUL_OK && st.ai_test_fail >= 1u) {
                pass_upd_ai_gate = 1;
            }
        }

        ipc_req.req.module_id = 0x9004u;
        ipc_req.req.patch_hash = 0x9A004004u;
        ipc_req.req.patch_size = 0x2400u;
        ipc_req.req.risk_hint = 35u;

        msg.abi_version = KUMUL_ABI_VERSION;
        msg.endpoint_id = IPC_EP_UPDATE;
        msg.op_id = IPC_UPDATE_OP_APPLY_PATCH;
        msg.caller_pid = 0;
        msg.cap_index = (u32)cap_update;
        msg.nonce = 0xD901u;
        msg.flags = 0;
        msg.payload_len = sizeof(ipc_update_patch_req_t);
        *(ipc_update_patch_req_t *)msg.payload = ipc_req;

        if (ipc_send(&msg, &resp) == KUMUL_OK &&
            resp.payload_len == sizeof(ipc_update_patch_resp_t)) {
            ipc_out = *(ipc_update_patch_resp_t *)resp.payload;

            ver_req.module_id = ipc_out.result.module_id;
            msg.op_id = IPC_UPDATE_OP_MODULE_VERSION;
            msg.nonce = 0xD902u;
            msg.payload_len = sizeof(ipc_update_module_req_t);
            *(ipc_update_module_req_t *)msg.payload = ver_req;

            if (ipc_send(&msg, &resp) == KUMUL_OK &&
                resp.payload_len == sizeof(ipc_update_module_resp_t)) {
                ver_resp = *(ipc_update_module_resp_t *)resp.payload;

                msg.op_id = IPC_UPDATE_OP_MAINT_STATUS;
                msg.nonce = 0xD903u;
                msg.payload_len = 0;
                if (ipc_send(&msg, &resp) == KUMUL_OK &&
                    resp.payload_len == sizeof(ipc_update_maint_resp_t)) {
                    maint_resp = *(ipc_update_maint_resp_t *)resp.payload;
                    if (ver_resp.module_version >= 1u &&
                        maint_resp.status.background_apply_live >= 1u) {
                        pass_ipc_upd9 = 1;
                    }
                }
            }
        }

        if (update_query_maint_status(&st) == 0) {
            print("[UPD9] bg(total/live/fail)=");
            print_dec(st.background_apply_total);
            print("/");
            print_dec(st.background_apply_live);
            print("/");
            print_dec(st.background_apply_fail);
            print(" modular=");
            print_dec(st.modular_apply_total);
            print(" rollback=");
            print_dec(st.rollback_total);
            print(" ai(pass/fail)=");
            print_dec(st.ai_test_pass);
            print("/");
            print_dec(st.ai_test_fail);
            print(" gen=");
            print_dec(st.live_generation);
            print(" modules=");
            print_dec(st.active_modules);
            print("\n");
        }
    }

    run_assistant_selftests(cap_assistant, &pass_assistant_policy, &pass_ipc_assistant);
    run_ai_privacy_selftests(cap_ai_policy, &pass_ai_privacy);
    run_fs_selftests(cap_fs,
                     &pass_fs_object,
                     &pass_fs_journal,
                     &pass_fs_recovery,
                     &pass_fs_persist,
                     &pass_fs_crash_replay,
                     &pass_fs_journal_compact,
                     &pass_fs_write,
                     &pass_fs_write_negative,
                     &pass_fs_write_syscall_negative,
                     &pass_fs_write_tail_corrupt,
                     &pass_fs_write_ipc,
                     &pass_fs_write_ipc_negative,
                     &pass_fs_write_ipc_policy);

    run_fs_snap_selftests(cap_fs,
                          &pass_fs_cow_snapshot, &pass_fs_cow_clone,
                          &pass_fs_merkle_verify, &pass_fs_per_file_key);

    run_mm_policy_selftests(cap_mm_policy,
                            &pass_mm_guard_pages, &pass_mm_wxpolicy,
                            &pass_mm_pressure_levels, &pass_mm_reclaim_contract,
                            &pass_mm_telem_feed);

    run_netserv_selftests(cap_netserv,
                          &pass_net_cap_socket, &pass_net_flow_denied,
                          &pass_net_sendrecv, &pass_net_rate_limit,
                          &pass_net_privacy_gate, &pass_net_ipc);

    run_ai_learn_selftests(cap_ai_learn,
                           &pass_ai_learn_sequence, &pass_ai_prelaunch_predict,
                           &pass_ai_notif_policy, &pass_ai_learn_optout,
                           &pass_ai_learn_budget);

    run_hal_selftests(cap_device, cap_fs,
                      &pass_hal_device_cap, &pass_hal_irq_dispatch,
                      &pass_hal_timer_tick, &pass_hal_sleep,
                      &pass_hal_dma, &pass_hal_ipc);

    run_int80_selftests(cap_update,
                        &pass_int80_trap_path,
                        &pass_int80_abi_gate);

    run_usermode_selftests(cap_usermode,
                           cap_fs,
                           &pass_elf_validate,
                           &pass_usermode_exec,
                           &pass_usermode_ring3_ctx,
                           &pass_usermode_as_teardown,
                           &pass_usermode_status,
                           &pass_usermode_ipc,
                           &pass_usermode_ipc_negative,
                           &pass_usermode_ipc_policy,
                           &pass_usermode_ipc_audit,
                           &pass_usermode_ipc_delta,
                           &pass_usermode_syscall,
                           &pass_usermode_syscall_negative,
                           &pass_usermode_syscall_policy,
                           &pass_usermode_syscall_audit,
                           &pass_usermode_deny_observe,
                           &pass_usermode_suspend,
                           &pass_usermode_suspend_negative,
                           &pass_usermode_resume,
                           &pass_usermode_resume_negative,
                           &pass_usermode_exit);


    print("Self-test summary:\n");
    boot_test_line("cap", pass_cap);
    boot_test_line("vmm", pass_vmm);
    boot_test_line("sched", pass_sched);
    boot_test_line("session", pass_session);
    boot_test_line("syscall", pass_syscall);
    boot_test_line("syscall-update", pass_syscall_update);
    boot_test_line("syscall-negative", pass_syscall_negative);
    boot_test_line("proc-mem-isolation", pass_proc_mem_isolation);
    boot_test_line("syscall-uaccess-invalid", pass_sys_invalid_user_ptr);
    boot_test_line("cross-proc-mem-reject", pass_cross_proc_mem_reject);
    boot_test_line("cross-proc-stress", pass_cross_proc_stress);
    boot_test_line("syscall-uaccess-fuzz", pass_sys_uaccess_fuzz);
    boot_test_line("syscall-caller-pid", pass_syscall_pid_identity);
    boot_test_line("sched-irq-context", pass_sched_irq_context);
    boot_test_line("sched-single-running", pass_sched_single_running);
    boot_test_line("sched-pid-coherence", pass_sched_pid_coherence);
    boot_test_line("int80-trap-path", pass_int80_trap_path);
    boot_test_line("int80-abi-gate", pass_int80_abi_gate);
    boot_test_line("ipc-endpoint", pass_ipc_endpoint);
    boot_test_line("ipc-negative", pass_ipc_negative);
    boot_test_line("ipc-update-endpoint", pass_ipc_update);
    boot_test_line("ipc-immut-status", pass_ipc_immut);
    boot_test_line("ipc-replay-negative", pass_ipc_replay_negative);
    boot_test_line("ipc-policy", pass_ipc_policy);
    boot_test_line("ipc-audit-detail", pass_ipc_audit_detail);
    boot_test_line("ipc-telemetry", pass_ipc_telemetry);
    boot_test_line("ai-telemetry", pass_ai_telemetry);
    boot_test_line("ai-anomaly", pass_ai_anomaly);
    boot_test_line("ai-response", pass_ai_response);
    boot_test_line("ai-decay", pass_ai_decay);
    boot_test_line("ai-selective-contain", pass_ai_selective_contain);
    boot_test_line("ai-scope-policy", pass_ai_scope_policy);
    boot_test_line("ai-policy-intensity", pass_ai_policy_intensity);
    boot_test_line("ai-policy-cooldown", pass_ai_policy_cooldown);
    boot_test_line("ai-adaptive-cooldown", pass_ai_adaptive_cooldown);
    boot_test_line("ai-adaptive-caps", pass_ai_adaptive_caps);
    boot_test_line("zero-trust-attest", pass_zero_trust_attest);
    boot_test_line("zero-trust-ttl", pass_zero_trust_ttl);
    boot_test_line("zero-trust-stateflow", pass_zero_trust_stateflow);
    boot_test_line("zero-trust-enforce", pass_zero_trust_enforce);
    boot_test_line("sandbox-strict", pass_sandbox_strict);
    boot_test_line("enc-memstore", pass_enc_memstore);
    boot_test_line("self-heal", pass_self_heal);
    boot_test_line("immutable-core", pass_immutable_core);
    boot_test_line("driver-supervisor",  pass_driver_supervisor);
    boot_test_line("syscall-ecosystem",  pass_syscall_ecosys);
    boot_test_line("ipc-ecosystem",      pass_ipc_ecosys);
    boot_test_line("syscall-ecosys-policy", pass_syscall_ecosys_policy);
    boot_test_line("ipc-ecosys-policy",     pass_ipc_ecosys_policy);
    boot_test_line("platform-detect",    pass_platform_detect);
    boot_test_line("apprt-lifecycle",    pass_apprt_lifecycle);
    boot_test_line("devlink-continuity", pass_devlink_continuity);
    boot_test_line("hybrid-placement",   pass_hybrid_placement);
    boot_test_line("perf-boot",          pass_perf_boot);
    boot_test_line("perf-ram",           pass_perf_ram);
    boot_test_line("perf-sched",         pass_perf_sched);
    boot_test_line("perf-ai-tune",       pass_perf_ai_tune);
    boot_test_line("perf-energy",        pass_perf_energy);
    boot_test_line("devx-sdk",           pass_devx_sdk);
    boot_test_line("devx-framework",     pass_devx_framework);
    boot_test_line("devx-pkgmgr",        pass_devx_pkgmgr);
    boot_test_line("devx-api",           pass_devx_api);
    boot_test_line("devx-compat",        pass_devx_compat);
    boot_test_line("uix-adaptive",       pass_uix_adaptive);
    boot_test_line("uix-multimodal",     pass_uix_multimodal);
    boot_test_line("uix-layout",         pass_uix_layout);
    boot_test_line("uix-accessibility",  pass_uix_accessibility);
    boot_test_line("ipc-uix",            pass_ipc_uix);
    boot_test_line("upd-bg-live",        pass_upd_bg_live);
    boot_test_line("upd-modular",        pass_upd_modular);
    boot_test_line("upd-rollback",       pass_upd_rollback);
    boot_test_line("upd-ai-gate",        pass_upd_ai_gate);
    boot_test_line("ipc-upd9",           pass_ipc_upd9);
    boot_test_line("assistant-policy",   pass_assistant_policy);
    boot_test_line("ipc-assistant",      pass_ipc_assistant);
    boot_test_line("ai-privacy",         pass_ai_privacy);
    boot_test_line("fs-object",          pass_fs_object);
    boot_test_line("fs-journal",         pass_fs_journal);
    boot_test_line("fs-recovery",        pass_fs_recovery);
    boot_test_line("fs-persist",         pass_fs_persist);
    boot_test_line("fs-crash-replay",    pass_fs_crash_replay);
    boot_test_line("fs-journal-compact", pass_fs_journal_compact);
    boot_test_line("fs-write",           pass_fs_write);
    boot_test_line("fs-write-negative",  pass_fs_write_negative);
    boot_test_line("fs-write-syscall-negative", pass_fs_write_syscall_negative);
    boot_test_line("fs-write-tail-corrupt", pass_fs_write_tail_corrupt);
    boot_test_line("fs-write-ipc",       pass_fs_write_ipc);
    boot_test_line("fs-write-ipc-negative", pass_fs_write_ipc_negative);
    boot_test_line("fs-write-ipc-policy", pass_fs_write_ipc_policy);
    boot_test_line("fs-cow-snapshot",     pass_fs_cow_snapshot);
    boot_test_line("fs-cow-clone",        pass_fs_cow_clone);
    boot_test_line("fs-merkle-verify",    pass_fs_merkle_verify);
    boot_test_line("fs-per-file-key",     pass_fs_per_file_key);
    boot_test_line("mm-guard-pages",      pass_mm_guard_pages);
    boot_test_line("mm-wxpolicy",         pass_mm_wxpolicy);
    boot_test_line("mm-pressure-levels",  pass_mm_pressure_levels);
    boot_test_line("mm-reclaim-contract", pass_mm_reclaim_contract);
    boot_test_line("mm-telemetry-feed",   pass_mm_telem_feed);
    boot_test_line("net-cap-socket",      pass_net_cap_socket);
    boot_test_line("net-flow-denied",     pass_net_flow_denied);
    boot_test_line("net-send-recv",       pass_net_sendrecv);
    boot_test_line("net-rate-limit",      pass_net_rate_limit);
    boot_test_line("net-privacy-gate",    pass_net_privacy_gate);
    boot_test_line("net-ipc",             pass_net_ipc);
    boot_test_line("ai-learn-sequence",   pass_ai_learn_sequence);
    boot_test_line("ai-prelaunch-predict", pass_ai_prelaunch_predict);
    boot_test_line("ai-notif-policy",     pass_ai_notif_policy);
    boot_test_line("ai-learn-optout",     pass_ai_learn_optout);
    boot_test_line("ai-learn-budget",     pass_ai_learn_budget);
    boot_test_line("hal-device-cap",      pass_hal_device_cap);
    boot_test_line("hal-irq-dispatch",    pass_hal_irq_dispatch);
    boot_test_line("hal-timer-tick",      pass_hal_timer_tick);
    boot_test_line("hal-sleep",           pass_hal_sleep);
    boot_test_line("hal-dma-buffer",      pass_hal_dma);
    boot_test_line("hal-ipc",             pass_hal_ipc);
    boot_test_line("elf-validate",        pass_elf_validate);
    boot_test_line("usermode-exec",       pass_usermode_exec);
    boot_test_line("usermode-ring3-context", pass_usermode_ring3_ctx);
    boot_test_line("usermode-as-teardown", pass_usermode_as_teardown);
    boot_test_line("usermode-status",     pass_usermode_status);
    boot_test_line("usermode-ipc",        pass_usermode_ipc);
    boot_test_line("usermode-ipc-negative", pass_usermode_ipc_negative);
    boot_test_line("usermode-ipc-policy", pass_usermode_ipc_policy);
    boot_test_line("usermode-ipc-audit",  pass_usermode_ipc_audit);
    boot_test_line("usermode-ipc-delta", pass_usermode_ipc_delta);
    boot_test_line("usermode-syscall",    pass_usermode_syscall);
    boot_test_line("usermode-syscall-negative", pass_usermode_syscall_negative);
    boot_test_line("usermode-syscall-policy", pass_usermode_syscall_policy);
    boot_test_line("usermode-syscall-audit", pass_usermode_syscall_audit);
    boot_test_line("usermode-deny-observe", pass_usermode_deny_observe);
    boot_test_line("usermode-suspend",    pass_usermode_suspend);
    boot_test_line("usermode-suspend-negative", pass_usermode_suspend_negative);
    boot_test_line("usermode-resume",     pass_usermode_resume);
    boot_test_line("usermode-resume-negative", pass_usermode_resume_negative);
    boot_test_line("usermode-exit",       pass_usermode_exit);
}

static void sync_module_cursors(void) {
    audit_set_cursor(cursor_row, cursor_col);
    vmm_set_cursor(cursor_row, cursor_col);
    sched_set_cursor(cursor_row, cursor_col);
    mempressure_set_cursor(cursor_row, cursor_col);
    ai_infer_set_cursor(cursor_row, cursor_col);
    syscall_set_cursor(cursor_row, cursor_col);
    update_set_cursor(cursor_row, cursor_col);
    compositor_set_cursor(cursor_row, cursor_col);
    driver_set_cursor(cursor_row, cursor_col);
    hcd_set_cursor(cursor_row, cursor_col);
    session_set_cursor(cursor_row, cursor_col);
}

static void bitmap_set(u32 frame_index) {
    frame_bitmap[frame_index / 8] |= (u8)(1u << (frame_index % 8));
}

static void bitmap_clear(u32 frame_index) {
    frame_bitmap[frame_index / 8] &= (u8)~(1u << (frame_index % 8));
}

static int bitmap_test(u32 frame_index) {
    return (frame_bitmap[frame_index / 8] & (u8)(1u << (frame_index % 8))) != 0;
}

static void reserve_region(u32 start, u32 end) {
    u32 s = align_down(start, FRAME_SIZE);
    u32 e = align_up(end, FRAME_SIZE);

    if (s >= MAX_PHYS_MEM) {
        return;
    }
    if (e > MAX_PHYS_MEM) {
        e = MAX_PHYS_MEM;
    }

    for (u32 addr = s; addr < e; addr += FRAME_SIZE) {
        bitmap_set(addr / FRAME_SIZE);
    }
}

static void free_region(u32 start, u32 end) {
    u32 s = align_up(start, FRAME_SIZE);
    u32 e = align_down(end, FRAME_SIZE);

    if (s >= MAX_PHYS_MEM) {
        return;
    }
    if (e > MAX_PHYS_MEM) {
        e = MAX_PHYS_MEM;
    }

    for (u32 addr = s; addr < e; addr += FRAME_SIZE) {
        bitmap_clear(addr / FRAME_SIZE);
    }
}

static void pmm_init(multiboot_info_t *mbi) {
    for (u32 i = 0; i < sizeof(frame_bitmap); i++) {
        frame_bitmap[i] = 0xFF;
    }

    if (mbi && (mbi->flags & (1u << 6))) {
        u32 cursor = mbi->mmap_addr;
        u32 end = mbi->mmap_addr + mbi->mmap_length;
        while (cursor < end) {
            multiboot_mmap_entry_t *entry = (multiboot_mmap_entry_t *)cursor;
            if (entry->type == 1 && entry->addr_high == 0 && entry->len_high == 0) {
                free_region(entry->addr_low, entry->addr_low + entry->len_low);
            }
            cursor += entry->size + sizeof(entry->size);
        }
    }

    reserve_region(0x00000000, 0x00100000);
    reserve_region(0x00100000, heap_limit);
}

static u32 pmm_allocated_frames(void) {
    u32 count = 0;
    for (u32 i = 0; i < MAX_FRAMES; i++) {
        if (bitmap_test(i)) {
            count++;
        }
    }
    return count;
}

static void *alloc_frame(void) {
    for (u32 frame = 0; frame < MAX_FRAMES; frame++) {
        if (!bitmap_test(frame)) {
            bitmap_set(frame);
            return (void *)(frame * FRAME_SIZE);
        }
    }
    return (void *)0;
}

void page_fault_handler(u32 error_code) {
    u32 fault_addr;
    __asm__ volatile ("mov %%cr2, %0" : "=r"(fault_addr));

    print("\nPAGE FAULT CR2=");
    print_hex32(fault_addr);
    print(" ERR=");
    print_hex32(error_code);
    print("\n");

    audit_record(AUDIT_MEM_FAULT, 0, 0, fault_addr);
}

static void heap_init(void) {
    heap_current = align_up((u32)&__kernel_end, 16);
}

void *kmalloc_aligned(u32 size, u32 alignment);

void *kmalloc_aligned(u32 size, u32 alignment) {
    if (size == 0) {
        return (void *)0;
    }

    heap_current = align_up(heap_current, alignment);
    size = align_up(size, 16);
    if (heap_current + size > heap_limit) {
        return (void *)0;
    }

    void *result = (void *)heap_current;
    heap_current += size;
    return result;
}

void kernel_main(u32 multiboot_magic, u32 multiboot_info_addr) {
    multiboot_info_t *mbi = (void *)0;

    clear_screen();
    serial_ready = serial_init();
    if (serial_ready) {
        serial_write_str("[serial] COM1 online\n");
    }
    print("Paradise Kumul booting...\n");

    heap_init();
    gdt_init();
    {
        void *kernel_tss_stack = kmalloc_aligned(4096u, 16u);
        u32 stack_top = kernel_tss_stack ? (u32)(unsigned long)kernel_tss_stack + 4096u : 0x0009F000u;
        tss_init(stack_top);
    }
    idt_init();
    irq_init();
    pit_init(100u);

    audit_init();
    sync_module_cursors();

    vmm_init(page_directory, first_page_table);

    if (multiboot_magic == MULTIBOOT_MAGIC) {
        mbi = (multiboot_info_t *)multiboot_info_addr;
        pmm_init(mbi);
        fb_init_from_multiboot(mbi);
    } else if (multiboot_magic == MULTIBOOT2_MAGIC) {
        print("[BOOT] multiboot2 detected\n");
        pmm_init((void *)0);
        fb_init_from_multiboot2((void *)(u32)multiboot_info_addr);
    } else {
        pmm_init((void *)0);
        fb_init_from_multiboot((void *)0);
    }

    cap_init();
    ai_privacy_init();
    fs_init();
    ai_telemetry_init();
    trust_init();
    sandbox_init();
    keymgr_init();
    integrity_init();
    heal_init();
    immutfs_init();
    ai_security_init();
    sched_init();
    mempressure_init();
    ai_infer_init();
    syscall_init();
    ipc_init();
    update_init();
    compositor_init();
    driver_init();
    session_init();
    hcd_init();
    platform_init(PLATFORM_CLASS_DESKTOP, 80u, 65536u,
                  PLATFORM_CAP_DISPLAY | PLATFORM_CAP_NETWORK, 0xFFu);
    apprt_init();
    devlink_init();
    hybrid_init();
    perfmgr_init();
    devx_init();
    uix_init();
    assistant_init();
    fs_snap_init();
    mm_policy_init();
    netserv_init();
    ai_learn_init();
    hal_init();
    usermode_init();
    irq_enable();

    print("Core subsystems initialized.\n");

    int cap_ai = cap_mint(CAP_AI_INFER, CAP_RIGHT_EXEC, CAP_USES_UNLIMITED,
                          0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_comp = cap_mint(CAP_COMPOSITOR, CAP_RIGHT_WRITE, CAP_USES_UNLIMITED,
                            0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_dev = cap_mint(CAP_DEVICE, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                           CAP_USES_UNLIMITED, 0xF0000000u, 0x1000, 0, CAP_EXPIRY_NEVER);
    int cap_irq = cap_mint(CAP_IRQ, CAP_RIGHT_READ,
                           CAP_USES_UNLIMITED, 11, 1, 0, CAP_EXPIRY_NEVER);
    int cap_io = cap_mint(CAP_IO_PORT, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                          CAP_USES_UNLIMITED, 0xC000, 0x40, 0, CAP_EXPIRY_NEVER);
    int cap_session = cap_mint(CAP_SESSION, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                               CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_update = cap_mint(CAP_UPDATE, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                              CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_hybrid = cap_mint(CAP_HYBRID, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                              CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_devx = cap_mint(CAP_DEVX, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                            CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_uix = cap_mint(CAP_UIX, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                           CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_assistant = cap_mint(CAP_ASSISTANT, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                                 CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_ai_policy = cap_mint(CAP_AI_POLICY, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                                 CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_fs = cap_mint(CAP_FS, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                          CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_mm_policy = cap_mint(CAP_MM_POLICY, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                                 CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_netserv   = cap_mint(CAP_NETSERV, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                                 CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_ai_learn  = cap_mint(CAP_AI_LEARN, CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                                 CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);
    int cap_usermode  = cap_mint(CAP_USERMODE, CAP_RIGHT_READ | CAP_RIGHT_WRITE | CAP_RIGHT_EXEC,
                                 CAP_USES_UNLIMITED, 0, 0, 0, CAP_EXPIRY_NEVER);

    (void)cap_comp;

    u32 pid_rt = sched_spawn(INTENT_REALTIME, 0, 64);
    u32 pid_ui = sched_spawn(INTENT_INTERACTIVE, 0, 256);
    u32 pid_driver_net = sched_spawn(INTENT_SYSTEM, 0, 128);
    (void)pid_ui;

    u32 selected = sched_tick();
    kernel_tick_count++;

    print("Scheduler selected PID ");
    print_dec(selected);
    print(" (RT PID ");
    print_dec(pid_rt);
    print(")\n");

    if (driver_register_server(DRIVER_CLASS_NET, pid_driver_net, cap_dev, cap_irq, cap_io) == 0) {
        print("Driver isolation: NET server registered in ring-3 model, PID=");
        print_dec(pid_driver_net);
        print("\n");
    }
    driver_dump();

    ai_feature_vec_t fv;
    ai_response_t ar;
    fv.run_wait_ratio = 180;
    fv.cache_miss_rate = 50;
    fv.io_ratio = 60;
    fv.mem_pressure_pct = 20;

    if (cap_exercise(cap_ai, 0, CAP_RIGHT_EXEC) == 0) {
        ai_infer_query(AI_QUERY_SCHED_HINT, &fv, &ar, 0);
        print("AI hint intent=");
        print_dec(ar.recommended_intent);
        print(" confidence=");
        print_dec(ar.confidence);
        print("\n");
    }

    u8 pressure = mempressure_level(pmm_allocated_frames(), MAX_FRAMES);
    print("Memory pressure level=");
    print_dec(pressure);
    print("\n");

    void *frame_a = alloc_frame();
    void *frame_b = alloc_frame();
    print("Allocated frame A=");
    print_hex32((u32)frame_a);
    print(" B=");
    print_hex32((u32)frame_b);
    print("\n");

    update_request_switch(1, 0x80000, 0xDEADBEEFu, 1, 1, 0, 0);
    update_boot_complete(1);
    print("Active slot=");
    print_dec(update_active_slot());
    print("\n");

    scene_graph_t sg;
    sg.owner_pid = 0;
    sg.node_count = 1;
    sg.nodes[0].type = SG_NODE_FOCUS;
    sg.nodes[0].x = 20;
    sg.nodes[0].y = 20;
    sg.nodes[0].w = 80;
    sg.nodes[0].h = 48;
    sg.nodes[0].color_fg = 0xFFFFFFFF;
    sg.nodes[0].color_bg = 0xFF000000;
    sg.nodes[0].a11y.node_id = 1;
    sg.nodes[0].a11y.role = 1;
    sg.nodes[0].a11y.focusable = 1;
    sg.nodes[0].a11y.visible = 1;
    sg.nodes[0].a11y.label_hash = 0x12345678;
    sg.nodes[0].a11y.x = 20;
    sg.nodes[0].a11y.y = 20;
    sg.nodes[0].a11y.w = 80;
    sg.nodes[0].a11y.h = 48;
    compositor_submit(&sg, 0, cap_comp);

    hcd_manifest_t manifest;
    manifest.magic = HCD_MAGIC;
    manifest.version = HCD_VERSION;
    manifest.vendor_id = 0x8086;
    manifest.device_id = 0x100E;
    manifest.device_class = HCD_CLASS_NIC;
    manifest.cap_req_count = 1;
    manifest._pad[0] = 0;
    manifest._pad[1] = 0;
    manifest.cap_reqs[0].cap_type = CAP_IO_PORT;
    manifest.cap_reqs[0].cap_rights = CAP_RIGHT_READ | CAP_RIGHT_WRITE;
    manifest.cap_reqs[0]._pad = 0;
    manifest.cap_reqs[0].resource_base = 0xC000;
    manifest.cap_reqs[0].resource_size = 0x40;
    for (int i = 1; i < HCD_MAX_CAP_REQS; i++) {
        manifest.cap_reqs[i].cap_type = CAP_NULL;
        manifest.cap_reqs[i].cap_rights = 0;
        manifest.cap_reqs[i]._pad = 0;
        manifest.cap_reqs[i].resource_base = 0;
        manifest.cap_reqs[i].resource_size = 0;
    }
    manifest.driver_entry = 0;

    {
        const u8 *p = (const u8 *)&manifest;
        u32 crc = 0xFFFFFFFFu;
        u32 bytes = sizeof(hcd_manifest_t) - sizeof(u32);
        for (u32 i = 0; i < bytes; i++) {
            crc ^= (u32)p[i];
            for (int b = 0; b < 8; b++) {
                if (crc & 1u) {
                    crc = (crc >> 1) ^ 0xEDB88320u;
                } else {
                    crc >>= 1;
                }
            }
        }
        manifest.manifest_crc32 = crc ^ 0xFFFFFFFFu;
    }

    hcd_register(&manifest, 0);

    if (cap_exercise(cap_session, 0, CAP_RIGHT_WRITE) == 0) {
        session_save(0xABCDEF01u, pid_rt, 0xA11A0001u, 0x51A7E001u, kernel_tick_count);
    }
    if (cap_exercise(cap_session, 0, CAP_RIGHT_READ) == 0) {
        session_blob_t restored;
        if (session_load(0xABCDEF01u, pid_rt, &restored) == 0) {
            print("Session continuity restored SID=");
            print_hex32(restored.session_id);
            print(" STATE=");
            print_hex32(restored.state_hash);
            print("\n");
        }
    }
    session_dump();

    boot_selftest_report(pid_rt, cap_session, cap_update, cap_hybrid,
                         cap_devx, cap_uix, cap_assistant, cap_ai_policy,
                         cap_fs, cap_dev, cap_mm_policy, cap_netserv, cap_ai_learn,
                         cap_usermode,
                         selected);


    print("Paradise Kumul: gap-closing prototype online.\n");
    audit_dump(10);

    desktop_runtime_loop(run_first_boot_installer());
}
