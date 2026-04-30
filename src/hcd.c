/*
 * hcd.c — Hardware Capability Description parser + device binder
 * Closes gaps: Hardware dependency, fragmentation
 */

#include "hcd.h"
#include "cap.h"
#include "audit.h"

/* ── CRC-32 (standard polynomial 0xEDB88320) ──────────────────────────────── */
static u32 crc32_byte(u32 crc, u8 byte) {
    crc ^= (u32) byte;
    for (int i = 0; i < 8; i++) {
        if (crc & 1u) {
            crc = (crc >> 1) ^ 0xEDB88320u;
        } else {
            crc >>= 1;
        }
    }
    return crc;
}

static u32 crc32_buf(const u8 *data, u32 len) {
    u32 crc = 0xFFFFFFFFu;
    for (u32 i = 0; i < len; i++) {
        crc = crc32_byte(crc, data[i]);
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ── Bound device table ──────────────────────────────────────────────────── */
typedef struct {
    u32 vendor_id;
    u32 device_id;
    u8  device_class;
    u8  bound;
    u8  _pad[2];
    u32 owner_pid;
    int cap_indices[HCD_MAX_CAP_REQS];  /* minted capability slots           */
} hcd_device_t;

static hcd_device_t devices[HCD_MAX_DEVICES];
static int device_count = 0;

void hcd_init(void) {
    for (int i = 0; i < HCD_MAX_DEVICES; i++) {
        devices[i].bound      = 0;
        devices[i].owner_pid  = 0;
        devices[i].vendor_id  = 0;
        devices[i].device_id  = 0;
        for (int j = 0; j < HCD_MAX_CAP_REQS; j++) {
            devices[i].cap_indices[j] = -1;
        }
    }
    device_count = 0;
}

int hcd_register(const hcd_manifest_t *manifest, u32 owner_pid) {
    if (!manifest) { return -1; }

    /* 1. Verify magic and ABI version */
    if (manifest->magic   != HCD_MAGIC)    { return -1; }
    if (manifest->version != HCD_VERSION)  { return -1; }

    /* 2. Verify CRC32 (over all bytes except the last 4 = manifest_crc32) */
    u32 computed = crc32_buf((const u8 *) manifest,
                             sizeof(hcd_manifest_t) - sizeof(u32));
    if (computed != manifest->manifest_crc32) { return -1; }

    /* 3. Find a free device slot */
    if (device_count >= HCD_MAX_DEVICES) { return -1; }

    hcd_device_t *dev = &devices[device_count];
    dev->vendor_id    = manifest->vendor_id;
    dev->device_id    = manifest->device_id;
    dev->device_class = manifest->device_class;
    dev->owner_pid    = owner_pid;
    dev->bound        = 1;

    /* 4. Mint a capability for each declared resource */
    u8 count = manifest->cap_req_count;
    if (count > HCD_MAX_CAP_REQS) { count = HCD_MAX_CAP_REQS; }

    for (u8 i = 0; i < count; i++) {
        const hcd_cap_req_t *req = &manifest->cap_reqs[i];
        int idx = cap_mint(req->cap_type,
                           req->cap_rights,
                           0xFFFF,          /* unlimited uses */
                           req->resource_base,
                           req->resource_size,
                           owner_pid,
                           0xFFFFFFFF);     /* never expires */
        dev->cap_indices[i] = idx;
        audit_record(AUDIT_HW_PROBE, owner_pid,
                     (idx >= 0) ? (u32)idx : 0xFFFFFFFFu,
                     (u32) manifest->device_class);
    }

    device_count++;
    return 0;
}

/* ── VGA dump ────────────────────────────────────────────────────────────── */
#define HCD_VGA  ((volatile unsigned short *) 0xB8000)
#define HCD_W    80
#define HCD_ROWS 25
#define HCD_CLR  0x03   /* cyan */

static int hd_row = 0, hd_col = 0;
void hcd_set_cursor(int r, int c) { hd_row = r; hd_col = c; }

static void hd_putc(char ch) {
    if (ch == '\n') { hd_col = 0; hd_row++; }
    else {
        HCD_VGA[hd_row * HCD_W + hd_col] =
            (unsigned short)((HCD_CLR << 8) | (unsigned char) ch);
        if (++hd_col >= HCD_W) { hd_col = 0; hd_row++; }
    }
    if (hd_row >= HCD_ROWS) { hd_row = 0; }
}
static void hd_str(const char *s) { for (; *s; s++) hd_putc(*s); }
static void hd_hex(u32 v) {
    const char *d = "0123456789ABCDEF";
    hd_putc('0'); hd_putc('x');
    for (int sh = 28; sh >= 0; sh -= 4) hd_putc(d[(v >> sh) & 0xF]);
}

static const char *class_str(u8 c) {
    switch (c) {
        case HCD_CLASS_NIC:     return "NIC    ";
        case HCD_CLASS_GPU:     return "GPU    ";
        case HCD_CLASS_STORAGE: return "STORAGE";
        case HCD_CLASS_INPUT:   return "INPUT  ";
        case HCD_CLASS_AUDIO:   return "AUDIO  ";
        case HCD_CLASS_SENSOR:  return "SENSOR ";
        case HCD_CLASS_CRYPTO:  return "CRYPTO ";
        default:                return "UNKNOWN";
    }
}

void hcd_dump(void) {
    hd_str("=== HCD DEVICE TABLE ===\n");
    for (int i = 0; i < device_count; i++) {
        hcd_device_t *d = &devices[i];
        hd_str("  ["); hd_hex((u32) i); hd_putc(']');
        hd_str(" VID="); hd_hex(d->vendor_id);
        hd_str(" DID="); hd_hex(d->device_id);
        hd_str(" "); hd_str(class_str(d->device_class));
        hd_str(" PID="); hd_hex(d->owner_pid);
        hd_str("\n");
    }
    if (device_count == 0) {
        hd_str("  (no HCD devices registered yet)\n");
    }
}
