/*
 * hcd.h — Hardware Capability Description parser
 * Closes gaps:
 *   Hardware dependency — hardware ships HCD manifests; OS loads
 *                         userspace capability drivers without kernel changes
 *   Fragmentation       — no OEM kernel forks needed
 *   Offline-first       — hardware binding happens entirely on-device
 */

#ifndef HCD_H
#define HCD_H

#include "types.h"

/* ── HCD manifest signature ──────────────────────────────────────────────── */
#define HCD_MAGIC    0x48434400u  /* "HCD\0" */
#define HCD_VERSION  0x00010000u  /* v1.0    */

/* ── Device class codes ──────────────────────────────────────────────────── */
#define HCD_CLASS_NIC     0x01   /* network interface                        */
#define HCD_CLASS_GPU     0x02   /* graphics processor                       */
#define HCD_CLASS_STORAGE 0x03   /* block storage                            */
#define HCD_CLASS_INPUT   0x04   /* keyboard / pointer                       */
#define HCD_CLASS_AUDIO   0x05   /* audio codec                              */
#define HCD_CLASS_SENSOR  0x06   /* camera, microphone, GPS, …              */
#define HCD_CLASS_CRYPTO  0x07   /* hardware crypto accelerator              */

/* ── Capability requirement declared by the HCD ──────────────────────────── */
typedef struct {
    u8  cap_type;        /* CAP_* type this device needs                     */
    u8  cap_rights;      /* CAP_RIGHT_* bitmask                              */
    u16 _pad;
    u32 resource_base;   /* MMIO/port base address                           */
    u32 resource_size;   /* size in bytes / port count                       */
} hcd_cap_req_t;

#define HCD_MAX_CAP_REQS 8

/* ── HCD manifest structure ──────────────────────────────────────────────── */
typedef struct {
    u32 magic;
    u32 version;
    u32 vendor_id;
    u32 device_id;
    u8  device_class;    /* HCD_CLASS_* */
    u8  cap_req_count;
    u8  _pad[2];
    hcd_cap_req_t cap_reqs[HCD_MAX_CAP_REQS];
    u32 driver_entry;    /* VA of userspace driver entry point in the bundle */
    u32 manifest_crc32;  /* CRC32 over all preceding bytes                   */
} hcd_manifest_t;

#define HCD_MAX_DEVICES 16

void hcd_init(void);

/*
 * Register (parse + bind) an HCD manifest.
 * Returns 0 on success, -1 on invalid magic/version/CRC.
 * On success, mints capability tokens for each declared resource.
 */
int hcd_register(const hcd_manifest_t *manifest, u32 owner_pid);

/* Print bound device table to VGA. */
void hcd_dump(void);

#endif /* HCD_H */
