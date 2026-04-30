/*
 * devx.h — Phase 7 developer ecosystem runtime
 *
 * Covers:
 *   - Native SDK registration
 *   - Universal app framework bundle lifecycle
 *   - Built-in package manager operations
 *   - API-first registry/call versioning
 *   - Linux/Windows compatibility launch shim
 */

#ifndef DEVX_H
#define DEVX_H

#include "types.h"

#define DEVX_QUERY_STATUS      0x01
#define DEVX_OP_PKG_INSTALL    0x10
#define DEVX_OP_PKG_UPDATE     0x11
#define DEVX_OP_PKG_REMOVE     0x12
#define DEVX_OP_API_REGISTER   0x20
#define DEVX_OP_API_CALL       0x21
#define DEVX_OP_COMPAT_LAUNCH  0x30

#define DEVX_COMPAT_LINUX      0x01
#define DEVX_COMPAT_WINDOWS    0x02

typedef struct {
    u32 pkg_id;
    u32 version;
    u32 manifest_hash;
} devx_pkg_req_t;

typedef struct {
    u32 api_id;
    u32 ver_major;
    u32 ver_minor;
} devx_api_req_t;

typedef struct {
    u8  target;
    u8  _pad[3];
    u32 app_hash;
} devx_compat_req_t;

typedef struct {
    u32 sdk_version;
    u32 toolchain_ready;
    u32 native_targets;
} devx_sdk_info_t;

typedef struct {
    u32 bundles_registered;
    u32 bundles_active;
    u32 universal_launches;
} devx_framework_stats_t;

typedef struct {
    u32 installed;
    u32 updated;
    u32 removed;
    u32 install_failures;
} devx_pkg_stats_t;

typedef struct {
    u32 registered;
    u32 calls;
    u32 compat_adaptations;
} devx_api_stats_t;

typedef struct {
    u32 linux_launches;
    u32 windows_launches;
    u32 blocked;
} devx_compat_stats_t;

typedef struct {
    devx_sdk_info_t sdk;
    devx_framework_stats_t framework;
    devx_pkg_stats_t pkg;
    devx_api_stats_t api;
    devx_compat_stats_t compat;
} devx_status_t;

void devx_init(void);
int devx_sdk_register_toolchain(u32 sdk_version, u32 native_targets);
int devx_framework_register_bundle(u32 app_id, u32 manifest_hash, u32 owner_pid);
int devx_framework_launch_bundle(u32 app_id);
int devx_pkg_install(u32 pkg_id, u32 version, u32 manifest_hash);
int devx_pkg_update(u32 pkg_id, u32 version, u32 manifest_hash);
int devx_pkg_remove(u32 pkg_id);
int devx_api_register(u32 api_id, u32 ver_major, u32 ver_minor);
int devx_api_call(u32 api_id, u32 req_major);
int devx_compat_launch(u8 target, u32 app_hash);
int devx_query_status(devx_status_t *out);

#endif /* DEVX_H */
