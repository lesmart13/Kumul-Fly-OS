/*
 * devx.c — Phase 7 developer ecosystem runtime implementation
 */

#include "devx.h"
#include "audit.h"

#define DEVX_MAX_BUNDLES 16
#define DEVX_MAX_PACKAGES 16
#define DEVX_MAX_APIS 16

typedef struct {
    u32 app_id;
    u32 manifest_hash;
    u32 owner_pid;
    u8 valid;
    u8 _pad[3];
} devx_bundle_t;

typedef struct {
    u32 pkg_id;
    u32 version;
    u32 manifest_hash;
    u8 valid;
    u8 _pad[3];
} devx_package_t;

typedef struct {
    u32 api_id;
    u32 ver_major;
    u32 ver_minor;
    u8 valid;
    u8 _pad[3];
} devx_api_t;

static devx_bundle_t bundles[DEVX_MAX_BUNDLES];
static devx_package_t pkgs[DEVX_MAX_PACKAGES];
static devx_api_t apis[DEVX_MAX_APIS];
static devx_status_t devx_stats;

void devx_init(void)
{
    u32 i;
    for (i = 0; i < DEVX_MAX_BUNDLES; i++) {
        bundles[i].app_id = 0;
        bundles[i].manifest_hash = 0;
        bundles[i].owner_pid = 0;
        bundles[i].valid = 0;
        bundles[i]._pad[0] = 0;
        bundles[i]._pad[1] = 0;
        bundles[i]._pad[2] = 0;
    }
    for (i = 0; i < DEVX_MAX_PACKAGES; i++) {
        pkgs[i].pkg_id = 0;
        pkgs[i].version = 0;
        pkgs[i].manifest_hash = 0;
        pkgs[i].valid = 0;
        pkgs[i]._pad[0] = 0;
        pkgs[i]._pad[1] = 0;
        pkgs[i]._pad[2] = 0;
    }
    for (i = 0; i < DEVX_MAX_APIS; i++) {
        apis[i].api_id = 0;
        apis[i].ver_major = 0;
        apis[i].ver_minor = 0;
        apis[i].valid = 0;
        apis[i]._pad[0] = 0;
        apis[i]._pad[1] = 0;
        apis[i]._pad[2] = 0;
    }

    devx_stats.sdk.sdk_version = 0;
    devx_stats.sdk.toolchain_ready = 0;
    devx_stats.sdk.native_targets = 0;
    devx_stats.framework.bundles_registered = 0;
    devx_stats.framework.bundles_active = 0;
    devx_stats.framework.universal_launches = 0;
    devx_stats.pkg.installed = 0;
    devx_stats.pkg.updated = 0;
    devx_stats.pkg.removed = 0;
    devx_stats.pkg.install_failures = 0;
    devx_stats.api.registered = 0;
    devx_stats.api.calls = 0;
    devx_stats.api.compat_adaptations = 0;
    devx_stats.compat.linux_launches = 0;
    devx_stats.compat.windows_launches = 0;
    devx_stats.compat.blocked = 0;
}

int devx_sdk_register_toolchain(u32 sdk_version, u32 native_targets)
{
    if (sdk_version == 0 || native_targets == 0) {
        return -1;
    }
    devx_stats.sdk.sdk_version = sdk_version;
    devx_stats.sdk.native_targets = native_targets;
    devx_stats.sdk.toolchain_ready = 1;
    audit_record(AUDIT_DEVX, 0, sdk_version, 0x53444B52u); /* SDKR */
    return 0;
}

int devx_framework_register_bundle(u32 app_id, u32 manifest_hash, u32 owner_pid)
{
    u32 i;
    for (i = 0; i < DEVX_MAX_BUNDLES; i++) {
        if (bundles[i].valid && bundles[i].app_id == app_id) {
            return -1;
        }
    }
    for (i = 0; i < DEVX_MAX_BUNDLES; i++) {
        if (!bundles[i].valid) {
            bundles[i].app_id = app_id;
            bundles[i].manifest_hash = manifest_hash;
            bundles[i].owner_pid = owner_pid;
            bundles[i].valid = 1;
            devx_stats.framework.bundles_registered++;
            audit_record(AUDIT_DEVX, owner_pid, app_id, 0x42554E44u); /* BUND */
            return 0;
        }
    }
    return -1;
}

int devx_framework_launch_bundle(u32 app_id)
{
    u32 i;
    for (i = 0; i < DEVX_MAX_BUNDLES; i++) {
        if (bundles[i].valid && bundles[i].app_id == app_id) {
            devx_stats.framework.bundles_active++;
            devx_stats.framework.universal_launches++;
            audit_record(AUDIT_DEVX, bundles[i].owner_pid, app_id, 0x4C41554Eu); /* LAUN */
            return 0;
        }
    }
    return -1;
}

int devx_pkg_install(u32 pkg_id, u32 version, u32 manifest_hash)
{
    u32 i;
    if (version == 0 || manifest_hash == 0) {
        devx_stats.pkg.install_failures++;
        return -1;
    }
    for (i = 0; i < DEVX_MAX_PACKAGES; i++) {
        if (pkgs[i].valid && pkgs[i].pkg_id == pkg_id) {
            devx_stats.pkg.install_failures++;
            return -1;
        }
    }
    for (i = 0; i < DEVX_MAX_PACKAGES; i++) {
        if (!pkgs[i].valid) {
            pkgs[i].pkg_id = pkg_id;
            pkgs[i].version = version;
            pkgs[i].manifest_hash = manifest_hash;
            pkgs[i].valid = 1;
            devx_stats.pkg.installed++;
            audit_record(AUDIT_DEVX, 0, pkg_id, 0x504B4749u); /* PKGI */
            return 0;
        }
    }
    devx_stats.pkg.install_failures++;
    return -1;
}

int devx_pkg_update(u32 pkg_id, u32 version, u32 manifest_hash)
{
    u32 i;
    if (version == 0 || manifest_hash == 0) {
        return -1;
    }
    for (i = 0; i < DEVX_MAX_PACKAGES; i++) {
        if (pkgs[i].valid && pkgs[i].pkg_id == pkg_id) {
            pkgs[i].version = version;
            pkgs[i].manifest_hash = manifest_hash;
            devx_stats.pkg.updated++;
            audit_record(AUDIT_DEVX, 0, pkg_id, 0x50554744u); /* PUGD */
            return 0;
        }
    }
    return -1;
}

int devx_pkg_remove(u32 pkg_id)
{
    u32 i;
    for (i = 0; i < DEVX_MAX_PACKAGES; i++) {
        if (pkgs[i].valid && pkgs[i].pkg_id == pkg_id) {
            pkgs[i].valid = 0;
            devx_stats.pkg.removed++;
            audit_record(AUDIT_DEVX, 0, pkg_id, 0x504B4752u); /* PKGR */
            return 0;
        }
    }
    return -1;
}

int devx_api_register(u32 api_id, u32 ver_major, u32 ver_minor)
{
    u32 i;
    for (i = 0; i < DEVX_MAX_APIS; i++) {
        if (apis[i].valid && apis[i].api_id == api_id) {
            return -1;
        }
    }
    for (i = 0; i < DEVX_MAX_APIS; i++) {
        if (!apis[i].valid) {
            apis[i].api_id = api_id;
            apis[i].ver_major = ver_major;
            apis[i].ver_minor = ver_minor;
            apis[i].valid = 1;
            devx_stats.api.registered++;
            audit_record(AUDIT_DEVX, 0, api_id, 0x41504952u); /* APIR */
            return 0;
        }
    }
    return -1;
}

int devx_api_call(u32 api_id, u32 req_major)
{
    u32 i;
    for (i = 0; i < DEVX_MAX_APIS; i++) {
        if (apis[i].valid && apis[i].api_id == api_id) {
            devx_stats.api.calls++;
            if (apis[i].ver_major != req_major) {
                devx_stats.api.compat_adaptations++;
            }
            audit_record(AUDIT_DEVX, 0, api_id, 0x41504943u); /* APIC */
            return 0;
        }
    }
    return -1;
}

int devx_compat_launch(u8 target, u32 app_hash)
{
    if (app_hash == 0) {
        devx_stats.compat.blocked++;
        return -1;
    }
    if (target == DEVX_COMPAT_LINUX) {
        devx_stats.compat.linux_launches++;
        audit_record(AUDIT_DEVX, 0, app_hash, 0x4C4E5858u); /* LNXX */
        return 0;
    }
    if (target == DEVX_COMPAT_WINDOWS) {
        devx_stats.compat.windows_launches++;
        audit_record(AUDIT_DEVX, 0, app_hash, 0x57494E58u); /* WINX */
        return 0;
    }
    devx_stats.compat.blocked++;
    return -1;
}

int devx_query_status(devx_status_t *out)
{
    if (!out) {
        return -1;
    }
    *out = devx_stats;
    return 0;
}
