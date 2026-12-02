/* SPDX-License-Identifier: Apache-2.0
 * xring_stage1_router.h - Upgraded v22 `init_boot_b` Stage-1 Smart Router
 * Fixes all legacy hardware entry gaps:
 *   1. Private `/stage1_dev` tmpfs + sysfs char/block populator (`# CONFIG_DEVTMPFS is not set`)
 *   2. Exact bootconfig `hwid.ko` numeric params + 15-module UFS & `dijun_wdt_pm_guard` closure
 *   3. `rec_populate_block_by_name` BEFORE reading `misc` & `recovery_b`
 *   4. Dual `misc` BCB (`0x0000` `boot-updater`/`--user_wipe_data`) + `DJBC` (`0x1000`) +
 *      `500ms` `KEY_VOLUMEUP` + `bootconfig` 4-way routing!
 */
#ifndef XRING_O1_STAGE1_ROUTER_H
#define XRING_O1_STAGE1_ROUTER_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    STAGE1_SLOT_UNKNOWN = 0,
    STAGE1_SLOT_A       = 1,
    STAGE1_SLOT_B       = 2
} stage1_slot_t;

typedef enum {
    STAGE1_ROUTE_FAIL_CLOSED_HOLD    = 0,
    STAGE1_ROUTE_STOCK_A_PASSTHROUGH = 1,
    STAGE1_ROUTE_HMOS_MAIN           = 2,
    STAGE1_ROUTE_RECOVERY_UI         = 3,
    STAGE1_ROUTE_RECOVERY_AUTO_OTA   = 4,
    STAGE1_ROUTE_FASTBOOTD           = 5,
    STAGE1_ROUTE_RECOVERY_WIPE_DATA  = 6
} stage1_route_t;

typedef struct {
    stage1_slot_t active_slot;
    stage1_route_t route;
    int djbc_consumed;
    int bcb_matched;
    int fallback_from_corrupt_recovery;
    char ota_pkg_path[128];
    char reason[64];
} stage1_route_plan_t;

int stage1_prepare_early_devfs(const char *root_prefix);
stage1_slot_t stage1_detect_active_slot(const char *cmdline, const char *bootconfig);

int stage1_decide_route_v22(const char *misc_path,
                            int volup_pressed,
                            const char *cmdline,
                            const char *bootconfig,
                            stage1_route_plan_t *out_plan);

int stage1_unpack_recovery_bootimg(const char *recovery_img_path,
                                   const char *dest_root_dir,
                                   uint32_t *out_files_unpacked,
                                   char *err_buf, size_t err_cap);

int stage1_prepare_recovery_or_fallback(const char *recovery_img_path,
                                        const char *dest_root_dir,
                                        stage1_route_plan_t *io_plan,
                                        char *err_buf, size_t err_cap);

#endif
