/* SPDX-License-Identifier: Apache-2.0
 * dijun_enforcing_boot_guard.h - Post-Wave 4.8 Cold-Boot SELinux Enforcing 90s Self-Rescue Watchdog
 * Target: /vendor/bin/dijun_enforcing_boot_guard (OHOS musl AArch64 PIE, PAC+BTI)
 * SELinux domain: u:r:dijun_selinux_probe:s0 (reuses existing exempt domain; new_domains == 0)
 *
 * Security & Reliability Contract:
 *   - Runs during first 90s (default) of cold boot under SELinux Enforcing=1.
 *   - Monitors 5 core vital signs:
 *       1) SceneBoard window ready (ohos.sceneboard/sceneboard/com.ohos.sceneboard alive + optional wms ready)
 *       2) foundation online
 *       3) composer_host normal frame submission (alive + frame counter advancing or ready)
 *       4) riladapter_host online (riladapter_host or dijun_ril_bridge)
 *       5) UserAuth SA 931 online (useriam + user_auth_host)
 *   - Supports heartbeat file renewal, crash-loop detection (>= 3 PID respawns -> rescue),
 *     and Recovery one-click reset flag (/data/vendor/dijun/disable_enforcing).
 *   - All 5 healthy -> atomically writes /data/vendor/dijun/BOOT_ENFORCING_OK and exits 0 (0% CPU).
 *   - Timeout / crash-loop / reset flag -> writes '0' to /sys/fs/selinux/enforce, captures real
 *     avc: denied lines to /data/vendor/dijun/last_enforcing_avc.log, enforces BRI=0, exits non-zero.
 *   - Strictly ZERO fchmod, ZERO abort, ZERO __thread/emutls, ZERO system()/popen().
 */
#ifndef DIJUN_ENFORCING_BOOT_GUARD_H
#define DIJUN_ENFORCING_BOOT_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_BOOT_GUARD_VERSION         "postw48-r2-enforcing-boot-guard-20261128"
#define DIJUN_BOOT_GUARD_DEFAULT_TIMEOUT 90u
#define DIJUN_BOOT_GUARD_DEFAULT_POLL_MS 1000u
#define DIJUN_BOOT_GUARD_STABLE_TICKS    2u
#define DIJUN_BOOT_GUARD_CRASH_LOOP_MAX  3u

#define DIJUN_BG_DEFAULT_ENFORCE_FILE    "/sys/fs/selinux/enforce"
#define DIJUN_BG_DEFAULT_OK_FILE         "/data/vendor/dijun/BOOT_ENFORCING_OK"
#define DIJUN_BG_DEFAULT_AVC_OUT         "/data/vendor/dijun/last_enforcing_avc.log"
#define DIJUN_BG_DEFAULT_DISABLE_FLAG    "/data/vendor/dijun/disable_enforcing"
#define DIJUN_BG_DEFAULT_FORCE_PERM      "/data/local/tmp/.force_permissive"
#define DIJUN_BG_DEFAULT_STATE_JSON      "/data/vendor/dijun/enforcing_guard/boot_guard_state.json"
#define DIJUN_BG_DEFAULT_HEARTBEAT       "/data/vendor/dijun/enforcing_guard/boot_heartbeat.seq"

enum dijun_bg_outcome {
    DIJUN_BG_OUTCOME_OK              = 0,  /* All 5 vital signs healthy -> BOOT_ENFORCING_OK */
    DIJUN_BG_OUTCOME_TIMEOUT_RESCUE  = 10, /* Timed out -> reverted Permissive=0 + AVC saved */
    DIJUN_BG_OUTCOME_CRASHLOOP_RESCUE= 11, /* Vital service crash-loop >= 3 -> Permissive=0 */
    DIJUN_BG_OUTCOME_RECOVERY_RESET  = 12, /* Recovery disable_enforcing flag -> Permissive=0 */
    DIJUN_BG_OUTCOME_DRY_RUN         = 0,
    DIJUN_BG_OUTCOME_ERR             = 2
};

struct dijun_bg_vitals {
    pid_t    sceneboard_pid;
    pid_t    foundation_pid;
    pid_t    composer_pid;
    pid_t    ril_pid;
    pid_t    useriam_pid;
    pid_t    user_auth_host_pid;
    bool     sceneboard_window_ready;
    bool     composer_frame_ok;
    uint64_t composer_frame_count;
    bool     all_healthy;
    char     missing_summary[160];
};

struct dijun_bg_cfg {
    const char *sys_root;          /* "/" in prod; temp dir in offline tests */
    const char *enforce_file;      /* Override path for /sys/fs/selinux/enforce */
    const char *ok_file;           /* /data/vendor/dijun/BOOT_ENFORCING_OK */
    const char *avc_out_file;      /* /data/vendor/dijun/last_enforcing_avc.log */
    const char *avc_source_file;   /* Optional dmesg/kmsg file override for offline tests */
    const char *disable_flag_file; /* /data/vendor/dijun/disable_enforcing */
    const char *force_perm_file;   /* /data/local/tmp/.force_permissive */
    const char *state_json_file;   /* /data/vendor/dijun/enforcing_guard/boot_guard_state.json */
    const char *heartbeat_file;    /* Optional heartbeat seq file for timeout renewal */
    const char *bri_file;          /* Optional backlight brightness file override */
    uint32_t    timeout_sec;       /* Default 90s */
    uint32_t    poll_ms;           /* Default 1000ms (10..5000ms) */
    uint32_t    stable_ticks;      /* Consecutive healthy polls before commit (default 2) */
    uint32_t    crash_loop_limit;  /* Respawn count triggering immediate rescue (default 3) */
    bool        keep_screen;
    bool        dry_run;
};

struct dijun_bg_result {
    enum dijun_bg_outcome outcome;
    int32_t               pre_enforce;
    int32_t               post_enforce;
    uint32_t              elapsed_ms;
    uint32_t              heartbeats_seen;
    uint32_t              avc_lines_captured;
    uint32_t              max_respawns;
    bool                  ok_marker_written;
    char                  reason[96];
    struct dijun_bg_vitals last_vitals;
};

void dijun_bg_default_cfg(struct dijun_bg_cfg *cfg);
bool dijun_bg_is_real_avc_denied(const char *line);
int  dijun_bg_extract_avc_denied(const char *raw_text, char *out_buf, size_t out_cap,
                                 uint32_t *out_count);
int  dijun_bg_check_vitals(const char *sys_root, uint64_t *io_prev_frames,
                           struct dijun_bg_vitals *out_v);
int  dijun_bg_run(const struct dijun_bg_cfg *cfg, struct dijun_bg_result *out_res);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_ENFORCING_BOOT_GUARD_H */
