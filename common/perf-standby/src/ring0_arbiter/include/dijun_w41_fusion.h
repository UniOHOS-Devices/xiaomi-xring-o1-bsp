/* SPDX-License-Identifier: Apache-2.0
 * dijun_w41_fusion.h - Public C11 interfaces for all 5 Wave 4.1 Hyper-Convergence modules.
 */
#ifndef DIJUN_W41_FUSION_H
#define DIJUN_W41_FUSION_H

#include "dijun_w41_common.h"
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * [Module 1] Android Container 0.0% CPU Absolute Freezer + Stealth Filter
 * ========================================================================== */
#define ANCO_DEFAULT_GRACE_MS          30000ULL
#define ANCO_THAW_BUDGET_US            2000ULL
#define ANCO_DEFAULT_CGROUP_REL        "/sys/fs/cgroup/anco_hmos/cgroup.freeze"
#define ANCO_DEFAULT_SOCK_REL          "/data/vendor/dijun/fusion/anco_freezer.sock"
#define ANCO_DEFAULT_STATUS_REL        "/data/vendor/dijun/fusion/anco_freezer.status"

typedef enum {
    ANCO_STATE_FOREGROUND           = 0,
    ANCO_STATE_BG_ALLOWLIST_ACTIVE  = 1,
    ANCO_STATE_BG_GRACE_COUNTDOWN   = 2,
    ANCO_STATE_FROZEN               = 3
} anco_freeze_state_t;

typedef struct {
    pthread_mutex_t lock;
    char sysroot[W41_PATH_MAX];
    char cgroup_freeze_path[W41_PATH_MAX];
    char status_path[W41_PATH_MAX];
    int freeze_fd;                  /* Pre-opened FD for <2ms (sub-100us) pwrite thaw */
    uint64_t grace_ms;
    anco_freeze_state_t state;
    bool has_foreground_focus;
    bool audio_whitelist_active;
    bool nav_whitelist_active;
    uint64_t bg_entered_ms;
    uint64_t freeze_count;
    uint64_t thaw_count;
    uint64_t last_thaw_latency_us;
    uint64_t max_thaw_latency_us;
    char active_pkg[128];
} anco_freezer_t;

int anco_freezer_init(anco_freezer_t *fz, const char *sysroot,
                      const char *cgroup_rel, uint64_t grace_ms);
void anco_freezer_destroy(anco_freezer_t *fz);

int anco_freezer_update_signals(anco_freezer_t *fz, bool fg_focus,
                                bool audio_active, bool nav_active,
                                const char *pkg_name, uint64_t now_ms);
int anco_freezer_tick(anco_freezer_t *fz, uint64_t now_ms);
int anco_freezer_wake_instant(anco_freezer_t *fz, const char *reason,
                              uint64_t now_ms, uint64_t *out_latency_us);
int anco_freezer_handle_ipc_line(anco_freezer_t *fz, const char *cmd_line,
                                 uint64_t now_ms, char *reply, size_t reply_cap);
int anco_freezer_format_status(anco_freezer_t *fz, char *out_json, size_t cap);

/* Stealth procfs / mountinfo / cgroup sanitizers against hardened packer detection */
int anco_sanitize_mountinfo(const char *raw_mountinfo, char *out_buf, size_t out_cap,
                            uint32_t *out_rewritten_lines);
int anco_sanitize_cgroup(const char *raw_cgroup, char *out_buf, size_t out_cap);

/* ==========================================================================
 * [Module 2] Tri-OS Hardware Resource Ring-0 Audio Arbiter (Guardrail 4)
 * ========================================================================== */
#define RING0_PREEMPT_BUDGET_US        5000ULL
#define RING0_DEFAULT_SOCK_REL         "/data/vendor/dijun/fusion/ring0_arbiter.sock"
#define RING0_ANCO_CTRL_REL            "/data/virt_service/rgm_hmos/anco_audio_arbiter.ctrl"
#define RING0_LINUX_CTRL_REL           "/data/linux-chroot/run/linux_audio_arbiter.ctrl"
#define RING0_STATUS_REL               "/data/vendor/dijun/fusion/ring0_arbiter.status"

typedef enum {
    RING0_CALL_IDLE      = 0,
    RING0_CALL_RINGING   = 1,
    RING0_CALL_ACTIVE    = 2,
    RING0_CALL_EMERGENCY = 3
} ring0_call_state_t;

typedef struct {
    pthread_mutex_t lock;
    char sysroot[W41_PATH_MAX];
    char anco_ctrl_path[W41_PATH_MAX];
    char linux_ctrl_path[W41_PATH_MAX];
    char linux_sock_path[W41_PATH_MAX];
    char status_path[W41_PATH_MAX];
    int anco_ctrl_fd;
    int linux_ctrl_fd;

    ring0_call_state_t call_state;
    bool ring0_locked;

    /* Live stream occupancy reported by guest runtimes */
    bool anco_stream_playing;
    bool linux_stream_playing;
    bool wine_stream_playing;

    /* Saved pre-call playback flags so ONLY previously active streams resume on hangup */
    bool saved_anco_playing;
    bool saved_linux_playing;
    bool saved_wine_playing;

    /* Current yield/mute state enforced on guests */
    bool anco_suspended;
    bool linux_suspended;
    bool cs35l43_owned_by_hmos_call;
    bool mic_owned_by_hmos_call;

    uint64_t preempt_count;
    uint64_t restore_count;
    uint64_t last_preempt_latency_us;
    uint64_t max_preempt_latency_us;
} ring0_arbiter_t;

int ring0_arbiter_init(ring0_arbiter_t *arb, const char *sysroot);
void ring0_arbiter_destroy(ring0_arbiter_t *arb);

int ring0_arbiter_set_guest_streams(ring0_arbiter_t *arb,
                                    bool anco_playing, bool linux_playing, bool wine_playing);
int ring0_arbiter_on_call_state(ring0_arbiter_t *arb, ring0_call_state_t new_state,
                                uint64_t *out_latency_us);
int ring0_arbiter_handle_ipc_line(ring0_arbiter_t *arb, const char *cmd_line,
                                  char *reply, size_t reply_cap);
int ring0_arbiter_format_status(ring0_arbiter_t *arb, char *out_json, size_t cap);

/* ==========================================================================
 * [Module 3] Tri-OS Shared VFS Mounter & External EROFS Loop Mounter
 * ========================================================================== */
#define VFS_SHARED_BASE_REL            "/data/dijun-shared"
#define VFS_HMOS_UID                   20020000U
#define VFS_ANDROID_MEDIA_RW_GID       1023U
#define VFS_DEBIAN_USER_UID            1000U

typedef struct {
    int (*mkdir_fn)(void *ctx, const char *path, unsigned int mode);
    int (*chmod_dir_fn)(void *ctx, const char *path, unsigned int mode);
    int (*chown_fn)(void *ctx, const char *path, unsigned int uid, unsigned int gid);
    int (*mount_fn)(void *ctx, const char *src, const char *tgt,
                    const char *fstype, unsigned long flags, const char *data);
    int (*umount2_fn)(void *ctx, const char *tgt, int flags);
} w41_vfs_ops_t;

typedef struct {
    char sysroot[W41_PATH_MAX];
    char shared_base[W41_PATH_MAX];
    bool dry_run;
    bool allow_test_sysroot;
    uint32_t mounts_applied;
    uint32_t dirs_prepared;
} w41_vfs_ctx_t;

void w41_vfs_init_default_ops(w41_vfs_ops_t *ops);
int w41_vfs_validate_subpath(const char *shared_root, const char *candidate_subpath,
                             char *resolved_out, size_t out_cap,
                             char *err_buf, size_t err_cap);
int w41_vfs_setup_tri_os_shares(w41_vfs_ctx_t *vctx, const w41_vfs_ops_t *ops, void *ops_ctx,
                                char *report_json, size_t report_cap);
int w41_vfs_teardown_tri_os_shares(w41_vfs_ctx_t *vctx, const w41_vfs_ops_t *ops, void *ops_ctx,
                                   char *report_json, size_t report_cap);
int w41_mount_erofs_loop_ro(const char *erofs_img_path, const char *mount_point,
                            bool dry_run, char *out_loop_dev, size_t loop_cap);

/* ==========================================================================
 * [Module 4] Type-C DP-1 4K Workstation Guard Daemon (Guardrail 5)
 * ========================================================================== */
#define DP_INTERNAL_WIDTH              1440U
#define DP_INTERNAL_HEIGHT             3200U
#define DP_DEFAULT_EXT_WIDTH           3840U
#define DP_DEFAULT_EXT_HEIGHT          2160U
#define DP_DEFAULT_SAFE_RESTORE_BRI    819L

typedef enum {
    DP_GESTURE_NONE             = 0,
    DP_GESTURE_MOVE             = 1,
    DP_GESTURE_CLICK_LEFT       = 2,
    DP_GESTURE_CLICK_RIGHT      = 3,
    DP_GESTURE_SCROLL_WHEEL     = 4,
    DP_GESTURE_SWIPE3_FREEFORM  = 5
} dp_trackpad_gesture_t;

typedef struct {
    uint32_t finger_count;      /* 0=up, 1=single, 2=two-finger, 3=three-finger */
    bool is_down_edge;
    bool is_up_edge;
    float x0;                   /* Internal panel 0..1439 px */
    float y0;                   /* Internal panel 0..3199 px */
    float x1;                   /* Second finger if finger_count >= 2 */
    float y1;
    uint64_t timestamp_us;      /* 240Hz => ~4166 us step */
} dp_touch_sample_t;

typedef struct {
    dp_trackpad_gesture_t gesture;
    float cursor_x;             /* Clamped to [0, ext_width - 1] */
    float cursor_y;             /* Clamped to [0, ext_height - 1] */
    float delta_x;
    float delta_y;
    float wheel_dx;
    float wheel_dy;
} dp_pointer_out_t;

typedef struct {
    pthread_mutex_t lock;
    char sysroot[W41_PATH_MAX];
    char dp_status_path[W41_PATH_MAX];
    char dp_modes_path[W41_PATH_MAX];
    char bri_path[W41_PATH_MAX];
    char smart_chg_mode_path[W41_PATH_MAX];
    char sovereign_sock_path[W41_PATH_MAX];
    char state_json_path[W41_PATH_MAX];

    bool dp_connected;
    bool trackpad_mode_active;
    bool bypass80_active;
    bool unattended_bri_zero_lock;

    long saved_brightness;
    char saved_smart_chg_mode[32];

    uint32_t ext_width;
    uint32_t ext_height;
    float cursor_x;
    float cursor_y;
    float subpixel_rem_x;
    float subpixel_rem_y;

    /* Gesture tracking state */
    bool tracking_active;
    uint32_t max_fingers_seen;
    float prev_x0;
    float prev_y0;
    float prev_mid_x;
    float prev_mid_y;
    float start_x0;
    float start_y0;
    float total_travel_px;
    uint64_t gesture_start_us;
    uint64_t prev_sample_us;

    uint64_t hotplug_connect_count;
    uint64_t hotplug_disconnect_count;
    uint64_t samples_240hz_processed;
} dp_workstation_t;

int dp_workstation_init(dp_workstation_t *ws, const char *sysroot, bool unattended_bri_zero);
void dp_workstation_destroy(dp_workstation_t *ws);

int dp_workstation_poll_hotplug(dp_workstation_t *ws);
int dp_workstation_set_connected(dp_workstation_t *ws, bool connected,
                                 uint32_t ext_w, uint32_t ext_h);
int dp_workstation_feed_touch_240hz(dp_workstation_t *ws, const dp_touch_sample_t *sample,
                                    dp_pointer_out_t *out_ev);
int dp_workstation_handle_ipc_line(dp_workstation_t *ws, const char *cmd_line,
                                   char *reply, size_t reply_cap);
int dp_workstation_format_status(dp_workstation_t *ws, char *out_json, size_t cap);

/* ==========================================================================
 * [Module 5] BINFMT_MISC + FEX-Emu / Box64 + Wine Vulkan Suite (Route B2)
 * ========================================================================== */
#define BINFMT_X86_64_NAME             "dijun_x86_64"
#define BINFMT_WIN64_PE_NAME           "dijun_win64_pe"
#define BINFMT_DEFAULT_X86_INTERP      "/mnt/hyper_fusion/bin/dijun-x86_64-loader"
#define BINFMT_DEFAULT_PE_INTERP       "/mnt/hyper_fusion/bin/dijun-wine64-launcher"

typedef struct {
    bool kvm_present;           /* Expected false on dijun EL1 boot */
    bool x86_64_already_reg;
    bool win64_pe_already_reg;
    bool x86_64_registered_now;
    bool win64_pe_registered_now;
    char active_route[64];      /* Always "B2_BINFMT_FEX_BOX64_WINE_VULKAN" when kvm_present==false */
} w41_binfmt_result_t;

int w41_binfmt_build_spec(const char *entry_name, const char *arch_kind,
                          const char *interp_path, char *out_spec, size_t spec_cap);
int w41_binfmt_apply_idempotent(const char *sysroot, const char *x86_interp,
                                const char *pe_interp, bool dry_run,
                                w41_binfmt_result_t *out_res,
                                char *err_buf, size_t err_cap);
int w41_binfmt_unregister_all(const char *sysroot, bool dry_run);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_W41_FUSION_H */
