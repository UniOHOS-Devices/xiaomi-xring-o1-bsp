/* SPDX-License-Identifier: Apache-2.0
 * xring_drm_fb.h - Xiaomi 15S Pro (`dijun`) `xring-drm.ko` Atomic KMS Double-Buffer
 * Display Engine (1440x3200 @ 120fps, Dynamic `/dev/dri/card*`, `disable_non_main_crtcs`,
 * `panel0-backlight` 25%/50%/75%/100% Brightness + BRI=0 Blank Guard & BMP Exporter).
 */
#ifndef XRING_O1_DRM_FB_H
#define XRING_O1_DRM_FB_H

#include <stddef.h>
#include <stdint.h>

#define XRING_FB_WIDTH            1440U
#define XRING_FB_HEIGHT           3200U
#define XRING_FB_TARGET_FPS       120U
#define XRING_FB_BPP              32U
#define XRING_FB_STRIDE           (XRING_FB_WIDTH * 4U)
#define XRING_FB_SIZE_BYTES       ((size_t)XRING_FB_STRIDE * (size_t)XRING_FB_HEIGHT)

#define XRING_PANEL_MAX_BRI_DEF   16383U
#define XRING_PANEL_SAFE_BRI_DEF  4096U
#define XRING_IDLE_BLANK_MS       30000ULL

struct xr_drm_mode_modeinfo {
    uint32_t clock;
    uint16_t hdisplay, hsync_start, hsync_end, htotal, hskew;
    uint16_t vdisplay, vsync_start, vsync_end, vtotal, vscan;
    uint32_t vrefresh, flags, type;
    char name[32];
};

typedef struct {
    uint64_t total_pixels;
    uint64_t non_bg_pixels;
    uint64_t accent_blue_pixels;
    uint64_t ready_green_pixels;
    uint64_t danger_red_pixels;
    uint64_t contrast_text_pixels;
    uint32_t frame_crc32;
} xring_fb_stats_t;

typedef struct {
    int drm_fd;
    int headless_mode;
    int screen_blanked;
    int front_idx;
    int powered_on;

    uint32_t crtc_id;
    uint32_t crtc_index;
    uint32_t all_crtcs[16];
    uint32_t count_crtcs;
    uint32_t conn_id;
    uint32_t primary_plane_id;
    uint32_t mode_blob_id;
    uint32_t crtc_ext_blob_id;
    uint32_t plane_ext_blob_id;
    uint32_t chosen_fourcc;
    uint32_t chosen_vrefresh;
    char chosen_mode_name[32];

    /* Cached OS4 6.18 xring-drm.ko KMS property IDs (avoid ~900 ioctls/frame) */
    uint32_t prop_conn_crtc_id;
    uint32_t prop_conn_power_mode;
    uint32_t prop_crtc_active;
    uint32_t prop_crtc_mode_id;
    uint32_t prop_crtc_update_en;
    uint32_t prop_crtc_ext_state;
    uint32_t prop_crtc_frame_no;
    uint32_t prop_plane_fb_id;
    uint32_t prop_plane_crtc_id;
    uint32_t prop_plane_src_x;
    uint32_t prop_plane_src_y;
    uint32_t prop_plane_src_w;
    uint32_t prop_plane_src_h;
    uint32_t prop_plane_crtc_x;
    uint32_t prop_plane_crtc_y;
    uint32_t prop_plane_crtc_w;
    uint32_t prop_plane_crtc_h;
    uint32_t prop_plane_ext_state;
    uint32_t prop_plane_sharefd;
    uint32_t prop_plane_sram;
    uint32_t prop_plane_cmdlist;

    uint64_t xring_frame_no;
    int init_fail_stage;
    int init_fail_errno;
    int last_commit_rc;
    int last_commit_errno;
    uint32_t commit_ok_count;
    uint32_t commit_fail_count;

    uint32_t dumb_handle[2];
    uint32_t fb_id[2];
    uint32_t dumb_pitch[2];
    uint64_t dumb_size[2];
    uint32_t *map_ptr[2];

    uint32_t *shadow_fb;
    uint64_t last_activity_ms;
    uint32_t max_brightness;
    uint32_t safe_brightness_val;
    uint32_t current_brightness;
    uint8_t brightness_pct;
    int auto_brightness;
    float smoothed_lux;
    int als_valid;
    uint32_t flip_count;
    char backlight_dir[256];
} xring_drm_ctx_t;

/* Select preferred mode: exact `1440x3200 @ 120fps` first, then highest refresh `1440x3200` */
uint32_t xring_drm_mode_effective_fps(const struct xr_drm_mode_modeinfo *m);
uint32_t xring_drm_pick_preferred_mode(const struct xr_drm_mode_modeinfo *modes,
                                       uint32_t count);

int xring_drm_init(xring_drm_ctx_t *ctx, int headless,
                   const char *backlight_sysfs_dir, uint64_t now_ms);
void xring_drm_destroy(xring_drm_ctx_t *ctx);

void xring_drm_present_rect(xring_drm_ctx_t *ctx,
                            int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                            const uint8_t *px_map, int is_last_part);
void xring_drm_clear_all_buffers(xring_drm_ctx_t *ctx);
void xring_drm_present_shadow_band(xring_drm_ctx_t *ctx, int32_t y0, int32_t y1);

int xring_drm_set_brightness_pct(xring_drm_ctx_t *ctx, uint8_t pct);
void xring_drm_set_auto_brightness(xring_drm_ctx_t *ctx, int enabled);
int xring_drm_poll_als_auto_brightness(xring_drm_ctx_t *ctx,
                                       const char *sys_root,
                                       const char *vendor_dir);
int xring_drm_set_blanked(xring_drm_ctx_t *ctx, int blanked);

int xring_drm_tick_idle_guard(xring_drm_ctx_t *ctx, uint64_t now_ms);
int xring_drm_notify_user_activity(xring_drm_ctx_t *ctx, uint64_t now_ms);
int xring_drm_force_bri0(xring_drm_ctx_t *ctx);

int xring_drm_export_bmp(const xring_drm_ctx_t *ctx, const char *bmp_path);
void xring_drm_compute_stats(const xring_drm_ctx_t *ctx, uint32_t bg_rgb24,
                             xring_fb_stats_t *out_stats);

#endif
