/* SPDX-License-Identifier: Apache-2.0
 * touch_aod_core.h - Pure Event-Driven Screen-Off Single-Tap 5s 1Hz AOD,
 * Double-Tap Wake, Lockscreen Double-Tap Sleep, Pocket Guard & /dev/xiaomi-touch
 * 90W/50W Fast-Charge Hardware Anti-Noise Controller.
 *
 * Hard Invariants:
 *   - Zero /dev/dri/card0 opens (strictly sysfs backlight/doze + uinput/evdev)
 *   - Zero abort(), zero fchmod(), zero emutls
 *   - Post-test blanking lock: force_aod_off=1 OR aod_enabled=0 immediately forces BRI=0
 *     and suppresses any AOD illumination!
 *   - Pocket guard: (prox_near == 1 && ambient_lux <= 0.5f) suppresses both single-tap AOD
 *     and double-tap wake in pocket/bag.
 */
#ifndef DIJUN_TOUCH_AOD_CORE_H
#define DIJUN_TOUCH_AOD_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Exact ABI from dijun-kernel-oss/xiaomi-modules/touch_driver/xiaomi/ */
#define XM_TOUCH_MAGIC               'T'
#define XM_TOUCH_CMD_COMMON_DATA     0U
#define XM_TOUCH_CMD_SELECT_TOUCH_ID 3U

#define XM_TOUCH_OP_SET_CUR_VALUE    0U
#define XM_TOUCH_OP_GET_CUR_VALUE    1U

#define XM_TOUCH_MODE_GAME           0U
#define XM_TOUCH_MODE_EDGE_FILTER    7U
#define XM_TOUCH_MODE_REPORT_RATE    9U
#define XM_TOUCH_MODE_SINGLE_TAP     11U   /* 0x02 -> KEY_GOTO (0x162 = 354) */
#define XM_TOUCH_MODE_DOUBLE_TAP     14U   /* 0x04 -> KEY_WAKEUP (143) */
#define XM_TOUCH_MODE_CHARGING_STATE 1010U /* DATA_MODE_61: 0=off, 3=wired, 5=wireless */

#define XM_CHG_STATE_NONE            0
#define XM_CHG_STATE_WIRED_FAST      3     /* CHARGING | WIRED_CHARGING (90W PPS/MiTurbo) */
#define XM_CHG_STATE_WIRELESS_FAST   5     /* CHARGING | WIRELESS_CHARGING (50W Wireless) */

#define TOUCH_KEY_WAKEUP             143U
#define TOUCH_KEY_POWER              116U
#define TOUCH_KEY_SLEEP              142U
#define TOUCH_KEY_GOTO_SINGLE_TAP    354U  /* 0x162 */

#define AOD_DEFAULT_DURATION_MS      5000ULL
#define AOD_TICK_INTERVAL_MS         1000ULL /* Strict 1Hz AOD refresh cadence */
#define AOD_HW_MAX_BRIGHTNESS        327U    /* Hardware safe low-power AOD ceiling */
#define AOD_PIXEL_SHIFT_MAX_PX       8       /* +/-8px anti-burn-in orbit */

typedef struct {
    int8_t   touch_id;
    uint8_t  cmd;
    uint16_t mode;
    uint16_t data_len;
    int32_t  data_buf[256];
} xm_touch_common_data_t;

typedef enum {
    AOD_DISP_SCREEN_OFF = 0,
    AOD_DISP_AOD_5S_1HZ = 1,
    AOD_DISP_SCREEN_ON  = 2,
} aod_disp_state_t;

typedef struct {
    uint8_t  aod_enabled;            /* 1=allow 5s 1Hz AOD, 0=disabled */
    uint8_t  force_aod_off;          /* 1=hard test/burn-in override -> lock BRI=0 */
    uint8_t  single_tap_aod_5s;      /* 1=0x02 triggers 5s 1Hz AOD */
    uint8_t  double_tap_wake;        /* 1=0x04 triggers KEY_WAKEUP */
    uint8_t  lockscreen_dt2s;        /* 1=double-tap blank lockscreen sleeps display */
    uint8_t  pocket_guard;           /* 1=block wake/AOD when prox_near && lux<=0.5 */
    uint32_t aod_duration_ms;        /* default 5000 ms */
    uint32_t aod_max_bri_hw;         /* clamped <= 327 */
    uint8_t  edge_reject_level;      /* 0..3 curved edge filter */
    uint8_t  game_touch_boost;       /* 0 or 1 */
    uint8_t  fastchg_antinoise_auto; /* 0 or 1 */
} touch_aod_policy_t;

typedef int (*xm_touch_ioctl_hook_t)(unsigned long req, const xm_touch_common_data_t *pkt, void *user);
typedef int (*key_emit_hook_t)(uint16_t key_code, void *user);

typedef struct {
    char vendor_dir[256];
    char sysfs_root[256];
    char xm_touch_dev_path[256];

    touch_aod_policy_t policy;
    aod_disp_state_t   disp_state;

    uint8_t  prox_near;
    float    ambient_lux;
    uint8_t  on_lockscreen;

    uint64_t aod_start_ms;
    uint64_t aod_expire_ms;
    uint64_t aod_last_1hz_tick_ms;
    uint32_t aod_1hz_ticks;
    int32_t  pixel_shift_dx;
    int32_t  pixel_shift_dy;
    uint32_t last_written_bri;

    /* Lockscreen blank-area double-tap to sleep tracker */
    uint64_t last_ls_tap_ms;
    int32_t  last_ls_tap_x;
    int32_t  last_ls_tap_y;

    /* Cached xiaomi-touch mode states to avoid redundant ioctl churn */
    int32_t  applied_chg_state;
    int32_t  applied_edge_level;
    int32_t  applied_game_boost;
    int32_t  applied_single_tap;
    int32_t  applied_double_tap;

    /* Telemetry counters */
    uint64_t pocket_blocks;
    uint64_t aod_activations;
    uint64_t aod_auto_sleeps;
    uint64_t aod_forced_off_blocks;
    uint64_t dt2w_wakeups;
    uint64_t dt2s_sleeps;
    uint64_t chg_antinoise_updates;
    uint64_t ioctl_calls;
    char     last_snapshot_body[640];

    xm_touch_ioctl_hook_t ioctl_hook;
    void                 *ioctl_user;
    key_emit_hook_t       key_hook;
    void                 *key_user;
} touch_aod_ctx_t;

void touch_aod_init(touch_aod_ctx_t *ctx, const char *vendor_dir,
                    const char *sysfs_root, const char *xm_touch_dev);

int touch_aod_reload_policy(touch_aod_ctx_t *ctx);

void touch_aod_update_environment(touch_aod_ctx_t *ctx, uint8_t prox_near,
                                  float ambient_lux, uint8_t screen_on,
                                  uint8_t on_lockscreen);

/* Sync charging anti-noise (90W wired=3, 50W wireless=5, none=0) & touch modes */
int touch_aod_sync_hw_modes(touch_aod_ctx_t *ctx, int wired_online, int wireless_online);

/* Handle screen-off gesture key (TOUCH_KEY_GOTO_SINGLE_TAP or TOUCH_KEY_WAKEUP) */
int touch_aod_handle_gesture_key(touch_aod_ctx_t *ctx, uint16_t key_code, uint64_t now_ms);

/* Handle lockscreen tap coordinate (1440x3200 panel space) for blank-area double-tap sleep */
int touch_aod_handle_lockscreen_tap(touch_aod_ctx_t *ctx, int32_t x_px, int32_t y_px, uint64_t now_ms);

/* Advance 1Hz AOD pixel-shift & 5000ms auto-BRI=0 timer; returns next timeout_ms (-1 if infinite) */
int touch_aod_tick(touch_aod_ctx_t *ctx, uint64_t now_ms);

/* Notify composer_vdi <2ms 120Hz touch boost on screen-ON touch down */
int touch_aod_notify_touch_boost(touch_aod_ctx_t *ctx, uint64_t now_ms);

/* Export runtime state snapshot to /data/vendor/dijun/touch_aod.state in-place */
int touch_aod_write_state_snapshot(touch_aod_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif
