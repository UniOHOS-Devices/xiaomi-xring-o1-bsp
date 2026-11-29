/* SPDX-License-Identifier: Apache-2.0
 * dijun_smart_aod_core.h - Post-Wave 4.8 Raise-to-Wake / Single-Tap 5s 1Hz Smart AOD Backend
 *
 * Implements the hardware-safe Smart AOD state machine for dijun (XRING O1 1440x3200 LTPO OLED):
 *   - Idle screen-off remains at BRI=0 + DSI=disabled (0 mW, poll(-1) s2idle compatible).
 *   - Raise-to-wake (lsm6dsvq320x IMU lift gesture) or single-tap (KEY_GOTO 354) wakes
 *     1Hz LTPO Smart AOD at <= 327 hardware brightness (~15 nits) with +/-8px anti-burn-in
 *     pixel shift, clock/battery/notification badge state, and (500 permil, 782 permil)
 *     ultrasonic fingerprint ring anchor (r=92px).
 *   - Automatically returns to BRI=0 + doze_brightness=0 + s2idle after 5000 ms (configurable
 *     via DijunControl.hap in /data/vendor/dijun/smart_aod.conf or aod_gesture.conf).
 *   - Hard OLED safety invariant: explicit AOD=OFF / force_aod_off=1 / aod.conf enable=0
 *     immediately enforces BRI=0 + doze_brightness=0 and blocks all activations.
 *   - ZERO DRM master opens, ZERO abort(), ZERO fchmod(), ZERO emutls, TSan-clean.
 */
#ifndef DIJUN_SMART_AOD_CORE_H
#define DIJUN_SMART_AOD_CORE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_SMART_AOD_VERSION         "1.0.0-postw48-smart-aod"
#define DIJUN_SMART_AOD_DEFAULT_DUR_MS  5000U
#define DIJUN_SMART_AOD_MIN_DUR_MS      2000U
#define DIJUN_SMART_AOD_MAX_DUR_MS      15000U
#define DIJUN_SMART_AOD_TICK_MS         1000U   /* Strict 1Hz LTPO AOD cadence */
#define DIJUN_SMART_AOD_MAX_HW_BL       327U    /* ~15 nits ceiling on 16383-step panel */
#define DIJUN_SMART_AOD_SHIFT_BOUND_PX  8       /* +/-8px anti-burn-in orbit */
#define DIJUN_SMART_AOD_FP_X_PERMIL     500U    /* Goodix 3D ultrasonic X anchor (720 px) */
#define DIJUN_SMART_AOD_FP_Y_PERMIL     782U    /* Goodix 3D ultrasonic Y anchor (2502 px) */
#define DIJUN_SMART_AOD_FP_RADIUS_PX    92U
#define DIJUN_SMART_AOD_KEY_SINGLE_TAP  354U    /* KEY_GOTO (0x162) from xiaomi-touch */

typedef enum {
    SMART_AOD_STATE_OFF        = 0,
    SMART_AOD_STATE_ACTIVE_1HZ = 1,
    SMART_AOD_STATE_SCREEN_ON  = 2,
} smart_aod_state_t;

typedef enum {
    SMART_AOD_TRIG_NONE        = 0,
    SMART_AOD_TRIG_RAISE_WRIST = 1, /* lsm6dsvq320x lift-to-wake */
    SMART_AOD_TRIG_SINGLE_TAP  = 2, /* Touch IC single-tap KEY_GOTO */
} smart_aod_trigger_t;

typedef struct {
    uint8_t  aod_enabled;           /* 1=allow Smart AOD, 0=disabled */
    uint8_t  force_aod_off;         /* 1=hard burn-in/test lock -> AOD=OFF & BRI=0 */
    uint8_t  raise_to_wake_aod;     /* 1=lsm6dsvq320x pickup triggers 5s 1Hz AOD */
    uint8_t  single_tap_aod_5s;     /* 1=single tap triggers 5s 1Hz AOD */
    uint8_t  pocket_guard;          /* 1=block activation when prox_near && lux<=0.5 */
    uint32_t duration_ms;           /* default 5000 ms, clamped [2000..15000] */
    uint32_t max_bri_hw;            /* clamped [1..327], default 327 (~15 nits) */
    uint32_t refresh_hz;            /* fixed 1 Hz during Smart AOD */
    uint8_t  pixel_shift_px;        /* clamped [0..8], default 8 */
} smart_aod_policy_t;

typedef struct {
    float    ax_mps2;
    float    ay_mps2;
    float    az_mps2;
    float    pitch_deg;
    uint64_t ts_ms;
} smart_aod_imu_sample_t;

typedef struct {
    char vendor_dir[256];
    char sysfs_root[256];

    smart_aod_policy_t policy;
    smart_aod_state_t  state;
    smart_aod_trigger_t last_trigger;

    /* Pocket & ambient environment */
    uint8_t  prox_near;
    float    ambient_lux;

    /* lsm6dsvq320x raise-to-wake gesture state */
    uint8_t  imu_was_flat;
    uint64_t imu_flat_ts_ms;
    uint64_t last_raise_ms;

    /* Active 5s 1Hz AOD window */
    uint64_t aod_start_ms;
    uint64_t aod_expire_ms;
    uint64_t aod_last_tick_ms;
    uint32_t aod_1hz_ticks;
    int32_t  shift_dx;
    int32_t  shift_dy;
    int32_t  fp_shift_dx;
    int32_t  fp_shift_dy;
    uint32_t doze_bl_target;
    uint64_t prng_state;

    /* Render metadata exported to composer/overlay consumer */
    uint32_t battery_pct;
    uint32_t notif_badges;
    uint32_t clock_hour;
    uint32_t clock_min;

    /* Logical brightness shadow & IPC telemetry (zero direct sysfs BL writes) */
    uint8_t  hw_blank_applied;
    uint32_t last_written_bri;
    uint32_t last_written_doze;
    uint64_t ipc_packets_sent;
    uint64_t activations_total;
    uint64_t activations_raise;
    uint64_t activations_tap;
    uint64_t auto_timeouts;
    uint64_t pocket_blocks;
    uint64_t forced_off_blocks;
    uint64_t bri0_enforcements;
    char     last_state_snapshot[896];

    pthread_mutex_t mu;
} smart_aod_ctx_t;

int  smart_aod_init(smart_aod_ctx_t *ctx, const char *vendor_dir, const char *sysfs_root);
void smart_aod_destroy(smart_aod_ctx_t *ctx);

/* Reload /data/vendor/dijun/{smart_aod.conf,aod_gesture.conf,aod.conf}; honors AOD=OFF */
int  smart_aod_reload_policy(smart_aod_ctx_t *ctx);

/* Explicit hard lock for automated tests, stress teardown, or DijunControl toggle */
int  smart_aod_force_off(smart_aod_ctx_t *ctx, bool lock_off);

/* Update proximity/lux/display-on environment */
void smart_aod_update_env(smart_aod_ctx_t *ctx, uint8_t prox_near, float ambient_lux,
                          uint8_t screen_on);

/* Update metadata shown in Smart AOD frame (clock, battery %, notification badges) */
void smart_aod_update_metadata(smart_aod_ctx_t *ctx, uint32_t hour, uint32_t min,
                               uint32_t battery_pct, uint32_t notif_badges);

/* Process lsm6dsvq320x IMU sample; returns 1 if raise-to-wake activated AOD, 0 otherwise */
int  smart_aod_feed_imu(smart_aod_ctx_t *ctx, const smart_aod_imu_sample_t *sample);

/* Process direct trigger (single-tap KEY_GOTO=354 or sensor hub raise-to-wake) */
int  smart_aod_trigger(smart_aod_ctx_t *ctx, smart_aod_trigger_t trig, uint64_t now_ms);

/* Advance 1Hz tick & 5000ms auto-blank timer; returns next poll timeout_ms (-1 if OFF/s2idle) */
int  smart_aod_tick(smart_aod_ctx_t *ctx, uint64_t now_ms);

/* Export atomic in-place state file to <vendor_dir>/smart_aod.state */
int  smart_aod_write_state(smart_aod_ctx_t *ctx, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SMART_AOD_CORE_H */
