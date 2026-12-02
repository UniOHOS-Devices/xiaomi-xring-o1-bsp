/* SPDX-License-Identifier: Apache-2.0
 * xring_haptics.h - Xiaomi 15S Pro (`dijun`) CS40L26A Linear Haptics Driver
 * (`cs40l26_input` evdev + sysfs vibrator fallback, `WT_TYPE_V6_PWLE` DVL +
 * `5.25ms` `30Hz` CLAB active brake, `<= 58% VBST`, zero `3.9 kHz` knock,
 * automatic mute when disabled or screen blanked).
 */
#ifndef XRING_O1_HAPTICS_H
#define XRING_O1_HAPTICS_H

#include <linux/input.h>
#include <stddef.h>
#include <stdint.h>

#define XRING_CS40L26_INPUT_NAME     "cs40l26_input"
#define XRING_CS40L26_PWLE_HDR_DVL   0x02000CU  /* DVL bit (0x02) | WT_TYPE_V6_PWLE (0x0C) */
#define XRING_CS40L26_TYPE12_ID      0x0C00U
#define XRING_CS40L26_CLAB_FREQ_Q102 0x0078U    /* 30.0 Hz sentinel for CLAB active brake */

/* Strict Recovery Safety Ceiling: <= 64% VBST (dijun CS40L26A verified), >= 5.25 ms (21 qms) CLAB brake */
#define XRING_HAP_SAFE_MAX_VBST_PCT  64U
#define XRING_HAP_SAFE_MAX_LVL12     0x051FU    /* (64 * 0x07FF + 50) / 100 == 1311 == 0x051F */
#define XRING_HAP_SAFE_MAX_Q15       0x51EAU    /* (64 * 0x7FFF + 50) / 100 == 20970 == 0x51EA */
#define XRING_HAP_MIN_CLAB_QMS       21U        /* 21 * 0.25 ms == 5.25 ms CLAB brake */
#define XRING_HAP_MAX_DRIVE_QMS      11U        /* <= 2.75 ms overdrive + taper */

typedef enum {
    XRING_HAP_TAP_CRISP      = 0, /* Button / QWERTY key click (48%..58% VBST, 2.50ms + 5.50ms CLAB) */
    XRING_HAP_SWITCH_TOGGLE  = 1, /* Capsule switch / slider detent (54%..62% VBST, 2.75ms + 5.50ms CLAB) */
    XRING_HAP_UNLOCK_SUCCESS = 2  /* Slide-to-Unlock completion (58%..64% VBST, 2.75ms + 6.00ms CLAB) */
} xring_haptic_preset_t;

#define XRING_HAP_MIN_STRENGTH_PCT   10U
#define XRING_HAP_MAX_STRENGTH_PCT   100U
#define XRING_HAP_STEP_STRENGTH_PCT  10U
#define XRING_HAP_DEF_STRENGTH_PCT   70U

typedef struct {
    int dev_fd;
    int active_effect_id;
    int use_sysfs_fallback;
    int enabled;                 /* 1 = enabled (default), 0 = muted in Settings */
    uint8_t strength_pct;        /* 10..100% user slider (default 65%) */
    int screen_blanked;          /* 1 = muted while screen is blanked */
    uint32_t trigger_count;
    uint32_t suppressed_count;
    char dev_path[256];
    char sysfs_vib_dir[256];
} xring_haptics_ctx_t;

/* Encode a 5-segment DVL + 5.25ms CLAB active-braking PWLE (`32` int16_t = `64` bytes) */
int xring_haptics_encode_pwle(uint8_t atk_qms, uint8_t taper_qms, uint8_t brake_qms,
                              uint8_t peak_vbst_pct, uint8_t taper_vbst_pct,
                              uint16_t atk_hz, uint16_t settle_hz,
                              int16_t out_s16[32]);

/* Encode a 2-word Bank-0 RAM short waveform fallback (`custom_len = 2`) */
void xring_haptics_encode_ram_wave(int8_t ram_index, uint8_t target_vbst_pct,
                                   int16_t out_pkt[2], int16_t *out_mag_q15,
                                   uint16_t *out_dur_ms);

/* Layer-2 hardware safety firewall before any EVIOCSFF ioctl */
int xring_haptics_validate_effect(const struct ff_effect *eff);

void xring_haptics_init(xring_haptics_ctx_t *ctx,
                        const char *dev_input_dir,
                        const char *leds_vib_dir,
                        int scan_hw);
void xring_haptics_close(xring_haptics_ctx_t *ctx);

void xring_haptics_set_enabled(xring_haptics_ctx_t *ctx, int enabled);
uint8_t xring_haptics_snap_strength_pct(int raw_pct);
void xring_haptics_set_strength_pct(xring_haptics_ctx_t *ctx, uint8_t strength_pct);
void xring_haptics_set_blanked(xring_haptics_ctx_t *ctx, int blanked);

int xring_haptics_trigger(xring_haptics_ctx_t *ctx, xring_haptic_preset_t preset);

#endif
