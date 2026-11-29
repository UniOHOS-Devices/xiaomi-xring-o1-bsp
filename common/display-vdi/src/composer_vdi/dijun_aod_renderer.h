/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Wave 4.9B Track 1: Xiaomi o2s 1Hz GRAM Hardware AOD Pure-Black Renderer.
 *
 * Renders into a linear DRM_FORMAT_XRGB8888 dumb_buffer:
 *   - 100% pure black background (0x00000000, OLED subpixels completely off);
 *   - Thin-stroke HH:MM digital clock, date/weekday & battery% + charging badge;
 *   - 16-step +/-16px even-aligned Lissajous anti-burn-in orbit for upper text;
 *   - Goodix 3D ultrasonic fingerprint guide ring at (720, 2502), r=92px on
 *     1440x3200 with <= +/-2px micro-jitter and rotating dashed phase (zero
 *     optical HBM bright spot);
 *   - Live OPR verification enforcing lit_pixels < 0.8% (< 8000 ppm).
 */
#ifndef DIJUN_AOD_RENDERER_H
#define DIJUN_AOD_RENDERER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_AOD_PANEL_REF_W        1440u
#define DIJUN_AOD_PANEL_REF_H        3200u
#define DIJUN_AOD_FP_REF_CX          720
#define DIJUN_AOD_FP_REF_CY          2502
#define DIJUN_AOD_FP_REF_RADIUS      92
#define DIJUN_AOD_MAX_OPR_PPM        8000u /* 0.8% = 8000 ppm (< 1.0% redline) */
#define DIJUN_AOD_LISSAJOUS_STEPS    16u
#define DIJUN_AOD_LISSAJOUS_MAX_PX   16
#define DIJUN_AOD_FP_JITTER_MAX_PX   2

struct dijun_aod_frame_info {
	uint8_t  hour;          /* 0..23 */
	uint8_t  minute;        /* 0..59 */
	uint8_t  month;         /* 1..12 */
	uint8_t  mday;          /* 1..31 */
	uint8_t  wday;          /* 0=SUN .. 6=SAT */
	uint8_t  battery_pct;   /* 0..100 */
	uint8_t  charging;      /* 0 or 1 */
	uint8_t  show_fp_ring;  /* 1 = render ultrasonic guide ring at (720, 2502) */
	uint32_t shift_step;    /* Monotonic minute/tick index */
};

struct dijun_aod_render_stats {
	uint64_t total_pixels;
	uint64_t lit_pixels;
	uint32_t opr_ppm;       /* lit_pixels * 1,000,000 / total_pixels */
	int32_t  clock_dx;      /* [-16..+16] even Lissajous X offset */
	int32_t  clock_dy;      /* [-16..+16] even Lissajous Y offset */
	int32_t  fp_cx;         /* Actual fingerprint ring center X */
	int32_t  fp_cy;         /* Actual fingerprint ring center Y */
	int32_t  fp_dx;         /* [-2..+2] ultrasonic micro-jitter X */
	int32_t  fp_dy;         /* [-2..+2] ultrasonic micro-jitter Y */
	int32_t  fp_radius;     /* Ring outer radius in pixels */
	uint32_t center_pixel;  /* Pixel at exact sensor center (must be 0x00000000, no optical spot) */
};

void dijun_aod_lissajous_offset(uint32_t step, int32_t *out_dx, int32_t *out_dy);
void dijun_aod_fp_micro_offset(uint32_t step, int32_t *out_dx, int32_t *out_dy);
void dijun_aod_sample_env_info(uint32_t shift_step, struct dijun_aod_frame_info *out_info);

int dijun_aod_render_frame(uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, const struct dijun_aod_frame_info *info,
	struct dijun_aod_render_stats *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_AOD_RENDERER_H */
