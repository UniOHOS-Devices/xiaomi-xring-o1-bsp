/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Wave 4.9B Track 1: Xiaomi o2s 1Hz GRAM Hardware AOD Pure-Black Renderer.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "dijun_aod_renderer.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dijun_sys.h"

/*
 * 16-step closed Lissajous (3:2 phase) orbit in [-16, +16] with strictly even
 * pixel coordinates so every shift preserves 2-pixel subpixel symmetry.
 */
static const int8_t k_lissajous_16[DIJUN_AOD_LISSAJOUS_STEPS][2] = {
	{   0,   0 },
	{   6,   8 },
	{  12,  14 },
	{  16,  16 },
	{  14,  10 },
	{   8,   2 },
	{   0,  -6 },
	{  -8, -14 },
	{ -14, -16 },
	{ -16, -12 },
	{ -12,  -4 },
	{  -6,   4 },
	{   2,  12 },
	{  10,  16 },
	{  16,  10 },
	{  10,   2 }
};

/*
 * Ultrasonic sensor micro-jitter bounded strictly within [-2, +2] px around
 * (720, 2502) so OLED subpixels alternate without moving the thumb off the
 * Goodix 3D ultrasonic transducer window.
 */
static const int8_t k_fp_micro_8[8][2] = {
	{  0,  0 },
	{  2,  0 },
	{  2,  2 },
	{  0,  2 },
	{ -2,  0 },
	{ -2, -2 },
	{  0, -2 },
	{  2, -2 }
};

void dijun_aod_lissajous_offset(uint32_t step, int32_t *out_dx, int32_t *out_dy)
{
	uint32_t idx = step % DIJUN_AOD_LISSAJOUS_STEPS;

	if (out_dx != NULL)
		*out_dx = (int32_t)k_lissajous_16[idx][0];
	if (out_dy != NULL)
		*out_dy = (int32_t)k_lissajous_16[idx][1];
}

void dijun_aod_fp_micro_offset(uint32_t step, int32_t *out_dx, int32_t *out_dy)
{
	uint32_t idx = step & 7u;

	if (out_dx != NULL)
		*out_dx = (int32_t)k_fp_micro_8[idx][0];
	if (out_dy != NULL)
		*out_dy = (int32_t)k_fp_micro_8[idx][1];
}

static int read_small_sysfs_text(const char *path, char *buf, size_t cap)
{
	int fd;
	long n;

	if (path == NULL || buf == NULL || cap < 2u)
		return -1;
	fd = dijun_sys_open_ro(path);
	if (fd < 0)
		return -1;
	n = dijun_sys_read(fd, buf, cap - 1u);
	(void)dijun_sys_close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	return (int)n;
}

void dijun_aod_sample_env_info(uint32_t shift_step, struct dijun_aod_frame_info *out_info)
{
	char buf[64];
	time_t now_sec = 0;
	struct tm tm_val;

	if (out_info == NULL)
		return;
	memset(out_info, 0, sizeof(*out_info));
	out_info->month = 1u;
	out_info->mday = 1u;
	out_info->battery_pct = 80u;
	out_info->charging = 0u;
	out_info->show_fp_ring = 1u;
	out_info->shift_step = shift_step;

	now_sec = time(NULL);
	if (now_sec > 0 && localtime_r(&now_sec, &tm_val) != NULL) {
		out_info->hour = (uint8_t)(tm_val.tm_hour >= 0 ? (tm_val.tm_hour % 24) : 0);
		out_info->minute = (uint8_t)(tm_val.tm_min >= 0 ? (tm_val.tm_min % 60) : 0);
		out_info->month = (uint8_t)((tm_val.tm_mon >= 0 && tm_val.tm_mon < 12) ? (tm_val.tm_mon + 1) : 1);
		out_info->mday = (uint8_t)((tm_val.tm_mday >= 1 && tm_val.tm_mday <= 31) ? tm_val.tm_mday : 1);
		out_info->wday = (uint8_t)((tm_val.tm_wday >= 0 && tm_val.tm_wday <= 6) ? tm_val.tm_wday : 0);
	}

	if (read_small_sysfs_text("/sys/class/power_supply/battery/capacity", buf, sizeof(buf)) > 0) {
		char *endp = NULL;
		unsigned long v = strtoul(buf, &endp, 10);
		if (endp != buf) {
			if (v > 100ul)
				v = 100ul;
			out_info->battery_pct = (uint8_t)v;
		}
	}
	if (read_small_sysfs_text("/sys/class/power_supply/battery/status", buf, sizeof(buf)) > 0) {
		if (strncmp(buf, "Charging", 8) == 0 || strncmp(buf, "Full", 4) == 0)
			out_info->charging = 1u;
	}
}

struct aod_canvas {
	uint32_t *pixels;
	uint32_t width;
	uint32_t height;
	uint32_t row_elems;
	uint64_t lit_count;
	uint64_t max_lit_budget;
};

static inline void put_px(struct aod_canvas *cv, int32_t x, int32_t y, uint32_t xrgb)
{
	uint32_t *dst;

	if (xrgb == 0u || x < 0 || y < 0 ||
	    (uint32_t)x >= cv->width || (uint32_t)y >= cv->height)
		return;
	dst = &cv->pixels[(size_t)(uint32_t)y * cv->row_elems + (uint32_t)x];
	if (*dst == 0u) {
		if (cv->lit_count >= cv->max_lit_budget)
			return;
		cv->lit_count++;
	}
	*dst = xrgb;
}

static void fill_rect_clamped(struct aod_canvas *cv, int32_t x0, int32_t y0,
	int32_t w, int32_t h, uint32_t xrgb)
{
	int32_t x, y;

	if (w <= 0 || h <= 0 || xrgb == 0u)
		return;
	for (y = y0; y < y0 + h; y++) {
		if (y < 0 || (uint32_t)y >= cv->height)
			continue;
		for (x = x0; x < x0 + w; x++)
			put_px(cv, x, y, xrgb);
	}
}

/*
 * 7-segment thin-stroke large clock digit:
 * bit0=top, bit1=top-left, bit2=top-right, bit3=mid,
 * bit4=bot-left, bit5=bot-right, bit6=bottom.
 */
static const uint8_t k_seg7_digits[10] = {
	0x77u, /* 0: 0,1,2,4,5,6 */
	0x24u, /* 1: 2,5 */
	0x5Du, /* 2: 0,2,3,4,6 */
	0x6Du, /* 3: 0,2,3,5,6 */
	0x2Eu, /* 4: 1,2,3,5 */
	0x6Bu, /* 5: 0,1,3,5,6 */
	0x7Bu, /* 6: 0,1,3,4,5,6 */
	0x25u, /* 7: 0,2,5 */
	0x7Fu, /* 8: all */
	0x6Fu  /* 9: 0,1,2,3,5,6 */
};

static void draw_seg7_digit(struct aod_canvas *cv, int32_t x, int32_t y,
	int32_t dw, int32_t dh, int32_t thick, uint8_t digit, uint32_t color)
{
	uint8_t m = k_seg7_digits[digit % 10u];
	int32_t half_h = dh / 2;
	int32_t pad = thick > 2 ? 2 : 1;

	if (m & 0x01u) /* top */
		fill_rect_clamped(cv, x + pad, y, dw - 2 * pad, thick, color);
	if (m & 0x02u) /* top-left */
		fill_rect_clamped(cv, x, y + pad, thick, half_h - pad, color);
	if (m & 0x04u) /* top-right */
		fill_rect_clamped(cv, x + dw - thick, y + pad, thick, half_h - pad, color);
	if (m & 0x08u) /* mid */
		fill_rect_clamped(cv, x + pad, y + half_h - thick / 2, dw - 2 * pad, thick, color);
	if (m & 0x10u) /* bot-left */
		fill_rect_clamped(cv, x, y + half_h + pad / 2, thick, dh - half_h - pad, color);
	if (m & 0x20u) /* bot-right */
		fill_rect_clamped(cv, x + dw - thick, y + half_h + pad / 2, thick, dh - half_h - pad, color);
	if (m & 0x40u) /* bottom */
		fill_rect_clamped(cv, x + pad, y + dh - thick, dw - 2 * pad, thick, color);
}

/* Compact 5x7 glyph rows (5 LSBs per row, bit4 = left column) */
struct glyph_5x7 {
	char ch;
	uint8_t rows[7];
};

static const struct glyph_5x7 k_glyphs_5x7[] = {
	{ '0', { 0x0Eu, 0x11u, 0x13u, 0x15u, 0x19u, 0x11u, 0x0Eu } },
	{ '1', { 0x04u, 0x0Cu, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu } },
	{ '2', { 0x0Eu, 0x11u, 0x01u, 0x06u, 0x08u, 0x10u, 0x1Fu } },
	{ '3', { 0x1Eu, 0x01u, 0x01u, 0x0Eu, 0x01u, 0x01u, 0x1Eu } },
	{ '4', { 0x02u, 0x06u, 0x0Au, 0x12u, 0x1Fu, 0x02u, 0x02u } },
	{ '5', { 0x1Fu, 0x10u, 0x1Eu, 0x01u, 0x01u, 0x11u, 0x0Eu } },
	{ '6', { 0x06u, 0x08u, 0x10u, 0x1Eu, 0x11u, 0x11u, 0x0Eu } },
	{ '7', { 0x1Fu, 0x01u, 0x02u, 0x04u, 0x08u, 0x08u, 0x08u } },
	{ '8', { 0x0Eu, 0x11u, 0x11u, 0x0Eu, 0x11u, 0x11u, 0x0Eu } },
	{ '9', { 0x0Eu, 0x11u, 0x11u, 0x0Fu, 0x01u, 0x02u, 0x0Cu } },
	{ '-', { 0x00u, 0x00u, 0x00u, 0x1Fu, 0x00u, 0x00u, 0x00u } },
	{ '/', { 0x01u, 0x02u, 0x02u, 0x04u, 0x08u, 0x08u, 0x10u } },
	{ ':', { 0x00u, 0x04u, 0x04u, 0x00u, 0x04u, 0x04u, 0x00u } },
	{ '%', { 0x19u, 0x19u, 0x02u, 0x04u, 0x08u, 0x13u, 0x13u } },
	{ '+', { 0x00u, 0x04u, 0x04u, 0x1Fu, 0x04u, 0x04u, 0x00u } },
	{ ' ', { 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u } },
	{ 'A', { 0x0Eu, 0x11u, 0x11u, 0x1Fu, 0x11u, 0x11u, 0x11u } },
	{ 'C', { 0x0Eu, 0x11u, 0x10u, 0x10u, 0x10u, 0x11u, 0x0Eu } },
	{ 'D', { 0x1Eu, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x1Eu } },
	{ 'E', { 0x1Fu, 0x10u, 0x10u, 0x1Eu, 0x10u, 0x10u, 0x1Fu } },
	{ 'F', { 0x1Fu, 0x10u, 0x10u, 0x1Eu, 0x10u, 0x10u, 0x10u } },
	{ 'G', { 0x0Eu, 0x11u, 0x10u, 0x17u, 0x11u, 0x11u, 0x0Fu } },
	{ 'H', { 0x11u, 0x11u, 0x11u, 0x1Fu, 0x11u, 0x11u, 0x11u } },
	{ 'I', { 0x0Eu, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu } },
	{ 'M', { 0x11u, 0x1Bu, 0x15u, 0x15u, 0x11u, 0x11u, 0x11u } },
	{ 'N', { 0x11u, 0x19u, 0x15u, 0x13u, 0x11u, 0x11u, 0x11u } },
	{ 'O', { 0x0Eu, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x0Eu } },
	{ 'R', { 0x1Eu, 0x11u, 0x11u, 0x1Eu, 0x14u, 0x12u, 0x11u } },
	{ 'S', { 0x0Fu, 0x10u, 0x10u, 0x0Eu, 0x01u, 0x01u, 0x1Eu } },
	{ 'T', { 0x1Fu, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u } },
	{ 'U', { 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x0Eu } },
	{ 'W', { 0x11u, 0x11u, 0x11u, 0x15u, 0x15u, 0x1Bu, 0x11u } }
};

static const uint8_t *lookup_glyph_5x7(char ch)
{
	size_t i;

	for (i = 0; i < sizeof(k_glyphs_5x7) / sizeof(k_glyphs_5x7[0]); i++) {
		if (k_glyphs_5x7[i].ch == ch)
			return k_glyphs_5x7[i].rows;
	}
	return k_glyphs_5x7[15].rows; /* ' ' */
}

static void draw_text_5x7(struct aod_canvas *cv, int32_t x0, int32_t y0,
	int32_t scale, const char *s, uint32_t color)
{
	int32_t cx = x0;
	int32_t adv;

	if (scale < 1 || s == NULL)
		return;
	adv = 6 * scale;
	while (*s != '\0') {
		const uint8_t *rows = lookup_glyph_5x7(*s);
		int32_t r, c;

		for (r = 0; r < 7; r++) {
			uint8_t bits = rows[r];
			for (c = 0; c < 5; c++) {
				if ((bits & (uint8_t)(1u << (4 - c))) != 0u) {
					fill_rect_clamped(cv,
						cx + c * scale,
						y0 + r * scale,
						scale, scale, color);
				}
			}
		}
		cx += adv;
		s++;
	}
}

/*
 * Draw Goodix 3D ultrasonic fingerprint guide ring:
 *   - Outer dashed ring at radius r_outer (92px on 1440x3200) with phase rotation
 *     driven by shift_step so lit segments rotate every minute;
 *   - Two subtle inner concentric acoustic wave arcs (r_inner1, r_inner2),
 *     leaving the center (r < r_inner2 - 4) 100% pure black (0x00000000) —
 *     strictly ZERO optical HBM white circle.
 */
static void draw_ultrasonic_fp_ring(struct aod_canvas *cv, int32_t cx, int32_t cy,
	int32_t r_outer, int32_t thick, uint32_t step, uint32_t ring_color,
	uint32_t wave_color)
{
	int32_t dy, dx;
	int32_t r_min, r_max, r_min_sq, r_max_sq;
	int32_t r_w1_min_sq, r_w1_max_sq;
	int32_t r_w2_min_sq, r_w2_max_sq;
	int32_t w1_r = (r_outer * 66) / 100;
	int32_t w2_r = (r_outer * 42) / 100;
	uint32_t phase = step & 15u;

	if (r_outer < 8)
		return;
	if (thick < 1)
		thick = 1;
	r_min = r_outer - thick;
	if (r_min < 2)
		r_min = 2;
	r_max = r_outer;
	r_min_sq = r_min * r_min;
	r_max_sq = r_max * r_max;

	r_w1_min_sq = (w1_r - 1) * (w1_r - 1);
	r_w1_max_sq = w1_r * w1_r;
	r_w2_min_sq = (w2_r - 1) * (w2_r - 1);
	r_w2_max_sq = w2_r * w2_r;

	for (dy = -r_max; dy <= r_max; dy++) {
		for (dx = -r_max; dx <= r_max; dx++) {
			int32_t d2 = dx * dx + dy * dy;

			if (d2 >= r_min_sq && d2 <= r_max_sq) {
				/* 16-sector octant-subdivided dashed ring with step phase rotation */
				uint32_t adx = (uint32_t)(dx >= 0 ? dx : -dx);
				uint32_t ady = (uint32_t)(dy >= 0 ? dy : -dy);
				uint32_t oct = 0u;
				if (dx >= 0 && dy >= 0)
					oct = (adx >= ady) ? 0u : 1u;
				else if (dx < 0 && dy >= 0)
					oct = (ady >= adx) ? 2u : 3u;
				else if (dx < 0 && dy < 0)
					oct = (adx >= ady) ? 4u : 5u;
				else
					oct = (ady >= adx) ? 6u : 7u;
				/* Subdivide each octant into 2 sectors (16 total) + checkerboard subpixel duty */
				uint32_t sub = ((adx + ady) >> 4) & 1u;
				uint32_t sec = ((oct * 2u + sub) + phase) & 3u;
				if (sec != 3u && (((uint32_t)(cx + dx + cy + dy + (int32_t)step) & 1u) == 0u || thick == 1))
					put_px(cv, cx + dx, cy + dy, ring_color);
			} else if (w1_r >= 8 && d2 >= r_w1_min_sq && d2 <= r_w1_max_sq) {
				/* Upper & lower subtle ultrasonic acoustic arcs (never touching center) */
				int32_t adx = dx >= 0 ? dx : -dx;
				int32_t ady = dy >= 0 ? dy : -dy;
				if (ady > adx && (((uint32_t)(dx + dy + (int32_t)step) & 1u) == 0u))
					put_px(cv, cx + dx, cy + dy, wave_color);
			} else if (w2_r >= 6 && d2 >= r_w2_min_sq && d2 <= r_w2_max_sq) {
				int32_t adx = dx >= 0 ? dx : -dx;
				int32_t ady = dy >= 0 ? dy : -dy;
				if (ady > (adx * 3) / 2 && (((uint32_t)(dx + dy + (int32_t)step) & 1u) == 0u))
					put_px(cv, cx + dx, cy + dy, wave_color);
			}
		}
	}
}

int dijun_aod_render_frame(uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, const struct dijun_aod_frame_info *info,
	struct dijun_aod_render_stats *out_stats)
{
	static const char *const k_wdays[7] = {
		"SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"
	};
	struct dijun_aod_frame_info local_info;
	struct aod_canvas cv;
	uint32_t row_elems;
	uint64_t total_px;
	int32_t clk_dx = 0, clk_dy = 0;
	int32_t fp_dx = 0, fp_dy = 0;
	int32_t fp_base_cx, fp_base_cy, fp_cx, fp_cy, fp_r, fp_thick;
	int32_t dig_w, dig_h, dig_thick, dig_gap, colon_w, total_clk_w, clk_x, clk_y;
	int32_t text_scale;
	char sub_line[64];
	size_t sub_len;
	int32_t sub_w, sub_x, sub_y;
	uint32_t y;

	if (pixels == NULL || width < 64u || height < 64u ||
	    stride_bytes < width * 4u || (stride_bytes & 3u) != 0u)
		return -EINVAL;

	if (info != NULL) {
		local_info = *info;
	} else {
		dijun_aod_sample_env_info(0u, &local_info);
	}

	row_elems = stride_bytes / 4u;
	total_px = (uint64_t)width * (uint64_t)height;

	/* Pure black 0x00000000 clear across entire scanout surface (0 mA OLED background) */
	for (y = 0u; y < height; y++)
		memset(&pixels[(size_t)y * row_elems], 0, (size_t)width * sizeof(uint32_t));

	cv.pixels = pixels;
	cv.width = width;
	cv.height = height;
	cv.row_elems = row_elems;
	cv.lit_count = 0ull;
	/* Hard safety ceiling: strictly < 0.78% (7800 ppm < 8000 ppm = 0.8%) */
	cv.max_lit_budget = (total_px * 7800ull) / 1000000ull;
	if (cv.max_lit_budget < 16ull)
		cv.max_lit_budget = 16ull;

	dijun_aod_lissajous_offset(local_info.shift_step, &clk_dx, &clk_dy);
	dijun_aod_fp_micro_offset(local_info.shift_step, &fp_dx, &fp_dy);

	/* Scale clock & text gracefully for smaller unit-test buffers while exact on 1440x3200 */
	if (width >= 1080u && height >= 1920u) {
		dig_w = 84;
		dig_h = 168;
		dig_thick = 5;
		dig_gap = 22;
		colon_w = 24;
		text_scale = 3;
	} else {
		dig_w = (int32_t)(width / 18u);
		if (dig_w < 8)
			dig_w = 8;
		dig_h = dig_w * 2;
		dig_thick = 1;
		dig_gap = dig_w / 4 > 2 ? dig_w / 4 : 2;
		colon_w = dig_gap + 2;
		text_scale = 1;
		clk_dx = (clk_dx * (int32_t)width) / (int32_t)DIJUN_AOD_PANEL_REF_W;
		clk_dy = (clk_dy * (int32_t)height) / (int32_t)DIJUN_AOD_PANEL_REF_H;
		clk_dx &= ~1;
		clk_dy &= ~1;
	}

	total_clk_w = 4 * dig_w + 2 * dig_gap + colon_w;
	clk_x = ((int32_t)width - total_clk_w) / 2 + clk_dx;
	clk_y = (int32_t)((height * 21u) / 100u) + clk_dy;

	/* Neutral soft silver-white XRGB8888 (0x00DCDCDC) for 1Hz GRAM LBM/HBM legibility */
	{
		const uint32_t k_clk_color = 0x00DCDCDCu;
		const uint32_t k_sub_color = 0x00A8B0B8u;
		const uint32_t k_chg_color = 0x0058D68Du;
		uint8_t hh = local_info.hour % 24u;
		uint8_t mm = local_info.minute % 60u;
		int32_t cx = clk_x;

		draw_seg7_digit(&cv, cx, clk_y, dig_w, dig_h, dig_thick, hh / 10u, k_clk_color);
		cx += dig_w + dig_gap;
		draw_seg7_digit(&cv, cx, clk_y, dig_w, dig_h, dig_thick, hh % 10u, k_clk_color);
		cx += dig_w;

		/* Colon dots */
		fill_rect_clamped(&cv, cx + (colon_w - dig_thick) / 2,
			clk_y + dig_h / 3 - dig_thick / 2, dig_thick, dig_thick, k_clk_color);
		fill_rect_clamped(&cv, cx + (colon_w - dig_thick) / 2,
			clk_y + (dig_h * 2) / 3 - dig_thick / 2, dig_thick, dig_thick, k_clk_color);
		cx += colon_w;

		draw_seg7_digit(&cv, cx, clk_y, dig_w, dig_h, dig_thick, mm / 10u, k_clk_color);
		cx += dig_w + dig_gap;
		draw_seg7_digit(&cv, cx, clk_y, dig_w, dig_h, dig_thick, mm % 10u, k_clk_color);

		(void)snprintf(sub_line, sizeof(sub_line), "%02u-%02u %s  %u%%%s",
			(unsigned)(local_info.month >= 1u && local_info.month <= 12u ? local_info.month : 1u),
			(unsigned)(local_info.mday >= 1u && local_info.mday <= 31u ? local_info.mday : 1u),
			k_wdays[local_info.wday % 7u],
			(unsigned)(local_info.battery_pct <= 100u ? local_info.battery_pct : 100u),
			local_info.charging ? " CHG+" : "");
		sub_len = strlen(sub_line);
		sub_w = (int32_t)sub_len * 6 * text_scale;
		sub_x = ((int32_t)width - sub_w) / 2 + clk_dx;
		sub_y = clk_y + dig_h + (dig_h / 4);
		draw_text_5x7(&cv, sub_x, sub_y, text_scale, sub_line,
			local_info.charging ? k_chg_color : k_sub_color);
	}

	if (width == DIJUN_AOD_PANEL_REF_W && height == DIJUN_AOD_PANEL_REF_H) {
		fp_base_cx = DIJUN_AOD_FP_REF_CX;
		fp_base_cy = DIJUN_AOD_FP_REF_CY;
		fp_r = DIJUN_AOD_FP_REF_RADIUS;
		fp_thick = 3;
	} else {
		fp_base_cx = (int32_t)((uint64_t)width * DIJUN_AOD_FP_REF_CX / DIJUN_AOD_PANEL_REF_W);
		fp_base_cy = (int32_t)((uint64_t)height * DIJUN_AOD_FP_REF_CY / DIJUN_AOD_PANEL_REF_H);
		fp_r = (int32_t)((uint64_t)width * DIJUN_AOD_FP_REF_RADIUS / DIJUN_AOD_PANEL_REF_W);
		if (fp_r < 10)
			fp_r = 10;
		fp_thick = (width >= 1080u) ? 3 : 1;
	}
	fp_cx = fp_base_cx + fp_dx;
	fp_cy = fp_base_cy + fp_dy;

	if (local_info.show_fp_ring) {
		draw_ultrasonic_fp_ring(&cv, fp_cx, fp_cy, fp_r, fp_thick,
			local_info.shift_step, 0x0078B8DCu, 0x00487898u);
	}

	/* Ensure exact ultrasonic sensor center pixel is 0x00000000 (zero optical HBM bright spot) */
	if (fp_base_cx >= 0 && (uint32_t)fp_base_cx < width &&
	    fp_base_cy >= 0 && (uint32_t)fp_base_cy < height) {
		uint32_t *cp = &pixels[(size_t)(uint32_t)fp_base_cy * row_elems + (uint32_t)fp_base_cx];
		if (*cp != 0u) {
			*cp = 0u;
			if (cv.lit_count > 0ull)
				cv.lit_count--;
		}
	}

	if (out_stats != NULL) {
		memset(out_stats, 0, sizeof(*out_stats));
		out_stats->total_pixels = total_px;
		out_stats->lit_pixels = cv.lit_count;
		out_stats->opr_ppm = (uint32_t)((cv.lit_count * 1000000ull) / total_px);
		out_stats->clock_dx = clk_dx;
		out_stats->clock_dy = clk_dy;
		out_stats->fp_cx = fp_cx;
		out_stats->fp_cy = fp_cy;
		out_stats->fp_dx = fp_dx;
		out_stats->fp_dy = fp_dy;
		out_stats->fp_radius = fp_r;
		if (fp_base_cx >= 0 && (uint32_t)fp_base_cx < width &&
		    fp_base_cy >= 0 && (uint32_t)fp_base_cy < height) {
			out_stats->center_pixel =
				pixels[(size_t)(uint32_t)fp_base_cy * row_elems + (uint32_t)fp_base_cx];
		}
	}

	if (((cv.lit_count * 1000000ull) / total_px) >= DIJUN_AOD_MAX_OPR_PPM)
		return -EOVERFLOW;
	return 0;
}
