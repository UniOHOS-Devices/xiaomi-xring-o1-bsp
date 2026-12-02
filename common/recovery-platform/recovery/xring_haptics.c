/* SPDX-License-Identifier: Apache-2.0
 * xring_haptics.c - Xiaomi 15S Pro (`dijun`) CS40L26A Linear Motor Driver.
 *
 * Implements the hardware-verified safety envelope from `cs40l26_evdev.cpp`:
 *   - Scans `/dev/input/event*` via `EVIOCGNAME` for `"cs40l26_input"`
 *   - Supports `/sys/class/leds/vibrator` fallback
 *   - Uses 5-segment `WT_TYPE_V6_PWLE` (`0x02000C` DVL) with `<= 58% VBST`
 *     and mandatory 2-point `30.0 Hz` `>= 5.25 ms` (`21 qms`) CLAB active brake
 *   - Falls back cleanly to Bank-0 RAM short pulse (`idx 25/5/19`) if PWLE upload fails
 *   - Strictly blocks `FF_RUMBLE`/`FF_CONSTANT` and auto-mutes when blanked!
 */
#define _GNU_SOURCE
#include "xring_haptics.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

typedef struct {
    uint8_t atk_qms;
    uint8_t taper_qms;
    uint8_t brake_qms;
    uint8_t peak_pct;
    uint8_t taper_pct;
    uint16_t atk_hz;
    uint16_t settle_hz;
    int8_t fallback_ram_idx;
} cs40l26_preset_spec_t;

static const cs40l26_preset_spec_t kPresetSpecs[3] = {
    /* XRING_HAP_TAP_CRISP: crisp 2.50ms mechanical tap + 5.50ms CLAB active brake */
    { 6U, 4U, 22U, 48U, 20U, 195U, 130U, 25 },
    /* XRING_HAP_SWITCH_TOGGLE: firm flagship toggle / slider notch + 5.50ms CLAB */
    { 6U, 5U, 22U, 54U, 24U, 190U, 130U,  5 },
    /* XRING_HAP_UNLOCK_SUCCESS: authoritative unlock snap (up to 64% VBST) + 6.00ms CLAB */
    { 6U, 5U, 24U, 58U, 26U, 185U, 128U, 19 }
};

/* Native peak amplitude (% full scale) of Bank-0 RAM indices 5, 19, 25 in cs40l26.bin */
static uint8_t ram_native_peak_pct(int8_t idx) {
    if (idx == 25) return 19U;
    if (idx == 5)  return 28U;
    if (idx == 19) return 29U;
    return 28U;
}

static uint16_t ram_duration_ms(int8_t idx) {
    if (idx == 19) return 14U;
    return 13U;
}

static void write_unpacked24(uint8_t dst[4], uint32_t word24) {
    dst[0] = 0x00U;
    dst[1] = (uint8_t)((word24 >> 16) & 0xFFU);
    dst[2] = (uint8_t)((word24 >> 8) & 0xFFU);
    dst[3] = (uint8_t)(word24 & 0xFFU);
}

static int read_unpacked24(const uint8_t src[4], uint32_t *out_word24) {
    if (!src || !out_word24 || src[0] != 0x00U) return 0;
    *out_word24 = ((uint32_t)src[1] << 16) |
                  ((uint32_t)src[2] << 8) |
                  (uint32_t)src[3];
    return 1;
}

static int16_t vmax_pct_to_q15(uint8_t pct) {
    if (pct == 0U) return 0;
    if (pct > XRING_HAP_SAFE_MAX_VBST_PCT) pct = XRING_HAP_SAFE_MAX_VBST_PCT;
    uint32_t q = ((uint32_t)pct * 0x7FFFU + 50U) / 100U;
    if (q > XRING_HAP_SAFE_MAX_Q15) q = XRING_HAP_SAFE_MAX_Q15;
    return (int16_t)q;
}

static void put_pwle_seg(uint8_t *raw, size_t idx, uint32_t hdr4,
                         uint32_t qms, uint32_t lvl12, uint16_t fq, uint32_t flags4) {
    uint32_t shi = ((hdr4 & 0x0FU) << 20) | ((qms & 0xFFFFU) << 4) | ((lvl12 >> 8) & 0x0FU);
    uint32_t slo = ((lvl12 & 0xFFU) << 16) | (((uint32_t)fq & 0x0FFFU) << 4) | (flags4 & 0x0FU);
    size_t off = 12U + (2U + idx * 2U) * 4U;
    write_unpacked24(raw + off, shi);
    write_unpacked24(raw + off + 4U, slo);
}

int xring_haptics_encode_pwle(uint8_t atk_qms, uint8_t taper_qms, uint8_t brake_qms,
                              uint8_t peak_vbst_pct, uint8_t taper_vbst_pct,
                              uint16_t atk_hz, uint16_t settle_hz,
                              int16_t out_s16[32]) {
    if (!out_s16) return -EINVAL;

    uint32_t aq = atk_qms < 3U ? 3U : (atk_qms > 6U ? 6U : atk_qms);
    uint32_t tq = taper_qms < 2U ? 2U : (taper_qms > 5U ? 5U : taper_qms);
    while (aq + tq > XRING_HAP_MAX_DRIVE_QMS && tq > 2U) --tq;
    while (aq + tq > XRING_HAP_MAX_DRIVE_QMS && aq > 3U) --aq;

    uint32_t bq = brake_qms < XRING_HAP_MIN_CLAB_QMS ? XRING_HAP_MIN_CLAB_QMS
                                                     : (brake_qms > 28U ? 28U : brake_qms);

    uint32_t pk = peak_vbst_pct < 12U ? 12U
                  : (peak_vbst_pct > XRING_HAP_SAFE_MAX_VBST_PCT
                         ? XRING_HAP_SAFE_MAX_VBST_PCT : peak_vbst_pct);
    uint32_t max_tp = (pk * 50U) / 100U;
    if (max_tp < 4U) max_tp = 4U;
    uint32_t tp = taper_vbst_pct < 4U ? 4U : (taper_vbst_pct > max_tp ? max_tp : taper_vbst_pct);

    uint32_t pk_lvl = (pk * 0x07FFU + 50U) / 100U;
    if (pk_lvl > XRING_HAP_SAFE_MAX_LVL12) pk_lvl = XRING_HAP_SAFE_MAX_LVL12;
    uint32_t tp_lvl = (tp * 0x07FFU + 50U) / 100U;
    if (tp_lvl > XRING_HAP_SAFE_MAX_LVL12) tp_lvl = XRING_HAP_SAFE_MAX_LVL12;

    uint16_t ahz = atk_hz < 145U ? 145U : (atk_hz > 240U ? 240U : atk_hz);
    uint16_t shz = settle_hz < 120U ? 120U : (settle_hz > 155U ? 155U : settle_hz);
    uint16_t atk_fq = (uint16_t)(ahz * 4U);
    uint16_t set_fq = (shz == 130U) ? 519U : (uint16_t)(shz * 4U); /* 129.75Hz laser-cal nominal */

    uint8_t raw[64];
    memset(raw, 0, sizeof(raw));

    const uint32_t kSegs = 5U;
    const uint32_t kPayloadWords = 2U + kSegs * 2U + 1U; /* 13 words */
    uint32_t seg1_flg = (atk_fq != set_fq) ? 0x09U : 0x01U; /* Chirp | Valid */

    put_pwle_seg(raw, 0U, kSegs, 0U, pk_lvl, atk_fq, 0x01U);
    put_pwle_seg(raw, 1U, 0U,    aq, pk_lvl, set_fq, seg1_flg);
    put_pwle_seg(raw, 2U, 0U,    tq, tp_lvl, set_fq, 0x01U);
    put_pwle_seg(raw, 3U, 0U,    0U, 0x000U, XRING_CS40L26_CLAB_FREQ_Q102, 0x05U);
    put_pwle_seg(raw, 4U, 0U,    bq, 0x000U, XRING_CS40L26_CLAB_FREQ_Q102, 0x05U);

    uint32_t total_qms = aq + tq + bq;
    uint32_t wlen_samples = (total_qms * 2U) & 0x3FFFFFU;
    write_unpacked24(raw + 0U,  XRING_CS40L26_PWLE_HDR_DVL);
    write_unpacked24(raw + 4U,  0x000003U);
    write_unpacked24(raw + 8U,  kPayloadWords);
    write_unpacked24(raw + 12U, 0x800000U | wlen_samples);
    write_unpacked24(raw + 16U, 0x000000U);
    write_unpacked24(raw + 60U, 0x000000U);

    memcpy(out_s16, raw, sizeof(raw));
    return 0;
}

void xring_haptics_encode_ram_wave(int8_t ram_index, uint8_t target_vbst_pct,
                                   int16_t out_pkt[2], int16_t *out_mag_q15,
                                   uint16_t *out_dur_ms) {
    int8_t idx = (ram_index >= 0 && ram_index < 43) ? ram_index : 25;
    uint8_t vbst = target_vbst_pct > XRING_HAP_SAFE_MAX_VBST_PCT
                       ? XRING_HAP_SAFE_MAX_VBST_PCT : target_vbst_pct;
    uint8_t native = ram_native_peak_pct(idx);
    if (vbst > native) vbst = native;
    if (out_pkt) {
        out_pkt[0] = 0; /* Bank 0 */
        out_pkt[1] = (int16_t)idx;
    }
    if (out_mag_q15) *out_mag_q15 = vmax_pct_to_q15(vbst);
    if (out_dur_ms) *out_dur_ms = ram_duration_ms(idx);
}

int xring_haptics_validate_effect(const struct ff_effect *eff) {
    if (!eff) return -EINVAL;
    if (eff->type == FF_RUMBLE || eff->type == FF_CONSTANT) {
        return -EPERM;
    }
    if (eff->type != FF_PERIODIC) {
        return -EINVAL;
    }
    if (eff->u.periodic.magnitude < 0 ||
        eff->u.periodic.magnitude > (int16_t)XRING_HAP_SAFE_MAX_Q15) {
        return -ERANGE;
    }

    if (eff->u.periodic.waveform == FF_SINE) {
        if (eff->u.periodic.custom_len != 0U) return -EINVAL;
        if (eff->replay.length == 0U || eff->replay.length > 25U) return -ERANGE;
        return 0;
    }

    if (eff->u.periodic.waveform != FF_CUSTOM) {
        return -EINVAL;
    }
    const int16_t *cd = eff->u.periodic.custom_data;
    uint32_t clen = eff->u.periodic.custom_len;
    if (!cd || clen < 2U) return -EINVAL;

    /* Bank-0 RAM short pulse fallback */
    if (clen == 2U) {
        if (cd[0] != 0 || cd[1] < 0 || cd[1] >= 43) return -ERANGE;
        return 0;
    }

    /* 5-segment Type-12 WT_TYPE_V6_PWLE */
    if (clen != 32U || (uint16_t)cd[1] != XRING_CS40L26_TYPE12_ID) {
        return -EINVAL;
    }
    const uint8_t *raw = (const uint8_t *)cd;
    uint32_t w0 = 0, w1 = 0, w2 = 0, term = 1U;
    if (!read_unpacked24(raw + 0U, &w0) ||
        !read_unpacked24(raw + 4U, &w1) ||
        !read_unpacked24(raw + 8U, &w2) ||
        !read_unpacked24(raw + 60U, &term)) {
        return -EINVAL;
    }
    if (w0 != XRING_CS40L26_PWLE_HDR_DVL || w1 != 3U || w2 != 13U || term != 0U) {
        return -EINVAL;
    }

    uint32_t drive_qms = 0U, prev_lvl = 1U, last_lvl = 1U;
    uint32_t prev_fq = 0U, last_fq = 0U, prev_flg = 0U, last_flg = 0U, last_qms = 0U;
    for (size_t i = 0; i < 5U; ++i) {
        uint32_t shi = 0, slo = 0;
        if (!read_unpacked24(raw + 20U + i * 8U, &shi) ||
            !read_unpacked24(raw + 24U + i * 8U, &slo)) {
            return -EINVAL;
        }
        uint32_t qms = (shi >> 4) & 0xFFFFU;
        uint32_t lvl12 = ((shi & 0x0FU) << 8) | ((slo >> 16) & 0xFFU);
        uint32_t fq = (slo >> 4) & 0x0FFFU;
        uint32_t flg = slo & 0x0FU;

        if (lvl12 > XRING_HAP_SAFE_MAX_LVL12) return -ERANGE;
        if (i == 1U || i == 2U) drive_qms += qms;
        if (i == 3U) { prev_lvl = lvl12; prev_fq = fq; prev_flg = flg; }
        if (i == 4U) { last_qms = qms; last_lvl = lvl12; last_fq = fq; last_flg = flg; }
    }
    if (drive_qms > XRING_HAP_MAX_DRIVE_QMS) return -ERANGE;
    if (prev_lvl != 0U || last_lvl != 0U ||
        prev_fq != XRING_CS40L26_CLAB_FREQ_Q102 ||
        last_fq != XRING_CS40L26_CLAB_FREQ_Q102 ||
        (prev_flg & 0x04U) == 0U || (last_flg & 0x04U) == 0U ||
        last_qms < XRING_HAP_MIN_CLAB_QMS) {
        return -EINVAL;
    }
    return 0;
}

static void write_sysfs_small(const char *dir, const char *leaf, const char *val) {
    char p[320];
    snprintf(p, sizeof(p), "%s/%s", dir, leaf);
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t wr = write(fd, val, strlen(val));
    (void)wr;
    close(fd);
}

void xring_haptics_init(xring_haptics_ctx_t *ctx,
                        const char *dev_input_dir,
                        const char *leds_vib_dir,
                        int scan_hw) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    ctx->dev_fd = -1;
    ctx->active_effect_id = -1;
    ctx->enabled = 1;
    ctx->strength_pct = XRING_HAP_DEF_STRENGTH_PCT;
    ctx->screen_blanked = 0;

    if (!scan_hw) return;

    const char *idir = (dev_input_dir && dev_input_dir[0]) ? dev_input_dir : "/dev/input";
    DIR *d = opendir(idir);
    if (d) {
        int fallback_ff_fd = -1;
        char fallback_ff_path[256] = {0};
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strncmp(de->d_name, "event", 5) != 0) continue;
            char p[256];
            snprintf(p, sizeof(p), "%s/%s", idir, de->d_name);
            int fd = open(p, O_RDWR | O_CLOEXEC);
            if (fd < 0) continue;

            char name[128] = {0};
            if (ioctl(fd, EVIOCGNAME(sizeof(name) - 1U), name) >= 0 &&
                strcmp(name, XRING_CS40L26_INPUT_NAME) == 0) {
                if (fallback_ff_fd >= 0) close(fallback_ff_fd);
                ctx->dev_fd = fd;
                snprintf(ctx->dev_path, sizeof(ctx->dev_path), "%s", p);
                closedir(d);
                return;
            }

            unsigned long evbits[4] = {0};
            if (fallback_ff_fd < 0 &&
                ioctl(fd, EVIOCGBIT(0, sizeof(evbits)), evbits) >= 0 &&
                ((evbits[EV_FF / (sizeof(unsigned long) * 8U)] >>
                  (EV_FF % (sizeof(unsigned long) * 8U))) & 1UL)) {
                fallback_ff_fd = fd;
                snprintf(fallback_ff_path, sizeof(fallback_ff_path), "%s", p);
                continue;
            }
            close(fd);
        }
        closedir(d);
        if (fallback_ff_fd >= 0) {
            ctx->dev_fd = fallback_ff_fd;
            snprintf(ctx->dev_path, sizeof(ctx->dev_path), "%s", fallback_ff_path);
            return;
        }
    }

    const char *ldir = (leds_vib_dir && leds_vib_dir[0])
                           ? leds_vib_dir
                           : "/sys/class/leds/vibrator";
    char act_p[320];
    snprintf(act_p, sizeof(act_p), "%s/activate", ldir);
    if (access(act_p, W_OK) == 0) {
        ctx->use_sysfs_fallback = 1;
        snprintf(ctx->sysfs_vib_dir, sizeof(ctx->sysfs_vib_dir), "%s", ldir);
    }
}

void xring_haptics_close(xring_haptics_ctx_t *ctx) {
    if (!ctx) return;
    if (ctx->dev_fd >= 0) {
        if (ctx->active_effect_id >= 0) {
            (void)ioctl(ctx->dev_fd, EVIOCRMFF, ctx->active_effect_id);
            ctx->active_effect_id = -1;
        }
        close(ctx->dev_fd);
        ctx->dev_fd = -1;
    }
}

void xring_haptics_set_enabled(xring_haptics_ctx_t *ctx, int enabled) {
    if (!ctx) return;
    ctx->enabled = enabled ? 1 : 0;
}

uint8_t xring_haptics_snap_strength_pct(int raw_pct) {
    if (raw_pct <= (int)XRING_HAP_MIN_STRENGTH_PCT) return XRING_HAP_MIN_STRENGTH_PCT;
    if (raw_pct >= (int)XRING_HAP_MAX_STRENGTH_PCT) return XRING_HAP_MAX_STRENGTH_PCT;
    int snapped = ((raw_pct + 5) / 10) * 10;
    if (snapped < (int)XRING_HAP_MIN_STRENGTH_PCT) snapped = (int)XRING_HAP_MIN_STRENGTH_PCT;
    if (snapped > (int)XRING_HAP_MAX_STRENGTH_PCT) snapped = (int)XRING_HAP_MAX_STRENGTH_PCT;
    return (uint8_t)snapped;
}

void xring_haptics_set_strength_pct(xring_haptics_ctx_t *ctx, uint8_t strength_pct) {
    if (!ctx) return;
    ctx->strength_pct = xring_haptics_snap_strength_pct((int)strength_pct);
}

void xring_haptics_set_blanked(xring_haptics_ctx_t *ctx, int blanked) {
    if (!ctx) return;
    ctx->screen_blanked = blanked ? 1 : 0;
}

static uint8_t scale_peak_by_strength(uint8_t base_peak_pct, uint8_t strength_pct) {
    uint32_t s = xring_haptics_snap_strength_pct((int)strength_pct);
    /* Linearly scale 10%..100% slider across CS40L26A safe envelope (12%..58% VBST) */
    uint32_t full_scale = ((uint32_t)base_peak_pct * 100U + 35U) / 70U;
    if (full_scale > XRING_HAP_SAFE_MAX_VBST_PCT) {
        full_scale = XRING_HAP_SAFE_MAX_VBST_PCT;
    }
    uint32_t scaled = (full_scale * s + 50U) / 100U;
    if (scaled < 12U) scaled = 12U;
    if (scaled > XRING_HAP_SAFE_MAX_VBST_PCT) scaled = XRING_HAP_SAFE_MAX_VBST_PCT;
    return (uint8_t)scaled;
}

int xring_haptics_trigger(xring_haptics_ctx_t *ctx, xring_haptic_preset_t preset) {
    if (!ctx) return -EINVAL;
    if (!ctx->enabled || ctx->screen_blanked) {
        ctx->suppressed_count++;
        return 0;
    }

    size_t pidx = ((int)preset >= 0 && (int)preset < 3) ? (size_t)preset : 0U;
    const cs40l26_preset_spec_t *sp = &kPresetSpecs[pidx];
    uint8_t eff_peak = scale_peak_by_strength(sp->peak_pct, ctx->strength_pct);
    uint8_t eff_taper = (uint8_t)(((uint32_t)eff_peak * 40U + 50U) / 100U);
    if (eff_taper < 4U) eff_taper = 4U;

    if (ctx->use_sysfs_fallback && ctx->sysfs_vib_dir[0]) {
        char gbuf[16], dbuf[16], ibuf[16];
        uint32_t aw_gain = ((uint32_t)eff_peak * 128U + 50U) / 100U;
        snprintf(gbuf, sizeof(gbuf), "%u\n", aw_gain);
        snprintf(dbuf, sizeof(dbuf), "%u\n", (unsigned)ram_duration_ms(sp->fallback_ram_idx));
        snprintf(ibuf, sizeof(ibuf), "%d\n", (int)sp->fallback_ram_idx);
        write_sysfs_small(ctx->sysfs_vib_dir, "gain", gbuf);
        write_sysfs_small(ctx->sysfs_vib_dir, "index", ibuf);
        write_sysfs_small(ctx->sysfs_vib_dir, "duration", dbuf);
        write_sysfs_small(ctx->sysfs_vib_dir, "activate", "1\n");
        ctx->trigger_count++;
        return 0;
    }

    if (ctx->dev_fd < 0) {
        return -ENODEV;
    }

    if (ctx->active_effect_id >= 0) {
        struct input_event stop_ev;
        memset(&stop_ev, 0, sizeof(stop_ev));
        stop_ev.type = EV_FF;
        stop_ev.code = (uint16_t)ctx->active_effect_id;
        stop_ev.value = 0;
        ssize_t sw = write(ctx->dev_fd, &stop_ev, sizeof(stop_ev));
        (void)sw;
        (void)ioctl(ctx->dev_fd, EVIOCRMFF, ctx->active_effect_id);
        ctx->active_effect_id = -1;
    }

    int16_t pwle_s16[32];
    if (xring_haptics_encode_pwle(sp->atk_qms, sp->taper_qms, sp->brake_qms,
                                  eff_peak, eff_taper,
                                  sp->atk_hz, sp->settle_hz, pwle_s16) != 0) {
        return -EINVAL;
    }

    uint32_t total_ms = ((uint32_t)sp->atk_qms + sp->taper_qms + sp->brake_qms + 3U) / 4U;
    if (total_ms < 8U) total_ms = 8U;

    struct ff_effect eff;
    memset(&eff, 0, sizeof(eff));
    eff.type = FF_PERIODIC;
    eff.id = -1;
    eff.replay.length = (uint16_t)total_ms;
    eff.u.periodic.waveform = FF_CUSTOM;
    eff.u.periodic.magnitude = vmax_pct_to_q15(eff_peak);
    eff.u.periodic.custom_len = 32U;
    eff.u.periodic.custom_data = pwle_s16;

    if (xring_haptics_validate_effect(&eff) != 0) {
        return -EPERM;
    }

    int up_rc = ioctl(ctx->dev_fd, EVIOCSFF, &eff);
    if (up_rc < 0 || eff.id < 0) {
        /* Fallback to Bank-0 RAM short pulse */
        int16_t ram_pkt[2];
        int16_t ram_mag = 0;
        uint16_t ram_dur = 13U;
        xring_haptics_encode_ram_wave(sp->fallback_ram_idx, eff_peak,
                                      ram_pkt, &ram_mag, &ram_dur);
        memset(&eff, 0, sizeof(eff));
        eff.type = FF_PERIODIC;
        eff.id = -1;
        eff.replay.length = ram_dur;
        eff.u.periodic.waveform = FF_CUSTOM;
        eff.u.periodic.magnitude = ram_mag;
        eff.u.periodic.custom_len = 2U;
        eff.u.periodic.custom_data = ram_pkt;
        if (xring_haptics_validate_effect(&eff) != 0 ||
            ioctl(ctx->dev_fd, EVIOCSFF, &eff) < 0 || eff.id < 0) {
            return -EIO;
        }
    }

    /* Set FF_GAIN to 100% (0 dB): XRING cs40l26 kernel driver validates 0..100 %, NOT 0x7FFF! */
    struct input_event gain_ev;
    memset(&gain_ev, 0, sizeof(gain_ev));
    gain_ev.type = EV_FF;
    gain_ev.code = FF_GAIN;
    gain_ev.value = 100;
    ssize_t gw = write(ctx->dev_fd, &gain_ev, sizeof(gain_ev));
    (void)gw;

    struct input_event play_ev;
    memset(&play_ev, 0, sizeof(play_ev));
    play_ev.type = EV_FF;
    play_ev.code = (uint16_t)eff.id;
    play_ev.value = 1;
    if (write(ctx->dev_fd, &play_ev, sizeof(play_ev)) != (ssize_t)sizeof(play_ev)) {
        (void)ioctl(ctx->dev_fd, EVIOCRMFF, eff.id);
        return -EIO;
    }

    ctx->active_effect_id = eff.id;
    ctx->trigger_count++;
    return 0;
}
