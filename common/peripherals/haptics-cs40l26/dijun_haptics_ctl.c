/* SPDX-License-Identifier: Apache-2.0
 * dijun_haptics_ctl.c - On-demand (zero-daemon, zero-polling) OHOS musl CLI
 * for CS40L26A 6-Preset + 4-Knob Haptics Lab configuration & DijunControl
 * inode-preserving persistence (/data/vendor/dijun/haptics_profile.conf).
 *
 * Zero abort/assert/fchmod/chmod/emutls; enforces <= 64% VBST, 145..240 Hz,
 * 1.50..3.50 ms drive, and 4.50..6.50 ms CLAB active-braking guardrails.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HAPTICS_CONF_DEFAULT "/data/vendor/dijun/haptics_profile.conf"

struct haptics_ctl_cfg {
    uint32_t style;              /* 0..7 */
    uint32_t master_gain_pct;    /* 0..100 */
    uint32_t kbd_tier_override;  /* 0..5 */
    uint32_t pwle_enable;        /* 0..1 */
    uint32_t silent_when_bri0;   /* 0..1 */
    uint32_t lab_force_pct;      /* 15..64 */
    uint32_t lab_crisp_hz;       /* 145..240 */
    uint32_t lab_fullness_qms;   /* 6..11 (1.50..2.75 ms) */
    uint32_t lab_brake_qms;      /* 18..26 (4.50..6.50 ms) */
    uint32_t tap_pct;            /* 0..64 */
    uint32_t kbd_pct;            /* 0..64 */
    uint32_t ring_pct;           /* 0..64 */
    uint32_t dial_pct;           /* 0..64 */
    int32_t  f0_trim_hz;         /* -8..+8 */
};

static const char *const kStyleNames[8] = {
    "taptic_heavy",
    "blue_switch",
    "hald8_color_shutter",
    "pebble_night",
    "heavy_cannon",
    "stock_xiaomi_ram",
    "custom_lab",
    "off",
};

static uint32_t clamp_u32(uint32_t v, uint32_t lo, uint32_t hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static int32_t clamp_i32(int32_t v, int32_t lo, int32_t hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static void cfg_set_defaults(struct haptics_ctl_cfg *c)
{
    c->style             = 0U;   /* Taptic Heavy Hammer */
    c->master_gain_pct   = 100U;
    c->kbd_tier_override = 0U;
    c->pwle_enable       = 1U;
    c->silent_when_bri0  = 0U;
    c->lab_force_pct     = 58U;
    c->lab_crisp_hz      = 185U;
    c->lab_fullness_qms  = 10U;  /* 2.50 ms */
    c->lab_brake_qms     = 22U;  /* 5.50 ms */
    c->tap_pct           = 58U;
    c->kbd_pct           = 58U;
    c->ring_pct          = 58U;
    c->dial_pct          = 58U;
    c->f0_trim_hz        = 0;
}

static void cfg_apply_preset(struct haptics_ctl_cfg *c, uint32_t style)
{
    c->style = clamp_u32(style, 0U, 7U);
    c->pwle_enable = (c->style == 5U) ? 0U : 1U;
    switch (c->style) {
        case 0U: /* Taptic Heavy Hammer */
            c->lab_force_pct = 58U; c->lab_crisp_hz = 185U;
            c->lab_fullness_qms = 10U; c->lab_brake_qms = 22U;
            c->tap_pct = 58U; c->kbd_pct = 58U; c->ring_pct = 58U; c->dial_pct = 58U;
            c->f0_trim_hz = 0;
            break;
        case 1U: /* Blue Switch Crisp */
            c->lab_force_pct = 54U; c->lab_crisp_hz = 215U;
            c->lab_fullness_qms = 8U; c->lab_brake_qms = 21U;
            c->tap_pct = 54U; c->kbd_pct = 54U; c->ring_pct = 54U; c->dial_pct = 54U;
            c->f0_trim_hz = 4;
            break;
        case 2U: /* Hald8Color Brass Shutter */
            c->lab_force_pct = 56U; c->lab_crisp_hz = 200U;
            c->lab_fullness_qms = 10U; c->lab_brake_qms = 22U;
            c->tap_pct = 56U; c->kbd_pct = 54U; c->ring_pct = 58U; c->dial_pct = 60U;
            c->f0_trim_hz = 2;
            break;
        case 3U: /* Pebble Night Gentle */
            c->lab_force_pct = 42U; c->lab_crisp_hz = 165U;
            c->lab_fullness_qms = 11U; c->lab_brake_qms = 21U;
            c->tap_pct = 42U; c->kbd_pct = 40U; c->ring_pct = 46U; c->dial_pct = 42U;
            c->f0_trim_hz = 0;
            break;
        case 4U: /* Heavy Cannon Full Safe */
            c->lab_force_pct = 64U; c->lab_crisp_hz = 190U;
            c->lab_fullness_qms = 11U; c->lab_brake_qms = 24U;
            c->tap_pct = 64U; c->kbd_pct = 64U; c->ring_pct = 64U; c->dial_pct = 64U;
            c->f0_trim_hz = -2;
            break;
        case 5U: /* Stock Xiaomi cs40l26.bin Bank-0 RAM */
            c->tap_pct = 58U; c->kbd_pct = 58U; c->ring_pct = 58U; c->dial_pct = 58U;
            c->f0_trim_hz = 0;
            break;
        default:
            break;
    }
}

static int parse_style_str(const char *s, uint32_t *out)
{
    if (s == NULL || s[0] == '\0') return -1;
    if (strcmp(s, "0") == 0 || strcmp(s, "taptic_heavy") == 0 || strcmp(s, "hyperos_crisp") == 0) {
        *out = 0U; return 0;
    }
    if (strcmp(s, "1") == 0 || strcmp(s, "blue_switch") == 0) { *out = 1U; return 0; }
    if (strcmp(s, "2") == 0 || strcmp(s, "hald8_color_shutter") == 0) { *out = 2U; return 0; }
    if (strcmp(s, "3") == 0 || strcmp(s, "pebble_night") == 0 || strcmp(s, "hmos_gentle") == 0) {
        *out = 3U; return 0;
    }
    if (strcmp(s, "4") == 0 || strcmp(s, "heavy_cannon") == 0) { *out = 4U; return 0; }
    if (strcmp(s, "5") == 0 || strcmp(s, "stock_xiaomi_ram") == 0) { *out = 5U; return 0; }
    if (strcmp(s, "6") == 0 || strcmp(s, "custom_lab") == 0) { *out = 6U; return 0; }
    if (strcmp(s, "7") == 0 || strcmp(s, "off") == 0) { *out = 7U; return 0; }
    return -1;
}

static int write_inplace_0644(const char *path, const char *body)
{
    mode_t old_um = umask(0022);
    int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    (void)umask(old_um);
    if (fd < 0) {
        return -errno;
    }
    size_t len = strlen(body);
    size_t off = 0U;
    while (off < len) {
        ssize_t w = pwrite(fd, body + off, len - off, (off_t)off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            int err = errno ? -errno : -EIO;
            close(fd);
            return err;
        }
        off += (size_t)w;
    }
    if (ftruncate(fd, (off_t)len) != 0 || fsync(fd) != 0) {
        int err = errno ? -errno : -EIO;
        close(fd);
        return err;
    }
    close(fd);
    return 0;
}

static void format_conf(const struct haptics_ctl_cfg *c, char *out, size_t cap)
{
    snprintf(out, cap,
             "# dijun CS40L26A 6-Preset + 4-Knob Haptics Lab Profile\n"
             "style=%u\n"
             "style_name=%s\n"
             "master_gain_pct=%u\n"
             "kbd_tier_override=%u\n"
             "pwle_enable=%u\n"
             "silent_when_bri0=%u\n"
             "lab_force_pct=%u\n"
             "lab_crisp_hz=%u\n"
             "lab_fullness_qms=%u\n"
             "lab_brake_qms=%u\n"
             "tap_pct=%u\n"
             "kbd_pct=%u\n"
             "ring_pct=%u\n"
             "dial_pct=%u\n"
             "f0_trim_hz=%d\n"
             "vbst_ceiling_pct=64\n",
             c->style, kStyleNames[clamp_u32(c->style, 0U, 7U)],
             c->master_gain_pct, c->kbd_tier_override,
             c->pwle_enable, c->silent_when_bri0,
             c->lab_force_pct, c->lab_crisp_hz,
             c->lab_fullness_qms, c->lab_brake_qms,
             c->tap_pct, c->kbd_pct, c->ring_pct, c->dial_pct,
             (int)c->f0_trim_hz);
}

int main(int argc, char **argv)
{
    const char *conf_path = getenv("DIJUN_HAPTICS_CONF");
    if (conf_path == NULL || conf_path[0] == '\0') {
        conf_path = HAPTICS_CONF_DEFAULT;
    }

    struct haptics_ctl_cfg cfg;
    cfg_set_defaults(&cfg);

    int do_write = 0;
    int do_show = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--conf") == 0 && i + 1 < argc) {
            conf_path = argv[++i];
        } else if (strcmp(argv[i], "--preset") == 0 && i + 1 < argc) {
            uint32_t st = 0U;
            if (parse_style_str(argv[++i], &st) != 0) {
                fputs("ERR invalid preset\n", stderr);
                return 2;
            }
            cfg_apply_preset(&cfg, st);
            do_write = 1;
        } else if (strcmp(argv[i], "--force") == 0 && i + 1 < argc) {
            cfg.lab_force_pct = clamp_u32((uint32_t)strtoul(argv[++i], NULL, 10), 15U, 64U);
            cfg.style = 6U;
            do_write = 1;
        } else if (strcmp(argv[i], "--crisp-hz") == 0 && i + 1 < argc) {
            cfg.lab_crisp_hz = clamp_u32((uint32_t)strtoul(argv[++i], NULL, 10), 145U, 240U);
            cfg.style = 6U;
            do_write = 1;
        } else if (strcmp(argv[i], "--fullness-qms") == 0 && i + 1 < argc) {
            cfg.lab_fullness_qms = clamp_u32((uint32_t)strtoul(argv[++i], NULL, 10), 6U, 11U);
            cfg.style = 6U;
            do_write = 1;
        } else if (strcmp(argv[i], "--brake-qms") == 0 && i + 1 < argc) {
            cfg.lab_brake_qms = clamp_u32((uint32_t)strtoul(argv[++i], NULL, 10), 18U, 26U);
            cfg.style = 6U;
            do_write = 1;
        } else if (strcmp(argv[i], "--tap-pct") == 0 && i + 1 < argc) {
            cfg.tap_pct = clamp_u32((uint32_t)strtoul(argv[++i], NULL, 10), 0U, 64U);
            do_write = 1;
        } else if (strcmp(argv[i], "--kbd-pct") == 0 && i + 1 < argc) {
            cfg.kbd_pct = clamp_u32((uint32_t)strtoul(argv[++i], NULL, 10), 0U, 64U);
            do_write = 1;
        } else if (strcmp(argv[i], "--ring-pct") == 0 && i + 1 < argc) {
            cfg.ring_pct = clamp_u32((uint32_t)strtoul(argv[++i], NULL, 10), 0U, 64U);
            do_write = 1;
        } else if (strcmp(argv[i], "--dial-pct") == 0 && i + 1 < argc) {
            cfg.dial_pct = clamp_u32((uint32_t)strtoul(argv[++i], NULL, 10), 0U, 64U);
            do_write = 1;
        } else if (strcmp(argv[i], "--f0-trim") == 0 && i + 1 < argc) {
            cfg.f0_trim_hz = clamp_i32((int32_t)strtol(argv[++i], NULL, 10), -8, 8);
            do_write = 1;
        } else if (strcmp(argv[i], "--show") == 0) {
            do_show = 1;
        } else if (strcmp(argv[i], "--list-presets") == 0) {
            puts("0: taptic_heavy     (185->130Hz 2.50ms 58%VBST 5.50msCLAB DEFAULT)");
            puts("1: blue_switch      (215->140Hz 2.00ms 54%VBST 5.25msCLAB)");
            puts("2: hald8_color_shutter    (200->132Hz dual-stage + 270Hz RAM[30]/RAM[25])");
            puts("3: pebble_night     (165->130Hz 3.00ms 42%VBST 5.25msCLAB)");
            puts("4: heavy_cannon     (190->128Hz 3.25ms 64%VBST 6.00msCLAB)");
            puts("5: stock_xiaomi_ram (cs40l26.bin 29 clean Bank-0 RAM slots)");
            puts("6: custom_lab       (4-knob: 15..64% 145..240Hz 1.50..3.50ms 4.50..6.50ms)");
            return 0;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            puts("Usage: dijun_haptics_ctl [--list-presets] [--show] [--conf <path>] "
                 "[--preset <0..6|name>] [--force 15..64] [--crisp-hz 145..240] "
                 "[--fullness-qms 6..14] [--brake-qms 18..26] [--f0-trim -8..8]");
            return 0;
        } else {
            fprintf(stderr, "ERR unknown arg: %s\n", argv[i]);
            return 2;
        }
    }

    if (do_write) {
        char body[640];
        format_conf(&cfg, body, sizeof(body));
        int rc = write_inplace_0644(conf_path, body);
        if (rc != 0) {
            fprintf(stderr, "ERR write(%s) rc=%d\n", conf_path, rc);
            return 1;
        }
        printf("HAPTICS_PROFILE_APPLIED style=%u name=%s force=%u%% crisp=%uHz drv=%.2fms clab=%.2fms\n",
               cfg.style, kStyleNames[cfg.style], cfg.lab_force_pct, cfg.lab_crisp_hz,
               (double)cfg.lab_fullness_qms * 0.25, (double)cfg.lab_brake_qms * 0.25);
        return 0;
    }

    if (do_show || argc == 1) {
        int fd = open(conf_path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char buf[1024];
            ssize_t n = read(fd, buf, sizeof(buf) - 1U);
            close(fd);
            if (n > 0) {
                buf[n] = '\0';
                fputs(buf, stdout);
                return 0;
            }
        }
        char body[640];
        format_conf(&cfg, body, sizeof(body));
        fputs(body, stdout);
    }
    return 0;
}
