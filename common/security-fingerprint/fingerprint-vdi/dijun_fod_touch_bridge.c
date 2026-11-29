/* SPDX-License-Identifier: Apache-2.0
 * dijun_fod_touch_bridge.c - Post-Wave 4.8 Calibrated Ultrasonic FOD Touch Bridge
 * Target: /vendor/bin/dijun_fod_touch_bridge (Static AArch64 PIE/Exec, PAC+BTI)
 *
 * Security & Hardware Invariants:
 *   - Pure spatial touch coordinate notifier ONLY. Carries ZERO biometric ridge data.
 *   - req.finger_sample_id is ALWAYS DIJUN_FP_SAMPLE_TOUCH_ONLY (0ULL).
 *   - Monitors touchscreen evdev strictly READ-ONLY (O_RDONLY | O_NONBLOCK | O_CLOEXEC,
 *     NEVER EVIOCGRAB) so normal touch dispatch is 100% undisturbed.
 *   - Calibrated strictly to Xiaomi 15S Pro physical ultrasonic bullseye:
 *     center=(720, 2502), r=92px, ODM us.target=[616,2388,824,2616] (old 2848 offset removed).
 *   - Dual-mode screen-off blind unlock via /data/vendor/dijun/fp_mode.conf + battery SOC:
 *       * blind_unlock=1 && SOC >= 15%: BRI=0 press triggers safe 12ms CS40L26A Bank-0
 *         RAM[5] micro-vibration (FF_PERIODIC + FF_CUSTOM only, gain <= 64%) and dispatches
 *         ultrasonic capture.
 *       * blind_unlock=0 || SOC < 15%: BRI=0 touch completely suppressed (zero scan power).
 *   - ZERO /dev/dri/card0 opens, ZERO /dev/rpmb0 opens, ZERO OLED HBM spot,
 *     ZERO fchmod(), ZERO abort(), ZERO EVIOCGRAB.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_fp_proto.h"
#include "dijun_fp_sock_client.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_FOD_BRIDGE_TAG          "w49b-t3-fod-touch-bridge-20261129"
#define DIJUN_FOD_SCREEN_W            1440
#define DIJUN_FOD_SCREEN_H            3200
#define DIJUN_FOD_DEFAULT_CX          DIJUN_FP_PHYS_SENSOR_CX_PX
#define DIJUN_FOD_DEFAULT_CY          DIJUN_FP_PHYS_SENSOR_CY_PX
#define DIJUN_FOD_DEFAULT_UI_CY       0
#define DIJUN_FOD_DEFAULT_RADIUS      DIJUN_FP_PHYS_SENSOR_RADIUS_PX
#define DIJUN_FOD_DTS_LEFT_PX         607
#define DIJUN_FOD_DTS_TOP_PX          2389
#define DIJUN_FOD_DTS_RIGHT_PX        833
#define DIJUN_FOD_DTS_BOTTOM_PX       2615
#define DIJUN_FOD_MAX_SLOTS           10
#define DIJUN_FOD_DIAG_LOG            "/data/vendor/fingerprint_vdi_diag.log"
#define DIJUN_FOD_BACKLIGHT_DEFAULT   "/sys/class/backlight/panel0-backlight/brightness"
#define DIJUN_XM_TOUCH_DEV_DEFAULT    "/dev/xiaomi-touch"
#define DIJUN_XM_TOUCH_CMD_SET_CUR    0u
#define DIJUN_XM_TOUCH_MODE_FOD_EN    10u /* Xiaomi Touch_Fod_Enable = 10 */
#define DIJUN_XM_TOUCH_BTN_INFO       0x152 /* 338: THP screen-off FOD gesture key */
#define DIJUN_CS40L26_GAIN_CAP        0x4000u /* <= 64% VBST safety ceiling */
#define DIJUN_CS40L26_BANK0_RAM_CLICK 5       /* RAM[5]: 13ms crisp active-braked click (28% VBST) */

/* Verified against xiaomi-modules/touch_driver/xiaomi/xiaomi_touch.h (1032 bytes) */
struct dijun_xm_touch_pkt {
    int8_t   touch_id;
    uint8_t  cmd;
    uint16_t mode;
    uint16_t data_len;
    int32_t  data_buf[256];
};
DIJUN_FP_STATIC_ASSERT(sizeof(struct dijun_xm_touch_pkt) == 1032, "dijun_xm_touch_pkt must be 1032B");

#define DIJUN_XM_TOUCH_IOC_SELECT     _IOC(_IOC_NONE, 'T', 3, 0)
#define DIJUN_XM_TOUCH_IOC_COMMON     _IOWR('T', 0, struct dijun_xm_touch_pkt)

struct fod_slot {
    int32_t tracking_id;
    int32_t raw_x;
    int32_t raw_y;
    bool    active;
};

struct fod_bridge_cfg {
    const char *evdev_override;
    const char *haptics_evdev_override;
    const char *xiaomi_touch_override;
    const char *uinput_override;
    const char *sock_dir_override;
    const char *sock_name;
    const char *diag_path;
    const char *fp_mode_conf_path;
    const char *battery_cap_path;
    const char *backlight_path;
    int32_t     fod_cx;
    int32_t     fod_cy;
    int32_t     fod_ui_cy;
    int32_t     fod_radius;
    int32_t     screen_w;
    int32_t     screen_h;
    bool        read_stream_until_eof;
};

struct fod_bridge_state {
    struct fod_bridge_cfg cfg;
    int32_t abs_x_min;
    int32_t abs_x_max;
    int32_t abs_y_min;
    int32_t abs_y_max;
    int32_t cur_slot;
    struct fod_slot slots[DIJUN_FOD_MAX_SLOTS];
    bool    single_touch_down;
    bool    fod_btn_info_down;
    int32_t single_raw_x;
    int32_t single_raw_y;
    bool    fod_pressed;
    int32_t last_fod_x;
    int32_t last_fod_y;
    int32_t last_xm_fod_en;
    uint64_t last_xm_sync_ms;
    int     uinput_fd;
    bool    uinput_is_real;
    uint32_t sent_downs;
    uint32_t sent_ups;
    uint32_t wakeups_sent;
};

static volatile sig_atomic_t g_stop_req = 0;

static void on_term_signal(int sig)
{
    (void)sig;
    g_stop_req = 1;
}

static uint64_t fod_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void fod_diag_log(const struct fod_bridge_cfg *cfg, const char *fmt, ...)
{
    if (!cfg || !cfg->diag_path || !cfg->diag_path[0]) {
        return;
    }
    int fd = open(cfg->diag_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    if (fd < 0) {
        return;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size >= 256 * 1024) {
        close(fd);
        return;
    }
    char line[320];
    int n = snprintf(line, sizeof(line), "[%llu] %s: ",
                     (unsigned long long)fod_mono_ms(), DIJUN_FOD_BRIDGE_TAG);
    if (n < 0) n = 0;
    if ((size_t)n < sizeof(line) - 2u) {
        va_list ap;
        va_start(ap, fmt);
        int m = vsnprintf(line + n, sizeof(line) - (size_t)n - 1u, fmt, ap);
        va_end(ap);
        if (m > 0) {
            n += m;
        }
    }
    if ((size_t)n >= sizeof(line) - 1u) {
        n = (int)(sizeof(line) - 2u);
    }
    line[n++] = '\n';
    ssize_t wr = write(fd, line, (size_t)n);
    (void)wr;
    close(fd);
}

static int32_t scale_coord(int32_t raw, int32_t rmin, int32_t rmax, int32_t out_max)
{
    if (rmax <= rmin) {
        return raw;
    }
    int64_t num = (int64_t)(raw - rmin) * (int64_t)(out_max - 1);
    int64_t den = (int64_t)(rmax - rmin);
    int64_t v = num / den;
    if (v < 0) v = 0;
    if (v >= out_max) v = out_max - 1;
    return (int32_t)v;
}

static bool contains_icase(const char *haystack, const char *needle);

static int fod_read_int_file(const char *path, int32_t *out_val)
{
    if (!path || !path[0] || !out_val) {
        return -EINVAL;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) {
        return -EIO;
    }
    buf[n] = '\0';
    char *ep = NULL;
    long v = strtol(buf, &ep, 10);
    if (ep == buf) {
        return -EINVAL;
    }
    *out_val = (int32_t)v;
    return 0;
}

bool dijun_fod_point_in_calibrated_zone(int32_t x, int32_t y,
                                        int32_t cx, int32_t cy, int32_t radius)
{
    int64_t dx = (int64_t)x - (int64_t)cx;
    int64_t dy = (int64_t)y - (int64_t)cy;
    int64_t r  = (int64_t)radius;
    if ((dx * dx + dy * dy) <= (r * r)) {
        return true;
    }
    /* Official ODM us.target [616..824, 2388..2616] + DTS fod-rect [607..833, 2389..2615] */
    if (cx == DIJUN_FP_PHYS_SENSOR_CX_PX && cy == DIJUN_FP_PHYS_SENSOR_CY_PX) {
        if (x >= DIJUN_FP_US_TARGET_LEFT_PX && x <= DIJUN_FP_US_TARGET_RIGHT_PX &&
            y >= DIJUN_FP_US_TARGET_TOP_PX  && y <= DIJUN_FP_US_TARGET_BOTTOM_PX) {
            return true;
        }
        if (x >= DIJUN_FOD_DTS_LEFT_PX && x <= DIJUN_FOD_DTS_RIGHT_PX &&
            y >= DIJUN_FOD_DTS_TOP_PX  && y <= DIJUN_FOD_DTS_BOTTOM_PX) {
            return true;
        }
    }
    return false;
}

int dijun_fod_build_xiaomi_touch_pkt(bool enable, struct dijun_xm_touch_pkt *out_pkt)
{
    if (!out_pkt) {
        return -EINVAL;
    }
    memset(out_pkt, 0, sizeof(*out_pkt));
    out_pkt->touch_id    = 0;
    out_pkt->cmd         = DIJUN_XM_TOUCH_CMD_SET_CUR;
    out_pkt->mode        = DIJUN_XM_TOUCH_MODE_FOD_EN;
    out_pkt->data_len    = 1u;
    out_pkt->data_buf[0] = enable ? 1 : 0;
    return 0;
}

bool dijun_fod_should_dispatch_touch(int32_t brightness,
                                     const char *conf_path,
                                     const char *bat_cap_path,
                                     int32_t *out_haptic_ms)
{
    int32_t blind_unlock = 1;
    int32_t cutoff_pct   = DIJUN_FP_LOW_BAT_CUTOFF_PCT;
    int32_t haptic_ms    = DIJUN_FP_HAPTIC_DEFAULT_MS;

    if (conf_path && conf_path[0]) {
        int fd = open(conf_path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char buf[2048];
            ssize_t n = read(fd, buf, sizeof(buf) - 1u);
            close(fd);
            if (n > 0) {
                buf[n] = '\0';
                const char *p = buf;
                while (*p) {
                    const char *eol = strchr(p, '\n');
                    size_t len = eol ? (size_t)(eol - p) : strlen(p);
                    char line[256];
                    if (len >= sizeof(line)) len = sizeof(line) - 1u;
                    memcpy(line, p, len);
                    line[len] = '\0';
                    const char *s = line;
                    while (*s == ' ' || *s == '\t') s++;
                    if (*s != '#' && *s != '\0') {
                        if (strncmp(s, "blind_unlock=", 13) == 0) {
                            blind_unlock = (atoi(s + 13) != 0) ? 1 : 0;
                        } else if (strncmp(s, "low_bat_cutoff_pct=", 19) == 0) {
                            int c = atoi(s + 19);
                            if (c >= 1 && c <= 80) cutoff_pct = c;
                        } else if (strncmp(s, "haptic_ms=", 10) == 0) {
                            int h = atoi(s + 10);
                            if (h >= 0 && h <= 40) haptic_ms = h;
                        }
                    }
                    if (!eol) break;
                    p = eol + 1;
                }
            }
        }
    }

    if (out_haptic_ms) {
        *out_haptic_ms = (brightness == 0) ? haptic_ms : 0;
    }
    /* Screen ON (brightness > 0 or unknown < 0): always allow FOD touch dispatch */
    if (brightness != 0) {
        return true;
    }
    /* Screen OFF (BRI == 0): gate by blind_unlock=1 AND SOC >= low_bat_cutoff_pct */
    if (!blind_unlock) {
        return false;
    }
    int32_t soc = -1;
    if (bat_cap_path && bat_cap_path[0] && fod_read_int_file(bat_cap_path, &soc) == 0) {
        if (soc >= 0 && soc < cutoff_pct) {
            return false;
        }
    }
    return true;
}

int dijun_fod_build_safe_cs40l26_effect(int32_t duration_ms,
                                        struct ff_effect *out_eff,
                                        int16_t custom_data[2])
{
    if (!out_eff || !custom_data) {
        return -EINVAL;
    }
    int32_t dur = duration_ms;
    if (dur <= 0) dur = DIJUN_FP_HAPTIC_DEFAULT_MS;
    if (dur < 5)  dur = 5;
    if (dur > 30) dur = 30;

    memset(out_eff, 0, sizeof(*out_eff));
    custom_data[0] = 0x0000; /* Bank-0 RAM bank */
    custom_data[1] = DIJUN_CS40L26_BANK0_RAM_CLICK; /* RAM[5]: 13ms crisp active-braked click */

    out_eff->type                   = FF_PERIODIC;
    out_eff->id                     = -1;
    out_eff->replay.length          = (uint16_t)dur;
    out_eff->replay.delay           = 0u;
    out_eff->u.periodic.waveform    = FF_CUSTOM;
    out_eff->u.periodic.magnitude   = (int16_t)DIJUN_CS40L26_GAIN_CAP;
    out_eff->u.periodic.custom_len  = 2u;
    out_eff->u.periodic.custom_data = custom_data;
    return 0;
}

static void trigger_safe_cs40l26_haptic(const struct fod_bridge_cfg *cfg, int32_t duration_ms)
{
    if (duration_ms <= 0) {
        return;
    }
    int fd = -1;
    if (cfg->haptics_evdev_override && cfg->haptics_evdev_override[0]) {
        fd = open(cfg->haptics_evdev_override, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    } else {
        DIR *d = opendir("/dev/input");
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strncmp(de->d_name, "event", 5) != 0) continue;
                char path[128];
                snprintf(path, sizeof(path), "/dev/input/%s", de->d_name);
                int cfd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
                if (cfd < 0) continue;
                char name[128];
                memset(name, 0, sizeof(name));
                if (ioctl(cfd, EVIOCGNAME(sizeof(name) - 1u), name) >= 0 &&
                    contains_icase(name, "cs40l26")) {
                    fd = cfd;
                    break;
                }
                close(cfd);
            }
            closedir(d);
        }
    }
    if (fd < 0) {
        return;
    }

    struct ff_effect eff;
    int16_t custom_data[2];
    if (dijun_fod_build_safe_cs40l26_effect(duration_ms, &eff, custom_data) == 0 &&
        ioctl(fd, EVIOCSFF, &eff) == 0) {
        struct input_event play;
        memset(&play, 0, sizeof(play));
        play.type  = EV_FF;
        play.code  = (uint16_t)eff.id;
        play.value = 1;
        ssize_t wr = write(fd, &play, sizeof(play));
        (void)wr;
        (void)ioctl(fd, EVIOCRMFF, eff.id);
    }
    close(fd);
}

static bool point_in_fod_zone(const struct fod_bridge_cfg *cfg, int32_t x, int32_t y)
{
    if (dijun_fod_point_in_calibrated_zone(x, y, cfg->fod_cx, cfg->fod_cy, cfg->fod_radius)) {
        return true;
    }
    if (cfg->fod_ui_cy > 0) {
        int64_t dx = (int64_t)x - (int64_t)cfg->fod_cx;
        int64_t dy_ui = (int64_t)y - (int64_t)cfg->fod_ui_cy;
        int64_t r = (int64_t)cfg->fod_radius;
        if ((dx * dx + dy_ui * dy_ui) <= (r * r)) {
            return true;
        }
    }
    return false;
}

static void normalize_to_phys_sensor(const struct fod_bridge_cfg *cfg,
                                     int32_t in_x, int32_t in_y,
                                     int32_t *out_x, int32_t *out_y)
{
    *out_x = in_x;
    *out_y = in_y;
    int64_t dx = (int64_t)in_x - (int64_t)cfg->fod_cx;
    int64_t dy_phys = (int64_t)in_y - (int64_t)cfg->fod_cy;
    int64_t r = (int64_t)cfg->fod_radius;
    if ((dx * dx + dy_phys * dy_phys) <= (r * r)) {
        return;
    }
    if (cfg->fod_ui_cy > 0) {
        int32_t delta_ui = in_y - cfg->fod_ui_cy;
        *out_y = cfg->fod_cy + delta_ui;
    }
}

static int connect_fp_sock(const struct fod_bridge_cfg *cfg)
{
    const char *sname = (cfg->sock_name && cfg->sock_name[0]) ? cfg->sock_name : DIJUN_FP_SOCK_NAME;
    if (cfg->sock_dir_override && cfg->sock_dir_override[0]) {
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        int plen = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", cfg->sock_dir_override, sname);
        if (plen <= 0 || (size_t)plen >= sizeof(addr.sun_path)) {
            return -ENAMETOOLONG;
        }
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return -errno;
        }
        if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
            int err = -errno;
            close(fd);
            return err;
        }
        return fd;
    }
    return dijun_fp_sock_connect(sname);
}

static uint32_t query_fp_enrolled_count(const struct fod_bridge_cfg *cfg)
{
    int fd = connect_fp_sock(cfg);
    if (fd < 0) {
        return 0u;
    }
    uint32_t enrolled = 0u;
    if (dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_GET_HW_STATUS, 2u, NULL, 0u) == 0) {
        struct dijun_sc_hdr rhdr;
        memset(&rhdr, 0, sizeof(rhdr));
        struct dijun_fp_hw_status_resp st;
        memset(&st, 0, sizeof(st));
        if (dijun_fp_sock_recv(fd, &rhdr, (uint8_t *)&st, (uint32_t)sizeof(st), 300) == 0 &&
            rhdr.msg_type == DIJUN_MSG_RESP && rhdr.status == 0 &&
            rhdr.payload_len >= offsetof(struct dijun_fp_hw_status_resp, netlink_irq_count)) {
            enrolled = st.enrolled_count;
        }
    }
    close(fd);
    return enrolled;
}

int dijun_fod_apply_xiaomi_touch_enable(const char *xm_touch_path, bool enable)
{
    const char *path = (xm_touch_path && xm_touch_path[0]) ? xm_touch_path : DIJUN_XM_TOUCH_DEV_DEFAULT;
    struct stat sb;
    if (stat(path, &sb) == 0 && S_ISREG(sb.st_mode)) {
        int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) {
            return -errno;
        }
        char line[48];
        int n = snprintf(line, sizeof(line), "Touch_Fod_Enable=%d\n", enable ? 1 : 0);
        ssize_t wr = (n > 0) ? write(fd, line, (size_t)n) : -1;
        close(fd);
        return (wr == (ssize_t)n) ? 0 : -EIO;
    }

    int fd = open(path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    struct dijun_xm_touch_pkt pkt;
    (void)dijun_fod_build_xiaomi_touch_pkt(enable, &pkt);
    (void)ioctl(fd, DIJUN_XM_TOUCH_IOC_SELECT, 0UL);
    int rc = (ioctl(fd, DIJUN_XM_TOUCH_IOC_COMMON, &pkt) == 0) ? 0 : -errno;
    close(fd);
    return rc;
}

static void sync_xiaomi_touch_fod_lpwg(struct fod_bridge_state *st, bool force)
{
    uint64_t now = fod_mono_ms();
    if (!force && st->last_xm_sync_ms != 0ULL && now >= st->last_xm_sync_ms &&
        (now - st->last_xm_sync_ms) < 2000ULL) {
        return;
    }
    st->last_xm_sync_ms = now;

    bool allow_blind = dijun_fod_should_dispatch_touch(0, st->cfg.fp_mode_conf_path,
                                                       st->cfg.battery_cap_path, NULL);
    uint32_t enrolled = allow_blind ? query_fp_enrolled_count(&st->cfg) : 0u;
    int32_t want_en = (allow_blind && enrolled > 0u) ? 1 : 0;
    if (!force && st->last_xm_fod_en == want_en) {
        return;
    }
    int rc = dijun_fod_apply_xiaomi_touch_enable(st->cfg.xiaomi_touch_override, want_en != 0);
    if (rc == 0) {
        st->last_xm_fod_en = want_en;
        fod_diag_log(&st->cfg, "xiaomi_touch Touch_Fod_Enable=%d enrolled=%u rc=0", want_en, enrolled);
    }
}

static int ensure_fod_uinput(struct fod_bridge_state *st)
{
    if (st->uinput_fd >= 0) {
        return st->uinput_fd;
    }
    const char *upath = (st->cfg.uinput_override && st->cfg.uinput_override[0])
                        ? st->cfg.uinput_override
                        : "/dev/uinput";
    bool is_mock_file = (st->cfg.uinput_override && st->cfg.uinput_override[0] &&
                         strcmp(st->cfg.uinput_override, "/dev/uinput") != 0);
    int fd = is_mock_file
             ? open(upath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600)
             : open(upath, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    if (!is_mock_file) {
        bool ok = (ioctl(fd, UI_SET_EVBIT, EV_KEY) == 0) &&
                  (ioctl(fd, UI_SET_EVBIT, EV_SYN) == 0) &&
                  (ioctl(fd, UI_SET_KEYBIT, KEY_WAKEUP) == 0);
        if (ok) {
            struct uinput_setup us;
            memset(&us, 0, sizeof(us));
            us.id.bustype = BUS_VIRTUAL;
            us.id.vendor  = 0x2717u;
            us.id.product = 0x5F0Du;
            us.id.version = 1u;
            snprintf(us.name, sizeof(us.name), "dijun-fod-wakeup");
            ok = (ioctl(fd, UI_DEV_SETUP, &us) == 0) &&
                 (ioctl(fd, UI_DEV_CREATE) == 0);
        }
        if (!ok) {
            close(fd);
            return -1;
        }
#ifdef UI_GET_SYSNAME
        char sysname[64];
        memset(sysname, 0, sizeof(sysname));
        if (ioctl(fd, UI_GET_SYSNAME(sizeof(sysname)), sysname) >= 0 && sysname[0] != '\0') {
            char devnode[96];
            snprintf(devnode, sizeof(devnode), "/dev/input/%s", sysname);
            (void)chown(devnode, 6696u, 6696u);
            (void)chmod(devnode, 0660);
        }
#endif
        st->uinput_is_real = true;
    } else {
        st->uinput_is_real = false;
    }
    st->uinput_fd = fd;
    return fd;
}

static void close_fod_uinput(struct fod_bridge_state *st)
{
    if (st->uinput_fd >= 0) {
        if (st->uinput_is_real) {
            (void)ioctl(st->uinput_fd, UI_DEV_DESTROY);
        }
        close(st->uinput_fd);
        st->uinput_fd = -1;
        st->uinput_is_real = false;
    }
}

static int emit_screen_off_wakeup_key(struct fod_bridge_state *st)
{
    int fd = ensure_fod_uinput(st);
    if (fd < 0) {
        return -ENOENT;
    }
    struct input_event evs[4];
    memset(evs, 0, sizeof(evs));
    evs[0].type = EV_KEY; evs[0].code = KEY_WAKEUP; evs[0].value = 1;
    evs[1].type = EV_SYN; evs[1].code = SYN_REPORT; evs[1].value = 0;
    evs[2].type = EV_KEY; evs[2].code = KEY_WAKEUP; evs[2].value = 0;
    evs[3].type = EV_SYN; evs[3].code = SYN_REPORT; evs[3].value = 0;
    ssize_t wr = write(fd, evs, sizeof(evs));
    if (wr == (ssize_t)sizeof(evs)) {
        st->wakeups_sent++;
        fod_diag_log(&st->cfg, "fod_blind_wakeup KEY_WAKEUP sent=%u", st->wakeups_sent);
        return 0;
    }
    return -EIO;
}

static int send_touch_event_to_fp(const struct fod_bridge_cfg *cfg,
                                  bool is_down, int32_t raw_x, int32_t raw_y)
{
    int32_t pos_x = raw_x;
    int32_t pos_y = raw_y;
    normalize_to_phys_sensor(cfg, raw_x, raw_y, &pos_x, &pos_y);

    struct dijun_fp_touch_req req;
    memset(&req, 0, sizeof(req));
    req.is_down          = is_down ? 1u : 0u;
    req.event_mono_ms    = 0ULL; /* Bridge uses CLOCK_MONOTONIC */
    /* W43 SECURITY INVARIANT: Touch notifications carry ZERO biometric sample data.
     * DIJUN_FP_SAMPLE_TOUCH_ONLY (0ULL) is strictly rejected as a match key and only
     * notifies the real Goodix ultrasonic HAL of finger pointer down/up coordinates. */
    req.finger_sample_id = DIJUN_FP_SAMPLE_TOUCH_ONLY;
    req.pos_x            = pos_x;
    req.pos_y            = pos_y;
    req.minor_axis       = 64u;
    req.major_axis       = 64u;

    struct dijun_fp_touch_resp resp;
    memset(&resp, 0, sizeof(resp));
    uint32_t rlen = 0u;

    int fd = connect_fp_sock(cfg);
    if (fd < 0) {
        return fd;
    }

    int rc = dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                DIJUN_FP_OP_TOUCH_EVENT, 1u, &req, (uint32_t)sizeof(req));
    if (rc == 0) {
        struct dijun_sc_hdr rhdr;
        memset(&rhdr, 0, sizeof(rhdr));
        uint8_t rx[256];
        for (int iter = 0; iter < 8; ++iter) {
            rc = dijun_fp_sock_recv(fd, &rhdr, rx, (uint32_t)sizeof(rx), 1000);
            if (rc != 0) {
                break;
            }
            if (rhdr.msg_type == DIJUN_MSG_RESP) {
                rlen = rhdr.payload_len < (uint32_t)sizeof(resp) ? rhdr.payload_len : (uint32_t)sizeof(resp);
                if (rlen > 0u) {
                    memcpy(&resp, rx, rlen);
                }
                rc = rhdr.status;
                break;
            }
        }
    }
    close(fd);
    fod_diag_log(cfg, "fod_touch down=%u raw=(%d,%d) hal=(%d,%d) rc=%d completed=%u matched=%llu hbm=%u",
                 req.is_down, raw_x, raw_y, pos_x, pos_y, rc, resp.active_op_completed,
                 (unsigned long long)resp.matched_template_id, resp.oled_hbm_spot);
    return rc;
}

static void evaluate_fod_frame(struct fod_bridge_state *st)
{
    bool any_in_fod = false;
    int32_t hit_x = st->last_fod_x;
    int32_t hit_y = st->last_fod_y;

    for (int i = 0; i < DIJUN_FOD_MAX_SLOTS; ++i) {
        if (!st->slots[i].active) {
            continue;
        }
        int32_t sx = scale_coord(st->slots[i].raw_x, st->abs_x_min, st->abs_x_max, st->cfg.screen_w);
        int32_t sy = scale_coord(st->slots[i].raw_y, st->abs_y_min, st->abs_y_max, st->cfg.screen_h);
        if (point_in_fod_zone(&st->cfg, sx, sy)) {
            any_in_fod = true;
            hit_x = sx;
            hit_y = sy;
            break;
        }
    }

    if (!any_in_fod && st->single_touch_down) {
        int32_t sx = scale_coord(st->single_raw_x, st->abs_x_min, st->abs_x_max, st->cfg.screen_w);
        int32_t sy = scale_coord(st->single_raw_y, st->abs_y_min, st->abs_y_max, st->cfg.screen_h);
        if (point_in_fod_zone(&st->cfg, sx, sy)) {
            any_in_fod = true;
            hit_x = sx;
            hit_y = sy;
        }
    }

    if (!any_in_fod && st->fod_btn_info_down) {
        any_in_fod = true;
        hit_x = st->cfg.fod_cx;
        hit_y = st->cfg.fod_cy;
    }

    if (any_in_fod && !st->fod_pressed) {
        int32_t bri = -1;
        if (st->cfg.backlight_path && st->cfg.backlight_path[0]) {
            (void)fod_read_int_file(st->cfg.backlight_path, &bri);
        }
        int32_t haptic_ms = 0;
        if (!dijun_fod_should_dispatch_touch(bri, st->cfg.fp_mode_conf_path,
                                             st->cfg.battery_cap_path, &haptic_ms)) {
            fod_diag_log(&st->cfg, "fod_suppressed_powersave bri=%d xy=(%d,%d)", bri, hit_x, hit_y);
            return;
        }
        if (bri == 0 && haptic_ms > 0) {
            trigger_safe_cs40l26_haptic(&st->cfg, haptic_ms);
        }
        st->fod_pressed = true;
        st->last_fod_x = hit_x;
        st->last_fod_y = hit_y;
        if (send_touch_event_to_fp(&st->cfg, true, hit_x, hit_y) == 0) {
            st->sent_downs++;
        }
        if (bri == 0) {
            /* FP-BUG-03: Screen-off blind press wakes PowerMgr/SceneBoard via KEY_WAKEUP so
             * UserAuth::Authenticate is scheduled immediately while finger remains on sensor. */
            (void)emit_screen_off_wakeup_key(st);
        }
    } else if (!any_in_fod && st->fod_pressed) {
        st->fod_pressed = false;
        if (send_touch_event_to_fp(&st->cfg, false, st->last_fod_x, st->last_fod_y) == 0) {
            st->sent_ups++;
        }
    }
}

static void handle_input_event(struct fod_bridge_state *st, const struct input_event *ev)
{
    if (ev->type == EV_ABS) {
        if (ev->code == ABS_MT_SLOT) {
            if (ev->value >= 0 && ev->value < DIJUN_FOD_MAX_SLOTS) {
                st->cur_slot = ev->value;
            }
        } else if (ev->code == ABS_MT_TRACKING_ID) {
            struct fod_slot *sl = &st->slots[st->cur_slot];
            sl->tracking_id = ev->value;
            sl->active = (ev->value >= 0);
        } else if (ev->code == ABS_MT_POSITION_X) {
            st->slots[st->cur_slot].raw_x = ev->value;
            st->single_raw_x = ev->value;
        } else if (ev->code == ABS_MT_POSITION_Y) {
            st->slots[st->cur_slot].raw_y = ev->value;
            st->single_raw_y = ev->value;
        } else if (ev->code == ABS_X) {
            st->single_raw_x = ev->value;
        } else if (ev->code == ABS_Y) {
            st->single_raw_y = ev->value;
        }
    } else if (ev->type == EV_KEY && ev->code == BTN_TOUCH) {
        st->single_touch_down = (ev->value != 0);
        if (!st->single_touch_down) {
            for (int i = 0; i < DIJUN_FOD_MAX_SLOTS; ++i) {
                st->slots[i].active = false;
                st->slots[i].tracking_id = -1;
            }
        }
    } else if (ev->type == EV_KEY && ev->code == DIJUN_XM_TOUCH_BTN_INFO) {
        st->fod_btn_info_down = (ev->value != 0);
    } else if (ev->type == EV_SYN && ev->code == SYN_REPORT) {
        evaluate_fod_frame(st);
    }
}

static bool contains_icase(const char *haystack, const char *needle)
{
    if (!haystack || !needle || !needle[0]) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p != '\0'; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0') {
            unsigned char a = (unsigned char)p[i];
            unsigned char b = (unsigned char)needle[i];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
            if (a != b) break;
            ++i;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static int touchscreen_name_priority(const char *name)
{
    if (!name || !name[0]) {
        return 0;
    }
    if (contains_icase(name, "Xiaomi_Touch")) {
        return 3;
    }
    if (contains_icase(name, "Legacy THP")) {
        return 2;
    }
    if (contains_icase(name, "Touchscreen") ||
        contains_icase(name, "fts_ts") ||
        contains_icase(name, "goodix") ||
        contains_icase(name, "xiaomi_ts")) {
        return 1;
    }
    return 0;
}

static void probe_abs_ranges(int fd, struct fod_bridge_state *st)
{
    st->abs_x_min = 0;
    st->abs_x_max = st->cfg.screen_w - 1;
    st->abs_y_min = 0;
    st->abs_y_max = st->cfg.screen_h - 1;

    struct input_absinfo ai;
    memset(&ai, 0, sizeof(ai));
    if (ioctl(fd, EVIOCGABS(ABS_MT_POSITION_X), &ai) == 0 && ai.maximum > ai.minimum) {
        st->abs_x_min = ai.minimum;
        st->abs_x_max = ai.maximum;
    } else if (ioctl(fd, EVIOCGABS(ABS_X), &ai) == 0 && ai.maximum > ai.minimum) {
        st->abs_x_min = ai.minimum;
        st->abs_x_max = ai.maximum;
    }

    memset(&ai, 0, sizeof(ai));
    if (ioctl(fd, EVIOCGABS(ABS_MT_POSITION_Y), &ai) == 0 && ai.maximum > ai.minimum) {
        st->abs_y_min = ai.minimum;
        st->abs_y_max = ai.maximum;
    } else if (ioctl(fd, EVIOCGABS(ABS_Y), &ai) == 0 && ai.maximum > ai.minimum) {
        st->abs_y_min = ai.minimum;
        st->abs_y_max = ai.maximum;
    }
}

static int open_touch_evdev(struct fod_bridge_state *st, char *chosen_path, size_t chosen_cap)
{
    if (st->cfg.evdev_override && st->cfg.evdev_override[0]) {
        int flags = O_RDONLY | O_CLOEXEC;
        if (!st->cfg.read_stream_until_eof) {
            flags |= O_NONBLOCK;
        }
        int fd = open(st->cfg.evdev_override, flags);
        if (fd >= 0) {
            snprintf(chosen_path, chosen_cap, "%s", st->cfg.evdev_override);
            probe_abs_ranges(fd, st);
        }
        return fd;
    }

    DIR *d = opendir("/dev/input");
    if (!d) {
        return -1;
    }
    int best_fd = -1;
    int best_prio = 0;
    char best_path[128];
    best_path[0] = '\0';

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "event", 5) != 0) {
            continue;
        }
        char path[128];
        snprintf(path, sizeof(path), "/dev/input/%s", de->d_name);
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        char name[128];
        memset(name, 0, sizeof(name));
        int prio = 0;
        if (ioctl(fd, EVIOCGNAME(sizeof(name) - 1u), name) >= 0) {
            prio = touchscreen_name_priority(name);
            if (prio > 0) {
                struct input_absinfo ai;
                memset(&ai, 0, sizeof(ai));
                bool has_abs = (ioctl(fd, EVIOCGABS(ABS_MT_POSITION_X), &ai) == 0 && ai.maximum > ai.minimum) ||
                               (ioctl(fd, EVIOCGABS(ABS_X), &ai) == 0 && ai.maximum > ai.minimum);
                if (!has_abs) {
                    prio = 0;
                }
            }
        }
        if (prio > best_prio) {
            if (best_fd >= 0) {
                close(best_fd);
            }
            best_fd = fd;
            best_prio = prio;
            snprintf(best_path, sizeof(best_path), "%s", path);
        } else {
            close(fd);
        }
    }
    closedir(d);

    if (best_fd >= 0) {
        snprintf(chosen_path, chosen_cap, "%s", best_path);
        probe_abs_ranges(best_fd, st);
    }
    return best_fd;
}

#ifndef DIJUN_FOD_BRIDGE_HOST_LIB
int main(int argc, char **argv)
{
    struct fod_bridge_state st;
    memset(&st, 0, sizeof(st));
    st.uinput_fd             = -1;
    st.last_xm_fod_en        = -1;
    st.cfg.sock_name         = DIJUN_FP_SOCK_NAME;
    st.cfg.diag_path         = DIJUN_FOD_DIAG_LOG;
    st.cfg.fp_mode_conf_path = DIJUN_FP_MODE_CONF_DEFAULT;
    st.cfg.battery_cap_path  = DIJUN_FP_BAT_CAPACITY_DEFAULT;
    st.cfg.backlight_path    = DIJUN_FOD_BACKLIGHT_DEFAULT;
    st.cfg.fod_cx            = DIJUN_FOD_DEFAULT_CX;
    st.cfg.fod_cy            = DIJUN_FOD_DEFAULT_CY;
    st.cfg.fod_ui_cy         = DIJUN_FOD_DEFAULT_UI_CY;
    st.cfg.fod_radius        = DIJUN_FOD_DEFAULT_RADIUS;
    st.cfg.screen_w          = DIJUN_FOD_SCREEN_W;
    st.cfg.screen_h          = DIJUN_FOD_SCREEN_H;

    for (int i = 1; i < argc; ++i) {
        if (strncmp(argv[i], "--evdev=", 8) == 0) {
            st.cfg.evdev_override = argv[i] + 8;
        } else if (strncmp(argv[i], "--haptics-evdev=", 16) == 0) {
            st.cfg.haptics_evdev_override = argv[i] + 16;
        } else if (strncmp(argv[i], "--xiaomi-touch=", 15) == 0) {
            st.cfg.xiaomi_touch_override = argv[i] + 15;
        } else if (strncmp(argv[i], "--uinput=", 9) == 0) {
            st.cfg.uinput_override = argv[i] + 9;
        } else if (strncmp(argv[i], "--fp-mode-conf=", 15) == 0) {
            st.cfg.fp_mode_conf_path = argv[i] + 15;
        } else if (strncmp(argv[i], "--battery-cap=", 14) == 0) {
            st.cfg.battery_cap_path = argv[i] + 14;
        } else if (strncmp(argv[i], "--backlight=", 12) == 0) {
            st.cfg.backlight_path = argv[i] + 12;
        } else if (strncmp(argv[i], "--sock-dir=", 11) == 0) {
            st.cfg.sock_dir_override = argv[i] + 11;
        } else if (strncmp(argv[i], "--sock-name=", 12) == 0) {
            st.cfg.sock_name = argv[i] + 12;
        } else if (strncmp(argv[i], "--diag=", 7) == 0) {
            st.cfg.diag_path = argv[i] + 7;
        } else if (strncmp(argv[i], "--cx=", 5) == 0) {
            st.cfg.fod_cx = atoi(argv[i] + 5);
        } else if (strncmp(argv[i], "--cy=", 5) == 0) {
            st.cfg.fod_cy = atoi(argv[i] + 5);
        } else if (strncmp(argv[i], "--ui-cy=", 8) == 0) {
            st.cfg.fod_ui_cy = atoi(argv[i] + 8);
        } else if (strncmp(argv[i], "--radius=", 9) == 0) {
            st.cfg.fod_radius = atoi(argv[i] + 9);
        } else if (strcmp(argv[i], "--once-eof") == 0) {
            st.cfg.read_stream_until_eof = true;
        } else if (strncmp(argv[i], "--self-test-match=", 18) == 0) {
            const char *cand = argv[i] + 18;
            int p = touchscreen_name_priority(cand);
            int32_t sx = scale_coord(72000, 0, 143999, DIJUN_FOD_SCREEN_W);
            int32_t sy = scale_coord(250200, 0, 319999, DIJUN_FOD_SCREEN_H);
            bool in_zone = point_in_fod_zone(&st.cfg, sx, sy);
            printf("match_prio=%d subpx=(%d,%d) in_fod=%d\n", p, sx, sy, in_zone ? 1 : 0);
            return (p > 0 && in_zone) ? 0 : 1;
        }
    }

    signal(SIGINT, on_term_signal);
    signal(SIGTERM, on_term_signal);
    signal(SIGPIPE, SIG_IGN);

    fod_diag_log(&st.cfg, "startup cx=%d phys_cy=%d ui_cy=%d r=%d w=%d h=%d",
                 st.cfg.fod_cx, st.cfg.fod_cy, st.cfg.fod_ui_cy, st.cfg.fod_radius,
                 st.cfg.screen_w, st.cfg.screen_h);
    (void)ensure_fod_uinput(&st);
    sync_xiaomi_touch_fod_lpwg(&st, true);

    while (!g_stop_req) {
        char dev_path[128];
        dev_path[0] = '\0';
        int fd = open_touch_evdev(&st, dev_path, sizeof(dev_path));
        if (fd < 0) {
            if (st.cfg.read_stream_until_eof) {
                close_fod_uinput(&st);
                return 1;
            }
            struct timespec req_ts = { 1, 0 };
            nanosleep(&req_ts, NULL);
            continue;
        }
        fod_diag_log(&st.cfg, "attached evdev=%s x=[%d..%d] y=[%d..%d]",
                     dev_path, st.abs_x_min, st.abs_x_max, st.abs_y_min, st.abs_y_max);

        while (!g_stop_req) {
            sync_xiaomi_touch_fod_lpwg(&st, false);
            if (!st.cfg.read_stream_until_eof) {
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLIN;
                pfd.revents = 0;
                int prc = poll(&pfd, 1, 500);
                if (prc == 0) {
                    continue;
                }
                if (prc < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    break;
                }
            }

            struct input_event evs[32];
            ssize_t r = read(fd, evs, sizeof(evs));
            if (r < 0) {
                if (errno == EINTR || errno == EAGAIN) {
                    continue;
                }
                break;
            }
            if (r == 0) {
                if (st.cfg.read_stream_until_eof) {
                    close(fd);
                    close_fod_uinput(&st);
                    return 0;
                }
                break;
            }
            size_t cnt = (size_t)r / sizeof(struct input_event);
            for (size_t i = 0; i < cnt; ++i) {
                handle_input_event(&st, &evs[i]);
            }
        }
        close(fd);
        if (st.cfg.read_stream_until_eof) {
            break;
        }
        struct timespec retry_ts = { 0, 500000000L };
        nanosleep(&retry_ts, NULL);
    }
    close_fod_uinput(&st);
    return 0;
}
#endif
