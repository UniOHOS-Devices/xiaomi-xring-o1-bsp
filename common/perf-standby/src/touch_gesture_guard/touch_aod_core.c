/* SPDX-License-Identifier: Apache-2.0
 * touch_aod_core.c - Screen-Off Single-Tap 5s 1Hz AOD, Double-Tap Wake/Sleep,
 * Pocket Guard & /dev/xiaomi-touch 90W/50W Fast-Charge Anti-Noise Implementation.
 */
#define _GNU_SOURCE
#include "touch_aod_core.h"
#include "../../../display-vdi/src/composer_vdi/dijun_aod_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* Verify exact kernel struct size: 1 + 1 + 2 + 2 + (2 pad) + 256*4 == 1032 bytes */
typedef char check_xm_touch_pkt_size[(sizeof(xm_touch_common_data_t) == 1032U) ? 1 : -1];

static const int8_t kOrbitShiftX[8] = {  0,  4,  8,  4,  0, -4, -8, -4 };
static const int8_t kOrbitShiftY[8] = { -8, -4,  0,  4,  8,  4,  0, -4 };

static int read_small_file(const char *path, char *buf, size_t cap) {
    if (!path || !path[0] || !buf || cap < 2U) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        return -1;
    }
    buf[n] = '\0';
    return (int)n;
}

static int write_inplace_file(const char *path, const char *body) {
    if (!path || !path[0] || !body) return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(body);
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, body + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd);
            return -2;
        }
        off += (size_t)w;
    }
    (void)ftruncate(fd, (off_t)len);
    close(fd);
    return 0;
}

static uint32_t parse_u32_kv(const char *txt, const char *key, uint32_t def_v) {
    if (!txt || !key) return def_v;
    size_t klen = strlen(key);
    const char *p = txt;
    while (*p) {
        while (*p == ' ' || *p == '\t') ++p;
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            char *endp = NULL;
            unsigned long v = strtoul(p + klen + 1U, &endp, 10);
            if (endp != p + klen + 1U) return (uint32_t)v;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return def_v;
}

static int send_touch_ipc_to(int sfd, const char *sock_path, const struct dijun_aod_ipc_msg *msg) {
    if (sfd < 0 || !sock_path || !sock_path[0] || !msg) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    size_t slen = strlen(sock_path);
    if (slen >= sizeof(sun.sun_path)) return -1;
    memcpy(sun.sun_path, sock_path, slen + 1U);
    ssize_t n = sendto(sfd, msg, sizeof(*msg), MSG_DONTWAIT | MSG_NOSIGNAL,
                       (const struct sockaddr *)&sun, (socklen_t)sizeof(sun));
    return (n == (ssize_t)sizeof(*msg)) ? 0 : -1;
}

static void send_composer_aod_cmd(touch_aod_ctx_t *ctx, uint16_t cmd, uint64_t now_ms) {
    struct dijun_aod_ipc_msg msg;
    memset(&msg, 0, sizeof(msg));
    msg.magic = DIJUN_AOD_IPC_MAGIC;
    msg.version = DIJUN_AOD_IPC_VERSION;
    msg.cmd = cmd;
    msg.ambient_lux = (ctx->ambient_lux > 0.0f && ctx->ambient_lux < 100000.0f)
                          ? (uint32_t)(ctx->ambient_lux + 0.5f) : 0U;
    msg.prox_near = ctx->prox_near ? 1U : 0U;
    msg.force_off = (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) ? 1U : 0U;
    msg.battery_pct = 0xFFU;
    msg.charging = 0xFFU;
    msg.dwell_ms = ctx->policy.aod_duration_ms;
    msg.shift_step = ctx->aod_1hz_ticks;
    msg.timestamp_ns = now_ms * 1000000ULL;

    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sfd < 0) return;
    const char *env_sock = getenv(DIJUN_AOD_IPC_ENV_KEY);
    if (env_sock && env_sock[0]) {
        (void)send_touch_ipc_to(sfd, env_sock, &msg);
    }
    if (ctx->vendor_dir[0]) {
        char vpath[384];
        snprintf(vpath, sizeof(vpath), "%s/aod_ipc.sock", ctx->vendor_dir);
        if (!env_sock || strcmp(env_sock, vpath) != 0) {
            (void)send_touch_ipc_to(sfd, vpath, &msg);
        }
    }
    if (!env_sock || strcmp(env_sock, DIJUN_AOD_IPC_SOCK_DISPLAY) != 0) {
        (void)send_touch_ipc_to(sfd, DIJUN_AOD_IPC_SOCK_DISPLAY, &msg);
    }
    close(sfd);
}

/* Wave 4.9B AOD-BUG-04: Never write panel0-backlight or doze_brightness directly!
 * Keep logical shadow state and delegate hardware power/doze state to composer_vdi. */
static int write_backlight_hw(touch_aod_ctx_t *ctx, uint32_t bri_hw, uint16_t ipc_cmd, uint64_t now_ms) {
    ctx->last_written_bri = bri_hw;
    send_composer_aod_cmd(ctx, ipc_cmd, now_ms);
    return 0;
}

int touch_aod_notify_touch_boost(touch_aod_ctx_t *ctx, uint64_t now_ms) {
    if (!ctx) return -1;
    send_composer_aod_cmd(ctx, DIJUN_AOD_CMD_TOUCH_BOOST, now_ms);
    return 0;
}

static int send_xm_touch_mode(touch_aod_ctx_t *ctx, uint16_t mode, int32_t val) {
    xm_touch_common_data_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.touch_id = 0;
    pkt.cmd = XM_TOUCH_OP_SET_CUR_VALUE;
    pkt.mode = mode;
    pkt.data_len = 1U;
    pkt.data_buf[0] = val;

    unsigned long req_sel = _IOC(_IOC_NONE, XM_TOUCH_MAGIC, XM_TOUCH_CMD_SELECT_TOUCH_ID, 0);
    unsigned long req_cmd = _IOWR(XM_TOUCH_MAGIC, XM_TOUCH_CMD_COMMON_DATA, xm_touch_common_data_t);

    if (ctx->ioctl_hook) {
        ctx->ioctl_calls++;
        return ctx->ioctl_hook(req_cmd, &pkt, ctx->ioctl_user);
    }
    if (!ctx->xm_touch_dev_path[0]) return -ENOENT;
    int fd = open(ctx->xm_touch_dev_path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    (void)ioctl(fd, req_sel, 0UL);
    int rc = ioctl(fd, req_cmd, &pkt);
    int saved_err = errno;
    close(fd);
    ctx->ioctl_calls++;
    return (rc == 0) ? 0 : -saved_err;
}

static void emit_key(touch_aod_ctx_t *ctx, uint16_t key_code) {
    if (ctx->key_hook) {
        (void)ctx->key_hook(key_code, ctx->key_user);
    }
}

void touch_aod_init(touch_aod_ctx_t *ctx, const char *vendor_dir,
                    const char *sysfs_root, const char *xm_touch_dev) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    snprintf(ctx->vendor_dir, sizeof(ctx->vendor_dir), "%s",
             (vendor_dir && vendor_dir[0]) ? vendor_dir : "/data/vendor/dijun");
    snprintf(ctx->sysfs_root, sizeof(ctx->sysfs_root), "%s",
             (sysfs_root && sysfs_root[0]) ? sysfs_root : "/sys");
    snprintf(ctx->xm_touch_dev_path, sizeof(ctx->xm_touch_dev_path), "%s",
             (xm_touch_dev && xm_touch_dev[0]) ? xm_touch_dev : "/dev/xiaomi-touch");

    ctx->policy.aod_enabled = 1U;
    ctx->policy.force_aod_off = 0U;
    ctx->policy.single_tap_aod_5s = 1U;
    ctx->policy.double_tap_wake = 1U;
    ctx->policy.lockscreen_dt2s = 1U;
    ctx->policy.pocket_guard = 1U;
    ctx->policy.aod_duration_ms = AOD_DEFAULT_DURATION_MS;
    ctx->policy.aod_max_bri_hw = AOD_HW_MAX_BRIGHTNESS;
    ctx->policy.edge_reject_level = 2U;
    ctx->policy.game_touch_boost = 0U;
    ctx->policy.fastchg_antinoise_auto = 1U;

    ctx->ambient_lux = 25.0f;
    ctx->applied_chg_state = -1;
    ctx->applied_edge_level = -1;
    ctx->applied_game_boost = -1;
    ctx->applied_single_tap = -1;
    ctx->applied_double_tap = -1;
}

int touch_aod_reload_policy(touch_aod_ctx_t *ctx) {
    if (!ctx) return -1;
    char p_aod[384], p_legacy[384], p_tp[384], buf[512];
    snprintf(p_aod, sizeof(p_aod), "%s/aod_gesture.conf", ctx->vendor_dir);
    snprintf(p_legacy, sizeof(p_legacy), "%s/aod.conf", ctx->vendor_dir);
    snprintf(p_tp, sizeof(p_tp), "%s/touch_profile.conf", ctx->vendor_dir);

    if (read_small_file(p_aod, buf, sizeof(buf)) > 0) {
        ctx->policy.aod_enabled = parse_u32_kv(buf, "aod_enabled", 1U) ? 1U : 0U;
        ctx->policy.force_aod_off = parse_u32_kv(buf, "force_aod_off", 0U) ? 1U : 0U;
        ctx->policy.single_tap_aod_5s = parse_u32_kv(buf, "single_tap_aod_5s", 1U) ? 1U : 0U;
        ctx->policy.double_tap_wake = parse_u32_kv(buf, "double_tap_wake", 1U) ? 1U : 0U;
        ctx->policy.lockscreen_dt2s = parse_u32_kv(buf, "lockscreen_dt2s", 1U) ? 1U : 0U;
        ctx->policy.pocket_guard = parse_u32_kv(buf, "pocket_guard", 1U) ? 1U : 0U;
        uint32_t dur = parse_u32_kv(buf, "aod_duration_ms", 5000U);
        if (dur < 1000U) dur = 1000U;
        if (dur > 15000U) dur = 15000U;
        ctx->policy.aod_duration_ms = dur;
        uint32_t mbri = parse_u32_kv(buf, "aod_max_bri_hw", AOD_HW_MAX_BRIGHTNESS);
        if (mbri > AOD_HW_MAX_BRIGHTNESS) mbri = AOD_HW_MAX_BRIGHTNESS;
        if (mbri < 16U) mbri = 16U;
        ctx->policy.aod_max_bri_hw = mbri;
    }

    /* Honor legacy aod.conf enable=0 post-test override if present */
    if (read_small_file(p_legacy, buf, sizeof(buf)) > 0) {
        if (strstr(buf, "enable=0") != NULL || strstr(buf, "force_off=1") != NULL) {
            ctx->policy.force_aod_off = 1U;
        }
    }

    if (read_small_file(p_tp, buf, sizeof(buf)) > 0) {
        uint32_t edge = parse_u32_kv(buf, "edge_reject_level", 2U);
        ctx->policy.edge_reject_level = (edge > 3U) ? 3U : (uint8_t)edge;
        ctx->policy.game_touch_boost = parse_u32_kv(buf, "game_touch_boost", 0U) ? 1U : 0U;
        ctx->policy.fastchg_antinoise_auto = parse_u32_kv(buf, "fastchg_antinoise_auto", 1U) ? 1U : 0U;
    }

    /* Immediate post-test safety shutoff: if AOD is forced off while active, drop BRI=0 now */
    if ((ctx->policy.force_aod_off || !ctx->policy.aod_enabled) &&
        ctx->disp_state == AOD_DISP_AOD_5S_1HZ) {
        ctx->disp_state = AOD_DISP_SCREEN_OFF;
        (void)write_backlight_hw(ctx, 0U, DIJUN_AOD_CMD_FORCE_OFF, 0ULL);
    }
    return 0;
}

void touch_aod_update_environment(touch_aod_ctx_t *ctx, uint8_t prox_near,
                                  float ambient_lux, uint8_t screen_on,
                                  uint8_t on_lockscreen) {
    if (!ctx) return;
    ctx->prox_near = prox_near ? 1U : 0U;
    ctx->ambient_lux = (ambient_lux >= 0.0f) ? ambient_lux : 0.0f;
    ctx->on_lockscreen = on_lockscreen ? 1U : 0U;
    if (screen_on) {
        ctx->disp_state = AOD_DISP_SCREEN_ON;
    } else if (ctx->disp_state == AOD_DISP_SCREEN_ON) {
        ctx->disp_state = AOD_DISP_SCREEN_OFF;
    }
}

int touch_aod_sync_hw_modes(touch_aod_ctx_t *ctx, int wired_online, int wireless_online) {
    if (!ctx) return -1;
    int32_t want_st = (ctx->policy.single_tap_aod_5s && ctx->policy.aod_enabled && !ctx->policy.force_aod_off) ? 1 : 0;
    int32_t want_dt = ctx->policy.double_tap_wake ? 1 : 0;
    int32_t want_edge = (int32_t)ctx->policy.edge_reject_level;
    int32_t want_game = ctx->policy.game_touch_boost ? 1 : 0;
    int32_t want_chg = XM_CHG_STATE_NONE;
    if (ctx->policy.fastchg_antinoise_auto) {
        if (wireless_online > 0) {
            want_chg = XM_CHG_STATE_WIRELESS_FAST;
        } else if (wired_online > 0) {
            want_chg = XM_CHG_STATE_WIRED_FAST;
        }
    }

    if (want_st != ctx->applied_single_tap) {
        (void)send_xm_touch_mode(ctx, XM_TOUCH_MODE_SINGLE_TAP, want_st);
        ctx->applied_single_tap = want_st;
    }
    if (want_dt != ctx->applied_double_tap) {
        (void)send_xm_touch_mode(ctx, XM_TOUCH_MODE_DOUBLE_TAP, want_dt);
        ctx->applied_double_tap = want_dt;
    }
    if (want_edge != ctx->applied_edge_level) {
        (void)send_xm_touch_mode(ctx, XM_TOUCH_MODE_EDGE_FILTER, want_edge);
        ctx->applied_edge_level = want_edge;
    }
    if (want_game != ctx->applied_game_boost) {
        (void)send_xm_touch_mode(ctx, XM_TOUCH_MODE_GAME, want_game);
        (void)send_xm_touch_mode(ctx, XM_TOUCH_MODE_REPORT_RATE, want_game ? 2 : 0);
        ctx->applied_game_boost = want_game;
    }
    if (want_chg != ctx->applied_chg_state) {
        (void)send_xm_touch_mode(ctx, XM_TOUCH_MODE_CHARGING_STATE, want_chg);
        ctx->applied_chg_state = want_chg;
        ctx->chg_antinoise_updates++;
    }
    return 0;
}

static int is_pocket_occluded(const touch_aod_ctx_t *ctx) {
    if (!ctx->policy.pocket_guard) return 0;
    return (ctx->prox_near != 0U && ctx->ambient_lux <= 0.5f) ? 1 : 0;
}

int touch_aod_handle_gesture_key(touch_aod_ctx_t *ctx, uint16_t key_code, uint64_t now_ms) {
    if (!ctx) return -1;
    if (ctx->disp_state == AOD_DISP_SCREEN_ON) return 0;

    if (is_pocket_occluded(ctx)) {
        ctx->pocket_blocks++;
        return 1; /* Pocket guard absorbed accidental gesture */
    }

    if (key_code == TOUCH_KEY_GOTO_SINGLE_TAP) {
        if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled || !ctx->policy.single_tap_aod_5s) {
            ctx->aod_forced_off_blocks++;
            (void)write_backlight_hw(ctx, 0U, DIJUN_AOD_CMD_FORCE_OFF, now_ms);
            return 2; /* Strictly keep BRI=0 when AOD=OFF */
        }
        ctx->disp_state = AOD_DISP_AOD_5S_1HZ;
        ctx->aod_start_ms = now_ms;
        ctx->aod_expire_ms = now_ms + (uint64_t)ctx->policy.aod_duration_ms;
        ctx->aod_last_1hz_tick_ms = now_ms;
        uint32_t orbit = ctx->aod_1hz_ticks & 7U;
        ctx->pixel_shift_dx = kOrbitShiftX[orbit];
        ctx->pixel_shift_dy = kOrbitShiftY[orbit];
        ctx->aod_1hz_ticks++;
        ctx->aod_activations++;
        (void)write_backlight_hw(ctx, ctx->policy.aod_max_bri_hw, DIJUN_AOD_CMD_TAP_WAKE, now_ms);
        return 0;
    }

    if (key_code == TOUCH_KEY_WAKEUP) {
        if (!ctx->policy.double_tap_wake) return 2;
        ctx->disp_state = AOD_DISP_SCREEN_ON;
        ctx->dt2w_wakeups++;
        emit_key(ctx, TOUCH_KEY_WAKEUP);
        return 0;
    }
    return -1;
}

int touch_aod_handle_lockscreen_tap(touch_aod_ctx_t *ctx, int32_t x_px, int32_t y_px, uint64_t now_ms) {
    if (!ctx) return -1;
    if (!ctx->policy.lockscreen_dt2s || ctx->disp_state != AOD_DISP_SCREEN_ON || !ctx->on_lockscreen) {
        return 0;
    }
    /* Blank lockscreen safe zone on 1440x3200: avoid status bar (<320), side edges (<100/>1340),
     * and ultrasonic FOD + bottom camera/shortcut zone (>2200). */
    if (x_px < 100 || x_px > 1340 || y_px < 320 || y_px > 2200) {
        ctx->last_ls_tap_ms = 0ULL;
        return 0;
    }

    if (ctx->last_ls_tap_ms > 0ULL && now_ms >= ctx->last_ls_tap_ms) {
        uint64_t dt = now_ms - ctx->last_ls_tap_ms;
        int32_t dx = x_px - ctx->last_ls_tap_x;
        int32_t dy = y_px - ctx->last_ls_tap_y;
        if (dx < 0) dx = -dx;
        if (dy < 0) dy = -dy;
        if (dt >= 80ULL && dt <= 360ULL && dx <= 64 && dy <= 64) {
            ctx->last_ls_tap_ms = 0ULL;
            ctx->disp_state = AOD_DISP_SCREEN_OFF;
            ctx->dt2s_sleeps++;
            (void)write_backlight_hw(ctx, 0U, DIJUN_AOD_CMD_DWELL_EXPIRE, now_ms);
            emit_key(ctx, TOUCH_KEY_SLEEP);
            return 1;
        }
    }

    ctx->last_ls_tap_ms = now_ms;
    ctx->last_ls_tap_x = x_px;
    ctx->last_ls_tap_y = y_px;
    return 0;
}

int touch_aod_tick(touch_aod_ctx_t *ctx, uint64_t now_ms) {
    if (!ctx) return -1;
    if (ctx->disp_state != AOD_DISP_AOD_5S_1HZ) {
        return -1; /* Pure infinite sleep when not in 5s AOD window! */
    }
    if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled || is_pocket_occluded(ctx) ||
        now_ms >= ctx->aod_expire_ms) {
        uint16_t cmd = (ctx->policy.force_aod_off || !ctx->policy.aod_enabled)
                           ? DIJUN_AOD_CMD_FORCE_OFF
                           : (is_pocket_occluded(ctx) ? DIJUN_AOD_CMD_POCKET : DIJUN_AOD_CMD_DWELL_EXPIRE);
        ctx->disp_state = AOD_DISP_SCREEN_OFF;
        ctx->aod_auto_sleeps++;
        (void)write_backlight_hw(ctx, 0U, cmd, now_ms);
        return -1;
    }

    if (now_ms >= ctx->aod_last_1hz_tick_ms + AOD_TICK_INTERVAL_MS) {
        ctx->aod_last_1hz_tick_ms = now_ms;
        uint32_t orbit = ctx->aod_1hz_ticks & 7U;
        ctx->pixel_shift_dx = kOrbitShiftX[orbit];
        ctx->pixel_shift_dy = kOrbitShiftY[orbit];
        ctx->aod_1hz_ticks++;
    }

    uint64_t next_1hz = ctx->aod_last_1hz_tick_ms + AOD_TICK_INTERVAL_MS;
    uint64_t due = (next_1hz < ctx->aod_expire_ms) ? next_1hz : ctx->aod_expire_ms;
    return (due > now_ms) ? (int)(due - now_ms) : 1;
}

int touch_aod_write_state_snapshot(touch_aod_ctx_t *ctx) {
    if (!ctx) return -1;
    char path[384], body[640];
    snprintf(path, sizeof(path), "%s/touch_aod.state", ctx->vendor_dir);
    snprintf(body, sizeof(body),
             "disp_state=%u\n"
             "aod_enabled=%u\n"
             "force_aod_off=%u\n"
             "last_written_bri=%u\n"
             "pixel_shift_dx=%d\n"
             "pixel_shift_dy=%d\n"
             "applied_chg_state=%d\n"
             "applied_edge_level=%d\n"
             "applied_game_boost=%d\n"
             "pocket_blocks=%llu\n"
             "aod_activations=%llu\n"
             "aod_auto_sleeps=%llu\n"
             "dt2w_wakeups=%llu\n"
             "dt2s_sleeps=%llu\n",
             (unsigned)ctx->disp_state,
             (unsigned)ctx->policy.aod_enabled,
             (unsigned)ctx->policy.force_aod_off,
             (unsigned)ctx->last_written_bri,
             (int)ctx->pixel_shift_dx,
             (int)ctx->pixel_shift_dy,
             (int)ctx->applied_chg_state,
             (int)ctx->applied_edge_level,
             (int)ctx->applied_game_boost,
             (unsigned long long)ctx->pocket_blocks,
             (unsigned long long)ctx->aod_activations,
             (unsigned long long)ctx->aod_auto_sleeps,
             (unsigned long long)ctx->dt2w_wakeups,
             (unsigned long long)ctx->dt2s_sleeps);
    if (strcmp(ctx->last_snapshot_body, body) == 0) {
        return 0;
    }
    int rc = write_inplace_file(path, body);
    if (rc == 0) {
        snprintf(ctx->last_snapshot_body, sizeof(ctx->last_snapshot_body), "%s", body);
    }
    return rc;
}
