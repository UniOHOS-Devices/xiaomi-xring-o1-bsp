/* SPDX-License-Identifier: Apache-2.0
 * dijun_smart_aod_core.c - Raise-to-Wake / Single-Tap 5s 1Hz Smart AOD State Machine
 *
 * ZERO DRM device opens, ZERO abort(), ZERO fchmod(), ZERO emutls, TSan-clean.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_smart_aod_core.h"
#include "../../../display-vdi/src/composer_vdi/dijun_aod_ipc.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void copy_str_safe(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0U) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int read_small_file(const char *path, char *buf, size_t cap)
{
    if (!path || !path[0] || !buf || cap < 2U) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

static int write_text_inplace(const char *path, const char *text)
{
    if (!path || !path[0] || !text) return -EINVAL;
    int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t len = strlen(text);
    ssize_t w = pwrite(fd, text, len, 0);
    if (w == (ssize_t)len) {
        (void)ftruncate(fd, (off_t)len);
    }
    close(fd);
    return (w == (ssize_t)len) ? 0 : -EIO;
}

static uint64_t mono_ns_now(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int send_dgram_to_path(int sock_fd, const char *sock_path,
                              const struct dijun_aod_ipc_msg *msg)
{
    if (sock_fd < 0 || !sock_path || !sock_path[0] || !msg) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    size_t slen = strlen(sock_path);
    if (slen >= sizeof(sun.sun_path)) return -1;
    memcpy(sun.sun_path, sock_path, slen + 1U);
    ssize_t n = sendto(sock_fd, msg, sizeof(*msg), MSG_DONTWAIT | MSG_NOSIGNAL,
                       (const struct sockaddr *)&sun, (socklen_t)sizeof(sun));
    return (n == (ssize_t)sizeof(*msg)) ? 0 : -1;
}

static void notify_composer_ipc_locked(smart_aod_ctx_t *ctx, uint16_t cmd)
{
    struct dijun_aod_ipc_msg msg;
    memset(&msg, 0, sizeof(msg));
    msg.magic = DIJUN_AOD_IPC_MAGIC;
    msg.version = DIJUN_AOD_IPC_VERSION;
    msg.cmd = cmd;
    msg.ambient_lux = (ctx->ambient_lux > 0.0f && ctx->ambient_lux < 100000.0f)
                          ? (uint32_t)(ctx->ambient_lux + 0.5f)
                          : (ctx->ambient_lux >= 100000.0f ? 100000U : 0U);
    msg.prox_near = ctx->prox_near ? 1U : 0U;
    msg.force_off = (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) ? 1U : 0U;
    msg.battery_pct = (ctx->battery_pct <= 100U) ? (uint8_t)ctx->battery_pct : 0xFFU;
    msg.charging = 0xFFU;
    msg.dwell_ms = ctx->policy.duration_ms;
    msg.shift_step = ctx->aod_1hz_ticks;
    msg.timestamp_ns = mono_ns_now();

    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sfd < 0) return;

    int delivered = 0;
    const char *env_sock = getenv(DIJUN_AOD_IPC_ENV_KEY);
    if (env_sock && env_sock[0]) {
        if (send_dgram_to_path(sfd, env_sock, &msg) == 0) delivered = 1;
    }
    if (ctx->vendor_dir[0]) {
        char vpath[384];
        snprintf(vpath, sizeof(vpath), "%s/aod_ipc.sock", ctx->vendor_dir);
        if ((!env_sock || strcmp(env_sock, vpath) != 0) &&
            send_dgram_to_path(sfd, vpath, &msg) == 0) {
            delivered = 1;
        }
    }
    if (!env_sock || strcmp(env_sock, DIJUN_AOD_IPC_SOCK_DISPLAY) != 0) {
        if (send_dgram_to_path(sfd, DIJUN_AOD_IPC_SOCK_DISPLAY, &msg) == 0) {
            delivered = 1;
        }
    }
    close(sfd);
    if (delivered) {
        ctx->ipc_packets_sent++;
    }
}

static uint32_t compute_doze_bl_hysteresis(uint32_t prev_mode, float lux)
{
    /* OS4 o2s hysteresis: >=1000 lux -> HBM(1, 60nit); <500 lux -> LBM(2, 5nit) */
    if (lux >= 1000.0f) {
        return 1U;
    }
    if (lux < 500.0f) {
        return 2U;
    }
    return (prev_mode == 1U) ? 1U : 2U;
}

static const int8_t kFpMicroOrbit[8][2] = {
    {  0,  0 }, {  2,  0 }, {  2,  2 }, {  0,  2 },
    { -2,  0 }, { -2, -2 }, {  0, -2 }, {  2, -2 }
};

static int parse_u32_kv(const char *buf, const char *key, uint32_t *out)
{
    if (!buf || !key || !out) return -1;
    size_t klen = strlen(key);
    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        if (*p != '#' && (size_t)(eol - p) > klen + 1U &&
            strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *v = p + klen + 1U;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            if (v < eol) {
                if (strncasecmp(v, "off", 3) == 0 || strncasecmp(v, "false", 5) == 0) {
                    *out = 0U;
                    return 0;
                }
                if (strncasecmp(v, "on", 2) == 0 || strncasecmp(v, "true", 4) == 0) {
                    *out = 1U;
                    return 0;
                }
                if (isdigit((unsigned char)*v)) {
                    char tmp[32];
                    size_t n = (size_t)(eol - v);
                    if (n >= sizeof(tmp)) n = sizeof(tmp) - 1U;
                    memcpy(tmp, v, n);
                    tmp[n] = '\0';
                    *out = (uint32_t)strtoul(tmp, NULL, 10);
                    return 0;
                }
            }
        }
        p = eol;
    }
    return -1;
}

static uint64_t xorshift64_next(uint64_t *state)
{
    uint64_t x = *state;
    if (x == 0ULL) x = 0x9E3779B97F4A7C15ULL;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void pick_pixel_shift_locked(smart_aod_ctx_t *ctx)
{
    int32_t bound = (int32_t)ctx->policy.pixel_shift_px;
    if (bound <= 0) {
        ctx->shift_dx = 0;
        ctx->shift_dy = 0;
        return;
    }
    if (bound > DIJUN_SMART_AOD_SHIFT_BOUND_PX) {
        bound = DIJUN_SMART_AOD_SHIFT_BOUND_PX;
    }
    int32_t span = 2 * bound + 1;
    uint64_t r1 = xorshift64_next(&ctx->prng_state);
    uint64_t r2 = xorshift64_next(&ctx->prng_state);
    int32_t nx = (int32_t)(r1 % (uint64_t)span) - bound;
    int32_t ny = (int32_t)(r2 % (uint64_t)span) - bound;
    /* Keep even alignment for 1:1 DPU zero-scale crop compatibility */
    nx = (nx / 2) * 2;
    ny = (ny / 2) * 2;
    if (nx == ctx->shift_dx && ny == ctx->shift_dy) {
        nx = (nx + 2 <= bound) ? (nx + 2) : (-bound);
        nx = (nx / 2) * 2;
    }
    if (nx < -DIJUN_SMART_AOD_SHIFT_BOUND_PX) nx = -DIJUN_SMART_AOD_SHIFT_BOUND_PX;
    if (nx > DIJUN_SMART_AOD_SHIFT_BOUND_PX) nx = DIJUN_SMART_AOD_SHIFT_BOUND_PX;
    if (ny < -DIJUN_SMART_AOD_SHIFT_BOUND_PX) ny = -DIJUN_SMART_AOD_SHIFT_BOUND_PX;
    if (ny > DIJUN_SMART_AOD_SHIFT_BOUND_PX) ny = DIJUN_SMART_AOD_SHIFT_BOUND_PX;
    ctx->shift_dx = nx;
    ctx->shift_dy = ny;
    uint32_t fp_idx = ctx->aod_1hz_ticks & 7U;
    ctx->fp_shift_dx = (int32_t)kFpMicroOrbit[fp_idx][0];
    ctx->fp_shift_dy = (int32_t)kFpMicroOrbit[fp_idx][1];
}

static void enforce_hw_blank_locked(smart_aod_ctx_t *ctx, bool force_hw, uint16_t ipc_cmd)
{
    /* Wave 4.9B AOD-BUG-04: NEVER write panel0-backlight or doze_brightness directly!
     * Converge all hardware panel/backlight transitions through composer_vdi aod_ipc.sock. */
    if (force_hw || !ctx->hw_blank_applied ||
        ctx->last_written_doze != 0U || ctx->last_written_bri != 0U) {
        notify_composer_ipc_locked(ctx, ipc_cmd);
        ctx->hw_blank_applied = 1U;
        ctx->bri0_enforcements++;
    }
    ctx->last_written_doze = 0U;
    ctx->last_written_bri = 0U;
    ctx->shift_dx = 0;
    ctx->shift_dy = 0;
    ctx->fp_shift_dx = 0;
    ctx->fp_shift_dy = 0;
    ctx->aod_start_ms = 0ULL;
    ctx->aod_expire_ms = 0ULL;
    ctx->aod_last_tick_ms = 0ULL;
}

static void apply_hw_aod_bri_locked(smart_aod_ctx_t *ctx, uint16_t ipc_cmd)
{
    uint32_t bri = ctx->policy.max_bri_hw;
    if (bri == 0U || bri > DIJUN_SMART_AOD_MAX_HW_BL) {
        bri = DIJUN_SMART_AOD_MAX_HW_BL;
    }
    ctx->doze_bl_target = compute_doze_bl_hysteresis(ctx->doze_bl_target, ctx->ambient_lux);
    ctx->hw_blank_applied = 0U;
    ctx->last_written_doze = ctx->doze_bl_target;
    ctx->last_written_bri = bri;
    notify_composer_ipc_locked(ctx, ipc_cmd);
}

static bool is_pocket_occluded_locked(const smart_aod_ctx_t *ctx)
{
    if (!ctx->policy.pocket_guard) return false;
    return (ctx->prox_near != 0U && ctx->ambient_lux <= 5.0f);
}

static int write_state_locked(smart_aod_ctx_t *ctx, uint64_t now_ms, bool force_write)
{
    if (!ctx->vendor_dir[0]) return 0;
    char spath[384];
    snprintf(spath, sizeof(spath), "%s/smart_aod.state", ctx->vendor_dir);

    const char *st_str = "OFF";
    const char *mode_str = "OFF";
    uint32_t hz = 0U;
    uint64_t rem_ms = 0ULL;
    uint8_t pocket_occ = is_pocket_occluded_locked(ctx) ? 1U : 0U;
    if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ) {
        st_str = "ACTIVE_1HZ";
        mode_str = "ON";
        hz = ctx->policy.refresh_hz ? ctx->policy.refresh_hz : 1U;
        if (ctx->aod_expire_ms > now_ms) {
            rem_ms = ctx->aod_expire_ms - now_ms;
        }
    } else if (ctx->state == SMART_AOD_STATE_SCREEN_ON) {
        st_str = "SCREEN_ON";
        mode_str = "OFF";
    } else if (pocket_occ) {
        st_str = "POCKET_DARK_OFF";
        mode_str = "OFF";
    }

    char body[896];
    snprintf(body, sizeof(body),
             "version=%s\n"
             "state=%s\n"
             "aod_mode=%s\n"
             "force_aod_off=%u\n"
             "pocket_occluded=%u\n"
             "ambient_lux=%.1f\n"
             "doze_bl_target=%u\n"
             "refresh_hz=%u\n"
             "bri_hw=%u\n"
             "doze_bl=%u\n"
             "shift_dx=%d\n"
             "shift_dy=%d\n"
             "fp_shift_dx=%d\n"
             "fp_shift_dy=%d\n"
             "fp_ring_x_permil=%u\n"
             "fp_ring_y_permil=%u\n"
             "fp_ring_radius_px=%u\n"
             "clock_hhmm=%02u:%02u\n"
             "battery_pct=%u\n"
             "notif_badges=%u\n"
             "duration_ms=%u\n"
             "remaining_ms=%llu\n"
             "last_trigger=%u\n"
             "activations=%llu\n"
             "auto_timeouts=%llu\n"
             "pocket_blocks=%llu\n"
             "forced_off_blocks=%llu\n"
             "bri0_enforcements=%llu\n",
             DIJUN_SMART_AOD_VERSION,
             st_str,
             mode_str,
             (unsigned)ctx->policy.force_aod_off,
             (unsigned)pocket_occ,
             (double)ctx->ambient_lux,
             ctx->doze_bl_target ? ctx->doze_bl_target : 2U,
             hz,
             ctx->last_written_bri,
             ctx->last_written_doze,
             ctx->shift_dx,
             ctx->shift_dy,
             ctx->fp_shift_dx,
             ctx->fp_shift_dy,
             DIJUN_SMART_AOD_FP_X_PERMIL,
             DIJUN_SMART_AOD_FP_Y_PERMIL,
             DIJUN_SMART_AOD_FP_RADIUS_PX,
             ctx->clock_hour % 24U,
             ctx->clock_min % 60U,
             ctx->battery_pct <= 100U ? ctx->battery_pct : 100U,
             ctx->notif_badges,
             ctx->policy.duration_ms,
             (unsigned long long)rem_ms,
             (unsigned)ctx->last_trigger,
             (unsigned long long)ctx->activations_total,
             (unsigned long long)ctx->auto_timeouts,
             (unsigned long long)ctx->pocket_blocks,
             (unsigned long long)ctx->forced_off_blocks,
             (unsigned long long)ctx->bri0_enforcements);
    if (!force_write && strcmp(ctx->last_state_snapshot, body) == 0) {
        return 0;
    }
    int rc = write_text_inplace(spath, body);
    if (rc == 0) {
        copy_str_safe(ctx->last_state_snapshot, sizeof(ctx->last_state_snapshot), body);
    }
    return rc;
}

int smart_aod_init(smart_aod_ctx_t *ctx, const char *vendor_dir, const char *sysfs_root)
{
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->mu, NULL);
    copy_str_safe(ctx->vendor_dir, sizeof(ctx->vendor_dir),
                  (vendor_dir && vendor_dir[0]) ? vendor_dir : "/data/vendor/dijun");
    copy_str_safe(ctx->sysfs_root, sizeof(ctx->sysfs_root),
                  (sysfs_root && sysfs_root[0]) ? sysfs_root : "");

    /* Default policy per 2026-11-28 decision: 5s 1Hz Smart AOD, BRI<=327, +/-8px */
    ctx->policy.aod_enabled = 1U;
    ctx->policy.force_aod_off = 0U;
    ctx->policy.raise_to_wake_aod = 1U;
    ctx->policy.single_tap_aod_5s = 1U;
    ctx->policy.pocket_guard = 1U;
    ctx->policy.duration_ms = DIJUN_SMART_AOD_DEFAULT_DUR_MS;
    ctx->policy.max_bri_hw = DIJUN_SMART_AOD_MAX_HW_BL;
    ctx->policy.refresh_hz = 1U;
    ctx->policy.pixel_shift_px = DIJUN_SMART_AOD_SHIFT_BOUND_PX;

    ctx->state = SMART_AOD_STATE_OFF;
    ctx->ambient_lux = 50.0f;
    ctx->doze_bl_target = 2U;
    ctx->battery_pct = 80U;
    ctx->prng_state = 0x517CC1B727220A95ULL;
    (void)smart_aod_reload_policy(ctx);
    return 0;
}

void smart_aod_destroy(smart_aod_ctx_t *ctx)
{
    if (!ctx) return;
    pthread_mutex_lock(&ctx->mu);
    if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ) {
        enforce_hw_blank_locked(ctx, true, DIJUN_AOD_CMD_DWELL_EXPIRE);
        ctx->state = SMART_AOD_STATE_OFF;
    }
    (void)write_state_locked(ctx, 0ULL, false);
    pthread_mutex_unlock(&ctx->mu);
    pthread_mutex_destroy(&ctx->mu);
}

int smart_aod_reload_policy(smart_aod_ctx_t *ctx)
{
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);

    char p_smart[384], p_gest[384], p_legacy[384], p_ro[384], buf[768];
    snprintf(p_smart, sizeof(p_smart), "%s/smart_aod.conf", ctx->vendor_dir);
    snprintf(p_gest, sizeof(p_gest), "%s/aod_gesture.conf", ctx->vendor_dir);
    snprintf(p_legacy, sizeof(p_legacy), "%s/aod.conf", ctx->vendor_dir);
    snprintf(p_ro, sizeof(p_ro), "/vendor/etc/dijun/smart_aod.conf.default");

    /* Reset defaults before layering configs */
    ctx->policy.aod_enabled = 1U;
    ctx->policy.force_aod_off = 0U;
    ctx->policy.raise_to_wake_aod = 1U;
    ctx->policy.single_tap_aod_5s = 1U;
    ctx->policy.pocket_guard = 1U;
    ctx->policy.duration_ms = DIJUN_SMART_AOD_DEFAULT_DUR_MS;
    ctx->policy.max_bri_hw = DIJUN_SMART_AOD_MAX_HW_BL;
    ctx->policy.refresh_hz = 1U;
    ctx->policy.pixel_shift_px = DIJUN_SMART_AOD_SHIFT_BOUND_PX;

    const char *files[3] = { p_ro, p_gest, p_smart };
    for (int i = 0; i < 3; ++i) {
        if (read_small_file(files[i], buf, sizeof(buf)) > 0) {
            uint32_t v = 0U;
            if (parse_u32_kv(buf, "aod_enabled", &v) == 0 ||
                parse_u32_kv(buf, "AOD", &v) == 0) {
                ctx->policy.aod_enabled = v ? 1U : 0U;
            }
            if (parse_u32_kv(buf, "force_aod_off", &v) == 0) {
                ctx->policy.force_aod_off = v ? 1U : 0U;
            }
            if (parse_u32_kv(buf, "raise_to_wake_aod", &v) == 0) {
                ctx->policy.raise_to_wake_aod = v ? 1U : 0U;
            }
            if (parse_u32_kv(buf, "single_tap_aod_5s", &v) == 0) {
                ctx->policy.single_tap_aod_5s = v ? 1U : 0U;
            }
            if (parse_u32_kv(buf, "pocket_guard", &v) == 0) {
                ctx->policy.pocket_guard = v ? 1U : 0U;
            }
            if (parse_u32_kv(buf, "aod_duration_ms", &v) == 0 ||
                parse_u32_kv(buf, "duration_ms", &v) == 0) {
                if (v < DIJUN_SMART_AOD_MIN_DUR_MS) v = DIJUN_SMART_AOD_MIN_DUR_MS;
                if (v > DIJUN_SMART_AOD_MAX_DUR_MS) v = DIJUN_SMART_AOD_MAX_DUR_MS;
                ctx->policy.duration_ms = v;
            }
            if (parse_u32_kv(buf, "aod_max_bri_hw", &v) == 0 ||
                parse_u32_kv(buf, "max_hw_bl", &v) == 0) {
                if (v < 1U) v = 1U;
                if (v > DIJUN_SMART_AOD_MAX_HW_BL) v = DIJUN_SMART_AOD_MAX_HW_BL;
                ctx->policy.max_bri_hw = v;
            }
            if (parse_u32_kv(buf, "pixel_shift_px", &v) == 0) {
                if (v > DIJUN_SMART_AOD_SHIFT_BOUND_PX) v = DIJUN_SMART_AOD_SHIFT_BOUND_PX;
                ctx->policy.pixel_shift_px = (uint8_t)v;
            }
        }
    }

    /* Legacy post-test burn-in shield: aod.conf enable=0 unconditionally forces AOD=OFF */
    if (read_small_file(p_legacy, buf, sizeof(buf)) > 0) {
        uint32_t legacy_en = 1U;
        if (parse_u32_kv(buf, "enable", &legacy_en) == 0 && legacy_en == 0U) {
            ctx->policy.force_aod_off = 1U;
        }
    }

    if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) {
        bool was_active = (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ);
        if (was_active) {
            ctx->state = SMART_AOD_STATE_OFF;
        }
        enforce_hw_blank_locked(ctx, was_active, DIJUN_AOD_CMD_FORCE_OFF);
    }
    (void)write_state_locked(ctx, 0ULL, false);
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

int smart_aod_force_off(smart_aod_ctx_t *ctx, bool lock_off)
{
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    ctx->policy.force_aod_off = lock_off ? 1U : 0U;
    if (lock_off) {
        if (ctx->state != SMART_AOD_STATE_SCREEN_ON) {
            ctx->state = SMART_AOD_STATE_OFF;
        }
        enforce_hw_blank_locked(ctx, true, DIJUN_AOD_CMD_FORCE_OFF);
    } else {
        notify_composer_ipc_locked(ctx, DIJUN_AOD_CMD_FORCE_OFF);
    }
    (void)write_state_locked(ctx, 0ULL, true);
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

void smart_aod_update_env(smart_aod_ctx_t *ctx, uint8_t prox_near, float ambient_lux,
                          uint8_t screen_on)
{
    if (!ctx) return;
    pthread_mutex_lock(&ctx->mu);
    uint8_t prev_pocket = is_pocket_occluded_locked(ctx) ? 1U : 0U;
    uint32_t prev_doze = ctx->doze_bl_target ? ctx->doze_bl_target : 2U;

    ctx->prox_near = prox_near ? 1U : 0U;
    ctx->ambient_lux = isfinite(ambient_lux) && ambient_lux >= 0.0f ? ambient_lux : 0.0f;
    ctx->doze_bl_target = compute_doze_bl_hysteresis(prev_doze, ctx->ambient_lux);
    uint8_t now_pocket = is_pocket_occluded_locked(ctx) ? 1U : 0U;

    if (screen_on) {
        ctx->state = SMART_AOD_STATE_SCREEN_ON;
        ctx->hw_blank_applied = 0U;
        ctx->aod_start_ms = 0ULL;
        ctx->aod_expire_ms = 0ULL;
        ctx->shift_dx = 0;
        ctx->shift_dy = 0;
        ctx->fp_shift_dx = 0;
        ctx->fp_shift_dy = 0;
    } else if (ctx->state == SMART_AOD_STATE_SCREEN_ON) {
        ctx->state = SMART_AOD_STATE_OFF;
        enforce_hw_blank_locked(ctx, true, DIJUN_AOD_CMD_ALS_PROX);
    } else if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ && now_pocket) {
        ctx->pocket_blocks++;
        ctx->state = SMART_AOD_STATE_OFF;
        enforce_hw_blank_locked(ctx, true, DIJUN_AOD_CMD_POCKET);
        (void)write_state_locked(ctx, 0ULL, true);
    } else if (!screen_on && !ctx->policy.force_aod_off && ctx->policy.aod_enabled) {
        if (now_pocket != prev_pocket) {
            notify_composer_ipc_locked(ctx, DIJUN_AOD_CMD_POCKET);
            (void)write_state_locked(ctx, 0ULL, true);
        } else if (ctx->doze_bl_target != prev_doze) {
            if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ) {
                ctx->last_written_doze = ctx->doze_bl_target;
            }
            notify_composer_ipc_locked(ctx, DIJUN_AOD_CMD_ALS_PROX);
            (void)write_state_locked(ctx, 0ULL, true);
        }
    }
    pthread_mutex_unlock(&ctx->mu);
}

void smart_aod_update_metadata(smart_aod_ctx_t *ctx, uint32_t hour, uint32_t min,
                               uint32_t battery_pct, uint32_t notif_badges)
{
    if (!ctx) return;
    pthread_mutex_lock(&ctx->mu);
    ctx->clock_hour = hour % 24U;
    ctx->clock_min = min % 60U;
    ctx->battery_pct = (battery_pct <= 100U) ? battery_pct : 100U;
    ctx->notif_badges = notif_badges;
    pthread_mutex_unlock(&ctx->mu);
}

static int activate_aod_locked(smart_aod_ctx_t *ctx, smart_aod_trigger_t trig, uint64_t now_ms)
{
    if (ctx->state == SMART_AOD_STATE_SCREEN_ON) return 0;
    if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) {
        ctx->forced_off_blocks++;
        enforce_hw_blank_locked(ctx, false, DIJUN_AOD_CMD_FORCE_OFF);
        (void)write_state_locked(ctx, now_ms, false);
        return 0;
    }
    if (trig == SMART_AOD_TRIG_RAISE_WRIST && !ctx->policy.raise_to_wake_aod) return 0;
    if (trig == SMART_AOD_TRIG_SINGLE_TAP && !ctx->policy.single_tap_aod_5s) return 0;
    if (is_pocket_occluded_locked(ctx)) {
        ctx->pocket_blocks++;
        return 0;
    }

    ctx->prng_state ^= (now_ms + 0x9E3779B97F4A7C15ULL);
    ctx->aod_1hz_ticks = 0U;
    pick_pixel_shift_locked(ctx);
    ctx->state = SMART_AOD_STATE_ACTIVE_1HZ;
    ctx->last_trigger = trig;
    ctx->aod_start_ms = now_ms;
    ctx->aod_expire_ms = now_ms + (uint64_t)ctx->policy.duration_ms;
    ctx->aod_last_tick_ms = now_ms;
    ctx->activations_total++;
    if (trig == SMART_AOD_TRIG_RAISE_WRIST) ctx->activations_raise++;
    if (trig == SMART_AOD_TRIG_SINGLE_TAP) ctx->activations_tap++;

    apply_hw_aod_bri_locked(ctx, DIJUN_AOD_CMD_TAP_WAKE);
    (void)write_state_locked(ctx, now_ms, true);
    return 1;
}

int smart_aod_trigger(smart_aod_ctx_t *ctx, smart_aod_trigger_t trig, uint64_t now_ms)
{
    if (!ctx || trig == SMART_AOD_TRIG_NONE) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    int rc = activate_aod_locked(ctx, trig, now_ms);
    pthread_mutex_unlock(&ctx->mu);
    return rc;
}

int smart_aod_feed_imu(smart_aod_ctx_t *ctx, const smart_aod_imu_sample_t *sample)
{
    if (!ctx || !sample) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    int activated = 0;

    /* lsm6dsvq320x lift-to-wake classifier:
     *   1) Device rested flat/near-flat (pitch <= 15 deg, az >= 7.5 m/s^2)
     *   2) Raised into viewing posture (pitch in [25..78] deg, ay >= 3.5 m/s^2)
     *      within 2500 ms and respecting 1200 ms re-trigger cooldown.
     */
    bool is_flat = (sample->pitch_deg >= -15.0f && sample->pitch_deg <= 15.0f &&
                    sample->az_mps2 >= 7.5f);
    bool is_raised = (sample->pitch_deg >= 25.0f && sample->pitch_deg <= 78.0f &&
                      sample->ay_mps2 >= 3.5f);

    if (is_flat) {
        ctx->imu_was_flat = 1U;
        ctx->imu_flat_ts_ms = sample->ts_ms;
    } else if (ctx->imu_was_flat && is_raised) {
        uint64_t dt = (sample->ts_ms >= ctx->imu_flat_ts_ms)
                          ? (sample->ts_ms - ctx->imu_flat_ts_ms)
                          : 0ULL;
        bool cooldown_ok = (ctx->last_raise_ms == 0ULL) ||
                           (sample->ts_ms >= ctx->last_raise_ms &&
                            (sample->ts_ms - ctx->last_raise_ms) >= 1200ULL);
        ctx->imu_was_flat = 0U;
        if (dt <= 2500ULL && cooldown_ok) {
            ctx->last_raise_ms = sample->ts_ms;
            activated = activate_aod_locked(ctx, SMART_AOD_TRIG_RAISE_WRIST, sample->ts_ms);
        }
    }

    pthread_mutex_unlock(&ctx->mu);
    return activated;
}

int smart_aod_tick(smart_aod_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) return -1;
    pthread_mutex_lock(&ctx->mu);
    int next_timeout_ms = -1; /* Infinite event-blocking wait -> allows s2idle */

    if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ) {
        if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled ||
            is_pocket_occluded_locked(ctx) || now_ms >= ctx->aod_expire_ms) {
            uint16_t end_cmd = DIJUN_AOD_CMD_DWELL_EXPIRE;
            if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) {
                end_cmd = DIJUN_AOD_CMD_FORCE_OFF;
            } else if (is_pocket_occluded_locked(ctx)) {
                ctx->pocket_blocks++;
                end_cmd = DIJUN_AOD_CMD_POCKET;
            } else if (now_ms >= ctx->aod_expire_ms) {
                ctx->auto_timeouts++;
            }
            ctx->state = SMART_AOD_STATE_OFF;
            enforce_hw_blank_locked(ctx, true, end_cmd);
            (void)write_state_locked(ctx, now_ms, true);
            next_timeout_ms = -1;
        } else {
            if (now_ms >= ctx->aod_last_tick_ms + DIJUN_SMART_AOD_TICK_MS) {
                ctx->aod_last_tick_ms = now_ms;
                ctx->aod_1hz_ticks++;
                pick_pixel_shift_locked(ctx);
                apply_hw_aod_bri_locked(ctx, DIJUN_AOD_CMD_MINUTE_TICK);
                (void)write_state_locked(ctx, now_ms, true);
            }
            uint64_t rem_expire = ctx->aod_expire_ms - now_ms;
            uint64_t next_1hz = ctx->aod_last_tick_ms + DIJUN_SMART_AOD_TICK_MS;
            uint64_t rem_tick = (next_1hz > now_ms) ? (next_1hz - now_ms) : 10ULL;
            uint64_t wait_ms = (rem_expire < rem_tick) ? rem_expire : rem_tick;
            if (wait_ms > DIJUN_SMART_AOD_TICK_MS) wait_ms = DIJUN_SMART_AOD_TICK_MS;
            next_timeout_ms = (int)wait_ms;
        }
    }

    pthread_mutex_unlock(&ctx->mu);
    return next_timeout_ms;
}

int smart_aod_write_state(smart_aod_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    int rc = write_state_locked(ctx, now_ms, true);
    pthread_mutex_unlock(&ctx->mu);
    return rc;
}
