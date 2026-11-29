/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_sidecar_bridge.c - Wave 4.4 Goodix Ultrasonic Fingerprint Sidecar Bridge
 *
 * Security-Hardened Biometric Bridge (P0-1 Root-Cause Eradication + W44 mfp-daemon Engine 1):
 *   1. Completely eradicates software HMAC ridge derivation (derive_hw_acoustic_sample_id &
 *      derive_sample_digest REMOVED) and rejects ALL synthetic finger_sample_id != 0ULL
 *      as well as DIJUN_FP_CMD_SIM_FINGER_SAMPLE.
 *   2. Connects to real OS4 Goodix ultrasonic hardware via dual-engine goodix_us_hal_client:
 *        - Engine 1: mfp-daemon AIDL V4 (IFingerprint/default -> ISession + BnSessionCallback)
 *        - Engine 2: Direct /odm/lib64/hw/fingerprint.goodix_us.so HMI (only if mfp-daemon absent)
 *   3. W44 Netlink 29 & mi_fp IRQ Non-Interference:
 *        - Unicast netlink bind sets nl_groups = 0u (fixes W43 nl_groups = 1u -EPERM).
 *        - When Engine 1 (DIJUN_FP_HW_READY_MFP_AIDL) or mfp-daemon PID > 1 is online,
 *          skips bridge netlink 29 bind (preserving mfp-daemon/libgf_hal.so unicast pid in
 *          fp_netlink.c:68) and skips open+close of /dev/xiaomi-fp (avoiding refcount-less
 *          free_irq in fp_driver.c:1054).
 *   4. Fail-Closed security guarantee:
 *        - OnResult(0) is NEVER emitted unless the real hardware callback delivers
 *          DIJUN_GHAL_EVT_AUTH_SUCCEEDED with a non-zero hardware fid mapped to an
 *          allowed enrolled template AND a non-zero 69-byte MiTEE HardwareAuthToken.
 *        - If no real hardware HAL/TA session is online, every Enroll / Authenticate / Identify
 *          touch trigger strictly returns failure (OnTip(6) + OnTip(10001, authResult=1) +
 *          OnResult(1)), preserving 6-digit PIN unlock and userauth_db.bin 100% intact.
 *   5. Strictly enforces ZERO forbidden block/char opens, ZERO OLED HBM spot (oled_hbm_spot == 0),
 *      ZERO fchmod(), ZERO abort().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_MAX_FP_TEMPLATES    5
#define DIJUN_FP_MAX_CLIENTS      16
#define DIJUN_FP_STATE_MAGIC      0x444A4650u /* "DJFP" */
#define DIJUN_FP_STATE_VERSION    2u          /* v2: real hw_fid only; purges v1 fake digests */
#define DIJUN_FP_LOCKOUT_MS       30000
#define DIJUN_FP_HAT_REPLAY_RING  128u

/* Verified mi_fp.ko ioctls from xiaomi-modules/fingerprint/mi_fp/fp_driver.h */
#define MI_FP_IOC_ENABLE_IRQ      _IO(DIJUN_MI_FP_IOC_MAGIC, 3)
#define MI_FP_IOC_GET_FW_INFO     _IOR(DIJUN_MI_FP_IOC_MAGIC, 11, uint8_t)

struct fp_template_rec {
    bool     valid;
    uint32_t user_id;
    uint32_t hw_fid;
    uint64_t template_id;
};

struct fp_active_op {
    bool     active;
    int      owner_fd;
    uint16_t op_kind;
    uint64_t schedule_id;
    uint64_t challenge;
    uint32_t user_id;
    uint32_t total_steps;
    uint32_t initial_hw_rem;
    uint32_t template_count;
    uint64_t template_ids[8];
};

struct fp_persist_rec_v2 {
    uint8_t  valid;
    uint8_t  pad[3];
    uint32_t user_id;
    uint32_t hw_fid;
    uint32_t reserved;
    uint64_t template_id;
} __attribute__((packed));

struct fp_persist_blob_v2 {
    uint32_t magic;
    uint32_t version;
    uint64_t next_fp_tid;
    uint8_t  hmac_key[32];
    uint8_t  pub_key[32];
    int32_t  remain_attempts;
    int32_t  lockout_ms;
    uint32_t templates_locked;
    struct fp_persist_rec_v2 tmpls[DIJUN_MAX_FP_TEMPLATES];
    uint8_t  mac[32];
} __attribute__((packed));

struct dijun_fp_bridge {
    struct dijun_fp_bridge_cfg cfg;
    char sock_path[128];
    char state_dir[256];
    char fp_dev_path[128];
    char fingerdown_path[192];
    char sensor_info_json[256];

    int listen_fd;
    int wake_pipe[2];
    int fp_dev_fd;
    int nl_fd;
    int client_fds[DIJUN_FP_MAX_CLIENTS];

    struct dijun_goodix_hal *hal;

    pthread_mutex_t mu;
    pthread_t       loop_th;
    bool            running;
    bool            stop_flag;

    /* Hardware probe telemetry */
    uint32_t mfp_aidl_ready;
    uint32_t mi_fp_dev_ready;
    uint32_t netlink_ready;
    uint32_t fingerdown_sysfs_ready;
    uint32_t netlink_irq_count;
    uint32_t fw_info_byte;

    /* Real hardware template mappings & lockout state */
    uint8_t  hmac_key[32];
    uint8_t  pub_key[32];
    uint64_t next_fp_tid;
    int32_t  remain_attempts;
    int32_t  lockout_ms;
    uint64_t lockout_until_ms;
    int32_t  screen_state;
    uint32_t templates_locked;
    char     last_enroll_progress[96];
    struct fp_template_rec tmpls[DIJUN_MAX_FP_TEMPLATES];
    struct fp_active_op    op;

    /* Touch press & >= 400ms long-press shortcut wheel state */
    bool     finger_down;
    bool     long_press_emitted;
    bool     press_uses_synthetic_ts;
    bool     hw_lockout_dirty;
    uint64_t press_down_ms;
    int32_t  last_touch_x;
    int32_t  last_touch_y;
    uint32_t last_touch_minor;
    uint32_t last_touch_major;
    uint64_t last_matched_tid;
    uint32_t long_press_threshold_ms;
    uint32_t wheel_trigger_count;
    int      last_sysfs_fingerdown;

    /* Delayed mfp-daemon startup reprobe state */
    uint64_t last_hw_reprobe_ms;
    uint32_t reprobe_cooldown_ms;

    /* Post-Wave 4.8 dual-mode blind unlock / power-save & anti-replay ring */
    char     fp_mode_conf_path[192];
    char     battery_cap_path[192];
    int32_t  low_bat_cutoff_pct;
    int32_t  blind_mode_override; /* -1 = read fp_mode.conf, 0 = force off, 1 = force on */
    uint8_t  seen_ta_hat_hashes[DIJUN_FP_HAT_REPLAY_RING][32];
    uint32_t seen_ta_hat_head;
    uint32_t seen_ta_hat_cnt;
};

static uint64_t bswap64_u64(uint64_t x)
{
    return ((x & 0x00000000000000FFULL) << 56) |
           ((x & 0x000000000000FF00ULL) << 40) |
           ((x & 0x0000000000FF0000ULL) << 24) |
           ((x & 0x00000000FF000000ULL) << 8)  |
           ((x & 0x000000FF00000000ULL) >> 8)  |
           ((x & 0x0000FF0000000000ULL) >> 24) |
           ((x & 0x00FF000000000000ULL) >> 40) |
           ((x & 0xFF00000000000000ULL) >> 56);
}

static int read_small_int_file(const char *path, int32_t *out_val)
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
    char *endp = NULL;
    long v = strtol(buf, &endp, 10);
    if (endp == buf) {
        return -EINVAL;
    }
    *out_val = (int32_t)v;
    return 0;
}

int dijun_fp_eval_mode_conf(const char *conf_path,
                            const char *bat_cap_path,
                            int32_t default_cutoff_pct,
                            struct dijun_fp_mode_state *out_state)
{
    if (!out_state) {
        return -EINVAL;
    }
    memset(out_state, 0, sizeof(*out_state));
    out_state->configured_blind_unlock = 1;
    out_state->low_bat_cutoff_pct      = (default_cutoff_pct > 0 && default_cutoff_pct <= 80)
                                         ? default_cutoff_pct
                                         : DIJUN_FP_LOW_BAT_CUTOFF_PCT;
    out_state->haptic_ms               = DIJUN_FP_HAPTIC_DEFAULT_MS;
    out_state->battery_soc_pct         = -1;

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
                            out_state->configured_blind_unlock = (atoi(s + 13) != 0) ? 1 : 0;
                        } else if (strncmp(s, "low_bat_cutoff_pct=", 19) == 0) {
                            int c = atoi(s + 19);
                            if (c >= 1 && c <= 80) out_state->low_bat_cutoff_pct = c;
                        } else if (strncmp(s, "haptic_ms=", 10) == 0) {
                            int h = atoi(s + 10);
                            if (h >= 0 && h <= 40) out_state->haptic_ms = h;
                        }
                    }
                    if (!eol) break;
                    p = eol + 1;
                }
            }
        }
    }

    int32_t soc = -1;
    if (bat_cap_path && bat_cap_path[0] && read_small_int_file(bat_cap_path, &soc) == 0) {
        if (soc >= 0 && soc <= 100) {
            out_state->battery_soc_pct = soc;
        }
    }

    bool soc_ok = (out_state->battery_soc_pct < 0) ||
                  (out_state->battery_soc_pct >= out_state->low_bat_cutoff_pct);
    out_state->effective_blind_unlock = (out_state->configured_blind_unlock != 0) && soc_ok;
    return 0;
}

static bool is_blind_unlock_effective_locked(const struct dijun_fp_bridge *b,
                                             struct dijun_fp_mode_state *out_st)
{
    struct dijun_fp_mode_state st;
    (void)dijun_fp_eval_mode_conf(b->fp_mode_conf_path, b->battery_cap_path,
                                  b->low_bat_cutoff_pct, &st);
    if (b->blind_mode_override == 0) {
        st.configured_blind_unlock = 0;
        st.effective_blind_unlock  = false;
    } else if (b->blind_mode_override == 1) {
        st.configured_blind_unlock = 1;
        bool soc_ok = (st.battery_soc_pct < 0) || (st.battery_soc_pct >= st.low_bat_cutoff_pct);
        st.effective_blind_unlock = soc_ok;
    }
    if (out_st) {
        *out_st = st;
    }
    return st.effective_blind_unlock;
}

static uint64_t mono_ms_now(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void wipe_bytes(void *p, size_t n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; ++i) {
        vp[i] = 0u;
    }
}

static bool has_nonzero_bytes(const uint8_t *p, size_t n)
{
    uint8_t acc = 0u;
    for (size_t i = 0; i < n; ++i) {
        acc |= p[i];
    }
    return acc != 0u;
}

static void bridge_diag_log(const struct dijun_fp_bridge *b, const char *fmt, ...)
{
    if (!b || !b->state_dir[0]) {
        return;
    }
    char path[320];
    snprintf(path, sizeof(path), "%s/fp_sidecar_diag.log", b->state_dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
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
                     (unsigned long long)mono_ms_now(), DIJUN_FP_BRIDGE_BUILD_TAG);
    if (n < 0) n = 0;
    if ((size_t)n < sizeof(line) - 2u) {
        va_list ap;
        va_start(ap, fmt);
        int m = vsnprintf(line + n, sizeof(line) - (size_t)n - 1u, fmt, ap);
        va_end(ap);
        if (m > 0) n += m;
    }
    if ((size_t)n >= sizeof(line) - 1u) {
        n = (int)(sizeof(line) - 2u);
    }
    line[n++] = '\n';
    ssize_t wr = write(fd, line, (size_t)n);
    (void)wr;
    close(fd);
}

static void refresh_lockout_locked(struct dijun_fp_bridge *b)
{
    if (b->lockout_ms > 0 && b->lockout_until_ms != 0ULL) {
        uint64_t now = mono_ms_now();
        if (now >= b->lockout_until_ms) {
            b->lockout_ms       = 0;
            b->lockout_until_ms = 0ULL;
            if (b->remain_attempts <= 0) {
                b->remain_attempts = 1;
            }
        } else {
            b->lockout_ms = (int32_t)(b->lockout_until_ms - now);
        }
    }
}

static void save_state_locked(struct dijun_fp_bridge *b)
{
    if (!b->state_dir[0]) {
        return;
    }
    struct fp_persist_blob_v2 blob;
    memset(&blob, 0, sizeof(blob));
    blob.magic            = DIJUN_FP_STATE_MAGIC;
    blob.version          = DIJUN_FP_STATE_VERSION;
    blob.next_fp_tid      = b->next_fp_tid;
    memcpy(blob.hmac_key, b->hmac_key, 32u);
    memcpy(blob.pub_key, b->pub_key, 32u);
    blob.remain_attempts  = b->remain_attempts;
    blob.lockout_ms       = b->lockout_ms;
    blob.templates_locked = b->templates_locked;
    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
        bool v = (b->tmpls[i].valid && b->tmpls[i].hw_fid != 0u && b->tmpls[i].template_id != 0ULL);
        blob.tmpls[i].valid       = v ? 1u : 0u;
        blob.tmpls[i].user_id     = v ? b->tmpls[i].user_id : 0u;
        blob.tmpls[i].hw_fid      = v ? b->tmpls[i].hw_fid : 0u;
        blob.tmpls[i].template_id = v ? b->tmpls[i].template_id : 0ULL;
    }
    dijun_hmac_sha256(b->hmac_key, 32u,
                      (const uint8_t *)&blob, offsetof(struct fp_persist_blob_v2, mac),
                      blob.mac);

    char path[320], tmp[360];
    snprintf(path, sizeof(path), "%s/fp_state.bin", b->state_dir);
    snprintf(tmp, sizeof(tmp), "%s/fp_state.bin.tmp.%ld", b->state_dir, (long)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
        const uint8_t *p = (const uint8_t *)&blob;
        size_t off = 0;
        bool ok = true;
        while (off < sizeof(blob)) {
            ssize_t w = write(fd, p + off, sizeof(blob) - off);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                ok = false;
                break;
            }
            off += (size_t)w;
        }
        if (ok && (fsync(fd) == 0 || errno == EINVAL)) {
            close(fd);
            if (rename(tmp, path) != 0) {
                unlink(tmp);
            }
        } else {
            close(fd);
            unlink(tmp);
        }
    }
    wipe_bytes(&blob, sizeof(blob));
}

static bool load_state_locked(struct dijun_fp_bridge *b)
{
    if (!b->state_dir[0]) {
        return false;
    }
    char path[320];
    snprintf(path, sizeof(path), "%s/fp_state.bin", b->state_dir);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct fp_persist_blob_v2 blob;
    uint8_t *p = (uint8_t *)&blob;
    size_t off = 0;
    while (off < sizeof(blob)) {
        ssize_t r = read(fd, p + off, sizeof(blob) - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            break;
        }
        off += (size_t)r;
    }
    close(fd);

    /* Reject legacy version 1 (software fake sample_digest) or tampered state blobs! */
    if (off != sizeof(blob) || blob.magic != DIJUN_FP_STATE_MAGIC || blob.version != DIJUN_FP_STATE_VERSION) {
        uint32_t old_ver = (off >= 8u) ? blob.version : 0u;
        wipe_bytes(&blob, sizeof(blob));
        bridge_diag_log(b, "purged_legacy_or_invalid_fp_state bytes=%zu ver=%u", off, old_ver);
        return false;
    }
    uint8_t expect[32];
    dijun_hmac_sha256(blob.hmac_key, 32u,
                      (const uint8_t *)&blob, offsetof(struct fp_persist_blob_v2, mac),
                      expect);
    uint8_t diff = 0u;
    for (int i = 0; i < 32; ++i) {
        diff |= (uint8_t)(expect[i] ^ blob.mac[i]);
    }
    wipe_bytes(expect, sizeof(expect));
    if (diff != 0u) {
        wipe_bytes(&blob, sizeof(blob));
        return false;
    }

    b->next_fp_tid      = blob.next_fp_tid ? blob.next_fp_tid : 0x4758555300000001ULL;
    memcpy(b->hmac_key, blob.hmac_key, 32u);
    memcpy(b->pub_key, blob.pub_key, 32u);
    b->remain_attempts  = blob.remain_attempts;
    b->lockout_ms       = blob.lockout_ms;
    b->lockout_until_ms = (blob.lockout_ms > 0) ? (mono_ms_now() + (uint64_t)blob.lockout_ms) : 0ULL;
    b->templates_locked = blob.templates_locked;
    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
        if (blob.tmpls[i].valid != 0u && blob.tmpls[i].hw_fid != 0u && blob.tmpls[i].template_id != 0ULL) {
            b->tmpls[i].valid       = true;
            b->tmpls[i].user_id     = blob.tmpls[i].user_id ? blob.tmpls[i].user_id : 100u;
            b->tmpls[i].hw_fid      = blob.tmpls[i].hw_fid;
            b->tmpls[i].template_id = blob.tmpls[i].template_id;
        }
    }
    wipe_bytes(&blob, sizeof(blob));
    return true;
}

static int send_frame_fd(int fd, uint8_t msg_type, uint16_t opcode,
                         uint32_t req_id, int32_t status,
                         const void *payload, uint32_t plen)
{
    if (fd < 0 || plen > DIJUN_SC_MAX_PAYLOAD) {
        return -EINVAL;
    }
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_SC_MAGIC;
    hdr.version     = DIJUN_SC_VERSION;
    hdr.subsys      = DIJUN_SUBSYS_FP;
    hdr.msg_type    = msg_type;
    hdr.opcode      = opcode;
    hdr.fd_count    = 0;
    hdr.req_id      = req_id;
    hdr.payload_len = plen;
    hdr.status      = status;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len  = sizeof(hdr);
    size_t cnt = 1;
    if (payload && plen > 0u) {
        iov[1].iov_base = (void *)(uintptr_t)payload;
        iov[1].iov_len  = plen;
        cnt = 2;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov    = iov;
    msg.msg_iovlen = cnt;

    ssize_t w;
    do {
        w = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (w < 0 && errno == EINTR);
    return (w == (ssize_t)(sizeof(hdr) + (size_t)plen)) ? 0 : -EIO;
}

static uint32_t resolve_op_uid_locked(const struct dijun_fp_bridge *b)
{
    if (b->op.user_id != 0u) {
        return b->op.user_id;
    }
    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
        if (!b->tmpls[i].valid) continue;
        if (b->op.template_count == 0u) {
            return b->tmpls[i].user_id ? b->tmpls[i].user_id : 100u;
        }
        for (uint32_t k = 0; k < b->op.template_count && k < 8u; ++k) {
            if (b->op.template_ids[k] == b->tmpls[i].template_id) {
                return b->tmpls[i].user_id ? b->tmpls[i].user_id : 100u;
            }
        }
    }
    return 100u;
}

/* Emit stock HarmonyOS 7.0 SceneBoard failure / lockout sequence:
 * OnTip(6 FINGER_DOWN) -> OnTip(10001 authResult=1|9) -> OnResult(1|3).
 * NEVER emits authResult=0 or OnResult(0)! */
static void emit_auth_reject_locked(struct dijun_fp_bridge *b,
                                    int target_fd,
                                    uint16_t opcode,
                                    uint64_t schedule_id,
                                    uint32_t user_id,
                                    bool count_attempt,
                                    const char *reason)
{
    refresh_lockout_locked(b);
    if (!b->templates_locked && b->remain_attempts > 0 && count_attempt) {
        b->remain_attempts--;
        if (b->remain_attempts <= 0) {
            b->remain_attempts  = 0;
            b->lockout_ms       = DIJUN_FP_LOCKOUT_MS;
            b->lockout_until_ms = mono_ms_now() + (uint64_t)DIJUN_FP_LOCKOUT_MS;
            b->hw_lockout_dirty = true;
        }
        save_state_locked(b);
    }

    bool is_locked = (b->templates_locked != 0u || b->remain_attempts <= 0 || b->lockout_ms > 0);
    int32_t lock_ms = is_locked ? (b->lockout_ms > 0 ? b->lockout_ms : DIJUN_FP_LOCKOUT_MS) : 0;
    int32_t rem_att = is_locked ? 0 : b->remain_attempts;

    struct dijun_fp_async_evt tip_down;
    memset(&tip_down, 0, sizeof(tip_down));
    tip_down.evt_kind           = DIJUN_FP_EVT_TIP;
    tip_down.result_or_tip_code = DIJUN_FP_TIP_OHOS_FINGER_DOWN;
    tip_down.schedule_id        = schedule_id;
    tip_down.oled_hbm_spot      = 0u;
    (void)send_frame_fd(target_fd, DIJUN_MSG_ASYNC_EVT, opcode, 0u, 0, &tip_down, sizeof(tip_down));

    struct dijun_fp_async_evt tip_res;
    memset(&tip_res, 0, sizeof(tip_res));
    tip_res.evt_kind            = DIJUN_FP_EVT_TIP;
    tip_res.result_or_tip_code  = DIJUN_FP_TIP_OHOS_SINGLE_PRESS_RESULT;
    tip_res.schedule_id         = schedule_id;
    tip_res.template_id         = 0ULL;
    tip_res.remaining_pct       = is_locked ? DIJUN_FP_ACQ_RES_LOCKED : DIJUN_FP_ACQ_RES_FAIL;
    tip_res.remaining_samples   = user_id ? user_id : 100u;
    tip_res.remain_attempts     = rem_att;
    tip_res.lockout_duration_ms = lock_ms;
    tip_res.oled_hbm_spot       = 0u;
    (void)send_frame_fd(target_fd, DIJUN_MSG_ASYNC_EVT, opcode, 0u, 0, &tip_res, sizeof(tip_res));

    struct dijun_fp_async_evt res;
    memset(&res, 0, sizeof(res));
    res.evt_kind            = DIJUN_FP_EVT_RESULT;
    res.result_or_tip_code  = is_locked ? 3 : 1;
    res.schedule_id         = schedule_id;
    res.template_id         = 0ULL;
    res.remain_attempts     = rem_att;
    res.lockout_duration_ms = lock_ms;
    res.oled_hbm_spot       = 0u;
    res.auth_token.version  = 0xFEu;
    (void)send_frame_fd(target_fd, DIJUN_MSG_ASYNC_EVT, opcode, 0u, 0, &res, sizeof(res));

    bridge_diag_log(b, "auth_reject sched=%llu reason=%s rc=%d rem=%d lockMs=%d",
                    (unsigned long long)schedule_id, reason ? reason : "reject",
                    res.result_or_tip_code, rem_att, lock_ms);
}

static void emit_enroll_reject_locked(struct dijun_fp_bridge *b,
                                      int target_fd,
                                      uint64_t schedule_id,
                                      const char *reason)
{
    struct dijun_fp_async_evt fin;
    memset(&fin, 0, sizeof(fin));
    fin.evt_kind            = DIJUN_FP_EVT_RESULT;
    fin.result_or_tip_code  = 1;
    fin.schedule_id         = schedule_id;
    fin.remain_attempts     = b->remain_attempts;
    fin.oled_hbm_spot       = 0u;
    fin.auth_token.version  = 0xFEu;
    (void)send_frame_fd(target_fd, DIJUN_MSG_ASYNC_EVT, DIJUN_FP_OP_ENROLL_START, 0u, 0, &fin, sizeof(fin));
    bridge_diag_log(b, "enroll_reject sched=%llu reason=%s",
                    (unsigned long long)schedule_id, reason ? reason : "reject");
}

/* Seal OHOS-aligned 69B HardwareAuthToken ONLY when presented with a genuine
 * non-zero 32B MiTEE TA HMAC from DIJUN_GHAL_EVT_AUTH_SUCCEEDED.
 * Enforces strict challenge binding, authenticator_type check, and 128-entry
 * SHA-256 anti-replay protection (blocks stale 69B HAT reuse). */
static bool seal_verified_hw_token(struct dijun_fp_bridge *b,
                                   uint64_t challenge,
                                   uint32_t user_id,
                                   uint64_t template_id,
                                   const uint8_t raw_ta_hat[69],
                                   struct dijun_hw_auth_token *out_tok)
{
    if (!b || !raw_ta_hat || !out_tok || template_id == 0ULL) {
        return false;
    }
    /* Verify MiTEE TA HAT carries version 0 and non-zero 32B HMAC */
    if (raw_ta_hat[0] != 0u || !has_nonzero_bytes(raw_ta_hat + 37u, 32u)) {
        return false;
    }
    if (memcmp(raw_ta_hat + 37u, "DJFFW4", 6u) == 0) {
        return false;
    }

    /* Verify authenticator_type is FINGERPRINT (OHOS=4 or Android HW_AUTH_FINGERPRINT=2 / BE) */
    uint32_t ta_type = 0u;
    memcpy(&ta_type, raw_ta_hat + 25u, sizeof(ta_type));
    if (ta_type != 2u && ta_type != 0x02000000u && ta_type != 4u && ta_type != 0x04000000u) {
        bridge_diag_log(b, "hat_reject_bad_type type=0x%x", ta_type);
        return false;
    }

    /* Strict challenge binding: reject mismatched non-zero TA challenge */
    uint64_t ta_chal = 0ULL;
    memcpy(&ta_chal, raw_ta_hat + 1u, sizeof(ta_chal));
    if (challenge != 0ULL && ta_chal != 0ULL &&
        ta_chal != challenge && bswap64_u64(ta_chal) != challenge) {
        bridge_diag_log(b, "hat_reject_challenge_mismatch expect=%llu got=%llu",
                        (unsigned long long)challenge, (unsigned long long)ta_chal);
        return false;
    }

    /* Anti-replay: reject any previously consumed 69B MiTEE TA HardwareAuthToken */
    uint8_t hat_digest[32];
    dijun_sha256(raw_ta_hat, 69u, hat_digest);
    uint32_t check_cnt = b->seen_ta_hat_cnt < DIJUN_FP_HAT_REPLAY_RING
                         ? b->seen_ta_hat_cnt
                         : DIJUN_FP_HAT_REPLAY_RING;
    for (uint32_t i = 0u; i < check_cnt; ++i) {
        uint8_t diff = 0u;
        for (size_t k = 0u; k < 32u; ++k) {
            diff |= (uint8_t)(b->seen_ta_hat_hashes[i][k] ^ hat_digest[k]);
        }
        if (diff == 0u) {
            wipe_bytes(hat_digest, sizeof(hat_digest));
            bridge_diag_log(b, "hat_reject_replay_blocked");
            return false;
        }
    }
    memcpy(b->seen_ta_hat_hashes[b->seen_ta_hat_head], hat_digest, 32u);
    b->seen_ta_hat_head = (b->seen_ta_hat_head + 1u) % DIJUN_FP_HAT_REPLAY_RING;
    if (b->seen_ta_hat_cnt < DIJUN_FP_HAT_REPLAY_RING) {
        b->seen_ta_hat_cnt++;
    }
    wipe_bytes(hat_digest, sizeof(hat_digest));

    uint8_t combined_key[64];
    memcpy(combined_key, b->hmac_key, 32u);
    memcpy(combined_key + 32u, raw_ta_hat + 37u, 32u);
    uint8_t derived_key[32];
    dijun_sha256(combined_key, sizeof(combined_key), derived_key);
    wipe_bytes(combined_key, sizeof(combined_key));

    memset(out_tok, 0, sizeof(*out_tok));
    out_tok->version            = 0u;
    out_tok->challenge          = challenge;
    out_tok->user_id            = ((uint64_t)(user_id ? user_id : 100u) << 32) | 0x4650ULL;
    out_tok->authenticator_id   = template_id;
    out_tok->authenticator_type = 4u; /* OHOS FINGERPRINT */
    out_tok->timestamp_ms       = mono_ms_now();
    dijun_fp_sign_hw_auth_token(derived_key, out_tok);
    wipe_bytes(derived_key, sizeof(derived_key));
    return has_nonzero_bytes(out_tok->hmac, 32u);
}

/* Asynchronous callback invoked by goodix_us_hal_client (NEVER holds hal->mu) */
static void bridge_on_hal_event(void *user_ctx, const struct dijun_goodix_hal_evt *gev)
{
    struct dijun_fp_bridge *b = (struct dijun_fp_bridge *)user_ctx;
    if (!b || !gev) {
        return;
    }

    bool need_revoke_chal = false;
    bool need_cancel_hal  = false;
    pthread_mutex_lock(&b->mu);

    switch (gev->type) {
    case DIJUN_GHAL_EVT_REMOVED: {
        /* FP-BUG-05: Keep local v2 template table consistent on async HAL template removal */
        if (gev->hw_fid != 0u) {
            bool dirty = false;
            for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                if (b->tmpls[i].valid && b->tmpls[i].hw_fid == gev->hw_fid) {
                    wipe_bytes(&b->tmpls[i], sizeof(b->tmpls[i]));
                    dirty = true;
                }
            }
            if (dirty) {
                save_state_locked(b);
            }
        }
        break;
    }

    case DIJUN_GHAL_EVT_ENUMERATED: {
        /* Reconcile local v2 mapping table against hardware TA's actual enrolled fids:
         * any local template whose hw_fid no longer exists in MiTEE TA is pruned! */
        bool dirty = false;
        for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
            if (!b->tmpls[i].valid) continue;
            bool exists_in_ta = false;
            for (uint32_t k = 0; k < gev->enum_count; ++k) {
                if (gev->enum_fids[k] == b->tmpls[i].hw_fid) {
                    exists_in_ta = true;
                    break;
                }
            }
            if (!exists_in_ta) {
                wipe_bytes(&b->tmpls[i], sizeof(b->tmpls[i]));
                dirty = true;
            }
        }
        if (dirty) {
            save_state_locked(b);
        }
        break;
    }

    case DIJUN_GHAL_EVT_ENROLL_PROGRESS: {
        if (!b->op.active || b->op.op_kind != DIJUN_FP_OP_ENROLL_START) {
            break;
        }
        if (b->op.initial_hw_rem == 0u) {
            b->op.initial_hw_rem = (gev->remaining + 1u) > b->op.total_steps
                                   ? (gev->remaining + 1u)
                                   : b->op.total_steps;
            if (b->op.initial_hw_rem == 0u) b->op.initial_hw_rem = 4u;
        }
        uint32_t denom = b->op.initial_hw_rem;
        uint32_t rem_s = gev->remaining < denom ? gev->remaining : (denom - 1u);
        uint32_t rem_pct = (gev->remaining == 0u) ? 0u : ((rem_s * 100u) / denom);
        snprintf(b->last_enroll_progress, sizeof(b->last_enroll_progress),
                 "{\"enrollPercentage\":%u,\"remainingSamples\":%u}",
                 100u - rem_pct, gev->remaining);

        struct dijun_fp_async_evt tip;
        memset(&tip, 0, sizeof(tip));
        tip.evt_kind           = DIJUN_FP_EVT_TIP;
        tip.result_or_tip_code = 0; /* FINGERPRINT_AUTH_TIP_GOOD */
        tip.schedule_id        = b->op.schedule_id;
        tip.remaining_pct      = rem_pct;
        tip.remaining_samples  = gev->remaining;
        tip.remain_attempts    = b->remain_attempts;
        tip.oled_hbm_spot      = 0u;
        (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, DIJUN_FP_OP_ENROLL_START, 0u, 0, &tip, sizeof(tip));

        if (gev->remaining == 0u) {
            need_revoke_chal = true;
            if (gev->hw_fid == 0u) {
                emit_enroll_reject_locked(b, b->op.owner_fd, b->op.schedule_id, "hw_fid_zero");
                memset(&b->op, 0, sizeof(b->op));
                break;
            }
            struct fp_template_rec *slot = NULL;
            for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                if (b->tmpls[i].valid && b->tmpls[i].hw_fid == gev->hw_fid) {
                    slot = &b->tmpls[i];
                    break;
                }
            }
            if (!slot) {
                for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                    if (!b->tmpls[i].valid) {
                        slot = &b->tmpls[i];
                        break;
                    }
                }
            }
            if (!slot) {
                emit_enroll_reject_locked(b, b->op.owner_fd, b->op.schedule_id, "slots_full");
                memset(&b->op, 0, sizeof(b->op));
                break;
            }
            slot->valid         = true;
            slot->user_id       = b->op.user_id ? b->op.user_id : 100u;
            slot->hw_fid        = gev->hw_fid;
            slot->template_id   = b->next_fp_tid++;
            b->remain_attempts  = 5;
            b->lockout_ms       = 0;
            b->lockout_until_ms = 0ULL;
            b->templates_locked = 0u;

            struct dijun_fp_async_evt fin;
            memset(&fin, 0, sizeof(fin));
            fin.evt_kind                      = DIJUN_FP_EVT_RESULT;
            fin.result_or_tip_code            = 0;
            fin.schedule_id                   = b->op.schedule_id;
            fin.template_id                   = slot->template_id;
            fin.remaining_pct                 = 0u;
            fin.remain_attempts               = b->remain_attempts;
            fin.oled_hbm_spot                 = 0u;
            fin.auth_token.version            = 0u;
            fin.auth_token.challenge          = b->op.challenge;
            fin.auth_token.user_id            = ((uint64_t)slot->user_id << 32) | 0x4650ULL;
            fin.auth_token.authenticator_id   = slot->template_id;
            fin.auth_token.authenticator_type = 4u;
            fin.auth_token.timestamp_ms       = mono_ms_now();
            dijun_fp_sign_hw_auth_token(b->hmac_key, &fin.auth_token);
            save_state_locked(b);

            (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, DIJUN_FP_OP_ENROLL_START, 0u, 0, &fin, sizeof(fin));
            bridge_diag_log(b, "enroll_hw_ok sched=%llu uid=%u hw_fid=%u tid=%llu",
                            (unsigned long long)b->op.schedule_id, slot->user_id,
                            slot->hw_fid, (unsigned long long)slot->template_id);
            memset(&b->op, 0, sizeof(b->op));
        }
        break;
    }

    case DIJUN_GHAL_EVT_AUTH_SUCCEEDED: {
        if (!b->op.active ||
            (b->op.op_kind != DIJUN_FP_OP_AUTHENTICATE && b->op.op_kind != DIJUN_FP_OP_IDENTIFY)) {
            break;
        }
        refresh_lockout_locked(b);
        if (b->templates_locked || b->remain_attempts <= 0 || b->lockout_ms > 0) {
            emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                    resolve_op_uid_locked(b), false, "locked_before_match");
            need_cancel_hal = (b->mfp_aidl_ready != 0u);
            memset(&b->op, 0, sizeof(b->op));
            break;
        }

        const struct fp_template_rec *matched = NULL;
        for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
            if (!b->tmpls[i].valid || b->tmpls[i].hw_fid != gev->hw_fid || gev->hw_fid == 0u) {
                continue;
            }
            if (b->op.op_kind == DIJUN_FP_OP_AUTHENTICATE && b->op.template_count > 0u) {
                bool allowed = false;
                for (uint32_t k = 0; k < b->op.template_count && k < 8u; ++k) {
                    if (b->op.template_ids[k] == b->tmpls[i].template_id) {
                        allowed = true;
                        break;
                    }
                }
                if (!allowed) continue;
            }
            matched = &b->tmpls[i];
            break;
        }

        struct dijun_hw_auth_token sealed_tok;
        memset(&sealed_tok, 0, sizeof(sealed_tok));
        if (!matched || !gev->has_hat ||
            !seal_verified_hw_token(b, b->op.challenge, matched->user_id,
                                    matched->template_id, gev->raw_hat, &sealed_tok)) {
            emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                    resolve_op_uid_locked(b), true, "unmapped_fid_or_bad_hat");
            need_cancel_hal = (b->mfp_aidl_ready != 0u);
            memset(&b->op, 0, sizeof(b->op));
            break;
        }

        b->remain_attempts  = 5;
        b->lockout_ms       = 0;
        b->lockout_until_ms = 0ULL;
        b->hw_lockout_dirty = false;
        b->last_matched_tid = matched->template_id;
        save_state_locked(b);

        struct dijun_fp_async_evt tip_down;
        memset(&tip_down, 0, sizeof(tip_down));
        tip_down.evt_kind           = DIJUN_FP_EVT_TIP;
        tip_down.result_or_tip_code = DIJUN_FP_TIP_OHOS_FINGER_DOWN;
        tip_down.schedule_id        = b->op.schedule_id;
        tip_down.oled_hbm_spot      = 0u;
        (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, b->op.op_kind, 0u, 0, &tip_down, sizeof(tip_down));

        struct dijun_fp_async_evt tip_res;
        memset(&tip_res, 0, sizeof(tip_res));
        tip_res.evt_kind           = DIJUN_FP_EVT_TIP;
        tip_res.result_or_tip_code = DIJUN_FP_TIP_OHOS_SINGLE_PRESS_RESULT;
        tip_res.schedule_id        = b->op.schedule_id;
        tip_res.template_id        = matched->template_id;
        tip_res.remaining_pct      = DIJUN_FP_ACQ_RES_SUCCESS;
        tip_res.remaining_samples  = matched->user_id ? matched->user_id : 100u;
        tip_res.remain_attempts    = 5;
        tip_res.oled_hbm_spot      = 0u;
        (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, b->op.op_kind, 0u, 0, &tip_res, sizeof(tip_res));

        struct dijun_fp_async_evt res;
        memset(&res, 0, sizeof(res));
        res.evt_kind           = DIJUN_FP_EVT_RESULT;
        res.result_or_tip_code = 0;
        res.schedule_id        = b->op.schedule_id;
        res.template_id        = matched->template_id;
        res.remain_attempts    = 5;
        res.oled_hbm_spot      = 0u;
        res.auth_token         = sealed_tok;
        (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, b->op.op_kind, 0u, 0, &res, sizeof(res));

        bridge_diag_log(b, "auth_hw_ok sched=%llu uid=%u hw_fid=%u tid=%llu",
                        (unsigned long long)b->op.schedule_id, matched->user_id,
                        matched->hw_fid, (unsigned long long)matched->template_id);
        wipe_bytes(&sealed_tok, sizeof(sealed_tok));
        memset(&b->op, 0, sizeof(b->op));
        break;
    }

    case DIJUN_GHAL_EVT_AUTH_FAILED: {
        if (!b->op.active ||
            (b->op.op_kind != DIJUN_FP_OP_AUTHENTICATE && b->op.op_kind != DIJUN_FP_OP_IDENTIFY)) {
            break;
        }
        emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                resolve_op_uid_locked(b), true, "hw_sensor_mismatch");
        /* FP-BUG-01: OHOS UserAuth finishes scheduleId on OnResult(1) and schedules a fresh
         * Authenticate on retry, while Android ISession stays active after onAuthenticationFailed;
         * explicitly cancel the HAL session outside b->mu so retry never races ERROR_BUSY/CANCELED. */
        need_cancel_hal = (b->mfp_aidl_ready != 0u);
        memset(&b->op, 0, sizeof(b->op));
        break;
    }

    case DIJUN_GHAL_EVT_LOCKOUT_TIMED:
    case DIJUN_GHAL_EVT_LOCKOUT_PERMANENT: {
        b->remain_attempts  = 0;
        b->lockout_ms       = gev->code > 0 ? gev->code : DIJUN_FP_LOCKOUT_MS;
        b->lockout_until_ms = mono_ms_now() + (uint64_t)b->lockout_ms;
        b->hw_lockout_dirty = true;
        save_state_locked(b);
        if (b->op.active) {
            emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                    resolve_op_uid_locked(b), false, "hw_lockout");
            need_cancel_hal = (b->mfp_aidl_ready != 0u);
            memset(&b->op, 0, sizeof(b->op));
        }
        break;
    }

    case DIJUN_GHAL_EVT_ERROR: {
        if (!b->op.active) break;
        if (b->op.op_kind == DIJUN_FP_OP_ENROLL_START) {
            need_revoke_chal = true;
        }
        if (gev->code == 5) {
            /* FINGERPRINT_ERROR_CANCELED */
            struct dijun_fp_async_evt ev;
            memset(&ev, 0, sizeof(ev));
            ev.evt_kind           = DIJUN_FP_EVT_RESULT;
            ev.result_or_tip_code = 2;
            ev.schedule_id        = b->op.schedule_id;
            ev.remain_attempts    = b->remain_attempts;
            ev.oled_hbm_spot      = 0u;
            (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, b->op.op_kind, 0u, 0, &ev, sizeof(ev));
        } else if (b->op.op_kind == DIJUN_FP_OP_ENROLL_START) {
            emit_enroll_reject_locked(b, b->op.owner_fd, b->op.schedule_id, "hw_error");
        } else {
            emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                    resolve_op_uid_locked(b), false, "hw_error");
        }
        memset(&b->op, 0, sizeof(b->op));
        break;
    }

    default:
        break;
    }

    struct dijun_goodix_hal *hal_for_cancel = need_cancel_hal ? b->hal : NULL;
    struct dijun_goodix_hal *hal_for_rev    = need_revoke_chal ? b->hal : NULL;
    pthread_mutex_unlock(&b->mu);

    if (hal_for_cancel) {
        (void)dijun_goodix_hal_cancel(hal_for_cancel);
    }
    if (hal_for_rev) {
        (void)dijun_goodix_hal_revoke_challenge(hal_for_rev);
    }
}

void dijun_fp_init_unicast_nl_addr(uint32_t pid, uint32_t *out_family,
                                   uint32_t *out_pid, uint32_t *out_groups)
{
    if (out_family) *out_family = AF_NETLINK;
    if (out_pid)    *out_pid    = pid;
    /* Verified against mi_fp/fp_netlink.c:42 (dst_group = 0): protocol 29 is strictly unicast.
     * Setting nl_groups = 0u avoids -EPERM when running without CAP_NET_ADMIN. */
    if (out_groups) *out_groups = 0u;
}

bool dijun_fp_should_open_direct_hw_nodes(uint32_t hal_ready_mask,
                                          int32_t mfp_pid,
                                          bool has_test_ops)
{
    if (has_test_ops) {
        return false;
    }
    if ((hal_ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        return false;
    }
    if (mfp_pid > 1) {
        return false;
    }
    return true;
}

int dijun_fp_bridge_get_nl_fd_for_test(const struct dijun_fp_bridge *b)
{
    return b ? b->nl_fd : -1;
}

static void probe_hardware_backends_inner(struct dijun_fp_bridge *b, bool is_reprobe)
{
    struct dijun_goodix_hal_cfg hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    hcfg.goodix_so_path = b->cfg.goodix_so_path;
    hcfg.gf_hal_so_path = b->cfg.gf_hal_so_path;
    hcfg.store_dir      = b->cfg.goodix_store_dir;
    hcfg.test_ops       = b->cfg.test_hal_ops;

    struct dijun_goodix_hal *new_hal = dijun_goodix_hal_open(&hcfg, bridge_on_hal_event, b);
    uint32_t new_mask = dijun_goodix_hal_ready_mask(new_hal);
    int32_t mfp_pid = dijun_goodix_hal_mfp_pid(new_hal);
    bool ifp_online = dijun_goodix_hal_ifp_online(new_hal);
    bool direct_hw = dijun_fp_should_open_direct_hw_nodes(new_mask,
                                                          mfp_pid,
                                                          b->cfg.test_hal_ops != NULL);
    const char *nl_mode = "disabled";
    uint32_t dev_ready = 0u;
    uint8_t fw_byte = b->fw_info_byte;

    /* When Engine 1 (mfp-daemon AIDL V4) is online OR reprobing, NEVER open+close
     * /dev/xiaomi-fp because mi_fp/fp_driver.c:1051-1057 fp_release() unconditionally
     * calls free_irq() without refcount! */
    if (!b->cfg.test_hal_ops && b->fp_dev_path[0]) {
        if (!direct_hw || is_reprobe) {
            if (access(b->fp_dev_path, R_OK | W_OK) == 0) {
                dev_ready = 1u;
            }
        } else {
            int fd = open(b->fp_dev_path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
            if (fd >= 0) {
                dev_ready = 1u;
                uint8_t fw = 0u;
                if (ioctl(fd, MI_FP_IOC_GET_FW_INFO, &fw) == 0) {
                    fw_byte = fw;
                }
                close(fd);
            }
        }
    }

    uint32_t nl_ready = 0u;
    /* When Engine 1 is online, mfp-daemon/libgf_hal.so owns mi_fp unicast netlink 29 (fp_netlink.c:68);
     * bridge closes any earlier offline nl_fd and skips binding netlink 29. */
    if (!direct_hw) {
        if (b->nl_fd >= 0) {
            close(b->nl_fd);
            b->nl_fd = -1;
        }
        if ((new_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u || mfp_pid > 1) {
            nl_ready = 1u;
            nl_mode = "delegated_to_mfp_daemon";
        }
    } else if (b->nl_fd >= 0) {
        nl_ready = 1u;
        nl_mode = "unicast_bound_g0";
    } else {
        b->nl_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, DIJUN_MI_FP_NETLINK_PROTO);
        if (b->nl_fd >= 0) {
            uint32_t fam = 0u, pid_u32 = 0u, grps = 0u;
            dijun_fp_init_unicast_nl_addr((uint32_t)getpid(), &fam, &pid_u32, &grps);
            struct sockaddr_nl nl_addr;
            memset(&nl_addr, 0, sizeof(nl_addr));
            nl_addr.nl_family = (sa_family_t)fam;
            nl_addr.nl_pid    = pid_u32;
            nl_addr.nl_groups = grps;
            if (bind(b->nl_fd, (const struct sockaddr *)&nl_addr, sizeof(nl_addr)) == 0) {
                nl_ready = 1u;
                nl_mode = "unicast_bound_g0";
            } else {
                close(b->nl_fd);
                b->nl_fd = -1;
                nl_mode = "bind_failed";
            }
        }
    }

    uint32_t sysfs_ready = (b->fingerdown_path[0] && access(b->fingerdown_path, R_OK) == 0) ? 1u : 0u;

    pthread_mutex_lock(&b->mu);
    struct dijun_goodix_hal *old_hal = b->hal;
    b->hal                    = new_hal;
    b->mfp_aidl_ready         = new_mask;
    b->mi_fp_dev_ready        = dev_ready;
    b->fw_info_byte           = fw_byte;
    b->netlink_ready          = nl_ready;
    b->fingerdown_sysfs_ready = sysfs_ready;
    pthread_mutex_unlock(&b->mu);

    if (old_hal) {
        dijun_goodix_hal_close(old_hal);
    }

    if (new_mask != 0u) {
        (void)dijun_goodix_hal_enumerate(new_hal);
    }
    if (!is_reprobe || new_mask != 0u) {
        bridge_diag_log(b,
                        "%s ifp_default=%s hal_ready_mask=0x%x mfp_pid=%d mi_fp=%u nl=%u nl_mode=%s sysfs=%u diag=%s",
                        is_reprobe ? "reprobe_online" : "startup",
                        ifp_online ? "online" : "offline",
                        new_mask, (int)mfp_pid,
                        dev_ready, nl_ready, nl_mode,
                        sysfs_ready, dijun_goodix_hal_probe_diag(new_hal));
    }
}

static void reprobe_hardware_backends_if_needed(struct dijun_fp_bridge *b, bool force)
{
    if (!b) return;
    pthread_mutex_lock(&b->mu);
    if (!b->stop_flag && b->mfp_aidl_ready != 0u && b->hal && !dijun_goodix_hal_is_alive(b->hal)) {
        b->mfp_aidl_ready = 0u;
        bridge_diag_log(b, "reprobe_detected_dead_mfp -> clearing_ready_mask");
    }
    if (b->stop_flag || b->mfp_aidl_ready != 0u || b->op.active) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    uint64_t now = mono_ms_now();
    if (!force && b->last_hw_reprobe_ms != 0ULL &&
        now >= b->last_hw_reprobe_ms &&
        (now - b->last_hw_reprobe_ms) < (uint64_t)b->reprobe_cooldown_ms) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    b->last_hw_reprobe_ms = now;
    pthread_mutex_unlock(&b->mu);

    probe_hardware_backends_inner(b, true);
}

static void probe_hardware_backends(struct dijun_fp_bridge *b)
{
    pthread_mutex_lock(&b->mu);
    b->last_hw_reprobe_ms = mono_ms_now();
    pthread_mutex_unlock(&b->mu);
    probe_hardware_backends_inner(b, false);
}

static void emit_long_press_wheel_locked(struct dijun_fp_bridge *b, int prefer_fd, uint32_t dur_ms)
{
    if (!b->cfg.enable_long_press_wheel || b->long_press_emitted) {
        return;
    }
    b->long_press_emitted = true;
    b->wheel_trigger_count++;

    struct dijun_fp_async_evt ev;
    memset(&ev, 0, sizeof(ev));
    ev.evt_kind           = DIJUN_FP_EVT_LONG_PRESS;
    ev.result_or_tip_code = DIJUN_FP_TIP_LONG_PRESS_WHEEL;
    ev.schedule_id        = b->op.active ? b->op.schedule_id : 0ULL;
    ev.template_id        = b->last_matched_tid;
    ev.remaining_pct      = dur_ms;
    ev.remain_attempts    = b->remain_attempts;
    ev.oled_hbm_spot      = 0u;

    if (prefer_fd >= 0) {
        (void)send_frame_fd(prefer_fd, DIJUN_MSG_ASYNC_EVT, DIJUN_FP_OP_TOUCH_EVENT, 0u, 0, &ev, sizeof(ev));
    }
    if (b->op.active && b->op.owner_fd >= 0 && b->op.owner_fd != prefer_fd) {
        (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, DIJUN_FP_OP_TOUCH_EVENT, 0u, 0, &ev, sizeof(ev));
    }
}

static void check_long_press_timer_locked(struct dijun_fp_bridge *b)
{
    if (!b->finger_down || b->long_press_emitted || b->press_uses_synthetic_ts) {
        return;
    }
    uint64_t now = mono_ms_now();
    if (now >= b->press_down_ms) {
        uint64_t dur = now - b->press_down_ms;
        if (dur >= (uint64_t)b->long_press_threshold_ms) {
            emit_long_press_wheel_locked(b, -1, (uint32_t)dur);
        }
    }
}

/* Deferred HAL calls executed OUTSIDE b->mu so synchronous/async HAL callbacks can acquire b->mu cleanly */
enum deferred_hal_action {
    DEF_HAL_NONE = 0,
    DEF_HAL_ENROLL,
    DEF_HAL_AUTH,
    DEF_HAL_CANCEL,
    DEF_HAL_REMOVE,
    DEF_HAL_RESET_LOCKOUT,
    DEF_HAL_PTR_DOWN,
    DEF_HAL_PTR_UP,
};

struct deferred_hal_call {
    enum deferred_hal_action act;
    bool     auto_reset_lockout;
    bool     replay_ptr_down;
    uint32_t uid;
    uint64_t chal_or_op;
    uint64_t sched_id;
    uint8_t  key[32];
    uint32_t fids[8];
    uint32_t fid_cnt;
    int32_t  px;
    int32_t  py;
    uint32_t minor;
    uint32_t major;
};

static void execute_deferred_hal(struct dijun_fp_bridge *b, const struct deferred_hal_call *d)
{
    if (!b || !b->hal || d->act == DEF_HAL_NONE) {
        return;
    }
    switch (d->act) {
    case DEF_HAL_ENROLL: {
        int hrc = dijun_goodix_hal_enroll(b->hal, d->uid, d->chal_or_op, d->key);
        if (hrc != 0) {
            pthread_mutex_lock(&b->mu);
            if (b->op.active && b->op.schedule_id == d->sched_id) {
                emit_enroll_reject_locked(b, b->op.owner_fd, b->op.schedule_id, "hal_enroll_err");
                memset(&b->op, 0, sizeof(b->op));
            }
            pthread_mutex_unlock(&b->mu);
        }
        break;
    }
    case DEF_HAL_AUTH: {
        /* FP-BUG-02: When 30s timed lockout has expired locally, clear hardware TA lockout via resetLockout(hat) */
        if (d->auto_reset_lockout) {
            if (dijun_goodix_hal_reset_lockout(b->hal, d->uid, d->key) == 0) {
                pthread_mutex_lock(&b->mu);
                b->hw_lockout_dirty = false;
                pthread_mutex_unlock(&b->mu);
            }
        }
        int hrc = dijun_goodix_hal_authenticate(b->hal, d->uid, d->chal_or_op);
        if (hrc != 0) {
            pthread_mutex_lock(&b->mu);
            if (b->op.active && b->op.schedule_id == d->sched_id) {
                emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                        d->uid, false, "hal_auth_err");
                memset(&b->op, 0, sizeof(b->op));
            }
            pthread_mutex_unlock(&b->mu);
        } else if (d->replay_ptr_down) {
            /* FP-BUG-03: Screen-off blind press arrived shortly before SceneBoard scheduled Authenticate;
             * immediately replay onPointerDown so a single press wakes and unlocks seamlessly. */
            (void)dijun_goodix_hal_pointer_down(b->hal, d->px, d->py, d->minor, d->major);
        }
        break;
    }
    case DEF_HAL_CANCEL:
        (void)dijun_goodix_hal_cancel(b->hal);
        (void)dijun_goodix_hal_revoke_challenge(b->hal);
        break;
    case DEF_HAL_REMOVE:
        (void)dijun_goodix_hal_remove(b->hal, d->fids, d->fid_cnt);
        break;
    case DEF_HAL_RESET_LOCKOUT:
        if (dijun_goodix_hal_reset_lockout(b->hal, d->uid, d->key) == 0) {
            pthread_mutex_lock(&b->mu);
            b->hw_lockout_dirty = false;
            pthread_mutex_unlock(&b->mu);
        }
        break;
    case DEF_HAL_PTR_DOWN:
        (void)dijun_goodix_hal_pointer_down(b->hal, d->px, d->py, d->minor, d->major);
        break;
    case DEF_HAL_PTR_UP:
        (void)dijun_goodix_hal_pointer_up(b->hal);
        break;
    default:
        break;
    }
}

static void handle_client_req(struct dijun_fp_bridge *b, int cfd,
                              const struct dijun_sc_hdr *hdr,
                              const uint8_t *req, uint32_t req_len)
{
    uint8_t resp[512];
    uint32_t rlen = 0u;
    int32_t rc = 0;
    struct deferred_hal_call def;
    memset(&def, 0, sizeof(def));

    if (hdr->opcode == DIJUN_FP_OP_GET_EXECUTOR_INFO ||
        hdr->opcode == DIJUN_FP_OP_GET_HW_STATUS ||
        hdr->opcode == DIJUN_FP_OP_ENROLL_START ||
        hdr->opcode == DIJUN_FP_OP_AUTHENTICATE ||
        hdr->opcode == DIJUN_FP_OP_IDENTIFY) {
        reprobe_hardware_backends_if_needed(b, true);
    }

    pthread_mutex_lock(&b->mu);
    refresh_lockout_locked(b);

    switch (hdr->opcode) {
    case DIJUN_FP_OP_GET_EXECUTOR_INFO: {
        struct dijun_fp_info_resp inf;
        memset(&inf, 0, sizeof(inf));
        inf.sensor_id        = 1u;
        inf.ultrasonic_flag  = 1u;
        inf.executor_matcher = 0x0101u;
        inf.max_template_acl = DIJUN_MAX_FP_TEMPLATES;
        inf.executor_role    = 3;
        inf.auth_type        = 4;
        inf.esl              = 3; /* ESL3 unlocks ATL4 (40000) */
        memcpy(inf.public_key, b->pub_key, 32u);
        snprintf(inf.sensor_info, sizeof(inf.sensor_info), "%s", b->sensor_info_json);
        memcpy(resp, &inf, sizeof(inf));
        rlen = (uint32_t)sizeof(inf);
        break;
    }

    case DIJUN_FP_OP_GET_HW_STATUS: {
        struct dijun_fp_hw_status_resp st;
        memset(&st, 0, sizeof(st));
        st.mfp_aidl_ready          = b->mfp_aidl_ready;
        st.mi_fp_dev_ready         = b->mi_fp_dev_ready;
        st.netlink_ready           = b->netlink_ready;
        st.fingerdown_sysfs_ready  = b->fingerdown_sysfs_ready;
        uint32_t ecnt = 0u;
        for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
            if (b->tmpls[i].valid && b->tmpls[i].hw_fid != 0u) ecnt++;
        }
        st.enrolled_count           = ecnt;
        st.netlink_irq_count        = b->netlink_irq_count;
        st.long_press_threshold_ms  = b->long_press_threshold_ms;
        st.long_press_trigger_count = b->wheel_trigger_count;
        st.oled_hbm_spot_requested  = 0u;
        st.fw_info_byte             = b->fw_info_byte;
        snprintf(st.build_tag, sizeof(st.build_tag), "%s", DIJUN_FP_BRIDGE_BUILD_TAG);
        memcpy(resp, &st, sizeof(st));
        rlen = (uint32_t)sizeof(st);
        break;
    }

    case DIJUN_FP_OP_GET_PROPERTY: {
        struct dijun_fp_prop_resp pr;
        memset(&pr, 0, sizeof(pr));
        pr.auth_sub_type       = 20000ULL;
        pr.lockout_duration_ms = b->lockout_ms;
        pr.remain_attempts     = b->remain_attempts;
        snprintf(pr.enrollment_progress, sizeof(pr.enrollment_progress), "%s",
                 b->last_enroll_progress[0] == '{' ? b->last_enroll_progress : DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON);
        snprintf(pr.sensor_info, sizeof(pr.sensor_info), "%s", b->sensor_info_json);
        memcpy(resp, &pr, sizeof(pr));
        rlen = (uint32_t)sizeof(pr);
        break;
    }

    case DIJUN_FP_OP_ENROLL_START: {
        if (!req || req_len < sizeof(struct dijun_fp_enroll_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_enroll_req er;
        memcpy(&er, req, sizeof(er));
        /* W43 P0-1: Reject synthetic non-zero sample_id OR missing real hardware HAL */
        if (er.finger_sample_id != 0ULL) {
            emit_enroll_reject_locked(b, cfd, er.schedule_id, "synthetic_sample_forbidden");
            break;
        }
        memset(&b->op, 0, sizeof(b->op));
        b->op.active      = true;
        b->op.owner_fd    = cfd;
        b->op.op_kind     = DIJUN_FP_OP_ENROLL_START;
        b->op.schedule_id = er.schedule_id;
        b->op.challenge   = er.challenge;
        b->op.user_id     = er.user_id ? er.user_id : 100u;
        b->op.total_steps = er.total_steps ? er.total_steps : 4u;

        if (b->mfp_aidl_ready != 0u) {
            def.act        = DEF_HAL_ENROLL;
            def.uid        = b->op.user_id;
            def.chal_or_op = er.challenge;
            def.sched_id   = er.schedule_id;
            memcpy(def.key, b->hmac_key, 32u);
        } else {
            /* Fail-Closed: no real Goodix HAL/TA -> immediately reject fake enrollment */
            emit_enroll_reject_locked(b, cfd, er.schedule_id, "no_real_hal_failclosed");
            memset(&b->op, 0, sizeof(b->op));
        }
        break;
    }

    case DIJUN_FP_OP_AUTHENTICATE:
    case DIJUN_FP_OP_IDENTIFY: {
        if (!req || req_len < sizeof(struct dijun_fp_auth_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_auth_req ar;
        memcpy(&ar, req, sizeof(ar));
        uint32_t tcnt = (hdr->opcode == DIJUN_FP_OP_IDENTIFY) ? 0u : ar.template_count;

        /* W43 P0-1: Synthetic sample_id != 0ULL is strictly forbidden and immediately rejected! */
        if (ar.finger_sample_id != 0ULL) {
            emit_auth_reject_locked(b, cfd, hdr->opcode, ar.schedule_id, 100u, true, "synthetic_sample_forbidden");
            break;
        }
        if (b->templates_locked || b->remain_attempts <= 0 || b->lockout_ms > 0) {
            emit_auth_reject_locked(b, cfd, hdr->opcode, ar.schedule_id, 100u, false, "already_locked");
            break;
        }

        memset(&b->op, 0, sizeof(b->op));
        b->op.active         = true;
        b->op.owner_fd       = cfd;
        b->op.op_kind        = hdr->opcode;
        b->op.schedule_id    = ar.schedule_id;
        b->op.challenge      = ar.challenge;
        b->op.template_count = tcnt > 8u ? 8u : tcnt;
        memcpy(b->op.template_ids, ar.template_ids, sizeof(b->op.template_ids));
        uint32_t hint_uid    = (ar.end_after_first_fail >> 16) & 0xFFFFu;
        b->op.user_id        = hint_uid;
        b->op.user_id        = resolve_op_uid_locked(b);

        if (b->mfp_aidl_ready != 0u) {
            def.act                = DEF_HAL_AUTH;
            def.auto_reset_lockout = b->hw_lockout_dirty;
            def.uid                = b->op.user_id;
            def.chal_or_op         = ar.challenge;
            def.sched_id           = ar.schedule_id;
            memcpy(def.key, b->hmac_key, 32u);
            uint64_t now_auth_ms = mono_ms_now();
            if (b->finger_down && now_auth_ms >= b->press_down_ms &&
                (now_auth_ms - b->press_down_ms) <= 450ULL) {
                def.replay_ptr_down = true;
                def.px              = b->last_touch_x;
                def.py              = b->last_touch_y;
                def.minor           = b->last_touch_minor ? b->last_touch_minor : 64u;
                def.major           = b->last_touch_major ? b->last_touch_major : 64u;
            }
        }
        /* Note: if mfp_aidl_ready == 0, op stays armed silently until either Cancel() arrives
         * (e.g., user enters 6-digit PIN!) OR a touch arrives (which triggers Fail-Closed reject). */
        break;
    }

    case DIJUN_FP_OP_CANCEL: {
        if (!req || req_len < sizeof(struct dijun_fp_cancel_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_cancel_req cr;
        memcpy(&cr, req, sizeof(cr));
        if (b->op.active && (cr.schedule_id == 0ULL || b->op.schedule_id == cr.schedule_id)) {
            struct dijun_fp_async_evt ev;
            memset(&ev, 0, sizeof(ev));
            ev.evt_kind           = DIJUN_FP_EVT_RESULT;
            ev.result_or_tip_code = 2;
            ev.schedule_id        = b->op.schedule_id;
            ev.remain_attempts    = b->remain_attempts;
            ev.oled_hbm_spot      = 0u;
            (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, b->op.op_kind, 0u, 0, &ev, sizeof(ev));
            memset(&b->op, 0, sizeof(b->op));
            if (b->mfp_aidl_ready != 0u) {
                def.act = DEF_HAL_CANCEL;
            }
        }
        break;
    }

    case DIJUN_FP_OP_DELETE: {
        if (!req || req_len < sizeof(struct dijun_fp_delete_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_delete_req dr;
        memcpy(&dr, req, sizeof(dr));
        for (uint32_t k = 0; k < dr.template_count && k < 8u; ++k) {
            for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                if (b->tmpls[i].valid && b->tmpls[i].template_id == dr.template_ids[k]) {
                    if (b->tmpls[i].hw_fid != 0u && def.fid_cnt < 8u) {
                        def.fids[def.fid_cnt++] = b->tmpls[i].hw_fid;
                    }
                    wipe_bytes(&b->tmpls[i], sizeof(b->tmpls[i]));
                }
            }
        }
        save_state_locked(b);
        if (def.fid_cnt > 0u && b->mfp_aidl_ready != 0u) {
            def.act = DEF_HAL_REMOVE;
        }
        break;
    }

    case DIJUN_FP_OP_SET_CACHED_TMPLS:
        break;

    case DIJUN_FP_OP_SCREEN_COMMAND: {
        if (!req || req_len < sizeof(struct dijun_fp_screen_cmd_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_screen_cmd_req sc;
        memcpy(&sc, req, sizeof(sc));
        if (sc.command_id == DIJUN_FP_CMD_SCREEN_ON) {
            b->screen_state = 1;
        } else if (sc.command_id == DIJUN_FP_CMD_SCREEN_OFF) {
            b->screen_state = 0;
        } else if (sc.command_id == DIJUN_FP_CMD_LOCK_TEMPLATE) {
            b->templates_locked = 1u;
            save_state_locked(b);
        } else if (sc.command_id == DIJUN_FP_CMD_UNLOCK_TEMPLATE) {
            b->templates_locked = 0u;
            b->remain_attempts  = 5;
            b->lockout_ms       = 0;
            b->lockout_until_ms = 0ULL;
            save_state_locked(b);
            if (b->mfp_aidl_ready != 0u) {
                def.act = DEF_HAL_RESET_LOCKOUT;
                def.uid = 100u;
                memcpy(def.key, b->hmac_key, 32u);
            }
        } else if (sc.command_id == DIJUN_FP_CMD_BLIND_MODE_ON) {
            b->blind_mode_override = 1;
            bridge_diag_log(b, "blind_mode_override=1");
        } else if (sc.command_id == DIJUN_FP_CMD_BLIND_MODE_OFF) {
            b->blind_mode_override = 0;
            bridge_diag_log(b, "blind_mode_override=0");
        } else if (sc.command_id == DIJUN_FP_CMD_SIM_FINGER_SAMPLE) {
            /* W43 SECURITY HARDENING: SIM_FINGER_SAMPLE is permanently disabled & Fail-Closed! */
            if (b->op.active) {
                if (b->op.op_kind == DIJUN_FP_OP_ENROLL_START) {
                    emit_enroll_reject_locked(b, b->op.owner_fd, b->op.schedule_id, "sim_sample_disabled");
                } else {
                    emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                            resolve_op_uid_locked(b), true, "sim_sample_disabled");
                }
                memset(&b->op, 0, sizeof(b->op));
            }
        }

        struct dijun_fp_screen_cmd_resp sr;
        memset(&sr, 0, sizeof(sr));
        sr.screen_state            = b->screen_state;
        sr.oled_hbm_spot_requested = 0u;
        sr.templates_locked        = b->templates_locked;
        sr.netlink_forwarded       = b->netlink_ready;
        memcpy(resp, &sr, sizeof(sr));
        rlen = (uint32_t)sizeof(sr);
        break;
    }

    case DIJUN_FP_OP_TOUCH_EVENT: {
        if (!req || req_len < sizeof(struct dijun_fp_touch_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_touch_req tr;
        memcpy(&tr, req, sizeof(tr));
        uint64_t ts = tr.event_mono_ms ? tr.event_mono_ms : mono_ms_now();

        struct dijun_fp_touch_resp tresp;
        memset(&tresp, 0, sizeof(tresp));
        tresp.oled_hbm_spot = 0u;

        if (tr.is_down) {
            /* Dual-mode screen-off power-save / low-battery (< 15% SOC) guard:
             * When screen is OFF (BRI=0) and effective blind_unlock is 0, completely
             * suppress ultrasonic touch scan so zero power is drawn until screen-on. */
            if (b->screen_state == 0 && tr.finger_sample_id == 0ULL) {
                struct dijun_fp_mode_state mst;
                if (!is_blind_unlock_effective_locked(b, &mst)) {
                    bridge_diag_log(b, "screen_off_powersave_suppressed cfg=%d soc=%d cutoff=%d",
                                    mst.configured_blind_unlock, mst.battery_soc_pct, mst.low_bat_cutoff_pct);
                    tresp.finger_is_down      = 0u;
                    tresp.active_op_completed = 0u;
                    tresp.matched_template_id = 0ULL;
                    tresp.wheel_trigger_count = b->wheel_trigger_count;
                    memcpy(resp, &tresp, sizeof(tresp));
                    rlen = (uint32_t)sizeof(tresp);
                    break;
                }
            }

            /* Fast liveness check before forwarding touch to real HAL */
            if (b->mfp_aidl_ready != 0u && b->hal && !dijun_goodix_hal_is_alive(b->hal)) {
                b->mfp_aidl_ready = 0u;
                bridge_diag_log(b, "hal_dead_detected_on_touch -> failclosed_pin_fallback");
            }

            bool was_down              = b->finger_down;
            b->finger_down             = true;
            b->long_press_emitted      = false;
            b->press_uses_synthetic_ts = (tr.event_mono_ms != 0ULL);
            b->press_down_ms           = ts;
            b->last_touch_x            = tr.pos_x;
            b->last_touch_y            = tr.pos_y;
            b->last_touch_minor        = tr.minor_axis ? tr.minor_axis : 64u;
            b->last_touch_major        = tr.major_axis ? tr.major_axis : 64u;
            tresp.finger_is_down       = 1u;

            if (tr.finger_sample_id != 0ULL) {
                /* Attempt to smuggle non-zero sample_id inside touch event -> immediate reject! */
                if (b->op.active) {
                    if (b->op.op_kind == DIJUN_FP_OP_ENROLL_START) {
                        emit_enroll_reject_locked(b, b->op.owner_fd, b->op.schedule_id, "touch_nonzero_sample_forbidden");
                    } else {
                        emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                                resolve_op_uid_locked(b), true, "touch_nonzero_sample_forbidden");
                    }
                    memset(&b->op, 0, sizeof(b->op));
                    tresp.active_op_completed = 1u;
                }
            } else if (!was_down) {
                if (b->mfp_aidl_ready != 0u) {
                    /* Forward spatial touch coordinates to real Goodix HAL to trigger ultrasonic capture.
                     * Bridge NEVER unlocks here; unlock happens ONLY if MiTEE TA fires AUTH_SUCCEEDED! */
                    def.act   = DEF_HAL_PTR_DOWN;
                    def.px    = tr.pos_x;
                    def.py    = tr.pos_y;
                    def.minor = tr.minor_axis;
                    def.major = tr.major_axis;
                } else if (b->op.active) {
                    /* W43 FAIL-CLOSED: Real Goodix HAL is offline -> NEVER fake match on 0ULL!
                     * Explicitly reject so user cannot bypass lockscreen with any finger! */
                    if (b->op.op_kind == DIJUN_FP_OP_ENROLL_START) {
                        emit_enroll_reject_locked(b, b->op.owner_fd, b->op.schedule_id, "touch_no_real_hal_failclosed");
                    } else {
                        emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                                resolve_op_uid_locked(b), true, "touch_no_real_hal_failclosed");
                    }
                    memset(&b->op, 0, sizeof(b->op));
                    tresp.active_op_completed = 1u;
                }
            }
        } else {
            uint32_t dur = 0u;
            if (b->finger_down && ts >= b->press_down_ms) {
                dur = (uint32_t)(ts - b->press_down_ms);
            }
            tresp.press_duration_ms = dur;
        if (b->finger_down && b->cfg.enable_long_press_wheel && dur >= b->long_press_threshold_ms) {
            emit_long_press_wheel_locked(b, cfd, dur);
            tresp.long_press_triggered = 1u;
        }
            b->finger_down        = false;
            b->long_press_emitted = false;
            tresp.finger_is_down  = 0u;
            if (b->mfp_aidl_ready != 0u) {
                def.act = DEF_HAL_PTR_UP;
            }
        }
        tresp.matched_template_id = 0ULL; /* Never leak/report match on raw touch response */
        tresp.wheel_trigger_count = b->wheel_trigger_count;
        memcpy(resp, &tresp, sizeof(tresp));
        rlen = (uint32_t)sizeof(tresp);
        break;
    }

    default:
        rc = -ENOTSUP;
        break;
    }

    pthread_mutex_unlock(&b->mu);

    /* Send synchronous RPC acknowledgement FIRST before triggering HAL actions that may
     * synchronously fire async callbacks on the same socket! */
    (void)send_frame_fd(cfd, DIJUN_MSG_RESP, hdr->opcode, hdr->req_id, rc,
                        rlen > 0u ? resp : NULL, rlen);

    if (def.act != DEF_HAL_NONE) {
        execute_deferred_hal(b, &def);
        wipe_bytes(def.key, sizeof(def.key));
    }
}

static bool peer_uid_allowed(const struct dijun_fp_bridge *b, int cfd)
{
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        return false;
    }
    if (cred.uid == DIJUN_UID_ROOT ||
        cred.uid == DIJUN_UID_USERIAM ||
        cred.uid == DIJUN_UID_USER_AUTH_HOST ||
        cred.uid == DIJUN_UID_PIN_AUTH_HOST ||
        cred.uid == DIJUN_UID_FP_AUTH_HOST ||
        cred.uid == DIJUN_UID_HUKS_SERVICE ||
        (b->cfg.allow_self_uid && cred.uid == geteuid())) {
        return true;
    }
    return false;
}

static void poll_sysfs_fingerdown_locked(struct dijun_fp_bridge *b)
{
    if (!b->fingerdown_sysfs_ready || b->cfg.test_hal_ops) {
        return;
    }
    int fd = open(b->fingerdown_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    char ch = '0';
    ssize_t r = read(fd, &ch, 1);
    close(fd);
    if (r <= 0) {
        return;
    }
    int state = (ch == '1') ? 1 : 0;
    if (state != b->last_sysfs_fingerdown) {
        b->last_sysfs_fingerdown = state;
        uint64_t now = mono_ms_now();
        if (state == 1) {
            b->finger_down        = true;
            b->long_press_emitted = false;
            b->press_down_ms      = now;
            /* W43: sysfs fingerdown NEVER performs software match; if no real HAL is online,
             * strictly Fail-Closed reject active auth! */
            if (b->mfp_aidl_ready == 0u && b->op.active) {
                if (b->op.op_kind == DIJUN_FP_OP_ENROLL_START) {
                    emit_enroll_reject_locked(b, b->op.owner_fd, b->op.schedule_id, "sysfs_no_real_hal");
                } else {
                    emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                            resolve_op_uid_locked(b), true, "sysfs_no_real_hal");
                }
                memset(&b->op, 0, sizeof(b->op));
            }
        } else if (b->finger_down) {
            uint32_t dur = (now >= b->press_down_ms) ? (uint32_t)(now - b->press_down_ms) : 0u;
            if (dur >= b->long_press_threshold_ms) {
                emit_long_press_wheel_locked(b, -1, dur);
            }
            b->finger_down        = false;
            b->long_press_emitted = false;
        }
    }
}

static void *bridge_event_loop(void *raw)
{
    struct dijun_fp_bridge *b = (struct dijun_fp_bridge *)raw;

    for (;;) {
        pthread_mutex_lock(&b->mu);
        bool stop = b->stop_flag;
        bool has_active_op = b->op.active;
        /* < 50ms fast dead-daemon detection (kill -9 mfp-daemon -> immediate safe PIN fallback) */
        if (!stop && b->mfp_aidl_ready != 0u && b->hal && !dijun_goodix_hal_is_alive(b->hal)) {
            b->mfp_aidl_ready = 0u;
            if (b->op.active) {
                if (b->op.op_kind == DIJUN_FP_OP_ENROLL_START) {
                    emit_enroll_reject_locked(b, b->op.owner_fd, b->op.schedule_id, "mfp_daemon_died_pin_fallback");
                } else {
                    emit_auth_reject_locked(b, b->op.owner_fd, b->op.op_kind, b->op.schedule_id,
                                            resolve_op_uid_locked(b), false, "mfp_daemon_died_pin_fallback");
                }
                memset(&b->op, 0, sizeof(b->op));
                has_active_op = false;
            } else {
                bridge_diag_log(b, "mfp_daemon_died_idle -> hal_ready_mask=0");
            }
        }
        check_long_press_timer_locked(b);
        poll_sysfs_fingerdown_locked(b);
        pthread_mutex_unlock(&b->mu);
        if (stop) {
            break;
        }
        reprobe_hardware_backends_if_needed(b, false);

        struct pollfd pfds[3 + DIJUN_FP_MAX_CLIENTS];
        int nfds = 0;
        pfds[nfds].fd = b->wake_pipe[0]; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        pfds[nfds].fd = b->listen_fd;    pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        int nl_idx = -1;
        if (b->nl_fd >= 0) {
            nl_idx = nfds;
            pfds[nfds].fd = b->nl_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        int cli_base = nfds;
        int cli_map[DIJUN_FP_MAX_CLIENTS];
        for (int i = 0; i < DIJUN_FP_MAX_CLIENTS; ++i) {
            if (b->client_fds[i] >= 0) {
                cli_map[nfds - cli_base] = i;
                pfds[nfds].fd = b->client_fds[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        int poll_ms = has_active_op ? 15 : 50;
        int prc = poll(pfds, (nfds_t)nfds, poll_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) {
            continue;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            uint8_t drain[32];
            while (read(b->wake_pipe[0], drain, sizeof(drain)) > 0) {}
        }

        if (nl_idx >= 0 && (pfds[nl_idx].revents & POLLIN) != 0) {
            uint8_t nlbuf[256];
            ssize_t nr = recv(b->nl_fd, nlbuf, sizeof(nlbuf), MSG_DONTWAIT);
            if (nr > 0) {
                pthread_mutex_lock(&b->mu);
                b->netlink_irq_count++;
                /* W43: Netlink IRQ is telemetry ONLY; NEVER advances enroll or unlocks auth! */
                pthread_mutex_unlock(&b->mu);
            }
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            int cfd = accept4(b->listen_fd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) {
                if (!peer_uid_allowed(b, cfd)) {
                    close(cfd);
                } else {
                    bool placed = false;
                    for (int i = 0; i < DIJUN_FP_MAX_CLIENTS; ++i) {
                        if (b->client_fds[i] < 0) {
                            b->client_fds[i] = cfd;
                            placed = true;
                            break;
                        }
                    }
                    if (!placed) {
                        close(cfd);
                    }
                }
            }
        }

        for (int k = cli_base; k < nfds; ++k) {
            if (pfds[k].revents == 0) continue;
            int slot = cli_map[k - cli_base];
            int cfd = b->client_fds[slot];
            if (cfd < 0) continue;

            struct dijun_sc_hdr hdr;
            uint8_t payload[2048];
            struct iovec iov[2];
            iov[0].iov_base = &hdr;
            iov[0].iov_len  = sizeof(hdr);
            iov[1].iov_base = payload;
            iov[1].iov_len  = sizeof(payload);
            struct msghdr msg;
            memset(&msg, 0, sizeof(msg));
            msg.msg_iov    = iov;
            msg.msg_iovlen = 2;

            ssize_t r = recvmsg(cfd, &msg, MSG_CMSG_CLOEXEC);
            if (r <= 0) {
                bool need_hal_cancel = false;
                bool need_hal_revoke = false;
                pthread_mutex_lock(&b->mu);
                if (b->op.active && b->op.owner_fd == cfd) {
                    need_hal_revoke = (b->op.op_kind == DIJUN_FP_OP_ENROLL_START);
                    memset(&b->op, 0, sizeof(b->op));
                    need_hal_cancel = (b->mfp_aidl_ready != 0u);
                }
                pthread_mutex_unlock(&b->mu);
                if (need_hal_cancel && b->hal) {
                    (void)dijun_goodix_hal_cancel(b->hal);
                    if (need_hal_revoke) {
                        (void)dijun_goodix_hal_revoke_challenge(b->hal);
                    }
                }
                close(cfd);
                b->client_fds[slot] = -1;
                continue;
            }
            if ((size_t)r < sizeof(hdr) || hdr.magic != DIJUN_SC_MAGIC ||
                hdr.version != DIJUN_SC_VERSION ||
                hdr.payload_len > (uint32_t)((size_t)r - sizeof(hdr))) {
                (void)send_frame_fd(cfd, DIJUN_MSG_RESP, 0u, 0u, -EPROTO, NULL, 0u);
                continue;
            }
            handle_client_req(b, cfd, &hdr, payload, hdr.payload_len);
        }
    }

    for (int i = 0; i < DIJUN_FP_MAX_CLIENTS; ++i) {
        if (b->client_fds[i] >= 0) {
            close(b->client_fds[i]);
            b->client_fds[i] = -1;
        }
    }
    return NULL;
}

struct dijun_fp_bridge *dijun_fp_bridge_create(const struct dijun_fp_bridge_cfg *cfg)
{
    if (!cfg) {
        return NULL;
    }
    struct dijun_fp_bridge *b = (struct dijun_fp_bridge *)calloc(1, sizeof(*b));
    if (!b) {
        return NULL;
    }
    b->cfg          = *cfg;
    b->listen_fd    = -1;
    b->wake_pipe[0] = -1;
    b->wake_pipe[1] = -1;
    b->fp_dev_fd    = -1;
    b->nl_fd        = -1;
    for (int i = 0; i < DIJUN_FP_MAX_CLIENTS; ++i) {
        b->client_fds[i] = -1;
    }
    pthread_mutex_init(&b->mu, NULL);

    const char *sdir  = (cfg->sock_dir && cfg->sock_dir[0]) ? cfg->sock_dir : DIJUN_SC_SOCK_DIR;
    const char *sname = (cfg->sock_name && cfg->sock_name[0]) ? cfg->sock_name : DIJUN_FP_SOCK_NAME;
    snprintf(b->sock_path, sizeof(b->sock_path), "%s/%s", sdir, sname);
    if (cfg->state_dir && cfg->state_dir[0]) {
        snprintf(b->state_dir, sizeof(b->state_dir), "%s", cfg->state_dir);
    }
    snprintf(b->fp_dev_path, sizeof(b->fp_dev_path), "%s",
             (cfg->xiaomi_fp_dev && cfg->xiaomi_fp_dev[0]) ? cfg->xiaomi_fp_dev : "/dev/xiaomi-fp");
    snprintf(b->fingerdown_path, sizeof(b->fingerdown_path), "%s",
             (cfg->fingerdown_sysfs && cfg->fingerdown_sysfs[0])
                 ? cfg->fingerdown_sysfs
                 : "/sys/class/xiaomi_fp/xiaomi-fp/device/fingerdown");

    snprintf(b->fp_mode_conf_path, sizeof(b->fp_mode_conf_path), "%s",
             (cfg->fp_mode_conf_path && cfg->fp_mode_conf_path[0])
                 ? cfg->fp_mode_conf_path
                 : DIJUN_FP_MODE_CONF_DEFAULT);
    snprintf(b->battery_cap_path, sizeof(b->battery_cap_path), "%s",
             (cfg->battery_cap_path && cfg->battery_cap_path[0])
                 ? cfg->battery_cap_path
                 : DIJUN_FP_BAT_CAPACITY_DEFAULT);
    b->low_bat_cutoff_pct = (cfg->low_bat_cutoff_pct > 0 && cfg->low_bat_cutoff_pct <= 80)
                            ? cfg->low_bat_cutoff_pct
                            : DIJUN_FP_LOW_BAT_CUTOFF_PCT;
    b->blind_mode_override = -1;

    int32_t y_permil = (cfg->sensor_y_permil_override >= 700 && cfg->sensor_y_permil_override <= 960)
                       ? cfg->sensor_y_permil_override
                       : DIJUN_FP_SENSOR_CENTER_Y_PERMIL;
    const char *touch_loc = (y_permil >= 880) ? "underScreenSensorLow" : "underScreenSensorHigh";
    snprintf(b->sensor_info_json, sizeof(b->sensor_info_json),
             "{\"sensorType\":\"UNDER_SCREEN_SENSOR\",\"udSensorCenterXInThousandth\":%d,"
             "\"udSensorCenterYInThousandth\":%d,\"udSensorRadiusInPx\":%d,"
             "\"udSensorInTouchLocation\":\"%s\"}",
             DIJUN_FP_SENSOR_CENTER_X_PERMIL, y_permil, DIJUN_FP_PHYS_SENSOR_RADIUS_PX, touch_loc);

    b->long_press_threshold_ms = cfg->long_press_ms ? cfg->long_press_ms : DIJUN_FP_LONG_PRESS_DEFAULT_MS;
    b->reprobe_cooldown_ms     = 2000u;
    const char *rp_env = getenv("DIJUN_FP_REPROBE_COOLDOWN_MS");
    if (rp_env && rp_env[0]) {
        unsigned long rp_v = strtoul(rp_env, NULL, 10);
        if (rp_v >= 10UL && rp_v <= 60000UL) {
            b->reprobe_cooldown_ms = (uint32_t)rp_v;
        }
    }
    b->next_fp_tid     = 0x4758555300000001ULL;
    b->remain_attempts = 5;
    b->screen_state    = 1;
    snprintf(b->last_enroll_progress, sizeof(b->last_enroll_progress), "%s", DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON);

    pthread_mutex_lock(&b->mu);
    if (!load_state_locked(b)) {
        (void)dijun_fill_random(b->hmac_key, sizeof(b->hmac_key));
        (void)dijun_fill_random(b->pub_key, sizeof(b->pub_key));
        save_state_locked(b);
    }
    pthread_mutex_unlock(&b->mu);

    probe_hardware_backends(b);
    return b;
}

int dijun_fp_bridge_start(struct dijun_fp_bridge *b)
{
    if (!b) {
        return -EINVAL;
    }
    if (pipe2(b->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        return -errno;
    }

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        int err = -errno;
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return err;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(b->sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", b->sock_path);
    unlink(b->sock_path);
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 8) != 0) {
        int err = -errno;
        close(fd);
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return err;
    }
    (void)chmod(b->sock_path, 0666);
    b->listen_fd = fd;

    pthread_mutex_lock(&b->mu);
    b->stop_flag = false;
    b->running   = true;
    pthread_mutex_unlock(&b->mu);

    if (pthread_create(&b->loop_th, NULL, bridge_event_loop, b) != 0) {
        pthread_mutex_lock(&b->mu);
        b->running = false;
        pthread_mutex_unlock(&b->mu);
        close(b->listen_fd); b->listen_fd = -1;
        unlink(b->sock_path);
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return -EAGAIN;
    }
    return 0;
}

void dijun_fp_bridge_stop(struct dijun_fp_bridge *b)
{
    if (!b) return;
    pthread_mutex_lock(&b->mu);
    bool was_running = b->running;
    b->stop_flag = true;
    pthread_mutex_unlock(&b->mu);

    if (b->wake_pipe[1] >= 0) {
        uint8_t byte = 1u;
        ssize_t ignored = write(b->wake_pipe[1], &byte, 1u);
        (void)ignored;
    }
    if (was_running) {
        pthread_join(b->loop_th, NULL);
        pthread_mutex_lock(&b->mu);
        b->running = false;
        pthread_mutex_unlock(&b->mu);
    }
    if (b->listen_fd >= 0) {
        close(b->listen_fd);
        b->listen_fd = -1;
        unlink(b->sock_path);
    }
    if (b->wake_pipe[0] >= 0) { close(b->wake_pipe[0]); b->wake_pipe[0] = -1; }
    if (b->wake_pipe[1] >= 0) { close(b->wake_pipe[1]); b->wake_pipe[1] = -1; }
}

void dijun_fp_bridge_destroy(struct dijun_fp_bridge *b)
{
    if (!b) return;
    dijun_fp_bridge_stop(b);
    if (b->hal) {
        dijun_goodix_hal_close(b->hal);
        b->hal = NULL;
    }
    if (b->fp_dev_fd >= 0) { close(b->fp_dev_fd); b->fp_dev_fd = -1; }
    if (b->nl_fd >= 0) { close(b->nl_fd); b->nl_fd = -1; }
    wipe_bytes(b->hmac_key, sizeof(b->hmac_key));
    pthread_mutex_destroy(&b->mu);
    free(b);
}

void dijun_fp_bridge_get_hat_key(struct dijun_fp_bridge *b, uint8_t out32[32])
{
    if (!b || !out32) return;
    pthread_mutex_lock(&b->mu);
    memcpy(out32, b->hmac_key, 32u);
    pthread_mutex_unlock(&b->mu);
}
