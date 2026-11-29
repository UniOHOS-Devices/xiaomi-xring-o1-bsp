/* SPDX-License-Identifier: Apache-2.0
 * dijun_nfc_bridge.c - Bionic Sidecar NXP SN220U Exclusive Hardware Owner
 * (/vendor/bin/dijun_nfc_bridge)
 *
 * Wave 4.9B Hardware Single-Channel & Screen-Off CE Closure:
 *   1. BUG-NFC-3A: Sole persistent owner of /dev/nxp-nci across client reconnects
 *      and concurrent eSE power proxy calls (DIJUN_NFC_MSG_ESE_POWER_CTL).
 *      If kernel nfc_dev_flush() causes read() == 0 while running, treats it as a
 *      spurious wakeup (2ms backoff + continue), NEVER killing hw_rx_thread!
 *   2. LPM Wakeup Retry: write_nci_with_lpm_wakeup retries EREMOTEIO(-121)/ENXIO/EIO
 *      up to 5x (2ms..8ms) matching NXP phTmlNfc autonomous standby wakeup timing.
 *   3. BUG-NFC-3C: Preserves VEN=1 on client disconnect / MIN_CLOSE / DISC_SHUTDOWN /
 *      CLOSE(bShutdown==0), issuing NCI 2.0 CORE_SET_POWER_SUB_STATE_CMD (20 09 01 03)
 *      + passive Listen-only RF_DISCOVER_CMD (21 03 07 03 80 01 81 01 82 01) so
 *      screen-off transit/access card emulation stays alive without active Reader Poll!
 *      VEN=0 is ONLY asserted on explicit CLOSE(bShutdown!=0) or daemon shutdown.
 *   4. Cached sn220u chip detection (zero log storm) + BH13 pure blocking poll(-1).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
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

#include "dijun_nfc_hce_proto.h"
#include "nfc_hce_engine.h"

#define UID_ROOT            0U
#define NFC_BRIDGE_TAG      "w49b-nfc-sn220u-single-owner-20261129"
#define NFC_DIAG_CAP_BYTES  (128 * 1024)
#define NFC_ACCESS_CONF_DEF "/data/vendor/dijun/nfc_access_cards.conf"
#define NFC_MAX_CLIENTS     8U

struct bridge_cfg {
    const char *sock_path;
    const char *dev_path;
    const char *ready_file;
    const char *diag_log;
    const char *metrics_out;
    int mock_mode;
    int once_mode;
    int auto_hce_prediscover;
    uid_t extra_uid;
    int has_extra_uid;
};

static sig_atomic_t g_stop = 0;
static int g_stop_wfd = -1;
static pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_diag_capped = 0;

static pthread_once_t g_chip_once = PTHREAD_ONCE_INIT;
static char g_cached_chip_type[16] = "sn220u";

static void detect_nfc_chip_once(void)
{
    const char *p = getenv("DIJUN_NFC_CHIP_SYSFS");
    if (!p || !p[0]) p = "/sys/nfc/nfc_chip_type";
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char buf[32];
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            for (ssize_t i = 0; i < n; ++i) {
                if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == ' ' || buf[i] == '\t') {
                    buf[i] = '\0';
                    break;
                }
            }
            if (buf[0] != '\0') {
                snprintf(g_cached_chip_type, sizeof(g_cached_chip_type), "%s", buf);
                return;
            }
        }
    }
    snprintf(g_cached_chip_type, sizeof(g_cached_chip_type), "sn220u");
}

static const char *get_cached_nfc_chip_type(void)
{
    (void)pthread_once(&g_chip_once, detect_nfc_chip_once);
    return g_cached_chip_type;
}

static inline int is_stopped(void)
{
    return __atomic_load_n(&g_stop, __ATOMIC_ACQUIRE) != 0;
}

static void nfc_diag_log(const struct bridge_cfg *cfg, const char *fmt, ...)
{
    const char *path = (cfg && cfg->diag_log && cfg->diag_log[0]) ? cfg->diag_log : "/data/vendor/nfc_bridge_diag.log";
    pthread_mutex_lock(&g_diag_mu);
    if (g_diag_capped) {
        pthread_mutex_unlock(&g_diag_mu);
        return;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_size >= NFC_DIAG_CAP_BYTES) {
            static const char cap[] = "[nfc-bridge] capped=1 (128KiB limit reached)\n";
            (void)write(fd, cap, sizeof(cap) - 1U);
            g_diag_capped = 1;
            close(fd);
            pthread_mutex_unlock(&g_diag_mu);
            return;
        }
        struct timespec ts;
        memset(&ts, 0, sizeof(ts));
        (void)clock_gettime(CLOCK_BOOTTIME, &ts);
        char buf[384];
        int pfx = snprintf(buf, sizeof(buf), "[%lld.%06ld] ", (long long)ts.tv_sec, (long)(ts.tv_nsec / 1000L));
        if (pfx < 0) pfx = 0;
        if ((size_t)pfx >= sizeof(buf)) pfx = (int)(sizeof(buf) - 1U);
        va_list ap;
        va_start(ap, fmt);
        int body = vsnprintf(buf + pfx, sizeof(buf) - (size_t)pfx, fmt, ap);
        va_end(ap);
        size_t total = (size_t)pfx + (body > 0 ? (size_t)body : 0U);
        if (total >= sizeof(buf) - 1U) total = sizeof(buf) - 2U;
        buf[total++] = '\n';
        (void)write(fd, buf, total);
        close(fd);
    }
    pthread_mutex_unlock(&g_diag_mu);
}

static void on_sig(int sig)
{
    (void)sig;
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
    if (g_stop_wfd >= 0) {
        uint8_t b = 1U;
        ssize_t w = write(g_stop_wfd, &b, 1U);
        (void)w;
    }
}

static void on_sigusr1(int sig)
{
    (void)sig;
}

static int ensure_parent_dir(const char *path)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", path);
    char *slash = strrchr(tmp, '/');
    if (!slash) return 0;
    *slash = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
    return 0;
}

static int write_full(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_full(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n == 0) return -1;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* NXP SN220U I2C autonomous LPM standby wakeup retry (matches OS4 phTmlNfc) */
static ssize_t write_nci_with_lpm_wakeup(int dfd, const uint8_t *buf, size_t len, int *out_errno)
{
    static const useconds_t kBackoffUs[5] = { 2000U, 3000U, 4000U, 6000U, 8000U };
    if (out_errno) *out_errno = 0;
    for (int attempt = 0; attempt <= 5; ++attempt) {
        ssize_t w = write(dfd, buf, len);
        if (w == (ssize_t)len) {
            if (out_errno) *out_errno = 0;
            return w;
        }
        int err = (w < 0) ? errno : EIO;
        if (out_errno) *out_errno = err;
        if (err == EINTR) {
            if (is_stopped()) return -1;
            continue;
        }
        if ((err == EREMOTEIO || err == ENXIO || err == EIO || err == ETIMEDOUT) && attempt < 5) {
            usleep(kBackoffUs[attempt]);
            continue;
        }
        return -1;
    }
    return -1;
}

struct nfc_hw_owner {
    const struct bridge_cfg *cfg;
    int dev_fd;
    int hw_present;
    int ven_powered;
    int screen_off_lpm;
    int mock_mode;
    int running;
    int rx_exited;
    int rx_started;
    pthread_t rx_tid;
    int nci_cli_fd;
    pthread_mutex_t cli_tx_lock;
    pthread_mutex_t state_lock;
    uint32_t spurious_eof_count;
    struct dijun_nfc_hce_state hce;
};

static int send_pkt_fd(pthread_mutex_t *tx_mu, int cli_fd, uint16_t type,
                       int32_t arg0, uint32_t seq, const void *payload, uint32_t plen)
{
    if (cli_fd < 0) return -1;
    struct dijun_nfc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_NFC_MAGIC;
    hdr.type = type;
    hdr.arg0 = arg0;
    hdr.seq = seq;
    hdr.payload_len = plen;

    if (tx_mu) pthread_mutex_lock(tx_mu);
    int rc = write_full(cli_fd, &hdr, sizeof(hdr));
    if (rc == 0 && plen > 0U && payload) {
        rc = write_full(cli_fd, payload, plen);
    }
    if (tx_mu) pthread_mutex_unlock(tx_mu);
    return rc;
}

static int send_async_to_nci_client(struct nfc_hw_owner *hw, uint16_t type,
                                    const void *payload, uint32_t plen)
{
    pthread_mutex_lock(&hw->cli_tx_lock);
    int cfd = hw->nci_cli_fd;
    int rc = -1;
    if (cfd >= 0) {
        struct dijun_nfc_hdr hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = DIJUN_NFC_MAGIC;
        hdr.type = type;
        hdr.payload_len = plen;
        rc = write_full(cfd, &hdr, sizeof(hdr));
        if (rc == 0 && plen > 0U && payload) {
            rc = write_full(cfd, payload, plen);
        }
    }
    pthread_mutex_unlock(&hw->cli_tx_lock);
    return rc;
}

/* BUG-NFC-3A: If kernel nfc_dev_flush() sets release_read=true and read() returns 0
 * while hw->running == 1, sleep 2ms and retry read() without ever killing hw_rx_thread! */
static int read_exact_hw(int fd, uint8_t *dst, size_t len, struct nfc_hw_owner *hw)
{
    size_t off = 0U;
    while (off < len) {
        if (!__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) || is_stopped()) return -1;
        ssize_t n = read(fd, dst + off, len - off);
        if (n > 0) {
            off += (size_t)n;
        } else if (n == 0) {
            if (!__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) || is_stopped()) return -1;
            __atomic_fetch_add(&hw->spurious_eof_count, 1U, __ATOMIC_RELAXED);
            usleep(2000);
            continue;
        } else {
            int err = errno;
            if (err == EINTR || err == EAGAIN) {
                if (!__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) || is_stopped()) return -1;
                if (err == EAGAIN) usleep(2000);
                continue;
            }
            return -1;
        }
    }
    return 0;
}

static int read_nci_frame_exact(int dfd, uint8_t *frame, size_t cap,
                                size_t *out_len, struct nfc_hw_owner *hw)
{
    if (cap < 3U || !out_len) return -1;
    uint8_t hdr[3] = {0xFFU, 0xFFU, 0xFFU};
    if (read_exact_hw(dfd, hdr, 3U, hw) != 0) return -1;

    for (int skip = 0; skip < 32 && hdr[0] == 0xFFU; ++skip) {
        if (hdr[1] == 0xFFU && hdr[2] == 0xFFU) {
            if (read_exact_hw(dfd, hdr, 3U, hw) != 0) return -1;
        } else if (hdr[1] == 0xFFU) {
            hdr[0] = hdr[2];
            if (read_exact_hw(dfd, hdr + 1U, 2U, hw) != 0) return -1;
        } else {
            hdr[0] = hdr[1];
            hdr[1] = hdr[2];
            if (read_exact_hw(dfd, hdr + 2U, 1U, hw) != 0) return -1;
        }
    }
    if (hdr[0] == 0xFFU) return -1;

    uint32_t plen = (uint32_t)hdr[2];
    if (3U + plen > cap) return -1;
    frame[0] = hdr[0];
    frame[1] = hdr[1];
    frame[2] = hdr[2];
    if (plen > 0U && read_exact_hw(dfd, frame + 3U, plen, hw) != 0) return -1;
    *out_len = 3U + plen;
    return 0;
}

static void emit_async_nci_cb(void *ctx, const uint8_t *frame, uint32_t len)
{
    struct nfc_hw_owner *hw = (struct nfc_hw_owner *)ctx;
    if (!hw || !frame || len == 0U) return;
    (void)send_async_to_nci_client(hw, DIJUN_NFC_MSG_ASYNC_DATA, frame, len);
}

static void *hw_rx_thread(void *arg)
{
    struct nfc_hw_owner *hw = (struct nfc_hw_owner *)arg;
    uint8_t buf[DIJUN_NFC_MAX_PAYLOAD];
    while (__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) && !is_stopped()) {
        int dfd = __atomic_load_n(&hw->dev_fd, __ATOMIC_ACQUIRE);
        if (dfd < 0) break;
        size_t frame_len = 0U;
        if (read_nci_frame_exact(dfd, buf, sizeof(buf), &frame_len, hw) == 0 && frame_len >= 3U) {
            pthread_mutex_lock(&hw->state_lock);
            dijun_hce_observe_rx(&hw->hce, buf, (uint32_t)frame_len);
            uint8_t rf_mode = hw->hce.active_rf_mode;
            pthread_mutex_unlock(&hw->state_lock);

            uint8_t b3 = (frame_len >= 4U) ? buf[3] : 0U;
            nfc_diag_log(hw->cfg, "rx len=%zu hdr=%02x%02x%02x b3=%02x rf_mode=%u",
                         frame_len, buf[0], buf[1], buf[2], b3, (unsigned)rf_mode);
            (void)send_async_to_nci_client(hw, DIJUN_NFC_MSG_ASYNC_DATA, buf, (uint32_t)frame_len);
        } else {
            if (!__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) || is_stopped()) break;
            usleep(5000);
        }
    }
    __atomic_store_n(&hw->rx_exited, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void sn220u_power_reset(int dfd)
{
    if (dfd < 0) return;
    (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_OFF);
    usleep(10000);
    (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_CLK_ON);
    (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_DWL_LOW);
    (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_ON);
    usleep(10000);
    (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_VEN_RESET);
    usleep(15000);
}

/* BUG-NFC-3C: Screen-off / client-detach transition keeps VEN=1 and switches SN220U
 * to NCI 2.0 Power Sub-State 0x03 (Screen-Off Locked) + passive Listen-only A/B/F
 * (stopping active Reader Polling to eliminate pocket false-triggers & standby drain). */
static void enter_screen_off_passive_listen(struct nfc_hw_owner *hw)
{
    if (!hw) return;
    static const uint8_t kDeactIdle[4]     = { 0x21U, 0x06U, 0x01U, 0x00U };
    static const uint8_t kSubStateOff[4]   = { 0x20U, 0x09U, 0x01U, 0x03U };
    static const uint8_t kListenOnlyDisc[10] = {
        0x21U, 0x03U, 0x07U, 0x03U,
        0x80U, 0x01U, /* NFC_A_PASSIVE_LISTEN */
        0x81U, 0x01U, /* NFC_B_PASSIVE_LISTEN */
        0x82U, 0x01U  /* NFC_F_PASSIVE_LISTEN */
    };

    pthread_mutex_lock(&hw->state_lock);
    hw->screen_off_lpm = 1;
    if (hw->mock_mode) {
        dijun_hce_observe_tx(&hw->hce, kSubStateOff, sizeof(kSubStateOff));
        dijun_hce_observe_tx(&hw->hce, kListenOnlyDisc, sizeof(kListenOnlyDisc));
    } else if (hw->dev_fd >= 0 && hw->ven_powered) {
        (void)write_nci_with_lpm_wakeup(hw->dev_fd, kDeactIdle, sizeof(kDeactIdle), NULL);
        (void)write_nci_with_lpm_wakeup(hw->dev_fd, kSubStateOff, sizeof(kSubStateOff), NULL);
        (void)write_nci_with_lpm_wakeup(hw->dev_fd, kListenOnlyDisc, sizeof(kListenOnlyDisc), NULL);
        dijun_hce_observe_tx(&hw->hce, kListenOnlyDisc, sizeof(kListenOnlyDisc));
    }
    pthread_mutex_unlock(&hw->state_lock);
    nfc_diag_log(hw->cfg, "screen_off_ce_lpm ven=%d listen_only=1 poll_reader=0", hw->ven_powered);
}

static void shutdown_hw_explicit_off(struct nfc_hw_owner *hw)
{
    if (!hw) return;
    __atomic_store_n(&hw->running, 0, __ATOMIC_RELEASE);
    if (hw->rx_started) {
        for (int i = 0; i < 60 && !__atomic_load_n(&hw->rx_exited, __ATOMIC_ACQUIRE); ++i) {
            pthread_kill(hw->rx_tid, SIGUSR1);
            usleep(5000);
        }
        pthread_join(hw->rx_tid, NULL);
        hw->rx_started = 0;
    }
    if (hw->dev_fd >= 0) {
        (void)ioctl(hw->dev_fd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_OFF);
        close(hw->dev_fd);
        hw->dev_fd = -1;
    }
    hw->ven_powered = 0;
    hw->hw_present = 0;
}

static int ensure_hw_opened(struct nfc_hw_owner *hw, bool full_open)
{
    if (hw->mock_mode) {
        hw->hw_present = 1;
        hw->ven_powered = 1;
        hw->screen_off_lpm = 0;
        return 0;
    }
    bool first_open = false;
    if (hw->dev_fd < 0) {
        int fd = open(hw->cfg->dev_path, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            int open_err = errno;
            hw->hw_present = 0;
            nfc_diag_log(hw->cfg, "open dev=%s failed errno=%d", hw->cfg->dev_path, open_err);
            return -1;
        }
        __atomic_store_n(&hw->dev_fd, fd, __ATOMIC_RELEASE);
        first_open = true;
    }
    hw->hw_present = 1;
    if (first_open || !hw->ven_powered) {
        sn220u_power_reset(hw->dev_fd);
        hw->ven_powered = 1;
    }
    hw->screen_off_lpm = 0;
    if (full_open && !hw->rx_started) {
        __atomic_store_n(&hw->running, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&hw->rx_exited, 0, __ATOMIC_RELEASE);
        if (pthread_create(&hw->rx_tid, NULL, hw_rx_thread, hw) == 0) {
            hw->rx_started = 1;
        }
    }
    return 0;
}

static int check_peer_cred(int cli_fd, const struct bridge_cfg *cfg)
{
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    if (getsockopt(cli_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        return -1;
    }
    if (cred.uid == UID_ROOT || cred.uid == DIJUN_UID_SYSTEM ||
        cred.uid == DIJUN_UID_NFC_HOST || cred.uid == DIJUN_UID_NFC ||
        cred.uid == DIJUN_UID_SE_HOST || cred.uid == DIJUN_UID_SE_SERVICE) {
        return 0;
    }
    if (cfg->has_extra_uid && cred.uid == cfg->extra_uid) {
        return 0;
    }
    return -1;
}

static void apply_hce_prediscover_hw(struct nfc_hw_owner *hw)
{
    if (!hw || hw->mock_mode || hw->dev_fd < 0 || !hw->cfg->auto_hce_prediscover) return;
    uint8_t cmd[256];
    size_t clen = 0U;

    pthread_mutex_lock(&hw->state_lock);
    if (dijun_hce_build_listen_a_config_cmd(&hw->hce, cmd, sizeof(cmd), &clen) == 0 && clen > 0U) {
        (void)write_nci_with_lpm_wakeup(hw->dev_fd, cmd, clen, NULL);
        dijun_hce_observe_tx(&hw->hce, cmd, (uint32_t)clen);
    }
    if (dijun_hce_build_discover_map_cmd(cmd, sizeof(cmd), &clen) == 0 && clen > 0U) {
        (void)write_nci_with_lpm_wakeup(hw->dev_fd, cmd, clen, NULL);
        dijun_hce_observe_tx(&hw->hce, cmd, (uint32_t)clen);
    }
    if (dijun_hce_build_routing_cmd(&hw->hce, cmd, sizeof(cmd), &clen) == 0 && clen > 0U) {
        (void)write_nci_with_lpm_wakeup(hw->dev_fd, cmd, clen, NULL);
        dijun_hce_observe_tx(&hw->hce, cmd, (uint32_t)clen);
    }
    pthread_mutex_unlock(&hw->state_lock);
}

static bool handle_one_client_packet(struct nfc_hw_owner *hw, int cli_fd)
{
    struct dijun_nfc_hdr hdr;
    uint8_t payload[DIJUN_NFC_MAX_PAYLOAD];
    if (read_full(cli_fd, &hdr, sizeof(hdr)) != 0) return false;
    if (hdr.magic != DIJUN_NFC_MAGIC || hdr.payload_len > sizeof(payload)) return false;
    if (hdr.payload_len > 0U && read_full(cli_fd, payload, hdr.payload_len) != 0) return false;

    pthread_mutex_t *tx_mu = (cli_fd == hw->nci_cli_fd) ? &hw->cli_tx_lock : NULL;
    int32_t rc = 0;

    switch (hdr.type) {
    case DIJUN_NFC_MSG_PING:
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_OPEN:
    case DIJUN_NFC_MSG_MIN_OPEN:
        pthread_mutex_lock(&hw->cli_tx_lock);
        hw->nci_cli_fd = cli_fd;
        pthread_mutex_unlock(&hw->cli_tx_lock);
        rc = ensure_hw_opened(hw, hdr.type == DIJUN_NFC_MSG_OPEN);
        if (rc == 0) {
            nfc_diag_log(hw->cfg, "open ok chip=%s mock=%d dev=%s ven=1",
                         get_cached_nfc_chip_type(), hw->mock_mode, hw->cfg->dev_path);
        }
        (void)send_pkt_fd(&hw->cli_tx_lock, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_WRITE: {
        uint8_t h0 = (hdr.payload_len >= 1U) ? payload[0] : 0U;
        uint8_t h1 = (hdr.payload_len >= 2U) ? payload[1] : 0U;
        uint8_t h2 = (hdr.payload_len >= 3U) ? payload[2] : 0U;
        /* Track NCI CORE_SET_POWER_SUB_STATE_CMD (20 09 01 <substate>) */
        if (hdr.payload_len >= 4U && h0 == 0x20U && h1 == 0x09U && h2 == 0x01U) {
            uint8_t sub = payload[3];
            hw->screen_off_lpm = (sub == 0x01U || sub == 0x03U) ? 1 : 0;
        }
        if (hw->mock_mode) {
            rc = (hdr.payload_len > 0U) ? 0 : -1;
            (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
            if (rc == 0) {
                pthread_mutex_lock(&hw->state_lock);
                dijun_hce_mock_handle_tx(&hw->hce, payload, hdr.payload_len, emit_async_nci_cb, hw);
                pthread_mutex_unlock(&hw->state_lock);
            }
        } else if (hw->dev_fd >= 0 && hdr.payload_len > 0U) {
            pthread_mutex_lock(&hw->state_lock);
            dijun_hce_observe_tx(&hw->hce, payload, hdr.payload_len);
            pthread_mutex_unlock(&hw->state_lock);
            int werr = 0;
            ssize_t w = write_nci_with_lpm_wakeup(hw->dev_fd, payload, hdr.payload_len, &werr);
            rc = (w == (ssize_t)hdr.payload_len) ? 0 : -1;
            nfc_diag_log(hw->cfg, "tx dev len=%u w=%zd errno=%d hdr=%02x%02x%02x rc=%d",
                         hdr.payload_len, w, werr, h0, h1, h2, rc);
            (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        } else {
            rc = -1;
            (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        }
        break;
    }

    case DIJUN_NFC_MSG_SET_HCE_CONFIG: {
        if (hdr.payload_len >= 6U) {
            uint8_t sel = payload[0];
            uint8_t ulen = payload[1];
            if ((ulen == 4U || ulen == 7U || ulen == 10U) &&
                (uint32_t)(2U + ulen) <= hdr.payload_len) {
                pthread_mutex_lock(&hw->state_lock);
                hw->hce.la_sel_info = sel;
                hw->hce.uid_len = ulen;
                memcpy(hw->hce.uid, payload + 2U, ulen);
                pthread_mutex_unlock(&hw->state_lock);
                rc = 0;
            } else {
                rc = -1;
            }
        } else {
            rc = -1;
        }
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;
    }

    case DIJUN_NFC_MSG_GET_HCE_STATE: {
        struct dijun_nfc_hce_state_snap snap;
        pthread_mutex_lock(&hw->state_lock);
        dijun_hce_get_snapshot(&hw->hce, &snap);
        pthread_mutex_unlock(&hw->state_lock);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, &snap, (uint32_t)sizeof(snap));
        break;
    }

    case DIJUN_NFC_MSG_ESE_POWER_CTL: {
        /* BUG-NFC-3A: Single-owner execution of DIJUN_NFC_IOCTL_ESE_PWR on persistent dev_fd */
        if (hdr.arg0 < 0 || hdr.arg0 > (int32_t)DIJUN_ESE_RST_PROT_DIS) {
            rc = -1;
        } else if (hw->mock_mode) {
            rc = 0;
        } else {
            if (hw->dev_fd < 0) {
                (void)ensure_hw_opened(hw, false);
            }
            if (hw->dev_fd >= 0) {
                int ir = ioctl(hw->dev_fd, DIJUN_NFC_IOCTL_ESE_PWR, (unsigned long)hdr.arg0);
                rc = (ir >= 0) ? ir : -1;
            } else {
                rc = -1;
            }
        }
        nfc_diag_log(hw->cfg, "ese_pwr_ctl arg=%d mock=%d rc=%d", hdr.arg0, hw->mock_mode, rc);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;
    }

    case DIJUN_NFC_MSG_SELECT_ACCESS_CARD: {
        pthread_mutex_lock(&hw->state_lock);
        if (hdr.payload_len >= 6U) {
            uint8_t sak = payload[0];
            uint8_t ulen = payload[1];
            if ((ulen == 4U || ulen == 7U || ulen == 10U) &&
                (uint32_t)(2U + ulen) <= hdr.payload_len) {
                int slot = dijun_hce_add_access_card(&hw->hce, payload + 2U, ulen, sak, NULL, "quick-card");
                rc = (slot >= 0) ? dijun_hce_select_access_card(&hw->hce, (uint8_t)slot) : -1;
            } else {
                rc = -1;
            }
        } else if (hdr.arg0 >= 0 && hdr.arg0 < (int32_t)DIJUN_HCE_MAX_ACCESS_CARDS) {
            rc = dijun_hce_select_access_card(&hw->hce, (uint8_t)hdr.arg0);
        } else {
            rc = -1;
        }
        uint8_t cmd[128];
        size_t clen = 0U;
        if (rc == 0 && !hw->mock_mode && hw->dev_fd >= 0) {
            if (dijun_hce_build_listen_a_config_cmd(&hw->hce, cmd, sizeof(cmd), &clen) == 0 && clen > 0U) {
                (void)write_nci_with_lpm_wakeup(hw->dev_fd, cmd, clen, NULL);
                dijun_hce_observe_tx(&hw->hce, cmd, (uint32_t)clen);
            }
        }
        pthread_mutex_unlock(&hw->state_lock);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;
    }

    case DIJUN_NFC_MSG_LOAD_DUAL_ROUTE: {
        uint8_t cmd[256];
        size_t clen = 0U;
        pthread_mutex_lock(&hw->state_lock);
        int brc = dijun_hce_build_routing_cmd(&hw->hce, cmd, sizeof(cmd), &clen);
        if (brc == 0 && clen > 0U) {
            if (hw->mock_mode) {
                dijun_hce_mock_handle_tx(&hw->hce, cmd, (uint32_t)clen, emit_async_nci_cb, hw);
                rc = 0;
            } else if (hw->dev_fd >= 0) {
                ssize_t w = write_nci_with_lpm_wakeup(hw->dev_fd, cmd, clen, NULL);
                dijun_hce_observe_tx(&hw->hce, cmd, (uint32_t)clen);
                rc = (w == (ssize_t)clen) ? 0 : -1;
            } else {
                rc = -1;
            }
        } else {
            rc = -1;
        }
        pthread_mutex_unlock(&hw->state_lock);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;
    }

    case DIJUN_NFC_MSG_GET_ACCESS_VAULT: {
        uint8_t meta[4];
        pthread_mutex_lock(&hw->state_lock);
        meta[0] = hw->hce.access_card_count;
        meta[1] = hw->hce.active_access_card;
        meta[2] = hw->hce.quick_card_active;
        meta[3] = hw->hce.la_sel_info;
        pthread_mutex_unlock(&hw->state_lock);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, meta, (uint32_t)sizeof(meta));
        break;
    }

    case DIJUN_NFC_MSG_POWER_CYCLE:
        if (!hw->mock_mode && hw->dev_fd >= 0) {
            sn220u_power_reset(hw->dev_fd);
            hw->ven_powered = 1;
        }
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_IOCTL:
        if (!hw->mock_mode && hw->dev_fd >= 0 && hdr.arg0 >= 1 && hdr.arg0 <= 8) {
            int ir = ioctl(hw->dev_fd, DIJUN_NFC_IOCTL_SET_PWR, (unsigned long)hdr.arg0);
            rc = (ir == 0) ? 0 : -1;
        } else {
            rc = 0;
        }
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_PRE_DISCOVER:
        apply_hce_prediscover_hw(hw);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_DISC_SHUTDOWN:
        enter_screen_off_passive_listen(hw);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_CORE_INITIALIZED:
    case DIJUN_NFC_MSG_CONTROL_GRANTED:
    case DIJUN_NFC_MSG_FACTORY_RESET:
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_MIN_CLOSE:
        /* Keep VEN=1 + passive Listen-only CE on MIN_CLOSE */
        enter_screen_off_passive_listen(hw);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_CLOSE:
        /* BUG-NFC-3C: Assert VEN=0 ONLY when bShutdown != 0 (explicit user NFC toggle OFF).
         * On bShutdown == 0, retain VEN=1 + passive Listen-only CE for screen-off transit! */
        if (hdr.arg0 != 0) {
            shutdown_hw_explicit_off(hw);
        } else {
            enter_screen_off_passive_listen(hw);
        }
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    default:
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, -1, hdr.seq, NULL, 0);
        break;
    }
    return true;
}

int main(int argc, char **argv)
{
    struct bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_path = getenv("DIJUN_NFC_SOCK");
    if (!cfg.sock_path || !*cfg.sock_path) cfg.sock_path = DIJUN_NFC_SIDECAR_SOCK;
    cfg.dev_path = getenv("DIJUN_NFC_DEV");
    if (!cfg.dev_path || !*cfg.dev_path) cfg.dev_path = DIJUN_NFC_DEV_NODE;
    cfg.diag_log = getenv("DIJUN_NFC_BRIDGE_LOG");
    cfg.mock_mode = (getenv("DIJUN_NFC_MOCK") && atoi(getenv("DIJUN_NFC_MOCK")) != 0);
    cfg.auto_hce_prediscover = (getenv("DIJUN_NFC_AUTO_HCE") && atoi(getenv("DIJUN_NFC_AUTO_HCE")) != 0);

    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "--sock") == 0 || strcmp(argv[i], "--socket") == 0) && i + 1 < argc) {
            cfg.sock_path = argv[++i];
        } else if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            cfg.dev_path = argv[++i];
        } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            cfg.ready_file = argv[++i];
        } else if (strcmp(argv[i], "--diag-log") == 0 && i + 1 < argc) {
            cfg.diag_log = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            cfg.metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--mock-nfc") == 0) {
            cfg.mock_mode = 1;
        } else if (strcmp(argv[i], "--once") == 0) {
            cfg.once_mode = 1;
        } else if (strcmp(argv[i], "--allow-uid") == 0 && i + 1 < argc) {
            cfg.extra_uid = (uid_t)strtoul(argv[++i], NULL, 10);
            cfg.has_extra_uid = 1;
        }
    }

    int fw_ok = (access("/vendor/lib64/libsn220u_fw.so", R_OK) == 0) ? 1 : 0;
    int dev_ok = (access(cfg.dev_path, F_OK) == 0) ? 1 : 0;
    nfc_diag_log(&cfg, "bridge-build=%s pid=%d uid=%u sock=%s dev=%s chip=%s mock=%d fw_ok=%d dev_ok=%d",
                 NFC_BRIDGE_TAG, (int)getpid(), (unsigned)getuid(),
                 cfg.sock_path, cfg.dev_path, get_cached_nfc_chip_type(),
                 cfg.mock_mode, fw_ok, dev_ok);

    int stop_pipe[2] = { -1, -1 };
    if (pipe2(stop_pipe, O_CLOEXEC | O_NONBLOCK) == 0) {
        g_stop_wfd = stop_pipe[1];
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa_term;
    memset(&sa_term, 0, sizeof(sa_term));
    sa_term.sa_handler = on_sig;
    (void)sigaction(SIGTERM, &sa_term, NULL);
    (void)sigaction(SIGINT, &sa_term, NULL);

    struct sigaction sa_usr1;
    memset(&sa_usr1, 0, sizeof(sa_usr1));
    sa_usr1.sa_handler = on_sigusr1;
    sigemptyset(&sa_usr1.sa_mask);
    sa_usr1.sa_flags = 0;
    (void)sigaction(SIGUSR1, &sa_usr1, NULL);

    ensure_parent_dir(cfg.sock_path);
    (void)unlink(cfg.sock_path);

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        return 1;
    }

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    if (strlen(cfg.sock_path) >= sizeof(sun.sun_path)) {
        close(lfd);
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        return 1;
    }
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", cfg.sock_path);

    mode_t prev_um = umask(0111);
    int brc = bind(lfd, (struct sockaddr *)&sun, sizeof(sun));
    (void)umask(prev_um);
    if (brc != 0) {
        close(lfd);
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        return 1;
    }
    if (chown(cfg.sock_path, 0, (gid_t)DIJUN_UID_NFC_HOST) == 0) {
        (void)chmod(cfg.sock_path, 0660);
    }

    if (listen(lfd, 8) != 0) {
        close(lfd);
        (void)unlink(cfg.sock_path);
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        return 1;
    }

    struct nfc_hw_owner hw;
    memset(&hw, 0, sizeof(hw));
    hw.cfg = &cfg;
    hw.dev_fd = -1;
    hw.nci_cli_fd = -1;
    hw.mock_mode = cfg.mock_mode;
    pthread_mutex_init(&hw.cli_tx_lock, NULL);
    pthread_mutex_init(&hw.state_lock, NULL);
    dijun_hce_state_init(&hw.hce);
    {
        const char *vault_conf = getenv("DIJUN_NFC_ACCESS_CONF");
        if (!vault_conf || !vault_conf[0]) vault_conf = NFC_ACCESS_CONF_DEF;
        (void)dijun_hce_load_access_vault_file(&hw.hce, vault_conf);
    }

    if (cfg.ready_file && cfg.ready_file[0]) {
        int rfd = open(cfg.ready_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (rfd >= 0) {
            static const char ok[] = "READY\n";
            (void)write(rfd, ok, sizeof(ok) - 1U);
            close(rfd);
        }
    }

    int cfds[NFC_MAX_CLIENTS];
    for (size_t i = 0; i < NFC_MAX_CLIENTS; ++i) cfds[i] = -1;
    uint64_t loop_iters = 0ULL;
    bool had_client = false;

    while (!is_stopped()) {
        loop_iters++;
        struct pollfd pfds[2 + NFC_MAX_CLIENTS];
        int slot_map[2 + NFC_MAX_CLIENTS];
        nfds_t nf = 0;

        pfds[nf] = (struct pollfd){ .fd = lfd, .events = POLLIN, .revents = 0 };
        slot_map[nf++] = -1;
        if (stop_pipe[0] >= 0) {
            pfds[nf] = (struct pollfd){ .fd = stop_pipe[0], .events = POLLIN, .revents = 0 };
            slot_map[nf++] = -2;
        }
        for (size_t i = 0; i < NFC_MAX_CLIENTS; ++i) {
            if (cfds[i] >= 0) {
                pfds[nf] = (struct pollfd){ .fd = cfds[i], .events = POLLIN | POLLHUP | POLLERR, .revents = 0 };
                slot_map[nf++] = (int)i;
            }
        }

        /* BH13 zero-idle power invariant: pure blocking poll(-1) */
        int pr = poll(pfds, nf, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (nfds_t k = 0; k < nf; ++k) {
            if (pfds[k].revents == 0) continue;
            if (slot_map[k] == -2) {
                uint8_t drain[16];
                while (read(stop_pipe[0], drain, sizeof(drain)) > 0) {}
                continue;
            }
            if (slot_map[k] == -1) {
                int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
                if (cfd < 0) continue;
                if (check_peer_cred(cfd, &cfg) != 0) {
                    close(cfd);
                    continue;
                }
                int placed = -1;
                for (size_t i = 0; i < NFC_MAX_CLIENTS; ++i) {
                    if (cfds[i] < 0) {
                        cfds[i] = cfd;
                        placed = (int)i;
                        had_client = true;
                        break;
                    }
                }
                if (placed < 0) close(cfd);
                continue;
            }

            int slot = slot_map[k];
            int cfd = cfds[slot];
            if (cfd < 0) continue;
            bool alive = true;
            if (pfds[k].revents & POLLIN) {
                alive = handle_one_client_packet(&hw, cfd);
            }
            if (!alive || (pfds[k].revents & (POLLHUP | POLLERR | POLLNVAL))) {
                bool was_nci_cli = false;
                pthread_mutex_lock(&hw.cli_tx_lock);
                if (hw.nci_cli_fd == cfd) {
                    hw.nci_cli_fd = -1;
                    was_nci_cli = true;
                }
                pthread_mutex_unlock(&hw.cli_tx_lock);
                close(cfd);
                cfds[slot] = -1;
                /* BUG-NFC-3C: Client disconnect keeps VEN=1 + passive Listen-only CE! */
                if (was_nci_cli && hw.ven_powered) {
                    enter_screen_off_passive_listen(&hw);
                }
                if (cfg.once_mode && had_client) {
                    bool any_left = false;
                    for (size_t i = 0; i < NFC_MAX_CLIENTS; ++i) {
                        if (cfds[i] >= 0) any_left = true;
                    }
                    if (!any_left) __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
                }
            }
        }
    }

    for (size_t i = 0; i < NFC_MAX_CLIENTS; ++i) {
        if (cfds[i] >= 0) close(cfds[i]);
    }
    shutdown_hw_explicit_off(&hw);
    pthread_mutex_destroy(&hw.state_lock);
    pthread_mutex_destroy(&hw.cli_tx_lock);

    g_stop_wfd = -1;
    if (stop_pipe[0] >= 0) close(stop_pipe[0]);
    if (stop_pipe[1] >= 0) close(stop_pipe[1]);
    close(lfd);
    (void)unlink(cfg.sock_path);

    if (cfg.metrics_out && cfg.metrics_out[0]) {
        struct timespec cput = {0, 0};
        (void)clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cput);
        double cpu_ms = (double)cput.tv_sec * 1000.0 + (double)cput.tv_nsec / 1000000.0;
        int mfd = open(cfg.metrics_out, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (mfd >= 0) {
            char mbuf[160];
            int mn = snprintf(mbuf, sizeof(mbuf),
                              "loop_iterations=%llu\ncpu_time_ms=%.3f\n",
                              (unsigned long long)loop_iters, cpu_ms);
            if (mn > 0) (void)write(mfd, mbuf, (size_t)mn);
            close(mfd);
        }
    }
    return 0;
}
