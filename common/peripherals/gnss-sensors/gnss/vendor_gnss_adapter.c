/* SPDX-License-Identifier: Apache-2.0
 * vendor_gnss_adapter.c - Wave 4.3 P1-2 Pure OHOS musl /vendor/lib64/hw/vendorGnssAdapter.so
 *
 * Fixes vs Wave 4.1 R5:
 *   1. Verified .115 libgnss_interface_service_2.0.z.so:0x8750 (EnableGnssMeasurement):
 *      checks `tbz w0, #0x0` (boolean true=1), NOT 0! Returning 1 fixes
 *      `EnableGnssMeasurement_ failed, error code is -1` without ever blocking StartGnss.
 *   2. Persistent session state (`want_started`, `want_meas`): automatically replays
 *      ENABLE -> [MEAS_ENABLE] -> START on every bridge connect/reconnect, and closes/reconnects
 *      if any wire write fails so START is never silently dropped.
 *   3. Full non-PII diagnostic logging (startGnss/stopGnss/measInit/measClose/bridge-connected/
 *      cmd-sent/fix-delivered with alt_valid flag, zero raw coordinates) + automatic log rotation
 *      when an existing file exceeds DIJUN_GNSS_LOG_MAX_BYTES.
 *   4. Preserves 100% .115 non-recursive mutex 0xf870 deadlock immunity (zero synchronous
 *      callbacks inside enable/disable/start/stop/meas, zero pthread_join inside disableGnss).
 *   5. ZERO fchmod(), ZERO abort(), ZERO emutls, 4096B aligned __cfi_check.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "dijun_gnss_proto.h"

#define DIJUN_GNSS_ADAPTER_BUILD_ID "w43-p1-gnss-adapter-20261126"
#define DIJUN_GNSS_DEFAULT_LOG_PATH "/data/vendor/gnss/gnss_adapter_diag.log"
#define DIJUN_GNSS_LOG_MAX_BYTES    (256U * 1024U)

#define DIJUN_PEND_START        (1U << 0)
#define DIJUN_PEND_STOP         (1U << 1)
#define DIJUN_PEND_MEAS_ENABLE  (1U << 2)
#define DIJUN_PEND_MEAS_DISABLE (1U << 3)
#define DIJUN_PEND_INJ_TIME     (1U << 4)
#define DIJUN_PEND_INJ_LOC      (1U << 5)
#define DIJUN_PEND_AGNSS_SRV    (1U << 6)
#define DIJUN_PEND_REF_LOC      (1U << 7)
#define DIJUN_PEND_DEL_AIDING   (1U << 8)

typedef struct {
    uint64_t gen;
    int      sock_fd;
    int      wake_pipe[2];
    OhosGnssCallbackStruct            cb;
    int                               has_cb;
    OhosGnssMeasurementCallbackIfaces meas_cb;
    int                               has_meas_cb;
    uint32_t pending_cmds;
    uint8_t  want_started;
    uint8_t  want_meas;
    uint8_t  stop_requested;
    uint8_t  superseded;
    uint8_t  caps_reported;
    uint8_t  engine_on_reported;

    /* Pending AGPS injection payloads */
    DijunGnssWireAgpsTime     pend_time;
    DijunGnssWireAgpsLoc      pend_loc;
    DijunGnssWireAgnssServer  pend_srv;
    DijunGnssWireRefLoc       pend_ref;
    DijunGnssWireDeleteAiding pend_del;
} SessionCtx;

static pthread_mutex_t g_mgr_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t        g_session_gen = 0;
static SessionCtx     *g_active_ctx = NULL;
static OhosGnssMeasurementCallbackIfaces g_cached_meas_cb;
static int             g_has_cached_meas_cb = 0;
static uint32_t        g_agps_ack_count = 0;

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t        g_log_bytes = 0;
static int             g_log_header_written = 0;
static int             g_log_capped = 0;

static const char *get_diag_log_path(void)
{
    const char *p = getenv("DIJUN_GNSS_ADAPTER_LOG");
    if (p && p[0] == '/') {
        return p;
    }
    return DIJUN_GNSS_DEFAULT_LOG_PATH;
}

static const char *get_gnss_socket_path(void)
{
    const char *p = getenv("DIJUN_GNSS_SOCKET");
    if (p && p[0] != '\0') {
        return p;
    }
    return DIJUN_GNSS_DEFAULT_INNER_SOCK;
}

static void diag_write_raw(const char *path, const char *line, size_t len, int truncate_first)
{
    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | (truncate_first ? O_TRUNC : O_APPEND);
    int fd = open(path, flags, 0666);
    if (fd < 0) return;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, line + off, len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(fd);
}

static void diag_log(const char *fmt, ...)
{
    char line[384];
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    clock_gettime(CLOCK_MONOTONIC, &ts);

    pthread_mutex_lock(&g_log_lock);
    if (g_log_capped) {
        pthread_mutex_unlock(&g_log_lock);
        return;
    }
    const char *path = get_diag_log_path();
    if (!g_log_header_written) {
        g_log_header_written = 1;
        int need_trunc = 0;
        struct stat st;
        if (stat(path, &st) == 0 && st.st_size > 0) {
            if ((uint64_t)st.st_size >= (uint64_t)(DIJUN_GNSS_LOG_MAX_BYTES - 8192U)) {
                /* Rotate capped/stale log cleanly on process start so new boot is observable */
                need_trunc = 1;
                g_log_bytes = 0;
            } else {
                g_log_bytes = (uint32_t)st.st_size;
            }
        }
        char hdr[192];
        int hlen = snprintf(hdr, sizeof(hdr),
                            "[%ld.%03ld] vdi-build=%s pid=%d uid=%u sock=%s\n",
                            (long)ts.tv_sec, ts.tv_nsec / 1000000L,
                            DIJUN_GNSS_ADAPTER_BUILD_ID, (int)getpid(),
                            (unsigned)getuid(), get_gnss_socket_path());
        if (hlen > 0) {
            size_t ulen = (size_t)hlen < sizeof(hdr) ? (size_t)hlen : sizeof(hdr) - 1U;
            diag_write_raw(path, hdr, ulen, need_trunc);
            g_log_bytes += (uint32_t)ulen;
        }
    }

    int pfx = snprintf(line, sizeof(line), "[%ld.%03ld] ", (long)ts.tv_sec, ts.tv_nsec / 1000000L);
    if (pfx < 0 || (size_t)pfx >= sizeof(line)) {
        pthread_mutex_unlock(&g_log_lock);
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int body = vsnprintf(line + pfx, sizeof(line) - (size_t)pfx, fmt, ap);
    va_end(ap);
    if (body < 0) {
        pthread_mutex_unlock(&g_log_lock);
        return;
    }
    size_t total = (size_t)pfx + (size_t)body;
    if (total >= sizeof(line) - 1U) total = sizeof(line) - 2U;
    if (total == 0 || line[total - 1U] != '\n') line[total++] = '\n';
    line[total] = '\0';

    if (g_log_bytes + total >= DIJUN_GNSS_LOG_MAX_BYTES) {
        static const char cap[] = "vdi-diag capped=1\n";
        diag_write_raw(path, cap, sizeof(cap) - 1U, 0);
        g_log_capped = 1;
        pthread_mutex_unlock(&g_log_lock);
        return;
    }
    diag_write_raw(path, line, total, 0);
    g_log_bytes += (uint32_t)total;
    pthread_mutex_unlock(&g_log_lock);
}

static void wake_ctx_locked(SessionCtx *ctx)
{
    if (ctx && ctx->wake_pipe[1] >= 0) {
        uint8_t b = 1u;
        ssize_t ignored = write(ctx->wake_pipe[1], &b, 1u);
        (void)ignored;
    }
}

static void drain_wake_pipe(int fd)
{
    uint8_t buf[64];
    while (fd >= 0 && read(fd, buf, sizeof(buf)) > 0) {}
}

static int send_all_bounded(int fd, const void *buf, size_t len, int timeout_ms)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    struct timespec st;
    memset(&st, 0, sizeof(st));
    clock_gettime(CLOCK_MONOTONIC, &st);

    while (off < len) {
        ssize_t w = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct timespec now;
            memset(&now, 0, sizeof(now));
            clock_gettime(CLOCK_MONOTONIC, &now);
            long elapsed = (now.tv_sec - st.tv_sec) * 1000L + (now.tv_nsec - st.tv_nsec) / 1000000L;
            long rem = (long)timeout_ms - elapsed;
            if (rem <= 0) return -ETIMEDOUT;
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int prc = poll(&pfd, 1, (int)rem);
            if (prc <= 0) return (prc == 0) ? -ETIMEDOUT : -errno;
            if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return -EPIPE;
            continue;
        }
        return (w == 0) ? -EPIPE : -errno;
    }
    return 0;
}

static int send_wire_cmd(int fd, uint16_t msg_type, const void *payload, uint32_t plen)
{
    if (fd < 0) return -ENOTCONN;
    DijunGnssFrameHdr hdr;
    hdr.magic       = DIJUN_GNSS_WIRE_MAGIC;
    hdr.version     = DIJUN_GNSS_WIRE_VERSION;
    hdr.msg_type    = msg_type;
    hdr.payload_len = plen;
    hdr.reserved    = 0u;
    int rc = send_all_bounded(fd, &hdr, sizeof(hdr), 50);
    if (rc == 0 && plen > 0u && payload) {
        rc = send_all_bounded(fd, payload, plen, 50);
    }
    return rc;
}

static int recv_exact_cancellable(int sock_fd, int wake_fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        struct pollfd pfds[2];
        pfds[0].fd = sock_fd; pfds[0].events = POLLIN; pfds[0].revents = 0;
        pfds[1].fd = wake_fd; pfds[1].events = POLLIN; pfds[1].revents = 0;
        int prc = poll(pfds, 2, 100);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (prc == 0) return 1; /* idle tick */
        if ((pfds[1].revents & POLLIN) != 0 && off == 0) {
            return 2; /* wake requested cleanly between frames */
        }
        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfds[0].revents & POLLIN) == 0) {
            return -EPIPE;
        }
        if ((pfds[0].revents & POLLIN) != 0) {
            ssize_t r = recv(sock_fd, p + off, len - off, 0);
            if (r == 0) return -EPIPE;
            if (r < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                return -errno;
            }
            off += (size_t)r;
        }
    }
    return 0;
}

static int connect_bridge_nonblock(const char *path)
{
    struct sockaddr_un addr;
    size_t plen = strlen(path);
    if (plen == 0u || plen >= sizeof(addr.sun_path)) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, plen + 1u);
    if (connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            int err = -errno;
            close(fd);
            return err;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        if (poll(&pfd, 1, 200) <= 0) {
            close(fd);
            return -ETIMEDOUT;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            close(fd);
            return so_err ? -so_err : -ECONNREFUSED;
        }
    }
    return fd;
}

static void handle_frame(SessionCtx *ctx, const DijunGnssFrameHdr *hdr, const uint8_t *payload)
{
    OhosGnssCallbackStruct cb;
    OhosGnssMeasurementCallbackIfaces mcb;
    int has_cb = 0, has_mcb = 0;

    pthread_mutex_lock(&g_mgr_lock);
    if (ctx->stop_requested || ctx->superseded) {
        pthread_mutex_unlock(&g_mgr_lock);
        return;
    }
    cb = ctx->cb;
    has_cb = ctx->has_cb;
    mcb = ctx->meas_cb;
    has_mcb = ctx->has_meas_cb;
    pthread_mutex_unlock(&g_mgr_lock);

    switch (hdr->msg_type) {
    case DIJUN_GNSS_EVT_STATUS:
        if (hdr->payload_len >= sizeof(DijunGnssWireStatus) && has_cb && cb.gnssWorkingStatusUpdate) {
            DijunGnssWireStatus ws;
            memcpy(&ws, payload, sizeof(ws));
            uint16_t st = ws.status;
            cb.gnssWorkingStatusUpdate(&st);
        }
        break;

    case DIJUN_GNSS_EVT_LOCATION:
        if (hdr->payload_len >= sizeof(DijunGnssWireLocation) && has_cb && cb.locationUpdate) {
            DijunGnssWireLocation wl;
            memcpy(&wl, payload, sizeof(wl));
            OhosGnssLocation loc;
            memset(&loc, 0, sizeof(loc));
            loc.size               = sizeof(loc);
            loc.fieldFlags         = wl.field_flags;
            loc.latitude           = wl.latitude;
            loc.longitude          = wl.longitude;
            loc.altitude           = wl.altitude;
            loc.horizontalAccuracy = wl.horizontal_accuracy;
            loc.speed              = wl.speed;
            loc.bearing            = wl.bearing;
            loc.verticalAccuracy   = wl.vertical_accuracy;
            loc.speedAccuracy      = wl.speed_accuracy;
            loc.bearingAccuracy    = wl.bearing_accuracy;
            loc.timeForFix         = wl.time_for_fix;
            loc.timeSinceBoot      = wl.time_since_boot;
            loc.timeUncertainty    = wl.time_uncertainty;
            /* Privacy-safe diag marker (zero raw coordinates or altitude values in logs) */
            diag_log("fix-delivered flags=0x%x alt_valid=%u acc=%.1fm src=%s",
                     (unsigned)wl.field_flags,
                     (unsigned)((wl.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u ? 1u : 0u),
                     (double)wl.horizontal_accuracy,
                     (wl.horizontal_accuracy > 25.0f) ? "nlp_hybrid" : "hw_gnss");
            cb.locationUpdate(&loc);
        }
        break;

    case DIJUN_GNSS_EVT_SV_STATUS:
        if (hdr->payload_len >= sizeof(DijunGnssWireSvHdr) && has_cb && cb.svStatusCallback) {
            DijunGnssWireSvHdr sh;
            memcpy(&sh, payload, sizeof(sh));
            uint32_t cnt = sh.count;
            if (cnt > OHOS_GNSS_MAX_SVS) cnt = OHOS_GNSS_MAX_SVS;
            size_t need = sizeof(sh) + (size_t)cnt * sizeof(DijunGnssWireSvItem);
            if (hdr->payload_len >= need) {
                OhosGnssSatelliteStatus *st = (OhosGnssSatelliteStatus *)calloc(1, sizeof(*st));
                if (st) {
                    st->size          = sizeof(*st);
                    st->satellitesNum = cnt;
                    const uint8_t *p = payload + sizeof(sh);
                    for (uint32_t i = 0; i < cnt; ++i) {
                        DijunGnssWireSvItem wi;
                        memcpy(&wi, p + (size_t)i * sizeof(wi), sizeof(wi));
                        st->list[i].size              = sizeof(OhosGnssSatelliteInfo);
                        st->list[i].satelliteId       = wi.satellite_id;
                        st->list[i].constellationType = wi.constellation_type;
                        st->list[i].cn0               = wi.cn0;
                        st->list[i].elevation         = wi.elevation;
                        st->list[i].azimuth           = wi.azimuth;
                        st->list[i].carrierFrequency  = wi.carrier_frequency;
                        st->list[i].additionalInfo    = wi.additional_info;
                    }
                    cb.svStatusCallback(st);
                    free(st);
                }
            }
        }
        break;

    case DIJUN_GNSS_EVT_NMEA:
        if (hdr->payload_len >= sizeof(DijunGnssWireNmeaHdr) && has_cb && cb.nmeaCallback) {
            DijunGnssWireNmeaHdr nh;
            memcpy(&nh, payload, sizeof(nh));
            if (nh.length > 0u && sizeof(nh) + (size_t)nh.length <= hdr->payload_len) {
                char *nmea = (char *)malloc((size_t)nh.length + 1u);
                if (nmea) {
                    memcpy(nmea, payload + sizeof(nh), nh.length);
                    nmea[nh.length] = '\0';
                    cb.nmeaCallback(nh.timestamp_ms, nmea, (int)nh.length);
                    free(nmea);
                }
            }
        }
        break;

    case DIJUN_GNSS_EVT_MEASUREMENT:
        if (hdr->payload_len >= sizeof(OhosGnssMeasurementInfo) && has_mcb && mcb.gnssMeasurementUpdate) {
            OhosGnssMeasurementInfo *mi = (OhosGnssMeasurementInfo *)malloc(sizeof(*mi));
            if (mi) {
                memcpy(mi, payload, sizeof(*mi));
                mcb.gnssMeasurementUpdate(mi);
                free(mi);
            }
        }
        break;

    case DIJUN_GNSS_EVT_AGPS_ACK:
        if (hdr->payload_len >= sizeof(DijunGnssWireAgpsAck)) {
            DijunGnssWireAgpsAck ack;
            memcpy(&ack, payload, sizeof(ack));
            pthread_mutex_lock(&g_mgr_lock);
            g_agps_ack_count = ack.injected_count;
            pthread_mutex_unlock(&g_mgr_lock);
            diag_log("agps_ack cmd=0x%x rc=%d total=%u", ack.cmd_opcode, ack.status, ack.injected_count);
        }
        break;

    default:
        break;
    }
}

static int flush_pending_cmds(SessionCtx *ctx)
{
    uint32_t mask = 0u;
    DijunGnssWireAgpsTime     pt;
    DijunGnssWireAgpsLoc      pl;
    DijunGnssWireAgnssServer  ps;
    DijunGnssWireRefLoc       pr;
    DijunGnssWireDeleteAiding pd;

    pthread_mutex_lock(&g_mgr_lock);
    mask = ctx->pending_cmds;
    ctx->pending_cmds = 0u;
    pt = ctx->pend_time;
    pl = ctx->pend_loc;
    ps = ctx->pend_srv;
    pr = ctx->pend_ref;
    pd = ctx->pend_del;
    pthread_mutex_unlock(&g_mgr_lock);

    if (ctx->sock_fd < 0 || mask == 0u) return 0;

    int rc = 0;
    if (rc == 0 && (mask & DIJUN_PEND_MEAS_ENABLE)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_MEAS_ENABLE, NULL, 0u);
        diag_log("cmd-sent op=MEAS_ENABLE rc=%d", rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_MEAS_DISABLE)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_MEAS_DISABLE, NULL, 0u);
        diag_log("cmd-sent op=MEAS_DISABLE rc=%d", rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_INJ_TIME)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_INJECT_TIME, &pt, sizeof(pt));
    }
    if (rc == 0 && (mask & DIJUN_PEND_INJ_LOC)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &pl, sizeof(pl));
    }
    if (rc == 0 && (mask & DIJUN_PEND_AGNSS_SRV)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER, &ps, sizeof(ps));
    }
    if (rc == 0 && (mask & DIJUN_PEND_REF_LOC)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_SET_REF_LOCATION, &pr, sizeof(pr));
    }
    if (rc == 0 && (mask & DIJUN_PEND_DEL_AIDING)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_DELETE_AIDING, &pd, sizeof(pd));
    }
    if (rc == 0 && (mask & DIJUN_PEND_START)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_START, NULL, 0u);
        diag_log("cmd-sent op=START rc=%d", rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_STOP)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_STOP, NULL, 0u);
        diag_log("cmd-sent op=STOP rc=%d", rc);
    }
    return rc;
}

static void *gnss_rx_thread(void *raw)
{
    SessionCtx *ctx = (SessionCtx *)raw;
    uint8_t *payload = (uint8_t *)malloc(DIJUN_GNSS_MAX_PAYLOAD);
    if (!payload) {
        if (ctx->wake_pipe[0] >= 0) close(ctx->wake_pipe[0]);
        if (ctx->wake_pipe[1] >= 0) close(ctx->wake_pipe[1]);
        free(ctx);
        return NULL;
    }

    /* Async initial capabilities + ENGINE_ON strictly outside enableGnss mutex */
    OhosGnssCallbackStruct cb;
    int has_cb = 0;
    pthread_mutex_lock(&g_mgr_lock);
    int stopped = ctx->stop_requested || ctx->superseded;
    cb = ctx->cb;
    has_cb = ctx->has_cb;
    ctx->caps_reported = 1u;
    ctx->engine_on_reported = 1u;
    pthread_mutex_unlock(&g_mgr_lock);

    if (!stopped && has_cb) {
        if (cb.gnssCapabilitiesUpdate) {
            cb.gnssCapabilitiesUpdate(0x7Fu); /* MSA + MSB + SCHED + MEASUREMENTS + NAV_MSG + DUAL_BAND */
        }
        if (cb.gnssWorkingStatusUpdate) {
            uint16_t st = OHOS_GNSS_STATUS_ENGINE_ON;
            cb.gnssWorkingStatusUpdate(&st);
        }
    }

    const char *sock_path = get_gnss_socket_path();
    for (;;) {
        pthread_mutex_lock(&g_mgr_lock);
        stopped = ctx->stop_requested || ctx->superseded;
        pthread_mutex_unlock(&g_mgr_lock);
        if (stopped) break;

        if (ctx->sock_fd < 0) {
            ctx->sock_fd = connect_bridge_nonblock(sock_path);
            if (ctx->sock_fd < 0) {
                struct pollfd pfd = { .fd = ctx->wake_pipe[0], .events = POLLIN, .revents = 0 };
                (void)poll(&pfd, 1, 150);
                if ((pfd.revents & POLLIN) != 0) drain_wake_pipe(ctx->wake_pipe[0]);
                continue;
            }
            /* Re-arm persistent session state on every connect/reconnect so START is never lost */
            uint8_t replay_start = 0u, replay_meas = 0u;
            pthread_mutex_lock(&g_mgr_lock);
            if (ctx->want_meas) {
                ctx->pending_cmds |= DIJUN_PEND_MEAS_ENABLE;
                replay_meas = 1u;
            }
            if (ctx->want_started) {
                ctx->pending_cmds &= ~DIJUN_PEND_STOP;
                ctx->pending_cmds |= DIJUN_PEND_START;
                replay_start = 1u;
            }
            pthread_mutex_unlock(&g_mgr_lock);

            int erc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u);
            diag_log("bridge-connected sock=%s enable_rc=%d replay_start=%u replay_meas=%u",
                     sock_path, erc, (unsigned)replay_start, (unsigned)replay_meas);
            if (erc != 0 || flush_pending_cmds(ctx) != 0) {
                close(ctx->sock_fd);
                ctx->sock_fd = -1;
                continue;
            }
        }

        if (flush_pending_cmds(ctx) != 0) {
            close(ctx->sock_fd);
            ctx->sock_fd = -1;
            continue;
        }

        DijunGnssFrameHdr hdr;
        int rc = recv_exact_cancellable(ctx->sock_fd, ctx->wake_pipe[0], &hdr, sizeof(hdr));
        if (rc == 1) continue;
        if (rc == 2) {
            drain_wake_pipe(ctx->wake_pipe[0]);
            continue;
        }
        if (rc < 0) {
            close(ctx->sock_fd);
            ctx->sock_fd = -1;
            continue;
        }
        if (hdr.magic != DIJUN_GNSS_WIRE_MAGIC || hdr.version != DIJUN_GNSS_WIRE_VERSION ||
            hdr.payload_len > DIJUN_GNSS_MAX_PAYLOAD) {
            close(ctx->sock_fd);
            ctx->sock_fd = -1;
            continue;
        }
        if (hdr.payload_len > 0u) {
            rc = recv_exact_cancellable(ctx->sock_fd, ctx->wake_pipe[0], payload, hdr.payload_len);
            if (rc != 0) {
                close(ctx->sock_fd);
                ctx->sock_fd = -1;
                continue;
            }
        }
        handle_frame(ctx, &hdr, payload);
    }

    if (ctx->sock_fd >= 0) {
        (void)send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u);
        close(ctx->sock_fd);
        ctx->sock_fd = -1;
    }

    pthread_mutex_lock(&g_mgr_lock);
    int superseded = ctx->superseded;
    cb = ctx->cb;
    has_cb = ctx->has_cb;
    if (g_active_ctx == ctx) {
        g_active_ctx = NULL;
    }
    pthread_mutex_unlock(&g_mgr_lock);

    if (!superseded && has_cb && cb.gnssWorkingStatusUpdate) {
        uint16_t st = OHOS_GNSS_STATUS_ENGINE_OFF;
        cb.gnssWorkingStatusUpdate(&st);
    }

    if (ctx->wake_pipe[0] >= 0) close(ctx->wake_pipe[0]);
    if (ctx->wake_pipe[1] >= 0) close(ctx->wake_pipe[1]);
    free(payload);
    free(ctx);
    return NULL;
}

static int dijun_enable_gnss(OhosGnssCallbackStruct *callbacks)
{
    if (!callbacks) return -EINVAL;

    SessionCtx *ctx = (SessionCtx *)calloc(1, sizeof(*ctx));
    if (!ctx) return -ENOMEM;
    ctx->sock_fd      = -1;
    ctx->wake_pipe[0] = -1;
    ctx->wake_pipe[1] = -1;
    if (pipe2(ctx->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        free(ctx);
        return -errno;
    }
    ctx->cb     = *callbacks;
    ctx->has_cb = 1;

    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        g_active_ctx->stop_requested = 1u;
        g_active_ctx->superseded     = 1u;
        wake_ctx_locked(g_active_ctx);
    }
    g_session_gen++;
    ctx->gen = g_session_gen;
    if (g_has_cached_meas_cb) {
        ctx->meas_cb     = g_cached_meas_cb;
        ctx->has_meas_cb = 1;
        ctx->want_meas   = 1u;
        ctx->pending_cmds |= DIJUN_PEND_MEAS_ENABLE;
    }
    g_active_ctx = ctx;
    pthread_mutex_unlock(&g_mgr_lock);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    int rc = pthread_create(&th, &attr, gnss_rx_thread, ctx);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        pthread_mutex_lock(&g_mgr_lock);
        if (g_active_ctx == ctx) g_active_ctx = NULL;
        pthread_mutex_unlock(&g_mgr_lock);
        close(ctx->wake_pipe[0]);
        close(ctx->wake_pipe[1]);
        free(ctx);
        return -EAGAIN;
    }
    diag_log("enableGnss async_armed=1 gen=%llu", (unsigned long long)ctx->gen);
    return 0;
}

static int dijun_disable_gnss(void)
{
    uint32_t agps_acks = 0u;
    pthread_mutex_lock(&g_mgr_lock);
    agps_acks = g_agps_ack_count;
    if (g_active_ctx) {
        g_active_ctx->want_started   = 0u;
        g_active_ctx->stop_requested = 1u;
        wake_ctx_locked(g_active_ctx);
        g_active_ctx = NULL;
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("disableGnss async_stop=1 agps_acks=%u", agps_acks);
    return 0;
}

static int dijun_start_gnss(uint32_t type)
{
    int has_ctx = 0;
    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        has_ctx = 1;
        g_active_ctx->want_started = 1u;
        g_active_ctx->pending_cmds &= ~DIJUN_PEND_STOP;
        g_active_ctx->pending_cmds |= DIJUN_PEND_START;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("startGnss type=%u has_ctx=%d", (unsigned)type, has_ctx);
    return 0;
}

static int dijun_stop_gnss(uint32_t type)
{
    int has_ctx = 0;
    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        has_ctx = 1;
        g_active_ctx->want_started = 0u;
        g_active_ctx->pending_cmds &= ~DIJUN_PEND_START;
        g_active_ctx->pending_cmds |= DIJUN_PEND_STOP;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("stopGnss type=%u has_ctx=%d", (unsigned)type, has_ctx);
    return 0;
}

static int dijun_inject_ref_info(int type, void *data, int length)
{
    if (!data || length <= 0) return -EINVAL;
    pthread_mutex_lock(&g_mgr_lock);
    if (!g_active_ctx) {
        pthread_mutex_unlock(&g_mgr_lock);
        return -ENODEV;
    }
    if (type == OHOS_GNSS_REF_TIME && (size_t)length >= sizeof(DijunGnssWireAgpsTime)) {
        memcpy(&g_active_ctx->pend_time, data, sizeof(DijunGnssWireAgpsTime));
        g_active_ctx->pending_cmds |= DIJUN_PEND_INJ_TIME;
        wake_ctx_locked(g_active_ctx);
    } else if ((type == OHOS_GNSS_REF_LOCATION || type == OHOS_GNSS_REF_BEST_LOC) &&
               (size_t)length >= sizeof(DijunGnssWireAgpsLoc)) {
        memcpy(&g_active_ctx->pend_loc, data, sizeof(DijunGnssWireAgpsLoc));
        g_active_ctx->pending_cmds |= DIJUN_PEND_INJ_LOC;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("injectRefInfo type=%d len=%d", type, length);
    return 0;
}

static int dijun_set_config_para(void *para)
{
    (void)para;
    return 0;
}

static void dijun_remove_aux_data(uint16_t flags)
{
    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        g_active_ctx->pend_del.flags    = flags;
        g_active_ctx->pend_del.reserved = 0u;
        g_active_ctx->pending_cmds |= DIJUN_PEND_DEL_AIDING;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
}

/*
 * Verified from .115 libgnss_interface_service_2.0.z.so:0x874c..0x8750:
 *   874c: blr x20         (calls meas_iface->init(&cb))
 *   8750: tbz w0, #0x0, 0x88e0  -> returns -1 if bit 0 is 0!
 * Therefore init() MUST return 1 (bool true) on success and 0 (bool false) on failure.
 */
static int dijun_meas_init(OhosGnssMeasurementCallbackIfaces *callbacks)
{
    if (!callbacks) {
        diag_log("measInit ret=0 reason=null_cb");
        return 0;
    }
    int has_ctx = 0;
    pthread_mutex_lock(&g_mgr_lock);
    g_cached_meas_cb     = *callbacks;
    g_has_cached_meas_cb = 1;
    if (g_active_ctx) {
        has_ctx = 1;
        g_active_ctx->meas_cb     = *callbacks;
        g_active_ctx->has_meas_cb = 1;
        g_active_ctx->want_meas   = 1u;
        g_active_ctx->pending_cmds &= ~DIJUN_PEND_MEAS_DISABLE;
        g_active_ctx->pending_cmds |= DIJUN_PEND_MEAS_ENABLE;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("measInit ret=1 has_ctx=%d", has_ctx);
    return 1;
}

static void dijun_meas_close(void)
{
    int has_ctx = 0;
    pthread_mutex_lock(&g_mgr_lock);
    g_has_cached_meas_cb = 0;
    if (g_active_ctx) {
        has_ctx = 1;
        g_active_ctx->has_meas_cb = 0;
        g_active_ctx->want_meas   = 0u;
        g_active_ctx->pending_cmds &= ~DIJUN_PEND_MEAS_ENABLE;
        g_active_ctx->pending_cmds |= DIJUN_PEND_MEAS_DISABLE;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("measClose has_ctx=%d", has_ctx);
}

static int dijun_agnss_set_cb(void *callbacks)
{
    (void)callbacks;
    return 0;
}

static int dijun_agnss_set_ref_loc(const void *refLoc)
{
    if (!refLoc) return -EINVAL;
    DijunGnssWireRefLoc local_ref;
    memcpy(&local_ref, refLoc, sizeof(local_ref));
    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        g_active_ctx->pend_ref = local_ref;
        g_active_ctx->pending_cmds |= DIJUN_PEND_REF_LOC;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);

    /* Also seed /data/vendor/gnss/cell_info.txt if locationhub pushed AGNSS ref cell
     * before RIL bridge wrote its cell_info snapshot. */
    if (local_ref.mcc > 0 && local_ref.cid > 0) {
        const char *cpath = getenv("DIJUN_GNSS_CELL_INFO_PATH");
        if (!cpath || !cpath[0]) cpath = "/data/vendor/gnss/cell_info.txt";
        struct stat st;
        if (stat(cpath, &st) != 0 || st.st_size == 0) {
            int fd = open(cpath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (fd >= 0) {
                char line[96];
                int n = snprintf(line, sizeof(line), "%u,%u,%u,%llu,-85\n",
                                 (unsigned)local_ref.mcc, (unsigned)local_ref.mnc,
                                 (unsigned)local_ref.lac, (unsigned long long)local_ref.cid);
                if (n > 0) {
                    ssize_t wr = write(fd, line, (size_t)n);
                    (void)wr;
                }
                close(fd);
            }
        }
    }
    return 0;
}

static int dijun_agnss_set_setid(uint16_t type, const char *setid, size_t len)
{
    (void)type;
    (void)setid;
    (void)len;
    return 0;
}

static int dijun_agnss_set_server(uint16_t type, const char *server, size_t len, int32_t port)
{
    if (!server || len == 0u) return -EINVAL;
    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        memset(&g_active_ctx->pend_srv, 0, sizeof(g_active_ctx->pend_srv));
        g_active_ctx->pend_srv.agnss_type = type;
        g_active_ctx->pend_srv.port       = port;
        size_t clen = len < (sizeof(g_active_ctx->pend_srv.host) - 1u)
                          ? len
                          : (sizeof(g_active_ctx->pend_srv.host) - 1u);
        memcpy(g_active_ctx->pend_srv.host, server, clen);
        g_active_ctx->pend_srv.host[clen] = '\0';
        g_active_ctx->pending_cmds |= DIJUN_PEND_AGNSS_SRV;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("agnss_set_server type=%u port=%d", (unsigned)type, port);
    return 0;
}

static const OhosGnssMeasurementInterface g_meas_iface = {
    .size  = sizeof(OhosGnssMeasurementInterface),
    .init  = dijun_meas_init,
    .close = dijun_meas_close,
};

static const OhosAgnssModuleInterface g_agnss_iface = {
    .size             = sizeof(OhosAgnssModuleInterface),
    .setAgnssCallback = dijun_agnss_set_cb,
    .setRefLocation   = dijun_agnss_set_ref_loc,
    .setSetid         = dijun_agnss_set_setid,
    .setAgnssServer   = dijun_agnss_set_server,
    .reserved         = { NULL, NULL, NULL },
};

static const void *dijun_get_module_iface(int iface)
{
    if (iface == OHOS_GNSS_MOD_MEASUREMENT) return &g_meas_iface;
    if (iface == OHOS_GNSS_MOD_AGNSS)       return &g_agnss_iface;
    return NULL;
}

static const OhosGnssVendorDevice g_gnss_dev = {
    .size                        = sizeof(OhosGnssVendorDevice),
    .enableGnss                  = dijun_enable_gnss,
    .disableGnss                 = dijun_disable_gnss,
    .startGnss                   = dijun_start_gnss,
    .stopGnss                    = dijun_stop_gnss,
    .injectsReferenceInformation = dijun_inject_ref_info,
    .setGnssConfigPara           = dijun_set_config_para,
    .removeAuxiliaryData         = dijun_remove_aux_data,
    .reserved                    = { NULL, NULL, NULL },
    .getGnssModuleIface          = dijun_get_module_iface,
};

static const OhosGnssVendorDevice *dijun_get_gnss_interface(void)
{
    return &g_gnss_dev;
}

__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag;
}

__attribute__((visibility("default")))
const OhosGnssVendorInterface GnssVendorInterface = {
    .size             = sizeof(OhosGnssVendorInterface),
    .getGnssInterface = dijun_get_gnss_interface,
};
