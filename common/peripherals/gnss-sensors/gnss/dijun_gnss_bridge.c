/* SPDX-License-Identifier: Apache-2.0
 * dijun_gnss_bridge.c - Wave 4.9B Track 5 Zero-Container Four-Tier GNSS & Native NLP Bridge
 *
 *   1. Pre-warms dijun_nlp_resolver AND triggers 6h MediaTek HTTPS :443 QEPO/EPO.DAT refresh
 *      on ENABLE/START so outdoor cold TTFF drops to ~3s and indoor/pure-NETWORK fixes return
 *      in <= 150ms with full field_flags = 0xFF + synthetic $GNGGA/$GNRMC.
 *   2. Zero Android container dependency (allow_container_assist = false by default).
 *   3. Eliminates 50Hz /dev/gps2scp poll storm, preserves meas_enabled + started across Sidecar
 *      reconnects, and writes privacy-safe bounded rotating telemetry.
 *
 * ZERO fchmod(), ZERO abort(), ZERO emutls.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "dijun_gnss_proto.h"
#include "dijun_nlp_resolver.h"

#define GNSS_BRIDGE_BUILD_ID      "w49b-t5-gnss-bridge-20261129"
#define GNSS_BRIDGE_LOG_MAX_BYTES 65536U

static volatile sig_atomic_t g_stop = 0;
static size_t g_bridge_log_bytes = 0;
static int    g_bridge_log_inited = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

typedef struct {
    const char *sock_path;
    const char *sidecar_sock;
    const char *nmea_dev;
    const char *nlp_config;
    int         use_sidecar;
    int         allow_gps2scp_fallback;
    int         mock_mode;
    int         allow_self_uid;
    int         max_sessions;
    int         tick_ms;
    int         nlp_delay_override_ms;
} GnssBridgeCfg;

typedef struct {
    DijunGnssWireLocation loc;
    int                   has_loc;
    uint64_t              last_hw_fix_ms;
    DijunGnssWireSvItem   svs[OHOS_GNSS_MAX_SVS];
    uint32_t              sv_count;
    int16_t               used_prns[64];
    uint32_t              used_count;
    uint32_t              agps_injected_count;
    uint32_t              nlp_emitted_count;
    uint32_t              hw_emitted_count;
} NmeaState;

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int64_t monotonic_ns(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int64_t realtime_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 1763942400000LL;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void bridge_log(const char *fmt, ...)
{
    if (g_bridge_log_bytes >= GNSS_BRIDGE_LOG_MAX_BYTES) return;
    const char *path = getenv("DIJUN_GNSS_BRIDGE_LOG");
    if (!path || !path[0]) {
        path = "/data/vendor/gnss/gnss_bridge_dijun.log";
    }
    char buf[384];
    uint64_t ms = monotonic_ms();
    int pfx = snprintf(buf, sizeof(buf), "[%llu.%03llu] vdi-build=%s ",
                       (unsigned long long)(ms / 1000ULL),
                       (unsigned long long)(ms % 1000ULL),
                       GNSS_BRIDGE_BUILD_ID);
    if (pfx < 0 || (size_t)pfx >= sizeof(buf) - 2U) return;

    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + pfx, sizeof(buf) - (size_t)pfx - 2U, fmt, ap);
    va_end(ap);
    if (n < 0) return;

    size_t len = (size_t)pfx + (size_t)n;
    if (len > sizeof(buf) - 2U) len = sizeof(buf) - 2U;
    if (len == 0U || buf[len - 1U] != '\n') buf[len++] = '\n';
    buf[len] = '\0';

    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | (g_bridge_log_inited ? O_APPEND : O_TRUNC);
    int fd = open(path, flags, 0644);
    if (fd >= 0) {
        g_bridge_log_inited = 1;
        ssize_t wn = write(fd, buf, len);
        if (wn > 0) g_bridge_log_bytes += (size_t)wn;
        close(fd);
    }
}

static int should_open_nmea_fallback(const GnssBridgeCfg *cfg)
{
    if (cfg->mock_mode || !cfg->nmea_dev || !cfg->nmea_dev[0]) return 0;
    if (strcmp(cfg->nmea_dev, "/dev/gps2scp") == 0 && !cfg->allow_gps2scp_fallback) {
        return 0;
    }
    return 1;
}

static int send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    int retries = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += (size_t)n;
            retries = 0;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && retries < 40) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            (void)poll(&pfd, 1, 20);
            retries++;
            continue;
        }
        return (n == 0) ? -EPIPE : -errno;
    }
    return 0;
}

static int send_frame(int fd, uint16_t msg_type, const void *payload, uint32_t plen)
{
    DijunGnssFrameHdr hdr;
    hdr.magic       = DIJUN_GNSS_WIRE_MAGIC;
    hdr.version     = DIJUN_GNSS_WIRE_VERSION;
    hdr.msg_type    = msg_type;
    hdr.payload_len = plen;
    hdr.reserved    = 0u;
    int rc = send_all(fd, &hdr, sizeof(hdr));
    if (rc == 0 && plen > 0u && payload) {
        rc = send_all(fd, payload, plen);
    }
    return rc;
}

static int recv_exact(int fd, void *buf, size_t len, int timeout_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (prc == 0) return -ETIMEDOUT;
        ssize_t r = recv(fd, p + off, len - off, 0);
        if (r == 0) return -EPIPE;
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -errno;
        }
        off += (size_t)r;
    }
    return 0;
}

static int check_peer_cred(int client_fd, int allow_self_uid)
{
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) return -errno;
    if (cred.uid == 0u ||
        cred.uid == DIJUN_UID_LOCATION_HOST ||
        cred.uid == DIJUN_UID_GPS ||
        cred.uid == DIJUN_UID_SYSTEM ||
        (allow_self_uid && cred.uid == geteuid())) {
        return 0;
    }
    return -EACCES;
}

static int connect_sidecar_nonblock(const char *path)
{
    if (!path || !*path) return -EINVAL;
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
        if (poll(&pfd, 1, 150) <= 0) {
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

static double nmea_degmin_to_deg(const char *val, char hemi)
{
    if (!val || !*val) return 0.0;
    double raw = strtod(val, NULL);
    int deg = (int)(raw / 100.0);
    double mins = raw - (double)deg * 100.0;
    double res = (double)deg + mins / 60.0;
    if (hemi == 'S' || hemi == 'W') res = -res;
    return res;
}

static int verify_nmea_checksum(const char *line)
{
    if (!line || line[0] != '$') return 0;
    const char *star = strchr(line, '*');
    if (!star || !isxdigit((unsigned char)star[1]) || !isxdigit((unsigned char)star[2])) return 0;
    uint8_t calc = 0u;
    for (const char *p = line + 1; p < star; ++p) calc ^= (uint8_t)(*p);
    unsigned int want = 0u;
    if (sscanf(star + 1, "%2x", &want) != 1) return 0;
    return ((unsigned int)calc == want) ? 1 : 0;
}

static void send_nmea_sentence(int client_fd, const char *body_without_dollar_and_star)
{
    if (client_fd < 0 || !body_without_dollar_and_star || !body_without_dollar_and_star[0]) return;
    uint8_t cs = 0u;
    for (const char *p = body_without_dollar_and_star; *p; ++p) cs ^= (uint8_t)(*p);
    char sentence[256];
    int nlen = snprintf(sentence, sizeof(sentence), "$%s*%02X\r\n",
                        body_without_dollar_and_star, (unsigned)cs);
    if (nlen <= 0 || (size_t)nlen >= sizeof(sentence)) return;

    uint8_t nbuf[sizeof(DijunGnssWireNmeaHdr) + 256u];
    DijunGnssWireNmeaHdr nh = {
        .timestamp_ms = realtime_ms(),
        .length       = (uint32_t)nlen,
        .reserved     = 0u,
    };
    memcpy(nbuf, &nh, sizeof(nh));
    memcpy(nbuf + sizeof(nh), sentence, (size_t)nlen);
    (void)send_frame(client_fd, DIJUN_GNSS_EVT_NMEA, nbuf, (uint32_t)(sizeof(nh) + (size_t)nlen));
}

static float nmea411_carrier_freq(uint8_t constellation, char sig_id)
{
    switch (constellation) {
    case OHOS_GNSS_CONSTELLATION_GPS:
        if (sig_id == '6' || sig_id == '7' || sig_id == '8') return DIJUN_GNSS_FREQ_GPS_L5_HZ;
        return DIJUN_GNSS_FREQ_GPS_L1_HZ;
    case OHOS_GNSS_CONSTELLATION_BEIDOU:
        if (sig_id == '5' || sig_id == 'B' || sig_id == 'b') return DIJUN_GNSS_FREQ_BDS_B2A_HZ;
        if (sig_id == '3') return DIJUN_GNSS_FREQ_BDS_B1C_HZ;
        return DIJUN_GNSS_FREQ_BDS_B1I_HZ;
    case OHOS_GNSS_CONSTELLATION_GALILEO:
        if (sig_id == '1' || sig_id == '2') return DIJUN_GNSS_FREQ_GAL_E5A_HZ;
        return DIJUN_GNSS_FREQ_GAL_E1_HZ;
    case OHOS_GNSS_CONSTELLATION_GLONASS:
        return DIJUN_GNSS_FREQ_GLO_G1_HZ;
    default:
        return DIJUN_GNSS_FREQ_GPS_L1_HZ;
    }
}

static int split_csv(char *line, char **fields, int max_fields)
{
    int cnt = 0;
    char *p = line;
    char *star = strchr(p, '*');
    if (star) *star = '\0';
    while (cnt < max_fields) {
        fields[cnt++] = p;
        char *comma = strchr(p, ',');
        if (!comma) break;
        *comma = '\0';
        p = comma + 1;
    }
    return cnt;
}

static bool sv_is_used(const NmeaState *st, int16_t prn)
{
    for (uint32_t i = 0; i < st->used_count; ++i) {
        if (st->used_prns[i] == prn) return true;
    }
    return false;
}

static void parse_nmea_line(NmeaState *st, const char *raw_line, int client_fd)
{
    if (!verify_nmea_checksum(raw_line)) return;

    size_t nlen = strlen(raw_line);
    if (client_fd >= 0 && nlen > 0u && nlen < 512u) {
        uint8_t nbuf[sizeof(DijunGnssWireNmeaHdr) + 512u];
        DijunGnssWireNmeaHdr nh = {
            .timestamp_ms = realtime_ms(),
            .length       = (uint32_t)nlen,
            .reserved     = 0u,
        };
        memcpy(nbuf, &nh, sizeof(nh));
        memcpy(nbuf + sizeof(nh), raw_line, nlen);
        (void)send_frame(client_fd, DIJUN_GNSS_EVT_NMEA, nbuf, (uint32_t)(sizeof(nh) + nlen));
    }

    char copy[256];
    snprintf(copy, sizeof(copy), "%s", raw_line);
    char *f[32];
    int nf = split_csv(copy, f, 32);
    if (nf < 4 || strlen(f[0]) < 6u) return;

    const char *talker = f[0] + 1;
    const char *type   = f[0] + 3;

    if (strcmp(type, "GGA") == 0 && nf >= 10) {
        int fix_q = atoi(f[6]);
        if (fix_q > 0 && f[2][0] && f[4][0]) {
            st->loc.latitude  = nmea_degmin_to_deg(f[2], f[3][0]);
            st->loc.longitude = nmea_degmin_to_deg(f[4], f[5][0]);
            st->loc.altitude  = strtod(f[9], NULL);
            float hdop        = f[8][0] ? (float)strtod(f[8], NULL) : 1.0f;
            st->loc.horizontal_accuracy = hdop * 2.5f;
            st->loc.vertical_accuracy   = hdop * 4.0f;
            st->loc.field_flags |= OHOS_LOC_LAT_LON_VALID | OHOS_LOC_ALTITUDE_VALID |
                                   OHOS_LOC_H_ACC_VALID | OHOS_LOC_V_ACC_VALID;
            st->loc.time_for_fix     = realtime_ms();
            st->loc.time_since_boot  = monotonic_ns();
            st->loc.time_uncertainty = 1000000ULL;
            st->has_loc              = 1;
            st->last_hw_fix_ms       = monotonic_ms();
            st->hw_emitted_count++;
            if (st->hw_emitted_count == 1u || (st->hw_emitted_count % 30u) == 0u) {
                bridge_log("hw-fix-nmea#%u acc=%.1fm alt_valid=1",
                           st->hw_emitted_count, (double)st->loc.horizontal_accuracy);
            }
            if (client_fd >= 0) {
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_LOCATION, &st->loc, sizeof(st->loc));
            }
        }
    } else if (strcmp(type, "RMC") == 0 && nf >= 9) {
        if (f[2][0] == 'A' && f[3][0] && f[5][0]) {
            st->loc.latitude  = nmea_degmin_to_deg(f[3], f[4][0]);
            st->loc.longitude = nmea_degmin_to_deg(f[5], f[6][0]);
            st->loc.speed     = f[7][0] ? (float)(strtod(f[7], NULL) * 0.514444) : 0.0f;
            st->loc.bearing   = f[8][0] ? (float)strtod(f[8], NULL) : 0.0f;
            st->loc.speed_accuracy   = 0.3f;
            st->loc.bearing_accuracy = 2.0f;
            st->loc.field_flags |= OHOS_LOC_LAT_LON_VALID | OHOS_LOC_SPEED_VALID |
                                   OHOS_LOC_BEARING_VALID | OHOS_LOC_S_ACC_VALID | OHOS_LOC_B_ACC_VALID;
            st->loc.time_for_fix     = realtime_ms();
            st->loc.time_since_boot  = monotonic_ns();
            st->has_loc              = 1;
            st->last_hw_fix_ms       = monotonic_ms();
            if (client_fd >= 0) {
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_LOCATION, &st->loc, sizeof(st->loc));
            }
        }
    } else if (strcmp(type, "GSA") == 0 && nf >= 15) {
        for (int i = 3; i < 15 && st->used_count < 64u; ++i) {
            if (f[i][0]) {
                int16_t prn = (int16_t)atoi(f[i]);
                if (prn > 0 && !sv_is_used(st, prn)) st->used_prns[st->used_count++] = prn;
            }
        }
    } else if (strcmp(type, "GSV") == 0 && nf >= 4) {
        uint8_t cons = OHOS_GNSS_CONSTELLATION_GPS;
        if ((talker[0] == 'G' && talker[1] == 'B') || (talker[0] == 'B' && talker[1] == 'D')) {
            cons = OHOS_GNSS_CONSTELLATION_BEIDOU;
        } else if (talker[0] == 'G' && talker[1] == 'A') {
            cons = OHOS_GNSS_CONSTELLATION_GALILEO;
        } else if (talker[0] == 'G' && talker[1] == 'L') {
            cons = OHOS_GNSS_CONSTELLATION_GLONASS;
        }

        int total_msgs = atoi(f[1]);
        int msg_num    = atoi(f[2]);
        if (msg_num == 1 && st->sv_count >= OHOS_GNSS_MAX_SVS - 16u) st->sv_count = 0u;
        char sig_id = '1';
        int sv_fields_end = nf;
        if (nf > 4 && ((nf - 4) % 4) == 1) {
            sig_id = f[nf - 1][0] ? f[nf - 1][0] : '1';
            sv_fields_end = nf - 1;
        }
        float freq_hz = nmea411_carrier_freq(cons, sig_id);

        for (int i = 4; i + 3 < sv_fields_end && st->sv_count < OHOS_GNSS_MAX_SVS; i += 4) {
            if (!f[i][0]) continue;
            DijunGnssWireSvItem *sv = &st->svs[st->sv_count++];
            memset(sv, 0, sizeof(*sv));
            sv->satellite_id       = (int16_t)atoi(f[i]);
            sv->constellation_type = cons;
            sv->elevation          = f[i + 1][0] ? (float)strtod(f[i + 1], NULL) : 0.0f;
            sv->azimuth            = f[i + 2][0] ? (float)strtod(f[i + 2], NULL) : 0.0f;
            sv->cn0                = f[i + 3][0] ? (float)strtod(f[i + 3], NULL) : 0.0f;
            sv->carrier_frequency  = freq_hz;
            sv->additional_info    = OHOS_SV_INFO_EPHEMERIS_EXIST | OHOS_SV_INFO_CARRIER_FREQ_EXIST;
            if (sv_is_used(st, sv->satellite_id) || sv->cn0 >= 25.0f) {
                sv->additional_info |= OHOS_SV_INFO_USED_IN_FIX;
            }
        }
        if (msg_num >= total_msgs && st->sv_count > 0u && client_fd >= 0) {
            uint8_t sbuf[sizeof(DijunGnssWireSvHdr) + OHOS_GNSS_MAX_SVS * sizeof(DijunGnssWireSvItem)];
            DijunGnssWireSvHdr sh = { .count = st->sv_count, .reserved = 0u };
            size_t blen = sizeof(sh) + (size_t)st->sv_count * sizeof(DijunGnssWireSvItem);
            memcpy(sbuf, &sh, sizeof(sh));
            memcpy(sbuf + sizeof(sh), st->svs, (size_t)st->sv_count * sizeof(DijunGnssWireSvItem));
            (void)send_frame(client_fd, DIJUN_GNSS_EVT_SV_STATUS, sbuf, (uint32_t)blen);
        }
    }
}

static void emit_mock_dualband_fix(int client_fd, uint32_t seq)
{
    DijunGnssWireLocation loc;
    memset(&loc, 0, sizeof(loc));
    loc.field_flags         = 0xFFu;
    loc.latitude            = 39.904200 + (double)(seq % 5u) * 0.000010;
    loc.longitude           = 116.407400 + (double)(seq % 5u) * 0.000010;
    loc.altitude            = 48.5;
    loc.horizontal_accuracy = 1.8f;
    loc.vertical_accuracy   = 2.6f;
    loc.speed               = 1.25f;
    loc.bearing             = 90.0f;
    loc.speed_accuracy      = 0.2f;
    loc.bearing_accuracy    = 1.5f;
    loc.time_for_fix        = realtime_ms();
    loc.time_since_boot     = monotonic_ns();
    loc.time_uncertainty    = 500000ULL;
    (void)send_frame(client_fd, DIJUN_GNSS_EVT_LOCATION, &loc, sizeof(loc));

    static const DijunGnssWireSvItem kSvs[8] = {
        { 1,  OHOS_GNSS_CONSTELLATION_GPS,     0, 41.5f, 65.0f, 120.0f, DIJUN_GNSS_FREQ_GPS_L1_HZ,  0x0Du },
        { 1,  OHOS_GNSS_CONSTELLATION_GPS,     0, 43.2f, 65.0f, 120.0f, DIJUN_GNSS_FREQ_GPS_L5_HZ,  0x0Du },
        { 19, OHOS_GNSS_CONSTELLATION_BEIDOU,  0, 44.0f, 72.0f, 210.0f, DIJUN_GNSS_FREQ_BDS_B1I_HZ, 0x0Du },
        { 19, OHOS_GNSS_CONSTELLATION_BEIDOU,  0, 46.1f, 72.0f, 210.0f, DIJUN_GNSS_FREQ_BDS_B2A_HZ, 0x0Du },
        { 25, OHOS_GNSS_CONSTELLATION_BEIDOU,  0, 42.3f, 54.0f, 305.0f, DIJUN_GNSS_FREQ_BDS_B1C_HZ, 0x0Du },
        { 7,  OHOS_GNSS_CONSTELLATION_GALILEO, 0, 39.8f, 48.0f, 45.0f,  DIJUN_GNSS_FREQ_GAL_E1_HZ,  0x0Du },
        { 7,  OHOS_GNSS_CONSTELLATION_GALILEO, 0, 41.0f, 48.0f, 45.0f,  DIJUN_GNSS_FREQ_GAL_E5A_HZ, 0x0Du },
        { 12, OHOS_GNSS_CONSTELLATION_GLONASS, 0, 38.4f, 40.0f, 330.0f, DIJUN_GNSS_FREQ_GLO_G1_HZ,  0x0Du },
    };
    uint8_t sbuf[sizeof(DijunGnssWireSvHdr) + sizeof(kSvs)];
    DijunGnssWireSvHdr sh = { .count = 8u, .reserved = 0u };
    memcpy(sbuf, &sh, sizeof(sh));
    memcpy(sbuf + sizeof(sh), kSvs, sizeof(kSvs));
    (void)send_frame(client_fd, DIJUN_GNSS_EVT_SV_STATUS, sbuf, sizeof(sbuf));

    send_nmea_sentence(client_fd, "GNGGA,120000.00,3954.2520,N,11624.4440,E,1,08,0.8,48.5,M,0.0,M,,");
}

static void deg_to_nmea_dm(double deg, int is_lon, char *out, size_t cap, char *hemi)
{
    double a = fabs(deg);
    int d = (int)a;
    double m = (a - (double)d) * 60.0;
    if (is_lon) {
        *hemi = (deg < 0.0) ? 'W' : 'E';
        snprintf(out, cap, "%03d%07.4f", d, m);
    } else {
        *hemi = (deg < 0.0) ? 'S' : 'N';
        snprintf(out, cap, "%02d%07.4f", d, m);
    }
}

static void emit_nlp_assisted_fix(int client_fd, int sc_fd, const DijunNlpFix *fix,
                                  int inject_agps, NmeaState *st)
{
    if (!fix || client_fd < 0) return;
    DijunGnssWireLocation loc;
    memset(&loc, 0, sizeof(loc));
    loc.field_flags         = 0xFFu;
    loc.latitude            = fix->latitude;
    loc.longitude           = fix->longitude;
    loc.altitude            = fix->altitude;
    loc.horizontal_accuracy = (fix->accuracy_m >= 8.0f) ? fix->accuracy_m : 10.0f;
    loc.vertical_accuracy   = (fix->vertical_accuracy_m > 0.0f) ? fix->vertical_accuracy_m : 15.0f;
    loc.speed               = 0.0f;
    loc.bearing             = 0.0f;
    loc.speed_accuracy      = 0.5f;
    loc.bearing_accuracy    = 15.0f;
    loc.time_for_fix        = realtime_ms();
    loc.time_since_boot     = monotonic_ns();
    loc.time_uncertainty    = 10000000ULL;
    (void)send_frame(client_fd, DIJUN_GNSS_EVT_LOCATION, &loc, sizeof(loc));

    char lat_dm[24], lon_dm[24];
    char ns = 'N', ew = 'E';
    deg_to_nmea_dm(fix->latitude, 0, lat_dm, sizeof(lat_dm), &ns);
    deg_to_nmea_dm(fix->longitude, 1, lon_dm, sizeof(lon_dm), &ew);
    time_t sec = (time_t)(loc.time_for_fix / 1000LL);
    struct tm gmt;
    memset(&gmt, 0, sizeof(gmt));
    gmtime_r(&sec, &gmt);
    char gga_body[160], rmc_body[160];
    snprintf(gga_body, sizeof(gga_body),
             "GNGGA,%02d%02d%02d.00,%s,%c,%s,%c,1,06,1.8,%.1f,M,0.0,M,,",
             gmt.tm_hour, gmt.tm_min, gmt.tm_sec, lat_dm, ns, lon_dm, ew, fix->altitude);
    snprintf(rmc_body, sizeof(rmc_body),
             "GNRMC,%02d%02d%02d.00,A,%s,%c,%s,%c,0.0,0.0,%02d%02d%02d,,,A",
             gmt.tm_hour, gmt.tm_min, gmt.tm_sec, lat_dm, ns, lon_dm, ew,
             gmt.tm_mday, gmt.tm_mon + 1, (gmt.tm_year + 1900) % 100);
    send_nmea_sentence(client_fd, gga_body);
    send_nmea_sentence(client_fd, rmc_body);

    if (st) {
        st->nlp_emitted_count++;
        if (st->nlp_emitted_count == 1u || (st->nlp_emitted_count % 15u) == 0u) {
            bridge_log("nlp-fix#%u src=%d flags=0x%02x acc=%.1fm vAcc=%.1fm has_alt=%d aps=%u cells=%u",
                       st->nlp_emitted_count, (int)fix->source, (unsigned)loc.field_flags,
                       (double)loc.horizontal_accuracy, (double)loc.vertical_accuracy,
                       fix->has_altitude, fix->matched_aps, fix->matched_cells);
        }
    }

    if (inject_agps && sc_fd >= 0) {
        DijunGnssWireAgpsLoc iloc;
        memset(&iloc, 0, sizeof(iloc));
        iloc.latitude   = fix->latitude;
        iloc.longitude  = fix->longitude;
        iloc.accuracy_m = loc.horizontal_accuracy;
        (void)send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &iloc, sizeof(iloc));
    }
}

static void run_session(int client_fd, const GnssBridgeCfg *cfg, DijunNlpResolver *nlp)
{
    int sc_fd        = -1;
    int nmea_fd      = -1;
    int enabled      = 0;
    int started      = 0;
    int meas_enabled = 0;
    uint32_t mock_seq = 0u;
    uint64_t start_mono_ms = 0ULL;
    uint64_t next_tick_ms = monotonic_ms();
    uint64_t next_sc_try_ms = 0ULL;
    uint64_t next_nlp_emit_ms = 0ULL;
    uint64_t next_epo_check_ms = 0ULL;
    NmeaState nstate;
    memset(&nstate, 0, sizeof(nstate));

    char nmea_line[256];
    size_t nmea_pos = 0u;
    uint8_t *io_buf = (uint8_t *)malloc(DIJUN_GNSS_MAX_PAYLOAD);
    if (!io_buf) return;

    if (should_open_nmea_fallback(cfg)) {
        nmea_fd = open(cfg->nmea_dev, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    }

    while (!g_stop) {
        uint64_t now = monotonic_ms();
        if (!cfg->mock_mode && cfg->use_sidecar && sc_fd < 0 && now >= next_sc_try_ms) {
            sc_fd = connect_sidecar_nonblock(cfg->sidecar_sock);
            next_sc_try_ms = now + 250ULL;
            if (sc_fd >= 0) {
                bridge_log("sidecar_connected=%s enabled=%d started=%d meas=%d",
                           cfg->sidecar_sock, enabled, started, meas_enabled);
                if (enabled || started) {
                    (void)send_frame(sc_fd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u);
                }
                if (meas_enabled) {
                    (void)send_frame(sc_fd, DIJUN_GNSS_CMD_MEAS_ENABLE, NULL, 0u);
                }
                if (started) {
                    DijunGnssWireAgpsTime itime;
                    itime.time_ms        = realtime_ms();
                    itime.time_ref_ms    = (int64_t)monotonic_ms();
                    itime.uncertainty_ms = 500;
                    itime.reserved       = 0u;
                    (void)send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_TIME, &itime, sizeof(itime));
                    (void)send_frame(sc_fd, DIJUN_GNSS_CMD_START, NULL, 0u);
                }
            }
        }

        struct pollfd pfds[3];
        int nfds = 0;
        pfds[nfds].fd = client_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        int sc_idx = -1, nm_idx = -1;
        if (sc_fd >= 0) {
            sc_idx = nfds;
            pfds[nfds].fd = sc_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        if (nmea_fd >= 0) {
            nm_idx = nfds;
            pfds[nfds].fd = nmea_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }

        int prc = poll(pfds, (nfds_t)nfds, 25);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            DijunGnssFrameHdr hdr;
            if (recv_exact(client_fd, &hdr, sizeof(hdr), 500) != 0) break;
            if (hdr.magic != DIJUN_GNSS_WIRE_MAGIC || hdr.version != DIJUN_GNSS_WIRE_VERSION ||
                hdr.payload_len > DIJUN_GNSS_MAX_PAYLOAD) {
                break;
            }
            if (hdr.payload_len > 0u) {
                if (recv_exact(client_fd, io_buf, hdr.payload_len, 500) != 0) break;
            }
            if (hdr.msg_type == DIJUN_GNSS_CMD_ENABLE) {
                enabled = 1;
                bridge_log("cmd=ENABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                if (sc_fd >= 0) (void)send_frame(sc_fd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u);
                if (!cfg->mock_mode && nlp && nlp->cfg.enabled) {
                    uint64_t pnow = monotonic_ms();
                    int64_t  prtc = realtime_ms();
                    DijunNlpFix warm_fix;
                    (void)dijun_nlp_resolve(nlp, pnow, prtc, &warm_fix);
                    (void)dijun_nlp_maybe_refresh_epo(nlp, pnow, prtc);
                }
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_DISABLE) {
                enabled = 0;
                started = 0;
                bridge_log("cmd=DISABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                if (sc_fd >= 0) (void)send_frame(sc_fd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u);
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_START) {
                enabled = 1;
                started = 1;
                start_mono_ms = monotonic_ms();
                next_nlp_emit_ms = 0ULL;
                bridge_log("cmd=START sc_fd=%d nlp_enabled=%d", sc_fd >= 0 ? 1 : 0, (nlp && nlp->cfg.enabled) ? 1 : 0);
                DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_BEGIN, .reserved = 0u };
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_STATUS, &ws, sizeof(ws));
                if (sc_fd >= 0) {
                    DijunGnssWireAgpsTime itime;
                    itime.time_ms        = realtime_ms();
                    itime.time_ref_ms    = (int64_t)start_mono_ms;
                    itime.uncertainty_ms = 500;
                    itime.reserved       = 0u;
                    (void)send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_TIME, &itime, sizeof(itime));
                    (void)send_frame(sc_fd, DIJUN_GNSS_CMD_START, NULL, 0u);
                }
                /* Fast <= 150ms path: if pre-warmed fix is ready and HW GNSS is stale, emit immediately */
                if (!cfg->mock_mode && nlp && nlp->cfg.enabled && nstate.last_hw_fix_ms == 0ULL &&
                    nlp->has_last_fix && start_mono_ms >= nlp->last_resolve_mono_ms &&
                    (start_mono_ms - nlp->last_resolve_mono_ms) <= 15000ULL &&
                    cfg->nlp_delay_override_ms < 0) {
                    emit_nlp_assisted_fix(client_fd, sc_fd, &nlp->last_fix, nlp->cfg.inject_agps_ref_loc, &nstate);
                    next_nlp_emit_ms = start_mono_ms + 2000ULL;
                }
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_STOP) {
                started = 0;
                bridge_log("cmd=STOP hw=%u nlp=%u", nstate.hw_emitted_count, nstate.nlp_emitted_count);
                DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_END, .reserved = 0u };
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_STATUS, &ws, sizeof(ws));
                if (sc_fd >= 0) (void)send_frame(sc_fd, DIJUN_GNSS_CMD_STOP, NULL, 0u);
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_MEAS_ENABLE) {
                meas_enabled = 1;
                bridge_log("cmd=MEAS_ENABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                if (sc_fd >= 0) (void)send_frame(sc_fd, DIJUN_GNSS_CMD_MEAS_ENABLE, NULL, 0u);
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_MEAS_DISABLE) {
                meas_enabled = 0;
                bridge_log("cmd=MEAS_DISABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                if (sc_fd >= 0) (void)send_frame(sc_fd, DIJUN_GNSS_CMD_MEAS_DISABLE, NULL, 0u);
            } else if (hdr.msg_type >= DIJUN_GNSS_CMD_INJECT_TIME && hdr.msg_type <= DIJUN_GNSS_CMD_DELETE_AIDING) {
                nstate.agps_injected_count++;
                if (sc_fd >= 0) {
                    (void)send_frame(sc_fd, hdr.msg_type, hdr.payload_len ? io_buf : NULL, hdr.payload_len);
                }
                DijunGnssWireAgpsAck ack;
                ack.cmd_opcode     = hdr.msg_type;
                ack.status         = 0;
                ack.injected_count = nstate.agps_injected_count;
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_AGPS_ACK, &ack, sizeof(ack));
            }
        }

        if (sc_idx >= 0 && (pfds[sc_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            DijunGnssFrameHdr shdr;
            if (recv_exact(sc_fd, &shdr, sizeof(shdr), 500) != 0 ||
                shdr.magic != DIJUN_GNSS_WIRE_MAGIC || shdr.payload_len > DIJUN_GNSS_MAX_PAYLOAD) {
                close(sc_fd);
                sc_fd = -1;
            } else {
                if (shdr.payload_len == 0u || recv_exact(sc_fd, io_buf, shdr.payload_len, 500) == 0) {
                    if (shdr.msg_type == DIJUN_GNSS_EVT_LOCATION &&
                        shdr.payload_len >= sizeof(DijunGnssWireLocation)) {
                        DijunGnssWireLocation hwloc;
                        memcpy(&hwloc, io_buf, sizeof(hwloc));
                        nstate.last_hw_fix_ms = monotonic_ms();
                        nstate.hw_emitted_count++;
                        if (nstate.hw_emitted_count == 1u || (nstate.hw_emitted_count % 30u) == 0u) {
                            bridge_log("hw-fix-sidecar#%u acc=%.1fm alt_valid=%u",
                                       nstate.hw_emitted_count,
                                       (double)hwloc.horizontal_accuracy,
                                       (unsigned)((hwloc.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u ? 1u : 0u));
                        }
                        if (nlp) {
                            dijun_nlp_learn_from_hw_fix(nlp, hwloc.latitude, hwloc.longitude,
                                                        hwloc.altitude, hwloc.horizontal_accuracy,
                                                        realtime_ms());
                        }
                    }
                    (void)send_frame(client_fd, shdr.msg_type, shdr.payload_len ? io_buf : NULL, shdr.payload_len);
                } else {
                    close(sc_fd);
                    sc_fd = -1;
                }
            }
        }

        if (nm_idx >= 0 && (pfds[nm_idx].revents & POLLIN) != 0) {
            char rbuf[512];
            ssize_t nr = read(nmea_fd, rbuf, sizeof(rbuf));
            if (nr > 0) {
                for (ssize_t i = 0; i < nr; ++i) {
                    char ch = rbuf[i];
                    if (ch == '\r') continue;
                    if (ch == '\n') {
                        nmea_line[nmea_pos] = '\0';
                        if (nmea_pos > 0u && started) {
                            uint64_t prev_hw = nstate.last_hw_fix_ms;
                            parse_nmea_line(&nstate, nmea_line, client_fd);
                            if (nlp && nstate.last_hw_fix_ms != prev_hw && nstate.has_loc) {
                                dijun_nlp_learn_from_hw_fix(nlp, nstate.loc.latitude,
                                                            nstate.loc.longitude,
                                                            nstate.loc.altitude,
                                                            nstate.loc.horizontal_accuracy,
                                                            realtime_ms());
                            }
                        }
                        nmea_pos = 0u;
                    } else if (nmea_pos + 1u < sizeof(nmea_line)) {
                        nmea_line[nmea_pos++] = ch;
                    }
                }
            }
        }

        now = monotonic_ms();
        if (!cfg->mock_mode && enabled && nlp && nlp->cfg.enabled && now >= next_epo_check_ms) {
            (void)dijun_nlp_maybe_refresh_epo(nlp, now, realtime_ms());
            next_epo_check_ms = now + 300000ULL; /* Check 6h expiry every 5 min while active */
        }

        if (cfg->mock_mode && started && now >= next_tick_ms) {
            emit_mock_dualband_fix(client_fd, mock_seq++);
            next_tick_ms = now + (uint64_t)(cfg->tick_ms > 0 ? cfg->tick_ms : 100);
        } else if (!cfg->mock_mode && started && nlp && nlp->cfg.enabled) {
            uint32_t delay_ms = (cfg->nlp_delay_override_ms >= 0)
                                    ? (uint32_t)cfg->nlp_delay_override_ms
                                    : nlp->cfg.fallback_delay_ms;
            int hw_stale = (nstate.last_hw_fix_ms == 0ULL) ||
                           (now >= nstate.last_hw_fix_ms && (now - nstate.last_hw_fix_ms) >= 5000ULL);
            if (hw_stale && now >= start_mono_ms + (uint64_t)delay_ms && now >= next_nlp_emit_ms) {
                DijunNlpFix nfix;
                if (dijun_nlp_resolve(nlp, now, realtime_ms(), &nfix) == 0) {
                    emit_nlp_assisted_fix(client_fd, sc_fd, &nfix, nlp->cfg.inject_agps_ref_loc, &nstate);
                }
                next_nlp_emit_ms = now + 2000ULL;
            }
        }
    }

    if (sc_fd >= 0) close(sc_fd);
    if (nmea_fd >= 0) close(nmea_fd);
    free(io_buf);
}

int main(int argc, char **argv)
{
    GnssBridgeCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_path              = DIJUN_GNSS_DEFAULT_INNER_SOCK;
    cfg.sidecar_sock           = DIJUN_GNSS_DEFAULT_SIDECAR_SOCK;
    cfg.nmea_dev               = DIJUN_GNSS_DEFAULT_STPGPS_DEV;
    cfg.nlp_config             = NULL;
    cfg.use_sidecar            = 1;
    cfg.allow_gps2scp_fallback = 0;
    cfg.tick_ms                = 100;
    cfg.nlp_delay_override_ms  = -1;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_gnss_bridge %s\n", GNSS_BRIDGE_BUILD_ID);
            return 0;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            cfg.sock_path = argv[++i];
        } else if (strcmp(argv[i], "--sidecar-sock") == 0 && i + 1 < argc) {
            cfg.sidecar_sock = argv[++i];
        } else if (strcmp(argv[i], "--no-sidecar") == 0) {
            cfg.use_sidecar = 0;
        } else if (strcmp(argv[i], "--nmea-dev") == 0 && i + 1 < argc) {
            cfg.nmea_dev = argv[++i];
        } else if (strcmp(argv[i], "--enable-gps2scp-fallback") == 0) {
            cfg.allow_gps2scp_fallback = 1;
        } else if (strcmp(argv[i], "--nlp-config") == 0 && i + 1 < argc) {
            cfg.nlp_config = argv[++i];
        } else if (strcmp(argv[i], "--nlp-delay-ms") == 0 && i + 1 < argc) {
            cfg.nlp_delay_override_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--mock-gnss") == 0) {
            cfg.mock_mode = 1;
            cfg.use_sidecar = 0;
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            cfg.allow_self_uid = 1;
        } else if (strcmp(argv[i], "--max-sessions") == 0 && i + 1 < argc) {
            cfg.max_sessions = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--tick-ms") == 0 && i + 1 < argc) {
            cfg.tick_ms = atoi(argv[++i]);
        }
    }

    DijunNlpResolver *nlp = (DijunNlpResolver *)calloc(1, sizeof(*nlp));
    if (nlp) {
        (void)dijun_nlp_init(nlp, cfg.nlp_config);
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        free(nlp);
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(cfg.sock_path) >= sizeof(addr.sun_path)) {
        close(lfd);
        free(nlp);
        return 1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", cfg.sock_path);
    unlink(cfg.sock_path);
    if (bind(lfd, (const struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 4) != 0) {
        close(lfd);
        free(nlp);
        return 1;
    }
    (void)chmod(cfg.sock_path, 0666);

    bridge_log("listen=%s sidecar=%s use_sc=%d nmea_dev=%s open_nmea=%d nlp_en=%d container_assist=%d port=%u",
               cfg.sock_path, cfg.sidecar_sock, cfg.use_sidecar,
               cfg.nmea_dev ? cfg.nmea_dev : "none",
               should_open_nmea_fallback(&cfg),
               (nlp && nlp->cfg.enabled) ? 1 : 0,
               nlp ? nlp->cfg.allow_container_assist : 0,
               nlp ? (unsigned)nlp->cfg.geolocate_port : 0u);

    int sessions = 0;
    while (!g_stop) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 100);
        if (prc <= 0) continue;
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        if (check_peer_cred(cfd, cfg.allow_self_uid) != 0) {
            close(cfd);
            continue;
        }
        bridge_log("client_accepted session=%d", sessions + 1);
        run_session(cfd, &cfg, nlp);
        close(cfd);
        sessions++;
        if (cfg.max_sessions > 0 && sessions >= cfg.max_sessions) break;
    }

    close(lfd);
    unlink(cfg.sock_path);
    free(nlp);
    return 0;
}
