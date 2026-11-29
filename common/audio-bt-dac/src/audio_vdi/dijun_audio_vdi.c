/* SPDX-License-Identifier: Apache-2.0
 * dijun_audio_vdi.c - Pure OHOS musl Audio VDI 1.0 client for HarmonyOS 207.0.0.115.
 * Connects to Bionic Sidecar /dev/unix/socket/dijun/audio.v1 via 24B SOCK_SEQPACKET
 * + SCM_RIGHTS (zero-copy memfd SPSC ring + eventfd).
 *
 * Post-Wave 4.8 Upgrades:
 *   - Unified single-stage speaker DSP ownership in Sidecar bridge (DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP)
 *     so zero double attenuation / zero double limiting occurs between VDI and Bridge.
 *   - Calibrated 15-step logarithmic HarmonyOS volume curve mapping.
 *   - Bit-Perfect USB DAC 44.1..384 kHz & raw 16/24/32-bit passthrough into memfd ring (zero down-convert).
 *   - Extra-param hooks for sound_mode (original/spatial_dap), outdoor_boost_200, and rotation_deg.
 *   - Preserves 100% of .115 vtable _Static_asserts and Track D silent ADSP incall-rec (pcmC0D15c).
 *
 * Strict VDI discipline: ZERO abort(), assert(), exit(), fchmod().
 */
#define _GNU_SOURCE
#include "iaudio_manager_vdi.h"
#include "dijun_sidecar_protocol.h"
#include "dijun_speaker_dsp.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

_Static_assert(offsetof(struct IAudioAdapterVdi, GetPortCapability) == 40, "115 capability slot");
_Static_assert(offsetof(struct IAudioAdapterVdi, UpdateAudioRoute) == 72, "115 route slot");
_Static_assert(offsetof(struct IAudioAdapterVdi, CreateCallTransfer) == 160, "115 call transfer slot 0xa0");
_Static_assert(offsetof(struct IAudioAdapterVdi, SetPhoneCallScene) == 168, "115 phone call scene slot 0xa8");
_Static_assert(sizeof(struct IAudioAdapterVdi) == 176, "115 adapter vtable size 0xb0");
_Static_assert(offsetof(struct IAudioRenderVdi, RenderFrame) == 8, "115 render frame slot");
_Static_assert(offsetof(struct IAudioRenderVdi, SetVolume) == 112, "115 set volume slot");
_Static_assert(offsetof(struct IAudioRenderVdi, SetVolumeWithRamp) == 120, "115 ramp slot");
_Static_assert(offsetof(struct IAudioRenderVdi, SetExtraParams) == 200, "115 render set extra params slot 0xc8");
_Static_assert(offsetof(struct IAudioRenderVdi, Start) == 256, "115 render start slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, CaptureFrame) == 0, "115 capture frame slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, SetMute) == 40, "115 capture mute slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, Start) == 192, "115 capture start slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, Stop) == 200, "115 capture stop slot");
_Static_assert(sizeof(struct AudioAdapterDescriptorVdi) == 24, "115 adapter descriptor size");
_Static_assert(sizeof(struct AudioSampleAttributesVdi) == 168, "115 sample attributes size");

#define DIJUN_VDI_BUILD_TAG        "postw48-audio-vdi-bt-dac-20261128"
#define DIJUN_AUDIO_DIAG_LOG_PATH  "/data/vendor/audio_vdi_diag.log"
#define DIJUN_AUDIO_DIAG_CAP_BYTES (256u * 1024u)

static pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_diag_capped = false;
static bool g_diag_id_logged = false;
static char g_diag_path_cached[256] = {0};
static char g_diag_boot_id[48] = {0};

static uint64_t vdi_mono_ms(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static void vdi_write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        off += (size_t)n;
    }
}

static void vdi_read_boot_id_locked(void) {
    if (g_diag_boot_id[0] != '\0') return;
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t nr = read(fd, g_diag_boot_id, sizeof(g_diag_boot_id) - 1u);
        close(fd);
        if (nr > 0) {
            g_diag_boot_id[nr] = '\0';
            for (ssize_t i = 0; i < nr; i++) {
                if (g_diag_boot_id[i] == '\n' || g_diag_boot_id[i] == '\r') {
                    g_diag_boot_id[i] = '\0';
                    break;
                }
            }
            if (g_diag_boot_id[0] != '\0') return;
        }
    }
    snprintf(g_diag_boot_id, sizeof(g_diag_boot_id), "unknown");
}

static const char *vdi_resolve_diag_path(void) {
    const char *env = getenv("DIJUN_AUDIO_VDI_DIAG_LOG");
    if (env && env[0] != '\0') return env;
    return DIJUN_AUDIO_DIAG_LOG_PATH;
}

static void vdi_diag_write_line_fd_locked(int fd, const char *body) {
    if (fd < 0 || g_diag_capped || !body) return;
    char line[512];
    int n = snprintf(line, sizeof(line), "[audio-vdi] mono_ms=%llu pid=%d uid=%u %s\n",
                     (unsigned long long)vdi_mono_ms(),
                     (int)getpid(), (unsigned)getuid(), body);
    if (n <= 0) return;
    size_t ulen = ((size_t)n < sizeof(line)) ? (size_t)n : (sizeof(line) - 1u);

    struct stat sb;
    size_t cur_sz = 0;
    if (fstat(fd, &sb) == 0 && sb.st_size > 0) {
        cur_sz = (size_t)sb.st_size;
    }
    const size_t cap_reserve = 112u;
    if (cur_sz + ulen + cap_reserve <= DIJUN_AUDIO_DIAG_CAP_BYTES) {
        vdi_write_all(fd, line, ulen);
        return;
    }
    g_diag_capped = true;
    char cap_line[112];
    int cn = snprintf(cap_line, sizeof(cap_line),
                      "[audio-vdi] mono_ms=%llu pid=%d log-cap-reached bytes=%zu limit=%u capped=1\n",
                      (unsigned long long)vdi_mono_ms(), (int)getpid(),
                      cur_sz, (unsigned)DIJUN_AUDIO_DIAG_CAP_BYTES);
    if (cn > 0) {
        size_t culen = ((size_t)cn < sizeof(cap_line)) ? (size_t)cn : (sizeof(cap_line) - 1u);
        if (cur_sz + culen <= DIJUN_AUDIO_DIAG_CAP_BYTES) {
            vdi_write_all(fd, cap_line, culen);
        }
    }
}

static int vdi_diag_open_and_init_locked(void) {
    const char *path = vdi_resolve_diag_path();
    if (strcmp(g_diag_path_cached, path) != 0) {
        g_diag_capped = false;
        g_diag_id_logged = false;
        snprintf(g_diag_path_cached, sizeof(g_diag_path_cached), "%s", path);
    }
    vdi_read_boot_id_locked();
    int fd = -1;
    if (!g_diag_capped || !g_diag_id_logged) {
        fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
        if (fd >= 0) {
            struct stat sb;
            if (fstat(fd, &sb) == 0 && (size_t)sb.st_size >= DIJUN_AUDIO_DIAG_CAP_BYTES) {
                g_diag_capped = true;
            }
        }
    }
    if (!g_diag_id_logged) {
        g_diag_id_logged = true;
        char id_body[256];
        snprintf(id_body, sizeof(id_body),
                 "vdi-build component=audio-vdi tag=%s boot=%s capped=%d",
                 DIJUN_VDI_BUILD_TAG, g_diag_boot_id, g_diag_capped ? 1 : 0);
        vdi_diag_write_line_fd_locked(fd, id_body);

        int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
        if (kfd >= 0) {
            char kline[320];
            int kn = snprintf(kline, sizeof(kline),
                              "<6>dijun_audio_vdi: %s pid=%d uid=%u\n",
                              id_body, (int)getpid(), (unsigned)getuid());
            if (kn > 0) {
                size_t uk = ((size_t)kn < sizeof(kline)) ? (size_t)kn : (sizeof(kline) - 1u);
                vdi_write_all(kfd, kline, uk);
            }
            close(kfd);
        }
    }
    return fd;
}

static void vdi_diag_logf(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));

static void vdi_diag_logf(const char *fmt, ...) {
    if (!fmt) return;
    char body[384];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    body[sizeof(body) - 1u] = '\0';

    pthread_mutex_lock(&g_diag_mu);
    int fd = vdi_diag_open_and_init_locked();
    if (fd >= 0) {
        vdi_diag_write_line_fd_locked(fd, body);
        close(fd);
    }
    pthread_mutex_unlock(&g_diag_mu);
}

struct vdi_adapter;

struct vdi_render {
    struct IAudioRenderVdi api;
    struct vdi_adapter *adapter;
    pthread_mutex_t lock;
    int      sock_fd;
    int      shm_fd;
    int      evt_fd;
    size_t   shm_bytes;
    struct dijun_audio_shm_ring *ring;
    uint32_t stream_id;
    uint32_t req_seq;
    bool     running;
    bool     paused;
    bool     standby;
    bool     muted;
    bool     call_mode_known;
    bool     first_frame_logged;
    uint32_t err_log_count;
    int32_t  last_err_logged;
    uint32_t consecutive_recover_fails;
    int32_t  last_recover_rc;
    uint32_t last_call_mode;
    float    volume;
    uint64_t frames_written;
    uint32_t last_route_id;
    struct dijun_audio_open_req open_req;
    struct AudioSampleAttributesVdi attrs;
    struct dijun_spk_dsp_state spk_dsp;
};

struct vdi_capture {
    struct IAudioCaptureVdi api;
    struct vdi_adapter *adapter;
    pthread_mutex_t lock;
    int      sock_fd;
    int      shm_fd;
    int      evt_fd;
    size_t   shm_bytes;
    struct dijun_audio_shm_ring *ring;
    uint32_t stream_id;
    uint32_t req_seq;
    uint32_t backend_channels;
    uint32_t last_route_id;
    bool     running;
    bool     paused;
    bool     muted;
    float    volume;
    float    gain;
    uint64_t frames_read;
    struct AudioSampleAttributesVdi attrs;
};

struct vdi_adapter {
    struct IAudioAdapterVdi api;
    pthread_mutex_t lock;
    int      ctrl_fd;
    uint32_t req_seq;
    uint32_t active_renders;
    uint32_t active_captures;
    int32_t  next_route_handle;
    int32_t  last_out_route_handle;
    bool     explicit_in_call;
    uint32_t explicit_call_mode;
    bool     has_explicit_out_route;
    bool     explicit_out_in_call;
    uint32_t explicit_out_route;
    bool     has_explicit_in_route;
    uint32_t explicit_in_route;
    bool     hvs_bypass;
    int32_t  last_effect_type;
    int32_t  last_hvs_type;
    int32_t  last_speaker_vol_index;
    uint32_t effect_param_ack_count;
    uint32_t code19_ack_count;
};

static int vdi_unsupported(void *self, ...) {
    (void)self;
    return -ENOTSUP;
}

static const char *resolve_audio_sock_path(void) {
    const char *env = getenv("DIJUN_AUDIO_SOCK_PATH");
    if (env && env[0] != '\0') return env;
    return DIJUN_SC_SOCK_DIR "/audio.v1";
}

static int connect_audio_bridge(void) {
    const char *path = resolve_audio_sock_path();
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(addr.sun_path)) return -ENAMETOOLONG;
    memcpy(addr.sun_path, path, plen + 1u);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int sc_rpc(int fd, uint32_t *seq, uint16_t opcode,
                  const void *req, uint32_t req_len,
                  void *resp, uint32_t resp_cap, uint32_t *out_resp_len,
                  int *out_fds, size_t max_fds, size_t *out_fd_cnt) {
    if (fd < 0) return -EBADF;
    uint32_t rid = seq ? ++(*seq) : 1u;
    struct dijun_sc_hdr hdr = {
        .magic = DIJUN_SC_MAGIC,
        .version = DIJUN_SC_VERSION,
        .subsys = DIJUN_SUBSYS_AUDIO,
        .msg_type = DIJUN_MSG_REQ,
        .opcode = opcode,
        .fd_count = 0,
        .req_id = rid,
        .payload_len = req_len,
        .status = 0,
    };

    struct iovec siov[2] = {
        { .iov_base = &hdr, .iov_len = sizeof(hdr) },
        { .iov_base = (void *)req, .iov_len = req_len },
    };
    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov = siov;
    smsg.msg_iovlen = req_len ? 2 : 1;

    ssize_t sn;
    do {
        sn = sendmsg(fd, &smsg, MSG_NOSIGNAL);
    } while (sn < 0 && errno == EINTR);
    if (sn != (ssize_t)(sizeof(hdr) + req_len)) return (sn < 0) ? -errno : -EIO;

    uint8_t rbuf[sizeof(struct dijun_sc_hdr) + 512];
    struct iovec riov = { .iov_base = rbuf, .iov_len = sizeof(rbuf) };
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * DIJUN_SC_MAX_FDS)];
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;
    rmsg.msg_control = cmsg_u.buf;
    rmsg.msg_controllen = sizeof(cmsg_u.buf);

    ssize_t rn;
    do {
        rn = recvmsg(fd, &rmsg, MSG_CMSG_CLOEXEC | MSG_TRUNC);
    } while (rn < 0 && errno == EINTR);
    if (rn <= 0) return (rn < 0) ? -errno : -ECONNRESET;

    int got_fds[DIJUN_SC_MAX_FDS];
    size_t n_fds = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&rmsg); cm != NULL; cm = CMSG_NXTHDR(&rmsg, cm)) {
#pragma clang diagnostic pop
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t cnt = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            const int *arr = (const int *)CMSG_DATA(cm);
            for (size_t i = 0; i < cnt; i++) {
                if (n_fds < DIJUN_SC_MAX_FDS) got_fds[n_fds++] = arr[i];
                else close(arr[i]);
            }
        }
    }

    if ((rmsg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        (size_t)rn < sizeof(struct dijun_sc_hdr)) {
        for (size_t i = 0; i < n_fds; i++) close(got_fds[i]);
        return -EPROTO;
    }

    struct dijun_sc_hdr rhdr;
    memcpy(&rhdr, rbuf, sizeof(rhdr));
    if (rhdr.magic != DIJUN_SC_MAGIC || rhdr.req_id != rid ||
        (size_t)rn != sizeof(rhdr) + rhdr.payload_len ||
        rhdr.fd_count != n_fds || n_fds > max_fds) {
        for (size_t i = 0; i < n_fds; i++) close(got_fds[i]);
        return -EPROTO;
    }

    if (rhdr.status != 0) {
        for (size_t i = 0; i < n_fds; i++) close(got_fds[i]);
        return rhdr.status;
    }

    if (rhdr.payload_len > 0 && resp && resp_cap >= rhdr.payload_len) {
        memcpy(resp, rbuf + sizeof(rhdr), rhdr.payload_len);
    }
    if (out_resp_len) *out_resp_len = rhdr.payload_len;
    if (out_fd_cnt) *out_fd_cnt = n_fds;
    if (n_fds > 0 && out_fds) {
        memcpy(out_fds, got_fds, sizeof(int) * n_fds);
    } else {
        for (size_t i = 0; i < n_fds; i++) close(got_fds[i]);
    }
    return 0;
}

static bool sample_rate_supported(uint32_t sr, bool allow_hires) {
    switch (sr) {
    case 8000u:
    case 16000u:
    case 24000u:
    case 32000u:
    case 44100u:
    case 48000u:
        return true;
    case 88200u:
    case 96000u:
    case 176400u:
    case 192000u:
    case 352800u:
    case 384000u:
        return allow_hires;
    default:
        return false;
    }
}

static bool is_in_pin(enum AudioPortPinVdi pin) {
    return ((uint32_t)pin & (uint32_t)PIN_VDI_IN_MIC) == (uint32_t)PIN_VDI_IN_MIC ||
           pin == PIN_VDI_IN_HS_MIC || pin == PIN_VDI_IN_LINEIN ||
           pin == PIN_VDI_IN_USB_EXT || pin == PIN_VDI_IN_BLUETOOTH_SCO_HEADSET ||
           pin == PIN_VDI_IN_DAUDIO_DEFAULT || pin == PIN_VDI_IN_USB_HEADSET ||
           pin == PIN_VDI_IN_PENCIL || pin == PIN_VDI_IN_UWB || pin == PIN_VDI_IN_NEARLINK;
}

static uint32_t out_pin_to_route_id(enum AudioPortPinVdi pin) {
    switch (pin) {
    case PIN_VDI_OUT_EARPIECE:      return DIJUN_AUDIO_ROUTE_EARPIECE;
    case PIN_VDI_OUT_HEADSET:       return DIJUN_AUDIO_ROUTE_WIRED_HEADSET;
    case PIN_VDI_OUT_HEADPHONE:     return DIJUN_AUDIO_ROUTE_WIRED_HEADPHN;
    case PIN_VDI_OUT_USB:
    case PIN_VDI_OUT_USB_EXT:
    case PIN_VDI_OUT_USB_HEADSET:   return DIJUN_AUDIO_ROUTE_USB_HEADSET;
    case PIN_VDI_OUT_BLUETOOTH_SCO: return DIJUN_AUDIO_ROUTE_BT_SCO;
    case PIN_VDI_OUT_BLUETOOTH_A2DP:return DIJUN_AUDIO_ROUTE_BT_A2DP;
    case PIN_VDI_OUT_DP:
    case PIN_VDI_OUT_HDMI:          return DIJUN_AUDIO_ROUTE_DP_AUX;
    default:                        return DIJUN_AUDIO_ROUTE_SPEAKER;
    }
}

static uint32_t in_pin_to_route_id(enum AudioPortPinVdi pin) {
    switch (pin) {
    case PIN_VDI_IN_HS_MIC:                return DIJUN_AUDIO_ROUTE_HEADSET_MIC;
    case PIN_VDI_IN_USB_EXT:
    case PIN_VDI_IN_USB_HEADSET:           return DIJUN_AUDIO_ROUTE_USB_MIC;
    case PIN_VDI_IN_BLUETOOTH_SCO_HEADSET: return DIJUN_AUDIO_ROUTE_BT_SCO_MIC;
    case PIN_VDI_IN_MIC:
    default:                               return DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    }
}

static unsigned format_sample_bytes(enum AudioFormatVdi fmt) {
    switch (fmt) {
    case AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT: return 2;
    case AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT: return 3;
    case AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT: return 4;
    case AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT:  return 4;
    default: return 0;
    }
}

static int16_t vdi_float32_to_s16(const uint8_t *src) {
    uint32_t u = 0u;
    memcpy(&u, src, 4u);
    /* IEEE-754 NaN -> 0, +Inf -> +32767, -Inf -> -32768 */
    if ((u & 0x7F800000u) == 0x7F800000u) {
        if ((u & 0x007FFFFFu) != 0u) return 0;
        return (u & 0x80000000u) ? (int16_t)-32768 : (int16_t)32767;
    }
    float f = 0.0f;
    memcpy(&f, &u, 4u);
    if (f >= 1.0f) return 32767;
    if (f <= -1.0f) return (int16_t)-32768;
    float scaled = f * 32767.0f;
    int32_t v = (int32_t)(scaled >= 0.0f ? (scaled + 0.5f) : (scaled - 0.5f));
    if (v > 32767) v = 32767;
    if (v < -32768) v = -32768;
    return (int16_t)v;
}

static int32_t vdi_float32_to_s32(const uint8_t *src) {
    uint32_t u = 0u;
    memcpy(&u, src, 4u);
    if ((u & 0x7F800000u) == 0x7F800000u) {
        if ((u & 0x007FFFFFu) != 0u) return 0;
        return (u & 0x80000000u) ? (-2147483647 - 1) : 2147483647;
    }
    float f = 0.0f;
    memcpy(&f, &u, 4u);
    if (f >= 1.0f) return 2147483647;
    if (f <= -1.0f) return (-2147483647 - 1);
    double scaled = (double)f * 2147483647.0;
    int64_t v = (int64_t)(scaled >= 0.0 ? (scaled + 0.5) : (scaled - 0.5));
    if (v > 2147483647ll) v = 2147483647ll;
    if (v < -2147483648ll) v = -2147483648ll;
    return (int32_t)v;
}

static void read_pnp_state_routes(uint32_t *out_route, uint32_t *in_route) {
    if (out_route) *out_route = 0u;
    if (in_route)  *in_route  = 0u;
    const char *path = getenv("DIJUN_AUDIO_PNP_STATE_PATH");
    if (!path || path[0] == '\0') path = "/data/vendor/dijun/audio_pnp.state";
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return;
    buf[n] = '\0';
    uint32_t et = 0u, rt = 0u, irt = 0u, hmic = 0u;
    char *sp = NULL;
    for (char *ln = strtok_r(buf, "\r\n", &sp); ln != NULL; ln = strtok_r(NULL, "\r\n", &sp)) {
        if (strncmp(ln, "event_type=", 11) == 0) et = (uint32_t)strtoul(ln + 11, NULL, 10);
        else if (strncmp(ln, "route_id=", 9) == 0) rt = (uint32_t)strtoul(ln + 9, NULL, 10);
        else if (strncmp(ln, "in_route_id=", 12) == 0) irt = (uint32_t)strtoul(ln + 12, NULL, 10);
        else if (strncmp(ln, "has_mic=", 8) == 0) hmic = (uint32_t)strtoul(ln + 8, NULL, 10);
    }
    if (et == 1u) {
        if (out_route && rt >= 1u && rt <= DIJUN_AUDIO_ROUTE_DP_AUX) *out_route = rt;
        if (in_route && hmic != 0u && irt >= DIJUN_AUDIO_ROUTE_BUILTIN_MIC && irt <= DIJUN_AUDIO_ROUTE_BT_SCO_MIC) {
            *in_route = irt;
        }
    }
}

/* ---------------- IAudioRenderVdi Methods ---------------- */

static int render_ctl(struct vdi_render *r, uint16_t op, uint32_t arg) {
    struct dijun_audio_stream_cmd cmd = { .stream_id = r->stream_id, .arg_u32 = arg };
    return sc_rpc(r->sock_fd, &r->req_seq, op, &cmd, sizeof(cmd), NULL, 0, NULL, NULL, 0, NULL);
}

static int render_close_backend_locked(struct vdi_render *r) {
    int rc = 0;
    if (r->stream_id != 0) {
        rc = render_ctl(r, DIJUN_AUDIO_OP_CLOSE_RENDER, 0);
    }
    if (r->ring && r->shm_bytes > 0) {
        munmap(r->ring, r->shm_bytes);
    }
    if (r->evt_fd >= 0) close(r->evt_fd);
    if (r->shm_fd >= 0) close(r->shm_fd);
    r->ring = NULL;
    r->shm_bytes = 0;
    r->evt_fd = -1;
    r->shm_fd = -1;
    r->stream_id = 0;
    r->first_frame_logged = false;
    return rc;
}

static int render_ensure_backend_locked(struct vdi_render *r) {
    if (r->stream_id != 0 && r->ring != NULL) return 0;
    struct dijun_audio_open_req oreq = r->open_req;
    if (r->last_route_id != 0) {
        oreq.initial_route = r->last_route_id;
    }
    struct dijun_audio_open_resp oresp = {0};
    int fds[2] = { -1, -1 };
    size_t nfds = 0;
    int rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_OPEN_RENDER,
                    &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 2, &nfds);
    if (rc != 0 || nfds != 2) {
        for (size_t i = 0; i < nfds; i++) close(fds[i]);
        return rc ? rc : -EPROTO;
    }
    void *map = mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    if (map == MAP_FAILED) {
        int e = -errno;
        struct dijun_audio_stream_cmd ccmd = { .stream_id = oresp.stream_id, .arg_u32 = 0 };
        (void)sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_CLOSE_RENDER,
                     &ccmd, sizeof(ccmd), NULL, 0, NULL, NULL, 0, NULL);
        close(fds[0]);
        close(fds[1]);
        return e;
    }
    r->shm_fd = fds[0];
    r->evt_fd = fds[1];
    r->shm_bytes = oresp.ring_bytes;
    r->ring = (struct dijun_audio_shm_ring *)map;
    r->stream_id = oresp.stream_id;
    r->first_frame_logged = false;
    dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->attrs.channelCount);
    if (r->volume != 1.0f) {
        uint32_t raw_q20 = (uint32_t)(r->volume * 1000000.0f + 0.5f);
        uint32_t cal_q20 = dijun_spk_calibrate_volume_q20(raw_q20);
        (void)render_ctl(r, DIJUN_AUDIO_OP_SET_VOLUME, cal_q20);
    }
    if (r->muted) {
        (void)render_ctl(r, DIJUN_AUDIO_OP_SET_MUTE, 1u);
    }
    return 0;
}

static int32_t render_start_locked(struct vdi_render *r) {
    int rc = render_ensure_backend_locked(r);
    if (rc != 0) return rc;
    rc = render_ctl(r, DIJUN_AUDIO_OP_START_RENDER, 0);
    if (rc == 0) {
        r->running = true;
        r->paused = false;
        r->standby = false;
    }
    return rc;
}

static int32_t render_start(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    int rc = render_start_locked(r);
    pthread_mutex_unlock(&r->lock);
    return rc;
}

static int32_t render_stop(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    uint32_t old_sid = r->stream_id;
    int rc = render_close_backend_locked(r);
    dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->attrs.channelCount);
    r->running = false;
    r->paused = false;
    r->standby = false;
    pthread_mutex_unlock(&r->lock);
    if (old_sid != 0) {
        vdi_diag_logf("Stop sid=%u closed_backend=1 rc=%d", old_sid, rc);
    }
    return rc;
}

static int32_t render_standby(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    bool was_running = r->running;
    bool was_paused = r->paused;
    uint32_t sid = r->stream_id;
    int rc = 0;
    if (r->stream_id != 0) {
        rc = render_close_backend_locked(r);
    }
    dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->attrs.channelCount);
    if (rc == 0) {
        r->running = false;
        r->paused = false;
        r->standby = true;
    }
    pthread_mutex_unlock(&r->lock);
    vdi_diag_logf("TurnStandbyMode sid=%u was_running=%d was_paused=%d closed_backend=1 rc=%d",
                  sid, (int)was_running, (int)was_paused, rc);
    return rc;
}

static int32_t render_pause(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    if (r->stream_id == 0) {
        pthread_mutex_unlock(&r->lock);
        return -EINVAL;
    }
    int rc = render_ctl(r, DIJUN_AUDIO_OP_PAUSE_RENDER, 0);
    if (rc == 0) r->paused = true;
    pthread_mutex_unlock(&r->lock);
    return rc;
}

static int32_t render_resume(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    int rc = (r->stream_id == 0)
                 ? render_start_locked(r)
                 : render_ctl(r, DIJUN_AUDIO_OP_RESUME_RENDER, 0);
    if (rc == 0) {
        r->paused = false;
        r->running = true;
        r->standby = false;
    }
    pthread_mutex_unlock(&r->lock);
    return rc;
}

static int32_t render_flush(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->attrs.channelCount);
    if (r->stream_id == 0) {
        pthread_mutex_unlock(&r->lock);
        return 0;
    }
    int rc = render_ctl(r, DIJUN_AUDIO_OP_FLUSH_RENDER, 0);
    pthread_mutex_unlock(&r->lock);
    return rc;
}

static int32_t render_set_volume(struct IAudioRenderVdi *self, float volume) {
    if (!self || !(volume >= 0.0f && volume <= 1.0f)) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    uint32_t raw_q20 = (uint32_t)(volume * 1000000.0f + 0.5f);
    if (raw_q20 > 1000000u) raw_q20 = 1000000u;
    uint32_t cal_q20 = dijun_spk_calibrate_volume_q20(raw_q20);
    int rc = 0;
    if (r->stream_id != 0) {
        rc = render_ctl(r, DIJUN_AUDIO_OP_SET_VOLUME, cal_q20);
    }
    if (rc == 0) r->volume = volume;
    pthread_mutex_unlock(&r->lock);
    return rc;
}

static int32_t render_set_volume_ramp(struct IAudioRenderVdi *self, float volume, uint32_t duration) {
    (void)duration;
    return render_set_volume(self, volume);
}

static int32_t render_get_volume(struct IAudioRenderVdi *self, float *volume) {
    if (!self || !volume) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    *volume = r->volume;
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_set_mute(struct IAudioRenderVdi *self, bool mute) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    int rc = 0;
    if (r->stream_id != 0) {
        rc = render_ctl(r, DIJUN_AUDIO_OP_SET_MUTE, mute ? 1u : 0u);
    }
    if (rc == 0) {
        if (r->muted != mute) {
            dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->attrs.channelCount);
        }
        r->muted = mute;
    }
    pthread_mutex_unlock(&r->lock);
    return rc;
}

static int32_t render_get_mute(struct IAudioRenderVdi *self, bool *mute) {
    if (!self || !mute) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    *mute = r->muted;
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int render_commit_with_recover_locked(struct vdi_render *r, uint32_t frames,
                                             bool *did_recover, uint32_t *out_old_sid,
                                             int *out_orig_rc, int *out_reopen_rc) {
    struct dijun_audio_stream_cmd ccmd = { .stream_id = r->stream_id, .arg_u32 = frames };
    struct dijun_audio_xfer_resp xresp = {0};
    int rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_COMMIT_RENDER,
                    &ccmd, sizeof(ccmd), &xresp, sizeof(xresp), NULL, NULL, 0, NULL);
    if (rc == -EINVAL) {
        r->last_recover_rc = rc;
        return rc;
    }
    if ((rc == -EIO || rc == -EPIPE) && did_recover && !*did_recover &&
        r->consecutive_recover_fails < 1u) {
        *did_recover = true;
        if (out_old_sid) *out_old_sid = r->stream_id;
        if (out_orig_rc) *out_orig_rc = rc;
        (void)render_close_backend_locked(r);
        int rrc = render_start_locked(r);
        if (out_reopen_rc) *out_reopen_rc = rrc;
        r->last_recover_rc = rrc;
        r->consecutive_recover_fails++;
        return (rrc == 0) ? 1 : rrc;
    }
    return rc;
}

static int32_t render_frame(struct IAudioRenderVdi *self, const int8_t *frame,
                            uint32_t frameLen, uint64_t *replyBytes) {
    if (!self || !frame || !replyBytes) return -EINVAL;
    *replyBytes = 0;
    struct vdi_render *r = (struct vdi_render *)self;
    bool did_auto_resume = false;
    bool was_standby = false;
    int  auto_resume_rc = 0;
    bool did_io_recover = false;
    uint32_t recover_old_sid = 0;
    int recover_orig_rc = 0;
    int recover_reopen_rc = 0;
    bool log_first_ok = false;
    bool log_err = false;
    uint32_t sid = 0;

    pthread_mutex_lock(&r->lock);
    unsigned sb = format_sample_bytes(r->attrs.format);
    unsigned ch = r->attrs.channelCount;
    if (sb == 0 || ch == 0 || (frameLen % (sb * ch)) != 0) {
        pthread_mutex_unlock(&r->lock);
        return -EINVAL;
    }
    uint32_t total_in_frames = frameLen / (sb * ch);
    sid = r->stream_id;
    if (r->paused) {
        if (r->err_log_count < 16u || r->last_err_logged != -EPIPE) {
            r->err_log_count++;
            r->last_err_logged = -EPIPE;
            log_err = true;
        }
        pthread_mutex_unlock(&r->lock);
        if (log_err) {
            vdi_diag_logf("RenderFrame reject sid=%u paused=1 has_ring=%d rc=-EPIPE",
                          sid, (int)(r->ring != NULL));
        }
        return -EPIPE;
    }

    if (!r->running || !r->ring) {
        did_auto_resume = true;
        was_standby = r->standby;
        auto_resume_rc = render_start_locked(r);
        sid = r->stream_id;
        if (auto_resume_rc != 0) {
            pthread_mutex_unlock(&r->lock);
            vdi_diag_logf("RenderFrame auto-resume sid=%u was_standby=%d rc=%d",
                          sid, (int)was_standby, auto_resume_rc);
            return auto_resume_rc;
        }
    }

    struct dijun_audio_shm_ring *ring = r->ring;
    uint8_t *ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    uint32_t cap = ring->capacity_frames;
    uint32_t ring_bpf = ring->bytes_per_frame;
    uint32_t in_bpf = sb * ch;

    uint32_t pushed = 0;
    int rc = 0;
    while (pushed < total_in_frames) {
        uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
        uint64_t rd = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
        uint32_t used = (wr >= rd) ? (uint32_t)(wr - rd) : 0u;
        uint32_t free_f = (used < cap) ? (cap - used) : 0u;
        if (free_f == 0) {
            rc = render_commit_with_recover_locked(r, cap, &did_io_recover,
                                                   &recover_old_sid, &recover_orig_rc,
                                                   &recover_reopen_rc);
            if (rc == 1) {
                ring = r->ring;
                ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
                cap = ring->capacity_frames;
                ring_bpf = ring->bytes_per_frame;
                sid = r->stream_id;
                rc = 0;
                continue;
            }
            if (rc != 0) break;
            rd = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
            free_f = (wr - rd < cap) ? (uint32_t)(cap - (wr - rd)) : 0u;
            if (free_f == 0) { rc = -ENOSPC; break; }
        }

        uint32_t chunk = total_in_frames - pushed;
        if (chunk > free_f) chunk = free_f;
        if (chunk > 512u) chunk = 512u;

        uint32_t cur_flags = __atomic_load_n(&ring->stream_flags, __ATOMIC_ACQUIRE);
        bool usb_bp_raw = ((cur_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u) && (ring_bpf == in_bpf);

        uint32_t dst_idx = (uint32_t)(wr & (cap - 1u));
        uint32_t first = cap - dst_idx;
        if (first > chunk) first = chunk;

        if (usb_bp_raw && r->attrs.format != AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT) {
            /* Bit-Perfect integer PCM USB DAC: zero-conversion raw byte copy into memfd ring */
            const uint8_t *src_raw = (const uint8_t *)frame + (size_t)pushed * in_bpf;
            memcpy(ring_base + (size_t)dst_idx * ring_bpf, src_raw, (size_t)first * ring_bpf);
            if (first < chunk) {
                memcpy(ring_base, src_raw + (size_t)first * ring_bpf, (size_t)(chunk - first) * ring_bpf);
            }
        } else if (((cur_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u) &&
                   r->attrs.format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT) {
            /* Bit-Perfect USB DAC fed IEEE-754 float: convert cleanly to DAC native S32/S24/S16 */
            uint8_t conv_usb[512 * 8];
            for (uint32_t f = 0; f < chunk; f++) {
                const uint8_t *src = (const uint8_t *)frame + (size_t)(pushed + f) * in_bpf;
                uint8_t *dst_u = conv_usb + (size_t)f * ring_bpf;
                for (unsigned c = 0; c < ch; c++) {
                    int32_t s32 = vdi_float32_to_s32(src + c * 4u);
                    if (ring_bpf == ch * 4u) {
                        memcpy(dst_u + c * 4u, &s32, 4u);
                    } else if (ring_bpf == ch * 3u) {
                        uint32_t u24 = (uint32_t)(s32 >> 8);
                        dst_u[c * 3u + 0u] = (uint8_t)(u24 & 0xFFu);
                        dst_u[c * 3u + 1u] = (uint8_t)((u24 >> 8) & 0xFFu);
                        dst_u[c * 3u + 2u] = (uint8_t)((u24 >> 16) & 0xFFu);
                    } else {
                        int16_t s16 = (int16_t)(s32 >> 16);
                        memcpy(dst_u + c * 2u, &s16, 2u);
                    }
                }
            }
            memcpy(ring_base + (size_t)dst_idx * ring_bpf, conv_usb, (size_t)first * ring_bpf);
            if (first < chunk) {
                memcpy(ring_base, conv_usb + (size_t)first * ring_bpf, (size_t)(chunk - first) * ring_bpf);
            }
        } else {
            uint32_t bpf_s16 = ch * 2u;
            int16_t stage_s16[512 * 2];
            for (uint32_t f = 0; f < chunk; f++) {
                int16_t *dst_s16 = &stage_s16[f * ch];
                const uint8_t *src = (const uint8_t *)frame + (size_t)(pushed + f) * in_bpf;
                for (unsigned c = 0; c < ch; c++) {
                    if (r->attrs.format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT) {
                        dst_s16[c] = vdi_float32_to_s16(src + c * 4u);
                    } else if (sb == 2) {
                        memcpy(&dst_s16[c], src + c * 2u, 2u);
                    } else if (sb == 3) {
                        dst_s16[c] = (int16_t)((uint16_t)src[c * 3u + 1u] |
                                               ((uint16_t)src[c * 3u + 2u] << 8));
                    } else {
                        dst_s16[c] = (int16_t)((uint16_t)src[c * 4u + 2u] |
                                               ((uint16_t)src[c * 4u + 3u] << 8));
                    }
                }
            }

            /* Post-W48: When BRIDGE_SINGLE_DSP is set, Sidecar Bridge owns the unified
             * single-stage speaker chain (rotation swap -> SpatialDap -> outdoor -> HPF -> limiter -> ramp)
             * with zero double attenuation. Fall back to local VDI DSP only on legacy bridges. */
            if ((cur_flags & DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP) == 0u) {
                uint32_t cur_route = __atomic_load_n(&ring->route_id, __ATOMIC_RELAXED);
                if (cur_route == 0u) cur_route = r->last_route_id;
                bool spk_hpf_en = (cur_route == DIJUN_AUDIO_ROUTE_SPEAKER) &&
                                  ((cur_flags & DIJUN_AUDIO_FLAG_LIMITER_12DB) == 0u) &&
                                  (!r->muted);
                if (spk_hpf_en) {
                    dijun_spk_apply_hpf_and_trim_s16(&r->spk_dsp, stage_s16, chunk,
                                                     r->attrs.sampleRate, ch);
                    if (r->volume >= 0.9999f) {
                        dijun_spk_apply_dyn_peq_s16(&r->spk_dsp, stage_s16, chunk,
                                                    r->attrs.sampleRate, ch);
                        (void)dijun_spk_apply_lookahead_limiter_s16(&r->spk_dsp, stage_s16, chunk,
                                                                    r->attrs.sampleRate, ch, true, NULL);
                        __atomic_fetch_or(&ring->stream_flags,
                                          DIJUN_AUDIO_FLAG_VDI_SPEAKER_HPF | DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND,
                                          __ATOMIC_RELEASE);
                    } else {
                        __atomic_fetch_and(&ring->stream_flags, ~DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND,
                                           __ATOMIC_RELEASE);
                        __atomic_fetch_or(&ring->stream_flags, DIJUN_AUDIO_FLAG_VDI_SPEAKER_HPF,
                                          __ATOMIC_RELEASE);
                    }
                }
            }

            memcpy(ring_base + (size_t)dst_idx * bpf_s16, stage_s16, (size_t)first * bpf_s16);
            if (first < chunk) {
                memcpy(ring_base, (const uint8_t *)stage_s16 + (size_t)first * bpf_s16,
                       (size_t)(chunk - first) * bpf_s16);
            }
        }

        __atomic_store_n(&ring->write_frames, wr + chunk, __ATOMIC_RELEASE);
        rc = render_commit_with_recover_locked(r, chunk, &did_io_recover,
                                               &recover_old_sid, &recover_orig_rc,
                                               &recover_reopen_rc);
        if (rc == 1) {
            ring = r->ring;
            ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
            cap = ring->capacity_frames;
            ring_bpf = ring->bytes_per_frame;
            sid = r->stream_id;
            rc = 0;
            continue;
        }
        if (rc != 0) break;
        pushed += chunk;
    }

    r->frames_written += pushed;
    *replyBytes = (uint64_t)pushed * in_bpf;
    if (rc == 0 && pushed > 0) {
        r->consecutive_recover_fails = 0u;
    }
    if (rc == 0 && pushed > 0 && !r->first_frame_logged) {
        r->first_frame_logged = true;
        log_first_ok = true;
    } else if (rc != 0 && (r->err_log_count < 16u || r->last_err_logged != rc)) {
        r->err_log_count++;
        r->last_err_logged = rc;
        log_err = true;
    }
    pthread_mutex_unlock(&r->lock);

    if (did_io_recover) {
        vdi_diag_logf("RenderFrame recover_reopen old_sid=%u new_sid=%u err=%d rc=%d",
                      recover_old_sid, sid, recover_orig_rc, recover_reopen_rc);
    }
    if (did_auto_resume) {
        vdi_diag_logf("RenderFrame auto-resume sid=%u was_standby=%d rc=%d",
                      sid, (int)was_standby, auto_resume_rc);
    }
    if (log_first_ok) {
        vdi_diag_logf("RenderFrame first_ok sid=%u in_bytes=%u frames=%u",
                      sid, frameLen, pushed);
    } else if (log_err) {
        vdi_diag_logf("RenderFrame err sid=%u in_bytes=%u pushed=%u rc=%d",
                      sid, frameLen, pushed, rc);
    }
    return rc;
}

static int32_t render_get_frame_size(struct IAudioRenderVdi *self, uint64_t *size) {
    if (!self || !size) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    *size = (uint64_t)format_sample_bytes(r->attrs.format) * r->attrs.channelCount;
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_get_frame_count(struct IAudioRenderVdi *self, uint64_t *count) {
    (void)self;
    if (!count) return -EINVAL;
    *count = 240;
    return 0;
}

static int32_t render_get_buf_size(struct IAudioRenderVdi *self, uint64_t *bufferSize) {
    uint64_t fs = 0;
    int rc = render_get_frame_size(self, &fs);
    if (rc == 0) *bufferSize = fs * 240ull;
    return rc;
}

static int32_t render_set_sample_attributes(struct IAudioRenderVdi *self,
                                            const struct AudioSampleAttributesVdi *attrs) {
    if (!self || !attrs) return -EINVAL;
    unsigned sb = format_sample_bytes(attrs->format);
    if (sb == 0 || attrs->channelCount < 1u || attrs->channelCount > 2u ||
        !sample_rate_supported(attrs->sampleRate, true)) {
        return -EINVAL;
    }
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    bool changed = (r->attrs.sampleRate != attrs->sampleRate) ||
                   (r->attrs.channelCount != attrs->channelCount) ||
                   (r->attrs.format != attrs->format);
    r->attrs = *attrs;
    r->open_req.sample_rate = attrs->sampleRate;
    r->open_req.channels = attrs->channelCount;
    r->open_req.bit_width = (attrs->format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT)
                                ? ((r->last_route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET) ? 32u : 16u)
                                : (sb * 8u);
    if (r->last_route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET) {
        r->open_req.stream_flags |= DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
    } else {
        r->open_req.stream_flags &= ~DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
    }
    dijun_spk_dsp_reset(&r->spk_dsp, attrs->sampleRate, attrs->channelCount);
    if (changed && r->stream_id != 0) {
        (void)render_close_backend_locked(r);
        r->running = false;
    }
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_get_attrs(struct IAudioRenderVdi *self, struct AudioSampleAttributesVdi *attrs) {
    if (!self || !attrs) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    *attrs = r->attrs;
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_get_latency(struct IAudioRenderVdi *self, uint32_t *ms) {
    if (!self || !ms) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    *ms = (r->attrs.type == AUDIO_VDI_MMAP_NOIRQ) ? 5u : 20u;
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_get_pos(struct IAudioRenderVdi *self, uint64_t *frames, struct AudioTimeStampVdi *ts) {
    if (!self || !frames || !ts) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    uint64_t sr = (r->attrs.sampleRate >= 8000u) ? (uint64_t)r->attrs.sampleRate : 48000ull;
    *frames = r->frames_written;
    ts->tvSec = (int64_t)(r->frames_written / sr);
    ts->tvNSec = (int64_t)(((r->frames_written % sr) * 1000000000ull) / sr);
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_drain_buffer(struct IAudioRenderVdi *self, enum AudioDrainNotifyTypeVdi *type) {
    (void)type;
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    int rc = 0;
    if (r->stream_id != 0 && r->ring != NULL && r->running && !r->paused) {
        uint64_t wr = __atomic_load_n(&r->ring->write_frames, __ATOMIC_RELAXED);
        uint64_t rd = __atomic_load_n(&r->ring->read_frames, __ATOMIC_ACQUIRE);
        if (wr > rd) {
            bool did_rec = false;
            rc = render_commit_with_recover_locked(r, (uint32_t)(wr - rd), &did_rec, NULL, NULL, NULL);
            if (rc == 1) rc = 0;
        }
    }
    pthread_mutex_unlock(&r->lock);
    return rc;
}

static int32_t render_supports_drain(struct IAudioRenderVdi *self, bool *support) {
    (void)self;
    if (!support) return -EINVAL;
    *support = true;
    return 0;
}

static int32_t render_supports_pause(struct IAudioRenderVdi *self, bool *p, bool *res) {
    (void)self;
    if (!p || !res) return -EINVAL;
    *p = true;
    *res = true;
    return 0;
}

static int32_t render_check_scene(struct IAudioRenderVdi *self,
                                  const struct AudioSceneDescriptorVdi *scene, bool *supported) {
    (void)self;
    if (!scene || !supported) return -EINVAL;
    *supported = true;
    return 0;
}

static bool parse_extra_route_value(const char *kv, uint32_t *out_route) {
    if (!kv || !out_route) return false;
    const char *p = strstr(kv, "attr-route=");
    if (p) p += 11;
    else {
        p = strstr(kv, "route=");
        if (p) p += 6;
        else {
            p = strstr(kv, "ROUTING=");
            if (p) p += 8;
        }
    }
    if (!p) return false;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "earpiece", 8) == 0 || strncmp(p, "EARPIECE", 8) == 0) {
        *out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
        return true;
    }
    if (strncmp(p, "speaker", 7) == 0 || strncmp(p, "SPEAKER", 7) == 0) {
        *out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
        return true;
    }
    if (strncmp(p, "headset", 7) == 0 || strncmp(p, "HEADSET", 7) == 0) {
        *out_route = DIJUN_AUDIO_ROUTE_WIRED_HEADSET;
        return true;
    }
    if (strncmp(p, "headphone", 9) == 0 || strncmp(p, "HEADPHONE", 9) == 0) {
        *out_route = DIJUN_AUDIO_ROUTE_WIRED_HEADPHN;
        return true;
    }
    if (strncmp(p, "usb", 3) == 0 || strncmp(p, "USB", 3) == 0) {
        *out_route = DIJUN_AUDIO_ROUTE_USB_HEADSET;
        return true;
    }
    char *endp = NULL;
    unsigned long v = strtoul(p, &endp, 0);
    if (endp == p || v == 0u) return false;
    *out_route = out_pin_to_route_id((enum AudioPortPinVdi)v);
    return true;
}

static bool parse_int_after_token(const char *s, const char *tok, int32_t *out_val) {
    if (!s || !tok || !out_val) return false;
    const char *p = strstr(s, tok);
    if (!p) return false;
    p += strlen(tok);
    while (*p == ' ' || *p == '\t') p++;
    char *endp = NULL;
    long v = strtol(p, &endp, 0);
    if (endp == p) return false;
    *out_val = (int32_t)v;
    return true;
}

static bool handle_hvs_effect_param_locked(struct vdi_adapter *a,
                                           enum AudioExtParamKeyVdi key,
                                           const char *condition,
                                           const char *value,
                                           bool *out_should_log) {
    if (!a || !value) return false;
    bool is_effect = (key == AUDIO_VDI_EXT_PARAM_KEY_EFFECT) ||
                     (condition && (strstr(condition, "effect") != NULL ||
                                    strstr(condition, "hvs") != NULL ||
                                    strstr(condition, "spatial") != NULL ||
                                    strstr(condition, "code=19") != NULL ||
                                    strstr(condition, "code:19") != NULL)) ||
                     (strstr(value, "update_audio_effect_type=") != NULL) ||
                     (strstr(value, "update_audio_effect_hvs_type=") != NULL) ||
                     (strstr(value, "audio_effect") != NULL) ||
                     (strstr(value, "hvs") != NULL) ||
                     (strstr(value, "spatial") != NULL) ||
                     (strstr(value, "roomMode") != NULL) ||
                     (strstr(value, "room_mode") != NULL) ||
                     (strstr(value, "effect_bypass") != NULL) ||
                     (strstr(value, "hvs_bypass") != NULL) ||
                     (strstr(value, "code=19") != NULL) ||
                     (strstr(value, "code:19") != NULL) ||
                     (strstr(value, "param_code=19") != NULL) ||
                     (strstr(value, "speaker_volume_index=") != NULL) ||
                     (strstr(value, "sws_volume=") != NULL);
    if (!is_effect) return false;

    a->hvs_bypass = true;
    int32_t parsed = 0;
    if (parse_int_after_token(value, "update_audio_effect_type=", &parsed)) {
        a->last_effect_type = parsed;
    }
    if (parse_int_after_token(value, "update_audio_effect_hvs_type=", &parsed)) {
        a->last_hvs_type = parsed;
        a->code19_ack_count++;
    } else if (strstr(value, "code=19") != NULL || strstr(value, "code:19") != NULL ||
               strstr(value, "param_code=19") != NULL ||
               (condition && (strstr(condition, "code=19") != NULL || strstr(condition, "code:19") != NULL))) {
        a->code19_ack_count++;
    }
    if (parse_int_after_token(value, "speaker_volume_index=", &parsed)) {
        a->last_speaker_vol_index = parsed;
    }
    a->effect_param_ack_count++;
    if (out_should_log) {
        *out_should_log = (a->effect_param_ack_count <= 16u);
    }
    return true;
}

static bool handle_dijun_profile_extra_locked(struct vdi_adapter *a, const char *value) {
    if (!a || !value) return false;
    bool hit = (strstr(value, "dijun_sound_mode=") != NULL ||
                strstr(value, "dijun_outdoor_200=") != NULL ||
                strstr(value, "dijun_rotation_deg=") != NULL ||
                strstr(value, "dijun_usb_bit_perfect=") != NULL);
    if (!hit) return false;

    struct dijun_audio_profile_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    if (sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_GET_AUDIO_PROFILE,
               NULL, 0, &cfg, sizeof(cfg), NULL, NULL, 0, NULL) != 0) {
        return true;
    }
    if (strstr(value, "dijun_sound_mode=spatial_dap") != NULL || strstr(value, "dijun_sound_mode=1") != NULL) {
        cfg.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
    } else if (strstr(value, "dijun_sound_mode=original") != NULL || strstr(value, "dijun_sound_mode=0") != NULL) {
        cfg.sound_mode = DIJUN_SOUND_MODE_ORIGINAL;
    }
    int32_t v = 0;
    if (parse_int_after_token(value, "dijun_outdoor_200=", &v)) {
        cfg.outdoor_boost_200 = (v != 0) ? 1u : 0u;
    }
    if (parse_int_after_token(value, "dijun_rotation_deg=", &v)) {
        if (v == 0 || v == 90 || v == 180 || v == 270) cfg.rotation_deg = (uint32_t)v;
    }
    if (parse_int_after_token(value, "dijun_usb_bit_perfect=", &v)) {
        cfg.usb_dac_bit_perfect = (v != 0) ? 1u : 0u;
    }
    (void)sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_AUDIO_PROFILE,
                 &cfg, sizeof(cfg), &cfg, sizeof(cfg), NULL, NULL, 0, NULL);
    return true;
}

static int32_t render_add_audio_effect(struct IAudioRenderVdi *self, uint64_t effectid) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    if (r->adapter) {
        pthread_mutex_lock(&r->adapter->lock);
        r->adapter->hvs_bypass = true;
        r->adapter->effect_param_ack_count++;
        bool do_log = (r->adapter->effect_param_ack_count <= 16u);
        pthread_mutex_unlock(&r->adapter->lock);
        if (do_log) {
            vdi_diag_logf("RenderAddAudioEffect effectid=%llu -> hvs_bypass=1 rc=0",
                          (unsigned long long)effectid);
        }
    }
    return 0;
}

static int32_t render_remove_audio_effect(struct IAudioRenderVdi *self, uint64_t effectid) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    if (r->adapter) {
        pthread_mutex_lock(&r->adapter->lock);
        r->adapter->hvs_bypass = true;
        pthread_mutex_unlock(&r->adapter->lock);
    }
    (void)effectid;
    return 0;
}

static int32_t render_set_extra_params(struct IAudioRenderVdi *self, const char *keyValueList) {
    if (!self || !keyValueList) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    uint32_t target_route = 0u;
    if (parse_extra_route_value(keyValueList, &target_route)) {
        uint32_t cmode = DIJUN_AUDIO_MODE_NORMAL;
        if (r->adapter) {
            pthread_mutex_lock(&r->adapter->lock);
            r->adapter->has_explicit_out_route = true;
            r->adapter->explicit_out_route = target_route;
            r->adapter->explicit_out_in_call = r->adapter->explicit_in_call;
            if (r->adapter->explicit_in_call) cmode = DIJUN_AUDIO_MODE_IN_CALL;
            pthread_mutex_unlock(&r->adapter->lock);
        }
        pthread_mutex_lock(&r->lock);
        if (r->call_mode_known && r->last_call_mode == DIJUN_AUDIO_MODE_IN_CALL) {
            cmode = DIJUN_AUDIO_MODE_IN_CALL;
        }
        struct dijun_audio_route_req rreq = {
            .route_id = target_route,
            .call_mode = cmode,
        };
        int rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                        &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        if (rc == 0) {
            if (r->last_route_id != target_route) {
                dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->attrs.channelCount);
            }
            r->last_route_id = target_route;
        }
        uint32_t sid = r->stream_id;
        pthread_mutex_unlock(&r->lock);
        vdi_diag_logf("RenderSetExtraParams sid=%u kv=%s route=%u cmode=%u rc=%d",
                      sid, keyValueList, target_route, cmode, rc);
        return rc;
    }
    if (r->adapter) {
        bool do_log = false;
        pthread_mutex_lock(&r->adapter->lock);
        (void)handle_dijun_profile_extra_locked(r->adapter, keyValueList);
        bool handled = handle_hvs_effect_param_locked(
            r->adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, NULL, keyValueList, &do_log);
        int32_t eff_t = r->adapter->last_effect_type;
        int32_t hvs_t = r->adapter->last_hvs_type;
        pthread_mutex_unlock(&r->adapter->lock);
        if (handled && do_log) {
            vdi_diag_logf("RenderSetExtraParams effect_bypass kv=%s eff=%d hvs=%d bypass=1 rc=0",
                          keyValueList, eff_t, hvs_t);
        }
    }
    return 0;
}

static int32_t render_get_extra_params(struct IAudioRenderVdi *self, char *keyValueList, uint32_t listLenth) {
    if (!self || !keyValueList || listLenth == 0) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    uint32_t rt = 0;
    if (r->adapter) {
        pthread_mutex_lock(&r->adapter->lock);
        if (r->adapter->has_explicit_out_route) rt = r->adapter->explicit_out_route;
        pthread_mutex_unlock(&r->adapter->lock);
    }
    if (rt == 0) {
        pthread_mutex_lock(&r->lock);
        rt = r->last_route_id;
        pthread_mutex_unlock(&r->lock);
    }
    uint32_t pin = (rt == DIJUN_AUDIO_ROUTE_EARPIECE) ? (uint32_t)PIN_VDI_OUT_EARPIECE : (uint32_t)PIN_VDI_OUT_SPEAKER;
    snprintf(keyValueList, listLenth, "attr-route=%u;", pin);
    return 0;
}

static int32_t render_select_scene(struct IAudioRenderVdi *self,
                                   const struct AudioSceneDescriptorVdi *scene) {
    if (!self || !scene) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    uint32_t target_mode = DIJUN_AUDIO_MODE_NORMAL;
    if (scene->scene.id == (uint32_t)AUDIO_VDI_IN_CALL) {
        target_mode = DIJUN_AUDIO_MODE_IN_CALL;
    } else if (scene->scene.id == (uint32_t)AUDIO_VDI_IN_COMMUNICATION ||
               scene->scene.id == (uint32_t)AUDIO_VDI_MMAP_VOIP) {
        target_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION;
    }
    bool is_voice_scene = (target_mode == DIJUN_AUDIO_MODE_IN_CALL ||
                           target_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION);
    bool has_exp_out = false;
    bool exp_in_call = false;
    uint32_t exp_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    if (r->adapter) {
        pthread_mutex_lock(&r->adapter->lock);
        has_exp_out = r->adapter->has_explicit_out_route;
        exp_in_call = r->adapter->explicit_out_in_call;
        exp_out_route = r->adapter->explicit_out_route;
        pthread_mutex_unlock(&r->adapter->lock);
    }

    pthread_mutex_lock(&r->lock);
    bool is_placeholder = (scene->desc.desc != NULL && strcmp(scene->desc.desc, "placeholder") == 0);
    uint32_t eff_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    bool preserve_exp_out = false;

    if (is_placeholder && has_exp_out && exp_out_route != DIJUN_AUDIO_ROUTE_SPEAKER) {
        eff_route = exp_out_route;
        preserve_exp_out = true;
    } else if ((uint32_t)scene->desc.pins != 0u) {
        eff_route = out_pin_to_route_id(scene->desc.pins);
    } else if (is_voice_scene) {
        if (has_exp_out && (exp_in_call || exp_out_route != DIJUN_AUDIO_ROUTE_SPEAKER)) {
            eff_route = exp_out_route;
        } else {
            eff_route = DIJUN_AUDIO_ROUTE_EARPIECE;
        }
    } else {
        eff_route = has_exp_out ? exp_out_route : DIJUN_AUDIO_ROUTE_SPEAKER;
    }

    struct dijun_audio_route_req rreq = {
        .route_id = eff_route,
        .call_mode = target_mode,
    };
    uint32_t sid = r->stream_id;
    uint32_t prev_route = r->last_route_id;
    bool prev_mode_known = r->call_mode_known;
    uint32_t prev_mode = r->last_call_mode;
    int rc = 0;
    if (!preserve_exp_out) {
        rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                    &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        if (rc == 0) r->last_route_id = eff_route;
    }
    if (rc == 0 && (!r->call_mode_known || r->last_call_mode != target_mode)) {
        rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                    &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        if (rc == 0) {
            r->call_mode_known = true;
            r->last_call_mode = target_mode;
        }
    }
    if (rc == 0 && (r->last_route_id != prev_route || !prev_mode_known || r->last_call_mode != prev_mode)) {
        dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->attrs.channelCount);
    }
    pthread_mutex_unlock(&r->lock);

    if (rc == 0 && r->adapter && !preserve_exp_out) {
        pthread_mutex_lock(&r->adapter->lock);
        r->adapter->has_explicit_out_route = true;
        r->adapter->explicit_out_route = eff_route;
        r->adapter->explicit_out_in_call = r->adapter->explicit_in_call || is_voice_scene;
        r->adapter->explicit_call_mode = target_mode;
        pthread_mutex_unlock(&r->adapter->lock);
    }

    vdi_diag_logf("SelectScene sid=%u scene_id=%u pins=0x%x route=%u target_mode=%u preserved_exp=%d rc=%d",
                  sid, (unsigned)scene->scene.id, (unsigned)scene->desc.pins,
                  rreq.route_id, target_mode, (int)preserve_exp_out, rc);
    return rc;
}

/* ---------------- IAudioCaptureVdi Methods ---------------- */

static int capture_ctl(struct vdi_capture *c, uint16_t op, uint32_t arg) {
    struct dijun_audio_stream_cmd cmd = { .stream_id = c->stream_id, .arg_u32 = arg };
    return sc_rpc(c->sock_fd, &c->req_seq, op, &cmd, sizeof(cmd), NULL, 0, NULL, NULL, 0, NULL);
}

static int32_t capture_start(struct IAudioCaptureVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    int rc = capture_ctl(c, DIJUN_AUDIO_OP_START_CAPTURE, 0);
    if (rc == 0) c->running = true;
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_stop(struct IAudioCaptureVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    int rc = capture_ctl(c, DIJUN_AUDIO_OP_STOP_CAPTURE, 0);
    if (rc == 0) c->running = false;
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_set_mute(struct IAudioCaptureVdi *self, bool mute) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    int rc = capture_ctl(c, DIJUN_AUDIO_OP_SET_MIC_MUTE, mute ? 1u : 0u);
    if (rc == 0) c->muted = mute;
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_get_mute(struct IAudioCaptureVdi *self, bool *mute) {
    if (!self || !mute) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    uint32_t m = 0;
    int rc = sc_rpc(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_GET_MIC_MUTE,
                    NULL, 0, &m, sizeof(m), NULL, NULL, 0, NULL);
    if (rc == 0) { c->muted = (m != 0); *mute = c->muted; }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static void capture_pack_from_s16(const int16_t *src_s16,
                                  uint32_t frames,
                                  uint32_t backend_ch,
                                  uint32_t out_ch,
                                  enum AudioFormatVdi out_fmt,
                                  float scale,
                                  uint8_t *dst) {
    unsigned out_sb = format_sample_bytes(out_fmt);
    uint32_t out_bpf = out_ch * out_sb;
    bool unity = (scale >= 0.9999f && scale <= 1.0001f);

    if (unity && out_fmt == AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT && backend_ch == out_ch) {
        memcpy(dst, src_s16, (size_t)frames * out_bpf);
        return;
    }

    for (uint32_t f = 0; f < frames; f++) {
        int16_t l = src_s16[f * backend_ch];
        int16_t r = (backend_ch >= 2u) ? src_s16[f * backend_ch + 1u] : l;
        if (!unity) {
            float fl = (float)l * scale;
            float fr = (float)r * scale;
            int32_t il = (int32_t)(fl >= 0.0f ? (fl + 0.5f) : (fl - 0.5f));
            int32_t ir = (int32_t)(fr >= 0.0f ? (fr + 0.5f) : (fr - 0.5f));
            if (il > 32767) il = 32767;
            if (il < -32768) il = -32768;
            if (ir > 32767) ir = 32767;
            if (ir < -32768) ir = -32768;
            l = (int16_t)il;
            r = (int16_t)ir;
        }
        int16_t ch_vals[4] = { l, r, l, r };
        if (out_ch == 1u) ch_vals[0] = (int16_t)(((int32_t)l + (int32_t)r) / 2);

        uint8_t *dfr = dst + (size_t)f * out_bpf;
        for (uint32_t c = 0; c < out_ch && c < 4u; c++) {
            int16_t s = ch_vals[c];
            if (out_fmt == AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT) {
                memcpy(dfr + c * 2u, &s, 2u);
            } else if (out_fmt == AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT) {
                uint32_t u24 = (uint32_t)((int32_t)s << 8);
                dfr[c * 3u + 0u] = (uint8_t)(u24 & 0xFFu);
                dfr[c * 3u + 1u] = (uint8_t)((u24 >> 8) & 0xFFu);
                dfr[c * 3u + 2u] = (uint8_t)((u24 >> 16) & 0xFFu);
            } else if (out_fmt == AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT) {
                int32_t s32 = (int32_t)s << 16;
                memcpy(dfr + c * 4u, &s32, 4u);
            } else {
                float fv = (float)s / 32768.0f;
                memcpy(dfr + c * 4u, &fv, 4u);
            }
        }
    }
}

static int32_t capture_frame(struct IAudioCaptureVdi *self, int8_t *frame,
                             uint32_t *frameLen, uint64_t *replyBytes) {
    if (!self || !frame || !frameLen || !replyBytes) return -EINVAL;
    uint32_t cap_bytes = *frameLen;
    *frameLen = 0;
    *replyBytes = 0;

    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    unsigned sb = format_sample_bytes(c->attrs.format);
    uint32_t out_ch = c->attrs.channelCount;
    uint32_t out_bpf = out_ch * sb;
    if (out_bpf == 0 || cap_bytes < out_bpf || (cap_bytes % out_bpf) != 0) {
        pthread_mutex_unlock(&c->lock);
        return -EINVAL;
    }
    uint32_t want_frames = cap_bytes / out_bpf;
    if (!c->running || !c->ring) {
        pthread_mutex_unlock(&c->lock);
        return -EPIPE;
    }

    struct dijun_audio_shm_ring *ring = c->ring;
    uint8_t *ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    uint32_t rcap = ring->capacity_frames;
    uint32_t ring_ch = c->backend_channels ? c->backend_channels : 2u;
    uint32_t ring_bpf = ring_ch * 2u;
    float scale = c->volume * (c->gain > 0.0f ? c->gain : 1.0f);
    int16_t tmp_s16[512 * 2];

    uint32_t got_frames = 0;
    int rc = 0;
    while (got_frames < want_frames) {
        uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
        uint64_t rd = __atomic_load_n(&ring->read_frames, __ATOMIC_RELAXED);
        uint32_t avail = (wr > rd) ? (uint32_t)(wr - rd) : 0u;
        if (avail == 0) {
            uint32_t ask = want_frames - got_frames;
            if (ask > rcap) ask = rcap;
            struct dijun_audio_stream_cmd pcmd = { .stream_id = c->stream_id, .arg_u32 = ask };
            struct dijun_audio_xfer_resp xresp = {0};
            rc = sc_rpc(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_PULL_CAPTURE,
                        &pcmd, sizeof(pcmd), &xresp, sizeof(xresp), NULL, NULL, 0, NULL);
            if (rc != 0) break;
            wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
            avail = (wr > rd) ? (uint32_t)(wr - rd) : 0u;
            if (avail == 0) break;
        }

        uint32_t chunk = want_frames - got_frames;
        if (chunk > avail) chunk = avail;
        if (chunk > 512u) chunk = 512u;
        uint32_t idx = (uint32_t)(rd & (rcap - 1u));
        uint32_t first = rcap - idx;
        if (first > chunk) first = chunk;

        memcpy(tmp_s16, ring_base + (size_t)idx * ring_bpf, (size_t)first * ring_bpf);
        if (first < chunk) {
            memcpy((uint8_t *)tmp_s16 + (size_t)first * ring_bpf, ring_base,
                   (size_t)(chunk - first) * ring_bpf);
        }
        __atomic_store_n(&ring->read_frames, rd + chunk, __ATOMIC_RELEASE);

        uint8_t *dst = (uint8_t *)frame + (size_t)got_frames * out_bpf;
        capture_pack_from_s16(tmp_s16, chunk, ring_ch, out_ch, c->attrs.format, scale, dst);
        got_frames += chunk;
    }

    if (rc == 0) {
        c->frames_read += got_frames;
        *frameLen = got_frames * out_bpf;
        *replyBytes = (uint64_t)got_frames * out_bpf;
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_frame_ec(struct IAudioCaptureVdi *self, struct AudioCaptureFrameInfoVdi *info) {
    if (!self || !info || !info->frame) return -EINVAL;
    int32_t rc = capture_frame(self, info->frame, &info->frameLen, &info->replyBytes);
    if (rc == 0 && info->frameEc && info->frameEcLen > 0u) {
        memset(info->frameEc, 0, info->frameEcLen);
        info->replyBytesEc = info->frameEcLen;
    } else if (info) {
        info->replyBytesEc = 0;
    }
    return rc;
}

static int32_t capture_get_pos(struct IAudioCaptureVdi *self, uint64_t *frames, struct AudioTimeStampVdi *ts) {
    if (!self || !frames || !ts) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    uint64_t sr = (c->attrs.sampleRate >= 8000u) ? (uint64_t)c->attrs.sampleRate : 48000ull;
    *frames = c->frames_read;
    struct timespec mono = { 0, 0 };
    if (clock_gettime(CLOCK_MONOTONIC, &mono) == 0) {
        ts->tvSec = (int64_t)mono.tv_sec;
        ts->tvNSec = (int64_t)mono.tv_nsec;
    } else {
        ts->tvSec = (int64_t)(c->frames_read / sr);
        ts->tvNSec = (int64_t)(((c->frames_read % sr) * 1000000000ull) / sr);
    }
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_set_volume(struct IAudioCaptureVdi *self, float volume) {
    if (!self || !(volume >= 0.0f && volume <= 1.0f)) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    c->volume = volume;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_volume(struct IAudioCaptureVdi *self, float *volume) {
    if (!self || !volume) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    *volume = c->volume;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_gain_threshold(struct IAudioCaptureVdi *self, float *min, float *max) {
    if (!self || !min || !max) return -EINVAL;
    *min = 0.0f;
    *max = 15.0f;
    return 0;
}

static int32_t capture_get_gain(struct IAudioCaptureVdi *self, float *gain) {
    if (!self || !gain) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    *gain = c->gain;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_set_gain(struct IAudioCaptureVdi *self, float gain) {
    if (!self || !(gain >= 0.0f && gain <= 15.0f)) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    c->gain = gain;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_set_sample_attributes(struct IAudioCaptureVdi *self,
                                             const struct AudioSampleAttributesVdi *attrs) {
    if (!self || !attrs) return -EINVAL;
    unsigned sb = format_sample_bytes(attrs->format);
    if (sb == 0 || !sample_rate_supported(attrs->sampleRate, false) ||
        (attrs->channelCount != 1u && attrs->channelCount != 2u && attrs->channelCount != 4u)) {
        return -EINVAL;
    }
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    c->attrs = *attrs;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_current_channel_id(struct IAudioCaptureVdi *self, uint32_t *channelId) {
    if (!self || !channelId) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    *channelId = c->stream_id;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_set_extra_params(struct IAudioCaptureVdi *self, const char *keyValueList) {
    if (!self || !keyValueList) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    uint32_t target_in = 0u;
    const char *p = strstr(keyValueList, "attr-route=");
    if (p) {
        char *ep = NULL;
        unsigned long v = strtoul(p + 11, &ep, 0);
        if (ep != p + 11 && is_in_pin((enum AudioPortPinVdi)v)) {
            target_in = in_pin_to_route_id((enum AudioPortPinVdi)v);
        }
    } else if (strstr(keyValueList, "camcorder") != NULL || strstr(keyValueList, "zoom_ratio=") != NULL) {
        if (c->last_route_id != DIJUN_AUDIO_ROUTE_HEADSET_MIC &&
            c->last_route_id != DIJUN_AUDIO_ROUTE_USB_MIC) {
            target_in = DIJUN_AUDIO_ROUTE_BACK_MIC;
        }
    }
    if (target_in >= DIJUN_AUDIO_ROUTE_BUILTIN_MIC) {
        struct dijun_audio_route_req rreq = { .route_id = target_in, .call_mode = 0u };
        pthread_mutex_lock(&c->lock);
        int rc = sc_rpc(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                        &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        if (rc == 0) c->last_route_id = target_in;
        pthread_mutex_unlock(&c->lock);
        return rc;
    }
    return 0;
}

static int32_t capture_get_extra_params(struct IAudioCaptureVdi *self, char *keyValueList, uint32_t listLen) {
    if (!self || !keyValueList || listLen == 0) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    uint32_t rt = c->last_route_id;
    pthread_mutex_unlock(&c->lock);
    uint32_t pin = (uint32_t)PIN_VDI_IN_MIC;
    if (rt == DIJUN_AUDIO_ROUTE_HEADSET_MIC) pin = (uint32_t)PIN_VDI_IN_HS_MIC;
    else if (rt == DIJUN_AUDIO_ROUTE_USB_MIC) pin = (uint32_t)PIN_VDI_IN_USB_HEADSET;
    else if (rt == DIJUN_AUDIO_ROUTE_BT_SCO_MIC) pin = (uint32_t)PIN_VDI_IN_BLUETOOTH_SCO_HEADSET;
    snprintf(keyValueList, listLen, "attr-route=%u;", pin);
    return 0;
}

static int32_t capture_add_audio_effect(struct IAudioCaptureVdi *self, uint64_t effectid) {
    (void)effectid;
    return self ? 0 : -EINVAL;
}

static int32_t capture_remove_audio_effect(struct IAudioCaptureVdi *self, uint64_t effectid) {
    (void)effectid;
    return self ? 0 : -EINVAL;
}

static int32_t capture_dev_dump(struct IAudioCaptureVdi *self, int32_t range, int32_t fd) {
    (void)range;
    (void)fd;
    return self ? 0 : -EINVAL;
}

static int32_t capture_get_frame_size(struct IAudioCaptureVdi *self, uint64_t *size) {
    if (!self || !size) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    unsigned sb = format_sample_bytes(c->attrs.format);
    if (sb == 0) sb = 2u;
    *size = (uint64_t)c->attrs.channelCount * (uint64_t)sb;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_frame_count(struct IAudioCaptureVdi *self, uint64_t *count) {
    if (!self || !count) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    uint32_t sr = c->attrs.sampleRate ? c->attrs.sampleRate : 48000u;
    /* CAM-AUD-02: 20 ms period (960 frames @ 48kHz) matching HpaeNodeCommon & tinyalsa */
    *count = (uint64_t)(sr / 50u);
    if (*count < 160ull) *count = 960ull;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_buf_size(struct IAudioCaptureVdi *self, uint64_t *bufferSize) {
    if (!self || !bufferSize) return -EINVAL;
    uint64_t fs = 0, fc = 0;
    int rc = capture_get_frame_size(self, &fs);
    if (rc == 0) rc = capture_get_frame_count(self, &fc);
    if (rc == 0) *bufferSize = fs * fc;
    return rc;
}

static int32_t capture_get_attrs(struct IAudioCaptureVdi *self, struct AudioSampleAttributesVdi *attrs) {
    if (!self || !attrs) return -EINVAL;
    *attrs = ((struct vdi_capture *)self)->attrs;
    return 0;
}

static int32_t capture_supports_pause(struct IAudioCaptureVdi *self, bool *p, bool *res) {
    (void)self;
    if (!p || !res) return -EINVAL;
    *p = true;
    *res = true;
    return 0;
}

static int32_t capture_check_scene(struct IAudioCaptureVdi *self,
                                   const struct AudioSceneDescriptorVdi *scene,
                                   bool *supported) {
    (void)self;
    if (!scene || !supported) return -EINVAL;
    *supported = true;
    return 0;
}

static int32_t capture_select_scene(struct IAudioCaptureVdi *self,
                                    const struct AudioSceneDescriptorVdi *scene) {
    if (!self || !scene) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    int rc = 0;
    if (is_in_pin(scene->desc.pins)) {
        struct dijun_audio_route_req rreq = {
            .route_id = in_pin_to_route_id(scene->desc.pins),
            .call_mode = 0,
        };
        pthread_mutex_lock(&c->lock);
        rc = sc_rpc(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                    &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        pthread_mutex_unlock(&c->lock);
    }
    return rc;
}

static int32_t capture_pause(struct IAudioCaptureVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    int rc = capture_ctl(c, DIJUN_AUDIO_OP_STOP_CAPTURE, 0);
    if (rc == 0) {
        c->paused = true;
        c->running = false;
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_resume(struct IAudioCaptureVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    int rc = capture_ctl(c, DIJUN_AUDIO_OP_START_CAPTURE, 0);
    if (rc == 0) {
        c->paused = false;
        c->running = true;
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_flush(struct IAudioCaptureVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    if (c->ring) {
        uint64_t wr = __atomic_load_n(&c->ring->write_frames, __ATOMIC_ACQUIRE);
        __atomic_store_n(&c->ring->read_frames, wr, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&c->lock);
    return 0;
}

/* ---------------- IAudioAdapterVdi Methods ---------------- */

static int32_t adapter_init_ports(struct IAudioAdapterVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    struct dijun_audio_status_resp st = {0};
    pthread_mutex_lock(&a->lock);
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_STATUS,
                    NULL, 0, &st, sizeof(st), NULL, NULL, 0, NULL);
    pthread_mutex_unlock(&a->lock);
    return rc;
}

static int32_t adapter_create_render(struct IAudioAdapterVdi *self,
                                     const struct AudioDeviceDescriptorVdi *desc,
                                     const struct AudioSampleAttributesVdi *attrs,
                                     struct IAudioRenderVdi **out) {
    if (!self || !desc || !attrs || !out) return -EINVAL;
    *out = NULL;

    struct vdi_adapter *a = (struct vdi_adapter *)self;
    bool is_voice_cat = (attrs->type == AUDIO_VDI_IN_CALL ||
                         attrs->type == AUDIO_VDI_IN_COMMUNICATION ||
                         attrs->type == AUDIO_VDI_MMAP_VOIP);
    pthread_mutex_lock(&a->lock);
    bool keep_explicit_incall = a->explicit_in_call || (a->explicit_call_mode != DIJUN_AUDIO_MODE_NORMAL);
    uint32_t route_init;
    if ((uint32_t)desc->pins != 0u && desc->pins != PIN_VDI_OUT_SPEAKER) {
        route_init = out_pin_to_route_id(desc->pins);
    } else if (is_voice_cat) {
        if (a->has_explicit_out_route && (a->explicit_out_in_call || a->explicit_out_route != DIJUN_AUDIO_ROUTE_SPEAKER)) {
            route_init = a->explicit_out_route;
        } else if ((uint32_t)desc->pins == (uint32_t)PIN_VDI_OUT_SPEAKER && a->explicit_out_in_call) {
            route_init = DIJUN_AUDIO_ROUTE_SPEAKER;
        } else {
            route_init = DIJUN_AUDIO_ROUTE_EARPIECE;
        }
    } else if (a->has_explicit_out_route) {
        route_init = a->explicit_out_route;
    } else {
        uint32_t pnp_out = 0u;
        read_pnp_state_routes(&pnp_out, NULL);
        route_init = (pnp_out != 0u) ? pnp_out : out_pin_to_route_id(desc->pins);
    }
    pthread_mutex_unlock(&a->lock);

    unsigned sb = format_sample_bytes(attrs->format);
    if (!sample_rate_supported(attrs->sampleRate, true) ||
        (attrs->channelCount != 1u && attrs->channelCount != 2u) ||
        attrs->isBigEndian || sb == 0) {
        vdi_diag_logf("CreateRender reject rate=%u ch=%u fmt=%u type=%u pins=0x%x rc=-ENOTSUP",
                      attrs->sampleRate, attrs->channelCount, (unsigned)attrs->format,
                      (unsigned)attrs->type, (unsigned)desc->pins);
        return -ENOTSUP;
    }

    struct vdi_render *r = calloc(1, sizeof(*r));
    if (!r) return -ENOMEM;
    r->sock_fd = connect_audio_bridge();
    if (r->sock_fd < 0) {
        int e = r->sock_fd;
        free(r);
        vdi_diag_logf("CreateRender connect_err rate=%u ch=%u fmt=%u type=%u pins=0x%x rc=%d",
                      attrs->sampleRate, attrs->channelCount, (unsigned)attrs->format,
                      (unsigned)attrs->type, (unsigned)desc->pins, e);
        return e;
    }

    uint32_t sflags = (attrs->type == AUDIO_VDI_MMAP_NOIRQ) ? DIJUN_AUDIO_FLAG_LOW_LATENCY : DIJUN_AUDIO_FLAG_PRIMARY;
    sflags |= DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
    if (route_init == DIJUN_AUDIO_ROUTE_USB_HEADSET) {
        sflags |= DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
    }

    struct dijun_audio_open_req oreq = {
        .sample_rate = attrs->sampleRate,
        .channels = attrs->channelCount,
        .bit_width = (attrs->format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT)
                         ? ((route_init == DIJUN_AUDIO_ROUTE_USB_HEADSET) ? 32u : 16u)
                         : (sb * 8u),
        .stream_flags = sflags,
        .initial_route = route_init,
        .ring_frames = DIJUN_AUDIO_DEFAULT_RING_FRAMES,
    };
    struct dijun_audio_open_resp oresp = {0};
    int fds[2] = { -1, -1 };
    size_t nfds = 0;

    if (attrs->type == AUDIO_VDI_IN_CALL) {
        struct dijun_audio_route_req creq = {
            .route_id = oreq.initial_route,
            .call_mode = DIJUN_AUDIO_MODE_IN_CALL,
        };
        if (sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                   &creq, sizeof(creq), NULL, 0, NULL, NULL, 0, NULL) == 0) {
            r->call_mode_known = true;
            r->last_call_mode = DIJUN_AUDIO_MODE_IN_CALL;
        }
    } else if (attrs->type == AUDIO_VDI_IN_COMMUNICATION || attrs->type == AUDIO_VDI_MMAP_VOIP) {
        struct dijun_audio_route_req creq = {
            .route_id = oreq.initial_route,
            .call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION,
        };
        if (sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                   &creq, sizeof(creq), NULL, 0, NULL, NULL, 0, NULL) == 0) {
            r->call_mode_known = true;
            r->last_call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION;
        }
    } else if (!keep_explicit_incall) {
        struct dijun_audio_route_req creq = {
            .route_id = oreq.initial_route,
            .call_mode = DIJUN_AUDIO_MODE_NORMAL,
        };
        if (sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                   &creq, sizeof(creq), NULL, 0, NULL, NULL, 0, NULL) == 0) {
            r->call_mode_known = true;
            r->last_call_mode = DIJUN_AUDIO_MODE_NORMAL;
        }
    }

    int rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_OPEN_RENDER,
                    &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 2, &nfds);
    if (rc != 0 || nfds != 2) {
        int out_rc = rc ? rc : -EPROTO;
        for (size_t i = 0; i < nfds; i++) close(fds[i]);
        close(r->sock_fd);
        free(r);
        vdi_diag_logf("CreateRender open_err rate=%u ch=%u fmt=%u type=%u pins=0x%x route=%u rc=%d",
                      attrs->sampleRate, attrs->channelCount, (unsigned)attrs->format,
                      (unsigned)attrs->type, (unsigned)desc->pins, oreq.initial_route, out_rc);
        return out_rc;
    }

    void *map = mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    if (map == MAP_FAILED) {
        int e = -errno;
        close(fds[0]);
        close(fds[1]);
        close(r->sock_fd);
        free(r);
        vdi_diag_logf("CreateRender mmap_err sid=%u rc=%d", oresp.stream_id, e);
        return e;
    }

    pthread_mutex_init(&r->lock, NULL);
    r->adapter = a;
    r->shm_fd = fds[0];
    r->evt_fd = fds[1];
    r->shm_bytes = oresp.ring_bytes;
    r->ring = (struct dijun_audio_shm_ring *)map;
    r->stream_id = oresp.stream_id;
    r->volume = 1.0f;
    r->last_route_id = oreq.initial_route;
    r->open_req = oreq;
    r->attrs = *attrs;
    dijun_spk_dsp_reset(&r->spk_dsp, attrs->sampleRate, attrs->channelCount);

#define OPT(f) r->api.f = (__typeof__(r->api.f))vdi_unsupported
    OPT(SetRenderSpeed); OPT(GetRenderSpeed); OPT(SetChannelMode); OPT(GetChannelMode);
    OPT(RegCallback); OPT(GetGainThreshold); OPT(GetGain); OPT(SetGain);
    OPT(GetCurrentChannelId);
    OPT(ReqMmapBuffer); OPT(GetMmapPosition);
    OPT(AudioDevDump); OPT(SetBufferSize);
#undef OPT
    r->api.DrainBuffer = render_drain_buffer;
    r->api.SetSampleAttributes = render_set_sample_attributes;
    r->api.AddAudioEffect = render_add_audio_effect;
    r->api.RemoveAudioEffect = render_remove_audio_effect;
    r->api.SetExtraParams = render_set_extra_params;
    r->api.GetExtraParams = render_get_extra_params;
    r->api.GetLatency = render_get_latency;
    r->api.RenderFrame = render_frame;
    r->api.GetRenderPosition = render_get_pos;
    r->api.IsSupportsDrain = render_supports_drain;
    r->api.CheckSceneCapability = render_check_scene;
    r->api.SelectScene = render_select_scene;
    r->api.SetMute = render_set_mute;
    r->api.GetMute = render_get_mute;
    r->api.SetVolume = render_set_volume;
    r->api.SetVolumeWithRamp = render_set_volume_ramp;
    r->api.GetVolume = render_get_volume;
    r->api.GetFrameSize = render_get_frame_size;
    r->api.GetFrameCount = render_get_frame_count;
    r->api.GetSampleAttributes = render_get_attrs;
    r->api.GetFrameBufferSize = render_get_buf_size;
    r->api.Start = render_start;
    r->api.Stop = render_stop;
    r->api.Pause = render_pause;
    r->api.Resume = render_resume;
    r->api.Flush = render_flush;
    r->api.TurnStandbyMode = render_standby;
    r->api.IsSupportsPauseAndResume = render_supports_pause;

    pthread_mutex_lock(&a->lock);
    a->active_renders++;
    pthread_mutex_unlock(&a->lock);

    vdi_diag_logf("CreateRender ok rate=%u ch=%u fmt=%u type=%u pins=0x%x route=%u sid=%u pcm_dev=%u flags=0x%x",
                  attrs->sampleRate, attrs->channelCount, (unsigned)attrs->format,
                  (unsigned)attrs->type, (unsigned)desc->pins, oreq.initial_route,
                  oresp.stream_id, oresp.pcm_device_id, oresp.stream_flags);

    *out = &r->api;
    return 0;
}

static int32_t adapter_destroy_render(struct IAudioAdapterVdi *self, struct IAudioRenderVdi *render) {
    if (!self || !render) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)render;
    pthread_mutex_lock(&r->lock);
    (void)render_close_backend_locked(r);
    if (r->sock_fd >= 0) close(r->sock_fd);
    pthread_mutex_unlock(&r->lock);
    pthread_mutex_destroy(&r->lock);
    free(r);

    struct vdi_adapter *a = (struct vdi_adapter *)self;
    pthread_mutex_lock(&a->lock);
    if (a->active_renders > 0) a->active_renders--;
    pthread_mutex_unlock(&a->lock);
    return 0;
}

static bool capture_is_voice_call_source(const struct AudioSampleAttributesVdi *attrs) {
    if (!attrs) return false;
    if (attrs->type == AUDIO_VDI_IN_CALL) return true;
    if (attrs->sourceType == 4) return true;
    if (attrs->sourceType == AUDIO_VDI_INPUT_VOICE_CALL_TYPE ||
        attrs->sourceType == AUDIO_VDI_INPUT_VOICE_UPLINK_TYPE ||
        attrs->sourceType == AUDIO_VDI_INPUT_VOICE_DOWNLINK_TYPE) {
        return true;
    }
    return false;
}

static bool capture_is_camcorder_or_raw_source(const struct AudioSampleAttributesVdi *attrs) {
    if (!attrs) return false;
    return (attrs->sourceType == AUDIO_VDI_INPUT_CAMCORDER_TYPE || /* 128 */
            attrs->sourceType == AUDIO_VDI_INPUT_RAW_TYPE ||       /* 1024 */
            attrs->sourceType == 13 ||                             /* OHOS SOURCE_TYPE_CAMCORDER */
            attrs->sourceType == 14 ||                             /* OHOS SOURCE_TYPE_UNPROCESSED */
            attrs->sourceType == 7);                               /* Android AUDIO_SOURCE_CAMCORDER */
}

static int32_t adapter_create_capture(struct IAudioAdapterVdi *self,
                                      const struct AudioDeviceDescriptorVdi *desc,
                                      const struct AudioSampleAttributesVdi *attrs,
                                      struct IAudioCaptureVdi **out) {
    if (!self || !desc || !attrs || !out) return -EINVAL;
    *out = NULL;
    unsigned sb = format_sample_bytes(attrs->format);
    if (!sample_rate_supported(attrs->sampleRate, false) ||
        (attrs->channelCount != 1u && attrs->channelCount != 2u && attrs->channelCount != 4u) ||
        sb == 0 || attrs->isBigEndian) {
        return -ENOTSUP;
    }

    struct vdi_adapter *a = (struct vdi_adapter *)self;
    uint32_t init_in_route = in_pin_to_route_id(desc->pins);
    if (init_in_route == DIJUN_AUDIO_ROUTE_BUILTIN_MIC) {
        pthread_mutex_lock(&a->lock);
        bool has_exp_in = a->has_explicit_in_route;
        uint32_t exp_in = a->explicit_in_route;
        pthread_mutex_unlock(&a->lock);
        uint32_t pnp_in = 0u;
        read_pnp_state_routes(NULL, &pnp_in);
        if (has_exp_in && exp_in != DIJUN_AUDIO_ROUTE_BUILTIN_MIC) {
            init_in_route = exp_in;
        } else if (pnp_in == DIJUN_AUDIO_ROUTE_HEADSET_MIC || pnp_in == DIJUN_AUDIO_ROUTE_USB_MIC) {
            init_in_route = pnp_in;
        } else if (capture_is_camcorder_or_raw_source(attrs)) {
            init_in_route = DIJUN_AUDIO_ROUTE_BACK_MIC;
        }
    }

    struct vdi_capture *c = calloc(1, sizeof(*c));
    if (!c) return -ENOMEM;
    c->sock_fd = connect_audio_bridge();
    if (c->sock_fd < 0) {
        int e = c->sock_fd;
        free(c);
        return e;
    }

    bool is_incall_rec = capture_is_voice_call_source(attrs);
    uint32_t cap_flags = DIJUN_AUDIO_FLAG_PRIMARY;
    if (is_incall_rec) {
        cap_flags |= DIJUN_AUDIO_FLAG_INCALL_REC | DIJUN_AUDIO_FLAG_INCALL_SILENT;
    }
    uint32_t backend_ch = (attrs->channelCount >= 2u) ? 2u : 1u;

    struct dijun_audio_open_req oreq = {
        .sample_rate = attrs->sampleRate,
        .channels = backend_ch,
        .bit_width = 16u,
        .stream_flags = cap_flags,
        .initial_route = init_in_route,
        .ring_frames = DIJUN_AUDIO_DEFAULT_RING_FRAMES,
    };
    struct dijun_audio_open_resp oresp = {0};
    int fds[2] = { -1, -1 };
    size_t nfds = 0;

    int rc = sc_rpc(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_OPEN_CAPTURE,
                    &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 2, &nfds);
    if (rc != 0 || nfds != 2) {
        for (size_t i = 0; i < nfds; i++) close(fds[i]);
        close(c->sock_fd);
        free(c);
        return rc ? rc : -EPROTO;
    }
    vdi_diag_logf("CreateCapture ok rate=%u ch=%u hw_ch=%u src=%d route=%u type=%u incall_rec=%d pcm_dev=%u sid=%u flags=0x%x",
                  attrs->sampleRate, attrs->channelCount, backend_ch, attrs->sourceType,
                  init_in_route, (unsigned)attrs->type, is_incall_rec ? 1 : 0,
                  oresp.pcm_device_id, oresp.stream_id, oresp.stream_flags);

    void *map = mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    if (map == MAP_FAILED) {
        int e = -errno;
        close(fds[0]);
        close(fds[1]);
        close(c->sock_fd);
        free(c);
        return e;
    }

    pthread_mutex_init(&c->lock, NULL);
    c->adapter = a;
    c->shm_fd = fds[0];
    c->evt_fd = fds[1];
    c->shm_bytes = oresp.ring_bytes;
    c->ring = (struct dijun_audio_shm_ring *)map;
    c->stream_id = oresp.stream_id;
    c->backend_channels = backend_ch;
    c->last_route_id = init_in_route;
    c->volume = 1.0f;
    c->gain = 1.0f;
    c->attrs = *attrs;

#define COPT(f) c->api.f = (__typeof__(c->api.f))vdi_unsupported
    COPT(ReqMmapBuffer); COPT(GetMmapPosition);
#undef COPT
    c->api.CaptureFrame = capture_frame;
    c->api.CaptureFrameEc = capture_frame_ec;
    c->api.GetCapturePosition = capture_get_pos;
    c->api.CheckSceneCapability = capture_check_scene;
    c->api.SelectScene = capture_select_scene;
    c->api.SetMute = capture_set_mute;
    c->api.GetMute = capture_get_mute;
    c->api.SetVolume = capture_set_volume;
    c->api.GetVolume = capture_get_volume;
    c->api.GetGainThreshold = capture_get_gain_threshold;
    c->api.GetGain = capture_get_gain;
    c->api.SetGain = capture_set_gain;
    c->api.GetFrameSize = capture_get_frame_size;
    c->api.GetFrameCount = capture_get_frame_count;
    c->api.SetSampleAttributes = capture_set_sample_attributes;
    c->api.GetSampleAttributes = capture_get_attrs;
    c->api.GetCurrentChannelId = capture_get_current_channel_id;
    c->api.SetExtraParams = capture_set_extra_params;
    c->api.GetExtraParams = capture_get_extra_params;
    c->api.AddAudioEffect = capture_add_audio_effect;
    c->api.RemoveAudioEffect = capture_remove_audio_effect;
    c->api.GetFrameBufferSize = capture_get_buf_size;
    c->api.Start = capture_start;
    c->api.Stop = capture_stop;
    c->api.Pause = capture_pause;
    c->api.Resume = capture_resume;
    c->api.Flush = capture_flush;
    c->api.TurnStandbyMode = capture_stop;
    c->api.AudioDevDump = capture_dev_dump;
    c->api.IsSupportsPauseAndResume = capture_supports_pause;

    pthread_mutex_lock(&a->lock);
    a->active_captures++;
    pthread_mutex_unlock(&a->lock);

    *out = &c->api;
    return 0;
}

static int32_t adapter_destroy_capture(struct IAudioAdapterVdi *self, struct IAudioCaptureVdi *cap) {
    if (!self || !cap) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)cap;
    pthread_mutex_lock(&c->lock);
    (void)capture_ctl(c, DIJUN_AUDIO_OP_CLOSE_CAPTURE, 0);
    if (c->ring && c->shm_bytes > 0) munmap(c->ring, c->shm_bytes);
    if (c->evt_fd >= 0) close(c->evt_fd);
    if (c->shm_fd >= 0) close(c->shm_fd);
    if (c->sock_fd >= 0) close(c->sock_fd);
    pthread_mutex_unlock(&c->lock);
    pthread_mutex_destroy(&c->lock);
    free(c);

    struct vdi_adapter *a = (struct vdi_adapter *)self;
    pthread_mutex_lock(&a->lock);
    if (a->active_captures > 0) a->active_captures--;
    pthread_mutex_unlock(&a->lock);
    return 0;
}

static int32_t adapter_get_port_capability(struct IAudioAdapterVdi *self,
                                           const struct AudioPortVdi *port,
                                           struct AudioPortCapabilityVdi *cap) {
    (void)self;
    if (!port || !cap) return -EINVAL;
    memset(cap, 0, sizeof(*cap));

    bool is_in = (port->dir == PORT_VDI_IN);
    uint32_t fmt_cnt = is_in ? 1u : 4u;

    cap->formats = calloc(fmt_cnt, sizeof(*cap->formats));
    cap->subPorts = calloc(1, sizeof(*cap->subPorts));
    cap->supportSampleFormats = calloc(fmt_cnt, sizeof(*cap->supportSampleFormats));
    if (!cap->formats || !cap->subPorts || !cap->supportSampleFormats) goto oom;
    cap->subPorts[0].desc = strdup(is_in ? "XRING O1 microphone" : "XRING O1 speaker / USB DAC");
    if (!cap->subPorts[0].desc) goto oom;

    cap->deviceId = port->portId;
    cap->hardwareMode = true;
    cap->formatNum = fmt_cnt;
    cap->formatsLen = fmt_cnt;
    cap->formats[0] = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    if (!is_in) {
        cap->formats[1] = AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT;
        cap->formats[2] = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT;
        cap->formats[3] = AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT;
    }

    /* BUG-AUD-1D: Primary output reports honest <=48kHz (no 96kHz lie on XR_media1) */
    cap->sampleRateMasks = AUDIO_VDI_SAMPLE_RATE_MASK_8000 |
                           AUDIO_VDI_SAMPLE_RATE_MASK_16000 |
                           AUDIO_VDI_SAMPLE_RATE_MASK_24000 |
                           AUDIO_VDI_SAMPLE_RATE_MASK_32000 |
                           AUDIO_VDI_SAMPLE_RATE_MASK_44100 |
                           AUDIO_VDI_SAMPLE_RATE_MASK_48000;
    if (is_in) {
        cap->channelMasks = (enum AudioChannelMaskVdi)(AUDIO_VDI_CHANNEL_MONO |
                                                       AUDIO_VDI_CHANNEL_STEREO |
                                                       AUDIO_VDI_CHANNEL_QUAD |
                                                       AUDIO_VDI_CHANNEL_4POINT0);
        cap->channelCount = 4u;
    } else {
        cap->channelMasks = AUDIO_VDI_CHANNEL_MONO | AUDIO_VDI_CHANNEL_STEREO;
        cap->channelCount = 2u;
    }
    cap->subPortsLen = 1u;
    cap->subPorts[0].portId = port->portId;
    cap->subPorts[0].mask = PORT_VDI_PASSTHROUGH_LPCM;
    cap->supportSampleFormatsLen = fmt_cnt;
    cap->supportSampleFormats[0] = AUDIO_VDI_SAMPLE_FORMAT_S16;
    if (!is_in) {
        cap->supportSampleFormats[1] = AUDIO_VDI_SAMPLE_FORMAT_S24;
        cap->supportSampleFormats[2] = AUDIO_VDI_SAMPLE_FORMAT_S32;
        cap->supportSampleFormats[3] = AUDIO_VDI_SAMPLE_FORMAT_F32;
    }
    return 0;

oom:
    free(cap->formats);
    free(cap->subPorts);
    free(cap->supportSampleFormats);
    memset(cap, 0, sizeof(*cap));
    return -ENOMEM;
}

static int32_t adapter_update_route(struct IAudioAdapterVdi *self,
                                    const struct AudioRouteVdi *route,
                                    int32_t *routeHandle) {
    if (!self || !route) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    pthread_mutex_lock(&a->lock);
    int rc = 0;
    int32_t assigned_handle = ++a->next_route_handle;
    if (assigned_handle <= 0) {
        a->next_route_handle = 1;
        assigned_handle = 1;
    }
    uint32_t cur_cmode = a->explicit_in_call ? DIJUN_AUDIO_MODE_IN_CALL : DIJUN_AUDIO_MODE_NORMAL;
    for (uint32_t i = 0; i < route->sinksLen; i++) {
        if (route->sinks[i].type == AUDIO_VDI_PORT_DEVICE_TYPE) {
            enum AudioPortPinVdi pin = route->sinks[i].ext.device.type;
            if (!is_in_pin(pin)) {
                struct dijun_audio_route_req rreq = {
                    .route_id = out_pin_to_route_id(pin),
                    .call_mode = cur_cmode,
                };
                a->has_explicit_out_route = true;
                a->explicit_out_route = rreq.route_id;
                a->explicit_out_in_call = a->explicit_in_call;
                a->last_out_route_handle = assigned_handle;
                rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                            &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
                vdi_diag_logf("UpdateAudioRoute out pin=0x%x route=%u in_call=%d rc=%d",
                              (unsigned)pin, rreq.route_id, (int)a->explicit_in_call, rc);
            }
        }
    }
    for (uint32_t i = 0; i < route->sourcesLen; i++) {
        if (route->sources[i].type == AUDIO_VDI_PORT_DEVICE_TYPE) {
            enum AudioPortPinVdi pin = route->sources[i].ext.device.type;
            if (is_in_pin(pin)) {
                struct dijun_audio_route_req rreq = {
                    .route_id = in_pin_to_route_id(pin),
                    .call_mode = cur_cmode,
                };
                a->has_explicit_in_route = true;
                a->explicit_in_route = rreq.route_id;
                rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                            &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
                vdi_diag_logf("UpdateAudioRoute in pin=0x%x route=%u in_call=%d rc=%d",
                              (unsigned)pin, rreq.route_id, (int)a->explicit_in_call, rc);
            }
        }
    }
    if (routeHandle) *routeHandle = assigned_handle;
    pthread_mutex_unlock(&a->lock);
    return rc;
}

static int32_t adapter_release_route(struct IAudioAdapterVdi *self, int32_t routeHandle) {
    if (!self) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    pthread_mutex_lock(&a->lock);
    if (routeHandle <= 0 || routeHandle == a->last_out_route_handle) {
        a->has_explicit_out_route = false;
        a->explicit_out_in_call = false;
    }
    pthread_mutex_unlock(&a->lock);
    return 0;
}

static int32_t adapter_set_mic_mute(struct IAudioAdapterVdi *self, bool mute) {
    if (!self) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    struct dijun_audio_stream_cmd cmd = { .stream_id = 0, .arg_u32 = mute ? 1u : 0u };
    pthread_mutex_lock(&a->lock);
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_MIC_MUTE,
                    &cmd, sizeof(cmd), NULL, 0, NULL, NULL, 0, NULL);
    pthread_mutex_unlock(&a->lock);
    return rc;
}

static int32_t adapter_get_mic_mute(struct IAudioAdapterVdi *self, bool *mute) {
    if (!self || !mute) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    uint32_t m = 0;
    pthread_mutex_lock(&a->lock);
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_GET_MIC_MUTE,
                    NULL, 0, &m, sizeof(m), NULL, NULL, 0, NULL);
    pthread_mutex_unlock(&a->lock);
    if (rc == 0) *mute = (m != 0);
    return rc;
}

static int32_t adapter_set_voice_vol(struct IAudioAdapterVdi *self, float volume) {
    if (!self || !(volume >= 0.0f && volume <= 1.0f)) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    struct dijun_audio_stream_cmd cmd = {
        .stream_id = 0,
        .arg_u32 = (uint32_t)(volume * 1000000.0f + 0.5f),
    };
    pthread_mutex_lock(&a->lock);
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_VOICE_VOL,
                    &cmd, sizeof(cmd), NULL, 0, NULL, NULL, 0, NULL);
    pthread_mutex_unlock(&a->lock);
    return rc;
}

static int32_t adapter_set_extra_params(struct IAudioAdapterVdi *self, enum AudioExtParamKeyVdi key,
                                        const char *condition, const char *value) {
    if (!self || !value) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    uint32_t target_route = 0u;
    if (parse_extra_route_value(value, &target_route) && target_route != 0u) {
        pthread_mutex_lock(&a->lock);
        a->has_explicit_out_route = true;
        a->explicit_out_route = target_route;
        a->explicit_out_in_call = a->explicit_in_call;
        struct dijun_audio_route_req rreq = {
            .route_id = target_route,
            .call_mode = a->explicit_in_call ? DIJUN_AUDIO_MODE_IN_CALL : DIJUN_AUDIO_MODE_NORMAL,
        };
        int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                        &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        pthread_mutex_unlock(&a->lock);
        vdi_diag_logf("AdapterSetExtraParams route val=%s route=%u rc=%d", value, target_route, rc);
        return rc;
    }
    if (strstr(value, "AUDIO_MODE_IN_CALL") || strstr(value, "call_state=2") ||
        (key == AUDIO_VDI_EXT_PARAM_KEY_STATUS && strstr(value, "incall=1"))) {
        pthread_mutex_lock(&a->lock);
        if (!a->has_explicit_out_route || (!a->explicit_out_in_call && a->explicit_out_route == DIJUN_AUDIO_ROUTE_SPEAKER)) {
            a->has_explicit_out_route = true;
            a->explicit_out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
            a->explicit_out_in_call = true;
            struct dijun_audio_route_req er = {
                .route_id = DIJUN_AUDIO_ROUTE_EARPIECE,
                .call_mode = DIJUN_AUDIO_MODE_IN_CALL,
            };
            (void)sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                         &er, sizeof(er), NULL, 0, NULL, NULL, 0, NULL);
        }
        struct dijun_audio_route_req rreq = { .route_id = a->explicit_out_route, .call_mode = DIJUN_AUDIO_MODE_IN_CALL };
        int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                        &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        if (rc == 0) {
            a->explicit_in_call = true;
            a->explicit_call_mode = DIJUN_AUDIO_MODE_IN_CALL;
        }
        pthread_mutex_unlock(&a->lock);
        return rc;
    }
    if (strstr(value, "AUDIO_MODE_IN_COMMUNICATION") || strstr(value, "call_state=3") ||
        strstr(value, "voip=1") || strstr(value, "in_communication=1")) {
        pthread_mutex_lock(&a->lock);
        if (!a->has_explicit_out_route || (!a->explicit_out_in_call && a->explicit_out_route == DIJUN_AUDIO_ROUTE_SPEAKER)) {
            a->has_explicit_out_route = true;
            a->explicit_out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
            a->explicit_out_in_call = true;
            struct dijun_audio_route_req er = {
                .route_id = DIJUN_AUDIO_ROUTE_EARPIECE,
                .call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION,
            };
            (void)sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                         &er, sizeof(er), NULL, 0, NULL, NULL, 0, NULL);
        }
        struct dijun_audio_route_req rreq = {
            .route_id = a->explicit_out_route,
            .call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION,
        };
        int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                        &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        if (rc == 0) {
            a->explicit_call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION;
        }
        pthread_mutex_unlock(&a->lock);
        return rc;
    }
    if (strstr(value, "AUDIO_MODE_NORMAL") || strstr(value, "call_state=0") ||
        strstr(value, "incall=0") || strstr(value, "voip=0")) {
        pthread_mutex_lock(&a->lock);
        struct dijun_audio_route_req rreq = { .route_id = 0, .call_mode = DIJUN_AUDIO_MODE_NORMAL };
        int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                        &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        if (rc == 0) {
            a->explicit_in_call = false;
            a->explicit_call_mode = DIJUN_AUDIO_MODE_NORMAL;
            a->explicit_out_in_call = false;
            if (a->has_explicit_out_route && a->explicit_out_route == DIJUN_AUDIO_ROUTE_EARPIECE) {
                a->explicit_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
                struct dijun_audio_route_req sr = { .route_id = DIJUN_AUDIO_ROUTE_SPEAKER, .call_mode = 0 };
                (void)sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                             &sr, sizeof(sr), NULL, 0, NULL, NULL, 0, NULL);
            }
        }
        pthread_mutex_unlock(&a->lock);
        return rc;
    }
    {
        bool do_log = false;
        pthread_mutex_lock(&a->lock);
        (void)handle_dijun_profile_extra_locked(a, value);
        bool handled = handle_hvs_effect_param_locked(a, key, condition, value, &do_log);
        int32_t eff_t = a->last_effect_type;
        int32_t hvs_t = a->last_hvs_type;
        uint32_t c19 = a->code19_ack_count;
        pthread_mutex_unlock(&a->lock);
        if (handled && do_log) {
            vdi_diag_logf("AdapterSetExtraParams effect_bypass key=%d cond=%s val=%s eff=%d hvs=%d c19=%u bypass=1 rc=0",
                          (int)key, condition ? condition : "", value, eff_t, hvs_t, c19);
        }
    }
    return 0;
}

static int32_t adapter_get_extra_params(struct IAudioAdapterVdi *self, enum AudioExtParamKeyVdi key,
                                        const char *condition, char *value, uint32_t valueLen) {
    if (!self || !value || valueLen == 0) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    bool q_effect = (key == AUDIO_VDI_EXT_PARAM_KEY_EFFECT) ||
                    (condition && (strstr(condition, "effect") != NULL ||
                                   strstr(condition, "hvs") != NULL ||
                                   strstr(condition, "spatial") != NULL ||
                                   strstr(condition, "bypass") != NULL ||
                                   strstr(condition, "code=19") != NULL ||
                                   strstr(condition, "code:19") != NULL ||
                                   strstr(condition, "roomMode") != NULL));
    if (q_effect) {
        pthread_mutex_lock(&a->lock);
        bool bypass = a->hvs_bypass;
        int32_t eff_t = a->last_effect_type;
        int32_t hvs_t = a->last_hvs_type;
        uint32_t c19 = a->code19_ack_count;
        pthread_mutex_unlock(&a->lock);
        snprintf(value, valueLen,
                 "hvs_bypass=%d;spatial_bypass=1;effect_bypass=1;effect_type=%d;hvs_type=%d;code19_ack=%u;",
                 bypass ? 1 : 0, eff_t, hvs_t, c19);
        return 0;
    }
    if (condition && strstr(condition, "audio_record_4_plus_2_channel") != NULL) {
        snprintf(value, valueLen, "false");
        return 0;
    }
    if (condition && (strstr(condition, "mic_num") != NULL || strstr(condition, "hardware_info") != NULL)) {
        snprintf(value, valueLen, "2");
        return 0;
    }
    if (condition && (strstr(condition, "route") != NULL || strstr(condition, "speaker_volume_index") != NULL)) {
        pthread_mutex_lock(&a->lock);
        uint32_t rt = a->has_explicit_out_route ? a->explicit_out_route : DIJUN_AUDIO_ROUTE_SPEAKER;
        int32_t vidx = a->last_speaker_vol_index;
        pthread_mutex_unlock(&a->lock);
        uint32_t pin = (rt == DIJUN_AUDIO_ROUTE_EARPIECE) ? (uint32_t)PIN_VDI_OUT_EARPIECE
                                                          : (uint32_t)PIN_VDI_OUT_SPEAKER;
        snprintf(value, valueLen, "attr-route=%u;speaker_volume_index=%d;", pin, vidx);
        return 0;
    }
    value[0] = '\0';
    return -ENOTSUP;
}

static int32_t adapter_create_call_transfer(struct IAudioAdapterVdi *self) {
    if (!self) return -EINVAL;
    vdi_diag_logf("CreateCallTransfer ok");
    return 0;
}

static int32_t adapter_set_phone_call_scene(struct IAudioAdapterVdi *self, int32_t scene) {
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    if (!a) return -EINVAL;
    bool enter_call = (scene != 0);
    uint32_t target_mode = enter_call ? DIJUN_AUDIO_MODE_IN_CALL : DIJUN_AUDIO_MODE_NORMAL;
    uint32_t chosen_route = DIJUN_AUDIO_ROUTE_SPEAKER;

    pthread_mutex_lock(&a->lock);
    if (enter_call) {
        if (a->has_explicit_out_route && (a->explicit_out_in_call || a->explicit_out_route != DIJUN_AUDIO_ROUTE_SPEAKER)) {
            chosen_route = a->explicit_out_route;
        } else {
            chosen_route = DIJUN_AUDIO_ROUTE_EARPIECE;
            a->has_explicit_out_route = true;
            a->explicit_out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
        }
        a->explicit_out_in_call = true;
        struct dijun_audio_route_req er = {
            .route_id = chosen_route,
            .call_mode = DIJUN_AUDIO_MODE_IN_CALL,
        };
        (void)sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                     &er, sizeof(er), NULL, 0, NULL, NULL, 0, NULL);
    }
    struct dijun_audio_route_req rreq = {
        .route_id = enter_call ? chosen_route : 0u,
        .call_mode = target_mode,
    };
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                    &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
    if (rc == 0) {
        a->explicit_in_call = enter_call;
        if (!enter_call) {
            a->explicit_out_in_call = false;
            if (a->has_explicit_out_route && a->explicit_out_route == DIJUN_AUDIO_ROUTE_EARPIECE) {
                a->explicit_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
                chosen_route = DIJUN_AUDIO_ROUTE_SPEAKER;
                struct dijun_audio_route_req sr = {
                    .route_id = DIJUN_AUDIO_ROUTE_SPEAKER,
                    .call_mode = DIJUN_AUDIO_MODE_NORMAL,
                };
                (void)sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                             &sr, sizeof(sr), NULL, 0, NULL, NULL, 0, NULL);
            } else {
                chosen_route = a->has_explicit_out_route ? a->explicit_out_route : DIJUN_AUDIO_ROUTE_SPEAKER;
            }
        }
    }
    pthread_mutex_unlock(&a->lock);
    vdi_diag_logf("SetPhoneCallScene scene=%d target_mode=%u route=%u rc=%d",
                  scene, target_mode, chosen_route, rc);
    return rc;
}

/* ---------------- IAudioManagerVdi Methods ---------------- */

static int32_t manager_get_all_adapters(struct IAudioManagerVdi *self,
                                        struct AudioAdapterDescriptorVdi *descs,
                                        uint32_t *descsLen) {
    (void)self;
    if (!descs || !descsLen || *descsLen == 0) return -EINVAL;
    int fd = connect_audio_bridge();
    if (fd < 0) { *descsLen = 0; return fd; }
    struct dijun_audio_status_resp st = {0};
    uint32_t seq = 0;
    int rc = sc_rpc(fd, &seq, DIJUN_AUDIO_OP_STATUS, NULL, 0, &st, sizeof(st), NULL, NULL, 0, NULL);
    close(fd);
    if (rc != 0 || !st.backend_ready) { *descsLen = 0; return rc ? rc : -ENODEV; }

    char *aname = strdup("primary");
    char *p_spk = strdup("speaker");
    char *p_mic = strdup("microphone");
    struct AudioPortVdi *ports = calloc(2, sizeof(*ports));
    if (!aname || !p_spk || !p_mic || !ports) {
        free(aname); free(p_spk); free(p_mic); free(ports);
        return -ENOMEM;
    }
    ports[0] = (struct AudioPortVdi){ .dir = PORT_VDI_OUT, .portId = 0u, .portName = p_spk };
    ports[1] = (struct AudioPortVdi){ .dir = PORT_VDI_IN,  .portId = 1u, .portName = p_mic };
    descs[0] = (struct AudioAdapterDescriptorVdi){ .adapterName = aname, .ports = ports, .portsLen = 2u };
    *descsLen = 1u;
    return 0;
}

static int32_t manager_load_adapter(struct IAudioManagerVdi *self,
                                    const struct AudioAdapterDescriptorVdi *desc,
                                    struct IAudioAdapterVdi **out) {
    (void)self;
    if (!desc || !desc->adapterName || !out || strcmp(desc->adapterName, "primary") != 0)
        return -EINVAL;
    *out = NULL;

    int fd = connect_audio_bridge();
    if (fd < 0) return fd;

    struct vdi_adapter *a = calloc(1, sizeof(*a));
    if (!a) { close(fd); return -ENOMEM; }
    pthread_mutex_init(&a->lock, NULL);
    a->ctrl_fd = fd;
    a->hvs_bypass = true;
    a->last_speaker_vol_index = -1;

    a->api.InitAllPorts = adapter_init_ports;
    a->api.CreateRender = adapter_create_render;
    a->api.DestroyRender = adapter_destroy_render;
    a->api.CreateCapture = adapter_create_capture;
    a->api.DestroyCapture = adapter_destroy_capture;
    a->api.GetPortCapability = adapter_get_port_capability;
    a->api.SetPassthroughMode = (__typeof__(a->api.SetPassthroughMode))vdi_unsupported;
    a->api.GetPassthroughMode = (__typeof__(a->api.GetPassthroughMode))vdi_unsupported;
    a->api.GetDeviceStatus = (__typeof__(a->api.GetDeviceStatus))vdi_unsupported;
    a->api.UpdateAudioRoute = adapter_update_route;
    a->api.ReleaseAudioRoute = adapter_release_route;
    a->api.SetMicMute = adapter_set_mic_mute;
    a->api.GetMicMute = adapter_get_mic_mute;
    a->api.SetVoiceVolume = adapter_set_voice_vol;
    a->api.SetExtraParams = adapter_set_extra_params;
    a->api.GetExtraParams = adapter_get_extra_params;
    for (size_t i = 0; i < 4; i++) a->api.donorExtensions[i] = vdi_unsupported;
    a->api.CreateCallTransfer = adapter_create_call_transfer;
    a->api.SetPhoneCallScene = adapter_set_phone_call_scene;

    *out = &a->api;
    return 0;
}

static int32_t manager_unload_adapter(struct IAudioManagerVdi *self, struct IAudioAdapterVdi *adapter) {
    (void)self;
    if (!adapter) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)adapter;
    pthread_mutex_lock(&a->lock);
    if (a->active_renders > 0 || a->active_captures > 0) {
        pthread_mutex_unlock(&a->lock);
        return -EBUSY;
    }
    if (a->ctrl_fd >= 0) { close(a->ctrl_fd); a->ctrl_fd = -1; }
    pthread_mutex_unlock(&a->lock);
    pthread_mutex_destroy(&a->lock);
    free(a);
    return 0;
}

static int32_t manager_release(struct IAudioManagerVdi *self) {
    (void)self;
    return 0;
}

static void log_vdi_identity_once(void) {
    pthread_mutex_lock(&g_diag_mu);
    int fd = vdi_diag_open_and_init_locked();
    if (fd >= 0) close(fd);
    pthread_mutex_unlock(&g_diag_mu);
}

struct IAudioManagerVdi *AudioManagerCreateIfInstance(void) {
    log_vdi_identity_once();
    static struct IAudioManagerVdi g_manager = {
        .GetAllAdapters = manager_get_all_adapters,
        .LoadAdapter = manager_load_adapter,
        .UnloadAdapter = manager_unload_adapter,
        .ReleaseAudioManagerObject = manager_release,
    };
    return &g_manager;
}

int32_t AudioManagerDestroyIfInstance(struct IAudioManagerVdi *manager) {
    (void)manager;
    return 0;
}
