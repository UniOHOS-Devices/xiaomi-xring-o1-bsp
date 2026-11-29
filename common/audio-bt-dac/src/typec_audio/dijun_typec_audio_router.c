/* SPDX-License-Identifier: Apache-2.0
 * dijun_typec_audio_router.c - Wave 4.9B + Post-Wave 4.8 Type-C Wired Headset (fsa4480/hl5281 Analog +
 * CTIA/OMTP detection + non-exclusive event9 KEY_MEDIA(226)->uinput KEY_PLAYPAUSE(164) forwarding +
 * 15ms zero-pop pre-route mute handshake), External USB Audio Class DAC/ADC Bit-Perfect capability
 * probe, 6-field HDF Audio PNP state publisher, and DisplayPort DP-1 (MI2S0) Auto-Probe, Policy
 * Arbitration & HPD Debounce Switcher for dijun_sidecar_bridge.
 *
 * Wave 4.9B Hard Invariants:
 *   - BUG-USB-2A: Publishes complete PnP state (output + input has_mic + card_idx) consumed by
 *     libhdi_audio_pnp_server.z.so to emit .115 6-field semicolon strings for analog (3/4) & USB (22).
 *   - BUG-USB-2B: STRICTLY ZERO writes to /sys/class/typec/port0/data_role and ZERO vbus=1 early-return,
 *     preserving PD-powered Type-C hubs and 2-in-1 charge+listen adapters alongside wired hdc & 80% bypass.
 *   - BUG-USB-2C: Probes USB capture (pcmC<N>D0c / pcm0c / stream0 "Capture:") -> DIJUN_AUDIO_ROUTE_USB_MIC(104)
 *     and analog 4-pole headset -> DIJUN_AUDIO_ROUTE_HEADSET_MIC(103).
 *   - BUG-USB-2D: Non-exclusive open of /dev/input/event9 ("Headset", ZERO EVIOCGRAB) in blocking poll(-1),
 *     translating KEY_MEDIA(226) -> KEY_PLAYPAUSE(164) via /dev/uinput while leaving Vol+/Vol- direct.
 *   - Pure POSIX/C11, zero abort(), zero fchmod(), zero emutls, PAC+BTI clean.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/input.h>
#include <linux/netlink.h>
#include <linux/uinput.h>
#include <sys/inotify.h>
#endif

#ifndef DIJUN_SIDECAR_PROTOCOL_H
#define DIJUN_SC_MAGIC                  0x444A5343u /* "DJSC" */
#define DIJUN_SC_VERSION                0x0001u
#define DIJUN_SUBSYS_AUDIO              4u
#define DIJUN_MSG_REQ                   1u
#define DIJUN_MSG_RESP                  2u
#define DIJUN_AUDIO_OP_STATUS           0x0001u
#define DIJUN_AUDIO_OP_SET_ROUTE        0x0020u
#define DIJUN_AUDIO_OP_PRE_ROUTE_MUTE   0x0042u
#define DIJUN_AUDIO_MODE_IN_CALL        2u
#endif
#define DIJUN_DEFAULT_AUDIO_SOCK        "/dev/unix/socket/dijun/audio.v1"

#define DIJUN_DP_AUDIO_STATE_REL        "/data/vendor/dijun/dp_audio.state"
#define DIJUN_DP_AUDIO_STATE_FB_REL     "/data/vendor/dijun/dp_audio.state.fallback"
#define DIJUN_DP_AUDIO_POLICY_REL       "/data/vendor/dijun/dp_audio_policy.conf"
#define DIJUN_AUDIO_PNP_STATE_REL       "/data/vendor/dijun/audio_pnp.state"
#define DIJUN_TYPEC_ROUTER_LOCK_REL     "/data/vendor/dijun/typec_audio_router.lock"
#define DIJUN_DP_AUDIO_CONF_DIR_REL     "/data/vendor/dijun"
#define DIJUN_DP_HPD_DEBOUNCE_DEFAULT_MS 250u
#define DIJUN_DP_HPD_DEBOUNCE_MAX_MS    5000u
#define DIJUN_HEADSET_MUTE_RAMP_MS      15u

#ifndef DIJUN_SIDECAR_PROTOCOL_H
enum dijun_audio_route_id {
    DIJUN_AUDIO_ROUTE_SPEAKER       = 1,
    DIJUN_AUDIO_ROUTE_EARPIECE      = 2,
    DIJUN_AUDIO_ROUTE_WIRED_HEADSET = 3,
    DIJUN_AUDIO_ROUTE_WIRED_HEADPHN = 4,
    DIJUN_AUDIO_ROUTE_USB_HEADSET   = 5,
    DIJUN_AUDIO_ROUTE_BT_SCO        = 6,
    DIJUN_AUDIO_ROUTE_BT_A2DP       = 7,
    DIJUN_AUDIO_ROUTE_DP_AUX        = 8,
    DIJUN_AUDIO_ROUTE_BUILTIN_MIC   = 101,
    DIJUN_AUDIO_ROUTE_BACK_MIC      = 102,
    DIJUN_AUDIO_ROUTE_HEADSET_MIC   = 103,
    DIJUN_AUDIO_ROUTE_USB_MIC       = 104,
    DIJUN_AUDIO_ROUTE_BT_SCO_MIC    = 105,
};
#endif

enum dijun_dp_audio_policy_mode {
    DP_POLICY_AUTO          = 0,
    DP_POLICY_DP_SINK       = 1,
    DP_POLICY_PHONE_SPEAKER = 2,
};

enum dijun_headset_pole_std {
    POLE_STD_UNKNOWN = 0,
    POLE_STD_CTIA    = 1, /* LRGM (default modern) */
    POLE_STD_OMTP    = 2, /* LRMG (swapped GND/MIC) */
};

/* Inline 3-button headset remote action IDs mapped from Linux KEY_* */
enum dijun_headset_button_action {
    DIJUN_HS_BTN_NONE         = 0,
    DIJUN_HS_BTN_PLAY_PAUSE   = 1, /* KEY_PLAYPAUSE(164) / KEY_MEDIA(226) / KEY_HEADSETHOOK */
    DIJUN_HS_BTN_VOL_UP       = 2, /* KEY_VOLUMEUP(115) */
    DIJUN_HS_BTN_VOL_DOWN     = 3, /* KEY_VOLUMEDOWN(114) */
    DIJUN_HS_BTN_VOICE_ASSIST = 4, /* KEY_VOICECOMMAND(582) */
};

#ifndef DIJUN_SIDECAR_PROTOCOL_H
struct dijun_sc_hdr {
    uint32_t magic;
    uint16_t version;
    uint8_t  subsys;
    uint8_t  msg_type;
    uint16_t opcode;
    uint16_t fd_count;
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;
} __attribute__((packed));

struct dijun_audio_route_req {
    uint32_t route_id;
    uint32_t call_mode;
};

struct dijun_audio_preroute_mute_req {
    uint32_t ramp_ms;
    uint32_t next_route_id;
    uint32_t flags;
    uint32_t reserved;
} __attribute__((packed));

struct dijun_audio_status_resp {
    uint32_t backend_ready;
    uint32_t smartpa_protected;
    uint32_t capture_ready;
    uint32_t call_mode;
    uint32_t active_out_route;
    uint32_t active_in_route;
    uint32_t fk_incall_active;
    uint32_t mic_muted;
};
#endif

struct typec_audio_probe_result {
    int      usb_card_idx;
    int      usb_has_playback;
    int      usb_has_capture;
    uint32_t usb_dac_max_rate_hz;
    int      usb_dac_bit_perfect_ready;
    int      usb_dac_supports_dsd;
    char     usb_card_name[64];

    int      fsa_switch_mode;    /* 0=unknown, 1=NOT_CONNECTED, 2=USB_MODE, 3=HEADSET_MODE */
    int      pole_standard;      /* enum dijun_headset_pole_std */
    char     fsa_sysfs_path[PATH_MAX];

    int      extcon_headphone;
    int      extcon_microphone;
    int      h2w_state;          /* 0=none, 1=headset(4-pole), 2=headphone(3-pole) */

    int      dp_connected;
    int      dp_audio_sink;
    int      dp_sad_count;
    int      dp_max_channels;
    uint32_t dp_sample_rates_mask;
    int      dp_policy;
    int      dp_bit_exact_lpcm;
    uint32_t dp_hpd_debounce_ms;

    uint32_t pre_mute_sent;
    uint32_t selected_out_route;
    uint32_t selected_in_route;
    char     reason[64];

    int      typec_accessory_audio;
    int      typec_host_active;
};

struct typec_dp_debouncer {
    bool     initialized;
    bool     committed_ready;
    bool     pending_active;
    bool     pending_target;
    uint64_t pending_since_ms;
    uint32_t debounce_ms;
};

#ifndef DIJUN_TYPEC_AUDIO_LIB
static volatile sig_atomic_t g_router_stop = 0;

static void on_router_sig(int sig) {
    (void)sig;
    g_router_stop = 1;
}

static uint64_t router_now_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
    }
    return 0ull;
}
#endif

static int join_root(char *out, size_t out_sz, const char *sysroot, const char *rel) {
    if (!out || out_sz == 0 || !rel) return -EINVAL;
    if (!sysroot || !sysroot[0] || strcmp(sysroot, "/") == 0) {
        int n = snprintf(out, out_sz, "%s", rel);
        return (n > 0 && (size_t)n < out_sz) ? 0 : -ENAMETOOLONG;
    }
    size_t slen = strlen(sysroot);
    while (slen > 1 && sysroot[slen - 1] == '/') --slen;
    int n = snprintf(out, out_sz, "%.*s%s", (int)slen, sysroot, rel);
    return (n > 0 && (size_t)n < out_sz) ? 0 : -ENAMETOOLONG;
}

static int read_small_file(const char *path, char *buf, size_t buf_sz) {
    if (!path || !buf || buf_sz < 2) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, buf_sz - 1);
    int e = errno;
    close(fd);
    if (n < 0) return -e;
    buf[n] = '\0';
    return 0;
}

static int write_small_file(const char *path, const char *txt) {
    if (!path || !txt) return -EINVAL;
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t len = strlen(txt);
    ssize_t w = write(fd, txt, len);
    int e = (w < 0) ? -errno : 0;
    close(fd);
    if (w < 0) return e;
    return ((size_t)w == len) ? 0 : -EIO;
}

static void ensure_dir_parents(const char *file_path) {
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s", file_path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return;
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0775);
            *p = '/';
        }
    }
}

static bool file_exists_under(const char *sysroot, const char *rel) {
    char p[PATH_MAX];
    if (join_root(p, sizeof(p), sysroot, rel) != 0) return false;
    return access(p, F_OK) == 0;
}

static void trim_kv_token(char *s) {
    if (!s) return;
    char *hash = strchr(s, '#');
    if (hash) *hash = '\0';
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n')) {
        s[--len] = '\0';
    }
}

uint32_t typec_audio_map_remote_keycode(uint16_t linux_keycode) {
    switch (linux_keycode) {
    case 164u: /* KEY_PLAYPAUSE */
    case 226u: /* KEY_MEDIA (Android/Linux headset hook) */
    case 200u: /* KEY_PLAYCD */
    case 201u: /* KEY_PAUSECD */
        return DIJUN_HS_BTN_PLAY_PAUSE;
    case 115u: /* KEY_VOLUMEUP */
        return DIJUN_HS_BTN_VOL_UP;
    case 114u: /* KEY_VOLUMEDOWN */
        return DIJUN_HS_BTN_VOL_DOWN;
    case 582u: /* KEY_VOICECOMMAND */
        return DIJUN_HS_BTN_VOICE_ASSIST;
    default:
        return DIJUN_HS_BTN_NONE;
    }
}

#ifdef __linux__
/* BUG-USB-2D: Non-exclusive open of Madera/Headset input event node (ZERO EVIOCGRAB!) */
int typec_headset_open_evdev(const char *sysroot) {
    const char *env_ev = getenv("DIJUN_HEADSET_EVDEV_PATH");
    if (env_ev && env_ev[0] != '\0') {
        if (strcmp(env_ev, "NONE") == 0) return -ENOENT;
        int fd = open(env_ev, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        return (fd >= 0) ? fd : -errno;
    }

    /* Check event9 first if its sysfs name matches Headset/madera/Jack */
    char name_p[PATH_MAX], dev_p[PATH_MAX], nbuf[128];
    if (join_root(name_p, sizeof(name_p), sysroot, "/sys/class/input/event9/device/name") == 0 &&
        read_small_file(name_p, nbuf, sizeof(nbuf)) == 0) {
        if (strstr(nbuf, "Headset") != NULL || strstr(nbuf, "headset") != NULL ||
            strstr(nbuf, "madera") != NULL || strstr(nbuf, "Jack") != NULL) {
            if (join_root(dev_p, sizeof(dev_p), sysroot, "/dev/input/event9") == 0) {
                int fd = open(dev_p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
                if (fd >= 0) return fd;
            }
        }
    }

    for (int idx = 0; idx < 32; idx++) {
        char rel_n[64], rel_d[64];
        snprintf(rel_n, sizeof(rel_n), "/sys/class/input/event%d/device/name", idx);
        if (join_root(name_p, sizeof(name_p), sysroot, rel_n) != 0) continue;
        if (read_small_file(name_p, nbuf, sizeof(nbuf)) != 0) continue;
        if (strstr(nbuf, "Headset") != NULL || strstr(nbuf, "headset") != NULL ||
            strstr(nbuf, "madera") != NULL || strstr(nbuf, "Jack") != NULL) {
            snprintf(rel_d, sizeof(rel_d), "/dev/input/event%d", idx);
            if (join_root(dev_p, sizeof(dev_p), sysroot, rel_d) == 0) {
                int fd = open(dev_p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
                if (fd >= 0) return fd;
            }
        }
    }
    return -ENOENT;
}

int typec_headset_open_uinput(const char *sysroot) {
    const char *env_ui = getenv("DIJUN_UINPUT_PATH");
    char ui_path[PATH_MAX];
    if (env_ui && env_ui[0] != '\0') {
        if (strcmp(env_ui, "NONE") == 0) return -ENOENT;
        snprintf(ui_path, sizeof(ui_path), "%s", env_ui);
    } else {
        if (join_root(ui_path, sizeof(ui_path), sysroot, "/dev/uinput") != 0) return -ENAMETOOLONG;
    }

    int fd = open(ui_path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISCHR(st.st_mode)) {
        (void)ioctl(fd, UI_SET_EVBIT, EV_KEY);
        (void)ioctl(fd, UI_SET_EVBIT, EV_SYN);
        (void)ioctl(fd, UI_SET_KEYBIT, 164); /* KEY_PLAYPAUSE */
        (void)ioctl(fd, UI_SET_KEYBIT, 163); /* KEY_NEXTSONG */
        (void)ioctl(fd, UI_SET_KEYBIT, 165); /* KEY_PREVIOUSSONG */
        (void)ioctl(fd, UI_SET_KEYBIT, 582); /* KEY_VOICECOMMAND */

        struct uinput_user_dev udev;
        memset(&udev, 0, sizeof(udev));
        snprintf(udev.name, sizeof(udev.name), "dijun-headset-media-key");
        udev.id.bustype = BUS_VIRTUAL;
        udev.id.vendor  = 0x2717u;
        udev.id.product = 0x4904u;
        udev.id.version = 1u;
        if (write(fd, &udev, sizeof(udev)) < 0 || ioctl(fd, UI_DEV_CREATE) < 0) {
            int e = -errno;
            close(fd);
            return e ? e : -EIO;
        }
    }
    return fd;
}

void typec_headset_close_uinput(int uinput_fd) {
    if (uinput_fd < 0) return;
    struct stat st;
    if (fstat(uinput_fd, &st) == 0 && S_ISCHR(st.st_mode)) {
        (void)ioctl(uinput_fd, UI_DEV_DESTROY);
    }
    close(uinput_fd);
}

/* Forward KEY_MEDIA(226) -> KEY_PLAYPAUSE(164) via uinput; leave Vol+/Vol- untouched for MMI */
int typec_headset_process_input_event(int uinput_fd, uint16_t ev_type, uint16_t ev_code, int32_t ev_value) {
    if (ev_type != EV_KEY) return 0;
    uint32_t action = typec_audio_map_remote_keycode(ev_code);
    if (action == DIJUN_HS_BTN_PLAY_PAUSE && ev_code != 164u) {
        if (uinput_fd < 0) return -EBADF;
        struct input_event out[2];
        memset(out, 0, sizeof(out));
        out[0].type  = EV_KEY;
        out[0].code  = 164u; /* KEY_PLAYPAUSE */
        out[0].value = ev_value;
        out[1].type  = EV_SYN;
        out[1].code  = SYN_REPORT;
        out[1].value = 0;
        ssize_t w = write(uinput_fd, out, sizeof(out));
        return (w == (ssize_t)sizeof(out)) ? 1 : -EIO;
    }
    return 0;
}
#endif

static void probe_usb_dac_stream0_summary(const char *sysroot, int card_num, struct typec_audio_probe_result *res) {
    char rel[64], p[PATH_MAX], buf[4096];
    snprintf(rel, sizeof(rel), "/proc/asound/card%d/stream0", card_num);
    if (join_root(p, sizeof(p), sysroot, rel) != 0) return;
    if (read_small_file(p, buf, sizeof(buf)) != 0) return;

    res->usb_dac_bit_perfect_ready = 1;
    if (strstr(buf, "Capture:") != NULL) {
        res->usb_has_capture = 1;
    }
    uint32_t max_r = 48000u;
    if (strstr(buf, "384000")) max_r = 384000u;
    else if (strstr(buf, "352800")) max_r = 352800u;
    else if (strstr(buf, "192000")) max_r = 192000u;
    else if (strstr(buf, "176400")) max_r = 176400u;
    else if (strstr(buf, "96000")) max_r = 96000u;
    else if (strstr(buf, "88200")) max_r = 88200u;
    else if (strstr(buf, "48000")) max_r = 48000u;
    else if (strstr(buf, "44100")) max_r = 44100u;
    res->usb_dac_max_rate_hz = max_r;
    if (strstr(buf, "DSD") != NULL || (max_r >= 176400u && (strstr(buf, "S24") || strstr(buf, "S32")))) {
        res->usb_dac_supports_dsd = 1;
    }
}

static void probe_usb_audio_cards(const char *sysroot, struct typec_audio_probe_result *res) {
    char p[PATH_MAX];
    char buf[4096];
    res->usb_card_idx = -1;
    res->usb_has_playback = 0;
    res->usb_has_capture = 0;
    res->usb_dac_max_rate_hz = 0u;
    res->usb_dac_bit_perfect_ready = 0;
    res->usb_dac_supports_dsd = 0;
    res->usb_card_name[0] = '\0';

    if (join_root(p, sizeof(p), sysroot, "/proc/asound/cards") != 0) return;
    if (read_small_file(p, buf, sizeof(buf)) != 0) return;

    char *saveptr = NULL;
    char *line = strtok_r(buf, "\n", &saveptr);
    while (line != NULL) {
        while (*line == ' ' || *line == '\t') ++line;
        if (isdigit((unsigned char)*line)) {
            char *endp = NULL;
            long card_num = strtol(line, &endp, 10);
            if (endp != line && card_num >= 1 && card_num <= 31) {
                char usbid_rel[64];
                snprintf(usbid_rel, sizeof(usbid_rel), "/proc/asound/card%ld/usbid", card_num);
                bool has_usbid = file_exists_under(sysroot, usbid_rel);
                bool is_dp_hdmi = (strstr(line, "HDMI") != NULL ||
                                   strstr(line, "DisplayPort") != NULL ||
                                   strstr(line, "DP-Audio") != NULL ||
                                   strstr(line, "xring-dp") != NULL);
                bool is_usb = !is_dp_hdmi &&
                              (has_usbid ||
                               strstr(line, "USB-Audio") != NULL ||
                               strstr(line, "USB Audio") != NULL ||
                               strstr(line, "USB") != NULL ||
                               strstr(line, "Type-C") != NULL ||
                               strstr(line, "Headset") != NULL ||
                               strstr(line, "DAC") != NULL);
                char pcm_p[64], pcm_c[64], proc_c[64];
                snprintf(pcm_p, sizeof(pcm_p), "/dev/snd/pcmC%ldD0p", card_num);
                snprintf(pcm_c, sizeof(pcm_c), "/dev/snd/pcmC%ldD0c", card_num);
                snprintf(proc_c, sizeof(proc_c), "/proc/asound/card%ld/pcm0c", card_num);
                bool has_p = file_exists_under(sysroot, pcm_p);
                bool has_c = file_exists_under(sysroot, pcm_c) || file_exists_under(sysroot, proc_c);
                if (is_usb) {
                    res->usb_card_idx = (int)card_num;
                    res->usb_has_playback = has_p ? 1 : 1;
                    res->usb_has_capture = has_c ? 1 : 0;
                    const char *colon = strchr(line, ':');
                    const char *name = colon ? colon + 1 : line;
                    while (*name == ' ' || *name == '\t') ++name;
                    snprintf(res->usb_card_name, sizeof(res->usb_card_name), "%s", name);
                    probe_usb_dac_stream0_summary(sysroot, (int)card_num, res);
                    return;
                }
            }
        }
        line = strtok_r(NULL, "\n", &saveptr);
    }
}

static void probe_fsa4480_switch(const char *sysroot, struct typec_audio_probe_result *res) {
    char dir_path[PATH_MAX];
    res->fsa_switch_mode = 0;
    res->pole_standard = POLE_STD_UNKNOWN;
    res->fsa_sysfs_path[0] = '\0';

    if (join_root(dir_path, sizeof(dir_path), sysroot, "/sys/bus/i2c/devices") != 0) return;
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *ent = NULL;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char fpath[PATH_MAX];
        char buf[128];
        int n = snprintf(fpath, sizeof(fpath), "%s/%s/audio_sw_switch_mode", dir_path, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(fpath)) continue;
        if (read_small_file(fpath, buf, sizeof(buf)) == 0) {
            snprintf(res->fsa_sysfs_path, sizeof(res->fsa_sysfs_path), "%s", fpath);
            trim_kv_token(buf);
            if (strstr(buf, "HEADSET_MODE") != NULL || strstr(buf, ": 3") != NULL || strcmp(buf, "3") == 0) {
                res->fsa_switch_mode = 3;
                res->pole_standard = POLE_STD_CTIA;
                if (strstr(buf, "OMTP") != NULL) {
                    res->pole_standard = POLE_STD_OMTP;
                } else {
                    char ppath[PATH_MAX], pbuf[64];
                    int pn = snprintf(ppath, sizeof(ppath), "%s/%s/mic_gnd_swap", dir_path, ent->d_name);
                    if (pn > 0 && (size_t)pn < sizeof(ppath) &&
                        read_small_file(ppath, pbuf, sizeof(pbuf)) == 0 && atoi(pbuf) != 0) {
                        res->pole_standard = POLE_STD_OMTP;
                    }
                }
            } else if (strstr(buf, "USB_MODE") != NULL || strstr(buf, ": 2") != NULL || strcmp(buf, "2") == 0) {
                res->fsa_switch_mode = 2;
            } else if (strstr(buf, "NOT_CONNECTED") != NULL || strstr(buf, ": 1") != NULL || strcmp(buf, "1") == 0) {
                res->fsa_switch_mode = 1;
            }
            break;
        }
    }
    closedir(d);
}

static void probe_extcon_and_h2w(const char *sysroot, struct typec_audio_probe_result *res) {
    res->extcon_headphone = 0;
    res->extcon_microphone = 0;
    res->h2w_state = 0;
    res->typec_host_active = 0;

    char ext_dir[PATH_MAX];
    if (join_root(ext_dir, sizeof(ext_dir), sysroot, "/sys/class/extcon") == 0) {
        DIR *d = opendir(ext_dir);
        if (d) {
            struct dirent *ent = NULL;
            while ((ent = readdir(d)) != NULL) {
                if (ent->d_name[0] == '.') continue;
                char spath[PATH_MAX];
                char buf[512];
                int n = snprintf(spath, sizeof(spath), "%s/%s/state", ext_dir, ent->d_name);
                if (n <= 0 || (size_t)n >= sizeof(spath)) continue;
                if (read_small_file(spath, buf, sizeof(buf)) == 0) {
                    if (strstr(buf, "HEADPHONE=1") != NULL || strstr(buf, "LINE-OUT=1") != NULL) {
                        res->extcon_headphone = 1;
                    }
                    if (strstr(buf, "MICROPHONE=1") != NULL) {
                        res->extcon_microphone = 1;
                    }
                    if (strstr(buf, "USB-HOST=1") != NULL || strstr(buf, "USB_HOST=1") != NULL) {
                        res->typec_host_active = 1;
                    }
                }
            }
            closedir(d);
        }
    }

    char h2w_path[PATH_MAX];
    char hbuf[64];
    if (join_root(h2w_path, sizeof(h2w_path), sysroot, "/sys/class/switch/h2w/state") == 0 &&
        read_small_file(h2w_path, hbuf, sizeof(hbuf)) == 0) {
        res->h2w_state = atoi(hbuf);
    }
}

/* BUG-USB-2B: Read-only Type-C accessory check (ONLY touch fsa4480 when kernel TCPC explicitly
 * reports Ra/Ra accessory_mode=="audio"; NEVER write to port0/data_role, NEVER abort on vbus=1!). */
static void sync_typec_analog_accessory(const char *sysroot, struct typec_audio_probe_result *res) {
    char p[PATH_MAX], acc_buf[64] = {0};
    res->typec_accessory_audio = 0;

    if (join_root(p, sizeof(p), sysroot, "/sys/class/typec/port0/accessory_mode") == 0 &&
        read_small_file(p, acc_buf, sizeof(acc_buf)) == 0) {
        trim_kv_token(acc_buf);
        if (strstr(acc_buf, "audio") != NULL) res->typec_accessory_audio = 1;
    }
    if (!res->typec_accessory_audio) {
        char pbuf[64] = {0};
        if (join_root(p, sizeof(p), sysroot, "/sys/class/typec/port0/port0-partner/accessory_mode") == 0 &&
            read_small_file(p, pbuf, sizeof(pbuf)) == 0) {
            trim_kv_token(pbuf);
            if (strstr(pbuf, "audio") != NULL) res->typec_accessory_audio = 1;
        }
    }

    if (res->typec_accessory_audio) {
        if (res->fsa_sysfs_path[0] != '\0' && res->fsa_switch_mode != 3) {
            if (write_small_file(res->fsa_sysfs_path, "3") == 0) {
                probe_fsa4480_switch(sysroot, res);
                if (res->fsa_switch_mode != 3) {
                    res->fsa_switch_mode = 3;
                    if (res->pole_standard == POLE_STD_UNKNOWN) res->pole_standard = POLE_STD_CTIA;
                }
            }
        }
    } else if (acc_buf[0] != '\0' && strcmp(acc_buf, "none") == 0 &&
               res->extcon_headphone == 0 && res->h2w_state == 0 &&
               res->fsa_sysfs_path[0] != '\0' && res->fsa_switch_mode == 3) {
        if (write_small_file(res->fsa_sysfs_path, "2") == 0) {
            res->fsa_switch_mode = 2;
            res->pole_standard = POLE_STD_UNKNOWN;
        }
    }
}

static void probe_dp_audio_state(const char *sysroot, struct typec_audio_probe_result *res) {
    char p[PATH_MAX];
    char buf[1024];
    res->dp_connected = 0;
    res->dp_audio_sink = 0;
    res->dp_sad_count = 0;
    res->dp_max_channels = 0;
    res->dp_sample_rates_mask = 0u;

    bool loaded = false;
    if (join_root(p, sizeof(p), sysroot, DIJUN_DP_AUDIO_STATE_REL) == 0 &&
        read_small_file(p, buf, sizeof(buf)) == 0) {
        loaded = true;
    } else if (join_root(p, sizeof(p), sysroot, DIJUN_DP_AUDIO_STATE_FB_REL) == 0 &&
               read_small_file(p, buf, sizeof(buf)) == 0) {
        loaded = true;
    }
    if (!loaded) return;

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\r\n", &saveptr); line != NULL;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') ++line;
        if (*line == '#' || *line == '\0') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim_kv_token(key);
        while (*val == ' ' || *val == '\t') ++val;
        trim_kv_token(val);

        if (strcmp(key, "connected") == 0) res->dp_connected = (atoi(val) != 0) ? 1 : 0;
        else if (strcmp(key, "audio_sink") == 0) res->dp_audio_sink = (atoi(val) != 0) ? 1 : 0;
        else if (strcmp(key, "sad_count") == 0) res->dp_sad_count = atoi(val);
        else if (strcmp(key, "max_channels") == 0) res->dp_max_channels = atoi(val);
        else if (strcmp(key, "sample_rates_mask") == 0) res->dp_sample_rates_mask = (uint32_t)strtoul(val, NULL, 0);
    }
}

static void probe_dp_audio_policy(const char *sysroot, struct typec_audio_probe_result *res) {
    char p[PATH_MAX];
    char buf[1024];
    res->dp_policy = DP_POLICY_AUTO;
    res->dp_bit_exact_lpcm = 1;
    res->dp_hpd_debounce_ms = DIJUN_DP_HPD_DEBOUNCE_DEFAULT_MS;

    if (join_root(p, sizeof(p), sysroot, DIJUN_DP_AUDIO_POLICY_REL) != 0) return;
    if (read_small_file(p, buf, sizeof(buf)) != 0) return;

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\r\n", &saveptr); line != NULL;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') ++line;
        if (*line == '#' || *line == '\0') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim_kv_token(key);
        while (*val == ' ' || *val == '\t') ++val;
        trim_kv_token(val);

        if (strcmp(key, "policy") == 0) {
            if (strcmp(val, "dp_sink") == 0) res->dp_policy = DP_POLICY_DP_SINK;
            else if (strcmp(val, "phone_speaker") == 0) res->dp_policy = DP_POLICY_PHONE_SPEAKER;
            else if (strcmp(val, "auto") == 0) res->dp_policy = DP_POLICY_AUTO;
        } else if (strcmp(key, "bit_exact_lpcm") == 0) {
            res->dp_bit_exact_lpcm = (atoi(val) != 0) ? 1 : 0;
        } else if (strcmp(key, "hpd_debounce_ms") == 0) {
            char *endp = NULL;
            long v = strtol(val, &endp, 10);
            if (endp != val && *endp == '\0') {
                if (v < 0) v = 0;
                if (v > (long)DIJUN_DP_HPD_DEBOUNCE_MAX_MS) v = (long)DIJUN_DP_HPD_DEBOUNCE_MAX_MS;
                res->dp_hpd_debounce_ms = (uint32_t)v;
            }
        }
    }
}

void typec_dp_debouncer_init(struct typec_dp_debouncer *db, bool initial_dp_ready, uint32_t debounce_ms) {
    if (!db) return;
    memset(db, 0, sizeof(*db));
    db->initialized = true;
    db->committed_ready = initial_dp_ready;
    db->pending_active = false;
    db->pending_target = initial_dp_ready;
    db->pending_since_ms = 0ull;
    db->debounce_ms = debounce_ms > DIJUN_DP_HPD_DEBOUNCE_MAX_MS ? DIJUN_DP_HPD_DEBOUNCE_MAX_MS : debounce_ms;
}

bool typec_dp_debouncer_update(struct typec_dp_debouncer *db, bool raw_dp_ready, uint64_t now_ms,
                               uint32_t debounce_ms, bool *out_effective_ready) {
    if (!db) {
        if (out_effective_ready) *out_effective_ready = raw_dp_ready;
        return false;
    }
    uint32_t eff_ms = debounce_ms > DIJUN_DP_HPD_DEBOUNCE_MAX_MS ? DIJUN_DP_HPD_DEBOUNCE_MAX_MS : debounce_ms;
    db->debounce_ms = eff_ms;
    if (!db->initialized) {
        typec_dp_debouncer_init(db, raw_dp_ready, eff_ms);
        if (out_effective_ready) *out_effective_ready = db->committed_ready;
        return true;
    }
    if (raw_dp_ready == db->committed_ready) {
        db->pending_active = false;
        db->pending_target = db->committed_ready;
        if (out_effective_ready) *out_effective_ready = db->committed_ready;
        return false;
    }
    if (!db->pending_active || db->pending_target != raw_dp_ready) {
        db->pending_active = true;
        db->pending_target = raw_dp_ready;
        db->pending_since_ms = now_ms;
    }
    if (eff_ms == 0u || (now_ms >= db->pending_since_ms && (now_ms - db->pending_since_ms) >= (uint64_t)eff_ms)) {
        db->committed_ready = raw_dp_ready;
        db->pending_active = false;
        if (out_effective_ready) *out_effective_ready = db->committed_ready;
        return true;
    }
    if (out_effective_ready) *out_effective_ready = db->committed_ready;
    return false;
}

int typec_dp_debouncer_next_timeout_ms(const struct typec_dp_debouncer *db, uint64_t now_ms, int default_ms) {
    if (!db || !db->initialized || !db->pending_active) return default_ms;
    uint64_t elapsed = (now_ms >= db->pending_since_ms) ? (now_ms - db->pending_since_ms) : 0ull;
    if (elapsed >= (uint64_t)db->debounce_ms) return 10;
    uint64_t rem = (uint64_t)db->debounce_ms - elapsed;
    if (rem > (uint64_t)default_ms) return default_ms;
    return (rem < 10ull) ? 10 : (int)rem;
}

static void select_hardware_route(struct typec_audio_probe_result *res, bool dp_ready_effective) {
    if (res->usb_card_idx >= 1 && res->usb_has_playback) {
        res->selected_out_route = DIJUN_AUDIO_ROUTE_USB_HEADSET;
        res->selected_in_route = res->usb_has_capture ? DIJUN_AUDIO_ROUTE_USB_MIC : DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
        snprintf(res->reason, sizeof(res->reason),
                 res->usb_dac_bit_perfect_ready ? "usb_dac_bitperfect_card%d" : "digital_usb_audio_card%d",
                 res->usb_card_idx);
    } else if (res->fsa_switch_mode == 3 || res->extcon_headphone || res->h2w_state == 1 || res->h2w_state == 2) {
        bool has_mic = (res->extcon_microphone != 0 || res->h2w_state == 1 ||
                        (res->fsa_switch_mode == 3 && res->h2w_state != 2));
        if (has_mic) {
            res->selected_out_route = DIJUN_AUDIO_ROUTE_WIRED_HEADSET;
            res->selected_in_route = DIJUN_AUDIO_ROUTE_HEADSET_MIC;
            snprintf(res->reason, sizeof(res->reason), "analog_fsa4480_4pole_%s",
                     res->pole_standard == POLE_STD_OMTP ? "omtp" : "ctia");
        } else {
            res->selected_out_route = DIJUN_AUDIO_ROUTE_WIRED_HEADPHN;
            res->selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
            snprintf(res->reason, sizeof(res->reason), "analog_fsa4480_3pole_headphone");
        }
    } else if (dp_ready_effective && res->dp_policy != DP_POLICY_PHONE_SPEAKER) {
        res->selected_out_route = DIJUN_AUDIO_ROUTE_DP_AUX;
        res->selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
        snprintf(res->reason, sizeof(res->reason), "%s",
                 res->dp_policy == DP_POLICY_DP_SINK ? "dp1_mi2s0_policy_dp_sink" : "dp1_mi2s0_auto");
    } else {
        res->selected_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
        res->selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
        snprintf(res->reason, sizeof(res->reason), "%s",
                 (dp_ready_effective && res->dp_policy == DP_POLICY_PHONE_SPEAKER)
                     ? "dp1_policy_phone_speaker"
                     : "no_wired_headset_fallback_speaker");
    }
}

static void map_route_to_pnp_fields(uint32_t out_route, uint32_t in_route, int usb_card_idx,
                                    int *out_pnp_dev, int *out_ohos_dev, int *out_has_mic,
                                    int *out_card_idx, const char **out_ev_name) {
    switch (out_route) {
    case DIJUN_AUDIO_ROUTE_WIRED_HEADSET:
        *out_pnp_dev = 4; *out_ohos_dev = 3; *out_has_mic = 1;
        *out_card_idx = 0; *out_ev_name = "headset";
        break;
    case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN:
        *out_pnp_dev = 2; *out_ohos_dev = 4; *out_has_mic = 0;
        *out_card_idx = 0; *out_ev_name = "headphone";
        break;
    case DIJUN_AUDIO_ROUTE_USB_HEADSET:
        *out_pnp_dev = 8; *out_ohos_dev = 22;
        *out_has_mic = (in_route == DIJUN_AUDIO_ROUTE_USB_MIC) ? 1 : 0;
        *out_card_idx = (usb_card_idx >= 1) ? usb_card_idx : 1;
        *out_ev_name = "usb_headset";
        break;
    case DIJUN_AUDIO_ROUTE_DP_AUX:
        *out_pnp_dev = 1024; *out_ohos_dev = 27; *out_has_mic = 0;
        *out_card_idx = 0; *out_ev_name = "dp_audio";
        break;
    default:
        *out_pnp_dev = 0; *out_ohos_dev = 2; *out_has_mic = 0;
        *out_card_idx = 0; *out_ev_name = "speaker";
        break;
    }
}

int typec_audio_publish_pnp_state(const char *sysroot,
                                  const struct typec_audio_probe_result *res,
                                  uint32_t prev_out_route,
                                  uint32_t prev_in_route,
                                  int prev_usb_card,
                                  uint64_t seq) {
    if (!res) return -EINVAL;
    int pnp_dev = 0, ohos_dev = 2, has_mic = 0, card_idx = 0;
    const char *ev_name = "headset";
    int ev_type = 2; /* 1=ADD, 2=REMOVE */

    map_route_to_pnp_fields(res->selected_out_route, res->selected_in_route, res->usb_card_idx,
                            &pnp_dev, &ohos_dev, &has_mic, &card_idx, &ev_name);
    if (pnp_dev != 0) {
        ev_type = 1;
    } else {
        int prev_pnp = 0, prev_ohos = 0, prev_mic = 0, prev_card = 0;
        const char *prev_name = "headset";
        map_route_to_pnp_fields(prev_out_route, prev_in_route, prev_usb_card,
                                &prev_pnp, &prev_ohos, &prev_mic, &prev_card, &prev_name);
        pnp_dev  = (prev_pnp != 0) ? prev_pnp : 4;
        ohos_dev = (prev_ohos != 0) ? prev_ohos : 3;
        has_mic  = (prev_pnp != 0) ? prev_mic : 0;
        card_idx = (prev_pnp != 0) ? prev_card : 0;
        ev_name  = (prev_pnp != 0) ? prev_name : "headset";
        ev_type  = 2;
    }

    char state_p[PATH_MAX], tmp_p[PATH_MAX];
    if (join_root(state_p, sizeof(state_p), sysroot, DIJUN_AUDIO_PNP_STATE_REL) == 0 &&
        snprintf(tmp_p, sizeof(tmp_p), "%s.tmp", state_p) > 0) {
        ensure_dir_parents(state_p);
        int fd = open(tmp_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            char body[384];
            int n = snprintf(body, sizeof(body),
                             "event_type=%d\n"
                             "pnp_device_type=%d\n"
                             "ohos_device_type=%d\n"
                             "has_mic=%d\n"
                             "card_idx=%d\n"
                             "dev_idx=0\n"
                             "route_id=%u\n"
                             "in_route_id=%u\n"
                             "seq=%llu\n"
                             "name=%s\n",
                             ev_type, pnp_dev, ohos_dev, has_mic, card_idx,
                             res->selected_out_route, res->selected_in_route,
                             (unsigned long long)seq, ev_name);
            if (n > 0) {
                ssize_t w = write(fd, body, (size_t)n);
                (void)w;
            }
            close(fd);
            (void)rename(tmp_p, state_p);
        }
    }
    return 0;
}

static int typec_audio_probe_ex(const char *sysroot, struct typec_audio_probe_result *res,
                                bool probe_hw_i2c, const struct typec_audio_probe_result *cached_hw) {
    if (!res) return -EINVAL;
    memset(res, 0, sizeof(*res));
    probe_usb_audio_cards(sysroot, res);
    if (probe_hw_i2c || !cached_hw) {
        probe_fsa4480_switch(sysroot, res);
    } else {
        res->fsa_switch_mode = cached_hw->fsa_switch_mode;
        res->pole_standard = cached_hw->pole_standard;
        snprintf(res->fsa_sysfs_path, sizeof(res->fsa_sysfs_path), "%s", cached_hw->fsa_sysfs_path);
    }
    probe_extcon_and_h2w(sysroot, res);
    if (probe_hw_i2c || !cached_hw) {
        sync_typec_analog_accessory(sysroot, res);
    }
    probe_dp_audio_state(sysroot, res);
    probe_dp_audio_policy(sysroot, res);

    bool dp_ready = (res->dp_connected != 0 && res->dp_audio_sink != 0);
    select_hardware_route(res, dp_ready);
    return 0;
}

int typec_audio_probe(const char *sysroot, struct typec_audio_probe_result *res) {
    return typec_audio_probe_ex(sysroot, res, true, NULL);
}

static bool typec_audio_uevent_needs_i2c(const char *buf, size_t len) {
    if (!buf || len == 0) return false;
    bool i2c_subsys = false;
    bool action_hit = false;
    size_t pos = 0;
    while (pos < len) {
        const char *tok = buf + pos;
        size_t tlen = strnlen(tok, len - pos);
        if (strncmp(tok, "SUBSYSTEM=sound", 15) == 0 ||
            strncmp(tok, "SUBSYSTEM=extcon", 16) == 0 ||
            strncmp(tok, "SUBSYSTEM=typec", 15) == 0 ||
            strncmp(tok, "SUBSYSTEM=switch", 16) == 0) {
            i2c_subsys = true;
        }
        if (strncmp(tok, "ACTION=add", 10) == 0 ||
            strncmp(tok, "ACTION=remove", 13) == 0 ||
            strncmp(tok, "ACTION=change", 13) == 0) {
            action_hit = true;
        }
        pos += tlen + 1;
    }
    return i2c_subsys && action_hit;
}

bool typec_audio_uevent_is_relevant(const char *buf, size_t len) {
    if (!buf || len == 0) return false;
    bool subsys_hit = false;
    bool action_hit = false;
    size_t pos = 0;
    while (pos < len) {
        const char *tok = buf + pos;
        size_t tlen = strnlen(tok, len - pos);
        if (strncmp(tok, "SUBSYSTEM=sound", 15) == 0 ||
            strncmp(tok, "SUBSYSTEM=extcon", 16) == 0 ||
            strncmp(tok, "SUBSYSTEM=typec", 15) == 0 ||
            strncmp(tok, "SUBSYSTEM=usb", 13) == 0 ||
            strncmp(tok, "SUBSYSTEM=switch", 16) == 0 ||
            strncmp(tok, "SUBSYSTEM=drm", 13) == 0) {
            subsys_hit = true;
        }
        if (strncmp(tok, "ACTION=add", 10) == 0 ||
            strncmp(tok, "ACTION=remove", 13) == 0 ||
            strncmp(tok, "ACTION=change", 13) == 0) {
            action_hit = true;
        }
        pos += tlen + 1;
    }
    return subsys_hit && action_hit;
}

static int typec_connect_audio_sock(const char *sock_path) {
    if (!sock_path || !sock_path[0]) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

int typec_audio_send_pre_mute(const char *sock_path, uint32_t next_route_id, uint32_t ramp_ms, uint32_t req_id) {
    int fd = typec_connect_audio_sock(sock_path);
    if (fd < 0) return fd;

    struct {
        struct dijun_sc_hdr hdr;
        struct dijun_audio_preroute_mute_req body;
    } __attribute__((packed)) pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.hdr.magic = DIJUN_SC_MAGIC;
    pkt.hdr.version = DIJUN_SC_VERSION;
    pkt.hdr.subsys = DIJUN_SUBSYS_AUDIO;
    pkt.hdr.msg_type = DIJUN_MSG_REQ;
    pkt.hdr.opcode = DIJUN_AUDIO_OP_PRE_ROUTE_MUTE;
    pkt.hdr.req_id = req_id;
    pkt.hdr.payload_len = sizeof(pkt.body);
    pkt.body.ramp_ms = ramp_ms ? ramp_ms : DIJUN_HEADSET_MUTE_RAMP_MS;
    pkt.body.next_route_id = next_route_id;
    pkt.body.flags = 1u; /* mute down prior to physical relay/mux switch */

    ssize_t wr = send(fd, &pkt, sizeof(pkt), MSG_NOSIGNAL);
    if (wr != (ssize_t)sizeof(pkt)) {
        int e = (wr < 0) ? -errno : -EIO;
        close(fd);
        return e;
    }
    struct dijun_sc_hdr resp;
    memset(&resp, 0, sizeof(resp));
    ssize_t rd = recv(fd, &resp, sizeof(resp), 0);
    int e = (rd < (ssize_t)sizeof(resp)) ? ((rd < 0) ? -errno : -EPROTO) : 0;
    close(fd);
    if (e != 0) return e;
    if (resp.magic != DIJUN_SC_MAGIC || resp.msg_type != DIJUN_MSG_RESP) return -EPROTO;
    return resp.status;
}

int typec_audio_send_route(const char *sock_path, uint32_t route_id, uint32_t call_mode, uint32_t req_id) {
    int fd = typec_connect_audio_sock(sock_path);
    if (fd < 0) return fd;

    struct {
        struct dijun_sc_hdr hdr;
        struct dijun_audio_route_req body;
    } __attribute__((packed)) pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.hdr.magic = DIJUN_SC_MAGIC;
    pkt.hdr.version = DIJUN_SC_VERSION;
    pkt.hdr.subsys = DIJUN_SUBSYS_AUDIO;
    pkt.hdr.msg_type = DIJUN_MSG_REQ;
    pkt.hdr.opcode = DIJUN_AUDIO_OP_SET_ROUTE;
    pkt.hdr.req_id = req_id;
    pkt.hdr.payload_len = sizeof(pkt.body);
    pkt.body.route_id = route_id;
    pkt.body.call_mode = call_mode;

    ssize_t wr = send(fd, &pkt, sizeof(pkt), MSG_NOSIGNAL);
    if (wr != (ssize_t)sizeof(pkt)) {
        int e = (wr < 0) ? -errno : -EIO;
        close(fd);
        return e;
    }

    struct dijun_sc_hdr resp;
    memset(&resp, 0, sizeof(resp));
    ssize_t rd = recv(fd, &resp, sizeof(resp), 0);
    int e = (rd < (ssize_t)sizeof(resp)) ? ((rd < 0) ? -errno : -EPROTO) : 0;
    close(fd);
    if (e != 0) return e;
    if (resp.magic != DIJUN_SC_MAGIC || resp.msg_type != DIJUN_MSG_RESP) return -EPROTO;
    return resp.status;
}

static int typec_audio_query_status(const char *sock_path, struct dijun_audio_status_resp *st) {
    if (!st) return -EINVAL;
    memset(st, 0, sizeof(*st));
    int fd = typec_connect_audio_sock(sock_path);
    if (fd < 0) return fd;

    struct dijun_sc_hdr hdr = {
        .magic = DIJUN_SC_MAGIC,
        .version = DIJUN_SC_VERSION,
        .subsys = DIJUN_SUBSYS_AUDIO,
        .msg_type = DIJUN_MSG_REQ,
        .opcode = DIJUN_AUDIO_OP_STATUS,
        .fd_count = 0,
        .req_id = 99u,
        .payload_len = 0,
        .status = 0,
    };
    if (send(fd, &hdr, sizeof(hdr), MSG_NOSIGNAL) != (ssize_t)sizeof(hdr)) {
        close(fd);
        return -EIO;
    }

    struct {
        struct dijun_sc_hdr rhdr;
        struct dijun_audio_status_resp body;
    } __attribute__((packed)) rbuf;
    memset(&rbuf, 0, sizeof(rbuf));
    ssize_t rd = recv(fd, &rbuf, sizeof(rbuf), 0);
    close(fd);
    if (rd < (ssize_t)sizeof(rbuf.rhdr) || rbuf.rhdr.magic != DIJUN_SC_MAGIC ||
        rbuf.rhdr.msg_type != DIJUN_MSG_RESP || rbuf.rhdr.status != 0 ||
        rbuf.rhdr.payload_len < sizeof(rbuf.body)) {
        return -EPROTO;
    }
    *st = rbuf.body;
    return 0;
}

static int apply_arbitrated_route(const char *sock_path, uint32_t call_mode,
                                  struct typec_audio_probe_result *res) {
    struct dijun_audio_status_resp st;
    memset(&st, 0, sizeof(st));
    bool st_ok = (typec_audio_query_status(sock_path, &st) == 0 && st.backend_ready != 0u);
    uint32_t eff_call_mode = call_mode;
    if (st_ok && eff_call_mode == 0u) eff_call_mode = st.call_mode;

    uint32_t out_route = res->selected_out_route;
    bool is_wired_or_usb = (out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
                            out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADSET ||
                            out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADPHN);
    bool in_call = (eff_call_mode == DIJUN_AUDIO_MODE_IN_CALL) ||
                   (st_ok && (st.call_mode == DIJUN_AUDIO_MODE_IN_CALL || st.fk_incall_active != 0u));

    /* Priority 1 (hard redline): Active voice call (IN_CALL / fk_incall_active)
     * NEVER route cellular call onto DP-1 MI2S0 or overwrite active earpiece/speaker/BT_SCO! */
    if (in_call && !is_wired_or_usb) {
        if (st_ok) {
            if (st.active_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADSET ||
                st.active_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADPHN ||
                st.active_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
                st.active_out_route == DIJUN_AUDIO_ROUTE_DP_AUX) {
                bool was_dp = (st.active_out_route == DIJUN_AUDIO_ROUTE_DP_AUX);
                out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
                res->selected_out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
                res->selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
                snprintf(res->reason, sizeof(res->reason), "%s",
                         was_dp ? "incall_leave_dp_fallback_earpiece"
                                : "incall_unplug_restore_earpiece");
            } else {
                res->selected_out_route = st.active_out_route;
                res->selected_in_route = st.active_in_route;
                snprintf(res->reason, sizeof(res->reason), "incall_preserve_active_route");
                return 0;
            }
        } else {
            out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
            res->selected_out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
            res->selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
            snprintf(res->reason, sizeof(res->reason), "incall_block_dp_fallback_earpiece");
        }
    } else if (!is_wired_or_usb && st_ok) {
        bool bt_active = (st.active_out_route == DIJUN_AUDIO_ROUTE_BT_A2DP ||
                          st.active_out_route == DIJUN_AUDIO_ROUTE_BT_SCO);
        if (bt_active) {
            if (out_route == DIJUN_AUDIO_ROUTE_DP_AUX && res->dp_policy == DP_POLICY_DP_SINK) {
                snprintf(res->reason, sizeof(res->reason), "dp1_policy_dp_sink_override_bt");
            } else {
                res->selected_out_route = st.active_out_route;
                res->selected_in_route = st.active_in_route;
                snprintf(res->reason, sizeof(res->reason), "preserve_bt_over_dp_or_spk");
                return 0;
            }
        } else if (out_route == DIJUN_AUDIO_ROUTE_SPEAKER &&
                   st.active_out_route == DIJUN_AUDIO_ROUTE_EARPIECE) {
            res->selected_out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
            snprintf(res->reason, sizeof(res->reason), "preserve_earpiece_route");
            return 0;
        }
    }

    /* Post-W48 Anti-Pop Handshake: send 15ms pre-route mute ramp whenever output route changes */
    if (!st_ok || st.active_out_route != out_route) {
        if (typec_audio_send_pre_mute(sock_path, out_route, DIJUN_HEADSET_MUTE_RAMP_MS, 10u) == 0) {
            res->pre_mute_sent = 1u;
        }
    }

    int rc = typec_audio_send_route(sock_path, out_route, eff_call_mode, 1u);
    if (rc != 0) return rc;
    return typec_audio_send_route(sock_path, res->selected_in_route, eff_call_mode, 2u);
}

int typec_audio_apply_auto(const char *sysroot, const char *sock_path, uint32_t call_mode,
                           struct typec_audio_probe_result *out_res) {
    struct typec_audio_probe_result local;
    struct typec_audio_probe_result *res = out_res ? out_res : &local;
    int rc = typec_audio_probe(sysroot, res);
    if (rc != 0) return rc;
    rc = apply_arbitrated_route(sock_path, call_mode, res);
    if (rc == 0) {
        (void)typec_audio_publish_pnp_state(sysroot, res, 0u, 0u, -1, 1ull);
    }
    return rc;
}

int typec_audio_apply_auto_debounced(const char *sysroot, const char *sock_path, uint32_t call_mode,
                                     struct typec_dp_debouncer *db, uint64_t now_ms,
                                     struct typec_audio_probe_result *out_res) {
    struct typec_audio_probe_result local;
    struct typec_audio_probe_result *res = out_res ? out_res : &local;
    int rc = typec_audio_probe(sysroot, res);
    if (rc != 0) return rc;

    bool raw_dp_ready = (res->dp_connected != 0 && res->dp_audio_sink != 0);
    bool eff_dp_ready = raw_dp_ready;
    if (db) {
        (void)typec_dp_debouncer_update(db, raw_dp_ready, now_ms, res->dp_hpd_debounce_ms, &eff_dp_ready);
    }
    select_hardware_route(res, eff_dp_ready);
    rc = apply_arbitrated_route(sock_path, call_mode, res);
    if (rc == 0) {
        (void)typec_audio_publish_pnp_state(sysroot, res, 0u, 0u, -1, 1ull);
    }
    return rc;
}

#ifndef DIJUN_TYPEC_AUDIO_LIB
static const char *route_name(uint32_t r) {
    switch (r) {
    case DIJUN_AUDIO_ROUTE_SPEAKER:       return "SPEAKER";
    case DIJUN_AUDIO_ROUTE_EARPIECE:      return "EARPIECE";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return "WIRED_HEADSET";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return "WIRED_HEADPHONE";
    case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return "USB_HEADSET";
    case DIJUN_AUDIO_ROUTE_BT_SCO:        return "BT_SCO";
    case DIJUN_AUDIO_ROUTE_BT_A2DP:       return "BT_A2DP";
    case DIJUN_AUDIO_ROUTE_DP_AUX:        return "DP_AUX";
    case DIJUN_AUDIO_ROUTE_BUILTIN_MIC:   return "BUILTIN_MIC";
    case DIJUN_AUDIO_ROUTE_BACK_MIC:      return "BACK_MIC";
    case DIJUN_AUDIO_ROUTE_HEADSET_MIC:   return "HEADSET_MIC";
    case DIJUN_AUDIO_ROUTE_USB_MIC:       return "USB_MIC";
    case DIJUN_AUDIO_ROUTE_BT_SCO_MIC:    return "BT_SCO_MIC";
    default:                              return "UNKNOWN";
    }
}

static const char *policy_name(int pol) {
    switch (pol) {
    case DP_POLICY_DP_SINK:       return "dp_sink";
    case DP_POLICY_PHONE_SPEAKER: return "phone_speaker";
    default:                      return "auto";
    }
}

static const char *pole_name(int pole) {
    if (pole == POLE_STD_CTIA) return "ctia";
    if (pole == POLE_STD_OMTP) return "omtp";
    return "unknown";
}

static void print_probe(const struct typec_audio_probe_result *r, bool as_json) {
    if (as_json) {
        printf("{\"usb_card\":%d,\"usb_pb\":%d,\"usb_cap\":%d,\"usb_name\":\"%s\","
               "\"usb_dac_bp\":%d,\"usb_dac_max_hz\":%u,\"usb_dac_dsd\":%d,"
               "\"fsa_mode\":%d,\"pole\":\"%s\",\"extcon_hp\":%d,\"extcon_mic\":%d,\"h2w\":%d,"
               "\"dp_conn\":%d,\"dp_sink\":%d,\"dp_policy\":\"%s\",\"dp_debounce_ms\":%u,"
               "\"pre_mute\":%u,\"out_route\":%u,\"out_name\":\"%s\",\"in_route\":%u,\"in_name\":\"%s\","
               "\"reason\":\"%s\"}\n",
               r->usb_card_idx, r->usb_has_playback, r->usb_has_capture, r->usb_card_name,
               r->usb_dac_bit_perfect_ready, r->usb_dac_max_rate_hz, r->usb_dac_supports_dsd,
               r->fsa_switch_mode, pole_name(r->pole_standard),
               r->extcon_headphone, r->extcon_microphone, r->h2w_state,
               r->dp_connected, r->dp_audio_sink, policy_name(r->dp_policy), r->dp_hpd_debounce_ms,
               r->pre_mute_sent,
               r->selected_out_route, route_name(r->selected_out_route),
               r->selected_in_route, route_name(r->selected_in_route), r->reason);
    } else {
        printf("typec_audio out=%s(%u) in=%s(%u) usb_card=%d dac_bp=%d dac_max=%uHz fsa=%d pole=%s "
               "pre_mute=%u dp=%d/%d pol=%s deb=%ums reason=%s\n",
               route_name(r->selected_out_route), r->selected_out_route,
               route_name(r->selected_in_route), r->selected_in_route,
               r->usb_card_idx, r->usb_dac_bit_perfect_ready, r->usb_dac_max_rate_hz,
               r->fsa_switch_mode, pole_name(r->pole_standard), r->pre_mute_sent,
               r->dp_connected, r->dp_audio_sink, policy_name(r->dp_policy),
               r->dp_hpd_debounce_ms, r->reason);
    }
    fflush(stdout);
}

static double router_proc_cpu_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) return 0.0;
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static void router_write_metrics(const char *path, uint64_t loops, double cpu_ms) {
    if (!path || !path[0]) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "daemon=dijun_typec_audio_router\nloop_iterations=%llu\ncpu_time_ms=%.3f\n",
                     (unsigned long long)loops, cpu_ms);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
}

#ifdef __linux__
static bool is_dp_audio_watched_file(const char *name) {
    if (!name || !name[0]) return false;
    return (strcmp(name, "dp_audio.state") == 0 ||
            strcmp(name, "dp_audio.state.fallback") == 0 ||
            strcmp(name, "dp_audio_policy.conf") == 0);
}

static bool drain_router_inotify(int inot_fd, bool *out_dead) {
    bool hit = false;
    char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
    for (;;) {
        ssize_t n = read(inot_fd, ibuf, sizeof(ibuf));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK && out_dead) {
                *out_dead = true;
            }
            break;
        }
        if (n == 0) {
            if (out_dead) *out_dead = true;
            break;
        }
        size_t off = 0U;
        while (off + sizeof(struct inotify_event) <= (size_t)n) {
            const struct inotify_event *ev = (const struct inotify_event *)(const void *)(ibuf + off);
            if ((ev->mask & (IN_IGNORED | IN_UNMOUNT)) != 0U && out_dead) {
                *out_dead = true;
            }
            if (ev->len > 0U && is_dp_audio_watched_file(ev->name)) {
                hit = true;
            }
            off += sizeof(struct inotify_event) + ev->len;
        }
    }
    return hit;
}
#endif

int main(int argc, char **argv) {
    const char *sysroot = "/";
    const char *sock_path = DIJUN_DEFAULT_AUDIO_SOCK;
    const char *metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    bool do_apply = false;
    bool do_watch = false;
    bool as_json = false;
    uint32_t call_mode = 0u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) sysroot = argv[++i];
        else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) sock_path = argv[++i];
        else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) metrics_out = argv[++i];
        else if (strcmp(argv[i], "--call-mode") == 0 && i + 1 < argc) call_mode = (uint32_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--apply-auto") == 0) do_apply = true;
        else if (strcmp(argv[i], "--watch") == 0) { do_watch = true; do_apply = true; }
        else if (strcmp(argv[i], "--probe") == 0) do_apply = false;
        else if (strcmp(argv[i], "--json") == 0) as_json = true;
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: dijun_typec_audio_router [--sysroot DIR] [--sock PATH] [--probe|--apply-auto|--watch] [--json]\n");
            return 0;
        } else {
            fprintf(stderr, "ERR: unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    struct sigaction sa_sig;
    memset(&sa_sig, 0, sizeof(sa_sig));
    sa_sig.sa_handler = on_router_sig;
    (void)sigaction(SIGTERM, &sa_sig, NULL);
    (void)sigaction(SIGINT, &sa_sig, NULL);
    signal(SIGPIPE, SIG_IGN);

    double cpu0_ms = router_proc_cpu_ms();
    uint64_t loop_iters = 0ull;

    struct typec_audio_probe_result res;
    if (!do_watch) {
        int rc = do_apply ? typec_audio_apply_auto(sysroot, sock_path, call_mode, &res)
                          : typec_audio_probe(sysroot, &res);
        print_probe(&res, as_json);
        router_write_metrics(metrics_out, 1ull, router_proc_cpu_ms() - cpu0_ms);
        return (rc == 0) ? 0 : 1;
    }

#ifdef __linux__
    int router_lock_fd = -1;
    {
        char lock_p[PATH_MAX];
        if (join_root(lock_p, sizeof(lock_p), sysroot, DIJUN_TYPEC_ROUTER_LOCK_REL) == 0) {
            ensure_dir_parents(lock_p);
            router_lock_fd = open(lock_p, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
            if (router_lock_fd >= 0 && flock(router_lock_fd, LOCK_EX | LOCK_NB) != 0) {
                close(router_lock_fd);
                return 0;
            }
        }
    }

    int nl = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (nl >= 0) {
        struct sockaddr_nl sa;
        memset(&sa, 0, sizeof(sa));
        sa.nl_family = AF_NETLINK;
        sa.nl_groups = 1u;
        if (bind(nl, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            close(nl);
            nl = -1;
            if (strcmp(sysroot, "/") == 0) {
                if (router_lock_fd >= 0) close(router_lock_fd);
                return 1;
            }
        }
    } else if (strcmp(sysroot, "/") == 0) {
        if (router_lock_fd >= 0) close(router_lock_fd);
        return 1;
    }

    int inot_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inot_fd >= 0) {
        char cdir[PATH_MAX];
        int wd = -1;
        if (join_root(cdir, sizeof(cdir), sysroot, DIJUN_DP_AUDIO_CONF_DIR_REL) == 0) {
            ensure_dir_parents(cdir);
            (void)mkdir(cdir, 0775);
            wd = inotify_add_watch(inot_fd, cdir, IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE);
        }
        if (wd < 0) {
            close(inot_fd);
            inot_fd = -1;
        }
    }

    int hs_ev_fd = typec_headset_open_evdev(sysroot);
    int uinput_fd = -1;

    struct typec_dp_debouncer db;
    memset(&db, 0, sizeof(db));
    uint64_t now0 = router_now_ms();
    uint64_t pnp_seq = 1ull;
    (void)typec_audio_apply_auto_debounced(sysroot, sock_path, call_mode, &db, now0, &res);
    (void)typec_audio_publish_pnp_state(sysroot, &res, 0u, 0u, -1, pnp_seq++);
    struct typec_audio_probe_result cached_hw = res;
    uint64_t last_hw_i2c_ms = now0;
    uint32_t last_out = res.selected_out_route;
    uint32_t last_in = res.selected_in_route;
    int last_usb_card = res.usb_card_idx;
    int last_pol = res.dp_policy;
    print_probe(&res, as_json);

    char ubuf[4096];
    while (!g_router_stop) {
        loop_iters++;
        struct pollfd pfds[3];
        nfds_t nfds = 0;
        int nl_idx = -1;
        int inot_idx = -1;
        int ev_idx = -1;
        if (nl >= 0) {
            nl_idx = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = nl, .events = POLLIN, .revents = 0 };
        }
        if (inot_fd >= 0) {
            inot_idx = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = inot_fd, .events = POLLIN, .revents = 0 };
        }
        if (hs_ev_fd >= 0) {
            ev_idx = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = hs_ev_fd, .events = POLLIN, .revents = 0 };
        }

        if (nfds == 0) {
            (void)poll(NULL, 0, db.pending_active ? 250 : 60000);
            if (!db.pending_active) continue;
        }

        /* Pure event-driven block (-1) whenever DP debouncer is steady:
         * ZERO periodic 2000ms I2C transfers during idle standby! */
        uint64_t start_ms = router_now_ms();
        int timeout_ms = db.pending_active
                             ? typec_dp_debouncer_next_timeout_ms(&db, start_ms, 2000)
                             : -1;
        uint64_t deadline_ms = (timeout_ms > 0) ? (start_ms + (uint64_t)timeout_ms) : 0ull;

        bool triggered = false;
        bool need_hw_i2c = false;
        for (;;) {
            if (g_router_stop || nfds == 0) break;
            int wait_ms = timeout_ms;
            if (timeout_ms > 0) {
                uint64_t cur_ms = router_now_ms();
                wait_ms = (cur_ms < deadline_ms) ? (int)(deadline_ms - cur_ms) : 0;
            }
            for (nfds_t j = 0; j < nfds; ++j) pfds[j].revents = 0;
            int pr = poll(pfds, nfds, wait_ms);
            if (pr <= 0) {
                break;
            }
            if (ev_idx >= 0 && pfds[ev_idx].revents != 0) {
                if ((pfds[ev_idx].revents & POLLIN) != 0) {
                    struct input_event iev;
                    for (;;) {
                        ssize_t en = read(hs_ev_fd, &iev, sizeof(iev));
                        if (en != (ssize_t)sizeof(iev)) {
                            if (en < 0 && errno == EINTR) continue;
                            if (en == 0 || (en < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                                close(hs_ev_fd);
                                hs_ev_fd = -1;
                            }
                            break;
                        }
                        if (iev.type == EV_KEY &&
                            typec_audio_map_remote_keycode(iev.code) == DIJUN_HS_BTN_PLAY_PAUSE &&
                            iev.code != 164u) {
                            if (uinput_fd < 0) {
                                uinput_fd = typec_headset_open_uinput(sysroot);
                            }
                            if (uinput_fd >= 0) {
                                (void)typec_headset_process_input_event(uinput_fd, iev.type, iev.code, iev.value);
                            }
                        }
                    }
                }
                if (hs_ev_fd >= 0 && (pfds[ev_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    close(hs_ev_fd);
                    hs_ev_fd = -1;
                    break;
                }
            }
            if (nl_idx >= 0 && pfds[nl_idx].revents != 0) {
                if ((pfds[nl_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                    (pfds[nl_idx].revents & POLLIN) == 0) {
                    close(nl);
                    nl = -1;
                    break;
                }
                for (;;) {
                    ssize_t n = recv(nl, ubuf, sizeof(ubuf) - 1, 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    if (n == 0) break;
                    ubuf[n] = '\0';
                    if (hs_ev_fd < 0 && strstr(ubuf, "SUBSYSTEM=input") != NULL) {
                        hs_ev_fd = typec_headset_open_evdev(sysroot);
                    }
                    if (typec_audio_uevent_is_relevant(ubuf, (size_t)n)) {
                        triggered = true;
                        if (typec_audio_uevent_needs_i2c(ubuf, (size_t)n)) {
                            need_hw_i2c = true;
                        }
                    }
                }
            }
            if (inot_idx >= 0 && pfds[inot_idx].revents != 0) {
                bool dead = ((pfds[inot_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0);
                if ((pfds[inot_idx].revents & POLLIN) != 0) {
                    if (drain_router_inotify(inot_fd, &dead)) {
                        triggered = true;
                    }
                }
                if (dead) {
                    close(inot_fd);
                    inot_fd = -1;
                    break;
                }
            }
            if (triggered || (ev_idx >= 0 && hs_ev_fd < 0)) break;
        }

        uint64_t now_ms = router_now_ms();
        if (triggered || db.pending_active) {
            bool do_i2c = false;
            if (need_hw_i2c) {
                if (now_ms < last_hw_i2c_ms || (now_ms - last_hw_i2c_ms) >= 250ull) {
                    do_i2c = true;
                    last_hw_i2c_ms = now_ms;
                }
            }
            struct typec_audio_probe_result cur;
            if (typec_audio_probe_ex(sysroot, &cur, do_i2c, &cached_hw) == 0) {
                if (do_i2c) {
                    cached_hw = cur;
                }
                bool raw_dp = (cur.dp_connected != 0 && cur.dp_audio_sink != 0);
                bool eff_dp = raw_dp;
                bool dp_changed = typec_dp_debouncer_update(&db, raw_dp, now_ms, cur.dp_hpd_debounce_ms, &eff_dp);
                select_hardware_route(&cur, eff_dp);
                if (dp_changed || cur.selected_out_route != last_out ||
                    cur.selected_in_route != last_in || cur.dp_policy != last_pol) {
                    if (apply_arbitrated_route(sock_path, call_mode, &cur) == 0) {
                        uint32_t prev_out = last_out;
                        uint32_t prev_in  = last_in;
                        int prev_card     = last_usb_card;
                        last_out = cur.selected_out_route;
                        last_in = cur.selected_in_route;
                        last_usb_card = cur.usb_card_idx;
                        last_pol = cur.dp_policy;
                        (void)typec_audio_publish_pnp_state(sysroot, &cur, prev_out, prev_in,
                                                            prev_card, pnp_seq++);
                        print_probe(&cur, as_json);
                    }
                }
            }
        }
    }
    typec_headset_close_uinput(uinput_fd);
    if (hs_ev_fd >= 0) close(hs_ev_fd);
    if (inot_fd >= 0) close(inot_fd);
    if (nl >= 0) close(nl);
    if (router_lock_fd >= 0) close(router_lock_fd);
    router_write_metrics(metrics_out, loop_iters, router_proc_cpu_ms() - cpu0_ms);
#endif
    return 0;
}
#endif
