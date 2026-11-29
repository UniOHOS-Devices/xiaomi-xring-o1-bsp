/* SPDX-License-Identifier: Apache-2.0
 * audio_hdi_pnp_server.c - Wave 4.9B Pure-OHOS-musl HDF Audio PNP Driver
 * Target: /vendor/lib64/libhdi_audio_pnp_server.z.so (loaded inside audio_host)
 *
 * Disassembly-verified against HarmonyOS 207.0.0.115 libaudio_policy_service.z.so
 * (OnPnpDeviceStatusChanged @ 0x2014b0..0x2023a4, .rodata @ 0x65d40):
 *   Format:
 *     "EVENT_TYPE=%u;DEVICE_TYPE=%u;DEVICE_ROLE=%d;EVENT_NAME=%s;DEVICE_ADDRESS=%s;ANAHS_NAME=%s;"
 *   Wire DEVICE_TYPE -> AudioStandard::DeviceType (0x2022ec):
 *     2    (HEADPHONE)    -> 4  (DEVICE_TYPE_WIRED_HEADPHONES)
 *     4    (HEADSET)      -> 3  (DEVICE_TYPE_WIRED_HEADSET)
 *     8    (USB_HEADSET)  -> 22 (DEVICE_TYPE_USB_HEADSET)
 *     1024 (DP_DEVICE)    -> 27 (DEVICE_TYPE_DP)
 *   Dispatches BOTH output (DEVICE_ROLE=2) and input microphone (DEVICE_ROLE=1, when has_mic=1)
 *   on plug (EVENT_TYPE=1) and unplug (EVENT_TYPE=2), with pure blocking poll(-1) (BH13 0% idle CPU).
 *
 * Strictly:
 *   - DT_NEEDED = [libc.so] ONLY
 *   - ZERO abort(), assert(), exit(), fchmod(), emutls
 *   - PAC+BTI clean, FULL RELRO, TEXTREL=0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <unistd.h>

#define DIJUN_AUDIO_PNP_STATE_DEFAULT "/data/vendor/dijun/audio_pnp.state"

/* OHOS HDF ABI-exact layout matching drivers_hdf_core hdf_device_desc.h */
struct HdfObject {
    int32_t objectId;
};

struct HdfDeviceObject;
struct HdfSBuf;

struct HdfDeviceIoClient {
    struct HdfDeviceObject *device;
    void *priv;
};

struct IDeviceIoService {
    struct HdfObject object;
    int32_t (*Open)(struct HdfDeviceIoClient *client);
    int32_t (*Dispatch)(struct HdfDeviceIoClient *client, int cmdId,
                        struct HdfSBuf *data, struct HdfSBuf *reply);
    void (*Release)(struct HdfDeviceIoClient *client);
};

struct HdfDeviceObject {
    struct IDeviceIoService *service;
    const void *property;
    uint16_t deviceClass;
    void *priv;
};

struct HdfDriverEntry {
    int32_t moduleVersion;
    const char *moduleName;
    int32_t (*Bind)(struct HdfDeviceObject *deviceObject);
    int32_t (*Init)(struct HdfDeviceObject *deviceObject);
    void (*Release)(struct HdfDeviceObject *deviceObject);
};

enum dijun_pnp_event_type {
    DIJUN_PNP_EVENT_ADD    = 1,
    DIJUN_PNP_EVENT_REMOVE = 2,
};

enum dijun_pnp_device_role {
    DIJUN_PNP_ROLE_INPUT  = 1,
    DIJUN_PNP_ROLE_OUTPUT = 2,
};

enum dijun_pnp_device_type {
    DIJUN_PNP_DEV_HEADPHONE   = 2,    /* 3-pole -> DEVICE_TYPE_WIRED_HEADPHONES(4) */
    DIJUN_PNP_DEV_HEADSET     = 4,    /* 4-pole -> DEVICE_TYPE_WIRED_HEADSET(3) */
    DIJUN_PNP_DEV_USB_HEADSET = 8,    /* USB-C  -> DEVICE_TYPE_USB_HEADSET(22) */
    DIJUN_PNP_DEV_DP          = 1024, /* DP-1   -> DEVICE_TYPE_DP(27) */
};

struct dijun_pnp_parsed_state {
    int      event_type;      /* 1=ADD, 2=REMOVE */
    int      pnp_device_type; /* 2, 4, 8, 1024 */
    int      ohos_device_type;/* 4, 3, 22, 27 */
    int      has_mic;         /* 1 if headset/USB has capture mic */
    int      card_idx;        /* 0 for analog/DP, >=1 for USB card */
    int      dev_idx;         /* ALSA device index (default 0) */
    uint32_t route_id;
    uint32_t in_route_id;
    uint64_t seq;
    char     device_name[64];
};

typedef int (*fn_hdf_set_serv_info_t)(struct HdfDeviceObject *dev, const char *info);
typedef int (*fn_hdf_update_dev_t)(struct HdfDeviceObject *dev);

struct pnp_runtime {
    pthread_mutex_t        mu;
    struct HdfDeviceObject *dev;
    fn_hdf_set_serv_info_t set_serv_info;
    fn_hdf_update_dev_t    update_dev;
    int                    stop_efd;
    int                    inot_fd;
    pthread_t              thr;
    bool                   thr_started;
    uint64_t               last_seq;
    int                    last_event_type;
    int                    last_pnp_dev_type;
    bool                   active_plugged;
    bool                   active_has_mic;
    int                    active_pnp_dev_type;
    int                    active_card_idx;
    int                    active_dev_idx;
    char                   active_name[64];
    uint64_t               notify_count;
    char                   state_path[256];
};

static struct pnp_runtime g_pnp = {
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .dev = NULL,
    .set_serv_info = NULL,
    .update_dev = NULL,
    .stop_efd = -1,
    .inot_fd = -1,
    .thr_started = false,
    .last_seq = 0ULL,
    .last_event_type = 0,
    .last_pnp_dev_type = 0,
    .active_plugged = false,
    .active_has_mic = false,
    .active_pnp_dev_type = 0,
    .active_card_idx = 0,
    .active_dev_idx = 0,
    .notify_count = 0ULL,
};

static void trim_line_end(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
}

static void sanitize_token(const char *src, const char *fallback, char *dst, size_t cap) {
    if (!dst || cap == 0u) return;
    const char *s = (src && src[0] != '\0') ? src : fallback;
    if (!s || s[0] == '\0') s = "audio_pnp";
    size_t o = 0u;
    for (size_t i = 0u; s[i] != '\0' && o + 1u < cap; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == ';' || ch == '=' || ch == ' ' || ch == '\t' || ch < 0x20u || ch > 0x7Eu) {
            dst[o++] = '_';
        } else {
            dst[o++] = (char)ch;
        }
    }
    if (o == 0u && cap > 1u) {
        dst[o++] = 'p';
    }
    dst[o] = '\0';
}

static const char *default_event_name_for_type(int pnp_dev_type) {
    switch (pnp_dev_type) {
    case DIJUN_PNP_DEV_HEADSET:     return "headset";
    case DIJUN_PNP_DEV_HEADPHONE:   return "headphone";
    case DIJUN_PNP_DEV_USB_HEADSET: return "usb_headset";
    case DIJUN_PNP_DEV_DP:          return "dp_audio";
    default:                        return "headset";
    }
}

static int normalize_pnp_device_type(int raw_type) {
    if (raw_type == 0x4000) return DIJUN_PNP_DEV_DP; /* Normalize legacy 0x4000 -> .115 wire 1024 */
    if (raw_type == 3) return DIJUN_PNP_DEV_HEADSET;
    if (raw_type == 22) return DIJUN_PNP_DEV_USB_HEADSET;
    return raw_type;
}

__attribute__((visibility("default")))
int dijun_audio_pnp_parse_state_file(const char *path, struct dijun_pnp_parsed_state *out) {
    if (!path || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->has_mic = -1;
    out->card_idx = -1;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    int err = (n < 0) ? -errno : 0;
    close(fd);
    if (n <= 0) return (n < 0) ? err : -ENODATA;
    buf[n] = '\0';

    char *save = NULL;
    for (char *ln = strtok_r(buf, "\n", &save); ln != NULL; ln = strtok_r(NULL, "\n", &save)) {
        while (*ln == ' ' || *ln == '\t') ln++;
        if (*ln == '#' || *ln == '\0') continue;
        char *eq = strchr(ln, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = ln;
        char *v = eq + 1;
        trim_line_end(k);
        trim_line_end(v);
        if (strcmp(k, "event_type") == 0) out->event_type = atoi(v);
        else if (strcmp(k, "pnp_device_type") == 0) out->pnp_device_type = normalize_pnp_device_type(atoi(v));
        else if (strcmp(k, "ohos_device_type") == 0) out->ohos_device_type = atoi(v);
        else if (strcmp(k, "has_mic") == 0) out->has_mic = atoi(v);
        else if (strcmp(k, "card_idx") == 0 || strcmp(k, "usb_card") == 0) {
            int c = atoi(v);
            if (c >= 0) out->card_idx = c;
        }
        else if (strcmp(k, "dev_idx") == 0) out->dev_idx = atoi(v);
        else if (strcmp(k, "route_id") == 0) out->route_id = (uint32_t)strtoul(v, NULL, 10);
        else if (strcmp(k, "in_route_id") == 0) out->in_route_id = (uint32_t)strtoul(v, NULL, 10);
        else if (strcmp(k, "seq") == 0) out->seq = strtoull(v, NULL, 10);
        else if (strcmp(k, "name") == 0) snprintf(out->device_name, sizeof(out->device_name), "%s", v);
    }

    if (out->event_type != DIJUN_PNP_EVENT_ADD &&
        out->event_type != DIJUN_PNP_EVENT_REMOVE) {
        return -EPROTO;
    }
    if (out->pnp_device_type != DIJUN_PNP_DEV_HEADPHONE &&
        out->pnp_device_type != DIJUN_PNP_DEV_HEADSET &&
        out->pnp_device_type != DIJUN_PNP_DEV_USB_HEADSET &&
        out->pnp_device_type != DIJUN_PNP_DEV_DP) {
        return -EPROTO;
    }
    if (out->card_idx < 0) {
        out->card_idx = (out->pnp_device_type == DIJUN_PNP_DEV_USB_HEADSET) ? 1 : 0;
    }
    if (out->dev_idx < 0) out->dev_idx = 0;
    if (out->has_mic < 0) {
        out->has_mic = (out->pnp_device_type == DIJUN_PNP_DEV_HEADSET ||
                        out->pnp_device_type == DIJUN_PNP_DEV_USB_HEADSET) ? 1 : 0;
    }
    return 0;
}

__attribute__((visibility("default")))
int dijun_audio_pnp_format_servinfo_role(const struct dijun_pnp_parsed_state *st,
                                         int device_role,
                                         char *buf, size_t cap) {
    if (!st || !buf || cap < 96u) return -EINVAL;
    if (device_role != DIJUN_PNP_ROLE_INPUT && device_role != DIJUN_PNP_ROLE_OUTPUT) {
        return -EINVAL;
    }
    if (st->event_type != DIJUN_PNP_EVENT_ADD && st->event_type != DIJUN_PNP_EVENT_REMOVE) {
        return -EINVAL;
    }
    int pnp_type = normalize_pnp_device_type(st->pnp_device_type);
    if (pnp_type <= 0) return -EINVAL;

    char clean_name[64];
    sanitize_token(st->device_name, default_event_name_for_type(pnp_type), clean_name, sizeof(clean_name));

    int card = (st->card_idx >= 0) ? st->card_idx : 0;
    int dev  = (st->dev_idx >= 0) ? st->dev_idx : 0;

    /* Exact 6-field semicolon format verified against .115 libaudio_policy_service.z.so:0x65d40.
     * Note: DEVICE_ADDRESS uses '_' instead of ';' so semicolon tokenizer never splits it! */
    int n = snprintf(buf, cap,
                     "EVENT_TYPE=%u;DEVICE_TYPE=%u;DEVICE_ROLE=%d;"
                     "EVENT_NAME=%s;DEVICE_ADDRESS=card=%d_device=%d;ANAHS_NAME=none;",
                     (unsigned)st->event_type,
                     (unsigned)pnp_type,
                     device_role,
                     clean_name,
                     card,
                     dev);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

__attribute__((visibility("default")))
int dijun_audio_pnp_format_servinfo(const struct dijun_pnp_parsed_state *st, char *buf, size_t cap) {
    return dijun_audio_pnp_format_servinfo_role(st, DIJUN_PNP_ROLE_OUTPUT, buf, cap);
}

static bool pnp_emit_one_locked(struct pnp_runtime *rt,
                                const struct dijun_pnp_parsed_state *st,
                                int role) {
    char info[256];
    if (dijun_audio_pnp_format_servinfo_role(st, role, info, sizeof(info)) != 0) return false;
    if (rt->set_serv_info(rt->dev, info) != 0) return false;
    (void)rt->update_dev(rt->dev);
    rt->notify_count++;
    return true;
}

static bool pnp_dispatch_locked(struct pnp_runtime *rt, const struct dijun_pnp_parsed_state *st) {
    if (!rt->dev || !rt->set_serv_info || !rt->update_dev) return false;
    if (rt->last_seq != 0ULL && st->seq == rt->last_seq &&
        st->event_type == rt->last_event_type &&
        st->pnp_device_type == rt->last_pnp_dev_type) {
        return false;
    }

    bool ok = false;
    if (st->event_type == DIJUN_PNP_EVENT_ADD) {
        /* If switching directly from one plugged headset to another, cleanly remove prior first */
        if (rt->active_plugged && rt->active_pnp_dev_type != 0 &&
            (rt->active_pnp_dev_type != st->pnp_device_type || rt->active_card_idx != st->card_idx)) {
            struct dijun_pnp_parsed_state rm_st;
            memset(&rm_st, 0, sizeof(rm_st));
            rm_st.event_type = DIJUN_PNP_EVENT_REMOVE;
            rm_st.pnp_device_type = rt->active_pnp_dev_type;
            rm_st.has_mic = rt->active_has_mic ? 1 : 0;
            rm_st.card_idx = rt->active_card_idx;
            rm_st.dev_idx = rt->active_dev_idx;
            snprintf(rm_st.device_name, sizeof(rm_st.device_name), "%s", rt->active_name);
            (void)pnp_emit_one_locked(rt, &rm_st, DIJUN_PNP_ROLE_OUTPUT);
            if (rt->active_has_mic) {
                (void)pnp_emit_one_locked(rt, &rm_st, DIJUN_PNP_ROLE_INPUT);
            }
        }

        ok = pnp_emit_one_locked(rt, st, DIJUN_PNP_ROLE_OUTPUT);
        if (ok && st->has_mic > 0) {
            (void)pnp_emit_one_locked(rt, st, DIJUN_PNP_ROLE_INPUT);
        }
        if (ok) {
            rt->active_plugged = true;
            rt->active_has_mic = (st->has_mic > 0);
            rt->active_pnp_dev_type = st->pnp_device_type;
            rt->active_card_idx = st->card_idx;
            rt->active_dev_idx = st->dev_idx;
            snprintf(rt->active_name, sizeof(rt->active_name), "%s", st->device_name);
        }
    } else {
        struct dijun_pnp_parsed_state rm_st = *st;
        if (rt->active_plugged && rt->active_pnp_dev_type != 0) {
            rm_st.pnp_device_type = rt->active_pnp_dev_type;
            rm_st.card_idx = rt->active_card_idx;
            rm_st.dev_idx = rt->active_dev_idx;
            if (rt->active_name[0] != '\0') {
                snprintf(rm_st.device_name, sizeof(rm_st.device_name), "%s", rt->active_name);
            }
        }
        ok = pnp_emit_one_locked(rt, &rm_st, DIJUN_PNP_ROLE_OUTPUT);
        if (ok && (st->has_mic > 0 || rt->active_has_mic)) {
            (void)pnp_emit_one_locked(rt, &rm_st, DIJUN_PNP_ROLE_INPUT);
        }
        rt->active_plugged = false;
        rt->active_has_mic = false;
        rt->active_pnp_dev_type = 0;
    }

    if (ok) {
        rt->last_seq = st->seq;
        rt->last_event_type = st->event_type;
        rt->last_pnp_dev_type = st->pnp_device_type;
    }
    return ok;
}

__attribute__((visibility("default")))
int dijun_audio_pnp_poll_state_once(const char *state_path,
                                    struct HdfDeviceObject *dev,
                                    fn_hdf_set_serv_info_t set_fn,
                                    fn_hdf_update_dev_t upd_fn,
                                    char *out_info, size_t out_cap) {
    struct dijun_pnp_parsed_state st;
    int rc = dijun_audio_pnp_parse_state_file(state_path, &st);
    if (rc != 0) return rc;

    char info_out[256];
    rc = dijun_audio_pnp_format_servinfo_role(&st, DIJUN_PNP_ROLE_OUTPUT, info_out, sizeof(info_out));
    if (rc != 0) return rc;
    if (out_info && out_cap > 0u) snprintf(out_info, out_cap, "%s", info_out);

    if (dev && set_fn) {
        int s_rc = set_fn(dev, info_out);
        if (s_rc != 0) return s_rc;
    }
    if (dev && upd_fn) {
        (void)upd_fn(dev);
    }

    if (st.has_mic > 0) {
        char info_in[256];
        if (dijun_audio_pnp_format_servinfo_role(&st, DIJUN_PNP_ROLE_INPUT, info_in, sizeof(info_in)) == 0) {
            if (dev && set_fn && set_fn(dev, info_in) == 0 && upd_fn) {
                (void)upd_fn(dev);
            }
        }
    }
    return 0;
}

static void *pnp_watch_worker(void *arg) {
    struct pnp_runtime *rt = (struct pnp_runtime *)arg;
    const char *base_name = "audio_pnp.state";
    const char *sl = strrchr(rt->state_path, '/');
    if (sl && sl[1] != '\0') base_name = sl + 1;

    /* Initial sync if headset/USB DAC was already plugged in before audio_host started */
    struct dijun_pnp_parsed_state init_st;
    if (dijun_audio_pnp_parse_state_file(rt->state_path, &init_st) == 0 &&
        init_st.event_type == DIJUN_PNP_EVENT_ADD) {
        pthread_mutex_lock(&rt->mu);
        (void)pnp_dispatch_locked(rt, &init_st);
        pthread_mutex_unlock(&rt->mu);
    }

    for (;;) {
        struct pollfd pfds[2];
        nfds_t nf = 0;
        pfds[nf++] = (struct pollfd){ .fd = rt->stop_efd, .events = POLLIN, .revents = 0 };
        int inot_idx = -1;
        if (rt->inot_fd >= 0) {
            inot_idx = (int)nf;
            pfds[nf++] = (struct pollfd){ .fd = rt->inot_fd, .events = POLLIN, .revents = 0 };
        }
        /* BH13 zero-idle power invariant: pure blocking poll(-1)! */
        int pr = poll(pfds, nf, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[0].revents & POLLIN) {
            uint64_t v = 0;
            (void)read(rt->stop_efd, &v, sizeof(v));
            break;
        }
        if (inot_idx >= 0 && (pfds[inot_idx].revents & POLLIN)) {
            bool matched = false;
            char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
            for (;;) {
                ssize_t n = read(rt->inot_fd, ibuf, sizeof(ibuf));
                if (n <= 0) break;
                size_t off = 0u;
                while (off + sizeof(struct inotify_event) <= (size_t)n) {
                    const struct inotify_event *ev = (const struct inotify_event *)(const void *)(ibuf + off);
                    if (ev->len > 0u && strcmp(ev->name, base_name) == 0) {
                        matched = true;
                    }
                    off += sizeof(struct inotify_event) + ev->len;
                }
            }
            if (matched) {
                struct dijun_pnp_parsed_state cur;
                if (dijun_audio_pnp_parse_state_file(rt->state_path, &cur) == 0) {
                    pthread_mutex_lock(&rt->mu);
                    (void)pnp_dispatch_locked(rt, &cur);
                    pthread_mutex_unlock(&rt->mu);
                }
            }
        }
    }
    return NULL;
}

static int32_t pnp_io_open(struct HdfDeviceIoClient *client) {
    (void)client;
    return 0;
}

static int32_t pnp_io_dispatch(struct HdfDeviceIoClient *client, int cmdId,
                               struct HdfSBuf *data, struct HdfSBuf *reply) {
    (void)client;
    (void)cmdId;
    (void)data;
    (void)reply;
    return 0;
}

static void pnp_io_release(struct HdfDeviceIoClient *client) {
    (void)client;
}

static struct IDeviceIoService g_pnp_io_service = {
    .object = { .objectId = 0 },
    .Open = pnp_io_open,
    .Dispatch = pnp_io_dispatch,
    .Release = pnp_io_release,
};

static int32_t audio_pnp_driver_bind(struct HdfDeviceObject *deviceObject) {
    if (!deviceObject) return -1;
    deviceObject->service = &g_pnp_io_service;
    return 0;
}

static int32_t audio_pnp_driver_init(struct HdfDeviceObject *deviceObject) {
    if (!deviceObject) return -1;
    pthread_mutex_lock(&g_pnp.mu);
    if (g_pnp.thr_started) {
        pthread_mutex_unlock(&g_pnp.mu);
        return 0;
    }
    g_pnp.dev = deviceObject;
    const char *env_p = getenv("DIJUN_AUDIO_PNP_STATE_PATH");
    snprintf(g_pnp.state_path, sizeof(g_pnp.state_path), "%s",
             (env_p && env_p[0]) ? env_p : DIJUN_AUDIO_PNP_STATE_DEFAULT);

    g_pnp.set_serv_info = (fn_hdf_set_serv_info_t)dlsym(RTLD_DEFAULT, "HdfDeviceObjectSetServInfo");
    g_pnp.update_dev = (fn_hdf_update_dev_t)dlsym(RTLD_DEFAULT, "HdfDeviceObjectUpdate");
    g_pnp.stop_efd = eventfd(0u, EFD_NONBLOCK | EFD_CLOEXEC);
    g_pnp.inot_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (g_pnp.inot_fd >= 0) {
        char dir_buf[256];
        snprintf(dir_buf, sizeof(dir_buf), "%s", g_pnp.state_path);
        char *sl = strrchr(dir_buf, '/');
        if (sl && sl > dir_buf) {
            *sl = '\0';
            if (inotify_add_watch(g_pnp.inot_fd, dir_buf,
                                  IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE) < 0) {
                close(g_pnp.inot_fd);
                g_pnp.inot_fd = -1;
            }
        } else {
            close(g_pnp.inot_fd);
            g_pnp.inot_fd = -1;
        }
    }

    if (g_pnp.stop_efd >= 0 && g_pnp.inot_fd >= 0) {
        if (pthread_create(&g_pnp.thr, NULL, pnp_watch_worker, &g_pnp) == 0) {
            g_pnp.thr_started = true;
        }
    }
    if (!g_pnp.thr_started) {
        if (g_pnp.inot_fd >= 0) { close(g_pnp.inot_fd); g_pnp.inot_fd = -1; }
        if (g_pnp.stop_efd >= 0) { close(g_pnp.stop_efd); g_pnp.stop_efd = -1; }
    }
    pthread_mutex_unlock(&g_pnp.mu);
    return 0;
}

static void audio_pnp_driver_release(struct HdfDeviceObject *deviceObject) {
    (void)deviceObject;
    pthread_t thr = 0;
    bool join_it = false;

    pthread_mutex_lock(&g_pnp.mu);
    if (g_pnp.thr_started) {
        uint64_t one = 1ULL;
        if (g_pnp.stop_efd >= 0) (void)write(g_pnp.stop_efd, &one, sizeof(one));
        thr = g_pnp.thr;
        g_pnp.thr_started = false;
        join_it = true;
    }
    pthread_mutex_unlock(&g_pnp.mu);

    if (join_it) {
        pthread_join(thr, NULL);
    }

    pthread_mutex_lock(&g_pnp.mu);
    if (g_pnp.inot_fd >= 0) { close(g_pnp.inot_fd); g_pnp.inot_fd = -1; }
    if (g_pnp.stop_efd >= 0) { close(g_pnp.stop_efd); g_pnp.stop_efd = -1; }
    g_pnp.dev = NULL;
    g_pnp.active_plugged = false;
    g_pnp.active_has_mic = false;
    g_pnp.active_pnp_dev_type = 0;
    pthread_mutex_unlock(&g_pnp.mu);
}

__attribute__((visibility("default")))
struct HdfDriverEntry driverDesc = {
    .moduleVersion = 1,
    .moduleName = "audio_hdi_pnp_driver",
    .Bind = audio_pnp_driver_bind,
    .Init = audio_pnp_driver_init,
    .Release = audio_pnp_driver_release,
};
