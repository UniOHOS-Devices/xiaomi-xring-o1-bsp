/* SPDX-License-Identifier: Apache-2.0
 * xring_input_haptics.c - 240Hz Evdev Touch + Physical Keys + Synaptics DT2W
 * Wakeup Node Controller + CS40L26A Haptics Bridge.
 */
#define _GNU_SOURCE
#include "xring_input_haptics.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* `xiaomi_touch` ioctl ABI from `dijun` 6.18 touch driver */
#define XM_TOUCH_IOC_MAGIC          'T'
#define XM_TOUCH_CMD_COMMON_DATA    0U
#define XM_TOUCH_CMD_SELECT_ID      3U
#define XM_TOUCH_OP_SET_CUR_VALUE   0U
#define XM_TOUCH_MODE_DOUBLE_TAP    14U
#define XM_TOUCH_MODE_REPORT_RATE62 1011U

typedef struct {
    int8_t   touch_id;
    uint8_t  cmd;
    uint16_t mode;
    uint16_t data_len;
    int32_t  data_buf[256];
} xm_touch_pkt_t;

static int test_bit_ul(unsigned int bit, const unsigned long *arr, size_t nlongs) {
    size_t idx = bit / (sizeof(unsigned long) * 8U);
    unsigned int shift = bit % (sizeof(unsigned long) * 8U);
    if (idx >= nlongs) return 0;
    return (int)((arr[idx] >> shift) & 1UL);
}

static int write_existing_node(const char *path, const char *val) {
    if (!path || !path[0] || !val) return -1;
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t len = strlen(val);
    ssize_t wr = write(fd, val, len);
    close(fd);
    return (wr == (ssize_t)len) ? 0 : -1;
}

int xring_touch_arm_dt2w_wakeup(xring_input_ctx_t *ctx,
                                const char *sys_root,
                                const char *xm_touch_dev) {
    const char *sroot = (sys_root && sys_root[0]) ? sys_root : "/sys";
    const char *xmdev = (xm_touch_dev && xm_touch_dev[0]) ? xm_touch_dev : "/dev/xiaomi-touch";
    int armed = 0;
    char p[384];

    /* 1. Force LBP coordinate touch reporting (`enable_touch_raw = 0`) + gesture wakeup sysfs */
    static const struct {
        const char *rel;
        const char *val;
    } kNodes[] = {
        { "class/touch/touch_dev/enable_touch_raw", "0\n" },
        { "class/touch/touch_dev/wakeup_gesture",   "1\n" },
        { "class/touch/touch_dev/gesture_on",       "1\n" },
        { "devices/virtual/touch/tp_dev/wakeup_gesture", "1\n" },
        { "class/touch/touch_dev/power/wakeup",     "enabled\n" }
    };
    for (size_t i = 0; i < sizeof(kNodes) / sizeof(kNodes[0]); ++i) {
        snprintf(p, sizeof(p), "%s/%s", sroot, kNodes[i].rel);
        if (write_existing_node(p, kNodes[i].val) == 0) {
            armed++;
        }
    }

    /* 2. Enable `XM_TOUCH_MODE_DOUBLE_TAP` (14) & `DATA_MODE_62` 240Hz IRQ via `/dev/xiaomi-touch` */
    int tfd = open(xmdev, O_RDWR | O_CLOEXEC);
    if (tfd >= 0) {
        unsigned long req_sel = _IOC(_IOC_NONE, XM_TOUCH_IOC_MAGIC, XM_TOUCH_CMD_SELECT_ID, 0);
        unsigned long req_cmd = _IOWR(XM_TOUCH_IOC_MAGIC, XM_TOUCH_CMD_COMMON_DATA, xm_touch_pkt_t);
        (void)ioctl(tfd, req_sel, 0UL);

        xm_touch_pkt_t pkt;
        memset(&pkt, 0, sizeof(pkt));
        pkt.touch_id = 0;
        pkt.cmd = XM_TOUCH_OP_SET_CUR_VALUE;
        pkt.mode = XM_TOUCH_MODE_DOUBLE_TAP;
        pkt.data_len = 1U;
        pkt.data_buf[0] = 1;
        if (ioctl(tfd, req_cmd, &pkt) == 0) armed++;

        pkt.mode = XM_TOUCH_MODE_REPORT_RATE62;
        pkt.data_buf[0] = 240;
        if (ioctl(tfd, req_cmd, &pkt) == 0) armed++;
        close(tfd);
    }

    if (ctx) {
        ctx->dt2w_sysfs_armed += (uint32_t)armed;
    }
    return armed;
}

void xring_input_init(xring_input_ctx_t *ctx, const char *dev_input_dir, int scan_hw) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    ctx->abs_max_x = 143999;
    ctx->abs_max_y = 319999;
    ctx->touch_fd = -1;
    ctx->key_fd = -1;
    ctx->key_fd_count = 0;
    for (int i = 0; i < XRING_MAX_KEY_FDS; ++i) {
        ctx->key_fds[i] = -1;
    }

    xring_haptics_init(&ctx->haptics, dev_input_dir, NULL, scan_hw);
    if (!scan_hw) return;

    const char *idir = (dev_input_dir && dev_input_dir[0]) ? dev_input_dir : "/dev/input";
    DIR *d = opendir(idir);
    if (!d) return;

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "event", 5) != 0) continue;
        char p[256];
        snprintf(p, sizeof(p), "%s/%s", idir, de->d_name);
        if (ctx->haptics.dev_path[0] && strcmp(p, ctx->haptics.dev_path) == 0) {
            continue;
        }
        int fd = open(p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;

        unsigned long evbits[4] = {0};
        if (ioctl(fd, EVIOCGBIT(0, sizeof(evbits)), evbits) < 0) {
            close(fd);
            continue;
        }

        if (ctx->touch_fd < 0 && test_bit_ul(EV_ABS, evbits, 4)) {
            struct input_absinfo ax, ay;
            memset(&ax, 0, sizeof(ax));
            memset(&ay, 0, sizeof(ay));
            if (ioctl(fd, EVIOCGABS(ABS_MT_POSITION_X), &ax) == 0 && ax.maximum > 0 &&
                ioctl(fd, EVIOCGABS(ABS_MT_POSITION_Y), &ay) == 0 && ay.maximum > 0) {
                ctx->abs_max_x = ax.maximum;
                ctx->abs_max_y = ay.maximum;
                ctx->touch_fd = fd;
                continue;
            }
        }

        if (ctx->key_fd_count < XRING_MAX_KEY_FDS && test_bit_ul(EV_KEY, evbits, 4)) {
            unsigned long keybits[32] = {0};
            if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(keybits)), keybits) >= 0 &&
                (test_bit_ul(XRING_KEY_VOLUMEUP, keybits, 32) ||
                  test_bit_ul(XRING_KEY_VOLUMEDOWN, keybits, 32) ||
                  test_bit_ul(XRING_KEY_POWER, keybits, 32) ||
                  test_bit_ul(XRING_KEY_WAKEUP, keybits, 32))) {
                ctx->key_fds[ctx->key_fd_count++] = fd;
                if (ctx->key_fd < 0) ctx->key_fd = fd;
                continue;
            }
        }
        close(fd);
    }
    closedir(d);

    (void)xring_touch_arm_dt2w_wakeup(ctx, "/sys", "/dev/xiaomi-touch");
}

void xring_input_close(xring_input_ctx_t *ctx) {
    if (!ctx) return;
    xring_haptics_close(&ctx->haptics);
    if (ctx->touch_fd >= 0) { close(ctx->touch_fd); ctx->touch_fd = -1; }
    for (int i = 0; i < ctx->key_fd_count && i < XRING_MAX_KEY_FDS; ++i) {
        if (ctx->key_fds[i] >= 0) {
            close(ctx->key_fds[i]);
            ctx->key_fds[i] = -1;
        }
    }
    ctx->key_fd_count = 0;
    ctx->key_fd = -1;
}

static int32_t scale_coord(int32_t raw, int32_t max_raw, int32_t screen_dim) {
    if (raw <= 0) return 0;
    if (max_raw <= 0) return (raw < screen_dim) ? raw : (screen_dim - 1);
    if (raw >= max_raw) return screen_dim - 1;
    int64_t scaled = ((int64_t)raw * (int64_t)screen_dim) / ((int64_t)max_raw + 1LL);
    if (scaled < 0) scaled = 0;
    if (scaled >= screen_dim) scaled = screen_dim - 1;
    return (int32_t)scaled;
}

static void push_key_event(xring_input_ctx_t *ctx, uint16_t code, int pressed) {
    if (ctx->key_count < XRING_MAX_KEY_EVENTS) {
        ctx->key_queue[ctx->key_count].code = code;
        ctx->key_queue[ctx->key_count].pressed = pressed ? 1 : 0;
        ctx->key_count++;
    }
    if (pressed) {
        if (code == XRING_KEY_VOLUMEDOWN) ctx->pending_key_delta = +1;
        else if (code == XRING_KEY_VOLUMEUP) ctx->pending_key_delta = -1;
        else if (code == XRING_KEY_POWER) ctx->pending_key_confirm = 1;
    }
}

int xring_input_feed_evdev(xring_input_ctx_t *ctx, const struct input_event *ev) {
    if (!ctx || !ev) return 0;

    if (ev->type == EV_ABS) {
        if (ev->code == ABS_MT_TRACKING_ID) {
            ctx->touch_pressed = (ev->value < 0) ? 0 : 1;
            return 1;
        } else if (ev->code == ABS_MT_POSITION_X || ev->code == ABS_X) {
            ctx->touch_x = scale_coord(ev->value, ctx->abs_max_x, XRING_SCREEN_WIDTH);
            return 1;
        } else if (ev->code == ABS_MT_POSITION_Y || ev->code == ABS_Y) {
            ctx->touch_y = scale_coord(ev->value, ctx->abs_max_y, XRING_SCREEN_HEIGHT);
            return 1;
        }
        return 0;
    }

    if (ev->type == EV_KEY && ev->code == BTN_TOUCH) {
        if (ev->value == 0 || ev->value == 1) {
            ctx->touch_pressed = ev->value;
            return 1;
        }
        return 0;
    }

    if (ev->type == EV_KEY && (ev->value == 0 || ev->value == 1)) {
        if (ev->code == XRING_KEY_VOLUMEDOWN ||
            ev->code == XRING_KEY_VOLUMEUP ||
            ev->code == XRING_KEY_POWER ||
            ev->code == XRING_KEY_WAKEUP) {
            push_key_event(ctx, ev->code, ev->value);
            return 1;
        }
    }
    return 0;
}

int xring_input_poll_hw(xring_input_ctx_t *ctx) {
    if (!ctx) return 0;
    int active = 0;
    struct input_event ev;
    if (ctx->touch_fd >= 0) {
        while (read(ctx->touch_fd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
            if (xring_input_feed_evdev(ctx, &ev)) {
                active = 1;
            }
        }
    }
    int nkeys = ctx->key_fd_count;
    if (nkeys > XRING_MAX_KEY_FDS) nkeys = XRING_MAX_KEY_FDS;
    for (int i = 0; i < nkeys; ++i) {
        int kfd = ctx->key_fds[i];
        if (kfd < 0) continue;
        while (read(kfd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
            if (xring_input_feed_evdev(ctx, &ev)) {
                active = 1;
            }
        }
    }
    if (nkeys == 0 && ctx->key_fd >= 0) {
        while (read(ctx->key_fd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
            if (xring_input_feed_evdev(ctx, &ev)) {
                active = 1;
            }
        }
    }
    return active;
}

void xring_haptics_play_click(xring_input_ctx_t *ctx) {
    if (!ctx) return;
    (void)xring_haptics_trigger(&ctx->haptics, XRING_HAP_TAP_CRISP);
}

void xring_haptics_play_preset(xring_input_ctx_t *ctx, xring_haptic_preset_t preset) {
    if (!ctx) return;
    (void)xring_haptics_trigger(&ctx->haptics, preset);
}
