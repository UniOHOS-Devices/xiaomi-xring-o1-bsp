/* SPDX-License-Identifier: Apache-2.0
 * xring_input_haptics.h - 240Hz Evdev Touch + Physical Keys + Synaptics DT2W
 * Wakeup Node Controller + CS40L26A Linear Motor Integration.
 */
#ifndef XRING_O1_INPUT_HAPTICS_H
#define XRING_O1_INPUT_HAPTICS_H

#include "../recovery/xring_haptics.h"

#include <linux/input.h>
#include <stddef.h>
#include <stdint.h>

#define XRING_SCREEN_WIDTH          1440
#define XRING_SCREEN_HEIGHT         3200

#define XRING_KEY_VOLUMEDOWN        114
#define XRING_KEY_VOLUMEUP          115
#define XRING_KEY_POWER             116
#define XRING_KEY_WAKEUP            143

#define XRING_MAX_KEY_EVENTS        16U
#define XRING_MAX_KEY_FDS           8

typedef struct {
    uint16_t code;
    int pressed;
} xring_key_ev_t;

typedef struct {
    int32_t abs_max_x;
    int32_t abs_max_y;
    int32_t touch_x;
    int32_t touch_y;
    int touch_pressed;

    /* Queued physical / gesture key events (both press & release) */
    xring_key_ev_t key_queue[XRING_MAX_KEY_EVENTS];
    uint32_t key_count;

    int pending_key_delta;
    int pending_key_confirm;

    uint32_t dt2w_sysfs_armed;
    int touch_fd;
    int key_fd;
    int key_fds[XRING_MAX_KEY_FDS];
    int key_fd_count;
    xring_haptics_ctx_t haptics;
} xring_input_ctx_t;

void xring_input_init(xring_input_ctx_t *ctx, const char *dev_input_dir, int scan_hw);
void xring_input_close(xring_input_ctx_t *ctx);

/* Arm Synaptics TCM2 / `xiaomi_touch` DT2W gesture & IRQ wakeup nodes so touch
 * evdev continues reporting taps across `BRI=0` screen blanking. */
int xring_touch_arm_dt2w_wakeup(xring_input_ctx_t *ctx,
                                const char *sys_root,
                                const char *xm_touch_dev);

int xring_input_feed_evdev(xring_input_ctx_t *ctx, const struct input_event *ev);
int xring_input_poll_hw(xring_input_ctx_t *ctx);

void xring_haptics_play_click(xring_input_ctx_t *ctx);
void xring_haptics_play_preset(xring_input_ctx_t *ctx, xring_haptic_preset_t preset);

#endif
