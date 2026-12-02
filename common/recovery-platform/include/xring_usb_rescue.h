/* SPDX-License-Identifier: Apache-2.0
 * xring_usb_rescue.h - `t=0s` Zero-Wait USB Rescue Root Console (`acm.gs0` ->
 * `/dev/ttyGS0`), Seamless `512 MiB` `ffs.fastboot`, and HarmonyOS `ffs.hdc`
 * (`HDC Sideload` / `hdcd`) USB Gadget Controller.
 */
#ifndef XRING_O1_USB_RESCUE_H
#define XRING_O1_USB_RESCUE_H

#include "rec_fastbootd.h"
#include "rec_hdc_sideload.h"
#include "rec_pin_auth.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define XRING_UDC_NAME               "e1ac0000.dwc3"
#define XRING_USB_ROLE_SYSFS         "/sys/devices/platform/soc/e1ac0000.xr_usb/force_role"
#define XRING_USB_ROLE_SYSFS_ALT     "/sys/bus/platform/devices/e1ac0000.xr_usb/force_role"
#define XRING_USB_GENERIC_SERIAL     "DIJUN-HMOS-REC"
#define XRING_PIN_UNLOCK_STAMP       "/tmp/.rec_pin_unlocked"
#define XRING_USB_VID_HMOS           "0x12d1\n"
#define XRING_USB_PID_ACM_HDC        "0x5000\n"
#define XRING_USB_PID_ACM_ONLY       "0x5001\n"
#define XRING_USB_VID_FASTBOOT       "0x18d1\n"
#define XRING_USB_PID_FASTBOOT       "0x4ee0\n"

typedef enum {
    XRING_USB_MODE_NONE         = 0,
    XRING_USB_MODE_RESCUE_ACM   = 1,
    XRING_USB_MODE_FASTBOOT_FFS = 2,
    XRING_USB_MODE_HDC_SIDELOAD = 3
} xring_usb_mode_t;

typedef struct {
    xring_usb_mode_t mode;
    char configfs_root[256];
    char dev_dir[256];
    char sys_root[256];
    char pin_hash_path[256];

    pid_t acm_shell_supervisor_pid;
    pid_t udc_watchdog_pid;
    pid_t hdcd_pid;
    int composite_hdc_active;

    int ffs_ep0;
    int ffs_ep_out; /* Host -> Device */
    int ffs_ep_in;  /* Device -> Host */
    int ffs_rx_pipe_r;
    pid_t ffs_rx_pid;
    char last_fb_summary[160];

    /* Persistent HDC Sideload RX frame parser & reusable payload buffer (zero partial-frame drop) */
    uint8_t hdc_rx_hdr[24];
    size_t hdc_rx_hdr_got;
    rec_hdc_pkt_hdr_t hdc_rx_cur_hdr;
    uint8_t *hdc_rx_buf;
    size_t hdc_rx_buf_cap;
    size_t hdc_rx_pay_got;
} xring_usb_ctrl_t;

void xring_usb_ctrl_init(xring_usb_ctrl_t *usb,
                         const char *configfs_root,
                         const char *sys_root,
                         const char *dev_dir,
                         const char *pin_hash_path);

int xring_usb_start_rescue_acm(xring_usb_ctrl_t *usb, int spawn_daemon);
void xring_usb_mark_pin_unlocked(void);

int xring_usb_enter_fastboot_ffs(xring_usb_ctrl_t *usb);
int xring_usb_tune_rx_pipe(int pipe_wr_fd);
int xring_usb_step_fastboot_ffs(xring_usb_ctrl_t *usb, rec_fastbootd_ctx_t *fb);
int xring_usb_exit_fastboot_to_rescue(xring_usb_ctrl_t *usb, int spawn_daemon);

/* Switch gadget from `acm.gs0` to OpenHarmony FunctionFS `ffs.hdc` (`hdc sideload`) */
int xring_usb_enter_hdc_sideload(xring_usb_ctrl_t *usb,
                                 rec_hdc_sideload_t *sl,
                                 const char *stage_file_path,
                                 int verify_enabled);
int xring_usb_step_hdc_sideload(xring_usb_ctrl_t *usb, rec_hdc_sideload_t *sl);
int xring_usb_exit_hdc_to_rescue(xring_usb_ctrl_t *usb,
                                 rec_hdc_sideload_t *sl,
                                 int spawn_daemon);

void xring_usb_ctrl_shutdown(xring_usb_ctrl_t *usb);

#endif
