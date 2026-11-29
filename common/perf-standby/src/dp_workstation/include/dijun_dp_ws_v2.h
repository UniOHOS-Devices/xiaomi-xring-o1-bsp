/* SPDX-License-Identifier: Apache-2.0
 * dijun_dp_ws_v2.h - Target 4: Hardened Type-C DP-1 4K60 Dual-Habitat Workstation
 * Guard Daemon v2 (Zero card0 open/close, Binary EDID 4K60/HDR Parser, BRI=0 240Hz
 * Precision Trackpad, 80% Bypass Charge Linkage, and Single Type-C Wireless Debug
 * Escape Hatch + Timeout Auto-Fallback Protection).
 */
#ifndef DIJUN_DP_WS_V2_H
#define DIJUN_DP_WS_V2_H

#include "w41r5_common.h"
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP2_INTERNAL_WIDTH           1440U
#define DP2_INTERNAL_HEIGHT          3200U
#define DP2_DEFAULT_EXT_WIDTH        3840U
#define DP2_DEFAULT_EXT_HEIGHT       2160U
#define DP2_DEFAULT_SAFE_RESTORE_BRI 819L   /* 5% of 16383 */
#define DP2_DEFAULT_ESCAPE_TIMEOUT_MS 30000ULL

typedef enum {
    DP2_GESTURE_NONE              = 0,
    DP2_GESTURE_MOVE              = 1,
    DP2_GESTURE_CLICK_LEFT        = 2,
    DP2_GESTURE_CLICK_RIGHT       = 3,
    DP2_GESTURE_SCROLL_WHEEL      = 4,
    DP2_GESTURE_SWIPE3_FREEFORM   = 5,
    DP2_GESTURE_EMERGENCY_RESTORE = 6 /* 5-finger emergency fallback */
} dp2_gesture_t;

typedef enum {
    DP2_ESC_STANDBY                 = 0,
    DP2_ESC_WIRELESS_ALIVE          = 1,
    DP2_ESC_DEGRADED_KEEP_VISIBLE   = 2,
    DP2_ESC_TIMEOUT_AUTO_FALLBACK   = 3,
    DP2_ESC_EMERGENCY_TRIGGERED     = 4
} dp2_escape_state_t;

typedef struct {
    bool valid_header;
    bool checksum_ok;
    char vendor_pnp[4];
    char monitor_name[32];
    uint32_t pref_width;
    uint32_t pref_height;
    uint32_t pref_vrefresh_hz;
    bool supports_4k60;
    bool supports_hdr10_pq;
    uint32_t raw_bytes;
} dp2_edid_info_t;

typedef struct {
    uint32_t finger_count;      /* 0=up, 1=single, 2=two, 3=three, >=5=emergency fallback */
    bool is_down_edge;
    bool is_up_edge;
    float x0;
    float y0;
    float x1;
    float y1;
    uint64_t timestamp_us;
} dp2_touch_sample_t;

typedef struct {
    dp2_gesture_t gesture;
    float cursor_x;
    float cursor_y;
    float delta_x;
    float delta_y;
    float wheel_dx;
    float wheel_dy;
} dp2_pointer_out_t;

typedef struct {
    pthread_mutex_t lock;
    char sysroot[W41R5_PATH_MAX];
    char dp_status_path[W41R5_PATH_MAX];
    char dp_edid_path[W41R5_PATH_MAX];
    char dp_modes_path[W41R5_PATH_MAX];
    char bri_path[W41R5_PATH_MAX];
    char smart_chg_mode_path[W41R5_PATH_MAX];
    char sovereign_sock_path[W41R5_PATH_MAX];
    char wlan_oper_path[W41R5_PATH_MAX];
    char proc_tcp_path[W41R5_PATH_MAX];
    char proc_tcp6_path[W41R5_PATH_MAX];
    char escape_override_path[W41R5_PATH_MAX];
    char emergency_flag_path[W41R5_PATH_MAX];
    char state_json_path[W41R5_PATH_MAX];

    bool dp_connected;
    bool trackpad_mode_active;
    bool bypass80_active;
    bool unattended_bri_zero_lock;
    bool wireless_escape_alive;
    dp2_escape_state_t escape_state;
    uint64_t escape_timeout_ms;
    uint64_t escape_lost_since_ms;

    long saved_brightness;
    char saved_smart_chg_mode[32];

    dp2_edid_info_t edid;
    uint32_t ext_width;
    uint32_t ext_height;
    uint32_t ext_refresh_hz;

    float cursor_x;
    float cursor_y;
    float subpixel_rem_x;
    float subpixel_rem_y;

    bool tracking_active;
    uint32_t max_fingers_seen;
    float prev_x0;
    float prev_y0;
    float prev_mid_x;
    float prev_mid_y;
    float start_x0;
    float start_y0;
    float total_travel_px;
    uint64_t gesture_start_us;
    uint64_t prev_sample_us;

    uint64_t hotplug_connect_count;
    uint64_t hotplug_disconnect_count;
    uint64_t auto_fallback_count;
    uint64_t samples_240hz_processed;
    uint32_t card0_fd_violations;
    char     last_persisted_json[1280];
} dp2_workstation_t;

int dp2_parse_edid_bytes(const uint8_t *raw, size_t len, dp2_edid_info_t *out_info);
uint32_t dp2_audit_self_card0_fds(void);

int dp2_workstation_init(dp2_workstation_t *ws, const char *sysroot,
                         bool unattended_bri_zero, uint64_t escape_timeout_ms);
void dp2_workstation_destroy(dp2_workstation_t *ws);

bool dp2_check_wireless_escape_hatch(dp2_workstation_t *ws);
int dp2_workstation_poll_hotplug(dp2_workstation_t *ws, uint64_t now_ms);
int dp2_workstation_watchdog_tick(dp2_workstation_t *ws, uint64_t now_ms);
int dp2_workstation_set_connected(dp2_workstation_t *ws, bool connected,
                                  uint32_t ext_w, uint32_t ext_h, uint64_t now_ms);
int dp2_workstation_emergency_fallback(dp2_workstation_t *ws, dp2_escape_state_t reason);

int dp2_workstation_feed_touch_240hz(dp2_workstation_t *ws, const dp2_touch_sample_t *sample,
                                     dp2_pointer_out_t *out_ev);
int dp2_workstation_handle_ipc_line(dp2_workstation_t *ws, const char *cmd_line,
                                    uint64_t now_ms, char *reply, size_t reply_cap);
int dp2_workstation_format_status(dp2_workstation_t *ws, char *out_json, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_DP_WS_V2_H */
