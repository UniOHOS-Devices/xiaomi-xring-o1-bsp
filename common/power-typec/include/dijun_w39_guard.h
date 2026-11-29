/* SPDX-License-Identifier: Apache-2.0
 * dijun_w39_guard.h - Wave 3.9 Chapter 7 Guardrail #3 & #5 C11 Safety Suite:
 *   1. dijun_typec_escape_hatch:
 *      - Gate 1: Cold-boot first 15s (15,000 ms) hard-locks USB peripheral (ttyACM0 online)
 *                & latches maintenance shell hold if interrupted;
 *      - Gate 2: Mandatory wlan0 + encrypted LAN listener + fresh authenticated heartbeat
 *                verification before permitting DRP / Host OTG / 90W PD / DP Alt-Mode switch.
 *   2. dijun_pd_jeita_guard:
 *      - Gate 3: Watchdog auto-fallback fuse (>20s wireless escape loss OR >=43.0C / 45.0C
 *                overtemp OR JEITA cold/hot/OVP out-of-bounds OR nu1652 FOD foreign object
 *                OR 80% DP bypass stop-charge interlock) -> immediately cuts sc8585 high-current
 *                vote back to 5V/500mA and switches DWC3 role back to peripheral!
 *
 * Strict invariants:
 *   - Zero open/close on /dev/dri/card0 (only read-only /sys/class/drm/card0-DP-1/status);
 *   - Voter names strictly "dijun_escape" / "dijun_pd_guard" (NEVER "shell" or "mtbf");
 *   - Zero abort(), zero fchmod(), zero __thread/_Thread_local (emutls=0), pure C11.
 */
#ifndef DIJUN_W39_GUARD_H
#define DIJUN_W39_GUARD_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W39_PATH_MAX                     512
#define W39_GOLDEN_WINDOW_MS             15000ULL
#define W39_DEFAULT_HB_MAX_AGE_MS        5000ULL
#define W39_DEFAULT_WATCHDOG_TIMEOUT_MS  20000ULL

#define W39_SAFE_FALLBACK_MA             500
#define W39_SAFE_FALLBACK_UA             500000
#define W39_MAX_FASTCHG_MA               16200
#define W39_MAX_FASTCHG_UA               16200000
#define W39_CTRL_LIMIT_FLOOR_500MA       15
#define W39_CTRL_LIMIT_UNTHROTTLED       0

#define W39_TEMP_JEITA_COLD_DC           0     /*  0.0 C */
#define W39_TEMP_JEITA_COLD_RESUME_DC    100   /* 10.0 C */
#define W39_TEMP_THROTTLE_500MA_DC       430   /* 43.0 C */
#define W39_TEMP_THROTTLE_RESUME_DC      405   /* 40.5 C */
#define W39_TEMP_SPIKE_45C_DC            450   /* 45.0 C */
#define W39_TEMP_JEITA_HOT_CUTOFF_DC     480   /* 48.0 C */
#define W39_TEMP_JEITA_HOT_RESUME_DC     400   /* 40.0 C */
#define W39_TEMP_CONN_ANTIBURN_DC        600   /* 60.0 C */
#define W39_TEMP_CONN_RESUME_DC          500   /* 50.0 C */

#define W39_VBAT_OVP_ALARM_MV            4650  /* sc8585 bat-ovp-alarm-threshold */
#define W39_VBAT_OVP_RESUME_MV           4550

#define W39_BYPASS_STOP_SOC              80
#define W39_BYPASS_RESUME_SOC            75
#define W39_REVCHG_MIN_SOC               25

/* Post-Wave 4.8 Charge Rate Tiers (mA battery-side equiv) & Auto-Bypass Scene Bitmask */
#define W39_TIER_30W_MA                  6000
#define W39_TIER_45W_MA                  9000
#define W39_TIER_67W_MA                  13400
#define W39_TIER_90W_MA                  16200

#define W39_BYPASS_SCENE_CAP_REACHED     (1U << 0)
#define W39_BYPASS_SCENE_DP_CONNECTED    (1U << 1)
#define W39_BYPASS_SCENE_USB_DATA_NCM    (1U << 2)
#define W39_BYPASS_SCENE_GAMING_LOAD     (1U << 3)
#define W39_BYPASS_SCENE_DEFAULT_ALL     (W39_BYPASS_SCENE_CAP_REACHED | W39_BYPASS_SCENE_DP_CONNECTED | W39_BYPASS_SCENE_USB_DATA_NCM | W39_BYPASS_SCENE_GAMING_LOAD)

#define W39_SMART_CHG_BYPASS80_ON        0x00500011U
#define W39_SMART_CHG_BYPASS80_OFF       0x00500010U

#define W39_VOTER_GUARD                  "dijun_pd_guard"
#define W39_VOTER_ESCAPE                 "dijun_escape"
#define W39_UDC_NAME                     "e1ac0000.dwc3"
#define W39_XR_USB_FORCE_ROLE_PRIMARY    "/sys/devices/platform/soc/e1ac0000.xr_usb/force_role"
#define W39_XR_USB_FORCE_ROLE_FALLBACK   "/sys/devices/platform/soc/e1890000.xr_usb/force_role"
#define W39_GADGET_BASE_REL              "/config/usb_gadget/dijun"

enum {
    W39_OK                     = 0,
    W39_ERR_ARG                = -22,
    W39_ERR_IO                 = -5,
    W39_ERR_NOENT              = -2,
    W39_ERR_NAMETOOLONG        = -36,
    W39_ERR_UDC_CONFIGURED     = 3,
    W39_ERR_KILLSWITCH_ACTIVE  = 10,
};

typedef enum {
    W39_PORT_PERIPHERAL = 0, /* xr_usb force_role = 2 ("device"), ttyACM0 + hdc locked */
    W39_PORT_DRP        = 1, /* xr_usb force_role = 0 ("none"), dual-role PD negotiation */
    W39_PORT_HOST_OTG   = 2, /* xr_usb force_role = 1 ("host"), USB 3.2 Gen2 10Gbps OTG */
    W39_PORT_PD_FASTCHG = 3, /* xr_usb force_role = 0 ("none"), 90W MIPPS/PPS CP unlocked */
    W39_PORT_DP_ALTMODE = 4, /* xr_usb force_role = 0 ("none"), Type-C DP-1 4K60 active */
} w39_port_mode_t;

typedef enum {
    W39_DECISION_ALLOW_PERIPHERAL          = 0,
    W39_DECISION_ALLOW_SWITCH              = 1,
    W39_DECISION_DENY_KILLSWITCH           = 2,
    W39_DECISION_DENY_GATE1_15S_WINDOW     = 3,
    W39_DECISION_DENY_RESCUE_HOLD          = 4,
    W39_DECISION_DENY_GATE2_WIRELESS_DOWN  = 5,
    W39_DECISION_DENY_GATE2_NO_ENC_PORT    = 6,
    W39_DECISION_DENY_GATE2_HB_STALE_BAD   = 7,
    W39_DECISION_DENY_THERMAL_JEITA        = 8,
} w39_gate_decision_t;

typedef enum {
    W39_FUSE_NONE                         = 0,
    W39_FUSE_ESCAPE_TIMEOUT_20S           = (1U << 0),
    W39_FUSE_TEMP_43C_THROTTLE_500MA      = (1U << 1),
    W39_FUSE_JEITA_CRITICAL_CUTOFF        = (1U << 2),
    W39_FUSE_WIRELESS_FOD_EMERG_STOP      = (1U << 3),
    W39_FUSE_BYPASS80_STOP_CHARGE         = (1U << 4),
    W39_FUSE_REVCHG_INTERLOCK_BLOCKED     = (1U << 5),
    W39_FUSE_RESCUE_WINDOW_PERIPHERAL     = (1U << 6),
    W39_FUSE_AUTO_BYPASS_SCENE            = (1U << 7),
} w39_fuse_bits_t;

typedef enum {
    W39_CHG_POLICY_AUTO      = 0,
    W39_CHG_POLICY_NORMAL    = 1,
    W39_CHG_POLICY_FAST90W   = 2,
    W39_CHG_POLICY_DP_DESK   = 3,
    W39_CHG_POLICY_BYPASS80  = 4,
    W39_CHG_POLICY_DRP_DAILY = 5,
} w39_chg_policy_t;

typedef enum {
    W39_DRP_WLOSS_SAFE_500MA      = 0, /* Graceful degradation: keep DRP force_role=0, clamp 5V/500mA */
    W39_DRP_WLOSS_LOCK_PERIPHERAL = 1, /* Strict fallback: lock xr_usb force_role=2 + 5V/500mA */
} w39_drp_wloss_action_t;

typedef struct {
    bool wlan_up;
    bool wlan_has_ip;
    bool encrypted_port_listening;
    bool hb_present;
    bool hb_mac_valid;
    bool hb_fresh;
    bool escape_online;
    uint16_t matched_port;
    uint64_t hb_mono_ms;
    uint64_t hb_age_ms;
    char cipher[32];
    char lan_ip[64];
} w39_escape_liveness_t;

typedef struct {
    w39_gate_decision_t decision;
    w39_port_mode_t effective_mode;
    int xr_force_role_written; /* 0=none, 1=host, 2=device */
    bool udc_bound;
    bool tty_acm_present;
    bool rescue_hold_latched;
    uint64_t boot_uptime_ms;
    w39_escape_liveness_t liveness;
    int batt_temp_dc;
    int vbat_mv;
} w39_escape_result_t;

typedef struct {
    char sysroot[W39_PATH_MAX];
    char watchdog_path[W39_PATH_MAX];
    w39_chg_policy_t policy;
    int requested_max_ma;
    int revchg_request; /* -1 = file/auto, 0 = off, 1 = request 10W TX */
    uint64_t hb_max_age_ms;
    uint64_t escape_watchdog_timeout_ms;
    bool magic_close_on_shutdown;
    w39_drp_wloss_action_t drp_wireless_loss_action;
    /* Post-Wave 4.8: PPS unlock (smart_fv=0), custom cap 50..100, UI 100% normalize, auto-bypass scenes */
    int custom_cap_pct;        /* 0 -> default 100%, or 50..100 */
    int ui_normalize_cap;      /* -1/0 = auto(1 when custom_cap<100), 1 = force on, 2 = force off */
    int auto_bypass_master;    /* 0 = default ON, 1 = ON, -1 = OFF */
    uint32_t auto_bypass_scenes; /* 0 -> W39_BYPASS_SCENE_DEFAULT_ALL */
    int unlock_smart_fv_zero;  /* 0 = default ON (write smart_fv=0), -1 = leave untouched */
    int power_tier_w;          /* 0 = requested_max_ma, or 30 / 45 / 67 / 90 */
} w39_guard_config_t;

typedef struct {
    uint32_t active_fuses;
    w39_port_mode_t port_mode;
    int xr_force_role; /* 0=none, 1=host, 2=device */
    int eff_iin_ma;
    int eff_ichg_ma;
    int eff_wired_chg_ua;
    int eff_wired_ctrl_lvl;
    int eff_wls_ctrl_lvl;
    int eff_charge_enable;
    int eff_input_suspend;
    int eff_revchg_mode;
    int eff_wls_rx_sleep;
    uint32_t eff_smart_chg_hex;
    int eff_cap_pct;
    int eff_smart_fv_mv;
    int eff_power_tier_w;
    bool eff_ui_normalize;
    bool eff_auto_bypass_active;
    uint32_t active_bypass_scenes;

    int capacity_pct;
    int batt_temp_dc;
    int board_temp_dc;
    int conn_temp_dc;
    int eff_temp_dc;
    int vbat_mv;
    int usb_online;
    int wls_online;
    int dp_connected;
    int fod_detected;

    bool wireless_escape_online;
    uint64_t escape_lost_ms;
    uint64_t fallback_trip_count;
    uint64_t fod_trip_count;
    uint64_t jeita_trip_count;
    uint64_t overtemp_43c_trip_count;
    uint64_t watchdog_pet_count;
    uint32_t card0_fd_violations;
} w39_guard_snapshot_t;

typedef struct {
    pthread_mutex_t lock;
    w39_guard_config_t cfg;
    bool initialized;
    bool thermal_43c_latched;
    bool jeita_cutoff_latched;
    bool fod_fault_latched;
    bool bypass80_paused;
    bool escape_loss_tracking;
    bool escape_wdt_tripped;
    uint64_t escape_lost_since_ms;
    w39_guard_snapshot_t snap;
} w39_guard_ctx_t;

/* Common safe I/O & audit utilities */
bool w39_rel_exists(const char *sysroot, const char *rel);
const char *w39_resolve_xr_force_role_relpath(const char *sysroot);
int w39_read_xr_force_role(const char *sysroot, int *out_role);
int w39_write_xr_force_role(const char *sysroot, int role);
void w39_gadget_probe_links(const char *sysroot, bool *out_has_acm, bool *out_has_ffs);
void w39_gadget_ensure_acm_link(const char *sysroot);
bool w39_is_killswitch_present(const char *sysroot);
bool w39_is_rescue_hold_present(const char *sysroot);
uint64_t w39_now_mono_ms(void);
int w39_read_boot_uptime_ms(const char *sysroot, int64_t override_ms, uint64_t *out_ms);
int w39_join_root(char *out, size_t out_sz, const char *sysroot, const char *rel);
int w39_read_text(const char *path, char *buf, size_t buf_sz, size_t *out_len);
int w39_write_text_direct(const char *path, const char *data, size_t len);
int w39_write_text_atomic(const char *path, const char *data, size_t len);
int w39_read_int_rel(const char *sysroot, const char *rel, int *out_val);
int w39_write_rel_fmt(const char *sysroot, const char *rel, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
uint64_t w39_compute_hb_mac64(const char *boot_nonce, uint64_t hb_mono_ms,
                              const char *cipher, const char *lan_ip);
void w39_json_escape(const char *src, char *dst, size_t dst_sz);
uint32_t w39_count_open_fds(void);
uint32_t w39_audit_card0_fds(void);
const char *w39_port_mode_name(w39_port_mode_t m);
w39_port_mode_t w39_parse_port_mode(const char *s);
const char *w39_decision_name(w39_gate_decision_t d);

/* Component 1: dijun_typec_escape_hatch APIs */
int w39_escape_early_preload_gate(const char *sysroot, int64_t override_uptime_ms,
                                  w39_escape_result_t *out_res);
int w39_escape_enforce_peripheral_lock(const char *sysroot, const char *voter,
                                       bool latch_rescue_hold);
int w39_escape_emit_heartbeat(const char *sysroot, const char *boot_nonce,
                              uint64_t hb_mono_ms, const char *cipher, const char *lan_ip);
int w39_escape_probe_liveness(const char *sysroot, uint64_t now_mono_ms,
                              uint64_t max_hb_age_ms, w39_escape_liveness_t *out_live);
int w39_escape_request_switch(const char *sysroot, w39_port_mode_t target_mode,
                              int64_t override_uptime_ms, uint64_t now_mono_ms,
                              uint64_t max_hb_age_ms, w39_escape_result_t *out_res);

/* Component 2: dijun_pd_jeita_guard APIs */
int w39_guard_init(w39_guard_ctx_t *ctx, const w39_guard_config_t *cfg);
void w39_guard_destroy(w39_guard_ctx_t *ctx);
int w39_guard_step(w39_guard_ctx_t *ctx, int64_t override_uptime_ms, uint64_t now_mono_ms,
                   w39_guard_snapshot_t *out_snap);
int w39_guard_get_snapshot(w39_guard_ctx_t *ctx, w39_guard_snapshot_t *out_snap);
int w39_guard_shutdown(w39_guard_ctx_t *ctx, w39_guard_snapshot_t *out_snap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_W39_GUARD_H */
