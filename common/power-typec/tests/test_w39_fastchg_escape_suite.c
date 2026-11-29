/* SPDX-License-Identifier: Apache-2.0
 * test_w39_fastchg_escape_suite.c - 10-Scenario Fault Injection Unit & Concurrency Suite
 * for dijun_typec_escape_hatch + dijun_pd_jeita_guard (runs under ASan+UBSan+LSan & TSan).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w39_guard.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK_OK(cond, msg)                                                           \
    do {                                                                              \
        if (!(cond)) {                                                                \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));         \
            return 1;                                                                 \
        }                                                                             \
    } while (0)

static int remove_tree_recursive(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        return 0;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path);
    }
    DIR *d = opendir(path);
    if (!d) {
        return -1;
    }
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        char child[W39_PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        (void)remove_tree_recursive(child);
    }
    closedir(d);
    return rmdir(path);
}

static int setup_mock_sysroot(char *out_dir, size_t out_sz)
{
    char tmpl[] = "/tmp/w39_sysroot_XXXXXX";
    char *d = mkdtemp(tmpl);
    if (!d) {
        return -1;
    }
    snprintf(out_dir, out_sz, "%s", d);

    /* Populate baseline XRING O1 + Xiaomi MCA sysfs, ConfigFS & /proc nodes */
    (void)w39_write_rel_fmt(out_dir, "/proc/uptime", "5.00 10.00\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/devices/platform/soc/e1890000.xr_usb/force_role", "2\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/usb_role/e1ac0000.dwc3-role-switch/role", "device\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/typec/port0/data_role", "device\n");
    (void)w39_write_rel_fmt(out_dir, "/config/usb_gadget/dijun/UDC", "e1ac0000.dwc3\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/udc/e1ac0000.dwc3/state", "not attached\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/tty/ttyGS0/dev", "243:0\n");

    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/battery/capacity", "65\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/battery/temp", "310\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/battery/voltage_now", "4150000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/wireless/online", "0\n");

    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone0/type", "charger_therm\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone0/temp", "32000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone1/type", "quiet_therm\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone1/temp", "31500\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone2/type", "conn_therm\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone2/temp", "29000\n");

    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/iin_limit",
                            "charge_guard buck 500\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/ichg_limit",
                            "charge_guard buck 500\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                            "charge_guard buck 1\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/input_suspend",
                            "charge_guard buck 0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                            "500000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit",
                            "15\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit",
                            "15\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode",
                            "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep",
                            "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/smart_charge/smart_chg",
                            "5242896\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/wireless/wireless_master/fod_status",
                            "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/net/wlan0/operstate", "down\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/net/wlan0/carrier", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/proc/net/tcp",
                            "  sl  local_address rem_address   st tx_queue rx_queue\n");
    return 0;
}

static void bring_up_encrypted_wifi_escape(const char *sr, uint64_t now_ms)
{
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "up\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/carrier", "1\n");
    /* 0.0.0.0:22 (00000000:0016) LISTEN (" 0A ") */
    (void)w39_write_rel_fmt(
        sr, "/proc/net/tcp",
        "  sl  local_address rem_address   st tx_queue rx_queue\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000\n");
    /* RFC 5737 TEST-NET-1 documentation address (zero real LAN PII) */
    (void)w39_escape_emit_heartbeat(sr, "boot-nonce-w39", now_ms, "ssh-ed25519", "192.0.2.88");
}

static int read_rel_str(const char *sr, const char *rel, char *buf, size_t sz)
{
    char p[W39_PATH_MAX];
    if (w39_join_root(p, sizeof(p), sr, rel) != W39_OK) return -1;
    return w39_read_text(p, buf, sz, NULL);
}

/* Scenario 1: 15s Golden Rescue Window hard-locks peripheral & latches maintenance hold */
static int test_s01_golden_15s_window_intercept(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s01");
    bring_up_encrypted_wifi_escape(sr, 10000ULL);

    w39_escape_result_t res;
    /* At 3.2s and 14.999s, even with Wi-Fi escape UP, switching out of peripheral MUST fail! */
    int rc = w39_escape_request_switch(sr, W39_PORT_HOST_OTG, 3200, 10000ULL, 5000ULL, &res);
    CHECK_OK(rc == -EBUSY, "3.2s host switch must return -EBUSY");
    CHECK_OK(res.decision == W39_DECISION_DENY_GATE1_15S_WINDOW, "3.2s decision Gate1");
    CHECK_OK(res.xr_force_role_written == 2, "3.2s force_role locked to 2 (device)");

    rc = w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 14999, 10200ULL, 5000ULL, &res);
    CHECK_OK(rc == -EBUSY && res.decision == W39_DECISION_DENY_GATE1_15S_WINDOW, "14.999s still locked");

    /* Operator presses maintenance shell hold during 15s window -> stays locked even at 30s! */
    (void)w39_write_rel_fmt(sr, "/data/local/tmp/.typec_rescue_hold", "1\n");
    rc = w39_escape_request_switch(sr, W39_PORT_DRP, 30000, 11000ULL, 5000ULL, &res);
    CHECK_OK(rc == -EBUSY && res.decision == W39_DECISION_DENY_RESCUE_HOLD, "rescue hold blocks switch at 30s");

    (void)remove_tree_recursive(sr);
    printf("  [PASS] S01_GOLDEN_15S_WINDOW_INTERCEPT\n");
    return 0;
}

/* Scenario 2: Gate 2 pre-switch encrypted Wi-Fi escape hatch validation (reject & allow) */
static int test_s02_pre_switch_wifi_escape_gate(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s02");

    w39_escape_result_t res;
    /* 1) wlan0 down -> reject */
    int rc = w39_escape_request_switch(sr, W39_PORT_HOST_OTG, 18000, 20000ULL, 5000ULL, &res);
    CHECK_OK(rc == -ENETUNREACH && res.decision == W39_DECISION_DENY_GATE2_WIRELESS_DOWN, "wlan0 down rejected");

    /* 2) wlan0 up + IP, but loopback-only listener -> reject */
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "up\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/carrier", "1\n");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/escape_hatch/wlan0.addr", "192.0.2.88\n");
    (void)w39_write_rel_fmt(
        sr, "/proc/net/tcp",
        "  sl  local_address rem_address   st tx_queue rx_queue\n"
        "   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000\n");
    rc = w39_escape_request_switch(sr, W39_PORT_HOST_OTG, 18000, 20000ULL, 5000ULL, &res);
    CHECK_OK(rc == -ENETUNREACH && res.decision == W39_DECISION_DENY_GATE2_NO_ENC_PORT, "loopback ssh rejected");

    /* 3) LAN SSH port listening, but stale heartbeat (age = 9000ms > 5000ms) -> reject */
    bring_up_encrypted_wifi_escape(sr, 11000ULL);
    rc = w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 18000, 20000ULL, 5000ULL, &res);
    CHECK_OK(rc == -ETIMEDOUT && res.decision == W39_DECISION_DENY_GATE2_HB_STALE_BAD, "stale hb rejected");

    /* 4) Tampered heartbeat MAC -> reject */
    (void)w39_write_rel_fmt(
        sr, "/data/vendor/dijun/escape_hatch/heartbeat.json",
        "{\"encrypted\":1,\"hb_mono_ms\":19800,\"cipher\":\"ssh-ed25519\","
        "\"lan_ip\":\"192.0.2.88\",\"mac_hex\":\"deadbeefcafebabe\"}\n");
    rc = w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 18000, 20000ULL, 5000ULL, &res);
    CHECK_OK(rc == -ETIMEDOUT && !res.liveness.hb_mac_valid, "forged mac rejected");

    /* 5) Fresh authenticated encrypted heartbeat -> ALLOW switch to 90W PD fastchg & OTG host! */
    bring_up_encrypted_wifi_escape(sr, 19800ULL);
    rc = w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 18000, 20000ULL, 5000ULL, &res);
    CHECK_OK(rc == W39_OK && res.decision == W39_DECISION_ALLOW_SWITCH, "fresh escape allows pd_fastchg");
    CHECK_OK(res.xr_force_role_written == 0, "pd_fastchg sets force_role=0 (DRP)");

    rc = w39_escape_request_switch(sr, W39_PORT_HOST_OTG, 18500, 20200ULL, 5000ULL, &res);
    CHECK_OK(rc == W39_OK && res.xr_force_role_written == 1, "host OTG sets force_role=1 (host)");

    (void)remove_tree_recursive(sr);
    printf("  [PASS] S02_PRE_SWITCH_WIFI_ESCAPE_REJECT_AND_ALLOW\n");
    return 0;
}

/* Scenario 3: Wireless escape loss > 20s triggers 500mA cutoff + DWC3 peripheral fallback */
static int test_s03_escape_loss_20s_auto_fallback(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s03");
    bring_up_encrypted_wifi_escape(sr, 30000ULL);
    (void)w39_write_rel_fmt(sr, "/config/usb_gadget/dijun/UDC", "\n");

    w39_escape_result_t eres;
    CHECK_OK(w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 25000, 30000ULL, 5000ULL, &eres) == W39_OK,
             "enter pd_fastchg");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_FAST90W;
    cfg.requested_max_ma = 16200;
    cfg.revchg_request = -1;
    cfg.hb_max_age_ms = 5000ULL;
    cfg.escape_watchdog_timeout_ms = 20000ULL;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "guard init");

    w39_guard_snapshot_t snap;
    CHECK_OK(w39_guard_step(&ctx, 26000, 31000ULL, &snap) == W39_OK, "step online");
    CHECK_OK(snap.eff_ichg_ma == 16200 && snap.xr_force_role == 0, "90W active while escape online");

    /* Drop Wi-Fi link at t=32,000ms */
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "down\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 32000ULL, &snap) == W39_OK, "step loss start t=32s");
    CHECK_OK(snap.xr_force_role == 0, "grace period start");

    /* At t=51,500ms (lost 19.5s <= 20.0s), still inside 20s grace */
    CHECK_OK(w39_guard_step(&ctx, 46500, 51500ULL, &snap) == W39_OK, "step lost 19.5s");
    CHECK_OK((snap.active_fuses & W39_FUSE_ESCAPE_TIMEOUT_20S) == 0, "not tripped at 19.5s");

    /* At t=52,100ms (lost 20.1s > 20.0s), Gate 3 watchdog trips! */
    CHECK_OK(w39_guard_step(&ctx, 47100, 52100ULL, &snap) == W39_OK, "step lost 20.1s");
    CHECK_OK((snap.active_fuses & W39_FUSE_ESCAPE_TIMEOUT_20S) != 0, "20s escape fuse tripped");
    CHECK_OK(snap.eff_iin_ma == 500 && snap.eff_ichg_ma == 500 && snap.eff_wired_chg_ua == 500000,
             "sc8585 throttled to 5V/500mA");
    CHECK_OK(snap.xr_force_role == 2 && snap.port_mode == W39_PORT_PERIPHERAL,
             "DWC3 switched back to peripheral");

    char udc_buf[64] = {0};
    CHECK_OK(read_rel_str(sr, "/config/usb_gadget/dijun/UDC", udc_buf, sizeof(udc_buf)) == W39_OK &&
             strcmp(udc_buf, "e1ac0000.dwc3") == 0, "ConfigFS UDC rebound for ttyACM0/hdc");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S03_ESCAPE_LOSS_20S_AUTO_FALLBACK\n");
    return 0;
}

/* Scenario 4: High temp 45.0C spike & 43.0C threshold -> instant 0-delay drop to 500mA + peripheral */
static int test_s04_overtemp_45c_instant_500ma(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s04");
    bring_up_encrypted_wifi_escape(sr, 40000ULL);
    (void)w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 25000, 40000ULL, 5000ULL, NULL);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_FAST90W;
    cfg.requested_max_ma = 16200;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s04");

    w39_guard_snapshot_t snap;
    CHECK_OK(w39_guard_step(&ctx, 26000, 40500ULL, &snap) == W39_OK && snap.eff_ichg_ma == 16200, "90W baseline");

    /* Inject sudden 45.0C (450 dC) spike */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "450\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 41000ULL, &snap) == W39_OK, "step 45C");
    CHECK_OK((snap.active_fuses & W39_FUSE_TEMP_43C_THROTTLE_500MA) != 0, "43C/45C fuse active");
    CHECK_OK(snap.eff_iin_ma == 500 && snap.eff_ichg_ma == 500 && snap.eff_wired_chg_ua == 500000 &&
             snap.eff_wired_ctrl_lvl == 15, "instant 500mA drop on 45C");
    CHECK_OK(snap.xr_force_role == 2 && snap.port_mode == W39_PORT_PERIPHERAL, "45C restores peripheral USB");

    char iin_buf[64] = {0};
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit", iin_buf, sizeof(iin_buf)) == W39_OK &&
             strcmp(iin_buf, "dijun_pd_guard buck 500") == 0, "voter string verified (no shell/mtbf)");

    /* Hysteresis check: at 41.5C still throttled; at 39.5C clears latch */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "415\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 41500ULL, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_TEMP_43C_THROTTLE_500MA) != 0, "41.5C holds hysteresis");

    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "395\n");
    CHECK_OK(w39_guard_step(&ctx, 29000, 42000ULL, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_TEMP_43C_THROTTLE_500MA) == 0, "39.5C clears 43C latch");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S04_OVERTEMP_45C_INSTANT_500MA_AND_PERIPHERAL\n");
    return 0;
}

/* Scenario 5: JEITA extreme hot (>=48C), extreme cold (<=0C), and OVP (>=4650mV) cutoff */
static int test_s05_jeita_extreme_cutoff_and_recovery(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s05");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_NORMAL;
    cfg.requested_max_ma = 2000;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s05");
    w39_guard_snapshot_t snap;

    /* 1) 48.5C JEITA hot cutoff */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "485\n");
    CHECK_OK(w39_guard_step(&ctx, 25000, 50000ULL, &snap) == W39_OK, "step 48.5C");
    CHECK_OK((snap.active_fuses & W39_FUSE_JEITA_CRITICAL_CUTOFF) != 0, "JEITA hot fuse");
    CHECK_OK(snap.eff_charge_enable == 0 && snap.eff_input_suspend == 1, "charge_enable=0 & input_suspend=1");

    /* Recover at 39.0C */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "390\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 51000ULL, &snap) == W39_OK && snap.eff_charge_enable == 1, "recover 39C");

    /* 2) -2.0C JEITA sub-zero cold cutoff */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "-20\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 52000ULL, &snap) == W39_OK && snap.eff_charge_enable == 0, "-2C cutoff");

    /* Recover at 12.0C */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "120\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 53000ULL, &snap) == W39_OK && snap.eff_charge_enable == 1, "12C recover");

    /* 3) Battery OVP alarm 4660mV cutoff */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4660000\n");
    CHECK_OK(w39_guard_step(&ctx, 29000, 54000ULL, &snap) == W39_OK && snap.eff_charge_enable == 0, "4660mV OVP cutoff");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S05_JEITA_EXTREME_COLD_HOT_OVP_CUTOFF\n");
    return 0;
}

/* Scenario 6: nu1652 Wireless FOD foreign metal object emergency stop */
static int test_s06_wireless_fod_emergency_stop(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s06");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "70\n");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_NORMAL;
    cfg.requested_max_ma = 2000;
    cfg.revchg_request = 1; /* Request 10W wireless reverse TX */

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s06");
    w39_guard_snapshot_t snap;

    CHECK_OK(w39_guard_step(&ctx, 25000, 60000ULL, &snap) == W39_OK, "revchg normal start");
    CHECK_OK(snap.eff_revchg_mode == 1 && snap.eff_wls_rx_sleep == 0, "10W revchg enabled cleanly");

    /* Inject nu1652 FOD foreign object event! */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/wireless/wireless_master/fod_status", "1\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 61000ULL, &snap) == W39_OK, "step FOD fault");
    CHECK_OK((snap.active_fuses & W39_FUSE_WIRELESS_FOD_EMERG_STOP) != 0, "FOD fuse tripped");
    CHECK_OK(snap.eff_revchg_mode == 0 && snap.eff_wls_rx_sleep == 1 && snap.eff_wls_ctrl_lvl == 15,
             "instant reverse TX shutoff + RX sleep + wls_ctrl_limit=15");

    /* FOD stays latched while pad/coil still reports online=1 even if fod_status momentarily clears */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/wireless/wireless_master/fod_status", "0\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 62000ULL, &snap) == W39_OK && snap.eff_revchg_mode == 0,
             "FOD stays latched while wireless pad still present");

    /* Pad/foreign object physically removed (wireless/online = 0) -> FOD latch clears */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 63000ULL, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_WIRELESS_FOD_EMERG_STOP) == 0 && snap.eff_revchg_mode == 1,
             "FOD clears after pad removal");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S06_WIRELESS_FOD_EMERGENCY_STOP_REVCHG_AND_RX\n");
    return 0;
}

/* Scenario 7: 10W Wireless Reverse Charge safety interlocks (SOC < 25%, USB online, temp >= 43C) */
static int test_s07_revchg_interlocks(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s07");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_NORMAL;
    cfg.requested_max_ma = 1000;
    cfg.revchg_request = 1;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s07");
    w39_guard_snapshot_t snap;

    /* 1) USB online == 1 -> reverse charge blocked */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "80\n");
    CHECK_OK(w39_guard_step(&ctx, 25000, 70000ULL, &snap) == W39_OK &&
             snap.eff_revchg_mode == 0 && (snap.active_fuses & W39_FUSE_REVCHG_INTERLOCK_BLOCKED) != 0,
             "revchg blocked when USB online");

    /* 2) USB unplugged, but SOC = 22% (< 25%) -> reverse charge blocked */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "22\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 71000ULL, &snap) == W39_OK && snap.eff_revchg_mode == 0,
             "revchg blocked when SOC < 25%");

    /* 3) SOC = 60%, USB = 0 -> reverse charge allowed! */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "60\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 72000ULL, &snap) == W39_OK && snap.eff_revchg_mode == 1,
             "revchg allowed when SOC=60% & USB=0");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S07_REVCHG_LOW_SOC_AND_USB_INTERLOCKS\n");
    return 0;
}

/* Scenario 8: DP-1 4K60 80% Bypass Stop-Charge Interlock (75%..80% hysteresis, VBUS stays active) */
static int test_s08_bypass80_dp_interlock(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s08");
    bring_up_encrypted_wifi_escape(sr, 80000ULL);
    (void)w39_write_rel_fmt(sr, "/sys/class/drm/card0-DP-1/status", "connected\n");
    (void)w39_escape_request_switch(sr, W39_PORT_DP_ALTMODE, 25000, 80000ULL, 5000ULL, NULL);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_AUTO;
    cfg.requested_max_ma = 3000;
    cfg.revchg_request = 0;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s08");
    w39_guard_snapshot_t snap;

    /* At SOC=78%, still charging toward 80% */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "78\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 81000ULL, &snap) == W39_OK &&
             snap.dp_connected == 1 && snap.eff_charge_enable == 1 &&
             snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_ON, "78% charging with smart_chg armed");

    /* Reach SOC=80% -> stop cell charging (charge_enable=0), keep VBUS board power (input_suspend=0)! */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "80\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 82000ULL, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 0 &&
             (snap.active_fuses & W39_FUSE_BYPASS80_STOP_CHARGE) != 0,
             "80% bypass pauses cell charge while keeping VBUS active");

    /* At SOC=76% (inside 75..79% hysteresis band) -> stays paused */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "76\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 83000ULL, &snap) == W39_OK && snap.eff_charge_enable == 0,
             "76% holds bypass pause");

    /* At SOC=74% (<75%) -> resumes charging */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "74\n");
    CHECK_OK(w39_guard_step(&ctx, 29000, 84000ULL, &snap) == W39_OK && snap.eff_charge_enable == 1,
             "74% resumes charging");

    CHECK_OK(snap.card0_fd_violations == 0, "zero /dev/dri/card0 FDs opened");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S08_BYPASS_80_PERCENT_STOP_CHARGE_DP_INTERLOCK\n");
    return 0;
}

/* Scenario 9: Early initramfs preload UDC=="configured" refusal & kill-switch bypass */
static int test_s09_early_preload_udc_and_killswitch(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s09");

    /* 1) Clean pre-Gadget initramfs (UDC="not attached") -> allowed & locks peripheral */
    w39_escape_result_t res;
    int rc = w39_escape_early_preload_gate(sr, 1200, &res);
    CHECK_OK(rc == W39_OK && res.xr_force_role_written == 2, "pre-Gadget early gate PASS");

    /* 2) UDC already "configured" -> MUST refuse with W39_ERR_UDC_CONFIGURED (3) */
    (void)w39_write_rel_fmt(sr, "/sys/class/udc/e1ac0000.dwc3/state", "configured\n");
    rc = w39_escape_early_preload_gate(sr, 35000, &res);
    CHECK_OK(rc == W39_ERR_UDC_CONFIGURED, "late PD preload refused when UDC configured");

    /* 3) Kill-switch present -> returns W39_ERR_KILLSWITCH_ACTIVE (10) & locks peripheral */
    (void)w39_write_rel_fmt(sr, "/data/vendor/disable_w39_fastchg_otg", "1\n");
    rc = w39_escape_early_preload_gate(sr, 1500, &res);
    CHECK_OK(rc == W39_ERR_KILLSWITCH_ACTIVE && res.decision == W39_DECISION_DENY_KILLSWITCH,
             "kill-switch safely bypasses preload");

    (void)remove_tree_recursive(sr);
    printf("  [PASS] S09_EARLY_PRELOAD_UDC_CONFIGURED_AND_KILLSWITCH\n");
    return 0;
}

/* Scenario 10: 4-thread TSan concurrency storm + hardware watchdog keepalive + Magic Close + FD leak check */
typedef struct {
    w39_guard_ctx_t *ctx;
    const char *sr;
    int loops;
} tsan_arg_t;

static void *tsan_worker_guard_steps(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < a->loops; ++i) {
        w39_guard_snapshot_t s;
        (void)w39_guard_step(a->ctx, 25000 + i * 100, 100000ULL + (uint64_t)i * 250ULL, &s);
    }
    return NULL;
}

static void *tsan_worker_sensor_mutations(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < a->loops; ++i) {
        int temp = (i % 5 == 0) ? 455 : 325;
        int cap = 72 + (i % 12);
        (void)w39_write_rel_fmt(a->sr, "/sys/class/power_supply/battery/temp", "%d\n", temp);
        (void)w39_write_rel_fmt(a->sr, "/sys/class/power_supply/battery/capacity", "%d\n", cap);
    }
    return NULL;
}

static void *tsan_worker_escape_heartbeats(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < a->loops; ++i) {
        uint64_t t = 100000ULL + (uint64_t)i * 250ULL;
        (void)w39_escape_emit_heartbeat(a->sr, "tsan-nonce", t, "chacha20-poly1305", "192.0.2.99");
        w39_escape_result_t r;
        (void)w39_escape_request_switch(a->sr, (i % 2 == 0) ? W39_PORT_PD_FASTCHG : W39_PORT_DRP,
                                        25000 + i * 100, t, 5000ULL, &r);
    }
    return NULL;
}

static void *tsan_worker_snapshot_readers(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < a->loops; ++i) {
        w39_guard_snapshot_t s;
        (void)w39_guard_get_snapshot(a->ctx, &s);
    }
    return NULL;
}

static int test_s10_concurrent_tsan_storm_and_watchdog(void)
{
    uint32_t fds_before = w39_count_open_fds();
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s10");
    bring_up_encrypted_wifi_escape(sr, 100000ULL);

    char wdt_file[W39_PATH_MAX];
    snprintf(wdt_file, sizeof(wdt_file), "%s/dev/watchdog0", sr);
    (void)w39_write_text_direct(wdt_file, "0", 1);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    snprintf(cfg.watchdog_path, sizeof(cfg.watchdog_path), "%s", wdt_file);
    cfg.policy = W39_CHG_POLICY_FAST90W;
    cfg.requested_max_ma = 12000;
    cfg.revchg_request = 0;
    cfg.magic_close_on_shutdown = true;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s10");

    tsan_arg_t arg = { .ctx = &ctx, .sr = sr, .loops = 60 };
    pthread_t th[4];
    CHECK_OK(pthread_create(&th[0], NULL, tsan_worker_guard_steps, &arg) == 0, "th0");
    CHECK_OK(pthread_create(&th[1], NULL, tsan_worker_sensor_mutations, &arg) == 0, "th1");
    CHECK_OK(pthread_create(&th[2], NULL, tsan_worker_escape_heartbeats, &arg) == 0, "th2");
    CHECK_OK(pthread_create(&th[3], NULL, tsan_worker_snapshot_readers, &arg) == 0, "th3");

    for (int i = 0; i < 4; ++i) {
        CHECK_OK(pthread_join(th[i], NULL) == 0, "join");
    }

    w39_guard_snapshot_t final_snap;
    CHECK_OK(w39_guard_shutdown(&ctx, &final_snap) == W39_OK, "graceful shutdown");
    CHECK_OK(final_snap.watchdog_pet_count >= 60, "watchdog petted on every step");
    CHECK_OK(final_snap.xr_force_role == 2 && final_snap.eff_ichg_ma == 500,
             "shutdown restored 5V/500mA + peripheral");
    CHECK_OK(final_snap.card0_fd_violations == 0 && w39_audit_card0_fds() == 0, "card0_fds == 0");

    char wdt_val[16] = {0};
    CHECK_OK(w39_read_text(wdt_file, wdt_val, sizeof(wdt_val), NULL) == W39_OK &&
             strcmp(wdt_val, "V") == 0, "watchdog Magic Close 'V' written on clean shutdown");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);

    uint32_t fds_after = w39_count_open_fds();
    CHECK_OK(fds_before == fds_after, "zero FD leaks across 4-thread storm");
    printf("  [PASS] S10_CONCURRENT_TSAN_STORM_AND_WATCHDOG_FAILSAFE (fds=%u->%u, fd_delta=0, card0_fds=0)\n",
           fds_before, fds_after);
    return 0;
}

static int assert_voter_clean(const char *sr, const char *rel)
{
    char p[W39_PATH_MAX];
    char buf[128] = {0};
    CHECK_OK(w39_join_root(p, sizeof(p), sr, rel) == W39_OK, "join voter rel");
    CHECK_OK(w39_read_text(p, buf, sizeof(buf), NULL) == W39_OK, "read voter rel");
    CHECK_OK(strstr(buf, "shell") == NULL && strstr(buf, "mtbf") == NULL && strstr(buf, "MTBF") == NULL,
             "voter must never contain shell/mtbf");
    CHECK_OK(strncmp(buf, "dijun_pd_guard ", 15) == 0 || strncmp(buf, "dijun_escape ", 13) == 0,
             "voter must strictly be dijun_pd_guard or dijun_escape");
    return 0;
}

/* Scenario 11: Dual-path e1ac0000.xr_usb preference + e1890000 fallback + ConfigFS acm.usb0/ffs.dijunhdc & f1/f2 */
static int test_s11_xr_usb_dual_probe_and_gadget_links(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s11");
    bring_up_encrypted_wifi_escape(sr, 50000ULL);

    /* 1) Both e1ac0000 and e1890000 present -> MUST write ONLY e1ac0000 and leave e1890000 untouched */
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "2\n");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_FALLBACK, "9\n");

    char p_fn_acm[W39_PATH_MAX], p_fn_ffs[W39_PATH_MAX], p_cfg[W39_PATH_MAX];
    char p_ln_acm[W39_PATH_MAX], p_ln_ffs[W39_PATH_MAX];
    (void)w39_join_root(p_fn_acm, sizeof(p_fn_acm), sr, "/config/usb_gadget/dijun/functions/acm.usb0/port_num");
    (void)w39_join_root(p_fn_ffs, sizeof(p_fn_ffs), sr, "/config/usb_gadget/dijun/functions/ffs.dijunhdc/ready");
    (void)w39_write_text_atomic(p_fn_acm, "0\n", 2);
    (void)w39_write_text_atomic(p_fn_ffs, "1\n", 2);
    (void)w39_join_root(p_cfg, sizeof(p_cfg), sr, "/config/usb_gadget/dijun/configs/b.1/MaxPower");
    (void)w39_write_text_atomic(p_cfg, "500\n", 4);

    /* Case A: empty configs/b.1 -> enforce_peripheral_lock auto-links acm.usb0 and updates e1ac0000 */
    CHECK_OK(w39_escape_enforce_peripheral_lock(sr, W39_VOTER_ESCAPE, false) == W39_OK, "lock with primary path");
    bool has_acm = false, has_ffs = false;
    w39_gadget_probe_links(sr, &has_acm, &has_ffs);
    CHECK_OK(has_acm && !has_ffs, "auto-created acm.usb0 symlink when missing");

    /* Link ffs.dijunhdc as on live device */
    (void)w39_join_root(p_fn_ffs, sizeof(p_fn_ffs), sr, "/config/usb_gadget/dijun/functions/ffs.dijunhdc");
    (void)w39_join_root(p_ln_ffs, sizeof(p_ln_ffs), sr, "/config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc");
    CHECK_OK(symlink(p_fn_ffs, p_ln_ffs) == 0, "symlink ffs.dijunhdc");
    w39_gadget_probe_links(sr, &has_acm, &has_ffs);
    CHECK_OK(has_acm && has_ffs, "detected live acm.usb0 + ffs.dijunhdc");

    w39_escape_result_t eres;
    CHECK_OK(w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 20000, 50000ULL, 5000ULL, &eres) == W39_OK,
             "switch fastchg on e1ac0000");

    char p_pri[W39_PATH_MAX], p_fb[W39_PATH_MAX], v_pri[32] = {0}, v_fb[32] = {0};
    (void)w39_join_root(p_pri, sizeof(p_pri), sr, W39_XR_USB_FORCE_ROLE_PRIMARY);
    (void)w39_join_root(p_fb, sizeof(p_fb), sr, W39_XR_USB_FORCE_ROLE_FALLBACK);
    CHECK_OK(w39_read_text(p_pri, v_pri, sizeof(v_pri), NULL) == W39_OK && strcmp(v_pri, "0") == 0,
             "e1ac0000.xr_usb/force_role written 0");
    CHECK_OK(w39_read_text(p_fb, v_fb, sizeof(v_fb), NULL) == W39_OK && strcmp(v_fb, "9") == 0,
             "e1890000.xr_usb/force_role untouched when e1ac0000 exists");

    /* Case B: legacy f1 + f2 links -> preserved without creating duplicate acm.usb0 */
    (void)w39_join_root(p_ln_acm, sizeof(p_ln_acm), sr, "/config/usb_gadget/dijun/configs/b.1/acm.usb0");
    (void)unlink(p_ln_acm);
    (void)unlink(p_ln_ffs);
    char p_f1[W39_PATH_MAX], p_f2[W39_PATH_MAX];
    (void)w39_join_root(p_fn_acm, sizeof(p_fn_acm), sr, "/config/usb_gadget/dijun/functions/acm.usb0");
    (void)w39_join_root(p_f1, sizeof(p_f1), sr, "/config/usb_gadget/dijun/configs/b.1/f1");
    (void)w39_join_root(p_f2, sizeof(p_f2), sr, "/config/usb_gadget/dijun/configs/b.1/f2");
    CHECK_OK(symlink(p_fn_acm, p_f1) == 0 && symlink(p_fn_ffs, p_f2) == 0, "symlink f1+f2");
    CHECK_OK(w39_escape_enforce_peripheral_lock(sr, W39_VOTER_ESCAPE, false) == W39_OK, "lock with f1+f2");
    w39_gadget_probe_links(sr, &has_acm, &has_ffs);
    CHECK_OK(has_acm && has_ffs && !w39_rel_exists(sr, "/config/usb_gadget/dijun/configs/b.1/acm.usb0"),
             "f1+f2 honored without duplicate acm.usb0");

    /* 2) Remove e1ac0000 -> fallback cleanly reads/writes e1890000 */
    (void)unlink(p_pri);
    CHECK_OK(w39_escape_enforce_peripheral_lock(sr, W39_VOTER_ESCAPE, false) == W39_OK, "lock fallback");
    CHECK_OK(w39_read_text(p_fb, v_fb, sizeof(v_fb), NULL) == W39_OK && strcmp(v_fb, "2") == 0,
             "fallback e1890000 written 2 when e1ac0000 missing");

    (void)remove_tree_recursive(sr);
    printf("  [PASS] S11_XR_USB_E1AC0000_DUAL_PROBE_AND_GADGET_LINKS\n");
    return 0;
}

/* Scenario 12: --mode drp-daily full lifecycle, faults, graceful wireless-loss & strict option */
static int test_s12_drp_daily_lifecycle_and_safety(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s12");
    /* Use ONLY live e1ac0000 path to ensure zero dependency on e1890000 */
    char p_fb[W39_PATH_MAX];
    (void)w39_join_root(p_fb, sizeof(p_fb), sr, W39_XR_USB_FORCE_ROLE_FALLBACK);
    (void)unlink(p_fb);
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "2\n");
    bring_up_encrypted_wifi_escape(sr, 100000ULL);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = 12000;
    cfg.revchg_request = -1;
    cfg.hb_max_age_ms = 5000ULL;
    cfg.escape_watchdog_timeout_ms = 20000ULL;
    cfg.drp_wireless_loss_action = W39_DRP_WLOSS_SAFE_500MA;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init drp-daily");
    w39_guard_snapshot_t snap;

    /* 1) Inside 15s golden window -> force_role=2 + 500mA */
    CHECK_OK(w39_guard_step(&ctx, 10000, 100000ULL, &snap) == W39_OK, "drp-daily 10s");
    CHECK_OK(snap.xr_force_role == 2 && snap.eff_ichg_ma == 500 &&
             (snap.active_fuses & W39_FUSE_RESCUE_WINDOW_PERIPHERAL) != 0,
             "drp-daily <15s locks force_role=2 & 500mA");

    /* 2) Past 15s + killswitch present -> stays force_role=2 & 500mA */
    (void)w39_write_rel_fmt(sr, "/data/vendor/disable_w39_fastchg_otg", "1\n");
    CHECK_OK(w39_guard_step(&ctx, 20000, 100500ULL, &snap) == W39_OK, "drp-daily killswitch");
    CHECK_OK(snap.xr_force_role == 2 && snap.eff_ichg_ma == 500, "killswitch blocks drp release");
    char p_ks[W39_PATH_MAX];
    (void)w39_join_root(p_ks, sizeof(p_ks), sr, "/data/vendor/disable_w39_fastchg_otg");
    (void)unlink(p_ks);

    /* 3) Past 15s + clean + no killswitch -> auto-releases e1ac0000 force_role=0 DRP & 12000mA */
    CHECK_OK(w39_guard_step(&ctx, 21000, 101000ULL, &snap) == W39_OK, "drp-daily release");
    int hw_role = -1;
    CHECK_OK(snap.xr_force_role == 0 && snap.port_mode == W39_PORT_DRP &&
             snap.eff_ichg_ma == 12000 && w39_read_xr_force_role(sr, &hw_role) == W39_OK && hw_role == 0,
             "drp-daily releases force_role=0 on e1ac0000");
    CHECK_OK(assert_voter_clean(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit") == 0, "voter iin");
    CHECK_OK(assert_voter_clean(sr, "/sys/class/xm_power/charger/charge_interface/ichg_limit") == 0, "voter ichg");

    /* 4) 43.0C instant 500mA drop -> recovers <=40.5C back to force_role=0 */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "430\n");
    CHECK_OK(w39_guard_step(&ctx, 22000, 101500ULL, &snap) == W39_OK &&
             snap.eff_ichg_ma == 500 && snap.xr_force_role == 2 &&
             (snap.active_fuses & W39_FUSE_TEMP_43C_THROTTLE_500MA) != 0,
             "drp-daily 43.0C instant 500mA drop");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "395\n");
    CHECK_OK(w39_guard_step(&ctx, 23000, 102000ULL, &snap) == W39_OK &&
             snap.xr_force_role == 0 && snap.eff_ichg_ma == 12000,
             "drp-daily thermal recovery restores DRP");

    /* 5) JEITA 0C / 48C / 4650mV / conn 60C hard cutoff */
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone2/temp", "60500\n");
    CHECK_OK(w39_guard_step(&ctx, 24000, 102500ULL, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 1 && snap.xr_force_role == 2,
             "drp-daily conn 60C hard cutoff");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone2/temp", "32000\n");
    CHECK_OK(w39_guard_step(&ctx, 25000, 103000ULL, &snap) == W39_OK && snap.eff_charge_enable == 1,
             "drp-daily conn recovery");

    /* 6) nu1652 FOD emergency stop */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/wireless/wireless_master/fod_status", "1\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 103500ULL, &snap) == W39_OK &&
             snap.eff_wls_rx_sleep == 1 && snap.eff_wls_ctrl_lvl == 15 &&
             (snap.active_fuses & W39_FUSE_WIRELESS_FOD_EMERG_STOP) != 0,
             "drp-daily nu1652 FOD emergency stop");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/wireless/wireless_master/fod_status", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 104000ULL, &snap) == W39_OK, "clear FOD");

    /* 7) DP-1 80% bypass stop-charge */
    (void)w39_write_rel_fmt(sr, "/sys/class/drm/card0-DP-1/status", "connected\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "82\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 104500ULL, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 0 &&
             snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_ON,
             "drp-daily DP-1 80% bypass stop-charge");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "65\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/drm/card0-DP-1/status", "disconnected\n");

    /* 8) Wireless escape loss > 20s in drp-daily: default graceful safe500 keeps force_role=0 + 500mA */
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "down\n");
    CHECK_OK(w39_guard_step(&ctx, 29000, 105000ULL, &snap) == W39_OK && snap.eff_ichg_ma == 12000,
             "drp-daily wireless loss grace start");
    CHECK_OK(w39_guard_step(&ctx, 50000, 126000ULL, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_ESCAPE_TIMEOUT_20S) != 0 &&
             snap.eff_ichg_ma == 500 && snap.eff_wired_ctrl_lvl == 15 && snap.xr_force_role == 0,
             "drp-daily safe500 clamps 500mA while preserving DRP");
    /* Recover wireless escape -> restores 12000mA */
    bring_up_encrypted_wifi_escape(sr, 126500ULL);
    CHECK_OK(w39_guard_step(&ctx, 51000, 127000ULL, &snap) == W39_OK &&
             snap.eff_ichg_ma == 12000 && snap.xr_force_role == 0,
             "drp-daily wireless return restores full rate");
    w39_guard_destroy(&ctx);

    /* 9) Strict option W39_DRP_WLOSS_LOCK_PERIPHERAL -> locks force_role=2 + 500mA on >20s loss */
    cfg.drp_wireless_loss_action = W39_DRP_WLOSS_LOCK_PERIPHERAL;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init drp-daily strict");
    CHECK_OK(w39_guard_step(&ctx, 52000, 127500ULL, &snap) == W39_OK && snap.xr_force_role == 0,
             "strict drp-daily releases DRP");
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "down\n");
    CHECK_OK(w39_guard_step(&ctx, 53000, 128000ULL, &snap) == W39_OK, "strict loss start");
    CHECK_OK(w39_guard_step(&ctx, 74000, 149000ULL, &snap) == W39_OK &&
             snap.xr_force_role == 2 && snap.eff_ichg_ma == 500,
             "strict drp-daily locks force_role=2 + 500mA after 20s");
    CHECK_OK(snap.card0_fd_violations == 0 && w39_audit_card0_fds() == 0, "card0_fds == 0");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S12_DRP_DAILY_LIFECYCLE_AND_SAFETY\n");
    return 0;
}

int main(void)
{
    printf("=== Running Wave 4.4 W39 12-Scenario Fault-Injection Suite ===\n");
    if (test_s01_golden_15s_window_intercept() != 0) return 1;
    if (test_s02_pre_switch_wifi_escape_gate() != 0) return 1;
    if (test_s03_escape_loss_20s_auto_fallback() != 0) return 1;
    if (test_s04_overtemp_45c_instant_500ma() != 0) return 1;
    if (test_s05_jeita_extreme_cutoff_and_recovery() != 0) return 1;
    if (test_s06_wireless_fod_emergency_stop() != 0) return 1;
    if (test_s07_revchg_interlocks() != 0) return 1;
    if (test_s08_bypass80_dp_interlock() != 0) return 1;
    if (test_s09_early_preload_udc_and_killswitch() != 0) return 1;
    if (test_s10_concurrent_tsan_storm_and_watchdog() != 0) return 1;
    if (test_s11_xr_usb_dual_probe_and_gadget_links() != 0) return 1;
    if (test_s12_drp_daily_lifecycle_and_safety() != 0) return 1;
    printf("W44_W39_ALL_12_FAULT_INJECTION_SCENARIOS_PASS\n");
    return 0;
}
