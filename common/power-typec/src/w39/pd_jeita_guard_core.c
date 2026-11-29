/* SPDX-License-Identifier: Apache-2.0
 * pd_jeita_guard_core.c - Chapter 7 Guardrail #3 Gate 3 & #5 Safety Watchdog Engine:
 *   - Wireless escape hatch link-loss > 20s -> immediate sc8585 cutoff to 5V/500mA +
 *     DWC3 role switch back to peripheral (force_role=2, UDC rebound);
 *   - Cell/board temp >= 43.0C (incl. 45.0C spike) -> instant 0-delay drop to 5V/500mA +
 *     DWC3 peripheral fallback;
 *   - JEITA out-of-bounds (<=0.0C or >=48.0C or conn >=60.0C or vbat >=4650mV) ->
 *     emergency charge pause (charge_enable=0, input_suspend=1) + peripheral fallback;
 *   - nu1652 wireless FOD foreign object detection -> instant reverse_chg_mode=0 +
 *     set_rx_sleep=1 + wireless_ctrl_limit=15, latched until pad/object cleared;
 *   - DP-1 / Desktop 80% bypass stop-charge interlock (charge_enable=0, input_suspend=0,
 *     smart_chg=0x00500011, resume <75%);
 *   - Hardware watchdog keepalive petting after safety writes & clean peripheral restore on exit.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w39_guard.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void read_thermal_zones_dc(const char *sysroot, int *out_board_dc, int *out_conn_dc)
{
    *out_board_dc = -1000;
    *out_conn_dc = -1000;

    char tz_dir[W39_PATH_MAX];
    if (w39_join_root(tz_dir, sizeof(tz_dir), sysroot, "/sys/class/thermal") != W39_OK) {
        return;
    }
    DIR *d = opendir(tz_dir);
    if (!d) {
        return;
    }
    struct dirent *ent = NULL;
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, "thermal_zone", 12) != 0) {
            continue;
        }
        char tpath[W39_PATH_MAX];
        char vpath[W39_PATH_MAX];
        char type_buf[64];
        char val_buf[64];
        int n1 = snprintf(tpath, sizeof(tpath), "%s/%s/type", tz_dir, ent->d_name);
        int n2 = snprintf(vpath, sizeof(vpath), "%s/%s/temp", tz_dir, ent->d_name);
        if (n1 <= 0 || (size_t)n1 >= sizeof(tpath) || n2 <= 0 || (size_t)n2 >= sizeof(vpath)) {
            continue;
        }
        if (w39_read_text(tpath, type_buf, sizeof(type_buf), NULL) != W39_OK ||
            w39_read_text(vpath, val_buf, sizeof(val_buf), NULL) != W39_OK) {
            continue;
        }
        char *endp = NULL;
        long mc = strtol(val_buf, &endp, 10);
        if (endp == val_buf) {
            continue;
        }
        int dc = (int)(mc / 100L); /* mC -> 0.1C */
        if (strcmp(type_buf, "charger_therm") == 0 || strcmp(type_buf, "quiet_therm") == 0) {
            if (dc > *out_board_dc) {
                *out_board_dc = dc;
            }
        } else if (strcmp(type_buf, "conn_therm") == 0) {
            if (dc > *out_conn_dc) {
                *out_conn_dc = dc;
            }
        }
    }
    closedir(d);
}

static int detect_dp_connected_ro(const char *sysroot)
{
    char p[W39_PATH_MAX];
    char buf[64];
    if (w39_join_root(p, sizeof(p), sysroot, "/sys/class/drm/card0-DP-1/status") == W39_OK &&
        w39_read_text(p, buf, sizeof(buf), NULL) == W39_OK &&
        strcmp(buf, "connected") == 0) {
        return 1;
    }
    return 0;
}

static int detect_wireless_fod(const char *sysroot)
{
    int fod = 0;
    if (w39_read_int_rel(sysroot, "/sys/class/xm_power/wireless/wireless_master/fod_status", &fod) == W39_OK &&
        fod > 0) {
        return 1;
    }
    if (w39_read_int_rel(sysroot, "/data/vendor/dijun/escape_hatch/wls_fod_fault", &fod) == W39_OK &&
        fod > 0) {
        return 1;
    }
    return 0;
}

static w39_port_mode_t read_active_port_mode(const char *sysroot)
{
    char p[W39_PATH_MAX];
    char buf[64];
    if (w39_join_root(p, sizeof(p), sysroot,
                      "/data/vendor/dijun/escape_hatch/active_port_mode") == W39_OK &&
        w39_read_text(p, buf, sizeof(buf), NULL) == W39_OK) {
        return w39_parse_port_mode(buf);
    }
    /* Fallback: inspect xr_usb force_role via dual-path resolver (e1ac0000 -> e1890000) */
    int role = 2;
    if (w39_read_xr_force_role(sysroot, &role) == W39_OK) {
        if (role == 1) {
            return W39_PORT_HOST_OTG;
        }
        if (role == 0) {
            return W39_PORT_DRP;
        }
    }
    return W39_PORT_PERIPHERAL;
}

static int detect_usb_highspeed_or_ncm(const char *sysroot)
{
    char p[W39_PATH_MAX];
    char buf[64];
    if (w39_join_root(p, sizeof(p), sysroot, "/data/vendor/dijun/usb_func_mode") == W39_OK &&
        w39_read_text(p, buf, sizeof(buf), NULL) == W39_OK) {
        if (strstr(buf, "ncm") != NULL || strstr(buf, "rndis") != NULL ||
            strstr(buf, "mtp") != NULL || strstr(buf, "ptp") != NULL) {
            return 1;
        }
    }
    return 0;
}

static int detect_gaming_high_load(const char *sysroot)
{
    int v = 0;
    if (w39_read_int_rel(sysroot, "/data/vendor/dijun/gaming_load", &v) == W39_OK && v > 0) {
        return 1;
    }
    return 0;
}

static int power_tier_w_to_ma(int tier_w, int fallback_ma)
{
    if (tier_w == 30) return W39_TIER_30W_MA;
    if (tier_w == 45) return W39_TIER_45W_MA;
    if (tier_w == 67) return W39_TIER_67W_MA;
    if (tier_w >= 90) return W39_TIER_90W_MA;
    return fallback_ma;
}

static void parse_smart_mode_file(const char *sysroot, w39_chg_policy_t *io_policy, int *io_revchg,
                                  int *io_cap_pct, int *io_ui_norm, int *io_auto_bypass,
                                  uint32_t *io_bypass_scenes, int *io_power_tier_w)
{
    static const char *const kPolicyFiles[2] = {
        "/data/vendor/dijun_smart_chg.mode",
        "/data/vendor/dijun/charge_policy.cfg"
    };
    for (size_t i = 0; i < 2; ++i) {
        char p[W39_PATH_MAX];
        char buf[256];
        if (w39_join_root(p, sizeof(p), sysroot, kPolicyFiles[i]) != W39_OK) {
            continue;
        }
        if (w39_read_text(p, buf, sizeof(buf), NULL) != W39_OK) {
            continue;
        }
        if (*io_policy == W39_CHG_POLICY_AUTO) {
            if (strstr(buf, "bypass80") != NULL) {
                *io_policy = W39_CHG_POLICY_BYPASS80;
            } else if (strstr(buf, "dp") != NULL || strstr(buf, "desktop") != NULL) {
                *io_policy = W39_CHG_POLICY_DP_DESK;
            } else if (strstr(buf, "fast90w") != NULL) {
                *io_policy = W39_CHG_POLICY_FAST90W;
            } else if (strstr(buf, "drp-daily") != NULL || strstr(buf, "drp_daily") != NULL) {
                *io_policy = W39_CHG_POLICY_DRP_DAILY;
            } else if (strstr(buf, "normal") != NULL) {
                *io_policy = W39_CHG_POLICY_NORMAL;
            }
        }
        if (*io_revchg < 0) {
            if (strstr(buf, "revchg=1") != NULL) {
                *io_revchg = 1;
            } else if (strstr(buf, "revchg=0") != NULL) {
                *io_revchg = 0;
            }
        }
        const char *q = NULL;
        if (io_cap_pct && *io_cap_pct == 0 && (q = strstr(buf, "cap_pct=")) != NULL) {
            int v = atoi(q + 8);
            if (v >= 50 && v <= 100) *io_cap_pct = v;
        }
        if (io_ui_norm && *io_ui_norm == 0 && (q = strstr(buf, "ui_normalize=")) != NULL) {
            *io_ui_norm = (atoi(q + 13) != 0) ? 1 : 2;
        }
        if (io_auto_bypass && *io_auto_bypass == 0 && (q = strstr(buf, "auto_bypass=")) != NULL) {
            *io_auto_bypass = (atoi(q + 12) != 0) ? 1 : -1;
        }
        if (io_bypass_scenes && *io_bypass_scenes == 0 && (q = strstr(buf, "bypass_scenes=")) != NULL) {
            *io_bypass_scenes = (uint32_t)strtoul(q + 14, NULL, 0);
        }
        if (io_power_tier_w && *io_power_tier_w == 0 && (q = strstr(buf, "power_tier=")) != NULL) {
            int v = atoi(q + 11);
            if (v == 30 || v == 45 || v == 67 || v == 90) *io_power_tier_w = v;
        }
    }
}

static void publish_charge_policy_state_locked(const w39_guard_ctx_t *ctx)
{
    char path[W39_PATH_MAX];
    if (w39_join_root(path, sizeof(path), ctx->cfg.sysroot,
                      "/data/vendor/dijun/charge_policy.state") != W39_OK) {
        return;
    }
    const w39_guard_snapshot_t *s = &ctx->snap;
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
                     "cap_pct=%d\nui_normalize=%d\nbypass_active=%d\nrevchg_active=%d\n"
                     "smart_fv=%d\npower_tier_w=%d\nbypass_scenes=0x%x\n",
                     s->eff_cap_pct,
                     s->eff_ui_normalize ? 1 : 0,
                     s->eff_auto_bypass_active ? 1 : 0,
                     s->eff_revchg_mode ? 1 : 0,
                     s->eff_smart_fv_mv,
                     s->eff_power_tier_w,
                     s->active_bypass_scenes);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)w39_write_text_atomic(path, buf, (size_t)n);
    }
}

static void persist_guard_status_locked(const w39_guard_ctx_t *ctx)
{
    char path[W39_PATH_MAX];
    if (w39_join_root(path, sizeof(path), ctx->cfg.sysroot,
                      "/data/vendor/dijun/escape_hatch/pd_jeita_guard.status") != W39_OK) {
        return;
    }
    const w39_guard_snapshot_t *s = &ctx->snap;
    char json[1280];
    int n = snprintf(
        json, sizeof(json),
        "{\"ok\":true,\"active_fuses\":%u,\"port_mode\":\"%s\",\"xr_force_role\":%d,"
        "\"iin_ma\":%d,\"ichg_ma\":%d,\"wired_chg_ua\":%d,\"wired_ctrl_lvl\":%d,"
        "\"wls_ctrl_lvl\":%d,\"charge_enable\":%d,\"input_suspend\":%d,"
        "\"revchg_mode\":%d,\"wls_rx_sleep\":%d,\"smart_chg_hex\":\"0x%08x\","
        "\"capacity\":%d,\"batt_temp_dc\":%d,\"eff_temp_dc\":%d,\"conn_temp_dc\":%d,"
        "\"vbat_mv\":%d,\"usb_online\":%d,\"wls_online\":%d,\"dp_connected\":%d,"
        "\"fod_detected\":%d,\"wireless_escape_online\":%s,\"escape_lost_ms\":%llu,"
        "\"fallback_trips\":%llu,\"fod_trips\":%llu,\"jeita_trips\":%llu,"
        "\"overtemp_43c_trips\":%llu,\"wdt_pets\":%llu,\"card0_fd_violations\":%u}\n",
        s->active_fuses, w39_port_mode_name(s->port_mode), s->xr_force_role,
        s->eff_iin_ma, s->eff_ichg_ma, s->eff_wired_chg_ua, s->eff_wired_ctrl_lvl,
        s->eff_wls_ctrl_lvl, s->eff_charge_enable, s->eff_input_suspend,
        s->eff_revchg_mode, s->eff_wls_rx_sleep, s->eff_smart_chg_hex,
        s->capacity_pct, s->batt_temp_dc, s->eff_temp_dc, s->conn_temp_dc,
        s->vbat_mv, s->usb_online, s->wls_online, s->dp_connected,
        s->fod_detected, s->wireless_escape_online ? "true" : "false",
        (unsigned long long)s->escape_lost_ms,
        (unsigned long long)s->fallback_trip_count,
        (unsigned long long)s->fod_trip_count,
        (unsigned long long)s->jeita_trip_count,
        (unsigned long long)s->overtemp_43c_trip_count,
        (unsigned long long)s->watchdog_pet_count,
        s->card0_fd_violations);
    if (n > 0 && (size_t)n < sizeof(json)) {
        (void)w39_write_text_atomic(path, json, (size_t)n);
    }
}

int w39_guard_init(w39_guard_ctx_t *ctx, const w39_guard_config_t *cfg)
{
    if (!ctx || !cfg) {
        return W39_ERR_ARG;
    }
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);

    ctx->cfg = *cfg;
    if (!ctx->cfg.sysroot[0]) {
        snprintf(ctx->cfg.sysroot, sizeof(ctx->cfg.sysroot), "/");
    }
    if (ctx->cfg.hb_max_age_ms == 0) {
        ctx->cfg.hb_max_age_ms = W39_DEFAULT_HB_MAX_AGE_MS;
    }
    if (ctx->cfg.escape_watchdog_timeout_ms == 0) {
        ctx->cfg.escape_watchdog_timeout_ms = W39_DEFAULT_WATCHDOG_TIMEOUT_MS;
    }
    if (ctx->cfg.requested_max_ma < 100) {
        ctx->cfg.requested_max_ma = W39_SAFE_FALLBACK_MA;
    }
    if (ctx->cfg.requested_max_ma > W39_MAX_FASTCHG_MA) {
        ctx->cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    }
    ctx->snap.xr_force_role = 2;
    ctx->snap.eff_iin_ma = W39_SAFE_FALLBACK_MA;
    ctx->snap.eff_ichg_ma = W39_SAFE_FALLBACK_MA;
    ctx->snap.eff_wired_chg_ua = W39_SAFE_FALLBACK_UA;
    ctx->snap.eff_wired_ctrl_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    ctx->snap.eff_wls_ctrl_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    ctx->snap.eff_charge_enable = 1;
    ctx->snap.eff_input_suspend = 0;
    ctx->snap.eff_smart_chg_hex = W39_SMART_CHG_BYPASS80_OFF;
    ctx->initialized = true;
    return W39_OK;
}

void w39_guard_destroy(w39_guard_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    pthread_mutex_destroy(&ctx->lock);
    ctx->initialized = false;
}

int w39_guard_step(w39_guard_ctx_t *ctx, int64_t override_uptime_ms, uint64_t now_mono_ms,
                   w39_guard_snapshot_t *out_snap)
{
    if (!ctx || !ctx->initialized) {
        return W39_ERR_ARG;
    }
    uint64_t eff_now = (now_mono_ms > 0) ? now_mono_ms : w39_now_mono_ms();

    pthread_mutex_lock(&ctx->lock);

    const char *sysroot = ctx->cfg.sysroot;
    uint64_t boot_up_ms = 0;
    (void)w39_read_boot_uptime_ms(sysroot, override_uptime_ms, &boot_up_ms);

    int cap = 50;
    int btemp_dc = 250;
    int vbat_raw = 3900000;
    int usb_on = 0;
    int wls_on = 0;
    (void)w39_read_int_rel(sysroot, "/sys/class/power_supply/battery/capacity", &cap);
    (void)w39_read_int_rel(sysroot, "/sys/class/power_supply/battery/temp", &btemp_dc);
    (void)w39_read_int_rel(sysroot, "/sys/class/power_supply/battery/voltage_now", &vbat_raw);
    (void)w39_read_int_rel(sysroot, "/sys/class/power_supply/usb/online", &usb_on);
    (void)w39_read_int_rel(sysroot, "/sys/class/power_supply/wireless/online", &wls_on);
    if (cap < 0) cap = 0;
    if (cap > 100) cap = 100;
    int vbat_mv = (vbat_raw > 20000) ? (vbat_raw / 1000) : vbat_raw;

    int board_dc = -1000;
    int conn_dc = -1000;
    read_thermal_zones_dc(sysroot, &board_dc, &conn_dc);
    int eff_temp_dc = (board_dc > btemp_dc) ? board_dc : btemp_dc;

    int dp_on = detect_dp_connected_ro(sysroot);
    int fod_raw = detect_wireless_fod(sysroot);
    w39_port_mode_t cur_mode = read_active_port_mode(sysroot);

    w39_escape_liveness_t live;
    (void)w39_escape_probe_liveness(sysroot, eff_now, ctx->cfg.hb_max_age_ms, &live);

    w39_chg_policy_t eff_policy = ctx->cfg.policy;
    int rev_req = ctx->cfg.revchg_request;
    int cfg_cap_pct = ctx->cfg.custom_cap_pct;
    int cfg_ui_norm = ctx->cfg.ui_normalize_cap;
    int cfg_auto_bypass = ctx->cfg.auto_bypass_master;
    uint32_t cfg_bypass_scenes = ctx->cfg.auto_bypass_scenes;
    int cfg_power_tier_w = ctx->cfg.power_tier_w;
    parse_smart_mode_file(sysroot, &eff_policy, &rev_req, &cfg_cap_pct,
                          &cfg_ui_norm, &cfg_auto_bypass, &cfg_bypass_scenes,
                          &cfg_power_tier_w);
    if (cfg_cap_pct < 50 || cfg_cap_pct > 100) cfg_cap_pct = 100;
    bool auto_bypass_en = (cfg_auto_bypass >= 0); /* default ON (0 or 1); -1 disables */
    uint32_t bypass_scenes_mask = (cfg_bypass_scenes != 0U) ? cfg_bypass_scenes : W39_BYPASS_SCENE_DEFAULT_ALL;
    bool ui_norm_en = (cfg_ui_norm == 1) || (cfg_ui_norm == 0 && cfg_cap_pct < 100);
    int usb_ncm_on = detect_usb_highspeed_or_ncm(sysroot);
    int gaming_on = detect_gaming_high_load(sysroot);

    bool killswitch = w39_is_killswitch_present(sysroot);
    bool rescue_hold = w39_is_rescue_hold_present(sysroot);

    uint32_t fuses = W39_FUSE_NONE;
    bool force_periph_fallback = false;

    /* 1. Gate 1 continuous enforcement inside 15s Golden Rescue Window or killswitch/rescue hold */
    if (boot_up_ms < W39_GOLDEN_WINDOW_MS || killswitch || rescue_hold) {
        fuses |= W39_FUSE_RESCUE_WINDOW_PERIPHERAL;
        force_periph_fallback = true;
    }

    /* 2. Gate 3a: Wireless Escape Hatch Link Loss > 20s Watchdog Fuse */
    uint64_t lost_ms = 0;
    bool drp_wloss_safe_500ma = false;
    bool watch_escape = (cur_mode != W39_PORT_PERIPHERAL) ||
                        (eff_policy == W39_CHG_POLICY_DRP_DAILY && !force_periph_fallback);
    if (watch_escape) {
        if (live.escape_online) {
            ctx->escape_loss_tracking = false;
            ctx->escape_lost_since_ms = 0ULL;
            ctx->escape_wdt_tripped = false;
        } else {
            if (!ctx->escape_loss_tracking) {
                ctx->escape_loss_tracking = true;
                ctx->escape_lost_since_ms = eff_now;
            }
            if (eff_now >= ctx->escape_lost_since_ms) {
                lost_ms = eff_now - ctx->escape_lost_since_ms;
            }
            if (ctx->escape_wdt_tripped || lost_ms > ctx->cfg.escape_watchdog_timeout_ms) {
                fuses |= W39_FUSE_ESCAPE_TIMEOUT_20S;
                if (!ctx->escape_wdt_tripped) {
                    ctx->snap.fallback_trip_count++;
                    ctx->escape_wdt_tripped = true;
                }
                if (eff_policy == W39_CHG_POLICY_DRP_DAILY &&
                    ctx->cfg.drp_wireless_loss_action == W39_DRP_WLOSS_SAFE_500MA) {
                    drp_wloss_safe_500ma = true;
                } else {
                    force_periph_fallback = true;
                    ctx->escape_loss_tracking = false;
                }
            }
        }
    } else {
        ctx->escape_loss_tracking = false;
        ctx->escape_lost_since_ms = 0ULL;
        ctx->escape_wdt_tripped = false;
    }

    /* 3. Gate 3b: JEITA Out-of-Bounds / Connector Antiburn / Battery OVP Critical Cutoff */
    bool jeita_bad_now = (btemp_dc <= W39_TEMP_JEITA_COLD_DC ||
                          eff_temp_dc >= W39_TEMP_JEITA_HOT_CUTOFF_DC ||
                          conn_dc >= W39_TEMP_CONN_ANTIBURN_DC ||
                          vbat_mv >= W39_VBAT_OVP_ALARM_MV);
    if (ctx->jeita_cutoff_latched) {
        if (btemp_dc >= W39_TEMP_JEITA_COLD_RESUME_DC &&
            btemp_dc <= W39_TEMP_JEITA_HOT_RESUME_DC &&
            eff_temp_dc <= W39_TEMP_JEITA_HOT_RESUME_DC &&
            conn_dc <= W39_TEMP_CONN_RESUME_DC &&
            vbat_mv <= W39_VBAT_OVP_RESUME_MV) {
            ctx->jeita_cutoff_latched = false;
        }
    } else if (jeita_bad_now) {
        ctx->jeita_cutoff_latched = true;
        ctx->snap.jeita_trip_count++;
    }
    if (ctx->jeita_cutoff_latched) {
        fuses |= W39_FUSE_JEITA_CRITICAL_CUTOFF;
        force_periph_fallback = true;
    }

    /* 4. Gate 3c: High Temperature >= 43.0C (incl. 45.0C spike) Instant 500mA Drop + Peripheral Fallback */
    if (ctx->thermal_43c_latched) {
        if (eff_temp_dc <= W39_TEMP_THROTTLE_RESUME_DC && !ctx->jeita_cutoff_latched) {
            ctx->thermal_43c_latched = false;
        }
    } else if (eff_temp_dc >= W39_TEMP_THROTTLE_500MA_DC) {
        ctx->thermal_43c_latched = true;
        ctx->snap.overtemp_43c_trip_count++;
    }
    if (ctx->thermal_43c_latched) {
        fuses |= W39_FUSE_TEMP_43C_THROTTLE_500MA;
        force_periph_fallback = true;
    }

    /* 5. Gate 3d: nu1652 Wireless FOD Emergency Stop (RX + 10W Reverse TX) */
    if (fod_raw) {
        if (!ctx->fod_fault_latched) {
            ctx->snap.fod_trip_count++;
        }
        ctx->fod_fault_latched = true;
    } else if (ctx->fod_fault_latched && wls_on == 0) {
        /* Clear FOD latch only once foreign object / wireless pad is physically removed */
        ctx->fod_fault_latched = false;
    }
    if (ctx->fod_fault_latched) {
        fuses |= W39_FUSE_WIRELESS_FOD_EMERG_STOP;
    }

    /* 6. Policy, Custom Charge Cap (50..100%) & Scene-Based Automatic Zero-Current Bypass */
    bool legacy_bypass80_mode = (eff_policy == W39_CHG_POLICY_DP_DESK ||
                                 eff_policy == W39_CHG_POLICY_BYPASS80 ||
                                 ((eff_policy == W39_CHG_POLICY_AUTO ||
                                   eff_policy == W39_CHG_POLICY_DRP_DAILY) && dp_on != 0));
    int eff_stop_soc = cfg_cap_pct;
    if (legacy_bypass80_mode && eff_stop_soc > W39_BYPASS_STOP_SOC) {
        eff_stop_soc = W39_BYPASS_STOP_SOC;
    }
    int eff_resume_soc = (eff_stop_soc > 5) ? (eff_stop_soc - 5) : 0;
    uint32_t active_scenes = 0U;

    bool cap_bypass_mode = legacy_bypass80_mode || (cfg_cap_pct < 100 && auto_bypass_en &&
                           (bypass_scenes_mask & W39_BYPASS_SCENE_CAP_REACHED) != 0U);
    if (cap_bypass_mode) {
        if (cap >= eff_stop_soc) {
            ctx->bypass80_paused = true;
        } else if (cap < eff_resume_soc) {
            ctx->bypass80_paused = false;
        }
        if (ctx->bypass80_paused) {
            active_scenes |= W39_BYPASS_SCENE_CAP_REACHED;
            if (dp_on != 0 && (bypass_scenes_mask & W39_BYPASS_SCENE_DP_CONNECTED) != 0U) {
                active_scenes |= W39_BYPASS_SCENE_DP_CONNECTED;
            }
        }
    } else {
        ctx->bypass80_paused = false;
    }

    bool scene_bypass_now = false;
    if (auto_bypass_en && usb_on != 0 && cap >= 50) {
        if (usb_ncm_on != 0 && (bypass_scenes_mask & W39_BYPASS_SCENE_USB_DATA_NCM) != 0U) {
            active_scenes |= W39_BYPASS_SCENE_USB_DATA_NCM;
            scene_bypass_now = true;
        }
        if (gaming_on != 0 && (bypass_scenes_mask & W39_BYPASS_SCENE_GAMING_LOAD) != 0U) {
            active_scenes |= W39_BYPASS_SCENE_GAMING_LOAD;
            scene_bypass_now = true;
        }
    }

    bool any_bypass_active = ctx->bypass80_paused || scene_bypass_now;
    if (ctx->bypass80_paused) {
        fuses |= W39_FUSE_BYPASS80_STOP_CHARGE;
    }
    if (scene_bypass_now) {
        fuses |= W39_FUSE_AUTO_BYPASS_SCENE;
    }

    /* Compute target current / charge_enable / input_suspend / reverse_chg_mode */
    int iin_ma = W39_SAFE_FALLBACK_MA;
    int ichg_ma = W39_SAFE_FALLBACK_MA;
    int wired_ua = W39_SAFE_FALLBACK_UA;
    int wired_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    int wls_lvl = W39_CTRL_LIMIT_FLOOR_500MA;

    int eff_req_ma = power_tier_w_to_ma(cfg_power_tier_w, ctx->cfg.requested_max_ma);
    if (eff_req_ma > ctx->cfg.requested_max_ma && ctx->cfg.requested_max_ma > W39_SAFE_FALLBACK_MA && cfg_power_tier_w == 0) {
        eff_req_ma = ctx->cfg.requested_max_ma;
    }
    if (eff_req_ma > W39_MAX_FASTCHG_MA) eff_req_ma = W39_MAX_FASTCHG_MA;

    bool fastchg_permitted = (!force_periph_fallback &&
                              !drp_wloss_safe_500ma &&
                              !ctx->jeita_cutoff_latched &&
                              !ctx->thermal_43c_latched &&
                              !any_bypass_active &&
                              (cur_mode == W39_PORT_PD_FASTCHG ||
                               eff_policy == W39_CHG_POLICY_FAST90W ||
                               (eff_policy == W39_CHG_POLICY_DRP_DAILY &&
                                eff_req_ma > W39_SAFE_FALLBACK_MA)));
    if (fastchg_permitted) {
        ichg_ma = eff_req_ma;
        iin_ma = (ichg_ma > 4500) ? 4500 : ichg_ma;
        wired_ua = ichg_ma * 1000;
        wired_lvl = W39_CTRL_LIMIT_UNTHROTTLED;
        wls_lvl = ctx->fod_fault_latched ? W39_CTRL_LIMIT_FLOOR_500MA : W39_CTRL_LIMIT_UNTHROTTLED;
    }

    int chg_enable = (ctx->jeita_cutoff_latched || any_bypass_active) ? 0 : 1;
    int inp_suspend = ctx->jeita_cutoff_latched ? 1 : 0; /* Bypass keeps VBUS active (inp_suspend=0)! */

    int rev_en = 0;
    if (rev_req == 1) {
        if (ctx->fod_fault_latched || ctx->jeita_cutoff_latched || ctx->thermal_43c_latched ||
            cap < W39_REVCHG_MIN_SOC || usb_on != 0) {
            rev_en = 0;
            fuses |= W39_FUSE_REVCHG_INTERLOCK_BLOCKED;
        } else {
            rev_en = 1;
        }
    }
    int wls_rx_sleep = ctx->fod_fault_latched ? 1 : 0;
    uint32_t smart_hex = (legacy_bypass80_mode || any_bypass_active) ? W39_SMART_CHG_BYPASS80_ON : W39_SMART_CHG_BYPASS80_OFF;

    /* Execute fallback to peripheral if ANY Gate 1 / Gate 3 fuse tripped, or auto-release DRP in drp-daily */
    int eff_xr_role = 2;
    if (force_periph_fallback) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_GUARD, false);
        cur_mode = W39_PORT_PERIPHERAL;
        eff_xr_role = 2;
    } else if (eff_policy == W39_CHG_POLICY_DRP_DAILY) {
        if (cur_mode == W39_PORT_PERIPHERAL) {
            cur_mode = W39_PORT_DRP;
        }
        eff_xr_role = (cur_mode == W39_PORT_HOST_OTG) ? 1 : 0;
        int cur_hw_role = -1;
        if (w39_read_xr_force_role(sysroot, &cur_hw_role) != W39_OK || cur_hw_role != eff_xr_role) {
            const char *role_str = (eff_xr_role == 1) ? "host" : "none";
            (void)w39_write_xr_force_role(sysroot, eff_xr_role);
            (void)w39_write_rel_fmt(sysroot, "/sys/class/usb_role/e1ac0000.dwc3-role-switch/role",
                                    "%s\n", role_str);
            (void)w39_write_rel_fmt(sysroot, "/data/vendor/dijun/escape_hatch/active_port_mode",
                                    "%s\n", w39_port_mode_name(cur_mode));
        }
    } else {
        eff_xr_role = (cur_mode == W39_PORT_HOST_OTG) ? 1 :
                      (cur_mode == W39_PORT_PERIPHERAL ? 2 : 0);
    }

    /* Apply authoritative MCA charger & wireless safety votes */
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/iin_limit",
                            "%s buck %d\n", W39_VOTER_GUARD, iin_ma);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/ichg_limit",
                            "%s buck %d\n", W39_VOTER_GUARD, ichg_ma);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                            "%s buck %d\n", W39_VOTER_GUARD, chg_enable);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/input_suspend",
                            "%s buck %d\n", W39_VOTER_GUARD, inp_suspend);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                            "%d\n", wired_ua);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit",
                            "%d\n", wired_lvl);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit",
                            "%d\n", wls_lvl);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode",
                            "%d\n", rev_en);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep",
                            "%d\n", wls_rx_sleep);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/smart_charge/smart_chg",
                            "%u\n", smart_hex);
    /* Post-Wave 4.8: Clear artificial smart_fv capacity lock -> release true 6100mAh capacity */
    int eff_smart_fv = 0;
    if (ctx->cfg.unlock_smart_fv_zero >= 0) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/smart_charge/smart_fv",
                                "0\n");
        eff_smart_fv = 0;
    }

    /* Pet hardware watchdog ONLY after all safety votes have been committed */
    if (ctx->cfg.watchdog_path[0] != '\0') {
        if (w39_write_text_direct(ctx->cfg.watchdog_path, "1", 1) == W39_OK) {
            ctx->snap.watchdog_pet_count++;
        }
    }

    ctx->snap.active_fuses = fuses;
    ctx->snap.port_mode = cur_mode;
    ctx->snap.xr_force_role = eff_xr_role;
    ctx->snap.eff_iin_ma = iin_ma;
    ctx->snap.eff_ichg_ma = ichg_ma;
    ctx->snap.eff_wired_chg_ua = wired_ua;
    ctx->snap.eff_wired_ctrl_lvl = wired_lvl;
    ctx->snap.eff_wls_ctrl_lvl = wls_lvl;
    ctx->snap.eff_charge_enable = chg_enable;
    ctx->snap.eff_input_suspend = inp_suspend;
    ctx->snap.eff_revchg_mode = rev_en;
    ctx->snap.eff_wls_rx_sleep = wls_rx_sleep;
    ctx->snap.eff_smart_chg_hex = smart_hex;
    ctx->snap.eff_cap_pct = eff_stop_soc;
    ctx->snap.eff_smart_fv_mv = eff_smart_fv;
    ctx->snap.eff_power_tier_w = (cfg_power_tier_w > 0) ? cfg_power_tier_w : 90;
    ctx->snap.eff_ui_normalize = ui_norm_en;
    ctx->snap.eff_auto_bypass_active = any_bypass_active;
    ctx->snap.active_bypass_scenes = active_scenes;
    ctx->snap.capacity_pct = cap;
    ctx->snap.batt_temp_dc = btemp_dc;
    ctx->snap.board_temp_dc = board_dc;
    ctx->snap.conn_temp_dc = conn_dc;
    ctx->snap.eff_temp_dc = eff_temp_dc;
    ctx->snap.vbat_mv = vbat_mv;
    ctx->snap.usb_online = usb_on;
    ctx->snap.wls_online = wls_on;
    ctx->snap.dp_connected = dp_on;
    ctx->snap.fod_detected = fod_raw;
    ctx->snap.wireless_escape_online = live.escape_online;
    ctx->snap.escape_lost_ms = lost_ms;
    ctx->snap.card0_fd_violations = w39_audit_card0_fds();

    persist_guard_status_locked(ctx);
    publish_charge_policy_state_locked(ctx);
    if (out_snap) {
        *out_snap = ctx->snap;
    }

    pthread_mutex_unlock(&ctx->lock);
    return W39_OK;
}

int w39_guard_get_snapshot(w39_guard_ctx_t *ctx, w39_guard_snapshot_t *out_snap)
{
    if (!ctx || !ctx->initialized || !out_snap) {
        return W39_ERR_ARG;
    }
    pthread_mutex_lock(&ctx->lock);
    *out_snap = ctx->snap;
    pthread_mutex_unlock(&ctx->lock);
    return W39_OK;
}

int w39_guard_shutdown(w39_guard_ctx_t *ctx, w39_guard_snapshot_t *out_snap)
{
    if (!ctx || !ctx->initialized) {
        return W39_ERR_ARG;
    }
    pthread_mutex_lock(&ctx->lock);

    const char *sysroot = ctx->cfg.sysroot;
    /* Fail-safe restore on daemon stop: lock 5V/500mA + peripheral before disarming watchdog */
    (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_GUARD, false);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                            "%s buck 1\n", W39_VOTER_GUARD);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/input_suspend",
                            "%s buck 0\n", W39_VOTER_GUARD);

    if (ctx->cfg.watchdog_path[0] != '\0' && ctx->cfg.magic_close_on_shutdown) {
        (void)w39_write_text_direct(ctx->cfg.watchdog_path, "V", 1);
    }

    ctx->snap.port_mode = W39_PORT_PERIPHERAL;
    ctx->snap.xr_force_role = 2;
    ctx->snap.eff_iin_ma = W39_SAFE_FALLBACK_MA;
    ctx->snap.eff_ichg_ma = W39_SAFE_FALLBACK_MA;
    ctx->snap.eff_wired_chg_ua = W39_SAFE_FALLBACK_UA;
    ctx->snap.eff_wired_ctrl_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    ctx->snap.eff_wls_ctrl_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    ctx->snap.eff_revchg_mode = 0;
    ctx->snap.card0_fd_violations = w39_audit_card0_fds();
    persist_guard_status_locked(ctx);

    if (out_snap) {
        *out_snap = ctx->snap;
    }
    pthread_mutex_unlock(&ctx->lock);
    return W39_OK;
}
