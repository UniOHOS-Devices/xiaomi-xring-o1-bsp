/* SPDX-License-Identifier: Apache-2.0
 * pd_jeita_guard_main.c - CLI & daemon entrypoint for dijun_pd_jeita_guard.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w39_guard.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static w39_chg_policy_t parse_policy(const char *s)
{
    if (!s) return W39_CHG_POLICY_AUTO;
    if (strcmp(s, "normal") == 0)   return W39_CHG_POLICY_NORMAL;
    if (strcmp(s, "fast90w") == 0)  return W39_CHG_POLICY_FAST90W;
    if (strcmp(s, "dp") == 0 || strcmp(s, "desktop") == 0) return W39_CHG_POLICY_DP_DESK;
    if (strcmp(s, "bypass80") == 0) return W39_CHG_POLICY_BYPASS80;
    if (strcmp(s, "drp-daily") == 0 || strcmp(s, "drp_daily") == 0) return W39_CHG_POLICY_DRP_DAILY;
    return W39_CHG_POLICY_AUTO;
}

static void print_snap(const w39_guard_snapshot_t *s, bool as_json)
{
    if (as_json) {
        printf("{\"active_fuses\":%u,\"port_mode\":\"%s\",\"xr_force_role\":%d,"
               "\"iin_ma\":%d,\"ichg_ma\":%d,\"wired_chg_ua\":%d,\"wired_ctrl_lvl\":%d,"
               "\"wls_ctrl_lvl\":%d,\"charge_enable\":%d,\"input_suspend\":%d,"
               "\"revchg_mode\":%d,\"wls_rx_sleep\":%d,\"capacity\":%d,"
               "\"eff_temp_dc\":%d,\"vbat_mv\":%d,\"fod_detected\":%d,"
               "\"wireless_escape_online\":%s,\"escape_lost_ms\":%llu,"
               "\"fallback_trips\":%llu,\"card0_fd_violations\":%u}\n",
               s->active_fuses, w39_port_mode_name(s->port_mode), s->xr_force_role,
               s->eff_iin_ma, s->eff_ichg_ma, s->eff_wired_chg_ua, s->eff_wired_ctrl_lvl,
               s->eff_wls_ctrl_lvl, s->eff_charge_enable, s->eff_input_suspend,
               s->eff_revchg_mode, s->eff_wls_rx_sleep, s->capacity_pct,
               s->eff_temp_dc, s->vbat_mv, s->fod_detected,
               s->wireless_escape_online ? "true" : "false",
               (unsigned long long)s->escape_lost_ms,
               (unsigned long long)s->fallback_trip_count,
               s->card0_fd_violations);
    } else {
        printf("pd_jeita_guard fuses=0x%x mode=%s role=%d iin=%dmA ichg=%dmA chg_en=%d "
               "susp=%d revchg=%d fod=%d cap=%d%% temp=%.1fC esc=%d(lost=%llums)\n",
               s->active_fuses, w39_port_mode_name(s->port_mode), s->xr_force_role,
               s->eff_iin_ma, s->eff_ichg_ma, s->eff_charge_enable,
               s->eff_input_suspend, s->eff_revchg_mode, s->fod_detected,
               s->capacity_pct, (double)s->eff_temp_dc / 10.0,
               s->wireless_escape_online ? 1 : 0,
               (unsigned long long)s->escape_lost_ms);
    }
    fflush(stdout);
}

int main(int argc, char **argv)
{
    /* Ensure atomic status files created with 0644 remain readable without fchmod() */
    umask(0022);
    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "/");
    cfg.policy = W39_CHG_POLICY_AUTO;
    cfg.requested_max_ma = W39_SAFE_FALLBACK_MA;
    cfg.revchg_request = -1;
    cfg.hb_max_age_ms = W39_DEFAULT_HB_MAX_AGE_MS;
    cfg.escape_watchdog_timeout_ms = W39_DEFAULT_WATCHDOG_TIMEOUT_MS;
    cfg.magic_close_on_shutdown = true;

    bool oneshot = true;
    bool json_out = false;
    int interval_ms = 1000;
    int64_t override_uptime_ms = -1;
    uint64_t now_ms = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--watchdog-dev") == 0 && i + 1 < argc) {
            snprintf(cfg.watchdog_path, sizeof(cfg.watchdog_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            cfg.policy = parse_policy(argv[++i]);
        } else if (strcmp(argv[i], "--max-ma") == 0 && i + 1 < argc) {
            cfg.requested_max_ma = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--revchg") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "1") == 0 || strcmp(v, "on") == 0) cfg.revchg_request = 1;
            else if (strcmp(v, "0") == 0 || strcmp(v, "off") == 0) cfg.revchg_request = 0;
            else cfg.revchg_request = -1;
        } else if (strcmp(argv[i], "--watchdog-timeout-ms") == 0 && i + 1 < argc) {
            cfg.escape_watchdog_timeout_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-hb-age-ms") == 0 && i + 1 < argc) {
            cfg.hb_max_age_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--boot-uptime-ms") == 0 && i + 1 < argc) {
            override_uptime_ms = strtoll(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--now-ms") == 0 && i + 1 < argc) {
            now_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--interval-ms") == 0 && i + 1 < argc) {
            interval_ms = atoi(argv[++i]);
            if (interval_ms < 100) interval_ms = 100;
        } else if (strcmp(argv[i], "--daemon") == 0) {
            oneshot = false;
        } else if (strcmp(argv[i], "--oneshot") == 0) {
            oneshot = true;
        } else if (strcmp(argv[i], "--no-magic-close") == 0) {
            cfg.magic_close_on_shutdown = false;
        } else if (strcmp(argv[i], "--wireless-loss-action") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "periph") == 0 || strcmp(v, "lock-periph") == 0) {
                cfg.drp_wireless_loss_action = W39_DRP_WLOSS_LOCK_PERIPHERAL;
            } else {
                cfg.drp_wireless_loss_action = W39_DRP_WLOSS_SAFE_500MA;
            }
        } else if (strcmp(argv[i], "--cap-pct") == 0 && i + 1 < argc) {
            cfg.custom_cap_pct = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--ui-normalize") == 0 && i + 1 < argc) {
            cfg.ui_normalize_cap = (atoi(argv[++i]) != 0) ? 1 : 2;
        } else if (strcmp(argv[i], "--auto-bypass") == 0 && i + 1 < argc) {
            cfg.auto_bypass_master = (atoi(argv[++i]) != 0) ? 1 : -1;
        } else if (strcmp(argv[i], "--power-tier") == 0 && i + 1 < argc) {
            cfg.power_tier_w = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: dijun_pd_jeita_guard [--sysroot DIR] "
                   "[--mode auto|normal|fast90w|dp|bypass80|drp-daily] "
                   "[--wireless-loss-action safe500|periph] "
                   "[--max-ma 500..16200] [--revchg 0|1|auto] [--watchdog-timeout-ms 20000] "
                   "[--watchdog-dev PATH] [--oneshot|--daemon] [--interval-ms N] [--json]\n");
            return 0;
        } else {
            fprintf(stderr, "ERR: unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    signal(SIGPIPE, SIG_IGN);

    w39_guard_ctx_t ctx;
    if (w39_guard_init(&ctx, &cfg) != W39_OK) {
        return 1;
    }

    w39_guard_snapshot_t snap;
    do {
        uint64_t eff_now = (now_ms > 0) ? now_ms : w39_now_mono_ms();
        int rc = w39_guard_step(&ctx, override_uptime_ms, eff_now, &snap);
        if (rc != W39_OK) {
            fprintf(stderr, "ERR: guard_step failed rc=%d\n", rc);
            if (oneshot) {
                w39_guard_destroy(&ctx);
                return 1;
            }
        } else {
            print_snap(&snap, json_out);
        }
        if (oneshot || g_stop) {
            break;
        }
        struct timespec ts;
        ts.tv_sec = interval_ms / 1000;
        ts.tv_nsec = (long)(interval_ms % 1000) * 1000000L;
        nanosleep(&ts, NULL);
    } while (!g_stop);

    if (!oneshot) {
        (void)w39_guard_shutdown(&ctx, &snap);
    }
    w39_guard_destroy(&ctx);
    return 0;
}
