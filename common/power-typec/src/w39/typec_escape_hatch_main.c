/* SPDX-License-Identifier: Apache-2.0
 * typec_escape_hatch_main.c - CLI entrypoint for dijun_typec_escape_hatch.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w39_guard.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_result(const w39_escape_result_t *res, bool as_json)
{
    if (as_json) {
        printf("{\"decision\":\"%s\",\"effective_mode\":\"%s\",\"xr_force_role\":%d,"
               "\"boot_uptime_ms\":%llu,\"rescue_hold\":%s,\"escape_online\":%s,"
               "\"wlan_up\":%s,\"enc_port\":%u,\"hb_fresh\":%s,\"hb_age_ms\":%llu,"
               "\"batt_temp_dc\":%d,\"vbat_mv\":%d}\n",
               w39_decision_name(res->decision),
               w39_port_mode_name(res->effective_mode),
               res->xr_force_role_written,
               (unsigned long long)res->boot_uptime_ms,
               res->rescue_hold_latched ? "true" : "false",
               res->liveness.escape_online ? "true" : "false",
               res->liveness.wlan_up ? "true" : "false",
               (unsigned int)res->liveness.matched_port,
               res->liveness.hb_fresh ? "true" : "false",
               (unsigned long long)res->liveness.hb_age_ms,
               res->batt_temp_dc,
               res->vbat_mv);
    } else {
        printf("escape_hatch decision=%s mode=%s force_role=%d uptime_ms=%llu "
               "escape_online=%d wlan_up=%d port=%u hb_fresh=%d temp=%.1fC vbat=%dmV\n",
               w39_decision_name(res->decision),
               w39_port_mode_name(res->effective_mode),
               res->xr_force_role_written,
               (unsigned long long)res->boot_uptime_ms,
               res->liveness.escape_online ? 1 : 0,
               res->liveness.wlan_up ? 1 : 0,
               (unsigned int)res->liveness.matched_port,
               res->liveness.hb_fresh ? 1 : 0,
               (double)res->batt_temp_dc / 10.0,
               res->vbat_mv);
    }
    fflush(stdout);
}

int main(int argc, char **argv)
{
    const char *sysroot = "/";
    const char *req_mode_str = NULL;
    const char *hb_nonce = "dijun-w39-session";
    const char *hb_cipher = "ssh-ed25519";
    const char *hb_ip = NULL;
    bool do_early_gate = false;
    bool do_lock_periph = false;
    bool do_emit_hb = false;
    bool do_check = false;
    bool latch_rescue = false;
    bool json_out = false;
    int64_t override_uptime_ms = -1;
    uint64_t now_ms = 0;
    uint64_t max_hb_age_ms = W39_DEFAULT_HB_MAX_AGE_MS;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            sysroot = argv[++i];
        } else if (strcmp(argv[i], "--early-initramfs-gate") == 0) {
            do_early_gate = true;
        } else if (strcmp(argv[i], "--lock-peripheral") == 0) {
            do_lock_periph = true;
        } else if (strcmp(argv[i], "--latch-rescue-hold") == 0) {
            latch_rescue = true;
        } else if (strcmp(argv[i], "--emit-heartbeat") == 0) {
            do_emit_hb = true;
        } else if (strcmp(argv[i], "--nonce") == 0 && i + 1 < argc) {
            hb_nonce = argv[++i];
        } else if (strcmp(argv[i], "--cipher") == 0 && i + 1 < argc) {
            hb_cipher = argv[++i];
        } else if (strcmp(argv[i], "--lan-ip") == 0 && i + 1 < argc) {
            hb_ip = argv[++i];
        } else if (strcmp(argv[i], "--check-escape") == 0) {
            do_check = true;
        } else if (strcmp(argv[i], "--request-mode") == 0 && i + 1 < argc) {
            req_mode_str = argv[++i];
        } else if (strcmp(argv[i], "--boot-uptime-ms") == 0 && i + 1 < argc) {
            override_uptime_ms = strtoll(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--now-ms") == 0 && i + 1 < argc) {
            now_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-hb-age-ms") == 0 && i + 1 < argc) {
            max_hb_age_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: dijun_typec_escape_hatch [--sysroot DIR] "
                   "[--early-initramfs-gate | --lock-peripheral | --check-escape | "
                   "--emit-heartbeat --lan-ip IP [--cipher CIPHER] [--nonce STR] | "
                   "--request-mode peripheral|drp|host|pd_fastchg|dp_altmode] "
                   "[--boot-uptime-ms MS] [--now-ms MS] [--max-hb-age-ms MS] [--json]\n");
            return 0;
        } else {
            fprintf(stderr, "ERR: unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    uint64_t eff_now = (now_ms > 0) ? now_ms : w39_now_mono_ms();

    if (do_emit_hb) {
        if (!hb_ip || !hb_ip[0]) {
            fprintf(stderr, "ERR: --emit-heartbeat requires --lan-ip <LAN_IP>\n");
            return 2;
        }
        int rc = w39_escape_emit_heartbeat(sysroot, hb_nonce, eff_now, hb_cipher, hb_ip);
        if (rc != W39_OK) {
            fprintf(stderr, "ERR: emit_heartbeat failed rc=%d\n", rc);
            return 1;
        }
        if (json_out) {
            printf("{\"ok\":true,\"hb_mono_ms\":%llu,\"cipher\":\"%s\",\"lan_ip\":\"%s\"}\n",
                   (unsigned long long)eff_now, hb_cipher, hb_ip);
        } else {
            printf("HEARTBEAT_EMITTED ok=1 hb_mono_ms=%llu cipher=%s lan_ip=%s\n",
                   (unsigned long long)eff_now, hb_cipher, hb_ip);
        }
        return 0;
    }

    if (do_early_gate) {
        w39_escape_result_t res;
        int rc = w39_escape_early_preload_gate(sysroot, override_uptime_ms, &res);
        print_result(&res, json_out);
        if (rc == W39_ERR_KILLSWITCH_ACTIVE) {
            return 0;
        }
        return (rc == W39_OK) ? 0 : rc;
    }

    if (do_lock_periph) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, latch_rescue);
        w39_escape_result_t res;
        (void)w39_escape_request_switch(sysroot, W39_PORT_PERIPHERAL,
                                        override_uptime_ms, eff_now, max_hb_age_ms, &res);
        print_result(&res, json_out);
        return 0;
    }

    if (do_check) {
        w39_escape_liveness_t live;
        (void)w39_escape_probe_liveness(sysroot, eff_now, max_hb_age_ms, &live);
        if (json_out) {
            printf("{\"escape_online\":%s,\"wlan_up\":%s,\"wlan_has_ip\":%s,"
                   "\"enc_port\":%u,\"hb_present\":%s,\"hb_mac_valid\":%s,"
                   "\"hb_fresh\":%s,\"hb_age_ms\":%llu,\"cipher\":\"%s\",\"lan_ip\":\"%s\"}\n",
                   live.escape_online ? "true" : "false",
                   live.wlan_up ? "true" : "false",
                   live.wlan_has_ip ? "true" : "false",
                   (unsigned int)live.matched_port,
                   live.hb_present ? "true" : "false",
                   live.hb_mac_valid ? "true" : "false",
                   live.hb_fresh ? "true" : "false",
                   (unsigned long long)live.hb_age_ms,
                   live.cipher, live.lan_ip);
        } else {
            printf("ESCAPE_CHECK online=%d wlan_up=%d ip=%s port=%u hb_fresh=%d age_ms=%llu\n",
                   live.escape_online ? 1 : 0,
                   live.wlan_up ? 1 : 0,
                   live.lan_ip[0] ? live.lan_ip : "none",
                   (unsigned int)live.matched_port,
                   live.hb_fresh ? 1 : 0,
                   (unsigned long long)live.hb_age_ms);
        }
        return live.escape_online ? 0 : 1;
    }

    if (req_mode_str) {
        w39_port_mode_t target = w39_parse_port_mode(req_mode_str);
        w39_escape_result_t res;
        int rc = w39_escape_request_switch(sysroot, target, override_uptime_ms,
                                           eff_now, max_hb_age_ms, &res);
        print_result(&res, json_out);
        return (rc == W39_OK) ? 0 : 1;
    }

    fprintf(stderr, "ERR: specify an action (--help for usage)\n");
    return 2;
}
