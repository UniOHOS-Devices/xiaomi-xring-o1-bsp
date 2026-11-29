/* SPDX-License-Identifier: Apache-2.0
 * dijun_uwb_bridge_main.c - W47-UWB-OHOS-BRIDGE Sidecar Daemon & Probe Entrypoint
 * ZERO fchmod(), ZERO abort(), ZERO emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_uwb_uci.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct dijun_uwb_server *volatile g_srv = NULL;

static void on_sig(int sig)
{
    (void)sig;
    struct dijun_uwb_server *srv = g_srv;
    if (srv) {
        dijun_uwb_server_request_stop(srv);
    }
}

int main(int argc, char **argv)
{
    struct dijun_uwb_server_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.dev_path            = DIJUN_UWB_DEFAULT_DEV;
    cfg.fw_so_path          = DIJUN_UWB_DEFAULT_FW_SO;
    cfg.nxp_conf_path       = DIJUN_UWB_DEFAULT_NXP_CONF;
    cfg.uci_conf_path       = DIJUN_UWB_DEFAULT_UCI_CONF;
    cfg.sock_path           = DIJUN_UWB_DEFAULT_SOCK;
    cfg.failsafe_timeout_ms = DIJUN_UWB_FAILSAFE_MS;

    bool daemon_mode = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_uwb_bridge %s\n", DIJUN_UWB_BUILD_TAG);
            return 0;
        } else if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            cfg.dev_path = argv[++i];
        } else if (strcmp(argv[i], "--fw-so") == 0 && i + 1 < argc) {
            cfg.fw_so_path = argv[++i];
        } else if (strcmp(argv[i], "--nxp-conf") == 0 && i + 1 < argc) {
            cfg.nxp_conf_path = argv[++i];
        } else if (strcmp(argv[i], "--uci-conf") == 0 && i + 1 < argc) {
            cfg.uci_conf_path = argv[++i];
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            cfg.sock_path = argv[++i];
        } else if (strcmp(argv[i], "--mock-sr200") == 0) {
            cfg.mock_mode = true;
        } else if (strcmp(argv[i], "--daemon") == 0) {
            daemon_mode = true;
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            cfg.allow_self_uid = true;
        } else if (strcmp(argv[i], "--failsafe-ms") == 0 && i + 1 < argc) {
            int ms = atoi(argv[++i]);
            if (ms > 0 && ms <= 500) {
                cfg.failsafe_timeout_ms = ms;
            }
        }
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa_term;
    memset(&sa_term, 0, sizeof(sa_term));
    sa_term.sa_handler = on_sig;
    sigemptyset(&sa_term.sa_mask);
    sa_term.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa_term, NULL);
    (void)sigaction(SIGINT, &sa_term, NULL);

    if (!daemon_mode) {
        struct uwb_transport tr;
        if (cfg.mock_mode) {
            uwb_init_mock_transport(&tr, true);
        } else {
            uwb_init_sr200_transport(&tr, cfg.dev_path);
        }
        struct uwb_selftest_report rep;
        int rc = uwb_run_uci_selftest(&tr, cfg.fw_so_path, cfg.nxp_conf_path, cfg.uci_conf_path, &rep);
        if (cfg.mock_mode) uwb_free_mock_transport(&tr);
        else uwb_free_sr200_transport(&tr);

        printf("UWB_SR200_PROBE rc=%d reset=%u ready=%u dev_info=%u uci_ver=0x%04x "
               "sess_init=%u cfg=%u start=%u range=%u dist_cm=%u stop=%u deinit=%u "
               "pbf_frags=%u fw_so=%u a1v2=%u\n",
               rc, rep.reset_ok, rep.dev_state_ready, rep.dev_info_ok,
               (unsigned)rep.dev_info.uci_generic_ver,
               rep.session_init_ok, rep.session_cfg_ok, rep.session_start_ok,
               rep.ranging_ntf_ok, (unsigned)rep.sample.distance_cm,
               rep.session_stop_ok, rep.session_deinit_ok,
               rep.pbf_fragments_reassembled, rep.fw.fw_so_present, rep.fw.has_a1v2_fw);
        return (rc == 0) ? 0 : 1;
    }

    struct dijun_uwb_server *srv = dijun_uwb_server_create(&cfg);
    if (!srv) {
        return 1;
    }
    g_srv = srv;
    int rc = dijun_uwb_server_run(srv);
    g_srv = NULL;
    dijun_uwb_server_destroy(srv);
    return (rc == 0) ? 0 : 1;
}
