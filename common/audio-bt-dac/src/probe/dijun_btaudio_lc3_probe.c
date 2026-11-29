/* SPDX-License-Identifier: Apache-2.0
 * dijun_btaudio_lc3_probe.c - Lightweight one-shot CLI probe & experimental toggle for
 * W47-BT-LC3-ASHA (HFP SWB/mSBC + ASHA Hearing Aid + Experimental LE Audio LC3 14 profiles + ISO 0x05).
 * Pure C11, DT_NEEDED=[libc.so], zero new daemons, zero fchmod()/abort()/emutls.
 */
#define _GNU_SOURCE
#include "dijun_btaudio_offload_shim.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void print_usage(void) {
    printf(
        "Usage: dijun_btaudio_lc3_probe [OPTIONS]\n"
        "  --help                     Show this help\n"
        "  --list-lc3-profiles        List all 14 OS4.0.5.0 LC3 profiles (LC3_8k_1..LC3_48k_6)\n"
        "  --sock <path>              Sidecar audio.v1 UNIX socket (default /dev/unix/socket/dijun/audio.v1)\n"
        "  --status                   Query BT audio offload state & DSP telemetry\n"
        "  --lea-enable <0|1>         Toggle experimental LE Audio mode on Sidecar\n"
        "  --probe-lea <1..14|name>   Handshake experimental LE Audio LC3 profile (with --session 6|7|9 & --iso)\n"
        "  --session <6|7|9>          LE Audio session type (default 6=UNICAST_ENC, 7=DEC, 9=BCAST)\n"
        "  --iso                      Also run btmtk ISO (0x05 / 0x206E / 0x206F) control path handshake\n"
        "  --probe-hfp <at_bac_str>   Probe HFP mSBC/SWB-LC3 via AT+BAC (e.g. 'AT+BAC=1,2,4;LC3_ASYMMETRY')\n"
        "  --probe-asha <16000|24000> Probe ASHA Hearing Aid (SessionType=3, optional --stereo)\n"
        "  --stereo                   Use binaural/stereo mode for ASHA/LEA probe\n"
    );
}

static uint8_t parse_lc3_profile_arg(const char *s) {
    if (!s || !s[0]) return 0u;
    if (s[0] >= '0' && s[0] <= '9') {
        unsigned long v = strtoul(s, NULL, 10);
        return (v >= 1ul && v <= DIJUN_BT_LC3_PROFILE_COUNT) ? (uint8_t)v : 0u;
    }
    for (uint8_t i = 1u; i <= DIJUN_BT_LC3_PROFILE_COUNT; i++) {
        const struct dijun_bt_lc3_profile_desc *p = dijun_bt_lc3_get_profile(i);
        if (p && strcmp(p->name, s) == 0) return i;
    }
    return 0u;
}

static void print_telemetry(const struct dijun_bt_offload_state_resp *st,
                            const struct dijun_bt_dsp_info_resp *di) {
    if (st) {
        printf("STATE state=%u sess=%u codec=%u fb_sw=%u fb_reason=%u lat_ms=%u i2s1=%u starts=%u updates=%u\n",
               st->state, st->active_session_type, st->active_codec_type,
               st->fallback_sw_a2dp, st->fallback_reason, st->last_latency_ms,
               st->xr_i2s1_active, st->start_count, st->update_count);
    }
    if (di) {
        printf("DSP abi=%u lea_exp=%u rx=%u tx=%u sess=%u codec=%u sr=%u ul_sr=%u hdl=0x%04x hdl_r=0x%04x "
               "oct=%u fdur=%u prof=%u ch=%u bps=%u hfp_core=0x%02x asym=%u ajam=%u asha_bin=%u "
               "iso=%u lea_sync=%u sco_sync=%u iso_pkts=%u hfp_fb=%u\n",
               di->abi_ver, di->lea_experimental_enabled, di->xr_i2s1_rx_active, di->xr_i2s1_tx_active,
               di->active_session_type, di->active_codec_type, di->sample_rate_hz, di->ul_sample_rate_hz,
               (unsigned)di->hci_handle, (unsigned)di->hci_handle_r,
               (unsigned)di->octets_per_frame, (unsigned)di->frame_duration_us,
               (unsigned)di->lc3_profile_id, (unsigned)di->channel_mode, (unsigned)di->bits_per_sample,
               (unsigned)di->hfp_core_codec_id, (unsigned)di->hfp_lc3_asymmetry, (unsigned)di->hfp_lc3_antijam,
               (unsigned)di->asha_binaural, (unsigned)di->iso_data_path_active,
               di->dsp_lea_ctl_synced, di->dsp_sco_ctl_synced, di->iso_frames_verified, di->hfp_fallback_msbc_count);
    }
}

int main(int argc, char **argv) {
    const char *sock_path = NULL;
    const char *lea_prof_arg = NULL;
    const char *hfp_at_arg = NULL;
    uint32_t asha_rate = 0u;
    uint32_t lea_sess = DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_ENC;
    int lea_toggle = -1;
    bool do_list = false;
    bool do_status = false;
    bool do_iso = false;
    bool stereo = false;

    if (argc < 2) {
        print_usage();
        return 0;
    }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else if (strcmp(argv[i], "--list-lc3-profiles") == 0) {
            do_list = true;
        } else if (strcmp(argv[i], "--status") == 0) {
            do_status = true;
        } else if (strcmp(argv[i], "--iso") == 0) {
            do_iso = true;
        } else if (strcmp(argv[i], "--stereo") == 0) {
            stereo = true;
        } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--lea-enable") == 0 && i + 1 < argc) {
            lea_toggle = (atoi(argv[++i]) != 0) ? 1 : 0;
        } else if (strcmp(argv[i], "--probe-lea") == 0 && i + 1 < argc) {
            lea_prof_arg = argv[++i];
        } else if (strcmp(argv[i], "--session") == 0 && i + 1 < argc) {
            lea_sess = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--probe-hfp") == 0 && i + 1 < argc) {
            hfp_at_arg = argv[++i];
        } else if (strcmp(argv[i], "--probe-asha") == 0 && i + 1 < argc) {
            asha_rate = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (do_list) {
        for (uint8_t i = 1u; i <= DIJUN_BT_LC3_PROFILE_COUNT; i++) {
            const struct dijun_bt_lc3_profile_desc *p = dijun_bt_lc3_get_profile(i);
            if (p) {
                printf("PROFILE %2u %-9s sr=%5u fdur=%5u octets=%3u bps=%6u\n",
                       (unsigned)p->profile_id, p->name, p->sample_rate_hz,
                       p->frame_duration_us, (unsigned)p->octets_per_frame, p->bitrate_bps);
            }
        }
        if (!do_status && lea_toggle < 0 && !lea_prof_arg && !hfp_at_arg && asha_rate == 0u) {
            return 0;
        }
    }

    struct dijun_bt_offload_client cli;
    int rc = dijun_bt_offload_client_open(&cli, sock_path, 500u);
    if (rc != 0) {
        fprintf(stderr, "connect audio.v1 failed rc=%d\n", rc);
        return 1;
    }

    struct dijun_bt_offload_state_resp st;
    struct dijun_bt_dsp_info_resp di;
    memset(&st, 0, sizeof(st));
    memset(&di, 0, sizeof(di));

    if (lea_toggle >= 0) {
        rc = dijun_bt_offload_client_set_lea_experimental(&cli, lea_toggle != 0, &di);
        if (rc != 0) {
            fprintf(stderr, "set_lea_experimental failed rc=%d\n", rc);
            dijun_bt_offload_client_close(&cli);
            return 1;
        }
        print_telemetry(NULL, &di);
    }

    if (lea_prof_arg) {
        uint8_t pid = parse_lc3_profile_arg(lea_prof_arg);
        if (pid == 0u) {
            fprintf(stderr, "invalid LC3 profile: %s\n", lea_prof_arg);
            dijun_bt_offload_client_close(&cli);
            return 2;
        }
        struct dijun_bt_offload_codec_cfg cfg;
        rc = dijun_bt_offload_build_lea_profile_cfg(
            lea_sess, pid, 0x0060u, stereo ? 0x0061u : 0u,
            stereo ? DIJUN_BT_LC3_CH_STEREO : DIJUN_BT_LC3_CH_MONO, true, &cfg);
        if (rc == 0) rc = dijun_bt_offload_client_start(&cli, &cfg, &st);
        if (rc == 0 && do_iso) {
            struct dijun_bt_iso_setup_req ireq;
            memset(&ireq, 0, sizeof(ireq));
            ireq.op               = DIJUN_BT_ISO_OP_SETUP;
            ireq.conn_handle      = 0x0060u;
            ireq.conn_handle_r    = stereo ? 0x0061u : 0u;
            ireq.data_path_dir    = (lea_sess == DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_DEC) ? 1u : 0u;
            ireq.data_path_id     = 1u;
            ireq.codec_core_id    = DIJUN_BT_CORE_CODEC_LC3;
            ireq.profile_id       = pid;
            ireq.controller_delay = 40000u;
            ireq.flags            = DIJUN_BT_OFFLOAD_FLAG_LEA_EXPERIMENTAL;
            rc = dijun_bt_offload_client_iso_setup(&cli, &ireq, &di);
            if (rc == 0) {
                ireq.op      = DIJUN_BT_ISO_OP_PING_FRAME;
                ireq.pb_flag = 2u;
                ireq.ts_flag = 1u;
                ireq.sdu_len = cfg.specific.lc3.octets_per_frame;
                rc = dijun_bt_offload_client_iso_setup(&cli, &ireq, &di);
            }
        }
        if (rc == 0) (void)dijun_bt_offload_client_get_dsp_info(&cli, &di);
        print_telemetry(&st, &di);
        (void)dijun_bt_offload_client_stop(&cli, NULL);
    } else if (hfp_at_arg) {
        rc = dijun_bt_offload_client_set_hfp_at_bac(&cli, hfp_at_arg, 0x0011u, &st);
        if (rc == 0) (void)dijun_bt_offload_client_get_dsp_info(&cli, &di);
        print_telemetry(&st, &di);
        (void)dijun_bt_offload_client_stop(&cli, NULL);
    } else if (asha_rate != 0u) {
        struct dijun_bt_offload_codec_cfg cfg;
        rc = dijun_bt_offload_build_asha_cfg(
            asha_rate, stereo ? DIJUN_BT_LC3_CH_STEREO : DIJUN_BT_LC3_CH_MONO,
            0x0080u, 0x0042u, -24, 20u, &cfg);
        if (rc == 0) rc = dijun_bt_offload_client_start(&cli, &cfg, &st);
        if (rc == 0) (void)dijun_bt_offload_client_get_dsp_info(&cli, &di);
        print_telemetry(&st, &di);
        (void)dijun_bt_offload_client_stop(&cli, NULL);
    } else if (do_status) {
        rc = dijun_bt_offload_client_get_state(&cli, &st);
        if (rc == 0) rc = dijun_bt_offload_client_get_dsp_info(&cli, &di);
        print_telemetry(&st, &di);
    }

    dijun_bt_offload_client_close(&cli);
    return (rc == 0) ? 0 : 1;
}
