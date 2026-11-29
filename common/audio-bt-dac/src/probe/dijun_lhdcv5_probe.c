/* SPDX-License-Identifier: Apache-2.0
 * dijun_lhdcv5_probe.c - One-shot CLI verifier for W47 LHDC V5 Sidecar bridge
 * (NOT a daemon, DT_NEEDED=[libc.so], PAC+BTI, 4K PT_LOAD).
 */
#include "dijun_btaudio_offload_shim.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(void) {
    printf("Usage: dijun_lhdcv5_probe [--sock PATH] [--status] [--probe-ie] [--probe-encode] [--probe-fallback]\n");
}

static void print_lhdcv5_state(const char *tag, const struct dijun_bt_lhdcv5_state_resp *st) {
    printf("[%s] abi=%u active=%u lib_loaded=%u sr=%u bps=%u spf=%u br_inx=%u kbps=%u "
           "lossless=%u mtu=%u frames=%u bytes=%u fb=%u fb_reason=%u fb_codec=%u err=%d\n",
           tag, st->abi_ver, st->active, st->lib_loaded,
           st->sample_rate_hz, (unsigned)st->bits_per_sample, (unsigned)st->samples_per_frame,
           (unsigned)st->target_bitrate_inx, st->effective_bitrate_kbps,
           (unsigned)st->lossless_enabled, (unsigned)st->peer_mtu,
           st->frames_encoded, st->bytes_encoded,
           st->fallback_engaged, st->fallback_reason, st->fallback_target_codec, st->last_err);
}

int main(int argc, char **argv) {
    const char *sock_path = NULL;
    bool do_status = false;
    bool do_ie = false;
    bool do_encode = false;
    bool do_fallback = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--status") == 0) {
            do_status = true;
        } else if (strcmp(argv[i], "--probe-ie") == 0) {
            do_ie = true;
        } else if (strcmp(argv[i], "--probe-encode") == 0) {
            do_encode = true;
        } else if (strcmp(argv[i], "--probe-fallback") == 0) {
            do_fallback = true;
        } else {
            fprintf(stderr, "unknown option: %s\n", argv[i]);
            return 2;
        }
    }
    if (!do_status && !do_ie && !do_encode && !do_fallback) {
        do_status = true;
        do_ie = true;
    }

    if (do_ie) {
        struct dijun_bt_offload_lhdcv5_cfg loc, peer, neg;
        uint8_t ie_loc[11], ie_peer[11];
        if (dijun_bt_lhdcv5_build_cfg(96000u, 24u, 8u, 990u, true, false, &loc) != 0 ||
            dijun_bt_lhdcv5_build_cfg(96000u, 24u, 7u, 990u, false, false, &peer) != 0) {
            fprintf(stderr, "IE build cfg failed\n");
            return 1;
        }
        peer.max_bitrate_inx = 7u; /* 900 kbps peer cap */
        if (dijun_bt_lhdcv5_build_avdtp_ie(&loc, ie_loc) != 0 ||
            dijun_bt_lhdcv5_build_avdtp_ie(&peer, ie_peer) != 0 ||
            dijun_bt_lhdcv5_negotiate_avdtp(ie_loc, ie_peer, &neg) != 0) {
            fprintf(stderr, "HiResBt 0x053A/0x4C35 IE negotiation failed\n");
            return 1;
        }
        printf("[probe-ie] PASS vendor=0x%04x codec=0x%04x neg_sr=%u neg_bps=%u max_inx=%u lossless=%u\n",
               DIJUN_BT_LHDCV5_VENDOR_ID, DIJUN_BT_LHDCV5_CODEC_ID,
               neg.sample_rate_hz, (unsigned)neg.bits_per_sample,
               (unsigned)neg.max_bitrate_inx, (unsigned)neg.lossless_enable);
        if (!do_status && !do_encode && !do_fallback) return 0;
    }

    struct dijun_bt_offload_client cli;
    int rc = dijun_bt_offload_client_open(&cli, sock_path, 500u);
    if (rc != 0) {
        fprintf(stderr, "[probe] connect failed rc=%d fallback=%d reason=%u\n",
                rc, (int)cli.fallback_sw_a2dp, cli.last_fallback_reason);
        return 1;
    }

    struct dijun_bt_lhdcv5_state_resp st;
    if (do_status) {
        rc = dijun_bt_lhdcv5_client_get_state(&cli, &st);
        print_lhdcv5_state("status", &st);
        if (rc != 0) {
            dijun_bt_offload_client_close(&cli);
            return 1;
        }
    }

    if (do_encode) {
        struct dijun_bt_offload_lhdcv5_cfg cfg;
        (void)dijun_bt_lhdcv5_build_cfg(48000u, 16u, 8u, 990u, false, false, &cfg);
        rc = dijun_bt_lhdcv5_client_open_enc(&cli, &cfg, DIJUN_BT_CODEC_LDAC, &st);
        print_lhdcv5_state("open", &st);
        if (rc != 0) {
            dijun_bt_offload_client_close(&cli);
            return 1;
        }
        int16_t pcm[480]; /* 240 stereo frames @ 48kHz = 5ms = 960B */
        for (size_t i = 0; i < 480; i++) pcm[i] = (int16_t)((i * 137u) & 0x3FFFu);
        uint8_t out_buf[1024];
        struct dijun_bt_lhdcv5_encode_resp_hdr eh;
        rc = dijun_bt_lhdcv5_client_encode(&cli, pcm, (uint32_t)sizeof(pcm), 1u,
                                           out_buf, (uint32_t)sizeof(out_buf), &eh);
        printf("[encode] rc=%d bytes=%u frames=%u kbps=%u spf=%u fb=%u\n",
               rc, eh.encoded_bytes, eh.encoded_frames,
               eh.effective_bitrate_kbps, eh.samples_per_frame, eh.fallback_engaged);
        (void)dijun_bt_lhdcv5_client_close_enc(&cli, &st);
        if (rc != 0) {
            dijun_bt_offload_client_close(&cli);
            return 1;
        }
    }

    if (do_fallback) {
        struct dijun_bt_offload_lhdcv5_cfg bad;
        memset(&bad, 0, sizeof(bad));
        bad.sample_rate_hz = 12345u; /* invalid */
        rc = dijun_bt_lhdcv5_client_open_enc(&cli, &bad, DIJUN_BT_CODEC_LDAC, &st);
        print_lhdcv5_state("fallback", &st);
        if (rc == 0 || st.fallback_engaged == 0u || st.fallback_target_codec != DIJUN_BT_CODEC_LDAC) {
            dijun_bt_offload_client_close(&cli);
            return 1;
        }
    }

    dijun_bt_offload_client_close(&cli);
    return 0;
}
