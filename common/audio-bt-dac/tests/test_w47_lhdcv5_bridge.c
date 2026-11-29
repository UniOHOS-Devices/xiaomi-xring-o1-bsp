/* SPDX-License-Identifier: Apache-2.0
 * test_w47_lhdcv5_bridge.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan) stress &
 * contract verification suite for Track 2 LHDC V5 Sidecar bridge + HiResBt AVDTP IE
 * + seamless LDAC/AAC/SBC fallback + SessionReaper + fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_btaudio_offload_shim.h"
#include "dijun_sidecar_bridge.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                 \
    do {                                                                 \
        if (cond) {                                                      \
            g_pass++;                                                    \
        } else {                                                         \
            g_fail++;                                                    \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        }                                                                \
    } while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

struct bridge_thread_arg {
    struct dijun_bridge_server *srv;
    _Atomic int stop;
};

static void *bridge_loop(void *arg) {
    struct bridge_thread_arg *a = (struct bridge_thread_arg *)arg;
    while (!atomic_load_explicit(&a->stop, memory_order_acquire)) {
        (void)dijun_bridge_poll_once(a->srv, 10);
    }
    return NULL;
}

struct stress_arg {
    const char *sock_path;
    int         tid;
    int         iters;
    int         ok_ops;
};

static void *stress_worker(void *arg) {
    struct stress_arg *a = (struct stress_arg *)arg;
    struct dijun_bt_offload_client cli;
    if (dijun_bt_offload_client_open(&cli, a->sock_path, 500u) != 0) return NULL;
    for (int i = 0; i < a->iters; i++) {
        struct dijun_bt_lhdcv5_state_resp st;
        if (dijun_bt_lhdcv5_client_get_state(&cli, &st) == 0 &&
            st.abi_ver == DIJUN_BT_LHDCV5_ABI_VER) {
            a->ok_ops++;
        }
    }
    dijun_bt_offload_client_close(&cli);
    return NULL;
}

static void test_1_avdtp_hi_res_bt_ie_negotiation(void) {
    struct dijun_bt_offload_lhdcv5_cfg loc, peer, neg;
    uint8_t ie_loc[11], ie_peer[11];

    CHECK(dijun_bt_lhdcv5_build_cfg(96000u, 24u, 8u, 990u, true, true, &loc) == 0,
          "build local 96k/24b lossless+LL cfg");
    CHECK(dijun_bt_lhdcv5_build_cfg(96000u, 24u, 7u, 990u, false, true, &peer) == 0,
          "build peer 96k/24b 900k+LL cfg");
    peer.max_bitrate_inx = 7u;

    CHECK(dijun_bt_lhdcv5_build_avdtp_ie(&loc, ie_loc) == 0, "build local AVDTP IE");
    CHECK(dijun_bt_lhdcv5_build_avdtp_ie(&peer, ie_peer) == 0, "build peer AVDTP IE");
    CHECK(ie_loc[0] == 0x3Au && ie_loc[1] == 0x05u && ie_loc[4] == 0x35u && ie_loc[5] == 0x4Cu,
          "HiResBt 0x053A / 0x4C35 LE wire header exact");

    /* Multi-rate local capability advertising 48k+96k+192k and 16b+24b */
    ie_loc[6] = 0x15u; /* 192k | 96k | 48k */
    ie_loc[7] = (uint8_t)((ie_loc[7] & 0xF8u) | 0x06u); /* 24b | 16b */
    CHECK(dijun_bt_lhdcv5_negotiate_avdtp(ie_loc, ie_peer, &neg) == 0, "negotiate 96k/24b succeeds");
    CHECK(neg.sample_rate_hz == 96000u && neg.bits_per_sample == 24u &&
          neg.max_bitrate_inx == 7u && neg.lossless_enable == 0u && neg.low_latency == 1u,
          "negotiated intersection selects exact highest common params");

    /* Non-HiResBt peer IE (e.g. Sony LDAC 0x012D/0x00AA) MUST reject -> fallback */
    uint8_t ldac_ie[11] = { 0x2Du, 0x01u, 0x00u, 0x00u, 0xAAu, 0x00u, 0x3Fu, 0x07u, 0x11u, 0x00u, 0x00u };
    CHECK(dijun_bt_lhdcv5_negotiate_avdtp(ie_loc, ldac_ie, &neg) == -95,
          "non-HiResBt IE rejected with -ENOTSUP for fallback");

    /* Disjoint sample rates MUST fail cleanly */
    ie_peer[6] = 0x20u; /* 44.1k only, not in ie_loc */
    CHECK(dijun_bt_lhdcv5_negotiate_avdtp(ie_loc, ie_peer, &neg) == -22,
          "disjoint sample rate IE rejected cleanly");
}

static void test_2_direct_encoder_matrix_and_fallbacks(const char *mock_so_path) {
    struct xr_audio_ctx audio;
    CHECK(xr_audio_init(&audio, true) == 0, "xr_audio_init(mock=true) succeeds");

    /* A. Missing library MUST fail cleanly and engage fallback to LDAC */
    setenv("DIJUN_LHDCV5_LIB_PATH", "NONE", 1);
    struct dijun_bt_lhdcv5_open_req req;
    struct dijun_bt_lhdcv5_state_resp st;
    memset(&req, 0, sizeof(req));
    CHECK(dijun_bt_lhdcv5_build_cfg(48000u, 16u, 8u, 990u, false, false, &req.cfg) == 0,
          "build 48k/16b cfg");
    req.fallback_codec_hint = DIJUN_BT_CODEC_LDAC;
    CHECK(xr_btaudio_lhdcv5_open(&audio.bt_lhdcv5, &audio, &req, &st) == -ENOENT,
          "missing liblhdcv5.so returns -ENOENT");
    CHECK(st.active == 0u && st.lib_loaded == 0u && st.fallback_engaged == 1u &&
          st.fallback_reason == DIJUN_BT_FALLBACK_LHDCV5_ERR &&
          st.fallback_target_codec == DIJUN_BT_CODEC_LDAC && st.fallback_count == 1u,
          "missing lib engages LDAC fallback cleanly");

    /* B. Load real ABI mock_lhdcv5.so and exercise full sample-rate & bit-depth matrix */
    setenv("DIJUN_LHDCV5_LIB_PATH", mock_so_path, 1);
    unsetenv("DIJUN_MOCK_LHDCV5_FAIL_MODE");

    struct { uint32_t sr; uint8_t bps; uint32_t exp_spf; uint8_t br; uint32_t exp_kbps; bool ll; } matrix[] = {
        {  44100u, 16u, 240u,  6u,  500u, false },
        {  48000u, 16u, 240u,  7u,  900u, false },
        {  48000u, 24u, 240u,  8u, 1000u, true  },
        {  96000u, 24u, 480u, 10u, 1200u, true  },
        { 192000u, 32u, 960u, 12u, 1400u, false },
    };
    uint8_t pcm_buf[16384];
    uint8_t enc_buf[2048];
    for (size_t k = 0; k < sizeof(pcm_buf); k++) pcm_buf[k] = (uint8_t)((k * 29u + 7u) & 0xFFu);

    for (size_t i = 0; i < sizeof(matrix) / sizeof(matrix[0]); i++) {
        memset(&req, 0, sizeof(req));
        CHECK(dijun_bt_lhdcv5_build_cfg(matrix[i].sr, matrix[i].bps, matrix[i].br, 990u,
                                        matrix[i].ll, false, &req.cfg) == 0,
              "build matrix cfg");
        CHECK(xr_btaudio_lhdcv5_open(&audio.bt_lhdcv5, &audio, &req, &st) == 0,
              "open LHDC V5 matrix entry");
        CHECK(st.active == 1u && st.lib_loaded == 1u && st.fallback_engaged == 0u &&
              st.samples_per_frame == matrix[i].exp_spf &&
              st.effective_bitrate_kbps == matrix[i].exp_kbps &&
              st.lossless_enabled == (matrix[i].ll ? 1u : 0u),
              "matrix open state matches OS4 liblhdcv5 ABI");

        uint32_t bps_bytes = (matrix[i].bps == 16u) ? 2u : 4u;
        uint32_t pcm_len = matrix[i].exp_spf * 2u * bps_bytes;
        struct dijun_bt_lhdcv5_encode_resp_hdr eh;
        CHECK(xr_btaudio_lhdcv5_encode(&audio.bt_lhdcv5, &audio, pcm_buf, pcm_len,
                                       enc_buf, (uint32_t)sizeof(enc_buf), &eh) == 0,
              "encode 5ms PCM frame");
        CHECK(eh.encoded_bytes >= 16u && eh.encoded_bytes <= 990u &&
              eh.encoded_frames == 1u && eh.samples_per_frame == matrix[i].exp_spf &&
              enc_buf[0] == 0x4Cu && enc_buf[1] == 0x35u,
              "encoded LHDC V5 payload valid");
    }

    /* C. Dynamic target bitrate switch (900 -> 1400 -> ABR) & lossless toggle */
    struct dijun_bt_lhdcv5_bitrate_req breq = { .bitrate_inx = 7u, .set_user_target = 1u, .lossless_enable = 1u };
    CHECK(xr_btaudio_lhdcv5_set_bitrate(&audio.bt_lhdcv5, &breq, &st) == 0 &&
          st.target_bitrate_inx == 7u && st.effective_bitrate_kbps == 900u &&
          st.lossless_enabled == 1u, "dynamic bitrate switch to 900kbps + lossless ON");
    breq.bitrate_inx = DIJUN_BT_LHDCV5_BITRATE_INX_ABR;
    breq.lossless_enable = 0u;
    CHECK(xr_btaudio_lhdcv5_set_bitrate(&audio.bt_lhdcv5, &breq, &st) == 0 &&
          st.target_bitrate_inx == 13u && st.effective_bitrate_kbps == 99999u &&
          st.lossless_enabled == 0u, "dynamic bitrate switch to ABR + lossless OFF");

    /* D. Encode error fault injection MUST tear down cleanly and engage fallback */
    setenv("DIJUN_MOCK_LHDCV5_FAIL_MODE", "enc_process", 1);
    struct dijun_bt_lhdcv5_encode_resp_hdr eh_fail;
    CHECK(xr_btaudio_lhdcv5_encode(&audio.bt_lhdcv5, &audio, pcm_buf, 960u,
                                   enc_buf, (uint32_t)sizeof(enc_buf), &eh_fail) == -EIO,
          "encode failure returns -EIO");
    xr_btaudio_lhdcv5_get_state(&audio.bt_lhdcv5, &st);
    CHECK(st.active == 0u && st.fallback_engaged == 1u &&
          st.fallback_reason == DIJUN_BT_FALLBACK_LHDCV5_ERR && st.encode_errors == 1u,
          "encode failure tears down handle and engages fallback");
    unsetenv("DIJUN_MOCK_LHDCV5_FAIL_MODE");

    /* E. IN_CALL preemption MUST drop LHDC V5 and block new open with -EBUSY */
    memset(&req, 0, sizeof(req));
    (void)dijun_bt_lhdcv5_build_cfg(48000u, 16u, 8u, 990u, false, false, &req.cfg);
    req.fallback_codec_hint = DIJUN_BT_CODEC_AAC;
    CHECK(xr_btaudio_lhdcv5_open(&audio.bt_lhdcv5, &audio, &req, &st) == 0, "re-open before IN_CALL");
    CHECK(xr_audio_set_call_mode(&audio, DIJUN_AUDIO_MODE_IN_CALL) == 0, "enter IN_CALL");
    xr_btaudio_lhdcv5_get_state(&audio.bt_lhdcv5, &st);
    CHECK(st.active == 0u && st.fallback_engaged == 1u &&
          st.fallback_reason == DIJUN_BT_FALLBACK_IN_CALL_BUSY &&
          st.fallback_target_codec == DIJUN_BT_CODEC_AAC,
          "IN_CALL preempts active LHDC V5 encoder");
    CHECK(xr_btaudio_lhdcv5_open(&audio.bt_lhdcv5, &audio, &req, &st) == -EBUSY,
          "IN_CALL rejects new LHDC V5 open with -EBUSY");
    CHECK(xr_audio_set_call_mode(&audio, DIJUN_AUDIO_MODE_NORMAL) == 0, "leave IN_CALL");

    /* F. Invalid config rejected with INVALID_CODEC & SBC fallback hint */
    memset(&req, 0, sizeof(req));
    req.cfg.sample_rate_hz = 22050u;
    req.cfg.bits_per_sample = 16u;
    req.fallback_codec_hint = DIJUN_BT_CODEC_SBC;
    CHECK(xr_btaudio_lhdcv5_open(&audio.bt_lhdcv5, &audio, &req, &st) == -EINVAL &&
          st.fallback_engaged == 1u && st.fallback_reason == DIJUN_BT_FALLBACK_INVALID_CODEC &&
          st.fallback_target_codec == DIJUN_BT_CODEC_SBC,
          "invalid sample rate engages SBC fallback");

    xr_audio_deinit(&audio);
}

static void test_3_e2e_ipc_reaper_and_concurrency(const char *mock_so_path) {
    setenv("DIJUN_LHDCV5_LIB_PATH", mock_so_path, 1);
    unsetenv("DIJUN_MOCK_LHDCV5_FAIL_MODE");

    char sock_dir[128];
    snprintf(sock_dir, sizeof(sock_dir), "/tmp/w47_lhdcv5_e2e_%d", (int)getpid());
    (void)mkdir(sock_dir, 0700);
    char audio_sock[256];
    snprintf(audio_sock, sizeof(audio_sock), "%s/audio.v1", sock_dir);

    struct dijun_bridge_cfg bcfg;
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.sock_dir = sock_dir;
    bcfg.stage_mask = 1u;
    bcfg.audio_only = true;
    bcfg.mock_audio = true;
    bcfg.enable_extra_uid = true;
    bcfg.extra_allowed_uid = getuid();

    struct dijun_bridge_server srv;
    CHECK(dijun_bridge_init(&srv, &bcfg) == 0, "E2E bridge init succeeds");

    struct bridge_thread_arg barg = { .srv = &srv };
    atomic_init(&barg.stop, 0);
    pthread_t btid;
    CHECK(pthread_create(&btid, NULL, bridge_loop, &barg) == 0, "start bridge thread");

    struct dijun_bt_offload_client cli;
    CHECK(dijun_bt_offload_client_open(&cli, audio_sock, 500u) == 0, "connect OHOS shim client");

    /* Full E2E LHDC V5 open -> encode -> set_bitrate -> encode -> close */
    struct dijun_bt_offload_lhdcv5_cfg cfg;
    struct dijun_bt_lhdcv5_state_resp st;
    CHECK(dijun_bt_lhdcv5_build_cfg(96000u, 24u, 8u, 990u, true, false, &cfg) == 0, "build E2E 96k/24b cfg");
    CHECK(dijun_bt_lhdcv5_client_open_enc(&cli, &cfg, DIJUN_BT_CODEC_LDAC, &st) == 0 &&
          st.active == 1u && st.samples_per_frame == 480u && st.effective_bitrate_kbps == 1000u,
          "E2E LHDC V5 open active 96k/24b 1000kbps");

    uint8_t pcm[3840]; /* 480 frames * 2ch * 4B */
    for (size_t i = 0; i < sizeof(pcm); i++) pcm[i] = (uint8_t)(i & 0xFFu);
    uint8_t enc_out[1024];
    struct dijun_bt_lhdcv5_encode_resp_hdr eh;
    CHECK(dijun_bt_lhdcv5_client_encode(&cli, pcm, (uint32_t)sizeof(pcm), 1u,
                                        enc_out, (uint32_t)sizeof(enc_out), &eh) == 0 &&
          eh.encoded_frames == 1u && eh.encoded_bytes > 0u &&
          enc_out[0] == 0x4Cu && enc_out[1] == 0x35u,
          "E2E LHDC V5 encode over SOCK_SEQPACKET succeeds");

    CHECK(dijun_bt_lhdcv5_client_set_bitrate(&cli, 12u, true, 0u, &st) == 0 &&
          st.effective_bitrate_kbps == 1400u && st.lossless_enabled == 0u,
          "E2E LHDC V5 set bitrate 1400kbps + lossless OFF");

    CHECK(dijun_bt_lhdcv5_client_encode(&cli, pcm, (uint32_t)sizeof(pcm), 2u,
                                        enc_out, (uint32_t)sizeof(enc_out), &eh) == 0 &&
          eh.effective_bitrate_kbps == 1400u && eh.lossless_active == 0u,
          "E2E second encode reflects 1400kbps");

    /* Verify SessionReaper cleans up active LHDC V5 handle on abrupt client disconnect */
    dijun_bt_offload_client_close(&cli);
    usleep(50000);
    struct dijun_bt_offload_client cli2;
    CHECK(dijun_bt_offload_client_open(&cli2, audio_sock, 500u) == 0, "reconnect client2");
    CHECK(dijun_bt_lhdcv5_client_get_state(&cli2, &st) == 0 &&
          st.active == 0u && st.fallback_engaged == 1u &&
          st.fallback_reason == DIJUN_BT_FALLBACK_CLIENT_DISCONNECT,
          "SessionReaper reaps LHDC V5 handle on disconnect and engages fallback");

    /* 8-thread concurrent telemetry stress (TSan clean) */
    pthread_t wtids[8];
    struct stress_arg wargs[8];
    for (int t = 0; t < 8; t++) {
        wargs[t].sock_path = audio_sock;
        wargs[t].tid = t;
        wargs[t].iters = 20;
        wargs[t].ok_ops = 0;
        CHECK(pthread_create(&wtids[t], NULL, stress_worker, &wargs[t]) == 0, "spawn stress worker");
    }
    int total_ok = 0;
    for (int t = 0; t < 8; t++) {
        pthread_join(wtids[t], NULL);
        total_ok += wargs[t].ok_ops;
    }
    CHECK(total_ok == 160, "8-thread x 20-iter LHDC V5 concurrent telemetry == 160/160");

    dijun_bt_offload_client_close(&cli2);
    atomic_store_explicit(&barg.stop, 1, memory_order_release);
    pthread_join(btid, NULL);
    dijun_bridge_shutdown(&srv);
    (void)unlink(audio_sock);
    (void)rmdir(sock_dir);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s /path/to/libmock_lhdcv5.so\n", argv[0]);
        return 2;
    }
    const char *mock_so = argv[1];
    int fds_before = count_open_fds();

    test_1_avdtp_hi_res_bt_ie_negotiation();
    test_2_direct_encoder_matrix_and_fallbacks(mock_so);
    test_3_e2e_ipc_reaper_and_concurrency(mock_so);

    int fds_after = count_open_fds();
    int fd_delta = fds_after - fds_before;
    CHECK(fd_delta == 0, "zero fd leak (fd_delta == 0)");

    printf("TEST_W47_LHDCV5_BRIDGE: pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
