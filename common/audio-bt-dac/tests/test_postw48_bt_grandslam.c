/* SPDX-License-Identifier: Apache-2.0
 * test_postw48_bt_grandslam.c - 3-mode (Normal / ASan+UBSan+LSan / TSan) verification suite for
 * Post-Wave 4.8 Pillar 2: Wireless Lossless BT Grand Slam (LHDC V5 + L2HC + LDAC + LC3 + AAC + SBC),
 * HiResBt 0x053A/0x4C35 AVDTP negotiation, RFC 3550 RTP packetizer, ABR step engine,
 * OpenHarmony bluetooth_service LHDC V5 plugin adapter over audio.v1 with mock_lhdcv5.so,
 * IN_CALL preemption fallback, and 8-thread TSan concurrency.
 */
#define _GNU_SOURCE
#include "dijun_sidecar_bridge.h"
#include "dijun_btaudio_offload_shim.h"
#include "a2dp_codec_lhdcv5_adapter.h"

#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

struct srv_runner {
    struct dijun_bridge_server *srv;
    volatile int stop;
};

static void *srv_thread(void *arg) {
    struct srv_runner *r = (struct srv_runner *)arg;
    while (!__atomic_load_n(&r->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(r->srv, 10);
    }
    return NULL;
}

static void test_grandslam_arbiter_and_vendor_ies(void) {
    uint32_t full_local = dijun_bt_grandslam_local_cap_mask(true, true);
    CHECK(full_local == DIJUN_BT_GRANDSLAM_CAP_ALL, "Grand Slam local mask covers all 6 codecs");

    /* Hi-Res priority: LHDC V5 > L2HC > LDAC > LC3 > AAC > SBC */
    CHECK(dijun_bt_grandslam_select_codec(DIJUN_BT_GRANDSLAM_CAP_ALL, full_local, 0u, false) == DIJUN_BT_CODEC_LHDC_V5,
          "default hi-res selects LHDC V5");
    CHECK(dijun_bt_grandslam_select_codec(DIJUN_BT_GRANDSLAM_CAP_L2HC | DIJUN_BT_GRANDSLAM_CAP_LDAC | DIJUN_BT_GRANDSLAM_CAP_AAC,
                                          full_local, 0u, false) == DIJUN_BT_CODEC_L2HC,
          "Huawei buds select L2HC");
    CHECK(dijun_bt_grandslam_select_codec(DIJUN_BT_GRANDSLAM_CAP_LDAC | DIJUN_BT_GRANDSLAM_CAP_AAC,
                                          full_local, 0u, false) == DIJUN_BT_CODEC_LDAC,
          "Sony buds select LDAC");
    CHECK(dijun_bt_grandslam_select_codec(DIJUN_BT_GRANDSLAM_CAP_ALL, full_local, 0u, true) == DIJUN_BT_CODEC_LC3,
          "low-latency gaming selects LC3");
    CHECK(dijun_bt_grandslam_select_codec(DIJUN_BT_GRANDSLAM_CAP_ALL, full_local, DIJUN_BT_CODEC_LDAC, false) == DIJUN_BT_CODEC_LDAC,
          "explicit user preference respected");

    /* Vendor AVDTP IE identification */
    uint8_t lhdcv5_ie[11];
    dijun_bt_lhdcv5_get_source_ie(lhdcv5_ie);
    CHECK(dijun_bt_lhdcv5_identify_vendor_ie(lhdcv5_ie, 11u) == DIJUN_BT_CODEC_LHDC_V5, "identify HiResBt LHDC V5 IE");
    uint8_t l2hc_ie[6] = { 0x7D, 0x02, 0x00, 0x00, 0x37, 0x4C };
    CHECK(dijun_bt_lhdcv5_identify_vendor_ie(l2hc_ie, 6u) == DIJUN_BT_CODEC_L2HC, "identify Huawei L2HC IE");
    uint8_t ldac_ie[6] = { 0x2D, 0x01, 0x00, 0x00, 0xAA, 0x00 };
    CHECK(dijun_bt_lhdcv5_identify_vendor_ie(ldac_ie, 6u) == DIJUN_BT_CODEC_LDAC, "identify Sony LDAC IE");

    /* ABR step engine */
    CHECK(dijun_bt_lhdcv5_abr_step(8u, 1u, 12u, -88, 0u, 2u) == 6u, "ABR steps down 2 on severe drops");
    CHECK(dijun_bt_lhdcv5_abr_step(6u, 1u, 12u, -55, 0u, 0u) == 7u, "ABR steps up 1 on strong RF");
    CHECK(dijun_bt_lhdcv5_abr_step(1u, 1u, 12u, -90, 8u, 5u) == 1u, "ABR respects min_inx");
    CHECK(dijun_bt_lhdcv5_abr_step(12u, 1u, 12u, -45, 0u, 0u) == 12u, "ABR respects max_inx");

    /* RTP packetizer */
    uint8_t enc[32];
    memset(enc, 0xA5, sizeof(enc));
    uint8_t rtp[64];
    uint32_t rtp_len = 0u;
    CHECK(dijun_bt_lhdcv5_rtp_packetize(0x1234u, 0x00010203u, 0xCAFEBABEu, 4u, 7u,
                                        enc, sizeof(enc), rtp, sizeof(rtp), &rtp_len) == 0,
          "RTP packetize LHDC V5");
    CHECK(rtp_len == 14u + 32u && rtp[0] == 0x80u && rtp[1] == 96u &&
          rtp[2] == 0x12u && rtp[3] == 0x34u && rtp[12] == (4u << 2) && rtp[13] == 7u,
          "RTP header & HiResBt 2-byte media payload header valid");
}

struct abr_tsan_arg {
    struct dijun_bridge_server *srv;
    int tid;
};

static void *tsan_lhdcv5_worker(void *arg) {
    struct abr_tsan_arg *a = (struct abr_tsan_arg *)arg;
    for (int i = 0; i < 40; i++) {
        struct dijun_bt_lhdcv5_state_resp st;
        xr_btaudio_lhdcv5_get_state(&a->srv->audio.bt_lhdcv5, &st);
        uint32_t mask = dijun_bt_grandslam_local_cap_mask(true, (i & 1) != 0);
        (void)dijun_bt_grandslam_select_codec(DIJUN_BT_GRANDSLAM_CAP_ALL, mask, 0u, (i & 2) != 0);
    }
    return NULL;
}

static void test_ohos_plugin_adapter_e2e(const char *tmpdir) {
    char sock_dir[256], sock_path[320], diag_br[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/bt_sock", tmpdir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(diag_br, sizeof(diag_br), "%s/bt_bridge.log", tmpdir);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);

    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg = {
        .sock_dir = sock_dir,
        .stage_mask = 0x1Fu,
        .audio_only = true,
        .mock_audio = false, /* loads DIJUN_LHDCV5_LIB_PATH mock_lhdcv5.so! */
        .enable_extra_uid = true,
        .extra_allowed_uid = getuid(),
        .deny_endpoint_subsys = -1,
    };
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "bridge init for LHDC V5 plugin E2E");

    struct srv_runner runner = { .srv = &srv, .stop = 0 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, srv_thread, &runner) == 0, "spawn bridge thread");

    /* Build Xiaomi Buds peer LHDC V5 11B IE (96kHz, 24bit, 1000kbps, Lossless + LL) */
    struct dijun_bt_offload_lhdcv5_cfg peer_cfg;
    CHECK(dijun_bt_lhdcv5_build_cfg(96000u, 24u, 8u, 990u, true, true, &peer_cfg) == 0, "build peer LHDC V5 cfg");
    uint8_t peer_ie[11];
    CHECK(dijun_bt_lhdcv5_build_avdtp_ie(&peer_cfg, peer_ie) == 0, "build peer 11B IE");
    CHECK(ohos_a2dp_lhdcv5_is_peer_ie_compatible(peer_ie, 11u), "peer IE compatible with local source caps");

    struct ohos_a2dp_lhdcv5_session sess;
    CHECK(ohos_a2dp_lhdcv5_init(&sess, 0x11223344u) == 0, "init OHOS LHDC V5 adapter session");
    CHECK(ohos_a2dp_lhdcv5_negotiate_and_open(&sess, sock_path, peer_ie,
                                              DIJUN_BT_GRANDSLAM_CAP_ALL, 1000u) == 0,
          "negotiate & open LHDC V5 encoder over audio.v1");
    CHECK(sess.active && !sess.fallback_triggered, "LHDC V5 session active");

    /* Encode 10 stereo 24-bit/96kHz PCM chunks (480 samples/ch = 480 * 2 * 3 = 2880 bytes or 32b 3840B) into RTP */
    uint8_t pcm[480u * 2u * 4u];
    memset(pcm, 0x22, sizeof(pcm));
    uint8_t rtp[DIJUN_BT_LHDCV5_MAX_OUT_BYTES + 32u];
    for (int k = 0; k < 10; k++) {
        uint32_t rtp_len = 0u;
        CHECK(ohos_a2dp_lhdcv5_encode_to_rtp(&sess, pcm, sizeof(pcm), rtp, sizeof(rtp), &rtp_len) == 0,
              "encode LHDC V5 chunk into RTP");
        CHECK(rtp_len > 14u && rtp[0] == 0x80u && rtp[1] == 96u, "valid RTP media frame");
    }
    CHECK(sess.packets_sent == 10u, "10 LHDC V5 RTP packets sent");

    /* Live ABR step-down under simulated weak RSSI + drops */
    uint8_t before_inx = sess.cur_bitrate_inx;
    CHECK(ohos_a2dp_lhdcv5_update_abr(&sess, -88, 6u, 2u) == 0, "ABR live bitrate step-down");
    CHECK(sess.cur_bitrate_inx < before_inx, "ABR reduced bitrate index safely");

    /* Cellular IN_CALL preemption must cleanly suspend/fallback LHDC V5 without crashing */
    CHECK(xr_audio_set_call_mode(&srv.audio, DIJUN_AUDIO_MODE_IN_CALL) == 0, "enter IN_CALL");
    uint32_t rtp_len_ic = 0u;
    CHECK(ohos_a2dp_lhdcv5_encode_to_rtp(&sess, pcm, sizeof(pcm), rtp, sizeof(rtp), &rtp_len_ic) != 0,
          "IN_CALL preempts LHDC V5 encode cleanly");
    CHECK(sess.fallback_triggered && !sess.active, "LHDC V5 session records clean fallback");
    CHECK(xr_audio_set_call_mode(&srv.audio, DIJUN_AUDIO_MODE_NORMAL) == 0, "leave IN_CALL");

    ohos_a2dp_lhdcv5_close(&sess);

    /* 8-thread TSan concurrency test */
    pthread_t tw[8];
    struct abr_tsan_arg ta[8];
    for (int i = 0; i < 8; i++) {
        ta[i].srv = &srv;
        ta[i].tid = i;
        CHECK(pthread_create(&tw[i], NULL, tsan_lhdcv5_worker, &ta[i]) == 0, "spawn TSan BT worker");
    }
    for (int i = 0; i < 8; i++) pthread_join(tw[i], NULL);

    __atomic_store_n(&runner.stop, 1, __ATOMIC_RELEASE);
    pthread_join(th, NULL);
    dijun_bridge_shutdown(&srv);
}

int main(void) {
    int fd0 = count_open_fds();
    char tmp_tmpl[] = "/tmp/postw48_bt_gs_XXXXXX";
    char *tmpdir = mkdtemp(tmp_tmpl);
    CHECK(tmpdir != NULL, "mkdtemp");
    if (!tmpdir) return 1;

    test_grandslam_arbiter_and_vendor_ies();
    test_ohos_plugin_adapter_e2e(tmpdir);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK(fd_delta == 0, "zero fd leak");
    printf("SUMMARY_BT_GRANDSLAM pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
