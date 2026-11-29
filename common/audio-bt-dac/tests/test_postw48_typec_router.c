/* SPDX-License-Identifier: Apache-2.0
 * test_postw48_typec_router.c - 3-mode (Normal / ASan+UBSan+LSan / TSan) test suite for
 * Post-Wave 4.8 Type-C Audio Router:
 *   - 15ms pre-route mute anti-pop handshake before route switch across 20 plug/unplug cycles
 *   - CTIA vs OMTP adaptive pole standard detection on fsa4480/hl5281
 *   - 3-button inline remote keymap (Play/Pause, Vol+, Vol-, VoiceAssist)
 *   - External USB DAC Bit-Perfect stream0 capability detection (384kHz + DSD)
 *   - W45-R2 DP_AUX -> IN_CALL -> EARPIECE privacy fallback & HPD debounce regression
 */
#define _GNU_SOURCE
#include "dijun_sidecar_bridge.h"
#define DIJUN_TYPEC_AUDIO_LIB
#include "../src/typec_audio/dijun_typec_audio_router.c"

#include <dirent.h>
#include <pthread.h>
#include <sys/stat.h>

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

static void mk_dir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        (void)write(fd, s, strlen(s));
        close(fd);
    }
}

struct bridge_loop_arg {
    struct dijun_bridge_server *srv;
    volatile int stop;
};

static void *bridge_loop(void *arg) {
    struct bridge_loop_arg *a = (struct bridge_loop_arg *)arg;
    while (!__atomic_load_n(&a->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(a->srv, 10);
    }
    return NULL;
}

int main(void) {
    int fd0 = count_open_fds();
    char tmpl[] = "/tmp/postw48_typec_XXXXXX";
    char *tmp = mkdtemp(tmpl);
    CHECK(tmp != NULL, "mkdtemp");
    if (!tmp) return 1;

    char sock_dir[256], sock_path[320], diag_br[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/sock", tmp);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(diag_br, sizeof(diag_br), "%s/bridge.log", tmp);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);

    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg = {
        .sock_dir = sock_dir,
        .stage_mask = 0x1Fu,
        .audio_only = true,
        .mock_audio = true,
        .enable_extra_uid = true,
        .extra_allowed_uid = getuid(),
        .deny_endpoint_subsys = -1,
    };
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "init bridge");
    struct bridge_loop_arg ba = { .srv = &srv, .stop = 0 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, bridge_loop, &ba) == 0, "start bridge thread");

    /* 1. Inline 3-button remote mapping */
    CHECK(typec_audio_map_remote_keycode(164u) == DIJUN_HS_BTN_PLAY_PAUSE, "KEY_PLAYPAUSE mapped");
    CHECK(typec_audio_map_remote_keycode(226u) == DIJUN_HS_BTN_PLAY_PAUSE, "KEY_MEDIA mapped");
    CHECK(typec_audio_map_remote_keycode(115u) == DIJUN_HS_BTN_VOL_UP, "KEY_VOLUMEUP mapped");
    CHECK(typec_audio_map_remote_keycode(114u) == DIJUN_HS_BTN_VOL_DOWN, "KEY_VOLUMEDOWN mapped");
    CHECK(typec_audio_map_remote_keycode(582u) == DIJUN_HS_BTN_VOICE_ASSIST, "KEY_VOICECOMMAND mapped");

    /* 2. Build sysroot with fsa4480 OMTP analog headset + 20 rapid plug/unplug cycles verifying pre_mute */
    char sr_analog[256], sr_empty[256], sr_dac[256], sr_dp[256], p[384];
    snprintf(sr_analog, sizeof(sr_analog), "%s/analog", tmp);
    snprintf(sr_empty, sizeof(sr_empty), "%s/empty", tmp);
    snprintf(sr_dac, sizeof(sr_dac), "%s/dac", tmp);
    snprintf(sr_dp, sizeof(sr_dp), "%s/dp", tmp);

    snprintf(p, sizeof(p), "%s/sys/bus/i2c/devices/0-0042", sr_analog); mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/sys/class/switch/h2w", sr_analog); mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/sys/bus/i2c/devices/0-0042/audio_sw_switch_mode", sr_analog);
    write_file_str(p, "HEADSET_MODE: 3\n");
    snprintf(p, sizeof(p), "%s/sys/bus/i2c/devices/0-0042/mic_gnd_swap", sr_analog);
    write_file_str(p, "1\n"); /* OMTP pole standard */
    snprintf(p, sizeof(p), "%s/sys/class/switch/h2w/state", sr_analog);
    write_file_str(p, "1\n");

    mk_dir_p(sr_empty);

    for (int cyc = 0; cyc < 20; cyc++) {
        struct typec_audio_probe_result r_in, r_out;
        CHECK(typec_audio_apply_auto(sr_analog, sock_path, 0u, &r_in) == 0, "plug analog headset");
        CHECK(r_in.selected_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADSET, "route == WIRED_HEADSET");
        CHECK(r_in.pole_standard == POLE_STD_OMTP, "OMTP pole standard detected");
        CHECK(r_in.pre_mute_sent == 1u, "pre-route 15ms anti-pop mute sent on plug");

        CHECK(typec_audio_apply_auto(sr_empty, sock_path, 0u, &r_out) == 0, "unplug analog headset");
        CHECK(r_out.selected_out_route == DIJUN_AUDIO_ROUTE_SPEAKER, "route restored == SPEAKER");
        CHECK(r_out.pre_mute_sent == 1u, "pre-route 15ms anti-pop mute sent on unplug");
    }
    CHECK(srv.audio.stat_preroute_mutes >= 40u, "40 pre-route anti-pop mutes recorded by bridge");

    /* 3. External USB DAC Bit-Perfect probe (384kHz + DSD) */
    snprintf(p, sizeof(p), "%s/proc/asound/card2", sr_dac); mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/dev/snd", sr_dac); mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/proc/asound/cards", sr_dac);
    write_file_str(p, " 0 [xring]: xring\n 2 [ES9280]: USB-Audio - HiFi ES9280C Pro DAC\n");
    snprintf(p, sizeof(p), "%s/proc/asound/card2/usbid", sr_dac);
    write_file_str(p, "152a:8750\n");
    snprintf(p, sizeof(p), "%s/proc/asound/card2/stream0", sr_dac);
    write_file_str(p, "Playback:\n  Format: S32_LE\n  Rates: 44100, 96000, 192000, 384000\n  Format: SPECIAL DSD_U32_BE\n");
    snprintf(p, sizeof(p), "%s/dev/snd/pcmC2D0p", sr_dac);
    write_file_str(p, "");

    struct typec_audio_probe_result r_dac;
    CHECK(typec_audio_apply_auto(sr_dac, sock_path, 0u, &r_dac) == 0, "apply USB DAC auto");
    CHECK(r_dac.selected_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET, "USB DAC selected");
    CHECK(r_dac.usb_dac_bit_perfect_ready == 1 && r_dac.usb_dac_max_rate_hz == 384000u &&
          r_dac.usb_dac_supports_dsd == 1, "USB DAC 384kHz + DSD Bit-Perfect probed");

    /* 4. W45-R2 Privacy Fallback regression: DP_AUX active -> cellular IN_CALL -> EARPIECE! */
    snprintf(p, sizeof(p), "%s/data/vendor/dijun", sr_dp); mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/dp_audio.state", sr_dp);
    write_file_str(p, "connected=1\naudio_sink=1\nsad_count=1\nmax_channels=2\nsample_rates_mask=0x7\n");

    struct typec_audio_probe_result r_dp, r_call;
    CHECK(typec_audio_apply_auto(sr_dp, sock_path, 0u, &r_dp) == 0, "apply DP-1 sink");
    CHECK(r_dp.selected_out_route == DIJUN_AUDIO_ROUTE_DP_AUX, "DP-1 active in media mode");
    CHECK(xr_audio_set_call_mode(&srv.audio, DIJUN_AUDIO_MODE_IN_CALL) == 0, "enter cellular IN_CALL");
    CHECK(typec_audio_apply_auto(sr_dp, sock_path, 0u, &r_call) == 0, "arbitrate DP-1 during IN_CALL");
    CHECK(r_call.selected_out_route == DIJUN_AUDIO_ROUTE_EARPIECE, "W45-R2 privacy fallback DP_AUX -> EARPIECE");
    CHECK(xr_audio_set_call_mode(&srv.audio, DIJUN_AUDIO_MODE_NORMAL) == 0, "leave IN_CALL");

    /* 5. HPD Debouncer glitch immunity */
    struct typec_dp_debouncer db;
    typec_dp_debouncer_init(&db, false, 250u);
    bool eff = false;
    CHECK(!typec_dp_debouncer_update(&db, true, 1000ull, 250u, &eff) && !eff, "HPD glitch <250ms ignored");
    CHECK(!typec_dp_debouncer_update(&db, false, 1100ull, 250u, &eff) && !eff, "HPD glitch cancelled");
    CHECK(!typec_dp_debouncer_update(&db, true, 2000ull, 250u, &eff) && !eff, "HPD stable start");
    CHECK(typec_dp_debouncer_update(&db, true, 2260ull, 250u, &eff) && eff, "HPD committed after >=250ms");

    __atomic_store_n(&ba.stop, 1, __ATOMIC_RELEASE);
    pthread_join(th, NULL);
    dijun_bridge_shutdown(&srv);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK(fd_delta == 0, "zero fd leak");
    printf("SUMMARY_TYPEC_ROUTER pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
