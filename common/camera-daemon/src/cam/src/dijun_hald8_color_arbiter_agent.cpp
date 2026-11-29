/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * `/vendor/bin/dijun_hald8_color_arbiter_agent` (OHOS musl -nostdlib++ PIE)
 *
 * Companion runtime agent for Post-Wave 4.8 Dual-Stack Hald8Color Camera:
 *   - Bridges Android 17 container (`anco_hmos`) foreground package state
 *     (`/data/vendor/dijun/hald8_color_fg_pkg.state`) and screen backlight state
 *     to `DijunHald8ColorSessionArbiter` (<120ms ISP handover, 3s lock yield).
 *   - Runs `<300ms` zero-copy `inotify` + `link()` hardlink sync from
 *     `/data/dijun-shared/DCIM/Camera` into `/data/hmos_cam/hald8_color_dcim`.
 *   - Supports `--once`, `--acquire-hald8_color`, `--release-hald8_color`, `--sync-dcim`,
 *     and `--self-test` CLI modes.
 * ============================================================================ */

#include "hald8_color_session_arbiter.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace {

volatile sig_atomic_t g_stop_agent = 0;

void on_sig(int)
{
    g_stop_agent = 1;
}

bool read_screen_is_on()
{
    const char *bri_path = getenv("DIJUN_BRI_PATH");
    if (!bri_path || !bri_path[0]) {
        bri_path = "/sys/class/backlight/panel0-backlight/brightness";
    }
    int fd = open(bri_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return true;
    }
    char buf[32]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) {
        return true;
    }
    return atoi(buf) > 0;
}

void read_fg_pkg_state(const char *path, char *out_pkg, size_t cap, bool *out_fg)
{
    if (out_pkg && cap > 0u) out_pkg[0] = '\0';
    if (out_fg) *out_fg = false;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    char buf[128]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) {
        return;
    }
    for (ssize_t i = 0; i < n; ++i) {
        if (buf[i] == '\n' || buf[i] == '\r') {
            buf[i] = '\0';
            break;
        }
    }
    if (strncmp(buf, "FG:", 3) == 0) {
        if (out_fg) *out_fg = true;
        snprintf(out_pkg, cap, "%s", buf + 3);
    } else if (strncmp(buf, "BG:", 3) == 0) {
        if (out_fg) *out_fg = false;
        snprintf(out_pkg, cap, "%s", buf + 3);
    } else if (buf[0] != '\0' && strcmp(buf, "NONE") != 0) {
        if (out_fg) *out_fg = true;
        snprintf(out_pkg, cap, "%s", buf);
    }
}

} // namespace

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    struct dijun_hald8_color_arb_cfg cfg{};
    const char *fg_state_path = "/data/vendor/dijun/hald8_color_fg_pkg.state";
    bool run_once = false;
    bool cmd_acq = false;
    bool cmd_rel = false;
    bool cmd_sync = false;
    bool self_test = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            cfg.cam_sock_path = argv[++i];
        } else if (strcmp(argv[i], "--dcim-dir") == 0 && i + 1 < argc) {
            cfg.shared_dcim_dir = argv[++i];
        } else if (strcmp(argv[i], "--gallery-dir") == 0 && i + 1 < argc) {
            cfg.hmos_gallery_dir = argv[++i];
        } else if (strcmp(argv[i], "--fg-state") == 0 && i + 1 < argc) {
            fg_state_path = argv[++i];
        } else if (strcmp(argv[i], "--once") == 0) {
            run_once = true;
        } else if (strcmp(argv[i], "--acquire-hald8_color") == 0) {
            cmd_acq = true;
            run_once = true;
        } else if (strcmp(argv[i], "--release-hald8_color") == 0) {
            cmd_rel = true;
            run_once = true;
        } else if (strcmp(argv[i], "--sync-dcim") == 0) {
            cmd_sync = true;
            run_once = true;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        }
    }

    if (self_test) {
        if (DijunHald8ColorSessionArbiter::ClassifyContainerPackage("com.android.camera") != DIJUN_CAM_ROUTE_ANCO_B ||
            DijunHald8ColorSessionArbiter::ClassifyContainerPackage("com.tencent.mm") != DIJUN_CAM_ROUTE_A_SHARE) {
            return 2;
        }
        printf("DIJUN_HALD8_COLOR_ARBITER_AGENT_SELFTEST_PASS\n");
        return 0;
    }

    DijunHald8ColorSessionArbiter arb;
    if (arb.Init(&cfg) != 0) {
        return 1;
    }

    if (cmd_acq) {
        int rc = arb.NotifyContainerAppState("com.android.camera", true, 0u);
        (void)arb.SyncGalleryOnce();
        return (rc == 0) ? 0 : 1;
    }
    if (cmd_rel) {
        int rc = arb.NotifyContainerAppState("com.android.camera", false, 0u);
        (void)arb.SyncGalleryOnce();
        return (rc == 0) ? 0 : 1;
    }
    if (cmd_sync) {
        int n = arb.SyncGalleryOnce();
        return (n >= 0) ? 0 : 1;
    }

    char last_pkg[64]{};
    bool last_fg = false;
    while (!g_stop_agent) {
        char pkg[64]{};
        bool is_fg = false;
        read_fg_pkg_state(fg_state_path, pkg, sizeof(pkg), &is_fg);
        if (pkg[0] != '\0' && (is_fg != last_fg || strcmp(pkg, last_pkg) != 0)) {
            (void)arb.NotifyContainerAppState(pkg, is_fg, 0u);
            snprintf(last_pkg, sizeof(last_pkg), "%s", pkg);
            last_fg = is_fg;
        } else if (pkg[0] == '\0' && last_fg && last_pkg[0] != '\0') {
            (void)arb.NotifyContainerAppState(last_pkg, false, 0u);
            last_pkg[0] = '\0';
            last_fg = false;
        }
        arb.NotifyScreenState(read_screen_is_on());
        (void)arb.Tick();
        if (run_once) {
            break;
        }
        usleep(50000); /* 50ms poll + non-blocking inotify drain (<100ms total latency) */
    }
    return 0;
}
