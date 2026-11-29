/* SPDX-License-Identifier: Apache-2.0
 * dp_ws_v2_main.c - Daemon & CLI entry for out/dijun_dp_workstation_daemon (v2).
 *
 * BH#13 Fix:
 *   - Blocks on NETLINK_KOBJECT_UEVENT (drm / typec / DP_HPD / HOTPLUG=1) + UNIX socket
 *     with low-frequency >=15000ms fallback when dp_connected==0 (eliminating 500ms high-freq
 *     /proc/net/tcp{,6} & /proc/self/fd polling and 14% standby CPU burn!).
 *   - Drains netlink socket completely and preserves sleep deadline across unrelated uevents.
 *   - Enforces wireless escape hatch liveness watchdog (2000ms) ONLY while DP-1 is connected.
 *   - Strictly ZERO open/close on /dev/dri/card0!
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_dp_ws_v2.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef NETLINK_KOBJECT_UEVENT
#define NETLINK_KOBJECT_UEVENT 15
#endif

#define DP2_IDLE_FALLBACK_POLL_MS   15000
#define DP2_ACTIVE_WATCHDOG_POLL_MS 2000

struct dp2_sockaddr_nl {
    sa_family_t nl_family;
    unsigned short nl_pad;
    uint32_t nl_pid;
    uint32_t nl_groups;
};

static volatile sig_atomic_t g_stop_dp2 = 0;

static void on_sig_dp2(int sig) {
    (void)sig;
    g_stop_dp2 = 1;
}

static double dp2_proc_cpu_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) return 0.0;
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static void dp2_write_metrics(const char *path, uint64_t loops, double cpu_ms) {
    if (!path || !path[0]) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "daemon=dijun_dp_workstation_daemon\nloop_iterations=%llu\ncpu_time_ms=%.3f\n",
                     (unsigned long long)loops, cpu_ms);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
}

static bool dp2_drain_uevents(int nlfd, dp2_workstation_t *ws, uint64_t now_ms, bool *out_dead) {
    bool relevant = false;
    char ubuf[4096];
    for (;;) {
        ssize_t un = recv(nlfd, ubuf, sizeof(ubuf) - 1, 0);
        if (un < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS && out_dead) {
                *out_dead = true;
            }
            break;
        }
        if (un == 0) break;
        for (ssize_t k = 0; k < un; ++k) {
            if (ubuf[k] == '\0') ubuf[k] = ' ';
        }
        ubuf[un] = '\0';
        if (strstr(ubuf, "DP_HPD=1") != NULL) {
            (void)dp2_workstation_set_connected(ws, true, 0, 0, now_ms);
            relevant = true;
        } else if (strstr(ubuf, "DP_HPD=0") != NULL) {
            (void)dp2_workstation_set_connected(ws, false, 0, 0, now_ms);
            relevant = true;
        } else if (strstr(ubuf, "HOTPLUG=1") != NULL ||
                   strstr(ubuf, "SUBSYSTEM=drm") != NULL ||
                   strstr(ubuf, "SUBSYSTEM=typec") != NULL) {
            (void)dp2_workstation_poll_hotplug(ws, now_ms);
            relevant = true;
        }
    }
    return relevant;
}

int main(int argc, char **argv) {
    const char *sysroot = "/";
    const char *metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    bool oneshot = false;
    bool keep_bri_zero = false;
    bool dry_run = false;
    int idle_poll_ms = DP2_IDLE_FALLBACK_POLL_MS;
    uint64_t esc_timeout_ms = DP2_DEFAULT_ESCAPE_TIMEOUT_MS;
    const char *send_cmd = NULL;

    const char *env_dry = getenv("FORCE_DRY_RUN");
    if (env_dry && strcmp(env_dry, "1") == 0) dry_run = true;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            sysroot = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--idle-poll-ms") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v >= 5000 && v <= 60000) idle_poll_ms = v;
        } else if (strcmp(argv[i], "--oneshot") == 0) {
            oneshot = true;
        } else if (strcmp(argv[i], "--keep-bri-zero") == 0) {
            keep_bri_zero = true;
        } else if (strcmp(argv[i], "--escape-timeout-ms") == 0 && i + 1 < argc) {
            esc_timeout_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--cmd") == 0 && i + 1 < argc) {
            send_cmd = argv[++i];
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            puts("Usage: dijun_dp_workstation_daemon [--sysroot DIR] [--oneshot] "
                 "[--keep-bri-zero] [--escape-timeout-ms MS] [--idle-poll-ms MS] [--cmd LINE] [--dry-run]");
            return 0;
        }
    }

    if (dry_run) {
        printf("DP_WORKSTATION_DAEMON_V2_DRY_RUN card0_open=0 escape_timeout_ms=%llu\n",
               (unsigned long long)esc_timeout_ms);
        return 0;
    }

    char sock_path[W41R5_PATH_MAX];
    if (w41r5_join_root(sock_path, sizeof(sock_path), sysroot,
                        "/data/vendor/dijun/fusion/dp_workstation.sock") != W41R5_OK) {
        return 2;
    }

    if (send_cmd != NULL) {
        char reply[1536];
        if (w41r5_unix_send_cmd(sock_path, send_cmd, reply, sizeof(reply), 400) == W41R5_OK) {
            printf("%s\n", reply);
            return 0;
        }
        return 1;
    }

    double cpu0_ms = dp2_proc_cpu_ms();
    uint64_t loop_iters = 0ULL;

    dp2_workstation_t ws;
    if (dp2_workstation_init(&ws, sysroot, keep_bri_zero, esc_timeout_ms) != W41R5_OK) {
        return 2;
    }
    (void)dp2_workstation_poll_hotplug(&ws, w41r5_mono_ms());

    if (oneshot) {
        char st[1536];
        (void)dp2_workstation_format_status(&ws, st, sizeof(st));
        printf("%s\n", st);
        dp2_workstation_destroy(&ws);
        dp2_write_metrics(metrics_out, 1ULL, dp2_proc_cpu_ms() - cpu0_ms);
        return 0;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig_dp2;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    const char *sl = strrchr(sock_path, '/');
    if (sl && sl > sock_path) {
        char sdir[W41R5_PATH_MAX];
        size_t dlen = (size_t)(sl - sock_path);
        memcpy(sdir, sock_path, dlen);
        sdir[dlen] = '\0';
        (void)w41r5_mkdir_p(sdir, 0755);
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd >= 0) {
        (void)unlink(sock_path);
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        w41r5_str_copy(addr.sun_path, sizeof(addr.sun_path), sock_path);
        if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 8) != 0) {
            close(lfd);
            lfd = -1;
        }
    }

    int nlfd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (nlfd >= 0) {
        struct dp2_sockaddr_nl nla;
        memset(&nla, 0, sizeof(nla));
        nla.nl_family = AF_NETLINK;
        nla.nl_pid = (uint32_t)getpid();
        nla.nl_groups = 1U;
        if (bind(nlfd, (struct sockaddr *)&nla, sizeof(nla)) != 0) {
            close(nlfd);
            nlfd = -1;
        }
    }

    while (!g_stop_dp2) {
        loop_iters++;
        pthread_mutex_lock(&ws.lock);
        bool is_dp_active = (ws.dp_connected || ws.trackpad_mode_active);
        pthread_mutex_unlock(&ws.lock);

        int period_ms = is_dp_active ? DP2_ACTIVE_WATCHDOG_POLL_MS : idle_poll_ms;

        struct pollfd pfds[2];
        int nfds = 0;
        if (lfd >= 0) { pfds[nfds].fd = lfd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; ++nfds; }
        if (nlfd >= 0) { pfds[nfds].fd = nlfd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; ++nfds; }

        if (nfds == 0) {
            (void)poll(NULL, 0, period_ms);
            if (!g_stop_dp2) {
                (void)dp2_workstation_poll_hotplug(&ws, w41r5_mono_ms());
            }
            continue;
        }

        uint64_t deadline_ms = w41r5_mono_ms() + (uint64_t)period_ms;
        bool need_fallback_poll = false;
        for (;;) {
            if (g_stop_dp2) break;
            uint64_t cur_ms = w41r5_mono_ms();
            int wait_ms = (cur_ms < deadline_ms) ? (int)(deadline_ms - cur_ms) : 0;
            for (int j = 0; j < nfds; ++j) pfds[j].revents = 0;
            int prc = poll(pfds, (nfds_t)nfds, wait_ms);
            if (prc == 0) {
                need_fallback_poll = true;
                break;
            }
            if (prc < 0) {
                break;
            }

            uint64_t now_ms = w41r5_mono_ms();
            bool meaningful = false;
            for (int i = 0; i < nfds; ++i) {
                if (pfds[i].revents == 0) continue;
                if (pfds[i].fd == lfd) {
                    if ((pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                        (pfds[i].revents & POLLIN) == 0) {
                        close(lfd);
                        lfd = -1;
                        meaningful = true;
                        continue;
                    }
                    for (;;) {
                        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
                        if (cfd < 0) {
                            if (errno == EINTR) continue;
                            break;
                        }
                        meaningful = true;
                        struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
                        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                        (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                        char req[256];
                        ssize_t r = recv(cfd, req, sizeof(req) - 1, 0);
                        if (r > 0) {
                            req[r] = '\0';
                            while (r > 0 && (req[r - 1] == '\n' || req[r - 1] == '\r')) req[--r] = '\0';
                            char rep[1536];
                            (void)dp2_workstation_handle_ipc_line(&ws, req, now_ms, rep, sizeof(rep));
                            size_t rlen = strlen(rep);
                            if (rlen + 1 < sizeof(rep)) { rep[rlen++] = '\n'; rep[rlen] = '\0'; }
                            (void)send(cfd, rep, rlen, MSG_NOSIGNAL);
                        }
                        close(cfd);
                    }
                } else if (pfds[i].fd == nlfd) {
                    bool dead = ((pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                                 (pfds[i].revents & POLLIN) == 0);
                    if ((pfds[i].revents & POLLIN) != 0) {
                        if (dp2_drain_uevents(nlfd, &ws, now_ms, &dead)) {
                            meaningful = true;
                        }
                    }
                    if (dead) {
                        close(nlfd);
                        nlfd = -1;
                        meaningful = true;
                    }
                }
            }
            if (meaningful) {
                break;
            }
            /* Unrelated kernel uevents (battery/thermal) drained; keep sleeping until 15s deadline! */
        }

        if (!g_stop_dp2 && need_fallback_poll) {
            (void)dp2_workstation_poll_hotplug(&ws, w41r5_mono_ms());
        }
    }

    if (nlfd >= 0) close(nlfd);
    if (lfd >= 0) {
        close(lfd);
        (void)unlink(sock_path);
    }
    dp2_workstation_destroy(&ws);
    dp2_write_metrics(metrics_out, loop_iters, dp2_proc_cpu_ms() - cpu0_ms);
    return 0;
}
