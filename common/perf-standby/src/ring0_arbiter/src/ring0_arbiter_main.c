/* SPDX-License-Identifier: Apache-2.0
 * ring0_arbiter_main.c - Daemon & CLI entry for out/dijun_ring0_audio_arbiter.
 *
 * BH#13 Fix:
 *   - Pure blocking poll(-1) when idle (eliminates 200ms timer spin & 26.7k/s wakeups).
 *   - Drains inotify queue completely and filters strictly for "telephony_call.state",
 *     ignoring unrelated /data/vendor/dijun/*.state & *.status writes.
 *   - Handles EOF / POLLERR / POLLHUP cleanly with bounded SO_RCVTIMEO on accepted sockets.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w41_fusion.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop_arb = 0;

static void on_sig_arb(int sig) {
    (void)sig;
    g_stop_arb = 1;
}

static double arb_proc_cpu_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) return 0.0;
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static void arb_write_metrics(const char *path, uint64_t loops, double cpu_ms) {
    if (!path || !path[0]) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "daemon=dijun_ring0_audio_arbiter\nloop_iterations=%llu\ncpu_time_ms=%.3f\n",
                     (unsigned long long)loops, cpu_ms);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
}

static bool drain_telephony_inotify(int ifd, bool *out_dead) {
    bool hit = false;
    char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
    for (;;) {
        ssize_t n = read(ifd, ibuf, sizeof(ibuf));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK && out_dead) {
                *out_dead = true;
            }
            break;
        }
        if (n == 0) {
            if (out_dead) *out_dead = true;
            break;
        }
        size_t off = 0U;
        while (off + sizeof(struct inotify_event) <= (size_t)n) {
            const struct inotify_event *ev = (const struct inotify_event *)(const void *)(ibuf + off);
            if ((ev->mask & (IN_IGNORED | IN_UNMOUNT)) != 0U && out_dead) {
                *out_dead = true;
            }
            if (ev->len > 0U && strcmp(ev->name, "telephony_call.state") == 0) {
                hit = true;
            }
            off += sizeof(struct inotify_event) + ev->len;
        }
    }
    return hit;
}

static void check_telephony_state_file(ring0_arbiter_t *arb, const char *tel_path) {
    char buf[256];
    if (w41_read_text(tel_path, buf, sizeof(buf), NULL) != W41_OK) {
        return;
    }
    uint64_t lat = 0;
    if (strstr(buf, "EMERGENCY") != NULL) {
        (void)ring0_arbiter_on_call_state(arb, RING0_CALL_EMERGENCY, &lat);
    } else if (strstr(buf, "RINGING") != NULL || strstr(buf, "call_state=1") != NULL) {
        (void)ring0_arbiter_on_call_state(arb, RING0_CALL_RINGING, &lat);
    } else if (strstr(buf, "ACTIVE") != NULL || strstr(buf, "AUDIO_MODE_IN_CALL") != NULL ||
               strstr(buf, "call_state=2") != NULL) {
        (void)ring0_arbiter_on_call_state(arb, RING0_CALL_ACTIVE, &lat);
    } else if (strstr(buf, "IDLE") != NULL || strstr(buf, "call_state=0") != NULL) {
        (void)ring0_arbiter_on_call_state(arb, RING0_CALL_IDLE, &lat);
    }
}

int main(int argc, char **argv) {
    const char *sysroot = "/";
    const char *metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    bool oneshot = false;
    const char *send_cmd = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            sysroot = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--oneshot") == 0) {
            oneshot = true;
        } else if (strcmp(argv[i], "--cmd") == 0 && i + 1 < argc) {
            send_cmd = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: dijun_ring0_audio_arbiter [--sysroot DIR] [--oneshot] [--cmd LINE]\n");
            return 0;
        }
    }

    char sock_path[W41_PATH_MAX];
    if (w41_join_root(sock_path, sizeof(sock_path), sysroot, RING0_DEFAULT_SOCK_REL) != W41_OK) {
        return 2;
    }

    if (send_cmd != NULL) {
        char reply[1024];
        if (w41_unix_send_cmd(sock_path, send_cmd, reply, sizeof(reply), 400) == W41_OK) {
            printf("%s\n", reply);
            return 0;
        }
        return 1;
    }

    double cpu0_ms = arb_proc_cpu_ms();
    uint64_t loop_iters = 0ULL;

    ring0_arbiter_t arb;
    if (ring0_arbiter_init(&arb, sysroot) != W41_OK) {
        return 2;
    }

    char tel_path[W41_PATH_MAX];
    (void)w41_join_root(tel_path, sizeof(tel_path), sysroot,
                        "/data/vendor/dijun/telephony_call.state");
    check_telephony_state_file(&arb, tel_path);

    if (oneshot) {
        char st[1024];
        (void)ring0_arbiter_format_status(&arb, st, sizeof(st));
        printf("%s\n", st);
        ring0_arbiter_destroy(&arb);
        arb_write_metrics(metrics_out, 1ULL, arb_proc_cpu_ms() - cpu0_ms);
        return 0;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig_arb;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    const char *sl = strrchr(sock_path, '/');
    if (sl && sl > sock_path) {
        char sdir[W41_PATH_MAX];
        size_t dlen = (size_t)(sl - sock_path);
        memcpy(sdir, sock_path, dlen);
        sdir[dlen] = '\0';
        (void)w41_mkdir_p(sdir, 0755);
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd >= 0) {
        (void)unlink(sock_path);
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        w41_str_copy(addr.sun_path, sizeof(addr.sun_path), sock_path);
        if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 8) != 0) {
            close(lfd);
            lfd = -1;
        }
    }

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd >= 0) {
        char watch_dir[W41_PATH_MAX];
        int wd = -1;
        if (w41_join_root(watch_dir, sizeof(watch_dir), sysroot, "/data/vendor/dijun") == W41_OK) {
            (void)w41_mkdir_p(watch_dir, 0755);
            wd = inotify_add_watch(ifd, watch_dir, IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE);
        }
        if (wd < 0) {
            close(ifd);
            ifd = -1;
        }
    }

    while (!g_stop_arb) {
        loop_iters++;
        struct pollfd pfds[2];
        int nfds = 0;
        if (lfd >= 0) {
            pfds[nfds].fd = lfd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            ++nfds;
        }
        if (ifd >= 0) {
            pfds[nfds].fd = ifd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            ++nfds;
        }

        if (nfds == 0) {
            (void)poll(NULL, 0, 60000);
            continue;
        }

        /* Pure event-blocking wait (-1); drain ignored directory noise without spinning outer loop */
        for (;;) {
            if (g_stop_arb) break;
            for (int j = 0; j < nfds; ++j) pfds[j].revents = 0;
            int prc = poll(pfds, (nfds_t)nfds, -1);
            if (prc <= 0) break;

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
                            while (r > 0 && (req[r - 1] == '\n' || req[r - 1] == '\r')) {
                                req[--r] = '\0';
                            }
                            char rep[1024];
                            (void)ring0_arbiter_handle_ipc_line(&arb, req, rep, sizeof(rep));
                            size_t rlen = strlen(rep);
                            if (rlen + 1 < sizeof(rep)) {
                                rep[rlen++] = '\n';
                                rep[rlen] = '\0';
                            }
                            (void)send(cfd, rep, rlen, MSG_NOSIGNAL);
                        }
                        close(cfd);
                    }
                } else if (pfds[i].fd == ifd) {
                    bool dead = ((pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0);
                    bool tel_hit = false;
                    if ((pfds[i].revents & POLLIN) != 0) {
                        tel_hit = drain_telephony_inotify(ifd, &dead);
                    }
                    if (dead) {
                        close(ifd);
                        ifd = -1;
                        meaningful = true;
                    }
                    if (tel_hit) {
                        check_telephony_state_file(&arb, tel_path);
                        meaningful = true;
                    }
                }
            }
            if (meaningful) break;
        }
    }

    if (ifd >= 0) close(ifd);
    if (lfd >= 0) {
        close(lfd);
        (void)unlink(sock_path);
    }
    ring0_arbiter_destroy(&arb);
    arb_write_metrics(metrics_out, loop_iters, arb_proc_cpu_ms() - cpu0_ms);
    return 0;
}
