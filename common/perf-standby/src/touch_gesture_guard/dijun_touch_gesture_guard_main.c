/* SPDX-License-Identifier: Apache-2.0
 * dijun_touch_gesture_guard_main.c - Event-Driven /dev/xiaomi-touch & 5s 1Hz AOD Guard
 *
 * BH#13 Fix:
 *   - Pure blocking poll(-1) when screen is off and not in 5s 1Hz AOD window -> 0 wakeups.
 *   - Strictly filters inotify events to {aod_gesture.conf, aod.conf, touch_profile.conf},
 *     eliminating the positive-feedback self-spin caused by writing touch_aod.state!
 *   - Rejects regular sysfs files from poll() (only character/FIFO input fds + inotify + uevent).
 *   - Evicts closed/errored fds immediately on EOF / POLLERR / POLLHUP.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "touch_aod_core.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/netlink.h>
#include <linux/uinput.h>
#include <poll.h>
#include <stdbool.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop_flag = 0;

static void on_sigterm(int sig) {
    (void)sig;
    g_stop_flag = 1;
}

static uint64_t mono_ms_now(void) {
    struct timespec ts = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static double touch_proc_cpu_ms(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) return 0.0;
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static void touch_write_metrics(const char *path, uint64_t loops, double cpu_ms) {
    if (!path || !path[0]) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "daemon=dijun_touch_gesture_guard\nloop_iterations=%llu\ncpu_time_ms=%.3f\n",
                     (unsigned long long)loops, cpu_ms);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
}

static bool is_touch_policy_filename(const char *name) {
    if (!name || !name[0]) return false;
    return (strcmp(name, "aod_gesture.conf") == 0 ||
            strcmp(name, "aod.conf") == 0 ||
            strcmp(name, "touch_profile.conf") == 0);
}

static bool drain_touch_inotify(int ino_fd, bool *out_dead) {
    bool hit = false;
    char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
    for (;;) {
        ssize_t n = read(ino_fd, ibuf, sizeof(ibuf));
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
            if (ev->len > 0U && is_touch_policy_filename(ev->name)) {
                hit = true;
            }
            off += sizeof(struct inotify_event) + ev->len;
        }
    }
    return hit;
}

static bool drain_touch_uevent(int nlfd, bool *out_dead) {
    bool relevant = false;
    char ubuf[4096];
    for (;;) {
        ssize_t n = recv(nlfd, ubuf, sizeof(ubuf) - 1, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS && out_dead) {
                *out_dead = true;
            }
            break;
        }
        if (n == 0) break;
        size_t pos = 0U;
        while (pos < (size_t)n) {
            const char *tok = ubuf + pos;
            size_t tlen = strnlen(tok, (size_t)n - pos);
            if (strncmp(tok, "SUBSYSTEM=power_supply", 22) == 0 ||
                strncmp(tok, "SUBSYSTEM=backlight", 19) == 0 ||
                strncmp(tok, "SUBSYSTEM=drm", 13) == 0) {
                relevant = true;
            }
            pos += tlen + 1U;
        }
    }
    return relevant;
}

static int read_sysfs_int(const char *sysfs_root, const char *rel, int def_val) {
    char p[384], buf[32];
    snprintf(p, sizeof(p), "%s/%s", sysfs_root, rel);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return def_val;
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) return def_val;
    buf[n] = '\0';
    return (int)strtol(buf, NULL, 10);
}

static int setup_uinput_wakeup(void) {
    int fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    (void)ioctl(fd, UI_SET_EVBIT, EV_KEY);
    (void)ioctl(fd, UI_SET_EVBIT, EV_SYN);
    (void)ioctl(fd, UI_SET_KEYBIT, TOUCH_KEY_WAKEUP);
    (void)ioctl(fd, UI_SET_KEYBIT, TOUCH_KEY_SLEEP);

    struct uinput_setup us;
    memset(&us, 0, sizeof(us));
    us.id.bustype = BUS_VIRTUAL;
    us.id.vendor = 0x2717;
    us.id.product = 0xD14A;
    us.id.version = 2;
    snprintf(us.name, sizeof(us.name), "dijun_touch_wake_bridge");
    if (ioctl(fd, UI_DEV_SETUP, &us) != 0 || ioctl(fd, UI_DEV_CREATE) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int uinput_emit_key_cb(uint16_t key_code, void *user) {
    int ufd = *(int *)user;
    if (ufd < 0) return -1;
    struct input_event ev[4];
    memset(ev, 0, sizeof(ev));
    ev[0].type = EV_KEY; ev[0].code = key_code; ev[0].value = 1;
    ev[1].type = EV_SYN; ev[1].code = SYN_REPORT; ev[1].value = 0;
    ev[2].type = EV_KEY; ev[2].code = key_code; ev[2].value = 0;
    ev[3].type = EV_SYN; ev[3].code = SYN_REPORT; ev[3].value = 0;
    ssize_t wr = write(ufd, ev, sizeof(ev));
    return (wr == (ssize_t)sizeof(ev)) ? 0 : -1;
}

int main(int argc, char **argv) {
    const char *vendor_dir = "/data/vendor/dijun";
    const char *sysfs_root = "/sys";
    const char *xm_dev = "/dev/xiaomi-touch";
    const char *input_dir_opt = NULL;
    const char *metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    int no_uinput = 0;
    int self_test = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--vendor-dir") == 0 && i + 1 < argc) {
            vendor_dir = argv[++i];
        } else if (strcmp(argv[i], "--sysfs-root") == 0 && i + 1 < argc) {
            sysfs_root = argv[++i];
        } else if (strcmp(argv[i], "--xm-touch") == 0 && i + 1 < argc) {
            xm_dev = argv[++i];
        } else if (strcmp(argv[i], "--input-dir") == 0 && i + 1 < argc) {
            input_dir_opt = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--no-uinput") == 0) {
            no_uinput = 1;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        }
    }

    double cpu0_ms = touch_proc_cpu_ms();
    uint64_t loop_iters = 0ULL;

    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vendor_dir, sysfs_root, xm_dev);
    (void)touch_aod_reload_policy(&ctx);

    if (self_test) {
        touch_aod_update_environment(&ctx, 1U, 0.0f, 0U, 1U);
        int r1 = touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_GOTO_SINGLE_TAP, 1000ULL);
        touch_aod_update_environment(&ctx, 0U, 15.0f, 0U, 1U);
        int r2 = touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_GOTO_SINGLE_TAP, 2000ULL);
        int r3 = touch_aod_tick(&ctx, 7001ULL);
        if (r1 == 1 && r2 == 0 && r3 == -1 && ctx.disp_state == AOD_DISP_SCREEN_OFF) {
            printf("TOUCH_AOD_SELF_TEST_OK pocket_blocks=1 aod_5s_ok=1 auto_bri0=1\n");
            return 0;
        }
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigterm;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    int ufd = (no_uinput || strcmp(sysfs_root, "/sys") != 0) ? -1 : setup_uinput_wakeup();
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &ufd;

    int ino_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ino_fd >= 0) {
        int wd = inotify_add_watch(ino_fd, vendor_dir,
                                   IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE);
        if (wd < 0) {
            close(ino_fd);
            ino_fd = -1;
        }
    }

    int nlfd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (nlfd >= 0) {
        struct sockaddr_nl nla;
        memset(&nla, 0, sizeof(nla));
        nla.nl_family = AF_NETLINK;
        nla.nl_groups = 1U;
        if (bind(nlfd, (struct sockaddr *)&nla, sizeof(nla)) != 0) {
            close(nlfd);
            nlfd = -1;
        }
    }

    int ev_fds[12];
    int ev_cnt = 0;
    const char *in_dir = "/dev/input";
    char custom_in_dir[384];
    if (input_dir_opt && input_dir_opt[0]) {
        in_dir = input_dir_opt;
    } else if (strcmp(sysfs_root, "/sys") != 0) {
        snprintf(custom_in_dir, sizeof(custom_in_dir), "%s/../dev/input", sysfs_root);
        in_dir = custom_in_dir;
    }
    DIR *idir = opendir(in_dir);
    if (idir) {
        struct dirent *de;
        while ((de = readdir(idir)) != NULL && ev_cnt < 12) {
            if (strncmp(de->d_name, "event", 5) != 0) continue;
            char ep[512];
            snprintf(ep, sizeof(ep), "%s/%s", in_dir, de->d_name);
            int efd = open(ep, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            if (efd >= 0) {
                struct stat st;
                /* Strictly forbid regular files in poll() */
                if (fstat(efd, &st) == 0 && (S_ISCHR(st.st_mode) || S_ISFIFO(st.st_mode))) {
                    ev_fds[ev_cnt++] = efd;
                } else {
                    close(efd);
                }
            }
        }
        closedir(idir);
    }

    int wired = read_sysfs_int(sysfs_root, "class/power_supply/usb/online", 0);
    int wless = read_sysfs_int(sysfs_root, "class/power_supply/wireless/online", 0);
    int bri_init = read_sysfs_int(sysfs_root, "class/backlight/panel0-backlight/actual_brightness", 0);
    touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux,
                                 (bri_init > (int)AOD_HW_MAX_BRIGHTNESS) ? 1U : 0U, ctx.on_lockscreen);
    (void)touch_aod_sync_hw_modes(&ctx, wired, wless);
    (void)touch_aod_write_state_snapshot(&ctx);

    while (!g_stop_flag) {
        loop_iters++;
        uint64_t now0 = mono_ms_now();
        int timeout_ms = touch_aod_tick(&ctx, now0);
        (void)touch_aod_write_state_snapshot(&ctx);

        struct pollfd pfds[16];
        int ev_map[12];
        int nfds = 0;
        int ino_idx = -1;
        int nl_idx = -1;
        if (ino_fd >= 0) {
            ino_idx = nfds;
            pfds[nfds].fd = ino_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (nlfd >= 0) {
            nl_idx = nfds;
            pfds[nfds].fd = nlfd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        int ev_base = nfds;
        int mapped_ev = 0;
        for (int i = 0; i < ev_cnt; ++i) {
            if (ev_fds[i] < 0) continue;
            ev_map[mapped_ev++] = i;
            pfds[nfds].fd = ev_fds[i];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        if (nfds == 0) {
            (void)poll(NULL, 0, (timeout_ms > 0 && timeout_ms < 60000) ? timeout_ms : 60000);
            continue;
        }

        uint64_t deadline_ms = (timeout_ms > 0) ? (now0 + (uint64_t)timeout_ms) : 0ULL;
        for (;;) {
            if (g_stop_flag) break;
            int wait_ms = timeout_ms;
            if (timeout_ms > 0) {
                uint64_t cur_ms = mono_ms_now();
                wait_ms = (cur_ms < deadline_ms) ? (int)(deadline_ms - cur_ms) : 0;
            }
            for (int j = 0; j < nfds; ++j) pfds[j].revents = 0;
            int pr = poll(pfds, (nfds_t)nfds, wait_ms);
            if (pr <= 0) {
                break; /* 1Hz AOD tick timeout or signal */
            }

            uint64_t now = mono_ms_now();
            bool conf_dirty = false;
            bool env_dirty = false;
            bool ev_handled = false;
            bool fd_changed = false;

            if (ino_idx >= 0 && pfds[ino_idx].revents != 0) {
                bool dead = ((pfds[ino_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0);
                if ((pfds[ino_idx].revents & POLLIN) != 0) {
                    conf_dirty = drain_touch_inotify(ino_fd, &dead);
                }
                if (dead) {
                    close(ino_fd);
                    ino_fd = -1;
                    fd_changed = true;
                }
            }

            if (nl_idx >= 0 && pfds[nl_idx].revents != 0) {
                bool dead = ((pfds[nl_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                             (pfds[nl_idx].revents & POLLIN) == 0);
                if ((pfds[nl_idx].revents & POLLIN) != 0) {
                    env_dirty = drain_touch_uevent(nlfd, &dead);
                }
                if (dead) {
                    close(nlfd);
                    nlfd = -1;
                    fd_changed = true;
                }
            }

            for (int m = 0; m < mapped_ev; ++m) {
                short rev = pfds[ev_base + m].revents;
                if (rev == 0) continue;
                int slot = ev_map[m];
                int fd = ev_fds[slot];
                if (fd < 0) continue;
                if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (rev & POLLIN) == 0) {
                    close(fd);
                    ev_fds[slot] = -1;
                    fd_changed = true;
                    continue;
                }
                struct input_event ev[16];
                for (;;) {
                    ssize_t n = read(fd, ev, sizeof(ev));
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno != EAGAIN && errno != EWOULDBLOCK) {
                            close(fd);
                            ev_fds[slot] = -1;
                            fd_changed = true;
                        }
                        break;
                    }
                    if (n == 0) {
                        close(fd);
                        ev_fds[slot] = -1;
                        fd_changed = true;
                        break;
                    }
                    if (n < (ssize_t)sizeof(struct input_event)) break;
                    size_t cnt = (size_t)n / sizeof(struct input_event);
                    for (size_t k = 0U; k < cnt; ++k) {
                        if (ev[k].type == EV_KEY && ev[k].value == 1 &&
                            (ev[k].code == TOUCH_KEY_GOTO_SINGLE_TAP ||
                             ev[k].code == TOUCH_KEY_WAKEUP)) {
                            int bri_cur = read_sysfs_int(sysfs_root, "class/backlight/panel0-backlight/actual_brightness", 0);
                            uint8_t scr_on = (bri_cur > (int)AOD_HW_MAX_BRIGHTNESS) ? 1U : 0U;
                            touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux, scr_on, ctx.on_lockscreen);
                            (void)touch_aod_handle_gesture_key(&ctx, ev[k].code, now);
                            ev_handled = true;
                        } else if ((ev[k].type == EV_KEY && ev[k].code == BTN_TOUCH && ev[k].value == 1) ||
                                   (ev[k].type == EV_ABS && ev[k].code == ABS_MT_TRACKING_ID && ev[k].value >= 0)) {
                            int bri_cur = read_sysfs_int(sysfs_root, "class/backlight/panel0-backlight/actual_brightness", 0);
                            if (bri_cur > (int)AOD_HW_MAX_BRIGHTNESS) {
                                (void)touch_aod_notify_touch_boost(&ctx, now);
                            }
                        }
                    }
                }
            }

            if (conf_dirty || env_dirty) {
                if (conf_dirty) {
                    (void)touch_aod_reload_policy(&ctx);
                }
                wired = read_sysfs_int(sysfs_root, "class/power_supply/usb/online", 0);
                wless = read_sysfs_int(sysfs_root, "class/power_supply/wireless/online", 0);
                int bri_cur = read_sysfs_int(sysfs_root, "class/backlight/panel0-backlight/actual_brightness", 0);
                uint8_t scr_on = (bri_cur > (int)AOD_HW_MAX_BRIGHTNESS) ? 1U : 0U;
                touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux, scr_on, ctx.on_lockscreen);
                (void)touch_aod_sync_hw_modes(&ctx, wired, wless);
            }

            if (conf_dirty || env_dirty || ev_handled || fd_changed) {
                break;
            }
            /* Ignored non-config inotify / non-power uevents drained -> zero sysfs/disk churn! */
        }
    }

    for (int i = 0; i < ev_cnt; ++i) {
        if (ev_fds[i] >= 0) close(ev_fds[i]);
    }
    if (nlfd >= 0) close(nlfd);
    if (ino_fd >= 0) close(ino_fd);
    if (ufd >= 0) {
        (void)ioctl(ufd, UI_DEV_DESTROY);
        close(ufd);
    }
    touch_write_metrics(metrics_out, loop_iters, touch_proc_cpu_ms() - cpu0_ms);
    return 0;
}
