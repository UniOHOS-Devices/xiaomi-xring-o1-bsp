/* SPDX-License-Identifier: Apache-2.0
 * dijun_smart_aod_daemon.c - Event-Driven 5s 1Hz Smart AOD Backend Daemon
 *
 * Target: /vendor/bin/dijun_smart_aod_daemon (OHOS musl PIE, reuses dijun_oled_guard domain).
 * - Blocks in poll(..., -1) whenever AOD is OFF -> zero s2idle wakeups & zero CPU spin.
 * - Watches /data/vendor/dijun via inotify strictly filtered to {smart_aod.conf,
 *   aod_gesture.conf, aod.conf} so smart_aod.state or peer status writes NEVER self-trigger!
 * - Watches real character/FIFO input event nodes for KEY_GOTO(354) single-tap (0 polling
 *   when force_aod_off=1 or aod_enabled=0).
 * - Safe >=5000ms backoff when no watchable fds exist; immediate fd eviction on EOF/POLLERR.
 * - Always enforces BRI=0 + doze_brightness=0 on --force-off, SIGTERM, or SIGINT.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_smart_aod_core.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static double proc_cpu_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) {
        return 0.0;
    }
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static void write_metrics_file(const char *path, uint64_t loops, double cpu_ms)
{
    if (!path || !path[0]) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "daemon=dijun_smart_aod_daemon\nloop_iterations=%llu\ncpu_time_ms=%.3f\n",
                     (unsigned long long)loops, cpu_ms);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
}

static bool is_aod_policy_filename(const char *name)
{
    if (!name || !name[0]) return false;
    return (strcmp(name, "smart_aod.conf") == 0 ||
            strcmp(name, "aod_gesture.conf") == 0 ||
            strcmp(name, "aod.conf") == 0);
}

static bool is_aod_sensor_filename(const char *name)
{
    if (!name || !name[0]) return false;
    return (strcmp(name, "sensor_als_prox.state") == 0);
}

static int read_small_text_daemon(const char *path, char *buf, size_t cap)
{
    if (!path || !path[0] || !buf || cap < 2U) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

/* Wave 4.9B AOD-BUG-05: Sample ALS (ambient_lux) & Proximity (prox_near) from
 * IIO / sysfs sensors or <vendor_dir>/sensor_als_prox.state and update core env. */
static void refresh_als_and_proximity(smart_aod_ctx_t *ctx)
{
    if (!ctx) return;
    float lux = ctx->ambient_lux;
    uint8_t prox = ctx->prox_near;
    uint8_t screen_on = 0U;
    bool got_lux = false;
    bool got_prox = false;
    char p[384], buf[256];
    const char *sroot = (ctx->sysfs_root[0] && strcmp(ctx->sysfs_root, "/") != 0)
                            ? ctx->sysfs_root : "";

    /* 1. Check current hardware backlight (> 327 means normal screen ON) */
    snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", sroot);
    if (read_small_text_daemon(p, buf, sizeof(buf)) > 0 ||
        (snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/brightness", sroot) > 0 &&
         read_small_text_daemon(p, buf, sizeof(buf)) > 0)) {
        unsigned long bv = strtoul(buf, NULL, 10);
        if (bv > DIJUN_SMART_AOD_MAX_HW_BL) {
            screen_on = 1U;
        }
    }

    /* 2. Scan IIO devices for illuminance (ALS) and proximity */
    snprintf(p, sizeof(p), "%s/sys/bus/iio/devices", sroot);
    DIR *id = opendir(p);
    if (id) {
        struct dirent *de = NULL;
        while ((de = readdir(id)) != NULL && (!got_lux || !got_prox)) {
            if (strncmp(de->d_name, "iio:device", 10) != 0) continue;
            char attr[448];
            if (!got_lux) {
                snprintf(attr, sizeof(attr), "%s/%s/in_illuminance_input", p, de->d_name);
                if (read_small_text_daemon(attr, buf, sizeof(buf)) > 0 ||
                    (snprintf(attr, sizeof(attr), "%s/%s/in_illuminance_raw", p, de->d_name) > 0 &&
                     read_small_text_daemon(attr, buf, sizeof(buf)) > 0)) {
                    char *ep = NULL;
                    float lv = strtof(buf, &ep);
                    if (ep != buf && lv >= 0.0f) {
                        lux = lv;
                        got_lux = true;
                    }
                }
            }
            if (!got_prox) {
                snprintf(attr, sizeof(attr), "%s/%s/in_proximity_raw", p, de->d_name);
                if (read_small_text_daemon(attr, buf, sizeof(buf)) > 0 ||
                    (snprintf(attr, sizeof(attr), "%s/%s/in_proximity_input", p, de->d_name) > 0 &&
                     read_small_text_daemon(attr, buf, sizeof(buf)) > 0)) {
                    char *ep = NULL;
                    long pv = strtol(buf, &ep, 10);
                    if (ep != buf) {
                        prox = (pv > 0L) ? 1U : 0U;
                        got_prox = true;
                    }
                }
            }
        }
        closedir(id);
    }

    /* 3. Fallback sysfs proximity class & SensorHub state bridge file */
    if (!got_prox) {
        snprintf(p, sizeof(p), "%s/sys/class/sensors/proximity_sensor/state", sroot);
        if (read_small_text_daemon(p, buf, sizeof(buf)) > 0) {
            prox = (strtol(buf, NULL, 10) > 0L) ? 1U : 0U;
            got_prox = true;
        }
    }
    if (ctx->vendor_dir[0]) {
        snprintf(p, sizeof(p), "%s/sensor_als_prox.state", ctx->vendor_dir);
        if (read_small_text_daemon(p, buf, sizeof(buf)) > 0) {
            const char *lp = strstr(buf, "ambient_lux=");
            if (!lp) lp = strstr(buf, "lux=");
            if (lp) {
                const char *eq = strchr(lp, '=');
                if (eq) {
                    char *ep = NULL;
                    float lv = strtof(eq + 1, &ep);
                    if (ep != eq + 1 && lv >= 0.0f) lux = lv;
                }
            }
            const char *pp = strstr(buf, "prox_near=");
            if (pp) {
                prox = (strtol(pp + 10, NULL, 10) > 0L) ? 1U : 0U;
            }
            const char *sp = strstr(buf, "screen_on=");
            if (sp) {
                screen_on = (strtol(sp + 10, NULL, 10) > 0L) ? 1U : 0U;
            }
        }
    }

    smart_aod_update_env(ctx, prox, lux, screen_on);
}

/* Drain all pending inotify events; return bit0=policy_changed, bit1=sensor_changed.
 * Sets *out_dead = true if watch was removed or fd errored. */
static unsigned int drain_aod_inotify(int ino_fd, bool *out_dead)
{
    unsigned int flags = 0U;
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
            if (ev->len > 0U) {
                if (is_aod_policy_filename(ev->name)) {
                    flags |= 1U;
                } else if (is_aod_sensor_filename(ev->name)) {
                    flags |= 2U;
                }
            }
            off += sizeof(struct inotify_event) + ev->len;
        }
    }
    return flags;
}

static void refresh_clock_and_battery(smart_aod_ctx_t *ctx)
{
    time_t now = time(NULL);
    struct tm lt;
    memset(&lt, 0, sizeof(lt));
    (void)localtime_r(&now, &lt);

    uint32_t cap = 80U;
    char p[320], buf[32];
    if (ctx->sysfs_root[0] && strcmp(ctx->sysfs_root, "/") != 0) {
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/capacity", ctx->sysfs_root);
    } else {
        snprintf(p, sizeof(p), "/sys/class/power_supply/battery/capacity");
    }
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            unsigned long v = strtoul(buf, NULL, 10);
            if (v <= 100UL) cap = (uint32_t)v;
        }
    }
    smart_aod_update_metadata(ctx, (uint32_t)lt.tm_hour, (uint32_t)lt.tm_min, cap, 0U);
}

int main(int argc, char **argv)
{
    const char *vendor_dir = "/data/vendor/dijun";
    const char *sysfs_root = "";
    const char *input_dir_opt = NULL;
    const char *metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    bool once = false;
    bool force_off_cli = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_smart_aod_daemon %s\n", DIJUN_SMART_AOD_VERSION);
            return 0;
        } else if (strcmp(argv[i], "--vendor-dir") == 0 && i + 1 < argc) {
            vendor_dir = argv[++i];
        } else if (strcmp(argv[i], "--sys-root") == 0 && i + 1 < argc) {
            sysfs_root = argv[++i];
        } else if (strcmp(argv[i], "--input-dir") == 0 && i + 1 < argc) {
            input_dir_opt = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--once") == 0) {
            once = true;
        } else if (strcmp(argv[i], "--force-off") == 0 || strcmp(argv[i], "--aod-off") == 0) {
            force_off_cli = true;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    double cpu0_ms = proc_cpu_ms();
    uint64_t loop_iters = 0ULL;

    smart_aod_ctx_t ctx;
    if (smart_aod_init(&ctx, vendor_dir, sysfs_root) != 0) {
        return 1;
    }
    refresh_clock_and_battery(&ctx);
    refresh_als_and_proximity(&ctx);

    if (force_off_cli) {
        (void)smart_aod_force_off(&ctx, true);
        smart_aod_destroy(&ctx);
        write_metrics_file(metrics_out, 1ULL, proc_cpu_ms() - cpu0_ms);
        return 0;
    }

    if (once) {
        (void)smart_aod_tick(&ctx, mono_ms());
        (void)smart_aod_write_state(&ctx, mono_ms());
        smart_aod_destroy(&ctx);
        write_metrics_file(metrics_out, 1ULL, proc_cpu_ms() - cpu0_ms);
        return 0;
    }

    int ino_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ino_fd >= 0) {
        int wd = inotify_add_watch(ino_fd, vendor_dir,
                                   IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE);
        if (wd < 0) {
            /* Fail-safe: if vendor_dir is absent or SELinux denies search, close ino_fd
             * immediately so we never busy-retry /data/vendor/dijun! */
            close(ino_fd);
            ino_fd = -1;
        }
    }

    int ev_fds[8];
    int ev_cnt = 0;
    char in_dir[320];
    if (input_dir_opt && input_dir_opt[0]) {
        snprintf(in_dir, sizeof(in_dir), "%s", input_dir_opt);
    } else if (sysfs_root[0] && strcmp(sysfs_root, "/") != 0) {
        snprintf(in_dir, sizeof(in_dir), "%s/dev/input", sysfs_root);
    } else {
        snprintf(in_dir, sizeof(in_dir), "/dev/input");
    }
    DIR *d = opendir(in_dir);
    if (d) {
        struct dirent *de = NULL;
        while ((de = readdir(d)) != NULL && ev_cnt < 8) {
            if (strncmp(de->d_name, "event", 5) != 0) continue;
            char ep[384];
            snprintf(ep, sizeof(ep), "%s/%s", in_dir, de->d_name);
            int fd = open(ep, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            if (fd >= 0) {
                struct stat st;
                /* Guard: NEVER put regular files into poll(POLLIN) (always returns ready)! */
                if (fstat(fd, &st) == 0 && (S_ISCHR(st.st_mode) || S_ISFIFO(st.st_mode))) {
                    ev_fds[ev_cnt++] = fd;
                } else {
                    close(fd);
                }
            }
        }
        closedir(d);
    }

    while (!g_stop) {
        loop_iters++;
        uint64_t now = mono_ms();
        int timeout_ms = smart_aod_tick(&ctx, now);

        pthread_mutex_lock(&ctx.mu);
        bool aod_locked_off = (ctx.policy.force_aod_off != 0U || ctx.policy.aod_enabled == 0U);
        pthread_mutex_unlock(&ctx.mu);

        struct pollfd pfds[10];
        int ev_map[8];
        nfds_t nfds = 0;
        int ino_idx = -1;
        if (ino_fd >= 0) {
            ino_idx = (int)nfds;
            pfds[nfds].fd = ino_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        int ev_base = (int)nfds;
        int mapped_ev_cnt = 0;
        /* When force_aod_off=1 or aod_enabled=0, do NOT even wake on touch input noise! */
        if (!aod_locked_off) {
            for (int i = 0; i < ev_cnt; ++i) {
                if (ev_fds[i] < 0) continue;
                ev_map[mapped_ev_cnt++] = i;
                pfds[nfds].fd = ev_fds[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        if (nfds == 0) {
            /* Safe >=5000ms blocking backoff (60s, immediately interruptible by SIGTERM/SIGINT) */
            (void)poll(NULL, 0, (timeout_ms > 0 && timeout_ms < 60000) ? timeout_ms : 60000);
            continue;
        }

        /* Deadline-preserving wait so ignored non-config inotify noise never spins the outer loop */
        uint64_t deadline_ms = (timeout_ms > 0) ? (now + (uint64_t)timeout_ms) : 0ULL;
        for (;;) {
            if (g_stop) break;
            int wait_ms = timeout_ms;
            if (timeout_ms > 0) {
                uint64_t cur_ms = mono_ms();
                wait_ms = (cur_ms < deadline_ms) ? (int)(deadline_ms - cur_ms) : 0;
            }
            for (nfds_t j = 0; j < nfds; ++j) pfds[j].revents = 0;
            int prc = poll(pfds, nfds, wait_ms);
            if (prc <= 0) {
                break; /* Timeout or EINTR */
            }

            bool meaningful_wake = false;
            if (ino_idx >= 0 && pfds[ino_idx].revents != 0) {
                bool dead = ((pfds[ino_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0);
                unsigned int ino_flags = 0U;
                if ((pfds[ino_idx].revents & POLLIN) != 0) {
                    ino_flags = drain_aod_inotify(ino_fd, &dead);
                }
                if (dead) {
                    close(ino_fd);
                    ino_fd = -1;
                    meaningful_wake = true;
                }
                if ((ino_flags & 1U) != 0U) {
                    (void)smart_aod_reload_policy(&ctx);
                    meaningful_wake = true;
                }
                if ((ino_flags & 2U) != 0U && !aod_locked_off) {
                    refresh_als_and_proximity(&ctx);
                    meaningful_wake = true;
                }
            }

            for (int m = 0; m < mapped_ev_cnt; ++m) {
                short rev = pfds[ev_base + m].revents;
                if (rev == 0) continue;
                int slot = ev_map[m];
                int fd = ev_fds[slot];
                if (fd < 0) continue;
                if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (rev & POLLIN) == 0) {
                    close(fd);
                    ev_fds[slot] = -1;
                    meaningful_wake = true;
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
                            meaningful_wake = true;
                        }
                        break;
                    }
                    if (n == 0) {
                        /* EOF on closed pipe/device -> evict immediately to prevent busy poll */
                        close(fd);
                        ev_fds[slot] = -1;
                        meaningful_wake = true;
                        break;
                    }
                    if (n < (ssize_t)sizeof(struct input_event)) break;
                    size_t cnt = (size_t)n / sizeof(struct input_event);
                    for (size_t k = 0; k < cnt; ++k) {
                        if (ev[k].type == EV_KEY && ev[k].value == 1 &&
                            ev[k].code == DIJUN_SMART_AOD_KEY_SINGLE_TAP) {
                            refresh_clock_and_battery(&ctx);
                            refresh_als_and_proximity(&ctx);
                            (void)smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, mono_ms());
                            meaningful_wake = true;
                        } else if (ev[k].type == EV_ABS &&
                                   (ev[k].code == ABS_DISTANCE || ev[k].code == ABS_MISC)) {
                            refresh_als_and_proximity(&ctx);
                            meaningful_wake = true;
                        }
                    }
                }
            }

            if (meaningful_wake) {
                break;
            }
            /* Purely unrelated directory noise was drained; continue sleeping! */
        }
    }

    for (int i = 0; i < ev_cnt; ++i) {
        if (ev_fds[i] >= 0) close(ev_fds[i]);
    }
    if (ino_fd >= 0) close(ino_fd);
    /* Always guarantee AOD=OFF & BRI=0 on teardown */
    (void)smart_aod_force_off(&ctx, true);
    smart_aod_destroy(&ctx);
    write_metrics_file(metrics_out, loop_iters, proc_cpu_ms() - cpu0_ms);
    return 0;
}
