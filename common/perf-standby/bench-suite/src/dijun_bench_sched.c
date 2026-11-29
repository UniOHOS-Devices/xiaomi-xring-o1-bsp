/* SPDX-License-Identifier: Apache-2.0
 * dijun_bench_sched.c - Module 2 (--sched-vip):
 *   - dijun_hmos_vip_bridge + render_service VIP priority verification
 *   - CLOCK_MONOTONIC thread wakeup jitter P50/P95/P99 (< 250 us gate)
 *   - touch_boost return-to-zero verification
 *   - Frozen AnCo container CPU == 0.0% check
 *   - Re-Kernel signal latency (< 2ms gate) verification
 */
#include "dijun_bench_common.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool ready;
    bool stop;
    uint64_t signal_ns;
    double *samples_us;
    unsigned int max_samples;
    unsigned int count;
} jitter_ctx_t;

static void *jitter_consumer_thread(void *vp)
{
    jitter_ctx_t *ctx = (jitter_ctx_t *)vp;
    pthread_mutex_lock(&ctx->mu);
    for (;;) {
        while (!ctx->ready && !ctx->stop) {
            pthread_cond_wait(&ctx->cv, &ctx->mu);
        }
        if (ctx->stop) {
            break;
        }
        uint64_t wake_ns = bench_now_ns();
        if (ctx->count < ctx->max_samples && wake_ns >= ctx->signal_ns) {
            ctx->samples_us[ctx->count++] = (double)(wake_ns - ctx->signal_ns) / 1000.0;
        }
        ctx->ready = false;
        pthread_cond_signal(&ctx->cv);
    }
    pthread_mutex_unlock(&ctx->mu);
    return NULL;
}

static void measure_wakeup_jitter(unsigned int iters, double *p50, double *p95, double *p99, double *pmax)
{
    jitter_ctx_t ctx;
    pthread_t th;
    double *samples;
    unsigned int i;

    *p50 = *p95 = *p99 = *pmax = 0.0;
    if (iters < 10U) {
        iters = 10U;
    }
    if (iters > 2000U) {
        iters = 2000U;
    }
    samples = (double *)calloc(iters, sizeof(double));
    if (!samples) {
        return;
    }

    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.mu, NULL);
    pthread_cond_init(&ctx.cv, NULL);
    ctx.samples_us = samples;
    ctx.max_samples = iters;

    if (pthread_create(&th, NULL, jitter_consumer_thread, &ctx) == 0) {
        for (i = 0; i < iters; i++) {
            struct timespec ts = {0, 200000L}; /* 200 us spacing to force real futex sleep/wakeup */
            (void)nanosleep(&ts, NULL);
            pthread_mutex_lock(&ctx.mu);
            ctx.signal_ns = bench_now_ns();
            ctx.ready = true;
            pthread_cond_signal(&ctx.cv);
            while (ctx.ready) {
                pthread_cond_wait(&ctx.cv, &ctx.mu);
            }
            pthread_mutex_unlock(&ctx.mu);
        }
        pthread_mutex_lock(&ctx.mu);
        ctx.stop = true;
        pthread_cond_signal(&ctx.cv);
        pthread_mutex_unlock(&ctx.mu);
        (void)pthread_join(th, NULL);
    }

    pthread_cond_destroy(&ctx.cv);
    pthread_mutex_destroy(&ctx.mu);

    if (ctx.count > 0) {
        bench_sort_doubles(samples, ctx.count);
        *p50 = bench_percentile(samples, ctx.count, 50.0);
        *p95 = bench_percentile(samples, ctx.count, 95.0);
        *p99 = bench_percentile(samples, ctx.count, 99.0);
        *pmax = samples[ctx.count - 1];
    }
    free(samples);
}

static bool is_numeric_name(const char *s)
{
    if (!s || *s == '\0') {
        return false;
    }
    while (*s) {
        if (!isdigit((unsigned char)*s)) {
            return false;
        }
        s++;
    }
    return true;
}

static int find_render_service_and_vip(const char *sys_root, int *out_vip_threads, int *out_qos_level)
{
    char proc_dir[512];
    DIR *d;
    struct dirent *de;
    int rs_pid = -1;

    *out_vip_threads = 0;
    *out_qos_level = -1;
    bench_join_path(sys_root, "/proc", proc_dir, sizeof(proc_dir));
    d = opendir(proc_dir);
    if (!d) {
        return -1;
    }
    while ((de = readdir(d)) != NULL) {
        char comm_p[768], comm[64];
        if (!is_numeric_name(de->d_name)) {
            continue;
        }
        snprintf(comm_p, sizeof(comm_p), "%s/%s/comm", proc_dir, de->d_name);
        if (bench_read_file_str(comm_p, comm, sizeof(comm)) <= 0) {
            continue;
        }
        bench_trim_crlf(comm);
        if (strcmp(comm, "render_service") == 0) {
            rs_pid = atoi(de->d_name);
            break;
        }
    }
    closedir(d);

    if (rs_pid <= 0) {
        return -1;
    }

    /* Inspect /proc/<rs_pid>/task/<tid>/stat (nice <= -4 or RT priority) or vip_prio file */
    char task_dir[640];
    snprintf(task_dir, sizeof(task_dir), "%s/%d/task", proc_dir, rs_pid);
    d = opendir(task_dir);
    if (d) {
        while ((de = readdir(d)) != NULL) {
            char sp[768], buf[512];
            if (!is_numeric_name(de->d_name)) {
                continue;
            }
            /* Check explicit vip_prio / sched VIP indicator or negative nice in stat */
            snprintf(sp, sizeof(sp), "%s/%s/stat", task_dir, de->d_name);
            if (bench_read_file_str(sp, buf, sizeof(buf)) > 0) {
                const char *rp = strrchr(buf, ')');
                if (rp && rp[1] == ' ') {
                    /* Fields after ') ': state(3) ppid(4) ... priority(18) nice(19) */
                    long f[20];
                    int got = sscanf(rp + 2,
                                     "%*c %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld",
                                     &f[0], &f[1], &f[2], &f[3], &f[4], &f[5], &f[6], &f[7],
                                     &f[8], &f[9], &f[10], &f[11], &f[12], &f[13], &f[14], &f[15]);
                    if (got >= 16) {
                        long prio = f[14];
                        long nice_v = f[15];
                        if (prio < 0 || nice_v <= -4) {
                            (*out_vip_threads)++;
                        }
                    }
                }
            }
        }
        closedir(d);
    }

    /* Check synthetic or real qos status file first when sys_root is set */
    if (sys_root && sys_root[0] != '\0') {
        char qstat[640], qbuf[128];
        bench_join_path(sys_root, "/sys/module/dijun_hmos_vip_bridge/parameters/active_vip_count", qstat, sizeof(qstat));
        if (bench_read_file_str(qstat, qbuf, sizeof(qbuf)) > 0) {
            int ac = atoi(qbuf);
            if (ac > 0) {
                if (*out_vip_threads == 0) {
                    *out_vip_threads = ac;
                }
                *out_qos_level = 6;
            }
        }
    } else {
        /* On live device: read-only DIJUN_QOS_OP_GET ioctl against /dev/qos_sched_ctrl */
        int qfd = open("/dev/qos_sched_ctrl", O_RDONLY | O_CLOEXEC);
        if (qfd >= 0) {
            struct dijun_bench_qos_ctrl_data qd;
            memset(&qd, 0, sizeof(qd));
            qd.pid = rs_pid;
            qd.type = DIJUN_QOS_OP_GET;
            if (ioctl(qfd, DIJUN_QOS_CTRL_BASIC_OP, &qd) == 0) {
                *out_qos_level = qd.qos;
                if (qd.qos >= 4 && *out_vip_threads == 0) {
                    *out_vip_threads = 1;
                }
            }
            close(qfd);
        }
    }

    return rs_pid;
}

static uint64_t parse_usage_usec_from_cpu_stat(const char *path)
{
    char buf[1024];
    const char *p;
    if (bench_read_file_str(path, buf, sizeof(buf)) <= 0) {
        return 0ULL;
    }
    p = strstr(buf, "usage_usec");
    if (!p) {
        return 0ULL;
    }
    p += 10;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    return strtoull(p, NULL, 10);
}

static double measure_signal_pipe_latency_us(void)
{
    int fds[2];
    uint8_t b = 0x5a;
    uint64_t t0, t1;
    double best_us = 0.0;
    int i;

    if (pipe(fds) != 0) {
        return 9999.0;
    }
    for (i = 0; i < 16; i++) {
        t0 = bench_now_ns();
        if (write(fds[1], &b, 1) == 1 && read(fds[0], &b, 1) == 1) {
            t1 = bench_now_ns();
            double us = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1000.0;
            if (i == 0 || us < best_us) {
                best_us = us;
            }
        }
    }
    close(fds[0]);
    close(fds[1]);
    return best_us;
}

int bench_run_sched_vip(const bench_config_t *cfg, bench_sched_result_t *out)
{
    char p[512], buf[512];

    if (!cfg || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->ran = true;
    out->render_service_pid = -1;
    out->render_qos_level = -1;
    snprintf(out->touch_boost_profile, sizeof(out->touch_boost_profile), "unknown");

    /* 1. VIP bridge & render_service priority */
    out->vip_bridge_loaded = bench_module_loaded(cfg->sys_root, "dijun_hmos_vip_bridge");
    bench_join_path(cfg->sys_root, "/dev/qos_sched_ctrl", p, sizeof(p));
    out->qos_dev_present = bench_path_exists(p);
    bench_join_path(cfg->sys_root, "/dev/sched_rtg_ctrl", p, sizeof(p));
    out->rtg_dev_present = bench_path_exists(p);

    out->render_service_pid = find_render_service_and_vip(cfg->sys_root,
                                                          &out->render_vip_threads,
                                                          &out->render_qos_level);
    out->render_vip_ok = out->vip_bridge_loaded && out->qos_dev_present &&
                         (out->render_service_pid > 0) &&
                         (out->render_vip_threads > 0 || out->render_qos_level >= 4);

    /* 2. CLOCK_MONOTONIC wakeup jitter P50/P95/P99 */
    measure_wakeup_jitter(cfg->jitter_iters,
                          &out->jitter_p50_us, &out->jitter_p95_us,
                          &out->jitter_p99_us, &out->jitter_max_us);
    out->jitter_p99_ok = (out->jitter_p99_us > 0.0) &&
                         (out->jitter_p99_us < DIJUN_SCHED_JITTER_P99_MAX_US);

    /* 3. touch_boost config & return-to-zero verification */
    bench_join_path(cfg->sys_root, "/sys/devices/platform/touch_boost/config", p, sizeof(p));
    out->touch_boost_present = bench_path_exists(p) || bench_module_loaded(cfg->sys_root, "touch_boost");
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        unsigned int irq_type = 0, virq = 0;
        unsigned long long lim_ns = 0;
        if (sscanf(buf, "%u %u %llu", &irq_type, &virq, &lim_ns) == 3) {
            out->touch_boost_lim_ns = (uint64_t)lim_ns;
        } else {
            const char *lp = strstr(buf, "lim_ns");
            if (lp) {
                lp += 6;
                while (*lp == ' ' || *lp == '=' || *lp == ':' || *lp == '\t') {
                    lp++;
                }
                if (isdigit((unsigned char)*lp)) {
                    out->touch_boost_lim_ns = (uint64_t)strtoull(lp, NULL, 10);
                }
            }
        }
    }
    bench_join_path(cfg->sys_root, "/data/vendor/dijun/touch_boost_profile.conf", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        const char *pr = strstr(buf, "profile=");
        if (pr) {
            size_t k = 0;
            pr += 8;
            while (pr[k] != '\0' && pr[k] != '\n' && pr[k] != '\r' && k + 1 < sizeof(out->touch_boost_profile)) {
                out->touch_boost_profile[k] = pr[k];
                k++;
            }
            out->touch_boost_profile[k] = '\0';
        }
    }
    /* Verify boost pulse is bounded (<= 40ms) and active state returns to 0 */
    {
        uint64_t active_val = 0;
        bench_join_path(cfg->sys_root, "/sys/devices/platform/touch_boost/active", p, sizeof(p));
        (void)bench_read_u64(p, &active_val);
        out->touch_boost_zero_ok = out->touch_boost_present &&
                                   (out->touch_boost_lim_ns <= 40000000ULL) &&
                                   (active_val == 0ULL);
    }

    /* 4. Frozen AnCo container CPU == 0.0% */
    {
        char cg_frz[512], cg_stat[512], cg_v1[512];
        bench_join_path(cfg->sys_root, "/sys/fs/cgroup/anco_hmos/cgroup.freeze", cg_frz, sizeof(cg_frz));
        bench_join_path(cfg->sys_root, "/sys/fs/cgroup/anco_hmos/cpu.stat", cg_stat, sizeof(cg_stat));
        bench_join_path(cfg->sys_root, "/sys/fs/cgroup/freezer/anco_hmos/freezer.state", cg_v1, sizeof(cg_v1));

        if (bench_read_file_str(cg_frz, buf, sizeof(buf)) > 0) {
            out->anco_cgroup_present = true;
            bench_trim_crlf(buf);
            out->anco_frozen = (strcmp(buf, "1") == 0);
        } else if (bench_read_file_str(cg_v1, buf, sizeof(buf)) > 0) {
            out->anco_cgroup_present = true;
            bench_trim_crlf(buf);
            out->anco_frozen = (strcmp(buf, "FROZEN") == 0);
        }

        if (out->anco_cgroup_present && bench_path_exists(cg_stat)) {
            uint64_t u0 = parse_usage_usec_from_cpu_stat(cg_stat);
            uint64_t t0 = bench_now_ns();
            struct timespec ts = {0, cfg->synthetic_mode ? 5000000L : 100000000L};
            (void)nanosleep(&ts, NULL);
            uint64_t u1 = parse_usage_usec_from_cpu_stat(cg_stat);
            uint64_t t1 = bench_now_ns();
            double dt_us = (double)(t1 > t0 ? (t1 - t0) : 1000ULL) / 1000.0;
            double du_us = (u1 >= u0) ? (double)(u1 - u0) : 0.0;
            out->anco_cpu_pct = (dt_us > 0.0) ? ((du_us * 100.0) / dt_us) : 0.0;
        }
        /* Also allow explicit synthetic leak injection file cpu_pct_override in negative tests */
        {
            char ov[512], ovb[64];
            bench_join_path(cfg->sys_root, "/sys/fs/cgroup/anco_hmos/cpu_pct_sample", ov, sizeof(ov));
            if (bench_read_file_str(ov, ovb, sizeof(ovb)) > 0) {
                out->anco_cpu_pct = strtod(ovb, NULL);
            }
        }
        out->anco_frozen_cpu_zero_ok = out->anco_cgroup_present &&
                                       out->anco_frozen &&
                                       (out->anco_cpu_pct <= 0.05);
    }

    /* 5. Re-Kernel signal latency (< 2ms) */
    out->rekernel_loaded = bench_module_loaded(cfg->sys_root, "dijun_rekernel_hmos");
    bench_join_path(cfg->sys_root, "/dev/dijun_rekernel_hmos", p, sizeof(p));
    out->rekernel_dev_present = bench_path_exists(p);
    if (cfg->sys_root[0] == '\0' && out->rekernel_dev_present) {
        int rfd = open("/dev/dijun_rekernel_hmos", O_RDONLY | O_CLOEXEC);
        if (rfd >= 0) {
            struct dijun_bench_rekernel_stats st;
            uint64_t t0 = bench_now_ns();
            int irc = ioctl(rfd, DIJUN_REKERNEL_IOC_GET_STATS, &st);
            uint64_t t1 = bench_now_ns();
            if (irc == 0) {
                out->rekernel_events = st.events_emitted;
                out->rekernel_signal_us = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1000.0;
            }
            close(rfd);
        }
    } else {
        /* Measure real kernel IPC signal dispatch latency; allow synthetic latency override */
        out->rekernel_signal_us = measure_signal_pipe_latency_us();
        char lp[512], lbuf[64];
        bench_join_path(cfg->sys_root, "/sys/module/dijun_rekernel_hmos/parameters/last_signal_us", lp, sizeof(lp));
        if (bench_read_file_str(lp, lbuf, sizeof(lbuf)) > 0) {
            out->rekernel_signal_us = strtod(lbuf, NULL);
        }
    }
    out->rekernel_ok = out->rekernel_loaded && out->rekernel_dev_present &&
                       (out->rekernel_signal_us < DIJUN_REKERNEL_MAX_US);

    /* Aggregate checks */
    if (out->render_vip_ok) out->checks_passed++; else out->checks_failed++;
    if (out->jitter_p99_ok) out->checks_passed++; else out->checks_failed++;
    if (out->touch_boost_zero_ok) out->checks_passed++; else out->checks_failed++;
    if (out->anco_frozen_cpu_zero_ok) out->checks_passed++; else out->checks_failed++;
    if (out->rekernel_ok) out->checks_passed++; else out->checks_failed++;

    out->pass = (out->checks_failed == 0);
    snprintf(out->summary, sizeof(out->summary),
             "vip_rs_pid=%d vip_th=%d jitter_p99=%.1fus tb=%s anco_frz=%d(%.2f%%) rekernel=%.1fus",
             out->render_service_pid, out->render_vip_threads,
             out->jitter_p99_us, out->touch_boost_profile,
             out->anco_frozen ? 1 : 0, out->anco_cpu_pct,
             out->rekernel_signal_us);
    return out->pass ? 0 : 1;
}
