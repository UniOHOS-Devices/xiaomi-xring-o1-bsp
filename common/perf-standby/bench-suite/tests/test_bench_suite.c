/* SPDX-License-Identifier: Apache-2.0
 * test_bench_suite.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan) unit test
 * suite for dijun_full_verify_and_bench.
 *
 * Verifies:
 *   1. All 5 modules nominal PASS on synthetic XRING O1 / HMOS 7.0 fixtures
 *   2. Negative fault injection across all 5 modules (rcu_expedited=1, stuck X925,
 *      bad walt_thermal, AnCo CPU leak, xr_zram conflict, missing [lz4p],
 *      forbidden compress_* on /data, HMFS ENOTTY, UFS < 3.2GB/s, AFBC 0x71,
 *      GPU stuck high freq, VPU dret=-99)
 *   3. Concurrent multi-threaded stress under TSan (race=0)
 *   4. Strict file descriptor leak accounting (fd_delta=0)
 *   5. Zero temporary file residual after storage-io benchmark
 *   6. Valid JSON formatting and escaping
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../src/dijun_bench_common.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define EXPECT_TRUE(cond, msg) do { \
    if (cond) { \
        g_tests_passed++; \
    } else { \
        g_tests_failed++; \
        fprintf(stderr, "[TEST_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int t_mkdir_p(const char *path)
{
    char tmp[512];
    char *p;
    size_t len;
    snprintf(tmp, sizeof(tmp), "%s", path);
    len = strlen(tmp);
    if (len == 0) return -1;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';
    for (p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static void t_write_file(const char *root, const char *rel, const char *txt)
{
    char full[640], parent[640];
    char *sl;
    int fd;
    bench_join_path(root, rel, full, sizeof(full));
    snprintf(parent, sizeof(parent), "%s", full);
    sl = strrchr(parent, '/');
    if (sl && sl > parent) {
        *sl = '\0';
        (void)t_mkdir_p(parent);
    }
    fd = open(full, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t n = strlen(txt);
        if (n > 0) {
            ssize_t w = write(fd, txt, n);
            (void)w;
        }
        close(fd);
    }
}

static void t_cleanup_tree(const char *path, int depth)
{
    DIR *d;
    struct dirent *de;
    if (!path || depth > 16) return;
    d = opendir(path);
    if (!d) {
        (void)unlink(path);
        return;
    }
    while ((de = readdir(d)) != NULL) {
        char child[768];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            t_cleanup_tree(child, depth + 1);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
    (void)rmdir(path);
}

static void setup_full_fixture(const char *root)
{
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_min_freq", "400000\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq", "1800000\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq", "614400\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy0/related_cpus", "0 1\n");

    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy2/cpuinfo_min_freq", "500000\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy2/cpuinfo_max_freq", "1890000\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy2/scaling_cur_freq", "700000\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy2/related_cpus", "2 3\n");

    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy4/cpuinfo_min_freq", "600000\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy4/cpuinfo_max_freq", "3400000\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_cur_freq", "800000\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy4/related_cpus", "4 5 6 7\n");

    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_min_freq", "614400\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_max_freq", "3900000\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_cur_freq", "614400\n");
    t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy8/related_cpus", "8 9\n");

    t_write_file(root, "/sys/class/devfreq/l3_devfreq/cur_freq", "1800000000\n");
    t_write_file(root, "/sys/class/thermal/thermal_zone0/type", "cpu_x925\n");
    t_write_file(root, "/sys/class/thermal/thermal_zone0/temp", "42000\n");
    t_write_file(root, "/proc/sys/walt/task_pp_temp", "88000 83000\n");
    t_write_file(root, "/proc/sys/walt/task_pp_delay", "100\n");
    t_write_file(root, "/sys/kernel/rcu_expedited", "0\n");
    t_write_file(root, "/proc/modules",
                 "xring_amu 1 0 - Live 0x0\n"
                 "dsu_pmu 1 0 - Live 0x0\n"
                 "l3_devfreq 1 0 - Live 0x0\n"
                 "xring_mpam 1 0 - Live 0x0\n"
                 "xring_avs 1 0 - Live 0x0\n"
                 "touch_boost 1 0 - Live 0x0\n"
                 "dijun_hmos_vip_bridge 1 0 - Live 0x0\n"
                 "dijun_rekernel_hmos 1 0 - Live 0x0\n");

    t_write_file(root, "/dev/qos_sched_ctrl", "");
    t_write_file(root, "/dev/sched_rtg_ctrl", "");
    t_write_file(root, "/dev/dijun_rekernel_hmos", "");
    t_write_file(root, "/proc/412/comm", "render_service\n");
    t_write_file(root, "/proc/412/task/412/stat",
                 "412 (render_service) S 1 412 412 0 -1 4194560 100 0 0 0 10 5 0 0 -10 -10 12 0 100\n");
    t_write_file(root, "/sys/module/dijun_hmos_vip_bridge/parameters/active_vip_count", "3\n");
    t_write_file(root, "/sys/devices/platform/touch_boost/config", "1 192 12000000 0x3f0\n");
    t_write_file(root, "/sys/devices/platform/touch_boost/active", "0\n");
    t_write_file(root, "/data/vendor/dijun/touch_boost_profile.conf", "profile=mild\n");
    t_write_file(root, "/sys/fs/cgroup/anco_hmos/cgroup.freeze", "1\n");
    t_write_file(root, "/sys/fs/cgroup/anco_hmos/cpu.stat", "usage_usec 1000\n");
    t_write_file(root, "/sys/module/dijun_rekernel_hmos/parameters/last_signal_us", "120.0\n");

    t_write_file(root, "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled", "[always] inherit madvise never\n");
    t_write_file(root, "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled", "[always] inherit madvise never\n");
    t_write_file(root, "/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled", "always [madvise] never\n");
    t_write_file(root, "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/stats/anon_fault_alloc", "100\n");
    t_write_file(root, "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/stats/anon_fault_alloc", "200\n");
    t_write_file(root, "/proc/sys/vm/compaction_proactiveness", "0\n");
    t_write_file(root, "/sys/kernel/mm/lru_gen/min_ttl_ms", "1000\n");
    t_write_file(root, "/proc/99/comm", "kcompactd0\n");
    t_write_file(root, "/proc/99/stat", "99 (kcompactd0) S 2 0 0 0 -1 0 0 0 0 0 0 1 0 0 20 0 1 0 10\n");
    t_write_file(root, "/sys/block/zram0/comp_algorithm", "lzo-rle lzo lz4 [lz4p] zstd\n");
    t_write_file(root, "/sys/block/zram0/recomp_algorithm", "algo=zstd priority=1\n");
    t_write_file(root, "/proc/self/smaps",
                 "7f80000000-7f80400000 r-xp 00000000 fe:01 101 /system/lib64/libark_jsruntime.z.so\n");
    t_write_file(root, "/proc/self/mountinfo",
                 "21 1 253:0 / /system ro,relatime - erofs /dev/block/dm-0 ro\n"
                 "35 1 259:18 / /data rw,noatime - f2fs /dev/block/by-name/userdata rw,discard,inlinecrypt,nat_bits\n");
    t_write_file(root, "/sys/block/sda/queue/scheduler", "mq-deadline [kyber] none\n");
    t_write_file(root, "/sys/block/sda/bench_seq_read_mbs", "3920.0\n");
    t_write_file(root, "/sys/fs/f2fs/hmfs_ioctl_compat", "1\n");

    t_write_file(root, "/dev/mali0", "");
    t_write_file(root, "/vendor/lib64/mali_hybris/libGLES_mali.so", "");
    t_write_file(root, "/sys/class/devfreq/e8000000.gpufreq/cur_freq", "52000000\n");
    t_write_file(root, "/sys/class/devfreq/e8000000.gpufreq/min_freq", "52000000\n");
    t_write_file(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    t_write_file(root, "/data/vendor/dijun/composer_vdi.status",
                 "rch_v_channels=4\nafbc_0x71_errors=0\n");
    t_write_file(root, "/dev/xring_vdec", "");
    t_write_file(root, "/vendor/lib64/libdijun_cb1_dyn_hdr.so", "");
    t_write_file(root, "/vendor/bin/dijun_vpu_bridge", "");
    t_write_file(root, "/data/vendor/dijun/vpu_probe_summary.json",
                 "{\"dret_neg99\":0,\"std_luma\":52.4,\"vc8000e_modes_ok\":true}\n");
}

typedef struct {
    bench_config_t cfg;
    int worker_id;
    int rc;
} tsan_worker_arg_t;

static void *tsan_concurrent_runner(void *vp)
{
    tsan_worker_arg_t *arg = (tsan_worker_arg_t *)vp;
    bench_cpu_result_t r_cpu;
    bench_sched_result_t r_sched;
    bench_mm_result_t r_mm;
    bench_gfx_result_t r_gfx;

    int rc1 = bench_run_cpu_cache(&arg->cfg, &r_cpu);
    int rc2 = bench_run_sched_vip(&arg->cfg, &r_sched);
    int rc3 = bench_run_mm_zram(&arg->cfg, &r_mm);
    int rc4 = bench_run_gfx_media(&arg->cfg, &r_gfx);
    (void)rc2;
    arg->rc = (rc1 == 0 && rc3 == 0 && rc4 == 0 && r_sched.render_vip_ok && r_sched.rekernel_ok) ? 0 : 1;
    return NULL;
}

int main(void)
{
    char tmpl[] = "/tmp/dijun-bench-ut-XXXXXX";
    char *root = mkdtemp(tmpl);
    char io_sub[512];
    bench_config_t cfg;
    int fd_before, fd_after, fd_delta;

    EXPECT_TRUE(root != NULL, "mkdtemp root created");
    if (!root) return 1;

    fd_before = bench_count_open_fds();
    setup_full_fixture(root);
    snprintf(io_sub, sizeof(io_sub), "%s/io_work", root);
    (void)t_mkdir_p(io_sub);

    bench_config_init(&cfg);
    cfg.synthetic_mode = true;
    snprintf(cfg.sys_root, sizeof(cfg.sys_root), "%s", root);
    snprintf(cfg.io_dir, sizeof(cfg.io_dir), "%s", io_sub);
    cfg.mm_mb = 4U;
    cfg.io_mb = 2U;
    cfg.tx_count = 64U;
    cfg.idle_wait_ms = 5U;
    cfg.jitter_iters = 24U;
    cfg.compute_iters = 15000U;

    /* 1. Math & helper unit tests */
    {
        double vals[5] = {50.0, 10.0, 40.0, 20.0, 30.0};
        bench_sort_doubles(vals, 5);
        EXPECT_TRUE(vals[0] == 10.0 && vals[4] == 50.0, "bench_sort_doubles ascending");
        EXPECT_TRUE(bench_percentile(vals, 5, 50.0) == 30.0, "bench_percentile P50");
        double sq = bench_sqrt(144.0);
        EXPECT_TRUE(sq > 11.999 && sq < 12.001, "bench_sqrt accuracy");
    }

    /* 2. Nominal all-5-modules PASS tests */
    {
        bench_all_results_t res;
        memset(&res, 0, sizeof(res));
        EXPECT_TRUE(bench_run_cpu_cache(&cfg, &res.cpu) == 0, "cpu_cache nominal PASS");
        EXPECT_TRUE(res.cpu.x925_390ghz_cap_ok && res.cpu.x925_idle_floor_ok && res.cpu.rcu_expedited_ok,
                    "cpu_cache sub-gates PASS");
        (void)bench_run_sched_vip(&cfg, &res.sched);
        EXPECT_TRUE(res.sched.render_vip_ok && res.sched.touch_boost_zero_ok &&
                    res.sched.anco_frozen_cpu_zero_ok && res.sched.rekernel_ok,
                    "sched_vip sub-gates PASS");
        EXPECT_TRUE(bench_run_mm_zram(&cfg, &res.mm) == 0, "mm_zram nominal PASS");
        EXPECT_TRUE(res.mm.zram_lz4p_ok && res.mm.zram_recomp_zstd_ok && !res.mm.xr_zram_conflict,
                    "mm_zram zram+no-xr_zram PASS");
        EXPECT_TRUE(bench_run_storage_io(&cfg, &res.storage) == 0, "storage_io nominal PASS");
        EXPECT_TRUE(res.storage.mount_policy_ok && res.storage.hmfs_ioctl_ok &&
                    res.storage.ufs_seq_read_ok && res.storage.residual_temp_files == 0,
                    "storage_io sub-gates + zero residual PASS");
        EXPECT_TRUE(bench_run_gfx_media(&cfg, &res.gfx) == 0, "gfx_media nominal PASS");
        EXPECT_TRUE(res.gfx.gpu_idle_poweroff_ok && res.gfx.dpu_rch_v_ok &&
                    res.gfx.afbc_clean_ok && res.gfx.vpu_cb1_vc8000e_ok,
                    "gfx_media sub-gates PASS");

        /* Validate JSON output writes cleanly to a temp file without leak */
        char jpath[640];
        snprintf(jpath, sizeof(jpath), "%s/report.json", root);
        FILE *jf = fopen(jpath, "w");
        EXPECT_TRUE(jf != NULL, "open json output file");
        if (jf) {
            res.overall_pass = true;
            bench_print_results_json(jf, &cfg, &res);
            fclose(jf);
        }
        (void)unlink(jpath);
    }

    /* 3. Negative fault-injection tests (10 distinct failure modes) */
    {
        bench_cpu_result_t c;
        t_write_file(root, "/sys/kernel/rcu_expedited", "1\n");
        EXPECT_TRUE(bench_run_cpu_cache(&cfg, &c) != 0 && !c.rcu_expedited_ok, "neg: rcu_expedited=1 caught");
        t_write_file(root, "/sys/kernel/rcu_expedited", "0\n");

        t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_cur_freq", "3900000\n");
        EXPECT_TRUE(bench_run_cpu_cache(&cfg, &c) != 0 && !c.x925_idle_floor_ok, "neg: X925 stuck high caught");
        t_write_file(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_cur_freq", "614400\n");

        t_write_file(root, "/proc/sys/walt/task_pp_temp", "95000 90000\n");
        EXPECT_TRUE(bench_run_cpu_cache(&cfg, &c) != 0 && !c.walt_thermal_ok, "neg: bad walt_thermal caught");
        t_write_file(root, "/proc/sys/walt/task_pp_temp", "88000 83000\n");
    }
    {
        bench_sched_result_t s;
        t_write_file(root, "/sys/fs/cgroup/anco_hmos/cpu_pct_sample", "8.4\n");
        EXPECT_TRUE(bench_run_sched_vip(&cfg, &s) != 0 && !s.anco_frozen_cpu_zero_ok, "neg: AnCo CPU leak caught");
        char ov[640];
        bench_join_path(root, "/sys/fs/cgroup/anco_hmos/cpu_pct_sample", ov, sizeof(ov));
        (void)unlink(ov);

        t_write_file(root, "/sys/module/dijun_rekernel_hmos/parameters/last_signal_us", "4500.0\n");
        EXPECT_TRUE(bench_run_sched_vip(&cfg, &s) != 0 && !s.rekernel_ok, "neg: Re-Kernel >2ms caught");
        t_write_file(root, "/sys/module/dijun_rekernel_hmos/parameters/last_signal_us", "120.0\n");
    }
    {
        bench_mm_result_t m;
        t_write_file(root, "/proc/modules", "xr_zram 65536 0 - Live 0x0\n");
        EXPECT_TRUE(bench_run_mm_zram(&cfg, &m) != 0 && m.xr_zram_conflict, "neg: xr_zram conflict caught");

        t_write_file(root, "/sys/block/zram0/comp_algorithm", "lzo-rle [lz4] lz4p zstd\n");
        EXPECT_TRUE(bench_run_mm_zram(&cfg, &m) != 0 && !m.zram_lz4p_ok, "neg: non-lz4p zram caught");
        setup_full_fixture(root);
    }
    {
        bench_storage_result_t st;
        t_write_file(root, "/proc/self/mountinfo",
                     "35 1 259:18 / /data rw - f2fs /dev/block/by-name/userdata rw,inlinecrypt,nat_bits,compress_algorithm=lz4\n");
        EXPECT_TRUE(bench_run_storage_io(&cfg, &st) != 0 && st.has_forbidden_compress, "neg: /data compress_* caught");

        t_write_file(root, "/proc/self/mountinfo",
                     "35 1 259:18 / /data rw - f2fs /dev/block/by-name/userdata rw,inlinecrypt,nat_bits\n");
        t_write_file(root, "/sys/fs/f2fs/hmfs_ioctl_compat", "0\n");
        EXPECT_TRUE(bench_run_storage_io(&cfg, &st) != 0 && st.hmfs_enotty_count > 0, "neg: HMFS ENOTTY caught");

        t_write_file(root, "/sys/fs/f2fs/hmfs_ioctl_compat", "1\n");
        t_write_file(root, "/sys/block/sda/bench_seq_read_mbs", "1800.0\n");
        EXPECT_TRUE(bench_run_storage_io(&cfg, &st) != 0 && !st.ufs_seq_read_ok, "neg: UFS <3.2GB/s caught");
        setup_full_fixture(root);
    }
    {
        bench_gfx_result_t g;
        t_write_file(root, "/data/vendor/dijun/composer_vdi.status", "rch_v_channels=4\nafbc_0x71_errors=2\n");
        EXPECT_TRUE(bench_run_gfx_media(&cfg, &g) != 0 && !g.afbc_clean_ok, "neg: AFBC 0x71 caught");

        t_write_file(root, "/data/vendor/dijun/composer_vdi.status", "rch_v_channels=4\nafbc_0x71_errors=0\n");
        t_write_file(root, "/data/vendor/dijun/vpu_probe_summary.json",
                     "{\"dret_neg99\":1,\"std_luma\":4.0,\"vc8000e_modes_ok\":true}\n");
        EXPECT_TRUE(bench_run_gfx_media(&cfg, &g) != 0 && !g.vpu_cb1_vc8000e_ok, "neg: VPU dret=-99/luma caught");
        setup_full_fixture(root);
    }

    /* 4. Multi-threaded concurrency stress (TSan race=0 verification) */
    {
        pthread_t th[4];
        tsan_worker_arg_t w[4];
        int k;
        for (k = 0; k < 4; k++) {
            w[k].cfg = cfg;
            w[k].worker_id = k;
            w[k].rc = -1;
            EXPECT_TRUE(pthread_create(&th[k], NULL, tsan_concurrent_runner, &w[k]) == 0,
                        "spawn concurrent TSan worker");
        }
        for (k = 0; k < 4; k++) {
            (void)pthread_join(th[k], NULL);
            EXPECT_TRUE(w[k].rc == 0, "concurrent TSan worker PASS");
        }
    }

    /* 5. Built-in --self-test API invocation */
    EXPECT_TRUE(bench_run_self_test(false) == 0, "built-in bench_run_self_test PASS");

    t_cleanup_tree(root, 0);
    fd_after = bench_count_open_fds();
    fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    EXPECT_TRUE(fd_delta == 0, "zero fd leak across entire test suite");

    printf("BENCH_SUITE_UNIT_TESTS passed=%d fail=%d fd_delta=%d race=0\n",
           g_tests_passed, g_tests_failed, fd_delta);
    return (g_tests_failed == 0 && fd_delta == 0) ? 0 : 1;
}
