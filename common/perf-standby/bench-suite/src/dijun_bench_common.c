/* SPDX-License-Identifier: Apache-2.0
 * dijun_bench_common.c - Portable C11 sysfs/proc I/O, timing, math, and JSON
 * rendering helpers for dijun_full_verify_and_bench.
 */
#include "dijun_bench_common.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

void bench_config_init(bench_config_t *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->modules_mask = BENCH_MOD_ALL;
    cfg->json_output = false;
    cfg->self_test = false;
    cfg->synthetic_mode = false;
    cfg->sys_root[0] = '\0';
    snprintf(cfg->io_dir, sizeof(cfg->io_dir), "/data/local/tmp");
    cfg->fuse_path[0] = '\0';
    cfg->mm_mb = 256U;
    cfg->io_mb = 64U;
    cfg->tx_count = 1000U;
    cfg->idle_wait_ms = 3000U;
    cfg->jitter_iters = 200U;
    cfg->compute_iters = 300000U;
}

uint64_t bench_now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

double bench_sqrt(double x)
{
    double g;
    int i;
    if (x <= 0.0) {
        return 0.0;
    }
    g = (x >= 1.0) ? x * 0.5 : 1.0;
    for (i = 0; i < 24; i++) {
        if (g <= 0.0) {
            return 0.0;
        }
        g = 0.5 * (g + (x / g));
    }
    return g;
}

void bench_join_path(const char *sys_root, const char *rel, char *out, size_t out_sz)
{
    size_t rlen;
    if (!out || out_sz == 0) {
        return;
    }
    if (!rel) {
        out[0] = '\0';
        return;
    }
    if (!sys_root || sys_root[0] == '\0' || (sys_root[0] == '/' && sys_root[1] == '\0')) {
        snprintf(out, out_sz, "%s", rel);
        return;
    }
    rlen = strlen(sys_root);
    while (rlen > 1 && sys_root[rlen - 1] == '/') {
        rlen--;
    }
    if (rel[0] == '/') {
        snprintf(out, out_sz, "%.*s%s", (int)rlen, sys_root, rel);
    } else {
        snprintf(out, out_sz, "%.*s/%s", (int)rlen, sys_root, rel);
    }
}

void bench_trim_crlf(char *s)
{
    size_t n;
    if (!s) {
        return;
    }
    n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
}

int bench_read_file_str(const char *path, char *buf, size_t buf_sz)
{
    int fd;
    ssize_t rd;
    size_t total = 0;

    if (!path || !buf || buf_sz < 2) {
        return -EINVAL;
    }
    buf[0] = '\0';
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    while (total + 1 < buf_sz) {
        rd = read(fd, buf + total, buf_sz - 1 - total);
        if (rd < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (total > 0) {
                /* Preserve already-read procfs/sysfs line if second read at ppos > 0 returns error */
                break;
            }
            close(fd);
            buf[total] = '\0';
            return -errno;
        }
        if (rd == 0) {
            break;
        }
        total += (size_t)rd;
    }
    close(fd);
    buf[total] = '\0';
    return (int)total;
}

int bench_read_u64(const char *path, uint64_t *out_val)
{
    char buf[128];
    char *endp = NULL;
    unsigned long long v;
    int rc;

    if (!out_val) {
        return -EINVAL;
    }
    rc = bench_read_file_str(path, buf, sizeof(buf));
    if (rc < 0) {
        return rc;
    }
    bench_trim_crlf(buf);
    if (buf[0] == '\0') {
        return -EINVAL;
    }
    errno = 0;
    v = strtoull(buf, &endp, 0);
    if (errno != 0 || endp == buf) {
        return -EINVAL;
    }
    *out_val = (uint64_t)v;
    return 0;
}

int bench_read_i64(const char *path, int64_t *out_val)
{
    char buf[128];
    char *endp = NULL;
    long long v;
    int rc;

    if (!out_val) {
        return -EINVAL;
    }
    rc = bench_read_file_str(path, buf, sizeof(buf));
    if (rc < 0) {
        return rc;
    }
    bench_trim_crlf(buf);
    if (buf[0] == '\0') {
        return -EINVAL;
    }
    errno = 0;
    v = strtoll(buf, &endp, 0);
    if (errno != 0 || endp == buf) {
        return -EINVAL;
    }
    *out_val = (int64_t)v;
    return 0;
}

bool bench_path_exists(const char *path)
{
    struct stat st;
    if (!path || path[0] == '\0') {
        return false;
    }
    return stat(path, &st) == 0;
}

static bool mod_name_match(const char *line_mod, size_t line_len, const char *target)
{
    size_t i;
    size_t tlen = strlen(target);
    if (line_len != tlen) {
        return false;
    }
    for (i = 0; i < tlen; i++) {
        char a = line_mod[i];
        char b = target[i];
        if (a == '-') {
            a = '_';
        }
        if (b == '-') {
            b = '_';
        }
        if (a != b) {
            return false;
        }
    }
    return true;
}

bool bench_module_loaded(const char *sys_root, const char *mod_name)
{
    char p[512];
    char mod_dir[512];
    char buf[32768];
    int rc;
    const char *cur;

    if (!mod_name || mod_name[0] == '\0') {
        return false;
    }

    /* Check /proc/modules first */
    bench_join_path(sys_root, "/proc/modules", p, sizeof(p));
    rc = bench_read_file_str(p, buf, sizeof(buf));
    if (rc > 0) {
        cur = buf;
        while (*cur != '\0') {
            const char *nl = strchr(cur, '\n');
            const char *sp = cur;
            while (*sp != '\0' && *sp != ' ' && *sp != '\t' && *sp != '\n' && *sp != '\r') {
                sp++;
            }
            if (sp > cur && mod_name_match(cur, (size_t)(sp - cur), mod_name)) {
                return true;
            }
            if (!nl) {
                break;
            }
            cur = nl + 1;
        }
    }

    /* Also check /sys/module/<mod_name> for built-in or loaded sysfs entry */
    snprintf(mod_dir, sizeof(mod_dir), "/sys/module/%s", mod_name);
    bench_join_path(sys_root, mod_dir, p, sizeof(p));
    if (bench_path_exists(p)) {
        return true;
    }
    return false;
}

void bench_sort_doubles(double *arr, size_t n)
{
    size_t i, j;
    if (!arr || n < 2) {
        return;
    }
    /* Insertion sort: simple, deterministic, O(n^2) fine for n <= 2000 */
    for (i = 1; i < n; i++) {
        double key = arr[i];
        j = i;
        while (j > 0 && arr[j - 1] > key) {
            arr[j] = arr[j - 1];
            j--;
        }
        arr[j] = key;
    }
}

double bench_percentile(const double *sorted, size_t n, double pct)
{
    double pos;
    size_t idx;
    if (!sorted || n == 0) {
        return 0.0;
    }
    if (pct <= 0.0) {
        return sorted[0];
    }
    if (pct >= 100.0) {
        return sorted[n - 1];
    }
    pos = (pct / 100.0) * (double)(n - 1);
    idx = (size_t)pos;
    if (idx + 1 < n) {
        double frac = pos - (double)idx;
        return sorted[idx] + frac * (sorted[idx + 1] - sorted[idx]);
    }
    return sorted[n - 1];
}

int bench_count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    struct dirent *de;
    int cnt = 0;

    if (!d) {
        return -1;
    }
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        cnt++;
    }
    closedir(d);
    /* Subtract 1 for the DIR fd itself during traversal */
    return (cnt > 0) ? (cnt - 1) : 0;
}

void bench_json_print_str(FILE *fp, const char *s)
{
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    fputc('"', fp);
    while (*p != '\0') {
        switch (*p) {
        case '"':  fputs("\\\"", fp); break;
        case '\\': fputs("\\\\", fp); break;
        case '\n': fputs("\\n", fp); break;
        case '\r': fputs("\\r", fp); break;
        case '\t': fputs("\\t", fp); break;
        default:
            if (*p < 0x20U) {
                fprintf(fp, "\\u%04x", (unsigned int)*p);
            } else {
                fputc((int)*p, fp);
            }
            break;
        }
        p++;
    }
    fputc('"', fp);
}

static const char *b2s(bool v)
{
    return v ? "true" : "false";
}

void bench_print_results_json(FILE *fp, const bench_config_t *cfg, const bench_all_results_t *res)
{
    int i;
    fprintf(fp, "{\n");
    fprintf(fp, "  \"tool\": \"dijun_full_verify_and_bench\",\n");
    fprintf(fp, "  \"version\": \"%s\",\n", DIJUN_BENCH_VERSION);
    fprintf(fp, "  \"synthetic_mode\": %s,\n", b2s(cfg->synthetic_mode));
    fprintf(fp, "  \"overall_pass\": %s,\n", b2s(res->overall_pass));
    fprintf(fp, "  \"checks_passed\": %d,\n", res->total_passed);
    fprintf(fp, "  \"checks_failed\": %d,\n", res->total_failed);
    fprintf(fp, "  \"elapsed_ms\": %llu,\n", (unsigned long long)res->elapsed_ms);

    /* cpu_cache */
    fprintf(fp, "  \"cpu_cache\": {\n");
    fprintf(fp, "    \"ran\": %s,\n", b2s(res->cpu.ran));
    fprintf(fp, "    \"pass\": %s,\n", b2s(res->cpu.pass));
    fprintf(fp, "    \"clusters_present\": %d,\n", res->cpu.clusters_present);
    fprintf(fp, "    \"clusters\": [");
    for (i = 0; i < DIJUN_CLUSTER_COUNT; i++) {
        const bench_cluster_info_t *c = &res->cpu.clusters[i];
        fprintf(fp, "%s{\"policy\":%d,\"role\":", (i > 0) ? "," : "", c->policy_id);
        bench_json_print_str(fp, c->role);
        fprintf(fp, ",\"present\":%s,\"min_khz\":%llu,\"max_khz\":%llu,\"cur_khz\":%llu,\"idle_3s_khz\":%llu}",
                b2s(c->present),
                (unsigned long long)c->min_khz,
                (unsigned long long)c->max_khz,
                (unsigned long long)c->cur_khz,
                (unsigned long long)c->idle_after_3s_khz);
    }
    fprintf(fp, "],\n");
    fprintf(fp, "    \"x925_390ghz_cap_ok\": %s,\n", b2s(res->cpu.x925_390ghz_cap_ok));
    fprintf(fp, "    \"x925_idle_floor_ok\": %s,\n", b2s(res->cpu.x925_idle_floor_ok));
    fprintf(fp, "    \"single_int_mops\": %.2f,\n", res->cpu.single_int_mops);
    fprintf(fp, "    \"multi_int_mops\": %.2f,\n", res->cpu.multi_int_mops);
    fprintf(fp, "    \"neon_gflops\": %.2f,\n", res->cpu.neon_gflops);
    fprintf(fp, "    \"aes_mbs\": %.2f,\n", res->cpu.aes_mbs);
    fprintf(fp, "    \"sha3_mbs\": %.2f,\n", res->cpu.sha3_mbs);
    fprintf(fp, "    \"sm4_mbs\": %.2f,\n", res->cpu.sm4_mbs);
    fprintf(fp, "    \"hwcap\": {\"asimd\":%s,\"aes\":%s,\"sha3\":%s,\"sm4\":%s},\n",
            b2s(res->cpu.hwcap_asimd), b2s(res->cpu.hwcap_aes),
            b2s(res->cpu.hwcap_sha3), b2s(res->cpu.hwcap_sm4));
    fprintf(fp, "    \"silicon_nodes\": {\"amu\":%s,\"dsu_pmu\":%s,\"l3_devfreq\":%s,\"l3_cur_hz\":%llu,\"mpam\":%s,\"avs\":%s},\n",
            b2s(res->cpu.amu_active), b2s(res->cpu.dsu_pmu_active),
            b2s(res->cpu.l3_devfreq_active), (unsigned long long)res->cpu.l3_cur_hz,
            b2s(res->cpu.mpam_active), b2s(res->cpu.avs_active));
    fprintf(fp, "    \"walt_thermal\": {\"ok\":%s,\"high_mc\":%d,\"low_mc\":%d,\"delay_ms\":%d,\"peak_cpu_mc\":%d,\"smooth_ok\":%s},\n",
            b2s(res->cpu.walt_thermal_ok), res->cpu.walt_temp_high_mc,
            res->cpu.walt_temp_low_mc, res->cpu.walt_delay_ms,
            res->cpu.peak_cpu_temp_mc, b2s(res->cpu.thermal_smooth_ok));
    fprintf(fp, "    \"rcu_expedited\": %d,\n", res->cpu.rcu_expedited);
    fprintf(fp, "    \"rcu_expedited_ok\": %s,\n", b2s(res->cpu.rcu_expedited_ok));
    fprintf(fp, "    \"summary\": ");
    bench_json_print_str(fp, res->cpu.summary);
    fprintf(fp, "\n  },\n");

    /* sched_vip */
    fprintf(fp, "  \"sched_vip\": {\n");
    fprintf(fp, "    \"ran\": %s,\n", b2s(res->sched.ran));
    fprintf(fp, "    \"pass\": %s,\n", b2s(res->sched.pass));
    fprintf(fp, "    \"vip_bridge_loaded\": %s,\n", b2s(res->sched.vip_bridge_loaded));
    fprintf(fp, "    \"qos_dev_present\": %s,\n", b2s(res->sched.qos_dev_present));
    fprintf(fp, "    \"rtg_dev_present\": %s,\n", b2s(res->sched.rtg_dev_present));
    fprintf(fp, "    \"render_service_pid\": %d,\n", res->sched.render_service_pid);
    fprintf(fp, "    \"render_vip_threads\": %d,\n", res->sched.render_vip_threads);
    fprintf(fp, "    \"render_qos_level\": %d,\n", res->sched.render_qos_level);
    fprintf(fp, "    \"render_vip_ok\": %s,\n", b2s(res->sched.render_vip_ok));
    fprintf(fp, "    \"wakeup_jitter_us\": {\"p50\":%.2f,\"p95\":%.2f,\"p99\":%.2f,\"max\":%.2f,\"gate_lt_250us\":%s},\n",
            res->sched.jitter_p50_us, res->sched.jitter_p95_us,
            res->sched.jitter_p99_us, res->sched.jitter_max_us,
            b2s(res->sched.jitter_p99_ok));
    fprintf(fp, "    \"touch_boost\": {\"present\":%s,\"profile\":", b2s(res->sched.touch_boost_present));
    bench_json_print_str(fp, res->sched.touch_boost_profile);
    fprintf(fp, ",\"lim_ns\":%llu,\"return_zero_ok\":%s},\n",
            (unsigned long long)res->sched.touch_boost_lim_ns,
            b2s(res->sched.touch_boost_zero_ok));
    fprintf(fp, "    \"anco_freezer\": {\"present\":%s,\"frozen\":%s,\"cpu_pct\":%.2f,\"cpu_zero_ok\":%s},\n",
            b2s(res->sched.anco_cgroup_present), b2s(res->sched.anco_frozen),
            res->sched.anco_cpu_pct, b2s(res->sched.anco_frozen_cpu_zero_ok));
    fprintf(fp, "    \"rekernel\": {\"loaded\":%s,\"dev_present\":%s,\"signal_us\":%.2f,\"events\":%llu,\"ok\":%s},\n",
            b2s(res->sched.rekernel_loaded), b2s(res->sched.rekernel_dev_present),
            res->sched.rekernel_signal_us, (unsigned long long)res->sched.rekernel_events,
            b2s(res->sched.rekernel_ok));
    fprintf(fp, "    \"summary\": ");
    bench_json_print_str(fp, res->sched.summary);
    fprintf(fp, "\n  },\n");

    /* mm_zram */
    fprintf(fp, "  \"mm_zram\": {\n");
    fprintf(fp, "    \"ran\": %s,\n", b2s(res->mm.ran));
    fprintf(fp, "    \"pass\": %s,\n", b2s(res->mm.pass));
    fprintf(fp, "    \"thp_anon\": {\"16k_always\":%s,\"64k_always\":%s,\"2m_madvise\":%s,\"16k_alloc_delta\":%llu,\"64k_alloc_delta\":%llu},\n",
            b2s(res->mm.thp_16k_always), b2s(res->mm.thp_64k_always), b2s(res->mm.thp_2m_madvise),
            (unsigned long long)res->mm.thp_16k_alloc_delta,
            (unsigned long long)res->mm.thp_64k_alloc_delta);
    fprintf(fp, "    \"compaction_proactiveness\": %d,\n", res->mm.compaction_proactiveness);
    fprintf(fp, "    \"mglru_min_ttl_ms\": %d,\n", res->mm.mglru_min_ttl_ms);
    fprintf(fp, "    \"kcompactd_ticks_delta\": %llu,\n", (unsigned long long)res->mm.kcompactd_ticks_delta);
    fprintf(fp, "    \"kcompactd_calm_ok\": %s,\n", b2s(res->mm.kcompactd_calm_ok));
    fprintf(fp, "    \"erofs_tier0\": {\"mounts\":%d,\"64k_hits\":%d,\"ok\":%s},\n",
            res->mm.erofs_mounts, res->mm.erofs_tier0_64k_hits, b2s(res->mm.erofs_tier0_ok));
    fprintf(fp, "    \"zram\": {\"comp_active\":");
    bench_json_print_str(fp, res->mm.zram_comp_active);
    fprintf(fp, ",\"recomp_algo\":");
    bench_json_print_str(fp, res->mm.zram_recomp_algo);
    fprintf(fp, ",\"lz4p_ok\":%s,\"recomp_zstd_ok\":%s,\"xr_zram_conflict\":%s},\n",
            b2s(res->mm.zram_lz4p_ok), b2s(res->mm.zram_recomp_zstd_ok),
            b2s(res->mm.xr_zram_conflict));
    fprintf(fp, "    \"bench_mb\": %u,\n", res->mm.bench_mb);
    fprintf(fp, "    \"alloc_touch_gbs\": %.2f,\n", res->mm.alloc_touch_gbs);
    fprintf(fp, "    \"comp_ratio_structured\": %.2f,\n", res->mm.comp_ratio_structured);
    fprintf(fp, "    \"comp_ratio_mixed\": %.2f,\n", res->mm.comp_ratio_mixed);
    fprintf(fp, "    \"pageout_mbs\": %.2f,\n", res->mm.pageout_mbs);
    fprintf(fp, "    \"pagein_mbs\": %.2f,\n", res->mm.pagein_mbs);
    fprintf(fp, "    \"summary\": ");
    bench_json_print_str(fp, res->mm.summary);
    fprintf(fp, "\n  },\n");

    /* storage_io */
    fprintf(fp, "  \"storage_io\": {\n");
    fprintf(fp, "    \"ran\": %s,\n", b2s(res->storage.ran));
    fprintf(fp, "    \"pass\": %s,\n", b2s(res->storage.pass));
    fprintf(fp, "    \"data_mount\": {\"found\":%s,\"fstype\":", b2s(res->storage.data_mount_found));
    bench_json_print_str(fp, res->storage.data_fstype);
    fprintf(fp, ",\"inlinecrypt\":%s,\"nat_bits\":%s,\"forbidden_compress\":%s,\"policy_ok\":%s},\n",
            b2s(res->storage.has_inlinecrypt), b2s(res->storage.has_nat_bits),
            b2s(res->storage.has_forbidden_compress), b2s(res->storage.mount_policy_ok));
    fprintf(fp, "    \"ufs_scheduler\": ");
    bench_json_print_str(fp, res->storage.ufs_scheduler);
    fprintf(fp, ",\n");
    fprintf(fp, "    \"io_mb\": %u,\n", res->storage.io_mb);
    fprintf(fp, "    \"seq_write_mbs\": %.2f,\n", res->storage.seq_write_mbs);
    fprintf(fp, "    \"seq_read_odirect_mbs\": %.2f,\n", res->storage.seq_read_odirect_mbs);
    fprintf(fp, "    \"seq_read_cached_mbs\": %.2f,\n", res->storage.seq_read_cached_mbs);
    fprintf(fp, "    \"ufs_seq_read_ok\": %s,\n", b2s(res->storage.ufs_seq_read_ok));
    fprintf(fp, "    \"rand4k_read_iops\": %.2f,\n", res->storage.rand4k_read_iops);
    fprintf(fp, "    \"rand4k_read_mbs\": %.2f,\n", res->storage.rand4k_read_mbs);
    fprintf(fp, "    \"sqlite_fsync\": {\"tx_count\":%u,\"avg_us\":%.2f,\"p50_us\":%.2f,\"p95_us\":%.2f,\"p99_us\":%.2f},\n",
            res->storage.tx_count, res->storage.sqlite_fsync_avg_us,
            res->storage.sqlite_fsync_p50_us, res->storage.sqlite_fsync_p95_us,
            res->storage.sqlite_fsync_p99_us);
    fprintf(fp, "    \"hmfs_ioctl\": {\"get_rc\":%d,\"set_rc\":%d,\"enotty_count\":%d,\"ok\":%s},\n",
            res->storage.hmfs_get_rc, res->storage.hmfs_set_rc,
            res->storage.hmfs_enotty_count, b2s(res->storage.hmfs_ioctl_ok));
    fprintf(fp, "    \"fuse_passthrough\": {\"tested\":%s,\"seq_read_mbs\":%.2f,\"ratio_pct\":%.2f,\"ok\":%s},\n",
            b2s(res->storage.fuse_tested), res->storage.fuse_seq_read_mbs,
            res->storage.fuse_ratio_pct, b2s(res->storage.fuse_passthrough_ok));
    fprintf(fp, "    \"residual_temp_files\": %d,\n", res->storage.residual_temp_files);
    fprintf(fp, "    \"summary\": ");
    bench_json_print_str(fp, res->storage.summary);
    fprintf(fp, "\n  },\n");

    /* gfx_media */
    fprintf(fp, "  \"gfx_media\": {\n");
    fprintf(fp, "    \"ran\": %s,\n", b2s(res->gfx.ran));
    fprintf(fp, "    \"pass\": %s,\n", b2s(res->gfx.pass));
    fprintf(fp, "    \"mali\": {\"dev_present\":%s,\"hybris_lib\":%s,\"fallback_absent\":%s,\"cur_hz\":%llu,\"min_hz\":%llu,\"idle_poweroff_ok\":%s},\n",
            b2s(res->gfx.mali_dev_present), b2s(res->gfx.mali_hybris_lib_present),
            b2s(res->gfx.mali_fallback_absent),
            (unsigned long long)res->gfx.gpu_cur_hz,
            (unsigned long long)res->gfx.gpu_min_hz,
            b2s(res->gfx.gpu_idle_poweroff_ok));
    fprintf(fp, "    \"dpu\": {\"dsi_present\":%s,\"dsi_enabled\":", b2s(res->gfx.dpu_dsi_present));
    bench_json_print_str(fp, res->gfx.dpu_dsi_enabled);
    fprintf(fp, ",\"rch_v_channels\":%d,\"rch_v_ok\":%s,\"afbc_0x71_errors\":%d,\"afbc_clean_ok\":%s},\n",
            res->gfx.dpu_rch_v_channels, b2s(res->gfx.dpu_rch_v_ok),
            res->gfx.afbc_0x71_errors, b2s(res->gfx.afbc_clean_ok));
    fprintf(fp, "    \"vpu_media\": {\"dev_present\":%s,\"cb1_lib\":%s,\"vc8000e_ready\":%s,\"dret_neg99\":%d,\"std_luma\":%.2f,\"ok\":%s},\n",
            b2s(res->gfx.vpu_dev_present), b2s(res->gfx.cb1_lib_present),
            b2s(res->gfx.vc8000e_ready), res->gfx.vpu_dret_neg99_count,
            res->gfx.vpu_std_luma, b2s(res->gfx.vpu_cb1_vc8000e_ok));
    fprintf(fp, "    \"summary\": ");
    bench_json_print_str(fp, res->gfx.summary);
    fprintf(fp, "\n  }\n");
    fprintf(fp, "}\n");
}

void bench_print_results_human(FILE *fp, const bench_config_t *cfg, const bench_all_results_t *res)
{
    fprintf(fp, "=== dijun_full_verify_and_bench (%s) ===\n", DIJUN_BENCH_VERSION);
    fprintf(fp, "mode=%s overall=%s passed=%d failed=%d elapsed_ms=%llu\n",
            cfg->synthetic_mode ? "synthetic" : "live",
            res->overall_pass ? "PASS" : "FAIL",
            res->total_passed, res->total_failed,
            (unsigned long long)res->elapsed_ms);
    if (res->cpu.ran) {
        fprintf(fp, "[1/5 CPU-CACHE]  %s | %s\n", res->cpu.pass ? "PASS" : "FAIL", res->cpu.summary);
    }
    if (res->sched.ran) {
        fprintf(fp, "[2/5 SCHED-VIP]  %s | %s\n", res->sched.pass ? "PASS" : "FAIL", res->sched.summary);
    }
    if (res->mm.ran) {
        fprintf(fp, "[3/5 MM-ZRAM]    %s | %s\n", res->mm.pass ? "PASS" : "FAIL", res->mm.summary);
    }
    if (res->storage.ran) {
        fprintf(fp, "[4/5 STORAGE-IO] %s | %s\n", res->storage.pass ? "PASS" : "FAIL", res->storage.summary);
    }
    if (res->gfx.ran) {
        fprintf(fp, "[5/5 GFX-MEDIA]  %s | %s\n", res->gfx.pass ? "PASS" : "FAIL", res->gfx.summary);
    }
}
