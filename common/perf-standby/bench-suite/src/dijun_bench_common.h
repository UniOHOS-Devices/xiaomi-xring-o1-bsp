/* SPDX-License-Identifier: Apache-2.0
 * dijun_bench_common.h - Core types, hardware contracts, and helpers for
 * dijun_full_verify_and_bench (XRING O1 / HarmonyOS NEXT 7.0).
 *
 * Independent C11 implementation: zero abort(), zero fchmod(), zero emutls,
 * zero external non-libc dependencies (DT_NEEDED=[libc.so] on OHOS musl).
 */
#ifndef DIJUN_BENCH_COMMON_H
#define DIJUN_BENCH_COMMON_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>

#define DIJUN_BENCH_VERSION "1.0.0-postw48"

/* XRING O1 4-cluster 10-core cpufreq policy IDs */
#define DIJUN_CLUSTER_COUNT 4
#define DIJUN_POLICY_A520   0
#define DIJUN_POLICY_A725L  2
#define DIJUN_POLICY_A725H  4
#define DIJUN_POLICY_X925   8

/* Hard verification thresholds from Master Plan Chapters 4 and 5 */
#define DIJUN_X925_MAX_KHZ_MIN       3800000ULL /* 3.90 GHz silicon bin tolerance */
#define DIJUN_X925_IDLE_FLOOR_MAX_KHZ 1300000ULL
#define DIJUN_WALT_TEMP_HIGH_MC      88000
#define DIJUN_WALT_TEMP_LOW_MC       83000
#define DIJUN_SCHED_JITTER_P99_MAX_US 250.0
#define DIJUN_REKERNEL_MAX_US        2000.0
#define DIJUN_UFS41_SEQ_READ_MIN_MBS 3200.0     /* >= 3.2 GB/s */
#define DIJUN_FUSE_PT_RATIO_MIN_PCT  85.0
#define DIJUN_GPU_IDLE_MIN_HZ        52000000ULL
#define DIJUN_GPU_IDLE_MAX_HZ        208000000ULL
#define DIJUN_VPU_STD_LUMA_MIN       15.0

/* HarmonyOS HMFS ioctl numbers verified against HarmonyOS NEXT 7.0 user space */
#define DIJUN_F2FS_IOCTL_MAGIC       0xf5U
#define DIJUN_HMFS_IOC_GET_NODE_FL   _IOR(DIJUN_F2FS_IOCTL_MAGIC, 0x46, uint32_t) /* 0x8004f546 */
#define DIJUN_HMFS_IOC_SET_NODE_LEG  _IOR(DIJUN_F2FS_IOCTL_MAGIC, 0x47, uint32_t) /* 0x8004f547 */
#define DIJUN_HMFS_IOC_SET_NODE_FL   _IOW(DIJUN_F2FS_IOCTL_MAGIC, 0x47, uint32_t) /* 0x4004f547 */
#define DIJUN_HMFS_NODE_FL_HOT_NOCOMP 0x00000002U

/* HarmonyOS /dev/qos_sched_ctrl read-only query contract */
#define DIJUN_QOS_CTRL_MAGIC         0xccU
#define DIJUN_QOS_OP_GET             3U
struct dijun_bench_qos_ctrl_data {
    int pid;
    unsigned int type;
    unsigned int level;
    int qos;
};
#define DIJUN_QOS_CTRL_BASIC_OP _IOWR(DIJUN_QOS_CTRL_MAGIC, 1, struct dijun_bench_qos_ctrl_data)

/* dijun_rekernel_hmos read-only stats contract */
#define DIJUN_REKERNEL_MAGIC 0x72U
struct dijun_bench_rekernel_stats {
    uint64_t events_emitted;
    uint64_t sync_wakeups;
    uint64_t async_wakeups;
    uint64_t dedup_suppressed;
    uint64_t ring_overflows;
    uint64_t netlink_sent;
    uint64_t dev_read_count;
    uint32_t ring_pending;
    int netlink_unit;
    uint32_t enabled;
    uint32_t report_async;
    uint32_t cooldown_ms;
};
#define DIJUN_REKERNEL_IOC_GET_STATS _IOR(DIJUN_REKERNEL_MAGIC, 1, struct dijun_bench_rekernel_stats)

/* Bitmasks for selected modules */
#define BENCH_MOD_CPU_CACHE  (1U << 0)
#define BENCH_MOD_SCHED_VIP  (1U << 1)
#define BENCH_MOD_MM_ZRAM    (1U << 2)
#define BENCH_MOD_STORAGE_IO (1U << 3)
#define BENCH_MOD_GFX_MEDIA  (1U << 4)
#define BENCH_MOD_ALL        (BENCH_MOD_CPU_CACHE | BENCH_MOD_SCHED_VIP | \
                              BENCH_MOD_MM_ZRAM | BENCH_MOD_STORAGE_IO | BENCH_MOD_GFX_MEDIA)

typedef struct {
    unsigned int modules_mask;
    bool json_output;
    bool self_test;
    bool synthetic_mode;      /* True in --self-test / host unit tests */
    char sys_root[512];       /* "" on real device; mock dir in tests */
    char io_dir[512];         /* Storage benchmark workspace */
    char fuse_path[512];      /* Optional FUSE_PASSTHROUGH path */
    unsigned int mm_mb;       /* Default 256 on device, 8 in self-test */
    unsigned int io_mb;       /* Default 64 on device, 4 in self-test */
    unsigned int tx_count;    /* Default 1000 on device, 100 in self-test */
    unsigned int idle_wait_ms;/* Default 3000 on device, 10 in self-test */
    unsigned int jitter_iters;/* Default 200 on device, 40 in self-test */
    unsigned int compute_iters;/* Default 400000 on device, 40000 in self-test */
} bench_config_t;

typedef struct {
    int policy_id;
    char role[24];
    char related_cpus[32];
    bool present;
    uint64_t min_khz;
    uint64_t max_khz;
    uint64_t cur_khz;
    uint64_t idle_after_3s_khz;
} bench_cluster_info_t;

typedef struct {
    bool ran;
    bool pass;
    int checks_passed;
    int checks_failed;
    bench_cluster_info_t clusters[DIJUN_CLUSTER_COUNT];
    int clusters_present;
    bool x925_390ghz_cap_ok;
    bool x925_idle_floor_ok;
    double single_int_mops;
    double multi_int_mops;
    double neon_gflops;
    double aes_mbs;
    double sha3_mbs;
    double sm4_mbs;
    bool hwcap_aes;
    bool hwcap_sha3;
    bool hwcap_sm4;
    bool hwcap_asimd;
    int bench_threads;
    bool amu_active;
    bool dsu_pmu_active;
    bool l3_devfreq_active;
    uint64_t l3_cur_hz;
    bool mpam_active;
    bool avs_active;
    bool walt_thermal_ok;
    int walt_temp_high_mc;
    int walt_temp_low_mc;
    int walt_delay_ms;
    int peak_cpu_temp_mc;
    bool thermal_smooth_ok;
    int rcu_expedited;
    bool rcu_expedited_ok;
    char summary[256];
} bench_cpu_result_t;

typedef struct {
    bool ran;
    bool pass;
    int checks_passed;
    int checks_failed;
    bool vip_bridge_loaded;
    bool qos_dev_present;
    bool rtg_dev_present;
    int render_service_pid;
    int render_vip_threads;
    int render_qos_level;
    bool render_vip_ok;
    double jitter_p50_us;
    double jitter_p95_us;
    double jitter_p99_us;
    double jitter_max_us;
    bool jitter_p99_ok;
    bool touch_boost_present;
    char touch_boost_profile[32];
    uint64_t touch_boost_lim_ns;
    bool touch_boost_zero_ok;
    bool anco_cgroup_present;
    bool anco_frozen;
    double anco_cpu_pct;
    bool anco_frozen_cpu_zero_ok;
    bool rekernel_loaded;
    bool rekernel_dev_present;
    double rekernel_signal_us;
    uint64_t rekernel_events;
    bool rekernel_ok;
    char summary[256];
} bench_sched_result_t;

typedef struct {
    bool ran;
    bool pass;
    int checks_passed;
    int checks_failed;
    bool thp_16k_always;
    bool thp_64k_always;
    bool thp_2m_madvise;
    uint64_t thp_16k_alloc_delta;
    uint64_t thp_64k_alloc_delta;
    int compaction_proactiveness;
    int mglru_min_ttl_ms;
    uint64_t kcompactd_ticks_delta;
    bool kcompactd_calm_ok;
    int erofs_mounts;
    int erofs_tier0_64k_hits;
    bool erofs_tier0_ok;
    char zram_comp_active[32];
    char zram_recomp_algo[32];
    bool zram_lz4p_ok;
    bool zram_recomp_zstd_ok;
    bool xr_zram_conflict;
    unsigned int bench_mb;
    double alloc_touch_gbs;
    double comp_ratio_structured;
    double comp_ratio_mixed;
    double pageout_mbs;
    double pagein_mbs;
    char summary[256];
} bench_mm_result_t;

typedef struct {
    bool ran;
    bool pass;
    int checks_passed;
    int checks_failed;
    bool data_mount_found;
    char data_fstype[32];
    bool has_inlinecrypt;
    bool has_nat_bits;
    bool has_forbidden_compress;
    bool mount_policy_ok;
    char ufs_scheduler[32];
    unsigned int io_mb;
    double seq_write_mbs;
    double seq_read_odirect_mbs;
    double seq_read_cached_mbs;
    double rand4k_read_iops;
    double rand4k_read_mbs;
    bool ufs_seq_read_ok;
    unsigned int tx_count;
    double sqlite_fsync_avg_us;
    double sqlite_fsync_p50_us;
    double sqlite_fsync_p95_us;
    double sqlite_fsync_p99_us;
    int hmfs_get_rc;
    int hmfs_set_rc;
    int hmfs_enotty_count;
    bool hmfs_ioctl_ok;
    bool fuse_tested;
    double fuse_seq_read_mbs;
    double fuse_ratio_pct;
    bool fuse_passthrough_ok;
    int residual_temp_files;
    char summary[256];
} bench_storage_result_t;

typedef struct {
    bool ran;
    bool pass;
    int checks_passed;
    int checks_failed;
    bool mali_dev_present;
    bool mali_hybris_lib_present;
    bool mali_fallback_absent;
    bool panvk_fallback_triggered;
    uint64_t gpu_cur_hz;
    uint64_t gpu_min_hz;
    bool gpu_idle_poweroff_ok;
    bool dpu_dsi_present;
    char dpu_dsi_enabled[32];
    int dpu_rch_v_channels;
    bool dpu_rch_v_ok;
    int afbc_0x71_errors;
    bool afbc_clean_ok;
    bool vpu_dev_present;
    bool cb1_lib_present;
    bool vc8000e_ready;
    int vpu_dret_neg99_count;
    double vpu_std_luma;
    bool vpu_cb1_vc8000e_ok;
    char summary[256];
} bench_gfx_result_t;

typedef struct {
    bench_cpu_result_t cpu;
    bench_sched_result_t sched;
    bench_mm_result_t mm;
    bench_storage_result_t storage;
    bench_gfx_result_t gfx;
    bool overall_pass;
    int total_passed;
    int total_failed;
    uint64_t elapsed_ms;
} bench_all_results_t;

/* Common utility functions */
void bench_config_init(bench_config_t *cfg);
uint64_t bench_now_ns(void);
double bench_sqrt(double x);
void bench_join_path(const char *sys_root, const char *rel, char *out, size_t out_sz);
int bench_read_file_str(const char *path, char *buf, size_t buf_sz);
int bench_read_u64(const char *path, uint64_t *out_val);
int bench_read_i64(const char *path, int64_t *out_val);
bool bench_path_exists(const char *path);
bool bench_module_loaded(const char *sys_root, const char *mod_name);
void bench_sort_doubles(double *arr, size_t n);
double bench_percentile(const double *sorted, size_t n, double pct);
void bench_trim_crlf(char *s);
int bench_count_open_fds(void);

/* JSON escaping and printing helpers */
void bench_json_print_str(FILE *fp, const char *s);
void bench_print_results_json(FILE *fp, const bench_config_t *cfg, const bench_all_results_t *res);
void bench_print_results_human(FILE *fp, const bench_config_t *cfg, const bench_all_results_t *res);

/* 5 verification and benchmark modules */
int bench_run_cpu_cache(const bench_config_t *cfg, bench_cpu_result_t *out);
int bench_run_sched_vip(const bench_config_t *cfg, bench_sched_result_t *out);
int bench_run_mm_zram(const bench_config_t *cfg, bench_mm_result_t *out);
int bench_run_storage_io(const bench_config_t *cfg, bench_storage_result_t *out);
int bench_run_gfx_media(const bench_config_t *cfg, bench_gfx_result_t *out);

/* Offline --self-test harness (positive + negative fault injection) */
int bench_run_self_test(bool json_output);

#endif /* DIJUN_BENCH_COMMON_H */
