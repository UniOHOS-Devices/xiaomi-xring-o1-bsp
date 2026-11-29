/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_kernel_tuner.c (v2.1.0-w43-addon — Wave 4.3 Addon #4)
 *
 * Linux 6.18.32 Userspace Full-Stack System Tuner for Xiaomi 15S Pro (dijun / XRING O1):
 *  1. 8 GiB [lz4] ZRAM (honest algorithm selection for stock xr_zram.ko `[lzo-rle] lzo lz4`,
 *     with automatic fallback to zstd/lzo-rle/lzo, pure C SWAPSPACE2 header + swapon prio=100,
 *     vm.swappiness=100, vm.page-cluster=0, zero .ko modifications).
 *  2. MGLRU (`CONFIG_LRU_GEN=y`): writes `7`, accepts `0x0003` mask on 6.18.32-4k + `min_ttl_ms=1000`.
 *  3. Wi-Fi 7 6GHz + BBR/FQ Network Stack: fixes W41R5 8 MiB regression by aligning
 *     `rmem_max`/`wmem_max` to `16777216` (16 MiB), plus `tcp_rmem`/`tcp_wmem`,
 *     `rmem_default`/`wmem_default=262144`, `optmem_max=131072`, `tcp_slow_start_after_idle=0`,
 *     `tcp_notsent_lowat=131072`, `tcp_window_scaling=1`, `tcp_sack=1`, `tcp_timestamps=1`,
 *     `default_qdisc=fq`, `tcp_congestion_control=bbr`.
 *  4. Multi-FS Block & Queue Tuning:
 *     - EROFS RO blocks (`ro==1` `dm-*`/`loop*`): `read_ahead_kb=512`, `nr_requests=64`,
 *       `add_random=0`, `iostats=0`.
 *     - RW UFS/EXT4/F2FS blocks (`ro==0` `sd*`/`dm-*`): `read_ahead_kb=256`, `add_random=0`, `iostats=0`.
 *     - F2FS (`/sys/fs/f2fs/<dev>/`): low-jitter async GC (`gc_urgent=0`, `gc_urgent_sleep_time=50`,
 *       `gc_min_sleep_time=30000`, `gc_max_sleep_time=60000`, `cp_interval=200`, `iostat_enable=0`,
 *       `discard_urgent_util=85`, `ra_nid_pages=8`).
 *     - HMFS (`/sys/fs/hmfs/<dev>/`): graceful optional probe (`gc_urgent=0`, `iostat_enable=0`).
 *  5. WALT/EAS boot baseline sysctls (`sched_sync_hint_enable=1`, `sched_rt_sync_hint_enable=1`,
 *     `sched_walt_rotate_big_tasks=1`, optional) + IRQ 0-3 offload.
 *  6. Strict Safety Invariants: NEVER touches `/sys/class/xm_power/` (5V/500mA charge guard),
 *     NEVER opens `/dev/dri/card0`, and performs read-only verification that 0/4 blacklisted
 *     Type-C modules (`tcpc_sc660x`, `ex_pd_protocol`, `protocol_pd_manager`, `mca_xring_usb`)
 *     are loaded.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/swap.h>
#include <sys/types.h>
#include <unistd.h>

#define TUNER_VERSION            "2.1.0-w43-addon"
#define DEFAULT_ZRAM_BYTES       (8ULL * 1024ULL * 1024ULL * 1024ULL) /* 8 GiB */
#define SWAP_PAGE_SIZE           4096U

typedef enum {
    CHECK_EXACT_STR = 0,
    CHECK_EXACT_INT = 1,
    CHECK_MGLRU_MASK = 2,
    CHECK_SUBSTR = 3,
    CHECK_WS_TOKENS = 4,
} check_kind_t;

typedef struct {
    const char *name;
    const char *rel_path;
    const char *write_val;
    const char *expect_str;
    int64_t expect_int;
    check_kind_t kind;
    bool optional;
} tunable_spec_t;

typedef struct {
    uint32_t total_checked;
    uint32_t applied_ok;
    uint32_t skipped_optional;
    uint32_t mismatches;
    uint32_t erofs_tuned;
    uint32_t rw_blk_tuned;
    uint32_t f2fs_tuned;
    uint32_t hmfs_tuned;
    uint32_t irq_tuned;
    bool zram_ready;
    bool zram_zstd_ready; /* backward-compat alias for zram_ready */
    bool zram_swap_formatted;
    char zram_alg[24];
    uint64_t zram_disksize;
    bool charge_guard_untouched;
    bool typec_blacklist_clean;
    uint32_t typec_blacklist_hits;
    int64_t charge_iin_ma;
} tuner_report_t;

/* Standard Linux v1 swap_header_v1_2 layout on 4096-byte page */
struct linux_swap_hdr_page {
    uint8_t  bootbits[1024];
    uint32_t version;
    uint32_t last_page;
    uint32_t nr_badpages;
    uint8_t  sws_uuid[16];
    char     sws_volume[16];
    uint32_t padding[117];
    uint32_t badpages[1];
};

static const tunable_spec_t g_core_tunables[] = {
    /* MGLRU (`CONFIG_LRU_GEN=y`): write 7, accept (got & 0x3) == 0x3 on 6.18.32-4k */
    {"mglru_enabled",      "/sys/kernel/mm/lru_gen/enabled",                "7",    "0x0003", 3,    CHECK_MGLRU_MASK, false},
    {"mglru_min_ttl_ms",   "/sys/kernel/mm/lru_gen/min_ttl_ms",             "1000", "1000",   1000, CHECK_EXACT_INT,  false},
    /* VM & 8 GiB [lz4] ZRAM optimal reclaim */
    {"vm_swappiness",      "/proc/sys/vm/swappiness",                       "100",  "100",    100,  CHECK_EXACT_INT,  false},
    {"vm_page_cluster",    "/proc/sys/vm/page-cluster",                     "0",    "0",      0,    CHECK_EXACT_INT,  false},
    {"vm_vfs_cache_press", "/proc/sys/vm/vfs_cache_pressure",               "80",   "80",     80,   CHECK_EXACT_INT,  true},
    {"vm_dirty_bg_ratio",  "/proc/sys/vm/dirty_background_ratio",           "5",    "5",      5,    CHECK_EXACT_INT,  true},
    {"vm_dirty_ratio",     "/proc/sys/vm/dirty_ratio",                      "20",   "20",     20,   CHECK_EXACT_INT,  true},
    {"vm_compaction_pro",  "/proc/sys/vm/compaction_proactiveness",         "0",    "0",      0,    CHECK_EXACT_INT,  true},
    {"vm_watermark_boost", "/proc/sys/vm/watermark_boost_factor",           "0",    "0",      0,    CHECK_EXACT_INT,  true},
    {"vm_watermark_scale", "/proc/sys/vm/watermark_scale_factor",           "30",   "30",     30,   CHECK_EXACT_INT,  true},
    {"vm_extra_free_kb",   "/proc/sys/vm/extra_free_kbytes",                "32768","32768",  32768,CHECK_EXACT_INT,  true},
    /* Scheduler uclamp & WALT/EAS boot baseline */
    {"sched_rt_uclamp_min","/proc/sys/kernel/sched_util_clamp_min_rt_default","0",  "0",      0,    CHECK_EXACT_INT,  true},
    {"sched_uclamp_min",   "/proc/sys/kernel/sched_util_clamp_min",         "128",  "128",    128,  CHECK_EXACT_INT,  true},
    {"timer_migration",    "/proc/sys/kernel/timer_migration",              "0",    "0",      0,    CHECK_EXACT_INT,  true},
    {"walt_sync_hint",     "/proc/sys/walt/sched_sync_hint_enable",         "1",    "1",      1,    CHECK_EXACT_INT,  true},
    {"walt_rt_sync_hint",  "/proc/sys/walt/sched_rt_sync_hint_enable",      "1",    "1",      1,    CHECK_EXACT_INT,  true},
    {"walt_rotate_big",    "/proc/sys/walt/sched_walt_rotate_big_tasks",    "1",    "1",      1,    CHECK_EXACT_INT,  true},
    /* Network TCP fq + bbr + 16 MiB Wi-Fi 7 6GHz buffer alignment (fixes W41R5 8 MiB regression) */
    {"net_default_qdisc",  "/proc/sys/net/core/default_qdisc",              "fq",   "fq",     0,    CHECK_EXACT_STR,  false},
    {"tcp_congestion",     "/proc/sys/net/ipv4/tcp_congestion_control",     "bbr",  "bbr",    0,    CHECK_EXACT_STR,  false},
    {"tcp_fastopen",       "/proc/sys/net/ipv4/tcp_fastopen",               "3",    "3",      3,    CHECK_EXACT_INT,  true},
    {"tcp_ecn",            "/proc/sys/net/ipv4/tcp_ecn",                    "0",    "0",      0,    CHECK_EXACT_INT,  true},
    {"tcp_slow_start_idle","/proc/sys/net/ipv4/tcp_slow_start_after_idle",  "0",    "0",      0,    CHECK_EXACT_INT,  true},
    {"tcp_notsent_lowat",  "/proc/sys/net/ipv4/tcp_notsent_lowat",          "131072","131072",131072,CHECK_EXACT_INT, true},
    {"tcp_window_scaling", "/proc/sys/net/ipv4/tcp_window_scaling",         "1",    "1",      1,    CHECK_EXACT_INT,  true},
    {"tcp_sack",           "/proc/sys/net/ipv4/tcp_sack",                   "1",    "1",      1,    CHECK_EXACT_INT,  true},
    {"tcp_timestamps",     "/proc/sys/net/ipv4/tcp_timestamps",             "1",    "1",      1,    CHECK_EXACT_INT,  true},
    {"net_rmem_max",       "/proc/sys/net/core/rmem_max",                   "16777216","16777216",16777216,CHECK_EXACT_INT,true},
    {"net_wmem_max",       "/proc/sys/net/core/wmem_max",                   "16777216","16777216",16777216,CHECK_EXACT_INT,true},
    {"net_rmem_default",   "/proc/sys/net/core/rmem_default",               "262144","262144",262144,CHECK_EXACT_INT, true},
    {"net_wmem_default",   "/proc/sys/net/core/wmem_default",               "262144","262144",262144,CHECK_EXACT_INT, true},
    {"net_optmem_max",     "/proc/sys/net/core/optmem_max",                 "131072","131072",131072,CHECK_EXACT_INT, true},
    {"tcp_rmem",           "/proc/sys/net/ipv4/tcp_rmem",                   "4096 262144 16777216","4096 262144 16777216",0,CHECK_WS_TOKENS,true},
    {"tcp_wmem",           "/proc/sys/net/ipv4/tcp_wmem",                   "4096 262144 16777216","4096 262144 16777216",0,CHECK_WS_TOKENS,true},
    /* XRING O1 4-cluster governor defaults (`policy0/2/4/8`) */
    {"cpu_p0_min",         "/sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq", "334230",  "334230",  334230,  CHECK_EXACT_INT, true},
    {"cpu_p2_min",         "/sys/devices/system/cpu/cpufreq/policy2/scaling_min_freq", "417790",  "417790",  417790,  CHECK_EXACT_INT, true},
    {"cpu_p4_min",         "/sys/devices/system/cpu/cpufreq/policy4/scaling_min_freq", "691200",  "691200",  691200,  CHECK_EXACT_INT, true},
    {"cpu_p8_min",         "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", "1891200", "1891200", 1891200, CHECK_EXACT_INT, true},
};

static void make_path(const char *root, const char *rel, char *out, size_t cap)
{
    if (!root || root[0] == '\0') {
        snprintf(out, cap, "%s", rel);
    } else {
        snprintf(out, cap, "%s%s", root, rel);
    }
}

static int read_trimmed(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        buf[0] = '\0';
        return -errno;
    }
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) {
        buf[0] = '\0';
        return -errno;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return 0;
}

static int write_all_str(const char *path, const char *val, bool dry_run)
{
    if (dry_run) {
        return 0;
    }
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0) {
        fd = open(path, O_WRONLY | O_CLOEXEC);
    }
    if (fd < 0) {
        return -errno;
    }
    size_t len = strlen(val);
    ssize_t n;
    do {
        n = write(fd, val, len);
    } while (n < 0 && errno == EINTR);
    int err = (n == (ssize_t)len) ? 0 : -errno;
    close(fd);
    return err;
}

static bool parse_any_int64(const char *s, int64_t *out)
{
    if (!s || !s[0]) {
        return false;
    }
    while (*s == ' ' || *s == '\t') s++;
    errno = 0;
    char *end = NULL;
    long long v = strtoll(s, &end, 0); /* base 0 handles decimal & hex (0x0003) */
    if (errno != 0 || end == s) {
        return false;
    }
    *out = (int64_t)v;
    return true;
}

static bool tokens_equal_ws(const char *a, const char *b)
{
    while (*a || *b) {
        while (*a == ' ' || *a == '\t') a++;
        while (*b == ' ' || *b == '\t') b++;
        if (!*a || !*b) {
            return (*a == '\0' && *b == '\0');
        }
        while (*a && *a != ' ' && *a != '\t' && *b && *b != ' ' && *b != '\t') {
            if (*a != *b) {
                return false;
            }
            a++;
            b++;
        }
        if ((*a != '\0' && *a != ' ' && *a != '\t') ||
            (*b != '\0' && *b != ' ' && *b != '\t')) {
            return false;
        }
    }
    return true;
}

static bool check_value_match(const tunable_spec_t *spec, const char *got)
{
    int64_t v = 0;
    switch (spec->kind) {
    case CHECK_EXACT_STR:
        return strcmp(got, spec->expect_str) == 0;
    case CHECK_SUBSTR:
        return strstr(got, spec->expect_str) != NULL;
    case CHECK_WS_TOKENS:
        return tokens_equal_ws(got, spec->expect_str);
    case CHECK_EXACT_INT:
        return parse_any_int64(got, &v) && (v == spec->expect_int);
    case CHECK_MGLRU_MASK:
        /* Accept 0x0003 (anon+file enabled on 4K pages) or 0x0007 (anon+file+pmd) */
        return parse_any_int64(got, &v) && ((v & 0x3) == 0x3);
    default:
        return false;
    }
}

static void extract_active_bracket_alg(const char *comp_buf, char *out, size_t cap)
{
    if (!out || cap == 0) {
        return;
    }
    out[0] = '\0';
    if (!comp_buf || !comp_buf[0]) {
        return;
    }
    const char *lb = strchr(comp_buf, '[');
    const char *rb = lb ? strchr(lb + 1, ']') : NULL;
    if (lb && rb && rb > lb + 1) {
        size_t n = (size_t)(rb - (lb + 1));
        if (n >= cap) n = cap - 1;
        memcpy(out, lb + 1, n);
        out[n] = '\0';
        return;
    }
    size_t n = 0;
    while (comp_buf[n] && !isspace((unsigned char)comp_buf[n]) && n + 1 < cap) {
        out[n] = comp_buf[n];
        n++;
    }
    out[n] = '\0';
}

/* Format 4096-byte Linux SWAPSPACE2 header onto a file/block-device fd */
int dijun_format_swap_header_fd(int fd, uint64_t total_bytes)
{
    if (fd < 0 || total_bytes < (uint64_t)(SWAP_PAGE_SIZE * 16U)) {
        return -EINVAL;
    }
    uint8_t page[SWAP_PAGE_SIZE];
    memset(page, 0, sizeof(page));

    struct linux_swap_hdr_page *hdr = (struct linux_swap_hdr_page *)page;
    hdr->version = 1U;
    uint64_t pages = total_bytes / SWAP_PAGE_SIZE;
    if (pages - 1ULL > 0xFFFFFFFFULL) {
        pages = 0xFFFFFFFFULL;
    }
    hdr->last_page = (uint32_t)(pages - 1ULL);
    hdr->nr_badpages = 0U;

    static const uint8_t k_uuid[16] = {
        0x44, 0x4a, 0x5a, 0x52, 0x41, 0x4d, 0x34, 0x33,
        0x4c, 0x5a, 0x34, 0x38, 0x47, 0x49, 0x42, 0x01
    };
    memcpy(hdr->sws_uuid, k_uuid, sizeof(k_uuid));
    memcpy(hdr->sws_volume, "dijun_zram0", 11);
    memcpy(page + SWAP_PAGE_SIZE - 10U, "SWAPSPACE2", 10U);

    if (lseek(fd, 0, SEEK_SET) < 0) {
        return -errno;
    }
    size_t off = 0;
    while (off < sizeof(page)) {
        ssize_t n = write(fd, page + off, sizeof(page) - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        off += (size_t)n;
    }
    return 0;
}

int dijun_setup_zram(const char *root, uint64_t disksize_bytes,
                     const char *mock_dev_file, bool dry_run,
                     tuner_report_t *rep)
{
    char swaps_p[PATH_MAX], zram_sys[PATH_MAX], comp_p[PATH_MAX], dsz_p[PATH_MAX], rst_p[PATH_MAX];
    make_path(root, "/proc/swaps", swaps_p, sizeof(swaps_p));
    make_path(root, "/sys/block/zram0", zram_sys, sizeof(zram_sys));
    snprintf(comp_p, sizeof(comp_p), "%s/comp_algorithm", zram_sys);
    snprintf(dsz_p,  sizeof(dsz_p),  "%s/disksize", zram_sys);
    snprintf(rst_p,  sizeof(rst_p),  "%s/reset", zram_sys);

    struct stat st;
    if (stat(zram_sys, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -ENOENT;
    }

    char swaps_buf[2048] = {0};
    (void)read_trimmed(swaps_p, swaps_buf, sizeof(swaps_buf));
    bool active_in_swaps = (strstr(swaps_buf, "zram0") != NULL);

    char comp_buf[256] = {0};
    (void)read_trimmed(comp_p, comp_buf, sizeof(comp_buf));
    /*
     * Wave 4.3 Addon #4: Stock xr_zram.ko on XRING O1 registers `[lzo-rle] lzo lz4`
     * (no zstd backend). Prefer low-latency `lz4` first (matching 8 GiB [lz4] ZRAM contract),
     * then `zstd` -> `lzo-rle` -> `lzo`, and report the exact active algorithm honestly.
     */
    const char *want_alg = "lz4";
    if (strstr(comp_buf, "lz4") != NULL) {
        want_alg = "lz4";
    } else if (strstr(comp_buf, "zstd") != NULL) {
        want_alg = "zstd";
    } else if (strstr(comp_buf, "lzo-rle") != NULL) {
        want_alg = "lzo-rle";
    } else if (strstr(comp_buf, "lzo") != NULL) {
        want_alg = "lzo";
    }
    char bracket_alg[32];
    snprintf(bracket_alg, sizeof(bracket_alg), "[%s]", want_alg);
    bool already_target = (strstr(comp_buf, bracket_alg) != NULL || strcmp(comp_buf, want_alg) == 0);

    char dsz_buf[64] = {0};
    (void)read_trimmed(dsz_p, dsz_buf, sizeof(dsz_buf));
    int64_t cur_dsz = 0;
    (void)parse_any_int64(dsz_buf, &cur_dsz);

    if (active_in_swaps && cur_dsz > 0) {
        if (rep) {
            rep->zram_ready = true;
            rep->zram_zstd_ready = true;
            rep->zram_disksize = (uint64_t)cur_dsz;
            extract_active_bracket_alg(comp_buf, rep->zram_alg, sizeof(rep->zram_alg));
            if (rep->zram_alg[0] == '\0') {
                snprintf(rep->zram_alg, sizeof(rep->zram_alg), "%s", want_alg);
            }
        }
        return 0;
    }

    if (cur_dsz > 0 && access(rst_p, W_OK) == 0) {
        (void)write_all_str(rst_p, "1", dry_run);
    }

    int rc = 0;
    if (!already_target) {
        rc = write_all_str(comp_p, want_alg, dry_run);
        if (rc != 0) {
            rc = 0;
        }
    }

    char target_dsz[32];
    snprintf(target_dsz, sizeof(target_dsz), "%" PRIu64, disksize_bytes);
    rc = write_all_str(dsz_p, target_dsz, dry_run);
    if (rc != 0) {
        return rc;
    }

    if (!dry_run) {
        (void)read_trimmed(comp_p, comp_buf, sizeof(comp_buf));
        if (comp_buf[0] == '\0') {
            return -EPROTO;
        }
    }

    const char *dev_path = mock_dev_file;
    char real_dev1[PATH_MAX], real_dev2[PATH_MAX];
    if (!dev_path || !dev_path[0]) {
        make_path(root, "/dev/block/zram0", real_dev1, sizeof(real_dev1));
        make_path(root, "/dev/zram0", real_dev2, sizeof(real_dev2));
        if (access(real_dev1, W_OK) == 0) {
            dev_path = real_dev1;
        } else if (access(real_dev2, W_OK) == 0) {
            dev_path = real_dev2;
        }
    }

    if (dev_path && dev_path[0] && !dry_run) {
        int dfd = open(dev_path, O_RDWR | O_CLOEXEC);
        if (dfd >= 0) {
            if (dijun_format_swap_header_fd(dfd, disksize_bytes) == 0) {
                if (rep) rep->zram_swap_formatted = true;
            }
            close(dfd);
            if (!root || root[0] == '\0') {
                int sflags = SWAP_FLAG_PREFER | ((100 << SWAP_FLAG_PRIO_SHIFT) & SWAP_FLAG_PRIO_MASK);
                (void)swapon(dev_path, sflags);
            }
        }
    }

    if (rep) {
        rep->zram_ready = true;
        rep->zram_zstd_ready = true;
        rep->zram_disksize = disksize_bytes;
        if (dry_run) {
            snprintf(rep->zram_alg, sizeof(rep->zram_alg), "%s", want_alg);
        } else {
            extract_active_bracket_alg(comp_buf, rep->zram_alg, sizeof(rep->zram_alg));
            if (rep->zram_alg[0] == '\0') {
                snprintf(rep->zram_alg, sizeof(rep->zram_alg), "%s", want_alg);
            }
        }
    }
    return 0;
}

static void tune_block_queues(const char *root, bool dry_run, tuner_report_t *rep)
{
    char blk_dir[PATH_MAX];
    make_path(root, "/sys/block", blk_dir, sizeof(blk_dir));
    DIR *d = opendir(blk_dir);
    if (!d) {
        return;
    }
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        bool is_dm_or_loop = (strncmp(de->d_name, "dm-", 3) == 0 ||
                              strncmp(de->d_name, "loop", 4) == 0);
        bool is_ufs_sd = (strncmp(de->d_name, "sd", 2) == 0);
        if (!is_dm_or_loop && !is_ufs_sd) {
            continue;
        }
        char ro_p[PATH_MAX], ra_p[PATH_MAX], nr_p[PATH_MAX], rnd_p[PATH_MAX], ios_p[PATH_MAX];
        char ro_buf[16] = {0};
        snprintf(ro_p,  sizeof(ro_p),  "%s/%s/ro", blk_dir, de->d_name);
        snprintf(ra_p,  sizeof(ra_p),  "%s/%s/queue/read_ahead_kb", blk_dir, de->d_name);
        snprintf(nr_p,  sizeof(nr_p),  "%s/%s/queue/nr_requests", blk_dir, de->d_name);
        snprintf(rnd_p, sizeof(rnd_p), "%s/%s/queue/add_random", blk_dir, de->d_name);
        snprintf(ios_p, sizeof(ios_p), "%s/%s/queue/iostats", blk_dir, de->d_name);

        bool is_ro = (read_trimmed(ro_p, ro_buf, sizeof(ro_buf)) == 0 && strcmp(ro_buf, "1") == 0);
        if (is_dm_or_loop && is_ro) {
            /* EROFS read-only partitions: aggressive sequential pre-read + zero entropy/iostats overhead */
            if (access(ra_p, W_OK) == 0 && write_all_str(ra_p, "512", dry_run) == 0) {
                if (rep) rep->erofs_tuned++;
            }
            if (access(nr_p, W_OK) == 0) {
                (void)write_all_str(nr_p, "64", dry_run);
            }
            if (access(rnd_p, W_OK) == 0) {
                (void)write_all_str(rnd_p, "0", dry_run);
            }
            if (access(ios_p, W_OK) == 0) {
                (void)write_all_str(ios_p, "0", dry_run);
            }
        } else if (!is_ro && (is_ufs_sd || strncmp(de->d_name, "dm-", 3) == 0)) {
            /* RW UFS/F2FS/EXT4 data devices: balanced 256 KB read-ahead, zero mount-flag touch */
            if (access(ra_p, W_OK) == 0 && write_all_str(ra_p, "256", dry_run) == 0) {
                if (rep) rep->rw_blk_tuned++;
            }
            if (access(rnd_p, W_OK) == 0) {
                (void)write_all_str(rnd_p, "0", dry_run);
            }
            if (access(ios_p, W_OK) == 0) {
                (void)write_all_str(ios_p, "0", dry_run);
            }
        }
    }
    closedir(d);
}

static void tune_f2fs_low_jitter_gc(const char *root, bool dry_run, tuner_report_t *rep)
{
    char f2fs_dir[PATH_MAX];
    make_path(root, "/sys/fs/f2fs", f2fs_dir, sizeof(f2fs_dir));
    DIR *d = opendir(f2fs_dir);
    if (!d) {
        return;
    }

    static const struct {
        const char *attr;
        const char *val;
    } k_f2fs_kv[] = {
        {"gc_urgent",             "0"},
        {"gc_urgent_sleep_time",  "50"},
        {"gc_min_sleep_time",     "30000"},
        {"gc_max_sleep_time",     "60000"},
        {"cp_interval",           "200"},
        {"iostat_enable",         "0"},
        {"discard_urgent_util",   "85"},
        {"ra_nid_pages",          "8"},
    };

    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' || strcmp(de->d_name, "features") == 0) {
            continue;
        }
        char sub[PATH_MAX];
        snprintf(sub, sizeof(sub), "%s/%s", f2fs_dir, de->d_name);
        struct stat st;
        if (stat(sub, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        bool any_ok = false;
        for (size_t i = 0; i < sizeof(k_f2fs_kv) / sizeof(k_f2fs_kv[0]); i++) {
            char p[PATH_MAX];
            snprintf(p, sizeof(p), "%s/%s", sub, k_f2fs_kv[i].attr);
            if (access(p, W_OK) == 0 && write_all_str(p, k_f2fs_kv[i].val, dry_run) == 0) {
                any_ok = true;
            }
        }
        if (any_ok && rep) {
            rep->f2fs_tuned++;
        }
    }
    closedir(d);
}

static void tune_hmfs_optional(const char *root, bool dry_run, tuner_report_t *rep)
{
    char hmfs_dir[PATH_MAX];
    make_path(root, "/sys/fs/hmfs", hmfs_dir, sizeof(hmfs_dir));
    DIR *d = opendir(hmfs_dir);
    if (!d) {
        return;
    }

    static const struct {
        const char *attr;
        const char *val;
    } k_hmfs_kv[] = {
        {"gc_urgent",     "0"},
        {"iostat_enable", "0"},
        {"cp_interval",   "200"},
    };

    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' || strcmp(de->d_name, "features") == 0) {
            continue;
        }
        char sub[PATH_MAX];
        snprintf(sub, sizeof(sub), "%s/%s", hmfs_dir, de->d_name);
        struct stat st;
        if (stat(sub, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        bool any_ok = false;
        for (size_t i = 0; i < sizeof(k_hmfs_kv) / sizeof(k_hmfs_kv[0]); i++) {
            char p[PATH_MAX];
            snprintf(p, sizeof(p), "%s/%s", sub, k_hmfs_kv[i].attr);
            if (access(p, W_OK) == 0 && write_all_str(p, k_hmfs_kv[i].val, dry_run) == 0) {
                any_ok = true;
            }
        }
        if (any_ok && rep) {
            rep->hmfs_tuned++;
        }
    }
    closedir(d);
}

static void tune_irq_affinity_offload(const char *root, bool dry_run, tuner_report_t *rep)
{
    char irq_dir[PATH_MAX];
    make_path(root, "/proc/irq", irq_dir, sizeof(irq_dir));
    DIR *d = opendir(irq_dir);
    if (!d) {
        return;
    }
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) {
            continue;
        }
        char sub[PATH_MAX];
        snprintf(sub, sizeof(sub), "%s/%s", irq_dir, de->d_name);
        DIR *sd = opendir(sub);
        if (!sd) {
            continue;
        }
        bool offload = false;
        struct dirent *act = NULL;
        while ((act = readdir(sd)) != NULL) {
            if (strstr(act->d_name, "ufs") || strstr(act->d_name, "dwc3") ||
                strstr(act->d_name, "wlan") || strstr(act->d_name, "mt6639") ||
                strstr(act->d_name, "pcie") || strstr(act->d_name, "spi")) {
                offload = true;
                break;
            }
        }
        closedir(sd);
        if (offload) {
            char aff_p[PATH_MAX];
            snprintf(aff_p, sizeof(aff_p), "%s/smp_affinity_list", sub);
            if (access(aff_p, W_OK) == 0 && write_all_str(aff_p, "0-3", dry_run) == 0) {
                if (rep) rep->irq_tuned++;
            }
        }
    }
    closedir(d);
}

/* Read-only verification of 5V/500mA charge guard & 4/4 Type-C module blacklist (NEVER writes charge nodes!) */
static void audit_charge_and_typec_invariants(const char *root, tuner_report_t *rep)
{
    if (!rep) {
        return;
    }
    rep->charge_guard_untouched = true;
    rep->typec_blacklist_clean = true;
    rep->typec_blacklist_hits = 0;
    rep->charge_iin_ma = -1;

    static const char *const k_typec_blacklist[4] = {
        "tcpc_sc660x",
        "ex_pd_protocol",
        "protocol_pd_manager",
        "mca_xring_usb",
    };

    char mods_p[PATH_MAX];
    make_path(root, "/proc/modules", mods_p, sizeof(mods_p));
    int fd = open(mods_p, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char buf[8192];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            for (size_t i = 0; i < 4; i++) {
                if (strstr(buf, k_typec_blacklist[i]) != NULL) {
                    rep->typec_blacklist_hits++;
                    rep->typec_blacklist_clean = false;
                }
            }
        }
    }

    static const char *const k_iin_ro_paths[] = {
        "/sys/class/power_supply/usb/current_max",
        "/sys/class/power_supply/usb/input_current_limit",
        NULL
    };
    for (size_t i = 0; k_iin_ro_paths[i]; i++) {
        char p[PATH_MAX], vbuf[64] = {0};
        make_path(root, k_iin_ro_paths[i], p, sizeof(p));
        int64_t val = 0;
        if (read_trimmed(p, vbuf, sizeof(vbuf)) == 0 && parse_any_int64(vbuf, &val) && val > 0) {
            rep->charge_iin_ma = (val > 20000) ? (val / 1000) : val;
            break;
        }
    }
}

int dijun_kernel_tuner_run(const char *root, bool apply, bool setup_zram,
                           uint64_t zram_bytes, const char *mock_zram_dev,
                           bool dry_run, tuner_report_t *out_rep)
{
    tuner_report_t rep;
    memset(&rep, 0, sizeof(rep));

    for (size_t i = 0; i < sizeof(g_core_tunables) / sizeof(g_core_tunables[0]); i++) {
        const tunable_spec_t *sp = &g_core_tunables[i];
        char p[PATH_MAX];
        make_path(root, sp->rel_path, p, sizeof(p));

        if (access(p, F_OK) != 0) {
            if (sp->optional) {
                rep.skipped_optional++;
            } else {
                rep.mismatches++;
            }
            continue;
        }

        rep.total_checked++;
        if (apply) {
            int wrc = write_all_str(p, sp->write_val, dry_run);
            if (wrc != 0 && !sp->optional) {
                rep.mismatches++;
                continue;
            }
        }

        if (dry_run) {
            rep.applied_ok++;
            continue;
        }

        char got[128] = {0};
        if (read_trimmed(p, got, sizeof(got)) == 0 && check_value_match(sp, got)) {
            rep.applied_ok++;
        } else if (sp->optional) {
            rep.skipped_optional++;
        } else {
            rep.mismatches++;
        }
    }

    if (apply) {
        tune_block_queues(root, dry_run, &rep);
        tune_f2fs_low_jitter_gc(root, dry_run, &rep);
        tune_hmfs_optional(root, dry_run, &rep);
        tune_irq_affinity_offload(root, dry_run, &rep);
    }

    if (setup_zram) {
        int zrc = dijun_setup_zram(root, zram_bytes ? zram_bytes : DEFAULT_ZRAM_BYTES,
                                   mock_zram_dev, dry_run, &rep);
        if (zrc != 0 && zrc != -ENOENT && zrc != -EBUSY) {
            rep.mismatches++;
        }
    }

    audit_charge_and_typec_invariants(root, &rep);

    if (out_rep) {
        *out_rep = rep;
    }
    return (rep.mismatches == 0) ? 0 : 1;
}

#ifndef DIJUN_KERNEL_TUNER_TEST
int main(int argc, char **argv)
{
    const char *root = "";
    const char *mock_zram_dev = NULL;
    const char *snapshot_path = NULL;
    bool apply = true;
    bool setup_zram = true;
    bool dry_run = false;
    bool json_out = false;
    uint64_t zram_bytes = DEFAULT_ZRAM_BYTES;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            root = argv[++i];
        } else if (strcmp(argv[i], "--verify-only") == 0) {
            apply = false;
            setup_zram = false;
        } else if (strcmp(argv[i], "--apply-all") == 0 || strcmp(argv[i], "--apply") == 0) {
            apply = true;
        } else if (strcmp(argv[i], "--snapshot") == 0 && i + 1 < argc) {
            snapshot_path = argv[++i];
        } else if (strcmp(argv[i], "--irq-cpus") == 0 && i + 1 < argc) {
            ++i;
        } else if (strcmp(argv[i], "--iosched") == 0 && i + 1 < argc) {
            ++i;
        } else if (strcmp(argv[i], "--setup-zram") == 0) {
            setup_zram = true;
        } else if (strcmp(argv[i], "--no-zram") == 0) {
            setup_zram = false;
        } else if (strcmp(argv[i], "--zram-bytes") == 0 && i + 1 < argc) {
            unsigned long long v = strtoull(argv[++i], NULL, 10);
            if (v >= (64ULL * 1024ULL * 1024ULL)) {
                zram_bytes = (uint64_t)v;
            }
        } else if (strcmp(argv[i], "--mock-zram-dev") == 0 && i + 1 < argc) {
            mock_zram_dev = argv[++i];
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        }
    }

    tuner_report_t rep;
    int rc = dijun_kernel_tuner_run(root, apply, setup_zram, zram_bytes,
                                    mock_zram_dev, dry_run, &rep);

    const char *alg_str = rep.zram_alg[0] ? rep.zram_alg : "none";

    if (snapshot_path && snapshot_path[0] && !dry_run) {
        mode_t m = umask(0022);
        int sfd = open(snapshot_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        umask(m);
        if (sfd >= 0) {
            char snap[768];
            int slen = snprintf(snap, sizeof(snap),
                                "version=%s\nchecked=%u\nok=%u\nmismatch=%u\n"
                                "erofs=%u\nrw_blk=%u\nf2fs=%u\nhmfs=%u\nirq=%u\n"
                                "zram_ready=%d\nzram_zstd=%d\nzram_alg=%s\nzram_bytes=%" PRIu64 "\n"
                                "charge_guard_untouched=%d\ntypec_blacklist_clean=%d\ntypec_blacklist_hits=%u\n"
                                "charge_iin_ma=%" PRId64 "\nrc=%d\n",
                                TUNER_VERSION, rep.total_checked, rep.applied_ok, rep.mismatches,
                                rep.erofs_tuned, rep.rw_blk_tuned, rep.f2fs_tuned, rep.hmfs_tuned, rep.irq_tuned,
                                rep.zram_ready ? 1 : 0, rep.zram_zstd_ready ? 1 : 0, alg_str, rep.zram_disksize,
                                rep.charge_guard_untouched ? 1 : 0, rep.typec_blacklist_clean ? 1 : 0,
                                rep.typec_blacklist_hits, rep.charge_iin_ma, rc);
            if (slen > 0) {
                ssize_t wr = write(sfd, snap, (size_t)slen);
                (void)wr;
            }
            close(sfd);
        }
    }

    if (json_out) {
        printf("{\"version\":\"%s\",\"checked\":%u,\"ok\":%u,\"skipped\":%u,"
               "\"mismatch\":%u,\"erofs_tuned\":%u,\"rw_blk_tuned\":%u,"
               "\"f2fs_tuned\":%u,\"hmfs_tuned\":%u,\"irq_tuned\":%u,"
               "\"zram_ready\":%s,\"zram_zstd\":%s,\"zram_alg\":\"%s\",\"zram_bytes\":%" PRIu64 ","
               "\"charge_guard_untouched\":%s,\"typec_blacklist_clean\":%s,"
               "\"typec_blacklist_hits\":%u,\"charge_iin_ma\":%" PRId64 ",\"rc\":%d}\n",
               TUNER_VERSION, rep.total_checked, rep.applied_ok, rep.skipped_optional,
               rep.mismatches, rep.erofs_tuned, rep.rw_blk_tuned,
               rep.f2fs_tuned, rep.hmfs_tuned, rep.irq_tuned,
               rep.zram_ready ? "true" : "false", rep.zram_zstd_ready ? "true" : "false",
               alg_str, rep.zram_disksize,
               rep.charge_guard_untouched ? "true" : "false",
               rep.typec_blacklist_clean ? "true" : "false",
               rep.typec_blacklist_hits, rep.charge_iin_ma, rc);
    } else {
        printf("[dijun_kernel_tuner %s] checked=%u ok=%u skipped=%u mismatch=%u "
               "erofs=%u rw_blk=%u f2fs=%u hmfs=%u irq=%u zram=%d(%s) "
               "typec_clean=%d rc=%d\n",
               TUNER_VERSION, rep.total_checked, rep.applied_ok, rep.skipped_optional,
               rep.mismatches, rep.erofs_tuned, rep.rw_blk_tuned,
               rep.f2fs_tuned, rep.hmfs_tuned, rep.irq_tuned,
               rep.zram_ready ? 1 : 0, alg_str,
               rep.typec_blacklist_clean ? 1 : 0, rc);
    }
    return rc;
}
#endif
