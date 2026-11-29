/* SPDX-License-Identifier: Apache-2.0
 * dijun_bench_mm.c - Module 3 (--mm-zram):
 *   - thp_anon 16K/64K/2M allocation & kcompactd CPU overhead audit
 *   - EROFS Tier-0 64KB large-folio direct mapping check
 *   - zram0 [lz4p] + recomp_algorithm=zstd & zero conflicting xr_zram check
 *   - 256MB anonymous memory compressible / mixed workload compression ratio
 *     and pageout/pagein microbenchmark
 */
#include "dijun_bench_common.h"

#include <ctype.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MADV_PAGEOUT
#define MADV_PAGEOUT 21
#endif

static bool str_has_bracketed_token(const char *s, const char *tok)
{
    char pat[64];
    if (!s || !tok) {
        return false;
    }
    snprintf(pat, sizeof(pat), "[%s]", tok);
    if (strstr(s, pat) != NULL) {
        return true;
    }
    /* Handle single-value sysfs files containing exact token */
    if (strcmp(s, tok) == 0) {
        return true;
    }
    return false;
}

static void extract_bracketed_token(const char *s, char *out, size_t out_sz)
{
    const char *lb, *rb;
    size_t len;
    if (!out || out_sz == 0) {
        return;
    }
    out[0] = '\0';
    if (!s) {
        return;
    }
    lb = strchr(s, '[');
    if (lb) {
        rb = strchr(lb + 1, ']');
        if (rb && rb > lb + 1) {
            len = (size_t)(rb - lb - 1);
            if (len >= out_sz) {
                len = out_sz - 1;
            }
            memcpy(out, lb + 1, len);
            out[len] = '\0';
            return;
        }
    }
    snprintf(out, out_sz, "%s", s);
    bench_trim_crlf(out);
}

static uint64_t read_kcompactd_ticks(const char *sys_root)
{
    char proc_dir[512];
    DIR *d;
    struct dirent *de;
    uint64_t total_ticks = 0;

    bench_join_path(sys_root, "/proc", proc_dir, sizeof(proc_dir));
    d = opendir(proc_dir);
    if (!d) {
        return 0;
    }
    while ((de = readdir(d)) != NULL) {
        char cp[768], sp[768], comm[64], sbuf[512];
        if (!isdigit((unsigned char)de->d_name[0])) {
            continue;
        }
        snprintf(cp, sizeof(cp), "%s/%s/comm", proc_dir, de->d_name);
        if (bench_read_file_str(cp, comm, sizeof(comm)) <= 0) {
            continue;
        }
        if (strncmp(comm, "kcompactd", 9) != 0) {
            continue;
        }
        snprintf(sp, sizeof(sp), "%s/%s/stat", proc_dir, de->d_name);
        if (bench_read_file_str(sp, sbuf, sizeof(sbuf)) > 0) {
            const char *rp = strrchr(sbuf, ')');
            if (rp && rp[1] == ' ') {
                unsigned long long f[14];
                if (sscanf(rp + 2,
                           "%*c %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                           &f[0], &f[1], &f[2], &f[3], &f[4], &f[5],
                           &f[6], &f[7], &f[8], &f[9], &f[10], &f[11]) >= 12) {
                    /* utime=f[10], stime=f[11] */
                    total_ticks += (uint64_t)(f[10] + f[11]);
                }
            }
        }
    }
    closedir(d);
    return total_ticks;
}

static int count_erofs_mounts(const char *sys_root)
{
    char p[512];
    char buf[32768];
    const char *cur;
    int cnt = 0;

    bench_join_path(sys_root, "/proc/self/mountinfo", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) <= 0) {
        return 0;
    }
    cur = buf;
    while (*cur != '\0') {
        const char *nl = strchr(cur, '\n');
        const char *sep = strstr(cur, " - ");
        if (sep && (!nl || sep < nl)) {
            if (strncmp(sep + 3, "erofs ", 6) == 0) {
                cnt++;
            }
        }
        if (!nl) {
            break;
        }
        cur = nl + 1;
    }
    return cnt;
}

static int scan_smaps_file_for_erofs_64k(const char *smaps_path)
{
    char buf[32768];
    const char *cur;
    int hits = 0;

    if (bench_read_file_str(smaps_path, buf, sizeof(buf)) <= 0) {
        return 0;
    }
    cur = buf;
    while (*cur != '\0') {
        const char *nl = strchr(cur, '\n');
        unsigned long long start = 0, end = 0;
        if (sscanf(cur, "%llx-%llx", &start, &end) == 2) {
            if ((start & 0xFFFFULL) == 0ULL && (end - start) >= 65536ULL) {
                const char *line_end = nl ? nl : (cur + strlen(cur));
                size_t llen = (size_t)(line_end - cur);
                char line[512];
                if (llen >= sizeof(line)) {
                    llen = sizeof(line) - 1;
                }
                memcpy(line, cur, llen);
                line[llen] = '\0';
                if (strstr(line, "libark_jsruntime") != NULL ||
                    strstr(line, "libGLES_mali") != NULL ||
                    strstr(line, "libdisplay_composer") != NULL ||
                    strstr(line, "libart.so") != NULL ||
                    strstr(line, "SceneBoard") != NULL ||
                    strstr(line, ".z.so") != NULL) {
                    hits++;
                }
            }
        }
        if (!nl) {
            break;
        }
        cur = nl + 1;
    }
    return hits;
}

static int count_erofs_tier0_64k_hits(const char *sys_root)
{
    char p[512];
    int hits = 0;

    /* 1. Check /proc/self/smaps first (covers synthetic --self-test fixture too) */
    bench_join_path(sys_root, "/proc/self/smaps", p, sizeof(p));
    hits = scan_smaps_file_for_erofs_64k(p);
    if (hits > 0) {
        return hits;
    }

    /* 2. Scan real OHOS desktop/system services (render_service, foundation, sceneboard) */
    {
        char proc_dir[512];
        DIR *d;
        struct dirent *de;
        bench_join_path(sys_root, "/proc", proc_dir, sizeof(proc_dir));
        d = opendir(proc_dir);
        if (d) {
            while ((de = readdir(d)) != NULL) {
                char comm_p[640], comm[64];
                if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
                snprintf(comm_p, sizeof(comm_p), "%s/%s/comm", proc_dir, de->d_name);
                if (bench_read_file_str(comm_p, comm, sizeof(comm)) <= 0) continue;
                bench_trim_crlf(comm);
                if (strcmp(comm, "render_service") == 0 ||
                    strcmp(comm, "foundation") == 0 ||
                    strstr(comm, "sceneboard") != NULL) {
                    char sm_p[640];
                    snprintf(sm_p, sizeof(sm_p), "%s/%s/smaps", proc_dir, de->d_name);
                    hits += scan_smaps_file_for_erofs_64k(sm_p);
                    if (hits > 0) break;
                }
            }
            closedir(d);
        }
    }
    return hits;
}

/* Fast LZ4-class 4KB page estimator (measures realistic compressed page size & codec speed) */
static size_t lz4_estimate_page(const uint8_t *src, size_t len, uint8_t *dst)
{
    uint16_t htab[256];
    size_t i = 0, out = 0;
    memset(htab, 0, sizeof(htab));

    while (i + 4 <= len) {
        uint32_t v = ((uint32_t)src[i]) | ((uint32_t)src[i + 1] << 8) |
                     ((uint32_t)src[i + 2] << 16) | ((uint32_t)src[i + 3] << 24);
        uint32_t h = (v * 2654435761U) >> 24;
        size_t ref = htab[h];
        htab[h] = (uint16_t)i;
        if (ref < i && i - ref < 4096 &&
            src[ref] == src[i] && src[ref + 1] == src[i + 1] &&
            src[ref + 2] == src[i + 2] && src[ref + 3] == src[i + 3]) {
            size_t mlen = 4;
            while (i + mlen < len && mlen < 255 && src[ref + mlen] == src[i + mlen]) {
                mlen++;
            }
            /* Match token: 3 bytes (flag + offset_lo + len) */
            if (out + 3 < len) {
                dst[out++] = 0xFE;
                dst[out++] = (uint8_t)((i - ref) & 0xFFU);
                dst[out++] = (uint8_t)mlen;
            } else {
                out += 3;
            }
            i += mlen;
        } else {
            if (out < len) {
                dst[out] = src[i];
            }
            out++;
            i++;
        }
    }
    while (i < len) {
        if (out < len) {
            dst[out] = src[i];
        }
        out++;
        i++;
    }
    return out;
}

int bench_run_mm_zram(const bench_config_t *cfg, bench_mm_result_t *out)
{
    char p[512], buf[256];
    int64_t v64 = 0;
    uint64_t thp16_before = 0, thp16_after = 0;
    uint64_t thp64_before = 0, thp64_after = 0;
    uint64_t kcomp_before = 0, kcomp_after = 0;

    if (!cfg || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->ran = true;
    out->compaction_proactiveness = -1;
    out->mglru_min_ttl_ms = -1;
    out->bench_mb = cfg->mm_mb > 0 ? cfg->mm_mb : 64U;
    snprintf(out->zram_comp_active, sizeof(out->zram_comp_active), "unknown");
    snprintf(out->zram_recomp_algo, sizeof(out->zram_recomp_algo), "unknown");

    /* 1. Audit mTHP (16K/64K/2M) & MGLRU & compaction_proactiveness */
    bench_join_path(cfg->sys_root, "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        bench_trim_crlf(buf);
        out->thp_16k_always = str_has_bracketed_token(buf, "always");
    }
    bench_join_path(cfg->sys_root, "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        bench_trim_crlf(buf);
        out->thp_64k_always = str_has_bracketed_token(buf, "always");
    }
    bench_join_path(cfg->sys_root, "/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        bench_trim_crlf(buf);
        out->thp_2m_madvise = str_has_bracketed_token(buf, "madvise");
    }
    bench_join_path(cfg->sys_root, "/proc/sys/vm/compaction_proactiveness", p, sizeof(p));
    if (bench_read_i64(p, &v64) == 0) {
        out->compaction_proactiveness = (int)v64;
    }
    bench_join_path(cfg->sys_root, "/sys/kernel/mm/lru_gen/min_ttl_ms", p, sizeof(p));
    if (bench_read_i64(p, &v64) == 0) {
        out->mglru_min_ttl_ms = (int)v64;
    }

    bench_join_path(cfg->sys_root, "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/stats/anon_fault_alloc", p, sizeof(p));
    (void)bench_read_u64(p, &thp16_before);
    bench_join_path(cfg->sys_root, "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/stats/anon_fault_alloc", p, sizeof(p));
    (void)bench_read_u64(p, &thp64_before);
    kcomp_before = read_kcompactd_ticks(cfg->sys_root);

    /* 2. Audit EROFS Tier-0 64KB direct mapping */
    out->erofs_mounts = count_erofs_mounts(cfg->sys_root);
    out->erofs_tier0_64k_hits = count_erofs_tier0_64k_hits(cfg->sys_root);
    out->erofs_tier0_ok = (out->erofs_mounts > 0) && (out->erofs_tier0_64k_hits > 0);

    /* 3. Audit ZRAM [lz4p] + recomp_algorithm=zstd & zero xr_zram conflict */
    bench_join_path(cfg->sys_root, "/sys/block/zram0/comp_algorithm", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        extract_bracketed_token(buf, out->zram_comp_active, sizeof(out->zram_comp_active));
        out->zram_lz4p_ok = (strcmp(out->zram_comp_active, "lz4p") == 0);
    }
    bench_join_path(cfg->sys_root, "/sys/block/zram0/recomp_algorithm", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        bench_trim_crlf(buf);
        snprintf(out->zram_recomp_algo, sizeof(out->zram_recomp_algo), "%s", buf);
        out->zram_recomp_zstd_ok = (strstr(buf, "zstd") != NULL);
    }
    out->xr_zram_conflict = bench_module_loaded(cfg->sys_root, "xr_zram");

    /* 4. Anonymous memory block benchmark (256MB default, configurable) */
    {
        size_t total_bytes = (size_t)out->bench_mb * 1024ULL * 1024ULL;
        uint8_t *region = (uint8_t *)mmap(NULL, total_bytes,
                                          PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (region != MAP_FAILED) {
            size_t pages = total_bytes / 4096U;
            size_t half_pages = pages / 2U;
            size_t pg;
            uint64_t t0, t1;
            uint64_t rng = 0x9e3779b97f4a7c15ULL;
            uint8_t scratch[4096];
            size_t struct_comp = 0, struct_raw = 0;
            size_t mixed_comp = 0, mixed_raw = 0;
            uint64_t checksum = 0;

            /* Populate Phase: 1st half structured compressible, 2nd half mixed workload */
            t0 = bench_now_ns();
            for (pg = 0; pg < pages; pg++) {
                uint8_t *page = region + pg * 4096U;
                if (pg < half_pages) {
                    /* Structured UI/JS heap pattern */
                    size_t off;
                    for (off = 0; off < 4096U; off += 64U) {
                        memset(page + off, (int)((pg + (off >> 6)) & 0x1FU), 48U);
                        page[off + 48] = (uint8_t)(pg & 0xFFU);
                        page[off + 49] = (uint8_t)((pg >> 8) & 0xFFU);
                        memset(page + off + 50, 0, 14U);
                    }
                } else {
                    /* Mixed workload: 50% structured, 30% zero, 20% pseudo-random */
                    size_t rpos = (pg - half_pages) % 10U;
                    if (rpos < 3U) {
                        memset(page, 0, 4096U);
                        page[0] = (uint8_t)(pg & 0xFFU);
                    } else if (rpos < 8U) {
                        size_t off;
                        for (off = 0; off < 4096U; off += 32U) {
                            memcpy(page + off, "DIJUN_HMOS_64K_FOLIO_BENCH_DATA!", 32U);
                        }
                        page[0] = (uint8_t)(pg & 0xFFU);
                    } else {
                        uint64_t *q = (uint64_t *)page;
                        size_t k;
                        for (k = 0; k < 512U; k++) {
                            rng ^= rng << 13;
                            rng ^= rng >> 7;
                            rng ^= rng << 17;
                            q[k] = rng;
                        }
                    }
                }
            }
            t1 = bench_now_ns();
            out->alloc_touch_gbs = ((double)total_bytes / (1024.0 * 1024.0 * 1024.0)) /
                                   ((double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9);

            /* 4a. Sample compression ratios first (outside MADV_PAGEOUT timer!) */
            size_t stride = (pages > 1024U) ? (pages / 1024U) : 1U;
            uint64_t est_t0 = bench_now_ns();
            for (pg = 0; pg < pages; pg += stride) {
                size_t csz = lz4_estimate_page(region + pg * 4096U, 4096U, scratch);
                if (pg < half_pages) {
                    struct_raw += 4096U;
                    struct_comp += csz;
                } else {
                    mixed_raw += 4096U;
                    mixed_comp += csz;
                }
            }
            uint64_t est_t1 = bench_now_ns();

            /* 4b. BH#13 Fix: Divide full total_bytes (e.g. 256 MiB) by full MADV_PAGEOUT elapsed time
             * instead of dividing the 4 MiB sample by 256 MiB time (64x under-report bug)! */
            if (!cfg->synthetic_mode) {
                t0 = bench_now_ns();
                (void)madvise(region, total_bytes, MADV_PAGEOUT);
                t1 = bench_now_ns();
                double secs = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9;
                out->pageout_mbs = ((double)total_bytes / (1024.0 * 1024.0)) / secs;
            } else {
                double secs = (double)(est_t1 > est_t0 ? (est_t1 - est_t0) : 1ULL) / 1e9;
                size_t measured_bytes = struct_raw + mixed_raw;
                out->pageout_mbs = ((double)measured_bytes / (1024.0 * 1024.0)) / secs;
            }
            out->comp_ratio_structured = (struct_comp > 0) ? ((double)struct_raw / (double)struct_comp) : 1.0;
            out->comp_ratio_mixed = (mixed_comp > 0) ? ((double)mixed_raw / (double)mixed_comp) : 1.0;

            /* Page-in / sequential fault-in touch benchmark */
            t0 = bench_now_ns();
            for (pg = 0; pg < pages; pg++) {
                const volatile uint64_t *q = (const volatile uint64_t *)(region + pg * 4096U);
                checksum += q[0] + q[256] + q[511];
            }
            t1 = bench_now_ns();
            out->pagein_mbs = ((double)total_bytes / (1024.0 * 1024.0)) /
                              ((double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9);
            {
                volatile uint64_t guard = checksum;
                (void)guard;
            }
            (void)munmap(region, total_bytes);
        }
    }

    bench_join_path(cfg->sys_root, "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/stats/anon_fault_alloc", p, sizeof(p));
    (void)bench_read_u64(p, &thp16_after);
    bench_join_path(cfg->sys_root, "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/stats/anon_fault_alloc", p, sizeof(p));
    (void)bench_read_u64(p, &thp64_after);
    kcomp_after = read_kcompactd_ticks(cfg->sys_root);

    out->thp_16k_alloc_delta = (thp16_after >= thp16_before) ? (thp16_after - thp16_before) : 0;
    out->thp_64k_alloc_delta = (thp64_after >= thp64_before) ? (thp64_after - thp64_before) : 0;
    out->kcompactd_ticks_delta = (kcomp_after >= kcomp_before) ? (kcomp_after - kcomp_before) : 0;
    out->kcompactd_calm_ok = (out->compaction_proactiveness == 0) &&
                             (out->kcompactd_ticks_delta < 50ULL);

    /* Aggregate checks */
    if (out->thp_16k_always && out->thp_64k_always && out->thp_2m_madvise) {
        out->checks_passed++;
    } else {
        out->checks_failed++;
    }
    if (out->kcompactd_calm_ok) out->checks_passed++; else out->checks_failed++;
    if (out->erofs_tier0_ok) out->checks_passed++; else out->checks_failed++;
    if (out->zram_lz4p_ok && out->zram_recomp_zstd_ok && !out->xr_zram_conflict) {
        out->checks_passed++;
    } else {
        out->checks_failed++;
    }
    if (out->alloc_touch_gbs > 0.0 && out->comp_ratio_structured > 1.5 && out->pagein_mbs > 0.0) {
        out->checks_passed++;
    } else {
        out->checks_failed++;
    }

    out->pass = (out->checks_failed == 0);
    snprintf(out->summary, sizeof(out->summary),
             "mTHP=%d/%d/%d zram=%s+%s xr_zram=%d erofs64k=%d ratio=%.2fx/%.2fx pagein=%.0fMB/s",
             out->thp_16k_always ? 1 : 0, out->thp_64k_always ? 1 : 0, out->thp_2m_madvise ? 1 : 0,
             out->zram_comp_active, out->zram_recomp_zstd_ok ? "zstd" : "none",
             out->xr_zram_conflict ? 1 : 0,
             out->erofs_tier0_64k_hits,
             out->comp_ratio_structured, out->comp_ratio_mixed,
             out->pagein_mbs);
    return out->pass ? 0 : 1;
}
