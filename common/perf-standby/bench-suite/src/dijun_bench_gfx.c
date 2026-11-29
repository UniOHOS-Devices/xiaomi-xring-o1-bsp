/* SPDX-License-Identifier: Apache-2.0
 * dijun_bench_gfx.c - Module 5 (--gfx-media):
 *   100% READ-ONLY audit (strictly zero /dev/dri/card0 opens, zero display writes):
 *   - Mali-G925 real driver node, self-contained Mali-Hybris libs, zero PanVK fallback,
 *     and idle frequency fallback into 52~208MHz virtual power-off state
 *   - DPU RCH_V hardware channel state & zero AFBC 0x71 errors
 *   - VPU / CB1 Profile 7 FEL / VC8000E probe integration summary (dret=-99 == 0, std_luma > 15)
 */
#include "dijun_bench_common.h"

#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static bool is_panvk_fallback_active(const char *sys_root)
{
    char p[512];
    char buf[512];
    DIR *d;
    struct dirent *de;

    bench_join_path(sys_root, "/data/vendor/dijun/gpu_engine.conf", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        if (strstr(buf, "panvk") != NULL) {
            return true;
        }
    }

    bench_join_path(sys_root, "/data/vendor/dijun/gpu_auto_fallback.list", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        const char *q = buf;
        while (*q != '\0') {
            if (*q != ' ' && *q != '\t' && *q != '\n' && *q != '\r' && *q != '#') {
                return true;
            }
            if (*q == '#') {
                while (*q != '\0' && *q != '\n') {
                    q++;
                }
            } else {
                q++;
            }
        }
    }

    /* Empty fallback directory or 0-byte stale files do NOT activate PanVK fallback */
    bench_join_path(sys_root, "/data/vendor/dijun/mali_hybris/fallback", p, sizeof(p));
    d = opendir(p);
    if (d) {
        while ((de = readdir(d)) != NULL) {
            char child[768];
            struct stat st;
            if (de->d_name[0] == '.') {
                continue;
            }
            snprintf(child, sizeof(child), "%s/%s", p, de->d_name);
            if (stat(child, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 4096) {
                closedir(d);
                return true;
            }
        }
        closedir(d);
    }
    return false;
}

static bool find_gpu_devfreq(const char *sys_root, uint64_t *cur_hz, uint64_t *min_hz)
{
    char dirp[512];
    DIR *d;
    struct dirent *de;
    bool found = false;

    *cur_hz = 0;
    *min_hz = 0;
    bench_join_path(sys_root, "/sys/class/devfreq", dirp, sizeof(dirp));
    d = opendir(dirp);
    if (!d) {
        return false;
    }
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        if (strstr(de->d_name, "gpu") != NULL || strstr(de->d_name, "mali") != NULL) {
            char fp[768];
            snprintf(fp, sizeof(fp), "%s/%s/cur_freq", dirp, de->d_name);
            (void)bench_read_u64(fp, cur_hz);
            snprintf(fp, sizeof(fp), "%s/%s/min_freq", dirp, de->d_name);
            (void)bench_read_u64(fp, min_hz);
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

static int count_substr_occurrences(const char *hay, const char *needle)
{
    int cnt = 0;
    const char *p = hay;
    size_t nlen;
    if (!hay || !needle || needle[0] == '\0') {
        return 0;
    }
    nlen = strlen(needle);
    while ((p = strstr(p, needle)) != NULL) {
        cnt++;
        p += nlen;
    }
    return cnt;
}

static int parse_kv_int(const char *buf, const char *key, int def_val)
{
    const char *p = strstr(buf, key);
    if (!p) {
        return def_val;
    }
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '=' || *p == '"') {
        p++;
    }
    return atoi(p);
}

static double parse_kv_double(const char *buf, const char *key, double def_val)
{
    const char *p = strstr(buf, key);
    if (!p) {
        return def_val;
    }
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '=' || *p == '"') {
        p++;
    }
    return strtod(p, NULL);
}

int bench_run_gfx_media(const bench_config_t *cfg, bench_gfx_result_t *out)
{
    char p[512];
    char buf[16384];

    if (!cfg || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->ran = true;
    snprintf(out->dpu_dsi_enabled, sizeof(out->dpu_dsi_enabled), "unknown");

    /* 1. Mali-G925 real driver node, self-contained library & 52~208MHz idle check */
    bench_join_path(cfg->sys_root, "/dev/mali0", p, sizeof(p));
    out->mali_dev_present = bench_path_exists(p);
    if (!out->mali_dev_present) {
        bench_join_path(cfg->sys_root, "/sys/class/misc/mali0", p, sizeof(p));
        out->mali_dev_present = bench_path_exists(p);
    }

    bench_join_path(cfg->sys_root, "/vendor/lib64/mali_hybris/libGLES_mali.so", p, sizeof(p));
    out->mali_hybris_lib_present = bench_path_exists(p);
    if (!out->mali_hybris_lib_present) {
        bench_join_path(cfg->sys_root, "/vendor/lib64/libdijun_mali_hybris.so", p, sizeof(p));
        out->mali_hybris_lib_present = bench_path_exists(p);
    }

    out->panvk_fallback_triggered = is_panvk_fallback_active(cfg->sys_root);
    out->mali_fallback_absent = !out->panvk_fallback_triggered;

    if (find_gpu_devfreq(cfg->sys_root, &out->gpu_cur_hz, &out->gpu_min_hz)) {
        out->gpu_idle_poweroff_ok = (out->gpu_cur_hz >= DIJUN_GPU_IDLE_MIN_HZ &&
                                     out->gpu_cur_hz <= DIJUN_GPU_IDLE_MAX_HZ);
    }

    /* 2. DPU RCH_V hardware state & zero AFBC 0x71 errors (100% read-only) */
    bench_join_path(cfg->sys_root, "/sys/class/drm/card0-DSI-1/enabled", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        bench_trim_crlf(buf);
        out->dpu_dsi_present = true;
        snprintf(out->dpu_dsi_enabled, sizeof(out->dpu_dsi_enabled), "%s", buf);
    }

    /* Check read-only composer_vdi status or DRI debugfs state for RCH_V & AFBC 0x71 */
    {
        static const char *const kDpuStatePaths[] = {
            "/data/vendor/dijun/composer_vdi.status",
            "/sys/kernel/debug/dri/0/state",
            "/d/dri/0/state"
        };
        size_t i;
        for (i = 0; i < sizeof(kDpuStatePaths) / sizeof(kDpuStatePaths[0]); i++) {
            bench_join_path(cfg->sys_root, kDpuStatePaths[i], p, sizeof(p));
            if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
                int rch_v = parse_kv_int(buf, "rch_v_channels", -1);
                if (rch_v >= 0) {
                    out->dpu_rch_v_channels = rch_v;
                } else {
                    int found_v = 0;
                    if (strstr(buf, "RCH_V_0") != NULL || strstr(buf, "rch_id=1") != NULL) found_v++;
                    if (strstr(buf, "RCH_V_1") != NULL || strstr(buf, "rch_id=3") != NULL) found_v++;
                    if (strstr(buf, "RCH_V_2") != NULL || strstr(buf, "rch_id=7") != NULL) found_v++;
                    if (strstr(buf, "RCH_V_3") != NULL || strstr(buf, "rch_id=8") != NULL) found_v++;
                    if (found_v > out->dpu_rch_v_channels) {
                        out->dpu_rch_v_channels = found_v;
                    }
                }
                int explicit_afbc = parse_kv_int(buf, "afbc_0x71_errors", -1);
                if (explicit_afbc >= 0) {
                    out->afbc_0x71_errors += explicit_afbc;
                } else {
                    out->afbc_0x71_errors += count_substr_occurrences(buf, "AFBC 0x71");
                    out->afbc_0x71_errors += count_substr_occurrences(buf, "0x800000000000071");
                }
            }
        }
    }
    out->dpu_rch_v_ok = out->dpu_dsi_present && (out->dpu_rch_v_channels >= 1);
    out->afbc_clean_ok = (out->afbc_0x71_errors == 0);

    /* 3. VPU / CB1 / VC8000E probe integration summary */
    {
        static const char *const kVpuDevs[] = {
            "/dev/xring_vdec", "/dev/vc8000d", "/dev/dma_heap/xring_cpa"
        };
        size_t i;
        for (i = 0; i < sizeof(kVpuDevs) / sizeof(kVpuDevs[0]); i++) {
            bench_join_path(cfg->sys_root, kVpuDevs[i], p, sizeof(p));
            if (bench_path_exists(p)) {
                out->vpu_dev_present = true;
                break;
            }
        }
    }
    bench_join_path(cfg->sys_root, "/vendor/lib64/libdijun_cb1_dyn_hdr.so", p, sizeof(p));
    out->cb1_lib_present = bench_path_exists(p);
    bench_join_path(cfg->sys_root, "/vendor/bin/dijun_vpu_bridge", p, sizeof(p));
    out->vc8000e_ready = bench_path_exists(p);

    bench_join_path(cfg->sys_root, "/data/vendor/dijun/vpu_probe_summary.json", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        out->vpu_dret_neg99_count = parse_kv_int(buf, "dret_neg99", 0);
        out->vpu_std_luma = parse_kv_double(buf, "std_luma", 0.0);
        if (strstr(buf, "vc8000e_modes_ok\":true") != NULL ||
            strstr(buf, "vc8000e_modes_ok\": true") != NULL ||
            strstr(buf, "vc8000e_ready=1") != NULL) {
            out->vc8000e_ready = true;
        }
    }
    out->vpu_cb1_vc8000e_ok = out->vpu_dev_present &&
                              out->cb1_lib_present &&
                              out->vc8000e_ready &&
                              (out->vpu_dret_neg99_count == 0) &&
                              (out->vpu_std_luma > DIJUN_VPU_STD_LUMA_MIN);

    /* Aggregate checks */
    if (out->mali_dev_present && out->mali_hybris_lib_present && out->mali_fallback_absent) {
        out->checks_passed++;
    } else {
        out->checks_failed++;
    }
    if (out->gpu_idle_poweroff_ok) out->checks_passed++; else out->checks_failed++;
    if (out->dpu_rch_v_ok) out->checks_passed++; else out->checks_failed++;
    if (out->afbc_clean_ok) out->checks_passed++; else out->checks_failed++;
    if (out->vpu_cb1_vc8000e_ok) out->checks_passed++; else out->checks_failed++;

    out->pass = (out->checks_failed == 0);
    snprintf(out->summary, sizeof(out->summary),
             "mali=%d gpu=%lluMHz rch_v=%d afbc_err=%d vpu_dret99=%d std_luma=%.1f cb1=%d",
             (out->mali_dev_present && out->mali_fallback_absent) ? 1 : 0,
             (unsigned long long)(out->gpu_cur_hz / 1000000ULL),
             out->dpu_rch_v_channels, out->afbc_0x71_errors,
             out->vpu_dret_neg99_count, out->vpu_std_luma,
             out->cb1_lib_present ? 1 : 0);
    return out->pass ? 0 : 1;
}
