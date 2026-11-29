/* SPDX-License-Identifier: Apache-2.0
 * dijun_full_verify_and_bench.c - CLI entrypoint for XRING O1 / HarmonyOS NEXT 7.0
 * full deterministic verification, silicon performance benchmark, and scheduler auditor.
 */
#include "dijun_bench_common.h"

#include <stdlib.h>
#include <string.h>

static void print_usage(FILE *fp)
{
    fprintf(fp,
            "Usage: dijun_full_verify_and_bench [MODULES] [OPTIONS]\n"
            "\n"
            "Modules (default: --all):\n"
            "  --cpu-cache           4-cluster 10-core X925 3.90GHz, NEON/AES/SHA3/SM4 CE,\n"
            "                        AMU/DSU/L3/MPAM/AVS, walt_thermal 88C/83C, 3s idle, rcu_exp=0\n"
            "  --sched-vip           dijun_hmos_vip_bridge + render_service VIP, wakeup jitter P50/95/99,\n"
            "                        touch_boost return-zero, frozen AnCo CPU==0%%, Re-Kernel <2ms\n"
            "  --mm-zram             mTHP 16K/64K, kcompactd, EROFS Tier-0 64KB, zram0 [lz4p]+zstd,\n"
            "                        zero xr_zram conflict, 256MB compressible/mixed microbench\n"
            "  --storage-io          /data inlinecrypt+nat_bits+zero compress_*, O_DIRECT+cached UFS 4.1,\n"
            "                        SQLite 1000-tx fsync, HMFS ioctl (0x8004f546/0x8004f547), FUSE_PT\n"
            "  --gfx-media           Read-only Mali-G925 52~208MHz idle, DPU RCH_V, zero AFBC 0x71,\n"
            "                        VPU/CB1/VC8000E probe integration summary\n"
            "  --all                 Run all 5 modules\n"
            "  --self-test           Offline host/synthetic self-test (positive + negative fault injection)\n"
            "\n"
            "Options:\n"
            "  --json                Emit strict JSON report to stdout\n"
            "  --sys-root <dir>      Override root prefix for synthetic/offline testing\n"
            "  --io-dir <dir>        Temporary workspace for storage I/O tests (zero residual)\n"
            "  --fuse-path <dir>     Optional container FUSE_PASSTHROUGH directory for speed ratio\n"
            "  --mm-mb <N>           Anonymous memory benchmark size in MiB (default: 256)\n"
            "  --io-mb <N>           Storage sequential benchmark size in MiB (default: 64)\n"
            "  --tx-count <N>        Simulated SQLite fsync transactions (default: 1000)\n"
            "  --idle-wait-ms <N>    X925 idle settle wait in ms (default: 3000)\n"
            "  --jitter-iters <N>    Wakeup jitter samples (default: 200)\n"
            "  --version             Print version\n"
            "  -h, --help            Print this help\n");
}

static unsigned int parse_uint_arg(const char *s, unsigned int fallback, unsigned int max_v)
{
    char *ep = NULL;
    unsigned long v;
    if (!s || s[0] == '\0') {
        return fallback;
    }
    v = strtoul(s, &ep, 10);
    if (!ep || *ep != '\0') {
        return fallback;
    }
    if (v > (unsigned long)max_v) {
        return max_v;
    }
    return (unsigned int)v;
}

int main(int argc, char **argv)
{
    bench_config_t cfg;
    bench_all_results_t res;
    unsigned int explicit_mask = 0;
    int i;
    uint64_t t0, t1;

    bench_config_init(&cfg);

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--cpu-cache") == 0) {
            explicit_mask |= BENCH_MOD_CPU_CACHE;
        } else if (strcmp(a, "--sched-vip") == 0) {
            explicit_mask |= BENCH_MOD_SCHED_VIP;
        } else if (strcmp(a, "--mm-zram") == 0) {
            explicit_mask |= BENCH_MOD_MM_ZRAM;
        } else if (strcmp(a, "--storage-io") == 0) {
            explicit_mask |= BENCH_MOD_STORAGE_IO;
        } else if (strcmp(a, "--gfx-media") == 0) {
            explicit_mask |= BENCH_MOD_GFX_MEDIA;
        } else if (strcmp(a, "--all") == 0) {
            explicit_mask |= BENCH_MOD_ALL;
        } else if (strcmp(a, "--json") == 0) {
            cfg.json_output = true;
        } else if (strcmp(a, "--self-test") == 0) {
            cfg.self_test = true;
        } else if (strcmp(a, "--sys-root") == 0 && i + 1 < argc) {
            snprintf(cfg.sys_root, sizeof(cfg.sys_root), "%s", argv[++i]);
            cfg.synthetic_mode = true;
        } else if (strcmp(a, "--io-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.io_dir, sizeof(cfg.io_dir), "%s", argv[++i]);
        } else if (strcmp(a, "--fuse-path") == 0 && i + 1 < argc) {
            snprintf(cfg.fuse_path, sizeof(cfg.fuse_path), "%s", argv[++i]);
        } else if (strcmp(a, "--mm-mb") == 0 && i + 1 < argc) {
            cfg.mm_mb = parse_uint_arg(argv[++i], cfg.mm_mb, 2048U);
        } else if (strcmp(a, "--io-mb") == 0 && i + 1 < argc) {
            cfg.io_mb = parse_uint_arg(argv[++i], cfg.io_mb, 2048U);
        } else if (strcmp(a, "--tx-count") == 0 && i + 1 < argc) {
            cfg.tx_count = parse_uint_arg(argv[++i], cfg.tx_count, 20000U);
        } else if (strcmp(a, "--idle-wait-ms") == 0 && i + 1 < argc) {
            cfg.idle_wait_ms = parse_uint_arg(argv[++i], cfg.idle_wait_ms, 60000U);
        } else if (strcmp(a, "--jitter-iters") == 0 && i + 1 < argc) {
            cfg.jitter_iters = parse_uint_arg(argv[++i], cfg.jitter_iters, 2000U);
        } else if (strcmp(a, "--version") == 0) {
            printf("dijun_full_verify_and_bench %s\n", DIJUN_BENCH_VERSION);
            return 0;
        } else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            print_usage(stdout);
            return 0;
        } else {
            fprintf(stderr, "ERROR: unknown option: %s\n", a);
            return 2;
        }
    }

    if (cfg.self_test) {
        return bench_run_self_test(cfg.json_output);
    }

    if (explicit_mask != 0) {
        cfg.modules_mask = explicit_mask;
    }

    memset(&res, 0, sizeof(res));
    t0 = bench_now_ns();
    if (cfg.modules_mask & BENCH_MOD_CPU_CACHE) {
        (void)bench_run_cpu_cache(&cfg, &res.cpu);
    }
    if (cfg.modules_mask & BENCH_MOD_SCHED_VIP) {
        (void)bench_run_sched_vip(&cfg, &res.sched);
    }
    if (cfg.modules_mask & BENCH_MOD_MM_ZRAM) {
        (void)bench_run_mm_zram(&cfg, &res.mm);
    }
    if (cfg.modules_mask & BENCH_MOD_STORAGE_IO) {
        (void)bench_run_storage_io(&cfg, &res.storage);
    }
    if (cfg.modules_mask & BENCH_MOD_GFX_MEDIA) {
        (void)bench_run_gfx_media(&cfg, &res.gfx);
    }
    t1 = bench_now_ns();

    res.elapsed_ms = (t1 > t0) ? ((t1 - t0) / 1000000ULL) : 0ULL;
    res.total_passed = res.cpu.checks_passed + res.sched.checks_passed +
                       res.mm.checks_passed + res.storage.checks_passed + res.gfx.checks_passed;
    res.total_failed = res.cpu.checks_failed + res.sched.checks_failed +
                       res.mm.checks_failed + res.storage.checks_failed + res.gfx.checks_failed;
    res.overall_pass = (res.total_failed == 0);

    if (cfg.json_output) {
        bench_print_results_json(stdout, &cfg, &res);
    } else {
        bench_print_results_human(stdout, &cfg, &res);
    }
    return res.overall_pass ? 0 : 1;
}
