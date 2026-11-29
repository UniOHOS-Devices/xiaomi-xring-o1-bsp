/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * npu_v2_probe.c - OHOS Musl ARM64 PIE Probe for XRING O1 NPU v2 Full Runtime
 *
 * Task: W45-NPU-FULL-IMPL (100% pure offline NO_LOCK)
 * Modes:
 *   --dry-run           100% offline wire/OPP/tensor-contract & optional asset check
 *   --socket PATH       Connect to dijun_npu_bridge v2 socket (default npu.v1)
 *   --multi-tensor      Full load_nbg + 8in/8out infer_multi_dmabuf + set_freq + unload
 *   --degrade-selftest  Disconnected / invalid-arg fail-closed negative self-test
 *   --client-so PATH    Load libdijun_npu_client.z.so dynamically via dlopen/dlsym
 *   --offline-assets D  Verify extracted /vendor/etc/npu AIAWB models & configs
 *   --help              Show usage
 *
 * Hard Redlines: DT_NEEDED [libc.so], zero abort/assert/fchmod/emutls/dri.
 * ============================================================================ */

#define _GNU_SOURCE
#include "dijun_npu_client.h"
#include "dijun_npu_sha256.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static const char g_dijun_npu_probe_build_tag[] __attribute__((used)) =
    "dijun-npu-v2-probe-w45-r2-20261127";

struct npu_client_vtable {
    int  (*open_fn)(const char *, dijun_npu_client_t **);
    void (*close_fn)(dijun_npu_client_t *);
    int  (*ping_fn)(dijun_npu_client_t *);
    int  (*probe_fn)(dijun_npu_client_t *, uint32_t, struct dijun_npu_probe_resp *);
    int  (*query_gate_fn)(dijun_npu_client_t *, const struct dijun_npu_gate_req *,
                          struct dijun_npu_gate_resp *);
    int  (*load_nbg_fn)(dijun_npu_client_t *, const char *, int, uint32_t,
                        struct dijun_npu_load_resp *);
    int  (*infer_multi_fn)(dijun_npu_client_t *, uint32_t, const int *,
                           const struct dijun_npu_tensor_desc *, uint32_t,
                           const int *, const struct dijun_npu_tensor_desc *,
                           uint32_t, uint32_t, uint32_t,
                           struct dijun_npu_infer_v2_resp *);
    int  (*unload_fn)(dijun_npu_client_t *, uint32_t);
    int  (*set_freq_fn)(dijun_npu_client_t *, uint32_t, uint32_t, uint32_t,
                        struct dijun_npu_freq_resp *);
};

static int load_client_vtable(const char *so_path, struct npu_client_vtable *vt, void **out_dl)
{
    *out_dl = NULL;
    if (!so_path || !so_path[0]) {
        vt->open_fn = dijun_npu_client_open;
        vt->close_fn = dijun_npu_client_close;
        vt->ping_fn = dijun_npu_client_ping;
        vt->probe_fn = dijun_npu_client_probe;
        vt->query_gate_fn = dijun_npu_client_query_gate;
        vt->load_nbg_fn = dijun_npu_client_load_nbg;
        vt->infer_multi_fn = dijun_npu_client_infer_multi_dmabuf;
        vt->unload_fn = dijun_npu_client_unload;
        vt->set_freq_fn = dijun_npu_client_set_freq;
        return 0;
    }

    void *h = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        fprintf(stderr, "npu_v2_probe: dlopen(%s) failed: %s\n", so_path, dlerror());
        return -ENOENT;
    }
    vt->open_fn = (int (*)(const char *, dijun_npu_client_t **))dlsym(h, "dijun_npu_client_open");
    vt->close_fn = (void (*)(dijun_npu_client_t *))dlsym(h, "dijun_npu_client_close");
    vt->ping_fn = (int (*)(dijun_npu_client_t *))dlsym(h, "dijun_npu_client_ping");
    vt->probe_fn = (int (*)(dijun_npu_client_t *, uint32_t, struct dijun_npu_probe_resp *))
        dlsym(h, "dijun_npu_client_probe");
    vt->query_gate_fn = (int (*)(dijun_npu_client_t *, const struct dijun_npu_gate_req *,
                                 struct dijun_npu_gate_resp *))
        dlsym(h, "dijun_npu_client_query_gate");
    vt->load_nbg_fn = (int (*)(dijun_npu_client_t *, const char *, int, uint32_t,
                               struct dijun_npu_load_resp *))
        dlsym(h, "dijun_npu_client_load_nbg");
    vt->infer_multi_fn = (int (*)(dijun_npu_client_t *, uint32_t, const int *,
                                  const struct dijun_npu_tensor_desc *, uint32_t,
                                  const int *, const struct dijun_npu_tensor_desc *,
                                  uint32_t, uint32_t, uint32_t,
                                  struct dijun_npu_infer_v2_resp *))
        dlsym(h, "dijun_npu_client_infer_multi_dmabuf");
    vt->unload_fn = (int (*)(dijun_npu_client_t *, uint32_t))dlsym(h, "dijun_npu_client_unload");
    vt->set_freq_fn = (int (*)(dijun_npu_client_t *, uint32_t, uint32_t, uint32_t,
                               struct dijun_npu_freq_resp *))
        dlsym(h, "dijun_npu_client_set_freq");

    if (!vt->open_fn || !vt->close_fn || !vt->ping_fn || !vt->probe_fn ||
        !vt->query_gate_fn || !vt->load_nbg_fn || !vt->infer_multi_fn ||
        !vt->unload_fn || !vt->set_freq_fn) {
        fprintf(stderr, "npu_v2_probe: missing symbol in %s\n", so_path);
        dlclose(h);
        return -ENOSYS;
    }
    *out_dl = h;
    return 0;
}

static int create_dmabuf_buf(size_t bytes, uint8_t fill_val)
{
    if (bytes == 0u) return -EINVAL;
    size_t alloc_len = (bytes + 4095u) & ~(size_t)4095u;
    if (alloc_len < 4096u) alloc_len = 4096u;

    int fd = -1;
    /* Primary path (W45 R2 Bug #1 fix): allocate genuine kernel DMA-BUF via
     * /dev/dma_heap/system + DMA_HEAP_IOCTL_ALLOC (0xc0184800). */
    int heap_fd = open(DIJUN_DMA_HEAP_SYSTEM_PATH, O_RDONLY | O_CLOEXEC);
    if (heap_fd >= 0) {
        struct dijun_dma_heap_allocation_data alloc;
        memset(&alloc, 0, sizeof(alloc));
        alloc.len = (uint64_t)alloc_len;
        alloc.fd = 0u;
        alloc.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
        alloc.heap_flags = 0u;

        int irc = ioctl(heap_fd, DIJUN_DMA_HEAP_IOCTL_ALLOC, &alloc);
        int saved_err = (irc != 0) ? errno : 0;
        close(heap_fd);
        if (irc != 0 || (int)alloc.fd < 0) {
            return saved_err ? -saved_err : -EIO;
        }
        fd = (int)alloc.fd;
    } else {
        int open_err = errno;
        /* Fallback to memfd_create ONLY when non-root host unit test lacks /dev/dma_heap/system
         * (or unprivileged non-root shell lacks /dev/dma_heap/system DAC permission). */
        if (geteuid() != 0 && (open_err == ENOENT || open_err == EACCES || open_err == EPERM)) {
#ifdef SYS_memfd_create
            fd = (int)syscall(SYS_memfd_create, "npu_v2_tensor", 1u /* MFD_CLOEXEC */);
#endif
            if (fd < 0) return -errno;
            if (ftruncate(fd, (off_t)alloc_len) != 0) {
                int e = -errno;
                close(fd);
                return e;
            }
        } else {
            return open_err ? -open_err : -ENODEV;
        }
    }

    uint8_t *p = (uint8_t *)mmap(NULL, alloc_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED) {
        memset(p, fill_val, alloc_len);
        munmap(p, alloc_len);
    }
    return fd;
}

static int run_dry_run(const char *offline_root)
{
    int ok = 1;
    if (sizeof(struct dijun_npu_hdr) != 24u) ok = 0;
    if (sizeof(struct dijun_npu_infer_v2_req) != 152u) ok = 0;
    if (sizeof(struct dijun_npu_infer_v2_resp) != 64u) ok = 0;
    if (dijun_npu_perf_level_to_mhz(DIJUN_NPU_PERF_LOW) != 177u) ok = 0;
    if (dijun_npu_perf_level_to_mhz(DIJUN_NPU_PERF_BALANCED) != 538u) ok = 0;
    if (dijun_npu_perf_level_to_mhz(DIJUN_NPU_PERF_HIGH) != 855u) ok = 0;
    if (dijun_npu_perf_level_to_mhz(DIJUN_NPU_PERF_MAX) != 1200u) ok = 0;
    if (DIJUN_NPU_MAX_IN_TENSORS != 8u || DIJUN_NPU_MAX_OUT_TENSORS != 8u) ok = 0;

    fprintf(stdout,
            "npu_v2_probe: DRY_RUN abi=%u max_in=%u max_out=%u opp=[177,538,855,1200] "
            "idle_grace_ms=%u dev_expected=0x%x contract=%s\n",
            DIJUN_NPU_PROTO_VER, DIJUN_NPU_MAX_IN_TENSORS, DIJUN_NPU_MAX_OUT_TENSORS,
            DIJUN_NPU_IDLE_GRACE_MS, DIJUN_NPU_DEV_ALL_OS4_REAL, ok ? "PASS" : "FAIL");

    if (offline_root && offline_root[0]) {
        uint32_t yaml_ok = 0u, valid_cnt = 0u, total_bytes = 0u;
        int arc = dijun_npu_verify_aiawb_assets(offline_root, &yaml_ok, &valid_cnt, &total_bytes);
        fprintf(stdout,
                "npu_v2_probe: offline_assets=%s yaml=%u models=%u/%u bytes=%u\n",
                (arc == 0) ? "PASS" : "FAIL", yaml_ok, valid_cnt,
                DIJUN_NPU_AIAWB_MODEL_COUNT, total_bytes);
        if (arc != 0) ok = 0;
    }
    return ok ? 0 : 1;
}

static int run_degrade_selftest(const struct npu_client_vtable *vt)
{
    int checks = 0;
    int passed = 0;

    /* 1. Connecting to nonexistent socket MUST fail closed with negative errno */
    dijun_npu_client_t *cli = NULL;
    int rc = vt->open_fn("/tmp/dijun_npu_nonexistent_socket_selftest.v1", &cli);
    checks++;
    if (rc < 0 && cli == NULL) passed++;

    /* 2. NULL handle calls MUST return -EINVAL without crashing */
    struct dijun_npu_probe_resp pr;
    checks++;
    if (vt->probe_fn(NULL, 0u, &pr) == -EINVAL) passed++;

    struct dijun_npu_load_resp lr;
    checks++;
    if (vt->load_nbg_fn(NULL, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == -EINVAL) passed++;

    struct dijun_npu_infer_v2_resp ir;
    int dummy_fds[1] = { -1 };
    struct dijun_npu_tensor_desc dummy_desc[1] = { { 0u, 16u } };
    checks++;
    if (vt->infer_multi_fn(NULL, 1u, dummy_fds, dummy_desc, 1u,
                           dummy_fds, dummy_desc, 1u, 4u, 0u, &ir) == -EINVAL) {
        passed++;
    }

    /* 3. Out-of-range tensor counts (0 or >8) rejected cleanly */
    checks++;
    if (vt->infer_multi_fn((dijun_npu_client_t *)(uintptr_t)0x1, 1u,
                           dummy_fds, dummy_desc, 9u,
                           dummy_fds, dummy_desc, 1u, 4u, 0u, &ir) == -EINVAL) {
        passed++;
    }

    struct dijun_npu_freq_resp fr;
    checks++;
    if (vt->set_freq_fn(NULL, 4u, 1200u, 0u, &fr) == -EINVAL) passed++;

    fprintf(stdout, "npu_v2_probe: degrade_selftest=%s (%d/%d)\n",
            (passed == checks) ? "PASS" : "FAIL", passed, checks);
    return (passed == checks) ? 0 : 1;
}

static int run_multi_tensor_loopback(const struct npu_client_vtable *vt,
                                     dijun_npu_client_t *cli,
                                     const char *model_path,
                                     uint32_t nin,
                                     uint32_t nout,
                                     uint32_t perf_level)
{
    if (nin == 0u || nin > DIJUN_NPU_MAX_IN_TENSORS ||
        nout == 0u || nout > DIJUN_NPU_MAX_OUT_TENSORS) {
        fprintf(stderr, "npu_v2_probe: invalid tensor counts in=%u out=%u\n", nin, nout);
        return -EINVAL;
    }

    struct dijun_npu_load_resp lresp;
    int rc = vt->load_nbg_fn(cli, model_path, -1, 0u, &lresp);
    if (rc != 0 || lresp.model_handle == 0u) {
        fprintf(stdout, "npu_v2_probe: load_nbg=FAIL rc=%d model=%s\n", rc, model_path);
        return rc ? rc : -EIO;
    }

    struct dijun_npu_freq_resp fresp;
    rc = vt->set_freq_fn(cli, perf_level, 0u, 0u, &fresp);
    if (rc != 0) {
        (void)vt->unload_fn(cli, lresp.model_handle);
        fprintf(stdout, "npu_v2_probe: set_freq=FAIL rc=%d\n", rc);
        return rc;
    }

    int in_fds[DIJUN_NPU_MAX_IN_TENSORS];
    int out_fds[DIJUN_NPU_MAX_OUT_TENSORS];
    struct dijun_npu_tensor_desc in_descs[DIJUN_NPU_MAX_IN_TENSORS];
    struct dijun_npu_tensor_desc out_descs[DIJUN_NPU_MAX_OUT_TENSORS];

    for (uint32_t i = 0; i < DIJUN_NPU_MAX_IN_TENSORS; i++) in_fds[i] = -1;
    for (uint32_t j = 0; j < DIJUN_NPU_MAX_OUT_TENSORS; j++) out_fds[j] = -1;

    int aerr = 0;
    for (uint32_t i = 0; i < nin; i++) {
        in_fds[i] = create_dmabuf_buf(4096u, (uint8_t)(0x30u + i));
        if (in_fds[i] < 0) { aerr = in_fds[i]; break; }
        in_descs[i].offset = 0u;
        in_descs[i].bytes = 1024u;
    }
    if (!aerr) {
        for (uint32_t j = 0; j < nout; j++) {
            out_fds[j] = create_dmabuf_buf(4096u, 0u);
            if (out_fds[j] < 0) { aerr = out_fds[j]; break; }
            out_descs[j].offset = 0u;
            out_descs[j].bytes = 256u;
        }
    }

    struct dijun_npu_infer_v2_resp iresp;
    if (!aerr) {
        rc = vt->infer_multi_fn(cli, lresp.model_handle,
                                in_fds, in_descs, nin,
                                out_fds, out_descs, nout,
                                perf_level, 0u, &iresp);
    } else {
        rc = aerr;
    }

    for (uint32_t i = 0; i < nin; i++) {
        if (in_fds[i] >= 0) close(in_fds[i]);
    }
    for (uint32_t j = 0; j < nout; j++) {
        if (out_fds[j] >= 0) close(out_fds[j]);
    }

    int urc = vt->unload_fn(cli, lresp.model_handle);
    if (rc != 0 || urc != 0) {
        fprintf(stdout, "npu_v2_probe: multi_tensor=FAIL infer_rc=%d unload_rc=%d\n", rc, urc);
        return rc ? rc : urc;
    }

    fprintf(stdout,
            "npu_v2_probe: multi_tensor=PASS handle=%u hw_target=0x%x in=%u out=%u "
            "out_bytes=%u zerocopy=%u backend_hw=%u voted_mhz=%u mmap_flags=0x%x latency_us=%u\n",
            lresp.model_handle, lresp.hw_target, iresp.inputs_bound, iresp.outputs_bound,
            iresp.out_bytes_written, iresp.zerocopy_mapped, iresp.backend_hw,
            iresp.voted_freq_mhz, iresp.mem_map_flags_used, iresp.latency_us);
    return 0;
}

static void show_usage(void)
{
    fprintf(stdout,
            "Usage: npu_v2_probe [--dry-run] [--degrade-selftest] [--socket PATH] "
            "[--client-so PATH] [--offline-assets DIR] [--multi-tensor] "
            "[--model PATH] [--in-count 1..8] [--out-count 1..8] "
            "[--perf-level 0..4] [--reprobe] [--help]\n");
}

int main(int argc, char **argv)
{
    const char *sock_path = NULL;
    const char *client_so = NULL;
    const char *offline_root = NULL;
    const char *model_path = "models/aiawb/aiawb_lum.nb";
    int dry_run = 0;
    int do_degrade = 0;
    int do_multi = 0;
    uint32_t force_reprobe = 0u;
    uint32_t nin = 4u;
    uint32_t nout = 4u;
    uint32_t perf_level = DIJUN_NPU_PERF_MAX;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            show_usage();
            return 0;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = 1;
        } else if (strcmp(argv[i], "--degrade-selftest") == 0) {
            do_degrade = 1;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--client-so") == 0 && i + 1 < argc) {
            client_so = argv[++i];
        } else if (strcmp(argv[i], "--offline-assets") == 0 && i + 1 < argc) {
            offline_root = argv[++i];
        } else if (strcmp(argv[i], "--multi-tensor") == 0) {
            do_multi = 1;
        } else if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
            model_path = argv[++i];
        } else if (strcmp(argv[i], "--in-count") == 0 && i + 1 < argc) {
            nin = (uint32_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--out-count") == 0 && i + 1 < argc) {
            nout = (uint32_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--perf-level") == 0 && i + 1 < argc) {
            perf_level = (uint32_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--reprobe") == 0) {
            force_reprobe = 1u;
        } else {
            show_usage();
            return 2;
        }
    }

    struct npu_client_vtable vt;
    void *dl_h = NULL;
    if (load_client_vtable(client_so, &vt, &dl_h) != 0) {
        return 2;
    }

    int final_rc = 0;
    if (dry_run) {
        final_rc = run_dry_run(offline_root);
        if (do_degrade && final_rc == 0) {
            final_rc = run_degrade_selftest(&vt);
        }
        if (dl_h) dlclose(dl_h);
        return final_rc;
    }

    if (do_degrade && !sock_path && !do_multi) {
        final_rc = run_degrade_selftest(&vt);
        if (dl_h) dlclose(dl_h);
        return final_rc;
    }

    if (do_degrade) {
        if (run_degrade_selftest(&vt) != 0) {
            if (dl_h) dlclose(dl_h);
            return 1;
        }
    }

    dijun_npu_client_t *cli = NULL;
    int orc = vt.open_fn(sock_path, &cli);
    if (orc != 0 || !cli) {
        fprintf(stdout, "npu_v2_probe: daemon_online=0 err=%d\n", orc);
        if (dl_h) dlclose(dl_h);
        return 3;
    }

    int prc = vt.ping_fn(cli);
    struct dijun_npu_probe_resp pr;
    int qrc = vt.probe_fn(cli, force_reprobe, &pr);
    if (prc != 0 || qrc != 0) {
        fprintf(stdout, "npu_v2_probe: rpc_failed ping=%d probe=%d\n", prc, qrc);
        vt.close_fn(cli);
        if (dl_h) dlclose(dl_h);
        return 4;
    }

    fprintf(stdout,
            "npu_v2_probe: daemon_online=1 dev_mask=0x%x boot=%d temp_mc=%d "
            "dl=%u abi=%u canary=%u aiawb_allow=%u mmap_flags=0x%x mmap_mask=0x%x "
            "rpmsg_retries=%u freq_mhz=%u max_mhz=%u wksrc_held=%u stage=0x%x reason=%s\n",
            pr.dev_open_mask, pr.hpc_boot_status, pr.npu_temp_mc,
            pr.runtime_dl_ready, pr.umd_abi_mode, pr.canary_passed,
            pr.aiawb_gate_allow, pr.mem_map_flags_selected, pr.mem_map_flags_passed_mask,
            pr.rpmsg_retry_count, pr.current_freq_mhz, pr.max_freq_mhz,
            pr.hpc_wakelock_held, pr.stage_bitmap, pr.reason);

    if (do_multi) {
        if (run_multi_tensor_loopback(&vt, cli, model_path, nin, nout, perf_level) != 0) {
            final_rc = 5;
        }
    }

    vt.close_fn(cli);
    if (dl_h) dlclose(dl_h);
    return final_rc;
}
