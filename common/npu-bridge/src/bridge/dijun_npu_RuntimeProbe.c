/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_npu_RuntimeProbe.c - Bionic Sidecar XRING O1 NPU v2 CLI Probe
 *
 * Task: W45-NPU-FULL-IMPL (100% pure offline NO_LOCK)
 * Connects to /dev/unix/socket/dijun/npu.v1 (or validates offline assets),
 * prints v1 + v2 telemetry, and supports multi-tensor DMA-BUF self-test.
 * ============================================================================ */

#define _GNU_SOURCE
#include "dijun_npu_proto.h"
#include "dijun_npu_sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

static const char g_dijun_npu_rprobe_build_tag[] __attribute__((used)) =
    "dijun-npu-rprobe-w45-v2-r2-20261127";

static int npu_alloc_dmabuf_fd(size_t bytes)
{
    if (bytes == 0u) return -EINVAL;
    size_t alloc_len = (bytes + 4095u) & ~(size_t)4095u;
    if (alloc_len < 4096u) alloc_len = 4096u;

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
        if (irc == 0 && (int)alloc.fd >= 0) {
            return (int)alloc.fd;
        }
        return saved_err ? -saved_err : -EIO;
    }

    int open_err = errno;
    /* Fallback to memfd_create ONLY when non-root host unit test cannot access /dev/dma_heap/system */
    if (geteuid() != 0 && (open_err == ENOENT || open_err == EACCES || open_err == EPERM)) {
        int fd = -1;
#ifdef SYS_memfd_create
        fd = (int)syscall(SYS_memfd_create, "dijun_npu_rprobe_io", 1u /* MFD_CLOEXEC */);
#endif
        if (fd < 0) return -errno;
        if (ftruncate(fd, (off_t)alloc_len) != 0) {
            int e = -errno;
            close(fd);
            return e;
        }
        return fd;
    }
    return open_err ? -open_err : -ENODEV;
}

static int connect_npu_daemon(const char *sock_path)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int run_infer_selftest_v2(int sfd, uint32_t nin, uint32_t nout, uint32_t perf_level)
{
    if (nin == 0u || nin > DIJUN_NPU_MAX_IN_TENSORS ||
        nout == 0u || nout > DIJUN_NPU_MAX_OUT_TENSORS) {
        return -EINVAL;
    }

    struct dijun_npu_load_req lreq;
    memset(&lreq, 0, sizeof(lreq));
    snprintf(lreq.model_rel_path, sizeof(lreq.model_rel_path),
             "%s/aiawb_lum.nb", DIJUN_NPU_AIAWB_MODEL_DIR);

    struct dijun_npu_hdr hdr;
    dijun_npu_hdr_init(&hdr, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_LOAD_MODEL,
                       101u, 0u, (uint32_t)sizeof(lreq), 0);
    if (dijun_npu_send_msg(sfd, &hdr, &lreq, NULL, 0u) != 0) return -EIO;

    struct dijun_npu_load_resp lresp;
    uint16_t nfds = 0u;
    if (dijun_npu_recv_msg(sfd, &hdr, &lresp, sizeof(lresp), NULL, &nfds) != 0 ||
        hdr.status != 0 || lresp.model_handle == 0u) {
        return hdr.status ? hdr.status : -EPROTO;
    }

    int send_fds[DIJUN_NPU_MAX_FDS];
    for (uint32_t i = 0; i < DIJUN_NPU_MAX_FDS; i++) send_fds[i] = -1;

    struct dijun_npu_infer_v2_req ireq;
    memset(&ireq, 0, sizeof(ireq));
    ireq.model_handle = lresp.model_handle;
    ireq.num_inputs = nin;
    ireq.num_outputs = nout;
    ireq.perf_level = perf_level;

    int alloc_err = 0;
    for (uint32_t i = 0; i < nin; i++) {
        send_fds[i] = npu_alloc_dmabuf_fd(4096u);
        if (send_fds[i] < 0) { alloc_err = send_fds[i]; break; }
        uint8_t *m = (uint8_t *)mmap(NULL, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, send_fds[i], 0);
        if (m != MAP_FAILED) {
            memset(m, (int)(0x40u + i), 4096u);
            munmap(m, 4096u);
        }
        ireq.inputs[i].offset = 0u;
        ireq.inputs[i].bytes = 1024u;
    }
    if (!alloc_err) {
        for (uint32_t j = 0; j < nout; j++) {
            send_fds[nin + j] = npu_alloc_dmabuf_fd(4096u);
            if (send_fds[nin + j] < 0) { alloc_err = send_fds[nin + j]; break; }
            ireq.outputs[j].offset = 0u;
            ireq.outputs[j].bytes = 256u;
        }
    }

    int irc = alloc_err;
    if (!alloc_err) {
        dijun_npu_hdr_init(&hdr, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_INFER_DMABUF,
                           102u, (uint16_t)(nin + nout), (uint32_t)sizeof(ireq), 0);
        irc = dijun_npu_send_msg(sfd, &hdr, &ireq, send_fds, (uint16_t)(nin + nout));
    }
    for (uint32_t i = 0; i < nin + nout; i++) {
        if (send_fds[i] >= 0) close(send_fds[i]);
    }
    if (irc != 0) return irc;

    struct dijun_npu_infer_v2_resp iresp;
    if (dijun_npu_recv_msg(sfd, &hdr, &iresp, sizeof(iresp), NULL, &nfds) != 0 ||
        hdr.status != 0) {
        return hdr.status ? hdr.status : -EIO;
    }

    struct dijun_npu_unload_req ureq = { .model_handle = lresp.model_handle, .reserved = 0u };
    struct dijun_npu_unload_resp uresp;
    dijun_npu_hdr_init(&hdr, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_UNLOAD_MODEL,
                       103u, 0u, (uint32_t)sizeof(ureq), 0);
    (void)dijun_npu_send_msg(sfd, &hdr, &ureq, NULL, 0u);
    (void)dijun_npu_recv_msg(sfd, &hdr, &uresp, sizeof(uresp), NULL, &nfds);

    fprintf(stdout,
            "infer_selftest=PASS handle=%u hw_target=0x%x in=%u out=%u out_bytes=%u "
            "zerocopy=%u backend_hw=%u voted_mhz=%u mmap_flags=0x%x latency_us=%u\n",
            lresp.model_handle, lresp.hw_target, iresp.inputs_bound, iresp.outputs_bound,
            iresp.out_bytes_written, iresp.zerocopy_mapped, iresp.backend_hw,
            iresp.voted_freq_mhz, iresp.mem_map_flags_used, iresp.latency_us);
    return 0;
}

int main(int argc, char **argv)
{
    const char *sock_path = DIJUN_NPU_SOCKET_PATH;
    const char *offline_root = NULL;
    const char *rcam_in = NULL;
    const char *rcam_out = NULL;
    int do_selftest = 0;
    uint32_t force_reprobe = 0u;
    uint32_t nin = 1u, nout = 1u, perf_level = DIJUN_NPU_PERF_MAX;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--offline-assets") == 0 && i + 1 < argc) {
            offline_root = argv[++i];
        } else if (strcmp(argv[i], "--gate-rcam") == 0 && i + 2 < argc) {
            rcam_in = argv[++i];
            rcam_out = argv[++i];
        } else if (strcmp(argv[i], "--infer-selftest") == 0) {
            do_selftest = 1;
        } else if (strcmp(argv[i], "--in-count") == 0 && i + 1 < argc) {
            nin = (uint32_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--out-count") == 0 && i + 1 < argc) {
            nout = (uint32_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--perf-level") == 0 && i + 1 < argc) {
            perf_level = (uint32_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--reprobe") == 0) {
            force_reprobe = 1u;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            fprintf(stdout,
                    "Usage: dijun_npu_RuntimeProbe [--socket PATH] [--offline-assets DIR] "
                    "[--gate-rcam IN OUT] [--infer-selftest] [--in-count 1..8] "
                    "[--out-count 1..8] [--perf-level 0..4] [--reprobe]\n");
            return 0;
        }
    }

    if (offline_root) {
        uint32_t yaml_ok = 0u, valid_cnt = 0u, total_bytes = 0u;
        int rc = dijun_npu_verify_aiawb_assets(offline_root, &yaml_ok, &valid_cnt, &total_bytes);
        fprintf(stdout,
                "offline_assets=%s yaml_valid=%u models_valid=%u/%u total_bytes=%u expected=%u\n",
                (rc == 0) ? "PASS" : "FAIL", yaml_ok, valid_cnt,
                DIJUN_NPU_AIAWB_MODEL_COUNT, total_bytes, DIJUN_NPU_AIAWB_EXPECTED_BYTES);
        return (rc == 0) ? 0 : 1;
    }

    int sfd = connect_npu_daemon(sock_path);
    if (sfd < 0) {
        fprintf(stdout, "daemon_online=0 err=%d aiawb_gate_allow=0\n", sfd);
        if (rcam_in && rcam_out) {
            int wrc = dijun_npu_write_gated_rcam_settings(rcam_in, rcam_out, 0);
            fprintf(stdout, "gate_rcam_fallback=1 enable_aiawb=0 write_rc=%d\n", wrc);
        }
        return 2;
    }

    struct dijun_npu_hdr hdr;
    uint16_t nfds = 0u;
    struct dijun_npu_probe_resp pr;
    memset(&pr, 0, sizeof(pr));

    if (rcam_in && rcam_out) {
        struct dijun_npu_gate_req greq;
        memset(&greq, 0, sizeof(greq));
        greq.force_reprobe = force_reprobe;
        snprintf(greq.rcam_in_path, sizeof(greq.rcam_in_path), "%s", rcam_in);
        snprintf(greq.rcam_out_path, sizeof(greq.rcam_out_path), "%s", rcam_out);

        dijun_npu_hdr_init(&hdr, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_EVAL_AIAWB_GATE,
                           1u, 0u, (uint32_t)sizeof(greq), 0);
        if (dijun_npu_send_msg(sfd, &hdr, &greq, NULL, 0u) != 0) {
            close(sfd);
            return 3;
        }
        struct dijun_npu_gate_resp gresp;
        if (dijun_npu_recv_msg(sfd, &hdr, &gresp, sizeof(gresp), NULL, &nfds) != 0) {
            close(sfd);
            return 3;
        }
        pr = gresp.probe;
        fprintf(stdout, "gate_rcam_updated=%u enable_aiawb=%u status=%d\n",
                gresp.file_updated, gresp.enable_aiawb_value, hdr.status);
    } else {
        dijun_npu_hdr_init(&hdr, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_PROBE_STATUS,
                           1u, 0u, (uint32_t)sizeof(force_reprobe), 0);
        if (dijun_npu_send_msg(sfd, &hdr, &force_reprobe, NULL, 0u) != 0 ||
            dijun_npu_recv_msg(sfd, &hdr, &pr, sizeof(pr), NULL, &nfds) != 0) {
            close(sfd);
            return 3;
        }
    }

    fprintf(stdout,
            "daemon_online=1\n"
            "ko_modules_ready=%u\n"
            "dev_open_mask=0x%x\n"
            "hpc_boot_status=%d\n"
            "npu_temp_mc=%d\n"
            "yaml_config_valid=%u\n"
            "models_valid_count=%u\n"
            "models_total_bytes=%u\n"
            "runtime_dl_ready=%u\n"
            "canary_passed=%u\n"
            "aiawb_gate_allow=%u\n"
            "hw_target_pid=0x%x\n"
            "abi_version=%u\n"
            "umd_abi_mode=%u\n"
            "rpmsg_retry_count=%u\n"
            "rpmsg_open_errno=%u\n"
            "mem_map_flags_selected=0x%x\n"
            "mem_map_flags_passed_mask=0x%x\n"
            "current_freq_mhz=%u\n"
            "max_freq_mhz=%u\n"
            "idle_grace_ms=%u\n"
            "hpc_wakelock_held=%u\n"
            "stage_bitmap=0x%x\n"
            "reason=%s\n",
            pr.ko_modules_ready, pr.dev_open_mask, pr.hpc_boot_status, pr.npu_temp_mc,
            pr.yaml_config_valid, pr.models_valid_count, pr.models_total_bytes,
            pr.runtime_dl_ready, pr.canary_passed, pr.aiawb_gate_allow,
            pr.hw_target_pid, pr.abi_version, pr.umd_abi_mode, pr.rpmsg_retry_count,
            pr.rpmsg_open_errno, pr.mem_map_flags_selected, pr.mem_map_flags_passed_mask,
            pr.current_freq_mhz, pr.max_freq_mhz, pr.idle_grace_ms,
            pr.hpc_wakelock_held, pr.stage_bitmap, pr.reason);

    int exit_rc = pr.aiawb_gate_allow ? 0 : 4;
    if (do_selftest) {
        int src = run_infer_selftest_v2(sfd, nin, nout, perf_level);
        if (src != 0) {
            fprintf(stdout, "infer_selftest=FAIL err=%d\n", src);
            exit_rc = 5;
        }
    }

    close(sfd);
    return exit_rc;
}
