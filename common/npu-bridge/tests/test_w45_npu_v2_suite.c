/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_w45_npu_v2_suite.c - Host Normal (-O2) + ASan/UBSan/LSan + TSan Gate Suite
 *
 * Task: W45-NPU-FULL-R3 (Round 3 Hotfix, 100% pure offline NO_LOCK)
 *
 * Verifies all Tier 2 XRING O1 NPU v2 + Round 2/3 Hotfix requirements:
 *   0. R2 Bug #1 & R3 Bug #3 Anti-Regression Assertions:
 *      - /dev/dma_heap/system + DMA_HEAP_IOCTL_ALLOC (0xc0184800) primary path
 *        with strict Linux dma-heap UAPI validation (len>=4096, fd==0 input,
 *        fd_flags==O_RDWR|O_CLOEXEC, heap_flags==0) and zero heap_fd leak
 *      - Non-root ENOENT fallback to memfd_create + ioctl failure zero-fd-leak
 *      - R3 Bug #3 anti-regression: ops->nbg_init / ops->nbg_destroy MUST NOT be
 *        called manually before Device_Get (calling nbg_linker_init(NULL, ...)
 *        triggers SIGSEGV @ [x19+0x30] and immediately fails the test); lifecycle
 *        is strictly managed by Device_Get / Device_Release!
 *   1. Fix 1 Ordering & dev_mask=0xf5 -> 0xf7:
 *      - /dev/hpc-cdev + ioctl(HDEV_BOOT=0x5800) executes STRICTLY BEFORE /dev/hpc-rpmsg
 *      - 10ms x 15 bounded backoff succeeds after simulated boot latency (3 ENODEV -> OK)
 *      - /dev/hpc-mdr is NEVER opened (mdr_open_calls == 0)
 *      - Exhausting 15 retries fails closed with aiawb_gate_allow=0 & mask=0xf5
 *   2. Fix 1b Single-open per-PID -EIO (-5) Guard:
 *      - Concurrent open count on /dev/hpc-rpmsg never exceeds 1; zero -EIO triggers
 *      - Force-reprobe while UMD holds /dev/hpc-rpmsg skips dup open (rpmsg_eio_hits == 0)
 *   3. Fix 2 Wrapper C ABI (38-sym) Primary + C++ (25-sym) Fallback + Canary Memory_Map:
 *      - Faithful libNPURuntime.so:0xf2e4 mock rejecting flags=0x0 & 0x1 ("need map mcu or npu")
 *      - Canary sweeps {0x1, 0x2, 0x3, 0x7}, selects 0x7, records passed_mask=0x0e
 *      - Per-flag crash injection (SIGABRT on 0x1) is isolated by sub-fork; still selects 0x7
 *      - Device_Get SIGABRT fault injection keeps parent alive, sets gate=0 & state file "0\n"
 *      - C++ 25-symbol fallback mode passes probe + load + multi-infer + unload cleanly
 *   4. Fix 3 Multi-Tensor 8in/8out SCM_RIGHTS + 1200 MHz OPP + 1000 ms Idle Grace:
 *      - Real dijun_npu_client C API over SOCK_SEQPACKET + SCM_RIGHTS (16 fds: 8in + 8out)
 *      - Verifies 4-byte little-endian Hz write to /dev/npu_freq_qos_min (177/538/855/1200 MHz)
 *      - Verifies Task_SetWorkFreq(1200, 1200), non-NULL c_patch_cfg in LaunchTask,
 *        all 8 inputs & 8 outputs mapped with 0x7 & unmapped (active_mapped_mems == 0)
 *      - Verifies legacy v1 1in/1out wire compatibility & deterministic multi-tensor SW fallback
 *      - Verifies REAL 1000 ms idle grace period: warm at t=50 ms (hpc_fd open == 1),
 *        then automatically zeroes freq (0 Hz + close qos_fd) and releases /dev/hpc-cdev
 *        (open_hpc_fds == 0, npu_sys_pm_wksrc = 0) after >= 1000 ms idle!
 *   5. Multi-thread TSan Concurrency + Zero FD Leak + --serve-only for live npu_v2_probe E2E
 * ============================================================================ */

#define _GNU_SOURCE
#define DIJUN_NPU_BRIDGE_EMBED 1

#include "../src/bridge/dijun_npu_bridge.c"
#include "../src/include/dijun_npu_client.h"

#include <dirent.h>
#include <stdatomic.h>
#include <sys/stat.h>

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        if (!(cond)) {                                                               \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,           \
                    ##__VA_ARGS__);                                                  \
            return 1;                                                                \
        }                                                                            \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void remove_tree(const char *path)
{
    DIR *d = opendir(path);
    if (!d) {
        (void)unlink(path);
        return;
    }
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sub[PATH_MAX];
        snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode)) remove_tree(sub);
        else (void)unlink(sub);
    }
    closedir(d);
    (void)rmdir(path);
}

static int create_memfd_test(size_t bytes, uint8_t fill)
{
    int fd = (int)syscall(SYS_memfd_create, "npu_test_buf", 1u /* MFD_CLOEXEC */);
    if (fd < 0) return -errno;
    if (ftruncate(fd, (off_t)bytes) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    uint8_t *p = (uint8_t *)mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED) {
        memset(p, fill, bytes);
        munmap(p, bytes);
    }
    return fd;
}

/* ============================================================================
 * Faithful XRING O1 Kernel + VIP9000 UMD Mock State (atomic for TSan cleanliness)
 * ============================================================================ */
struct mock_npu_hw_state {
    atomic_int hpc_cdev_open_cnt;
    atomic_int hpc_booted;
    atomic_int rpmsg_fail_before_ready;
    atomic_int rpmsg_attempts_after_boot;
    atomic_int rpmsg_open_before_boot_hits;
    atomic_int rpmsg_concurrent_open;
    atomic_int rpmsg_max_concurrent;
    atomic_int rpmsg_eio_hits;
    atomic_int mdr_open_calls;

    atomic_int qos_open_cnt;
    atomic_uint qos_last_written_hz;
    atomic_uint qos_max_written_hz;
    atomic_int qos_write_calls;

    atomic_int umd_active_mems;
    atomic_int umd_total_maps;
    atomic_int umd_total_unmaps;
    atomic_int umd_cache_start_calls;
    atomic_int umd_cache_end_calls;
    atomic_int umd_set_input_calls;
    atomic_int umd_set_output_calls;
    atomic_uint umd_set_input_mask;
    atomic_uint umd_set_output_mask;
    atomic_int umd_c_task_create_calls;
    atomic_int umd_cpp_task_create_calls;
    atomic_uint umd_task_last_min_mhz;
    atomic_uint umd_task_last_max_mhz;
    atomic_int umd_launch_calls;
    atomic_int umd_launch_null_patch_hits;
    atomic_int umd_sync_calls;
    atomic_uint umd_last_map_flags;

    atomic_int canary_abort_dev_get;
    atomic_int canary_abort_on_flag_0x1;
    atomic_int reject_all_mem_maps;
    atomic_int expect_c_wrapper_patch_nonnull;
};

/* Cross-fork shared memory telemetry so parent asserts exact canary child behavior */
struct mock_r2_shared_state {
    atomic_int dma_heap_open_calls;
    atomic_int dma_heap_open_cnt;
    atomic_int dma_heap_ioctl_calls;
    atomic_int dma_heap_bad_req_hits;
    atomic_int dma_heap_alloc_fail_mode;
    atomic_int dma_heap_enoent_mode;
    atomic_int require_dmabuf_magic;

    atomic_int dev_get_calls;
    atomic_int dev_release_calls;
    atomic_int manual_nbg_init_calls;
    atomic_int manual_nbg_init_before_dev;
    atomic_int manual_nbg_init_null_cfg;
    atomic_int manual_nbg_destroy_calls;
};

static struct mock_npu_hw_state g_hw;
static struct mock_r2_shared_state *g_r2 = NULL;

static int mock_r2_init_shared(void)
{
    if (g_r2) return 0;
    void *p = mmap(NULL, sizeof(*g_r2), PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return -1;
    g_r2 = (struct mock_r2_shared_state *)p;
    return 0;
}

static void mock_r2_fini_shared(void)
{
    if (g_r2) {
        munmap(g_r2, sizeof(*g_r2));
        g_r2 = NULL;
    }
}

static void mock_r2_reset(void)
{
    if (!g_r2) return;
    atomic_store(&g_r2->dma_heap_open_calls, 0);
    atomic_store(&g_r2->dma_heap_open_cnt, 0);
    atomic_store(&g_r2->dma_heap_ioctl_calls, 0);
    atomic_store(&g_r2->dma_heap_bad_req_hits, 0);
    atomic_store(&g_r2->dma_heap_alloc_fail_mode, 0);
    atomic_store(&g_r2->dma_heap_enoent_mode, 0);
    atomic_store(&g_r2->require_dmabuf_magic, 0);
    atomic_store(&g_r2->dev_get_calls, 0);
    atomic_store(&g_r2->dev_release_calls, 0);
    atomic_store(&g_r2->manual_nbg_init_calls, 0);
    atomic_store(&g_r2->manual_nbg_init_before_dev, 0);
    atomic_store(&g_r2->manual_nbg_init_null_cfg, 0);
    atomic_store(&g_r2->manual_nbg_destroy_calls, 0);
}

static void mock_hw_reset(void)
{
    atomic_store(&g_hw.hpc_cdev_open_cnt, 0);
    atomic_store(&g_hw.hpc_booted, 0);
    atomic_store(&g_hw.rpmsg_fail_before_ready, 0);
    atomic_store(&g_hw.rpmsg_attempts_after_boot, 0);
    atomic_store(&g_hw.rpmsg_open_before_boot_hits, 0);
    atomic_store(&g_hw.rpmsg_concurrent_open, 0);
    atomic_store(&g_hw.rpmsg_max_concurrent, 0);
    atomic_store(&g_hw.rpmsg_eio_hits, 0);
    atomic_store(&g_hw.mdr_open_calls, 0);

    atomic_store(&g_hw.qos_open_cnt, 0);
    atomic_store(&g_hw.qos_last_written_hz, 0u);
    atomic_store(&g_hw.qos_max_written_hz, 0u);
    atomic_store(&g_hw.qos_write_calls, 0);

    atomic_store(&g_hw.umd_active_mems, 0);
    atomic_store(&g_hw.umd_total_maps, 0);
    atomic_store(&g_hw.umd_total_unmaps, 0);
    atomic_store(&g_hw.umd_cache_start_calls, 0);
    atomic_store(&g_hw.umd_cache_end_calls, 0);
    atomic_store(&g_hw.umd_set_input_calls, 0);
    atomic_store(&g_hw.umd_set_output_calls, 0);
    atomic_store(&g_hw.umd_set_input_mask, 0u);
    atomic_store(&g_hw.umd_set_output_mask, 0u);
    atomic_store(&g_hw.umd_c_task_create_calls, 0);
    atomic_store(&g_hw.umd_cpp_task_create_calls, 0);
    atomic_store(&g_hw.umd_task_last_min_mhz, 0u);
    atomic_store(&g_hw.umd_task_last_max_mhz, 0u);
    atomic_store(&g_hw.umd_launch_calls, 0);
    atomic_store(&g_hw.umd_launch_null_patch_hits, 0);
    atomic_store(&g_hw.umd_sync_calls, 0);
    atomic_store(&g_hw.umd_last_map_flags, 0u);

    atomic_store(&g_hw.canary_abort_dev_get, 0);
    atomic_store(&g_hw.canary_abort_on_flag_0x1, 0);
    atomic_store(&g_hw.reject_all_mem_maps, 0);
    atomic_store(&g_hw.expect_c_wrapper_patch_nonnull, 1);
    mock_r2_reset();
}

/* Synthetic fake fd tags in [600..609] so mock syscalls never clash with real fds */
#define MOCK_FD_HPC_CDEV  600
#define MOCK_FD_HPC_RPMSG 601
#define MOCK_FD_FREQ_QOS  602
#define MOCK_FD_OTHER_DEV 603
#define MOCK_FD_DMA_HEAP  604

static int mock_sys_open(const char *path, int flags, ...)
{
    (void)flags;
    if (strcmp(path, DIJUN_DMA_HEAP_SYSTEM_PATH) == 0) {
        if (g_r2 && atomic_load(&g_r2->dma_heap_enoent_mode)) {
            errno = ENOENT;
            return -1;
        }
        if (g_r2) {
            atomic_fetch_add(&g_r2->dma_heap_open_calls, 1);
            atomic_fetch_add(&g_r2->dma_heap_open_cnt, 1);
        }
        return MOCK_FD_DMA_HEAP;
    }
    if (strcmp(path, "/dev/hpc-mdr") == 0) {
        atomic_fetch_add(&g_hw.mdr_open_calls, 1);
        errno = ENOENT;
        return -1;
    }
    if (strcmp(path, "/dev/hpc-cdev") == 0) {
        atomic_fetch_add(&g_hw.hpc_cdev_open_cnt, 1);
        return MOCK_FD_HPC_CDEV;
    }
    if (strcmp(path, "/dev/hpc-rpmsg") == 0) {
        if (!atomic_load(&g_hw.hpc_booted)) {
            atomic_fetch_add(&g_hw.rpmsg_open_before_boot_hits, 1);
            errno = ENODEV;
            return -1;
        }
        /* hpc_rpmsg.ko hrpdev_open:0x1554 returns -EIO (-5) on duplicate same-PID open */
        int cur = atomic_fetch_add(&g_hw.rpmsg_concurrent_open, 1) + 1;
        int prev_max = atomic_load(&g_hw.rpmsg_max_concurrent);
        if (cur > prev_max) atomic_store(&g_hw.rpmsg_max_concurrent, cur);
        if (cur > 1) {
            atomic_fetch_sub(&g_hw.rpmsg_concurrent_open, 1);
            atomic_fetch_add(&g_hw.rpmsg_eio_hits, 1);
            errno = EIO;
            return -1;
        }
        int att = atomic_fetch_add(&g_hw.rpmsg_attempts_after_boot, 1);
        if (att < atomic_load(&g_hw.rpmsg_fail_before_ready)) {
            atomic_fetch_sub(&g_hw.rpmsg_concurrent_open, 1);
            errno = ENODEV;
            return -1;
        }
        return MOCK_FD_HPC_RPMSG;
    }
    if (strcmp(path, "/dev/npu_freq_qos_min") == 0) {
        atomic_fetch_add(&g_hw.qos_open_cnt, 1);
        return MOCK_FD_FREQ_QOS;
    }
    if (strncmp(path, "/dev/", 5) == 0) {
        return MOCK_FD_OTHER_DEV;
    }
    return open(path, O_RDONLY | O_CLOEXEC);
}

static int mock_sys_ioctl(int fd, unsigned long req, void *arg)
{
    if (fd == MOCK_FD_DMA_HEAP) {
        if (req != (unsigned long)DIJUN_DMA_HEAP_IOCTL_ALLOC || !arg) {
            if (g_r2) atomic_fetch_add(&g_r2->dma_heap_bad_req_hits, 1);
            errno = EINVAL;
            return -1;
        }
        struct dijun_dma_heap_allocation_data *ad =
            (struct dijun_dma_heap_allocation_data *)arg;
        /* Enforce real Linux drivers/dma-buf/dma-heap.c contract:
         * input fd MUST be 0, len >= 4096, fd_flags == O_RDWR|O_CLOEXEC, heap_flags == 0 */
        if (ad->len < 4096u || ad->fd != 0u ||
            ad->fd_flags != (uint32_t)(O_RDWR | O_CLOEXEC) || ad->heap_flags != 0u) {
            if (g_r2) atomic_fetch_add(&g_r2->dma_heap_bad_req_hits, 1);
            errno = EINVAL;
            return -1;
        }
        if (g_r2) atomic_fetch_add(&g_r2->dma_heap_ioctl_calls, 1);
        if (g_r2 && atomic_load(&g_r2->dma_heap_alloc_fail_mode)) {
            errno = ENOMEM;
            return -1;
        }
        int dmabuf_fd = create_memfd_test((size_t)ad->len, 0xA5u);
        if (dmabuf_fd < 0) {
            errno = ENOMEM;
            return -1;
        }
        static const char tag[9] = "DMABUFOK";
        ssize_t wr = pwrite(dmabuf_fd, tag, 8u, 0);
        if (wr != 8) {
            close(dmabuf_fd);
            errno = EIO;
            return -1;
        }
        ad->fd = (uint32_t)dmabuf_fd;
        return 0;
    }
    if (fd == MOCK_FD_HPC_CDEV) {
        if (req == DIJUN_HPC_IOCTL_QUERY_BOOT_STATUS) {
            return atomic_load(&g_hw.hpc_booted);
        }
        if (req == DIJUN_HPC_IOCTL_BOOT) {
            atomic_store(&g_hw.hpc_booted, 1);
            return 0;
        }
        if (req == DIJUN_HPC_IOCTL_QUERY_TEMP && arg) {
            struct dijun_hpc_tsens_info *ti = (struct dijun_hpc_tsens_info *)arg;
            ti->temp = 36500;
            return 0;
        }
    }
    return 0;
}

static ssize_t mock_sys_write(int fd, const void *buf, size_t count)
{
    if (fd == MOCK_FD_FREQ_QOS) {
        if (count != 4u || !buf) {
            errno = EINVAL;
            return -1;
        }
        uint32_t hz = 0u;
        memcpy(&hz, buf, sizeof(hz));
        atomic_store(&g_hw.qos_last_written_hz, hz);
        uint32_t prev_max = atomic_load(&g_hw.qos_max_written_hz);
        if (hz > prev_max) atomic_store(&g_hw.qos_max_written_hz, hz);
        atomic_fetch_add(&g_hw.qos_write_calls, 1);
        return 4;
    }
    return write(fd, buf, count);
}

static int mock_sys_close(int fd)
{
    if (fd == MOCK_FD_HPC_CDEV) {
        int rem = atomic_fetch_sub(&g_hw.hpc_cdev_open_cnt, 1) - 1;
        if (rem <= 0) {
            /* Dropping last /dev/hpc-cdev powers down npu_subsys in xring-hpc.ko */
            atomic_store(&g_hw.hpc_booted, 0);
            atomic_store(&g_hw.rpmsg_attempts_after_boot, 0);
        }
        return 0;
    }
    if (fd == MOCK_FD_HPC_RPMSG) {
        atomic_fetch_sub(&g_hw.rpmsg_concurrent_open, 1);
        return 0;
    }
    if (fd == MOCK_FD_FREQ_QOS) {
        atomic_fetch_sub(&g_hw.qos_open_cnt, 1);
        return 0;
    }
    if (fd == MOCK_FD_DMA_HEAP) {
        if (g_r2) atomic_fetch_sub(&g_r2->dma_heap_open_cnt, 1);
        return 0;
    }
    if (fd == MOCK_FD_OTHER_DEV) return 0;
    return close(fd);
}

/* ---- Faithful Mock VIP9000 UMD (both Wrapper C ABI & C++ fallback) ---- */
static int mock_umd_dev_get(void **out_dev, uint32_t id, void *dev_cfg)
{
    (void)id;
    if (!out_dev || !dev_cfg) return 1;
    /* Simulate libNPURuntime holding /dev/hpc-rpmsg open while Device is alive */
    int cur = atomic_fetch_add(&g_hw.rpmsg_concurrent_open, 1) + 1;
    int prev_max = atomic_load(&g_hw.rpmsg_max_concurrent);
    if (cur > prev_max) atomic_store(&g_hw.rpmsg_max_concurrent, cur);
    if (cur > 1) {
        atomic_fetch_sub(&g_hw.rpmsg_concurrent_open, 1);
        atomic_fetch_add(&g_hw.rpmsg_eio_hits, 1);
        return 5;
    }
    if (g_r2) atomic_fetch_add(&g_r2->dev_get_calls, 1);
    *out_dev = (void *)(uintptr_t)0xCAFE0001u;
    return 0;
}

static int mock_umd_dev_release(void *dev)
{
    if (!dev) return 1;
    if (g_r2) atomic_fetch_add(&g_r2->dev_release_calls, 1);
    atomic_fetch_sub(&g_hw.rpmsg_concurrent_open, 1);
    return 0;
}

static int mock_umd_mem_map(void *dev, int fd, void *va, size_t size,
                            uint32_t flags, void **out_mem)
{
    (void)va;
    if (!dev || fd < 0 || size == 0u || !out_mem) return 5;
    if (atomic_load(&g_hw.reject_all_mem_maps)) return 5;
    /* Faithful libNPURuntime.so:0xf2e4 check: tst w4, #0x6; b.eq "need map mcu or npu" */
    if ((flags & 0x6u) == 0u) return 5;
    /* Faithful hpc_mem.ko::hpc_dma_buf_fill check during canary: require genuine
     * DMA_HEAP_IOCTL_ALLOC (0xc0184800) fd & verify heap_fd was already closed! */
    if (g_r2 && atomic_load(&g_r2->require_dmabuf_magic)) {
        if (atomic_load(&g_r2->dma_heap_ioctl_calls) <= 0 ||
            atomic_load(&g_r2->dma_heap_open_cnt) != 0) {
            return 5;
        }
        char magic[8] = {0};
        if (pread(fd, magic, sizeof(magic), 0) != (ssize_t)sizeof(magic) ||
            memcmp(magic, "DMABUFOK", sizeof(magic)) != 0) {
            return 5;
        }
    }
    atomic_store(&g_hw.umd_last_map_flags, flags);
    atomic_fetch_add(&g_hw.umd_active_mems, 1);
    atomic_fetch_add(&g_hw.umd_total_maps, 1);
    *out_mem = malloc(16u);
    if (!*out_mem) return 5;
    return 0;
}

static int mock_umd_mem_unmap(void *mem)
{
    if (!mem) return 1;
    free(mem);
    atomic_fetch_sub(&g_hw.umd_active_mems, 1);
    atomic_fetch_add(&g_hw.umd_total_unmaps, 1);
    return 0;
}

static int mock_umd_cache_start(void *mem)
{
    if (!mem) return 1;
    atomic_fetch_add(&g_hw.umd_cache_start_calls, 1);
    return 0;
}

static int mock_umd_cache_end(void *mem)
{
    if (!mem) return 1;
    atomic_fetch_add(&g_hw.umd_cache_end_calls, 1);
    return 0;
}

static int mock_umd_net_create(void *dev, void *nbg, uint32_t sz, void *cfg, void **out_net)
{
    if (!dev || !nbg || sz < 64u || !cfg || !out_net) return 1;
    *out_net = (void *)(uintptr_t)0xCAFE0002u;
    return 0;
}

static int mock_umd_net_destroy(void *net) { return net ? 0 : 1; }
static uint32_t mock_umd_net_in_cnt(void *net) { return net ? 8u : 0u; }
static uint32_t mock_umd_net_out_cnt(void *net) { return net ? 8u : 0u; }

static int mock_umd_net_set_in(void *net, uint32_t idx, void *mem, uint32_t off, uint32_t sz)
{
    (void)off; (void)sz;
    if (!net || !mem || idx >= 8u) return 1;
    atomic_fetch_add(&g_hw.umd_set_input_calls, 1);
    atomic_fetch_or(&g_hw.umd_set_input_mask, (1u << idx));
    return 0;
}

static int mock_umd_net_set_out(void *net, uint32_t idx, void *mem, uint32_t off, uint32_t sz)
{
    (void)off; (void)sz;
    if (!net || !mem || idx >= 8u) return 1;
    atomic_fetch_add(&g_hw.umd_set_output_calls, 1);
    atomic_fetch_or(&g_hw.umd_set_output_mask, (1u << idx));
    return 0;
}

static int mock_umd_net_prepare(void *net) { return net ? 0 : 1; }

static int mock_umd_c_task_create(void **nets, int count, void **out_task)
{
    if (!nets || count < 1 || !out_task) return 1;
    atomic_fetch_add(&g_hw.umd_c_task_create_calls, 1);
    *out_task = (void *)(uintptr_t)0xCAFE0003u;
    return 0;
}

static int mock_umd_cpp_task_create(struct dijun_libcxx_ptr_vec *vec, void **out_task)
{
    if (!vec || !vec->begin || vec->end <= vec->begin || !out_task) return 1;
    atomic_fetch_add(&g_hw.umd_cpp_task_create_calls, 1);
    *out_task = (void *)(uintptr_t)0xCAFE0003u;
    return 0;
}

static int mock_umd_task_destroy(void *task) { return task ? 0 : 1; }

static int mock_umd_task_set_freq(void *task, uint32_t min_mhz, uint32_t max_mhz)
{
    if (!task) return 1;
    atomic_store(&g_hw.umd_task_last_min_mhz, min_mhz);
    atomic_store(&g_hw.umd_task_last_max_mhz, max_mhz);
    return 0;
}

static int mock_umd_stream_create(void *dev, void **out_stream, void *cfg)
{
    if (!dev || !out_stream || !cfg) return 1;
    *out_stream = (void *)(uintptr_t)0xCAFE0004u;
    return 0;
}

static int mock_umd_stream_destroy(void *stream) { return stream ? 0 : 1; }

static int mock_umd_stream_launch(void *stream, void *task, void *patch_cfg)
{
    if (!stream || !task) return 1;
    if (atomic_load(&g_hw.expect_c_wrapper_patch_nonnull) && patch_cfg == NULL) {
        atomic_fetch_add(&g_hw.umd_launch_null_patch_hits, 1);
        return 1;
    }
    atomic_fetch_add(&g_hw.umd_launch_calls, 1);
    return 0;
}

static int mock_umd_stream_sync(void *stream)
{
    if (!stream) return 1;
    atomic_fetch_add(&g_hw.umd_sync_calls, 1);
    return 0;
}

/* R3 Bug #3 anti-regression trap: libNBGlinker.so::0x8014 -> 0x16e70 -> 0x16f9c
 * dereferences [x0 + 0x30] (const struct nbg_hw_cfg *). Device::Get manages it;
 * calling ops->nbg_init manually before dev_get (especially with hw_cfg == NULL)
 * MUST fail immediately! */
static int mock_nbg_linker_init(const void *hw_cfg, uint32_t mode, size_t prealloc_size)
{
    (void)mode;
    (void)prealloc_size;
    if (g_r2) {
        atomic_fetch_add(&g_r2->manual_nbg_init_calls, 1);
        if (atomic_load(&g_r2->dev_get_calls) == 0) {
            atomic_fetch_add(&g_r2->manual_nbg_init_before_dev, 1);
        }
        if (hw_cfg == NULL) {
            atomic_fetch_add(&g_r2->manual_nbg_init_null_cfg, 1);
            /* Mirror real libNBGlinker.so::0x16f9c SEGV_MAPERR @ 0x30 */
            signal(SIGSEGV, SIG_DFL);
            syscall(SYS_kill, getpid(), SIGSEGV);
            return -EFAULT;
        }
    }
    return -EINVAL;
}

static int mock_nbg_linker_destroy(void)
{
    if (g_r2) atomic_fetch_add(&g_r2->manual_nbg_destroy_calls, 1);
    return -EINVAL;
}

static void mock_r3_null_nbg_regression_hook(void)
{
    (void)mock_nbg_linker_init(NULL, 0u, 0u);
}

static void mock_canary_child_hook(void)
{
    if (atomic_load(&g_hw.canary_abort_dev_get)) {
        syscall(SYS_kill, getpid(), SIGABRT);
    }
}

static void mock_canary_flag_hook(uint32_t flag)
{
    if (flag == 0x1u && atomic_load(&g_hw.canary_abort_on_flag_0x1)) {
        syscall(SYS_kill, getpid(), SIGABRT);
    }
}

static void fill_mock_ops(struct dijun_npu_hw_ops *ops, const char *npu_root,
                          const char *proc_mods, uint32_t abi_mode, uint32_t idle_ms)
{
    memset(ops, 0, sizeof(*ops));
    ops->sys.open_fn = mock_sys_open;
    ops->sys.ioctl_fn = mock_sys_ioctl;
    ops->sys.write_fn = mock_sys_write;
    ops->sys.close_fn = mock_sys_close;
    ops->npu_etc_root = npu_root;
    ops->proc_modules_path = proc_mods;
    ops->abi_mode = abi_mode;
    ops->rpmsg_retry_max = DIJUN_NPU_RPMSG_RETRY_MAX;
    ops->rpmsg_retry_delay_us = 10000u; /* real 10 ms backoff */
    ops->idle_grace_ms = idle_ms;

    ops->dev_get = mock_umd_dev_get;
    ops->dev_release = mock_umd_dev_release;
    ops->mem_map = mock_umd_mem_map;
    ops->mem_unmap = mock_umd_mem_unmap;
    ops->mem_cache_start = mock_umd_cache_start;
    ops->mem_cache_end = mock_umd_cache_end;
    ops->net_create = mock_umd_net_create;
    ops->net_destroy = mock_umd_net_destroy;
    ops->net_get_in_cnt = mock_umd_net_in_cnt;
    ops->net_get_out_cnt = mock_umd_net_out_cnt;
    ops->net_set_input = mock_umd_net_set_in;
    ops->net_set_output = mock_umd_net_set_out;
    ops->net_prepare = mock_umd_net_prepare;
    if (abi_mode == DIJUN_NPU_ABI_WRAPPER_C) {
        ops->c_task_create = mock_umd_c_task_create;
    } else {
        ops->task_create = mock_umd_cpp_task_create;
    }
    ops->task_destroy = mock_umd_task_destroy;
    ops->task_set_work_freq = mock_umd_task_set_freq;
    ops->stream_create = mock_umd_stream_create;
    ops->stream_destroy = mock_umd_stream_destroy;
    ops->stream_launch = mock_umd_stream_launch;
    ops->stream_sync = mock_umd_stream_sync;
    ops->nbg_init = mock_nbg_linker_init;
    ops->nbg_destroy = mock_nbg_linker_destroy;
    ops->canary_child_hook = mock_canary_child_hook;
    ops->canary_flag_hook = mock_canary_flag_hook;
}

static void *bridge_thread_fn(void *arg)
{
    (void)dijun_npu_bridge_run_loop((int)(intptr_t)arg);
    return NULL;
}

struct stress_worker_arg {
    const char *sock_path;
    int         worker_id;
    int         iters;
    atomic_int *failures;
};

static void *stress_worker_fn(void *arg)
{
    struct stress_worker_arg *wa = (struct stress_worker_arg *)arg;
    dijun_npu_client_t *cli = NULL;
    if (dijun_npu_client_open(wa->sock_path, &cli) != 0 || !cli) {
        atomic_fetch_add(wa->failures, 1);
        return NULL;
    }

    for (int it = 0; it < wa->iters; it++) {
        struct dijun_npu_probe_resp pr;
        if (dijun_npu_client_probe(cli, 0u, &pr) != 0 || pr.dev_open_mask != 0xf7u) {
            atomic_fetch_add(wa->failures, 1);
            break;
        }

        struct dijun_npu_load_resp lr;
        if (dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) != 0 ||
            lr.model_handle == 0u) {
            atomic_fetch_add(wa->failures, 1);
            break;
        }

        int in_fds[4], out_fds[4];
        struct dijun_npu_tensor_desc idesc[4], odesc[4];
        int ok_alloc = 1;
        for (int k = 0; k < 4; k++) {
            in_fds[k] = create_memfd_test(4096u, (uint8_t)(0x10 + wa->worker_id + k));
            out_fds[k] = create_memfd_test(4096u, 0u);
            if (in_fds[k] < 0 || out_fds[k] < 0) ok_alloc = 0;
            idesc[k].offset = 0u; idesc[k].bytes = 512u;
            odesc[k].offset = 0u; odesc[k].bytes = 256u;
        }

        struct dijun_npu_infer_v2_resp ir;
        uint32_t pl = (uint32_t)((it % 4) + 1); /* cycle 177/538/855/1200 MHz */
        int irc = ok_alloc ? dijun_npu_client_infer_multi_dmabuf(
                                 cli, lr.model_handle,
                                 in_fds, idesc, 4u, out_fds, odesc, 4u, pl, 0u, &ir)
                           : -ENOMEM;

        for (int k = 0; k < 4; k++) {
            if (in_fds[k] >= 0) close(in_fds[k]);
            if (out_fds[k] >= 0) close(out_fds[k]);
        }

        int urc = dijun_npu_client_unload(cli, lr.model_handle);
        if (irc != 0 || urc != 0 || ir.inputs_bound != 4u || ir.outputs_bound != 4u ||
            ir.backend_hw != 1u || ir.mem_map_flags_used != 0x7u) {
            atomic_fetch_add(wa->failures, 1);
            break;
        }
    }

    dijun_npu_client_close(cli);
    return NULL;
}

static void serve_sig_stop(int sig)
{
    (void)sig;
    dijun_npu_bridge_request_stop();
}

static int run_serve_only(const char *npu_etc_root, const char *sock_path, const char *ready_file)
{
    char tmpl[] = "/tmp/w45_npu_srv_XXXXXX";
    char *root = mkdtemp(tmpl);
    if (!root) return 2;

    char proc_mods[256], gate_state[256];
    snprintf(proc_mods, sizeof(proc_mods), "%s/proc_modules", root);
    snprintf(gate_state, sizeof(gate_state), "%s/npu_aiawb_gate.state", root);
    int mfd = open(proc_mods, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (mfd >= 0) {
        const char *txt = "xring_hpc 119128 0\nhpc_cdev 26560 0\nhpc_rpmsg 49928 0\nxring_ocm 48840 0\n";
        ssize_t wr = write(mfd, txt, strlen(txt));
        (void)wr;
        close(mfd);
    }
    setenv("DIJUN_NPU_GATE_STATE_PATH", gate_state, 1);

    if (mock_r2_init_shared() != 0) {
        remove_tree(root);
        return 2;
    }
    mock_hw_reset();
    atomic_store(&g_hw.rpmsg_fail_before_ready, 2);
    struct dijun_npu_hw_ops ops;
    fill_mock_ops(&ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, 1000u);
    dijun_npu_bridge_set_hw_ops(&ops);

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, serve_sig_stop);
    signal(SIGINT, serve_sig_stop);

    int lfd = dijun_npu_bridge_create_listener(sock_path);
    if (lfd < 0) {
        remove_tree(root);
        return 3;
    }

    pthread_t th;
    if (pthread_create(&th, NULL, bridge_thread_fn, (void *)(intptr_t)lfd) != 0) {
        close(lfd);
        remove_tree(root);
        return 4;
    }
    /* Wait briefly for startup probe to finish */
    npu_sleep_us(120000u);

    int rfd = open(ready_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (rfd >= 0) {
        ssize_t wr = write(rfd, "READY\n", 6u);
        (void)wr;
        close(rfd);
    }

    pthread_join(th, NULL);
    close(lfd);
    (void)unlink(sock_path);
    dijun_npu_bridge_shutdown();

    int inv_ok = (atomic_load(&g_hw.mdr_open_calls) == 0 &&
                  atomic_load(&g_hw.rpmsg_open_before_boot_hits) == 0 &&
                  atomic_load(&g_hw.rpmsg_eio_hits) == 0 &&
                  atomic_load(&g_hw.umd_active_mems) == 0 &&
                  atomic_load(&g_hw.hpc_cdev_open_cnt) == 0 &&
                  atomic_load(&g_hw.qos_open_cnt) == 0 &&
                  atomic_load(&g_r2->dma_heap_ioctl_calls) >= 1 &&
                  atomic_load(&g_r2->dma_heap_bad_req_hits) == 0 &&
                  atomic_load(&g_r2->dma_heap_open_cnt) == 0 &&
                  atomic_load(&g_r2->dev_get_calls) >= 1 &&
                  atomic_load(&g_r2->dev_release_calls) == atomic_load(&g_r2->dev_get_calls) &&
                  atomic_load(&g_r2->manual_nbg_init_calls) == 0 &&
                  atomic_load(&g_r2->manual_nbg_init_before_dev) == 0 &&
                  atomic_load(&g_r2->manual_nbg_init_null_cfg) == 0 &&
                  atomic_load(&g_r2->manual_nbg_destroy_calls) == 0);
    fprintf(stdout,
            "serve_only_summary: ok=%d mdr_calls=%d preboot_rpmsg=%d eio=%d active_mems=%d "
            "hpc_fds=%d qos_fds=%d dma_heap_ioctls=%d dma_heap_open=%d "
            "dev_get=%d dev_rel=%d manual_nbg_init=%d manual_nbg_null=%d manual_nbg_destroy=%d\n",
            inv_ok, atomic_load(&g_hw.mdr_open_calls),
            atomic_load(&g_hw.rpmsg_open_before_boot_hits),
            atomic_load(&g_hw.rpmsg_eio_hits),
            atomic_load(&g_hw.umd_active_mems),
            atomic_load(&g_hw.hpc_cdev_open_cnt),
            atomic_load(&g_hw.qos_open_cnt),
            atomic_load(&g_r2->dma_heap_ioctl_calls),
            atomic_load(&g_r2->dma_heap_open_cnt),
            atomic_load(&g_r2->dev_get_calls),
            atomic_load(&g_r2->dev_release_calls),
            atomic_load(&g_r2->manual_nbg_init_calls),
            atomic_load(&g_r2->manual_nbg_init_null_cfg),
            atomic_load(&g_r2->manual_nbg_destroy_calls));
    mock_r2_fini_shared();
    remove_tree(root);
    return inv_ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc >= 5 && strcmp(argv[1], "--serve-only") == 0) {
        return run_serve_only(argv[2], argv[3], argv[4]);
    }
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <extracted_vendor_etc_npu_dir>\n", argv[0]);
        return 2;
    }
    const char *npu_etc_root = argv[1];

    int fd_start = count_open_fds();
    CHECK(fd_start >= 0, "count_open_fds failed");
    CHECK(mock_r2_init_shared() == 0, "mock_r2_init_shared failed");

    char tmpl[] = "/tmp/w45_npu_suite_XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp failed");

    char sock_path[256], gate_state[256], proc_mods[256], rcam_in[256], rcam_out[256];
    snprintf(sock_path, sizeof(sock_path), "%s/npu.v1", root);
    snprintf(gate_state, sizeof(gate_state), "%s/npu_aiawb_gate.state", root);
    snprintf(proc_mods, sizeof(proc_mods), "%s/proc_modules", root);
    snprintf(rcam_in, sizeof(rcam_in), "%s/RCamControlSettings.in", root);
    snprintf(rcam_out, sizeof(rcam_out), "%s/RCamControlSettings.out", root);

    int mfd = open(proc_mods, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(mfd >= 0, "create proc_modules");
    const char *mods_txt = "xring_hpc 119128 0\nhpc_cdev 26560 0\nhpc_rpmsg 49928 0\nxring_ocm 48840 0\n";
    CHECK(write(mfd, mods_txt, strlen(mods_txt)) == (ssize_t)strlen(mods_txt), "write proc_modules");
    close(mfd);

    int rfd = open(rcam_in, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(rfd >= 0, "create rcam_in");
    const char *rcam_txt = "# RCam\nenabaleAIAwb=0\notherKey=1\n";
    CHECK(write(rfd, rcam_txt, strlen(rcam_txt)) == (ssize_t)strlen(rcam_txt), "write rcam_in");
    close(rfd);

    setenv("DIJUN_NPU_GATE_STATE_PATH", gate_state, 1);

    /* ========================================================================
     * TEST 1: Fix 1 Ordering (HDEV_BOOT -> 10ms x 15 hpc-rpmsg backoff),
     *         zero /dev/hpc-mdr probe, dev_mask=0xf7, Fix 2 Wrapper C ABI &
     *         isolated Memory_Map Canary {0x1,0x2,0x3,0x7} + 0x1 crash isolation
     * ======================================================================== */
    mock_hw_reset();
    atomic_store(&g_r2->require_dmabuf_magic, 1); /* Enforce DMA_HEAP_IOCTL_ALLOC in canary! */
    atomic_store(&g_hw.rpmsg_fail_before_ready, 3); /* 3 ENODEV retries x 10 ms -> pass on 4th */
    atomic_store(&g_hw.canary_abort_on_flag_0x1, 1); /* 0x1 crashes sub-fork; 0x7 still found! */

    struct dijun_npu_hw_ops ops;
    fill_mock_ops(&ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, 1000u);
    dijun_npu_bridge_set_hw_ops(&ops);

    int lfd = dijun_npu_bridge_create_listener(sock_path);
    CHECK(lfd >= 0, "create listener failed");
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, bridge_thread_fn, (void *)(intptr_t)lfd) == 0, "spawn bridge");
    npu_sleep_us(200000u); /* allow 3x10ms retry + canary */

    /* Immediately after cold probe, /dev/hpc-cdev MUST be closed (npu_sys_pm_wksrc = 0) */
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0,
          "cold probe leaked /dev/hpc-cdev (cnt=%d)", atomic_load(&g_hw.hpc_cdev_open_cnt));
    CHECK(atomic_load(&g_hw.mdr_open_calls) == 0,
          "/dev/hpc-mdr MUST NOT be probed (calls=%d)", atomic_load(&g_hw.mdr_open_calls));
    CHECK(atomic_load(&g_hw.rpmsg_open_before_boot_hits) == 0,
          "/dev/hpc-rpmsg opened BEFORE HDEV_BOOT!");
    CHECK(atomic_load(&g_hw.rpmsg_eio_hits) == 0,
          "same-PID -EIO hit during probe!");
    CHECK(atomic_load(&g_hw.rpmsg_max_concurrent) <= 1,
          "concurrent /dev/hpc-rpmsg opens > 1!");

    dijun_npu_client_t *cli = NULL;
    CHECK(dijun_npu_client_open(sock_path, &cli) == 0 && cli != NULL, "client open");
    CHECK(dijun_npu_client_ping(cli) == 0, "client ping");

    struct dijun_npu_probe_resp pr;
    CHECK(dijun_npu_client_probe(cli, 0u, &pr) == 0, "client probe");
    CHECK(pr.dev_open_mask == 0xf7u, "expected dev_open_mask=0xf7, got 0x%x", pr.dev_open_mask);
    CHECK(pr.hpc_boot_status == 1, "expected boot=1, got %d", pr.hpc_boot_status);
    CHECK(pr.rpmsg_retry_count == 3u, "expected rpmsg_retry_count=3, got %u", pr.rpmsg_retry_count);
    CHECK(pr.rpmsg_open_errno == 0u, "expected rpmsg_open_errno=0, got %u", pr.rpmsg_open_errno);
    CHECK(pr.umd_abi_mode == DIJUN_NPU_ABI_WRAPPER_C, "expected WRAPPER_C mode");
    CHECK(pr.canary_passed == 1u && pr.aiawb_gate_allow == 1u,
          "expected canary=1 gate=1, reason=%s", pr.reason);
    CHECK(pr.mem_map_flags_selected == 0x7u,
          "expected mem_map_flags_selected=0x7, got 0x%x", pr.mem_map_flags_selected);
    CHECK(pr.mem_map_flags_passed_mask == 0x0eu,
          "expected passed_mask=0x0e ({0x2,0x3,0x7}), got 0x%x", pr.mem_map_flags_passed_mask);
    CHECK(pr.hpc_wakelock_held == 0u && pr.current_freq_mhz == 0u, "expected idle wksrc=0 freq=0");
    CHECK(pr.stage_bitmap == 0x1fu, "expected all 5 stage bits (0x1f), got 0x%x", pr.stage_bitmap);

    /* Test query_gate rewriting RCamControlSettings.txt to enabaleAIAwb=1 */
    struct dijun_npu_gate_req greq;
    memset(&greq, 0, sizeof(greq));
    snprintf(greq.rcam_in_path, sizeof(greq.rcam_in_path), "%s", rcam_in);
    snprintf(greq.rcam_out_path, sizeof(greq.rcam_out_path), "%s", rcam_out);
    struct dijun_npu_gate_resp gresp;
    CHECK(dijun_npu_client_query_gate(cli, &greq, &gresp) == 0, "query_gate");
    CHECK(gresp.enable_aiawb_value == 1u && gresp.file_updated == 1u, "gate should write 1");

    /* Strict R2 Bug #1 & R3 Bug #3 cross-fork assertions */
    CHECK(atomic_load(&g_r2->dma_heap_ioctl_calls) >= 1,
          "Bug #1 regression: DMA_HEAP_IOCTL_ALLOC (0xc0184800) was NOT invoked in canary!");
    CHECK(atomic_load(&g_r2->dma_heap_bad_req_hits) == 0,
          "Bug #1 regression: bad dma_heap_allocation_data args (%d hits)",
          atomic_load(&g_r2->dma_heap_bad_req_hits));
    CHECK(atomic_load(&g_r2->dma_heap_open_cnt) == 0,
          "Bug #1 regression: /dev/dma_heap/system fd leaked (open_cnt=%d)",
          atomic_load(&g_r2->dma_heap_open_cnt));
    CHECK(atomic_load(&g_r2->dev_get_calls) >= 1 &&
          atomic_load(&g_r2->dev_release_calls) == atomic_load(&g_r2->dev_get_calls),
          "R3 Bug #3 check: Device_Get/Release balance mismatch (get=%d rel=%d)",
          atomic_load(&g_r2->dev_get_calls), atomic_load(&g_r2->dev_release_calls));
    CHECK(atomic_load(&g_r2->manual_nbg_init_calls) == 0 &&
          atomic_load(&g_r2->manual_nbg_init_before_dev) == 0 &&
          atomic_load(&g_r2->manual_nbg_init_null_cfg) == 0 &&
          atomic_load(&g_r2->manual_nbg_destroy_calls) == 0,
          "R3 Bug #3 regression: ops->nbg_init/destroy manually invoked in canary "
          "(init=%d before_dev=%d null_cfg=%d destroy=%d)",
          atomic_load(&g_r2->manual_nbg_init_calls),
          atomic_load(&g_r2->manual_nbg_init_before_dev),
          atomic_load(&g_r2->manual_nbg_init_null_cfg),
          atomic_load(&g_r2->manual_nbg_destroy_calls));

    /* Allow standard client memfd buffers in TEST 2..5 while keeping canary dma_heap active */
    atomic_store(&g_r2->require_dmabuf_magic, 0);

    fprintf(stdout, "[PASS] TEST 1: Fix1 boot-before-rpmsg (0xf7, retries=3, mdr=0) + Fix2 Wrapper C ABI & Canary 0x7 + R2 Bug#1 DMA_HEAP_IOCTL_ALLOC (0xc0184800) + R3 Bug#3 Device_Get-owned nbg_linker (manual_nbg=0)\n");

    /* ========================================================================
     * TEST 2: Fix 3 Multi-Tensor 8in/8out SCM_RIGHTS + 1200 MHz OPP Voting +
     *         Single-Open PID -EIO Guard on force_reprobe during active session +
     *         REAL 1000 ms Idle Grace Period releasing QoS & /dev/hpc-cdev!
     * ======================================================================== */
    struct dijun_npu_load_resp lr;
    CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0, "load_nbg");
    CHECK(lr.model_handle >= 1u && lr.backend_hw == 1u && lr.hw_target == DIJUN_NBG_HW_TARGET,
          "load_nbg resp invalid");
    CHECK(atomic_load(&g_hw.umd_c_task_create_calls) == 1, "C wrapper Task_Create not called");
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 1, "hpc-cdev should be open during active model");

    /* Force-reprobe while UMD holds /dev/hpc-rpmsg MUST NOT trigger same-PID -EIO! */
    struct dijun_npu_probe_resp pr_active;
    CHECK(dijun_npu_client_probe(cli, 1u, &pr_active) == 0, "reprobe while active");
    CHECK(pr_active.dev_open_mask == 0xf7u && pr_active.rpmsg_open_errno == 0u,
          "reprobe while active failed mask=0x%x err=%u", pr_active.dev_open_mask, pr_active.rpmsg_open_errno);
    CHECK(atomic_load(&g_hw.rpmsg_eio_hits) == 0 && atomic_load(&g_hw.rpmsg_max_concurrent) <= 1,
          "EIO guard failed: eio=%d max_conc=%d",
          atomic_load(&g_hw.rpmsg_eio_hits), atomic_load(&g_hw.rpmsg_max_concurrent));

    /* 8in/8out (16 DMA-BUF fds via SCM_RIGHTS) at perf_level=4 (1200 MHz) */
    int in8[8], out8[8];
    struct dijun_npu_tensor_desc id8[8], od8[8];
    for (int k = 0; k < 8; k++) {
        in8[k] = create_memfd_test(4096u, (uint8_t)(0x20 + k));
        out8[k] = create_memfd_test(4096u, 0u);
        CHECK(in8[k] >= 0 && out8[k] >= 0, "memfd8 alloc");
        id8[k].offset = (uint32_t)(k * 64); id8[k].bytes = 512u;
        od8[k].offset = (uint32_t)(k * 32); od8[k].bytes = 256u;
    }
    struct dijun_npu_infer_v2_resp ir8;
    CHECK(dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                              in8, id8, 8u, out8, od8, 8u,
                                              DIJUN_NPU_PERF_MAX, 0u, &ir8) == 0,
          "8in/8out infer failed");
    for (int k = 0; k < 8; k++) { close(in8[k]); close(out8[k]); }

    CHECK(ir8.backend_hw == 1u && ir8.zerocopy_mapped == 1u, "expected HW zero-copy infer");
    CHECK(ir8.inputs_bound == 8u && ir8.outputs_bound == 8u, "expected 8in/8out bound");
    CHECK(ir8.out_bytes_written == 8u * 256u, "expected 2048 total out bytes");
    CHECK(ir8.voted_freq_mhz == 1200u, "expected 1200 MHz vote, got %u", ir8.voted_freq_mhz);
    CHECK(ir8.mem_map_flags_used == 0x7u, "expected mmap flags 0x7");
    CHECK(atomic_load(&g_hw.qos_last_written_hz) == 1200000000u,
          "expected 1200000000 Hz on /dev/npu_freq_qos_min, got %u",
          atomic_load(&g_hw.qos_last_written_hz));
    CHECK(atomic_load(&g_hw.umd_task_last_min_mhz) == 1200u &&
          atomic_load(&g_hw.umd_task_last_max_mhz) == 1200u, "Task_SetWorkFreq mismatch");
    CHECK(atomic_load(&g_hw.umd_set_input_mask) == 0xffu &&
          atomic_load(&g_hw.umd_set_output_mask) == 0xffu, "all 8in/8out indices must be bound");
    CHECK(atomic_load(&g_hw.umd_active_mems) == 0, "Memory_UnMap leak!");
    CHECK(atomic_load(&g_hw.umd_launch_null_patch_hits) == 0, "LaunchTask passed NULL patch_cfg!");

    /* Explicit set_freq stepping across all OPP tiers: 177 -> 538 -> 855 -> 1200 MHz */
    static const struct { uint32_t pl; uint32_t mhz; } opp_steps[4] = {
        { DIJUN_NPU_PERF_LOW, 177u },
        { DIJUN_NPU_PERF_BALANCED, 538u },
        { DIJUN_NPU_PERF_HIGH, 855u },
        { DIJUN_NPU_PERF_MAX, 1200u },
    };
    for (int s = 0; s < 4; s++) {
        struct dijun_npu_freq_resp fr;
        CHECK(dijun_npu_client_set_freq(cli, opp_steps[s].pl, 0u, 0u, &fr) == 0, "set_freq");
        CHECK(fr.applied_freq_mhz == opp_steps[s].mhz, "expected %u MHz, got %u",
              opp_steps[s].mhz, fr.applied_freq_mhz);
        CHECK(atomic_load(&g_hw.qos_last_written_hz) == opp_steps[s].mhz * 1000000u, "Hz mismatch");
    }

    /* Unload model -> arms REAL 1000 ms grace timer */
    CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "unload_model");
    npu_sleep_us(50000u); /* 50 ms < 1000 ms: still warm */
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 1,
          "expected hpc-cdev warm during 1000ms grace (at 50ms), got %d",
          atomic_load(&g_hw.hpc_cdev_open_cnt));

    /* Wait 1150 ms (> 1000 ms grace): daemon MUST automatically zero QoS & release /dev/hpc-cdev */
    npu_sleep_us(1150000u);
    CHECK(atomic_load(&g_hw.qos_last_written_hz) == 0u,
          "expected QoS freq zeroed after 1000ms grace, got %u Hz",
          atomic_load(&g_hw.qos_last_written_hz));
    CHECK(atomic_load(&g_hw.qos_open_cnt) == 0,
          "expected /dev/npu_freq_qos_min closed after grace, got %d",
          atomic_load(&g_hw.qos_open_cnt));
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0,
          "expected /dev/hpc-cdev released after 1000ms grace (npu_sys_pm_wksrc=0), got %d",
          atomic_load(&g_hw.hpc_cdev_open_cnt));

    struct dijun_npu_probe_resp pr_idle;
    CHECK(dijun_npu_client_probe(cli, 0u, &pr_idle) == 0, "probe after grace");
    CHECK(pr_idle.current_freq_mhz == 0u && pr_idle.hpc_wakelock_held == 0u,
          "expected idle telemetry freq=0 wksrc=0");

    fprintf(stdout, "[PASS] TEST 2: 8in/8out SCM_RIGHTS + 177/538/855/1200 MHz OPP + EIO guard + REAL 1000ms idle grace -> wksrc=0\n");

    /* ========================================================================
     * TEST 3: Legacy v1 1in/1out wire compat + TSan 4-thread concurrent stress
     * ======================================================================== */
    CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0, "v1 load");
    int v1_in = create_memfd_test(4096u, 0x55);
    int v1_out = create_memfd_test(4096u, 0x00);
    int raw_s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un raddr;
    memset(&raddr, 0, sizeof(raddr));
    raddr.sun_family = AF_UNIX;
    snprintf(raddr.sun_path, sizeof(raddr.sun_path), "%s", sock_path);
    CHECK(raw_s >= 0 && connect(raw_s, (struct sockaddr *)&raddr, sizeof(raddr)) == 0, "v1 connect");

    struct dijun_npu_infer_req v1_req = {
        .model_handle = lr.model_handle, .in_bytes = 512u, .in_offset = 0u,
        .out_capacity = 128u, .out_offset = 0u, .flags = 0u,
    };
    struct dijun_npu_hdr v1h;
    dijun_npu_hdr_init(&v1h, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_INFER_DMABUF,
                       99u, 2u, (uint32_t)sizeof(v1_req), 0);
    v1h.version = DIJUN_NPU_PROTO_VER_V1;
    int v1_fds[2] = { v1_in, v1_out };
    CHECK(dijun_npu_send_msg(raw_s, &v1h, &v1_req, v1_fds, 2u) == 0, "v1 send");
    struct dijun_npu_infer_resp v1_resp;
    uint16_t v1_nfds = 0u;
    CHECK(dijun_npu_recv_msg(raw_s, &v1h, &v1_resp, sizeof(v1_resp), NULL, &v1_nfds) == 0 &&
          v1h.status == 0 && v1_resp.backend_hw == 1u && v1_resp.out_bytes_written == 128u,
          "v1 compat infer failed");
    close(raw_s); close(v1_in); close(v1_out);
    CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "v1 unload");

    /* 4-thread concurrent stress under TSan */
    atomic_int stress_fails = 0;
    pthread_t workers[4];
    struct stress_worker_arg wargs[4];
    for (int w = 0; w < 4; w++) {
        wargs[w].sock_path = sock_path;
        wargs[w].worker_id = w;
        wargs[w].iters = 6;
        wargs[w].failures = &stress_fails;
        CHECK(pthread_create(&workers[w], NULL, stress_worker_fn, &wargs[w]) == 0, "spawn stress worker");
    }
    for (int w = 0; w < 4; w++) pthread_join(workers[w], NULL);
    CHECK(atomic_load(&stress_fails) == 0, "stress workers had %d failures", atomic_load(&stress_fails));
    CHECK(atomic_load(&g_hw.umd_active_mems) == 0, "stress leaked mapped mems");
    CHECK(atomic_load(&g_hw.rpmsg_eio_hits) == 0, "stress triggered EIO");

    /* ========================================================================
     * TEST 4: Fault Injection (Canary Device_Get SIGABRT -> gate=0 & state "0\n")
     * ======================================================================== */
    atomic_store(&g_hw.canary_abort_dev_get, 1);
    struct dijun_npu_probe_resp pr_abort;
    CHECK(dijun_npu_client_probe(cli, 1u, &pr_abort) == 0, "reprobe with SIGABRT");
    CHECK(pr_abort.canary_passed == 0u && pr_abort.aiawb_gate_allow == 0u,
          "SIGABRT canary must block gate");
    CHECK(strstr(pr_abort.reason, "canary_signaled_sig") != NULL,
          "expected signaled reason, got %s", pr_abort.reason);
    char gval[8] = {0};
    int gfd = open(gate_state, O_RDONLY | O_CLOEXEC);
    CHECK(gfd >= 0 && read(gfd, gval, sizeof(gval) - 1u) > 0 && gval[0] == '0',
          "gate state file must flip to 0");
    close(gfd);

    dijun_npu_client_close(cli);
    dijun_npu_bridge_request_stop();
    pthread_join(srv_th, NULL);
    close(lfd);
    dijun_npu_bridge_shutdown();
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0 && atomic_load(&g_hw.qos_open_cnt) == 0,
          "shutdown leaked hpc/qos fds");

    fprintf(stdout, "[PASS] TEST 3 & 4: v1 compat + 4-thread TSan stress + SIGABRT fail-closed gate\n");

    /* ========================================================================
     * TEST 5: Negative rpmsg Exhaustion (15 retries ENODEV -> mask=0xf5, gate=0)
     *         + C++ 25-sym Fallback Mode + Multi-Tensor SW Fallback
     * ======================================================================== */
    mock_hw_reset();
    atomic_store(&g_hw.rpmsg_fail_before_ready, 100); /* always ENODEV */
    fill_mock_ops(&ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_CPP_FALLBACK, UINT32_MAX);
    ops.rpmsg_retry_delay_us = 1000u; /* fast 1ms x 15 for negative test */
    atomic_store(&g_hw.expect_c_wrapper_patch_nonnull, 0);
    dijun_npu_bridge_set_hw_ops(&ops);

    lfd = dijun_npu_bridge_create_listener(sock_path);
    CHECK(lfd >= 0, "create listener 2");
    CHECK(pthread_create(&srv_th, NULL, bridge_thread_fn, (void *)(intptr_t)lfd) == 0, "spawn bridge 2");
    npu_sleep_us(120000u);

    CHECK(dijun_npu_client_open(sock_path, &cli) == 0, "client open 2");
    struct dijun_npu_probe_resp pr_fail;
    CHECK(dijun_npu_client_probe(cli, 0u, &pr_fail) == 0, "probe rpmsg fail");
    CHECK(pr_fail.dev_open_mask == 0xf5u && pr_fail.rpmsg_retry_count == 15u &&
          pr_fail.rpmsg_open_errno == (uint32_t)ENODEV && pr_fail.aiawb_gate_allow == 0u,
          "expected 0xf5/15/ENODEV/allow=0, got mask=0x%x retries=%u err=%u allow=%u",
          pr_fail.dev_open_mask, pr_fail.rpmsg_retry_count,
          pr_fail.rpmsg_open_errno, pr_fail.aiawb_gate_allow);

    /* Now let rpmsg succeed in C++ 25-symbol fallback mode */
    atomic_store(&g_hw.rpmsg_fail_before_ready, 1);
    struct dijun_npu_probe_resp pr_cpp;
    CHECK(dijun_npu_client_probe(cli, 1u, &pr_cpp) == 0, "probe cpp fallback");
    CHECK(pr_cpp.dev_open_mask == 0xf7u && pr_cpp.umd_abi_mode == DIJUN_NPU_ABI_CPP_FALLBACK &&
          pr_cpp.aiawb_gate_allow == 1u && pr_cpp.mem_map_flags_selected == 0x7u,
          "C++ fallback probe failed: mask=0x%x abi=%u allow=%u mmap=0x%x",
          pr_cpp.dev_open_mask, pr_cpp.umd_abi_mode, pr_cpp.aiawb_gate_allow, pr_cpp.mem_map_flags_selected);

    CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0, "cpp load");
    CHECK(atomic_load(&g_hw.umd_cpp_task_create_calls) == 1, "C++ Task::Create not called");
    CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "cpp unload");
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0, "immediate release mode should drop hpc_fd");

    /* Software fallback multi-tensor verification (when mem_map fails) */
    atomic_store(&g_hw.reject_all_mem_maps, 1);
    CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0, "sw load");
    int sw_in[2] = { create_memfd_test(4096u, 0x42), create_memfd_test(4096u, 0x42) };
    int sw_out[2] = { create_memfd_test(4096u, 0x00), create_memfd_test(4096u, 0x00) };
    struct dijun_npu_tensor_desc sw_id[2] = { {0u, 256u}, {0u, 256u} };
    struct dijun_npu_tensor_desc sw_od[2] = { {0u, 128u}, {0u, 128u} };
    struct dijun_npu_infer_v2_resp sw_ir;
    CHECK(dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                              sw_in, sw_id, 2u, sw_out, sw_od, 2u,
                                              DIJUN_NPU_PERF_BALANCED, 0u, &sw_ir) == 0,
          "sw multi-tensor fallback failed");
    CHECK(sw_ir.backend_hw == 0u && sw_ir.inputs_bound == 2u && sw_ir.outputs_bound == 2u &&
          sw_ir.out_bytes_written == 256u, "sw fallback resp mismatch");
    uint8_t *om = (uint8_t *)mmap(NULL, 4096u, PROT_READ, MAP_SHARED, sw_out[0], 0);
    CHECK(om != MAP_FAILED && om[0] == (uint8_t)(0x42 ^ 0x00 ^ 0x5au), "sw output math mismatch");
    munmap(om, 4096u);
    close(sw_in[0]); close(sw_in[1]); close(sw_out[0]); close(sw_out[1]);
    CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "sw unload");

    dijun_npu_client_close(cli);
    dijun_npu_bridge_request_stop();
    pthread_join(srv_th, NULL);
    close(lfd);
    dijun_npu_bridge_shutdown();
    fprintf(stdout, "[PASS] TEST 5: rpmsg 15x exhaustion (0xf5 fail-closed) + C++ 25-sym fallback + SW multi-tensor\n");

    /* ========================================================================
     * TEST 6: Direct R2 Unit Coverage of npu_canary_create_test_fd() across
     *   (a) Mock /dev/dma_heap/system + DMA_HEAP_IOCTL_ALLOC (0xc0184800) success
     *   (b) Mock /dev/dma_heap/system ioctl -ENOMEM error -> zero heap_fd leak
     *   (c) Non-root host ENOENT fallback to memfd_create -> valid fd & fd_delta=0
     * ======================================================================== */
    mock_hw_reset();
    struct dijun_npu_hw_ops r2_ops;
    fill_mock_ops(&r2_ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, 1000u);

    int fd_t6 = count_open_fds();
    /* (a) Primary DMA_HEAP_IOCTL_ALLOC 0xc0184800 success path */
    int dfd = npu_canary_create_test_fd(&r2_ops, 4096u);
    CHECK(dfd >= 0, "TEST 6a: dma_heap primary alloc failed");
    CHECK(atomic_load(&g_r2->dma_heap_ioctl_calls) == 1 &&
          atomic_load(&g_r2->dma_heap_bad_req_hits) == 0 &&
          atomic_load(&g_r2->dma_heap_open_cnt) == 0,
          "TEST 6a: dma_heap ioctl/close invariant failed");
    char magic_buf[8] = {0};
    CHECK(pread(dfd, magic_buf, sizeof(magic_buf), 0) == (ssize_t)sizeof(magic_buf) &&
          memcmp(magic_buf, "DMABUFOK", sizeof(magic_buf)) == 0,
          "TEST 6a: returned fd is not from DMA_HEAP_IOCTL_ALLOC");
    close(dfd);
    CHECK(count_open_fds() == fd_t6, "TEST 6a: fd leak");

    /* (b) DMA_HEAP_IOCTL_ALLOC failure -> heap_fd closed, returns -1 (no silent mask) */
    atomic_store(&g_r2->dma_heap_alloc_fail_mode, 1);
    int fail_fd = npu_canary_create_test_fd(&r2_ops, 4096u);
    CHECK(fail_fd < 0, "TEST 6b: expected -1 on dma_heap ioctl failure");
    CHECK(atomic_load(&g_r2->dma_heap_open_cnt) == 0, "TEST 6b: heap_fd leaked on ioctl error");
    CHECK(count_open_fds() == fd_t6, "TEST 6b: fd leak on ioctl error");
    atomic_store(&g_r2->dma_heap_alloc_fail_mode, 0);

    /* (c) Non-root host ENOENT fallback to memfd_create */
    atomic_store(&g_r2->dma_heap_enoent_mode, 1);
    int fb_fd = npu_canary_create_test_fd(&r2_ops, 4096u);
    if (geteuid() != 0) {
        CHECK(fb_fd >= 0, "TEST 6c: non-root host ENOENT memfd fallback failed");
        close(fb_fd);
    } else {
        CHECK(fb_fd < 0, "TEST 6c: root must fail closed when /dev/dma_heap/system absent");
    }
    CHECK(count_open_fds() == fd_t6, "TEST 6c: fd leak on fallback");
    atomic_store(&g_r2->dma_heap_enoent_mode, 0);

    fprintf(stdout, "[PASS] TEST 6: R2 direct dma_heap 0xc0184800 primary + ioctl-err zero-leak + non-root ENOENT memfd fallback (fd_delta=0)\n");

    /* ========================================================================
     * TEST 7: R3 Bug #3 Anti-Regression Gate (nbg_linker_init NULL hw_cfg @ 0x30)
     *   (a) Direct npu_run_fork_canary() MUST NOT call ops->nbg_init/destroy manually
     *       before Device_Get; Device_Get/Release own nbg_linker lifecycle cleanly.
     *   (b) Fault-injected regression calling ops->nbg_init(NULL, 0, 0) before dev_get
     *       MUST immediately fail canary with SIGSEGV (sig 11) and trip anti-regression counters.
     * ======================================================================== */
    mock_hw_reset();
    atomic_store(&g_r2->require_dmabuf_magic, 1);
    struct dijun_npu_hw_ops r3_ops;
    fill_mock_ops(&r3_ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, 1000u);

    int fd_t7 = count_open_fds();
    struct npu_canary_result r3_cres;
    char r3_reason[128] = {0};
    int r3_ok = npu_run_fork_canary(&r3_ops, npu_etc_root, &r3_cres, r3_reason, sizeof(r3_reason));
    CHECK(r3_ok == 1, "TEST 7a: direct R3 canary failed: %s", r3_reason);
    CHECK(r3_cres.net_ok == 1u && r3_cres.mem_map_selected_flags == 0x7u &&
          r3_cres.mem_map_passed_mask == 0x0eu,
          "TEST 7a: unexpected canary result net=%u flags=0x%x mask=0x%x",
          r3_cres.net_ok, r3_cres.mem_map_selected_flags, r3_cres.mem_map_passed_mask);
    CHECK(atomic_load(&g_r2->dev_get_calls) == 1 && atomic_load(&g_r2->dev_release_calls) == 1,
          "TEST 7a: expected 1 Device_Get/Release pair, got get=%d rel=%d",
          atomic_load(&g_r2->dev_get_calls), atomic_load(&g_r2->dev_release_calls));
    CHECK(atomic_load(&g_r2->manual_nbg_init_calls) == 0 &&
          atomic_load(&g_r2->manual_nbg_init_before_dev) == 0 &&
          atomic_load(&g_r2->manual_nbg_init_null_cfg) == 0 &&
          atomic_load(&g_r2->manual_nbg_destroy_calls) == 0,
          "TEST 7a: R3 Bug #3 regression detected: manual nbg_init/destroy invoked!");
    CHECK(count_open_fds() == fd_t7, "TEST 7a: fd leak");

    /* (b) Self-verify anti-regression trap catches NULL-first-arg nbg_init before dev_get */
    mock_hw_reset();
    r3_ops.canary_child_hook = mock_r3_null_nbg_regression_hook;
    memset(&r3_cres, 0, sizeof(r3_cres));
    r3_reason[0] = '\0';
    int r3_reg_ok = npu_run_fork_canary(&r3_ops, npu_etc_root, &r3_cres, r3_reason, sizeof(r3_reason));
    CHECK(r3_reg_ok == 0, "TEST 7b: NULL hw_cfg nbg_init before dev_get MUST fail canary!");
    CHECK(strstr(r3_reason, "canary_signaled_sig:11") != NULL,
          "TEST 7b: expected SIGSEGV (sig 11) trap reason, got %s", r3_reason);
    CHECK(atomic_load(&g_r2->manual_nbg_init_calls) == 1 &&
          atomic_load(&g_r2->manual_nbg_init_before_dev) == 1 &&
          atomic_load(&g_r2->manual_nbg_init_null_cfg) == 1 &&
          atomic_load(&g_r2->dev_get_calls) == 0,
          "TEST 7b: anti-regression counters mismatch (init=%d predev=%d null=%d dev_get=%d)",
          atomic_load(&g_r2->manual_nbg_init_calls),
          atomic_load(&g_r2->manual_nbg_init_before_dev),
          atomic_load(&g_r2->manual_nbg_init_null_cfg),
          atomic_load(&g_r2->dev_get_calls));
    CHECK(count_open_fds() == fd_t7, "TEST 7b: fd leak");

    fprintf(stdout, "[PASS] TEST 7: R3 Bug #3 anti-regression (manual_nbg_init=0, dev_get=1/dev_rel=1, NULL-hw_cfg pre-dev_get trap catches SIGSEGV sig:11, fd_delta=0)\n");

    mock_r2_fini_shared();
    remove_tree(root);
    int fd_end = count_open_fds();
    CHECK(fd_end == fd_start, "FD leak detected: start=%d end=%d", fd_start, fd_end);

    fprintf(stdout, "ALL_W45_NPU_V2_HOST_TESTS_PASS (fd_delta=0, race=0, leak=0)\n");
    return 0;
}
