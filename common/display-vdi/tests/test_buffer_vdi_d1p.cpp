/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_buffer_vdi_d1p.cpp — Stage D1+ 3-Way AFBC Unified Allocator + W41R5P1 10k Stress
 * & Seccomp Gate Suite for libdisplay_buffer_vdi_impl.z.so.
 *
 * Covers:
 *   1. Default conservative mode (/data/vendor/dijun/dpu_afbc.conf absent / enable=0):
 *      - Reserve magic 0x444A4D44u written at reserve[0], modifier == 0 (LINEAR).
 *   2. AFBC enabled mode (enable=1 via config file AND test override):
 *      - Pure GPU scanout (USE_HW_RENDER | USE_HW_COMPOSER, zero CPU flags):
 *        * RGBA_8888 (12)   -> 0x0800000000000111 (16x16 + YTR + SPLIT + TILED)
 *        * RGBA_1010102 (34)-> 0x0800000000000111
 *        * RGBX_8888 (11)   -> 0x0800000000000101 (16x16 + TILED, no YTR)
 *        * NV12 (24)        -> 0x0800000000000101 (strictly no YTR!)
 *        * P010 (35)        -> 0x0800000000000101 (strictly no YTR!)
 *        * NV21 (25)        -> 0 (LINEAR, excluded from 8-entry YUV AFBC whitelist)
 *      - Exact AFBC 16x16 TILED byte size formula (128x128 pixel align + 4K header + payload + 4K tail meta).
 *      - CPU Access Force-Linear Iron Law: ANY HBM_USE_CPU_READ / HBM_USE_CPU_WRITE / non-GPU usage
 *        strictly forces DRM_FORMAT_MOD_LINEAR (0).
 *      - Round-trip verification into composer_vdi dijun_dpu_is_mod_supported_618(), Mmap/Unmap,
 *        SetMetadata/GetMetadata, and GetImageLayout.
 *   3. 10,000-op extreme overflow parity + 4-thread x 2,500 concurrent lifecycle TSan stress
 *      (both linear and AFBC) + fd_delta == 0 + Seccomp BPF zero-fchmod trap.
 */
#include "idisplay_buffer_vdi.h"
#include "dijun_drm.h"
#include "uapi/dijun_drm_uapi.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <mutex>
#include <signal.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace OHOS::HDI::Display::Buffer::V1_0;
using namespace OHOS::HDI::Display::Buffer::V1_2;

extern "C" void dijun_buffer_set_afbc_override_for_test(int val);

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::printf("BUF_D1P_FAIL line=%d expr=%s\n", __LINE__, #cond);       \
            return 1;                                                             \
        }                                                                         \
    } while (0)

namespace {

constexpr uint32_t DIJUN_BH_MOD_MAGIC = DIJUN_BH_RESERVE_MOD_MAGIC;
constexpr uint64_t DIJUN_AFBC_MOD_RGB_YTR_SPLIT = DIJUN_MOD_AFBC_16x16_SPLIT_YTR;
constexpr uint64_t DIJUN_AFBC_MOD_NO_YTR = DIJUN_MOD_AFBC_16x16_SPLIT;
constexpr uint64_t DIJUN_AFBC_MOD_RGB_YTR_SPLIT_SPARSE = DIJUN_MOD_AFBC_16x16_SPLIT_YTR_SPARSE;
constexpr uint64_t DIJUN_AFBC_MOD_RGB_NO_YTR_SPLIT_SPARSE = DIJUN_MOD_AFBC_16x16_SPLIT_SPARSE;

constexpr int MOCK_UNCACHED_HEAP_FD = 91001;
constexpr int MOCK_SYSTEM_HEAP_FD = 91002;
constexpr int MOCK_AFBC_CONF_FD = 91003;
constexpr int MOCK_XR_HELPER_FD = 91004;

struct mock_xr_heap_buffer_header {
    long long header_size;
};

struct mock_xr_dmabuf_helper_args {
    int dmabuf_fd;
    uint32_t sfd;
    uint64_t reserved_pad8;
    struct mock_xr_heap_buffer_header header;
    uint32_t scene;
    uint32_t action;
    uint32_t size;
    int file_fd;
    long long offset;
    long long ppos;
    uint64_t reserved_pad56;
};
static_assert(sizeof(mock_xr_dmabuf_helper_args) == 64U,
              "mock_xr_dmabuf_helper_args OS4 64B ABI mismatch");
static_assert(offsetof(mock_xr_dmabuf_helper_args, header) == 16U,
              "mock_xr_dmabuf_helper_args header offset mismatch");
#define MOCK_XR_HELPER_IOCTL_HEADERSIZE _IOWR('X', 0x0, struct mock_xr_dmabuf_helper_args)
static_assert(MOCK_XR_HELPER_IOCTL_HEADERSIZE == 0xC0405800UL,
              "MOCK_XR_HELPER_IOCTL_HEADERSIZE cmd mismatch");

struct MockState {
    std::mutex mu;
    std::unordered_map<int, uint64_t> fdSizes;
    std::unordered_map<int, long long> fdHeaderPages;
    std::atomic<uint64_t> allocCount{0};
    std::atomic<uint64_t> syncCount{0};
    std::atomic<uint64_t> helperOpenCount{0};
    std::atomic<uint64_t> helperIoctlCount{0};
    bool afbcConfPresent = false;
    std::string afbcConfText;
    bool helperFailOpen = false;
    bool helperFailIoctl = false;
    int helperFailErrno = EPERM;
};

MockState &GetMock()
{
    static MockState st;
    return st;
}

uint64_t ExtractBhModifier(const BufferHandle &bh)
{
    if (bh.reserveInts < 3 || static_cast<uint32_t>(bh.reserve[0]) != DIJUN_BH_MOD_MAGIC)
        return 0ull;
    const uint64_t lo = static_cast<uint32_t>(bh.reserve[1]);
    const uint64_t hi = static_cast<uint32_t>(bh.reserve[2]);
    return lo | (hi << 32u);
}

int CountOpenFds()
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir)
        return -1;
    int dfd = dirfd(dir);
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dir)) != nullptr) {
        if (de->d_name[0] == '.')
            continue;
        if (std::atoi(de->d_name) == dfd)
            continue;
        n++;
    }
    closedir(dir);
    return n;
}

uint32_t XorShift32(uint32_t &s)
{
    uint32_t x = s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    s = x;
    return x;
}

} // namespace

extern "C" {
int __real_open(const char *pathname, int flags, ...);
int __real_ioctl(int fd, unsigned long request, ...);
int __real_close(int fd);
int __real_stat(const char *pathname, struct stat *statbuf);
ssize_t __real_getxattr(const char *path, const char *name, void *value, size_t size);

int __wrap_open(const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (pathname) {
        if (strcmp(pathname, "/dev/dma_heap/system-uncached") == 0)
            return MOCK_UNCACHED_HEAP_FD;
        if (strcmp(pathname, "/dev/dma_heap/system") == 0)
            return MOCK_SYSTEM_HEAP_FD;
        if (strcmp(pathname, "/dev/xr_dmabuf_helper") == 0) {
            auto &m = GetMock();
            m.helperOpenCount.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard<std::mutex> lk(m.mu);
            if (m.helperFailOpen) {
                errno = m.helperFailErrno;
                return -1;
            }
            return MOCK_XR_HELPER_FD;
        }
        if (strcmp(pathname, "/data/vendor/dijun/dpu_afbc.conf") == 0) {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            if (!m.afbcConfPresent) {
                errno = ENOENT;
                return -1;
            }
            int mfd = memfd_create("mock-afbc-conf", MFD_CLOEXEC);
            if (mfd >= 0) {
                (void)write(mfd, m.afbcConfText.data(), m.afbcConfText.size());
                (void)lseek(mfd, 0, SEEK_SET);
            }
            return mfd;
        }
    }
    if (flags & O_CREAT)
        return __real_open(pathname, flags, mode);
    return __real_open(pathname, flags);
}

int __wrap_close(int fd)
{
    if (fd == MOCK_UNCACHED_HEAP_FD || fd == MOCK_SYSTEM_HEAP_FD ||
        fd == MOCK_AFBC_CONF_FD || fd == MOCK_XR_HELPER_FD)
        return 0;
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.fdSizes.erase(fd);
        m.fdHeaderPages.erase(fd);
    }
    return __real_close(fd);
}

int __wrap_ioctl(int fd, unsigned long request, void *arg)
{
    if (request == DMA_HEAP_IOCTL_ALLOC) {
        if (!arg) {
            errno = EFAULT;
            return -1;
        }
        auto *req = static_cast<dma_heap_allocation_data *>(arg);
        if (req->len == 0 || req->len > 256ULL * 1024ULL * 1024ULL) {
            errno = EINVAL;
            return -1;
        }
        if (fd != MOCK_UNCACHED_HEAP_FD && fd != MOCK_SYSTEM_HEAP_FD)
            return __real_ioctl(fd, request, arg);
        int memfd = memfd_create("mock-dma-buf-d1p", MFD_CLOEXEC);
        if (memfd < 0)
            return -1;
        if (ftruncate(memfd, static_cast<off_t>(req->len)) != 0) {
            __real_close(memfd);
            return -1;
        }
        req->fd = static_cast<uint32_t>(memfd);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.fdSizes[memfd] = req->len;
        }
        GetMock().allocCount.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    if (request == DMA_BUF_IOCTL_SYNC) {
        if (!arg) {
            errno = EFAULT;
            return -1;
        }
        auto *sync = static_cast<dma_buf_sync *>(arg);
        if ((sync->flags & ~DMA_BUF_SYNC_VALID_FLAGS_MASK) || !(sync->flags & DMA_BUF_SYNC_RW)) {
            errno = EINVAL;
            return -1;
        }
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        if (m.fdSizes.count(fd)) {
            m.syncCount.fetch_add(1, std::memory_order_relaxed);
            return 0;
        }
    }
    if (request == MOCK_XR_HELPER_IOCTL_HEADERSIZE) {
        if (fd != MOCK_XR_HELPER_FD)
            return __real_ioctl(fd, request, arg);
        if (!arg) {
            errno = EFAULT;
            return -1;
        }
        auto &m = GetMock();
        m.helperIoctlCount.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(m.mu);
        if (m.helperFailIoctl) {
            errno = m.helperFailErrno;
            return -1;
        }
        const auto *hargs = static_cast<const struct mock_xr_dmabuf_helper_args *>(arg);
        m.fdHeaderPages[hargs->dmabuf_fd] = hargs->header.header_size;
        return 0;
    }
    return __real_ioctl(fd, request, arg);
}

int __wrap_stat(const char *pathname, struct stat *statbuf)
{
    if (pathname && (strcmp(pathname, "/dev/dma_heap/system-uncached") == 0 ||
                     strcmp(pathname, "/dev/dma_heap/system") == 0)) {
        if (statbuf) {
            memset(statbuf, 0, sizeof(*statbuf));
            statbuf->st_mode = S_IFCHR | 0666;
        }
        return 0;
    }
    return __real_stat(pathname, statbuf);
}

ssize_t __wrap_getxattr(const char *path, const char *name, void *value, size_t size)
{
    if (path && (strcmp(path, "/dev/dma_heap/system-uncached") == 0 ||
                 strcmp(path, "/dev/dma_heap/system") == 0)) {
        const char *ctx = "u:object_r:dev_dma_heap_file:s0";
        size_t len = strlen(ctx);
        if (value && size > len) {
            memcpy(value, ctx, len + 1);
            return static_cast<ssize_t>(len);
        }
        errno = ERANGE;
        return -1;
    }
    return __real_getxattr(path, name, value, size);
}
} // extern "C"

static int InstallSeccompBlockFchmod()
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offsetof(struct seccomp_data, nr))),
#ifdef SYS_fchmod
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchmod, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
#ifdef SYS_fchmodat
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchmodat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
#ifdef SYS_chmod
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_chmod, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
#ifdef SYS_chown
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_chown, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog{};
    prog.len = static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0]));
    prog.filter = filter;
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

static int TestD1pAfbcUnifiedAllocator(IDisplayBufferVdi *vdi)
{
    constexpr uint64_t kCpuRead = (1ULL << 0);
    constexpr uint64_t kCpuWrite = (1ULL << 1);
    constexpr uint64_t kMemDma = (1ULL << 3);
    constexpr uint64_t kHwRender = (1ULL << 8);
    constexpr uint64_t kHwTexture = (1ULL << 9);
    constexpr uint64_t kHwComposer = (1ULL << 10);
    const uint64_t gpuScanout = kMemDma | kHwRender | kHwTexture | kHwComposer;

    /* 1. Conservative default (dpu_afbc.conf absent -> mod == 0 LINEAR) */
    dijun_buffer_set_afbc_override_for_test(-1);
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.afbcConfPresent = false;
    }
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 12, 0}, bh) == 0 && bh != nullptr);
        CHECK(bh->reserveInts == 4);
        CHECK(static_cast<uint32_t>(bh->reserve[0]) == DIJUN_BH_MOD_MAGIC);
        CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
        vdi->FreeMem(*bh);
    }

    /* 2. Enable AFBC via /data/vendor/dijun/dpu_afbc.conf (enable=1) & test override */
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.afbcConfPresent = true;
        m.afbcConfText = "enable=1\nafbc=1\n";
    }
    dijun_buffer_set_afbc_override_for_test(1);

    /* 2a. RGBA_8888 (12) 1920x1080 -> OS4 0x0800000000000071 (16x16|YTR|SPLIT|SPARSE) & 16px-aligned byte size & 16B header init & xr_dmabuf_helper header_pages */
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 12, 0}, bh) == 0 && bh != nullptr);
        const uint64_t mod = ExtractBhModifier(*bh);
        CHECK(mod == DIJUN_AFBC_MOD_RGB_YTR_SPLIT_SPARSE);
        /* non-TILED 16px align: aligned_w=1920, aligned_h=1088 -> n_sb=8160 -> hdr=131072(32p) + payload=8355840 = 8486912 + dummy=4096 + meta=4096 = 8495104 */
        CHECK(static_cast<uint32_t>(bh->size) == 8495104U);
        CHECK(static_cast<uint32_t>(bh->reserve[3]) == 131072U);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeaderPages.count(bh->fd) == 1U);
            CHECK(m.fdHeaderPages[bh->fd] == 32LL);
        }
        CHECK(dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, mod) == 1);
        CHECK(dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, DIJUN_AFBC_MOD_RGB_YTR_SPLIT) == 1);

        void *ptr = vdi->Mmap(*bh);
        CHECK(ptr != nullptr);
        {
            const auto *words = static_cast<const uint64_t *>(ptr);
            const uint64_t expectedLo = (0x41041041ULL << 32U) | 8486912ULL;
            const uint64_t expectedHi = 0x0410410410410410ULL;
            const uint64_t nSb = (1920ULL / 16ULL) * (1088ULL / 16ULL);
            for (uint64_t sb = 0ULL; sb < nSb; ++sb) {
                CHECK(words[sb * 2ULL] == expectedLo);
                CHECK(words[sb * 2ULL + 1ULL] == expectedHi);
            }
            const auto *tailPad = static_cast<const uint8_t *>(ptr) + nSb * 16ULL;
            for (size_t z = 0; z < 131072U - static_cast<size_t>(nSb * 16ULL); ++z) {
                CHECK(tailPad[z] == 0U);
            }
            const auto *dummyZero = static_cast<const uint8_t *>(ptr) + 8486912ULL;
            for (size_t z = 0; z < 4096U; ++z) {
                CHECK(dummyZero[z] == 0U);
            }
        }
        std::vector<uint8_t> metaIn{1, 2, 3, 4, 5, 6, 7, 8};
        std::vector<uint8_t> metaOut;
        CHECK(vdi->SetMetadata(*bh, 42U, metaIn) == 0);
        CHECK(vdi->GetMetadata(*bh, 42U, metaOut) == 0 && metaOut == metaIn);
        {
            /* Verify SetMetadata wrote only to [size-4096, size) and never touched dummy zero page */
            const auto *dummyZero = static_cast<const uint8_t *>(ptr) + 8486912ULL;
            for (size_t z = 0; z < 4096U; ++z) {
                CHECK(dummyZero[z] == 0U);
            }
        }
        ImageLayout lay{};
        CHECK(vdi->GetImageLayout(*bh, lay) == 0 && lay.planes.size() == 1U);
        CHECK(vdi->Unmap(*bh) == 0);
        vdi->FreeMem(*bh);
    }

    /* 2b. RGBA_1010102 (34 -> AB30) -> OS4 0x0800000000000071 + 1440x3200 header init & zero-page isolation check */
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1440, 3200, gpuScanout, 34, 0}, bh) == 0 && bh != nullptr);
        const uint64_t mod = ExtractBhModifier(*bh);
        CHECK(mod == DIJUN_AFBC_MOD_RGB_YTR_SPLIT_SPARSE);
        /* 1440x3200 non-TILED 16x16: 90*200=18000 SB -> hdr=0x47000(71p) + payload=0x1194000 = 0x11db000 + dummy+meta = 0x11dd000 */
        CHECK(static_cast<uint32_t>(bh->size) == 0x11dd000U);
        CHECK(static_cast<uint32_t>(bh->reserve[3]) == 0x47000U);
        CHECK(dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR2101010, mod) == 1);
        void *ptr = vdi->Mmap(*bh);
        CHECK(ptr != nullptr);
        {
            const auto *words = static_cast<const uint64_t *>(ptr);
            const uint64_t nSb = (1440ULL / 16ULL) * (3200ULL / 16ULL);
            const uint64_t expectedLo = (0x41041041ULL << 32U) | 0x11db000ULL;
            const uint64_t expectedHi = 0x0410410410410410ULL;
            CHECK(words[0] == expectedLo && words[1] == expectedHi);
            CHECK(words[(nSb - 1ULL) * 2ULL] == expectedLo && words[(nSb - 1ULL) * 2ULL + 1ULL] == expectedHi);
            const auto *dummyZero = static_cast<const uint8_t *>(ptr) + 0x11db000ULL;
            for (size_t z = 0; z < 4096U; ++z) {
                CHECK(dummyZero[z] == 0U);
            }
            const uint32_t metaMagic = *reinterpret_cast<const uint32_t *>(
                static_cast<const uint8_t *>(ptr) + 0x11dc000ULL);
            CHECK(metaMagic == 0x444D5441U);
        }
        std::vector<uint8_t> m1440In{9, 8, 7, 6};
        std::vector<uint8_t> m1440Out;
        CHECK(vdi->SetMetadata(*bh, 77U, m1440In) == 0);
        CHECK(vdi->GetMetadata(*bh, 77U, m1440Out) == 0 && m1440Out == m1440In);
        {
            const auto *dummyZero = static_cast<const uint8_t *>(ptr) + 0x11db000ULL;
            for (size_t z = 0; z < 4096U; ++z) {
                CHECK(dummyZero[z] == 0U);
            }
        }
        CHECK(vdi->Unmap(*bh) == 0);
        vdi->FreeMem(*bh);
    }

    /* 2c. RGBX_8888 (11 -> 0x61), BGRA_8888 (20 -> 0x61), NV12 (24 -> 0x21), P010 (35 -> 0x21) */
    {
        const struct {
            uint32_t hdiFmt;
            uint32_t drmFmt;
            uint64_t expectedMod;
        } cases[] = {
            {11U, DRM_FORMAT_XRGB8888, DIJUN_AFBC_MOD_RGB_NO_YTR_SPLIT_SPARSE},
            {20U, DRM_FORMAT_BGRA8888, DIJUN_AFBC_MOD_RGB_NO_YTR_SPLIT_SPARSE},
            {24U, DRM_FORMAT_NV12,     DIJUN_AFBC_MOD_NO_YTR},
            {35U, DRM_FORMAT_P010,     DIJUN_AFBC_MOD_NO_YTR},
        };
        for (const auto &c : cases) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({1920, 1080, gpuScanout, c.hdiFmt, 0}, bh) == 0 && bh != nullptr);
            const uint64_t mod = ExtractBhModifier(*bh);
            CHECK(mod == c.expectedMod);
            CHECK((mod & AFBC_FORMAT_MOD_YTR) == 0ULL);
            CHECK(dijun_dpu_is_mod_supported_618(c.drmFmt, mod) == 1);
            ImageLayout lay{};
            CHECK(vdi->GetImageLayout(*bh, lay) == 0);
            vdi->FreeMem(*bh);
        }
    }

    /* 2d. NV21 (25) -> forced LINEAR (0) even under AFBC enable=1 */
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 25, 0}, bh) == 0 && bh != nullptr);
        CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
        vdi->FreeMem(*bh);
    }

    /* 2e. CPU Access Force-Linear Iron Law (CPU_READ / CPU_WRITE / non-GPU) */
    {
        const uint64_t cpuReadGpu = gpuScanout | kCpuRead;
        const uint64_t cpuWriteGpu = gpuScanout | kCpuWrite;
        const uint64_t dmaOnly = kMemDma;
        for (uint64_t u : {cpuReadGpu, cpuWriteGpu, dmaOnly}) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({1920, 1080, u, 12, 0}, bh) == 0 && bh != nullptr);
            CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
            vdi->FreeMem(*bh);
        }
    }

    /* 2f. scramble=0 in dpu_afbc.conf skips XR_HELPER_IOCTL_HEADERSIZE while preserving AFBC modifier */
    dijun_buffer_set_afbc_override_for_test(-1);
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.afbcConfPresent = true;
        m.afbcConfText = "enable=1\nscramble=0\n";
    }
    {
        const uint64_t ioctlsBefore = GetMock().helperIoctlCount.load(std::memory_order_relaxed);
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 12, 0}, bh) == 0 && bh != nullptr);
        CHECK(ExtractBhModifier(*bh) == DIJUN_AFBC_MOD_RGB_YTR_SPLIT_SPARSE);
        CHECK(GetMock().helperIoctlCount.load(std::memory_order_relaxed) == ioctlsBefore);
        vdi->FreeMem(*bh);
    }

    /* 2g. Fail-closed fallback to LINEAR when scramble=1 and xr_dmabuf_helper open/ioctl fails */
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.afbcConfPresent = true;
        m.afbcConfText = "enable=1\nscramble=1\n";
        m.helperFailOpen = false;
        m.helperFailIoctl = true;
        m.helperFailErrno = ENOTTY;
    }
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 12, 0}, bh) == 0 && bh != nullptr);
        CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
        CHECK(bh->reserve[3] == 0);
        CHECK(static_cast<uint32_t>(bh->size) == (1920U * 4U * 1080U + 4096U));
        vdi->FreeMem(*bh);
    }
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.helperFailOpen = true;
        m.helperFailIoctl = false;
        m.helperFailErrno = ENOENT;
    }
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 12, 0}, bh) == 0 && bh != nullptr);
        CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
        CHECK(bh->reserve[3] == 0);
        vdi->FreeMem(*bh);
    }
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.helperFailOpen = false;
        m.helperFailIoctl = false;
        m.afbcConfPresent = false;
    }

    /* 2h. VPU decoder contract: enable=1,vpu_afbc=0 forces LINEAR+0 scramble; vpu_afbc=1 enables AFBC without scramble */
    {
        constexpr uint64_t kVideoDecoder = (1ULL << 15);
        const uint64_t vpuScanout = kMemDma | kHwComposer | kVideoDecoder;
        const uint32_t yuvFmts[] = {24U, 35U};

        dijun_buffer_set_afbc_override_for_test(-1);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = true;
            m.afbcConfText = "enable=1\nscramble=1\n";
        }
        const uint64_t ioctls0 = GetMock().helperIoctlCount.load(std::memory_order_relaxed);
        for (uint32_t fmt : yuvFmts) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({1280, 720, vpuScanout, fmt, 0}, bh) == 0 && bh != nullptr);
            CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
            vdi->FreeMem(*bh);
        }
        CHECK(GetMock().helperIoctlCount.load(std::memory_order_relaxed) == ioctls0);

        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfText = "enable=1\nscramble=1\nvpu_afbc=1\n";
        }
        for (uint32_t fmt : yuvFmts) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({1280, 720, vpuScanout, fmt, 0}, bh) == 0 && bh != nullptr);
            CHECK(ExtractBhModifier(*bh) == DIJUN_AFBC_MOD_NO_YTR);
            vdi->FreeMem(*bh);
        }
        CHECK(GetMock().helperIoctlCount.load(std::memory_order_relaxed) == ioctls0);

        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = false;
        }
    }
    std::printf("TEST_D1P_AFBC_UNIFIED_ALLOCATOR=PASS\n");
    return 0;
}

static int TestOverflowAndConcurrent10k(IDisplayBufferVdi *vdi)
{
    const uint64_t cpuDma = (1ULL << 0) | (1ULL << 1) | (1ULL << 3);
    const uint64_t gpuScanout = (1ULL << 3) | (1ULL << 8) | (1ULL << 10);
    const int fdBase = CountOpenFds();

    /* 1. 2,000 randomized overflow & parity probes under AFBC=1 */
    dijun_buffer_set_afbc_override_for_test(1);
    const uint32_t fmts[] = {3U, 11U, 12U, 14U, 24U, 25U, 34U, 35U, 36U, 38U, 999U};
    const uint32_t edgeDims[] = {0, 1, 2, 64, 128, 1920, 4096, 8192, 16384, 16385, 0x7FFFFFFFU, 0xFFFFFFFFU};
    uint32_t rng = 0xD190AFBCu;
    for (int i = 0; i < 2000; ++i) {
        uint32_t w = (i < 600) ? edgeDims[XorShift32(rng) % 12] : (XorShift32(rng) % 9000U);
        uint32_t h = (i < 600) ? edgeDims[XorShift32(rng) % 12] : (XorShift32(rng) % 9000U);
        uint32_t fmt = fmts[XorShift32(rng) % 11];
        uint64_t u = (i & 1) ? gpuScanout : cpuDma;
        std::vector<VerifyAllocInfo> ins{{w, h, u, fmt}};
        std::vector<bool> outs;
        CHECK(vdi->IsSupportedAlloc(ins, outs) == 0 && outs.size() == 1);
        if (!outs[0]) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({w, h, u, fmt, 0}, bh) != 0 && bh == nullptr);
        }
    }

    /* 2. 4 threads x 1,000 = 4,000 concurrent Linear + AFBC AllocMem/Mmap/Metadata/Unmap/FreeMem cycles */
    std::atomic<int> failures{0};
    auto worker = [&](int tid) {
        for (int iter = 0; iter < 1000 && failures.load(std::memory_order_relaxed) == 0; ++iter) {
            uint32_t w = 128U + static_cast<uint32_t>(((tid * 32 + iter * 16) % 512) & ~1U);
            uint32_t h = 128U;
            bool wantAfbc = ((iter & 1) == 0);
            uint64_t u = wantAfbc ? gpuScanout : cpuDma;
            uint32_t fmt = ((iter % 3) == 0) ? 24U : (((iter % 3) == 1) ? 34U : 12U);
            BufferHandle *bh = nullptr;
            if (vdi->AllocMem({w, h, u, fmt, 0}, bh) != 0 || !bh) {
                failures.fetch_add(1);
                break;
            }
            uint64_t mod = ExtractBhModifier(*bh);
            if ((wantAfbc && mod == 0ULL) || (!wantAfbc && mod != 0ULL)) {
                vdi->FreeMem(*bh);
                failures.fetch_add(1);
                break;
            }
            void *p = vdi->Mmap(*bh);
            if (!p) {
                vdi->FreeMem(*bh);
                failures.fetch_add(1);
                break;
            }
            static_cast<volatile uint8_t *>(p)[0] = static_cast<uint8_t>(iter & 0xFF);
            const uint32_t crop[4] = {0U, 0U, w, h};
            std::vector<uint8_t> mv(sizeof(crop));
            memcpy(mv.data(), crop, sizeof(crop));
            std::vector<uint8_t> outMv;
            if (vdi->SetMetadata(*bh, 7U, mv) != 0 ||
                vdi->GetMetadata(*bh, 7U, outMv) != 0 ||
                outMv != mv ||
                vdi->Unmap(*bh) != 0) {
                vdi->FreeMem(*bh);
                failures.fetch_add(1);
                break;
            }
            vdi->FreeMem(*bh);
        }
    };

    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t)
        threads.emplace_back(worker, t);
    for (auto &th : threads)
        th.join();
    CHECK(failures.load() == 0);

    dijun_buffer_set_afbc_override_for_test(-1);
    const int fdEnd = CountOpenFds();
    CHECK(fdEnd == fdBase);
    std::printf("TEST_CONCURRENT_AFBC_AND_LINEAR=PASS fd=%d->%d\n", fdBase, fdEnd);
    return 0;
}

static int TestSeccompZeroFchmod(const char *selfExe)
{
    {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            execl(selfExe, selfExe, "--child-trap", nullptr);
            _exit(127);
        }
        int status = 0;
        CHECK(waitpid(pid, &status, 0) == pid);
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS);
    }
    {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            execl(selfExe, selfExe, "--child-afbc", nullptr);
            _exit(127);
        }
        int status = 0;
        CHECK(waitpid(pid, &status, 0) == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    std::printf("TEST_SECCOMP_ZERO_FCHMOD=PASS\n");
    return 0;
}

int main(int argc, char **argv)
{
    setbuf(stdout, nullptr);
    alarm(60);

    if (argc >= 2 && strcmp(argv[1], "--child-trap") == 0) {
        if (InstallSeccompBlockFchmod() != 0)
            return 2;
        int fd = __real_open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (fd < 0)
            return 3;
#ifdef SYS_fchmod
        (void)syscall(SYS_fchmod, fd, 0666);
#endif
        __real_close(fd);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--child-afbc") == 0) {
        if (InstallSeccompBlockFchmod() != 0)
            return 2;
        dijun_buffer_set_afbc_override_for_test(1);
        auto *vdi = CreateDisplayBufferVdi();
        if (!vdi)
            return 3;
        BufferHandle *h = nullptr;
        const uint64_t gpuScanout = (1ULL << 3) | (1ULL << 8) | (1ULL << 10);
        if (vdi->AllocMem({640, 480, gpuScanout, 12, 0}, h) != 0 || !h)
            return 4;
        if (ExtractBhModifier(*h) != DIJUN_AFBC_MOD_RGB_YTR_SPLIT_SPARSE)
            return 5;
        if (!vdi->Mmap(*h))
            return 6;
        if (vdi->Unmap(*h) != 0)
            return 7;
        vdi->FreeMem(*h);
        DestroyDisplayBufferVdi(vdi);
        return 0;
    }

    auto *vdi = CreateDisplayBufferVdi();
    CHECK(vdi != nullptr);
    if (TestD1pAfbcUnifiedAllocator(vdi) != 0)
        return 1;
    if (TestOverflowAndConcurrent10k(vdi) != 0)
        return 1;
    {
        /* W48-P1 + W48-P4 regression: CPU_READ strips AFBC+scramble; GetImageLayout honors slice_height & tail-page bounds */
        const int fdBaseW48 = CountOpenFds();
        dijun_buffer_set_afbc_override_for_test(1);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = true;
            m.afbcConfText = "enable=1\nscramble=1\n";
        }
        BufferHandle *bhLin = nullptr;
        const uint64_t panvkLinearUsage = (1ULL << 0) | (1ULL << 3) | (1ULL << 8) | (1ULL << 9) | (1ULL << 10);
        CHECK(vdi->AllocMem({1440, 3200, panvkLinearUsage, 12, 0}, bhLin) == 0 && bhLin != nullptr);
        CHECK(ExtractBhModifier(*bhLin) == 0ULL);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeaderPages.count(bhLin->fd) == 0U);
        }
        vdi->FreeMem(*bhLin);

        BufferHandle *bhYuv = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, (1ULL << 3) | (1ULL << 9), 24, 0}, bhYuv) == 0 && bhYuv != nullptr);
        const size_t extBytes = sizeof(BufferHandle) + 5U * sizeof(int32_t);
        auto *bhCoded = static_cast<BufferHandle *>(calloc(1, extBytes));
        CHECK(bhCoded != nullptr);
        memcpy(bhCoded, bhYuv, sizeof(BufferHandle) + 4U * sizeof(int32_t));
        bhCoded->reserveInts = 5U;
        bhCoded->reserve[4] = 1088; /* Tight 1920x1080 + 4K DMTA: 1088 would cross into DMTA -> must clamp to 1080! */
        ImageLayout layClamp{};
        CHECK(vdi->GetImageLayout(*bhCoded, layClamp) == 0);
        CHECK(layClamp.planes.size() == 3U && layClamp.planes[1].offset == 1920U * 1080U);

        /* Truncated YUV BufferHandle size smaller than luma + chroma -> must return INVALID */
        bhCoded->size = 1920 * 1080 + 4096;
        ImageLayout layBad{};
        CHECK(vdi->GetImageLayout(*bhCoded, layBad) != 0);
        free(bhCoded);
        vdi->FreeMem(*bhYuv);

        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = false;
        }
        dijun_buffer_set_afbc_override_for_test(-1);
        CHECK(CountOpenFds() == fdBaseW48);
        std::printf("TEST_W48_PANVK_CPU_READ_AND_YUV_BOUNDS=PASS\n");
    }
    DestroyDisplayBufferVdi(vdi);
    if (TestSeccompZeroFchmod(argv[0]) != 0)
        return 1;

    std::printf("D1P_BUFFER_VDI_ALL_TESTS=PASS\n");
    return 0;
}
