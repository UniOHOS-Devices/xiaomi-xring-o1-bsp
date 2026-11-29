/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace {

constexpr const char *kDdrVoteDevAbs = "/dev/ddr_vote_dev";
constexpr unsigned int kDdrVoteIoctlCmd = 0x6c6c0001u;
constexpr uint32_t kVoteMinDataRateMbps = 2u;
constexpr uint32_t kPreviewMinDataRateMbps = 1672u;

} // namespace

namespace RCam {

enum DdrCameraMode : int {
    DDR_CAMERA_MODE_UNKNOWN = 0,
};

struct DdrConfiguration {
    uint16_t flags;
    uint16_t pad;
    uint32_t voteType;
    uint32_t voteValue;
};

class __attribute__((visibility("default"))) RUtilsDdrDvfs {
public:
    RUtilsDdrDvfs();
    ~RUtilsDdrDvfs();

    static RUtilsDdrDvfs *GetInstance();

    int Initialize();
    int UnInitialize();
    void InitializeCameraOperationModeMapDdrDvfsConfiguration();
    int DdrDvfsAcquire(int &handle, DdrCameraMode mode, unsigned int duration);
    int DdrDvfsRelease(int handle);
    int DdrDvfsClearAll();

    void ResetStateLocked();

private:
    int fd_;
    int next_handle_;
    int degraded_mode_;
    pthread_mutex_t lock_;
};

namespace {

pthread_once_t g_once = PTHREAD_ONCE_INIT;
alignas(RUtilsDdrDvfs) unsigned char g_inst_storage[sizeof(RUtilsDdrDvfs)];
RUtilsDdrDvfs *g_inst_ptr = nullptr;

void init_singleton_once()
{
    memset(g_inst_storage, 0, sizeof(g_inst_storage));
    g_inst_ptr = reinterpret_cast<RUtilsDdrDvfs *>(g_inst_storage);
    g_inst_ptr->ResetStateLocked();
    (void)g_inst_ptr->Initialize();
}

} // namespace

void RUtilsDdrDvfs::ResetStateLocked()
{
    fd_ = -1;
    next_handle_ = 1;
    degraded_mode_ = 0;
    pthread_mutex_init(&lock_, nullptr);
}

RUtilsDdrDvfs::RUtilsDdrDvfs()
    : fd_(-1),
      next_handle_(1),
      degraded_mode_(0),
      lock_(PTHREAD_MUTEX_INITIALIZER)
{
    (void)Initialize();
}

RUtilsDdrDvfs::~RUtilsDdrDvfs()
{
    (void)UnInitialize();
    pthread_mutex_destroy(&lock_);
}

RUtilsDdrDvfs *RUtilsDdrDvfs::GetInstance()
{
    pthread_once(&g_once, init_singleton_once);
    return g_inst_ptr;
}

int RUtilsDdrDvfs::Initialize()
{
    pthread_mutex_lock(&lock_);
    if (fd_ >= 0) {
        pthread_mutex_unlock(&lock_);
        return 0;
    }
    int open_fd = open(kDdrVoteDevAbs, O_RDWR | O_CLOEXEC);
    if (open_fd >= 0) {
        fd_ = open_fd;
        degraded_mode_ = 0;
    } else {
        fd_ = -1;
        degraded_mode_ = 1;
    }
    pthread_mutex_unlock(&lock_);
    return 0;
}

int RUtilsDdrDvfs::UnInitialize()
{
    pthread_mutex_lock(&lock_);
    if (fd_ >= 0) {
        close(fd_);
        fd_ = -1;
    }
    pthread_mutex_unlock(&lock_);
    return 0;
}

void RUtilsDdrDvfs::InitializeCameraOperationModeMapDdrDvfsConfiguration()
{
}

int RUtilsDdrDvfs::DdrDvfsAcquire(int &handle, DdrCameraMode mode, unsigned int duration)
{
    (void)mode;
    (void)duration;

    pthread_mutex_lock(&lock_);
    int h = (handle > 0) ? handle : next_handle_++;
    if (next_handle_ > 256) {
        next_handle_ = 1;
    }
    handle = h;

    if (fd_ >= 0) {
        const unsigned long packed =
            (static_cast<unsigned long>(kVoteMinDataRateMbps & 0xffffu) << 16) |
            (static_cast<unsigned long>(kPreviewMinDataRateMbps) << 32);
        if (ioctl(fd_, kDdrVoteIoctlCmd, packed) != 0) {
            degraded_mode_ = 1;
        }
    }
    pthread_mutex_unlock(&lock_);
    return 0;
}

int RUtilsDdrDvfs::DdrDvfsRelease(int handle)
{
    (void)handle;
    return 0;
}

int RUtilsDdrDvfs::DdrDvfsClearAll()
{
    return 0;
}

} // namespace RCam
