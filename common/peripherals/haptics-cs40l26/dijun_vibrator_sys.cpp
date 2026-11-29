/* SPDX-License-Identifier: Apache-2.0 */
#include "dijun_vibrator_sys.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace dijun_vib {
namespace {

size_t RealListEventNodes(char paths[kMaxInputEventNodes][kMaxInputPathLen]) noexcept
{
#ifdef DIJUN_HOST_TEST
    (void)paths;
    // Offline safety rail: never scan real /dev/input on host test builds unless mock is installed.
    return 0U;
#else
    size_t count = 0U;
    DIR *dir = ::opendir("/dev/input");
    if (dir != nullptr) {
        while (count < kMaxInputEventNodes) {
            struct dirent *ent = ::readdir(dir);
            if (ent == nullptr) {
                break;
            }
            if (::strncmp(ent->d_name, "event", 5U) == 0 && ent->d_name[5] >= '0' && ent->d_name[5] <= '9') {
                ::snprintf(paths[count], kMaxInputPathLen, "/dev/input/%s", ent->d_name);
                ++count;
            }
        }
        ::closedir(dir);
    }
    if (count == 0U) {
        // Fallback deterministic probe order when /dev/input directory listing is restricted
        for (size_t i = 0U; i < 16U && count < kMaxInputEventNodes; ++i) {
            ::snprintf(paths[count], kMaxInputPathLen, "/dev/input/event%zu", i);
            ++count;
        }
    }
    return count;
#endif
}

int RealOpen(const char *path, int flags) noexcept
{
#ifdef DIJUN_HOST_TEST
    (void)path;
    (void)flags;
    errno = EPERM;
    return -1;
#else
    if (path == nullptr) {
        errno = EINVAL;
        return -1;
    }
    return ::open(path, flags | O_CLOEXEC);
#endif
}

int RealClose(int fd) noexcept
{
#ifdef DIJUN_HOST_TEST
    (void)fd;
    return 0;
#else
    if (fd < 0) {
        return 0;
    }
    return ::close(fd);
#endif
}

int RealIoctlPtr(int fd, unsigned long req, void *arg) noexcept
{
#ifdef DIJUN_HOST_TEST
    (void)fd;
    (void)req;
    (void)arg;
    errno = EPERM;
    return -1;
#else
    return ::ioctl(fd, req, arg);
#endif
}

int RealIoctlInt(int fd, unsigned long req, int arg) noexcept
{
#ifdef DIJUN_HOST_TEST
    (void)fd;
    (void)req;
    (void)arg;
    errno = EPERM;
    return -1;
#else
    return ::ioctl(fd, req, arg);
#endif
}

ssize_t RealWrite(int fd, const void *buf, size_t len) noexcept
{
#ifdef DIJUN_HOST_TEST
    (void)fd;
    (void)buf;
    (void)len;
    errno = EPERM;
    return -1;
#else
    return ::write(fd, buf, len);
#endif
}

const DijunVibSysOps kDefaultSysOps = {
    &RealListEventNodes,
    &RealOpen,
    &RealClose,
    &RealIoctlPtr,
    &RealIoctlInt,
    &RealWrite,
};

#ifdef DIJUN_HOST_TEST
const DijunVibSysOps *g_override_ops = nullptr;
#endif

} // namespace

const DijunVibSysOps &GetVibSysOps() noexcept
{
#ifdef DIJUN_HOST_TEST
    if (g_override_ops != nullptr) {
        return *g_override_ops;
    }
#endif
    return kDefaultSysOps;
}

#ifdef DIJUN_HOST_TEST
void SetVibSysOpsForTest(const DijunVibSysOps *custom_ops) noexcept
{
    g_override_ops = custom_ops;
}
#endif

} // namespace dijun_vib
