/* SPDX-License-Identifier: Apache-2.0 */
// Thin OS abstraction layer for CS40L26A evdev operations.
// Allows deterministic offline host mocking without ever touching real /dev/input/*.
#ifndef DIJUN_VIBRATOR_SYS_H
#define DIJUN_VIBRATOR_SYS_H

#include <cstddef>
#include <cstdint>
#include <sys/types.h>

namespace dijun_vib {

constexpr size_t kMaxInputEventNodes = 32U;
constexpr size_t kMaxInputPathLen = 64U;

struct DijunVibSysOps {
    // Populates paths[0..count-1] with candidate "/dev/input/eventN" paths; returns count.
    size_t (*list_event_nodes)(char paths[kMaxInputEventNodes][kMaxInputPathLen]) noexcept;
    int (*open_fn)(const char *path, int flags) noexcept;
    int (*close_fn)(int fd) noexcept;
    int (*ioctl_ptr_fn)(int fd, unsigned long req, void *arg) noexcept;
    int (*ioctl_int_fn)(int fd, unsigned long req, int arg) noexcept;
    ssize_t (*write_fn)(int fd, const void *buf, size_t len) noexcept;
};

const DijunVibSysOps &GetVibSysOps() noexcept;

#ifdef DIJUN_HOST_TEST
void SetVibSysOpsForTest(const DijunVibSysOps *custom_ops) noexcept;
#endif

} // namespace dijun_vib

#endif // DIJUN_VIBRATOR_SYS_H
