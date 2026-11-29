/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Minimal -nostdlib++ C++17 runtime support for Bionic AArch64 PIE executables.
 * Provides operator new/delete and std::__ndk1::mutex backed directly by
 * malloc/free and pthread_mutex_* so no libc++.a / libunwind / abort@LIBC is pulled.
 */
#include <cstddef>
#include <cstdlib>
#include <mutex>
#include <new>
#include <pthread.h>

namespace std {
const nothrow_t nothrow{};
} // namespace std

void *operator new(std::size_t sz)
{
    return std::malloc(sz ? sz : 1U);
}

void *operator new[](std::size_t sz)
{
    return std::malloc(sz ? sz : 1U);
}

void *operator new(std::size_t sz, const std::nothrow_t &) noexcept
{
    return std::malloc(sz ? sz : 1U);
}

void *operator new[](std::size_t sz, const std::nothrow_t &) noexcept
{
    return std::malloc(sz ? sz : 1U);
}

void operator delete(void *p) noexcept
{
    std::free(p);
}

void operator delete[](void *p) noexcept
{
    std::free(p);
}

void operator delete(void *p, std::size_t) noexcept
{
    std::free(p);
}

void operator delete[](void *p, std::size_t) noexcept
{
    std::free(p);
}

namespace std {
inline namespace __ndk1 {

mutex::~mutex() noexcept
{
    (void)pthread_mutex_destroy(&__m_);
}

void mutex::lock()
{
    (void)pthread_mutex_lock(&__m_);
}

bool mutex::try_lock() noexcept
{
    return pthread_mutex_trylock(&__m_) == 0;
}

void mutex::unlock() noexcept
{
    (void)pthread_mutex_unlock(&__m_);
}

} // namespace __ndk1
} // namespace std
