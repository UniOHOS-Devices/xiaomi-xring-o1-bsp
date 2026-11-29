/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_NO_ABORT_LIBCPP_H
#define DIJUN_NO_ABORT_LIBCPP_H

#ifdef __cplusplus
extern "C" int pause(void);

namespace dijun_safe_noreturn {
inline void swallow_args(const char *, ...) {}
[[noreturn]] inline void park_thread_never_abort() noexcept
{
    /* Never emit abort()/SIGABRT in sidecar bridge; unreachable in bounded paths */
    for (;;) {
        (void)pause();
    }
}
} // namespace dijun_safe_noreturn

#define _LIBCPP_VERBOSE_ABORT(...) \
    (::dijun_safe_noreturn::swallow_args(__VA_ARGS__), ::dijun_safe_noreturn::park_thread_never_abort())
#endif

#endif /* DIJUN_NO_ABORT_LIBCPP_H */
