/* SPDX-License-Identifier: Apache-2.0 */
// Diagnostic logger for dijun CS40L26A pure musl Vibrator VDI (Post-W48 6-Preset Haptics Lab).
// Enforces a 256 KiB file-level cap and emits a per-boot vdi-build identity line.
#ifndef DIJUN_VIBRATOR_LOG_H
#define DIJUN_VIBRATOR_LOG_H

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace dijun_vib {

constexpr size_t kVibLogCapBytes = 256U * 1024U; // 262,144 bytes
constexpr const char *kVibPrimaryLogPath = "/data/local/tmp/dijun-vibrator-vdi.log";
constexpr const char *kVibFallbackLogPath = "/data/vendor/vibrator/dijun-vibrator-vdi.log";
constexpr const char *kVibBuildTag = "postw48-vib-6preset-lab-20261128";

enum class VibLogLevel : int {
    DEBUG = 3,
    INFO = 4,
    WARN = 5,
    ERROR = 6,
};

struct VibLogState {
    pthread_mutex_t mu;
    bool initialized;
    bool build_logged;
    bool file_capped;
    int file_fd;
    int kmsg_fd;
    size_t bytes_written;
    char boot_id[40];
    using HiLogFn = int (*)(int, int, unsigned int, const char *, const char *, ...);
    HiLogFn hilog_fn;
};

inline VibLogState &GetVibLogState() noexcept
{
    static VibLogState state = {
        PTHREAD_MUTEX_INITIALIZER,
        false,
        false,
        false,
        -1,
        -1,
        0U,
        {0},
        nullptr,
    };
    return state;
}

inline void WriteAllNoIntr(int fd, const char *buf, size_t len) noexcept
{
    if (fd < 0 || buf == nullptr || len == 0U) {
        return;
    }
    size_t off = 0U;
    while (off < len) {
        ssize_t nw = ::write(fd, buf + off, len - off);
        if (nw <= 0) {
            break;
        }
        off += static_cast<size_t>(nw);
    }
}

inline void ReadBootIdLocked(VibLogState &st) noexcept
{
    const char *boot_path = "/proc/sys/kernel/random/boot_id";
#ifdef DIJUN_HOST_TEST
    const char *override_boot = ::getenv("DIJUN_VIBRATOR_BOOT_ID_FILE");
    if (override_boot != nullptr && override_boot[0] != '\0') {
        boot_path = override_boot;
    }
#endif
    int fd = ::open(boot_path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t nr = ::read(fd, st.boot_id, sizeof(st.boot_id) - 1U);
        ::close(fd);
        if (nr > 0) {
            st.boot_id[nr] = '\0';
            for (ssize_t i = 0; i < nr; ++i) {
                if (st.boot_id[i] == '\n' || st.boot_id[i] == '\r') {
                    st.boot_id[i] = '\0';
                    break;
                }
            }
            if (st.boot_id[0] != '\0') {
                return;
            }
        }
    }
    ::snprintf(st.boot_id, sizeof(st.boot_id), "unknown");
}

inline void OpenLogSinksLocked(VibLogState &st) noexcept
{
    if (st.initialized) {
        return;
    }
    st.initialized = true;
    ReadBootIdLocked(st);

    const char *primary_path = kVibPrimaryLogPath;
    const char *fallback_path = kVibFallbackLogPath;
#ifdef DIJUN_HOST_TEST
    const char *env_log = ::getenv("DIJUN_VIBRATOR_LOG_PATH");
    if (env_log != nullptr && env_log[0] != '\0') {
        primary_path = env_log;
        fallback_path = nullptr;
    } else {
        primary_path = nullptr;
        fallback_path = nullptr;
    }
#endif

    if (primary_path != nullptr) {
        st.file_fd = ::open(primary_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    }
    if (st.file_fd < 0 && fallback_path != nullptr) {
        st.file_fd = ::open(fallback_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    }
    if (st.file_fd >= 0) {
        struct stat sb {};
        if (::fstat(st.file_fd, &sb) == 0 && sb.st_size > 0) {
            st.bytes_written = static_cast<size_t>(sb.st_size);
        }
        if (st.bytes_written >= kVibLogCapBytes) {
#ifndef DIJUN_HOST_TEST
            const char *reopen_path = (primary_path != nullptr) ? primary_path : fallback_path;
            int rfd = (reopen_path != nullptr)
                          ? ::open(reopen_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666)
                          : -1;
            if (rfd >= 0) {
                ::close(st.file_fd);
                st.file_fd = rfd;
                st.bytes_written = 0U;
                st.file_capped = false;
            } else {
                st.file_capped = true;
            }
#else
            st.file_capped = true;
#endif
        }
    }

#ifdef DIJUN_HOST_TEST
    const char *env_kmsg = ::getenv("DIJUN_VIBRATOR_KMSG_PATH");
    if (env_kmsg != nullptr && env_kmsg[0] != '\0') {
        st.kmsg_fd = ::open(env_kmsg, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    }
#else
    st.kmsg_fd = ::open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
#endif

    void *sym = ::dlsym(RTLD_DEFAULT, "HiLogPrint");
    if (sym != nullptr) {
        ::memcpy(&st.hilog_fn, &sym, sizeof(sym));
    }
}

inline void EmitFormattedLocked(VibLogState &st, VibLogLevel lvl, const char *body) noexcept
{
    struct timespec ts {};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    long sec = static_cast<long>(ts.tv_sec);
    long msec = ts.tv_nsec / 1000000L;

    const char *lvl_tag = "I";
    int kmsg_prio = 6;
    switch (lvl) {
        case VibLogLevel::DEBUG: lvl_tag = "D"; kmsg_prio = 7; break;
        case VibLogLevel::INFO:  lvl_tag = "I"; kmsg_prio = 6; break;
        case VibLogLevel::WARN:  lvl_tag = "W"; kmsg_prio = 4; break;
        case VibLogLevel::ERROR: lvl_tag = "E"; kmsg_prio = 3; break;
    }

    char file_line[640];
    int flen = ::snprintf(file_line, sizeof(file_line),
                          "[%ld.%03ld] [%s] dijun-vibrator-vdi: %s\n",
                          sec, msec, lvl_tag, body);
    if (flen > 0) {
        size_t ulen = static_cast<size_t>(flen) < sizeof(file_line)
                          ? static_cast<size_t>(flen)
                          : (sizeof(file_line) - 1U);
        if (st.file_fd >= 0 && !st.file_capped) {
            constexpr size_t kCapReserve = 96U;
            if (st.bytes_written + ulen + kCapReserve <= kVibLogCapBytes) {
                WriteAllNoIntr(st.file_fd, file_line, ulen);
                st.bytes_written += ulen;
            } else {
                st.file_capped = true;
                char cap_msg[96];
                int clen = ::snprintf(cap_msg, sizeof(cap_msg),
                                      "[%ld.%03ld] [W] dijun-vibrator-vdi: log-cap-reached bytes=%zu limit=%zu capped=1\n",
                                      sec, msec, st.bytes_written, kVibLogCapBytes);
                if (clen > 0) {
                    size_t culen = static_cast<size_t>(clen) < sizeof(cap_msg)
                                       ? static_cast<size_t>(clen)
                                       : (sizeof(cap_msg) - 1U);
                    if (st.bytes_written + culen <= kVibLogCapBytes) {
                        WriteAllNoIntr(st.file_fd, cap_msg, culen);
                        st.bytes_written += culen;
                    }
                }
            }
        }
    }

    if (st.kmsg_fd >= 0 && lvl >= VibLogLevel::INFO) {
        char kline[576];
        int klen = ::snprintf(kline, sizeof(kline), "<%d>dijun-vibrator-vdi: %s\n", kmsg_prio, body);
        if (klen > 0) {
            size_t uklen = static_cast<size_t>(klen) < sizeof(kline)
                               ? static_cast<size_t>(klen)
                               : (sizeof(kline) - 1U);
            WriteAllNoIntr(st.kmsg_fd, kline, uklen);
        }
    }

    if (st.hilog_fn != nullptr && lvl >= VibLogLevel::INFO) {
        st.hilog_fn(3 /* LOG_CORE */, static_cast<int>(lvl), 0xD002564U, "DijunVibVdi", "%{public}s", body);
    }
}

inline void EnsureBuildIdentityLoggedLocked(VibLogState &st) noexcept
{
    if (st.build_logged) {
        return;
    }
    st.build_logged = true;
    char id_buf[256];
    ::snprintf(id_buf, sizeof(id_buf),
               "vdi-build component=vibrator-vdi tag=%s abi=v1_1_35slot boot=%s pid=%d capped=%d",
               kVibBuildTag, st.boot_id, static_cast<int>(::getpid()), st.file_capped ? 1 : 0);
    EmitFormattedLocked(st, VibLogLevel::INFO, id_buf);
}

inline void VibLog(VibLogLevel lvl, const char *fmt, ...) noexcept
#if defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 2, 3)))
#endif
;

inline void VibLog(VibLogLevel lvl, const char *fmt, ...) noexcept
{
    if (fmt == nullptr) {
        return;
    }
    char body[480];
    va_list ap;
    va_start(ap, fmt);
    int n = ::vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    body[sizeof(body) - 1U] = '\0';

    VibLogState &st = GetVibLogState();
    ::pthread_mutex_lock(&st.mu);
    OpenLogSinksLocked(st);
    EnsureBuildIdentityLoggedLocked(st);
    EmitFormattedLocked(st, lvl, body);
    ::pthread_mutex_unlock(&st.mu);
}

inline void ResetVibLoggerForTest() noexcept
{
#ifdef DIJUN_HOST_TEST
    VibLogState &st = GetVibLogState();
    ::pthread_mutex_lock(&st.mu);
    if (st.file_fd >= 0) {
        ::close(st.file_fd);
        st.file_fd = -1;
    }
    if (st.kmsg_fd >= 0) {
        ::close(st.kmsg_fd);
        st.kmsg_fd = -1;
    }
    st.initialized = false;
    st.build_logged = false;
    st.file_capped = false;
    st.bytes_written = 0U;
    st.boot_id[0] = '\0';
    ::pthread_mutex_unlock(&st.mu);
#endif
}

} // namespace dijun_vib

#endif // DIJUN_VIBRATOR_LOG_H
