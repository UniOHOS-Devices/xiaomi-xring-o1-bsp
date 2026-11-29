/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_diag.h - Bounded non-intrusive diagnostic logger for Fingerprint VDI
 * Strictly ZERO fchmod(), ZERO abort/assert/exit, ZERO PII/token plaintext.
 */
#ifndef DIJUN_FP_DIAG_H
#define DIJUN_FP_DIAG_H

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace dijun_fp_diag {
namespace {

static constexpr size_t kDiagCapBytes = 256u * 1024u;
static constexpr const char *kDefaultDiagPath = "/data/vendor/fingerprint_vdi_diag.log";

static inline uint64_t MonoMs()
{
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static inline const char *ResolveDiagPath()
{
#if defined(DIJUN_HOST_TEST_BUILD)
    const char *env = std::getenv("DIJUN_FP_DIAG_LOG");
    if (env != nullptr && env[0] != '\0') {
        return env;
    }
    return nullptr;
#else
    const char *env = std::getenv("DIJUN_FP_DIAG_LOG");
    if (env != nullptr && env[0] == '/') {
        return env;
    }
    return kDefaultDiagPath;
#endif
}

static inline void WriteAllFd(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n <= 0) {
            break;
        }
        off += static_cast<size_t>(n);
    }
}

static pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_diag_banner_emitted = false;
static uint32_t g_diag_rotations = 0u;
static bool g_diag_capped = false;

static inline void Log(const char *role_tag, const char *fmt, ...)
{
    const char *path = ResolveDiagPath();
    if (path == nullptr || role_tag == nullptr || fmt == nullptr) {
        return;
    }

    pthread_mutex_lock(&g_diag_mu);
    if (g_diag_capped) {
        pthread_mutex_unlock(&g_diag_mu);
        return;
    }

    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    if (fd < 0) {
        pthread_mutex_unlock(&g_diag_mu);
        return;
    }

    struct stat sb {};
    size_t cur_size = 0;
    if (fstat(fd, &sb) == 0 && sb.st_size > 0) {
        cur_size = static_cast<size_t>(sb.st_size);
    }

    uint64_t ms = MonoMs();
    long pid = static_cast<long>(getpid());
    unsigned uid = static_cast<unsigned>(getuid());

    if (cur_size >= kDiagCapBytes) {
        if (g_diag_rotations < 2u) {
            close(fd);
            char prev_path[320];
            int pn = std::snprintf(prev_path, sizeof(prev_path), "%s.prev", path);
            if (pn > 0 && static_cast<size_t>(pn) < sizeof(prev_path)) {
                (void)std::rename(path, prev_path);
            }
            fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
            if (fd < 0) {
                pthread_mutex_unlock(&g_diag_mu);
                return;
            }
            ++g_diag_rotations;
            size_t prev_bytes = cur_size;
            cur_size = 0u;
            g_diag_banner_emitted = false;
            char rot_line[192];
            int rn = std::snprintf(rot_line, sizeof(rot_line),
                                   "vdi-log role=%s mono_ms=%llu pid=%ld uid=%u rotated=1 prev_bytes=%zu\n",
                                   role_tag, static_cast<unsigned long long>(ms), pid, uid, prev_bytes);
            if (rn > 0) {
                size_t rlen = static_cast<size_t>(rn);
                if (rlen >= sizeof(rot_line)) {
                    rlen = sizeof(rot_line) - 1u;
                }
                WriteAllFd(fd, rot_line, rlen);
                cur_size += rlen;
            }
        } else {
            char cap_line[160];
            int cn = std::snprintf(cap_line, sizeof(cap_line),
                                   "vdi-log role=%s mono_ms=%llu pid=%ld uid=%u existing_bytes=%zu capped=1\n",
                                   role_tag, static_cast<unsigned long long>(ms), pid, uid, cur_size);
            if (cn > 0) {
                size_t wlen = static_cast<size_t>(cn);
                if (wlen >= sizeof(cap_line)) {
                    wlen = sizeof(cap_line) - 1u;
                }
                WriteAllFd(fd, cap_line, wlen);
            }
            g_diag_capped = true;
            close(fd);
            pthread_mutex_unlock(&g_diag_mu);
            return;
        }
    }

    if (!g_diag_banner_emitted) {
        char hdr[224];
        int hn = std::snprintf(hdr, sizeof(hdr),
                               "vdi-build tag=%s mono_ms=%llu pid=%ld uid=%u existing_bytes=%zu capped=0\n",
                               role_tag, static_cast<unsigned long long>(ms), pid, uid, cur_size);
        if (hn > 0) {
            size_t hlen = static_cast<size_t>(hn);
            if (hlen >= sizeof(hdr)) {
                hlen = sizeof(hdr) - 1u;
            }
            WriteAllFd(fd, hdr, hlen);
            cur_size += hlen;
        }
        g_diag_banner_emitted = true;
    }

    if (cur_size < kDiagCapBytes) {
        char body[320];
        va_list ap;
        va_start(ap, fmt);
        int bn = std::vsnprintf(body, sizeof(body), fmt, ap);
        va_end(ap);
        if (bn < 0) {
            body[0] = '\0';
        }
        char line[448];
        int ln = std::snprintf(line, sizeof(line),
                               "[%s] mono_ms=%llu pid=%ld uid=%u %s\n",
                               role_tag, static_cast<unsigned long long>(ms), pid, uid, body);
        if (ln > 0) {
            size_t llen = static_cast<size_t>(ln);
            if (llen >= sizeof(line)) {
                llen = sizeof(line) - 1u;
            }
            if (cur_size + llen > kDiagCapBytes) {
                llen = kDiagCapBytes - cur_size;
            }
            if (llen > 0) {
                WriteAllFd(fd, line, llen);
            }
        }
    }

    close(fd);
    pthread_mutex_unlock(&g_diag_mu);
}

} // namespace
} // namespace dijun_fp_diag

#endif /* DIJUN_FP_DIAG_H */
