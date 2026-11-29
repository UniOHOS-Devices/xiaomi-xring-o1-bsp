/* SPDX-License-Identifier: Apache-2.0
 * w41_common.c - Safe I/O, monotonic clock, UNIX IPC, and partition/GPT redline enforcement.
 * Zero abort(), zero fchmod(), zero emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w41_common.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

uint64_t w41_mono_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

uint64_t w41_mono_ms(void) {
    return w41_mono_us() / 1000ULL;
}

void w41_str_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

size_t w41_json_escape(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) {
        return 0;
    }
    size_t di = 0;
    if (!src) {
        dst[0] = '\0';
        return 0;
    }
    for (size_t i = 0; src[i] != '\0' && di + 2 < cap; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (di + 2 >= cap) break;
            dst[di++] = '\\';
            dst[di++] = (char)c;
        } else if (c == '\n') {
            if (di + 2 >= cap) break;
            dst[di++] = '\\';
            dst[di++] = 'n';
        } else if (c == '\r' || c == '\t') {
            dst[di++] = ' ';
        } else if (c >= 0x20) {
            dst[di++] = (char)c;
        }
    }
    dst[di] = '\0';
    return di;
}

int w41_join_root(char *dst, size_t cap, const char *sysroot, const char *rel_path) {
    if (!dst || cap < 2 || !rel_path || rel_path[0] != '/') {
        return W41_ERR_ARG;
    }
    if (!sysroot || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0) {
        int n = snprintf(dst, cap, "%s", rel_path);
        return (n > 0 && (size_t)n < cap) ? W41_OK : W41_ERR_NAMETOOLONG;
    }
    size_t slen = strlen(sysroot);
    while (slen > 1 && sysroot[slen - 1] == '/') {
        --slen;
    }
    int n = snprintf(dst, cap, "%.*s%s", (int)slen, sysroot, rel_path);
    return (n > 0 && (size_t)n < cap) ? W41_OK : W41_ERR_NAMETOOLONG;
}

int w41_mkdir_p(const char *path, unsigned int mode) {
    if (!path || path[0] != '/') {
        return W41_ERR_ARG;
    }
    char tmp[W41_PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) {
        return W41_ERR_NAMETOOLONG;
    }
    memcpy(tmp, path, len + 1);
    while (len > 1 && tmp[len - 1] == '/') {
        tmp[--len] = '\0';
    }
    for (char *p = tmp + 1; *p != '\0'; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
                return -errno;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
        return -errno;
    }
    return W41_OK;
}

static int ensure_parent_dir(const char *file_path) {
    const char *slash = strrchr(file_path, '/');
    if (!slash || slash == file_path) {
        return W41_OK;
    }
    size_t dlen = (size_t)(slash - file_path);
    if (dlen >= W41_PATH_MAX) {
        return W41_ERR_NAMETOOLONG;
    }
    char dir[W41_PATH_MAX];
    memcpy(dir, file_path, dlen);
    dir[dlen] = '\0';
    return w41_mkdir_p(dir, 0755);
}

int w41_read_text(const char *path, char *buf, size_t cap, size_t *out_len) {
    if (!path || !buf || cap < 2) {
        return W41_ERR_ARG;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    if (out_len) {
        *out_len = total;
    }
    return W41_OK;
}

int w41_write_text_direct(const char *path, const char *data, size_t len) {
    if (!path || !data) {
        return W41_ERR_ARG;
    }
    (void)ensure_parent_dir(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        off += (size_t)w;
    }
    close(fd);
    return W41_OK;
}

int w41_write_text_atomic(const char *path, const char *data, size_t len) {
    if (!path || !data) {
        return W41_ERR_ARG;
    }
    (void)ensure_parent_dir(path);
    char tmp[W41_PATH_MAX + 24];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        return W41_ERR_NAMETOOLONG;
    }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            (void)unlink(tmp);
            return e;
        }
        off += (size_t)w;
    }
    close(fd);
    if (rename(tmp, path) != 0) {
        int e = -errno;
        (void)unlink(tmp);
        return e;
    }
    return W41_OK;
}

int w41_read_long(const char *path, long *out_val) {
    if (!path || !out_val) {
        return W41_ERR_ARG;
    }
    char buf[64];
    size_t n = 0;
    int rc = w41_read_text(path, buf, sizeof(buf), &n);
    if (rc != W41_OK || n == 0) {
        return (rc != W41_OK) ? rc : W41_ERR_IO;
    }
    char *endp = NULL;
    errno = 0;
    long v = strtol(buf, &endp, 10);
    if (errno != 0 || endp == buf) {
        return W41_ERR_IO;
    }
    *out_val = v;
    return W41_OK;
}

static bool has_dotdot_segment(const char *p) {
    const char *cur = p;
    while (*cur != '\0') {
        while (*cur == '/') ++cur;
        const char *seg = cur;
        while (*cur != '\0' && *cur != '/') ++cur;
        size_t slen = (size_t)(cur - seg);
        if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
            return true;
        }
    }
    return false;
}

int w41_validate_safe_path(const char *path, const char *required_prefix,
                           char *err_buf, size_t err_cap) {
    if (!path || path[0] != '/') {
        w41_str_copy(err_buf, err_cap, "path_not_absolute");
        return W41_ERR_ARG;
    }
    size_t len = strlen(path);
    if (len >= W41_PATH_MAX) {
        w41_str_copy(err_buf, err_cap, "path_too_long");
        return W41_ERR_NAMETOOLONG;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c == 0x7F) {
            w41_str_copy(err_buf, err_cap, "path_contains_control_char");
            return W41_ERR_TRAVERSAL;
        }
    }
    if (has_dotdot_segment(path)) {
        w41_str_copy(err_buf, err_cap, "path_traversal_dotdot_blocked");
        return W41_ERR_TRAVERSAL;
    }

    /* Supreme Storage Redline: Block physical UFS LUN / GPT / L2 bootchain / _a slot / baseband UFS */
    static const char *const kRedlineTokens[] = {
        "/dev/block/sd", "/dev/sd", "by-name/xloader", "by-name/xrse", "by-name/xhee",
        "by-name/xspm", "by-name/xsps", "by-name/bl2", "by-name/uefi", "by-name/tee",
        "boot_a", "init_boot_a", "vendor_boot_a", "dtbo_a", "vbmeta_a", "system_a", "vendor_a",
        "/nvdata", "/nvcfg", "/protect_f", "/protect_s", "/mnt/vendor/persist",
        "/mnt/vendor/firmware", "/mnt/vendor/mdota", "ttyACM"
    };
    for (size_t i = 0; i < sizeof(kRedlineTokens) / sizeof(kRedlineTokens[0]); ++i) {
        if (strstr(path, kRedlineTokens[i]) != NULL) {
            if (err_buf && err_cap > 0) {
                snprintf(err_buf, err_cap, "redline_forbidden_target:%s", kRedlineTokens[i]);
            }
            return W41_ERR_REDLINE_PATH;
        }
    }

    if (required_prefix && required_prefix[0] != '\0') {
        size_t plen = strlen(required_prefix);
        while (plen > 1 && required_prefix[plen - 1] == '/') {
            --plen;
        }
        if (strncmp(path, required_prefix, plen) != 0 ||
            (path[plen] != '\0' && path[plen] != '/')) {
            if (err_buf && err_cap > 0) {
                snprintf(err_buf, err_cap, "outside_allowed_prefix:%s", required_prefix);
            }
            return W41_ERR_TRAVERSAL;
        }
    }
    return W41_OK;
}

int w41_unix_send_cmd(const char *sock_path, const char *line,
                      char *reply_buf, size_t reply_cap, int timeout_ms) {
    if (!sock_path || !line || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return W41_ERR_ARG;
    }
    if (reply_buf && reply_cap > 0) {
        reply_buf[0] = '\0';
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    if (timeout_ms <= 0) {
        timeout_ms = 200;
    }
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    w41_str_copy(addr.sun_path, sizeof(addr.sun_path), sock_path);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }

    char msg[512];
    int mlen = snprintf(msg, sizeof(msg), "%s\n", line);
    if (mlen <= 0 || (size_t)mlen >= sizeof(msg)) {
        close(fd);
        return W41_ERR_NAMETOOLONG;
    }
    size_t sent = 0;
    while (sent < (size_t)mlen) {
        ssize_t w = send(fd, msg + sent, (size_t)mlen - sent, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        sent += (size_t)w;
    }

    if (reply_buf && reply_cap > 1) {
        size_t rtot = 0;
        while (rtot + 1 < reply_cap) {
            ssize_t r = recv(fd, reply_buf + rtot, reply_cap - 1 - rtot, 0);
            if (r < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (r == 0) break;
            rtot += (size_t)r;
            if (memchr(reply_buf, '\n', rtot) != NULL) break;
        }
        reply_buf[rtot] = '\0';
        while (rtot > 0 && (reply_buf[rtot - 1] == '\n' || reply_buf[rtot - 1] == '\r')) {
            reply_buf[--rtot] = '\0';
        }
    }
    close(fd);
    return W41_OK;
}
