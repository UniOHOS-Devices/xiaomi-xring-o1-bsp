/* SPDX-License-Identifier: Apache-2.0
 * w41r5_common.c - Shared utilities, redline guards, EROFS loop mounter, CRC32 & SHA-256.
 * Strictly zero abort(), zero fchmod(), zero open(/dev/dri/card0).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w41r5_common.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

uint64_t w41r5_mono_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

uint64_t w41r5_mono_ms(void) {
    return w41r5_mono_us() / 1000ULL;
}

void w41r5_str_copy(char *dst, size_t cap, const char *src) {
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

size_t w41r5_json_escape(const char *src, char *dst, size_t cap) {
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
        } else if (c == '\r') {
            if (di + 2 >= cap) break;
            dst[di++] = '\\';
            dst[di++] = 'r';
        } else if (c == '\t') {
            if (di + 2 >= cap) break;
            dst[di++] = '\\';
            dst[di++] = 't';
        } else if (c >= 0x20) {
            dst[di++] = (char)c;
        }
    }
    dst[di] = '\0';
    return di;
}

int w41r5_join_root(char *dst, size_t cap, const char *sysroot, const char *rel_path) {
    if (!dst || cap < 2 || !rel_path || rel_path[0] != '/') {
        return W41R5_ERR_ARG;
    }
    if (!sysroot || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0) {
        int n = snprintf(dst, cap, "%s", rel_path);
        return (n > 0 && (size_t)n < cap) ? W41R5_OK : W41R5_ERR_NAMETOOLONG;
    }
    size_t slen = strlen(sysroot);
    while (slen > 1 && sysroot[slen - 1] == '/') {
        --slen;
    }
    int n = snprintf(dst, cap, "%.*s%s", (int)slen, sysroot, rel_path);
    return (n > 0 && (size_t)n < cap) ? W41R5_OK : W41R5_ERR_NAMETOOLONG;
}

int w41r5_mkdir_p(const char *path, unsigned int mode) {
    if (!path || path[0] != '/') {
        return W41R5_ERR_ARG;
    }
    char tmp[W41R5_PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) {
        return W41R5_ERR_NAMETOOLONG;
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
            (void)chmod(tmp, (mode_t)mode);
            *p = '/';
        }
    }
    if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
        return -errno;
    }
    (void)chmod(tmp, (mode_t)mode);
    return W41R5_OK;
}

static int ensure_parent_dir(const char *file_path) {
    const char *slash = strrchr(file_path, '/');
    if (!slash || slash == file_path) {
        return W41R5_OK;
    }
    size_t dlen = (size_t)(slash - file_path);
    if (dlen >= W41R5_PATH_MAX) {
        return W41R5_ERR_NAMETOOLONG;
    }
    char dir[W41R5_PATH_MAX];
    memcpy(dir, file_path, dlen);
    dir[dlen] = '\0';
    return w41r5_mkdir_p(dir, 0755);
}

int w41r5_read_file(const char *path, void *buf, size_t cap, size_t *out_len) {
    if (!path || !buf || cap == 0) {
        return W41R5_ERR_ARG;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    uint8_t *dst = (uint8_t *)buf;
    size_t total = 0;
    while (total < cap) {
        ssize_t n = read(fd, dst + total, cap - total);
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
    if (out_len) {
        *out_len = total;
    }
    return W41R5_OK;
}

int w41r5_read_text(const char *path, char *buf, size_t cap, size_t *out_len) {
    if (!path || !buf || cap < 2) {
        return W41R5_ERR_ARG;
    }
    size_t got = 0;
    int rc = w41r5_read_file(path, buf, cap - 1, &got);
    if (rc != W41R5_OK) {
        buf[0] = '\0';
        return rc;
    }
    buf[got] = '\0';
    if (out_len) {
        *out_len = got;
    }
    return W41R5_OK;
}

int w41r5_write_text_direct(const char *path, const char *data, size_t len) {
    if (!path || !data) {
        return W41R5_ERR_ARG;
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
    return W41R5_OK;
}

int w41r5_write_text_atomic(const char *path, const char *data, size_t len) {
    if (!path || !data) {
        return W41R5_ERR_ARG;
    }
    (void)ensure_parent_dir(path);
    char tmp[W41R5_PATH_MAX + 32];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%d.%llu",
                     path, (int)getpid(), (unsigned long long)(w41r5_mono_us() & 0xFFFFFU));
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        return W41R5_ERR_NAMETOOLONG;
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
    return W41R5_OK;
}

int w41r5_read_long(const char *path, long *out_val) {
    if (!path || !out_val) {
        return W41R5_ERR_ARG;
    }
    char buf[64];
    size_t n = 0;
    int rc = w41r5_read_text(path, buf, sizeof(buf), &n);
    if (rc != W41R5_OK || n == 0) {
        return (rc != W41R5_OK) ? rc : W41R5_ERR_IO;
    }
    char *endp = NULL;
    errno = 0;
    long v = strtol(buf, &endp, 10);
    if (errno != 0 || endp == buf) {
        return W41R5_ERR_IO;
    }
    *out_val = v;
    return W41R5_OK;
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

static bool str_contains_ci(const char *hay, const char *needle_lower) {
    if (!hay || !needle_lower) return false;
    size_t nlen = strlen(needle_lower);
    if (nlen == 0) return true;
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] != '\0' &&
               tolower((unsigned char)hay[i + j]) == (unsigned char)needle_lower[j]) {
            ++j;
        }
        if (j == nlen) return true;
    }
    return false;
}

bool w41r5_is_hb4_forbidden(const char *s) {
    if (!s) return false;
    return (str_contains_ci(s, "macos") ||
            str_contains_ci(s, "darwin") ||
            str_contains_ci(s, "xnu") ||
            str_contains_ci(s, "mach-o") ||
            str_contains_ci(s, "macho") ||
            str_contains_ci(s, "applesilicon"));
}

bool w41r5_is_forbidden_token(const char *path_or_name) {
    if (!path_or_name || path_or_name[0] == '\0') {
        return true;
    }
    static const char *const kRedlineTokens[] = {
        "/dev/block/", "block/sd", "/dev/sd", "sda", "sdb", "sdc", "sdd", "sde", "sdf",
        "rpmb", "nvme", "by-name/xloader", "by-name/xrse", "by-name/xhee",
        "by-name/xspm", "by-name/xsps", "by-name/bl2", "by-name/uefi", "by-name/tee",
        "boot_a", "init_boot_a", "vendor_boot_a", "dtbo_a", "vbmeta_a", "system_a", "vendor_a",
        "nvdata", "nvcfg", "nvram", "protect_f", "protect_s", "proinfo", "oeminfo",
        "/mnt/vendor/persist", "/mnt/vendor/firmware", "/mnt/vendor/mdota",
        "ttyACM", "/dev/dri/card0", "dri/card0", "/dev/mem", "/dev/kmem", "/dev/kmsg"
    };
    for (size_t i = 0; i < sizeof(kRedlineTokens) / sizeof(kRedlineTokens[0]); ++i) {
        if (strstr(path_or_name, kRedlineTokens[i]) != NULL) {
            return true;
        }
    }
    return false;
}

int w41r5_validate_safe_path(const char *path, const char *required_prefix,
                             char *err_buf, size_t err_cap) {
    if (!path || path[0] != '/') {
        w41r5_str_copy(err_buf, err_cap, "path_not_absolute");
        return W41R5_ERR_ARG;
    }
    size_t len = strlen(path);
    if (len >= W41R5_PATH_MAX) {
        w41r5_str_copy(err_buf, err_cap, "path_too_long");
        return W41R5_ERR_NAMETOOLONG;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c == 0x7F) {
            w41r5_str_copy(err_buf, err_cap, "path_contains_control_char");
            return W41R5_ERR_TRAVERSAL;
        }
    }
    if (has_dotdot_segment(path)) {
        w41r5_str_copy(err_buf, err_cap, "path_traversal_dotdot_blocked");
        return W41R5_ERR_TRAVERSAL;
    }
    if (w41r5_is_forbidden_token(path)) {
        w41r5_str_copy(err_buf, err_cap, "redline_forbidden_target_blocked");
        return W41R5_ERR_REDLINE;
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
            return W41R5_ERR_TRAVERSAL;
        }
    }
    return W41R5_OK;
}

int w41r5_mount_erofs_loop_ro(const char *erofs_img_path, const char *mount_point,
                              bool dry_run, char *out_loop_dev, size_t loop_cap) {
    char err[128] = {0};
    if (!erofs_img_path || !mount_point) {
        return W41R5_ERR_ARG;
    }
    if (w41r5_validate_safe_path(erofs_img_path, NULL, err, sizeof(err)) != W41R5_OK ||
        w41r5_validate_safe_path(mount_point, NULL, err, sizeof(err)) != W41R5_OK) {
        return W41R5_ERR_REDLINE;
    }
    if (out_loop_dev && loop_cap > 0) {
        out_loop_dev[0] = '\0';
    }
    if (dry_run) {
        w41r5_str_copy(out_loop_dev, loop_cap, "/dev/block/loop_dryrun");
        return W41R5_OK;
    }

    /* Idempotency check: see if mount_point is already mounted as erofs ro */
    char mounts_buf[16384];
    if (w41r5_read_text("/proc/mounts", mounts_buf, sizeof(mounts_buf), NULL) == W41R5_OK) {
        const char *p = mounts_buf;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            if (llen > 0 && llen < 1024) {
                char line[1024];
                memcpy(line, p, llen);
                line[llen] = '\0';
                char dev[256] = {0}, mp[256] = {0}, fs[64] = {0}, opts[256] = {0};
                if (sscanf(line, "%255s %255s %63s %255s", dev, mp, fs, opts) >= 4) {
                    if (strcmp(mp, mount_point) == 0 && strcmp(fs, "erofs") == 0) {
                        w41r5_str_copy(out_loop_dev, loop_cap, dev);
                        return W41R5_OK;
                    }
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }

    struct stat st;
    if (stat(erofs_img_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return -ENOENT;
    }
    (void)w41r5_mkdir_p(mount_point, 0755);

    int ctl = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
    if (ctl < 0) {
        return -errno;
    }
    int nr = ioctl(ctl, LOOP_CTL_GET_FREE);
    close(ctl);
    if (nr < 0) {
        return -errno;
    }

    char ldev[64];
    snprintf(ldev, sizeof(ldev), "/dev/block/loop%d", nr);
    if (access(ldev, F_OK) != 0) {
        snprintf(ldev, sizeof(ldev), "/dev/loop%d", nr);
        if (access(ldev, F_OK) != 0) {
            (void)mknod(ldev, S_IFBLK | 0600, makedev(7, (unsigned int)nr));
        }
    }

    int ifd = open(erofs_img_path, O_RDONLY | O_CLOEXEC);
    if (ifd < 0) {
        return -errno;
    }
    int lfd = open(ldev, O_RDWR | O_CLOEXEC);
    if (lfd < 0) {
        int e = -errno;
        close(ifd);
        return e;
    }
    if (ioctl(lfd, LOOP_SET_FD, ifd) != 0) {
        int e = -errno;
        close(lfd);
        close(ifd);
        return e;
    }
    struct loop_info64 li;
    memset(&li, 0, sizeof(li));
    li.lo_flags = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR;
    w41r5_str_copy((char *)li.lo_file_name, sizeof(li.lo_file_name), erofs_img_path);
    (void)ioctl(lfd, LOOP_SET_STATUS64, &li);
    close(ifd);

    int mrc = mount(ldev, mount_point, "erofs", MS_RDONLY | MS_NODEV | MS_NOSUID,
                    "defcontext=u:object_r:system_file:s0");
    if (mrc != 0) {
        mrc = mount(ldev, mount_point, "erofs", MS_RDONLY | MS_NODEV | MS_NOSUID, NULL);
    }
    int err_no = (mrc == 0) ? W41R5_OK : -errno;
    if (mrc != 0) {
        (void)ioctl(lfd, LOOP_CLR_FD, 0);
    }
    close(lfd);
    if (err_no == W41R5_OK && out_loop_dev && loop_cap > 0) {
        w41r5_str_copy(out_loop_dev, loop_cap, ldev);
    }
    return err_no;
}

int w41r5_unix_send_cmd(const char *sock_path, const char *line,
                        char *reply_buf, size_t reply_cap, int timeout_ms) {
    if (!sock_path || !line || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return W41R5_ERR_ARG;
    }
    if (reply_buf && reply_cap > 0) {
        reply_buf[0] = '\0';
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    if (timeout_ms <= 0) {
        timeout_ms = 250;
    }
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    w41r5_str_copy(addr.sun_path, sizeof(addr.sun_path), sock_path);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }

    char msg[1024];
    int mlen = snprintf(msg, sizeof(msg), "%s\n", line);
    if (mlen <= 0 || (size_t)mlen >= sizeof(msg)) {
        close(fd);
        return W41R5_ERR_NAMETOOLONG;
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
    return W41R5_OK;
}

/* ---------- Deterministic IEEE 802.3 CRC32 ---------- */

uint32_t w41r5_crc32_update(uint32_t crc, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = ~crc;
    for (size_t i = 0; i < len; ++i) {
        c ^= p[i];
        for (int b = 0; b < 8; ++b) {
            c = (c >> 1) ^ (0xEDB88320U & (0U - (c & 1U)));
        }
    }
    return ~c;
}

uint32_t w41r5_crc32(const void *data, size_t len) {
    return w41r5_crc32_update(0U, data, len);
}

/* ---------- Deterministic FIPS 180-4 SHA-256 ---------- */

static const uint32_t kSha256K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_block(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)blk[i * 4] << 24) |
               ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) |
               ((uint32_t)blk[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

void w41r5_sha256(const void *data, size_t len, uint8_t out_digest[32]) {
    uint32_t st[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    while (off + 64 <= len) {
        sha256_block(st, p + off);
        off += 64;
    }
    uint8_t pad[128];
    memset(pad, 0, sizeof(pad));
    size_t rem = len - off;
    if (rem > 0) {
        memcpy(pad, p + off, rem);
    }
    pad[rem] = 0x80U;
    size_t pad_blocks = (rem < 56) ? 1 : 2;
    uint64_t bits = (uint64_t)len * 8ULL;
    size_t len_pos = pad_blocks * 64 - 8;
    for (int i = 0; i < 8; ++i) {
        pad[len_pos + i] = (uint8_t)((bits >> (56 - i * 8)) & 0xFFU);
    }
    for (size_t b = 0; b < pad_blocks; ++b) {
        sha256_block(st, pad + b * 64);
    }
    for (int i = 0; i < 8; ++i) {
        out_digest[i * 4]     = (uint8_t)((st[i] >> 24) & 0xFFU);
        out_digest[i * 4 + 1] = (uint8_t)((st[i] >> 16) & 0xFFU);
        out_digest[i * 4 + 2] = (uint8_t)((st[i] >> 8) & 0xFFU);
        out_digest[i * 4 + 3] = (uint8_t)(st[i] & 0xFFU);
    }
}

void w41r5_sha256_hex(const void *data, size_t len, char out_hex[65]) {
    static const char kHex[] = "0123456789abcdef";
    uint8_t dg[32];
    w41r5_sha256(data, len, dg);
    for (int i = 0; i < 32; ++i) {
        out_hex[i * 2]     = kHex[(dg[i] >> 4) & 0xFU];
        out_hex[i * 2 + 1] = kHex[dg[i] & 0xFU];
    }
    out_hex[64] = '\0';
}
