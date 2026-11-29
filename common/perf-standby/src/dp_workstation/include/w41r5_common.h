/* SPDX-License-Identifier: Apache-2.0
 * w41r5_common.h - Shared thread-safe primitives, CRC32/SHA256, EROFS loop mounter,
 * and strict storage/device redline guards for Wave 4.1 R5 Debian Workstation.
 *
 * Hard safety invariants:
 *   - ZERO abort(), __assert_fail(), fchmod(), chmod(), emutls
 *   - ZERO open/close on /dev/dri/card0
 *   - ZERO access to UFS block/sd*, rpmb0, nvdata/baseband, L2 bootchain, _a slot, ttyACM*
 */
#ifndef DIJUN_W41R5_COMMON_H
#define DIJUN_W41R5_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W41R5_PATH_MAX 512

enum {
    W41R5_OK                = 0,
    W41R5_ERR_ARG           = -22,
    W41R5_ERR_IO            = -5,
    W41R5_ERR_PERM          = -1,
    W41R5_ERR_NOENT         = -2,
    W41R5_ERR_BUSY          = -16,
    W41R5_ERR_NOMEM         = -12,
    W41R5_ERR_NAMETOOLONG   = -36,
    W41R5_ERR_TIMEOUT       = -110,
    W41R5_ERR_REDLINE       = -1001,
    W41R5_ERR_TRAVERSAL     = -1002,
    W41R5_ERR_HB4_FORBIDDEN = -1003,
    W41R5_ERR_SAFETY_GUARD  = -1004
};

uint64_t w41r5_mono_us(void);
uint64_t w41r5_mono_ms(void);

void w41r5_str_copy(char *dst, size_t cap, const char *src);
size_t w41r5_json_escape(const char *src, char *dst, size_t cap);
int w41r5_join_root(char *dst, size_t cap, const char *sysroot, const char *rel_path);
int w41r5_mkdir_p(const char *path, unsigned int mode);

int w41r5_read_file(const char *path, void *buf, size_t cap, size_t *out_len);
int w41r5_read_text(const char *path, char *buf, size_t cap, size_t *out_len);
int w41r5_write_text_direct(const char *path, const char *data, size_t len);
int w41r5_write_text_atomic(const char *path, const char *data, size_t len);
int w41r5_read_long(const char *path, long *out_val);

/* Redline path & device node validation */
bool w41r5_is_forbidden_token(const char *path_or_name);
bool w41r5_is_hb4_forbidden(const char *s);
int w41r5_validate_safe_path(const char *path, const char *required_prefix,
                             char *err_buf, size_t err_cap);

/* LOOP_CTL_GET_FREE + LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR EROFS mounter */
int w41r5_mount_erofs_loop_ro(const char *erofs_img_path, const char *mount_point,
                              bool dry_run, char *out_loop_dev, size_t loop_cap);

/* Bounded UNIX domain stream client */
int w41r5_unix_send_cmd(const char *sock_path, const char *line,
                        char *reply_buf, size_t reply_cap, int timeout_ms);

/* Deterministic IEEE 802.3 CRC32 & FIPS 180-4 SHA-256 */
uint32_t w41r5_crc32_update(uint32_t crc, const void *data, size_t len);
uint32_t w41r5_crc32(const void *data, size_t len);
void w41r5_sha256(const void *data, size_t len, uint8_t out_digest[32]);
void w41r5_sha256_hex(const void *data, size_t len, char out_hex[65]);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_W41R5_COMMON_H */
