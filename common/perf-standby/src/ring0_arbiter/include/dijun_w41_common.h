/* SPDX-License-Identifier: Apache-2.0
 * dijun_w41_common.h - Common thread-safe utilities & storage redline guards
 * for Wave 4.1 Hyper-Convergence Runtime (w41-anco-linux-dp-fusion).
 *
 * Hard safety invariants:
 *   - ZERO physical GPT / LUN partition table / _a slot / L2 bootchain operations
 *   - ZERO abort(), __assert_fail(), exit(), fchmod(), chmod(), emutls
 *   - Strict path canonicalization & traversal prevention
 */
#ifndef DIJUN_W41_COMMON_H
#define DIJUN_W41_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W41_PATH_MAX 512

enum {
    W41_OK                  = 0,
    W41_ERR_ARG             = -22,
    W41_ERR_IO              = -5,
    W41_ERR_PERM            = -1,
    W41_ERR_NOENT           = -2,
    W41_ERR_BUSY            = -16,
    W41_ERR_NAMETOOLONG     = -36,
    W41_ERR_REDLINE_PATH    = -1001,
    W41_ERR_TRAVERSAL       = -1002,
    W41_ERR_HB4_FORBIDDEN   = -1003,
    W41_ERR_TIMEOUT         = -110
};

uint64_t w41_mono_us(void);
uint64_t w41_mono_ms(void);

void w41_str_copy(char *dst, size_t cap, const char *src);
size_t w41_json_escape(const char *src, char *dst, size_t cap);

int w41_join_root(char *dst, size_t cap, const char *sysroot, const char *rel_path);
int w41_mkdir_p(const char *path, unsigned int mode);

int w41_read_text(const char *path, char *buf, size_t cap, size_t *out_len);
int w41_write_text_atomic(const char *path, const char *data, size_t len);
int w41_write_text_direct(const char *path, const char *data, size_t len);
int w41_read_long(const char *path, long *out_val);

/* Supreme storage & partition redline check:
 * Rejects '..', NUL/control chars, physical block/GPT/LUN paths, _a slot paths,
 * L2 bootchain names (xloader/xrse/xhee/xspm/xsps/bl2/uefi/tee), and 8 baseband UFS parts.
 */
int w41_validate_safe_path(const char *path, const char *required_prefix,
                           char *err_buf, size_t err_cap);

/* Non-blocking / bounded-timeout UNIX domain stream command helper */
int w41_unix_send_cmd(const char *sock_path, const char *line,
                      char *reply_buf, size_t reply_cap, int timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_W41_COMMON_H */
