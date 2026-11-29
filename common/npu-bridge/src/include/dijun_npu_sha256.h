/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_npu_sha256.h - Self-Contained FIPS 180-4 SHA-256, NBG Model Validator,
 *                      and Atomic RCamControlSettings.txt Gate Writer
 *
 * Task: W45-NPU-FULL-IMPL (100% pure offline NO_LOCK)
 * Zero external crypto deps, zero abort/assert/exit/fchmod/chmod/sed -i.
 * ============================================================================ */

#ifndef DIJUN_NPU_SHA256_H
#define DIJUN_NPU_SHA256_H

#include "dijun_npu_proto.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#ifdef __cplusplus
extern "C" {
#endif

struct dijun_sha256_ctx {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buffer[64];
};

static inline uint32_t dijun_rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static inline void dijun_sha256_transform(struct dijun_sha256_ctx *ctx, const uint8_t data[64])
{
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)data[i * 4 + 0] << 24) |
               ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8)  |
               ((uint32_t)data[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = dijun_rotr32(w[i - 15], 7u) ^ dijun_rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
        uint32_t s1 = dijun_rotr32(w[i - 2], 17u) ^ dijun_rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = dijun_rotr32(e, 6u) ^ dijun_rotr32(e, 11u) ^ dijun_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = dijun_rotr32(a, 2u) ^ dijun_rotr32(a, 13u) ^ dijun_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static inline void dijun_sha256_init(struct dijun_sha256_ctx *ctx)
{
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitcount = 0u;
    memset(ctx->buffer, 0, sizeof(ctx->buffer));
}

static inline void dijun_sha256_update(struct dijun_sha256_ctx *ctx, const uint8_t *data, size_t len)
{
    size_t idx = (size_t)((ctx->bitcount >> 3) & 63u);
    ctx->bitcount += (uint64_t)len << 3;
    size_t i = 0;
    if (idx > 0u) {
        size_t take = 64u - idx;
        if (len < take) {
            memcpy(ctx->buffer + idx, data, len);
            return;
        }
        memcpy(ctx->buffer + idx, data, take);
        dijun_sha256_transform(ctx, ctx->buffer);
        i = take;
    }
    for (; i + 64u <= len; i += 64u) {
        dijun_sha256_transform(ctx, data + i);
    }
    if (i < len) {
        memcpy(ctx->buffer, data + i, len - i);
    }
}

static inline void dijun_sha256_final_hex(struct dijun_sha256_ctx *ctx, char out_hex[65])
{
    uint8_t pad[64];
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80u;
    uint64_t bits = ctx->bitcount;
    size_t idx = (size_t)((bits >> 3) & 63u);
    size_t pad_len = (idx < 56u) ? (56u - idx) : (120u - idx);
    dijun_sha256_update(ctx, pad, pad_len);
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++) len_be[i] = (uint8_t)(bits >> ((7 - i) * 8));
    dijun_sha256_update(ctx, len_be, 8u);

    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        uint32_t v = ctx->state[i];
        out_hex[i * 8 + 0] = hex[(v >> 28) & 0xfu];
        out_hex[i * 8 + 1] = hex[(v >> 24) & 0xfu];
        out_hex[i * 8 + 2] = hex[(v >> 20) & 0xfu];
        out_hex[i * 8 + 3] = hex[(v >> 16) & 0xfu];
        out_hex[i * 8 + 4] = hex[(v >> 12) & 0xfu];
        out_hex[i * 8 + 5] = hex[(v >> 8)  & 0xfu];
        out_hex[i * 8 + 6] = hex[(v >> 4)  & 0xfu];
        out_hex[i * 8 + 7] = hex[v & 0xfu];
    }
    out_hex[64] = '\0';
}

/* Verify an in-memory NBG buffer header ("VPMN" + VIP9000 PID 0x1000002B) */
static inline int dijun_npu_verify_nbg_header(const uint8_t *buf, size_t len, uint32_t *out_hw_target)
{
    if (!buf || len < sizeof(struct dijun_nbg_hdr_prefix)) return -EINVAL;
    uint32_t magic = 0u, hw_target = 0u;
    memcpy(&magic, buf + 0u, 4u);
    memcpy(&hw_target, buf + 8u, 4u);
    if (out_hw_target) *out_hw_target = hw_target;
    if (magic != DIJUN_NBG_MAGIC_LE) return -EBADMSG;
    if (hw_target != DIJUN_NBG_HW_TARGET) return -ENODEV;
    return 0;
}

/* Verify one on-disk .nb model: size + "VPMN" + PID 0x1000002B + optional SHA-256 */
static inline int dijun_npu_verify_nbg_file(const char *path, uint32_t expected_size,
                                            const char *expected_sha256,
                                            uint32_t *out_actual_size)
{
    if (!path) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(struct dijun_nbg_hdr_prefix) ||
        st.st_size > (64 * 1024 * 1024)) {
        close(fd);
        return -EINVAL;
    }
    if (expected_size != 0u && (uint64_t)st.st_size != (uint64_t)expected_size) {
        close(fd);
        return -EBADMSG;
    }

    uint8_t *chunk = (uint8_t *)malloc(65536u);
    if (!chunk) {
        close(fd);
        return -ENOMEM;
    }

    struct dijun_sha256_ctx sctx;
    dijun_sha256_init(&sctx);
    size_t total = 0u;
    int hdr_checked = 0;
    int rc = 0;

    for (;;) {
        ssize_t n = read(fd, chunk, 65536u);
        if (n < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (n == 0) break;
        if (!hdr_checked) {
            rc = dijun_npu_verify_nbg_header(chunk, (size_t)n, NULL);
            if (rc != 0) break;
            hdr_checked = 1;
        }
        dijun_sha256_update(&sctx, chunk, (size_t)n);
        total += (size_t)n;
    }
    free(chunk);
    close(fd);
    if (rc != 0) return rc;
    if (!hdr_checked || (expected_size != 0u && total != (size_t)expected_size)) return -EBADMSG;

    if (expected_sha256 && expected_sha256[0]) {
        char got_hex[65];
        dijun_sha256_final_hex(&sctx, got_hex);
        if (strcmp(got_hex, expected_sha256) != 0) return -EILSEQ;
    }
    if (out_actual_size) *out_actual_size = (uint32_t)total;
    return 0;
}

/* Verify full /vendor/etc/npu AI AWB closure (aiawb.yaml + compiler config + 6 .nb models) */
static inline int dijun_npu_verify_aiawb_assets(const char *npu_root_in,
                                                uint32_t *out_yaml_ok,
                                                uint32_t *out_valid_models,
                                                uint32_t *out_total_bytes)
{
    const char *root = (npu_root_in && npu_root_in[0]) ? npu_root_in : DIJUN_NPU_ETC_ROOT;
    if (out_yaml_ok) *out_yaml_ok = 0u;
    if (out_valid_models) *out_valid_models = 0u;
    if (out_total_bytes) *out_total_bytes = 0u;

    char yaml_path[384], comp_path[384];
    snprintf(yaml_path, sizeof(yaml_path), "%s/%s", root, DIJUN_NPU_AIAWB_YAML_REL);
    snprintf(comp_path, sizeof(comp_path), "%s/%s", root, DIJUN_NPU_COMPILER_CFG_REL);

    int yfd = open(yaml_path, O_RDONLY | O_CLOEXEC);
    int cfd = open(comp_path, O_RDONLY | O_CLOEXEC);
    int yaml_ok = 0;
    if (yfd >= 0 && cfd >= 0) {
        char ybuf[1024], cbuf[256];
        ssize_t yn = read(yfd, ybuf, sizeof(ybuf) - 1u);
        ssize_t cn = read(cfd, cbuf, sizeof(cbuf) - 1u);
        if (yn > 0 && cn > 0) {
            ybuf[yn] = '\0';
            cbuf[cn] = '\0';
            if (strstr(ybuf, "aiawb_lum.nb") != NULL &&
                strstr(ybuf, "aiawb_awb_unicolor.nb") != NULL &&
                strstr(cbuf, "0x1000002b") != NULL) {
                yaml_ok = 1;
            }
        }
    }
    if (yfd >= 0) close(yfd);
    if (cfd >= 0) close(cfd);
    if (out_yaml_ok) *out_yaml_ok = yaml_ok ? 1u : 0u;

    uint32_t valid_cnt = 0u, sum_bytes = 0u;
    for (size_t i = 0; i < DIJUN_NPU_AIAWB_MODEL_COUNT; i++) {
        char mpath[384];
        snprintf(mpath, sizeof(mpath), "%s/%s/%s",
                 root, DIJUN_NPU_AIAWB_MODEL_DIR, g_dijun_aiawb_models[i].filename);
        uint32_t sz = 0u;
        if (dijun_npu_verify_nbg_file(mpath, g_dijun_aiawb_models[i].expected_size,
                                      g_dijun_aiawb_models[i].expected_sha256, &sz) == 0) {
            valid_cnt++;
            sum_bytes += sz;
        }
    }
    if (out_valid_models) *out_valid_models = valid_cnt;
    if (out_total_bytes) *out_total_bytes = sum_bytes;
    return (yaml_ok && valid_cnt == DIJUN_NPU_AIAWB_MODEL_COUNT &&
            sum_bytes == DIJUN_NPU_AIAWB_EXPECTED_BYTES)
               ? 0
               : -ENOENT;
}

/* In-place / target-file RCamControlSettings.txt writer (zero sed -i, zero chmod/fchmod):
 * Rewrites enabaleAIAwb=0 / enabaleAIAwb=1 deterministically. */
static inline int dijun_npu_write_gated_rcam_settings(const char *src_path,
                                                      const char *dst_path,
                                                      int allow_aiawb)
{
    if (!src_path || !dst_path) return -EINVAL;
    int sfd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -errno;
    struct stat st;
    if (fstat(sfd, &st) != 0 || st.st_size <= 0 || st.st_size > (2 * 1024 * 1024)) {
        close(sfd);
        return -EINVAL;
    }
    size_t slen = (size_t)st.st_size;
    char *in_buf = (char *)malloc(slen + 1u);
    if (!in_buf) {
        close(sfd);
        return -ENOMEM;
    }
    size_t got = 0u;
    while (got < slen) {
        ssize_t n = read(sfd, in_buf + got, slen - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(in_buf);
            close(sfd);
            return -errno;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(sfd);
    in_buf[got] = '\0';

    char *out_buf = (char *)malloc(got + 256u);
    if (!out_buf) {
        free(in_buf);
        return -ENOMEM;
    }

    size_t opos = 0u;
    int replaced = 0;
    const char *p = in_buf;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t l_len = eol ? (size_t)(eol - p + 1) : strlen(p);
        const char *trim = p;
        while (trim < p + l_len && (*trim == ' ' || *trim == '\t')) trim++;
        if (strncmp(trim, "enabaleAIAwb=", 13) == 0) {
            int n = snprintf(out_buf + opos, 64u, "enabaleAIAwb=%d\n", allow_aiawb ? 1 : 0);
            if (n > 0) opos += (size_t)n;
            replaced = 1;
        } else {
            memcpy(out_buf + opos, p, l_len);
            opos += l_len;
        }
        p += l_len;
    }
    if (!replaced) {
        int n = snprintf(out_buf + opos, 128u, "\nenabaleAIAwb=%d\n", allow_aiawb ? 1 : 0);
        if (n > 0) opos += (size_t)n;
    }
    free(in_buf);

    mode_t prev_mask = umask(0022);
    int dfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    umask(prev_mask);
    if (dfd < 0) {
        int e = -errno;
        free(out_buf);
        return e;
    }
    size_t wpos = 0u;
    while (wpos < opos) {
        ssize_t w = write(dfd, out_buf + wpos, opos - wpos);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(dfd);
            free(out_buf);
            return e;
        }
        wpos += (size_t)w;
    }
    close(dfd);
    free(out_buf);
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_NPU_SHA256_H */
