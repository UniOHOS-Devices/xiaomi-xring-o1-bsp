/* SPDX-License-Identifier: Apache-2.0
 * dijun_mtk_mnl_proto.h - Bounded little-endian MTK T800 HAL <-> gnss_daemon UDP codecs
 *
 * Uses canonical wire structs and IDs from dijun_gnss_proto.h (single source of truth).
 */
#ifndef DIJUN_MTK_MNL_PROTO_H
#define DIJUN_MTK_MNL_PROTO_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "dijun_gnss_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MTK_MNL_MAX_DGRAM_BYTES 65536U

#if defined(__LP64__) && !defined(__cplusplus)
_Static_assert(sizeof(MtkGpsLocationWire) == 0x58, "MtkGpsLocationWire must be 88 bytes");
_Static_assert(offsetof(MtkGpsLocationWire, lat) == 0x08, "lat @ +0x08");
_Static_assert(offsetof(MtkGpsLocationWire, h_accuracy) == 0x28, "h_accuracy @ +0x28");
_Static_assert(offsetof(MtkGpsLocationWire, timestamp) == 0x38, "timestamp @ +0x38");
_Static_assert(offsetof(MtkGpsLocationWire, elapsed_realtime_ns) == 0x48, "elapsed_realtime_ns @ +0x48");
_Static_assert(sizeof(MtkGnssSvItemWire) == 0x20, "MtkGnssSvItemWire must be 32 bytes");
_Static_assert(offsetof(MtkGnssSvItemWire, flags) == 0x10, "flags @ +0x10");
_Static_assert(offsetof(MtkGnssSvItemWire, carrier_frequency) == 0x14, "carrier_frequency @ +0x14");
_Static_assert(sizeof(MtkGnssSvInfoWire) == 0x1868, "MtkGnssSvInfoWire must be 6248 bytes");
#endif

static inline int mtk_put_byte(uint8_t *buf, size_t cap, size_t *off, uint8_t v)
{
    if (*off + 1U > cap) {
        return -1;
    }
    buf[(*off)++] = v;
    return 0;
}

static inline int mtk_put_int(uint8_t *buf, size_t cap, size_t *off, int32_t v)
{
    if (*off + 4U > cap) {
        return -1;
    }
    uint32_t u = (uint32_t)v;
    buf[*off + 0U] = (uint8_t)(u & 0xffU);
    buf[*off + 1U] = (uint8_t)((u >> 8) & 0xffU);
    buf[*off + 2U] = (uint8_t)((u >> 16) & 0xffU);
    buf[*off + 3U] = (uint8_t)((u >> 24) & 0xffU);
    *off += 4U;
    return 0;
}

static inline int mtk_put_long(uint8_t *buf, size_t cap, size_t *off, int64_t v)
{
    if (*off + 8U > cap) {
        return -1;
    }
    uint64_t u = (uint64_t)v;
    for (size_t i = 0; i < 8U; ++i) {
        buf[*off + i] = (uint8_t)((u >> (i * 8U)) & 0xffU);
    }
    *off += 8U;
    return 0;
}

static inline int mtk_put_float(uint8_t *buf, size_t cap, size_t *off, float v)
{
    uint32_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return mtk_put_int(buf, cap, off, (int32_t)u);
}

static inline int mtk_put_double(uint8_t *buf, size_t cap, size_t *off, double v)
{
    uint64_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return mtk_put_long(buf, cap, off, (int64_t)u);
}

static inline int mtk_put_binary(uint8_t *buf, size_t cap, size_t *off, const void *data, uint32_t len)
{
    if (*off + 4U + (size_t)len > cap) {
        return -1;
    }
    if (mtk_put_int(buf, cap, off, (int32_t)len) != 0) {
        return -1;
    }
    if (len > 0U && data) {
        memcpy(buf + *off, data, len);
        *off += len;
    }
    return 0;
}

static inline int mtk_put_string(uint8_t *buf, size_t cap, size_t *off, const char *s)
{
    if (!s) {
        return mtk_put_byte(buf, cap, off, 0U);
    }
    size_t slen = strlen(s);
    uint32_t wire_len = (uint32_t)(slen + 1U);
    if (*off + 1U + 4U + (size_t)wire_len > cap) {
        return -1;
    }
    buf[(*off)++] = 1U;
    if (mtk_put_int(buf, cap, off, (int32_t)wire_len) != 0) {
        return -1;
    }
    memcpy(buf + *off, s, slen);
    buf[*off + slen] = '\0';
    *off += (size_t)wire_len;
    return 0;
}

static inline int mtk_get_int(const uint8_t *buf, size_t len, size_t *off, int32_t *out)
{
    if (*off + 4U > len) {
        return -1;
    }
    uint32_t u = ((uint32_t)buf[*off + 0U]) |
                 ((uint32_t)buf[*off + 1U] << 8) |
                 ((uint32_t)buf[*off + 2U] << 16) |
                 ((uint32_t)buf[*off + 3U] << 24);
    *off += 4U;
    *out = (int32_t)u;
    return 0;
}

static inline int mtk_get_long(const uint8_t *buf, size_t len, size_t *off, int64_t *out)
{
    if (*off + 8U > len) {
        return -1;
    }
    uint64_t u = 0;
    for (size_t i = 0; i < 8U; ++i) {
        u |= ((uint64_t)buf[*off + i]) << (i * 8U);
    }
    *off += 8U;
    *out = (int64_t)u;
    return 0;
}

static inline int mtk_get_binary(const uint8_t *buf, size_t len, size_t *off,
                                 void *dst, size_t dst_cap, size_t *out_copied)
{
    int32_t blen = 0;
    if (mtk_get_int(buf, len, off, &blen) != 0 || blen < 0) {
        return -1;
    }
    size_t avail = len - *off;
    size_t take = (size_t)blen;
    if (take > avail) {
        take = avail;
    }
    size_t copy_n = take < dst_cap ? take : dst_cap;
    if (copy_n > 0U && dst) {
        memcpy(dst, buf + *off, copy_n);
    }
    *off += take;
    if (out_copied) {
        *out_copied = copy_n;
    }
    return 0;
}

static inline int mtk_get_string(const uint8_t *buf, size_t len, size_t *off,
                                 char *dst, size_t dst_cap, size_t *out_strlen)
{
    if (dst && dst_cap > 0U) {
        dst[0] = '\0';
    }
    if (out_strlen) {
        *out_strlen = 0U;
    }
    if (*off + 1U > len) {
        return -1;
    }
    uint8_t present = buf[(*off)++];
    if (present == 0U) {
        return 0;
    }
    int32_t slen = 0;
    if (mtk_get_int(buf, len, off, &slen) != 0 || slen <= 0) {
        return -1;
    }
    size_t avail = len - *off;
    size_t take = (size_t)slen;
    if (take > avail) {
        take = avail;
    }
    if (dst && dst_cap > 0U) {
        size_t copy_n = take < (dst_cap - 1U) ? take : (dst_cap - 1U);
        if (copy_n > 0U) {
            memcpy(dst, buf + *off, copy_n);
        }
        dst[copy_n] = '\0';
        if (out_strlen) {
            *out_strlen = strlen(dst);
        }
    }
    *off += take;
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_MTK_MNL_PROTO_H */
