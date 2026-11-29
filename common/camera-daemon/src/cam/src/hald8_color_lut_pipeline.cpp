/* SPDX-License-Identifier: Apache-2.0 */
#include "hald8_color_lut_pipeline.h"
#include "cam_wire_protocol.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

static void copy_cstr_safe(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline uint32_t rd_be32(const uint8_t *p)
{
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

static inline void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

static uint32_t compute_adler32(const uint8_t *data, size_t len)
{
    constexpr uint32_t kMod = 65521u;
    uint32_t a = 1u;
    uint32_t b = 0u;
    size_t i = 0u;
    while (i < len) {
        size_t chunk = len - i;
        if (chunk > 5552u) chunk = 5552u;
        for (size_t k = 0u; k < chunk; ++k) {
            a += data[i + k];
            b += a;
        }
        a %= kMod;
        b %= kMod;
        i += chunk;
    }
    return (b << 16) | a;
}

static uint32_t compute_crc32_png(const uint8_t *type4, const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    auto step_byte = [&](uint8_t byte_val) {
        crc ^= static_cast<uint32_t>(byte_val);
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    };
    for (size_t i = 0u; i < 4u; ++i) step_byte(type4[i]);
    for (size_t i = 0u; i < len; ++i) step_byte(data[i]);
    return crc ^ 0xFFFFFFFFu;
}

/* ============================================================================
 * Minimal Self-Contained RFC 1950 / RFC 1951 Zlib + DEFLATE Decompressor
 * (-nostdlib++ safe, strict bounds checking, zero external libz dependency)
 * ============================================================================ */
struct BitReader {
    const uint8_t *src;
    size_t len;
    size_t byte_pos;
    uint32_t bit_buf;
    uint32_t bit_cnt;

    bool EnsureBits(uint32_t n)
    {
        while (bit_cnt < n) {
            if (byte_pos >= len) {
                return false;
            }
            bit_buf |= static_cast<uint32_t>(src[byte_pos++]) << bit_cnt;
            bit_cnt += 8u;
        }
        return true;
    }

    int ReadBits(uint32_t n, uint32_t *out)
    {
        if (n == 0u) {
            *out = 0u;
            return 0;
        }
        if (!EnsureBits(n)) return -EBADMSG;
        *out = bit_buf & ((1u << n) - 1u);
        bit_buf >>= n;
        bit_cnt -= n;
        return 0;
    }

    void AlignToByte()
    {
        const uint32_t drop = bit_cnt & 7u;
        bit_buf >>= drop;
        bit_cnt -= drop;
    }

    int ReadAlignedBytes(uint8_t *dst, size_t n)
    {
        AlignToByte();
        while (bit_cnt >= 8u && n > 0u) {
            *dst++ = static_cast<uint8_t>(bit_buf & 0xFFu);
            bit_buf >>= 8u;
            bit_cnt -= 8u;
            --n;
        }
        if (byte_pos + n > len) return -EBADMSG;
        if (n > 0u) {
            memcpy(dst, src + byte_pos, n);
            byte_pos += n;
        }
        return 0;
    }
};

struct HuffTable {
    static constexpr uint32_t kMaxBits = 15u;
    static constexpr uint32_t kMaxSyms = 288u;
    uint16_t counts[kMaxBits + 1u];
    uint16_t symbols[kMaxSyms];

    int Build(const uint8_t *lengths, uint32_t num_syms)
    {
        if (num_syms > kMaxSyms) return -EINVAL;
        memset(counts, 0, sizeof(counts));
        memset(symbols, 0, sizeof(symbols));

        for (uint32_t i = 0u; i < num_syms; ++i) {
            if (lengths[i] > kMaxBits) return -EBADMSG;
            ++counts[lengths[i]];
        }
        if (counts[0] == num_syms) {
            return 0; /* Empty table */
        }

        /* Check oversubscribed canonical tree */
        int32_t left = 1;
        for (uint32_t bits = 1u; bits <= kMaxBits; ++bits) {
            left <<= 1;
            left -= static_cast<int32_t>(counts[bits]);
            if (left < 0) return -EBADMSG;
        }

        uint16_t offsets[kMaxBits + 1u]{};
        offsets[1] = 0u;
        for (uint32_t bits = 1u; bits < kMaxBits; ++bits) {
            offsets[bits + 1u] = static_cast<uint16_t>(offsets[bits] + counts[bits]);
        }
        for (uint32_t sym = 0u; sym < num_syms; ++sym) {
            const uint8_t l = lengths[sym];
            if (l != 0u) {
                symbols[offsets[l]++] = static_cast<uint16_t>(sym);
            }
        }
        return 0;
    }

    int Decode(BitReader &br, uint32_t *out_sym) const
    {
        int32_t code = 0;
        int32_t first = 0;
        int32_t index = 0;
        for (uint32_t len = 1u; len <= kMaxBits; ++len) {
            uint32_t bit = 0u;
            if (br.ReadBits(1u, &bit) != 0) return -EBADMSG;
            code |= static_cast<int32_t>(bit);
            const int32_t cnt = static_cast<int32_t>(counts[len]);
            if (code - cnt < first) {
                *out_sym = symbols[index + (code - first)];
                return 0;
            }
            index += cnt;
            first += cnt;
            first <<= 1;
            code <<= 1;
        }
        return -EBADMSG;
    }
};

static int zlib_inflate_exact_max(
    const uint8_t *zdata,
    size_t zlen,
    uint8_t *out_buf,
    size_t expected_len)
{
    if (!zdata || zlen < 6u || !out_buf || expected_len == 0u) {
        return -EINVAL;
    }
    /* RFC 1950 2-byte header validation */
    const uint8_t cmf = zdata[0];
    const uint8_t flg = zdata[1];
    if ((cmf & 0x0Fu) != 8u || ((cmf >> 4) > 7u)) return -EBADMSG;
    if ((((static_cast<uint32_t>(cmf) << 8) | flg) % 31u) != 0u) return -EBADMSG;
    if ((flg & 0x20u) != 0u) return -ENOTSUP; /* Preset dictionary unsupported in PNG */

    BitReader br{zdata, zlen - 4u, 2u, 0u, 0u};

    static const uint16_t kLenBase[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t kLenExtra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t kDistBase[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577
    };
    static const uint8_t kDistExtra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };
    static const uint8_t kCodeOrder[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };

    size_t out_pos = 0u;
    uint32_t bfinal = 0u;
    HuffTable lit_tab{};
    HuffTable dist_tab{};

    do {
        uint32_t btype = 0u;
        if (br.ReadBits(1u, &bfinal) != 0 || br.ReadBits(2u, &btype) != 0) {
            return -EBADMSG;
        }
        if (btype == 0u) {
            uint8_t hdr4[4]{};
            if (br.ReadAlignedBytes(hdr4, 4u) != 0) return -EBADMSG;
            const uint16_t blen = static_cast<uint16_t>(hdr4[0] | (static_cast<uint16_t>(hdr4[1]) << 8));
            const uint16_t nlen = static_cast<uint16_t>(hdr4[2] | (static_cast<uint16_t>(hdr4[3]) << 8));
            if (static_cast<uint16_t>(blen ^ 0xFFFFu) != nlen) return -EBADMSG;
            if (out_pos + blen > expected_len) return -ENOSPC;
            if (br.ReadAlignedBytes(out_buf + out_pos, blen) != 0) return -EBADMSG;
            out_pos += blen;
        } else if (btype == 1u || btype == 2u) {
            if (btype == 1u) {
                uint8_t lit_lens[288];
                uint8_t dist_lens[32];
                for (uint32_t i = 0u; i <= 143u; ++i) lit_lens[i] = 8u;
                for (uint32_t i = 144u; i <= 255u; ++i) lit_lens[i] = 9u;
                for (uint32_t i = 256u; i <= 279u; ++i) lit_lens[i] = 7u;
                for (uint32_t i = 280u; i <= 287u; ++i) lit_lens[i] = 8u;
                for (uint32_t i = 0u; i < 32u; ++i) dist_lens[i] = 5u;
                if (lit_tab.Build(lit_lens, 288u) != 0 || dist_tab.Build(dist_lens, 32u) != 0) {
                    return -EBADMSG;
                }
            } else {
                uint32_t hlit = 0u, hdist = 0u, hclen = 0u;
                if (br.ReadBits(5u, &hlit) != 0 ||
                    br.ReadBits(5u, &hdist) != 0 ||
                    br.ReadBits(4u, &hclen) != 0) {
                    return -EBADMSG;
                }
                hlit += 257u;
                hdist += 1u;
                hclen += 4u;
                if (hlit > 286u || hdist > 30u) return -EBADMSG;

                uint8_t cl_lens[19]{};
                for (uint32_t i = 0u; i < hclen; ++i) {
                    uint32_t v = 0u;
                    if (br.ReadBits(3u, &v) != 0) return -EBADMSG;
                    cl_lens[kCodeOrder[i]] = static_cast<uint8_t>(v);
                }
                HuffTable cl_tab{};
                if (cl_tab.Build(cl_lens, 19u) != 0) return -EBADMSG;

                uint8_t all_lens[320]{};
                const uint32_t total_codes = hlit + hdist;
                uint32_t idx = 0u;
                while (idx < total_codes) {
                    uint32_t sym = 0u;
                    if (cl_tab.Decode(br, &sym) != 0) return -EBADMSG;
                    if (sym < 16u) {
                        all_lens[idx++] = static_cast<uint8_t>(sym);
                    } else {
                        uint32_t rep = 0u;
                        uint8_t val = 0u;
                        if (sym == 16u) {
                            if (idx == 0u) return -EBADMSG;
                            uint32_t ex = 0u;
                            if (br.ReadBits(2u, &ex) != 0) return -EBADMSG;
                            rep = 3u + ex;
                            val = all_lens[idx - 1u];
                        } else if (sym == 17u) {
                            uint32_t ex = 0u;
                            if (br.ReadBits(3u, &ex) != 0) return -EBADMSG;
                            rep = 3u + ex;
                        } else if (sym == 18u) {
                            uint32_t ex = 0u;
                            if (br.ReadBits(7u, &ex) != 0) return -EBADMSG;
                            rep = 11u + ex;
                        } else {
                            return -EBADMSG;
                        }
                        if (idx + rep > total_codes) return -EBADMSG;
                        for (uint32_t r = 0u; r < rep; ++r) {
                            all_lens[idx++] = val;
                        }
                    }
                }
                if (lit_tab.Build(all_lens, hlit) != 0 ||
                    dist_tab.Build(all_lens + hlit, hdist) != 0) {
                    return -EBADMSG;
                }
            }

            while (true) {
                uint32_t sym = 0u;
                if (lit_tab.Decode(br, &sym) != 0) return -EBADMSG;
                if (sym < 256u) {
                    if (out_pos >= expected_len) return -ENOSPC;
                    out_buf[out_pos++] = static_cast<uint8_t>(sym);
                } else if (sym == 256u) {
                    break;
                } else {
                    sym -= 257u;
                    if (sym >= 29u) return -EBADMSG;
                    uint32_t ex_l = 0u;
                    if (br.ReadBits(kLenExtra[sym], &ex_l) != 0) return -EBADMSG;
                    const size_t match_len = static_cast<size_t>(kLenBase[sym]) + ex_l;

                    uint32_t dsym = 0u;
                    if (dist_tab.Decode(br, &dsym) != 0 || dsym >= 30u) return -EBADMSG;
                    uint32_t ex_d = 0u;
                    if (br.ReadBits(kDistExtra[dsym], &ex_d) != 0) return -EBADMSG;
                    const size_t dist = static_cast<size_t>(kDistBase[dsym]) + ex_d;
                    if (dist == 0u || dist > out_pos || out_pos + match_len > expected_len) {
                        return -EBADMSG;
                    }
                    for (size_t k = 0u; k < match_len; ++k) {
                        out_buf[out_pos] = out_buf[out_pos - dist];
                        ++out_pos;
                    }
                }
            }
        } else {
            return -EBADMSG;
        }
    } while (bfinal == 0u);

    if (out_pos != expected_len) {
        return -EBADMSG;
    }
    const uint32_t want_adler = rd_be32(zdata + (zlen - 4u));
    const uint32_t got_adler = compute_adler32(out_buf, expected_len);
    if (want_adler != got_adler) {
        return -EBADMSG;
    }
    return 0;
}

static inline uint8_t paeth_predict(int32_t a, int32_t b, int32_t c)
{
    const int32_t p = a + b - c;
    const int32_t pa = (p >= a) ? (p - a) : (a - p);
    const int32_t pb = (p >= b) ? (p - b) : (b - p);
    const int32_t pc = (p >= c) ? (p - c) : (c - p);
    if (pa <= pb && pa <= pc) return static_cast<uint8_t>(a);
    if (pb <= pc) return static_cast<uint8_t>(b);
    return static_cast<uint8_t>(c);
}

static const char *const kHald8ColorFileNames[4] = {
    "130_Hald8ColorNatural.png",
    "129_Hald8ColorVivid.png",
    "131_MonochromeTrue.png",
    "132_MonochromeHighContrast.png",
};

} // namespace

extern "C" int dijun_png_decode_rgb8(
    const uint8_t *png_bytes,
    size_t png_len,
    uint32_t *out_w,
    uint32_t *out_h,
    uint8_t **out_rgb24)
{
    if (out_w) *out_w = 0u;
    if (out_h) *out_h = 0u;
    if (out_rgb24) *out_rgb24 = nullptr;
    if (!png_bytes || png_len < 33u || !out_w || !out_h || !out_rgb24) {
        return -EINVAL;
    }
    static const uint8_t kPngSig[8] = {0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au};
    if (memcmp(png_bytes, kPngSig, 8u) != 0) {
        return -EBADMSG;
    }

    uint32_t width = 0u;
    uint32_t height = 0u;
    bool got_ihdr = false;
    bool got_iend = false;

    uint8_t *idat_buf = nullptr;
    size_t idat_len = 0u;
    size_t idat_cap = 0u;

    size_t pos = 8u;
    while (pos + 12u <= png_len) {
        const uint32_t clen = rd_be32(png_bytes + pos);
        const uint8_t *ctype = png_bytes + pos + 4u;
        if (clen > png_len - (pos + 12u)) {
            free(idat_buf);
            return -EBADMSG;
        }
        const uint8_t *cdata = png_bytes + pos + 8u;
        pos += 12u + clen;

        if (memcmp(ctype, "IHDR", 4u) == 0) {
            if (clen != 13u || got_ihdr) {
                free(idat_buf);
                return -EBADMSG;
            }
            width = rd_be32(cdata);
            height = rd_be32(cdata + 4u);
            const uint8_t bit_depth = cdata[8];
            const uint8_t color_type = cdata[9];
            const uint8_t comp = cdata[10];
            const uint8_t filt = cdata[11];
            const uint8_t interlace = cdata[12];
            if (width == 0u || height == 0u || width > 4096u || height > 4096u ||
                bit_depth != 8u || color_type != 2u || comp != 0u || filt != 0u || interlace != 0u) {
                free(idat_buf);
                return -ENOTSUP;
            }
            got_ihdr = true;
        } else if (memcmp(ctype, "IDAT", 4u) == 0) {
            if (!got_ihdr) {
                free(idat_buf);
                return -EBADMSG;
            }
            if (clen > 0u) {
                if (idat_len + clen > idat_cap) {
                    size_t new_cap = (idat_cap == 0u) ? (clen + 4096u) : (idat_cap * 2u + clen);
                    uint8_t *nb = static_cast<uint8_t *>(realloc(idat_buf, new_cap));
                    if (!nb) {
                        free(idat_buf);
                        return -ENOMEM;
                    }
                    idat_buf = nb;
                    idat_cap = new_cap;
                }
                memcpy(idat_buf + idat_len, cdata, clen);
                idat_len += clen;
            }
        } else if (memcmp(ctype, "IEND", 4u) == 0) {
            got_iend = true;
            break;
        }
    }

    if (!got_ihdr || !got_iend || !idat_buf || idat_len < 6u) {
        free(idat_buf);
        return -EBADMSG;
    }

    const size_t row_bytes = static_cast<size_t>(width) * 3u;
    const size_t raw_bytes = static_cast<size_t>(height) * (1u + row_bytes);
    uint8_t *raw_scan = static_cast<uint8_t *>(malloc(raw_bytes));
    if (!raw_scan) {
        free(idat_buf);
        return -ENOMEM;
    }

    const int zrc = zlib_inflate_exact_max(idat_buf, idat_len, raw_scan, raw_bytes);
    free(idat_buf);
    if (zrc != 0) {
        free(raw_scan);
        return zrc;
    }

    const size_t img_bytes = static_cast<size_t>(height) * row_bytes;
    uint8_t *rgb = static_cast<uint8_t *>(malloc(img_bytes));
    if (!rgb) {
        free(raw_scan);
        return -ENOMEM;
    }

    for (uint32_t y = 0u; y < height; ++y) {
        const uint8_t *srow = raw_scan + static_cast<size_t>(y) * (1u + row_bytes);
        const uint8_t ft = srow[0];
        const uint8_t *fbytes = srow + 1u;
        uint8_t *drow = rgb + static_cast<size_t>(y) * row_bytes;
        const uint8_t *prow = (y > 0u) ? (rgb + static_cast<size_t>(y - 1u) * row_bytes) : nullptr;

        if (ft == 0u) {
            memcpy(drow, fbytes, row_bytes);
        } else if (ft == 1u) {
            for (size_t i = 0u; i < row_bytes; ++i) {
                const uint8_t a = (i >= 3u) ? drow[i - 3u] : 0u;
                drow[i] = static_cast<uint8_t>(fbytes[i] + a);
            }
        } else if (ft == 2u) {
            for (size_t i = 0u; i < row_bytes; ++i) {
                const uint8_t b = prow ? prow[i] : 0u;
                drow[i] = static_cast<uint8_t>(fbytes[i] + b);
            }
        } else if (ft == 3u) {
            for (size_t i = 0u; i < row_bytes; ++i) {
                const uint32_t a = (i >= 3u) ? drow[i - 3u] : 0u;
                const uint32_t b = prow ? prow[i] : 0u;
                drow[i] = static_cast<uint8_t>(fbytes[i] + ((a + b) >> 1));
            }
        } else if (ft == 4u) {
            for (size_t i = 0u; i < row_bytes; ++i) {
                const int32_t a = (i >= 3u) ? drow[i - 3u] : 0;
                const int32_t b = prow ? prow[i] : 0;
                const int32_t c = (prow && i >= 3u) ? prow[i - 3u] : 0;
                drow[i] = static_cast<uint8_t>(fbytes[i] + paeth_predict(a, b, c));
            }
        } else {
            free(rgb);
            free(raw_scan);
            return -EBADMSG;
        }
    }

    free(raw_scan);
    *out_w = width;
    *out_h = height;
    *out_rgb24 = rgb;
    return 0;
}

extern "C" int dijun_png_encode_rgb8_uncompressed(
    const uint8_t *rgb24,
    uint32_t width,
    uint32_t height,
    uint8_t filter_mode,
    uint8_t *out_png,
    size_t out_cap,
    size_t *out_len)
{
    if (out_len) *out_len = 0u;
    if (!rgb24 || width == 0u || height == 0u || filter_mode > 4u || !out_png || !out_len) {
        return -EINVAL;
    }
    const size_t row_bytes = static_cast<size_t>(width) * 3u;
    const size_t raw_bytes = static_cast<size_t>(height) * (1u + row_bytes);
    const size_t num_blocks = (raw_bytes + 65534u) / 65535u;
    const size_t z_bytes = 2u + num_blocks * 5u + raw_bytes + 4u;
    const size_t total_png = 8u + (12u + 13u) + (12u + z_bytes) + 12u;
    if (out_cap < total_png) {
        return -ENOSPC;
    }

    uint8_t *raw_scan = static_cast<uint8_t *>(malloc(raw_bytes));
    if (!raw_scan) return -ENOMEM;

    for (uint32_t y = 0u; y < height; ++y) {
        const uint8_t *srow = rgb24 + static_cast<size_t>(y) * row_bytes;
        const uint8_t *prow = (y > 0u) ? (rgb24 + static_cast<size_t>(y - 1u) * row_bytes) : nullptr;
        uint8_t *drow = raw_scan + static_cast<size_t>(y) * (1u + row_bytes);
        drow[0] = filter_mode;
        uint8_t *fbytes = drow + 1u;
        for (size_t i = 0u; i < row_bytes; ++i) {
            const int32_t a = (i >= 3u) ? srow[i - 3u] : 0;
            const int32_t b = prow ? prow[i] : 0;
            const int32_t c = (prow && i >= 3u) ? prow[i - 3u] : 0;
            uint8_t pred = 0u;
            if (filter_mode == 1u) pred = static_cast<uint8_t>(a);
            else if (filter_mode == 2u) pred = static_cast<uint8_t>(b);
            else if (filter_mode == 3u) pred = static_cast<uint8_t>((a + b) >> 1);
            else if (filter_mode == 4u) pred = paeth_predict(a, b, c);
            fbytes[i] = static_cast<uint8_t>(srow[i] - pred);
        }
    }

    size_t p = 0u;
    static const uint8_t kSig[8] = {0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au};
    memcpy(out_png + p, kSig, 8u);
    p += 8u;

    auto write_chunk = [&](const char type4[4], const uint8_t *cdata, size_t clen) {
        wr_be32(out_png + p, static_cast<uint32_t>(clen));
        memcpy(out_png + p + 4u, type4, 4u);
        if (clen > 0u) {
            memcpy(out_png + p + 8u, cdata, clen);
        }
        const uint32_t crc = compute_crc32_png(reinterpret_cast<const uint8_t *>(type4), cdata, clen);
        wr_be32(out_png + p + 8u + clen, crc);
        p += 12u + clen;
    };

    uint8_t ihdr[13]{};
    wr_be32(ihdr, width);
    wr_be32(ihdr + 4u, height);
    ihdr[8] = 8u;  /* 8-bit */
    ihdr[9] = 2u;  /* Truecolor RGB */
    write_chunk("IHDR", ihdr, sizeof(ihdr));

    uint8_t *zbuf = static_cast<uint8_t *>(malloc(z_bytes));
    if (!zbuf) {
        free(raw_scan);
        return -ENOMEM;
    }
    zbuf[0] = 0x78u;
    zbuf[1] = 0x01u; /* CMF=0x78, FLG=0x01 (0x7801 % 31 == 0) */
    size_t zp = 2u;
    size_t rem = raw_bytes;
    size_t rpos = 0u;
    while (rem > 0u) {
        const uint16_t blk = (rem > 65535u) ? 65535u : static_cast<uint16_t>(rem);
        const uint16_t nblk = static_cast<uint16_t>(blk ^ 0xFFFFu);
        zbuf[zp + 0u] = (rem <= 65535u) ? 1u : 0u; /* BFINAL=1 on last stored block, BTYPE=00 */
        zbuf[zp + 1u] = static_cast<uint8_t>(blk & 0xFFu);
        zbuf[zp + 2u] = static_cast<uint8_t>((blk >> 8) & 0xFFu);
        zbuf[zp + 3u] = static_cast<uint8_t>(nblk & 0xFFu);
        zbuf[zp + 4u] = static_cast<uint8_t>((nblk >> 8) & 0xFFu);
        memcpy(zbuf + zp + 5u, raw_scan + rpos, blk);
        zp += 5u + blk;
        rpos += blk;
        rem -= blk;
    }
    wr_be32(zbuf + zp, compute_adler32(raw_scan, raw_bytes));
    zp += 4u;
    free(raw_scan);

    write_chunk("IDAT", zbuf, zp);
    free(zbuf);
    write_chunk("IEND", nullptr, 0u);

    *out_len = p;
    return 0;
}

extern "C" int dijun_hald8_512_to_cube64(
    const uint8_t *rgb512,
    uint32_t width,
    uint32_t height,
    uint8_t *out_cube64_rgb)
{
    if (!rgb512 || width != 512u || height != 512u || !out_cube64_rgb) {
        return -EINVAL;
    }
    /* Verified against OS4 odm.img 129_Hald8ColorVivid..132_MonochromeHighContrast:
     * 512x512 = 8x8 tiles of 64x64:
     *   tile_x = b & 7, tile_y = b >> 3
     *   px = tile_x * 64 + r, py = tile_y * 64 + g */
    for (uint32_t b = 0u; b < 64u; ++b) {
        const uint32_t tile_x = b & 7u;
        const uint32_t tile_y = b >> 3u;
        for (uint32_t g = 0u; g < 64u; ++g) {
            const uint32_t py = tile_y * 64u + g;
            const uint8_t *src_row = rgb512 + (static_cast<size_t>(py) * 512u + tile_x * 64u) * 3u;
            uint8_t *dst_row = out_cube64_rgb + ((static_cast<size_t>(b) * 64u + g) * 64u) * 3u;
            memcpy(dst_row, src_row, 64u * 3u);
        }
    }
    return 0;
}

DijunHald8ColorLutPipeline::DijunHald8ColorLutPipeline()
    : initialized_(false),
      global_enabled_(1u),
      default_style_(DIJUN_HALD8_COLOR_STYLE_NATURAL),
      custom_cube_enabled_(0u),
      last_applied_style_(DIJUN_HALD8_COLOR_STYLE_NATURAL),
      cubes_{nullptr, nullptr, nullptr, nullptr, nullptr},
      slot_source_{0u, 0u, 0u, 0u, 0u},
      png_load_ok_mask_(0u),
      frames_graded_(0u),
      frames_bypassed_(0u),
      last_conf_mtime_sec_(-1),
      last_conf_mtime_nsec_(-1),
      last_conf_hash_(0u),
      has_ipc_override_(0u)
{
    pthread_mutex_init(&mu_, nullptr);
    memset(custom_lut_dir_, 0, sizeof(custom_lut_dir_));
    memset(loaded_paths_, 0, sizeof(loaded_paths_));
}

DijunHald8ColorLutPipeline::~DijunHald8ColorLutPipeline()
{
    Shutdown();
    pthread_mutex_destroy(&mu_);
}

void DijunHald8ColorLutPipeline::Shutdown()
{
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < 5u; ++i) {
        if (cubes_[i]) {
            free(cubes_[i]);
            cubes_[i] = nullptr;
        }
        slot_source_[i] = DIJUN_HALD8_COLOR_SRC_NONE;
    }
    png_load_ok_mask_ = 0u;
    custom_cube_enabled_ = 0u;
    initialized_ = false;
    pthread_mutex_unlock(&mu_);
}

int DijunHald8ColorLutPipeline::Init(const char *override_lut_dir)
{
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < 4u; ++i) {
        if (cubes_[i]) {
            free(cubes_[i]);
            cubes_[i] = nullptr;
        }
        slot_source_[i] = DIJUN_HALD8_COLOR_SRC_NONE;
        loaded_paths_[i][0] = '\0';
    }
    png_load_ok_mask_ = 0u;

    if (override_lut_dir && override_lut_dir[0]) {
        copy_cstr_safe(custom_lut_dir_, sizeof(custom_lut_dir_), override_lut_dir);
    } else if (const char *env_dir = getenv("DIJUN_HALD8_COLOR_LUT_DIR")) {
        copy_cstr_safe(custom_lut_dir_, sizeof(custom_lut_dir_), env_dir);
    } else {
        custom_lut_dir_[0] = '\0';
    }

    last_conf_mtime_sec_ = -1;
    last_conf_mtime_nsec_ = -1;
    last_conf_hash_ = 0u;
    has_ipc_override_ = 0u;
    RefreshRuntimeConfigLocked();

    /* Eagerly load default slot 0; remaining slots load on-demand or during Init */
    for (uint8_t s = 0u; s < 4u; ++s) {
        (void)EnsureSlotLoadedLocked(s);
    }
    initialized_ = true;
    pthread_mutex_unlock(&mu_);
    return 0;
}

void DijunHald8ColorLutPipeline::BuildAnalyticalFallbackCubeLocked(uint8_t slot, uint8_t *cube_dst)
{
    for (uint32_t b = 0u; b < 64u; ++b) {
        const int32_t bi = static_cast<int32_t>((b * 255u + 31u) / 63u);
        for (uint32_t g = 0u; g < 64u; ++g) {
            const int32_t gi = static_cast<int32_t>((g * 255u + 31u) / 63u);
            for (uint32_t r = 0u; r < 64u; ++r) {
                const int32_t ri = static_cast<int32_t>((r * 255u + 31u) / 63u);
                int32_t ro = ri, go = gi, bo = bi;
                const int32_t luma = (77 * ri + 150 * gi + 29 * bi + 128) >> 8;

                if (slot == DIJUN_HALD8_COLOR_STYLE_NATURAL) {
                    /* Hald8Color Authentic: subtle S-curve micro-contrast, deep shadows, restrained highlight warmth */
                    const int32_t s_luma = (luma < 128)
                        ? ((luma * luma * 110) / (128 * 128) + (luma * 18) / 128)
                        : (255 - (((255 - luma) * (255 - luma) * 112) / (127 * 127) + ((255 - luma) * 15) / 127));
                    const int32_t delta = s_luma - luma;
                    ro = luma + ((ri - luma) * 238) / 256 + delta + 2;
                    go = luma + ((gi - luma) * 236) / 256 + delta;
                    bo = luma + ((bi - luma) * 230) / 256 + delta - 2;
                } else if (slot == DIJUN_HALD8_COLOR_STYLE_VIVID) {
                    /* Hald8Color Vibrant: punchy saturation (+18%) with crisp contrast */
                    const int32_t c_luma = ((luma - 128) * 282) / 256 + 128;
                    ro = c_luma + ((ri - luma) * 302) / 256;
                    go = c_luma + ((gi - luma) * 296) / 256;
                    bo = c_luma + ((bi - luma) * 298) / 256;
                } else if (slot == DIJUN_HALD8_COLOR_STYLE_MONO_NAT) {
                    /* Hald8Color Monochrome Natural: classic silver-halide panchromatic response */
                    const int32_t mono = (84 * ri + 146 * gi + 26 * bi + 128) >> 8;
                    const int32_t toned = (mono < 128)
                        ? ((mono * mono * 96) / (128 * 128) + (mono * 32) / 128)
                        : (255 - (((255 - mono) * (255 - mono) * 100) / (127 * 127) + ((255 - mono) * 27) / 127));
                    ro = go = bo = toned;
                } else {
                    /* Hald8Color Monochrome High Contrast: dramatic Tri-X red-filter contrast */
                    const int32_t mono = (98 * ri + 138 * gi + 20 * bi + 128) >> 8;
                    int32_t hc = ((mono - 128) * 348) / 256 + 124;
                    ro = go = bo = hc;
                }

                if (ro < 0) ro = 0; else if (ro > 255) ro = 255;
                if (go < 0) go = 0; else if (go > 255) go = 255;
                if (bo < 0) bo = 0; else if (bo > 255) bo = 255;

                uint8_t *px = cube_dst + ((static_cast<size_t>(b) * 64u + g) * 64u + r) * 3u;
                px[0] = static_cast<uint8_t>(ro);
                px[1] = static_cast<uint8_t>(go);
                px[2] = static_cast<uint8_t>(bo);
            }
        }
    }
}

int DijunHald8ColorLutPipeline::EnsureSlotLoadedLocked(uint8_t slot)
{
    if (slot >= 4u) return -EINVAL;
    if (cubes_[slot] != nullptr) return 0;

    uint8_t *cube = static_cast<uint8_t *>(malloc(kCubeBytes));
    if (!cube) return -ENOMEM;

    const char *dirs[4] = {
        custom_lut_dir_[0] ? custom_lut_dir_ : nullptr,
        "/vendor/etc/camera",
        "/odm/etc/camera",
        "/data/dijun-sidecar/odm/etc/camera",
    };

    bool loaded_png = false;
    for (size_t d = 0u; d < 4u; ++d) {
        if (!dirs[d]) continue;
        char full_path[256]{};
        int n = snprintf(full_path, sizeof(full_path), "%s/%s", dirs[d], kHald8ColorFileNames[slot]);
        if (n <= 0 || static_cast<size_t>(n) >= sizeof(full_path)) continue;

        int fd = open(full_path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        struct stat st{};
        if (fstat(fd, &st) != 0 || st.st_size < 64 || st.st_size > (4 * 1024 * 1024)) {
            close(fd);
            continue;
        }
        const size_t flen = static_cast<size_t>(st.st_size);
        uint8_t *fbuf = static_cast<uint8_t *>(malloc(flen));
        if (!fbuf) {
            close(fd);
            continue;
        }
        size_t rd = 0u;
        while (rd < flen) {
            ssize_t r = read(fd, fbuf + rd, flen - rd);
            if (r > 0) rd += static_cast<size_t>(r);
            else if (r < 0 && errno == EINTR) continue;
            else break;
        }
        close(fd);

        if (rd == flen) {
            uint32_t pw = 0u, ph = 0u;
            uint8_t *rgb24 = nullptr;
            if (dijun_png_decode_rgb8(fbuf, flen, &pw, &ph, &rgb24) == 0 && rgb24) {
                if (dijun_hald8_512_to_cube64(rgb24, pw, ph, cube) == 0) {
                    loaded_png = true;
                    copy_cstr_safe(loaded_paths_[slot], sizeof(loaded_paths_[slot]), full_path);
                }
                free(rgb24);
            }
        }
        free(fbuf);
        if (loaded_png) break;
    }

    if (loaded_png) {
        slot_source_[slot] = DIJUN_HALD8_COLOR_SRC_DEVICE_PNG;
        png_load_ok_mask_ |= (1u << slot);
    } else {
        BuildAnalyticalFallbackCubeLocked(slot, cube);
        slot_source_[slot] = DIJUN_HALD8_COLOR_SRC_ANALYTICAL;
        copy_cstr_safe(loaded_paths_[slot], sizeof(loaded_paths_[slot]), "<analytical_fallback>");
    }

    cubes_[slot] = cube;
    return 0;
}

bool DijunHald8ColorLutPipeline::ParseConfigText(
    const char *buf,
    uint8_t *out_enabled,
    uint8_t *out_default_style)
{
    if (!buf || !buf[0]) {
        return false;
    }
    uint8_t en = out_enabled ? *out_enabled : 1u;
    uint8_t st = out_default_style ? *out_default_style : static_cast<uint8_t>(DIJUN_HALD8_COLOR_STYLE_NATURAL);

    /* Support both key=value (`enable=0|1`, `default_style=0..3`, `mode=bypass|natural|vivid|mono|monohc`)
     * AND single-token DijunControl state (`0`=bypass, `1`=natural, `2`=vivid, `3`=mono_nat, `4`=mono_hc) */
    const char *p = buf;
    while (*p && isspace(static_cast<unsigned char>(*p))) ++p;
    if (*p >= '0' && *p <= '4' && (p[1] == '\0' || isspace(static_cast<unsigned char>(p[1])))) {
        const uint8_t code = static_cast<uint8_t>(*p - '0');
        if (code == 0u) {
            en = 0u;
        } else {
            en = 1u;
            st = static_cast<uint8_t>(code - 1u);
        }
        if (out_enabled) *out_enabled = en;
        if (out_default_style) *out_default_style = st;
        return true;
    }

    if (strstr(buf, "bypass") != nullptr || strstr(buf, "standard") != nullptr) {
        en = 0u;
    } else if (strstr(buf, "monohc") != nullptr) {
        en = 1u;
        st = DIJUN_HALD8_COLOR_STYLE_MONO_HC;
    } else if (strstr(buf, "mono") != nullptr) {
        en = 1u;
        st = DIJUN_HALD8_COLOR_STYLE_MONO_NAT;
    } else if (strstr(buf, "vivid") != nullptr) {
        en = 1u;
        st = DIJUN_HALD8_COLOR_STYLE_VIVID;
    } else if (strstr(buf, "natural") != nullptr) {
        en = 1u;
        st = DIJUN_HALD8_COLOR_STYLE_NATURAL;
    }
    if (const char *en_kv = strstr(buf, "enable=")) {
        en = (en_kv[7] == '0') ? 0u : 1u;
    }
    if (const char *st_kv = strstr(buf, "default_style=")) {
        long v = strtol(st_kv + 14, nullptr, 10);
        if (v >= 0L && v <= 3L) {
            st = static_cast<uint8_t>(v);
        } else if (v == 255L || v < 0L) {
            en = 0u;
        }
    }
    if (out_enabled) *out_enabled = en;
    if (out_default_style) *out_default_style = st;
    return true;
}

int DijunHald8ColorLutPipeline::SetGlobalRuntimeOverride(
    uint8_t global_enabled,
    uint8_t default_style,
    bool persist_shared)
{
    pthread_mutex_lock(&mu_);
    global_enabled_ = global_enabled ? 1u : 0u;
    if (default_style <= DIJUN_HALD8_COLOR_STYLE_MONO_HC) {
        default_style_ = default_style;
    } else if (default_style == DIJUN_HALD8_COLOR_STYLE_BYPASS) {
        global_enabled_ = 0u;
    }
    has_ipc_override_ = 1u;

    if (persist_shared) {
        const char *sp = getenv("DIJUN_HALD8_COLOR_SHARED_CONF_PATH");
        if (!sp || !sp[0]) {
            sp = DIJUN_HALD8_COLOR_SHARED_CONF_PATH;
        }
        char cbuf[64]{};
        int cn = snprintf(
            cbuf, sizeof(cbuf),
            "enable=%u\ndefault_style=%u\n",
            static_cast<unsigned>(global_enabled_),
            static_cast<unsigned>(default_style_));
        if (cn > 0 && static_cast<size_t>(cn) < sizeof(cbuf)) {
            int sfd = open(sp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
            if (sfd >= 0) {
                (void)write(sfd, cbuf, static_cast<size_t>(cn));
                struct stat sst{};
                if (fstat(sfd, &sst) == 0) {
                    last_conf_mtime_sec_ = sst.st_mtim.tv_sec;
                    last_conf_mtime_nsec_ = sst.st_mtim.tv_nsec;
                }
                close(sfd);
                (void)chmod(sp, 0666);
                uint32_t h = dijun_fnv1a32(reinterpret_cast<const uint8_t *>(cbuf), static_cast<size_t>(cn));
                last_conf_hash_ = (h != 0u) ? h : 1u;
            }
        }
    }
    pthread_mutex_unlock(&mu_);
    return 0;
}

void DijunHald8ColorLutPipeline::RefreshRuntimeConfigLocked()
{
    const char *env_conf = getenv("DIJUN_HALD8_COLOR_CONF_PATH");
    const char *env_shared = getenv("DIJUN_HALD8_COLOR_SHARED_CONF_PATH");
    const char *cands[4] = {nullptr, nullptr, nullptr, nullptr};
    size_t n_cands = 0u;

    if (env_conf && env_conf[0]) {
        cands[n_cands++] = env_conf;
        if (env_shared && env_shared[0]) {
            cands[n_cands++] = env_shared;
        }
    } else {
        cands[n_cands++] = DIJUN_HALD8_COLOR_HOST_CONF_PATH;
        cands[n_cands++] = (env_shared && env_shared[0]) ? env_shared : DIJUN_HALD8_COLOR_SHARED_CONF_PATH;
        cands[n_cands++] = "/data/vendor/dijun/hald8_color_lut_mode.state";
        cands[n_cands++] = "/dev/unix/socket/dijun/hald8_color_lut_mode.state";
    }

    const char *chosen = nullptr;
    struct stat best_st{};
    for (size_t i = 0u; i < n_cands; ++i) {
        struct stat st{};
        if (!cands[i] || stat(cands[i], &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
            continue;
        }
        if (!chosen ||
            st.st_mtim.tv_sec > best_st.st_mtim.tv_sec ||
            (st.st_mtim.tv_sec == best_st.st_mtim.tv_sec &&
             st.st_mtim.tv_nsec >= best_st.st_mtim.tv_nsec)) {
            chosen = cands[i];
            best_st = st;
        }
    }

    if (!chosen) {
        if (!has_ipc_override_) {
            /* Default Post-Wave 4.8 policy: Authentic Hald8Color Natural ON by default */
            global_enabled_ = 1u;
            default_style_ = DIJUN_HALD8_COLOR_STYLE_NATURAL;
        }
        return;
    }

    int fd = open(chosen, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[256]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return;
    buf[n] = '\0';

    uint32_t h = dijun_fnv1a32(reinterpret_cast<const uint8_t *>(buf), static_cast<size_t>(n));
    if (h == 0u) h = 1u;

    if (best_st.st_mtim.tv_sec == last_conf_mtime_sec_ &&
        best_st.st_mtim.tv_nsec == last_conf_mtime_nsec_ &&
        h == last_conf_hash_) {
        return;
    }

    last_conf_mtime_sec_ = best_st.st_mtim.tv_sec;
    last_conf_mtime_nsec_ = best_st.st_mtim.tv_nsec;
    last_conf_hash_ = h;
    (void)ParseConfigText(buf, &global_enabled_, &default_style_);
}

void DijunHald8ColorLutPipeline::RefreshRuntimeConfig()
{
    pthread_mutex_lock(&mu_);
    RefreshRuntimeConfigLocked();
    pthread_mutex_unlock(&mu_);
}

int DijunHald8ColorLutPipeline::SetCustomColorCube(int fd, uint32_t byte_size, bool enable)
{
    pthread_mutex_lock(&mu_);
    if (!enable) {
        custom_cube_enabled_ = 0u;
        pthread_mutex_unlock(&mu_);
        return 0;
    }
    if (fd < 0 || byte_size == 0u || byte_size > (8u * 1024u * 1024u)) {
        pthread_mutex_unlock(&mu_);
        return -EINVAL;
    }

    uint8_t *raw = static_cast<uint8_t *>(malloc(byte_size));
    if (!raw) {
        pthread_mutex_unlock(&mu_);
        return -ENOMEM;
    }
    size_t rd = 0u;
    (void)lseek(fd, 0, SEEK_SET);
    while (rd < byte_size) {
        ssize_t r = read(fd, raw + rd, byte_size - rd);
        if (r > 0) rd += static_cast<size_t>(r);
        else if (r < 0 && errno == EINTR) continue;
        else break;
    }

    int rc = -EINVAL;
    uint8_t *cube = static_cast<uint8_t *>(malloc(kCubeBytes));
    if (cube && rd == byte_size) {
        if (byte_size == kCubeBytes) {
            memcpy(cube, raw, kCubeBytes);
            rc = 0;
        } else {
            uint32_t pw = 0u, ph = 0u;
            uint8_t *rgb24 = nullptr;
            if (dijun_png_decode_rgb8(raw, byte_size, &pw, &ph, &rgb24) == 0 && rgb24) {
                rc = dijun_hald8_512_to_cube64(rgb24, pw, ph, cube);
                free(rgb24);
            }
        }
    }
    free(raw);

    if (rc == 0) {
        if (cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]) {
            free(cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]);
        }
        cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = cube;
        slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = DIJUN_HALD8_COLOR_SRC_CUSTOM_FD;
        custom_cube_enabled_ = 1u;
    } else {
        free(cube);
    }
    pthread_mutex_unlock(&mu_);
    return rc;
}

uint8_t DijunHald8ColorLutPipeline::ResolveEffectiveStyle(uint8_t req_style, bool req_style_explicit) const
{
    if (!global_enabled_) {
        return DIJUN_HALD8_COLOR_STYLE_BYPASS;
    }
    if (req_style_explicit) {
        if (req_style == DIJUN_HALD8_COLOR_STYLE_BYPASS) {
            return DIJUN_HALD8_COLOR_STYLE_BYPASS;
        }
        if (req_style <= DIJUN_HALD8_COLOR_STYLE_MONO_HC) {
            return req_style;
        }
    }
    if (custom_cube_enabled_ && cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]) {
        return DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE;
    }
    return (default_style_ <= DIJUN_HALD8_COLOR_STYLE_MONO_HC) ? default_style_ : DIJUN_HALD8_COLOR_STYLE_NATURAL;
}

static inline void eval_trilinear_cube64(
    const uint8_t *cube,
    uint8_t r,
    uint8_t g,
    uint8_t b,
    uint8_t *out_r,
    uint8_t *out_g,
    uint8_t *out_b)
{
    /* Exact 63-interval fixed-point scaling (0 -> 0.0, 255 -> 63.0 in Q8: 255*63 = 16065) */
    const uint32_t rf = (static_cast<uint32_t>(r) * 63u * 256u + 127u) / 255u;
    const uint32_t gf = (static_cast<uint32_t>(g) * 63u * 256u + 127u) / 255u;
    const uint32_t bf = (static_cast<uint32_t>(b) * 63u * 256u + 127u) / 255u;

    uint32_t r0 = rf >> 8u;
    uint32_t g0 = gf >> 8u;
    uint32_t b0 = bf >> 8u;
    if (r0 > 63u) r0 = 63u;
    if (g0 > 63u) g0 = 63u;
    if (b0 > 63u) b0 = 63u;
    const uint32_t r1 = (r0 < 63u) ? (r0 + 1u) : 63u;
    const uint32_t g1 = (g0 < 63u) ? (g0 + 1u) : 63u;
    const uint32_t b1 = (b0 < 63u) ? (b0 + 1u) : 63u;

    const uint32_t wr1 = rf & 0xFFu;
    const uint32_t wg1 = gf & 0xFFu;
    const uint32_t wb1 = bf & 0xFFu;
    const uint32_t wr0 = 256u - wr1;
    const uint32_t wg0 = 256u - wg1;
    const uint32_t wb0 = 256u - wb1;

    const uint8_t *c000 = cube + ((b0 * 64u + g0) * 64u + r0) * 3u;
    const uint8_t *c100 = cube + ((b0 * 64u + g0) * 64u + r1) * 3u;
    const uint8_t *c010 = cube + ((b0 * 64u + g1) * 64u + r0) * 3u;
    const uint8_t *c110 = cube + ((b0 * 64u + g1) * 64u + r1) * 3u;
    const uint8_t *c001 = cube + ((b1 * 64u + g0) * 64u + r0) * 3u;
    const uint8_t *c101 = cube + ((b1 * 64u + g0) * 64u + r1) * 3u;
    const uint8_t *c011 = cube + ((b1 * 64u + g1) * 64u + r0) * 3u;
    const uint8_t *c111 = cube + ((b1 * 64u + g1) * 64u + r1) * 3u;

    uint8_t res[3];
    for (int ch = 0; ch < 3; ++ch) {
        const uint32_t c00 = c000[ch] * wr0 + c100[ch] * wr1;
        const uint32_t c10 = c010[ch] * wr0 + c110[ch] * wr1;
        const uint32_t c01 = c001[ch] * wr0 + c101[ch] * wr1;
        const uint32_t c11 = c011[ch] * wr0 + c111[ch] * wr1;

        const uint32_t c0 = (c00 * wg0 + c10 * wg1 + 128u) >> 8u;
        const uint32_t c1 = (c01 * wg0 + c11 * wg1 + 128u) >> 8u;
        const uint32_t v = (c0 * wb0 + c1 * wb1 + 32768u) >> 16u;
        res[ch] = static_cast<uint8_t>((v > 255u) ? 255u : v);
    }
    *out_r = res[0];
    *out_g = res[1];
    *out_b = res[2];
}

void DijunHald8ColorLutPipeline::EvaluateRgb8(
    uint8_t style_id,
    uint8_t r,
    uint8_t g,
    uint8_t b,
    uint8_t *out_r,
    uint8_t *out_g,
    uint8_t *out_b)
{
    if (!out_r || !out_g || !out_b) return;
    if (style_id == DIJUN_HALD8_COLOR_STYLE_BYPASS) {
        *out_r = r;
        *out_g = g;
        *out_b = b;
        return;
    }
    pthread_mutex_lock(&mu_);
    if (style_id < 4u && !cubes_[style_id]) {
        (void)EnsureSlotLoadedLocked(style_id);
    }
    const uint8_t *cube = (style_id < 5u) ? cubes_[style_id] : nullptr;
    if (!cube) {
        *out_r = r;
        *out_g = g;
        *out_b = b;
        pthread_mutex_unlock(&mu_);
        return;
    }
    eval_trilinear_cube64(cube, r, g, b, out_r, out_g, out_b);
    pthread_mutex_unlock(&mu_);
}

int DijunHald8ColorLutPipeline::ApplyToNv12(
    uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride,
    uint8_t req_style,
    bool req_style_explicit,
    uint8_t *out_applied_style)
{
    if (!nv12_buf || width < 2u || height < 2u) {
        return -EINVAL;
    }
    const uint32_t stride = (row_stride >= width) ? row_stride : width;

    pthread_mutex_lock(&mu_);
    RefreshRuntimeConfigLocked();
    const uint8_t eff_style = ResolveEffectiveStyle(req_style, req_style_explicit);
    last_applied_style_ = eff_style;
    if (out_applied_style) {
        *out_applied_style = eff_style;
    }

    if (eff_style == DIJUN_HALD8_COLOR_STYLE_BYPASS) {
        ++frames_bypassed_;
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    if (eff_style < 4u && !cubes_[eff_style]) {
        (void)EnsureSlotLoadedLocked(eff_style);
    }
    const uint8_t *cube = (eff_style < 5u) ? cubes_[eff_style] : nullptr;
    if (!cube) {
        ++frames_bypassed_;
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    /* Snapshot cube pointer (immutable once allocated until Shutdown) */
    const uint32_t even_w = width & ~1u;
    const uint32_t even_h = height & ~1u;
    uint8_t *y_plane = nv12_buf;
    uint8_t *uv_plane = nv12_buf + static_cast<size_t>(stride) * height;

    /* Process 2x2 NV12 macro-pixels in-place using BT.601/JFIF full-range YCbCr <-> RGB
     * matching jpeg_encoder.cpp so round-trip JPEG colors are 100% consistent! */
    for (uint32_t y = 0u; y < even_h; y += 2u) {
        uint8_t *yr0 = y_plane + static_cast<size_t>(y) * stride;
        uint8_t *yr1 = y_plane + static_cast<size_t>(y + 1u) * stride;
        uint8_t *uvr = uv_plane + static_cast<size_t>(y >> 1u) * stride;

        for (uint32_t x = 0u; x < even_w; x += 2u) {
            const int32_t cb = static_cast<int32_t>(uvr[x + 0u]) - 128;
            const int32_t cr = static_cast<int32_t>(uvr[x + 1u]) - 128;
            const int32_t dr = (359 * cr + 128) >> 8;
            const int32_t dg = (88 * cb + 183 * cr + 128) >> 8;
            const int32_t db = (454 * cb + 128) >> 8;

            int32_t sum_cb = 0;
            int32_t sum_cr = 0;

            uint8_t *y_ptrs[4] = {&yr0[x], &yr0[x + 1u], &yr1[x], &yr1[x + 1u]};
            for (int k = 0; k < 4; ++k) {
                const int32_t yv = static_cast<int32_t>(*y_ptrs[k]);
                int32_t r = yv + dr;
                int32_t g = yv - dg;
                int32_t b = yv + db;
                if (r < 0) r = 0; else if (r > 255) r = 255;
                if (g < 0) g = 0; else if (g > 255) g = 255;
                if (b < 0) b = 0; else if (b > 255) b = 255;

                uint8_t lr = 0u, lg = 0u, lb = 0u;
                eval_trilinear_cube64(cube, static_cast<uint8_t>(r), static_cast<uint8_t>(g),
                                      static_cast<uint8_t>(b), &lr, &lg, &lb);

                const int32_t ny = (77 * lr + 150 * lg + 29 * lb + 128) >> 8;
                const int32_t ncb = ((-43 * lr - 85 * lg + 128 * lb + 128) >> 8) + 128;
                const int32_t ncr = ((128 * lr - 107 * lg - 21 * lb + 128) >> 8) + 128;

                *y_ptrs[k] = static_cast<uint8_t>((ny < 0) ? 0 : ((ny > 255) ? 255 : ny));
                sum_cb += ncb;
                sum_cr += ncr;
            }

            int32_t avg_cb = (sum_cb + 2) >> 2;
            int32_t avg_cr = (sum_cr + 2) >> 2;
            if (avg_cb < 0) avg_cb = 0; else if (avg_cb > 255) avg_cb = 255;
            if (avg_cr < 0) avg_cr = 0; else if (avg_cr > 255) avg_cr = 255;
            uvr[x + 0u] = static_cast<uint8_t>(avg_cb);
            uvr[x + 1u] = static_cast<uint8_t>(avg_cr);
        }
    }

    ++frames_graded_;
    pthread_mutex_unlock(&mu_);
    return 0;
}

struct dijun_hald8_color_lut_stats DijunHald8ColorLutPipeline::stats() const
{
    struct dijun_hald8_color_lut_stats out{};
    pthread_mutex_lock(&mu_);
    out.global_enabled = global_enabled_;
    out.default_style = default_style_;
    out.last_applied_style = last_applied_style_;
    memcpy(out.slot_source, slot_source_, sizeof(out.slot_source));
    out.frames_graded = frames_graded_;
    out.frames_bypassed = frames_bypassed_;
    out.png_load_ok_mask = png_load_ok_mask_;
    memcpy(out.loaded_paths, loaded_paths_, sizeof(out.loaded_paths));
    pthread_mutex_unlock(&mu_);
    return out;
}
