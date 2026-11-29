/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_crypto.c - Self-contained SHA-256, HMAC-SHA256, CSPRNG & SA 931 HAT signing
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_fp_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

static const uint32_t kSha256K[64] = {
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

static inline uint32_t rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4 + 0] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8)  |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7u) ^ rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17u) ^ rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void dijun_sha256(const uint8_t *data, size_t len, uint8_t out32[32])
{
    uint32_t st[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t buf[64];
    size_t off = 0;
    while (len - off >= 64u) {
        sha256_transform(st, data + off);
        off += 64u;
    }
    size_t rem = len - off;
    memset(buf, 0, sizeof(buf));
    if (rem > 0u && data) {
        memcpy(buf, data + off, rem);
    }
    buf[rem] = 0x80u;
    if (rem >= 56u) {
        sha256_transform(st, buf);
        memset(buf, 0, sizeof(buf));
    }
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; ++i) {
        buf[63 - i] = (uint8_t)((bit_len >> (i * 8)) & 0xffu);
    }
    sha256_transform(st, buf);
    for (int i = 0; i < 8; ++i) {
        out32[i * 4 + 0] = (uint8_t)((st[i] >> 24) & 0xffu);
        out32[i * 4 + 1] = (uint8_t)((st[i] >> 16) & 0xffu);
        out32[i * 4 + 2] = (uint8_t)((st[i] >> 8) & 0xffu);
        out32[i * 4 + 3] = (uint8_t)(st[i] & 0xffu);
    }
}

static void secure_zero(void *p, size_t n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; ++i) {
        vp[i] = 0u;
    }
}

void dijun_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t out32[32])
{
    uint8_t kblk[64];
    memset(kblk, 0, sizeof(kblk));
    if (key_len > 64u) {
        dijun_sha256(key, key_len, kblk);
    } else if (key_len > 0u && key) {
        memcpy(kblk, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = (uint8_t)(kblk[i] ^ 0x36u);
        opad[i] = (uint8_t)(kblk[i] ^ 0x5cu);
    }

    /* Inner hash: SHA256(ipad || msg) via streaming transform */
    uint32_t st[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    sha256_transform(st, ipad);
    size_t off = 0;
    while (msg_len - off >= 64u) {
        sha256_transform(st, msg + off);
        off += 64u;
    }
    uint8_t tail[64];
    memset(tail, 0, sizeof(tail));
    size_t rem = msg_len - off;
    if (rem > 0u && msg) {
        memcpy(tail, msg + off, rem);
    }
    tail[rem] = 0x80u;
    if (rem >= 56u) {
        sha256_transform(st, tail);
        memset(tail, 0, sizeof(tail));
    }
    uint64_t inner_bits = (64ULL + (uint64_t)msg_len) * 8ULL;
    for (int i = 0; i < 8; ++i) {
        tail[63 - i] = (uint8_t)((inner_bits >> (i * 8)) & 0xffu);
    }
    sha256_transform(st, tail);

    uint8_t inner_hash[32];
    for (int i = 0; i < 8; ++i) {
        inner_hash[i * 4 + 0] = (uint8_t)((st[i] >> 24) & 0xffu);
        inner_hash[i * 4 + 1] = (uint8_t)((st[i] >> 16) & 0xffu);
        inner_hash[i * 4 + 2] = (uint8_t)((st[i] >> 8) & 0xffu);
        inner_hash[i * 4 + 3] = (uint8_t)(st[i] & 0xffu);
    }

    uint8_t outer_in[96];
    memcpy(outer_in, opad, 64u);
    memcpy(outer_in + 64u, inner_hash, 32u);
    dijun_sha256(outer_in, sizeof(outer_in), out32);

    secure_zero(kblk, sizeof(kblk));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    secure_zero(inner_hash, sizeof(inner_hash));
    secure_zero(outer_in, sizeof(outer_in));
}

int dijun_fill_random(uint8_t *buf, size_t len)
{
    if (!buf || len == 0u) {
        return 0;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = getrandom(buf + off, len - off, 0);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return -errno;
        }
        while (off < len) {
            ssize_t r = read(fd, buf + off, len - off);
            if (r <= 0) {
                if (r < 0 && errno == EINTR) {
                    continue;
                }
                close(fd);
                return -EIO;
            }
            off += (size_t)r;
        }
        close(fd);
    }
    return 0;
}

void dijun_fp_sign_hw_auth_token(const uint8_t hmac_key[32],
                                 struct dijun_hw_auth_token *tok)
{
    if (!hmac_key || !tok) {
        return;
    }
    tok->version = 0u;
    dijun_hmac_sha256(hmac_key, 32u,
                      (const uint8_t *)tok, offsetof(struct dijun_hw_auth_token, hmac),
                      tok->hmac);
}

bool dijun_fp_verify_hw_auth_token(const uint8_t hmac_key[32],
                                   const struct dijun_hw_auth_token *tok)
{
    if (!hmac_key || !tok) {
        return false;
    }
    uint8_t expect[32];
    dijun_hmac_sha256(hmac_key, 32u,
                      (const uint8_t *)tok, offsetof(struct dijun_hw_auth_token, hmac),
                      expect);
    uint8_t diff = 0u;
    for (int i = 0; i < 32; ++i) {
        diff |= (uint8_t)(expect[i] ^ tok->hmac[i]);
    }
    secure_zero(expect, sizeof(expect));
    return diff == 0u;
}
