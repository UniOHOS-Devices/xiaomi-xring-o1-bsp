/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_crypto.h - Self-contained FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
 * Zero external libcrypto dependency, zero abort, zero /dev/rpmb0 access.
 */
#ifndef DIJUN_FP_CRYPTO_H
#define DIJUN_FP_CRYPTO_H

#include "dijun_fp_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

void dijun_sha256(const uint8_t *data, size_t len, uint8_t out32[32]);

void dijun_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t out32[32]);

int dijun_fill_random(uint8_t *buf, size_t len);

void dijun_fp_sign_hw_auth_token(const uint8_t hmac_key[32],
                                 struct dijun_hw_auth_token *tok);

bool dijun_fp_verify_hw_auth_token(const uint8_t hmac_key[32],
                                   const struct dijun_hw_auth_token *tok);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FP_CRYPTO_H */
