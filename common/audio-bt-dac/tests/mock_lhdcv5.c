/* SPDX-License-Identifier: Apache-2.0
 * mock_lhdcv5.c - Host test mock faithfully replicating the disassembled OS4.0.5.0
 * liblhdcv5.so C ABI (VA 0xce584..0xd31a8), bitrate tables, block sizes (240/480/960),
 * lossless toggle, parameter guards, and fault injection via DIJUN_MOCK_LHDCV5_FAIL_MODE.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct mock_lhdcv5_handle {
    uint32_t magic;
    uint32_t version;
    uint32_t sample_rate;
    uint32_t bits_per_sample;
    uint32_t bitrate_inx;
    uint32_t max_bitrate_inx;
    uint32_t min_bitrate_inx;
    uint32_t frame_duration;
    uint32_t mtu;
    uint32_t interval;
    uint32_t lossless_enable;
    uint32_t samples_per_frame;
    uint32_t seq_cnt;
    uint32_t initialized;
};

#define MOCK_LHDCV5_MAGIC 0x4C484435u

static const uint32_t k_br_48k[15] = {
    64u, 128u, 192u, 256u, 320u, 400u, 500u,
    900u, 1000u, 1100u, 1200u, 1300u, 1400u, 99999u, 99999u
};
static const uint32_t k_br_44k[15] = {
    64u, 128u, 192u, 240u, 320u, 400u, 480u,
    900u, 1000u, 1100u, 1200u, 1300u, 1400u, 99999u, 99999u
};

static int mock_fail_matches(const char *mode) {
    const char *env = getenv("DIJUN_MOCK_LHDCV5_FAIL_MODE");
    return (env && strcmp(env, mode) == 0);
}

int lhdcv5_util_get_mem_req(int32_t version, uint32_t *mem_req_bytes) {
    if (!mem_req_bytes || version != 1) return -1;
    if (mock_fail_matches("mem_req")) return -1;
    *mem_req_bytes = (uint32_t)(sizeof(struct mock_lhdcv5_handle) + 4096u);
    return 0;
}

int lhdcv5_util_get_handle(int32_t version, void *mem_buf, uint32_t mem_size) {
    if (!mem_buf || version != 1 || mem_size < sizeof(struct mock_lhdcv5_handle)) return -1;
    if (mock_fail_matches("get_handle")) return -1;
    memset(mem_buf, 0, mem_size);
    struct mock_lhdcv5_handle *h = (struct mock_lhdcv5_handle *)mem_buf;
    h->magic = MOCK_LHDCV5_MAGIC;
    h->version = 1u;
    h->max_bitrate_inx = 12u;
    h->min_bitrate_inx = 0u;
    return 0;
}

int lhdcv5_util_free_handle(void *handle) {
    if (!handle) return -2;
    struct mock_lhdcv5_handle *h = (struct mock_lhdcv5_handle *)handle;
    if (h->magic != MOCK_LHDCV5_MAGIC) return -7;
    h->magic = 0u;
    h->initialized = 0u;
    return 0;
}

int lhdcv5_util_init_encoder(void *handle,
                             uint32_t sample_rate,
                             uint32_t bits_per_sample,
                             uint32_t bitrate_inx,
                             uint32_t frame_duration,
                             uint32_t mtu,
                             uint32_t interval,
                             uint32_t lossless_enable) {
    if (!handle) return -2;
    struct mock_lhdcv5_handle *h = (struct mock_lhdcv5_handle *)handle;
    if (h->magic != MOCK_LHDCV5_MAGIC) return -7;
    if (mock_fail_matches("init_encoder")) return -1;

    uint32_t spf = 0u;
    if (sample_rate == 44100u || sample_rate == 48000u) spf = 240u;
    else if (sample_rate == 96000u) spf = 480u;
    else if (sample_rate == 192000u) spf = 960u;
    else return -1;

    if (bits_per_sample != 16u && bits_per_sample != 24u && bits_per_sample != 32u) return -1;
    if (bitrate_inx > 13u) return -1;
    if (frame_duration != 50u) return -1;
    if (mtu < 300u || mtu > 4096u) return -1;
    if (interval != 10u && interval != 20u) return -1;
    if (lossless_enable > 1u) return -1;

    h->sample_rate = sample_rate;
    h->bits_per_sample = bits_per_sample;
    h->bitrate_inx = bitrate_inx;
    h->frame_duration = frame_duration;
    h->mtu = mtu;
    h->interval = interval;
    h->lossless_enable = lossless_enable;
    h->samples_per_frame = spf;
    h->initialized = 1u;
    return 0;
}

int lhdcv5_util_get_block_Size(void *handle, uint32_t *samples_per_frame) {
    if (!handle) return -2;
    if (!samples_per_frame) return -1;
    struct mock_lhdcv5_handle *h = (struct mock_lhdcv5_handle *)handle;
    if (h->magic != MOCK_LHDCV5_MAGIC || !h->initialized) return -7;
    *samples_per_frame = h->samples_per_frame;
    return 0;
}

int lhdcv5_util_enc_process(void *handle,
                            void *pcm_in,
                            uint32_t pcm_bytes,
                            uint8_t *out_buf,
                            uint32_t out_buf_bytes,
                            uint32_t *out_bytes_written,
                            uint32_t *out_frame_count) {
    if (!handle) return -2;
    if (!pcm_in || !out_buf || !out_bytes_written || !out_frame_count ||
        pcm_bytes == 0u || out_buf_bytes == 0u) {
        return -1;
    }
    struct mock_lhdcv5_handle *h = (struct mock_lhdcv5_handle *)handle;
    if (h->magic != MOCK_LHDCV5_MAGIC || !h->initialized) return -7;
    if (mock_fail_matches("enc_process")) return -10;

    uint32_t bytes_per_sample = (h->bits_per_sample == 16u) ? 2u : 4u;
    uint32_t frame_pcm_bytes = h->samples_per_frame * 2u * bytes_per_sample;
    uint32_t frames = pcm_bytes / frame_pcm_bytes;
    if (frames == 0u) frames = 1u;

    uint32_t kbps = (h->sample_rate == 44100u) ? k_br_44k[h->bitrate_inx] : k_br_48k[h->bitrate_inx];
    if (kbps == 99999u) kbps = (h->sample_rate == 44100u) ? k_br_44k[h->max_bitrate_inx] : k_br_48k[h->max_bitrate_inx];
    /* 5ms frame encoded size ~ (kbps * 5) / 8 bytes */
    uint32_t per_frame_bytes = (kbps * 5u) / 8u;
    if (per_frame_bytes < 16u) per_frame_bytes = 16u;
    uint32_t total_out = frames * per_frame_bytes;
    if (total_out > h->mtu) total_out = h->mtu;
    if (total_out > out_buf_bytes) return -1;

    /* Deterministic HiResBt-style frame header + checksum of input PCM */
    const uint8_t *src = (const uint8_t *)pcm_in;
    uint32_t csum = 0x4C35053Au ^ h->seq_cnt++;
    for (uint32_t i = 0; i < pcm_bytes; i++) {
        csum = (csum * 33u) ^ src[i];
    }
    memset(out_buf, 0, total_out);
    out_buf[0] = 0x4Cu; /* 'L' */
    out_buf[1] = 0x35u; /* V5 */
    out_buf[2] = (uint8_t)(frames & 0xFFu);
    out_buf[3] = (uint8_t)((h->lossless_enable ? 0x80u : 0x00u) | (h->bitrate_inx & 0x0Fu));
    out_buf[4] = (uint8_t)(csum & 0xFFu);
    out_buf[5] = (uint8_t)((csum >> 8) & 0xFFu);
    out_buf[6] = (uint8_t)((csum >> 16) & 0xFFu);
    out_buf[7] = (uint8_t)((csum >> 24) & 0xFFu);

    *out_bytes_written = total_out;
    *out_frame_count = frames;
    return 0;
}

int lhdcv5_util_set_target_bitrate_inx(void *handle,
                                       uint32_t bitrate_inx,
                                       uint32_t *out_actual_inx,
                                       uint32_t set_user_target) {
    (void)set_user_target;
    if (!handle) return -2;
    if (!out_actual_inx || bitrate_inx > 13u) return -1;
    struct mock_lhdcv5_handle *h = (struct mock_lhdcv5_handle *)handle;
    if (h->magic != MOCK_LHDCV5_MAGIC) return -7;
    uint32_t eff = bitrate_inx;
    if (eff != 13u) {
        if (eff > h->max_bitrate_inx) eff = h->max_bitrate_inx;
        if (eff < h->min_bitrate_inx) eff = h->min_bitrate_inx;
    }
    h->bitrate_inx = eff;
    *out_actual_inx = eff;
    return 0;
}

int lhdcv5_util_set_max_bitrate_inx(void *handle, uint32_t max_inx, uint32_t *out_max_inx) {
    if (!handle) return -2;
    if (!out_max_inx || max_inx < 4u || max_inx > 12u) return -1;
    struct mock_lhdcv5_handle *h = (struct mock_lhdcv5_handle *)handle;
    if (h->magic != MOCK_LHDCV5_MAGIC) return -7;
    h->max_bitrate_inx = max_inx;
    *out_max_inx = max_inx;
    return 0;
}

int lhdcv5_util_set_min_bitrate_inx(void *handle, uint32_t min_inx, uint32_t *out_min_inx) {
    if (!handle) return -2;
    if (!out_min_inx || min_inx > 5u) return -1;
    struct mock_lhdcv5_handle *h = (struct mock_lhdcv5_handle *)handle;
    if (h->magic != MOCK_LHDCV5_MAGIC) return -7;
    h->min_bitrate_inx = min_inx;
    *out_min_inx = min_inx;
    return 0;
}

int lhdcv5_util_get_bitrate(uint32_t bitrate_inx, uint32_t *out_kbps) {
    if (!out_kbps || bitrate_inx >= 15u) return -1;
    *out_kbps = k_br_48k[bitrate_inx];
    return 0;
}

int lhdcv5_util_set_lossless_enabled(void *handle, uint32_t enable) {
    if (!handle) return -2;
    if (enable > 1u) return -1;
    struct mock_lhdcv5_handle *h = (struct mock_lhdcv5_handle *)handle;
    if (h->magic != MOCK_LHDCV5_MAGIC) return -7;
    h->lossless_enable = enable;
    return 0;
}

int lhdcv5_util_get_lossless_enabled(void *handle, uint32_t *out_enable) {
    if (!handle) return -2;
    if (!out_enable) return -1;
    struct mock_lhdcv5_handle *h = (struct mock_lhdcv5_handle *)handle;
    if (h->magic != MOCK_LHDCV5_MAGIC) return -7;
    *out_enable = h->lossless_enable;
    return 0;
}
