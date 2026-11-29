/* SPDX-License-Identifier: Apache-2.0
 * mock_swdap.c - Host test mock for OS4.0.5.0 /vendor/lib64/soundfx/libswdapaidl.so
 * Exports the exact verified SpatialDap CPDP C symbols + lightweight bridge processing hook
 * so xr_spatial_dap_dap.c real dlopen/dlsym + failover paths are tested under Normal/ASan/TSan.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct mock_dap_state {
    uint32_t magic;
    int      output_mode;
    int      surround_boost;
    int      de_enable;
    int      de_amount;
    int      vl_enable;
    int      bass_enable;
    int      ieq_enable;
    uint64_t frames_processed;
};

const char *dap_cpdp_get_version(void) {
    return "DAP-CPDP-MOCK-4.0.5.0";
}

int dap_cpdp_query_memory(const void *init_info, size_t *out_bytes) {
    (void)init_info;
    if (!out_bytes) return -1;
    *out_bytes = sizeof(struct mock_dap_state);
    return 0;
}

int dap_cpdp_query_scratch(const void *init_info, size_t *out_bytes) {
    (void)init_info;
    if (!out_bytes) return -1;
    *out_bytes = 256u;
    return 0;
}

int dap_cpdp_init(const void *init_info, void *mem) {
    (void)init_info;
    if (!mem) return -1;
    struct mock_dap_state *st = (struct mock_dap_state *)mem;
    memset(st, 0, sizeof(*st));
    st->magic = 0x44415035u;
    return 0;
}

void dap_cpdp_shutdown(void *state) {
    if (!state) return;
    struct mock_dap_state *st = (struct mock_dap_state *)state;
    st->magic = 0u;
}

int dap_cpdp_output_mode_set(void *state, int val) {
    if (!state) return -1;
    ((struct mock_dap_state *)state)->output_mode = val;
    return 0;
}

int dap_cpdp_surround_boost_set(void *state, int val) {
    if (!state) return -1;
    ((struct mock_dap_state *)state)->surround_boost = val;
    return 0;
}

int dap_cpdp_de_enable_set(void *state, int val) {
    if (!state) return -1;
    ((struct mock_dap_state *)state)->de_enable = val;
    return 0;
}

int dap_cpdp_de_amount_set(void *state, int val) {
    if (!state) return -1;
    ((struct mock_dap_state *)state)->de_amount = val;
    return 0;
}

int dap_cpdp_volume_leveler_enable_set(void *state, int val) {
    if (!state) return -1;
    ((struct mock_dap_state *)state)->vl_enable = val;
    return 0;
}

int dap_cpdp_bass_enhancer_enable_set(void *state, int val) {
    if (!state) return -1;
    ((struct mock_dap_state *)state)->bass_enable = val;
    return 0;
}

int dap_cpdp_ieq_enable_set(void *state, int val) {
    if (!state) return -1;
    ((struct mock_dap_state *)state)->ieq_enable = val;
    return 0;
}

/* Mock SpatialDap spatial mid/side widening + subtle +1.5dB loudness lift */
int dijun_swdap_process_s16(void *state, int16_t *pcm, uint32_t frames,
                            uint32_t channels, uint32_t sample_rate) {
    (void)sample_rate;
    if (!state || !pcm || frames == 0u || channels == 0u) return -1;
    struct mock_dap_state *st = (struct mock_dap_state *)state;
    if (st->magic != 0x44415035u) return -1;

    if (channels == 2u) {
        for (uint32_t f = 0; f < frames; f++) {
            int32_t l = pcm[f * 2u];
            int32_t r = pcm[f * 2u + 1u];
            int32_t mid = (l + r) / 2;
            int32_t side = (l - r) / 2;
            int32_t nl = (mid * 112 + side * 135) / 100;
            int32_t nr = (mid * 112 - side * 135) / 100;
            if (nl > 32767) nl = 32767;
            if (nl < -32768) nl = -32768;
            if (nr > 32767) nr = 32767;
            if (nr < -32768) nr = -32768;
            pcm[f * 2u] = (int16_t)nl;
            pcm[f * 2u + 1u] = (int16_t)nr;
        }
    } else {
        for (uint32_t f = 0; f < frames; f++) {
            int32_t v = ((int32_t)pcm[f] * 112) / 100;
            if (v > 32767) v = 32767;
            if (v < -32768) v = -32768;
            pcm[f] = (int16_t)v;
        }
    }
    st->frames_processed += frames;
    return 0;
}
