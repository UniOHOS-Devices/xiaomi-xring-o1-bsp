/* SPDX-License-Identifier: Apache-2.0
 * xr_spatial_dap_dap.h - Dual Sound Effect Backend ("Original Pure Hi-Fi" vs "HyperOS SpatialDap Spatial").
 * Dynamically bridges OS4.0.5.0 /vendor/lib64/soundfx/libswdapaidl.so (with libswdap.so fallback)
 * via dlopen/dlsym, plus a deterministic zero-libm IEEE-754 spatial Atmos-curve DSP fallback
 * so switching sound modes never crashes or drops audio.
 */
#ifndef XR_SPATIAL_DAP_DAP_H
#define XR_SPATIAL_DAP_DAP_H

#include "dijun_sidecar_protocol.h"
#include "dijun_speaker_dsp.h"
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XR_SPATIAL_DAP_LIB_PRIMARY  "/vendor/lib64/soundfx/libswdapaidl.so"
#define XR_SPATIAL_DAP_LIB_FALLBACK "/vendor/lib64/soundfx/libswdap.so"

enum xr_spatial_dap_engine_kind {
    XR_SPATIAL_DAP_ENGINE_BYPASS          = 0, /* Original pure Hi-Fi pass-through */
    XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL    = 1, /* OS4 libswdapaidl.so / libswdap.so C API active */
    XR_SPATIAL_DAP_ENGINE_BUILTIN_SPATIAL = 2, /* Pure IEEE-754 spatial Atmos-curve fallback */
};

/* Minimal SpatialDap CPDP C ABI bindings verified from OS4.0.5.0 libswdapaidl.so */
typedef const char *(*fn_dap_get_version_t)(void);
typedef int (*fn_dap_query_mem_t)(const void *init_info, size_t *out_bytes);
typedef int (*fn_dap_init_t)(const void *init_info, void *mem);
typedef void (*fn_dap_shutdown_t)(void *state);
typedef int (*fn_dap_set_i32_t)(void *state, int val);

/* Optional lightweight C bridge hook (also used by host mock_swdap.so to verify real dlopen flow) */
typedef int (*fn_swdap_bridge_process_s16_t)(void *state, int16_t *pcm, uint32_t frames,
                                             uint32_t channels, uint32_t sample_rate);

struct xr_spatial_dap_syms {
    fn_dap_get_version_t          get_version;
    fn_dap_query_mem_t            query_memory;
    fn_dap_query_mem_t            query_scratch;
    fn_dap_init_t                 init;
    fn_dap_shutdown_t             shutdown;
    fn_dap_set_i32_t              output_mode_set;
    fn_dap_set_i32_t              surround_boost_set;
    fn_dap_set_i32_t              de_enable_set;
    fn_dap_set_i32_t              de_amount_set;
    fn_dap_set_i32_t              vl_enable_set;
    fn_dap_set_i32_t              bass_enable_set;
    fn_dap_set_i32_t              ieq_enable_set;
    fn_swdap_bridge_process_s16_t bridge_process_s16;
    void                         *create_effect;
    void                         *destroy_effect;
    void                         *query_effect;
    void                         *dap_process_raw;
};

struct xr_spatial_dap_spatial_state {
    uint32_t sample_rate;
    bool     initialized;
    struct dijun_biquad_coeff bass_bp;   /* 145 Hz warm low-end contour */
    struct dijun_biquad_coeff pres_bp;   /* 2900 Hz dialog/presence clarity */
    struct dijun_biquad_coeff air_bp;    /* 9500 Hz spatial air sheen */
    double z1_bass[2], z2_bass[2];
    double z1_pres[2], z2_pres[2];
    double z1_air[2],  z2_air[2];
    /* Short 0.45 ms inter-channel decorrelation delay for speaker spatial width */
    int16_t xtalk_buf[24][2];
    uint32_t xtalk_pos;
    uint32_t xtalk_len;
};

struct xr_spatial_dap_ctx {
    pthread_mutex_t lock;
    bool            initialized;
    bool            mock_mode;
    uint32_t        sound_mode;      /* DIJUN_SOUND_MODE_ORIGINAL / SPATIAL_DAP */
    uint32_t        engine_kind;     /* enum xr_spatial_dap_engine_kind */
    void           *dl_handle;
    char            loaded_path[256];
    char            dap_version[64];
    struct xr_spatial_dap_syms syms;
    void           *dap_state_mem;
    size_t          dap_state_bytes;
    struct xr_spatial_dap_spatial_state spatial;
    uint64_t        frames_processed_spatial_dap;
    uint64_t        frames_bypassed;
};

int  xr_spatial_dap_init(struct xr_spatial_dap_ctx *ctx, bool mock_mode);
void xr_spatial_dap_deinit(struct xr_spatial_dap_ctx *ctx);
int  xr_spatial_dap_set_mode(struct xr_spatial_dap_ctx *ctx, uint32_t sound_mode);
uint32_t xr_spatial_dap_get_engine_state(struct xr_spatial_dap_ctx *ctx);
void xr_spatial_dap_reset_filters(struct xr_spatial_dap_ctx *ctx, uint32_t sample_rate);
void xr_spatial_dap_process_s16(struct xr_spatial_dap_ctx *ctx,
                          int16_t *samples,
                          size_t frames,
                          uint32_t sample_rate,
                          uint32_t channels,
                          bool bypass_route);

#ifdef __cplusplus
}
#endif

#endif /* XR_SPATIAL_DAP_DAP_H */
