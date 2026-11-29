/* SPDX-License-Identifier: Apache-2.0
 * xr_spatial_dap_dap.c - Dual Sound Effect Engine ("Original Hi-Fi" vs "HyperOS SpatialDap Spatial").
 * Bridges OS4.0.5.0 /vendor/lib64/soundfx/libswdapaidl.so (with libswdap.so fallback) and
 * provides a pure IEEE-754 zero-libm spatial Atmos-curve DSP fallback when DMS/license is absent.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xr_spatial_dap_dap.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void spatial_reset_locked(struct xr_spatial_dap_spatial_state *sp, uint32_t sr)
{
    if (!sp) return;
    if (sr < 8000u || sr > 192000u) sr = 48000u;
    memset(sp, 0, sizeof(*sp));
    sp->sample_rate = sr;
    sp->initialized = true;
    dijun_biquad_calc_bp2(145.0,  1.20, sr, &sp->bass_bp);
    dijun_biquad_calc_bp2(2900.0, 1.35, sr, &sp->pres_bp);
    dijun_biquad_calc_bp2(9500.0, 1.40, sr, &sp->air_bp);
    uint32_t d = (sr >= 44100u) ? 18u : 8u; /* ~0.375 ms @ 48 kHz subtle spatial decorrelation */
    if (d >= 24u) d = 23u;
    sp->xtalk_len = d;
    sp->xtalk_pos = 0u;
}

static void spatial_dap_unload_locked(struct xr_spatial_dap_ctx *ctx)
{
    if (ctx->dap_state_mem) {
        if (ctx->syms.shutdown) {
            ctx->syms.shutdown(ctx->dap_state_mem);
        }
        free(ctx->dap_state_mem);
        ctx->dap_state_mem = NULL;
    }
    ctx->dap_state_bytes = 0u;
    if (ctx->dl_handle) {
        dlclose(ctx->dl_handle);
        ctx->dl_handle = NULL;
    }
    memset(&ctx->syms, 0, sizeof(ctx->syms));
    ctx->loaded_path[0] = '\0';
    ctx->dap_version[0] = '\0';
}

static bool spatial_dap_try_dlopen_locked(struct xr_spatial_dap_ctx *ctx, const char *path)
{
    if (!path || path[0] == '\0') return false;
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) return false;

    struct xr_spatial_dap_syms s;
    memset(&s, 0, sizeof(s));
    s.get_version        = (fn_dap_get_version_t)dlsym(h, "dap_cpdp_get_version");
    s.query_memory       = (fn_dap_query_mem_t)dlsym(h, "dap_cpdp_query_memory");
    s.query_scratch      = (fn_dap_query_mem_t)dlsym(h, "dap_cpdp_query_scratch");
    s.init               = (fn_dap_init_t)dlsym(h, "dap_cpdp_init");
    s.shutdown           = (fn_dap_shutdown_t)dlsym(h, "dap_cpdp_shutdown");
    s.output_mode_set    = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_output_mode_set");
    s.surround_boost_set = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_surround_boost_set");
    s.de_enable_set      = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_de_enable_set");
    s.de_amount_set      = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_de_amount_set");
    s.vl_enable_set      = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_volume_leveler_enable_set");
    s.bass_enable_set    = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_bass_enhancer_enable_set");
    s.ieq_enable_set     = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_ieq_enable_set");
    s.bridge_process_s16 = (fn_swdap_bridge_process_s16_t)dlsym(h, "dijun_swdap_process_s16");
    s.create_effect      = dlsym(h, "createEffect");
    s.destroy_effect     = dlsym(h, "destroyEffect");
    s.query_effect       = dlsym(h, "queryEffect");
    s.dap_process_raw    = dlsym(h, "dap_cpdp_process");

    if (!s.get_version && !s.create_effect && !s.bridge_process_s16) {
        dlclose(h);
        return false;
    }

    ctx->dl_handle = h;
    ctx->syms = s;
    snprintf(ctx->loaded_path, sizeof(ctx->loaded_path), "%s", path);
    if (s.get_version) {
        const char *ver = s.get_version();
        if (ver && ver[0]) {
            snprintf(ctx->dap_version, sizeof(ctx->dap_version), "%s", ver);
        }
    }

    /* If a pure C bridge_process_s16 hook is exposed (custom shim or host test mock),
     * initialize its state memory cleanly; stock OS4 libswdapaidl.so requires DMS/license
     * context for dap_cpdp_process, so we mark libswdapaidl probed and use spatial DSP safely. */
    if (s.bridge_process_s16 && s.query_memory && s.init) {
        uint8_t dummy_cfg[64];
        memset(dummy_cfg, 0, sizeof(dummy_cfg));
        size_t req_bytes = 0u;
        if (s.query_memory(dummy_cfg, &req_bytes) == 0 && req_bytes >= 16u && req_bytes <= (4u * 1024u * 1024u)) {
            void *mem = calloc(1u, req_bytes);
            if (mem) {
                if (s.init(dummy_cfg, mem) == 0) {
                    ctx->dap_state_mem = mem;
                    ctx->dap_state_bytes = req_bytes;
                    if (s.surround_boost_set) (void)s.surround_boost_set(mem, 96);
                    if (s.de_enable_set)      (void)s.de_enable_set(mem, 1);
                    if (s.de_amount_set)      (void)s.de_amount_set(mem, 4);
                    if (s.vl_enable_set)      (void)s.vl_enable_set(mem, 1);
                    if (s.bass_enable_set)    (void)s.bass_enable_set(mem, 1);
                    if (s.ieq_enable_set)     (void)s.ieq_enable_set(mem, 1);
                } else {
                    free(mem);
                }
            }
        }
    }
    return true;
}

static void spatial_dap_refresh_engine_locked(struct xr_spatial_dap_ctx *ctx)
{
    if (ctx->sound_mode != DIJUN_SOUND_MODE_SPATIAL_DAP) {
        ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_BYPASS;
        return;
    }

    const char *env_path = getenv("DIJUN_SWDAP_LIB_PATH");
    if (!env_path || env_path[0] == '\0') env_path = getenv("DIJUN_SPATIAL_DAP_LIB_PATH");

    if (ctx->mock_mode) {
        if (ctx->dl_handle) spatial_dap_unload_locked(ctx);
        ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_BUILTIN_SPATIAL;
        return;
    }

    if (env_path && env_path[0] != '\0') {
        if (strcmp(env_path, "NONE") == 0) {
            if (ctx->dl_handle) spatial_dap_unload_locked(ctx);
            ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_BUILTIN_SPATIAL;
            return;
        }
        if (!ctx->dl_handle || strcmp(ctx->loaded_path, env_path) != 0) {
            spatial_dap_unload_locked(ctx);
            (void)spatial_dap_try_dlopen_locked(ctx, env_path);
        }
    } else if (!ctx->dl_handle) {
        if (!spatial_dap_try_dlopen_locked(ctx, XR_SPATIAL_DAP_LIB_PRIMARY)) {
            (void)spatial_dap_try_dlopen_locked(ctx, XR_SPATIAL_DAP_LIB_FALLBACK);
        }
    }

    if (ctx->dl_handle && ((ctx->syms.bridge_process_s16 && ctx->dap_state_mem) ||
                           (ctx->syms.dap_process_raw && ctx->syms.get_version))) {
        ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL;
    } else {
        ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_BUILTIN_SPATIAL;
    }
}

int xr_spatial_dap_init(struct xr_spatial_dap_ctx *ctx, bool mock_mode)
{
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);
    ctx->mock_mode = mock_mode;
    ctx->sound_mode = DIJUN_SOUND_MODE_ORIGINAL;
    ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_BYPASS;
    spatial_reset_locked(&ctx->spatial, 48000u);
    ctx->initialized = true;
    return 0;
}

void xr_spatial_dap_deinit(struct xr_spatial_dap_ctx *ctx)
{
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    spatial_dap_unload_locked(ctx);
    ctx->initialized = false;
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
}

int xr_spatial_dap_set_mode(struct xr_spatial_dap_ctx *ctx, uint32_t sound_mode)
{
    if (!ctx || !ctx->initialized) return -EINVAL;
    if (sound_mode != DIJUN_SOUND_MODE_ORIGINAL && sound_mode != DIJUN_SOUND_MODE_SPATIAL_DAP) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    if (ctx->sound_mode != sound_mode) {
        ctx->sound_mode = sound_mode;
        spatial_reset_locked(&ctx->spatial, ctx->spatial.sample_rate ? ctx->spatial.sample_rate : 48000u);
    }
    spatial_dap_refresh_engine_locked(ctx);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

uint32_t xr_spatial_dap_get_engine_state(struct xr_spatial_dap_ctx *ctx)
{
    if (!ctx || !ctx->initialized) return XR_SPATIAL_DAP_ENGINE_BYPASS;
    pthread_mutex_lock(&ctx->lock);
    uint32_t k = ctx->engine_kind;
    pthread_mutex_unlock(&ctx->lock);
    return k;
}

void xr_spatial_dap_reset_filters(struct xr_spatial_dap_ctx *ctx, uint32_t sample_rate)
{
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    spatial_reset_locked(&ctx->spatial, sample_rate);
    pthread_mutex_unlock(&ctx->lock);
}

static void apply_builtin_spatial_locked(struct xr_spatial_dap_spatial_state *sp,
                                         int16_t *samples,
                                         size_t frames,
                                         uint32_t sample_rate,
                                         uint32_t channels)
{
    if (!sp->initialized || sp->sample_rate != sample_rate) {
        spatial_reset_locked(sp, sample_rate);
    }

    const struct dijun_biquad_coeff cb = sp->bass_bp;
    const struct dijun_biquad_coeff cp = sp->pres_bp;
    const struct dijun_biquad_coeff ca = sp->air_bp;
    const uint32_t xlen = sp->xtalk_len ? sp->xtalk_len : 18u;
    uint32_t xpos = sp->xtalk_pos;

    for (size_t f = 0; f < frames; f++) {
        int16_t *fr = samples + f * channels;
        if (channels == 2u) {
            double l = (double)fr[0];
            double r = (double)fr[1];

            /* Stage 1: Mid/Side stereo stage widening (Side +28%, gentle crosstalk cancellation) */
            double mid  = 0.5 * (l + r);
            double side = 0.5 * (l - r) * 1.28;
            double dl = (double)sp->xtalk_buf[xpos][0];
            double dr = (double)sp->xtalk_buf[xpos][1];
            sp->xtalk_buf[xpos][0] = fr[0];
            sp->xtalk_buf[xpos][1] = fr[1];
            xpos++;
            if (xpos >= xlen) xpos = 0u;

            double x0 = mid + side - 0.08 * dr;
            double x1 = mid - side - 0.08 * dl;

            /* Stage 2: SpatialDap-tuned 3-band dynamic contour (145Hz bass warmth, 2.9kHz dialog clarity, 9.5kHz air) */
            double b0 = cb.b0 * x0 + sp->z1_bass[0];
            sp->z1_bass[0] = dijun_dsp_ftz_d(-cb.a1 * b0 + sp->z2_bass[0]);
            sp->z2_bass[0] = dijun_dsp_ftz_d(cb.b2 * x0 - cb.a2 * b0);

            double p0 = cp.b0 * x0 + sp->z1_pres[0];
            sp->z1_pres[0] = dijun_dsp_ftz_d(-cp.a1 * p0 + sp->z2_pres[0]);
            sp->z2_pres[0] = dijun_dsp_ftz_d(cp.b2 * x0 - cp.a2 * p0);

            double a0 = ca.b0 * x0 + sp->z1_air[0];
            sp->z1_air[0] = dijun_dsp_ftz_d(-ca.a1 * a0 + sp->z2_air[0]);
            sp->z2_air[0] = dijun_dsp_ftz_d(ca.b2 * x0 - ca.a2 * a0);

            double b1 = cb.b0 * x1 + sp->z1_bass[1];
            sp->z1_bass[1] = dijun_dsp_ftz_d(-cb.a1 * b1 + sp->z2_bass[1]);
            sp->z2_bass[1] = dijun_dsp_ftz_d(cb.b2 * x1 - cb.a2 * b1);

            double p1 = cp.b0 * x1 + sp->z1_pres[1];
            sp->z1_pres[1] = dijun_dsp_ftz_d(-cp.a1 * p1 + sp->z2_pres[1]);
            sp->z2_pres[1] = dijun_dsp_ftz_d(cp.b2 * x1 - cp.a2 * p1);

            double a1 = ca.b0 * x1 + sp->z1_air[1];
            sp->z1_air[1] = dijun_dsp_ftz_d(-ca.a1 * a1 + sp->z2_air[1]);
            sp->z2_air[1] = dijun_dsp_ftz_d(ca.b2 * x1 - ca.a2 * a1);

            /* Normalize headroom lightly (0.94x) before speaker limiter to avoid premature compression */
            double y0 = (x0 + 0.22 * b0 + 0.18 * p0 + 0.16 * a0) * 0.94;
            double y1 = (x1 + 0.22 * b1 + 0.18 * p1 + 0.16 * a1) * 0.94;
            fr[0] = dijun_spk_round_clamp_s16(y0);
            fr[1] = dijun_spk_round_clamp_s16(y1);
        } else {
            double x0 = (double)fr[0];
            double b0 = cb.b0 * x0 + sp->z1_bass[0];
            sp->z1_bass[0] = dijun_dsp_ftz_d(-cb.a1 * b0 + sp->z2_bass[0]);
            sp->z2_bass[0] = dijun_dsp_ftz_d(cb.b2 * x0 - cb.a2 * b0);

            double p0 = cp.b0 * x0 + sp->z1_pres[0];
            sp->z1_pres[0] = dijun_dsp_ftz_d(-cp.a1 * p0 + sp->z2_pres[0]);
            sp->z2_pres[0] = dijun_dsp_ftz_d(cp.b2 * x0 - cp.a2 * p0);

            double a0 = ca.b0 * x0 + sp->z1_air[0];
            sp->z1_air[0] = dijun_dsp_ftz_d(-ca.a1 * a0 + sp->z2_air[0]);
            sp->z2_air[0] = dijun_dsp_ftz_d(ca.b2 * x0 - ca.a2 * a0);

            double y0 = (x0 + 0.20 * b0 + 0.18 * p0 + 0.14 * a0) * 0.94;
            fr[0] = dijun_spk_round_clamp_s16(y0);
        }
    }
    sp->xtalk_pos = xpos;
}

void xr_spatial_dap_process_s16(struct xr_spatial_dap_ctx *ctx,
                          int16_t *samples,
                          size_t frames,
                          uint32_t sample_rate,
                          uint32_t channels,
                          bool bypass_route)
{
    if (!ctx || !ctx->initialized || !samples || frames == 0u || channels == 0u) return;
    pthread_mutex_lock(&ctx->lock);
    if (bypass_route || ctx->sound_mode != DIJUN_SOUND_MODE_SPATIAL_DAP) {
        ctx->frames_bypassed += frames;
        pthread_mutex_unlock(&ctx->lock);
        return;
    }

    if (ctx->engine_kind == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL &&
        ctx->syms.bridge_process_s16 && ctx->dap_state_mem) {
        int rc = ctx->syms.bridge_process_s16(ctx->dap_state_mem, samples, (uint32_t)frames,
                                              channels, sample_rate);
        if (rc == 0) {
            ctx->frames_processed_spatial_dap += frames;
            pthread_mutex_unlock(&ctx->lock);
            return;
        }
        /* Graceful fallback if external library call fails */
        ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_BUILTIN_SPATIAL;
    }

    apply_builtin_spatial_locked(&ctx->spatial, samples, frames, sample_rate, channels);
    ctx->frames_processed_spatial_dap += frames;
    pthread_mutex_unlock(&ctx->lock);
}
