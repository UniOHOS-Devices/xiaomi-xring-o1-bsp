/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_HALD8_COLOR_LUT_PIPELINE_H
#define DIJUN_HALD8_COLOR_LUT_PIPELINE_H

/* ============================================================================
 * dijun Post-Wave 4.8 Authentic 4-Tier Hald8Color 3D LUT & Zero-Distortion Pipeline
 *
 * Clean open-source implementation (-nostdlib++ safe, zero proprietary binary
 * assets embedded in source):
 *   - Runtime loads OS4 calibrated 512x512 8-bit RGB Hald-8 (8x8 tiles of
 *     64x64x64 = 262,144 RGB entries) PNG CLUTs from device read-only vendor/odm:
 *       Style 0 (Natural / 原色默认) -> 130_Hald8ColorNatural.png
 *       Style 1 (Vivid   / 鲜艳)     -> 129_Hald8ColorVivid.png
 *       Style 2 (MonoNat / 明快单色) -> 131_MonochromeTrue.png
 *       Style 3 (MonoHC  / 高反差黑白)-> 132_MonochromeHighContrast.png
 *       Style 0xFF (Standard Bypass) -> 1:1 Identity (zero color distortion)
 *   - Syncs dynamically with DijunControl config (/data/vendor/dijun/hald8_color_lut.conf
 *     or /data/vendor/dijun/hald8_color_lut_mode.state) and V1_7::SetColorCube().
 * ============================================================================ */

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum dijun_hald8_color_style_id {
    DIJUN_HALD8_COLOR_STYLE_NATURAL     = 0u,    /* 130_Hald8ColorNatural.png (Default) */
    DIJUN_HALD8_COLOR_STYLE_VIVID       = 1u,    /* 129_Hald8ColorVivid.png */
    DIJUN_HALD8_COLOR_STYLE_MONO_NAT    = 2u,    /* 131_MonochromeTrue.png */
    DIJUN_HALD8_COLOR_STYLE_MONO_HC     = 3u,    /* 132_MonochromeHighContrast.png */
    DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE = 4u,    /* Loaded via V1_7::SetColorCube(fd) */
    DIJUN_HALD8_COLOR_STYLE_BYPASS      = 0xFFu, /* Standard 1:1 Identity (0 distortion) */
};

enum dijun_hald8_color_lut_source {
    DIJUN_HALD8_COLOR_SRC_NONE          = 0u,
    DIJUN_HALD8_COLOR_SRC_DEVICE_PNG    = 1u, /* Loaded from real 512x512 PNG Hald-8 */
    DIJUN_HALD8_COLOR_SRC_ANALYTICAL    = 2u, /* Clean host fallback curve when ODM unmounted */
    DIJUN_HALD8_COLOR_SRC_CUSTOM_FD     = 3u, /* Loaded via SetColorCube(fd) */
};

struct dijun_hald8_color_lut_stats {
    uint8_t  global_enabled;       /* 1=Hald8Color LUT active, 0=DijunControl standard bypass */
    uint8_t  default_style;        /* 0..3 */
    uint8_t  last_applied_style;   /* 0..4 or 0xFF */
    uint8_t  slot_source[5];       /* enum dijun_hald8_color_lut_source per slot */
    uint32_t frames_graded;
    uint32_t frames_bypassed;
    uint32_t png_load_ok_mask;     /* Bitmask of slots 0..3 loaded from PNG */
    char     loaded_paths[4][128];
};

/* Decode an 8-bit RGB non-interlaced PNG (e.g. 512x512 Hald-8 CLUT) into
 * caller-freed RGB24 buffer (malloc'd size = *out_w * *out_h * 3).
 * Returns 0 on success, negative errno on invalid/corrupt PNG. */
int dijun_png_decode_rgb8(
    const uint8_t *png_bytes,
    size_t png_len,
    uint32_t *out_w,
    uint32_t *out_h,
    uint8_t **out_rgb24);

/* Encode an 8-bit RGB24 image into a valid RFC 2083 / RFC 1950 PNG (used by
 * offline self-tests to verify PNG chunking, filtering, Adler32 & Hald-8 layout).
 * Returns 0 on success and sets *out_len. */
int dijun_png_encode_rgb8_uncompressed(
    const uint8_t *rgb24,
    uint32_t width,
    uint32_t height,
    uint8_t filter_mode,
    uint8_t *out_png,
    size_t out_cap,
    size_t *out_len);

/* Convert a 512x512 RGB24 OS4 tile-strip Hald-8 image
 * (px = (b & 7)*64 + r, py = (b >> 3)*64 + g) into packed 64x64x64x3 cube
 * indexed as ((b * 64 + g) * 64 + r) * 3. */
int dijun_hald8_512_to_cube64(
    const uint8_t *rgb512,
    uint32_t width,
    uint32_t height,
    uint8_t *out_cube64_rgb);

#ifdef __cplusplus
} /* extern "C" */

class DijunHald8ColorLutPipeline {
public:
    static constexpr uint32_t kCubeDim = 64u;
    static constexpr size_t kCubeBytes = static_cast<size_t>(kCubeDim) * kCubeDim * kCubeDim * 3u; /* 786,432 B */

    DijunHald8ColorLutPipeline();
    ~DijunHald8ColorLutPipeline();

    DijunHald8ColorLutPipeline(const DijunHald8ColorLutPipeline &) = delete;
    DijunHald8ColorLutPipeline &operator=(const DijunHald8ColorLutPipeline &) = delete;

    /* Initialize / reload 4 Hald8Color LUT slots from device search paths or DIJUN_HALD8_COLOR_LUT_DIR */
    int Init(const char *override_lut_dir = nullptr);
    void Shutdown();

    /* Refresh runtime toggle from /data/vendor/dijun/hald8_color_lut.conf or shared /dev/unix/socket/dijun/hald8_color_lut.conf */
    void RefreshRuntimeConfig();

    /* Parse key=value or single-token Hald8Color LUT config text into (enabled, default_style) */
    static bool ParseConfigText(const char *buf, uint8_t *out_enabled, uint8_t *out_default_style);

    /* Apply host/IPC runtime LUT override and optionally persist into shared cross-ns config */
    int SetGlobalRuntimeOverride(uint8_t global_enabled, uint8_t default_style, bool persist_shared = false);

    /* Load or toggle custom 3D LUT cube from V1_7::ICameraDevice::SetColorCube(fd, size, enable).
     * Does NOT take ownership of `fd` (caller closes `fd`). */
    int SetCustomColorCube(int fd, uint32_t byte_size, bool enable);

    /* Resolve effective style given session setting (hald8_color_style_set / hald8_color_color_style)
     * and DijunControl global bypass config. */
    uint8_t ResolveEffectiveStyle(uint8_t req_style, bool req_style_explicit) const;

    /* Evaluate single RGB8 pixel through specified style's 64x64x64 trilinear LUT */
    void EvaluateRgb8(uint8_t style_id, uint8_t r, uint8_t g, uint8_t b,
                      uint8_t *out_r, uint8_t *out_g, uint8_t *out_b);

    /* Apply 3D LUT in-place to NV12 frame with explicit row_stride (>= width, e.g. 256B-aligned).
     * When effective style is DIJUN_HALD8_COLOR_STYLE_BYPASS, performs 0 pixel mutation (exact identity). */
    int ApplyToNv12(
        uint8_t *nv12_buf,
        uint32_t width,
        uint32_t height,
        uint32_t row_stride,
        uint8_t req_style,
        bool req_style_explicit,
        uint8_t *out_applied_style = nullptr);

    struct dijun_hald8_color_lut_stats stats() const;

private:
    int EnsureSlotLoadedLocked(uint8_t slot);
    void BuildAnalyticalFallbackCubeLocked(uint8_t slot, uint8_t *cube_dst);
    void RefreshRuntimeConfigLocked();

    mutable pthread_mutex_t mu_;
    bool initialized_;
    uint8_t global_enabled_;
    uint8_t default_style_;
    uint8_t custom_cube_enabled_;
    uint8_t last_applied_style_;
    uint8_t *cubes_[5]; /* 0..3 = Hald8Color 4 styles, 4 = Custom SetColorCube */
    uint8_t slot_source_[5];
    uint32_t png_load_ok_mask_;
    uint32_t frames_graded_;
    uint32_t frames_bypassed_;
    int64_t last_conf_mtime_sec_;
    int64_t last_conf_mtime_nsec_;
    uint32_t last_conf_hash_;
    uint8_t has_ipc_override_;
    char custom_lut_dir_[192];
    char loaded_paths_[4][128];
};

#endif /* __cplusplus */

#endif /* DIJUN_HALD8_COLOR_LUT_PIPELINE_H */
