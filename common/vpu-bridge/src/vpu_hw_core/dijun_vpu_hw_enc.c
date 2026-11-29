/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_hw_enc.c - XRING O1 VC8000E 4K60 NV12/NV21/P010/UFBC HW Encoder
 *
 * Task: W44-VPU-V2-IMPL (100% pure offline NO_LOCK)
 *
 * Eliminates all 7 W43 VENC defects (BUG-VENC-0..6):
 *   - BUG-VENC-1: cfg+0x00 = 0x00 (bBatchMode=0), parallelCoreNum(+0xa0) = 1
 *   - BUG-VENC-2 + R3-Bug #1 (R4): tiles_enabled_flag(+0x120) = 0,
 *                 num_tile_columns/rows(+0x124/+0x128) = 1, non-NULL
 *                 tile_width[1]/tile_height[1] @ +0x130/+0x138 (CTU/MB units),
 *                 and reEncodeCb(XringReEncodeCurrentFrame) @ +0x150 = NULL!
 *   - BUG-VENC-3: codedChromaIdc(+0xf4) = 1 (4:2:0), streamType(+0x04) = 0 (Annex-B),
 *                 client_type lookup = {1, 0, 7, 2}
 *   - BUG-VENC-4: VCEncPreProcessingCfg origWidth @ +0x00, origHeight @ +0x04,
 *                 tileExtra @ +0xf90 preserved NULL!
 *   - BUG-VENC-5: InitGopConfigs(1, NULL, gop_blob, gop_off, 0) populates
 *                 pGopPicCfg(4608B) @ VCEncIn+0x98, pGopPicSpecialCfg(1792B) @ +0xa8,
 *                 intraPicRate @ +0xd4, outBufSize(+0x60) > 10240B
 *   - BUG-VENC-6: Exact 72B dijun_ewl_linear_mem (mem_type @ +0x30, fd @ +0x40)
 * ============================================================================ */

#define _GNU_SOURCE

#include "dijun_vpu_hw_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

static uint32_t vcenc_input_type(uint32_t dij_fmt)
{
    if (dijun_vpu_fmt_is_p010(dij_fmt)) return DIJUN_VCENC_YUV420_MSB_101010;
    if (dij_fmt == DIJUN_VPU_FMT_NV21) return DIJUN_VCENC_YUV420_SEMIPLANAR_VU;
    if (dij_fmt == DIJUN_VPU_FMT_I420) return DIJUN_VCENC_YUV420_PLANAR;
    return DIJUN_VCENC_YUV420_SEMIPLANAR;
}

/* Convert 10-bit P010_VU (YCRCB_P010=36, CrCb 16-bit LE) to P010 (CbCr 16-bit LE)
 * without any 8-bit truncation so VC8000E encodes full 10-bit Main10! */
static void convert_p010_vu_to_p010_uv(const uint8_t *src, uint32_t src_stride_b,
                                       uint32_t src_plane_h,
                                       uint32_t width, uint32_t height,
                                       uint8_t *dst_y, uint8_t *dst_uv, uint32_t dst_stride_b)
{
    uint32_t row_b = width * 2u;
    for (uint32_t y = 0u; y < height; y++) {
        memcpy(dst_y + (size_t)y * dst_stride_b, src + (size_t)y * src_stride_b, row_b);
        if (dst_stride_b > row_b) {
            memset(dst_y + (size_t)y * dst_stride_b + row_b, 0, dst_stride_b - row_b);
        }
    }
    const uint8_t *src_vu = src + (size_t)src_stride_b * (size_t)src_plane_h;
    uint32_t uv_h = height / 2u;
    uint32_t cw = width / 2u;
    for (uint32_t cy = 0u; cy < uv_h; cy++) {
        const uint16_t *sr = (const uint16_t *)(const void *)(src_vu + (size_t)cy * src_stride_b);
        uint16_t *dr = (uint16_t *)(void *)(dst_uv + (size_t)cy * dst_stride_b);
        uint32_t cx = 0u;
#if defined(__aarch64__)
        for (; cx + 8u <= cw; cx += 8u) {
            uint16x8x2_t vu = vld2q_u16(sr + cx * 2u);
            uint16x8x2_t uv;
            uv.val[0] = vu.val[1];
            uv.val[1] = vu.val[0];
            vst2q_u16(dr + cx * 2u, uv);
        }
#endif
        for (; cx < cw; cx++) {
            uint16_t cr = sr[cx * 2u];
            uint16_t cb = sr[cx * 2u + 1u];
            dr[cx * 2u]      = cb;
            dr[cx * 2u + 1u] = cr;
        }
        if (dst_stride_b > row_b) {
            memset(dst_uv + (size_t)cy * dst_stride_b + row_b, 0, dst_stride_b - row_b);
        }
    }
}

/* Build standards-compliant HEVC SPS (NAL 33) or AVC SPS (NAL 7) carrying full VUI
 * (BT.2020/HLG/PQ/BT.709) when upgrading mock stub SPS, OR patch VUI at the tail of
 * a real hardware SPS while preserving 100% of hardware coding tool flags! */
static size_t enc_unescape_rbsp(const uint8_t *src, size_t slen, uint8_t *dst, size_t dcap)
{
    size_t j = 0u;
    uint32_t z = 0u;
    for (size_t i = 0u; i < slen && j < dcap; i++) {
        uint8_t b = src[i];
        if (z >= 2u && b == 0x03u) { z = 0u; continue; }
        dst[j++] = b;
        z = (b == 0u) ? (z + 1u) : 0u;
    }
    return j;
}

static uint32_t enc_rb_bit(const uint8_t *buf, size_t len, size_t *bp, int *ovf)
{
    size_t bi = (*bp) >> 3;
    if (bi >= len) { *ovf = 1; return 0u; }
    uint32_t sh = 7u - (uint32_t)((*bp) & 7u);
    (*bp)++;
    return (uint32_t)((buf[bi] >> sh) & 1u);
}

static uint32_t enc_rb_bits(const uint8_t *buf, size_t len, size_t *bp, uint32_t n, int *ovf)
{
    uint32_t v = 0u;
    for (uint32_t i = 0u; i < n && i < 32u; i++) v = (v << 1) | enc_rb_bit(buf, len, bp, ovf);
    return v;
}

static uint32_t enc_rb_ue(const uint8_t *buf, size_t len, size_t *bp, int *ovf)
{
    uint32_t lz = 0u;
    while (!*ovf && lz < 31u && enc_rb_bit(buf, len, bp, ovf) == 0u) lz++;
    if (*ovf || lz >= 31u) { *ovf = 1; return 0u; }
    return (lz == 0u) ? 0u : (((1u << lz) - 1u) + enc_rb_bits(buf, len, bp, lz, ovf));
}

static int find_hevc_sps_vui_flag_bit(const uint8_t *rbsp, size_t rlen, size_t *out_vui_bit)
{
    size_t bp = 0u;
    int ovf = 0;
    (void)enc_rb_bits(rbsp, rlen, &bp, 4u, &ovf);
    uint32_t max_sub = enc_rb_bits(rbsp, rlen, &bp, 3u, &ovf);
    if (max_sub > 6u) return -1;
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_bits(rbsp, rlen, &bp, 32u, &ovf);
    (void)enc_rb_bits(rbsp, rlen, &bp, 32u, &ovf);
    (void)enc_rb_bits(rbsp, rlen, &bp, 32u, &ovf);
    if (max_sub > 0u) {
        uint32_t sp[8], sl[8];
        for (uint32_t i = 0u; i < 8u; i++) sp[i] = enc_rb_bit(rbsp, rlen, &bp, &ovf);
        for (uint32_t i = 0u; i < 8u; i++) sl[i] = enc_rb_bit(rbsp, rlen, &bp, &ovf);
        for (uint32_t i = 0u; i < max_sub; i++) {
            if (sp[i]) { (void)enc_rb_bits(rbsp, rlen, &bp, 32u, &ovf); (void)enc_rb_bits(rbsp, rlen, &bp, 32u, &ovf); (void)enc_rb_bits(rbsp, rlen, &bp, 24u, &ovf); }
            if (sl[i]) (void)enc_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
        }
    }
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    uint32_t cidc = enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (cidc > 3u) return -1;
    if (cidc == 3u) (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) {
        for (int k = 0; k < 4; k++) (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    }
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    uint32_t log2_poc = enc_rb_ue(rbsp, rlen, &bp, &ovf) + 4u;
    if (log2_poc > 16u) return -1;
    uint32_t ord = enc_rb_bit(rbsp, rlen, &bp, &ovf);
    for (uint32_t i = ord ? 0u : max_sub; i <= max_sub; i++) {
        (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
        (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
        (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    }
    for (int k = 0; k < 6; k++) (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) {
        if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) return -1;
    }
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) {
        (void)enc_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
        (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
        (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
        (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    }
    uint32_t num_rps = enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (num_rps > 64u) return -1;
    uint32_t rps_pocs[64];
    memset(rps_pocs, 0, sizeof(rps_pocs));
    for (uint32_t idx = 0u; idx < num_rps && !ovf; idx++) {
        uint32_t ip = (idx != 0u) ? enc_rb_bit(rbsp, rlen, &bp, &ovf) : 0u;
        if (ip) {
            if (idx == num_rps) (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
            (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
            (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
            uint32_t used = 0u;
            for (uint32_t j = 0u; j <= rps_pocs[idx - 1u] && j < 32u; j++) {
                uint32_t u = enc_rb_bit(rbsp, rlen, &bp, &ovf);
                uint32_t d = (!u) ? enc_rb_bit(rbsp, rlen, &bp, &ovf) : 1u;
                if (u || d) used++;
            }
            rps_pocs[idx] = used;
        } else {
            uint32_t neg = enc_rb_ue(rbsp, rlen, &bp, &ovf);
            uint32_t pos = enc_rb_ue(rbsp, rlen, &bp, &ovf);
            if (neg + pos > 32u) return -1;
            for (uint32_t j = 0u; j < neg + pos; j++) {
                (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
                (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
            }
            rps_pocs[idx] = neg + pos;
        }
    }
    if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) {
        uint32_t nlt = enc_rb_ue(rbsp, rlen, &bp, &ovf);
        if (nlt > 32u) return -1;
        for (uint32_t i = 0u; i < nlt; i++) (void)enc_rb_bits(rbsp, rlen, &bp, log2_poc + 1u, &ovf);
    }
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    if (ovf || bp >= rlen * 8u) return -1;
    *out_vui_bit = bp;
    return 0;
}

static void write_vui_color_bits(struct dijun_bw *bw, int is_hevc,
                                 uint8_t primaries, uint8_t transfer,
                                 uint8_t matrix, uint8_t full_range)
{
    bw_put_bit(bw, 1u); /* vui_parameters_present_flag = 1 */
    bw_put_bit(bw, 0u); /* aspect_ratio_info_present_flag */
    bw_put_bit(bw, 0u); /* overscan_info_present_flag */
    bw_put_bit(bw, 1u); /* video_signal_type_present_flag = 1 */
    bw_put_bits(bw, 5u, 3); /* video_format = 5 (Unspecified) */
    bw_put_bit(bw, full_range ? 1u : 0u);
    bw_put_bit(bw, 1u); /* colour_description_present_flag = 1 */
    bw_put_bits(bw, primaries, 8);
    bw_put_bits(bw, transfer, 8);
    bw_put_bits(bw, matrix, 8);
    bw_put_bit(bw, 0u); /* chroma_loc_info_present_flag */
    if (is_hevc) {
        bw_put_bit(bw, 0u); /* neutral_chroma_indication_flag */
        bw_put_bit(bw, 0u); /* field_seq_flag */
        bw_put_bit(bw, 0u); /* frame_field_info_present_flag */
        bw_put_bit(bw, 0u); /* default_display_window_flag */
        bw_put_bit(bw, 0u); /* vui_timing_info_present_flag */
        bw_put_bit(bw, 0u); /* bitstream_restriction_flag */
        bw_put_bit(bw, 0u); /* sps_extension_present_flag */
    } else {
        bw_put_bit(bw, 0u); /* timing_info_present_flag */
        bw_put_bit(bw, 0u); /* nal_hrd_parameters_present_flag */
        bw_put_bit(bw, 0u); /* vcl_hrd_parameters_present_flag */
        bw_put_bit(bw, 0u); /* pic_struct_present_flag */
        bw_put_bit(bw, 0u); /* bitstream_restriction_flag */
    }
    bw_put_rbsp_trailing(bw);
}

static size_t build_full_hevc_sps_nal(uint8_t *nal, size_t cap,
                                      uint32_t width, uint32_t height, uint32_t bit_depth,
                                      uint8_t primaries, uint8_t transfer,
                                      uint8_t matrix, uint8_t full_range)
{
    if (cap < 64u) return 0u;
    nal[0] = 0x42u; /* NAL_SPS_NUT (33 << 1) */
    nal[1] = 0x01u;
    struct dijun_bw bw;
    bw_init(&bw, nal + 2u, cap - 2u);
    uint32_t prof = (bit_depth == 10u) ? 2u : 1u; /* Main10=2, Main=1 */
    uint32_t aligned_w = (width + 7u) & ~7u;
    uint32_t aligned_h = (height + 7u) & ~7u;
    bw_put_bits(&bw, 0u, 4); /* vps_id */
    bw_put_bits(&bw, 0u, 3); /* max_sub_layers_minus1 */
    bw_put_bit(&bw, 1u);     /* temporal_id_nesting_flag */
    bw_put_bits(&bw, 0u, 2); /* profile_space */
    bw_put_bit(&bw, 0u);     /* tier_flag */
    bw_put_bits(&bw, prof, 5);
    bw_put_bits(&bw, (prof == 2u) ? 0x20000000u : 0x40000000u, 32);
    bw_put_bits(&bw, 0xB0000000u, 32);
    bw_put_bits(&bw, 0u, 16);
    bw_put_bits(&bw, (width > 1920u) ? 153u : 123u, 8); /* level 5.1 / 4.1 */
    bw_put_ue(&bw, 0u); /* sps_id */
    bw_put_ue(&bw, 1u); /* chroma_format_idc = 4:2:0 */
    bw_put_ue(&bw, aligned_w);
    bw_put_ue(&bw, aligned_h);
    if (aligned_w != width || aligned_h != height) {
        bw_put_bit(&bw, 1u);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, (aligned_w - width) / 2u);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, (aligned_h - height) / 2u);
    } else {
        bw_put_bit(&bw, 0u);
    }
    bw_put_ue(&bw, (bit_depth == 10u) ? 2u : 0u);
    bw_put_ue(&bw, (bit_depth == 10u) ? 2u : 0u);
    bw_put_ue(&bw, 4u); /* log2_max_poc_lsb_minus4 */
    bw_put_bit(&bw, 1u);
    bw_put_ue(&bw, 4u);
    bw_put_ue(&bw, 0u);
    bw_put_ue(&bw, 0u);
    bw_put_ue(&bw, 0u); /* log2_min_cb_minus3 */
    bw_put_ue(&bw, 3u); /* log2_diff_max_min_cb */
    bw_put_ue(&bw, 0u); /* log2_min_tb_minus2 */
    bw_put_ue(&bw, 3u); /* log2_diff_max_min_tb */
    bw_put_ue(&bw, 2u);
    bw_put_ue(&bw, 2u);
    bw_put_bit(&bw, 0u); /* scaling_list */
    bw_put_bit(&bw, 1u); /* amp */
    bw_put_bit(&bw, 1u); /* sao */
    bw_put_bit(&bw, 0u); /* pcm */
    bw_put_ue(&bw, 0u);  /* num_short_term_ref_pic_sets */
    bw_put_bit(&bw, 0u); /* long_term_ref_pics */
    bw_put_bit(&bw, 1u); /* sps_temporal_mvp */
    bw_put_bit(&bw, 1u); /* strong_intra_smoothing */
    write_vui_color_bits(&bw, 1, primaries, transfer, matrix, full_range);
    return bw.overflow ? 0u : (2u + bw.byte_pos);
}

static size_t build_full_avc_sps_nal(uint8_t *nal, size_t cap,
                                     uint32_t width, uint32_t height, uint32_t bit_depth,
                                     uint8_t primaries, uint8_t transfer,
                                     uint8_t matrix, uint8_t full_range)
{
    if (cap < 64u) return 0u;
    nal[0] = 0x67u; /* NAL_SPS (idc=3, type=7) */
    struct dijun_bw bw;
    bw_init(&bw, nal + 1u, cap - 1u);
    uint32_t prof = (bit_depth == 10u) ? 110u : 100u; /* High10=110, High=100 */
    uint32_t mb_w = (width + 15u) / 16u;
    uint32_t mb_h = (height + 15u) / 16u;
    bw_put_bits(&bw, prof, 8);
    bw_put_bits(&bw, 0u, 8);
    bw_put_bits(&bw, (width > 1920u) ? 51u : 41u, 8);
    bw_put_ue(&bw, 0u); /* sps_id */
    bw_put_ue(&bw, 1u); /* chroma_format_idc = 1 (4:2:0) */
    bw_put_ue(&bw, (bit_depth == 10u) ? 2u : 0u);
    bw_put_ue(&bw, (bit_depth == 10u) ? 2u : 0u);
    bw_put_bit(&bw, 0u);
    bw_put_bit(&bw, 0u);
    bw_put_ue(&bw, 0u); /* log2_max_frame_num_minus4 */
    bw_put_ue(&bw, 2u); /* pic_order_cnt_type = 2 */
    bw_put_ue(&bw, 1u); /* max_num_ref_frames */
    bw_put_bit(&bw, 0u);
    bw_put_ue(&bw, mb_w - 1u);
    bw_put_ue(&bw, mb_h - 1u);
    bw_put_bit(&bw, 1u); /* frame_mbs_only_flag */
    bw_put_bit(&bw, 1u); /* direct_8x8_inference_flag */
    if (mb_w * 16u != width || mb_h * 16u != height) {
        bw_put_bit(&bw, 1u);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, (mb_w * 16u - width) / 2u);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, (mb_h * 16u - height) / 2u);
    } else {
        bw_put_bit(&bw, 0u);
    }
    write_vui_color_bits(&bw, 0, primaries, transfer, matrix, full_range);
    return bw.overflow ? 0u : (1u + bw.byte_pos);
}

/* Rewrite SPS VUI in Annex-B parameter set header buffer (in-place / bounded) */
static uint32_t inject_vui_into_stream_hdr(const struct dijun_vpu_hw_session *sess,
                                           uint8_t *hdr_buf, uint32_t hdr_len, uint32_t max_cap)
{
    if (!sess || !hdr_buf || hdr_len < 6u) return hdr_len;
    uint8_t vp = sess->hw_vui_primaries;
    uint8_t vt = sess->hw_vui_transfer;
    uint8_t vm = sess->hw_vui_matrix;
    uint8_t vfr = sess->hw_vui_full_range;
    if (!sess->hw_vui_present && sess->hw_hdr_mode == 0u && !sess->hw_hdr_vivid) {
        return hdr_len;
    }
    if (!sess->hw_vui_present) {
        vp = 9u;
        vt = (sess->hw_hdr_mode == 1u) ? 16u : 18u;
        vm = 9u;
        vfr = 0u;
    }

    uint8_t out_buf[512];
    size_t out_pos = 0u;
    int is_hevc = (sess->codec_type == DIJUN_VPU_CODEC_HEVC) ? 1 : 0;
    uint32_t bd = (sess->bit_depth == 10u || dijun_vpu_fmt_is_p010(sess->color_format)) ? 10u : 8u;

    size_t i = 0u;
    int modified = 0;
    while (i + 3u < hdr_len) {
        if (!(hdr_buf[i] == 0u && hdr_buf[i + 1u] == 0u &&
              (hdr_buf[i + 2u] == 1u ||
               (i + 4u < hdr_len && hdr_buf[i + 2u] == 0u && hdr_buf[i + 3u] == 1u)))) {
            i++;
            continue;
        }
        size_t sc = (hdr_buf[i + 2u] == 1u) ? 3u : 4u;
        size_t ns = i + sc;
        size_t nend = ns;
        while (nend + 3u < hdr_len) {
            if (hdr_buf[nend] == 0u && hdr_buf[nend + 1u] == 0u &&
                (hdr_buf[nend + 2u] == 1u ||
                 (nend + 4u < hdr_len && hdr_buf[nend + 2u] == 0u && hdr_buf[nend + 3u] == 1u))) {
                break;
            }
            nend++;
        }
        if (nend + 3u >= hdr_len) nend = hdr_len;
        size_t nal_len = nend - ns;
        int is_sps = is_hevc ? (nal_len >= 2u && ((hdr_buf[ns] >> 1) & 0x3Fu) == 33u)
                             : (nal_len >= 1u && (hdr_buf[ns] & 0x1Fu) == 7u);
        if (is_sps) {
            uint8_t new_sps[256];
            size_t new_sps_len = 0u;
            if (is_hevc && nal_len > 8u) {
                uint8_t rbsp[256];
                size_t rlen = enc_unescape_rbsp(hdr_buf + ns + 2u, nal_len - 2u, rbsp, sizeof(rbsp));
                size_t vui_bit = 0u;
                if (find_hevc_sps_vui_flag_bit(rbsp, rlen, &vui_bit) == 0) {
                    new_sps[0] = hdr_buf[ns];
                    new_sps[1] = hdr_buf[ns + 1u];
                    struct dijun_bw bw;
                    bw_init(&bw, new_sps + 2u, sizeof(new_sps) - 2u);
                    for (size_t b = 0u; b < vui_bit; b++) {
                        uint32_t bit = (rbsp[b >> 3] >> (7u - (b & 7u))) & 1u;
                        bw_put_bit(&bw, bit);
                    }
                    write_vui_color_bits(&bw, 1, vp, vt, vm, vfr);
                    if (!bw.overflow) new_sps_len = 2u + bw.byte_pos;
                }
            } else if (nal_len <= 8u) {
                /* Mock stub SPS -> upgrade to full valid ITU-T SPS + VUI */
                new_sps_len = is_hevc
                                  ? build_full_hevc_sps_nal(new_sps, sizeof(new_sps),
                                                            sess->width, sess->height, bd,
                                                            vp, vt, vm, vfr)
                                  : build_full_avc_sps_nal(new_sps, sizeof(new_sps),
                                                           sess->width, sess->height, bd,
                                                           vp, vt, vm, vfr);
            }
            if (new_sps_len > 0u &&
                dijun_emit_annexb_nal_ex(out_buf, sizeof(out_buf), &out_pos,
                                         new_sps, new_sps_len, is_hevc ? 2u : 1u) == 0) {
                modified = 1;
                i = nend;
                continue;
            }
        }
        size_t raw_unit = nend - i;
        if (out_pos + raw_unit > sizeof(out_buf)) return hdr_len;
        memcpy(out_buf + out_pos, hdr_buf + i, raw_unit);
        out_pos += raw_unit;
        i = nend;
    }

    if (modified && out_pos > 4u && out_pos <= max_cap && out_pos <= sizeof(out_buf)) {
        memcpy(hdr_buf, out_buf, out_pos);
        return (uint32_t)out_pos;
    }
    return hdr_len;
}

/* Build Annex-B PREFIX_SEI_NUT (NAL 39 for HEVC, NAL 6 for AVC) carrying CUVA 005
 * ITU-T T.35 HDR Vivid dynamic metadata (country=0x26, provider=0x0004, oriented=0x0005)
 * or HDR10 static MDCV(137)+CLL(144) SEI on IDR frames. */
static size_t build_hdr_prefix_sei_annexb(const struct dijun_vpu_hw_session *sess,
                                          uint32_t fidx, int is_idr,
                                          uint8_t *dst, size_t dst_cap)
{
    if (!sess || !dst || dst_cap < 96u) return 0u;
    int is_hevc = (sess->codec_type == DIJUN_VPU_CODEC_HEVC) ? 1 : 0;
    size_t hdr_b = is_hevc ? 2u : 1u;
    size_t out_pos = 0u;

    if (sess->hw_hdr_vivid) {
        /* CUVA 005 HDR Vivid Registered ITU-T T.35 dynamic metadata payload (20B) */
        static const uint8_t k_cuva_base[20] = {
            0x26u,             /* itu_t_t35_country_code = 0x26 (China) */
            0x00u, 0x04u,      /* terminal_provider_code = 0x0004 (CUVA) */
            0x00u, 0x05u,      /* terminal_provider_oriented_code = 0x0005 (HDR Vivid) */
            0x01u, 0x40u,      /* system_start_code = 0x01, min/max luminance anchor */
            0x07u, 0xD0u,      /* max_display_mastering_luminance = 2000 nits */
            0x03u, 0xE8u,      /* targeted_system_display_maximum_luminance = 1000 nits */
            0x01u, 0x90u,      /* average_maxrgb */
            0x02u, 0x58u,      /* distribution_maxrgb[50%] */
            0x03u, 0x84u,      /* distribution_maxrgb[99%] */
            0x02u, 0x00u,      /* tone_mapping_flag + knee_point */
            0x80u              /* bezier curve anchor */
        };
        uint8_t nal[64];
        size_t npos = 0u;
        if (is_hevc) { nal[npos++] = 0x4Eu; nal[npos++] = 0x01u; } /* NAL 39 PREFIX_SEI_NUT */
        else         { nal[npos++] = 0x06u; }                      /* H.264 SEI */
        nal[npos++] = 0x04u; /* payloadType = 4 (user_data_registered_itu_t_t35) */
        nal[npos++] = (uint8_t)sizeof(k_cuva_base);
        memcpy(nal + npos, k_cuva_base, sizeof(k_cuva_base));
        nal[npos + 11u] = (uint8_t)(0x80u + (fidx & 0x3Fu)); /* per-frame dynamic adaptation */
        npos += sizeof(k_cuva_base);
        nal[npos++] = 0x80u; /* rbsp_trailing_bits */
        (void)dijun_emit_annexb_nal_ex(dst, dst_cap, &out_pos, nal, npos, hdr_b);
    } else if (sess->hw_hdr_mode == 1u && is_idr) {
        /* HDR10 Static MDCV (payloadType=137, 24B) + CLL (payloadType=144, 4B) */
        uint8_t nal[64];
        size_t npos = 0u;
        if (is_hevc) { nal[npos++] = 0x4Eu; nal[npos++] = 0x01u; }
        else         { nal[npos++] = 0x06u; }
        nal[npos++] = 137u;
        nal[npos++] = 24u;
        /* BT.2020 primaries + D65 white point + 1000 nits max / 0.005 nits min */
        static const uint8_t k_mdcv[24] = {
            0x21u, 0x34u, 0x72u, 0xEEu, 0x1Du, 0x4Cu, 0x0Bu, 0xB8u,
            0x86u, 0xC4u, 0x19u, 0x96u, 0x3Du, 0x13u, 0x40u, 0x42u,
            0x00u, 0x98u, 0x96u, 0x80u, 0x00u, 0x00u, 0x00u, 0x32u
        };
        memcpy(nal + npos, k_mdcv, 24u);
        npos += 24u;
        nal[npos++] = 144u;
        nal[npos++] = 4u;
        nal[npos++] = 0x03u; nal[npos++] = 0xE8u; /* MaxCLL = 1000 */
        nal[npos++] = 0x01u; nal[npos++] = 0x90u; /* MaxFALL = 400 */
        nal[npos++] = 0x80u;
        (void)dijun_emit_annexb_nal_ex(dst, dst_cap, &out_pos, nal, npos, hdr_b);
    }
    return out_pos;
}

/* Find byte offset of first VCL slice start code (00 00 00 01 / 00 00 01) inside Annex-B AU */
static size_t find_first_vcl_start_offset(const uint8_t *bs, size_t len, uint32_t codec_type)
{
    size_t i = 0u;
    while (i + 4u < len) {
        size_t sc = 0u;
        if (bs[i] == 0u && bs[i + 1u] == 0u && bs[i + 2u] == 1u) sc = 3u;
        else if (bs[i] == 0u && bs[i + 1u] == 0u && bs[i + 2u] == 0u && bs[i + 3u] == 1u) sc = 4u;
        if (sc > 0u && i + sc < len) {
            uint8_t b0 = bs[i + sc];
            if (codec_type == DIJUN_VPU_CODEC_HEVC) {
                uint8_t nut = (b0 >> 1) & 0x3Fu;
                if (nut <= 31u) return i;
            } else {
                uint8_t nut = b0 & 0x1Fu;
                if (nut >= 1u && nut <= 5u) return i;
            }
            i += sc;
            continue;
        }
        i++;
    }
    return len;
}

/* Post-Wave 4.8 Screen Recording Fast-Path:
 * AArch64 NEON + exact scalar ITU-R BT.709 Limited-Range RGBA_8888 / BGRA_8888 -> NV12
 * directly into EWL linear DMA memory so VC8000E encodes Graphic Surface frames at 60fps
 * even on cores with rgbEnabled==0 ("RGB input core not supported"). */
static void convert_rgb32_to_nv12_bt709(const uint8_t *src_rgb, uint32_t src_stride_b,
                                        int is_bgra, uint32_t width, uint32_t height,
                                        uint8_t *dst_y, uint8_t *dst_uv, uint32_t dst_stride_b)
{
    for (uint32_t y = 0u; y < height; y++) {
        const uint8_t *srow = src_rgb + (size_t)y * src_stride_b;
        uint8_t *dy = dst_y + (size_t)y * dst_stride_b;
        uint32_t x = 0u;
#if defined(__aarch64__)
        const uint8x8_t w_r = vdup_n_u8(47u);
        const uint8x8_t w_g = vdup_n_u8(157u);
        const uint8x8_t w_b = vdup_n_u8(16u);
        const uint8x8_t y_off = vdup_n_u8(16u);
        for (; x + 8u <= width; x += 8u) {
            uint8x8x4_t px = vld4_u8(srow + (size_t)x * 4u);
            uint8x8_t r = is_bgra ? px.val[2] : px.val[0];
            uint8x8_t g = px.val[1];
            uint8x8_t b = is_bgra ? px.val[0] : px.val[2];
            uint16x8_t acc = vmull_u8(r, w_r);
            acc = vmlal_u8(acc, g, w_g);
            acc = vmlal_u8(acc, b, w_b);
            uint8x8_t yv = vqadd_u8(vrshrn_n_u16(acc, 8), y_off);
            vst1_u8(dy + x, yv);
        }
#endif
        for (; x < width; x++) {
            const uint8_t *p = srow + (size_t)x * 4u;
            uint32_t r = is_bgra ? p[2] : p[0];
            uint32_t g = p[1];
            uint32_t b = is_bgra ? p[0] : p[2];
            uint32_t yv = ((47u * r + 157u * g + 16u * b + 128u) >> 8) + 16u;
            dy[x] = (uint8_t)(yv > 235u ? 235u : yv);
        }
    }

    for (uint32_t cy = 0u; cy < height / 2u; cy++) {
        const uint8_t *r0 = src_rgb + (size_t)(cy * 2u) * src_stride_b;
        const uint8_t *r1 = r0 + src_stride_b;
        uint8_t *duv = dst_uv + (size_t)cy * dst_stride_b;
        for (uint32_t cx = 0u; cx < width / 2u; cx++) {
            const uint8_t *p00 = r0 + (size_t)(cx * 2u) * 4u;
            const uint8_t *p01 = p00 + 4u;
            const uint8_t *p10 = r1 + (size_t)(cx * 2u) * 4u;
            const uint8_t *p11 = p10 + 4u;
            int32_t r = ((int32_t)(is_bgra ? p00[2] : p00[0]) + (is_bgra ? p01[2] : p01[0]) +
                         (is_bgra ? p10[2] : p10[0]) + (is_bgra ? p11[2] : p11[0]) + 2) >> 2;
            int32_t g = ((int32_t)p00[1] + p01[1] + p10[1] + p11[1] + 2) >> 2;
            int32_t b = ((int32_t)(is_bgra ? p00[0] : p00[2]) + (is_bgra ? p01[0] : p01[2]) +
                         (is_bgra ? p10[0] : p10[2]) + (is_bgra ? p11[0] : p11[2]) + 2) >> 2;
            int32_t u = ((-26 * r - 86 * g + 112 * b + 128) >> 8) + 128;
            int32_t v = ((112 * r - 102 * g - 10 * b + 128) >> 8) + 128;
            if (u < 16) u = 16; else if (u > 240) u = 240;
            if (v < 16) v = 16; else if (v > 240) v = 240;
            duv[cx * 2u]      = (uint8_t)u;
            duv[cx * 2u + 1u] = (uint8_t)v;
        }
    }
}

/* Check whether an Annex-B buffer already contains SPS/VPS parameter sets */
static int annexb_has_param_sets(const uint8_t *bs, size_t len, uint32_t codec_type)
{
    if (!bs || len < 5u) return 0;
    for (size_t i = 0u; i + 4u < len; i++) {
        size_t hdr_n = 0u;
        if (bs[i] == 0u && bs[i + 1u] == 0u && bs[i + 2u] == 1u) {
            hdr_n = 3u;
        } else if (i + 5u <= len && bs[i] == 0u && bs[i + 1u] == 0u &&
                   bs[i + 2u] == 0u && bs[i + 3u] == 1u) {
            hdr_n = 4u;
        }
        if (hdr_n == 0u) continue;
        uint8_t b0 = bs[i + hdr_n];
        if (codec_type == DIJUN_VPU_CODEC_HEVC) {
            uint8_t nut = (uint8_t)((b0 >> 1) & 0x3Fu);
            if (nut == 32u || nut == 33u) return 1; /* VPS or SPS */
        } else {
            uint8_t nut = (uint8_t)(b0 & 0x1Fu);
            if (nut == 7u) return 1; /* H.264 SPS */
        }
        i += hdr_n;
    }
    return 0;
}

static void fill_ewl_param_v2(uint8_t ewl_param[48], const struct dijun_vpu_hw_ops *hw,
                              uint32_t vc_codec)
{
    memset(ewl_param, 0, 48u);
    uint32_t ctype = (hw && hw->vcenc_get_client_type)
                         ? hw->vcenc_get_client_type((int)vc_codec)
                         : dijun_vcenc_default_client_type(vc_codec);
    uint32_t slice_idx = 1u;
    memcpy(ewl_param + 0x00u, &ctype, 4u);
    memcpy(ewl_param + 0x28u, &slice_idx, 4u);
}

/* SPEC §2.2.(3) + R4/R5 Exact VCEncConfig builder (verified against OS4
 * libvpuenc.so::VCEncInit @ 0x65284..0x67e4c, SetParameter @ 0x69214..0x6a22c,
 * & libvpusdk.so::vce_init_video @ 0x29418..0x29998 / vce_default_opts_video @ 0x52cd8).
 * Caller MUST keep tile_w[1] and tile_h[1] alive across VCEncInit(). */
static void fill_vcenc_config_v2(uint8_t *cfg, uint32_t vc_codec,
                                 uint32_t width, uint32_t height,
                                 uint32_t fps, uint32_t color_fmt,
                                 uint32_t tile_w[1], uint32_t tile_h[1])
{
    memset(cfg, 0, DIJUN_VCENC_CFG_ALLOC_BYTES);
    uint8_t  flags_batch_off = 0x00u;              /* BUG-VENC-1: bBatchMode = 0! */
    uint32_t stream_type = DIJUN_VCENC_BYTE_STREAM;/* BUG-VENC-3: 0 = Annex-B! */
    uint32_t bit_depth = dijun_vpu_fmt_is_p010(color_fmt) ? 10u : 8u;
    uint32_t u_fps = (fps >= 1u && fps <= 240u) ? fps : 30u;
    uint32_t is_8k = (width > 4096u || height > 2304u) ? 1u : 0u;
    uint32_t is_4k_or_60 = (width > 1920u || height > 1088u || u_fps > 30u) ? 1u : 0u;
    uint32_t profile = (vc_codec == DIJUN_VCENC_CODEC_HEVC)
                           ? ((bit_depth == 10u) ? 2u : 0u)    /* HEVC Main=0, Main10=2 */
                           : ((bit_depth == 10u) ? 12u : 11u); /* H.264 High=11, High10=12 */
    /* Post-W48 8K30/8K60 fix (verified against libvpuenc.so::EncGetLevelIdx @ 0x8782c):
     * HEVC Level 6.0 = 180 (0xb4), Level 6.1 = 183 (0xb7), Level 5.2 = 156, Level 4.1 = 123 */
    uint32_t level = (vc_codec == DIJUN_VCENC_CODEC_HEVC)
                         ? (is_8k ? ((u_fps > 30u) ? 183u : 180u) : (is_4k_or_60 ? 156u : 123u))
                         : (is_8k ? ((u_fps > 30u) ? 61u  : 60u)  : (is_4k_or_60 ? 52u  : 41u));
    uint32_t tier = 0u;
    uint32_t u_zero = 0u;
    uint32_t u_one = 1u;
    uint32_t align_exp_64 = 6u;                                /* 2^6 = 64B HW request alignment */
    uint32_t sps_def_88 = DIJUN_VCENC_SPS_DEFAULT_88;          /* R5 P1: 16u (SetParameter @ 0x69d80 sub #4 -> 12) */
    uint32_t sps_def_8c = DIJUN_VCENC_SPS_DEFAULT_8C;          /* R5 P1: 12u (SetParameter @ 0x69d70 sub #4 -> 8) */
    uint32_t cu_info_ver_auto = DIJUN_VCENC_CU_INFO_VER_AUTO;  /* R5 P0 (R4-Bug #1): -1 (AUTO) @ cfg+0xb4 */
    uint32_t chroma_420 = DIJUN_VCENC_CHROMA_IDC_420;          /* BUG-VENC-3: 1 = 4:2:0! */
    uint64_t axi_default_64 = UINT64_MAX;                      /* VCEncInit @ 0x672b4: -1 -> copy HW asic_cfg */
    uint32_t axi_default_32 = UINT32_MAX;                      /* VCEncInit @ 0x673e4: -1 -> copy HW asic_cfg */
    /* R3-Bug #1 FIX (P0): VCEncInit @ 0x66518..0x66530 checks num_tile_columns!=0
     * (ignoring tiles_enabled_flag==0) and unconditionally dereferences tile_width[0]
     * at cfg+0x130! Match libvpusdk.so::vce_init_video @ 0x297fc..0x298c4 CTU/MB grid. */
    uint32_t ctu_shift = (vc_codec == DIJUN_VCENC_CODEC_H264) ? 4u : 6u;
    uint32_t ctu_mask  = (1u << ctu_shift) - 1u;
    uint32_t tw_val = (width + ctu_mask) >> ctu_shift;
    uint32_t th_val = (height + ctu_mask) >> ctu_shift;
    if (tw_val == 0u) tw_val = 1u;
    if (th_val == 0u) th_val = 1u;
    tile_w[0] = tw_val;
    tile_h[0] = th_val;
    uint32_t *tw_ptr = tile_w;
    uint32_t *th_ptr = tile_h;
    /* R4 P0 Secondary Audit: cfg+0x150 is NOT ewl; it is XringReEncodeCurrentFrame
     * callback (libvpusdk.so @ 0x29988..0x29994 -> VCEncInit @ 0x664c8 [inst+0xfaa0]
     * -> blr at VCEncStrmEncodeExt @ 0x820bc & VCEncStrmGetOutput @ 0x86354).
     * Keep NULL (cbz-guarded everywhere); VCEncInit @ 0x65e28 creates ewl internally
     * via EWLInit and stores it at *(void **)vc_inst (0x66024). */
    void *reencode_cb = NULL;

    cfg[0x00u] = flags_batch_off;
    memcpy(cfg + 0x04u, &stream_type, 4u);
    memcpy(cfg + 0x08u, &profile, 4u);
    memcpy(cfg + 0x0cu, &level, 4u);
    memcpy(cfg + 0x10u, &tier, 4u);
    memcpy(cfg + 0x14u, &width, 4u);
    memcpy(cfg + 0x18u, &height, 4u);
    memcpy(cfg + 0x1cu, &u_fps, 4u);
    memcpy(cfg + 0x20u, &u_one, 4u);       /* frameRateDenom = 1 */
    memcpy(cfg + 0x24u, &u_one, 4u);       /* refFrameAmount = 1 */
    memcpy(cfg + 0x28u, &u_one, 4u);       /* strongIntraSmoothing = 1 */
    memcpy(cfg + 0x34u, &bit_depth, 4u);   /* bitDepthLuma */
    memcpy(cfg + 0x38u, &bit_depth, 4u);   /* bitDepthChroma */
    memcpy(cfg + 0x54u, &u_one, 4u);       /* maxTLayers = 1 */
    memcpy(cfg + 0x5cu, &vc_codec, 4u);    /* codecFormat: 0=HEVC, 1=H264 */
    memcpy(cfg + 0x64u, &align_exp_64, 4u);/* exp_of_input_alignment = 6 (64B) */
    memcpy(cfg + 0x68u, &align_exp_64, 4u);/* exp_of_ref_alignment = 6 (64B) */
    memcpy(cfg + 0x6cu, &align_exp_64, 4u);/* exp_of_ref_ch_alignment = 6 (64B) */
    /* R5 P1 FIX: Prevent SetParameter @ 0x69d64..0x69d8c (sub #4) from underflowing
     * 0 -> -4 in SPS on XRING O1 ASIC ID 0x43421500 (stock default_opts +0x4c8/+0x4cc). */
    memcpy(cfg + 0x88u, &sps_def_88, 4u);  /* stock vce_default_opts_video[+0x4c8] = 16u */
    memcpy(cfg + 0x8cu, &sps_def_8c, 4u);  /* stock vce_default_opts_video[+0x4cc] = 12u */
    memcpy(cfg + 0xa0u, &u_one, 4u);       /* parallelCoreNum = 1 */
    /* R5 P0 FIX (R4-Bug #1): SetParameter @ 0x6933c..0x69388 rejects cfg+0xb4 == 0
     * with "CuInfoVersion 0 is not supported" (-3) whenever asic_cfg->cuInfoVersion > 0!
     * Stock libvpusdk.so::vce_init_video @ 0x29750 copies default_opts[+0x4e8] = -1 (AUTO). */
    memcpy(cfg + 0xb4u, &cu_info_ver_auto, 4u); /* cuInfoVersion = 0xffffffffu (-1 AUTO) */
    memcpy(cfg + 0xe0u, &axi_default_64, 8u); /* axiFeConfig = -1 (use HW asic_cfg defaults) */
    memcpy(cfg + 0xe8u, &axi_default_32, 4u); /* axiFeConfig2 = -1 (use HW asic_cfg defaults) */
    memcpy(cfg + 0xf4u, &chroma_420, 4u);  /* codedChromaIdc = 1 (4:2:0) */
    /* R2-Bug #3 FIX (P0): VCEncCheckCfg @ 0x68dac..0x68df0 rejects writeReconToDDR==0
     * with "disable recon write to DDR not supported by HW coding core" (-1)! */
    memcpy(cfg + 0xfcu, &u_one, 4u);       /* writeReconToDDR = 1 */
    memcpy(cfg + 0x120u, &u_zero, 4u);     /* BUG-VENC-2: tiles_enabled_flag = 0! */
    memcpy(cfg + 0x124u, &u_one, 4u);      /* num_tile_columns = 1 */
    memcpy(cfg + 0x128u, &u_one, 4u);      /* num_tile_rows = 1 */
    memcpy(cfg + 0x130u, &tw_ptr, sizeof(void *)); /* tile_width = &tile_w[0] (non-NULL!) */
    memcpy(cfg + 0x138u, &th_ptr, sizeof(void *)); /* tile_height = &tile_h[0] (non-NULL!) */
    memcpy(cfg + 0x150u, &reencode_cb, sizeof(void *)); /* reEncodeCb = NULL (NOT ewl!) */
    /* cfg + 0x188 (vpu_dev) & +0x190 (mem_dev) stay NULL -> EWLInit defaults /dev/xring_venc & /dev/memalloc */
    memcpy(cfg + 0x198u, &u_one, 4u);      /* slice_idx = 1 (vce_init_video @ 0x2992c) */
    memcpy(cfg + 0x19cu, &u_zero, 4u);     /* fixed_freq = 0 (EWLInit @ 0xa9a1c) */
}

static int configure_vcenc_rc_and_preproc_v2(const struct dijun_vpu_hw_ops *hw,
                                             void *vc_inst, uint32_t bitrate_bps,
                                             uint32_t fps, uint32_t width,
                                             uint32_t color_fmt,
                                             uint32_t orig_w_px, uint32_t orig_h,
                                             int enable_vbr,
                                             const char **out_fail_step,
                                             int32_t *out_raw_ret)
{
    if (out_fail_step) *out_fail_step = "ok";
    if (out_raw_ret) *out_raw_ret = 0;
    uint8_t *coding_ctrl = (uint8_t *)calloc(1u, DIJUN_VCENC_CODING_ALLOC_BYTES);
    uint8_t *rc_ctrl     = (uint8_t *)calloc(1u, DIJUN_VCENC_RC_ALLOC_BYTES);
    uint8_t *pre_ctrl    = (uint8_t *)calloc(1u, DIJUN_VCENC_PREPROC_ALLOC_BYTES);
    if (!coding_ctrl || !rc_ctrl || !pre_ctrl) {
        free(pre_ctrl);
        free(rc_ctrl);
        free(coding_ctrl);
        if (out_fail_step) *out_fail_step = "rc_alloc";
        if (out_raw_ret) *out_raw_ret = -ENOMEM;
        return -ENOMEM;
    }

    int rc = 0;
    if (hw->vcenc_get_coding && hw->vcenc_set_coding) {
        int32_t gcr = hw->vcenc_get_coding(vc_inst, coding_ctrl);
        if (gcr == 0) {
            (void)hw->vcenc_set_coding(vc_inst, coding_ctrl);
        }
    }
    if (hw->vcenc_get_rc && hw->vcenc_set_rc) {
        int32_t grr = hw->vcenc_get_rc(vc_inst, rc_ctrl);
        if (grr != 0) {
            rc = -EIO;
            if (out_fail_step) *out_fail_step = "vcenc_get_rc";
            if (out_raw_ret) *out_raw_ret = grr;
        } else {
            uint32_t u_fps = (fps >= 1u && fps <= 240u) ? fps : 30u;
            uint32_t clamped_bps = dijun_vpu_clamp_bitrate_ex(bitrate_bps, width, u_fps);
            uint32_t u_one = 1u, u_zero = 0u, qp_min = 10u, qp_max = 51u;
            int32_t  neg_one = -1;
            uint32_t cur_gop_win = 0u, cur_mon_frames = 0u;
            memcpy(&cur_gop_win, rc_ctrl + 0x3cu, 4u);
            memcpy(&cur_mon_frames, rc_ctrl + 0x58u, 4u);
            if (cur_gop_win < 1u || cur_gop_win > 300u) cur_gop_win = u_fps;
            if (cur_mon_frames < 3u || cur_mon_frames > 120u) {
                cur_mon_frames = (u_fps < 3u) ? 3u : ((u_fps > 120u) ? 120u : u_fps);
            }
            /* EncCheckRateCtrlParam @ 0x94894..0x95204 invariants:
             * crf(+0x00) < 0 in 1-pass; bitrateWindow(+0x3c) in [1..300];
             * monitorFrames(+0x58) in [3..120]; frameRateUpdatePicCnt(+0xb0) < 0. */
            memcpy(rc_ctrl + 0x00u, &neg_one, 4u);       /* crf = -1 (1-pass required) */
            memcpy(rc_ctrl + 0x04u, &u_one, 4u);         /* pictureRc = 1 */
            memcpy(rc_ctrl + 0x10u, &u_zero, 4u);        /* pictureSkip = 0 */
            memcpy(rc_ctrl + 0x14u, &neg_one, 4u);       /* qpHdr = -1 (auto) */
            memcpy(rc_ctrl + 0x18u, &qp_min, 4u);        /* qpMinPB */
            memcpy(rc_ctrl + 0x1cu, &qp_max, 4u);        /* qpMaxPB */
            memcpy(rc_ctrl + 0x20u, &qp_min, 4u);        /* qpMinI */
            memcpy(rc_ctrl + 0x24u, &qp_max, 4u);        /* qpMaxI */
            memcpy(rc_ctrl + 0x28u, &clamped_bps, 4u);   /* bitPerSecond <= 120 Mbps */
            memcpy(rc_ctrl + 0x2cu, &clamped_bps, 4u);   /* cpbMaxRate */
            uint32_t vbr_flag = enable_vbr ? 1u : 0u;
            uint32_t rc_mode  = enable_vbr ? 2u : 1u; /* 1=CBR, 2=VBR; keep hrd(+0x34)==0 always! */
            memcpy(rc_ctrl + 0x34u, &u_zero, 4u);        /* hrd = 0 (HRD+VBR forbidden in libvpuenc) */
            memcpy(rc_ctrl + 0x38u, &clamped_bps, 4u);   /* hrdCpbSize */
            memcpy(rc_ctrl + 0x3cu, &cur_gop_win, 4u);   /* bitrateWindow in [1..300] */
            memcpy(rc_ctrl + 0x58u, &cur_mon_frames, 4u);/* monitorFrames in [3..120] */
            memcpy(rc_ctrl + 0x7cu, &vbr_flag, 4u);      /* vbr = 0 (CBR) or 1 (VBR) */
            memcpy(rc_ctrl + 0x80u, &rc_mode, 4u);       /* rcMode = 1 (CBR) or 2 (VBR) */
            memcpy(rc_ctrl + 0xa8u, &u_fps, 4u);         /* frameRateNum */
            memcpy(rc_ctrl + 0xacu, &u_one, 4u);         /* frameRateDenom */
            memcpy(rc_ctrl + 0xb0u, &neg_one, 4u);       /* frameRateUpdatePicCnt = -1 */
            int32_t srr = hw->vcenc_set_rc(vc_inst, rc_ctrl);
            if (srr != 0) {
                rc = -EIO;
                if (out_fail_step) *out_fail_step = "vcenc_set_rc";
                if (out_raw_ret) *out_raw_ret = srr;
            }
        }
    }
    if (rc == 0 && hw->vcenc_get_preproc && hw->vcenc_set_preproc) {
        int32_t gpr = hw->vcenc_get_preproc(vc_inst, pre_ctrl);
        if (gpr != 0) {
            rc = -EIO;
            if (out_fail_step) *out_fail_step = "vcenc_get_preproc";
            if (out_raw_ret) *out_raw_ret = gpr;
        } else {
            uint32_t in_type = vcenc_input_type(color_fmt);
            uint32_t u_zero = 0u;
            void    *null_ptr = NULL;
            /* BUG-VENC-4 + R5 full-chain audit FIX:
             * origWidth/origHeight @ +0x00/+0x04 AND +0x10/+0x14 (matching libvpusdk.so::vce_set_prp
             * @ 0x2e6a0..0x2e6b4; VCEncGetPreProcessing leaves +0x10/+0x14 untouched while
             * VCEncSetPreProcessing @ 0x72b24 copies them to preProcess_s+0xa0/+0xa4);
             * keep tileExtra @ +0xf90 NULL! */
            memcpy(pre_ctrl + 0x00u, &orig_w_px, 4u);
            memcpy(pre_ctrl + 0x04u, &orig_h, 4u);
            memcpy(pre_ctrl + 0x08u, &u_zero, 4u);
            memcpy(pre_ctrl + 0x0cu, &u_zero, 4u);
            memcpy(pre_ctrl + 0x10u, &orig_w_px, 4u);
            memcpy(pre_ctrl + 0x14u, &orig_h, 4u);
            memcpy(pre_ctrl + 0x18u, &in_type, 4u);
            memcpy(pre_ctrl + 0x1cu, &u_zero, 4u);
            memcpy(pre_ctrl + 0x20u, &u_zero, 4u);
            memcpy(pre_ctrl + 0xf90u, &null_ptr, sizeof(void *));
            int32_t spr = hw->vcenc_set_preproc(vc_inst, pre_ctrl);
            if (spr != 0) {
                rc = -EIO;
                if (out_fail_step) *out_fail_step = "vcenc_set_preproc";
                if (out_raw_ret) *out_raw_ret = spr;
            }
        }
    }

    free(pre_ctrl);
    free(rc_ctrl);
    free(coding_ctrl);
    return rc;
}

/* BUG-VENC-5 + W44-HOTFIX #1: Build & initialize 136B VCEncGopConfig + gopCfgOffset
 * blob (@ VCEncIn + 0x98 .. +0x11f) with full 0x5c18B OS4 commandLine_s (x1 != NULL). */
static int setup_gop_config_v2(const struct dijun_vpu_hw_ops *hw,
                               uint32_t vc_codec,
                               uint32_t hw_build_id,
                               uint32_t idr_interval,
                               uint8_t **out_pic_cfg,
                               uint8_t **out_special_cfg,
                               uint8_t **out_cfg_off,
                               uint8_t gop_blob[DIJUN_VCENC_GOP_BLOB_BYTES])
{
    uint8_t *pic_cfg  = (uint8_t *)calloc(1u, DIJUN_VCENC_GOP_PIC_CFG_BYTES);
    uint8_t *spec_cfg = (uint8_t *)calloc(1u, DIJUN_VCENC_GOP_SPECIAL_CFG_BYTES);
    uint8_t *cfg_off  = (uint8_t *)calloc(1u, 64u);
    uint8_t *cml      = (uint8_t *)calloc(1u, DIJUN_VCENC_CML_ALLOC_BYTES);
    if (!pic_cfg || !spec_cfg || !cfg_off || !cml) {
        free(cml);
        free(cfg_off);
        free(spec_cfg);
        free(pic_cfg);
        return -ENOMEM;
    }
    memset(gop_blob, 0, DIJUN_VCENC_GOP_BLOB_BYTES);
    uint32_t eff_idr = idr_interval ? idr_interval : 30u;
    uint32_t gdr_zero = 0u;
    memcpy(gop_blob + 0x00u, &pic_cfg, sizeof(void *));  /* VCEncIn + 0x98 = pGopPicCfg */
    memcpy(gop_blob + 0x10u, &spec_cfg, sizeof(void *)); /* VCEncIn + 0xa8 = pGopPicSpecialCfg */
    memcpy(gop_blob + 0x3cu, &eff_idr, 4u);              /* VCEncIn + 0xd4 = intraPicRate */
    memcpy(gop_blob + 0x48u, &gdr_zero, 4u);             /* VCEncIn + 0xe0 = gdrDuration (0) */

    dijun_vcenc_init_cml_v2(cml, vc_codec, hw_build_id);

    if (hw && hw->init_gop_configs) {
        uint8_t *inline_gop_off = gop_blob + DIJUN_VCENC_GOP_CFG_OFFSET_OFF; /* VCEncIn + 0xfc */
        if (hw->init_gop_configs(1, cml, gop_blob, inline_gop_off, 0) != 0) {
            free(cml);
            free(cfg_off);
            free(spec_cfg);
            free(pic_cfg);
            return -EINVAL;
        }
        memcpy(cfg_off, inline_gop_off, DIJUN_VCENC_GOP_BLOB_BYTES - DIJUN_VCENC_GOP_CFG_OFFSET_OFF);
        /* Re-affirm pointers, intraPicRate, & gdrDuration==0 */
        memcpy(gop_blob + 0x00u, &pic_cfg, sizeof(void *));
        memcpy(gop_blob + 0x10u, &spec_cfg, sizeof(void *));
        memcpy(gop_blob + 0x3cu, &eff_idr, 4u);
        memcpy(gop_blob + 0x48u, &gdr_zero, 4u);
    }

    free(cml);
    *out_pic_cfg = pic_cfg;
    *out_special_cfg = spec_cfg;
    *out_cfg_off = cfg_off;
    return 0;
}

static void fill_vcenc_in_v2(uint8_t *enc_in, uint64_t bus_luma, uint64_t bus_chroma_u,
                             uint64_t bus_chroma_v,
                             void *out_va, uint64_t out_iova, uint32_t out_cap,
                             uint32_t coding_type, int32_t poc, uint32_t time_inc,
                             uint32_t pic_cnt,
                             const uint8_t gop_blob[DIJUN_VCENC_GOP_BLOB_BYTES])
{
    memset(enc_in, 0, DIJUN_VCENC_IN_ALLOC_BYTES);
    int32_t  gop_sz = 1, gop_idx = 0, out_fd_none = -1;
    int32_t  neg_one = -1, neg_255 = -255;
    uint64_t neg_255_f64_bits = 0xc06fe00000000000ULL; /* IEEE-754 double -255.0 (vce_start_video @ 0x2ac88) */
    uint32_t gdr_zero = 0u, u_one = 1u;
    memcpy(enc_in + 0x00u, &bus_luma, 8u);
    memcpy(enc_in + 0x08u, &bus_chroma_u, 8u);
    memcpy(enc_in + 0x10u, &bus_chroma_v, 8u);
    memcpy(enc_in + 0x30u, &time_inc, 4u);
    memcpy(enc_in + 0x38u, &out_fd_none, 4u); /* outBufFd = -1 (sync managed explicitly) */
    memcpy(enc_in + 0x40u, &out_va, sizeof(void *));
    memcpy(enc_in + 0x50u, &out_iova, 8u);
    memcpy(enc_in + 0x60u, &out_cap, 4u);
    memcpy(enc_in + 0x78u, &coding_type, 4u);
    memcpy(enc_in + 0x90u, &poc, 4u);
    if (gop_blob) {
        memcpy(enc_in + 0x98u, gop_blob, DIJUN_VCENC_GOP_BLOB_BYTES);
    }
    memcpy(enc_in + 0xe0u, &gdr_zero, 4u); /* gdrDuration == 0 */
    memcpy(enc_in + 0x120u, &gop_sz, 4u);
    memcpy(enc_in + 0x124u, &gop_idx, 4u);
    memcpy(enc_in + 0x194u, &pic_cnt, 4u); /* picture_cnt (vce_encode_video @ 0x2de28, VCEncStrmEncode @ 0x7d200) */
    memcpy(enc_in + 0x1d0u, &u_one, 4u);   /* vui_timing_info_enable = 1 (vce_start_video @ 0x2aea8) */
    /* R5 full-chain static audit FIX (libvpusdk.so::vce_start_video @ 0x2ac80..0x2ace0,
     * libvpuenc.so::VCEncStrmEncodeExt @ 0x7e7fc..0x7eb04, handleFrameDiscard @ 0x83944):
     * Initialize gopCurrPicConfig (+0x1e0..+0x23f), unused LTR POC slots (+0x2a0..+0x2bf = -1),
     * and gopConfig override (+0x300 = 0xff) to stock sentinel defaults so VCEncStrmEncodeExt
     * never mistakes zeroed slots for 8 active LTR POC=0 references! */
    memcpy(enc_in + 0x1e0u, &neg_one, 4u);
    memcpy(enc_in + 0x1e4u, &neg_255, 4u);
    memcpy(enc_in + 0x1e8u, &neg_255_f64_bits, 8u);
    memcpy(enc_in + 0x1f0u, &gdr_zero, 4u);
    memcpy(enc_in + 0x1f4u, &neg_255, 4u);
    memcpy(enc_in + 0x1f8u, &neg_255, 4u);
    memcpy(enc_in + 0x1fcu, &neg_255, 4u);
    for (uint32_t i = 0u; i < 8u; i++) {
        memcpy(enc_in + 0x200u + i * 8u, &neg_one, 4u);
        memcpy(enc_in + 0x200u + i * 8u + 4u, &gdr_zero, 4u);
        memcpy(enc_in + 0x2a0u + i * 4u, &neg_one, 4u);
    }
    enc_in[0x300u] = 0xffu;
}

static void enc_smoke_emit(dijun_vpu_log_fn log_fn, const char *step, int32_t ret,
                           const void *vc_inst, const void *ewl, uint32_t hw_id,
                           uint32_t hdr_sz, uint32_t strm_sz)
{
    if (!log_fn || !step) return;
    char line[256];
    snprintf(line, sizeof(line),
             "enc_smoke: step=%s ret=%d vc_inst=%p ewl=%p hw_id=0x%x hdr_sz=%u strm_sz=%u",
             step, (int)ret, vc_inst, ewl, hw_id, hdr_sz, strm_sz);
    log_fn(line);
}

int dijun_vpu_hw_enc_smoke_once_diag(const struct dijun_vpu_hw_ops *hw, dijun_vpu_log_fn log_fn)
{
    if (!hw || !hw->ewl_malloc_linear || !hw->ewl_free_linear ||
        !hw->vcenc_init || !hw->vcenc_release ||
        !hw->vcenc_strm_start || !hw->vcenc_strm_encode || !hw->vcenc_strm_end) {
        enc_smoke_emit(log_fn, "missing_syms", -ENOENT, NULL, NULL, 0u, 0u, 0u);
        return 0;
    }
    int ok = 0;
    uint8_t *vc_cfg  = (uint8_t *)calloc(1u, DIJUN_VCENC_CFG_ALLOC_BYTES);
    uint8_t *enc_in  = (uint8_t *)calloc(1u, DIJUN_VCENC_IN_ALLOC_BYTES);
    uint8_t *enc_out = (uint8_t *)calloc(1u, DIJUN_VCENC_OUT_ALLOC_BYTES);
    uint8_t *gop_pic = NULL, *gop_spec = NULL, *gop_off = NULL;
    uint8_t  gop_blob[DIJUN_VCENC_GOP_BLOB_BYTES];

    if (!vc_cfg || !enc_in || !enc_out) {
        enc_smoke_emit(log_fn, "alloc_structs", -ENOMEM, NULL, NULL, 0u, 0u, 0u);
    } else {
        uint32_t tile_w[1] = { 0u };
        uint32_t tile_h[1] = { 0u };
        fill_vcenc_config_v2(vc_cfg, DIJUN_VCENC_CODEC_H264, 320u, 240u, 30u,
                             DIJUN_VPU_FMT_NV12, tile_w, tile_h);
        enc_smoke_emit(log_fn, "vcenc_init_enter", 0, NULL, NULL, 0u, 0u, 0u);
        void *vc_inst = NULL;
        int32_t init_rc = hw->vcenc_init(vc_cfg, &vc_inst, NULL);
        if (init_rc != 0 || vc_inst == NULL) {
            enc_smoke_emit(log_fn, "vcenc_init", init_rc, vc_inst, NULL, 0u, 0u, 0u);
        } else {
            void *ewl = *(void *const *)vc_inst;
            int ewl_owned = 0;
            if (!ewl && hw->ewl_init) {
                uint8_t ewl_param[48];
                fill_ewl_param_v2(ewl_param, hw, DIJUN_VCENC_CODEC_H264);
                ewl = hw->ewl_init(ewl_param);
                if (ewl) ewl_owned = 1;
            }
            uint32_t ctype = hw->vcenc_get_client_type
                                 ? hw->vcenc_get_client_type((int)DIJUN_VCENC_CODEC_H264)
                                 : dijun_vcenc_default_client_type(DIJUN_VCENC_CODEC_H264);
            uint32_t hw_id = (hw->enc_asic_get_hw_id && ewl)
                                 ? hw->enc_asic_get_hw_id(ctype, ewl)
                                 : DIJUN_VCENC_DEFAULT_HW_BUILD_ID;
            enc_smoke_emit(log_fn, "vcenc_init", init_rc, vc_inst, ewl, hw_id, 0u, 0u);

            if (!ewl) {
                enc_smoke_emit(log_fn, "ewl_resolve", -ENODEV, vc_inst, ewl, hw_id, 0u, 0u);
            } else {
                int gop_rc = setup_gop_config_v2(hw, DIJUN_VCENC_CODEC_H264, hw_id, 30u,
                                                 &gop_pic, &gop_spec, &gop_off, gop_blob);
                const char *rcp_step = "rc_preproc";
                int32_t rcp_raw = 0;
                int rcp_rc = (gop_rc == 0)
                                 ? configure_vcenc_rc_and_preproc_v2(
                                       hw, vc_inst, 4000000u, 30u, 320u,
                                       DIJUN_VPU_FMT_NV12, 320u, 240u, 0,
                                       &rcp_step, &rcp_raw)
                                 : 0;
                if (gop_rc != 0) {
                    enc_smoke_emit(log_fn, "setup_gop", gop_rc, vc_inst, ewl, hw_id, 0u, 0u);
                } else if (rcp_rc != 0) {
                    enc_smoke_emit(log_fn, rcp_step, rcp_raw, vc_inst, ewl, hw_id, 0u, 0u);
                } else {
                    struct dijun_ewl_linear_mem bs_mem, yuv_mem;
                    memset(&bs_mem, 0, sizeof(bs_mem));
                    memset(&yuv_mem, 0, sizeof(yuv_mem));
                    bs_mem.mem_type = DIJUN_EWL_MEM_TYPE_OUT_STRM;
                    yuv_mem.mem_type = DIJUN_EWL_MEM_TYPE_IN_SURFACE;
                    uint32_t yuv_sz = 320u * 240u * 3u / 2u;
                    int32_t m_bs = hw->ewl_malloc_linear(ewl, 262144u, 4096u, &bs_mem);
                    int32_t m_yuv = (m_bs == 0)
                                        ? hw->ewl_malloc_linear(ewl, yuv_sz, 4096u, &yuv_mem)
                                        : -1;
                    if (m_bs != 0 || bs_mem.virtualAddress == NULL) {
                        enc_smoke_emit(log_fn, "ewl_malloc_bs", m_bs, vc_inst, ewl, hw_id, 0u, 0u);
                    } else if (m_yuv != 0 || yuv_mem.virtualAddress == NULL) {
                        enc_smoke_emit(log_fn, "ewl_malloc_yuv", m_yuv, vc_inst, ewl, hw_id, 0u, 0u);
                    } else {
                        memset(yuv_mem.virtualAddress, 0x80, yuv_sz);
                        fill_vcenc_in_v2(enc_in, yuv_mem.busAddress,
                                         yuv_mem.busAddress + (320u * 240u), 0u,
                                         bs_mem.virtualAddress, bs_mem.busAddress, 262144u,
                                         DIJUN_VCENC_INTRA_FRAME, 0, 0u, 0u, gop_blob);
                        int32_t st_rc = hw->vcenc_strm_start(vc_inst, enc_in, enc_out);
                        uint32_t hdr_sz = 0u;
                        if (st_rc == 0) {
                            memcpy(&hdr_sz, enc_out + 0x04u, 4u);
                        }
                        enc_smoke_emit(log_fn, "strm_start", st_rc, vc_inst, ewl, hw_id, hdr_sz, 0u);
                        if (st_rc == 0) {
                            if (hdr_sz < 200000u && (262144u - hdr_sz) >= DIJUN_VCENC_MIN_OUTBUF_BYTES) {
                                fill_vcenc_in_v2(enc_in, yuv_mem.busAddress,
                                                 yuv_mem.busAddress + (320u * 240u), 0u,
                                                 (uint8_t *)bs_mem.virtualAddress + hdr_sz,
                                                 bs_mem.busAddress + hdr_sz,
                                                 262144u - hdr_sz,
                                                 DIJUN_VCENC_INTRA_FRAME, 0, 0u, 0u, gop_blob);
                                int32_t enc_rc = hw->vcenc_strm_encode(vc_inst, enc_in, enc_out, NULL, NULL);
                                uint32_t strm_sz = 0u;
                                if (enc_rc >= 0) {
                                    memcpy(&strm_sz, enc_out + 0x04u, 4u);
                                }
                                enc_smoke_emit(log_fn, "strm_encode", enc_rc, vc_inst, ewl, hw_id, hdr_sz, strm_sz);
                                if (enc_rc >= 0) {
                                    if (hdr_sz + strm_sz > 4u &&
                                        hdr_sz + strm_sz <= DIJUN_VPU_MAX_PKT_BYTES_V2 &&
                                        dijun_vpu_has_annexb_start((const uint8_t *)bs_mem.virtualAddress,
                                                                   hdr_sz + strm_sz)) {
                                        ok = 1;
                                        enc_smoke_emit(log_fn, "ok", 0, vc_inst, ewl, hw_id, hdr_sz, strm_sz);
                                    } else {
                                        enc_smoke_emit(log_fn, "annexb_check", -EPROTO, vc_inst, ewl, hw_id, hdr_sz, strm_sz);
                                    }
                                    if (hdr_sz + strm_sz + 1024u < 262144u) {
                                        fill_vcenc_in_v2(enc_in, yuv_mem.busAddress,
                                                         yuv_mem.busAddress + (320u * 240u), 0u,
                                                         (uint8_t *)bs_mem.virtualAddress + hdr_sz + strm_sz,
                                                         bs_mem.busAddress + hdr_sz + strm_sz,
                                                         262144u - hdr_sz - strm_sz,
                                                         DIJUN_VCENC_INTRA_FRAME, 0, 0u, 1u, gop_blob);
                                    }
                                }
                            } else {
                                enc_smoke_emit(log_fn, "hdr_sz_bounds", -ERANGE, vc_inst, ewl, hw_id, hdr_sz, 0u);
                            }
                            (void)hw->vcenc_strm_end(vc_inst, enc_in, enc_out);
                        }
                    }
                    if (yuv_mem.virtualAddress) hw->ewl_free_linear(ewl, &yuv_mem);
                    if (bs_mem.virtualAddress) hw->ewl_free_linear(ewl, &bs_mem);
                }
            }
            (void)hw->vcenc_release(vc_inst);
            if (ewl_owned && ewl && hw->ewl_release) {
                (void)hw->ewl_release(ewl);
            }
        }
    }
    free(gop_off);
    free(gop_spec);
    free(gop_pic);
    free(enc_out);
    free(enc_in);
    free(vc_cfg);
    return ok;
}

int dijun_vpu_hw_enc_smoke_once(const struct dijun_vpu_hw_ops *hw)
{
    return dijun_vpu_hw_enc_smoke_once_diag(hw, NULL);
}

int dijun_vpu_hw_enc_init_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess)
{
    if (!ctx || !sess || !ctx->hw_venc_usable ||
        !ctx->hw_ops.vcenc_init || !ctx->hw_ops.ewl_malloc_linear) {
        return -ENODEV;
    }
    if (sess->codec_type != DIJUN_VPU_CODEC_AVC && sess->codec_type != DIJUN_VPU_CODEC_HEVC) {
        return -EINVAL;
    }

    uint32_t vc_codec = (sess->codec_type == DIJUN_VPU_CODEC_HEVC)
                            ? DIJUN_VCENC_CODEC_HEVC
                            : DIJUN_VCENC_CODEC_H264;
    uint8_t *vc_cfg = (uint8_t *)calloc(1u, DIJUN_VCENC_CFG_ALLOC_BYTES);
    if (!vc_cfg) return -ENOMEM;

    uint32_t hw_in_fmt = dijun_vpu_fmt_is_rgb32(sess->color_format)
                             ? DIJUN_VPU_FMT_NV12
                             : ((sess->color_format == DIJUN_VPU_FMT_P010_VU)
                                    ? DIJUN_VPU_FMT_P010
                                    : sess->color_format);
    if (sess->bit_depth == 10u && !dijun_vpu_fmt_is_p010(hw_in_fmt)) {
        hw_in_fmt = DIJUN_VPU_FMT_P010;
    }
    uint32_t hw_stride_b = dijun_vpu_aligned_stride_bytes(sess->width, hw_in_fmt);
    uint32_t hw_stride_px = dijun_vpu_aligned_stride_pixels(sess->width, hw_in_fmt);
    int want_vbr = (sess->create_flags & DIJUN_VPU_FLAG_ENC_VBR) ? 1 : 0;

    uint32_t tile_w[1] = { 0u };
    uint32_t tile_h[1] = { 0u };
    fill_vcenc_config_v2(vc_cfg, vc_codec, sess->width, sess->height, sess->fps,
                         hw_in_fmt, tile_w, tile_h);

    /* Level 3b: Hold venc_lifecycle_mu ONLY around VCEncInit */
    void *vc_inst = NULL;
    pthread_mutex_lock(&ctx->venc_lifecycle_mu);
    int32_t iret = ctx->hw_ops.vcenc_init(vc_cfg, &vc_inst, NULL);
    pthread_mutex_unlock(&ctx->venc_lifecycle_mu);
    free(vc_cfg);

    if (iret != 0 || !vc_inst) {
        return -EIO;
    }

    void *ewl = *(void *const *)vc_inst;
    int ewl_owned = 0;
    if (!ewl && ctx->hw_ops.ewl_init) {
        uint8_t ewl_param[48];
        fill_ewl_param_v2(ewl_param, &ctx->hw_ops, vc_codec);
        ewl = ctx->hw_ops.ewl_init(ewl_param);
        if (ewl) ewl_owned = 1;
    }

    uint32_t ctype = ctx->hw_ops.vcenc_get_client_type
                         ? ctx->hw_ops.vcenc_get_client_type((int)vc_codec)
                         : dijun_vcenc_default_client_type(vc_codec);
    uint32_t hw_id = (ctx->hw_ops.enc_asic_get_hw_id && ewl)
                         ? ctx->hw_ops.enc_asic_get_hw_id(ctype, ewl)
                         : DIJUN_VCENC_DEFAULT_HW_BUILD_ID;

    uint64_t yuv_bytes64 = (uint64_t)hw_stride_b * (uint64_t)sess->slice_height * 3ULL / 2ULL;
    sess->hw_bs_mem.mem_type = DIJUN_EWL_MEM_TYPE_OUT_STRM;
    sess->hw_yuv_mem.mem_type = DIJUN_EWL_MEM_TYPE_IN_SURFACE;
    if (ewl && yuv_bytes64 <= 0x10000000ULL &&
        setup_gop_config_v2(&ctx->hw_ops, vc_codec, hw_id, sess->gop,
                            &sess->hw_gop_pic_cfg, &sess->hw_gop_special_cfg,
                            &sess->hw_gop_cfg_offset, sess->hw_gop_cfg_blob) == 0 &&
        configure_vcenc_rc_and_preproc_v2(&ctx->hw_ops, vc_inst, sess->bitrate, sess->fps,
                                          sess->width, hw_in_fmt,
                                          hw_stride_px, sess->height, want_vbr,
                                          NULL, NULL) == 0 &&
        ctx->hw_ops.ewl_malloc_linear(ewl, DIJUN_VPU_MAX_PKT_BYTES_V2, 4096u, &sess->hw_bs_mem) == 0 &&
        ctx->hw_ops.ewl_malloc_linear(ewl, (uint32_t)yuv_bytes64, 4096u, &sess->hw_yuv_mem) == 0 &&
        sess->hw_bs_mem.virtualAddress && sess->hw_yuv_mem.virtualAddress) {
        sess->hw_ewl_inst = ewl;
        sess->hw_ewl_owned = ewl_owned;
        sess->hw_vc_inst = vc_inst;
        sess->hw_preproc_fmt = hw_in_fmt;
        sess->hw_preproc_orig_w = hw_stride_px;
        sess->hw_preproc_orig_h = sess->height;
        sess->hw_vbr_enabled = want_vbr;
        sess->hw_hdr_mode = (sess->create_flags & DIJUN_VPU_FLAG_HDR_HLG) ? 2u :
                            ((sess->create_flags & DIJUN_VPU_FLAG_HDR_PQ) ? 1u : 0u);
        if (sess->hw_vui_present) {
            if (sess->hw_vui_transfer == 18u) sess->hw_hdr_mode = 2u;
            else if (sess->hw_vui_transfer == 16u) sess->hw_hdr_mode = 1u;
        }
        sess->hw_stream_hdr_len = 0u;
        sess->enc_engine = DIJUN_ENC_ENGINE_HW_VC8000E;
        return 0;
    }

    if (ewl && ctx->hw_ops.ewl_free_linear) {
        if (sess->hw_yuv_mem.virtualAddress) ctx->hw_ops.ewl_free_linear(ewl, &sess->hw_yuv_mem);
        if (sess->hw_bs_mem.virtualAddress) ctx->hw_ops.ewl_free_linear(ewl, &sess->hw_bs_mem);
    }
    memset(&sess->hw_yuv_mem, 0, sizeof(sess->hw_yuv_mem));
    memset(&sess->hw_bs_mem, 0, sizeof(sess->hw_bs_mem));

    pthread_mutex_lock(&ctx->venc_lifecycle_mu);
    (void)ctx->hw_ops.vcenc_release(vc_inst);
    pthread_mutex_unlock(&ctx->venc_lifecycle_mu);
    if (ewl_owned && ewl && ctx->hw_ops.ewl_release) {
        (void)ctx->hw_ops.ewl_release(ewl);
    }
    free(sess->hw_gop_cfg_offset); sess->hw_gop_cfg_offset = NULL;
    free(sess->hw_gop_special_cfg); sess->hw_gop_special_cfg = NULL;
    free(sess->hw_gop_pic_cfg); sess->hw_gop_pic_cfg = NULL;
    return -ENOMEM;
}

void dijun_vpu_hw_enc_release_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess)
{
    if (!ctx || !sess) return;
    if (sess->hw_vc_inst && sess->hw_strm_started && ctx->hw_ops.vcenc_strm_end) {
        uint8_t *dummy_in  = (uint8_t *)calloc(1u, DIJUN_VCENC_IN_ALLOC_BYTES);
        uint8_t *dummy_out = (uint8_t *)calloc(1u, DIJUN_VCENC_OUT_ALLOC_BYTES);
        uint8_t  eos_scratch[256];
        memset(eos_scratch, 0, sizeof(eos_scratch));
        if (dummy_in && dummy_out) {
            /* VCEncStrmEnd @ 0x87484..0x874d4 passes pOutBuf(+0x40)/busOutBuf(+0x50)/outBufSize(+0x60)
             * into EndOfSequence to emit the trailing EOS NAL; NEVER pass NULL pOutBuf! */
            void    *eos_va  = sess->hw_bs_mem.virtualAddress ? (void *)sess->hw_bs_mem.virtualAddress : (void *)eos_scratch;
            uint64_t eos_ba  = sess->hw_bs_mem.virtualAddress ? sess->hw_bs_mem.busAddress : 0u;
            uint32_t eos_cap = (sess->hw_bs_mem.virtualAddress && sess->hw_bs_mem.size >= 256u)
                                   ? (uint32_t)((sess->hw_bs_mem.size > DIJUN_VPU_MAX_PKT_BYTES_V2)
                                                    ? DIJUN_VPU_MAX_PKT_BYTES_V2
                                                    : sess->hw_bs_mem.size)
                                   : (uint32_t)sizeof(eos_scratch);
            fill_vcenc_in_v2(dummy_in, sess->hw_yuv_mem.busAddress, sess->hw_yuv_mem.busAddress, 0u,
                             eos_va, eos_ba, eos_cap, DIJUN_VCENC_PREDICTED_FRAME, 0, 1u,
                             sess->frame_index, sess->hw_gop_cfg_blob);
            (void)ctx->hw_ops.vcenc_strm_end(sess->hw_vc_inst, dummy_in, dummy_out);
        }
        free(dummy_out);
        free(dummy_in);
    }
    if (sess->hw_ewl_inst && ctx->hw_ops.ewl_free_linear) {
        if (sess->hw_yuv_mem.virtualAddress) ctx->hw_ops.ewl_free_linear(sess->hw_ewl_inst, &sess->hw_yuv_mem);
        if (sess->hw_bs_mem.virtualAddress) ctx->hw_ops.ewl_free_linear(sess->hw_ewl_inst, &sess->hw_bs_mem);
    }
    if (sess->hw_vc_inst && ctx->hw_ops.vcenc_release) {
        pthread_mutex_lock(&ctx->venc_lifecycle_mu);
        (void)ctx->hw_ops.vcenc_release(sess->hw_vc_inst);
        pthread_mutex_unlock(&ctx->venc_lifecycle_mu);
    }
    if (sess->hw_ewl_owned && sess->hw_ewl_inst && ctx->hw_ops.ewl_release) {
        (void)ctx->hw_ops.ewl_release(sess->hw_ewl_inst);
    }
    free(sess->hw_gop_cfg_offset); sess->hw_gop_cfg_offset = NULL;
    free(sess->hw_gop_special_cfg); sess->hw_gop_special_cfg = NULL;
    free(sess->hw_gop_pic_cfg); sess->hw_gop_pic_cfg = NULL;
    sess->hw_vc_inst = NULL;
    sess->hw_ewl_inst = NULL;
    sess->hw_ewl_owned = 0;
    sess->hw_strm_started = 0;
    memset(&sess->hw_bs_mem, 0, sizeof(sess->hw_bs_mem));
    memset(&sess->hw_yuv_mem, 0, sizeof(sess->hw_yuv_mem));
}

void dijun_vpu_hw_enc_flush(struct dijun_vpu_hw_session *sess)
{
    if (!sess) return;
    sess->sw_h264.has_ref = 0;
    sess->sw_h264.frame_num = 0u;
    sess->frame_index = 0u;
    dijun_vpu_hw_mem_flush_enc_cache(sess);
}

static int map_fd_local(int fd, size_t min_len, int prot, void **out_ptr, size_t *out_map_len)
{
    if (fd < 0 || !out_ptr || !out_map_len) return -EINVAL;
    struct stat sb;
    if (fstat(fd, &sb) != 0) return -errno;
    size_t sz = (sb.st_size > 0) ? (size_t)sb.st_size : min_len;
    if (sz < min_len || sz == 0u) return -EINVAL;
    void *p = mmap(NULL, sz, prot, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) return -errno;
    *out_ptr = p;
    *out_map_len = sz;
    return 0;
}

static int encode_frame_vc8000e(struct dijun_vpu_hw_session *sess,
                                int in_fd, int out_fd,
                                const struct dijun_vpu_process_req_v2 *pr,
                                uint32_t width, uint32_t height, uint32_t fmt,
                                uint32_t stride_bytes, uint32_t slice_h,
                                uint32_t fidx, int force_idr,
                                uint8_t *out_map, size_t eff_cap,
                                size_t *out_written, int *out_is_idr, int *out_zc_iova)
{
    *out_written = 0u;
    *out_zc_iova = 0;
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    if (!ctx || sess->enc_engine != DIJUN_ENC_ENGINE_HW_VC8000E ||
        !sess->hw_vc_inst || !sess->hw_bs_mem.virtualAddress ||
        width != sess->width || height != sess->height) {
        return -EOPNOTSUPP;
    }

    /* Dynamic bitrate/fps/VBR update if requested */
    int req_vbr = (pr->flags & DIJUN_VPU_FLAG_ENC_VBR) ? 1 : sess->hw_vbr_enabled;
    if ((pr->target_bitrate > 0u || pr->target_fps > 0u || req_vbr != sess->hw_vbr_enabled) &&
        ctx->hw_ops.vcenc_get_rc && ctx->hw_ops.vcenc_set_rc) {
        uint32_t new_fps = (pr->target_fps >= 1u && pr->target_fps <= 240u) ? pr->target_fps : sess->fps;
        uint32_t new_bps = dijun_vpu_clamp_bitrate_ex(
            pr->target_bitrate ? pr->target_bitrate : sess->bitrate, width, new_fps);
        if (new_bps != sess->bitrate || new_fps != sess->fps || req_vbr != sess->hw_vbr_enabled) {
            uint8_t *rc_ctrl = (uint8_t *)calloc(1u, DIJUN_VCENC_RC_ALLOC_BYTES);
            if (rc_ctrl) {
                if (ctx->hw_ops.vcenc_get_rc(sess->hw_vc_inst, rc_ctrl) == 0) {
                    uint32_t u_one = 1u, u_zero = 0u;
                    uint32_t vbr_flag = req_vbr ? 1u : 0u;
                    uint32_t rc_mode  = req_vbr ? 2u : 1u;
                    memcpy(rc_ctrl + 0x28u, &new_bps, 4u);
                    memcpy(rc_ctrl + 0x2cu, &new_bps, 4u);
                    memcpy(rc_ctrl + 0x34u, &u_zero, 4u); /* hrd = 0 */
                    memcpy(rc_ctrl + 0x38u, &new_bps, 4u);
                    memcpy(rc_ctrl + 0x7cu, &vbr_flag, 4u);
                    memcpy(rc_ctrl + 0x80u, &rc_mode, 4u);
                    memcpy(rc_ctrl + 0xa8u, &new_fps, 4u);
                    memcpy(rc_ctrl + 0xacu, &u_one, 4u);
                    if (ctx->hw_ops.vcenc_set_rc(sess->hw_vc_inst, rc_ctrl) == 0) {
                        sess->bitrate = new_bps;
                        sess->fps = new_fps;
                        sess->hw_vbr_enabled = req_vbr;
                    }
                }
                free(rc_ctrl);
            }
        }
    }

    /* Dynamic HDR flags from per-frame BufferHandle DMTA v4 metadata */
    if (pr->flags & DIJUN_VPU_FLAG_HDR_VIVID) sess->hw_hdr_vivid = 1u;
    if (pr->flags & DIJUN_VPU_FLAG_HDR_HLG) {
        sess->hw_hdr_mode = 2u;
        if (!sess->hw_vui_present) {
            sess->hw_vui_present = 1u;
            sess->hw_vui_primaries = 9u;
            sess->hw_vui_transfer = 18u;
            sess->hw_vui_matrix = 9u;
            sess->hw_vui_full_range = 0u;
        }
    } else if (pr->flags & DIJUN_VPU_FLAG_HDR_PQ) {
        sess->hw_hdr_mode = 1u;
        if (!sess->hw_vui_present) {
            sess->hw_vui_present = 1u;
            sess->hw_vui_primaries = 9u;
            sess->hw_vui_transfer = 16u;
            sess->hw_vui_matrix = 9u;
            sess->hw_vui_full_range = 0u;
        }
    }

    int is_rgb32 = (int)dijun_vpu_fmt_is_rgb32(fmt);
    int is_p010_vu = (fmt == DIJUN_VPU_FMT_P010_VU) ? 1 : 0;
    int is_p010 = (int)dijun_vpu_fmt_is_p010(fmt);
    uint32_t hw_fmt = is_rgb32 ? DIJUN_VPU_FMT_NV12 : (is_p010_vu ? DIJUN_VPU_FMT_P010 : fmt);

    /* CAM-HDR-03 FIX: If session was opened at 8-bit NV12 and dynamically receives
     * 10-bit P010/P010_VU (e.g. DYN_HDL recording Surface), rebuild VC8000E as Main10/High10
     * with 2B/sample EWL buffer so neither VCEnc nor hw_yuv_mem ever overflows 24.9 MB! */
    uint32_t want_bd = is_p010 ? 10u : 8u;
    if (want_bd != sess->bit_depth) {
        dijun_vpu_hw_enc_release_session(ctx, sess);
        sess->color_format = hw_fmt;
        sess->bit_depth = want_bd;
        sess->stride_bytes = dijun_vpu_aligned_stride_bytes(width, hw_fmt);
        sess->stride_pixels = dijun_vpu_aligned_stride_pixels(width, hw_fmt);
        if (dijun_vpu_hw_enc_init_session(ctx, sess) != 0 ||
            !sess->hw_vc_inst || !sess->hw_bs_mem.virtualAddress) {
            return -EIO;
        }
        force_idr = 1;
    }

    uint32_t bpp = is_rgb32 ? 4u : (is_p010 ? 2u : 1u);
    uint32_t min_row_b = width * bpp;
    if (stride_bytes < min_row_b) stride_bytes = dijun_vpu_aligned_stride_bytes(width, fmt);
    uint32_t hw_stride_b = (is_rgb32 || is_p010_vu)
                               ? dijun_vpu_aligned_stride_bytes(width, hw_fmt)
                               : stride_bytes;
    uint32_t stride_px = hw_stride_b / ((hw_fmt == DIJUN_VPU_FMT_P010) ? 2u : 1u);

    /* VPU-BUG-06 FIX: BufferHandle / tight DMA-BUF inputs place UV at stride * height (e.g. 1080),
     * NOT stride * 1088! Auto-detect tight plane height from flag or backing byte size so 1080p
     * zero-copy never shifts UV by +8 rows into trailing DMTA v4 metadata! */
    uint32_t zc_plane_h = ((pr->flags & DIJUN_VPU_FLAG_TIGHT_PLANE_H) != 0u) ? height : slice_h;
    if (zc_plane_h > height && in_fd >= 0) {
        struct stat st_in;
        if (fstat(in_fd, &st_in) == 0 && st_in.st_size > 0) {
            size_t raw_avail = (size_t)st_in.st_size;
            if ((raw_avail & 4095u) == 0u && raw_avail >= 8192u &&
                raw_avail < (size_t)pr->in_offset + (size_t)hw_stride_b * (size_t)zc_plane_h +
                            (size_t)hw_stride_b * (size_t)(height / 2u) + 4096u) {
                /* Tight BufferHandle with 4K DMTA footer cannot hold 16-row padded plane_h */
                if (pr->in_bytes_used > 0u &&
                    (size_t)pr->in_bytes_used < (size_t)hw_stride_b * ((size_t)zc_plane_h + (size_t)(height / 2u))) {
                    zc_plane_h = height;
                }
            }
            if (raw_avail < (size_t)pr->in_offset + (size_t)hw_stride_b * ((size_t)zc_plane_h + (size_t)(height / 2u))) {
                zc_plane_h = height;
            }
        }
    }

    size_t y_plane_bytes = (size_t)hw_stride_b * (size_t)zc_plane_h;
    size_t uv_plane_bytes = (size_t)hw_stride_b * (size_t)(height / 2u);
    size_t min_in_bytes = is_rgb32
                              ? ((size_t)pr->in_offset + (size_t)stride_bytes * (size_t)(height - 1u) + (size_t)min_row_b)
                              : ((size_t)pr->in_offset + y_plane_bytes + uv_plane_bytes);

    /* VPU-BUG-06 FIX: Pass visible height (`height`, NOT padded `slice_h`) to VCEncPreProcessingCfg
     * origHeight (+0x04 / +0x14) so 1080p never reads or crops 8 extra padding rows! */
    if ((hw_fmt != sess->hw_preproc_fmt || stride_px != sess->hw_preproc_orig_w ||
         height != sess->hw_preproc_orig_h) &&
        ctx->hw_ops.vcenc_get_preproc && ctx->hw_ops.vcenc_set_preproc) {
        uint8_t *pre_ctrl = (uint8_t *)calloc(1u, DIJUN_VCENC_PREPROC_ALLOC_BYTES);
        if (pre_ctrl) {
            if (ctx->hw_ops.vcenc_get_preproc(sess->hw_vc_inst, pre_ctrl) == 0) {
                uint32_t in_type = vcenc_input_type(hw_fmt);
                void *null_ptr = NULL;
                memcpy(pre_ctrl + 0x00u, &stride_px, 4u);
                memcpy(pre_ctrl + 0x04u, &height, 4u);
                memcpy(pre_ctrl + 0x10u, &stride_px, 4u);
                memcpy(pre_ctrl + 0x14u, &height, 4u);
                memcpy(pre_ctrl + 0x18u, &in_type, 4u);
                memcpy(pre_ctrl + 0xf90u, &null_ptr, sizeof(void *));
                if (ctx->hw_ops.vcenc_set_preproc(sess->hw_vc_inst, pre_ctrl) == 0) {
                    sess->hw_preproc_fmt = hw_fmt;
                    sess->hw_preproc_orig_w = stride_px;
                    sess->hw_preproc_orig_h = height;
                }
            }
            free(pre_ctrl);
        }
    }

    uint64_t in_iova = 0u, out_iova = 0u;
    uint64_t bus_luma = 0u, bus_chroma_u = 0u, bus_chroma_v = 0u;

    /* Zero-copy path via 16-slot encoder SMMU IOVA cache (eliminates 4K60 TLB map/unmap storm) */
    if (!is_rgb32 && !is_p010_vu && (stride_bytes % 64u) == 0u &&
        dijun_vpu_hw_mem_map_enc_cached(sess, in_fd, DIJUN_VPU_MEMMAP_FLAG_ENC,
                                        min_in_bytes, &in_iova) == 0 &&
        ((in_iova + pr->in_offset) % 64u) == 0u) {
        bus_luma = in_iova + (uint64_t)pr->in_offset;
        bus_chroma_u = bus_luma + (uint64_t)y_plane_bytes;
        if (fmt == DIJUN_VPU_FMT_I420) {
            bus_chroma_v = bus_chroma_u + (uint64_t)(stride_bytes / 2u) * (uint64_t)(zc_plane_h / 2u);
        }
        *out_zc_iova = 1;
    } else {
        uint32_t dst_stride_b = dijun_vpu_aligned_stride_bytes(width, hw_fmt);
        size_t need_yuv_mem = (size_t)dst_stride_b * (size_t)sess->slice_height * 3u / 2u;
        /* CAM-HDR-03 defense-in-depth: Reallocate hw_yuv_mem if undersized before ANY memset! */
        if ((!sess->hw_yuv_mem.virtualAddress || sess->hw_yuv_mem.size < need_yuv_mem) &&
            sess->hw_ewl_inst && ctx->hw_ops.ewl_malloc_linear && ctx->hw_ops.ewl_free_linear) {
            if (sess->hw_yuv_mem.virtualAddress) {
                ctx->hw_ops.ewl_free_linear(sess->hw_ewl_inst, &sess->hw_yuv_mem);
            }
            memset(&sess->hw_yuv_mem, 0, sizeof(sess->hw_yuv_mem));
            sess->hw_yuv_mem.mem_type = DIJUN_EWL_MEM_TYPE_IN_SURFACE;
            (void)ctx->hw_ops.ewl_malloc_linear(sess->hw_ewl_inst, (uint32_t)need_yuv_mem,
                                                4096u, &sess->hw_yuv_mem);
        }
        if (!sess->hw_yuv_mem.virtualAddress || sess->hw_yuv_mem.size < need_yuv_mem) {
            return -ENOMEM;
        }

        void *in_map = NULL;
        size_t in_map_sz = 0u;
        size_t tight_need = is_rgb32
                                ? ((size_t)min_row_b * (size_t)height)
                                : ((size_t)min_row_b * (size_t)height * 3u / 2u);
        if (map_fd_local(in_fd, (size_t)pr->in_offset + tight_need, PROT_READ, &in_map, &in_map_sz) != 0) {
            return -EINVAL;
        }
        dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
        const uint8_t *src = (const uint8_t *)in_map + pr->in_offset;
        size_t avail = in_map_sz - (size_t)pr->in_offset;
        if (dijun_vpu_has_dmta_tail((const uint8_t *)in_map, in_map_sz) && avail >= 4096u) {
            avail -= 4096u;
        }
        uint8_t *dst = (uint8_t *)sess->hw_yuv_mem.virtualAddress;
        memset(dst, 0, need_yuv_mem);
        if (is_rgb32) {
            uint32_t eff_rgb_sb = (avail >= (size_t)stride_bytes * (size_t)height)
                                      ? stride_bytes
                                      : min_row_b;
            uint8_t *dst_uv = dst + (size_t)dst_stride_b * (size_t)sess->slice_height;
            convert_rgb32_to_nv12_bt709(src, eff_rgb_sb, (fmt == DIJUN_VPU_FMT_BGRA8888) ? 1 : 0,
                                        width, height, dst, dst_uv, dst_stride_b);
        } else if (is_p010_vu) {
            uint32_t eff_src_sb = (avail >= (size_t)stride_bytes * (size_t)height * 3u / 2u)
                                      ? stride_bytes
                                      : min_row_b;
            uint32_t src_ph = (zc_plane_h > height &&
                               avail >= (size_t)eff_src_sb * ((size_t)zc_plane_h + (size_t)(height / 2u)))
                                  ? zc_plane_h
                                  : height;
            uint8_t *dst_uv = dst + (size_t)dst_stride_b * (size_t)sess->slice_height;
            convert_p010_vu_to_p010_uv(src, eff_src_sb, src_ph, width, height,
                                       dst, dst_uv, dst_stride_b);
        } else {
            uint32_t eff_src_sb = (avail >= (size_t)stride_bytes * (size_t)height * 3u / 2u)
                                      ? stride_bytes
                                      : min_row_b;
            uint32_t src_ph = (zc_plane_h > height &&
                               avail >= (size_t)eff_src_sb * ((size_t)zc_plane_h + (size_t)(height / 2u)))
                                  ? zc_plane_h
                                  : height;
            for (uint32_t y = 0u; y < height; y++) {
                memcpy(dst + (size_t)y * dst_stride_b, src + (size_t)y * eff_src_sb, min_row_b);
            }
            const uint8_t *src_uv = src + (size_t)eff_src_sb * (size_t)src_ph;
            uint8_t *dst_uv = dst + (size_t)dst_stride_b * (size_t)sess->slice_height;
            for (uint32_t y = 0u; y < height / 2u; y++) {
                memcpy(dst_uv + (size_t)y * dst_stride_b, src_uv + (size_t)y * eff_src_sb, min_row_b);
            }
        }
        dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
        munmap(in_map, in_map_sz);
        bus_luma = sess->hw_yuv_mem.busAddress;
        bus_chroma_u = bus_luma + (uint64_t)dst_stride_b * (uint64_t)sess->slice_height;
    }

    int zc_out = 0;
    if (out_map && eff_cap >= DIJUN_VCENC_MIN_OUTBUF_BYTES &&
        dijun_vpu_hw_mem_map_enc_cached(sess, out_fd, DIJUN_VPU_MEMMAP_FLAG_ENC, eff_cap, &out_iova) == 0) {
        zc_out = 1;
    }

    uint8_t *enc_in  = (uint8_t *)calloc(1u, DIJUN_VCENC_IN_ALLOC_BYTES);
    uint8_t *enc_out = (uint8_t *)calloc(1u, DIJUN_VCENC_OUT_ALLOC_BYTES);
    if (!enc_in || !enc_out) {
        free(enc_out);
        free(enc_in);
        return -ENOMEM;
    }

    uint8_t *bs_va_base = zc_out ? out_map : (uint8_t *)sess->hw_bs_mem.virtualAddress;
    uint64_t bs_ba_base = zc_out ? out_iova : sess->hw_bs_mem.busAddress;
    uint32_t bs_cap_max = zc_out
                              ? (uint32_t)eff_cap
                              : (uint32_t)DIJUN_VPU_MAX_PKT_BYTES_V2;
    if (bs_cap_max > DIJUN_VPU_MAX_PKT_BYTES_V2) {
        bs_cap_max = DIJUN_VPU_MAX_PKT_BYTES_V2;
    }

    int rc = -EIO;
    uint32_t hdr_off = 0u;
    int is_idr = (fidx == 0u || force_idr || (sess->gop > 0u && (fidx % sess->gop) == 0u)) ? 1 : 0;
    uint32_t coding_type = is_idr ? DIJUN_VCENC_INTRA_FRAME : DIJUN_VCENC_PREDICTED_FRAME;
    int32_t poc = (int32_t)fidx;

    if (!sess->hw_strm_started) {
        fill_vcenc_in_v2(enc_in, bus_luma, bus_chroma_u, bus_chroma_v,
                         bs_va_base, bs_ba_base, bs_cap_max,
                         DIJUN_VCENC_INTRA_FRAME, 0, 0u, 0u, sess->hw_gop_cfg_blob);
        if (bs_cap_max >= DIJUN_VCENC_MIN_OUTBUF_BYTES &&
            ctx->hw_ops.vcenc_strm_start(sess->hw_vc_inst, enc_in, enc_out) == 0) {
            if (zc_out) {
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            }
            memcpy(&hdr_off, enc_out + 0x04u, 4u);
            if (hdr_off > 0u && hdr_off < bs_cap_max) {
                uint32_t max_hdr_cap = (bs_cap_max > DIJUN_VCENC_MIN_OUTBUF_BYTES + 256u)
                                           ? (bs_cap_max - DIJUN_VCENC_MIN_OUTBUF_BYTES)
                                           : hdr_off;
                if (max_hdr_cap > (uint32_t)sizeof(sess->hw_stream_hdr)) {
                    max_hdr_cap = (uint32_t)sizeof(sess->hw_stream_hdr);
                }
                if (zc_out) dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                hdr_off = inject_vui_into_stream_hdr(sess, bs_va_base, hdr_off, max_hdr_cap);
                if (zc_out) dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
            }
            if (hdr_off < bs_cap_max && (bs_cap_max - hdr_off) >= DIJUN_VCENC_MIN_OUTBUF_BYTES &&
                (hdr_off == 0u || dijun_vpu_has_annexb_start(bs_va_base, hdr_off))) {
                sess->hw_strm_started = 1;
                if (hdr_off > 0u && hdr_off <= (uint32_t)sizeof(sess->hw_stream_hdr)) {
                    memcpy(sess->hw_stream_hdr, bs_va_base, hdr_off);
                    sess->hw_stream_hdr_len = hdr_off;
                }
            }
        }
    }

    if (sess->hw_strm_started && hdr_off < bs_cap_max && (bs_cap_max - hdr_off) >= DIJUN_VCENC_MIN_OUTBUF_BYTES) {
        fill_vcenc_in_v2(enc_in, bus_luma, bus_chroma_u, bus_chroma_v,
                         bs_va_base + hdr_off, bs_ba_base + hdr_off, bs_cap_max - hdr_off,
                         coding_type, poc, (fidx == 0u) ? 0u : 1u, fidx, sess->hw_gop_cfg_blob);
        if (ctx->hw_ops.vcenc_strm_encode(sess->hw_vc_inst, enc_in, enc_out, NULL, NULL) >= 0) {
            if (zc_out) {
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            }
            uint32_t strm_sz = 0u;
            uint32_t out_ct = coding_type;
            memcpy(&out_ct, enc_out + 0x00u, 4u);
            memcpy(&strm_sz, enc_out + 0x04u, 4u);
            size_t total_au = (size_t)hdr_off + (size_t)strm_sz;
            if (strm_sz > 0u && total_au > 4u && total_au <= eff_cap &&
                total_au <= (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2 &&
                dijun_vpu_has_annexb_start(bs_va_base, total_au)) {
                int eff_idr = (out_ct == DIJUN_VCENC_INTRA_FRAME || is_idr) ? 1 : 0;
                if (out_map) {
                    dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                }
                /* Prepend cached VPS/SPS/PPS inline if HW emitted a bare IDR slice */
                if (eff_idr && hdr_off == 0u && sess->hw_stream_hdr_len > 0u &&
                    !annexb_has_param_sets(bs_va_base, total_au, sess->codec_type) &&
                    (size_t)sess->hw_stream_hdr_len + total_au <= eff_cap &&
                    (size_t)sess->hw_stream_hdr_len + total_au <= (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2) {
                    if (out_map) {
                        memmove(out_map + sess->hw_stream_hdr_len, bs_va_base, total_au);
                        memcpy(out_map, sess->hw_stream_hdr, sess->hw_stream_hdr_len);
                    }
                    total_au += (size_t)sess->hw_stream_hdr_len;
                } else if (!zc_out && out_map) {
                    memcpy(out_map, bs_va_base, total_au);
                }

                /* Inject ITU-T T.35 CUVA HDR Vivid / HDR10 PREFIX_SEI_NUT immediately before VCL slice */
                if (out_map && (sess->hw_hdr_vivid || (sess->hw_hdr_mode == 1u && eff_idr))) {
                    uint8_t sei_nal[128];
                    size_t sei_len = build_hdr_prefix_sei_annexb(sess, fidx, eff_idr,
                                                                 sei_nal, sizeof(sei_nal));
                    if (sei_len > 0u &&
                        total_au + sei_len <= eff_cap &&
                        total_au + sei_len <= (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2) {
                        size_t vcl_off = find_first_vcl_start_offset(out_map, total_au, sess->codec_type);
                        if (vcl_off <= total_au) {
                            memmove(out_map + vcl_off + sei_len, out_map + vcl_off, total_au - vcl_off);
                            memcpy(out_map + vcl_off, sei_nal, sei_len);
                            total_au += sei_len;
                        }
                    }
                }
                if (out_map) {
                    dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                }
                *out_written = total_au;
                *out_is_idr = eff_idr;
                rc = 0;
            }
        }
    }

    free(enc_out);
    free(enc_in);
    return rc;
}

int dijun_vpu_hw_enc_process_frame(struct dijun_vpu_hw_session *sess,
                                   const struct dijun_vpu_process_req_v2 *pr,
                                   int in_fd, int out_fd,
                                   struct dijun_vpu_process_resp_v2 *resp)
{
    memset(resp, 0, sizeof(*resp));
    uint32_t fidx = sess->frame_index++;
    uint32_t width = pr->width >= 16u ? pr->width : sess->width;
    uint32_t height = pr->height >= 16u ? pr->height : sess->height;
    int is_eos = (pr->flags & DIJUN_VPU_FLAG_EOS) ? 1 : 0;

    resp->frame_index = fidx;
    resp->timestamp_us = pr->timestamp_us;
    resp->out_width = width;
    resp->out_height = height;
    resp->backend_used = DIJUN_VPU_BACKEND_VCMD_SW_CODEC;

    if (is_eos && pr->in_bytes_used == 0u) {
        resp->out_flags = DIJUN_VPU_FLAG_EOS;
        return 0;
    }
    if (in_fd < 0 || out_fd < 0) return -EINVAL;

    uint32_t hint_fmt = sess->color_format;
    uint32_t hint_stride_b = sess->stride_bytes;
    if ((pr->reserved & 0x80000000u) != 0u) {
        hint_fmt = (pr->reserved >> 24) & 0x7Fu;
        uint32_t hs = pr->reserved & 0x00FFFFFFu;
        uint32_t min_rb = width * (dijun_vpu_fmt_is_p010(hint_fmt) ? 2u : 1u);
        if (hs >= min_rb) hint_stride_b = hs;
    }

    void *out_map = NULL;
    size_t out_map_sz = 0u;
    int rc = map_fd_local(out_fd, pr->out_capacity ? pr->out_capacity : 1u,
                          PROT_READ | PROT_WRITE, &out_map, &out_map_sz);
    if (rc != 0) return rc;

    /* On-demand DMA_BUF_SYNC: only sync input fd when CPU-touched; zero-copy camera/GPU
     * DMA-BUFs bypass redundant 24.9 MB dcache clean/invalidate at 4K60! */
    int cpu_in_sync = (pr->flags & DIJUN_VPU_FLAG_CPU_TOUCHED_IN) ? 1 : 0;
    if (cpu_in_sync) {
        dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
    }

    size_t cap = (pr->out_capacity > 0u && (size_t)pr->out_capacity <= out_map_sz)
                     ? (size_t)pr->out_capacity
                     : out_map_sz;
    size_t eff_cap = (cap < (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2)
                         ? cap
                         : (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2;
    size_t written = 0u;
    int is_idr = 1;
    int zc_iova = 0;
    int force_idr = (pr->flags & DIJUN_VPU_FLAG_FORCE_IDR) ? 1 : 0;
    uint32_t eff_slice_h = ((pr->flags & DIJUN_VPU_FLAG_TIGHT_PLANE_H) != 0u)
                               ? height
                               : ((sess->width == width && sess->height == height)
                                      ? sess->slice_height
                                      : ((height + 15u) & ~15u));

    /* Runs concurrently across sessions (only sess->op_mu held, ZERO global hw_mu!) */
    int hw_rc = encode_frame_vc8000e(sess, in_fd, out_fd, pr,
                                     width, height, hint_fmt, hint_stride_b, eff_slice_h,
                                     fidx, force_idr, (uint8_t *)out_map, eff_cap,
                                     &written, &is_idr, &zc_iova);
    if (hw_rc == 0) {
        resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
        if (zc_iova) {
            resp->out_flags |= DIJUN_VPU_FLAG_ZEROCOPY_IOVA;
            __atomic_fetch_add(&sess->ctx->zerocopy_enc_frames, 1u, __ATOMIC_RELAXED);
        }
        rc = 0;
    } else {
        /* Encoder-only SW fallback when HW is absent */
        __atomic_fetch_add(&sess->ctx->sw_fallback_frames, 1u, __ATOMIC_RELAXED);
        void *in_map = NULL;
        size_t in_map_sz = 0u;
        size_t bpp = dijun_vpu_fmt_is_p010(hint_fmt) ? 2u : 1u;
        size_t min_in = dijun_vpu_fmt_is_rgb32(hint_fmt)
                            ? ((size_t)pr->in_offset + (size_t)width * 4u * (size_t)height)
                            : ((size_t)pr->in_offset + (size_t)width * bpp * (size_t)height * 3u / 2u);
        rc = map_fd_local(in_fd, min_in, PROT_READ, &in_map, &in_map_sz);
        if (rc == 0) {
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
            size_t avail = in_map_sz - (size_t)pr->in_offset;
            size_t eff_len = (pr->in_bytes_used > 0u && (size_t)pr->in_bytes_used < avail)
                                 ? (size_t)pr->in_bytes_used
                                 : avail;
            size_t need_nv12 = (size_t)width * (size_t)height * 3u / 2u;
            uint8_t *norm_yuv = (uint8_t *)malloc(need_nv12);
            if (!norm_yuv) {
                rc = -ENOMEM;
            } else {
                const uint8_t *in_ptr = (const uint8_t *)in_map + pr->in_offset;
                if (dijun_vpu_fmt_is_rgb32(hint_fmt)) {
                    uint32_t eff_rgb_sb = (eff_len >= (size_t)hint_stride_b * (size_t)height &&
                                           hint_stride_b >= width * 4u)
                                              ? hint_stride_b
                                              : (width * 4u);
                    convert_rgb32_to_nv12_bt709(in_ptr, eff_rgb_sb,
                                                (hint_fmt == DIJUN_VPU_FMT_BGRA8888) ? 1 : 0,
                                                width, height, norm_yuv,
                                                norm_yuv + (size_t)width * (size_t)height, width);
                    rc = 0;
                } else if (dijun_vpu_fmt_is_p010(hint_fmt)) {
                    rc = dijun_vpu_normalize_p010_ex(in_ptr, eff_len, width, height,
                                                     hint_stride_b, eff_slice_h,
                                                     (hint_fmt == DIJUN_VPU_FMT_P010_VU) ? 1 : 0,
                                                     norm_yuv, NULL);
                } else {
                    rc = dijun_vpu_normalize_yuv420sp(in_ptr, eff_len, width, height,
                                                      hint_stride_b, eff_slice_h,
                                                      (hint_fmt == DIJUN_VPU_FMT_NV21) ? 1 : 0,
                                                      norm_yuv, NULL);
                }
                if (rc == 0) {
                    dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                    if (sess->codec_type == DIJUN_VPU_CODEC_AVC) {
                        rc = dijun_sw_encode_h264_au(
                            &sess->sw_h264, norm_yuv, width, height,
                            sess->fps, dijun_vpu_clamp_bitrate_ex(sess->bitrate, width, sess->fps),
                            fidx, force_idr, (uint8_t *)out_map, eff_cap, &written, &is_idr);
                    } else {
                        rc = dijun_sw_encode_hevc_au(norm_yuv, width, height, fidx,
                                                     (uint8_t *)out_map, eff_cap, &written);
                        is_idr = 1;
                    }
                    dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                }
                free(norm_yuv);
            }
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            munmap(in_map, in_map_sz);
        }
    }

    if (cpu_in_sync) {
        dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
    }
    munmap(out_map, out_map_sz);

    if (rc == 0) {
        resp->out_bytes_written = (uint32_t)written;
        resp->out_color_format = hint_fmt;
        resp->out_flags |= (is_idr ? DIJUN_VPU_FLAG_KEYFRAME : 0u) |
                           ((fidx == 0u) ? DIJUN_VPU_FLAG_CODECCFG : 0u) |
                           (sess->hw_hdr_vivid ? DIJUN_VPU_FLAG_HDR_VIVID : 0u) |
                           ((sess->hw_hdr_mode == 2u) ? DIJUN_VPU_FLAG_HDR_HLG : 0u) |
                           ((sess->hw_hdr_mode == 1u) ? DIJUN_VPU_FLAG_HDR_PQ : 0u) |
                           (is_eos ? DIJUN_VPU_FLAG_EOS : 0u);
    }
    return rc;
}

int dijun_vpu_hw_enc_drain_eos(struct dijun_vpu_hw_session *sess,
                               const struct dijun_vpu_process_req_v2 *req,
                               int out_fd,
                               struct dijun_vpu_process_resp_v2 *resp)
{
    if (!sess || !sess->is_encoder || !resp) return -EINVAL;
    memset(resp, 0, sizeof(*resp));
    resp->frame_index = sess->frame_index;
    resp->timestamp_us = req ? req->timestamp_us : 0;
    resp->out_width = sess->width;
    resp->out_height = sess->height;
    resp->out_color_format = sess->color_format;
    resp->out_flags = DIJUN_VPU_FLAG_EOS;
    resp->backend_used = (sess->enc_engine == DIJUN_ENC_ENGINE_HW_VC8000E)
                             ? DIJUN_VPU_BACKEND_OS4_HW
                             : DIJUN_VPU_BACKEND_VCMD_SW_CODEC;

    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    if (ctx && sess->hw_vc_inst && sess->hw_strm_started && ctx->hw_ops.vcenc_strm_end) {
        uint8_t *dummy_in  = (uint8_t *)calloc(1u, DIJUN_VCENC_IN_ALLOC_BYTES);
        uint8_t *dummy_out = (uint8_t *)calloc(1u, DIJUN_VCENC_OUT_ALLOC_BYTES);
        uint8_t  eos_scratch[256];
        memset(eos_scratch, 0, sizeof(eos_scratch));
        if (dummy_in && dummy_out) {
            void    *eos_va  = sess->hw_bs_mem.virtualAddress ? (void *)sess->hw_bs_mem.virtualAddress : (void *)eos_scratch;
            uint64_t eos_ba  = sess->hw_bs_mem.virtualAddress ? sess->hw_bs_mem.busAddress : 0u;
            uint32_t eos_cap = (sess->hw_bs_mem.virtualAddress && sess->hw_bs_mem.size >= 256u)
                                   ? (uint32_t)((sess->hw_bs_mem.size > DIJUN_VPU_MAX_PKT_BYTES_V2)
                                                    ? DIJUN_VPU_MAX_PKT_BYTES_V2
                                                    : sess->hw_bs_mem.size)
                                   : (uint32_t)sizeof(eos_scratch);
            fill_vcenc_in_v2(dummy_in, sess->hw_yuv_mem.busAddress, sess->hw_yuv_mem.busAddress, 0u,
                             eos_va, eos_ba, eos_cap, DIJUN_VCENC_PREDICTED_FRAME, 0, 1u,
                             sess->frame_index, sess->hw_gop_cfg_blob);
            if (ctx->hw_ops.vcenc_strm_end(sess->hw_vc_inst, dummy_in, dummy_out) == 0) {
                sess->hw_strm_started = 0;
                uint32_t eos_sz = 0u;
                memcpy(&eos_sz, dummy_out + 0x04u, 4u);
                if (eos_sz > 0u && eos_sz <= eos_cap && out_fd >= 0) {
                    void *out_map = NULL;
                    size_t out_map_sz = 0u;
                    uint32_t max_cap = (req && req->out_capacity > 0u) ? req->out_capacity : eos_sz;
                    if (eos_sz <= max_cap &&
                        map_fd_local(out_fd, eos_sz, PROT_READ | PROT_WRITE, &out_map, &out_map_sz) == 0) {
                        if (eos_sz <= out_map_sz) {
                            dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                            memcpy(out_map, eos_va, eos_sz);
                            dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                            resp->out_bytes_written = eos_sz;
                        }
                        munmap(out_map, out_map_sz);
                    }
                }
            }
        }
        free(dummy_out);
        free(dummy_in);
    }
    return 0;
}
