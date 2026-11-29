/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_hw_dec.c - XRING O1 VC8000D 8K/4K60/P010/AV1/AFBC Hardware Decoder
 *                      with External OH_NativeBuffer DMA-BUF Zero-Copy Pool
 *
 * Task: W44-VPU-V2-IMPL (100% pure offline NO_LOCK)
 *
 * Key V2 invariants (SPEC §3, §5, §6):
 *   1. ZERO Sidecar CPU mmap/memcpy when `ext_pool_mode == 1`: external DMA-BUF
 *      IOVA (`MEMMAP_IOVA flag=2`, `virtual_address = NULL`) is registered directly
 *      into VC8000D `InputQueue` (`SwCheckBufferValid @ 0x5ed70`).
 *   2. 4-step `RESOLUTION_CHANGED` drain order:
 *        Step 1: Drain remaining old-gen `PIC_RDY` frames & mark old gen retiring
 *                (ZERO `MEMUNMAP_IOVA` / `close` in Step 1!).
 *        Step 2: Client renders/releases old frames & calls `OP_UNREG_OUT_POOL`.
 *        Step 3: `dijun_vpu_hw_dec_reset_iq_for_reconfig` runs `VCDecSetInfo` +
 *                `VCDecGetBufferInfo` to synchronously reset `InputQueue`.
 *        Step 4: `dijun_vpu_hw_unreg_out_pool` unmaps IOVAs & closes dup'd fds.
 *   3. Dynamic capabilities: H.264(1/6), HEVC(12/5), VP9(11/4), AV1(17/9),
 *      8K (8192x4320) + internal DPB RFC (`+0x18`), 10-bit MSB P010 (`+0xf8`),
 *      PP0 `HW_AFBC` (`+0x1a0`, `TILED16x16`), and lock-free `NAL_UNSPEC62` RPU
 *      display-order reorder via `rpu_ring[64]`.
 *   4. Strict Anti-Gray Contract: ZERO SW decode `memset(128)` fallback on decode!
 * ============================================================================ */

#define _GNU_SOURCE

#include "dijun_vpu_hw_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>

static int map_codec_to_vcdec(uint32_t codec_type, uint32_t *out_client, uint32_t *out_vc_codec)
{
    switch (codec_type) {
    case DIJUN_VPU_CODEC_AVC:
        *out_client = DIJUN_DWL_CLIENT_TYPE_H264_DEC;
        *out_vc_codec = DIJUN_VCDEC_CODEC_H264;
        return 0;
    case DIJUN_VPU_CODEC_HEVC:
        *out_client = DIJUN_DWL_CLIENT_TYPE_HEVC_DEC;
        *out_vc_codec = DIJUN_VCDEC_CODEC_HEVC;
        return 0;
    case DIJUN_VPU_CODEC_VP9:
        *out_client = DIJUN_DWL_CLIENT_TYPE_VP9_DEC;
        *out_vc_codec = DIJUN_VCDEC_CODEC_VP9;
        return 0;
    case DIJUN_VPU_CODEC_AV1:
        *out_client = DIJUN_DWL_CLIENT_TYPE_AV1_DEC;
        *out_vc_codec = DIJUN_VCDEC_CODEC_AV1;
        return 0;
    default:
        return -ENODEV;
    }
}

static void fill_dwl_param_v2(uint8_t dwl_param[32], uint32_t client_type)
{
    static const char k_vdec_dev_name[] = "/dev/xring_vdec";
    const char *dev_ptr = k_vdec_dev_name;
    memset(dwl_param, 0, 32u);
    memcpy(dwl_param + 0x00u, &client_type, 4u);
    memcpy(dwl_param + 0x08u, &dev_ptr, sizeof(dev_ptr));
}

static void apply_ppu0_config_v2(uint8_t *dec_cfg, uint32_t dst_fmt,
                                 uint32_t bit_depth,
                                 uint32_t y_stride_bytes,
                                 uint32_t uv_stride_bytes,
                                 int want_afbc)
{
    uint8_t *set_cfg = dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET;
    uint32_t u_zero = 0u;
    uint32_t u_one = 1u;
    uint32_t u_two = 2u;
    uint32_t align_64b = DIJUN_DEC_ALIGN_64B;
    uint32_t tiled_mode = want_afbc ? DIJUN_PP_TILED_16X16 : DIJUN_PP_TILED_LINEAR;
    uint32_t cr_first = (dst_fmt == DIJUN_VPU_FMT_NV21 || dst_fmt == DIJUN_VPU_FMT_P010_VU) ? 1u : 0u;
    uint32_t out_p010 = dijun_vpu_fmt_is_p010(dst_fmt) ? 1u : 0u;
    uint32_t cut_8bits = (!out_p010 && bit_depth == 10u) ? 1u : 0u;
    uint32_t pp_comp = want_afbc ? 1u : 0u;
    uint8_t  fmt_tag = 0xffu;

    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_EN, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_TILED, &tiled_mode, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CR1ST, &cr_first, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_PLANAR, &u_zero, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_ALIGN, &align_64b, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, &y_stride_bytes, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, &uv_stride_bytes, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_OUT_P010, &out_p010, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CUT_8BITS, &cut_8bits, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_VRANGE, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_FILTER, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_FXPARM, &u_two, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_FYPARM, &u_two, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_COMP, &pp_comp, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CHROMA, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_ALPHA, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_ALIGN, &align_64b, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_EN_FLAG, &u_zero, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_DIS_SLICE, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_FMT_TAG, &fmt_tag, 1u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_CHROMA_FMT, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_SEP_PP, &u_one, 4u);
}

static void fill_vcdec_init_and_pp_cfg(uint8_t *dec_cfg, const struct dijun_vpu_hw_ops *hw,
                                       void *dwl, uint32_t client_type, uint32_t vc_codec,
                                       int enable_rfc_dpb, uint32_t dst_fmt, uint32_t bit_depth,
                                       uint32_t y_stride_b, uint32_t uv_stride_b, int want_afbc)
{
    memset(dec_cfg, 0, DIJUN_VCDEC_CFG_ALLOC_BYTES);
    uint32_t u_zero = 0u;
    uint32_t u_one = 1u;
    uint32_t ec_mode = 0u;
    uint32_t ec_ratio = 10u;
    uint32_t rfc = enable_rfc_dpb ? 1u : 0u;
    uint32_t init_flags = 0x20000u;

    memcpy(dec_cfg + 0x00u, &dwl, sizeof(dwl));
    memcpy(dec_cfg + 0x08u, &vc_codec, 4u);
    memcpy(dec_cfg + 0x0cu, &u_zero, 4u);
    memcpy(dec_cfg + 0x10u, &ec_mode, 4u);
    memcpy(dec_cfg + 0x14u, &ec_ratio, 4u);
    memcpy(dec_cfg + DIJUN_VCDEC_INIT_OFF_COMPRESSOR, &rfc, 4u);
    memcpy(dec_cfg + 0x1cu, &u_zero, 4u);
    memcpy(dec_cfg + 0x24u, &u_zero, 4u);
    memcpy(dec_cfg + 0x28u, &u_zero, 4u);
    memcpy(dec_cfg + 0xbcu, &u_one, 4u);
    memcpy(dec_cfg + 0xc4u, &init_flags, 4u);
    if (hw && hw->dwl_get_hw_features) {
        const void *hw_feat = NULL;
        (void)hw->dwl_get_hw_features(dwl, client_type, &hw_feat);
        memcpy(dec_cfg + 0x1020u, &hw_feat, sizeof(hw_feat));
    }

    apply_ppu0_config_v2(dec_cfg, dst_fmt, bit_depth, y_stride_b, uv_stride_b, want_afbc);
}

static void dec_smoke_emit(dijun_vpu_log_fn log_fn, const char *step, int32_t ret,
                           const void *dwl, const void *dec_inst)
{
    if (!log_fn || !step) return;
    char line[256];
    snprintf(line, sizeof(line),
             "dec_smoke: step=%s ret=%d dwl=%p dec_inst=%p",
             step, (int)ret, dwl, dec_inst);
    log_fn(line);
}

int dijun_vpu_hw_dec_smoke_once_diag(const struct dijun_vpu_hw_ops *hw, dijun_vpu_log_fn log_fn)
{
    if (!hw || !hw->dwl_init || !hw->dwl_release ||
        !hw->vcdec_init || !hw->vcdec_release ||
        !hw->vcdec_decode || !hw->vcdec_next_picture) {
        dec_smoke_emit(log_fn, "missing_syms", -ENOENT, NULL, NULL);
        return 0;
    }
    uint8_t dwl_param[32];
    fill_dwl_param_v2(dwl_param, DIJUN_DWL_CLIENT_TYPE_H264_DEC);
    void *dwl = hw->dwl_init(dwl_param);
    if (!dwl) {
        dec_smoke_emit(log_fn, "dwl_init", -EIO, NULL, NULL);
        return 0;
    }

    int ok = 0;
    uint8_t *dec_cfg = (uint8_t *)calloc(1u, DIJUN_VCDEC_CFG_ALLOC_BYTES);
    if (!dec_cfg) {
        dec_smoke_emit(log_fn, "alloc_cfg", -ENOMEM, dwl, NULL);
    } else {
        fill_vcdec_init_and_pp_cfg(dec_cfg, hw, dwl, DIJUN_DWL_CLIENT_TYPE_H264_DEC,
                                   DIJUN_VCDEC_CODEC_H264, 0, DIJUN_VPU_FMT_NV12,
                                   8u, 320u, 320u, 0);
        void *dec_inst = NULL;
        int32_t iret = hw->vcdec_init(&dec_inst, dec_cfg);
        if (iret == 0 && dec_inst != NULL) {
            ok = 1;
            dec_smoke_emit(log_fn, "ok", iret, dwl, dec_inst);
            hw->vcdec_release(dec_inst);
        } else {
            dec_smoke_emit(log_fn, "vcdec_init", iret, dwl, dec_inst);
        }
        free(dec_cfg);
    }
    (void)hw->dwl_release(dwl);
    return ok;
}

int dijun_vpu_hw_dec_smoke_once(const struct dijun_vpu_hw_ops *hw)
{
    return dijun_vpu_hw_dec_smoke_once_diag(hw, NULL);
}

static void free_internal_dpb_pool(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess)
{
    if (!ctx || !sess) return;
    if (sess->hw_dwl_inst && ctx->hw_ops.dwl_free_linear) {
        for (uint32_t i = 0u; i < DIJUN_VPU_HW_MAX_DPB_BUFS; i++) {
            if (sess->hw_dec_dpb[i].virtual_address) {
                ctx->hw_ops.dwl_free_linear(sess->hw_dwl_inst, &sess->hw_dec_dpb[i]);
            }
            memset(&sess->hw_dec_dpb[i], 0, sizeof(sess->hw_dec_dpb[i]));
        }
    }
    sess->hw_dec_dpb_cnt = 0u;
    sess->hw_dec_dpb_buf_sz = 0u;
}

int dijun_vpu_hw_dec_init_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess)
{
    if (!ctx || !sess || !ctx->hw_vdec_usable ||
        !ctx->hw_ops.dwl_init || !ctx->hw_ops.vcdec_init) {
        return -ENODEV;
    }

    uint32_t dwl_client = 0u, vc_codec = 0u;
    if (map_codec_to_vcdec(sess->codec_type, &dwl_client, &vc_codec) != 0) {
        return -ENODEV;
    }
    if (sess->codec_type == DIJUN_VPU_CODEC_AV1 &&
        (ctx->cached_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_AV1) == 0u) {
        return -ENODEV;
    }

    uint8_t *dec_cfg = (uint8_t *)calloc(1u, DIJUN_VCDEC_CFG_ALLOC_BYTES);
    if (!dec_cfg) return -ENOMEM;

    int enable_rfc = ((sess->width >= 3840u || sess->height >= 2160u) &&
                      (ctx->cached_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_RFC) != 0u) ? 1 : 0;

    uint8_t dwl_param[32];
    fill_dwl_param_v2(dwl_param, dwl_client);

    /* Level 3a: Hold vdec_lifecycle_mu ONLY around DWLInit + VCDecInit */
    pthread_mutex_lock(&ctx->vdec_lifecycle_mu);
    void *dwl = ctx->hw_ops.dwl_init(dwl_param);
    void *dec_inst = NULL;
    if (dwl) {
        fill_vcdec_init_and_pp_cfg(dec_cfg, &ctx->hw_ops, dwl, dwl_client, vc_codec,
                                   enable_rfc, sess->color_format, sess->bit_depth,
                                   sess->stride_bytes, sess->stride_bytes,
                                   sess->ext_afbc_active);
        if (ctx->hw_ops.vcdec_init(&dec_inst, dec_cfg) != 0 || !dec_inst) {
            dec_inst = NULL;
            (void)ctx->hw_ops.dwl_release(dwl);
            dwl = NULL;
        }
    }
    pthread_mutex_unlock(&ctx->vdec_lifecycle_mu);

    if (!dwl || !dec_inst) {
        free(dec_cfg);
        return -ENODEV;
    }

    uint32_t bs_alloc = dijun_vpu_dec_in_buf_bytes(sess->width, sess->height);
    if (bs_alloc < DIJUN_VPU_MAX_PKT_BYTES_V2) bs_alloc = DIJUN_VPU_MAX_PKT_BYTES_V2;
    int strm_ok = 1;
    if (ctx->hw_ops.dwl_malloc_linear) {
        memset(&sess->hw_dec_strm_mem, 0, sizeof(sess->hw_dec_strm_mem));
        sess->hw_dec_strm_mem.mem_type = DIJUN_DWL_MEM_TYPE_VPU_CPU;
        if (ctx->hw_ops.dwl_malloc_linear(dwl, bs_alloc, &sess->hw_dec_strm_mem) != 0) {
            strm_ok = 0;
        }
    }

    if (!strm_ok) {
        pthread_mutex_lock(&ctx->vdec_lifecycle_mu);
        ctx->hw_ops.vcdec_release(dec_inst);
        (void)ctx->hw_ops.dwl_release(dwl);
        pthread_mutex_unlock(&ctx->vdec_lifecycle_mu);
        free(dec_cfg);
        return -ENOMEM;
    }

    sess->hw_dwl_inst = dwl;
    sess->hw_dec_inst = dec_inst;
    sess->hw_dec_cfg = dec_cfg;
    sess->hw_dec_client_type = dwl_client;
    sess->hw_dec_vc_codec = vc_codec;
    sess->hw_dec_min_bufs = 8u;
    sess->hw_dec_hdrs_ready = 0;
    sess->dec_engine = DIJUN_DEC_ENGINE_HW_VC8000D;
    return 0;
}

void dijun_vpu_hw_dec_release_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess)
{
    if (!ctx || !sess) return;
    if (sess->hw_dec_inst && ctx->hw_ops.vcdec_abort && ctx->hw_ops.vcdec_abort_after) {
        (void)ctx->hw_ops.vcdec_abort(sess->hw_dec_inst);
        (void)ctx->hw_ops.vcdec_abort_after(sess->hw_dec_inst);
    }
    if (sess->hw_dec_inst && ctx->hw_ops.vcdec_release) {
        pthread_mutex_lock(&ctx->vdec_lifecycle_mu);
        ctx->hw_ops.vcdec_release(sess->hw_dec_inst);
        pthread_mutex_unlock(&ctx->vdec_lifecycle_mu);
    }
    if (sess->hw_dwl_inst && ctx->hw_ops.dwl_free_linear) {
        if (sess->hw_dec_strm_mem.virtual_address) {
            ctx->hw_ops.dwl_free_linear(sess->hw_dwl_inst, &sess->hw_dec_strm_mem);
        }
    }
    free_internal_dpb_pool(ctx, sess);
    if (sess->hw_dwl_inst && ctx->hw_ops.dwl_release) {
        pthread_mutex_lock(&ctx->vdec_lifecycle_mu);
        (void)ctx->hw_ops.dwl_release(sess->hw_dwl_inst);
        pthread_mutex_unlock(&ctx->vdec_lifecycle_mu);
    }
    free(sess->hw_dec_cfg);
    sess->hw_dec_cfg = NULL;
    sess->hw_dec_inst = NULL;
    sess->hw_dwl_inst = NULL;
    sess->hw_dec_info_set = 0;
    sess->hw_dec_hdrs_ready = 0;
    sess->hw_dec_eos_sent = 0;
    sess->hw_dec_in_flight = 0u;
    memset(&sess->hw_dec_strm_mem, 0, sizeof(sess->hw_dec_strm_mem));
}

/* SPEC §3.3.(2) Step 3b: Synchronously reset VC8000D InputQueue BEFORE Step 4 MEMUNMAP_IOVA */
int dijun_vpu_hw_dec_reset_iq_for_reconfig(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return -EINVAL;
    if (!sess->hw_dec_inst || !sess->hw_dec_cfg) return 0;

    uint32_t nw = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width;
    uint32_t nh = sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height;
    uint32_t fmt = sess->ext_pool_mode ? sess->ext_color_format : sess->color_format;
    uint32_t sb = dijun_vpu_aligned_stride_bytes(nw, fmt);
    if (sess->ext_pool_mode && sess->ext_stride_bytes >= nw * ((fmt == DIJUN_VPU_FMT_P010) ? 2u : 1u) &&
        sess->width == nw && sess->height == nh) {
        sb = sess->ext_stride_bytes;
    }
    uint32_t csb = (sess->ext_pool_mode && sess->ext_chroma_stride >= sb) ? sess->ext_chroma_stride : sb;
    int afbc = sess->ext_afbc_active;
    if (afbc && ((nw & 7u) != 0u || (nh & 7u) != 0u || nw > 8192u || nh > 8192u)) {
        afbc = 0;
        sess->ext_afbc_active = 0;
    }

    if (!sess->hw_dec_hdrs_ready) {
        if (sess->hw_dec_info_set &&
            sess->ctx->hw_ops.vcdec_abort && sess->ctx->hw_ops.vcdec_abort_after) {
            (void)sess->ctx->hw_ops.vcdec_abort(sess->hw_dec_inst);
            (void)sess->ctx->hw_ops.vcdec_abort_after(sess->hw_dec_inst);
            sess->hw_dec_info_set = 0;
        }
        sess->stride_bytes = sb;
        sess->slice_height = (nh + 15u) & ~15u;
        return 0;
    }

    apply_ppu0_config_v2(sess->hw_dec_cfg, fmt, sess->bit_depth, sb, csb, afbc);

    if (sess->ctx->hw_ops.vcdec_set_info) {
        int32_t sret = sess->ctx->hw_ops.vcdec_set_info(
            sess->hw_dec_inst, sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET);
        if (sret != 0) return -EIO;
        sess->hw_dec_info_set = 1;
    }
    if (sess->ctx->hw_ops.vcdec_get_buf_info) {
        uint8_t *buf_inf = (uint8_t *)calloc(1u, DIJUN_VCDEC_BUF_INFO_BYTES);
        if (!buf_inf) return -ENOMEM;
        /* VCDecGetBufferInfo triggers InputQueueReset inside libvpudec.so (writes 0x3f0 B)! */
        (void)sess->ctx->hw_ops.vcdec_get_buf_info(sess->hw_dec_inst, buf_inf);
        uint32_t bnum = 0u;
        memcpy(&bnum, buf_inf + 0x08u, 4u);
        if (bnum > 0u && bnum <= DIJUN_VPU_MAX_EXT_OUT_BUFS) {
            sess->hw_dec_min_bufs = bnum;
        }
        free(buf_inf);
    }
    sess->stride_bytes = sb;
    sess->slice_height = (nh + 15u) & ~15u;
    return 0;
}

void dijun_vpu_hw_dec_flush(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return;
    dijun_vpu_sw_dec_ctx_reset(&sess->sw_dec);
    sess->frame_index = 0u;
    sess->hdr_sent_to_hw = 0;
    sess->hw_dec_eos_sent = 0;
    sess->hw_dec_in_flight = 0u;
    sess->has_eos_peek_pic = 0;
    sess->hw_dec_info_set = 0;
    sess->hw_dec_hdrs_ready = 0;
    sess->pending_res_reconfig = 0;
    free(sess->res_chg_pkt);
    sess->res_chg_pkt = NULL;
    sess->res_chg_pkt_len = 0u;
    dijun_vpu_pts_rpu_clear(sess);
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state == EXT_BUF_IN_DECODER) {
            sl->state = EXT_BUF_REGISTERED;
            sl->consumed_called = 0;
        } else if (sl->state == EXT_BUF_OWNED_BY_CLIENT || sl->state == EXT_BUF_RETIRING) {
            sl->consumed_called = 1;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
    if (sess->hw_dec_inst) {
        dijun_vpu_hw_dec_release_session(sess->ctx, sess);
        int init_rc = dijun_vpu_hw_dec_init_session(sess->ctx, sess);
        if (init_rc != 0) {
            dijun_vpu_hw_logf(sess->ctx, "dec_flush reinit failed rc=%d sid=%u codec=%u",
                              init_rc, sess->session_id, sess->codec_type);
        }
    }
}

static int map_fd_local(int fd, size_t min_len, int prot, void **out_ptr, size_t *out_map_len)
{
    if (fd < 0 || !out_ptr || !out_map_len) return -EINVAL;
    struct stat sb;
    if (fstat(fd, &sb) != 0) return -errno;
    size_t sz = (sb.st_size > 0) ? (size_t)sb.st_size : min_len;
    if (sz < min_len || sz == 0u || sz > (128u * 1024u * 1024u)) return -EINVAL;
    void *p = mmap(NULL, sz, prot, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) return -errno;
    *out_ptr = p;
    *out_map_len = sz;
    return 0;
}

static void cache_hdr_params(struct dijun_vpu_hw_session *sess, const uint8_t *data, size_t len)
{
    if (!sess || !data || len == 0u || len > sizeof(sess->hdr_cache)) return;
    if (sess->hdr_sent_to_hw || sess->hdr_cache_len + len > sizeof(sess->hdr_cache)) {
        memcpy(sess->hdr_cache, data, len);
        sess->hdr_cache_len = len;
        sess->hdr_sent_to_hw = 0;
        return;
    }
    if (sess->hdr_cache_len == len && memcmp(sess->hdr_cache, data, len) == 0) {
        return;
    }
    memcpy(sess->hdr_cache + sess->hdr_cache_len, data, len);
    sess->hdr_cache_len += len;
}

/* W48-P2: Extract parameter-set NALs / AV1 OBU_SEQUENCE_HEADER from combined
 * param+VCL AUs so runtime fallback on a later VCL-only frame still has hdr_cache. */
static void maybe_cache_param_prefix(struct dijun_vpu_hw_session *sess,
                                     const uint8_t *bs, size_t n)
{
    if (!sess || !bs || n < 4u) return;
    uint8_t tmp[sizeof(sess->hdr_cache)];
    size_t out_n = 0u;

    if (sess->codec_type == DIJUN_VPU_CODEC_AV1) {
        size_t pos = 0u;
        while (pos < n) {
            uint8_t hdr = bs[pos];
            if ((hdr & 0x80u) != 0u) break;
            uint32_t obu_type = (hdr >> 3) & 0x0fu;
            uint32_t has_ext = (hdr >> 2) & 0x01u;
            uint32_t has_sz = (hdr >> 1) & 0x01u;
            size_t hlen = 1u + (has_ext ? 1u : 0u);
            if (pos + hlen > n) break;
            uint64_t obu_sz = (uint64_t)(n - (pos + hlen));
            if (has_sz) {
                uint64_t val = 0u;
                size_t lb = 0u;
                int ok = 0;
                size_t avail = n - (pos + hlen);
                size_t max_b = (avail < 8u) ? avail : 8u;
                for (size_t k = 0u; k < max_b; k++) {
                    uint8_t b = bs[pos + hlen + k];
                    val |= ((uint64_t)(b & 0x7fu)) << (k * 7u);
                    if ((b & 0x80u) == 0u) { lb = k + 1u; ok = 1; break; }
                }
                if (!ok) break;
                obu_sz = val;
                hlen += lb;
            }
            if (obu_sz > (uint64_t)(n - (pos + hlen))) break;
            size_t ulen = hlen + (size_t)obu_sz;
            if (obu_type == 1u && out_n + ulen <= sizeof(tmp)) {
                memcpy(tmp + out_n, bs + pos, ulen);
                out_n += ulen;
            }
            pos += ulen;
            if (!has_sz) break;
        }
    } else if (sess->codec_type == DIJUN_VPU_CODEC_AVC ||
               sess->codec_type == DIJUN_VPU_CODEC_HEVC) {
        size_t i = 0u;
        while (i + 3u < n) {
            if (!(bs[i] == 0x00u && bs[i + 1u] == 0x00u &&
                  (bs[i + 2u] == 0x01u ||
                   (i + 4u < n && bs[i + 2u] == 0x00u && bs[i + 3u] == 0x01u)))) {
                i++;
                continue;
            }
            size_t sc = (bs[i + 2u] == 0x01u) ? 3u : 4u;
            size_t ns = i + sc;
            size_t nend = ns;
            while (nend + 3u < n) {
                if (bs[nend] == 0x00u && bs[nend + 1u] == 0x00u &&
                    (bs[nend + 2u] == 0x01u ||
                     (nend + 4u < n && bs[nend + 2u] == 0x00u && bs[nend + 3u] == 0x01u))) {
                    break;
                }
                nend++;
            }
            if (nend + 3u >= n) nend = n;
            if (ns < nend) {
                int is_param = 0;
                if (sess->codec_type == DIJUN_VPU_CODEC_AVC) {
                    uint8_t nt = bs[ns] & 0x1fu;
                    is_param = (nt == 7u || nt == 8u);
                } else {
                    uint8_t nt = (bs[ns] >> 1) & 0x3fu;
                    is_param = (nt == 32u || nt == 33u || nt == 34u);
                }
                if (is_param) {
                    size_t ulen = nend - i;
                    if (out_n + ulen <= sizeof(tmp)) {
                        memcpy(tmp + out_n, bs + i, ulen);
                        out_n += ulen;
                    }
                }
            }
            i = nend;
        }
    }

    if (out_n > 0u && out_n <= sizeof(sess->hdr_cache)) {
        memcpy(sess->hdr_cache, tmp, out_n);
        sess->hdr_cache_len = out_n;
    }
}

static int supply_internal_dpb_buffers(struct dijun_vpu_hw_session *sess,
                                       uint8_t *buf_inf, size_t fallback_sz)
{
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    if (!ctx || !sess->hw_dec_inst || !sess->hw_dwl_inst ||
        !ctx->hw_ops.dwl_malloc_linear || !ctx->hw_ops.vcdec_add_buffer) {
        return 0;
    }
    uint64_t next_sz = 0u;
    uint32_t buf_num = 0u;
    uint32_t buf_added = 0u;
    if (ctx->hw_ops.vcdec_get_buf_info && buf_inf) {
        memset(buf_inf, 0, DIJUN_VCDEC_BUF_INFO_BYTES);
        (void)ctx->hw_ops.vcdec_get_buf_info(sess->hw_dec_inst, buf_inf);
        memcpy(&next_sz, buf_inf + 0x00u, 8u);
        memcpy(&buf_num, buf_inf + 0x08u, 4u);
        memcpy(&buf_added, buf_inf + 0x0cu, 4u);
    }
    size_t alloc_sz = (next_sz >= 4096u && next_sz <= (128u * 1024u * 1024u))
                          ? (size_t)next_sz
                          : fallback_sz;
    if (alloc_sz < fallback_sz) alloc_sz = fallback_sz;
    alloc_sz += 65536u;
    if (alloc_sz < (512u * 1024u)) alloc_sz = 512u * 1024u;
    if (alloc_sz > (128u * 1024u * 1024u)) alloc_sz = 128u * 1024u * 1024u;
    alloc_sz = (alloc_sz + 4095u) & ~4095u;

    uint32_t target = (buf_num > 0u) ? buf_num : (sess->hw_dec_dpb_cnt + 1u);
    if (buf_added > 0u && buf_num > 0u && buf_num <= DIJUN_VPU_HW_MAX_DPB_BUFS) {
        if (sess->hw_dec_dpb_cnt >= buf_num) target = sess->hw_dec_dpb_cnt + 1u;
    }
    if (target > DIJUN_VPU_HW_MAX_DPB_BUFS) target = DIJUN_VPU_HW_MAX_DPB_BUFS;

    int added_now = 0;
    while (sess->hw_dec_dpb_cnt < target && sess->hw_dec_dpb_cnt < DIJUN_VPU_HW_MAX_DPB_BUFS) {
        uint32_t idx = sess->hw_dec_dpb_cnt;
        memset(&sess->hw_dec_dpb[idx], 0, sizeof(sess->hw_dec_dpb[idx]));
        sess->hw_dec_dpb[idx].mem_type = DIJUN_DWL_MEM_TYPE_DPB;
        int32_t mret = ctx->hw_ops.dwl_malloc_linear(sess->hw_dwl_inst, (uint32_t)alloc_sz,
                                                     &sess->hw_dec_dpb[idx]);
        if (mret != 0 ||
            !sess->hw_dec_dpb[idx].virtual_address ||
            sess->hw_dec_dpb[idx].bus_address == 0u) {
            memset(&sess->hw_dec_dpb[idx], 0, sizeof(sess->hw_dec_dpb[idx]));
            break;
        }
        sess->hw_dec_dpb[idx].mem_type = DIJUN_DWL_MEM_TYPE_DPB;
        sess->hw_dec_dpb_cnt++;
        sess->hw_dec_dpb_buf_sz = alloc_sz;
        added_now++;

        int32_t aret = ctx->hw_ops.vcdec_add_buffer(sess->hw_dec_inst, &sess->hw_dec_dpb[idx]);
        if (aret == DIJUN_VCDEC_WAITING_FOR_BUFFER && target < DIJUN_VPU_HW_MAX_DPB_BUFS &&
            sess->hw_dec_dpb_cnt >= target) {
            target = sess->hw_dec_dpb_cnt + 1u;
        } else if (aret < 0) {
            break;
        }
    }
    return added_now;
}

static int pack_hw_pic_to_surface(const uint8_t *luma_src, const uint8_t *chroma_src,
                                  uint32_t pw, uint32_t ph,
                                  uint32_t src_y_sb, uint32_t src_uv_sb,
                                  uint32_t crop_x, uint32_t crop_y,
                                  uint32_t crop_w, uint32_t crop_h,
                                  uint32_t req_w, uint32_t req_h,
                                  uint32_t dst_fmt, uint32_t hint_stride_b,
                                  uint8_t *out_map, size_t out_cap,
                                  uint32_t *out_w, uint32_t *out_h,
                                  uint32_t *out_sb, size_t *out_written)
{
    if (!luma_src || !out_map || pw < 16u || ph < 16u) return -EINVAL;
    uint32_t bpp = dijun_vpu_fmt_is_p010(dst_fmt) ? 2u : 1u;
    if (src_y_sb < pw * bpp) src_y_sb = dijun_vpu_aligned_stride_bytes(pw, dst_fmt);
    if (src_uv_sb < pw * bpp) src_uv_sb = src_y_sb;
    if (!chroma_src) chroma_src = luma_src + (size_t)src_y_sb * (size_t)ph;

    uint32_t cx = (crop_x < pw) ? (crop_x & ~1u) : 0u;
    uint32_t cy = (crop_y < ph) ? (crop_y & ~1u) : 0u;
    int has_explicit_crop = (crop_w >= 16u && crop_h >= 16u &&
                             cx + crop_w <= pw && cy + crop_h <= ph &&
                             (crop_w < pw || crop_h < ph || cx > 0u || cy > 0u)) ? 1 : 0;
    uint32_t vis_w = (crop_w >= 16u && cx + crop_w <= pw) ? crop_w : pw;
    uint32_t vis_h = (crop_h >= 16u && cy + crop_h <= ph) ? crop_h : ph;
    /* VPU-BUG-08 FIX: Only trim CTU/MB coded padding (16/64 rows) when the stream did NOT
     * already provide an explicit smaller conformance window, preventing mis-cropping on
     * dynamic resolution transitions or top/left cropped streams. */
    if (!has_explicit_crop) {
        if (req_w >= 16u && vis_w > req_w && (vis_w - req_w) < 64u &&
            (vis_w == ((req_w + 63u) & ~63u) || vis_w == ((req_w + 15u) & ~15u))) {
            vis_w = req_w;
        }
        if (req_h >= 16u && vis_h > req_h && (vis_h - req_h) < 64u &&
            (vis_h == ((req_h + 63u) & ~63u) || vis_h == ((req_h + 15u) & ~15u))) {
            vis_h = req_h;
        }
    }

    uint32_t row_b = vis_w * bpp;
    uint32_t dst_sb = (vis_w == req_w && hint_stride_b >= row_b)
                          ? hint_stride_b
                          : ((row_b + 15u) & ~15u);
    uint32_t uv_h = (vis_h + 1u) / 2u;
    size_t y_dst_sz = (size_t)dst_sb * (size_t)vis_h;
    size_t uv_dst_sz = (size_t)dst_sb * (size_t)uv_h;
    size_t total_dst = y_dst_sz + uv_dst_sz;
    if (total_dst > out_cap) return -ENOSPC;

    if (out_map != luma_src) {
        size_t x_byte_off = (size_t)cx * bpp;
        for (uint32_t y = 0u; y < vis_h; y++) {
            const uint8_t *sy = luma_src + (size_t)(cy + y) * src_y_sb + x_byte_off;
            uint8_t *dy = out_map + (size_t)y * dst_sb;
            memcpy(dy, sy, row_b);
            if (dst_sb > row_b) memset(dy + row_b, 0, dst_sb - row_b);
        }
        uint8_t *dst_uv = out_map + y_dst_sz;
        for (uint32_t y = 0u; y < uv_h; y++) {
            const uint8_t *sr = chroma_src + (size_t)(cy / 2u + y) * src_uv_sb + x_byte_off;
            uint8_t *dr = dst_uv + (size_t)y * dst_sb;
            if (dst_fmt == DIJUN_VPU_FMT_NV21 && bpp == 1u) {
                for (uint32_t x = 0u; x + 1u < row_b; x += 2u) {
                    dr[x] = sr[x + 1u];
                    dr[x + 1u] = sr[x];
                }
            } else {
                memcpy(dr, sr, row_b);
            }
            if (dst_sb > row_b) memset(dr + row_b, 0, dst_sb - row_b);
        }
    }
    *out_w = vis_w;
    *out_h = vis_h;
    if (out_sb) *out_sb = dst_sb;
    *out_written = total_dst;
    return 0;
}

static void parse_dec_pic_fields(const uint8_t *dec_pic,
                                 const struct dijun_vpu_hw_session *sess,
                                 uint32_t req_w, uint32_t req_h,
                                 const void **out_luma_va, uint64_t *out_luma_ba,
                                 const void **out_chroma_va,
                                 uint32_t *out_pw, uint32_t *out_ph,
                                 uint32_t *out_pstride, uint32_t *out_pstride_ch,
                                 uint32_t *out_cx, uint32_t *out_cy,
                                 uint32_t *out_cw, uint32_t *out_ch,
                                 uint32_t *out_pic_id)
{
    uint32_t seq_w = 0u, seq_h = 0u, pw = 0u, ph = 0u;
    memcpy(&seq_w, dec_pic + DIJUN_VCDEC_PIC_OFF_SEQ_W, 4u);
    memcpy(&seq_h, dec_pic + DIJUN_VCDEC_PIC_OFF_SEQ_H, 4u);
    memcpy(out_cx, dec_pic + DIJUN_VCDEC_PIC_OFF_CROP_X, 4u);
    memcpy(out_cw, dec_pic + DIJUN_VCDEC_PIC_OFF_CROP_W, 4u);
    memcpy(out_cy, dec_pic + DIJUN_VCDEC_PIC_OFF_CROP_Y, 4u);
    memcpy(out_ch, dec_pic + DIJUN_VCDEC_PIC_OFF_CROP_H, 4u);
    memcpy(out_luma_va, dec_pic + DIJUN_VCDEC_PIC_OFF_LUMA_VA, sizeof(void *));
    memcpy(out_luma_ba, dec_pic + DIJUN_VCDEC_PIC_OFF_LUMA_BA, 8u);
    memcpy(out_chroma_va, dec_pic + DIJUN_VCDEC_PIC_OFF_CHROMA_VA, sizeof(void *));
    memcpy(out_pic_id, dec_pic + DIJUN_VCDEC_PIC_OFF_PIC_ID, 4u);
    memcpy(&pw, dec_pic + DIJUN_VCDEC_PIC_OFF_WIDTH, 4u);
    memcpy(&ph, dec_pic + DIJUN_VCDEC_PIC_OFF_HEIGHT, 4u);
    memcpy(out_pstride, dec_pic + DIJUN_VCDEC_PIC_OFF_STRIDE, 4u);
    memcpy(out_pstride_ch, dec_pic + DIJUN_VCDEC_PIC_OFF_STRIDE_CH, 4u);

    if (pw < 16u || pw > 8192u) pw = (seq_w >= 16u && seq_w <= 8192u) ? seq_w : (req_w ? req_w : sess->width);
    if (ph < 16u || ph > 8192u) ph = (seq_h >= 16u && seq_h <= 8192u) ? seq_h : (req_h ? req_h : sess->height);
    *out_pw = pw;
    *out_ph = ph;
}

static uint32_t build_dec_hdr_wire_flags(const struct dijun_vpu_hw_session *sess)
{
    uint32_t flg = 0u;
    if (sess->dec_vui_present) {
        if (sess->dec_vui_primaries == 9u) flg |= DIJUN_VPU_FLAG_BT2020;
        if (sess->dec_vui_transfer == 18u) flg |= DIJUN_VPU_FLAG_HDR_HLG;
        else if (sess->dec_vui_transfer == 16u) flg |= DIJUN_VPU_FLAG_HDR_PQ;
        if (sess->dec_vui_full_range) flg |= DIJUN_VPU_FLAG_FULL_RANGE;
    }
    if (sess->dec_hdr_type == 2u) flg |= DIJUN_VPU_FLAG_HDR_VIVID;
    else if (sess->dec_hdr_type == 1u) flg |= DIJUN_VPU_FLAG_HDR10_STATIC;
    return flg;
}

static void attach_cuva_if_no_rpu(struct dijun_vpu_hw_session *sess,
                                  uint32_t rpu_n,
                                  struct dijun_vpu_process_resp_v2 *resp)
{
    if (rpu_n == 0u && sess->dec_hdr_type == 2u && sess->last_cuva_len > 0u) {
        uint32_t cpy = (sess->last_cuva_len <= sizeof(sess->last_out_rpu))
                           ? sess->last_cuva_len
                           : (uint32_t)sizeof(sess->last_out_rpu);
        memcpy(sess->last_out_rpu, sess->last_cuva_data, cpy);
        sess->last_out_rpu_len = cpy;
        resp->rpu_len = cpy;
    }
}

static void dmta_dec_upsert_entry(uint8_t *pg, uint32_t key, const void *val, uint16_t len)
{
    if (!pg || !val || len == 0u || len > 2048u) return;
    uint32_t cnt = 0u, used = 0u;
    memcpy(&cnt, pg + 16u, 4u);
    memcpy(&used, pg + 20u, 4u);
    if (cnt > 32u) {
        cnt = 0u;
        used = 0u;
    }

    struct dmta_ent_raw {
        uint32_t key;
        uint16_t offset;
        uint16_t length;
        uint32_t flags;
    };
    struct dmta_ent_raw *ents = (struct dmta_ent_raw *)(void *)(pg + 32u);
    uint8_t *arena = pg + 32u + 32u * 12u;

    for (uint32_t i = 0u; i < cnt; i++) {
        if (ents[i].key == key && ents[i].flags == 1u &&
            ents[i].length == len && (uint32_t)ents[i].offset + len <= 3680u) {
            memcpy(arena + ents[i].offset, val, len);
            return;
        }
    }
    uint32_t aligned_used = (used + 3u) & ~3u;
    if (cnt >= 32u || aligned_used + len > 3680u) return;
    memcpy(arena + aligned_used, val, len);
    ents[cnt].key = key;
    ents[cnt].offset = (uint16_t)aligned_used;
    ents[cnt].length = len;
    ents[cnt].flags = 1u;
    cnt++;
    used = aligned_used + len;
    memcpy(pg + 16u, &cnt, 4u);
    memcpy(pg + 20u, &used, 4u);
}

static void write_dec_dmta_v4_page(const struct dijun_vpu_hw_session *sess,
                                   uint32_t out_fmt,
                                   uint8_t *pg,
                                   uint32_t crop_x, uint32_t crop_y,
                                   uint32_t crop_w, uint32_t crop_h)
{
    if (!sess || !pg) return;
    int is_p010 = dijun_vpu_fmt_is_p010(out_fmt) ? 1 : 0;
    uint32_t cur_magic = __atomic_load_n((const uint32_t *)(const void *)(pg + 0u), __ATOMIC_ACQUIRE);
    if (!sess->dec_vui_present && sess->dec_hdr_type == 0u && !is_p010 &&
        cur_magic != 0x444D5441u) {
        return;
    }

    uint32_t cur_ver = __atomic_load_n((const uint32_t *)(const void *)(pg + 4u), __ATOMIC_ACQUIRE);
    uint32_t cur_seq = 0u;
    if (cur_magic != 0x444D5441u || cur_ver != 4u) {
        memset(pg, 0, 4096u);
        uint32_t v4 = 4u, r0 = 1u;
        memcpy(pg + 4u, &v4, 4u);
        memcpy(pg + 24u, &r0, 4u);
    } else {
        cur_seq = __atomic_load_n((const uint32_t *)(const void *)(pg + 12u), __ATOMIC_ACQUIRE);
    }

    uint32_t seq_odd = (cur_seq & ~1u) + 1u;
    uint32_t seq_even = seq_odd + 1u;
    __atomic_store_n((uint32_t *)(void *)(pg + 8u), 1u, __ATOMIC_RELEASE);
    __atomic_store_n((uint32_t *)(void *)(pg + 12u), seq_odd, __ATOMIC_RELEASE);

    uint32_t prim = is_p010 ? 4u : 1u;
    uint32_t trans = is_p010 ? 5u : 1u;
    uint32_t mat = is_p010 ? 4u : 1u;
    uint32_t rng = 2u;
    if (sess->dec_vui_present) {
        if (sess->dec_vui_primaries == 9u) prim = 4u;
        else if (sess->dec_vui_primaries == 1u) prim = 1u;
        else if (sess->dec_vui_primaries == 5u) prim = 2u;
        else if (sess->dec_vui_primaries == 6u || sess->dec_vui_primaries == 7u) prim = 3u;
        else if (sess->dec_vui_primaries == 12u) prim = 6u;

        if (sess->dec_vui_transfer == 18u) trans = 5u;
        else if (sess->dec_vui_transfer == 16u) trans = 4u;
        else if (sess->dec_vui_transfer == 13u) trans = 2u;
        else if (sess->dec_vui_transfer == 1u || sess->dec_vui_transfer == 6u ||
                 sess->dec_vui_transfer == 14u || sess->dec_vui_transfer == 15u) trans = 1u;

        if (sess->dec_vui_matrix == 9u || sess->dec_vui_matrix == 10u) mat = 4u;
        else if (sess->dec_vui_matrix == 1u) mat = 1u;
        else if (sess->dec_vui_matrix == 5u) mat = 2u;
        else if (sess->dec_vui_matrix == 6u || sess->dec_vui_matrix == 7u) mat = 3u;

        rng = sess->dec_vui_full_range ? 1u : 2u;
    }

    uint32_t cs_info[4] = { prim, trans, mat, rng };
    uint32_t cs_type = prim | (trans << 8) | (mat << 16) | (rng << 21);
    uint32_t hdr_t = (sess->dec_hdr_type == 2u) ? 2u
                   : (sess->dec_hdr_type == 1u) ? 1u
                   : ((is_p010 && (trans == 4u || trans == 5u)) ? 1u : 0u);

    dmta_dec_upsert_entry(pg, 1u, cs_info, (uint16_t)sizeof(cs_info));
    dmta_dec_upsert_entry(pg, 2u, &cs_type, 4u);
    dmta_dec_upsert_entry(pg, 3u, &hdr_t, 4u);
    if (sess->last_out_rpu_len > 0u && sess->last_out_rpu_len <= 2048u) {
        uint32_t mkey = (hdr_t == 2u) ? 5u : 4u;
        dmta_dec_upsert_entry(pg, mkey, sess->last_out_rpu, (uint16_t)sess->last_out_rpu_len);
    } else if (hdr_t == 2u && sess->last_cuva_len > 0u && sess->last_cuva_len <= 2048u) {
        dmta_dec_upsert_entry(pg, 5u, sess->last_cuva_data, (uint16_t)sess->last_cuva_len);
    }
    if (crop_w >= 16u && crop_h >= 16u) {
        int32_t rect[4] = { (int32_t)crop_x, (int32_t)crop_y, (int32_t)crop_w, (int32_t)crop_h };
        dmta_dec_upsert_entry(pg, 7u, rect, (uint16_t)sizeof(rect));
    }

    __atomic_store_n((uint32_t *)(void *)(pg + 0u), 0x444D5441u, __ATOMIC_RELEASE);
    __atomic_store_n((uint32_t *)(void *)(pg + 12u), seq_even, __ATOMIC_RELEASE);
    __atomic_store_n((uint32_t *)(void *)(pg + 8u), 0u, __ATOMIC_RELEASE);
}

static void write_dec_dmta_v4_tail_map(const struct dijun_vpu_hw_session *sess,
                                       uint32_t out_fmt,
                                       uint8_t *map_base, size_t map_sz,
                                       size_t payload_bytes,
                                       uint32_t crop_x, uint32_t crop_y,
                                       uint32_t crop_w, uint32_t crop_h)
{
    if (!map_base || map_sz < 8192u || (map_sz & 4095u) != 0u) return;
    size_t aligned_payload = (payload_bytes + 4095u) & ~4095u;
    if (aligned_payload < 4096u) aligned_payload = 4096u;
    if (map_sz < aligned_payload + 4096u) return;
    write_dec_dmta_v4_page(sess, out_fmt, map_base + (map_sz - 4096u),
                           crop_x, crop_y, crop_w, crop_h);
}

static void write_dec_dmta_v4_tail_fd(const struct dijun_vpu_hw_session *sess,
                                      uint32_t out_fmt,
                                      int fd, size_t payload_bytes,
                                      uint32_t crop_x, uint32_t crop_y,
                                      uint32_t crop_w, uint32_t crop_h)
{
    if (!sess || fd < 0) return;
    int is_p010 = dijun_vpu_fmt_is_p010(out_fmt) ? 1 : 0;
    if (!sess->dec_vui_present && sess->dec_hdr_type == 0u && !is_p010) return;
    struct stat sb;
    if (fstat(fd, &sb) != 0 || sb.st_size < 8192) return;
    size_t tot_sz = (size_t)sb.st_size;
    if ((tot_sz & 4095u) != 0u) return;
    size_t aligned_payload = (payload_bytes + 4095u) & ~4095u;
    if (aligned_payload < 4096u) aligned_payload = 4096u;
    if (tot_sz < aligned_payload + 4096u) return;
    void *mp = mmap(NULL, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED,
                    fd, (off_t)(tot_sz - 4096u));
    if (mp == MAP_FAILED) return;
    write_dec_dmta_v4_page(sess, out_fmt, (uint8_t *)mp, crop_x, crop_y, crop_w, crop_h);
    munmap(mp, 4096u);
}

static void maybe_peek_next_pic(struct dijun_vpu_hw_session *sess,
                                int is_eos, int multi_subframe,
                                struct dijun_vpu_process_resp_v2 *resp)
{
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    if (sess->pending_res_reconfig == 1) {
        resp->out_flags |= DIJUN_VPU_FLAG_MORE_OUTPUT;
        return;
    }
    if ((is_eos || (multi_subframe && sess->hw_dec_in_flight > 0u)) &&
        !sess->has_eos_peek_pic && ctx && ctx->hw_ops.vcdec_next_picture) {
        memset(sess->eos_peek_pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
        if (ctx->hw_ops.vcdec_next_picture(sess->hw_dec_inst, sess->eos_peek_pic,
                                           is_eos ? 1u : 0u) == DIJUN_VCDEC_PIC_RDY) {
            sess->has_eos_peek_pic = 1;
            resp->out_flags |= DIJUN_VPU_FLAG_MORE_OUTPUT;
            return;
        }
        if (is_eos) {
            sess->hw_dec_in_flight = 0u;
        }
    }
    if (sess->has_eos_peek_pic) {
        resp->out_flags |= DIJUN_VPU_FLAG_MORE_OUTPUT;
    } else if (is_eos) {
        resp->out_flags |= DIJUN_VPU_FLAG_EOS;
    }
}

static int emit_decoded_pic_to_resp(struct dijun_vpu_hw_session *sess,
                                    const uint8_t *dec_pic,
                                    uint32_t req_w, uint32_t req_h,
                                    uint32_t dst_fmt, uint32_t hint_stride_b,
                                    uint8_t *out_map, size_t out_cap, size_t out_map_sz,
                                    int64_t fallback_pts, int is_eos,
                                    int multi_subframe,
                                    struct dijun_vpu_process_resp_v2 *resp)
{
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    const void *luma_va = NULL, *chroma_va = NULL;
    uint64_t luma_ba = 0u;
    uint32_t pw = 0u, ph = 0u, pstride = 0u, pstride_ch = 0u;
    uint32_t cx = 0u, cy = 0u, cw = 0u, ch = 0u, pic_id = 0u;

    parse_dec_pic_fields(dec_pic, sess, req_w, req_h,
                         &luma_va, &luma_ba, &chroma_va,
                         &pw, &ph, &pstride, &pstride_ch,
                         &cx, &cy, &cw, &ch, &pic_id);

    uint32_t vis_w = (cw >= 16u && cx + cw <= pw) ? cw : pw;
    uint32_t vis_h = (ch >= 16u && cy + ch <= ph) ? ch : ph;

    if (sess->ext_pool_mode) {
        struct dijun_ext_out_slot *sl = dijun_vpu_hw_mem_claim_decoded_slot(sess, luma_ba);
        if (!sl) {
            if (ctx->hw_ops.vcdec_pic_consumed) {
                (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
            }
            return -ENOENT;
        }
        pthread_mutex_lock(&sess->buf_mu);
        memcpy(sl->saved_dec_pic, dec_pic, DIJUN_VCDEC_PIC_PPU_SIZE);
        uint32_t out_gen = sl->pool_gen;
        uint32_t out_bid = sl->buf_id;
        uint32_t out_sz = sl->size;
        uint32_t out_sb = pstride ? pstride : sl->stride_bytes;
        uint32_t out_sh = sl->slice_height;
        uint32_t out_cf = sl->color_format;
        int slot_dup_fd = (sl->local_fd >= 0) ? fcntl(sl->local_fd, F_DUPFD_CLOEXEC, 0) : -1;
        pthread_mutex_unlock(&sess->buf_mu);

        if (sess->hw_dec_in_flight > 0u) sess->hw_dec_in_flight--;
        resp->timestamp_us = dijun_vpu_pts_ring_take(sess, pic_id, fallback_pts);
        uint32_t rpu_n = dijun_vpu_rpu_ring_take(sess, pic_id, sess->last_out_rpu, sizeof(sess->last_out_rpu));
        sess->last_out_rpu_len = rpu_n;
        resp->rpu_len = rpu_n;
        attach_cuva_if_no_rpu(sess, rpu_n, resp);

        uint32_t eff_cx = (cx < pw) ? (cx & ~1u) : 0u;
        uint32_t eff_cy = (cy < ph) ? (cy & ~1u) : 0u;
        int has_exp_crop = (cw >= 16u && ch >= 16u && eff_cx + cw <= pw && eff_cy + ch <= ph &&
                            (cw < pw || ch < ph || eff_cx > 0u || eff_cy > 0u)) ? 1 : 0;
        if (!has_exp_crop) {
            if (req_w >= 16u && vis_w > req_w && (vis_w - req_w) < 64u &&
                (vis_w == ((req_w + 63u) & ~63u) || vis_w == ((req_w + 15u) & ~15u))) {
                vis_w = req_w;
            }
            if (req_h >= 16u && vis_h > req_h && (vis_h - req_h) < 64u &&
                (vis_h == ((req_h + 63u) & ~63u) || vis_h == ((req_h + 15u) & ~15u))) {
                vis_h = req_h;
            }
        }
        if (slot_dup_fd >= 0) {
            size_t slot_pay = (size_t)out_sb * (size_t)(out_sh ? out_sh : ph) * 3u / 2u;
            if (slot_pay > out_sz) slot_pay = out_sz;
            write_dec_dmta_v4_tail_fd(sess, out_cf, slot_dup_fd, slot_pay,
                                      eff_cx, eff_cy, vis_w, vis_h);
            close(slot_dup_fd);
        }

        resp->out_pool_gen = out_gen;
        resp->out_buf_id = out_bid;
        resp->out_bytes_written = out_sz;
        resp->out_width = vis_w;
        resp->out_height = vis_h;
        resp->out_stride_bytes = out_sb;
        resp->out_slice_height = out_sh;
        resp->crop_x = eff_cx;
        resp->crop_y = eff_cy;
        resp->crop_w = vis_w;
        resp->crop_h = vis_h;
        resp->out_color_format = out_cf;
        resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
        resp->out_flags |= DIJUN_VPU_FLAG_ZEROCOPY_IOVA |
                           DIJUN_VPU_FLAG_EXT_POOL_MODE |
                           DIJUN_VPU_FLAG_KEYFRAME |
                           build_dec_hdr_wire_flags(sess) |
                           (sess->ext_afbc_active ? DIJUN_VPU_FLAG_AFBC_OUT : 0u) |
                           (rpu_n > 0u ? DIJUN_VPU_FLAG_RPU_ATTACHED : 0u);
        maybe_peek_next_pic(sess, is_eos, multi_subframe, resp);
        __atomic_fetch_add(&ctx->zerocopy_dec_frames, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    /* Internal DWL DPB + stride/crop repack mode */
    if (luma_va) {
        uintptr_t lva = (uintptr_t)luma_va;
        for (uint32_t i = 0u; i < sess->hw_dec_dpb_cnt && i < DIJUN_VPU_HW_MAX_DPB_BUFS; i++) {
            uintptr_t base = (uintptr_t)sess->hw_dec_dpb[i].virtual_address;
            size_t bsz = (size_t)(sess->hw_dec_dpb[i].size ? sess->hw_dec_dpb[i].size : sess->hw_dec_dpb_buf_sz);
            if (base != 0u && bsz > 0u && lva >= base && lva < base + bsz) {
                uintptr_t bend = base + bsz;
                uint32_t bpp = (dst_fmt == DIJUN_VPU_FMT_P010) ? 2u : 1u;
                uint32_t sy_sb = (pstride >= pw * bpp) ? pstride : dijun_vpu_aligned_stride_bytes(pw, dst_fmt);
                uint32_t sc_sb = (pstride_ch >= pw * bpp) ? pstride_ch : sy_sb;
                if (lva + (size_t)sy_sb * (size_t)ph > bend) {
                    if (ctx->hw_ops.vcdec_pic_consumed) {
                        (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
                    }
                    return -EFAULT;
                }
                if (chroma_va) {
                    uintptr_t cva = (uintptr_t)chroma_va;
                    if (cva < base || cva + (size_t)sc_sb * (size_t)((ph + 1u) / 2u) > bend) {
                        if (ctx->hw_ops.vcdec_pic_consumed) {
                            (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
                        }
                        return -EFAULT;
                    }
                }
                break;
            }
        }
    }

    uint32_t out_w = vis_w, out_h = vis_h, out_sb = 0u;
    size_t written = 0u;
    uint32_t out_fmt = dst_fmt;
    uint32_t fb_gen = 0u, fb_bid = 0u;
    int used_fallback_slot = 0;
    int fb_dup_fd = -1;
    int prc = -EINVAL;

    if (!out_map && sess->ext_fallback_active) {
        int fb_fd = -1;
        uint32_t fb_sz = 0u, fb_sb = 0u, fb_cf = dst_fmt;
        int arc = dijun_vpu_hw_mem_acquire_fallback_slot(sess, &fb_fd, &fb_gen, &fb_bid,
                                                        &fb_sz, &fb_sb, &fb_cf);
        if (arc != 0 || fb_fd < 0) {
            if (ctx->hw_ops.vcdec_pic_consumed) {
                (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
            }
            return (arc != 0) ? arc : -ENOSPC;
        }
        void *fb_map = NULL;
        size_t fb_map_sz = 0u;
        int mrc = map_fd_local(fb_fd, fb_sz ? fb_sz : 1u, PROT_READ | PROT_WRITE,
                               &fb_map, &fb_map_sz);
        if (mrc != 0 || !fb_map) {
            close(fb_fd);
            dijun_vpu_hw_mem_release_fallback_slot_on_err(sess, fb_gen, fb_bid);
            if (ctx->hw_ops.vcdec_pic_consumed) {
                (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
            }
            return (mrc != 0) ? mrc : -EIO;
        }
        size_t eff_cap = (fb_sz > 0u && (size_t)fb_sz <= fb_map_sz) ? (size_t)fb_sz : fb_map_sz;
        uint32_t eff_fmt = (fb_cf == DIJUN_VPU_FMT_NV12 || fb_cf == DIJUN_VPU_FMT_NV21 ||
                            fb_cf == DIJUN_VPU_FMT_P010) ? fb_cf : dst_fmt;
        uint32_t eff_hsb = (fb_sb >= 16u) ? fb_sb : hint_stride_b;
        dijun_vpu_dmabuf_sync(fb_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        prc = pack_hw_pic_to_surface((const uint8_t *)luma_va, (const uint8_t *)chroma_va,
                                     pw, ph, pstride, pstride_ch,
                                     cx, cy, cw, ch,
                                     req_w, req_h, eff_fmt, eff_hsb,
                                     (uint8_t *)fb_map, eff_cap, &out_w, &out_h, &out_sb, &written);
        dijun_vpu_dmabuf_sync(fb_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        munmap(fb_map, fb_map_sz);
        fb_dup_fd = fb_fd;
        if (ctx->hw_ops.vcdec_pic_consumed) {
            (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
        }
        if (prc != 0) {
            close(fb_dup_fd);
            dijun_vpu_hw_mem_release_fallback_slot_on_err(sess, fb_gen, fb_bid);
            return prc;
        }
        out_fmt = eff_fmt;
        used_fallback_slot = 1;
    } else {
        prc = pack_hw_pic_to_surface((const uint8_t *)luma_va, (const uint8_t *)chroma_va,
                                     pw, ph, pstride, pstride_ch,
                                     cx, cy, cw, ch,
                                     req_w, req_h, dst_fmt, hint_stride_b,
                                     out_map, out_cap, &out_w, &out_h, &out_sb, &written);
        if (ctx->hw_ops.vcdec_pic_consumed) {
            (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
        }
        if (prc != 0) return prc;
    }

    if (sess->hw_dec_in_flight > 0u) sess->hw_dec_in_flight--;
    resp->timestamp_us = dijun_vpu_pts_ring_take(sess, pic_id, fallback_pts);
    uint32_t rpu_n = dijun_vpu_rpu_ring_take(sess, pic_id, sess->last_out_rpu, sizeof(sess->last_out_rpu));
    sess->last_out_rpu_len = rpu_n;
    resp->rpu_len = rpu_n;
    attach_cuva_if_no_rpu(sess, rpu_n, resp);

    if (used_fallback_slot) {
        if (fb_dup_fd >= 0) {
            write_dec_dmta_v4_tail_fd(sess, out_fmt, fb_dup_fd, written, 0u, 0u, out_w, out_h);
            close(fb_dup_fd);
        }
        resp->out_pool_gen = fb_gen;
        resp->out_buf_id = fb_bid;
    } else if (out_map) {
        write_dec_dmta_v4_tail_map(sess, out_fmt, out_map, out_map_sz, written,
                                   0u, 0u, out_w, out_h);
    }
    resp->out_bytes_written = (uint32_t)written;
    resp->out_width = out_w;
    resp->out_height = out_h;
    resp->out_stride_bytes = out_sb;
    resp->out_slice_height = out_h;
    resp->crop_x = 0u;
    resp->crop_y = 0u;
    resp->crop_w = out_w;
    resp->crop_h = out_h;
    resp->out_color_format = out_fmt;
    resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
    resp->out_flags |= DIJUN_VPU_FLAG_STRIDE_REPACKED |
                       DIJUN_VPU_FLAG_KEYFRAME |
                       build_dec_hdr_wire_flags(sess) |
                       (rpu_n > 0u ? DIJUN_VPU_FLAG_RPU_ATTACHED : 0u);
    maybe_peek_next_pic(sess, is_eos, multi_subframe, resp);
    __atomic_fetch_add(&ctx->repack_dec_frames, 1u, __ATOMIC_RELAXED);
    return 0;
}

static int stash_res_chg_packet(struct dijun_vpu_hw_session *sess,
                                const uint8_t *bs, size_t len, int64_t pts, int is_eos)
{
    free(sess->res_chg_pkt);
    sess->res_chg_pkt = NULL;
    sess->res_chg_pkt_len = 0u;
    if (!bs || len == 0u) return 0;
    uint8_t *cpy = (uint8_t *)malloc(len);
    if (!cpy) return -ENOMEM;
    memcpy(cpy, bs, len);
    sess->res_chg_pkt = cpy;
    sess->res_chg_pkt_len = len;
    sess->res_chg_pkt_pts = pts;
    sess->res_chg_pkt_eos = is_eos;
    return 0;
}

/* W48-P2: Seamless runtime hot-fallback from ext_pool_mode to internal DWL DPB.
 * Single-shot guard (at most once per session), strictly releases old VC8000D instance
 * BEFORE MEMUNMAP_IOVA (zero premature-unmap / fd leak), and rebuilds a clean HW decoder
 * instance ready to replay hdr_cache + current AU. */
static int fallback_ext_pool_to_internal_dpb(struct dijun_vpu_hw_session *sess,
                                             const uint8_t *out_map,
                                             int32_t reason_code)
{
    if (!sess || !sess->ctx) return -EINVAL;
    if (!sess->ext_pool_mode || sess->ext_fallback_attempted || sess->ext_afbc_active) {
        return -EAGAIN;
    }

    if (!out_map) {
        uint32_t usable_slots = 0u;
        pthread_mutex_lock(&sess->buf_mu);
        for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
            const struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
            if (sl->pool_gen == sess->active_pool_gen &&
                sl->state != EXT_BUF_FREE &&
                sl->state != EXT_BUF_RETIRING &&
                sl->local_fd >= 0) {
                usable_slots++;
            }
        }
        pthread_mutex_unlock(&sess->buf_mu);
        if (usable_slots == 0u) return -EAGAIN;
    }

    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    sess->ext_fallback_attempted = 1;
    sess->ext_fallback_reason = reason_code;

    dijun_vpu_hw_logf(ctx,
                      "w48_ext_pool_fallback: sid=%u codec=%u %ux%u reason=%d min_bufs=%u -> internal_dwl_dpb",
                      sess->session_id, sess->codec_type,
                      sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width,
                      sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height,
                      (int)reason_code, sess->hw_dec_min_bufs);

    /* Step 1: Abort + release old VC8000D instance so VCMD/InputQueue holds ZERO external IOVAs */
    dijun_vpu_hw_dec_release_session(ctx, sess);

    /* Step 2: Unmap all external IOVAs (retaining active-gen local_fds for crop-copy delivery) */
    dijun_vpu_hw_mem_detach_iova_for_fallback(sess);

    /* Step 3: Switch session to internal DWL DPB mode & rebuild clean VC8000D instance */
    sess->ext_pool_mode = 0;
    sess->ext_fallback_active = 1;
    sess->ext_iq_reset_done = 1;
    sess->pending_res_reconfig = 0;
    free(sess->res_chg_pkt);
    sess->res_chg_pkt = NULL;
    sess->res_chg_pkt_len = 0u;
    sess->res_chg_pkt_pts = 0;
    sess->res_chg_pkt_eos = 0;
    sess->hdr_sent_to_hw = 0;
    sess->hw_dec_eos_sent = 0;
    sess->hw_dec_in_flight = 0u;
    sess->has_eos_peek_pic = 0;
    sess->hw_dec_info_set = 0;
    sess->hw_dec_hdrs_ready = 0;
    dijun_vpu_pts_rpu_clear(sess);
    if (sess->ext_color_format == DIJUN_VPU_FMT_NV12 ||
        sess->ext_color_format == DIJUN_VPU_FMT_NV21 ||
        sess->ext_color_format == DIJUN_VPU_FMT_P010) {
        sess->color_format = sess->ext_color_format;
    }
    if (sess->ext_stride_bytes >= 16u) {
        sess->stride_bytes = sess->ext_stride_bytes;
    }

    int init_rc = dijun_vpu_hw_dec_init_session(ctx, sess);
    if (init_rc != 0) {
        dijun_vpu_hw_logf(ctx, "w48_ext_pool_fallback reinit failed rc=%d sid=%u codec=%u",
                          init_rc, sess->session_id, sess->codec_type);
        return init_rc;
    }
    return 0;
}

static int decode_au_vc8000d(struct dijun_vpu_hw_session *sess,
                             int in_fd, uint32_t in_offset,
                             const uint8_t *in_ptr, size_t bs_len,
                             int64_t pts, int is_eos,
                             uint32_t req_w, uint32_t req_h,
                             uint32_t dst_fmt, uint32_t hint_stride_b,
                             uint8_t *out_map, size_t out_cap, size_t out_map_sz,
                             struct dijun_vpu_process_resp_v2 *resp)
{
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    if (!ctx || sess->dec_engine != DIJUN_DEC_ENGINE_HW_VC8000D ||
        !sess->hw_dec_inst || !ctx->hw_ops.vcdec_decode || !ctx->hw_ops.vcdec_next_picture) {
        return -EOPNOTSUPP;
    }
    if (!in_ptr || bs_len < 2u || bs_len > (16u * 1024u * 1024u)) {
        return -EINVAL;
    }

    struct dijun_vpu_bs_scan_info scan;
    dijun_vpu_scan_bitstream(sess->codec_type, in_ptr, bs_len, &scan);
    uint32_t prev_bd = sess->bit_depth;
    if (scan.bit_depth == 10u) sess->bit_depth = 10u;
    if (scan.vui_present) {
        sess->dec_vui_present = 1u;
        sess->dec_vui_primaries = scan.color_primaries;
        sess->dec_vui_transfer = scan.transfer_char;
        sess->dec_vui_matrix = scan.matrix_coeffs;
        sess->dec_vui_full_range = scan.full_range;
    }
    if (scan.hdr_type != 0u) {
        sess->dec_hdr_type = scan.hdr_type;
    }
    if (scan.cuva_len > 0u && scan.cuva_len <= sizeof(sess->last_cuva_data)) {
        memcpy(sess->last_cuva_data, scan.cuva_data, scan.cuva_len);
        sess->last_cuva_len = scan.cuva_len;
    }

    /* VPU-BUG-04 + VPU-BUG-05: If an 8-bit ext_pool session dynamically upgrades to 10-bit
     * (after headers were already configured, or when pool slots are 8-bit NV12/NV21),
     * retire the 8-bit pool, stash the 10-bit AU, and emit RES_CHANGED + P010! */
    if (sess->ext_pool_mode && sess->bit_depth == 10u &&
        !dijun_vpu_fmt_is_p010(sess->ext_color_format) &&
        (prev_bd == 8u && sess->hw_dec_hdrs_ready)) {
        uint32_t old_gen = sess->active_pool_gen;
        dijun_vpu_hw_mem_mark_gen_retiring(sess, old_gen);
        sess->retiring_pool_gen = old_gen;
        sess->active_pool_gen = old_gen + 1u;
        sess->ext_iq_reset_done = 0;
        sess->pending_res_reconfig = 2;
        sess->hw_dec_info_set = 0;
        sess->ext_color_format = DIJUN_VPU_FMT_P010;
        sess->color_format = DIJUN_VPU_FMT_P010;
        if (scan.parsed_w >= 16u && scan.parsed_h >= 16u) {
            sess->hw_dec_seq_w = scan.parsed_w;
            sess->hw_dec_seq_h = scan.parsed_h;
            sess->width = scan.parsed_w;
            sess->height = scan.parsed_h;
        }
        (void)stash_res_chg_packet(sess, in_ptr, bs_len, pts, is_eos);
        resp->out_bytes_written = 0u;
        resp->out_width = sess->width;
        resp->out_height = sess->height;
        resp->out_color_format = DIJUN_VPU_FMT_P010;
        resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
        resp->out_flags = DIJUN_VPU_FLAG_RES_CHANGED | DIJUN_VPU_FLAG_NEED_MORE_INPUT |
                          build_dec_hdr_wire_flags(sess);
        return 0;
    }

    int need_prepend = (!scan.has_param && sess->hdr_cache_len > 0u &&
                        (!sess->hdr_sent_to_hw || scan.has_idr)) ? 1 : 0;
    size_t total_len = bs_len + (need_prepend ? sess->hdr_cache_len : 0u);
    if (total_len > (16u * 1024u * 1024u)) {
        need_prepend = 0;
        total_len = bs_len;
    }

    uint64_t in_iova = 0u;
    const uint8_t *base_va = NULL;
    uint64_t base_ba = 0u;
    size_t base_cap = total_len;

    if (sess->hw_dec_strm_mem.virtual_address && sess->hw_dec_strm_mem.bus_address != 0u &&
        total_len <= sess->hw_dec_strm_mem.size) {
        uint8_t *dst = (uint8_t *)sess->hw_dec_strm_mem.virtual_address;
        if (need_prepend) {
            memcpy(dst, sess->hdr_cache, sess->hdr_cache_len);
            memcpy(dst + sess->hdr_cache_len, in_ptr, bs_len);
        } else {
            memcpy(dst, in_ptr, bs_len);
        }
        base_va = dst;
        base_ba = sess->hw_dec_strm_mem.bus_address;
        base_cap = (size_t)sess->hw_dec_strm_mem.size;
    } else if (!need_prepend && in_fd >= 0 &&
               dijun_vpu_hw_mem_map_iova(sess, in_fd, DIJUN_VPU_MEMMAP_FLAG_DEC,
                                         (size_t)in_offset + bs_len, &in_iova) == 0) {
        base_va = in_ptr;
        base_ba = in_iova + (uint64_t)in_offset;
        base_cap = bs_len;
    } else {
        return -EOPNOTSUPP;
    }

    if (need_prepend || scan.has_param) {
        sess->hdr_sent_to_hw = 1;
    }

    if (sess->ext_pool_mode && sess->hw_dec_info_set) {
        (void)dijun_vpu_hw_mem_feed_registered_to_dec(sess);
    }

    uint32_t vcdec_sb = dijun_vpu_aligned_stride_bytes(req_w ? req_w : sess->width, dst_fmt);
    uint32_t vcdec_sh = ((req_h ? req_h : sess->height) + 15u) & ~15u;
    size_t fallback_dpb_sz = (size_t)vcdec_sb * (size_t)vcdec_sh * 3u / 2u;
    if (fallback_dpb_sz < out_cap) fallback_dpb_sz = out_cap;

    uint8_t *dec_in  = (uint8_t *)calloc(1u, 1024u);
    uint8_t *dec_out = (uint8_t *)calloc(1u, 256u);
    uint8_t *dec_pic = (uint8_t *)calloc(1u, 0x3b00u);
    uint8_t *seq_inf = (uint8_t *)calloc(1u, 0x500u);
    uint8_t *buf_inf = (uint8_t *)calloc(1u, DIJUN_VCDEC_BUF_INFO_BYTES);
    int rc = -EIO;
    int need_ext_fallback = 0;
    int32_t fallback_reason = 0;

    if (dec_in && dec_out && dec_pic && seq_inf && buf_inf) {
        uint32_t pic_id = ++sess->hw_dec_pic_id;
        if (pic_id == 0u) pic_id = ++sess->hw_dec_pic_id;

        const uint8_t *cur_va = base_va;
        uint64_t cur_ba = base_ba;
        size_t cur_len = total_len;
        uint64_t bsz64 = (uint64_t)base_cap;
        uint32_t strm_mt = DIJUN_DWL_MEM_TYPE_VPU_CPU;
        int hw_accepted = 0;
        int dpb_stalls = 0;
        int ext_res_change_stop = 0;
        int ext_buf_miss_stop = 0;
        int subframes_decoded = 0;

        for (int step = 0; step < 64 && cur_len > 0u; step++) {
            uint32_t dlen32 = (uint32_t)cur_len;
            memset(dec_in, 0, 1024u);
            memset(dec_out, 0, 256u);
            memcpy(dec_in + 0x00u, &pic_id, 4u);
            memcpy(dec_in + 0x10u, &cur_va, sizeof(void *));
            memcpy(dec_in + 0x18u, &dlen32, 4u);
            memcpy(dec_in + 0x154u, &dlen32, 4u); /* DecInputParameters.frame_len required by NormalVCDecAv1Decode */
            memcpy(dec_in + 0x20u, &cur_ba, 8u);
            memcpy(dec_in + 0x30u, &base_va, sizeof(void *));
            memcpy(dec_in + 0x38u, &base_ba, 8u);
            memcpy(dec_in + 0x40u, &bsz64, 8u);
            memcpy(dec_in + 0x48u, &bsz64, 8u);
            memcpy(dec_in + 0x50u, &strm_mt, 4u);

            int32_t dret = ctx->hw_ops.vcdec_decode(sess->hw_dec_inst, dec_out, dec_in);
            const uint8_t *next_va = NULL;
            uint64_t next_ba = 0u;
            uint32_t data_left = 0u;
            memcpy(&next_va, dec_out + 0x00u, sizeof(void *));
            memcpy(&next_ba, dec_out + 0x08u, 8u);
            memcpy(&data_left, dec_out + 0x10u, 4u);

            if (dret == DIJUN_VCDEC_RESOLUTION_CHANGED &&
                (sess->ext_pool_mode || sess->ext_fallback_active)) {
                /* SPEC §3.3.(2) Step 1 + VPU-BUG-04:
                 *   Mark old generation retiring in both ext_pool_mode and ext_fallback_active,
                 *   record new dimensions, stash packet, and notify client to reconfig Port 1! */
                hw_accepted = 1;
                sess->hw_dec_hdrs_ready = 1;
                ext_res_change_stop = 1;
                uint32_t old_gen = sess->active_pool_gen;
                dijun_vpu_hw_mem_mark_gen_retiring(sess, old_gen);
                sess->retiring_pool_gen = old_gen;
                sess->active_pool_gen = old_gen + 1u;
                sess->ext_iq_reset_done = 0;
                sess->pending_res_reconfig = 1;
                sess->hw_dec_info_set = 0;

                if (ctx->hw_ops.vcdec_get_info) {
                    memset(seq_inf, 0, 0x500u);
                    if (ctx->hw_ops.vcdec_get_info(sess->hw_dec_inst, seq_inf) == 0) {
                        uint32_t sw = 0u, sh = 0u;
                        memcpy(&sw, seq_inf + 0x18u, 4u);
                        memcpy(&sh, seq_inf + 0x1cu, 4u);
                        if (sw >= 16u && sw <= 8192u && sh >= 16u && sh <= 8192u) {
                            sess->hw_dec_seq_w = sw;
                            sess->hw_dec_seq_h = sh;
                            sess->width = sw;
                            sess->height = sh;
                        }
                    }
                }
                if (sess->ext_fallback_active) {
                    free_internal_dpb_pool(ctx, sess);
                }
                (void)stash_res_chg_packet(sess, cur_va, cur_len, pts, is_eos);
                break;
            }

            if (dret == DIJUN_VCDEC_HDRS_RDY || dret == DIJUN_VCDEC_RESOLUTION_CHANGED) {
                hw_accepted = 1;
                sess->hw_dec_hdrs_ready = 1;
                if (dret == DIJUN_VCDEC_RESOLUTION_CHANGED) {
                    /* Internal DPB mode: drain old pictures & rebuild internal DPB pool (VPU-BUG-09: cap 64) */
                    resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
                    sess->has_eos_peek_pic = 0;
                    for (uint32_t drn = 0u; drn < 64u; drn++) {
                        memset(dec_pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
                        if (ctx->hw_ops.vcdec_next_picture(sess->hw_dec_inst, dec_pic, 1u) != DIJUN_VCDEC_PIC_RDY) {
                            break;
                        }
                        if (ctx->hw_ops.vcdec_pic_consumed) {
                            (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, dec_pic);
                        }
                    }
                    sess->hw_dec_in_flight = 0u;
                    dijun_vpu_pts_rpu_clear(sess);
                    free_internal_dpb_pool(ctx, sess);
                    sess->hw_dec_info_set = 0;
                }
                if (ctx->hw_ops.vcdec_get_info) {
                    memset(seq_inf, 0, 0x500u);
                    if (ctx->hw_ops.vcdec_get_info(sess->hw_dec_inst, seq_inf) == 0) {
                        uint32_t sw = 0u, sh = 0u;
                        memcpy(&sw, seq_inf + 0x18u, 4u);
                        memcpy(&sh, seq_inf + 0x1cu, 4u);
                        if (sw >= 16u && sw <= 8192u && sh >= 16u && sh <= 8192u) {
                            sess->hw_dec_seq_w = sw;
                            sess->hw_dec_seq_h = sh;
                            uint32_t sb2 = dijun_vpu_aligned_stride_bytes(sw, dst_fmt);
                            uint32_t sh2 = (sh + 15u) & ~15u;
                            size_t need2 = (size_t)sb2 * (size_t)sh2 * 3u / 2u;
                            if (need2 > fallback_dpb_sz) fallback_dpb_sz = need2;
                        }
                    }
                }
                if (sess->hw_dec_cfg) {
                    uint32_t cfg_w = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width;
                    uint32_t cfg_fmt = sess->ext_pool_mode ? sess->ext_color_format : dst_fmt;
                    uint32_t cfg_sb = (sess->ext_pool_mode && sess->ext_stride_bytes >= cfg_w)
                                          ? sess->ext_stride_bytes
                                          : dijun_vpu_aligned_stride_bytes(cfg_w, cfg_fmt);
                    uint32_t cfg_csb = (sess->ext_pool_mode && sess->ext_chroma_stride >= cfg_sb)
                                           ? sess->ext_chroma_stride
                                           : cfg_sb;
                    apply_ppu0_config_v2(sess->hw_dec_cfg, cfg_fmt, sess->bit_depth,
                                         cfg_sb, cfg_csb, sess->ext_afbc_active);
                }
                if (ctx->hw_ops.vcdec_set_info && sess->hw_dec_cfg) {
                    int32_t sret = ctx->hw_ops.vcdec_set_info(
                        sess->hw_dec_inst, sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET);
                    if (sret == 0) {
                        sess->hw_dec_info_set = 1;
                    } else {
                        dijun_vpu_hw_logf(ctx, "vcdec_set_info failed sret=%d sid=%u codec=%u %ux%u ext=%d",
                                          sret, sess->session_id, sess->codec_type,
                                          sess->width, sess->height, sess->ext_pool_mode);
                        if (sess->ext_pool_mode && !sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                            need_ext_fallback = 1;
                            fallback_reason = sret;
                        }
                        hw_accepted = 0;
                        break;
                    }
                }
                uint64_t next_buf_sz = 0u;
                uint32_t req_buf_num = 0u;
                if (ctx->hw_ops.vcdec_get_buf_info) {
                    memset(buf_inf, 0, DIJUN_VCDEC_BUF_INFO_BYTES);
                    (void)ctx->hw_ops.vcdec_get_buf_info(sess->hw_dec_inst, buf_inf);
                    memcpy(&next_buf_sz, buf_inf + 0x00u, 8u);
                    memcpy(&req_buf_num, buf_inf + 0x08u, 4u);
                    if (req_buf_num > 0u && req_buf_num <= DIJUN_VPU_MAX_EXT_OUT_BUFS) {
                        sess->hw_dec_min_bufs = req_buf_num;
                    }
                }
                if (sess->ext_pool_mode) {
                    uint32_t valid_slots = 0u, min_slot_sz = 0u;
                    int vrc = dijun_vpu_hw_mem_validate_ext_pool_for_hdrs(sess, next_buf_sz, req_buf_num,
                                                                         &valid_slots, &min_slot_sz);
                    if (vrc != 0) {
                        dijun_vpu_hw_logf(ctx,
                            "hdrs_rdy ext_pool reject: sid=%u codec=%u %ux%u rc=%d need_sz=%llu min_slot_sz=%u need_bufs=%u valid_slots=%u",
                            sess->session_id, sess->codec_type,
                            sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width,
                            sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height,
                            vrc, (unsigned long long)next_buf_sz, min_slot_sz,
                            req_buf_num, valid_slots);
                        if (!sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                            need_ext_fallback = 1;
                            fallback_reason = vrc;
                        }
                        hw_accepted = 0;
                        break;
                    }
                    (void)dijun_vpu_hw_mem_feed_registered_to_dec(sess);
                    uint32_t avail_after_feed = dijun_vpu_hw_mem_count_avail_dec_slots(sess);
                    uint32_t eff_req_bufs = (req_buf_num > 0u) ? req_buf_num : 1u;
                    if (avail_after_feed < eff_req_bufs) {
                        dijun_vpu_hw_logf(ctx,
                            "hdrs_rdy ext_pool post-feed shortfall: sid=%u codec=%u avail=%u need=%u",
                            sess->session_id, sess->codec_type, avail_after_feed, eff_req_bufs);
                        if (!sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                            need_ext_fallback = 1;
                            fallback_reason = -ENOSPC;
                        }
                        hw_accepted = 0;
                        break;
                    }
                } else {
                    (void)supply_internal_dpb_buffers(sess, buf_inf, fallback_dpb_sz);
                }
                if (data_left > 0u && data_left < cur_len &&
                    next_va >= cur_va && next_va < base_va + total_len) {
                    cur_va = next_va;
                    cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                    cur_len = data_left;
                }
                continue;
            }

            if (dret == DIJUN_VCDEC_WAITING_FOR_BUFFER || dret == DIJUN_VCDEC_NO_DECODING_BUFFER) {
                if (sess->ext_pool_mode && ctx->hw_ops.vcdec_get_buf_info) {
                    /* w49-t1 guard: Detect mid-stream DPB shortfall vs active pool size */
                    uint64_t mid_sz = 0u;
                    uint32_t mid_num = 0u;
                    memset(buf_inf, 0, DIJUN_VCDEC_BUF_INFO_BYTES);
                    (void)ctx->hw_ops.vcdec_get_buf_info(sess->hw_dec_inst, buf_inf);
                    memcpy(&mid_sz, buf_inf + 0x00u, 8u);
                    memcpy(&mid_num, buf_inf + 0x08u, 4u);
                    if (mid_sz > 0u || mid_num > 0u) {
                        if (dijun_vpu_hw_mem_validate_ext_pool_for_hdrs(sess, mid_sz, mid_num, NULL, NULL) != 0 &&
                            !sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                            need_ext_fallback = 1;
                            fallback_reason = -ERANGE;
                            hw_accepted = 0;
                            break;
                        }
                    }
                }
                int added = sess->ext_pool_mode
                                ? dijun_vpu_hw_mem_feed_registered_to_dec(sess)
                                : supply_internal_dpb_buffers(sess, buf_inf, fallback_dpb_sz);
                if (added <= 0) {
                    dpb_stalls++;
                    if (sess->ext_pool_mode) {
                        hw_accepted = 1;
                        ext_buf_miss_stop = 1;
                        (void)stash_res_chg_packet(sess, cur_va, cur_len, pts, is_eos);
                        break;
                    }
                    if (dpb_stalls >= 2) break;
                }
                continue;
            }
            if (dret == DIJUN_VCDEC_PENDING_FLUSH) {
                if (!sess->ext_pool_mode) {
                    memset(dec_pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
                    if (ctx->hw_ops.vcdec_next_picture(sess->hw_dec_inst, dec_pic, 0u) == DIJUN_VCDEC_PIC_RDY &&
                        ctx->hw_ops.vcdec_pic_consumed) {
                        (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, dec_pic);
                    }
                }
                dpb_stalls++;
                if (dpb_stalls >= 8) break;
                continue;
            }
            if (dret == DIJUN_VCDEC_PARAM_SET_PARSED || dret == DIJUN_VCDEC_SEI_PARSED) {
                hw_accepted = 1;
                if (data_left > 0u && data_left < cur_len &&
                    next_va >= cur_va && next_va < base_va + total_len) {
                    cur_va = next_va;
                    cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                    cur_len = data_left;
                    continue;
                }
                break;
            }
            if (dret == DIJUN_VCDEC_PIC_DECODED) {
                hw_accepted = 1;
                subframes_decoded++;
                dijun_vpu_pts_ring_put(sess, pic_id, pts);
                if (scan.rpu_len > 0u && scan.rpu_offset + scan.rpu_len <= bs_len) {
                    dijun_vpu_rpu_ring_put(sess, pic_id, pts,
                                           in_ptr + scan.rpu_offset, scan.rpu_len);
                }
                sess->hw_dec_in_flight++;
                /* VPU-BUG-01 FIX: VP9 Superframe & AV1 ARF Temporal Unit loop!
                 * Continue decoding remaining subframes (data_left > 0, up to 16) so
                 * invisible altref frames never swallow the trailing visible frame! */
                if (data_left > 0u && data_left < cur_len && subframes_decoded < 16 &&
                    next_va >= cur_va && next_va < base_va + total_len) {
                    cur_va = next_va;
                    cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                    cur_len = data_left;
                    pic_id = ++sess->hw_dec_pic_id;
                    if (pic_id == 0u) pic_id = ++sess->hw_dec_pic_id;
                    continue;
                }
                break;
            }
            if (dret == DIJUN_VCDEC_STRM_PROCESSED || dret == DIJUN_VCDEC_NONREF_PIC_SKIPPED ||
                dret == DIJUN_VCDEC_OK) {
                hw_accepted = 1;
                if (data_left > 0u && data_left < cur_len && subframes_decoded < 16 &&
                    next_va >= cur_va && next_va < base_va + total_len) {
                    cur_va = next_va;
                    cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                    cur_len = data_left;
                    continue;
                }
                break;
            }
            dijun_vpu_hw_logf(ctx, "vcdec_decode unexpected dret=%d sid=%u codec=%u %ux%u ext=%d iq_avail=%u",
                              dret, sess->session_id, sess->codec_type,
                              sess->width, sess->height, sess->ext_pool_mode,
                              sess->ext_pool_mode ? dijun_vpu_hw_mem_count_avail_dec_slots(sess)
                                                  : sess->hw_dec_dpb_cnt);
            if (dret < 0 && sess->ext_pool_mode && !sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                need_ext_fallback = 1;
                fallback_reason = dret;
            }
            hw_accepted = 0;
            break;
        }

        if (is_eos && hw_accepted && !ext_res_change_stop && !ext_buf_miss_stop &&
            !sess->hw_dec_eos_sent && ctx->hw_ops.vcdec_end_of_stream) {
            (void)ctx->hw_ops.vcdec_end_of_stream(sess->hw_dec_inst);
            sess->hw_dec_eos_sent = 1;
        }

        if (hw_accepted) {
            int32_t nret = DIJUN_VCDEC_OK;
            if (sess->has_eos_peek_pic) {
                memcpy(dec_pic, sess->eos_peek_pic, DIJUN_VCDEC_PIC_PPU_SIZE);
                sess->has_eos_peek_pic = 0;
                nret = DIJUN_VCDEC_PIC_RDY;
            } else {
                memset(dec_pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
                uint32_t flush_flag = (is_eos || ext_res_change_stop) ? 1u : 0u;
                nret = ctx->hw_ops.vcdec_next_picture(sess->hw_dec_inst, dec_pic, flush_flag);
            }
            if (nret == DIJUN_VCDEC_PIC_RDY) {
                rc = emit_decoded_pic_to_resp(sess, dec_pic, req_w, req_h,
                                              dst_fmt, hint_stride_b,
                                              out_map, out_cap, out_map_sz, pts, is_eos,
                                              (subframes_decoded > 1) ? 1 : 0, resp);
            } else {
                resp->out_bytes_written = 0u;
                resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
                resp->out_flags |= DIJUN_VPU_FLAG_NEED_MORE_INPUT | build_dec_hdr_wire_flags(sess);
                if (sess->bit_depth == 10u) {
                    resp->out_color_format = DIJUN_VPU_FMT_P010;
                }
                if (ext_res_change_stop) {
                    resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
                    sess->pending_res_reconfig = 2;
                }
                if (ext_buf_miss_stop) {
                    resp->out_flags |= DIJUN_VPU_FLAG_EXT_BUF_MISS;
                }
                if (sess->hw_dec_seq_w >= 16u && sess->hw_dec_seq_h >= 16u) {
                    resp->out_width = sess->hw_dec_seq_w;
                    resp->out_height = sess->hw_dec_seq_h;
                }
                rc = 0;
            }
        }
    }

    free(buf_inf);
    free(seq_inf);
    free(dec_pic);
    free(dec_out);
    free(dec_in);
    if (in_iova != 0u) dijun_vpu_hw_mem_unmap_iova(sess, in_fd, DIJUN_VPU_MEMMAP_FLAG_DEC, in_iova);

    if (need_ext_fallback) {
        if (fallback_ext_pool_to_internal_dpb(sess, out_map, fallback_reason) == 0) {
            uint32_t saved_fidx = resp->frame_index;
            memset(resp, 0, sizeof(*resp));
            resp->frame_index = saved_fidx;
            resp->timestamp_us = pts;
            resp->out_width = req_w ? req_w : sess->width;
            resp->out_height = req_h ? req_h : sess->height;
            resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
            return decode_au_vc8000d(sess, in_fd, in_offset, in_ptr, bs_len,
                                     pts, is_eos, req_w, req_h,
                                     dst_fmt, hint_stride_b,
                                     out_map, out_cap, out_map_sz, resp);
        }
    }
    return rc;
}

int dijun_vpu_hw_dec_drain_eos(struct dijun_vpu_hw_session *sess,
                               const struct dijun_vpu_process_req_v2 *pr,
                               int out_fd,
                               struct dijun_vpu_process_resp_v2 *resp)
{
    memset(resp, 0, sizeof(*resp));
    int drain_is_eos = (pr->flags & DIJUN_VPU_FLAG_EOS) ? 1 : 0;
    uint32_t req_w = pr->width ? pr->width : sess->width;
    uint32_t req_h = pr->height ? pr->height : sess->height;
    resp->out_width = req_w;
    resp->out_height = req_h;
    resp->timestamp_us = pr->timestamp_us;
    resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;

    if (sess->dec_engine != DIJUN_DEC_ENGINE_HW_VC8000D || !sess->hw_dec_inst ||
        !sess->ctx || !sess->ctx->hw_ops.vcdec_next_picture) {
        return -ENODEV;
    }

    int use_pool_delivery = (sess->ext_pool_mode || sess->ext_fallback_active) ? 1 : 0;
    uint32_t drain_fmt = use_pool_delivery ? sess->ext_color_format : sess->color_format;
    uint32_t drain_hsb = sess->stride_bytes;
    if ((pr->reserved & 0x80000000u) != 0u) {
        drain_fmt = (pr->reserved >> 24) & 0x7Fu;
        uint32_t hs = pr->reserved & 0x00FFFFFFu;
        if (hs >= 16u) drain_hsb = hs;
    }

    void *out_map = NULL;
    size_t out_map_sz = 0u;
    if (!use_pool_delivery || out_fd >= 0) {
        if (!use_pool_delivery && out_fd < 0) return -EINVAL;
        if (out_fd >= 0 && !sess->ext_pool_mode) {
            int mrc = map_fd_local(out_fd, pr->out_capacity ? pr->out_capacity : 1u,
                                   PROT_READ | PROT_WRITE, &out_map, &out_map_sz);
            if (mrc != 0) return mrc;
            dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        }
    }

    size_t drain_cap = (!out_map)
                           ? 0u
                           : ((pr->out_capacity > 0u && (size_t)pr->out_capacity <= out_map_sz)
                                  ? (size_t)pr->out_capacity
                                  : out_map_sz);

    /* Replay stashed packet once Step 3+4 + new pool registration completed! */
    if ((sess->ext_pool_mode || sess->ext_fallback_active) && sess->res_chg_pkt &&
        (sess->ext_fallback_active || sess->hw_dec_info_set) &&
        dijun_vpu_hw_mem_count_avail_dec_slots(sess) > 0u) {
        uint8_t *pkt = sess->res_chg_pkt;
        size_t pkt_len = sess->res_chg_pkt_len;
        int64_t pkt_pts = sess->res_chg_pkt_pts;
        int pkt_eos = sess->res_chg_pkt_eos || drain_is_eos;
        sess->res_chg_pkt = NULL;
        sess->res_chg_pkt_len = 0u;
        sess->pending_res_reconfig = 0;

        int rrc = decode_au_vc8000d(sess, -1, 0u, pkt, pkt_len, pkt_pts, pkt_eos,
                                    sess->width, sess->height, drain_fmt, drain_hsb,
                                    (uint8_t *)out_map, drain_cap, out_map_sz, resp);
        free(pkt);
        if (out_map) {
            dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
            munmap(out_map, out_map_sz);
        }
        return rrc;
    }

    uint8_t *dec_pic = (uint8_t *)calloc(1u, 0x3b00u);
    if (!dec_pic) {
        if (out_map) munmap(out_map, out_map_sz);
        return -ENOMEM;
    }

    if (drain_is_eos && sess->pending_res_reconfig == 0 &&
        !sess->hw_dec_eos_sent && sess->ctx->hw_ops.vcdec_end_of_stream) {
        (void)sess->ctx->hw_ops.vcdec_end_of_stream(sess->hw_dec_inst);
        sess->hw_dec_eos_sent = 1;
    }

    int32_t nret = DIJUN_VCDEC_OK;
    if (sess->has_eos_peek_pic) {
        memcpy(dec_pic, sess->eos_peek_pic, DIJUN_VCDEC_PIC_PPU_SIZE);
        sess->has_eos_peek_pic = 0;
        nret = DIJUN_VCDEC_PIC_RDY;
    } else {
        uint32_t flush_flag = (drain_is_eos || sess->pending_res_reconfig == 1) ? 1u : 0u;
        nret = sess->ctx->hw_ops.vcdec_next_picture(sess->ctx ? sess->hw_dec_inst : NULL, dec_pic, flush_flag);
    }
    int rc = 0;
    if (nret == DIJUN_VCDEC_PIC_RDY) {
        rc = emit_decoded_pic_to_resp(sess, dec_pic, req_w, req_h, drain_fmt, drain_hsb,
                                      (uint8_t *)out_map, drain_cap, out_map_sz, pr->timestamp_us,
                                      drain_is_eos, 1, resp);
    } else if (sess->pending_res_reconfig == 1) {
        sess->pending_res_reconfig = 2;
        sess->hw_dec_in_flight = 0u;
        resp->out_bytes_written = 0u;
        resp->out_width = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width;
        resp->out_height = sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height;
        resp->out_color_format = (sess->bit_depth == 10u) ? DIJUN_VPU_FMT_P010 : drain_fmt;
        resp->out_flags = DIJUN_VPU_FLAG_RES_CHANGED | DIJUN_VPU_FLAG_NEED_MORE_INPUT |
                          build_dec_hdr_wire_flags(sess);
    } else {
        sess->hw_dec_in_flight = 0u;
        resp->out_bytes_written = 0u;
        resp->out_flags = drain_is_eos ? DIJUN_VPU_FLAG_EOS : DIJUN_VPU_FLAG_NEED_MORE_INPUT;
    }

    free(dec_pic);
    if (out_map) {
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        munmap(out_map, out_map_sz);
    }
    return rc;
}

int dijun_vpu_hw_dec_process_frame(struct dijun_vpu_hw_session *sess,
                                   const struct dijun_vpu_process_req_v2 *pr,
                                   int in_fd, int out_fd,
                                   struct dijun_vpu_process_resp_v2 *resp)
{
    memset(resp, 0, sizeof(*resp));
    uint32_t fidx = sess->frame_index++;
    uint32_t sess_w = sess->width;
    uint32_t sess_h = sess->height;
    uint32_t width = pr->width >= 16u ? pr->width : sess_w;
    uint32_t height = pr->height >= 16u ? pr->height : sess_h;
    int is_eos = (pr->flags & DIJUN_VPU_FLAG_EOS) ? 1 : 0;

    resp->frame_index = fidx;
    resp->timestamp_us = pr->timestamp_us;
    resp->out_width = width;
    resp->out_height = height;
    resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;

    if (sess->dec_engine != DIJUN_DEC_ENGINE_HW_VC8000D) {
        return -ENODEV;
    }

    if (is_eos && pr->in_bytes_used == 0u) {
        return dijun_vpu_hw_dec_drain_eos(sess, pr, out_fd, resp);
    }
    if (in_fd < 0) return -EINVAL;
    int use_pool_delivery = (sess->ext_pool_mode || sess->ext_fallback_active) ? 1 : 0;
    if (!use_pool_delivery && out_fd < 0 && !(pr->flags & DIJUN_VPU_FLAG_CODECCFG)) {
        return -EINVAL;
    }

    uint32_t hint_fmt = use_pool_delivery ? sess->ext_color_format : sess->color_format;
    uint32_t hint_stride_b = sess->stride_bytes;
    if ((pr->reserved & 0x80000000u) != 0u) {
        hint_fmt = (pr->reserved >> 24) & 0x7Fu;
        uint32_t hs = pr->reserved & 0x00FFFFFFu;
        uint32_t min_rb = width * ((hint_fmt == DIJUN_VPU_FMT_P010) ? 2u : 1u);
        if (hs >= min_rb) hint_stride_b = hs;
    }

    void *in_map = NULL, *out_map = NULL;
    size_t in_map_sz = 0u, out_map_sz = 0u;
    size_t min_in = (size_t)pr->in_offset + (size_t)(pr->in_bytes_used ? pr->in_bytes_used : 1u);
    int rc = map_fd_local(in_fd, min_in, PROT_READ, &in_map, &in_map_sz);
    if (rc != 0) return rc;

    dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);

    const uint8_t *in_ptr = (const uint8_t *)in_map + pr->in_offset;
    struct dijun_vpu_bs_scan_info scan;
    dijun_vpu_scan_bitstream(sess->codec_type, in_ptr, pr->in_bytes_used, &scan);

    /* Standalone CODECCONFIG (VPS/SPS/PPS or AV1 OBU_SEQUENCE_HEADER without frame) */
    if ((pr->flags & DIJUN_VPU_FLAG_CODECCFG) || (scan.has_param && !scan.has_vcl)) {
        if (!scan.has_vcl) {
            cache_hdr_params(sess, in_ptr, pr->in_bytes_used);
            uint32_t dec_w = width, dec_h = height;
            uint32_t prev_bd_cfg = sess->bit_depth;
            if (scan.parsed_w >= 16u && scan.parsed_h >= 16u) {
                dec_w = scan.parsed_w;
                dec_h = scan.parsed_h;
            } else if (sess->codec_type != DIJUN_VPU_CODEC_AV1) {
                size_t tmp_w = 0u;
                int hdrs_only = 0;
                (void)dijun_sw_decode_annexb_ctx(&sess->sw_dec, sess->codec_type,
                                                 in_ptr, pr->in_bytes_used,
                                                 width, height, hint_fmt, hint_stride_b,
                                                 fidx, NULL, 0u, &dec_w, &dec_h, &tmp_w, &hdrs_only);
            }
            if (scan.bit_depth == 10u) sess->bit_depth = 10u;
            if (scan.vui_present) {
                sess->dec_vui_present = 1u;
                sess->dec_vui_primaries = scan.color_primaries;
                sess->dec_vui_transfer = scan.transfer_char;
                sess->dec_vui_matrix = scan.matrix_coeffs;
                sess->dec_vui_full_range = scan.full_range;
            }
            if (scan.hdr_type != 0u) sess->dec_hdr_type = scan.hdr_type;
            if (scan.cuva_len > 0u && scan.cuva_len <= sizeof(sess->last_cuva_data)) {
                memcpy(sess->last_cuva_data, scan.cuva_data, scan.cuva_len);
                sess->last_cuva_len = scan.cuva_len;
            }
            resp->out_width = dec_w;
            resp->out_height = dec_h;
            resp->out_bytes_written = 0u;
            resp->out_color_format = (sess->bit_depth == 10u) ? DIJUN_VPU_FMT_P010 : hint_fmt;
            resp->out_flags = DIJUN_VPU_FLAG_HDRS_ONLY | DIJUN_VPU_FLAG_NEED_MORE_INPUT |
                              build_dec_hdr_wire_flags(sess);
            if (dec_w != sess_w || dec_h != sess_h ||
                (sess->bit_depth == 10u && prev_bd_cfg == 8u && !dijun_vpu_fmt_is_p010(hint_fmt))) {
                resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
                sess->width = dec_w;
                sess->height = dec_h;
                if (sess->bit_depth == 10u) {
                    sess->color_format = DIJUN_VPU_FMT_P010;
                    sess->ext_color_format = DIJUN_VPU_FMT_P010;
                }
            }
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            munmap(in_map, in_map_sz);
            return 0;
        }
        maybe_cache_param_prefix(sess, in_ptr, pr->in_bytes_used);
    } else if (scan.has_param && scan.has_vcl) {
        maybe_cache_param_prefix(sess, in_ptr, pr->in_bytes_used);
    }

    /* VPU-BUG-05: Promote non-ext_pool 8-bit session to 10-bit P010 BEFORE VC8000D PPU0 setup
     * when a combined SPS+IDR or VP9/AV1 10-bit keyframe arrives in a single AU! */
    int promoted_non_ext_10bit = 0;
    if (!sess->ext_pool_mode && !sess->ext_fallback_active &&
        (scan.bit_depth == 10u || sess->bit_depth == 10u) &&
        !dijun_vpu_fmt_is_p010(hint_fmt)) {
        if (sess->bit_depth == 8u) promoted_non_ext_10bit = 1;
        sess->bit_depth = 10u;
        sess->color_format = DIJUN_VPU_FMT_P010;
        hint_fmt = DIJUN_VPU_FMT_P010;
        uint32_t min_p010_sb = dijun_vpu_aligned_stride_bytes(width, DIJUN_VPU_FMT_P010);
        if (hint_stride_b < width * 2u) {
            hint_stride_b = min_p010_sb;
            sess->stride_bytes = min_p010_sb;
        }
    }

    size_t out_cap = 0u;
    if (!use_pool_delivery || (!sess->ext_pool_mode && out_fd >= 0)) {
        rc = map_fd_local(out_fd, pr->out_capacity ? pr->out_capacity : 1u,
                          PROT_READ | PROT_WRITE, &out_map, &out_map_sz);
        if (rc != 0) {
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            munmap(in_map, in_map_sz);
            return rc;
        }
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        out_cap = (pr->out_capacity > 0u && (size_t)pr->out_capacity <= out_map_sz)
                      ? (size_t)pr->out_capacity
                      : out_map_sz;
    }

    /* If a stashed packet from RESOLUTION_CHANGED has not yet been replayed, feed it first */
    if (sess->ext_pool_mode && sess->res_chg_pkt && sess->hw_dec_info_set &&
        dijun_vpu_hw_mem_count_avail_dec_slots(sess) > 0u) {
        uint8_t *pkt = sess->res_chg_pkt;
        size_t pkt_len = sess->res_chg_pkt_len;
        int64_t pkt_pts = sess->res_chg_pkt_pts;
        sess->res_chg_pkt = NULL;
        sess->res_chg_pkt_len = 0u;
        sess->pending_res_reconfig = 0;

        struct dijun_vpu_process_resp_v2 stashed_resp;
        memset(&stashed_resp, 0, sizeof(stashed_resp));
        (void)decode_au_vc8000d(sess, -1, 0u, pkt, pkt_len, pkt_pts, 0,
                                sess->width, sess->height, hint_fmt, hint_stride_b,
                                NULL, 0u, 0u, &stashed_resp);
        free(pkt);
        /* If stashed packet already emitted a picture into the slot, return it and keep MORE_OUTPUT */
        if (stashed_resp.out_bytes_written > 0u) {
            /* Decode current packet into DPB as well so input buffer can complete */
            struct dijun_vpu_process_resp_v2 cur_resp;
            memset(&cur_resp, 0, sizeof(cur_resp));
            (void)decode_au_vc8000d(sess, in_fd, pr->in_offset, in_ptr, pr->in_bytes_used,
                                    pr->timestamp_us, is_eos, width, height,
                                    hint_fmt, hint_stride_b, NULL, 0u, 0u, &cur_resp);
            *resp = stashed_resp;
            resp->frame_index = fidx;
            if (cur_resp.out_bytes_written > 0u || sess->hw_dec_in_flight > 0u) {
                resp->out_flags |= DIJUN_VPU_FLAG_MORE_OUTPUT;
            }
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            munmap(in_map, in_map_sz);
            return 0;
        }
    }

    rc = decode_au_vc8000d(sess, in_fd, pr->in_offset, in_ptr, pr->in_bytes_used,
                           pr->timestamp_us, is_eos, width, height,
                           hint_fmt, hint_stride_b, (uint8_t *)out_map, out_cap, out_map_sz, resp);

    if (rc == 0 && promoted_non_ext_10bit) {
        resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
    }

    if (rc == 0 && resp->out_width >= 16u && resp->out_height >= 16u &&
        !sess->ext_pool_mode && (resp->out_width != sess_w || resp->out_height != sess_h)) {
        resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
        sess->width = resp->out_width;
        sess->height = resp->out_height;
    }

    if (out_map) {
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        munmap(out_map, out_map_sz);
    }
    dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
    munmap(in_map, in_map_sz);
    return rc;
}
