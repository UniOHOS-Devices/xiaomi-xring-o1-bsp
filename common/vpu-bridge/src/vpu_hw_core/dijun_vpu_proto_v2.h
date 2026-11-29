/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_proto_v2.h - Pure Hardware Register ABI & VPU Wire v2 Definitions
 *
 * Task: W44-VPU-V2-IMPL (100% pure offline NO_LOCK)
 *
 * Strict architectural invariant:
 *   ZERO <sys/socket.h> / socket / sendmsg / recvmsg references in this header
 *   so libdijun_vpu_hw_core remains 100% IPC-free. Socket framing helpers live
 *   exclusively in src/vpu_ipc/dijun_vpu_wire_io.h.
 * ============================================================================ */

#ifndef DIJUN_VPU_PROTO_V2_H
#define DIJUN_VPU_PROTO_V2_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_VPU_SOCKET_PATH   "/dev/unix/socket/dijun/vpu.v1"
#define DIJUN_HWCODEC_MODE_PATH "/data/local/tmp/dijun_hwcodec.mode"

#define DIJUN_VPU_MAGIC         0x444A5343u /* "DJSC" */
#define DIJUN_VPU_PROTO_VER     0x0001u
#define DIJUN_VPU_PROTO_VER_V2  0x0002u
#define DIJUN_SUBSYS_VPU        7u

#define DIJUN_VPU_MSG_REQ       1u
#define DIJUN_VPU_MSG_RESP      2u
#define DIJUN_VPU_MSG_EVENT     3u
#define DIJUN_VPU_MSG_CANCEL    4u
#define DIJUN_VPU_MSG_PING_PONG 5u

/* Wire v1 + v2 Opcodes */
#define DIJUN_VPU_OP_PROBE            1u
#define DIJUN_VPU_OP_ALLOC_DMABUF     2u
#define DIJUN_VPU_OP_CREATE_SESSION   3u
#define DIJUN_VPU_OP_PROCESS_FRAME    4u
#define DIJUN_VPU_OP_DESTROY_SESSION  5u
#define DIJUN_VPU_OP_FLUSH_SESSION    6u
#define DIJUN_VPU_OP_DRAIN_EOS        7u
#define DIJUN_VPU_OP_REG_OUT_BUF      8u  /* SCM_RIGHTS passes 1 OH_NativeBuffer DMA-BUF fd */
#define DIJUN_VPU_OP_RETURN_OUT_BUF   9u  /* Client finished rendering -> VCDecPictureConsumed */
#define DIJUN_VPU_OP_UNREG_OUT_POOL  10u  /* Drain & retire old pool_gen after PortDisable */
#define DIJUN_VPU_OP_QUERY_CAPS      11u  /* Full dynamic HW fuse capabilities (8K/P010/AV1/AFBC) */

#define DIJUN_VPU_MAX_FDS           4u
#define DIJUN_VPU_MAX_RPU_BYTES     4096u
#define DIJUN_VPU_MAX_PAYLOAD       8192u
#define DIJUN_VPU_MAX_EXT_OUT_BUFS  34u   /* Matches libvpudec.so InputQueue 34-slot hard cap */

/* Wire Codec IDs */
#define DIJUN_VPU_CODEC_AVC   1u
#define DIJUN_VPU_CODEC_HEVC  2u
#define DIJUN_VPU_CODEC_JPEG  3u
#define DIJUN_VPU_CODEC_VP9   4u
#define DIJUN_VPU_CODEC_AV1   5u

/* Wire Pixel Formats */
#define DIJUN_VPU_FMT_NV12     0u /* 8-bit YUV420SP (UV) */
#define DIJUN_VPU_FMT_NV21     1u /* 8-bit YVU420SP (VU) */
#define DIJUN_VPU_FMT_I420     2u /* 8-bit YUV420P */
#define DIJUN_VPU_FMT_P010     3u /* 10-bit MSB-aligned YUV420SP (2B/sample, 64B byte stride) */
#define DIJUN_VPU_FMT_RGBA8888 4u /* 8-bit RGBA_8888 Graphic Surface (60fps screen record) */
#define DIJUN_VPU_FMT_BGRA8888 5u /* 8-bit BGRA_8888 Graphic Surface (60fps screen record) */
#define DIJUN_VPU_FMT_P010_VU  6u /* 10-bit MSB-aligned YVU420SP (YCRCB_P010=36, CrCb) */

/* Wire Frame & Pool Flags */
#define DIJUN_VPU_FLAG_EOS             0x00000001u
#define DIJUN_VPU_FLAG_FORCE_IDR       0x00000008u
#define DIJUN_VPU_FLAG_KEYFRAME        0x00000010u
#define DIJUN_VPU_FLAG_CODECCFG        0x00000080u
#define DIJUN_VPU_FLAG_ZEROCOPY_IOVA   0x00000400u
#define DIJUN_VPU_FLAG_HDRS_ONLY       0x00000800u
#define DIJUN_VPU_FLAG_RES_CHANGED     0x00001000u
#define DIJUN_VPU_FLAG_STRIDE_REPACKED 0x00002000u
#define DIJUN_VPU_FLAG_NEED_MORE_INPUT 0x00004000u
#define DIJUN_VPU_FLAG_MORE_OUTPUT     0x00008000u
#define DIJUN_VPU_FLAG_AFBC_OUT        0x00010000u /* Request/confirm PP0 HW_AFBC 16x16 output */
#define DIJUN_VPU_FLAG_AFBC_IN         0x00020000u /* Request VC8000E EFBC compressed input */
#define DIJUN_VPU_FLAG_EXT_POOL_MODE   0x00040000u /* Decode output uses external DMA-BUF zero-copy pool */
#define DIJUN_VPU_FLAG_RPU_ATTACHED    0x00080000u /* Accompanied by SpatialDap Vision NAL_UNSPEC62 RPU */
#define DIJUN_VPU_FLAG_EXT_BUF_MISS    0x00100000u /* External pool empty; awaiting RETURN_OUT_BUF */
#define DIJUN_VPU_FLAG_ENC_VBR         0x00200000u /* Enable VC8000E VBR rate control (with hrd=0) */
#define DIJUN_VPU_FLAG_HDR_PQ          0x00400000u /* BT.2020 SMPTE ST 2084 PQ HDR10 VUI */
#define DIJUN_VPU_FLAG_HDR_HLG         0x00800000u /* BT.2020 ARIB STD-B67 HLG VUI */
#define DIJUN_VPU_FLAG_HDR_VIVID       0x01000000u /* ITU-T T.35 CUVA HDR Vivid dynamic metadata */
#define DIJUN_VPU_FLAG_CPU_TOUCHED_IN  0x02000000u /* Input DMA-BUF written by CPU; requires SYNC_READ */
#define DIJUN_VPU_FLAG_TIGHT_PLANE_H   0x04000000u /* Input UV plane sits at stride*height (no 16-row pad) */
#define DIJUN_VPU_FLAG_HDR10_STATIC    0x08000000u /* Carries HDR10 MDCV(137)/CLL(144) static metadata */
#define DIJUN_VPU_FLAG_FULL_RANGE      0x10000000u /* VUI video_full_range_flag == 1 */
#define DIJUN_VPU_FLAG_BT2020          0x20000000u /* VUI colour_primaries == 9 (BT.2020) */

/* Dynamic Hardware Fuse Capability Bits */
#define DIJUN_VPU_CAP_DEC_H264         (1u << 0)
#define DIJUN_VPU_CAP_DEC_HEVC         (1u << 1)
#define DIJUN_VPU_CAP_DEC_VP9          (1u << 2)
#define DIJUN_VPU_CAP_DEC_AV1          (1u << 3)
#define DIJUN_VPU_CAP_DEC_10BIT_P010   (1u << 4)
#define DIJUN_VPU_CAP_DEC_8K           (1u << 5)
#define DIJUN_VPU_CAP_DEC_PP0_AFBC     (1u << 6)
#define DIJUN_VPU_CAP_DEC_RFC          (1u << 7)

#define DIJUN_VPU_CAP_ENC_H264         (1u << 0)
#define DIJUN_VPU_CAP_ENC_HEVC         (1u << 1)
#define DIJUN_VPU_CAP_ENC_10BIT_P010   (1u << 2)
#define DIJUN_VPU_CAP_ENC_UFBC_IN      (1u << 3)
#define DIJUN_VPU_CAP_ENC_4K60         (1u << 4)
#define DIJUN_VPU_CAP_ENC_8K30         (1u << 5)
#define DIJUN_VPU_CAP_ENC_RGB_NEON     (1u << 6)
#define DIJUN_VPU_CAP_ENC_VBR          (1u << 7)

/* V2 Bitrate & Slice Caps:
 *   - 120 Mbps clamp covers 4K60 10-bit P010 camera/screen recording while blocking 637 Mbps runaway
 *   - 2.75 MiB (2,883,584 B) encoded AU cap stays strictly below HMOS .115 SampleQueue 0x2f7600 (3,110,400 B)
 *   - 4.00 MiB (4,194,304 B) 8K compressed input bitstream cap */
#define DIJUN_VPU_MIN_BITRATE_BPS      100000u
#define DIJUN_VPU_MAX_BITRATE_BPS_V2   120000000u
#define DIJUN_VPU_MAX_BITRATE_BPS      DIJUN_VPU_MAX_BITRATE_BPS_V2
#define DIJUN_VPU_MAX_PKT_BYTES_V2     2883584u
#define DIJUN_VPU_MAX_PKT_BYTES        DIJUN_VPU_MAX_PKT_BYTES_V2
#define DIJUN_VPU_MAX_DEC_BS_BYTES_8K  4194304u

#define DIJUN_VPU_BACKEND_NONE          0u
#define DIJUN_VPU_BACKEND_OS4_HW        1u
#define DIJUN_VPU_BACKEND_VCMD_SW_CODEC 2u

/* ---- Verified Kernel VCMD & Memmap IOCTL constants ---- */
#define DIJUN_HANTROENC_IOX_ASIC_ID         0x80086b03u
#define DIJUN_HANTRODEC_IOX_ASIC_ID         0x80086b04u
#define DIJUN_HANTRODEC_IOC_MC_CORES        0x80086b08u
#define DIJUN_HANTRODEC_IOX_SUBSYS          0xc0086b19u

#define DIJUN_VENC_IOCH_GET_VCMD_ENABLE     0xc0086b32u
#define DIJUN_VENC_IOCH_GET_VCMD_PARAMETER  0xc0086b1cu
#define DIJUN_VDEC_IOCH_GET_VCMD_PARAMETER  0xc0087618u
#define DIJUN_VCMD_GET_VCMD_PARAM           0xc008762eu
#define DIJUN_VCMD_GET_CONFIG_PARAM         0xc008762fu

#define DIJUN_VCMD_MODULE_ENCODER 0u
#define DIJUN_VCMD_MODULE_IM      1u
#define DIJUN_VCMD_MODULE_DECODER 2u

/* Verified XRING O1 VCMD Hardware Version IDs (real silicon + reference VC8000E) */
#define DIJUN_VPU_DEC_ASIC_ID_XRING_O1     0x43421001ULL
#define DIJUN_VPU_DEC_ASIC_ID_XRING_O1_ALT 0x43421500ULL /* Silicon revision VDEC VCMD HW version */
#define DIJUN_VPU_ENC_ASIC_ID_XRING_O1     0x43421500ULL /* Real dijun silicon VCMD HW version @ +0x24 */
#define DIJUN_VPU_ENC_ASIC_ID_VC8000E_ALT  0x43421102ULL /* Reference VC8000E VCMD HW version */

static inline int dijun_vpu_is_known_dec_asic_id(uint64_t id)
{
    return (id == DIJUN_VPU_DEC_ASIC_ID_XRING_O1 ||
            id == DIJUN_VPU_DEC_ASIC_ID_XRING_O1_ALT) ? 1 : 0;
}

static inline int dijun_vpu_is_known_enc_asic_id(uint64_t id)
{
    return (id == DIJUN_VPU_ENC_ASIC_ID_XRING_O1 ||
            id == DIJUN_VPU_ENC_ASIC_ID_VC8000E_ALT) ? 1 : 0;
}

/* BUG-VENC-0 FIX: Exact 56-byte kernel struct config_parameter from vcx_driver.h:375-393.
 * W43 used a 48B struct and misread +0x1c (status_axife_addr[0] = 0x08c0) while overflowing 8B!
 * Authoritative vcmd_hw_version_id is at +0x24. */
struct dijun_venc_vcmd_cfg_param_v2 {
    uint16_t module_type;              /* +0x00: in = 0 (VCMD_TYPE_ENCODER) */
    uint16_t vcmd_core_num;            /* +0x02: out = VENC VCMD core count */
    uint16_t submodule_main_addr;      /* +0x04: 0x1000 */
    uint16_t status_main_addr;         /* +0x06 */
    uint16_t submodule_dec400_addr;    /* +0x08 */
    uint16_t status_dec400_addr;       /* +0x0a */
    uint16_t submodule_L2Cache_addr;   /* +0x0c */
    uint16_t status_L2Cache_addr;      /* +0x0e */
    uint16_t submodule_MMU_addr[2];    /* +0x10..+0x12 */
    uint16_t status_MMU_addr[2];       /* +0x14..+0x16 */
    uint16_t submodule_axife_addr[2];  /* +0x18..+0x1a (0x2000) */
    uint16_t status_axife_addr[2];     /* +0x1c..+0x1e (0x08c0 -> W43 misread source) */
    uint16_t submodule_ufbc_addr;      /* +0x20 (0x1c00) */
    uint16_t status_ufbc_addr;         /* +0x22 */
    uint32_t vcmd_hw_version_id;       /* +0x24: TRUE VENC VCMD hardware version ID */
    uint32_t vcmd_priority[4];         /* +0x28..+0x34 */
};

struct dijun_vdec_vcmd_cfg_param {
    uint16_t module_type;              /* +0x00: in = 2 (VCMD_TYPE_DECODER) */
    uint16_t vcmd_core_num;            /* +0x02: out = VDEC VCMD core count */
    uint16_t submodule_main_addr;      /* +0x04 */
    uint16_t submodule_dec400_addr;    /* +0x06 */
    uint16_t submodule_L2Cache_addr;   /* +0x08 */
    uint16_t submodule_MMU_addr;       /* +0x0a */
    uint32_t config_status_cmdbuf_id;  /* +0x0c */
    uint32_t vcmd_hw_version_id;       /* +0x10: out = VDEC VCMD HW version ID */
    uint32_t reserved_tail;            /* +0x14: total 24B */
};

struct dijun_vpu_dma_buf {
    int32_t  fd;        /* +0x00 */
    int32_t  _pad0;     /* +0x04 */
    uint64_t iova;      /* +0x08 */
    int32_t  flag;      /* +0x10: 1 = VENC (media2_smmu), 2 = VDEC (media1_smmu) */
    int32_t  _pad1;     /* +0x14 */
};

#define DIJUN_VPU_MEMMAP_IOVA       0xc0185601u
#define DIJUN_VPU_MEMUNMAP_IOVA     0xc0185602u
#define DIJUN_VPU_MEMMAP_ABNORMAL   0x00005603u
#define DIJUN_VPU_MEMMAP_FLAG_ENC   1
#define DIJUN_VPU_MEMMAP_FLAG_DEC   2

/* ---- Verified VC8000E (`libvpuenc.so` / `libvpusdk.so`) Constants & Structs ---- */
#define DIJUN_VCENC_CODEC_HEVC               0u
#define DIJUN_VCENC_CODEC_H264               1u
#define DIJUN_VCENC_CODEC_AV1                2u /* Rejected by libvpuenc.so CheckCfg */
#define DIJUN_VCENC_CODEC_VP9                3u /* Rejected by libvpuenc.so CheckCfg */

/* BUG-VENC-3 FIX: streamType=0 is VCENC_BYTE_STREAM (Annex-B 00 00 00 01); 1 is NAL_UNIT_STREAM! */
#define DIJUN_VCENC_BYTE_STREAM              0u
#define DIJUN_VCENC_NAL_UNIT_STREAM          1u

#define DIJUN_VCENC_CHROMA_IDC_400           0u
#define DIJUN_VCENC_CHROMA_IDC_420           1u

#define DIJUN_VCENC_YUV420_PLANAR            0u
#define DIJUN_VCENC_YUV420_SEMIPLANAR        1u /* NV12 8-bit */
#define DIJUN_VCENC_YUV420_SEMIPLANAR_VU     2u /* NV21 8-bit */
#define DIJUN_VCENC_YUV420_MSB_101010        37u /* 0x25: P010 10-bit MSB-aligned */
#define DIJUN_VCENC_INTRA_FRAME              1u
#define DIJUN_VCENC_PREDICTED_FRAME          0u

#define DIJUN_VCENC_CFG_ALLOC_BYTES          1024u
#define DIJUN_VCENC_CODING_ALLOC_BYTES       2048u
#define DIJUN_VCENC_RC_ALLOC_BYTES           512u
#define DIJUN_VCENC_PREPROC_ALLOC_BYTES      4096u
#define DIJUN_VCENC_IN_ALLOC_BYTES           4096u
#define DIJUN_VCENC_OUT_ALLOC_BYTES          1024u
/* R5 full-chain static audit (VCEncStrmStart @ 0x76da8 & StrmEncodeCheckPara @ 0x89970):
 * both enforce (outBufSize >> 10) >= 11 -> hard floor is 11264 B (11 KiB), NOT 10241 B! */
#define DIJUN_VCENC_MIN_OUTBUF_BYTES         11264u
/* R5 P0 (R4-Bug #1) & P1 preventive defaults verified against OS4 libvpuenc.so::SetParameter
 * (0x6933c..0x693d8, 0x69d64..0x69d8c) & libvpusdk.so::vce_default_opts_video (0x52cd8):
 *   - cfg+0xb4 (cuInfoVersion) = -1 (0xffffffffu, AUTO): avoids -3 on asic_cfg->cuInfoVersion > 0
 *   - cfg+0x88 = 16u, cfg+0x8c = 12u: prevents sub #4 -> -4 underflow in SPS on 0x43421500 */
#define DIJUN_VCENC_CU_INFO_VER_AUTO         0xffffffffu
#define DIJUN_VCENC_SPS_DEFAULT_88           16u
#define DIJUN_VCENC_SPS_DEFAULT_8C           12u
#define DIJUN_VCENC_CML_ALLOC_BYTES          0x5c18u /* 23576B OS4 libvpusdk commandLine_s (vce_init_video @ 0x28a58) */
#define DIJUN_VCENC_DEFAULT_HW_BUILD_ID      0x80006010u /* VC8000E V60 build ID threshold (InitGopConfigs @ 0x30e18) */
#define DIJUN_VCENC_GOP_PIC_CFG_BYTES        0x1200u /* 4608B */
#define DIJUN_VCENC_GOP_SPECIAL_CFG_BYTES    0x0700u /* 1792B */
#define DIJUN_VCENC_GOP_CFG_OFFSET_OFF       0x0064u /* VCEncIn + 0xfc (= +0x98 + 0x64, vce_init_video @ 0x292c8) */
#define DIJUN_VCENC_GOP_BLOB_BYTES           0x0088u /* 136B: VCEncIn + 0x98 .. +0x11f (SavePicCfg @ 0x8e284..0x8e2cc) */
/* EWLMallocLinear mem_type subtype @ +0x32 (libvpuenc.so @ 0x23444 table) */
#define DIJUN_EWL_MEM_TYPE_IN_SURFACE        (1u << 16)  /* EWL_MEM_USAGE_IN_SURFACE */
#define DIJUN_EWL_MEM_TYPE_OUT_STRM          (13u << 16) /* EWL_MEM_USAGE_OUT_STRM */

/* Populate OS4 libvpusdk.so commandLine_s (x1) for InitGopConfigs @ 0x306ec.
 * Verified against vce_init_video @ 0x289e8, vce_set_opts_video @ 0x2fbf0,
 * vce_default_opts_video @ 0x52cd8, and InitGopConfigs @ 0x306ec..0x31c90. */
static inline void dijun_vcenc_init_cml_v2(uint8_t *cml, uint32_t vc_codec, uint32_t hw_build_id)
{
    if (!cml) return;
    memset(cml, 0, DIJUN_VCENC_CML_ALLOC_BYTES);
    uint32_t eff_codec = (vc_codec == DIJUN_VCENC_CODEC_H264)
                             ? DIJUN_VCENC_CODEC_H264
                             : DIJUN_VCENC_CODEC_HEVC;
    uint32_t eff_hw_id = (hw_build_id != 0u) ? hw_build_id : DIJUN_VCENC_DEFAULT_HW_BUILD_ID;
    int32_t  neg_one   = -1;
    int32_t  neg_255   = -255;
    uint32_t u_zero    = 0u;
    const void *null_p = NULL;

    memcpy(cml + 0x0000u, &eff_codec, 4u); /* +0x00: outputFormat (0=HEVC, 1=H264) */
    memcpy(cml + 0x002cu, &eff_hw_id, 4u); /* +0x2c: hw_build_id (>= 0x80006010u V60 RPS table) */
    memcpy(cml + 0x5388u, &neg_one, 4u);   /* +0x5388: bFrameQpDelta = -1 (skip B-QP override) */
    memcpy(cml + 0x53e4u, &u_zero, 4u);    /* +0x53e4: interlacedFrame = 0 */
    memcpy(cml + 0x53fcu, &u_zero, 4u);    /* +0x53fc: longTermGap = 0 */
    memcpy(cml + 0x5400u, &null_p, sizeof(void *)); /* +0x5400: gopCfg = NULL (use RpsDefault_*) */
    memcpy(cml + 0x5408u, &u_zero, 4u);    /* +0x5408: gopLowdelay = 0 (mutated to 1 on gopSize==1) */
    memcpy(cml + 0x540cu, &neg_255, 4u);   /* +0x540c: ltrInterval = -255 (DEFAULT) */
    memcpy(cml + 0x5418u, &neg_255, 4u);   /* +0x5418: longTermPicRate = -255 (cmn #0xff skips LTR) */
    memcpy(cml + 0x55dcu, &u_zero, 4u);    /* +0x55dc: gopSkip = 0 */
    memcpy(cml + 0x5978u, &u_zero, 4u);    /* +0x5978: svctLevel = 0 */
    memcpy(cml + 0x5b58u, &u_zero, 4u);    /* +0x5b58: lowdelayB = 0 */
    cml[0x5b60u] = 0u;                     /* +0x5b60: rpsLpFlags = 0 */
}

/* BUG-VENC-6 FIX: Exact 72-byte EWLLinearMem verified against EWLMallocLinear @ 0xa884c
 * & EWLFreeLinear @ 0xaad20 (strictly distinct from DWLLinearMem!). */
struct dijun_ewl_linear_mem {
    uint32_t *virtualAddress;    /* +0x00 */
    uint64_t  busAddress;        /* +0x08 */
    uint64_t  size;              /* +0x10 (u64!) */
    uint32_t *allocVirtualAddr;  /* +0x18 */
    uint64_t  allocBusAddr;      /* +0x20 */
    uint64_t  reserved_28;       /* +0x28 */
    uint32_t  mem_type;          /* +0x30 (+0x32 high16 = subtype) */
    uint32_t  reserved_34;       /* +0x34 */
    uint64_t  total_size;        /* +0x38 */
    int32_t   dma_buf_fd;        /* +0x40 (released by EWLFreeLinear @ 0xaad20) */
    uint32_t  sfd;               /* +0x44 */
};

/* ---- Verified VC8000D (`libvpudec.so` / `libvpusdk.so`) Constants & Offsets ---- */
#define DIJUN_DWL_CLIENT_TYPE_H264_DEC   1u
#define DIJUN_DWL_CLIENT_TYPE_VP9_DEC   11u
#define DIJUN_DWL_CLIENT_TYPE_HEVC_DEC  12u
#define DIJUN_DWL_CLIENT_TYPE_AV1_DEC   17u /* 0x11: Av1DecInit @ 0x840ec */

#define DIJUN_VCDEC_CODEC_VP9            4u /* -> Vp9DecInit */
#define DIJUN_VCDEC_CODEC_HEVC           5u /* -> HevcDecInit */
#define DIJUN_VCDEC_CODEC_H264           6u /* -> H264DecInit */
#define DIJUN_VCDEC_CODEC_AV1            9u /* -> Av1DecInit @ 0x75750 */

#define DIJUN_VCDEC_OK                   0
#define DIJUN_VCDEC_STRM_PROCESSED       1
#define DIJUN_VCDEC_PIC_RDY              2
#define DIJUN_VCDEC_PIC_DECODED          3
#define DIJUN_VCDEC_HDRS_RDY             4
#define DIJUN_VCDEC_PENDING_FLUSH        8
#define DIJUN_VCDEC_NONREF_PIC_SKIPPED   9
#define DIJUN_VCDEC_END_OF_STREAM       10
#define DIJUN_VCDEC_WAITING_FOR_BUFFER  12
#define DIJUN_VCDEC_ABORTED             14
#define DIJUN_VCDEC_FLUSHED             15
#define DIJUN_VCDEC_NO_DECODING_BUFFER  16
#define DIJUN_VCDEC_RESOLUTION_CHANGED  17
#define DIJUN_VCDEC_PARAM_SET_PARSED    19
#define DIJUN_VCDEC_SEI_PARSED          20

#define DIJUN_DWL_MEM_TYPE_CPU           0u
#define DIJUN_DWL_MEM_TYPE_DPB           2u
#define DIJUN_DWL_MEM_TYPE_VPU_CPU       6u
#define DIJUN_DEC_ALIGN_64B              6u
#define DIJUN_PP_TILED_LINEAR            0u
#define DIJUN_PP_TILED_16X16             2u

#define DIJUN_VCDEC_CFG_ALLOC_BYTES          0x1070u
/* R2-Bug #1 FIX: OS4 libvpudec.so::{Hevc,H264,Av1}DecGetBufferInfo empirically runs
 * memset(buf_info, 0, 0x3f0) (1008 B). Allocate 4096 B (3088 B headroom) to permanently
 * eliminate the 496 B stack/heap overflow and PAC autiasp SIGILL! */
#define DIJUN_VCDEC_BUF_INFO_BYTES           0x1000u
_Static_assert(DIJUN_VCDEC_BUF_INFO_BYTES >= 0x3f0u, "VCDecGetBufferInfo requires >= 0x3f0 bytes");
#define DIJUN_VCDEC_INIT_OFF_COMPRESSOR      0x018u /* use_video_compressor (RFC internal DPB) */
#define DIJUN_VCDEC_DEC_CFG_OFFSET           0x0d0u
#define DIJUN_VCDEC_SET_OFF_PPU0_EN          0x000u
#define DIJUN_VCDEC_SET_OFF_PPU0_TILED       0x004u /* 0=linear, 2=TILED16x16 (AFBC) */
#define DIJUN_VCDEC_SET_OFF_PPU0_CR1ST       0x010u /* 0=NV12, 1=NV21 */
#define DIJUN_VCDEC_SET_OFF_PPU0_PLANAR      0x024u /* 0=semiplanar */
#define DIJUN_VCDEC_SET_OFF_PPU0_ALIGN       0x028u /* 6=DEC_ALIGN_64B */
#define DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE     0x0c8u /* PpUnitSetIntConfig @ 0x6fc8c */
#define DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE     0x0ccu /* PpUnitSetIntConfig @ 0x6fc94 */
#define DIJUN_VCDEC_SET_OFF_PPU0_OUT_P010    0x0f8u /* PpUnitSetIntConfig @ 0x6fcf4: 1=MSB P010 */
#define DIJUN_VCDEC_SET_OFF_PPU0_CUT_8BITS   0x100u /* PpUnitSetIntConfig @ 0x6fcfc */
#define DIJUN_VCDEC_SET_OFF_PPU0_VRANGE      0x128u
#define DIJUN_VCDEC_SET_OFF_PPU0_FILTER      0x184u
#define DIJUN_VCDEC_SET_OFF_PPU0_FXPARM      0x188u
#define DIJUN_VCDEC_SET_OFF_PPU0_FYPARM      0x18cu
#define DIJUN_VCDEC_SET_OFF_PPU0_COMP        0x1a0u /* PpUnitSetIntConfig @ 0x6f9b0: 1=PP0 HW_AFBC */
#define DIJUN_VCDEC_SET_OFF_PPU0_CHROMA      0x1d0u
#define DIJUN_VCDEC_SET_OFF_PPU0_ALPHA       0x2b0u
#define DIJUN_VCDEC_SET_OFF_ALIGN            0xd30u
#define DIJUN_VCDEC_SET_OFF_EN_FLAG          0xd34u
#define DIJUN_VCDEC_SET_OFF_DIS_SLICE        0xd38u
#define DIJUN_VCDEC_SET_OFF_FMT_TAG          0xd3cu
#define DIJUN_VCDEC_SET_OFF_CHROMA_FMT       0xd44u
#define DIJUN_VCDEC_SET_OFF_SEP_PP           0xeb4u

/* DecHwFeatures offsets verified against libvpudec.so::feature_list @ 0x127c7c (stride 0x2dc = 732B) */
#define DIJUN_DEC_FEAT_BYTES                 0x2dcu
#define DIJUN_DEC_FEAT_OFF_HEVC              0x008u
#define DIJUN_DEC_FEAT_OFF_HEVC_MAIN10       0x00cu
#define DIJUN_DEC_FEAT_OFF_VP9               0x014u
#define DIJUN_DEC_FEAT_OFF_VP9_PROFILE2      0x018u
#define DIJUN_DEC_FEAT_OFF_H264              0x020u
#define DIJUN_DEC_FEAT_OFF_H264_HIGH10       0x024u
#define DIJUN_DEC_FEAT_OFF_JPEG              0x040u
#define DIJUN_DEC_FEAT_OFF_AV1               0x068u
#define DIJUN_DEC_FEAT_OFF_AV1_MAX_W         0x078u
#define DIJUN_DEC_FEAT_OFF_AV1_MAX_H         0x07cu
#define DIJUN_DEC_FEAT_OFF_HEVC_MAX_W        0x080u
#define DIJUN_DEC_FEAT_OFF_HEVC_MAX_H        0x084u
#define DIJUN_DEC_FEAT_OFF_VP9_MAX_W         0x088u
#define DIJUN_DEC_FEAT_OFF_VP9_MAX_H         0x08cu
#define DIJUN_DEC_FEAT_OFF_H264_MAX_W        0x090u
#define DIJUN_DEC_FEAT_OFF_H264_MAX_H        0x094u
#define DIJUN_DEC_FEAT_OFF_ADDR64            0x0f0u
#define DIJUN_DEC_FEAT_OFF_RFC               0x0f4u
#define DIJUN_DEC_FEAT_OFF_LOW_LATENCY       0x0fcu
#define DIJUN_DEC_FEAT_OFF_FMT_P010          0x1f0u
#define DIJUN_DEC_FEAT_OFF_PP0_COMP          0x22cu

#define DIJUN_VCDEC_PIC_PPU_SIZE             0x3a88u
#define DIJUN_VCDEC_PIC_OFF_SEQ_W            0x020u
#define DIJUN_VCDEC_PIC_OFF_SEQ_H            0x024u
#define DIJUN_VCDEC_PIC_OFF_CROP_X           0x05cu
#define DIJUN_VCDEC_PIC_OFF_CROP_W           0x060u
#define DIJUN_VCDEC_PIC_OFF_CROP_Y           0x064u
#define DIJUN_VCDEC_PIC_OFF_CROP_H           0x068u
#define DIJUN_VCDEC_PIC_OFF_LUMA_VA          0x978u
#define DIJUN_VCDEC_PIC_OFF_LUMA_BA          0x980u
#define DIJUN_VCDEC_PIC_OFF_CHROMA_VA        0x9c0u
#define DIJUN_VCDEC_PIC_OFF_CHROMA_BA        0x9c8u
#define DIJUN_VCDEC_PIC_OFF_PIC_ID           0xb9cu
#define DIJUN_VCDEC_PIC_OFF_WIDTH            0xc6cu
#define DIJUN_VCDEC_PIC_OFF_HEIGHT           0xc70u
#define DIJUN_VCDEC_PIC_OFF_STRIDE           0xc74u
#define DIJUN_VCDEC_PIC_OFF_STRIDE_CH        0xc78u

struct dijun_dwl_linear_mem {
    uint32_t *virtual_address; /* +0x00: NULL allowed for external DMA-BUF (SwCheckBufferValid @ 0x5ed70) */
    uint64_t  bus_address;     /* +0x08: >= 0x40 and 16B-aligned */
    uint64_t  size;            /* +0x10 */
    uint64_t  logical_size;    /* +0x18 */
    uint32_t  mem_type;        /* +0x20 */
    int32_t   _pad_24;         /* +0x24 */
    uint64_t  priv_handle;     /* +0x28 */
    int32_t   dma_buf_fd;      /* +0x30 */
    uint8_t   pad[44];         /* total 96B */
};

#ifndef DMA_HEAP_IOCTL_ALLOC
struct dijun_dma_heap_allocation_data {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
};
#define DIJUN_DMA_HEAP_IOCTL_ALLOC 0xc0184800u
#endif

#ifndef DMA_BUF_IOCTL_SYNC
struct dijun_dma_buf_sync {
    uint64_t flags;
};
#define DIJUN_DMA_BUF_IOCTL_SYNC 0x40086200u
#define DIJUN_DMA_BUF_SYNC_READ  1ull
#define DIJUN_DMA_BUF_SYNC_WRITE 2ull
#define DIJUN_DMA_BUF_SYNC_RW    3ull
#define DIJUN_DMA_BUF_SYNC_START 0ull
#define DIJUN_DMA_BUF_SYNC_END   4ull
#endif

/* ---- Canonical 24B Wire Header & v1/v2 Payloads ---- */

struct dijun_vpu_hdr {
    uint32_t magic;
    uint16_t version;
    uint8_t  subsys;
    uint8_t  msg_type;
    uint16_t opcode;
    uint16_t fd_count;
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;
} __attribute__((packed));

struct dijun_vpu_probe_resp {
    uint32_t hw_vdec_open;
    uint32_t hw_venc_open;
    uint32_t hw_memmap_open;
    uint32_t hw_dmabuf_helper_open;
    uint32_t hw_dma_heap_open;
    uint32_t vcmd_supported;
    uint32_t dec_mc_cores;
    uint32_t enc_mc_cores;
    uint64_t dec_asic_id;
    uint64_t enc_asic_id;
    uint64_t dec_subsys_cfg;
    uint32_t os4_vpusdk_ready;
    uint32_t backend_flags;
    char     dec_dev[32];
    char     enc_dev[32];
    char     backend_desc[64];
};

struct dijun_vpu_probe_resp_v2 {
    struct dijun_vpu_probe_resp base; /* Prefix byte-compatible with v1 */
    uint32_t dec_hw_build_id;
    uint32_t dec_caps_mask;           /* DIJUN_VPU_CAP_DEC_* */
    uint32_t enc_caps_mask;           /* DIJUN_VPU_CAP_ENC_* */
    uint32_t dec_max_width;
    uint32_t dec_max_height;
    uint32_t enc_max_width;
    uint32_t enc_max_height;
    uint32_t max_ext_out_bufs;        /* 34 */
};

struct dijun_vpu_alloc_req {
    uint32_t size;
    uint32_t flags;
    uint32_t alignment;
    uint32_t reserved;
};

struct dijun_vpu_alloc_resp {
    uint32_t size;
    uint32_t heap_used;
    uint64_t handle_id;
};

struct dijun_vpu_create_req {
    uint32_t codec_type;
    uint32_t is_encoder;
    uint32_t width;
    uint32_t height;
    uint32_t bitrate;
    uint32_t fps;
    uint32_t color_format;
    uint32_t profile;
};

struct dijun_vpu_create_req_v2 {
    uint32_t codec_type;
    uint32_t is_encoder;
    uint32_t width;
    uint32_t height;
    uint32_t bitrate;
    uint32_t fps;
    uint32_t color_format;
    uint32_t profile;
    uint32_t flags;         /* DIJUN_VPU_FLAG_EXT_POOL_MODE | AFBC_OUT | AFBC_IN | RPU_ATTACHED */
    uint32_t bit_depth;     /* 8 or 10 */
    uint32_t max_b_frames;
    uint32_t reserved_v2;
};

struct dijun_vpu_create_resp {
    uint32_t session_id;
    uint32_t in_buf_size;
    uint32_t out_buf_size;
    uint32_t hw_session_active;
    uint32_t stride;
    uint32_t slice_height;
};

struct dijun_vpu_create_resp_v2 {
    uint32_t session_id;
    uint32_t in_buf_size;
    uint32_t out_buf_size;
    uint32_t hw_session_active;
    uint32_t stride;
    uint32_t slice_height;
    uint32_t min_out_bufs;
    uint32_t active_flags;
    uint32_t affinity_worker;
    uint32_t reserved_v2;
};

struct dijun_vpu_reg_buf_req {
    uint32_t session_id;
    uint32_t pool_gen;
    uint32_t buf_id;
    uint32_t size;
    uint32_t stride_bytes;
    uint32_t chroma_stride;
    uint32_t slice_height;
    uint32_t color_format;
    uint32_t flags;
    uint32_t reserved;
};

struct dijun_vpu_reg_buf_resp {
    uint32_t registered;
    uint32_t slot_index;
    uint64_t iova;
};

struct dijun_vpu_return_buf_req {
    uint32_t session_id;
    uint32_t pool_gen;
    uint32_t buf_id;
    uint32_t flags;
};

struct dijun_vpu_return_buf_resp {
    uint32_t returned;
    uint32_t reserved;
};

struct dijun_vpu_unreg_pool_req {
    uint32_t session_id;
    uint32_t pool_gen; /* 0xFFFFFFFFu = all generations */
};

struct dijun_vpu_unreg_pool_resp {
    uint32_t unmapped_count;
    uint32_t active_pool_gen;
};

struct dijun_vpu_process_req {
    uint32_t session_id;
    uint32_t in_bytes_used;
    uint32_t in_offset;
    uint32_t out_capacity;
    uint32_t flags;
    uint32_t width;
    uint32_t height;
    uint32_t reserved; /* bit31=1 => bits[30:24]=DIJUN_VPU_FMT_*, bits[23:0]=stride_bytes */
    int64_t  timestamp_us;
};

struct dijun_vpu_process_req_v2 {
    uint32_t session_id;
    uint32_t in_bytes_used;
    uint32_t in_offset;
    uint32_t out_capacity;
    uint32_t flags;
    uint32_t width;
    uint32_t height;
    uint32_t reserved;
    int64_t  timestamp_us;
    uint32_t target_bitrate; /* >0 = dynamic bitrate update */
    uint32_t target_fps;     /* >0 = dynamic fps update */
};

struct dijun_vpu_process_resp {
    uint32_t out_bytes_written;
    uint32_t out_flags;
    uint32_t out_width;
    uint32_t out_height;
    uint32_t frame_index;
    uint32_t backend_used;
    int64_t  timestamp_us;
};

struct dijun_vpu_process_resp_v2 {
    /* First 32B layout-identical to dijun_vpu_process_resp */
    uint32_t out_bytes_written;
    uint32_t out_flags;
    uint32_t out_width;
    uint32_t out_height;
    uint32_t frame_index;
    uint32_t backend_used;
    int64_t  timestamp_us;
    /* v2 extension (+0x20 .. +0x47, total 72B) */
    uint32_t out_pool_gen;
    uint32_t out_buf_id;
    uint32_t out_stride_bytes;
    uint32_t out_slice_height;
    uint32_t crop_x;
    uint32_t crop_y;
    uint32_t crop_w;
    uint32_t crop_h;
    uint32_t out_color_format;
    uint32_t rpu_len; /* >0 => raw HEVC NAL_UNSPEC62 RPU appended immediately after resp_v2 */
};

struct dijun_vpu_destroy_req {
    uint32_t session_id;
    uint32_t reserved;
};

struct dijun_vpu_destroy_resp {
    uint32_t destroyed;
    uint32_t reserved;
};

struct dijun_vpu_flush_req {
    uint32_t session_id;
    uint32_t port_mask;
};

struct dijun_vpu_flush_resp {
    uint32_t flushed;
    uint32_t reserved;
};

struct dijun_vpu_sys_ops {
    int (*open_fn)(const char *path, int flags, ...);
    int (*ioctl_fn)(int fd, unsigned long req, void *arg);
    int (*close_fn)(int fd);
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_vpu_hdr) == 24u, "dijun_vpu_hdr must be 24B");
_Static_assert(sizeof(struct dijun_vpu_dma_buf) == 24u, "dijun_vpu_dma_buf must be 24B");
_Static_assert(offsetof(struct dijun_vpu_dma_buf, fd) == 0u, "fd @ +0x00");
_Static_assert(offsetof(struct dijun_vpu_dma_buf, iova) == 8u, "iova @ +0x08");
_Static_assert(offsetof(struct dijun_vpu_dma_buf, flag) == 16u, "flag @ +0x10");

_Static_assert(sizeof(struct dijun_venc_vcmd_cfg_param_v2) == 56u, "venc cfg_param_v2 must be 56B");
_Static_assert(offsetof(struct dijun_venc_vcmd_cfg_param_v2, status_axife_addr) == 0x1cu, "axife status @ +0x1c");
_Static_assert(offsetof(struct dijun_venc_vcmd_cfg_param_v2, submodule_ufbc_addr) == 0x20u, "ufbc @ +0x20");
_Static_assert(offsetof(struct dijun_venc_vcmd_cfg_param_v2, vcmd_hw_version_id) == 0x24u, "hw_ver @ +0x24");
_Static_assert(offsetof(struct dijun_venc_vcmd_cfg_param_v2, vcmd_priority) == 0x28u, "prio @ +0x28");

_Static_assert(sizeof(struct dijun_vdec_vcmd_cfg_param) == 24u, "vdec_vcmd_cfg_param == 24B");
_Static_assert(offsetof(struct dijun_vdec_vcmd_cfg_param, vcmd_hw_version_id) == 0x10u, "vdec hw_ver @ +0x10");

_Static_assert(sizeof(struct dijun_ewl_linear_mem) == 72u, "EWLLinearMem == 72B");
_Static_assert(offsetof(struct dijun_ewl_linear_mem, virtualAddress) == 0x00u, "ewl va @ +0x00");
_Static_assert(offsetof(struct dijun_ewl_linear_mem, busAddress) == 0x08u, "ewl ba @ +0x08");
_Static_assert(offsetof(struct dijun_ewl_linear_mem, size) == 0x10u, "ewl size @ +0x10");
_Static_assert(offsetof(struct dijun_ewl_linear_mem, allocVirtualAddr) == 0x18u, "ewl alloc_va @ +0x18");
_Static_assert(offsetof(struct dijun_ewl_linear_mem, allocBusAddr) == 0x20u, "ewl alloc_ba @ +0x20");
_Static_assert(offsetof(struct dijun_ewl_linear_mem, mem_type) == 0x30u, "ewl mem_type @ +0x30");
_Static_assert(offsetof(struct dijun_ewl_linear_mem, total_size) == 0x38u, "ewl total_size @ +0x38");
_Static_assert(offsetof(struct dijun_ewl_linear_mem, dma_buf_fd) == 0x40u, "ewl dma_buf_fd @ +0x40");
_Static_assert(offsetof(struct dijun_ewl_linear_mem, sfd) == 0x44u, "ewl sfd @ +0x44");

_Static_assert(sizeof(struct dijun_dwl_linear_mem) == 96u, "DWLLinearMem == 96B");
_Static_assert(offsetof(struct dijun_dwl_linear_mem, mem_type) == 0x20u, "dwl mem_type @ +0x20");
_Static_assert(offsetof(struct dijun_dwl_linear_mem, dma_buf_fd) == 0x30u, "dwl dma_buf_fd @ +0x30");

_Static_assert(sizeof(struct dijun_vpu_reg_buf_req) == 40u, "reg_buf_req == 40B");
_Static_assert(sizeof(struct dijun_vpu_return_buf_req) == 16u, "return_buf_req == 16B");
_Static_assert(sizeof(struct dijun_vpu_unreg_pool_req) == 8u, "unreg_pool_req == 8B");
_Static_assert(sizeof(struct dijun_vpu_process_resp) == 32u, "process_resp == 32B");
_Static_assert(sizeof(struct dijun_vpu_process_resp_v2) == 72u, "process_resp_v2 == 72B");
_Static_assert(offsetof(struct dijun_vpu_process_resp_v2, out_pool_gen) == 0x20u, "out_pool_gen @ +0x20");
_Static_assert(offsetof(struct dijun_vpu_process_resp_v2, rpu_len) == 0x44u, "rpu_len @ +0x44");
#endif

static inline uint32_t dijun_vpu_clamp_bitrate_ex(uint32_t bps, uint32_t width, uint32_t fps)
{
    uint32_t def_bps = (width > 4096u)
                           ? 80000000u
                           : ((width >= 3840u)
                                  ? ((fps >= 50u) ? 45000000u : 35000000u)
                                  : ((width >= 1920u) ? 12000000u : 4000000u));
    if (bps == 0u) return def_bps;
    if (bps < DIJUN_VPU_MIN_BITRATE_BPS) return DIJUN_VPU_MIN_BITRATE_BPS;
    if (bps > DIJUN_VPU_MAX_BITRATE_BPS_V2) return DIJUN_VPU_MAX_BITRATE_BPS_V2;
    return bps;
}

static inline uint32_t dijun_vpu_clamp_bitrate(uint32_t bps, uint32_t width)
{
    return dijun_vpu_clamp_bitrate_ex(bps, width, 30u);
}

static inline uint32_t dijun_vpu_fmt_is_rgb32(uint32_t fmt)
{
    return (fmt == DIJUN_VPU_FMT_RGBA8888 || fmt == DIJUN_VPU_FMT_BGRA8888) ? 1u : 0u;
}

static inline uint32_t dijun_vpu_fmt_is_p010(uint32_t fmt)
{
    return (fmt == DIJUN_VPU_FMT_P010 || fmt == DIJUN_VPU_FMT_P010_VU) ? 1u : 0u;
}

/* Zero-breaking explicit VUI + HDR Vivid packing inside create_req_v2.reserved_v2 (48B preserved):
 *   bit 31     : 1 = explicit VUI packed
 *   bits [7:0] : colour_primaries (ITU-T H.273, e.g. 1=BT.709, 9=BT.2020)
 *   bits [15:8]: transfer_characteristics (e.g. 1=BT.709, 16=PQ, 18=HLG)
 *   bits [23:16]: matrix_coeffs (e.g. 1=BT.709, 9=BT.2020_NCL)
 *   bit 24     : video_full_range_flag (0=limited, 1=full)
 *   bits [26:25]: hdr_vivid_mode (0=none, 1=HDR10, 2=CUVA_HDR_VIVID) */
static inline uint32_t dijun_vpu_pack_vui_u32(uint8_t primaries, uint8_t transfer,
                                              uint8_t matrix, uint8_t full_range,
                                              uint8_t hdr_mode)
{
    return 0x80000000u |
           ((uint32_t)primaries) |
           (((uint32_t)transfer) << 8) |
           (((uint32_t)matrix) << 16) |
           (((uint32_t)(full_range ? 1u : 0u)) << 24) |
           (((uint32_t)(hdr_mode & 0x3u)) << 25);
}

static inline int dijun_vpu_unpack_vui_u32(uint32_t packed,
                                           uint8_t *out_primaries, uint8_t *out_transfer,
                                           uint8_t *out_matrix, uint8_t *out_full_range,
                                           uint8_t *out_hdr_mode)
{
    if ((packed & 0x80000000u) == 0u) return 0;
    if (out_primaries)  *out_primaries  = (uint8_t)(packed & 0xFFu);
    if (out_transfer)   *out_transfer   = (uint8_t)((packed >> 8) & 0xFFu);
    if (out_matrix)     *out_matrix     = (uint8_t)((packed >> 16) & 0xFFu);
    if (out_full_range) *out_full_range = (uint8_t)((packed >> 24) & 0x1u);
    if (out_hdr_mode)   *out_hdr_mode   = (uint8_t)((packed >> 25) & 0x3u);
    return 1;
}

static inline uint32_t dijun_vpu_aligned_stride_bytes(uint32_t width, uint32_t fmt)
{
    uint32_t bpp = dijun_vpu_fmt_is_rgb32(fmt) ? 4u : (dijun_vpu_fmt_is_p010(fmt) ? 2u : 1u);
    uint32_t raw_bytes = width * bpp;
    return (raw_bytes + 63u) & ~63u;
}

static inline uint32_t dijun_vpu_aligned_stride_pixels(uint32_t width, uint32_t fmt)
{
    uint32_t sb = dijun_vpu_aligned_stride_bytes(width, fmt);
    if (dijun_vpu_fmt_is_rgb32(fmt)) return sb / 4u;
    return dijun_vpu_fmt_is_p010(fmt) ? (sb / 2u) : sb;
}

static inline uint32_t dijun_vpu_dec_in_buf_bytes(uint32_t width, uint32_t height)
{
    uint64_t px = (uint64_t)width * (uint64_t)height;
    if (px > 4096ULL * 2304ULL || width > 4096u || height > 4096u) {
        return DIJUN_VPU_MAX_DEC_BS_BYTES_8K; /* 4 MiB for 8K */
    }
    if (px >= 2560ULL * 1440ULL || width >= 2560u || height >= 2560u) {
        return 2097152u; /* 2 MiB for 4K */
    }
    return 1048576u; /* 1 MiB for <=1080p */
}

/* Matches libvpudec.so::CalcOnePpUnitFBCHeaderPayloadSize @ 0x6e740 */
static inline uint64_t dijun_vpu_calc_afbc_min_bytes(uint32_t width, uint32_t height,
                                                     int is_10bit,
                                                     uint32_t *out_hdr_bytes,
                                                     uint32_t *out_payload_bytes)
{
    uint32_t aligned_w = (width + 15u) & ~15u;
    uint32_t aligned_h = (height + 15u) & ~15u;
    uint64_t num_blocks = (uint64_t)(aligned_w / 16u) * (uint64_t)(aligned_h / 16u);
    uint64_t hdr = (num_blocks * 16ULL + 4095ULL) & ~4095ULL;
    uint64_t payload = num_blocks * (is_10bit ? 512ULL : 384ULL);
    if (out_hdr_bytes) *out_hdr_bytes = (uint32_t)hdr;
    if (out_payload_bytes) *out_payload_bytes = (uint32_t)payload;
    return hdr + payload;
}

/* BUG-VENC-3 FIX: Verified VCEncGetClientType @ 0x96210 lookup table {1, 0, 7, 2} */
static inline uint32_t dijun_vcenc_default_client_type(uint32_t vc_codec)
{
    static const uint32_t k_tbl[4] = { 1u, 0u, 7u, 2u };
    return (vc_codec < 4u) ? k_tbl[vc_codec] : 0u;
}

static inline void dijun_vpu_hdr_init_ver(struct dijun_vpu_hdr *h, uint16_t ver,
                                          uint8_t msg_type, uint16_t opcode,
                                          uint32_t req_id, uint16_t fd_count,
                                          uint32_t payload_len, int32_t status)
{
    memset(h, 0, sizeof(*h));
    h->magic = DIJUN_VPU_MAGIC;
    h->version = ver;
    h->subsys = DIJUN_SUBSYS_VPU;
    h->msg_type = msg_type;
    h->opcode = opcode;
    h->fd_count = fd_count;
    h->req_id = req_id;
    h->payload_len = payload_len;
    h->status = status;
}

static inline void dijun_vpu_hdr_init(struct dijun_vpu_hdr *h, uint8_t msg_type,
                                      uint16_t opcode, uint32_t req_id,
                                      uint16_t fd_count, uint32_t payload_len,
                                      int32_t status)
{
    dijun_vpu_hdr_init_ver(h, DIJUN_VPU_PROTO_VER, msg_type, opcode,
                           req_id, fd_count, payload_len, status);
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPU_PROTO_V2_H */
