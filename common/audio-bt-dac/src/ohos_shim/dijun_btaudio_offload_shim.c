/* SPDX-License-Identifier: Apache-2.0
 * dijun_btaudio_offload_shim.c - Lightweight pure-C11 OHOS musl shim for:
 *   - W47 A2DP Hardware Offload (SBC/AAC/LDAC) + 23-field CSV + 24B StartSessionParams
 *   - W47 HFP mSBC (16kHz) / SWB LC3 (32kHz) + donor .115 AT+BAC / LC3_ASYMMETRY / LC3_ANTIJAM
 *   - W47 ASHA Hearing Aid (SessionType=3, BLE L2CAP CoC 16kHz/24kHz)
 *   - W47 Experimental LE Audio LC3 (SessionType=6/7/9, 14 OS4 profiles + ISO 0x05)
 *   - Post-W48 Wireless Lossless Grand Slam: HiResBt LHDC V5 (0x053A/0x4C35) + Huawei L2HC (0x027D/0x4C37)
 *     + Sony LDAC (0x012D/0x00AA) + LC3 + AAC + SBC unified arbiter, RTP packetizer & ABR controller.
 * Strictly obeys KEEP_STOCK_SCENEBOARD (zero system image or SceneBoard.hap modification).
 */
#define _GNU_SOURCE
#include "dijun_btaudio_offload_shim.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static uint32_t shim_clamp_timeout(uint32_t t) {
    if (t == 0u) return DIJUN_BT_OFFLOAD_DEFAULT_TIMEOUT_MS;
    if (t < DIJUN_BT_OFFLOAD_MIN_TIMEOUT_MS) return DIJUN_BT_OFFLOAD_MIN_TIMEOUT_MS;
    if (t > DIJUN_BT_OFFLOAD_MAX_TIMEOUT_MS) return DIJUN_BT_OFFLOAD_MAX_TIMEOUT_MS;
    return t;
}

static uint32_t read_u32_le(const uint8_t *b) {
    return ((uint32_t)b[0]) | ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

int dijun_bt_offload_decode_start_params(const uint8_t raw[24],
                                         struct dijun_hdi_start_session_params *out) {
    if (!raw || !out) return -EINVAL;
    out->session_type    = read_u32_le(raw + 0);
    out->reserved0       = read_u32_le(raw + 4);
    out->sample_rate_id  = read_u32_le(raw + 8);
    out->bits_per_sample = read_u32_le(raw + 12);
    out->channel_mode    = read_u32_le(raw + 16);
    out->flags           = read_u32_le(raw + 20);
    return 0;
}

int dijun_bt_offload_parse_ext_csv(const char *csv,
                                   struct dijun_ohos_a2dp_offload_codec_info *out_raw,
                                   struct dijun_bt_offload_codec_cfg *out_cfg) {
    if (!csv || !out_cfg) return -EINVAL;
    memset(out_cfg, 0, sizeof(*out_cfg));
    if (out_raw) memset(out_raw, 0, sizeof(*out_raw));

    const char *p = csv;
    const char *eq = strchr(p, '=');
    if (eq && eq < p + 64) p = eq + 1;

    uint32_t vals[23];
    for (int i = 0; i < 23; i++) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p < '0' || *p > '9') return -EINVAL;
        char *endp = NULL;
        unsigned long v = strtoul(p, &endp, 10);
        if (!endp || endp == p) return -EINVAL;
        vals[i] = (uint32_t)v;
        p = endp;
        while (*p == ' ' || *p == '\t') p++;
        if (i < 22) {
            if (*p != ',') return -EINVAL;
            p++;
        } else {
            if (*p != '\0' && *p != ';' && *p != '\n' && *p != '\r') return -EINVAL;
        }
    }

    if (out_raw) {
        out_raw->media_packet_header   = (uint16_t)vals[0];
        out_raw->m_pt                  = (uint8_t)vals[1];
        out_raw->ssrc                  = vals[2];
        out_raw->boundary_flag         = (uint8_t)vals[3];
        out_raw->broadcast_flag        = (uint8_t)vals[4];
        out_raw->codec_type            = vals[5];
        out_raw->max_latency           = (uint16_t)vals[6];
        out_raw->scms_t_enable         = (uint16_t)vals[7];
        out_raw->sample_rate           = vals[8];
        out_raw->encoded_audio_bitrate = vals[9];
        out_raw->bits_per_sample       = (uint8_t)vals[10];
        out_raw->ch_mode               = (uint8_t)vals[11];
        out_raw->acl_hdl               = (uint16_t)vals[12];
        out_raw->l2c_rcid              = (uint16_t)vals[13];
        out_raw->mtu                   = (uint16_t)vals[14];
        for (int k = 0; k < 8; k++) out_raw->codec_specific[k] = (uint8_t)vals[15 + k];
    }

    out_cfg->session_type    = DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC;
    out_cfg->max_latency_ms  = (uint16_t)vals[6];
    if (vals[7] != 0u) out_cfg->flags |= DIJUN_BT_OFFLOAD_FLAG_SCMS_T;
    out_cfg->encoded_bitrate = vals[9];
    out_cfg->acl_handle      = (uint16_t)vals[12];
    out_cfg->l2c_rcid        = (uint16_t)vals[13];
    out_cfg->peer_mtu        = vals[14];
    out_cfg->timeout_ms      = DIJUN_BT_OFFLOAD_DEFAULT_TIMEOUT_MS;

    uint32_t sr_hz = vals[8];
    if (sr_hz == 0u || sr_hz == 1u) sr_hz = 44100u;
    else if (sr_hz == 2u) sr_hz = 48000u;
    else if (sr_hz == 4u) sr_hz = 88200u;
    else if (sr_hz == 8u) sr_hz = 96000u;
    else if (sr_hz == 16u) sr_hz = 192000u;

    uint8_t bps = (uint8_t)vals[10];
    if (bps == 0u || bps == 1u) bps = 16u;
    else if (bps == 2u) bps = 24u;
    else if (bps == 4u) bps = 32u;

    uint8_t ch_raw = (uint8_t)vals[11];
    uint32_t raw_codec = vals[5];

    if (raw_codec == 6u) {
        out_cfg->codec_type = DIJUN_BT_CODEC_LC3;
        out_cfg->session_type = DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_ENC;
        out_cfg->flags |= DIJUN_BT_OFFLOAD_FLAG_LE_AUDIO;
        out_cfg->specific.lc3.sample_rate_hz = sr_hz;
        return 0;
    }

    if (raw_codec == 0u || (raw_codec == 1u && (vals[15] == 4u || vals[15] == 8u))) {
        out_cfg->codec_type = DIJUN_BT_CODEC_SBC;
        out_cfg->specific.sbc.sample_rate_hz  = sr_hz;
        out_cfg->specific.sbc.channel_mode    = (ch_raw >= 1u && ch_raw <= 4u) ? ch_raw : DIJUN_BT_SBC_CH_JOINT_STEREO;
        out_cfg->specific.sbc.num_subbands    = (vals[15] == 4u || vals[15] == 8u) ? (uint8_t)vals[15] : 8u;
        out_cfg->specific.sbc.block_length    = (vals[16] == 4u || vals[16] == 8u || vals[16] == 12u || vals[16] == 16u)
                                                ? (uint8_t)vals[16] : 16u;
        out_cfg->specific.sbc.alloc_method    = (vals[17] <= 1u) ? (uint8_t)vals[17] : DIJUN_BT_SBC_ALLOC_LOUDNESS;
        out_cfg->specific.sbc.bits_per_sample = bps;
        out_cfg->specific.sbc.min_bitpool     = (vals[18] >= 2u && vals[18] <= 250u) ? vals[18] : 2u;
        out_cfg->specific.sbc.max_bitpool     = (vals[19] >= out_cfg->specific.sbc.min_bitpool && vals[19] <= 250u)
                                                ? vals[19] : 53u;
        if (out_cfg->encoded_bitrate == 0u) out_cfg->encoded_bitrate = 328000u;
    } else if (raw_codec == 1u || raw_codec == 2u) {
        out_cfg->codec_type = DIJUN_BT_CODEC_AAC;
        out_cfg->specific.aac.sample_rate_hz  = sr_hz;
        out_cfg->specific.aac.object_type     = (vals[15] <= 3u) ? (uint8_t)vals[15] : DIJUN_BT_AAC_OBJ_MPEG2_LC;
        out_cfg->specific.aac.channel_mode    = (ch_raw == 1u) ? DIJUN_BT_AAC_CH_MONO : DIJUN_BT_AAC_CH_STEREO;
        out_cfg->specific.aac.vbr_enabled     = (vals[16] != 0u) ? 1u : 0u;
        out_cfg->specific.aac.bits_per_sample = bps;
        out_cfg->specific.aac.drc_enabled     = (vals[17] != 0u) ? 1u : 0u;
        if (out_cfg->encoded_bitrate == 0u) out_cfg->encoded_bitrate = 256000u;
    } else if (raw_codec == 4u || raw_codec == 5u) {
        out_cfg->codec_type = DIJUN_BT_CODEC_LDAC;
        out_cfg->specific.ldac.sample_rate_hz  = sr_hz;
        out_cfg->specific.ldac.channel_mode    = (ch_raw >= 1u && ch_raw <= 3u) ? ch_raw : DIJUN_BT_LDAC_CH_STEREO;
        out_cfg->specific.ldac.quality_index   = (vals[15] <= 3u) ? (uint8_t)vals[15] : DIJUN_BT_LDAC_Q_HIGH;
        out_cfg->specific.ldac.bits_per_sample = bps;
        if (out_cfg->encoded_bitrate == 0u) out_cfg->encoded_bitrate = 990000u;
    } else if (raw_codec == DIJUN_BT_CODEC_LHDC_V5 ||
               raw_codec == DIJUN_BT_LHDCV5_CODEC_ID ||
               raw_codec == 7u || raw_codec == 8u || raw_codec == 10u) {
        uint32_t l_sr = (sr_hz == 88200u) ? 96000u : sr_hz;
        out_cfg->session_type = DIJUN_BT_SESS_A2DP_SW_ENC;
        out_cfg->codec_type = DIJUN_BT_CODEC_LHDC_V5;
        if (dijun_bt_lhdcv5_build_cfg(l_sr, bps,
                                      (vals[15] <= DIJUN_BT_LHDCV5_MAX_BITRATE_INX) ? (uint8_t)vals[15] : 8u,
                                      (uint16_t)((vals[14] >= 300u && vals[14] <= 4096u) ? vals[14] : 990u),
                                      vals[16] != 0u, vals[17] != 0u,
                                      &out_cfg->specific.lhdcv5) != 0) {
            return -EINVAL;
        }
        if (vals[18] == 10u) out_cfg->specific.lhdcv5.interval_ms = 10u;
        if (out_cfg->encoded_bitrate == 0u) out_cfg->encoded_bitrate = 1000000u;
    } else {
        return -EINVAL;
    }
    return 0;
}

int dijun_bt_offload_build_hfp_cfg(uint32_t hfp_codec_type,
                                   uint16_t sco_handle,
                                   bool nrec,
                                   bool lc3_asymmetry,
                                   bool lc3_antijam,
                                   struct dijun_bt_offload_codec_cfg *out_cfg) {
    if (!out_cfg) return -EINVAL;
    memset(out_cfg, 0, sizeof(*out_cfg));
    out_cfg->session_type = DIJUN_BT_SESS_HFP_HW_OFFLOAD;
    out_cfg->codec_type   = hfp_codec_type;
    out_cfg->acl_handle   = sco_handle ? sco_handle : 0x0010u;
    out_cfg->peer_mtu     = 60u;
    out_cfg->encoded_bitrate = 64000u;
    out_cfg->timeout_ms   = DIJUN_BT_OFFLOAD_DEFAULT_TIMEOUT_MS;
    out_cfg->flags        = DIJUN_BT_OFFLOAD_FLAG_HFP_CTRL_CODEC |
                            (nrec ? DIJUN_BT_OFFLOAD_FLAG_HFP_NREC : 0u);
    out_cfg->specific.hfp.call_dir_mask    = DIJUN_BT_HFP_DIR_DUPLEX;
    out_cfg->specific.hfp.data_interval_us = 7500u;
    out_cfg->specific.hfp.bits_per_sample  = 16u;
    out_cfg->specific.hfp.channel_mode     = DIJUN_BT_LC3_CH_MONO;
    out_cfg->specific.hfp.nrec_enabled     = nrec ? 1u : 0u;
    out_cfg->specific.hfp.controller_codec = 1u;

    if (hfp_codec_type == DIJUN_BT_CODEC_HFP_LC3_SWB) {
        out_cfg->specific.hfp.codec_core_id     = DIJUN_BT_CORE_CODEC_LC3;
        out_cfg->specific.hfp.sample_rate_hz    = 32000u;
        out_cfg->specific.hfp.ul_sample_rate_hz = lc3_asymmetry ? 16000u : 32000u;
        out_cfg->specific.hfp.lc3_asymmetry     = lc3_asymmetry ? 1u : 0u;
        out_cfg->specific.hfp.lc3_antijam       = lc3_antijam ? 1u : 0u;
        if (lc3_asymmetry) out_cfg->flags |= DIJUN_BT_OFFLOAD_FLAG_HFP_LC3_ASYMMETRY;
        if (lc3_antijam)   out_cfg->flags |= DIJUN_BT_OFFLOAD_FLAG_HFP_LC3_ANTIJAM;
    } else if (hfp_codec_type == DIJUN_BT_CODEC_HFP_MSBC) {
        out_cfg->specific.hfp.codec_core_id     = DIJUN_BT_CORE_CODEC_MSBC;
        out_cfg->specific.hfp.sample_rate_hz    = 16000u;
        out_cfg->specific.hfp.ul_sample_rate_hz = 16000u;
    } else if (hfp_codec_type == DIJUN_BT_CODEC_HFP_CVSD) {
        out_cfg->specific.hfp.codec_core_id     = DIJUN_BT_CORE_CODEC_CVSD;
        out_cfg->specific.hfp.sample_rate_hz    = 8000u;
        out_cfg->specific.hfp.ul_sample_rate_hz = 8000u;
    } else {
        return -EINVAL;
    }
    return 0;
}

int dijun_bt_offload_parse_hfp_at_bac(const char *at_cmd,
                                      uint16_t sco_handle,
                                      struct dijun_bt_offload_codec_cfg *out_cfg) {
    if (!at_cmd || !out_cfg) return -EINVAL;
    bool has_cvsd = false, has_msbc = false, has_lc3 = false;
    bool asym = (strstr(at_cmd, "LC3_ASYMMETRY") != NULL);
    bool ajam = (strstr(at_cmd, "LC3_ANTIJAM") != NULL);
    if (asym || ajam || strstr(at_cmd, "LC3") != NULL) has_lc3 = true;
    if (strstr(at_cmd, "MSBC") != NULL || strstr(at_cmd, "mSBC") != NULL) has_msbc = true;
    if (strstr(at_cmd, "CVSD") != NULL) has_cvsd = true;

    const char *eq = strstr(at_cmd, "AT+BAC=");
    if (eq) {
        const char *p = eq + 7;
        while (*p != '\0' && *p != ';' && *p != '\r' && *p != '\n') {
            while (*p == ' ' || *p == '\t' || *p == ',') p++;
            if (*p < '0' || *p > '9') break;
            char *endp = NULL;
            unsigned long cid = strtoul(p, &endp, 10);
            if (!endp || endp == p) break;
            if (cid == 1ul) has_cvsd = true;
            else if (cid == 2ul) has_msbc = true;
            else if (cid == 3ul || cid == 4ul) has_lc3 = true;
            p = endp;
        }
    }
    if (has_lc3)  return dijun_bt_offload_build_hfp_cfg(DIJUN_BT_CODEC_HFP_LC3_SWB, sco_handle, true, asym, ajam, out_cfg);
    if (has_msbc) return dijun_bt_offload_build_hfp_cfg(DIJUN_BT_CODEC_HFP_MSBC, sco_handle, true, false, false, out_cfg);
    if (has_cvsd) return dijun_bt_offload_build_hfp_cfg(DIJUN_BT_CODEC_HFP_CVSD, sco_handle, true, false, false, out_cfg);
    return -EINVAL;
}

int dijun_bt_offload_build_asha_cfg(uint32_t sample_rate_hz,
                                    uint8_t channel_mode,
                                    uint16_t coc_psm,
                                    uint16_t l2c_cid,
                                    int8_t volume_db,
                                    uint16_t render_delay_ms,
                                    struct dijun_bt_offload_codec_cfg *out_cfg) {
    if (!out_cfg) return -EINVAL;
    if (sample_rate_hz != 16000u && sample_rate_hz != 24000u) return -EINVAL;
    if (channel_mode != DIJUN_BT_LC3_CH_MONO && channel_mode != DIJUN_BT_LC3_CH_STEREO) return -EINVAL;

    memset(out_cfg, 0, sizeof(*out_cfg));
    out_cfg->session_type    = DIJUN_BT_SESS_HEARING_AID_SW_ENC;
    out_cfg->codec_type      = DIJUN_BT_CODEC_PCM;
    out_cfg->encoded_bitrate = sample_rate_hz * 16u * channel_mode;
    out_cfg->peer_mtu        = 167u;
    out_cfg->l2c_rcid        = l2c_cid;
    out_cfg->timeout_ms      = DIJUN_BT_OFFLOAD_DEFAULT_TIMEOUT_MS;
    if (channel_mode == DIJUN_BT_LC3_CH_STEREO) out_cfg->flags |= DIJUN_BT_OFFLOAD_FLAG_ASHA_BINAURAL;
    out_cfg->specific.asha.sample_rate_hz   = sample_rate_hz;
    out_cfg->specific.asha.data_interval_us = 20000u;
    out_cfg->specific.asha.render_delay_ms  = render_delay_ms;
    out_cfg->specific.asha.coc_psm          = coc_psm ? coc_psm : 0x0080u;
    out_cfg->specific.asha.bits_per_sample  = 16u;
    out_cfg->specific.asha.channel_mode     = channel_mode;
    out_cfg->specific.asha.side_flags       = (channel_mode == DIJUN_BT_LC3_CH_STEREO)
                                              ? DIJUN_BT_ASHA_SIDE_BINAURAL : DIJUN_BT_ASHA_SIDE_LEFT;
    out_cfg->specific.asha.volume_db        = volume_db;
    return 0;
}

int dijun_bt_offload_asha_from_start_params(const struct dijun_hdi_start_session_params *sp,
                                            uint16_t coc_psm,
                                            uint16_t l2c_cid,
                                            struct dijun_bt_offload_codec_cfg *out_cfg) {
    if (!sp || !out_cfg || sp->session_type != DIJUN_BT_SESS_HEARING_AID_SW_ENC) return -EINVAL;
    uint32_t sr = sp->sample_rate_id;
    if (sr == 0u || sr == 4u) sr = 16000u;
    else if (sr == 8u) sr = 24000u;
    uint8_t ch = (sp->channel_mode == 2u) ? DIJUN_BT_LC3_CH_STEREO : DIJUN_BT_LC3_CH_MONO;
    return dijun_bt_offload_build_asha_cfg(sr, ch, coc_psm, l2c_cid, -32, 20u, out_cfg);
}

int dijun_bt_offload_build_lea_profile_cfg(uint32_t session_type,
                                           uint8_t profile_id,
                                           uint16_t cis_handle_l,
                                           uint16_t cis_handle_r,
                                           uint8_t channel_mode,
                                           bool experimental_opt_in,
                                           struct dijun_bt_offload_codec_cfg *out_cfg) {
    if (!out_cfg) return -EINVAL;
    if (session_type != DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_ENC &&
        session_type != DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_DEC &&
        session_type != DIJUN_BT_SESS_LE_AUDIO_BCAST_HW_OFFLOAD_ENC) {
        return -EINVAL;
    }
    const struct dijun_bt_lc3_profile_desc *p = dijun_bt_lc3_get_profile(profile_id);
    if (!p) return -EINVAL;

    uint8_t ch = channel_mode ? channel_mode
                              : (cis_handle_r ? DIJUN_BT_LC3_CH_STEREO : DIJUN_BT_LC3_CH_MONO);
    if (ch < DIJUN_BT_LC3_CH_MONO || ch > DIJUN_BT_LC3_CH_DUAL_MONO) return -EINVAL;

    memset(out_cfg, 0, sizeof(*out_cfg));
    out_cfg->session_type    = session_type;
    out_cfg->codec_type      = DIJUN_BT_CODEC_LC3;
    out_cfg->encoded_bitrate = p->bitrate_bps * (uint32_t)(ch == DIJUN_BT_LC3_CH_MONO ? 1u : 2u);
    out_cfg->peer_mtu        = (uint32_t)p->octets_per_frame * (uint32_t)(ch == DIJUN_BT_LC3_CH_MONO ? 1u : 2u);
    out_cfg->flags           = DIJUN_BT_OFFLOAD_FLAG_LE_AUDIO |
                               (experimental_opt_in ? DIJUN_BT_OFFLOAD_FLAG_LEA_EXPERIMENTAL : 0u);
    out_cfg->timeout_ms      = DIJUN_BT_OFFLOAD_DEFAULT_TIMEOUT_MS;
    out_cfg->acl_handle      = cis_handle_l ? cis_handle_l : 0x0060u;

    out_cfg->specific.lc3.sample_rate_hz     = p->sample_rate_hz;
    out_cfg->specific.lc3.frame_duration_us  = p->frame_duration_us;
    out_cfg->specific.lc3.octets_per_frame   = p->octets_per_frame;
    out_cfg->specific.lc3.blocks_per_sdu     = p->blocks_per_sdu;
    out_cfg->specific.lc3.cig_id             = 1u;
    out_cfg->specific.lc3.cis_id             = 1u;
    out_cfg->specific.lc3.channel_allocation = (ch == DIJUN_BT_LC3_CH_MONO)
                                               ? DIJUN_BT_LOC_FRONT_LEFT : DIJUN_BT_LOC_STEREO;

    out_cfg->lea_ext.iso_handle_r     = cis_handle_r;
    out_cfg->lea_ext.peer_delay_us    = 40000u;
    out_cfg->lea_ext.pcm_bit_depth    = 16u;
    out_cfg->lea_ext.channel_mode     = ch;
    out_cfg->lea_ext.profile_id       = profile_id;
    out_cfg->lea_ext.iso_data_path_id = 1u;
    return 0;
}

int dijun_bt_offload_encode_iso_h4(uint8_t out_hdr[5],
                                   uint16_t conn_handle,
                                   uint8_t pb_flag,
                                   uint8_t ts_flag,
                                   uint16_t data_len) {
    return dijun_bt_iso_encode_h4_hdr(out_hdr, conn_handle, pb_flag, ts_flag, data_len);
}

int dijun_bt_offload_decode_iso_h4(const uint8_t hdr[5],
                                   uint16_t *out_handle,
                                   uint8_t *out_pb,
                                   uint8_t *out_ts,
                                   uint16_t *out_dlen) {
    return dijun_bt_iso_decode_h4_hdr(hdr, out_handle, out_pb, out_ts, out_dlen);
}

static int shim_rpc_raw(struct dijun_bt_offload_client *cli,
                        uint16_t opcode,
                        const void *req_buf, size_t req_len,
                        void *resp_buf, size_t resp_expected_len,
                        bool is_state_resp) {
    if (!cli || cli->sock_fd < 0) return -ENOTCONN;
    if (req_len > DIJUN_SC_MAX_PAYLOAD || resp_expected_len > 256u) return -EINVAL;

    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_SC_MAGIC;
    hdr.version     = DIJUN_SC_VERSION;
    hdr.subsys      = DIJUN_SUBSYS_AUDIO;
    hdr.msg_type    = DIJUN_MSG_REQ;
    hdr.opcode      = opcode;
    hdr.fd_count    = 0u;
    hdr.req_id      = ++cli->req_seq;
    hdr.payload_len = (uint32_t)req_len;

    struct iovec siov[2];
    siov[0].iov_base = &hdr;
    siov[0].iov_len  = sizeof(hdr);
    siov[1].iov_base = (void *)req_buf;
    siov[1].iov_len  = req_len;

    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov    = siov;
    smsg.msg_iovlen = req_len > 0 ? 2 : 1;

    ssize_t sn = -1;
    for (;;) {
        sn = sendmsg(cli->sock_fd, &smsg, MSG_NOSIGNAL);
        if (sn < 0 && errno == EINTR) continue;
        break;
    }
    if (sn != (ssize_t)(sizeof(hdr) + req_len)) {
        int e = (sn < 0 && errno != 0) ? -errno : -EIO;
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = (e == -EAGAIN || e == -EWOULDBLOCK)
                                    ? DIJUN_BT_FALLBACK_ADSP_TIMEOUT
                                    : DIJUN_BT_FALLBACK_BINDER_UNAVAIL;
        return e;
    }

    uint8_t rbuf[sizeof(struct dijun_sc_hdr) + 256u];
    struct iovec riov = { .iov_base = rbuf, .iov_len = sizeof(rbuf) };
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov    = &riov;
    rmsg.msg_iovlen = 1;

    ssize_t rn = -1;
    for (;;) {
        rn = recvmsg(cli->sock_fd, &rmsg, MSG_TRUNC);
        if (rn < 0 && errno == EINTR) continue;
        break;
    }
    if (rn < (ssize_t)sizeof(struct dijun_sc_hdr)) {
        int e = (rn < 0 && errno != 0) ? -errno : -ECONNRESET;
        if (e == -EAGAIN || e == -EWOULDBLOCK) e = -ETIMEDOUT;
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = (e == -ETIMEDOUT)
                                    ? DIJUN_BT_FALLBACK_ADSP_TIMEOUT
                                    : DIJUN_BT_FALLBACK_BINDER_UNAVAIL;
        return e;
    }

    struct dijun_sc_hdr rhdr;
    memcpy(&rhdr, rbuf, sizeof(rhdr));
    if (rhdr.magic != DIJUN_SC_MAGIC || rhdr.version != DIJUN_SC_VERSION ||
        rhdr.req_id != hdr.req_id) {
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = DIJUN_BT_FALLBACK_BINDER_UNAVAIL;
        return -EPROTO;
    }

    if (rhdr.payload_len == resp_expected_len && (size_t)rn == sizeof(rhdr) + resp_expected_len) {
        if (resp_buf && resp_expected_len > 0u) {
            memcpy(resp_buf, rbuf + sizeof(rhdr), resp_expected_len);
        }
        if (is_state_resp && resp_expected_len == sizeof(struct dijun_bt_offload_state_resp)) {
            struct dijun_bt_offload_state_resp st;
            memcpy(&st, rbuf + sizeof(rhdr), sizeof(st));
            cli->fallback_sw_a2dp = (st.fallback_sw_a2dp != 0u);
            cli->last_fallback_reason = st.fallback_reason;
        }
    } else if (is_state_resp && rhdr.status != 0) {
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = DIJUN_BT_FALLBACK_START_SESSION_ERR;
        if (resp_buf && resp_expected_len == sizeof(struct dijun_bt_offload_state_resp)) {
            struct dijun_bt_offload_state_resp st;
            memset(&st, 0, sizeof(st));
            st.state = DIJUN_BT_OFFLOAD_STATE_FALLBACK_SW;
            st.fallback_sw_a2dp = 1u;
            st.fallback_reason = cli->last_fallback_reason;
            st.last_aidl_status = rhdr.status;
            memcpy(resp_buf, &st, sizeof(st));
        }
    }
    return rhdr.status;
}

int dijun_bt_offload_client_open(struct dijun_bt_offload_client *cli,
                                 const char *sock_path,
                                 uint32_t timeout_ms) {
    if (!cli) return -EINVAL;
    memset(cli, 0, sizeof(*cli));
    cli->sock_fd = -1;
    cli->timeout_ms = shim_clamp_timeout(timeout_ms);

    const char *path = sock_path;
    if (!path || path[0] == '\0') {
        const char *env = getenv("DIJUN_AUDIO_SOCK_PATH");
        path = (env && env[0] != '\0') ? env : DIJUN_SC_SOCK_DIR "/audio.v1";
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen == 0u || plen >= sizeof(addr.sun_path)) return -ENAMETOOLONG;
    memcpy(addr.sun_path, path, plen + 1u);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct timeval tv;
    tv.tv_sec  = (time_t)(cli->timeout_ms / 1000u);
    tv.tv_usec = (suseconds_t)((cli->timeout_ms % 1000u) * 1000u);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = DIJUN_BT_FALLBACK_BINDER_UNAVAIL;
        return e;
    }

    cli->sock_fd = fd;
    return 0;
}

void dijun_bt_offload_client_close(struct dijun_bt_offload_client *cli) {
    if (!cli) return;
    if (cli->sock_fd >= 0) {
        close(cli->sock_fd);
        cli->sock_fd = -1;
    }
}

int dijun_bt_offload_client_start(struct dijun_bt_offload_client *cli,
                                  const struct dijun_bt_offload_codec_cfg *cfg,
                                  struct dijun_bt_offload_state_resp *out_state) {
    if (!cli || !cfg) return -EINVAL;
    struct dijun_bt_offload_codec_cfg tmp = *cfg;
    if (tmp.timeout_ms == 0u) tmp.timeout_ms = cli->timeout_ms;
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_OFFLOAD_START, &tmp, sizeof(tmp),
                        out_state, sizeof(*out_state), true);
}

int dijun_bt_offload_client_update(struct dijun_bt_offload_client *cli,
                                   const struct dijun_bt_offload_codec_cfg *cfg,
                                   struct dijun_bt_offload_state_resp *out_state) {
    if (!cli || !cfg) return -EINVAL;
    struct dijun_bt_offload_codec_cfg tmp = *cfg;
    if (tmp.timeout_ms == 0u) tmp.timeout_ms = cli->timeout_ms;
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_OFFLOAD_UPDATE_CONFIG, &tmp, sizeof(tmp),
                        out_state, sizeof(*out_state), true);
}

int dijun_bt_offload_client_suspend(struct dijun_bt_offload_client *cli,
                                    struct dijun_bt_offload_state_resp *out_state) {
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_OFFLOAD_SUSPEND, NULL, 0u,
                        out_state, sizeof(*out_state), true);
}

int dijun_bt_offload_client_stop(struct dijun_bt_offload_client *cli,
                                 struct dijun_bt_offload_state_resp *out_state) {
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_OFFLOAD_STOP, NULL, 0u,
                        out_state, sizeof(*out_state), true);
}

int dijun_bt_offload_client_set_ext_config(struct dijun_bt_offload_client *cli,
                                           const char *csv,
                                           struct dijun_bt_offload_state_resp *out_state) {
    if (!cli || !csv) return -EINVAL;
    struct dijun_bt_offload_ext_cfg_req req;
    memset(&req, 0, sizeof(req));
    req.timeout_ms = cli->timeout_ms;
    snprintf(req.csv, sizeof(req.csv), "%s", csv);
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_OFFLOAD_SET_EXT_CFG, &req, sizeof(req),
                        out_state, sizeof(*out_state), true);
}

int dijun_bt_offload_client_get_state(struct dijun_bt_offload_client *cli,
                                      struct dijun_bt_offload_state_resp *out_state) {
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_OFFLOAD_GET_STATE, NULL, 0u,
                        out_state, sizeof(*out_state), true);
}

int dijun_bt_offload_client_set_lea_experimental(struct dijun_bt_offload_client *cli,
                                                 bool enable,
                                                 struct dijun_bt_dsp_info_resp *out_info) {
    struct dijun_bt_lea_toggle_req req;
    memset(&req, 0, sizeof(req));
    req.enable = enable ? 1u : 0u;
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_SET_LEA_EXPERIMENTAL, &req, sizeof(req),
                        out_info, sizeof(*out_info), false);
}

int dijun_bt_offload_client_iso_setup(struct dijun_bt_offload_client *cli,
                                      const struct dijun_bt_iso_setup_req *req,
                                      struct dijun_bt_dsp_info_resp *out_info) {
    if (!req) return -EINVAL;
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_ISO_SETUP, req, sizeof(*req),
                        out_info, sizeof(*out_info), false);
}

int dijun_bt_offload_client_set_hfp_at_bac(struct dijun_bt_offload_client *cli,
                                           const char *at_cmd,
                                           uint16_t sco_handle,
                                           struct dijun_bt_offload_state_resp *out_state) {
    if (!cli || !at_cmd) return -EINVAL;
    struct dijun_bt_hfp_atbac_req req;
    memset(&req, 0, sizeof(req));
    req.timeout_ms = cli->timeout_ms;
    req.sco_handle = sco_handle;
    snprintf(req.at_cmd, sizeof(req.at_cmd), "%s", at_cmd);
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_SET_HFP_AT_BAC, &req, sizeof(req),
                        out_state, sizeof(*out_state), true);
}

int dijun_bt_offload_client_get_dsp_info(struct dijun_bt_offload_client *cli,
                                         struct dijun_bt_dsp_info_resp *out_info) {
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_GET_DSP_INFO, NULL, 0u,
                        out_info, sizeof(*out_info), false);
}

/* ---------------- W47 v3 LHDC V5 Sidecar Encoder Bridge RPCs ---------------- */

int dijun_bt_lhdcv5_build_cfg(uint32_t sample_rate_hz,
                              uint8_t bits_per_sample,
                              uint8_t bitrate_inx,
                              uint16_t peer_mtu,
                              bool lossless_enable,
                              bool low_latency,
                              struct dijun_bt_offload_lhdcv5_cfg *out_cfg) {
    if (!out_cfg) return -EINVAL;
    bool sr_ok = (sample_rate_hz == 44100u || sample_rate_hz == 48000u ||
                  sample_rate_hz == 96000u || sample_rate_hz == 192000u);
    bool bps_ok = (bits_per_sample == 16u || bits_per_sample == 24u || bits_per_sample == 32u);
    if (!sr_ok || !bps_ok || bitrate_inx > DIJUN_BT_LHDCV5_MAX_BITRATE_INX) return -EINVAL;
    uint16_t mtu = peer_mtu ? peer_mtu : 990u;
    if (mtu < 300u || mtu > 4096u) return -EINVAL;

    memset(out_cfg, 0, sizeof(*out_cfg));
    out_cfg->sample_rate_hz  = sample_rate_hz;
    out_cfg->bits_per_sample = bits_per_sample;
    out_cfg->bitrate_inx     = bitrate_inx;
    out_cfg->max_bitrate_inx = 12u;
    out_cfg->min_bitrate_inx = 1u;
    out_cfg->frame_dur_01ms  = DIJUN_BT_LHDCV5_FRAME_DUR_5MS;
    out_cfg->interval_ms     = 20u;
    out_cfg->lossless_enable = lossless_enable ? 1u : 0u;
    out_cfg->low_latency     = low_latency ? 1u : 0u;
    out_cfg->peer_mtu        = mtu;
    out_cfg->version         = DIJUN_BT_LHDCV5_VERSION_1;
    out_cfg->flags           = (lossless_enable ? DIJUN_BT_LHDCV5_FLAG_LOSSLESS : 0u) |
                               (low_latency ? DIJUN_BT_LHDCV5_FLAG_LOW_LATENCY : 0u) |
                               (bitrate_inx == DIJUN_BT_LHDCV5_BITRATE_INX_ABR
                                    ? DIJUN_BT_LHDCV5_FLAG_ABR : 0u);
    return 0;
}

int dijun_bt_lhdcv5_negotiate_avdtp(const uint8_t local_ie[11],
                                    const uint8_t peer_ie[11],
                                    struct dijun_bt_offload_lhdcv5_cfg *out_cfg) {
    return dijun_bt_lhdcv5_negotiate_ie(local_ie, peer_ie, out_cfg);
}

int dijun_bt_lhdcv5_client_open_enc(struct dijun_bt_offload_client *cli,
                                    const struct dijun_bt_offload_lhdcv5_cfg *cfg,
                                    uint32_t fallback_codec_hint,
                                    struct dijun_bt_lhdcv5_state_resp *out_state) {
    if (!cli || !cfg) return -EINVAL;
    struct dijun_bt_lhdcv5_open_req req;
    memset(&req, 0, sizeof(req));
    req.cfg = *cfg;
    req.timeout_ms = cli->timeout_ms;
    req.fallback_codec_hint = fallback_codec_hint ? fallback_codec_hint : DIJUN_BT_CODEC_LDAC;
    struct dijun_bt_lhdcv5_state_resp st;
    memset(&st, 0, sizeof(st));
    int rc = shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_LHDCV5_OPEN, &req, sizeof(req),
                          &st, sizeof(st), false);
    if (st.fallback_engaged != 0u || rc != 0) {
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = st.fallback_reason ? st.fallback_reason
                                                       : DIJUN_BT_FALLBACK_LHDCV5_ERR;
    } else {
        cli->fallback_sw_a2dp = false;
        cli->last_fallback_reason = DIJUN_BT_FALLBACK_NONE;
    }
    if (out_state) *out_state = st;
    return rc;
}

int dijun_bt_lhdcv5_client_encode(struct dijun_bt_offload_client *cli,
                                  const void *pcm_in,
                                  uint32_t pcm_bytes,
                                  uint32_t seq_no,
                                  uint8_t *out_buf,
                                  uint32_t out_cap,
                                  struct dijun_bt_lhdcv5_encode_resp_hdr *out_hdr) {
    if (!cli || cli->sock_fd < 0) return -ENOTCONN;
    if (!pcm_in || pcm_bytes == 0u || pcm_bytes > DIJUN_BT_LHDCV5_MAX_PCM_BYTES ||
        !out_buf || out_cap == 0u || !out_hdr) {
        return -EINVAL;
    }
    memset(out_hdr, 0, sizeof(*out_hdr));

    uint32_t eff_cap = out_cap > DIJUN_BT_LHDCV5_MAX_OUT_BYTES
                           ? DIJUN_BT_LHDCV5_MAX_OUT_BYTES : out_cap;

    struct dijun_bt_lhdcv5_encode_req_hdr ehdr;
    memset(&ehdr, 0, sizeof(ehdr));
    ehdr.pcm_bytes     = pcm_bytes;
    ehdr.max_out_bytes = eff_cap;
    ehdr.seq_no        = seq_no;

    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_SC_MAGIC;
    hdr.version     = DIJUN_SC_VERSION;
    hdr.subsys      = DIJUN_SUBSYS_AUDIO;
    hdr.msg_type    = DIJUN_MSG_REQ;
    hdr.opcode      = DIJUN_AUDIO_OP_BT_LHDCV5_ENCODE;
    hdr.fd_count    = 0u;
    hdr.req_id      = ++cli->req_seq;
    hdr.payload_len = (uint32_t)(sizeof(ehdr) + pcm_bytes);

    struct iovec siov[3];
    siov[0].iov_base = &hdr;
    siov[0].iov_len  = sizeof(hdr);
    siov[1].iov_base = &ehdr;
    siov[1].iov_len  = sizeof(ehdr);
    siov[2].iov_base = (void *)pcm_in;
    siov[2].iov_len  = pcm_bytes;

    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov    = siov;
    smsg.msg_iovlen = 3;

    ssize_t sn = -1;
    for (;;) {
        sn = sendmsg(cli->sock_fd, &smsg, MSG_NOSIGNAL);
        if (sn < 0 && errno == EINTR) continue;
        break;
    }
    if (sn != (ssize_t)(sizeof(hdr) + sizeof(ehdr) + pcm_bytes)) {
        int e = (sn < 0 && errno != 0) ? -errno : -EIO;
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = DIJUN_BT_FALLBACK_LHDCV5_ERR;
        return e;
    }

    struct dijun_sc_hdr rhdr;
    memset(&rhdr, 0, sizeof(rhdr));
    struct iovec riov[3];
    riov[0].iov_base = &rhdr;
    riov[0].iov_len  = sizeof(rhdr);
    riov[1].iov_base = out_hdr;
    riov[1].iov_len  = sizeof(*out_hdr);
    riov[2].iov_base = out_buf;
    riov[2].iov_len  = eff_cap;

    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov    = riov;
    rmsg.msg_iovlen = 3;

    ssize_t rn = -1;
    for (;;) {
        rn = recvmsg(cli->sock_fd, &rmsg, MSG_TRUNC);
        if (rn < 0 && errno == EINTR) continue;
        break;
    }
    if (rn < (ssize_t)sizeof(rhdr)) {
        int e = (rn < 0 && errno != 0) ? -errno : -ECONNRESET;
        if (e == -EAGAIN || e == -EWOULDBLOCK) e = -ETIMEDOUT;
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = DIJUN_BT_FALLBACK_LHDCV5_ERR;
        return e;
    }
    if (rhdr.magic != DIJUN_SC_MAGIC || rhdr.version != DIJUN_SC_VERSION ||
        rhdr.req_id != hdr.req_id) {
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = DIJUN_BT_FALLBACK_LHDCV5_ERR;
        return -EPROTO;
    }
    if (rhdr.status != 0 || out_hdr->fallback_engaged != 0u) {
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = out_hdr->fallback_reason ? out_hdr->fallback_reason
                                                             : DIJUN_BT_FALLBACK_LHDCV5_ERR;
        return rhdr.status ? rhdr.status : -EIO;
    }
    if (out_hdr->encoded_bytes > eff_cap ||
        (size_t)rn != sizeof(rhdr) + sizeof(*out_hdr) + out_hdr->encoded_bytes) {
        cli->fallback_sw_a2dp = true;
        cli->last_fallback_reason = DIJUN_BT_FALLBACK_LHDCV5_ERR;
        return -EPROTO;
    }
    return 0;
}

int dijun_bt_lhdcv5_client_set_bitrate(struct dijun_bt_offload_client *cli,
                                       uint32_t bitrate_inx,
                                       bool set_user_target,
                                       uint32_t lossless_enable,
                                       struct dijun_bt_lhdcv5_state_resp *out_state) {
    if (!cli) return -EINVAL;
    struct dijun_bt_lhdcv5_bitrate_req req;
    memset(&req, 0, sizeof(req));
    req.bitrate_inx     = bitrate_inx;
    req.set_user_target = set_user_target ? 1u : 0u;
    req.lossless_enable = lossless_enable;
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_LHDCV5_SET_BITRATE, &req, sizeof(req),
                        out_state, sizeof(*out_state), false);
}

int dijun_bt_lhdcv5_client_close_enc(struct dijun_bt_offload_client *cli,
                                     struct dijun_bt_lhdcv5_state_resp *out_state) {
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_LHDCV5_CLOSE, NULL, 0u,
                        out_state, sizeof(*out_state), false);
}

int dijun_bt_lhdcv5_client_get_state(struct dijun_bt_offload_client *cli,
                                     struct dijun_bt_lhdcv5_state_resp *out_state) {
    return shim_rpc_raw(cli, DIJUN_AUDIO_OP_BT_LHDCV5_GET_STATE, NULL, 0u,
                        out_state, sizeof(*out_state), false);
}

/* ---------------- Post-W48 Wireless Lossless Grand Slam Arbiter & RTP ---------------- */

static uint32_t codec_to_cap_bit(uint32_t codec_type) {
    switch (codec_type) {
    case DIJUN_BT_CODEC_SBC:     return DIJUN_BT_GRANDSLAM_CAP_SBC;
    case DIJUN_BT_CODEC_AAC:     return DIJUN_BT_GRANDSLAM_CAP_AAC;
    case DIJUN_BT_CODEC_LDAC:    return DIJUN_BT_GRANDSLAM_CAP_LDAC;
    case DIJUN_BT_CODEC_L2HC:    return DIJUN_BT_GRANDSLAM_CAP_L2HC;
    case DIJUN_BT_CODEC_LHDC_V5: return DIJUN_BT_GRANDSLAM_CAP_LHDCV5;
    case DIJUN_BT_CODEC_LC3:     return DIJUN_BT_GRANDSLAM_CAP_LC3;
    default:                     return 0u;
    }
}

uint32_t dijun_bt_grandslam_local_cap_mask(bool lhdcv5_lib_ready, bool lea_exp_enabled) {
    uint32_t mask = DIJUN_BT_GRANDSLAM_CAP_SBC |
                    DIJUN_BT_GRANDSLAM_CAP_AAC |
                    DIJUN_BT_GRANDSLAM_CAP_LDAC |
                    DIJUN_BT_GRANDSLAM_CAP_L2HC;
    if (lhdcv5_lib_ready) mask |= DIJUN_BT_GRANDSLAM_CAP_LHDCV5;
    if (lea_exp_enabled)  mask |= DIJUN_BT_GRANDSLAM_CAP_LC3;
    return mask;
}

uint32_t dijun_bt_grandslam_select_codec(uint32_t peer_cap_mask,
                                         uint32_t local_cap_mask,
                                         uint32_t preferred_codec,
                                         bool low_latency_req) {
    uint32_t common = peer_cap_mask & local_cap_mask;
    if (common == 0u) return DIJUN_BT_CODEC_SBC;

    if (preferred_codec != DIJUN_BT_CODEC_UNKNOWN) {
        uint32_t pbit = codec_to_cap_bit(preferred_codec);
        if (pbit != 0u && (common & pbit) != 0u) {
            return preferred_codec;
        }
    }

    if (low_latency_req) {
        if (common & DIJUN_BT_GRANDSLAM_CAP_LC3)    return DIJUN_BT_CODEC_LC3;
        if (common & DIJUN_BT_GRANDSLAM_CAP_LHDCV5) return DIJUN_BT_CODEC_LHDC_V5;
        if (common & DIJUN_BT_GRANDSLAM_CAP_L2HC)   return DIJUN_BT_CODEC_L2HC;
        if (common & DIJUN_BT_GRANDSLAM_CAP_LDAC)   return DIJUN_BT_CODEC_LDAC;
        if (common & DIJUN_BT_GRANDSLAM_CAP_AAC)    return DIJUN_BT_CODEC_AAC;
        return DIJUN_BT_CODEC_SBC;
    }

    /* Hi-Res Lossless Grand Slam default priority: LHDC V5 -> L2HC -> LDAC -> LC3 -> AAC -> SBC */
    if (common & DIJUN_BT_GRANDSLAM_CAP_LHDCV5) return DIJUN_BT_CODEC_LHDC_V5;
    if (common & DIJUN_BT_GRANDSLAM_CAP_L2HC)   return DIJUN_BT_CODEC_L2HC;
    if (common & DIJUN_BT_GRANDSLAM_CAP_LDAC)   return DIJUN_BT_CODEC_LDAC;
    if (common & DIJUN_BT_GRANDSLAM_CAP_LC3)    return DIJUN_BT_CODEC_LC3;
    if (common & DIJUN_BT_GRANDSLAM_CAP_AAC)    return DIJUN_BT_CODEC_AAC;
    return DIJUN_BT_CODEC_SBC;
}

void dijun_bt_lhdcv5_get_source_ie(uint8_t out_ie[11]) {
    dijun_bt_lhdcv5_get_local_caps_ie(out_ie);
}

uint32_t dijun_bt_lhdcv5_identify_vendor_ie(const uint8_t *ie, size_t len) {
    return dijun_bt_identify_vendor_avdtp_ie(ie, len);
}

int dijun_bt_lhdcv5_rtp_packetize(uint16_t rtp_seq,
                                  uint32_t rtp_ts,
                                  uint32_t ssrc,
                                  uint8_t lhdcv5_frame_cnt,
                                  uint8_t lhdcv5_seq,
                                  const uint8_t *enc_payload,
                                  uint32_t enc_len,
                                  uint8_t *out_pkt,
                                  uint32_t out_cap,
                                  uint32_t *out_pkt_len) {
    if (!enc_payload || enc_len == 0u || !out_pkt || !out_pkt_len) return -EINVAL;
    if (enc_len > DIJUN_BT_LHDCV5_MAX_OUT_BYTES) return -EINVAL;
    uint32_t need = 12u + 2u + enc_len;
    if (out_cap < need) return -ENOSPC;

    /* RFC 3550 RTP 12-byte header (V=2, P=0, X=0, CC=0, M=0, PT=96 dynamic A2DP) */
    out_pkt[0]  = 0x80u;
    out_pkt[1]  = 96u;
    out_pkt[2]  = (uint8_t)((rtp_seq >> 8) & 0xFFu);
    out_pkt[3]  = (uint8_t)(rtp_seq & 0xFFu);
    out_pkt[4]  = (uint8_t)((rtp_ts >> 24) & 0xFFu);
    out_pkt[5]  = (uint8_t)((rtp_ts >> 16) & 0xFFu);
    out_pkt[6]  = (uint8_t)((rtp_ts >> 8) & 0xFFu);
    out_pkt[7]  = (uint8_t)(rtp_ts & 0xFFu);
    out_pkt[8]  = (uint8_t)((ssrc >> 24) & 0xFFu);
    out_pkt[9]  = (uint8_t)((ssrc >> 16) & 0xFFu);
    out_pkt[10] = (uint8_t)((ssrc >> 8) & 0xFFu);
    out_pkt[11] = (uint8_t)(ssrc & 0xFFu);

    /* HiResBt LHDC V5 2-byte media payload header */
    out_pkt[12] = (uint8_t)((lhdcv5_frame_cnt & 0x3Fu) << 2);
    out_pkt[13] = lhdcv5_seq;

    memcpy(out_pkt + 14u, enc_payload, enc_len);
    *out_pkt_len = need;
    return 0;
}

uint8_t dijun_bt_lhdcv5_abr_step(uint8_t cur_inx,
                                 uint8_t min_inx,
                                 uint8_t max_inx,
                                 int32_t rssi_dbm,
                                 uint32_t tx_queue_depth,
                                 uint32_t tx_drop_cnt) {
    if (max_inx > 12u) max_inx = 12u;
    if (min_inx > max_inx) min_inx = max_inx;
    if (cur_inx < min_inx) cur_inx = min_inx;
    if (cur_inx > max_inx) cur_inx = max_inx;

    /* Aggressive step-down on drops, high queue backlog, or weak RF signal */
    if (tx_drop_cnt > 0u || tx_queue_depth >= 6u || rssi_dbm < -82) {
        uint8_t dec = (tx_drop_cnt >= 2u || rssi_dbm < -86) ? 2u : 1u;
        return (cur_inx > min_inx + dec) ? (uint8_t)(cur_inx - dec) : min_inx;
    }
    if (tx_queue_depth >= 3u || rssi_dbm < -76) {
        return (cur_inx > min_inx) ? (uint8_t)(cur_inx - 1u) : min_inx;
    }
    /* Conservative step-up on clean, low-queue, strong RF link */
    if (tx_drop_cnt == 0u && tx_queue_depth <= 1u && rssi_dbm >= -65) {
        return (cur_inx < max_inx) ? (uint8_t)(cur_inx + 1u) : max_inx;
    }
    return cur_inx;
}
