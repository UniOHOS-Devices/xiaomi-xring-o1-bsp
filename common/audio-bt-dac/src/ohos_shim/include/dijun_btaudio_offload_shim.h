/* SPDX-License-Identifier: Apache-2.0
 * dijun_btaudio_offload_shim.h - Lightweight OHOS musl pure-C ABI shim for:
 *   - W47 A2DP Hardware Offload (SBC / AAC / LDAC)
 *   - W47 HFP mSBC (16kHz) & SWB LC3 (32kHz) + donor .115 AT+BAC / LC3_ASYMMETRY / LC3_ANTIJAM
 *   - W47 ASHA Hearing Aid (SessionType=3, BLE L2CAP CoC 16kHz/24kHz)
 *   - W47 Experimental LE Audio LC3 (SessionType=6/7/9, 14 OS4 profiles + ISO 0x05)
 *   - Post-W48 Wireless Lossless Grand Slam: HiResBt LHDC V5 (0x053A/0x4C35) + Huawei L2HC (0x027D/0x4C37)
 *     + Sony LDAC (0x012D/0x00AA) + LC3 + AAC + SBC unified codec arbiter, RTP packetizer & ABR controller.
 * Strictly obeys KEEP_STOCK_SCENEBOARD (zero system partition or SceneBoard.hap touch).
 */
#ifndef DIJUN_BTAUDIO_OFFLOAD_SHIM_H
#define DIJUN_BTAUDIO_OFFLOAD_SHIM_H

#include "dijun_sidecar_protocol.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct dijun_hdi_start_session_params {
    uint32_t session_type;    /* +0x00: 1=A2DP_SW, 2=A2DP_HW_OFFLOAD, 3=HEARING_AID(ASHA), 99=HDAP */
    uint32_t reserved0;       /* +0x04 */
    uint32_t sample_rate_id;  /* +0x08: OHOS sampleRate enum (4=16k, 8=24k for ASHA) or Hz */
    uint32_t bits_per_sample; /* +0x0c: 16/24/32 or enum */
    uint32_t channel_mode;    /* +0x10: 1=MONO, 2=STEREO */
    uint32_t flags;           /* +0x14: low-latency / offload / binaural hint */
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_hdi_start_session_params) == 24,
               "StartSessionParams must be 24 bytes");
#endif

struct dijun_ohos_a2dp_offload_codec_info {
    uint16_t media_packet_header;   /* field 0  (+0x0c) */
    uint8_t  m_pt;                  /* field 1  (+0x0e) */
    uint32_t ssrc;                  /* field 2  (+0x10) */
    uint8_t  boundary_flag;         /* field 3  (+0x14) */
    uint8_t  broadcast_flag;        /* field 4  (+0x15) */
    uint32_t codec_type;            /* field 5  (+0x18) */
    uint16_t max_latency;           /* field 6  (+0x1c) */
    uint16_t scms_t_enable;         /* field 7  (+0x1e) */
    uint32_t sample_rate;           /* field 8  (+0x20) */
    uint32_t encoded_audio_bitrate; /* field 9  (+0x24) */
    uint8_t  bits_per_sample;       /* field 10 (+0x28) */
    uint8_t  ch_mode;               /* field 11 (+0x29) */
    uint16_t acl_hdl;               /* field 12 (+0x2a) */
    uint16_t l2c_rcid;              /* field 13 (+0x2c) */
    uint16_t mtu;                   /* field 14 (+0x2e) */
    uint8_t  codec_specific[8];     /* fields 15..22 (+0x30..+0x37) */
};

struct dijun_bt_offload_client {
    int      sock_fd;
    uint32_t req_seq;
    uint32_t timeout_ms;
    bool     fallback_sw_a2dp;
    uint32_t last_fallback_reason;
};

/* ---------------- W47 A2DP Parsers (100% backward compatible) ---------------- */
int dijun_bt_offload_parse_ext_csv(const char *csv,
                                   struct dijun_ohos_a2dp_offload_codec_info *out_raw,
                                   struct dijun_bt_offload_codec_cfg *out_cfg);

int dijun_bt_offload_decode_start_params(const uint8_t raw[24],
                                         struct dijun_hdi_start_session_params *out);

/* ---------------- W47 v2 HFP / ASHA / LE Audio LC3 / ISO Builders ---------------- */
int dijun_bt_offload_build_hfp_cfg(uint32_t hfp_codec_type,
                                   uint16_t sco_handle,
                                   bool nrec,
                                   bool lc3_asymmetry,
                                   bool lc3_antijam,
                                   struct dijun_bt_offload_codec_cfg *out_cfg);

int dijun_bt_offload_parse_hfp_at_bac(const char *at_cmd,
                                      uint16_t sco_handle,
                                      struct dijun_bt_offload_codec_cfg *out_cfg);

int dijun_bt_offload_build_asha_cfg(uint32_t sample_rate_hz,
                                    uint8_t channel_mode,
                                    uint16_t coc_psm,
                                    uint16_t l2c_cid,
                                    int8_t volume_db,
                                    uint16_t render_delay_ms,
                                    struct dijun_bt_offload_codec_cfg *out_cfg);

int dijun_bt_offload_asha_from_start_params(const struct dijun_hdi_start_session_params *sp,
                                            uint16_t coc_psm,
                                            uint16_t l2c_cid,
                                            struct dijun_bt_offload_codec_cfg *out_cfg);

int dijun_bt_offload_build_lea_profile_cfg(uint32_t session_type,
                                           uint8_t profile_id,
                                           uint16_t cis_handle_l,
                                           uint16_t cis_handle_r,
                                           uint8_t channel_mode,
                                           bool experimental_opt_in,
                                           struct dijun_bt_offload_codec_cfg *out_cfg);

int dijun_bt_offload_encode_iso_h4(uint8_t out_hdr[5],
                                   uint16_t conn_handle,
                                   uint8_t pb_flag,
                                   uint8_t ts_flag,
                                   uint16_t data_len);

int dijun_bt_offload_decode_iso_h4(const uint8_t hdr[5],
                                   uint16_t *out_handle,
                                   uint8_t *out_pb,
                                   uint8_t *out_ts,
                                   uint16_t *out_dlen);

/* ---------------- Client lifecycle & RPCs over audio.v1 ---------------- */
int  dijun_bt_offload_client_open(struct dijun_bt_offload_client *cli,
                                  const char *sock_path,
                                  uint32_t timeout_ms);
void dijun_bt_offload_client_close(struct dijun_bt_offload_client *cli);

int dijun_bt_offload_client_start(struct dijun_bt_offload_client *cli,
                                  const struct dijun_bt_offload_codec_cfg *cfg,
                                  struct dijun_bt_offload_state_resp *out_state);
int dijun_bt_offload_client_update(struct dijun_bt_offload_client *cli,
                                   const struct dijun_bt_offload_codec_cfg *cfg,
                                   struct dijun_bt_offload_state_resp *out_state);
int dijun_bt_offload_client_suspend(struct dijun_bt_offload_client *cli,
                                    struct dijun_bt_offload_state_resp *out_state);
int dijun_bt_offload_client_stop(struct dijun_bt_offload_client *cli,
                                 struct dijun_bt_offload_state_resp *out_state);
int dijun_bt_offload_client_set_ext_config(struct dijun_bt_offload_client *cli,
                                           const char *csv,
                                           struct dijun_bt_offload_state_resp *out_state);
int dijun_bt_offload_client_get_state(struct dijun_bt_offload_client *cli,
                                      struct dijun_bt_offload_state_resp *out_state);

/* W47 v2 RPCs */
int dijun_bt_offload_client_set_lea_experimental(struct dijun_bt_offload_client *cli,
                                                 bool enable,
                                                 struct dijun_bt_dsp_info_resp *out_info);
int dijun_bt_offload_client_iso_setup(struct dijun_bt_offload_client *cli,
                                      const struct dijun_bt_iso_setup_req *req,
                                      struct dijun_bt_dsp_info_resp *out_info);
int dijun_bt_offload_client_set_hfp_at_bac(struct dijun_bt_offload_client *cli,
                                           const char *at_cmd,
                                           uint16_t sco_handle,
                                           struct dijun_bt_offload_state_resp *out_state);
int dijun_bt_offload_client_get_dsp_info(struct dijun_bt_offload_client *cli,
                                         struct dijun_bt_dsp_info_resp *out_info);

/* W47 v3 LHDC V5 Sidecar Encoder Bridge & HiResBt 0x053A/0x4C35 IE Helpers */
int dijun_bt_lhdcv5_build_cfg(uint32_t sample_rate_hz,
                              uint8_t bits_per_sample,
                              uint8_t bitrate_inx,
                              uint16_t peer_mtu,
                              bool lossless_enable,
                              bool low_latency,
                              struct dijun_bt_offload_lhdcv5_cfg *out_cfg);
int dijun_bt_lhdcv5_negotiate_avdtp(const uint8_t local_ie[11],
                                    const uint8_t peer_ie[11],
                                    struct dijun_bt_offload_lhdcv5_cfg *out_cfg);
int dijun_bt_lhdcv5_client_open_enc(struct dijun_bt_offload_client *cli,
                                    const struct dijun_bt_offload_lhdcv5_cfg *cfg,
                                    uint32_t fallback_codec_hint,
                                    struct dijun_bt_lhdcv5_state_resp *out_state);
int dijun_bt_lhdcv5_client_encode(struct dijun_bt_offload_client *cli,
                                  const void *pcm_in,
                                  uint32_t pcm_bytes,
                                  uint32_t seq_no,
                                  uint8_t *out_buf,
                                  uint32_t out_cap,
                                  struct dijun_bt_lhdcv5_encode_resp_hdr *out_hdr);
int dijun_bt_lhdcv5_client_set_bitrate(struct dijun_bt_offload_client *cli,
                                       uint32_t bitrate_inx,
                                       bool set_user_target,
                                       uint32_t lossless_enable,
                                       struct dijun_bt_lhdcv5_state_resp *out_state);
int dijun_bt_lhdcv5_client_close_enc(struct dijun_bt_offload_client *cli,
                                     struct dijun_bt_lhdcv5_state_resp *out_state);
int dijun_bt_lhdcv5_client_get_state(struct dijun_bt_offload_client *cli,
                                     struct dijun_bt_lhdcv5_state_resp *out_state);

/* Post-W48 Wireless Lossless Grand Slam (LHDC V5 + L2HC + LDAC + LC3 + AAC + SBC) */
uint32_t dijun_bt_grandslam_local_cap_mask(bool lhdcv5_lib_ready, bool lea_exp_enabled);
uint32_t dijun_bt_grandslam_select_codec(uint32_t peer_cap_mask,
                                         uint32_t local_cap_mask,
                                         uint32_t preferred_codec,
                                         bool low_latency_req);
void     dijun_bt_lhdcv5_get_source_ie(uint8_t out_ie[11]);
uint32_t dijun_bt_lhdcv5_identify_vendor_ie(const uint8_t *ie, size_t len);
int      dijun_bt_lhdcv5_rtp_packetize(uint16_t rtp_seq,
                                       uint32_t rtp_ts,
                                       uint32_t ssrc,
                                       uint8_t lhdcv5_frame_cnt,
                                       uint8_t lhdcv5_seq,
                                       const uint8_t *enc_payload,
                                       uint32_t enc_len,
                                       uint8_t *out_pkt,
                                       uint32_t out_cap,
                                       uint32_t *out_pkt_len);
uint8_t  dijun_bt_lhdcv5_abr_step(uint8_t cur_inx,
                                  uint8_t min_inx,
                                  uint8_t max_inx,
                                  int32_t rssi_dbm,
                                  uint32_t tx_queue_depth,
                                  uint32_t tx_drop_cnt);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BTAUDIO_OFFLOAD_SHIM_H */
