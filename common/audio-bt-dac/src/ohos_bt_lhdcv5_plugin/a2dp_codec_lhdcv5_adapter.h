/* SPDX-License-Identifier: Apache-2.0
 * a2dp_codec_lhdcv5_adapter.h - OpenHarmony bluetooth_service A2DP LHDC V5 codec factory adapter.
 * Bridges OpenHarmony AVDTP SEP capability registration/negotiation (HiResBt 0x053A / 0x4C35)
 * and RTP media packetization directly onto libdijun_btaudio_offload_shim.z.so (Sidecar audio.v1),
 * coexisting cleanly with stock LDAC, L2HC, LC3, AAC, and SBC without touching CFI-hardened
 * closed-source .115 libbt_bluetooth.z.so.
 */
#ifndef A2DP_CODEC_LHDCV5_ADAPTER_H
#define A2DP_CODEC_LHDCV5_ADAPTER_H

#include "dijun_btaudio_offload_shim.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ohos_a2dp_lhdcv5_session {
    bool                              active;
    bool                              fallback_triggered;
    uint32_t                          fallback_codec;
    struct dijun_bt_offload_client    cli;
    struct dijun_bt_offload_lhdcv5_cfg active_cfg;
    uint8_t                           local_ie[11];
    uint8_t                           negotiated_ie[11];
    uint16_t                          rtp_seq;
    uint32_t                          rtp_ts;
    uint32_t                          ssrc;
    uint8_t                           lhdcv5_seq;
    uint8_t                           cur_bitrate_inx;
    uint32_t                          packets_sent;
};

int  ohos_a2dp_lhdcv5_init(struct ohos_a2dp_lhdcv5_session *s, uint32_t ssrc);
void ohos_a2dp_lhdcv5_get_local_ie(const struct ohos_a2dp_lhdcv5_session *s, uint8_t out_ie[11]);
bool ohos_a2dp_lhdcv5_is_peer_ie_compatible(const uint8_t *peer_ie, size_t len);
int  ohos_a2dp_lhdcv5_negotiate_and_open(struct ohos_a2dp_lhdcv5_session *s,
                                         const char *audio_sock_path,
                                         const uint8_t peer_ie[11],
                                         uint32_t peer_cap_mask,
                                         uint32_t timeout_ms);
int  ohos_a2dp_lhdcv5_encode_to_rtp(struct ohos_a2dp_lhdcv5_session *s,
                                    const void *pcm_in,
                                    uint32_t pcm_bytes,
                                    uint8_t *out_rtp,
                                    uint32_t out_cap,
                                    uint32_t *out_rtp_len);
int  ohos_a2dp_lhdcv5_update_abr(struct ohos_a2dp_lhdcv5_session *s,
                                 int32_t rssi_dbm,
                                 uint32_t tx_queue_depth,
                                 uint32_t tx_drop_cnt);
void ohos_a2dp_lhdcv5_close(struct ohos_a2dp_lhdcv5_session *s);

#ifdef __cplusplus
}
#endif

#endif /* A2DP_CODEC_LHDCV5_ADAPTER_H */
