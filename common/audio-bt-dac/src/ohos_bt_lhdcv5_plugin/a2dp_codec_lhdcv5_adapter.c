/* SPDX-License-Identifier: Apache-2.0
 * a2dp_codec_lhdcv5_adapter.c - OpenHarmony bluetooth_service A2DP LHDC V5 codec factory adapter.
 */
#define _GNU_SOURCE
#include "a2dp_codec_lhdcv5_adapter.h"

#include <errno.h>
#include <string.h>

int ohos_a2dp_lhdcv5_init(struct ohos_a2dp_lhdcv5_session *s, uint32_t ssrc) {
    if (!s) return -EINVAL;
    memset(s, 0, sizeof(*s));
    s->cli.sock_fd = -1;
    s->ssrc = ssrc ? ssrc : 0x4C484443u; /* "LHDC" */
    dijun_bt_lhdcv5_get_source_ie(s->local_ie);
    return 0;
}

void ohos_a2dp_lhdcv5_get_local_ie(const struct ohos_a2dp_lhdcv5_session *s, uint8_t out_ie[11]) {
    if (!out_ie) return;
    if (s) {
        memcpy(out_ie, s->local_ie, 11u);
    } else {
        dijun_bt_lhdcv5_get_source_ie(out_ie);
    }
}

bool ohos_a2dp_lhdcv5_is_peer_ie_compatible(const uint8_t *peer_ie, size_t len) {
    if (!peer_ie || len < DIJUN_BT_LHDCV5_AVDTP_IE_LEN) return false;
    if (dijun_bt_lhdcv5_identify_vendor_ie(peer_ie, len) != DIJUN_BT_CODEC_LHDC_V5) return false;
    struct dijun_bt_offload_lhdcv5_cfg tmp;
    uint8_t local_ie[11];
    dijun_bt_lhdcv5_get_source_ie(local_ie);
    return dijun_bt_lhdcv5_negotiate_avdtp(local_ie, peer_ie, &tmp) == 0;
}

int ohos_a2dp_lhdcv5_negotiate_and_open(struct ohos_a2dp_lhdcv5_session *s,
                                        const char *audio_sock_path,
                                        const uint8_t peer_ie[11],
                                        uint32_t peer_cap_mask,
                                        uint32_t timeout_ms) {
    if (!s || !peer_ie) return -EINVAL;
    if (s->active) ohos_a2dp_lhdcv5_close(s);

    struct dijun_bt_offload_lhdcv5_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    int rc = dijun_bt_lhdcv5_negotiate_avdtp(s->local_ie, peer_ie, &cfg);
    if (rc != 0) {
        s->fallback_triggered = true;
        s->fallback_codec = dijun_bt_grandslam_select_codec(
            peer_cap_mask, dijun_bt_grandslam_local_cap_mask(false, false),
            DIJUN_BT_CODEC_UNKNOWN, false);
        return rc;
    }

    uint32_t fb_hint = dijun_bt_grandslam_select_codec(
        peer_cap_mask, dijun_bt_grandslam_local_cap_mask(false, false),
        DIJUN_BT_CODEC_UNKNOWN, false);
    if (fb_hint != DIJUN_BT_CODEC_LDAC && fb_hint != DIJUN_BT_CODEC_AAC && fb_hint != DIJUN_BT_CODEC_SBC) {
        fb_hint = DIJUN_BT_CODEC_LDAC;
    }

    rc = dijun_bt_offload_client_open(&s->cli, audio_sock_path, timeout_ms);
    if (rc != 0) {
        s->fallback_triggered = true;
        s->fallback_codec = fb_hint;
        return rc;
    }

    struct dijun_bt_lhdcv5_state_resp st;
    memset(&st, 0, sizeof(st));
    rc = dijun_bt_lhdcv5_client_open_enc(&s->cli, &cfg, fb_hint, &st);
    if (rc != 0 || st.fallback_engaged != 0u) {
        s->fallback_triggered = true;
        s->fallback_codec = st.fallback_target_codec ? st.fallback_target_codec : fb_hint;
        dijun_bt_offload_client_close(&s->cli);
        return rc ? rc : -EIO;
    }

    s->active = true;
    s->fallback_triggered = false;
    s->fallback_codec = DIJUN_BT_CODEC_UNKNOWN;
    s->active_cfg = cfg;
    s->cur_bitrate_inx = cfg.bitrate_inx;
    (void)dijun_bt_lhdcv5_build_avdtp_ie(&cfg, s->negotiated_ie);
    return 0;
}

int ohos_a2dp_lhdcv5_encode_to_rtp(struct ohos_a2dp_lhdcv5_session *s,
                                   const void *pcm_in,
                                   uint32_t pcm_bytes,
                                   uint8_t *out_rtp,
                                   uint32_t out_cap,
                                   uint32_t *out_rtp_len) {
    if (!s || !s->active || !pcm_in || !out_rtp || !out_rtp_len) return -EINVAL;
    uint8_t enc_buf[DIJUN_BT_LHDCV5_MAX_OUT_BYTES];
    struct dijun_bt_lhdcv5_encode_resp_hdr rh;
    memset(&rh, 0, sizeof(rh));

    int rc = dijun_bt_lhdcv5_client_encode(&s->cli, pcm_in, pcm_bytes, s->rtp_seq,
                                           enc_buf, sizeof(enc_buf), &rh);
    if (rc != 0 || rh.fallback_engaged != 0u) {
        s->fallback_triggered = true;
        s->active = false;
        return rc ? rc : -EIO;
    }

    rc = dijun_bt_lhdcv5_rtp_packetize(s->rtp_seq, s->rtp_ts, s->ssrc,
                                       (uint8_t)(rh.encoded_frames ? rh.encoded_frames : 1u),
                                       s->lhdcv5_seq, enc_buf, rh.encoded_bytes,
                                       out_rtp, out_cap, out_rtp_len);
    if (rc != 0) return rc;

    s->rtp_seq++;
    s->lhdcv5_seq++;
    s->rtp_ts += rh.samples_per_frame ? rh.samples_per_frame : 480u;
    s->packets_sent++;
    return 0;
}

int ohos_a2dp_lhdcv5_update_abr(struct ohos_a2dp_lhdcv5_session *s,
                                int32_t rssi_dbm,
                                uint32_t tx_queue_depth,
                                uint32_t tx_drop_cnt) {
    if (!s || !s->active) return -EINVAL;
    uint8_t next_inx = dijun_bt_lhdcv5_abr_step(s->cur_bitrate_inx,
                                                s->active_cfg.min_bitrate_inx,
                                                s->active_cfg.max_bitrate_inx,
                                                rssi_dbm, tx_queue_depth, tx_drop_cnt);
    if (next_inx == s->cur_bitrate_inx) return 0;
    struct dijun_bt_lhdcv5_state_resp st;
    int rc = dijun_bt_lhdcv5_client_set_bitrate(&s->cli, next_inx, false, 0xFFu, &st);
    if (rc == 0) s->cur_bitrate_inx = next_inx;
    return rc;
}

void ohos_a2dp_lhdcv5_close(struct ohos_a2dp_lhdcv5_session *s) {
    if (!s) return;
    if (s->cli.sock_fd >= 0) {
        if (s->active) {
            (void)dijun_bt_lhdcv5_client_close_enc(&s->cli, NULL);
        }
        dijun_bt_offload_client_close(&s->cli);
    }
    s->active = false;
}
