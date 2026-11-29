/* SPDX-License-Identifier: Apache-2.0
 * xr_btaudio_offload.h - Pure C11 in-process Bluetooth Audio AIDL V4 unified bridge
 * inside dijun_sidecar_bridge:
 *   - W47 A2DP Hardware Offload (SessionType=2: SBC / AAC / LDAC)
 *   - W47 HFP mSBC (16kHz) & SWB LC3 (32kHz) HW Offload (SessionType=14) + SW (12/13)
 *     with donor .115 AT+BAC / LC3_ASYMMETRY / LC3_ANTIJAM pass-through
 *   - W47 ASHA Hearing Aid (SessionType=3: 16kHz/24kHz BLE L2CAP CoC)
 *   - W47 Experimental LE Audio LC3 Offload (SessionType=6/7/9, 14 OS4 profiles + ISO 0x05)
 * Zero new daemons, zero new SELinux domains, mandatory 500ms watchdog & SW fallback.
 */
#ifndef XR_BTAUDIO_OFFLOAD_H
#define XR_BTAUDIO_OFFLOAD_H

#include "dijun_sidecar_protocol.h"
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct xr_audio_ctx;

struct xr_btaudio_offload_ctx {
    pthread_mutex_t lock;
    bool            initialized;
    bool            mock_mode;

    /* Dynamic libbinder_ndk.so handle (owned if opened independently) */
    void *dl_binder_ndk;
    bool  owns_dl_handle;

    /* Cached AIDL V4 AIBinder classes & active remote/local binders */
    void    *cls_factory;
    void    *cls_provider;
    void    *cls_port;
    void    *factory_binder;
    void    *provider_binder;
    void    *port_binder;
    uint32_t opened_session_type;

    /* Active offload session state */
    uint32_t state;                /* enum dijun_bt_offload_state */
    uint32_t active_session_type;  /* enum dijun_bt_offload_session_type */
    uint32_t active_codec_type;    /* enum dijun_bt_offload_codec_type */
    bool     fallback_sw_a2dp;
    uint32_t fallback_reason;      /* enum dijun_bt_offload_fallback_reason */
    int32_t  last_aidl_status;
    uint32_t last_latency_ms;
    bool     xr_i2s1_active;       /* RX (or TX-only) active summary */
    bool     xr_i2s1_rx_active;
    bool     xr_i2s1_tx_active;
    char     active_bt_route_out[64];
    char     active_bt_route_out2[64];
    char     active_bt_route_in[64];

    /* Experimental LE Audio & ISO / DSP control state */
    bool     lea_experimental_enabled;
    bool     iso_data_path_active;
    uint16_t iso_active_handle;
    uint16_t iso_active_handle_r;
    uint8_t  iso_active_dir;
    uint8_t  iso_active_path_id;
    uint32_t dsp_lea_ctl_synced;
    uint32_t dsp_sco_ctl_synced;
    uint32_t iso_frames_verified;
    uint32_t hfp_fallback_msbc_count;

    struct dijun_bt_offload_codec_cfg active_cfg;

    /* Monotonic telemetry counters */
    uint32_t start_count;
    uint32_t update_count;
    uint32_t suspend_count;
    uint32_t fallback_count;
    uint32_t port_cb_start_count;
    uint32_t port_cb_suspend_count;
    uint32_t port_cb_stop_count;
    uint64_t rendered_bytes_est;
};

int  xr_btaudio_offload_init(struct xr_btaudio_offload_ctx *bt, bool mock_mode);
void xr_btaudio_offload_deinit(struct xr_btaudio_offload_ctx *bt, struct xr_audio_ctx *audio);

int  xr_btaudio_offload_validate_cfg(const struct dijun_bt_offload_codec_cfg *cfg,
                                     uint32_t *out_fallback_reason);

int  xr_btaudio_offload_parse_ext_csv(const char *csv,
                                      uint32_t timeout_ms,
                                      struct dijun_bt_offload_codec_cfg *out_cfg);

int  xr_btaudio_offload_parse_hfp_at_bac(const char *at_cmd,
                                         uint16_t sco_handle,
                                         uint32_t timeout_ms,
                                         struct dijun_bt_offload_codec_cfg *out_cfg);

int  xr_btaudio_offload_start(struct xr_btaudio_offload_ctx *bt,
                              struct xr_audio_ctx *audio,
                              const struct dijun_bt_offload_codec_cfg *cfg,
                              struct dijun_bt_offload_state_resp *out_state);

int  xr_btaudio_offload_update(struct xr_btaudio_offload_ctx *bt,
                               struct xr_audio_ctx *audio,
                               const struct dijun_bt_offload_codec_cfg *cfg,
                               struct dijun_bt_offload_state_resp *out_state);

int  xr_btaudio_offload_suspend(struct xr_btaudio_offload_ctx *bt,
                                struct xr_audio_ctx *audio,
                                struct dijun_bt_offload_state_resp *out_state);

int  xr_btaudio_offload_stop(struct xr_btaudio_offload_ctx *bt,
                             struct xr_audio_ctx *audio,
                             bool from_reaper,
                             struct dijun_bt_offload_state_resp *out_state);

int  xr_btaudio_offload_set_ext_cfg(struct xr_btaudio_offload_ctx *bt,
                                    struct xr_audio_ctx *audio,
                                    const struct dijun_bt_offload_ext_cfg_req *req,
                                    struct dijun_bt_offload_state_resp *out_state);

int  xr_btaudio_offload_set_hfp_at_bac(struct xr_btaudio_offload_ctx *bt,
                                       struct xr_audio_ctx *audio,
                                       const struct dijun_bt_hfp_atbac_req *req,
                                       struct dijun_bt_offload_state_resp *out_state);

int  xr_btaudio_offload_set_lea_experimental(struct xr_btaudio_offload_ctx *bt,
                                             bool enable,
                                             struct dijun_bt_dsp_info_resp *out_info);

int  xr_btaudio_offload_iso_setup(struct xr_btaudio_offload_ctx *bt,
                                  struct xr_audio_ctx *audio,
                                  const struct dijun_bt_iso_setup_req *req,
                                  struct dijun_bt_dsp_info_resp *out_info);

void xr_btaudio_offload_on_call_mode_change(struct xr_btaudio_offload_ctx *bt,
                                            struct xr_audio_ctx *audio,
                                            uint32_t new_call_mode);

void xr_btaudio_offload_get_state(struct xr_btaudio_offload_ctx *bt,
                                  struct dijun_bt_offload_state_resp *out_state);

void xr_btaudio_offload_get_dsp_info(struct xr_btaudio_offload_ctx *bt,
                                     struct dijun_bt_dsp_info_resp *out_info);

#ifdef __cplusplus
}
#endif

#endif /* XR_BTAUDIO_OFFLOAD_H */
