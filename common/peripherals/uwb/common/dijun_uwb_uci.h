/* SPDX-License-Identifier: Apache-2.0
 * dijun_uwb_uci.h - W47-UWB-OHOS-BRIDGE NXP SR200 UWB SPI Driver,
 * FiRa UCI 2.0 Protocol & Sidecar uwb.v1 Stateful Bridge Contract.
 *
 * Verified against kernel xring-modules/drivers/uwb_sr200/{sr200.h,sr200.c},
 * OS4.0.5.0 odm:/firmware/uwb/libsr200t_fw.so + /odm/etc/libuwb-{nxp,uci}.conf,
 * and HarmonyOS 207.0.0.115 libuwb_{stub,proxy}_1.0.z.so / libuwb_stack.z.so.
 */
#ifndef DIJUN_UWB_UCI_H
#define DIJUN_UWB_UCI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_UWB_BUILD_TAG        "w49b-uwb-sr200-singlefd-20261129 (compat:w47-uwb-ohos-bridge-20261127)"
#define DIJUN_UWB_DEFAULT_DEV      "/dev/sr200"
#define DIJUN_UWB_MNT_FW_SO        "/mnt/vendor/uwb_fw/libsr200t_fw.so"
#define DIJUN_UWB_DEFAULT_FW_SO    "/mnt/vendor/uwb_fw/libsr200t_fw.so"
#define DIJUN_UWB_DEFAULT_NXP_CONF "/odm/etc/libuwb-nxp.conf"
#define DIJUN_UWB_DEFAULT_UCI_CONF "/odm/etc/libuwb-uci.conf"
#define DIJUN_UWB_DEFAULT_SOCK     "/dev/unix/socket/dijun/uwb.v1"

/* SR200 HBCI Cold-Start Firmware Download Constants */
#define SR200_HBCI_CLS_QUERY       0x01u
#define SR200_HBCI_INS_QUERY_ST    0x01u
#define SR200_HBCI_CLS_IMAGE       0x02u
#define SR200_HBCI_INS_IMAGE_DATA  0x01u
#define SR200_HBCI_ACK_OK          0x02u
#define SR200_HBCI_CHUNK_MAX       2048u
#define SR200_FW_MAX_BYTES         (1024u * 1024u)

#define DIJUN_UWB_UID_ROOT         0u
#define DIJUN_UWB_UID_SYSTEM       1000u
#define DIJUN_UWB_UID_UWB_SERVICE  7119u
#define DIJUN_UWB_UID_UWB_HOST     8050u

#define DIJUN_UWB_FAILSAFE_MS      50
#define DIJUN_UWB_UCI_VER_2_0      0x0200
#define DIJUN_UWB_MAX_CLIENTS      8u
#define DIJUN_UWB_MAX_SESSIONS     16u

/* Exact uwb-sr200.ko ioctls (xring-modules/drivers/uwb_sr200/sr200.h:44-48) */
#define SR200_MAGIC                0xEA
#define SR200_SET_PWR              _IOW(SR200_MAGIC, 0x01, uint32_t)
#define SR200_SET_FWD              _IOW(SR200_MAGIC, 0x02, uint32_t)
#define SR200_ESE_RESET            _IOW(SR200_MAGIC, 0x03, uint32_t)
#define SR200_GET_THROUGHPUT       _IOW(SR200_MAGIC, 0x04, uint32_t)

#define SR200_PWR_DISABLE          0u
#define SR200_PWR_ENABLE           1u
#define SR200_ABORT_READ_PENDING   2u

/* FiRa UCI 2.0 Header Constants */
#define UCI_HDR_LEN                4u
#define UCI_MAX_SEG_PAYLOAD        255u
#define UCI_MAX_REASM_PAYLOAD      4200u
#define DIJUN_UWB_MAX_UCI_FRAME    (UCI_HDR_LEN + UCI_MAX_REASM_PAYLOAD)
#define DIJUN_UWB_MAX_IPC_PAYLOAD  4352u

/* Message Type (MT) */
#define UCI_MT_DATA                0x00u
#define UCI_MT_CMD                 0x01u
#define UCI_MT_RSP                 0x02u
#define UCI_MT_NTF                 0x03u

/* Group ID (GID) */
#define UCI_GID_CORE               0x00u
#define UCI_GID_SESSION_CFG        0x01u
#define UCI_GID_SESSION_CTRL       0x02u

/* Core OIDs (GID=0x00) */
#define UCI_OID_CORE_RESET           0x00u
#define UCI_OID_CORE_DEVICE_STATUS   0x01u
#define UCI_OID_CORE_GET_DEVICE_INFO 0x02u
#define UCI_OID_CORE_GET_CAPS_INFO   0x03u
#define UCI_OID_CORE_SET_CONFIG      0x04u
#define UCI_OID_CORE_GET_CONFIG      0x05u

/* Session Config OIDs (GID=0x01) */
#define UCI_OID_SESSION_INIT           0x00u
#define UCI_OID_SESSION_DEINIT         0x01u
#define UCI_OID_SESSION_STATUS_NTF     0x02u
#define UCI_OID_SESSION_SET_APP_CONFIG 0x03u
#define UCI_OID_SESSION_GET_STATE      0x07u

/* Session Control OIDs (GID=0x02) */
#define UCI_OID_SESSION_START          0x00u /* NTF: SESSION_INFO_NTF / RANGE_DATA_NTF */
#define UCI_OID_SESSION_STOP           0x01u

/* UCI Status & Device States */
#define UCI_STATUS_OK                  0x00u
#define UCI_STATUS_REJECTED            0x01u
#define UCI_STATUS_FAILED              0x02u
#define UCI_STATUS_SYNTAX_ERROR        0x03u

#define UCI_DEV_STATE_READY            0x01u
#define UCI_DEV_STATE_ACTIVE           0x02u
#define UCI_DEV_STATE_ERROR            0xFFu

#define UCI_SESSION_STATE_INIT         0x00u
#define UCI_SESSION_STATE_DEINIT       0x01u
#define UCI_SESSION_STATE_ACTIVE       0x02u
#define UCI_SESSION_STATE_IDLE         0x03u

/* HarmonyOS .115 UwbEvent / UwbStatus wire constants */
#define DIJUN_UWB_HAL_EVENT_OPEN       0u
#define DIJUN_UWB_HAL_EVENT_CLOSE      1u
#define DIJUN_UWB_HAL_EVENT_POST_INIT  2u
#define DIJUN_UWB_HAL_EVENT_ERROR      3u
#define DIJUN_UWB_HAL_EVENT_HW_RESET   4u

#define DIJUN_UWB_HAL_STATUS_OK        0u
#define DIJUN_UWB_HAL_STATUS_FAILED    1u
#define DIJUN_UWB_HAL_STATUS_ERROR     0xFFu

/* UCI Frame (reassembled) */
struct uci_packet {
    uint8_t  mt;
    uint8_t  pbf;
    uint8_t  gid;
    uint8_t  oid;
    uint16_t payload_len;
    uint8_t  payload[UCI_MAX_REASM_PAYLOAD];
};

/* PBF Multi-Fragment Reassembly State Machine */
struct uci_reassembler {
    bool     in_progress;
    uint8_t  mt;
    uint8_t  gid;
    uint8_t  oid;
    uint16_t len;
    uint8_t  buf[UCI_MAX_REASM_PAYLOAD];
};

struct uwb_device_info {
    uint8_t  status;
    uint16_t uci_generic_ver;
    uint16_t mac_ver;
    uint16_t phy_ver;
    uint16_t uci_test_ver;
    uint8_t  vendor_len;
    uint8_t  vendor_info[64];
};

struct uwb_ranging_sample {
    uint32_t seq_num;
    uint32_t session_id;
    uint8_t  status;
    uint8_t  nlos;
    uint16_t distance_cm;
    int16_t  aoa_azimuth_q9_7;   /* degrees = val / 128.0 */
    int16_t  aoa_elevation_q9_7;
};

struct uwb_fw_manifest_info {
    uint32_t fw_so_present;
    uint32_t nxp_conf_present;
    uint32_t uci_conf_present;
    uint32_t has_a1v2_fw;
    uint32_t has_a1v1_fw;
    uint32_t a1v1_fw_len;
    char     fw_path[128];
};

/* Transport abstraction (supports /dev/sr200 or deterministic mock SR200) */
struct uwb_transport {
    void *ctx;
    int  (*open_dev)(void *ctx);
    void (*close_dev)(void *ctx);
    int  (*set_power)(void *ctx, uint32_t pwr_state);
    int  (*set_fwd_mode)(void *ctx, uint32_t fwd_enable);
    int  (*write_raw)(void *ctx, const uint8_t *buf, size_t len);
    int  (*read_raw)(void *ctx, uint8_t *buf, size_t cap, int timeout_ms);
    int  (*get_poll_fd)(void *ctx);
};

struct uwb_selftest_report {
    uint32_t reset_ok;
    uint32_t dev_state_ready;
    uint32_t dev_info_ok;
    uint32_t session_init_ok;
    uint32_t session_cfg_ok;
    uint32_t session_start_ok;
    uint32_t ranging_ntf_ok;
    uint32_t session_stop_ok;
    uint32_t session_deinit_ok;
    uint32_t pbf_fragments_reassembled;
    struct uwb_device_info      dev_info;
    struct uwb_ranging_sample   sample;
    struct uwb_fw_manifest_info fw;
};

/* UCI IPC opcodes on /dev/unix/socket/dijun/uwb.v1 */
#define DIJUN_UWB_IPC_MAGIC        0x55574231u /* "UWB1" */

/* W38 / W41R5 backward-compatible opcodes */
#define DIJUN_UWB_OP_SELFTEST      0x01u
#define DIJUN_UWB_OP_FW_MANIFEST   0x02u
#define DIJUN_UWB_OP_PING          0x03u

/* W47 stateful OHOS uwb_service HDI bridge opcodes */
#define DIJUN_UWB_OP_OPEN          0x10u
#define DIJUN_UWB_OP_CLOSE         0x11u
#define DIJUN_UWB_OP_UCI_TX        0x12u
#define DIJUN_UWB_OP_SESSION_INIT  0x13u
#define DIJUN_UWB_OP_GET_UCI_VER   0x14u
#define DIJUN_UWB_OP_IOCTL         0x15u
#define DIJUN_UWB_OP_GET_STATS     0x16u

/* Server -> Client asynchronous / streaming notifications */
#define DIJUN_UWB_OP_UCI_RX        0x81u
#define DIJUN_UWB_OP_EVENT         0x82u

struct dijun_uwb_ipc_hdr {
    uint32_t magic;
    uint16_t opcode;
    uint16_t reserved;
    uint32_t payload_len;
    int32_t  status;
} __attribute__((packed));

struct dijun_uwb_open_resp {
    uint32_t hw_ready;
    uint32_t degraded;
    int32_t  hw_errno;
    uint32_t uci_version;
    uint32_t probe_elapsed_ms;
    uint32_t active_clients;
};

struct dijun_uwb_session_init_req {
    int32_t session_id;
};

struct dijun_uwb_uci_ver_resp {
    int32_t uci_version;
};

struct dijun_uwb_ioctl_req_hdr {
    uint32_t cmd;
    uint32_t in_len;
};

struct dijun_uwb_event_msg {
    uint32_t event;
    uint32_t status;
};

struct dijun_uwb_bridge_stats {
    uint32_t active_clients;
    uint32_t active_sessions;
    uint32_t reaped_sessions;
    uint32_t hw_power_on;
    uint32_t degraded_mode;
    uint32_t pbf_tx_segs;
    uint32_t pbf_rx_frags;
    uint32_t uci_tx_frames;
    uint32_t uci_rx_frames;
    uint32_t failsafe_degrade_cnt;
    uint32_t total_opens;
    uint32_t total_closes;
    /* Post-Wave 4.8 SR200 cold-start HBCI firmware download & UCI READY telemetry */
    uint32_t fw_download_count;
    uint32_t fw_bytes_loaded;
    uint32_t uci_state_ready;
};

/* Mock SR200 fault injection & inspection for offline verification */
enum uwb_mock_fault {
    UWB_MOCK_FAULT_NONE    = 0,
    UWB_MOCK_FAULT_MISSING = 1, /* open_dev -> -ENOENT */
    UWB_MOCK_FAULT_BUSY    = 2, /* open_dev -> -EBUSY */
    UWB_MOCK_FAULT_TIMEOUT = 3  /* read_raw -> -ETIMEDOUT */
};

struct uwb_mock_telemetry {
    uint32_t open_count;
    uint32_t close_count;
    uint32_t pwr_on_count;
    uint32_t pwr_off_count;
    uint32_t abort_read_count;
    uint32_t last_pwr_state;
    uint32_t tx_pbf_segments_seen;
    uint32_t tx_pbf_reassembled_cmds;
    uint32_t session_stop_count;
    uint32_t session_deinit_count;
    uint32_t last_stopped_session_id;
    uint32_t last_deinited_session_id;
    uint32_t opened;
    uint32_t fwd_enable_count;
    uint32_t fwd_disable_count;
    uint32_t hbci_chunks_seen;
    uint32_t coldboot_ready_ntf_sent;
};

/* Sidecar Server Configuration & Lifecycle (reusable in daemon & host tests) */
struct dijun_uwb_server_cfg {
    const char *dev_path;
    const char *fw_so_path;
    const char *nxp_conf_path;
    const char *uci_conf_path;
    const char *sock_path;
    bool        mock_mode;
    bool        allow_self_uid;
    int         failsafe_timeout_ms;
    struct uwb_transport *external_transport; /* optional test-owned transport */
};

struct dijun_uwb_server;

/* UCI Codec & Reassembler API */
int  uci_encode_frame(uint8_t mt, uint8_t pbf, uint8_t gid, uint8_t oid,
                      const uint8_t *payload, uint8_t payload_len,
                      uint8_t *out_buf, size_t out_cap);

int  uci_send_segmented(struct uwb_transport *tr,
                        uint8_t mt, uint8_t gid, uint8_t oid,
                        const uint8_t *payload, size_t payload_len,
                        uint32_t *out_seg_count);

int  uci_reassembler_feed(struct uci_reassembler *r,
                          const uint8_t *raw_seg, size_t raw_len,
                          struct uci_packet *out_pkt);

int  uci_parse_device_info(const struct uci_packet *pkt, struct uwb_device_info *out);
int  uci_parse_ranging_ntf(const struct uci_packet *pkt, struct uwb_ranging_sample *out);

void uwb_probe_fw_manifest(const char *fw_so_path,
                           const char *nxp_conf_path,
                           const char *uci_conf_path,
                           struct uwb_fw_manifest_info *out);

int  uwb_run_uci_selftest(struct uwb_transport *tr,
                          const char *fw_so_path,
                          const char *nxp_conf_path,
                          const char *uci_conf_path,
                          struct uwb_selftest_report *rep);

/* Real /dev/sr200 transport + Mock SR200 transport */
void uwb_init_sr200_transport(struct uwb_transport *tr, const char *dev_path);
void uwb_free_sr200_transport(struct uwb_transport *tr);

int  uwb_sr200_coldboot_fw_download(struct uwb_transport *tr,
                                    const char *fw_so_path,
                                    int timeout_ms,
                                    uint32_t *out_fw_bytes,
                                    bool *out_uci_ready);

void uwb_init_mock_transport(struct uwb_transport *tr, bool fragment_dev_info);
void uwb_mock_set_fault(struct uwb_transport *tr, enum uwb_mock_fault fault);
void uwb_mock_set_coldboot_needed(struct uwb_transport *tr, bool needed);
int  uwb_mock_inject_ranging_ntf(struct uwb_transport *tr, uint32_t session_id,
                                 uint16_t distance_cm, int16_t azimuth_q9_7);
void uwb_mock_get_telemetry(const struct uwb_transport *tr, struct uwb_mock_telemetry *out);
void uwb_free_mock_transport(struct uwb_transport *tr);

/* Sidecar Server Engine API */
struct dijun_uwb_server *dijun_uwb_server_create(const struct dijun_uwb_server_cfg *cfg);
int  dijun_uwb_server_run(struct dijun_uwb_server *srv);
void dijun_uwb_server_request_stop(struct dijun_uwb_server *srv);
void dijun_uwb_server_get_stats(const struct dijun_uwb_server *srv,
                                struct dijun_uwb_bridge_stats *out);
void dijun_uwb_server_destroy(struct dijun_uwb_server *srv);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_UWB_UCI_H */
