/* SPDX-License-Identifier: Apache-2.0
 * nfc_hce_engine.h - Post-Wave 4.8 SN110U NCI 2.0 Dual-Layer Routing Engine
 * (On-Host HCE / NDEF Tap-to-Pay / Non-Encrypted Access Card Vault +
 *  Off-Host Hardware eSE 0xC0 Screen-Off / Battery-Off Transit Card Routing).
 */
#ifndef DIJUN_NFC_HCE_ENGINE_H
#define DIJUN_NFC_HCE_ENGINE_H

#include <stddef.h>
#include <stdint.h>
#include "dijun_nfc_hce_proto.h"

#define DIJUN_HCE_MAX_AID_ROUTES    32U
#define DIJUN_HCE_MAX_AID_LEN       16U
#define DIJUN_HCE_MAX_UID_LEN       10U
#define DIJUN_HCE_MAX_HIST_LEN      16U
#define DIJUN_HCE_MAX_ACCESS_CARDS  8U
#define DIJUN_HCE_ACCESS_LABEL_LEN  32U

struct dijun_hce_aid_route {
    uint8_t  valid;
    uint8_t  target_nfcee;   /* 0x00=DH(HCE), 0xC0=eSE */
    uint8_t  power_state;    /* 0x3B=On-Host HCE, 0x3F=Off-Host eSE screen/battery-off */
    uint8_t  aid_len;
    uint8_t  aid[DIJUN_HCE_MAX_AID_LEN];
};

struct dijun_nfc_access_card {
    uint8_t  valid;
    uint8_t  uid_len;        /* 4, 7, or 10 */
    uint8_t  sak;            /* 0x08=MIFARE Classic UID, 0x20=ISO-DEP */
    uint8_t  atqa[2];        /* e.g. 0x04, 0x00 */
    uint8_t  uid[DIJUN_HCE_MAX_UID_LEN];
    char     label[DIJUN_HCE_ACCESS_LABEL_LEN];
};

struct dijun_nfc_hce_state {
    uint8_t  listen_a_enabled;
    uint8_t  listen_b_enabled;
    uint8_t  listen_f_enabled;
    uint8_t  poll_a_enabled;
    uint8_t  isodep_listen_mapped;
    uint8_t  isodep_poll_mapped;
    uint8_t  frame_listen_mapped;
    uint8_t  active_rf_mode;       /* 0=idle, 1=poll_reader, 2=listen_hce */
    uint8_t  discover_active;

    /* Listen-A access card / HCE NFCID1 & anti-collision parameters */
    uint8_t  la_bit_frame_sdd;     /* default 0x08 */
    uint8_t  la_platform_config;   /* default 0x00 */
    uint8_t  la_sel_info;          /* 0x20=ISO-DEP HCE, 0x08=MIFARE UID card, 0x60=ISO-DEP+NFC-DEP */
    uint8_t  uid_len;              /* 4, 7, or 10 */
    uint8_t  uid[DIJUN_HCE_MAX_UID_LEN];
    uint8_t  hist_len;
    uint8_t  hist_bytes[DIJUN_HCE_MAX_HIST_LEN];

    /* Dual-layer routing table */
    uint8_t  default_isodep_route; /* 0x00=DH(HCE), 0xC0=eSE */
    uint8_t  default_tech_a_route; /* 0x00=DH(HCE) */
    uint8_t  screen_off_ese_enabled;
    uint8_t  aid_route_count;
    uint8_t  ese_route_count;
    struct dijun_hce_aid_route aid_routes[DIJUN_HCE_MAX_AID_ROUTES];

    /* Non-encrypted Access Card Emulation Vault (DijunControl + double-tap power quick card) */
    uint8_t  access_card_count;
    uint8_t  active_access_card;
    uint8_t  quick_card_active;
    struct dijun_nfc_access_card access_cards[DIJUN_HCE_MAX_ACCESS_CARDS];

    /* Selected HCE/NDEF/eSE applet state (mock & telemetry) */
    uint8_t  selected_aid_len;
    uint8_t  selected_aid[DIJUN_HCE_MAX_AID_LEN];
    uint8_t  selected_target_nfcee;

    /* Telemetry counters */
    uint32_t hce_apdu_rx_count;
    uint32_t hce_apdu_tx_count;
    uint32_t reader_ntf_count;
    uint32_t listen_ntf_count;
    uint32_t offhost_ese_route_hits;
    uint32_t ndef_tap_count;
    uint32_t access_card_emul_count;
};

/* Callback used by engine to emit NCI RSP/NTF/DATA frames back to OHOS stack */
typedef void (*dijun_nci_emit_fn)(void *ctx, const uint8_t *frame, uint32_t len);

void dijun_hce_state_init(struct dijun_nfc_hce_state *st);

/* Observe outgoing NCI CMD/DATA from OHOS stack to SN110U/SN220U */
void dijun_hce_observe_tx(struct dijun_nfc_hce_state *st, const uint8_t *frame, uint32_t len);

/* Observe incoming NCI RSP/NTF/DATA from SN110U/SN220U to OHOS stack */
void dijun_hce_observe_rx(struct dijun_nfc_hce_state *st, const uint8_t *frame, uint32_t len);

/* Build NCI 2.0 Listen-A CORE_SET_CONFIG_CMD (UID / ATQA / SAK / Hist bytes) */
int dijun_hce_build_listen_a_config_cmd(const struct dijun_nfc_hce_state *st,
                                        uint8_t *out, size_t cap, size_t *out_len);

/* Build NCI 2.0 RF_DISCOVER_MAP_CMD keeping Poll Reader + enabling ISO-DEP Listen */
int dijun_hce_build_discover_map_cmd(uint8_t *out, size_t cap, size_t *out_len);

/* Build NCI 2.0 RF_SET_LISTEN_MODE_ROUTING_CMD for On-Host HCE + Off-Host eSE transit AIDs */
int dijun_hce_build_routing_cmd(const struct dijun_nfc_hce_state *st,
                                uint8_t *out, size_t cap, size_t *out_len);

/* Register an AID route (exact/prefix matching per AID_MATCHING_MODE=0x03) */
int dijun_hce_register_aid(struct dijun_nfc_hce_state *st,
                           const uint8_t *aid, uint8_t aid_len,
                           uint8_t target_nfcee, uint8_t power_state);

/* Lookup target NFCEE for a SELECT AID APDU (returns target NFCEE or -1 if unmatched) */
int dijun_hce_match_aid(const struct dijun_nfc_hce_state *st,
                        const uint8_t *aid, uint8_t aid_len);

/* Lookup full route (target NFCEE + power_state) for an AID */
int dijun_hce_lookup_aid_route(const struct dijun_nfc_hce_state *st,
                               const uint8_t *aid, uint8_t aid_len,
                               uint8_t *out_nfcee, uint8_t *out_pwr);

/* Non-encrypted Access Card Emulation Vault API */
int dijun_hce_add_access_card(struct dijun_nfc_hce_state *st,
                              const uint8_t *uid, uint8_t uid_len,
                              uint8_t sak, const uint8_t atqa[2],
                              const char *label);

int dijun_hce_select_access_card(struct dijun_nfc_hce_state *st, uint8_t slot_idx);

int dijun_hce_load_access_vault_file(struct dijun_nfc_hce_state *st, const char *conf_path);

/* Export snapshot for DIJUN_NFC_MSG_GET_HCE_STATE */
void dijun_hce_get_snapshot(const struct dijun_nfc_hce_state *st,
                            struct dijun_nfc_hce_state_snap *out);

/* Mock NCI 2.0 controller handling (Reader + Listen Mode + Dual HCE/eSE/NDEF closed loop) */
void dijun_hce_mock_handle_tx(struct dijun_nfc_hce_state *st,
                              const uint8_t *cmd, uint32_t len,
                              dijun_nci_emit_fn emit, void *ctx);

/* Mock helper: inject a simulated Reader Tag or External Reader Listen-Mode HCE tap */
void dijun_hce_mock_inject_poll_tag(struct dijun_nfc_hce_state *st,
                                    const uint8_t *uid4,
                                    dijun_nci_emit_fn emit, void *ctx);

void dijun_hce_mock_inject_listen_hce(struct dijun_nfc_hce_state *st,
                                      dijun_nci_emit_fn emit, void *ctx);

#endif /* DIJUN_NFC_HCE_ENGINE_H */
