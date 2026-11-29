/* SPDX-License-Identifier: Apache-2.0
 * nfc_hce_engine.c - Post-Wave 4.8 SN110U NCI 2.0 Dual-Layer Routing Engine
 *
 * Layer 1 (On-Host HarmonyOS DH 0x00, pwr=0x3B):
 *   - NDEF Type 4 Tag (Alipay Tap-to-Pay / 碰一下, D2 76 00 00 85 01 01)
 *   - PPSE (2PAY.SYS.DDF01) & UnionPay QuickPass HCE (A0 00 00 03 33 01 01 01)
 *   - Non-encrypted Access Card Emulation Vault (LA_NFCID1 UID + SAK + quick-card trigger)
 *
 * Layer 2 (Off-Host Hardware eSE 0xC0, pwr=0x3F screen-off / battery-off <50ms):
 *   - China T-Union / 交通联合 (A0 00 00 06 32 01 01 05)
 *   - Beijing Yikatong (91 56 00 00 14 01 00 01)
 *   - Shanghai Public Transit (A0 00 00 00 03 86 98 07 01)
 *   - Lingnan Pass (59 43 54 2E 55 53 45 52)
 *   - Shenzhen Tong (53 5A 54 2E 57 41 4C 4C 45 54 2E 45 4E 56)
 *   - City Union (A0 00 00 00 03 86 98 07 02)
 *   - GlobalPlatform ISD (A0 00 00 01 51 00 00 00)
 */
#include "nfc_hce_engine.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t k_default_uid[4]  = { 0x08U, 0xD1U, 0x5FU, 0x38U };
static const uint8_t k_default_hist[4] = { 0x44U, 0x4AU, 0x48U, 0x38U }; /* "DJH8" */
static const uint8_t k_default_atqa[2] = { 0x04U, 0x00U };

/* Layer 1: On-Host DH (0x00) HCE & NDEF AIDs */
static const uint8_t k_aid_ppse[14] = {
    0x32U, 0x50U, 0x41U, 0x59U, 0x2EU, 0x53U, 0x59U,
    0x53U, 0x2EU, 0x44U, 0x44U, 0x46U, 0x30U, 0x31U
};
static const uint8_t k_aid_ndef[7] = {
    0xD2U, 0x76U, 0x00U, 0x00U, 0x85U, 0x01U, 0x01U
};
static const uint8_t k_aid_unionpay[8] = {
    0xA0U, 0x00U, 0x00U, 0x03U, 0x33U, 0x01U, 0x01U, 0x01U
};

/* Layer 2: Off-Host Hardware eSE (0xC0, power_state=0x3F) Transit & GP ISD AIDs */
static const uint8_t k_aid_tunion[8] = {
    0xA0U, 0x00U, 0x00U, 0x06U, 0x32U, 0x01U, 0x01U, 0x05U
};
static const uint8_t k_aid_beijing[8] = {
    0x91U, 0x56U, 0x00U, 0x00U, 0x14U, 0x01U, 0x00U, 0x01U
};
static const uint8_t k_aid_shanghai[9] = {
    0xA0U, 0x00U, 0x00U, 0x00U, 0x03U, 0x86U, 0x98U, 0x07U, 0x01U
};
static const uint8_t k_aid_lingnan[8] = {
    0x59U, 0x43U, 0x54U, 0x2EU, 0x55U, 0x53U, 0x45U, 0x52U
};
static const uint8_t k_aid_shenzhen[14] = {
    0x53U, 0x5AU, 0x54U, 0x2EU, 0x57U, 0x41U, 0x4CU,
    0x4CU, 0x45U, 0x54U, 0x2EU, 0x45U, 0x4EU, 0x56U
};
static const uint8_t k_aid_cityunion[9] = {
    0xA0U, 0x00U, 0x00U, 0x00U, 0x03U, 0x86U, 0x98U, 0x07U, 0x02U
};
static const uint8_t k_aid_gp_isd[8] = {
    0xA0U, 0x00U, 0x00U, 0x01U, 0x51U, 0x00U, 0x00U, 0x00U
};

static void recount_routes(struct dijun_nfc_hce_state *st)
{
    uint8_t total = 0U;
    uint8_t ese = 0U;
    for (uint32_t i = 0U; i < DIJUN_HCE_MAX_AID_ROUTES; ++i) {
        if (st->aid_routes[i].valid) {
            total++;
            if (st->aid_routes[i].target_nfcee == NCI_NFCEE_ID_ESE) {
                ese++;
            }
        }
    }
    st->aid_route_count = total;
    st->ese_route_count = ese;
}

void dijun_hce_state_init(struct dijun_nfc_hce_state *st)
{
    if (!st) return;
    memset(st, 0, sizeof(*st));
    st->la_bit_frame_sdd       = 0x08U;
    st->la_platform_config     = 0x00U;
    st->la_sel_info            = 0x20U; /* ISO-DEP HCE compliant SAK */
    st->uid_len                = 4U;
    memcpy(st->uid, k_default_uid, sizeof(k_default_uid));
    st->hist_len               = (uint8_t)sizeof(k_default_hist);
    memcpy(st->hist_bytes, k_default_hist, sizeof(k_default_hist));
    st->default_isodep_route   = NCI_NFCEE_ID_DH;
    st->default_tech_a_route   = NCI_NFCEE_ID_DH;
    st->screen_off_ese_enabled = 1U;

    /* Layer 1: On-Host DH (0x00) routes */
    (void)dijun_hce_register_aid(st, k_aid_ppse, (uint8_t)sizeof(k_aid_ppse),
                                 NCI_NFCEE_ID_DH, NCI_PWR_STATE_FULL_HCE);
    (void)dijun_hce_register_aid(st, k_aid_ndef, (uint8_t)sizeof(k_aid_ndef),
                                 NCI_NFCEE_ID_DH, NCI_PWR_STATE_FULL_HCE);
    (void)dijun_hce_register_aid(st, k_aid_unionpay, (uint8_t)sizeof(k_aid_unionpay),
                                 NCI_NFCEE_ID_DH, NCI_PWR_STATE_FULL_HCE);

    /* Layer 2: Off-Host eSE (0xC0) screen-off/battery-off transit & ISD routes */
    (void)dijun_hce_register_aid(st, k_aid_tunion, (uint8_t)sizeof(k_aid_tunion),
                                 NCI_NFCEE_ID_ESE, NCI_PWR_STATE_OFFHOST_ALL);
    (void)dijun_hce_register_aid(st, k_aid_beijing, (uint8_t)sizeof(k_aid_beijing),
                                 NCI_NFCEE_ID_ESE, NCI_PWR_STATE_OFFHOST_ALL);
    (void)dijun_hce_register_aid(st, k_aid_shanghai, (uint8_t)sizeof(k_aid_shanghai),
                                 NCI_NFCEE_ID_ESE, NCI_PWR_STATE_OFFHOST_ALL);
    (void)dijun_hce_register_aid(st, k_aid_lingnan, (uint8_t)sizeof(k_aid_lingnan),
                                 NCI_NFCEE_ID_ESE, NCI_PWR_STATE_OFFHOST_ALL);
    (void)dijun_hce_register_aid(st, k_aid_shenzhen, (uint8_t)sizeof(k_aid_shenzhen),
                                 NCI_NFCEE_ID_ESE, NCI_PWR_STATE_OFFHOST_ALL);
    (void)dijun_hce_register_aid(st, k_aid_cityunion, (uint8_t)sizeof(k_aid_cityunion),
                                 NCI_NFCEE_ID_ESE, NCI_PWR_STATE_OFFHOST_ALL);
    (void)dijun_hce_register_aid(st, k_aid_gp_isd, (uint8_t)sizeof(k_aid_gp_isd),
                                 NCI_NFCEE_ID_ESE, NCI_PWR_STATE_OFFHOST_ALL);

    /* Default access card vault entry 0 */
    (void)dijun_hce_add_access_card(st, k_default_uid, 4U, 0x08U, k_default_atqa, "default-door");
    st->active_access_card = 0U;
}

int dijun_hce_register_aid(struct dijun_nfc_hce_state *st,
                           const uint8_t *aid, uint8_t aid_len,
                           uint8_t target_nfcee, uint8_t power_state)
{
    if (!st || !aid || aid_len < 5U || aid_len > DIJUN_HCE_MAX_AID_LEN) {
        return -1;
    }
    for (uint32_t i = 0U; i < DIJUN_HCE_MAX_AID_ROUTES; ++i) {
        if (st->aid_routes[i].valid &&
            st->aid_routes[i].aid_len == aid_len &&
            memcmp(st->aid_routes[i].aid, aid, aid_len) == 0) {
            st->aid_routes[i].target_nfcee = target_nfcee;
            st->aid_routes[i].power_state  = power_state;
            recount_routes(st);
            return 0;
        }
    }
    for (uint32_t i = 0U; i < DIJUN_HCE_MAX_AID_ROUTES; ++i) {
        if (!st->aid_routes[i].valid) {
            st->aid_routes[i].valid        = 1U;
            st->aid_routes[i].target_nfcee = target_nfcee;
            st->aid_routes[i].power_state  = power_state;
            st->aid_routes[i].aid_len      = aid_len;
            memcpy(st->aid_routes[i].aid, aid, aid_len);
            recount_routes(st);
            return 0;
        }
    }
    return -1;
}

int dijun_hce_lookup_aid_route(const struct dijun_nfc_hce_state *st,
                               const uint8_t *aid, uint8_t aid_len,
                               uint8_t *out_nfcee, uint8_t *out_pwr)
{
    if (!st || !aid || aid_len < 5U || aid_len > DIJUN_HCE_MAX_AID_LEN) {
        return -1;
    }
    /* First pass: exact match */
    for (uint32_t i = 0U; i < DIJUN_HCE_MAX_AID_ROUTES; ++i) {
        const struct dijun_hce_aid_route *r = &st->aid_routes[i];
        if (r->valid && r->aid_len == aid_len && memcmp(r->aid, aid, aid_len) == 0) {
            if (out_nfcee) *out_nfcee = r->target_nfcee;
            if (out_pwr) *out_pwr = r->power_state;
            return 0;
        }
    }
    /* Second pass: prefix match (AID_MATCHING_MODE=0x03) */
    for (uint32_t i = 0U; i < DIJUN_HCE_MAX_AID_ROUTES; ++i) {
        const struct dijun_hce_aid_route *r = &st->aid_routes[i];
        if (r->valid && r->aid_len < aid_len && memcmp(r->aid, aid, r->aid_len) == 0) {
            if (out_nfcee) *out_nfcee = r->target_nfcee;
            if (out_pwr) *out_pwr = r->power_state;
            return 0;
        }
    }
    return -1;
}

int dijun_hce_match_aid(const struct dijun_nfc_hce_state *st,
                        const uint8_t *aid, uint8_t aid_len)
{
    uint8_t target = 0U;
    if (dijun_hce_lookup_aid_route(st, aid, aid_len, &target, NULL) == 0) {
        return (int)target;
    }
    return -1;
}

int dijun_hce_add_access_card(struct dijun_nfc_hce_state *st,
                              const uint8_t *uid, uint8_t uid_len,
                              uint8_t sak, const uint8_t atqa[2],
                              const char *label)
{
    if (!st || !uid || (uid_len != 4U && uid_len != 7U && uid_len != 10U)) {
        return -1;
    }
    /* Update existing card if same UID already stored */
    for (uint32_t i = 0U; i < DIJUN_HCE_MAX_ACCESS_CARDS; ++i) {
        if (st->access_cards[i].valid &&
            st->access_cards[i].uid_len == uid_len &&
            memcmp(st->access_cards[i].uid, uid, uid_len) == 0) {
            st->access_cards[i].sak = sak;
            if (atqa) {
                st->access_cards[i].atqa[0] = atqa[0];
                st->access_cards[i].atqa[1] = atqa[1];
            }
            if (label && label[0]) {
                snprintf(st->access_cards[i].label, DIJUN_HCE_ACCESS_LABEL_LEN, "%s", label);
            }
            return (int)i;
        }
    }
    for (uint32_t i = 0U; i < DIJUN_HCE_MAX_ACCESS_CARDS; ++i) {
        if (!st->access_cards[i].valid) {
            st->access_cards[i].valid   = 1U;
            st->access_cards[i].uid_len = uid_len;
            st->access_cards[i].sak     = sak;
            st->access_cards[i].atqa[0] = atqa ? atqa[0] : 0x04U;
            st->access_cards[i].atqa[1] = atqa ? atqa[1] : 0x00U;
            memcpy(st->access_cards[i].uid, uid, uid_len);
            snprintf(st->access_cards[i].label, DIJUN_HCE_ACCESS_LABEL_LEN, "%s",
                     (label && label[0]) ? label : "access-card");
            if (st->access_card_count < DIJUN_HCE_MAX_ACCESS_CARDS) {
                st->access_card_count++;
            }
            return (int)i;
        }
    }
    return -1;
}

int dijun_hce_select_access_card(struct dijun_nfc_hce_state *st, uint8_t slot_idx)
{
    if (!st || slot_idx >= DIJUN_HCE_MAX_ACCESS_CARDS) return -1;
    const struct dijun_nfc_access_card *c = &st->access_cards[slot_idx];
    if (!c->valid || (c->uid_len != 4U && c->uid_len != 7U && c->uid_len != 10U)) {
        return -1;
    }
    st->active_access_card = slot_idx;
    st->quick_card_active  = 1U;
    st->uid_len            = c->uid_len;
    memcpy(st->uid, c->uid, c->uid_len);
    st->la_sel_info        = c->sak;
    st->la_bit_frame_sdd   = 0x08U;
    st->la_platform_config = 0x00U;
    return 0;
}

static int parse_hex_bytes(const char *hex, uint8_t *out, size_t max_out, uint8_t *out_len)
{
    if (!hex || !out || !out_len) return -1;
    size_t hlen = strlen(hex);
    if (hlen == 0U || (hlen % 2U) != 0U || (hlen / 2U) > max_out) return -1;
    for (size_t i = 0U; i < hlen / 2U; ++i) {
        char hi = hex[i * 2U];
        char lo = hex[i * 2U + 1U];
        if (!isxdigit((unsigned char)hi) || !isxdigit((unsigned char)lo)) return -1;
        char pair[3] = { hi, lo, '\0' };
        out[i] = (uint8_t)strtoul(pair, NULL, 16);
    }
    *out_len = (uint8_t)(hlen / 2U);
    return 0;
}

int dijun_hce_load_access_vault_file(struct dijun_nfc_hce_state *st, const char *conf_path)
{
    if (!st || !conf_path || !conf_path[0]) return -1;
    FILE *fp = fopen(conf_path, "re");
    if (!fp) return -1;
    char line[256];
    int loaded = 0;
    int default_slot = -1;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '#' || *p == '\n' || *p == '\r') continue;
        char *nl = strpbrk(p, "\r\n");
        if (nl) *nl = '\0';
        if (strncmp(p, "default_slot=", 13) == 0) {
            default_slot = atoi(p + 13);
            continue;
        }
        if (strncmp(p, "card=", 5) != 0) continue;
        /* Format: card=<label>,<hex_uid>,<hex_sak> */
        char *lbl = p + 5;
        char *c1 = strchr(lbl, ',');
        if (!c1) continue;
        *c1 = '\0';
        char *hex_uid = c1 + 1;
        char *c2 = strchr(hex_uid, ',');
        uint8_t sak = 0x08U;
        if (c2) {
            *c2 = '\0';
            sak = (uint8_t)strtoul(c2 + 1, NULL, 16);
        }
        uint8_t uid[DIJUN_HCE_MAX_UID_LEN];
        uint8_t ulen = 0U;
        if (parse_hex_bytes(hex_uid, uid, sizeof(uid), &ulen) == 0) {
            if (dijun_hce_add_access_card(st, uid, ulen, sak, k_default_atqa, lbl) >= 0) {
                loaded++;
            }
        }
    }
    fclose(fp);
    if (default_slot >= 0 && default_slot < (int)DIJUN_HCE_MAX_ACCESS_CARDS) {
        (void)dijun_hce_select_access_card(st, (uint8_t)default_slot);
    }
    return loaded;
}

static void parse_core_set_config(struct dijun_nfc_hce_state *st,
                                  const uint8_t *pl, uint32_t plen)
{
    if (plen < 1U) return;
    uint8_t nparams = pl[0];
    uint32_t off = 1U;
    for (uint8_t i = 0U; i < nparams && off + 2U <= plen; ++i) {
        uint8_t id = pl[off];
        uint8_t len = pl[off + 1U];
        off += 2U;
        if (off + len > plen) break;
        const uint8_t *val = pl + off;
        switch (id) {
        case NCI_PARAM_LA_BIT_FRAME_SDD:
            if (len >= 1U) st->la_bit_frame_sdd = val[0];
            break;
        case NCI_PARAM_LA_PLATFORM_CONFIG:
            if (len >= 1U) st->la_platform_config = val[0];
            break;
        case NCI_PARAM_LA_SEL_INFO:
            if (len >= 1U) st->la_sel_info = val[0];
            break;
        case NCI_PARAM_LA_NFCID1:
            if (len == 4U || len == 7U || len == 10U) {
                st->uid_len = len;
                memcpy(st->uid, val, len);
            }
            break;
        case NCI_PARAM_LI_A_HIST_BY:
            if (len <= DIJUN_HCE_MAX_HIST_LEN) {
                st->hist_len = len;
                if (len > 0U) memcpy(st->hist_bytes, val, len);
            }
            break;
        default:
            break;
        }
        off += len;
    }
}

static void parse_rf_discover_map(struct dijun_nfc_hce_state *st,
                                  const uint8_t *pl, uint32_t plen)
{
    if (plen < 1U) return;
    uint8_t nmaps = pl[0];
    uint32_t off = 1U;
    for (uint8_t i = 0U; i < nmaps && off + 3U <= plen; ++i) {
        uint8_t proto = pl[off];
        uint8_t mode  = pl[off + 1U];
        uint8_t intf  = pl[off + 2U];
        off += 3U;
        if (proto == NCI_RF_PROTO_ISO_DEP && intf == NCI_RF_INTF_ISO_DEP) {
            if (mode & NCI_MODE_POLL) st->isodep_poll_mapped = 1U;
            if (mode & NCI_MODE_LISTEN) st->isodep_listen_mapped = 1U;
        } else if (intf == NCI_RF_INTF_FRAME && (mode & NCI_MODE_LISTEN)) {
            st->frame_listen_mapped = 1U;
        }
    }
}

static void parse_rf_set_routing(struct dijun_nfc_hce_state *st,
                                 const uint8_t *pl, uint32_t plen)
{
    if (plen < 2U) return;
    uint8_t more = pl[0];
    uint8_t nentries = pl[1];
    (void)more;
    uint32_t off = 2U;
    for (uint8_t i = 0U; i < nentries && off + 2U <= plen; ++i) {
        uint8_t type = pl[off] & 0x0FU;
        uint8_t elen = pl[off + 1U];
        off += 2U;
        if (off + elen > plen || elen < 2U) break;
        const uint8_t *val = pl + off;
        uint8_t route = val[0];
        uint8_t pwr   = val[1];
        if (type == NCI_ROUTE_TYPE_TECH && elen >= 3U) {
            if (val[2] == 0x00U) { /* NFC_A */
                st->default_tech_a_route = route;
            }
        } else if (type == NCI_ROUTE_TYPE_PROTO && elen >= 3U) {
            if (val[2] == NCI_RF_PROTO_ISO_DEP) {
                st->default_isodep_route = route;
            }
        } else if (type == NCI_ROUTE_TYPE_AID && elen >= 7U) {
            uint8_t aid_len = (uint8_t)(elen - 2U);
            (void)dijun_hce_register_aid(st, val + 2U, aid_len, route, pwr);
        }
        off += elen;
    }
}

static void parse_rf_discover(struct dijun_nfc_hce_state *st,
                              const uint8_t *pl, uint32_t plen)
{
    if (plen < 1U) return;
    uint8_t ncfg = pl[0];
    uint32_t off = 1U;
    st->poll_a_enabled   = 0U;
    st->listen_a_enabled = 0U;
    st->listen_b_enabled = 0U;
    st->listen_f_enabled = 0U;
    for (uint8_t i = 0U; i < ncfg && off + 2U <= plen; ++i) {
        uint8_t mode = pl[off];
        off += 2U;
        if (mode == NCI_RF_TECH_A_PASSIVE_POLL) st->poll_a_enabled = 1U;
        else if (mode == NCI_RF_TECH_A_PASSIVE_LISTEN) st->listen_a_enabled = 1U;
        else if (mode == NCI_RF_TECH_B_PASSIVE_LISTEN) st->listen_b_enabled = 1U;
        else if (mode == NCI_RF_TECH_F_PASSIVE_LISTEN) st->listen_f_enabled = 1U;
    }
    st->discover_active = 1U;
}

void dijun_hce_observe_tx(struct dijun_nfc_hce_state *st, const uint8_t *frame, uint32_t len)
{
    if (!st || !frame || len < 3U) return;
    uint8_t mt  = frame[0] & NCI_MT_MASK;
    uint8_t gid = frame[0] & 0x0FU;
    uint8_t oid = frame[1] & 0x3FU;
    uint32_t plen = frame[2];
    if (3U + plen > len) return;

    if (mt == NCI_MT_DATA) {
        if (st->active_rf_mode == 2U) {
            st->hce_apdu_tx_count++;
        }
        return;
    }
    if (mt != NCI_MT_CMD) return;

    if (gid == NCI_GID_CORE && oid == NCI_OID_CORE_SET_CONFIG) {
        parse_core_set_config(st, frame + 3U, plen);
    } else if (gid == NCI_GID_RF_MGMT && oid == NCI_OID_RF_DISCOVER_MAP) {
        parse_rf_discover_map(st, frame + 3U, plen);
    } else if (gid == NCI_GID_RF_MGMT && oid == NCI_OID_RF_SET_ROUTING) {
        parse_rf_set_routing(st, frame + 3U, plen);
    } else if (gid == NCI_GID_RF_MGMT && oid == NCI_OID_RF_DISCOVER) {
        parse_rf_discover(st, frame + 3U, plen);
    } else if (gid == NCI_GID_RF_MGMT && oid == NCI_OID_RF_DEACTIVATE) {
        st->active_rf_mode = 0U;
        st->selected_aid_len = 0U;
        st->selected_target_nfcee = 0U;
        if (plen >= 1U && frame[3] == 0x00U) {
            st->discover_active = 0U;
        }
    }
}

void dijun_hce_observe_rx(struct dijun_nfc_hce_state *st, const uint8_t *frame, uint32_t len)
{
    if (!st || !frame || len < 3U) return;
    uint8_t mt  = frame[0] & NCI_MT_MASK;
    uint8_t gid = frame[0] & 0x0FU;
    uint8_t oid = frame[1] & 0x3FU;
    uint32_t plen = frame[2];
    if (3U + plen > len) return;

    if (mt == NCI_MT_DATA) {
        if (st->active_rf_mode == 2U) {
            st->hce_apdu_rx_count++;
        }
        return;
    }
    if (mt == NCI_MT_NTF && gid == NCI_GID_RF_MGMT && oid == NCI_OID_RF_INTF_ACTIVATED) {
        if (plen >= 4U) {
            uint8_t tech_mode = frame[3U + 3U];
            if (tech_mode >= 0x80U) {
                st->active_rf_mode = 2U; /* Listen Mode (HCE / Card Emulation) */
                st->listen_ntf_count++;
            } else {
                st->active_rf_mode = 1U; /* Poll Mode (Reader) */
                st->reader_ntf_count++;
            }
        }
    } else if (mt == NCI_MT_NTF && gid == NCI_GID_RF_MGMT && oid == NCI_OID_RF_DEACTIVATE) {
        st->active_rf_mode = 0U;
        st->selected_aid_len = 0U;
        st->selected_target_nfcee = 0U;
    }
}

int dijun_hce_build_listen_a_config_cmd(const struct dijun_nfc_hce_state *st,
                                        uint8_t *out, size_t cap, size_t *out_len)
{
    if (!st || !out || !out_len) return -1;
    uint8_t ulen = (st->uid_len == 4U || st->uid_len == 7U || st->uid_len == 10U) ? st->uid_len : 4U;
    uint8_t hlen = (st->hist_len <= DIJUN_HCE_MAX_HIST_LEN) ? st->hist_len : 0U;
    uint8_t nparams = (hlen > 0U) ? 5U : 4U;
    size_t plen = 1U + 3U + 3U + 3U + (2U + ulen) + (hlen > 0U ? (2U + hlen) : 0U);
    if (3U + plen > cap || plen > 255U) return -1;

    size_t off = 0U;
    out[off++] = (uint8_t)(NCI_MT_CMD | NCI_GID_CORE);
    out[off++] = NCI_OID_CORE_SET_CONFIG;
    out[off++] = (uint8_t)plen;
    out[off++] = nparams;

    out[off++] = NCI_PARAM_LA_BIT_FRAME_SDD;
    out[off++] = 1U;
    out[off++] = st->la_bit_frame_sdd;

    out[off++] = NCI_PARAM_LA_PLATFORM_CONFIG;
    out[off++] = 1U;
    out[off++] = st->la_platform_config;

    out[off++] = NCI_PARAM_LA_SEL_INFO;
    out[off++] = 1U;
    out[off++] = st->la_sel_info;

    out[off++] = NCI_PARAM_LA_NFCID1;
    out[off++] = ulen;
    memcpy(out + off, st->uid, ulen);
    off += ulen;

    if (hlen > 0U) {
        out[off++] = NCI_PARAM_LI_A_HIST_BY;
        out[off++] = hlen;
        memcpy(out + off, st->hist_bytes, hlen);
        off += hlen;
    }
    *out_len = off;
    return 0;
}

int dijun_hce_build_discover_map_cmd(uint8_t *out, size_t cap, size_t *out_len)
{
    if (!out || !out_len || cap < 16U) return -1;
    /* Keep Poll reader mappings (T2T/T3T/MIFARE/ISO-DEP) AND enable ISO-DEP Listen Mode */
    static const uint8_t k_map_cmd[16] = {
        0x21U, 0x00U, 0x0DU,
        0x04U,                                         /* 4 mapping entries */
        NCI_RF_PROTO_T2T,     NCI_MODE_POLL,            NCI_RF_INTF_FRAME,
        NCI_RF_PROTO_T3T,     NCI_MODE_POLL,            NCI_RF_INTF_FRAME,
        NCI_RF_PROTO_ISO_DEP, NCI_MODE_POLL_AND_LISTEN, NCI_RF_INTF_ISO_DEP,
        NCI_RF_PROTO_MIFARE,  NCI_MODE_POLL,            0x80U
    };
    memcpy(out, k_map_cmd, sizeof(k_map_cmd));
    *out_len = sizeof(k_map_cmd);
    return 0;
}

int dijun_hce_build_routing_cmd(const struct dijun_nfc_hce_state *st,
                                uint8_t *out, size_t cap, size_t *out_len)
{
    if (!st || !out || !out_len || cap < 32U) return -1;
    uint8_t buf[256];
    size_t off = 5U; /* 3B NCI hdr + 1B more + 1B num_entries */
    uint8_t nentries = 0U;

    /* 1. Technology route: NFC-A -> default_tech_a_route */
    buf[off++] = NCI_ROUTE_TYPE_TECH;
    buf[off++] = 3U;
    buf[off++] = st->default_tech_a_route;
    buf[off++] = NCI_PWR_STATE_FULL_HCE;
    buf[off++] = 0x00U; /* NFC_A */
    nentries++;

    /* 2. Protocol route: ISO-DEP -> default_isodep_route (DH 0x00 for HCE) */
    buf[off++] = NCI_ROUTE_TYPE_PROTO;
    buf[off++] = 3U;
    buf[off++] = st->default_isodep_route;
    buf[off++] = NCI_PWR_STATE_FULL_HCE;
    buf[off++] = NCI_RF_PROTO_ISO_DEP;
    nentries++;

    /* 3. Dual-layer AID routes (On-Host DH 0x00 + Off-Host eSE 0xC0 with pwr=0x3F) */
    for (uint32_t i = 0U; i < DIJUN_HCE_MAX_AID_ROUTES; ++i) {
        const struct dijun_hce_aid_route *r = &st->aid_routes[i];
        if (!r->valid) continue;
        size_t entry_sz = 2U + 2U + r->aid_len;
        if (off + entry_sz > sizeof(buf) || off + entry_sz > cap) break;
        buf[off++] = NCI_ROUTE_TYPE_AID;
        buf[off++] = (uint8_t)(2U + r->aid_len);
        buf[off++] = r->target_nfcee;
        buf[off++] = r->power_state;
        memcpy(buf + off, r->aid, r->aid_len);
        off += r->aid_len;
        nentries++;
    }

    size_t plen = off - 3U;
    if (plen > 255U || off > cap) return -1;
    buf[0] = (uint8_t)(NCI_MT_CMD | NCI_GID_RF_MGMT);
    buf[1] = NCI_OID_RF_SET_ROUTING;
    buf[2] = (uint8_t)plen;
    buf[3] = 0x00U; /* last message */
    buf[4] = nentries;

    memcpy(out, buf, off);
    *out_len = off;
    return 0;
}

void dijun_hce_get_snapshot(const struct dijun_nfc_hce_state *st,
                            struct dijun_nfc_hce_state_snap *out)
{
    if (!st || !out) return;
    memset(out, 0, sizeof(*out));
    out->listen_a_enabled       = st->listen_a_enabled;
    out->isodep_listen_mapped   = st->isodep_listen_mapped;
    out->isodep_poll_mapped     = st->isodep_poll_mapped;
    out->active_rf_mode         = st->active_rf_mode;
    out->uid_len                = st->uid_len;
    out->la_sel_info            = st->la_sel_info;
    out->la_bit_frame_sdd       = st->la_bit_frame_sdd;
    out->la_platform_config     = st->la_platform_config;
    memcpy(out->uid, st->uid, sizeof(out->uid));
    out->default_isodep_route   = st->default_isodep_route;
    out->aid_route_count        = st->aid_route_count;
    out->hce_apdu_rx_count      = st->hce_apdu_rx_count;
    out->hce_apdu_tx_count      = st->hce_apdu_tx_count;
    out->reader_ntf_count       = st->reader_ntf_count;
    out->ese_route_count        = st->ese_route_count;
    out->active_access_card     = st->active_access_card;
    out->access_card_count      = st->access_card_count;
    out->screen_off_ese_enabled = st->screen_off_ese_enabled;
    out->offhost_ese_route_hits = st->offhost_ese_route_hits;
    out->ndef_tap_count         = st->ndef_tap_count;
    out->access_card_emul_count = st->access_card_emul_count;
}

void dijun_hce_mock_inject_poll_tag(struct dijun_nfc_hce_state *st,
                                    const uint8_t *uid4,
                                    dijun_nci_emit_fn emit, void *ctx)
{
    if (!st || !emit) return;
    static const uint8_t def_uid[4] = { 0x04U, 0xAAU, 0xBBU, 0xCCU };
    const uint8_t *u = uid4 ? uid4 : def_uid;
    uint8_t ntf[25] = {
        0x61U, 0x05U, 0x16U,
        0x01U,                          /* rf_disc_id */
        NCI_RF_INTF_ISO_DEP,            /* rf_intf */
        NCI_RF_PROTO_ISO_DEP,           /* rf_proto */
        NCI_RF_TECH_A_PASSIVE_POLL,     /* rf_tech_and_mode = 0x00 (Poll A) */
        0xFFU,                          /* max_data_pkt_payload_size */
        0x01U,                          /* initial_num_credits */
        0x09U,                          /* rf_tech_spec_params_len */
        0x04U, 0x00U,                   /* SENS_RES (ATQA) */
        0x04U, u[0], u[1], u[2], u[3],  /* NFCID1 */
        0x01U, 0x20U,                   /* SEL_RES (SAK=0x20 ISO-DEP) */
        NCI_RF_TECH_A_PASSIVE_POLL,     /* data_exchange_rf_tech_mode */
        0x00U, 0x00U,                   /* tx/rx bit rate 106kbps */
        0x02U, 0x01U, 0x78U             /* activation params (minimal ATS) */
    };
    dijun_hce_observe_rx(st, ntf, (uint32_t)sizeof(ntf));
    emit(ctx, ntf, (uint32_t)sizeof(ntf));
}

void dijun_hce_mock_inject_listen_hce(struct dijun_nfc_hce_state *st,
                                      dijun_nci_emit_fn emit, void *ctx)
{
    if (!st || !emit) return;
    uint8_t ntf[19] = {
        0x61U, 0x05U, 0x10U,
        0x01U,                            /* rf_disc_id */
        NCI_RF_INTF_ISO_DEP,              /* rf_intf */
        NCI_RF_PROTO_ISO_DEP,             /* rf_proto */
        NCI_RF_TECH_A_PASSIVE_LISTEN,     /* rf_tech_and_mode = 0x80 (Listen A) */
        0xFFU,                            /* max_data_pkt_payload_size */
        0x01U,                            /* initial_num_credits */
        0x00U,                            /* rf_tech_spec_params_len */
        NCI_RF_TECH_A_PASSIVE_LISTEN,     /* data_exchange_rf_tech_mode */
        0x00U, 0x00U,                     /* tx/rx bit rate 106kbps */
        0x05U, 0x04U, 0x80U, 0x70U, 0x00U, 0x00U /* RATS params */
    };
    dijun_hce_observe_rx(st, ntf, (uint32_t)sizeof(ntf));
    emit(ctx, ntf, (uint32_t)sizeof(ntf));
}

static void mock_handle_data_apdu(struct dijun_nfc_hce_state *st,
                                  const uint8_t *apdu, uint32_t apdu_len,
                                  dijun_nci_emit_fn emit, void *ctx)
{
    static const uint8_t cred_ntf[6] = { 0x60U, 0x06U, 0x03U, 0x01U, 0x00U, 0x01U };
    emit(ctx, cred_ntf, sizeof(cred_ntf));

    uint8_t out[96];
    out[0] = 0x00U; /* MT=DATA, ConnID=0 */
    out[1] = 0x00U;

    /* ISO-7816-4 SELECT by DF Name (00 A4 04 00 Lc <AID>) */
    if (apdu_len >= 5U && apdu[0] == 0x00U && apdu[1] == 0xA4U && apdu[2] == 0x04U) {
        uint8_t lc = apdu[4];
        if (5U + (uint32_t)lc <= apdu_len && lc >= 5U && lc <= DIJUN_HCE_MAX_AID_LEN) {
            uint8_t target = 0U;
            uint8_t pwr = 0U;
            if (dijun_hce_lookup_aid_route(st, apdu + 5U, lc, &target, &pwr) == 0) {
                st->selected_aid_len = lc;
                memcpy(st->selected_aid, apdu + 5U, lc);
                st->selected_target_nfcee = target;

                if (target == NCI_NFCEE_ID_ESE) {
                    /* Off-Host Hardware eSE Transit Card Route Hit (<50ms screen-off capable) */
                    st->offhost_ese_route_hits++;
                    uint8_t ese_fci[10] = {
                        0x6FU, 0x06U, 0x84U, 0x04U,
                        0x45U, 0x53U, 0x45U, pwr, /* "ESE" + pwr_state (0x3F) */
                        0x90U, 0x00U
                    };
                    out[2] = (uint8_t)sizeof(ese_fci);
                    memcpy(out + 3U, ese_fci, sizeof(ese_fci));
                    dijun_hce_observe_rx(st, out, 3U + (uint32_t)sizeof(ese_fci));
                    emit(ctx, out, 3U + (uint32_t)sizeof(ese_fci));
                    return;
                }

                if (lc == (uint8_t)sizeof(k_aid_ndef) &&
                    memcmp(apdu + 5U, k_aid_ndef, sizeof(k_aid_ndef)) == 0) {
                    /* On-Host NDEF Type 4 Tag (Alipay Tap-to-Pay / 碰一下) */
                    st->ndef_tap_count++;
                }

                static const uint8_t fci_ok[8] = {
                    0x6FU, 0x04U, 0x84U, 0x02U, 0x48U, 0x43U, 0x90U, 0x00U
                };
                out[2] = (uint8_t)sizeof(fci_ok);
                memcpy(out + 3U, fci_ok, sizeof(fci_ok));
                dijun_hce_observe_rx(st, out, 3U + (uint32_t)sizeof(fci_ok));
                emit(ctx, out, 3U + (uint32_t)sizeof(fci_ok));
                return;
            }
            /* File/AID not found: 6A 82 */
            out[2] = 2U;
            out[3] = 0x6AU;
            out[4] = 0x82U;
            dijun_hce_observe_rx(st, out, 5U);
            emit(ctx, out, 5U);
            return;
        }
    }

    /* NDEF Type 4 Tag Read Binary (00 B0 ...) when NDEF AID selected -> Alipay Tap-to-Pay URI */
    if (st->selected_aid_len == (uint8_t)sizeof(k_aid_ndef) &&
        memcmp(st->selected_aid, k_aid_ndef, sizeof(k_aid_ndef)) == 0 &&
        apdu_len >= 4U && apdu[0] == 0x00U && apdu[1] == 0xB0U) {
        static const char ndef_uri[] = "https://example.invalid/nfc-tap";
        size_t ulen = sizeof(ndef_uri) - 1U;
        out[2] = (uint8_t)(ulen + 2U);
        memcpy(out + 3U, ndef_uri, ulen);
        out[3U + ulen] = 0x90U;
        out[4U + ulen] = 0x00U;
        dijun_hce_observe_rx(st, out, 5U + (uint32_t)ulen);
        emit(ctx, out, 5U + (uint32_t)ulen);
        return;
    }

    /* Non-encrypted access card UID query (FF CA 00 00 00) -> active vault UID + 90 00 */
    if (apdu_len >= 4U && apdu[0] == 0xFFU && apdu[1] == 0xCAU &&
        apdu[2] == 0x00U && apdu[3] == 0x00U) {
        uint8_t ulen = (st->uid_len > 0U && st->uid_len <= DIJUN_HCE_MAX_UID_LEN) ? st->uid_len : 4U;
        st->access_card_emul_count++;
        out[2] = (uint8_t)(ulen + 2U);
        memcpy(out + 3U, st->uid, ulen);
        out[3U + ulen] = 0x90U;
        out[4U + ulen] = 0x00U;
        dijun_hce_observe_rx(st, out, 5U + ulen);
        emit(ctx, out, 5U + ulen);
        return;
    }

    /* Generic HCE echo / ping APDU (80 CA 00 00 ...) -> "DJHCE" + 90 00 when AID selected */
    if (st->selected_aid_len > 0U && apdu_len >= 4U && apdu[0] == 0x80U) {
        static const uint8_t echo_rsp[7] = { 0x44U, 0x4AU, 0x48U, 0x43U, 0x45U, 0x90U, 0x00U };
        out[2] = (uint8_t)sizeof(echo_rsp);
        memcpy(out + 3U, echo_rsp, sizeof(echo_rsp));
        dijun_hce_observe_rx(st, out, 3U + (uint32_t)sizeof(echo_rsp));
        emit(ctx, out, 3U + (uint32_t)sizeof(echo_rsp));
        return;
    }

    /* Default INS not supported: 6D 00 */
    out[2] = 2U;
    out[3] = 0x6DU;
    out[4] = 0x00U;
    dijun_hce_observe_rx(st, out, 5U);
    emit(ctx, out, 5U);
}

void dijun_hce_mock_handle_tx(struct dijun_nfc_hce_state *st,
                              const uint8_t *cmd, uint32_t len,
                              dijun_nci_emit_fn emit, void *ctx)
{
    if (!st || !cmd || len < 3U || !emit) return;
    dijun_hce_observe_tx(st, cmd, len);

    uint8_t mt = cmd[0] & NCI_MT_MASK;
    if (mt == NCI_MT_DATA) {
        uint32_t plen = cmd[2];
        if (3U + plen <= len) {
            mock_handle_data_apdu(st, cmd + 3U, plen, emit, ctx);
        }
        return;
    }

    if (cmd[0] == 0x20U && cmd[1] == 0x00U) {
        static const uint8_t reset_rsp[4] = { 0x40U, 0x00U, 0x01U, 0x00U };
        static const uint8_t reset_ntf[12] = {
            0x60U, 0x00U, 0x09U, 0x02U, 0x01U, 0x20U, 0x04U, 0x04U,
            0xC0U, 0x01U, 0x01U, 0x02U
        };
        emit(ctx, reset_rsp, sizeof(reset_rsp));
        emit(ctx, reset_ntf, sizeof(reset_ntf));
        return;
    }
    if (cmd[0] == 0x20U && cmd[1] == 0x01U) {
        static const uint8_t init_rsp[25] = {
            0x40U, 0x01U, 0x16U, 0x00U,
            0x0BU, 0x7EU, 0x0EU, 0x03U,
            0x01U, 0x00U, 0x02U, 0x00U, 0x03U, 0x00U,
            0x04U, 0x00U, 0xFFU, 0x02U, 0x04U, 0x00U,
            0x12U, 0xC0U, 0x01U, 0x01U, 0x02U
        };
        emit(ctx, init_rsp, sizeof(init_rsp));
        return;
    }
    if (cmd[0] == 0x20U && cmd[1] == 0x02U) {
        static const uint8_t cfg_rsp[5] = { 0x40U, 0x02U, 0x02U, 0x00U, 0x00U };
        emit(ctx, cfg_rsp, sizeof(cfg_rsp));
        return;
    }
    if (cmd[0] == 0x22U && cmd[1] == 0x00U) {
        static const uint8_t nfcee_rsp[5] = { 0x42U, 0x00U, 0x02U, 0x00U, 0x01U };
        static const uint8_t nfcee_ntf[10] = {
            0x62U, 0x00U, 0x07U, NCI_NFCEE_ID_ESE, 0x00U, 0x01U, 0x03U, 0x00U, 0x00U, 0x00U
        };
        emit(ctx, nfcee_rsp, sizeof(nfcee_rsp));
        emit(ctx, nfcee_ntf, sizeof(nfcee_ntf));
        return;
    }
    if (cmd[0] == 0x21U && cmd[1] == 0x00U) {
        static const uint8_t map_rsp[4] = { 0x41U, 0x00U, 0x01U, 0x00U };
        emit(ctx, map_rsp, sizeof(map_rsp));
        return;
    }
    if (cmd[0] == 0x21U && cmd[1] == 0x01U) {
        static const uint8_t rt_rsp[4] = { 0x41U, 0x01U, 0x01U, 0x00U };
        emit(ctx, rt_rsp, sizeof(rt_rsp));
        return;
    }
    if (cmd[0] == 0x21U && cmd[1] == 0x03U) {
        static const uint8_t disc_rsp[4] = { 0x41U, 0x03U, 0x01U, 0x00U };
        emit(ctx, disc_rsp, sizeof(disc_rsp));
        return;
    }
    if (cmd[0] == 0x21U && cmd[1] == 0x06U) {
        static const uint8_t deact_rsp[4] = { 0x41U, 0x06U, 0x01U, 0x00U };
        uint8_t deact_type = (len >= 4U) ? cmd[3] : 0x00U;
        uint8_t deact_ntf[5] = { 0x61U, 0x06U, 0x02U, deact_type, 0x00U };
        emit(ctx, deact_rsp, sizeof(deact_rsp));
        emit(ctx, deact_ntf, sizeof(deact_ntf));
        return;
    }
    if (cmd[0] == 0x2FU && cmd[1] == 0xE0U && len >= 4U) {
        static const uint8_t trig_rsp[4] = { 0x4FU, 0xE0U, 0x01U, 0x00U };
        emit(ctx, trig_rsp, sizeof(trig_rsp));
        if (cmd[3] == 0x01U) {
            dijun_hce_mock_inject_poll_tag(st, (len >= 8U) ? (cmd + 4U) : NULL, emit, ctx);
        } else if (cmd[3] == 0x02U) {
            dijun_hce_mock_inject_listen_hce(st, emit, ctx);
        }
        return;
    }

    uint8_t rsp[4] = { (uint8_t)((cmd[0] & 0x0FU) | NCI_MT_RSP), cmd[1], 0x01U, 0x00U };
    emit(ctx, rsp, sizeof(rsp));
}
