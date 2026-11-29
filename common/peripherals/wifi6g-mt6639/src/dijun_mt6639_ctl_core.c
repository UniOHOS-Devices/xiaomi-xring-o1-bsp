/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_mt6639_ctl_core.c - Core ioctl(0x89F1) + nl80211 engine for MT6639 on dijun.
 *
 * Strictly zero abort(), zero fchmod(), zero __emutls, zero /dev/dri/card0,
 * zero /dev/rpmb0, zero external subprocesses. All state is passed per-call
 * (fully reentrant & TSan-clean under multi-threaded concurrency).
 */
#define _GNU_SOURCE
#define sockaddr_storage kernel_sockaddr_storage
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#undef sockaddr_storage

#include <ctype.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "dijun_mt6639_ctl.h"

#ifndef NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY
#define NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY 4
#endif
#ifndef NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY
#define NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY 9
#endif
#ifndef NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET
#define NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET 10
#endif
#ifndef NL80211_CHAN_WIDTH_320
#define NL80211_CHAN_WIDTH_320 6
#endif

static int is_valid_ifname(const char *ifname)
{
    if (!ifname || !*ifname) {
        return 0;
    }
    size_t len = strnlen(ifname, IFNAMSIZ);
    if (len == 0 || len >= IFNAMSIZ) {
        return 0;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)ifname[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) {
            return 0;
        }
    }
    return 1;
}

static int is_safe_token(const char *s, size_t max_len)
{
    if (!s || !*s) {
        return 0;
    }
    size_t n = 0;
    for (; s[n] != '\0'; ++n) {
        unsigned char c = (unsigned char)s[n];
        if (n >= max_len || c < 0x21U || c > 0x7EU) {
            return 0;
        }
    }
    return 1;
}

int mt6639_parse_bw_arg(const char *arg, int *bw_enum_out)
{
    if (!arg || !*arg || !bw_enum_out) {
        return -EINVAL;
    }
    if (strcmp(arg, "20") == 0 || strcmp(arg, "20mhz") == 0 || strcmp(arg, "0") == 0) {
        *bw_enum_out = MT6639_MAX_BW_20MHZ;
        return 0;
    }
    if (strcmp(arg, "40") == 0 || strcmp(arg, "40mhz") == 0 || strcmp(arg, "1") == 0) {
        *bw_enum_out = MT6639_MAX_BW_40MHZ;
        return 0;
    }
    if (strcmp(arg, "80") == 0 || strcmp(arg, "80mhz") == 0 || strcmp(arg, "2") == 0) {
        *bw_enum_out = MT6639_MAX_BW_80MHZ;
        return 0;
    }
    if (strcmp(arg, "160") == 0 || strcmp(arg, "160mhz") == 0 || strcmp(arg, "3") == 0) {
        *bw_enum_out = MT6639_MAX_BW_160MHZ;
        return 0;
    }
    if (strcmp(arg, "80+80") == 0 || strcmp(arg, "80p80") == 0 || strcmp(arg, "4") == 0) {
        *bw_enum_out = MT6639_MAX_BW_80_80_MHZ;
        return 0;
    }
    if (strcmp(arg, "320-1") == 0 || strcmp(arg, "320_1") == 0 || strcmp(arg, "5") == 0) {
        *bw_enum_out = MT6639_MAX_BW_320_1MHZ;
        return 0;
    }
    if (strcmp(arg, "320") == 0 || strcmp(arg, "320mhz") == 0 ||
        strcmp(arg, "320-2") == 0 || strcmp(arg, "320_2") == 0 || strcmp(arg, "6") == 0) {
        *bw_enum_out = MT6639_MAX_BW_320_2MHZ;
        return 0;
    }
    return -EINVAL;
}

const char *mt6639_bw_enum_name(int bw_enum)
{
    switch (bw_enum) {
    case MT6639_MAX_BW_20MHZ:     return "MAX_BW_20MHZ";
    case MT6639_MAX_BW_40MHZ:     return "MAX_BW_40MHZ";
    case MT6639_MAX_BW_80MHZ:     return "MAX_BW_80MHZ";
    case MT6639_MAX_BW_160MHZ:    return "MAX_BW_160MHZ";
    case MT6639_MAX_BW_80_80_MHZ: return "MAX_BW_80_80_MHZ";
    case MT6639_MAX_BW_320_1MHZ:  return "MAX_BW_320_1MHZ";
    case MT6639_MAX_BW_320_2MHZ:  return "MAX_BW_320_2MHZ";
    default:                      return "MAX_BW_UNKNOWN";
    }
}

const char *mt6639_cw_code_name(int cw_code)
{
    switch (cw_code) {
    case MT6639_CW_20_OR_40MHZ: return "CW_20_OR_40MHZ";
    case MT6639_CW_80MHZ:       return "CW_80MHZ";
    case MT6639_CW_160MHZ:      return "CW_160MHZ";
    case MT6639_CW_80P80MHZ:    return "CW_80P80MHZ";
    case MT6639_CW_320_1MHZ:    return "CW_320_1MHZ";
    case MT6639_CW_320_2MHZ:    return "CW_320_2MHZ";
    default:                    return "CW_UNKNOWN";
    }
}

const char *mt6639_nl_chan_width_name(uint32_t nl_cw)
{
    switch (nl_cw) {
    case NL80211_CHAN_WIDTH_20_NOHT: return "20MHz-NOHT";
    case NL80211_CHAN_WIDTH_20:      return "20MHz";
    case NL80211_CHAN_WIDTH_40:      return "40MHz";
    case NL80211_CHAN_WIDTH_80:      return "80MHz";
    case NL80211_CHAN_WIDTH_80P80:   return "80+80MHz";
    case NL80211_CHAN_WIDTH_160:     return "160MHz";
    case NL80211_CHAN_WIDTH_320:     return "320MHz";
    default:                         return "unknown";
    }
}

int mt6639_parse_cfg_reply_int(const char *reply, long *val_out)
{
    if (!reply || !val_out) {
        return -EINVAL;
    }
    const char *p = reply;
    const char *eq = strrchr(reply, '=');
    if (eq) {
        p = eq + 1;
    } else {
        const char *colon = strrchr(reply, ':');
        if (colon) {
            p = colon + 1;
        }
    }
    while (*p && (isspace((unsigned char)*p) || *p == '[' || *p == '(')) {
        ++p;
    }
    if (!*p) {
        return -ENOENT;
    }
    char *end = NULL;
    errno = 0;
    long v = strtol(p, &end, 0);
    if (errno != 0 || end == p) {
        return -EINVAL;
    }
    *val_out = v;
    return 0;
}

static int find_labeled_int(const char *text, const char *label, int *out_val)
{
    const char *pos = strstr(text, label);
    if (!pos) {
        return -ENOENT;
    }
    pos += strlen(label);
    while (*pos && (*pos == ' ' || *pos == '\t' || *pos == '=' || *pos == ':' || *pos == '[')) {
        ++pos;
    }
    if (!*pos) {
        return -ENOENT;
    }
    char *end = NULL;
    errno = 0;
    long v = strtol(pos, &end, 0);
    if (errno != 0 || end == pos) {
        return -EINVAL;
    }
    *out_val = (int)v;
    return 0;
}

int mt6639_parse_mld_summary(const char *raw, struct mt6639_mld_summary *out)
{
    if (!raw || !out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->primary_channel = -1;
    out->width_code = MT6639_CW_UNKNOWN;
    out->s1 = -1;
    out->s2 = -1;
    size_t copy_len = strnlen(raw, sizeof(out->raw) - 1U);
    memcpy(out->raw, raw, copy_len);
    out->raw[copy_len] = '\0';

    int got_ch = (find_labeled_int(raw, "CHANNEL", &out->primary_channel) == 0 ||
                  find_labeled_int(raw, "CH", &out->primary_channel) == 0);
    int got_w  = (find_labeled_int(raw, "WIDTH", &out->width_code) == 0 ||
                  find_labeled_int(raw, "BW", &out->width_code) == 0);
    (void)find_labeled_int(raw, "S1", &out->s1);
    (void)find_labeled_int(raw, "S2", &out->s2);

    if (got_ch || got_w) {
        out->valid = 1;
        return 0;
    }
    return -ENOENT;
}

int mt6639_exec_priv_cmd(const struct mt6639_transport *tr,
                         const char *ifname,
                         const char *cmd_str,
                         char *resp_out,
                         size_t resp_cap,
                         int32_t *used_len_out)
{
    if (!is_valid_ifname(ifname) || !cmd_str || !*cmd_str) {
        return -EINVAL;
    }
    size_t cmd_len = strnlen(cmd_str, DIJUN_MT6639_PRIV_BUF_LEN);
    if (cmd_len == 0 || cmd_len >= DIJUN_MT6639_PRIV_BUF_LEN) {
        return -E2BIG;
    }

    struct mt6639_priv_driver_cmd pcmd;
    memset(&pcmd, 0, sizeof(pcmd));
    memcpy(pcmd.buf, cmd_str, cmd_len);
    pcmd.buf[cmd_len] = '\0';
    pcmd.used_len = (int32_t)cmd_len;
    pcmd.total_len = DIJUN_MT6639_PRIV_BUF_LEN;

    int rc = 0;
    if (tr && tr->priv_ioctl) {
        rc = tr->priv_ioctl(tr->ctx, ifname, &pcmd);
    } else {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return -errno;
        }
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        size_t iflen = strlen(ifname);
        memcpy(ifr.ifr_name, ifname, iflen);
        ifr.ifr_name[iflen] = '\0';
        ifr.ifr_data = (char *)&pcmd;
        if (ioctl(fd, DIJUN_MT6639_IOCTL_PRIV_CMD, &ifr) != 0) {
            rc = -errno;
        }
        close(fd);
    }

    if (rc != 0) {
        return rc;
    }

    pcmd.buf[DIJUN_MT6639_PRIV_BUF_LEN - 1] = '\0';
    if (used_len_out) {
        *used_len_out = pcmd.used_len;
    }
    if (resp_out && resp_cap > 0) {
        size_t out_len = strnlen(pcmd.buf, DIJUN_MT6639_PRIV_BUF_LEN - 1U);
        if (out_len >= resp_cap) {
            out_len = resp_cap - 1U;
        }
        memcpy(resp_out, pcmd.buf, out_len);
        resp_out[out_len] = '\0';
    }
    return 0;
}

int mt6639_get_cfg(const struct mt6639_transport *tr,
                   const char *ifname,
                   const char *key,
                   char *resp_out,
                   size_t resp_cap,
                   long *parsed_val_out)
{
    if (!is_safe_token(key, 64)) {
        return -EINVAL;
    }
    char cmd[128];
    int n = snprintf(cmd, sizeof(cmd), "GET_CFG %s", key);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return -E2BIG;
    }
    char local_resp[DIJUN_MT6639_PRIV_BUF_LEN];
    int rc = mt6639_exec_priv_cmd(tr, ifname, cmd, local_resp, sizeof(local_resp), NULL);
    if (rc != 0) {
        return rc;
    }
    if (resp_out && resp_cap > 0) {
        size_t len = strnlen(local_resp, sizeof(local_resp) - 1U);
        if (len >= resp_cap) {
            len = resp_cap - 1U;
        }
        memcpy(resp_out, local_resp, len);
        resp_out[len] = '\0';
    }
    if (parsed_val_out) {
        (void)mt6639_parse_cfg_reply_int(local_resp, parsed_val_out);
    }
    return 0;
}

int mt6639_set_cfg(const struct mt6639_transport *tr,
                   const char *ifname,
                   const char *key,
                   const char *val,
                   char *resp_out,
                   size_t resp_cap)
{
    if (!is_safe_token(key, 64) || !is_safe_token(val, 64)) {
        return -EINVAL;
    }
    char cmd[192];
    int n = snprintf(cmd, sizeof(cmd), "SET_CFG %s %s", key, val);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return -E2BIG;
    }
    return mt6639_exec_priv_cmd(tr, ifname, cmd, resp_out, resp_cap, NULL);
}

int mt6639_reload_cfg(const struct mt6639_transport *tr,
                      const char *ifname,
                      char *resp_out,
                      size_t resp_cap)
{
    /* Verified in wlanoidSetKeyCfg @ 0x326a8..0x3273c: SET_CFG reload <any> triggers live reload */
    return mt6639_set_cfg(tr, ifname, "reload", "1", resp_out, resp_cap);
}

int mt6639_lock_6g_bw(const struct mt6639_transport *tr,
                      const char *ifname,
                      int bw_enum,
                      long *readback_out,
                      char *resp_out,
                      size_t resp_cap)
{
    if (bw_enum < MT6639_MAX_BW_20MHZ || bw_enum > MT6639_MAX_BW_320_2MHZ) {
        return -EINVAL;
    }
    char val_str[16];
    int n = snprintf(val_str, sizeof(val_str), "%d", bw_enum);
    if (n <= 0 || (size_t)n >= sizeof(val_str)) {
        return -EINVAL;
    }
    int rc = mt6639_set_cfg(tr, ifname, "Sta6gBw", val_str, resp_out, resp_cap);
    if (rc != 0) {
        return rc;
    }
    long rb = -1;
    char rb_buf[DIJUN_MT6639_PRIV_BUF_LEN];
    rc = mt6639_get_cfg(tr, ifname, "Sta6gBw", rb_buf, sizeof(rb_buf), &rb);
    if (rc != 0) {
        return rc;
    }
    if (readback_out) {
        *readback_out = rb;
    }
    if (rb != (long)bw_enum) {
        return -EIO;
    }
    return 0;
}

int mt6639_show_mld(const struct mt6639_transport *tr,
                    const char *ifname,
                    unsigned int idx,
                    struct mt6639_mld_summary *out)
{
    if (!out || idx > 255U) {
        return -EINVAL;
    }
    char cmd[64];
    int n = snprintf(cmd, sizeof(cmd), "show-mld %u", idx);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return -E2BIG;
    }
    char raw[DIJUN_MT6639_PRIV_BUF_LEN];
    int rc = mt6639_exec_priv_cmd(tr, ifname, cmd, raw, sizeof(raw), NULL);
    if (rc != 0) {
        return rc;
    }
    (void)mt6639_parse_mld_summary(raw, out);
    return 0;
}

int mt6639_set_6g_pwr_mode(const struct mt6639_transport *tr,
                           const char *ifname,
                           unsigned int mode,
                           char *resp_out,
                           size_t resp_cap)
{
    /* Legacy diagnostic helper only: never called by startup/runtime profiles because
     * active wlan_drv_gen4m_6989.ko returns -EOPNOTSUPP (-95). */
    if (mode > 3U) {
        return -EINVAL;
    }
    char cmd[64];
    int n = snprintf(cmd, sizeof(cmd), "SET_6G_PWR_MODE mode %u", mode);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return -E2BIG;
    }
    return mt6639_exec_priv_cmd(tr, ifname, cmd, resp_out, resp_cap, NULL);
}

int mt6639_parse_hotspot_profile(const char *arg, int *profile_out)
{
    if (!arg || !*arg || !profile_out) {
        return -EINVAL;
    }
    if (strcmp(arg, "5g") == 0 || strcmp(arg, "5ghz") == 0 || strcmp(arg, "default") == 0) {
        *profile_out = MT6639_HOTSPOT_5G_DEFAULT;
        return 0;
    }
    if (strcmp(arg, "6g") == 0 || strcmp(arg, "6g-eht") == 0 || strcmp(arg, "wifi7") == 0) {
        *profile_out = MT6639_HOTSPOT_6G_EHT;
        return 0;
    }
    if (strcmp(arg, "relay") == 0 || strcmp(arg, "bridge") == 0 ||
        strcmp(arg, "dual-rf") == 0 || strcmp(arg, "coex2g") == 0) {
        *profile_out = MT6639_HOTSPOT_WIFI_RELAY;
        return 0;
    }
    return -EINVAL;
}

const char *mt6639_hotspot_profile_name(int profile)
{
    switch (profile) {
    case MT6639_HOTSPOT_5G_DEFAULT: return "5g-default";
    case MT6639_HOTSPOT_6G_EHT:     return "6g-eht";
    case MT6639_HOTSPOT_WIFI_RELAY: return "wifi-relay-2g-coex";
    default:                        return "unknown";
    }
}

int mt6639_apply_hotspot_profile(const struct mt6639_transport *tr,
                                 const char *ifname,
                                 int profile,
                                 struct mt6639_hotspot_result *out)
{
    if (!is_valid_ifname(ifname) || !out) {
        return -EINVAL;
    }
    if (profile < MT6639_HOTSPOT_5G_DEFAULT || profile > MT6639_HOTSPOT_WIFI_RELAY) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->profile = profile;
    out->disallow_band_6g = -1;
    out->dbdc_mode = -1;

    /* Ensure persistent ap0 (IFTYPE_AP) exists via nl80211 when nl transport is available */
    (void)mt6639_nl_ensure_ap_iface(tr, ifname, "ap0", NULL);

    char resp[DIJUN_MT6639_PRIV_BUF_LEN];
    int rc = 0;

    if (profile == MT6639_HOTSPOT_5G_DEFAULT) {
        /* Standalone 5GHz Ch149 80MHz HE SoftAP + preserve full-blood Sta6gBw=6 & Sta5gBw=3 */
        rc = mt6639_set_cfg(tr, ifname, "DbdcMode", "1", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "ApEHT", "0", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "Sta6gBw", "6", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "Sta5gBw", "3", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        out->dual_rf_concurrent = 1;
        out->eht_enabled = 0;
        out->ap_bw_enum = MT6639_MAX_BW_80MHZ;
        out->ap_band_2g_coex = 0;
    } else if (profile == MT6639_HOTSPOT_6G_EHT) {
        rc = mt6639_set_cfg(tr, ifname, "DisallowBand6G", "0", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "DbdcMode", "1", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "ApEHT", "1", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "Sta6gBw", "6", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        out->dual_rf_concurrent = 1;
        out->eht_enabled = 1;
        out->ap_bw_enum = MT6639_MAX_BW_320_2MHZ;
        out->ap_band_2g_coex = 0;
    } else {
        /* Dual-RF DBDC Concurrent STA+AP: 5G/6G wlan0 STA + 2.4GHz Ch6 ap0 HE
         * (Matches MT6639 2.4G + [5G/6G] DBDC hardware matrix; zero dead ConcurrentApSta!) */
        rc = mt6639_set_cfg(tr, ifname, "DbdcMode", "1", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "ApEHT", "0", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "DisallowP2PAcs6G", "1", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "Sta6gBw", "6", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "Sta5gBw", "3", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        out->dual_rf_concurrent = 1;
        out->eht_enabled = 0;
        out->ap_bw_enum = MT6639_MAX_BW_40MHZ;
        out->ap_band_2g_coex = 1;
    }

    rc = mt6639_reload_cfg(tr, ifname, resp, sizeof(resp));
    if (rc != 0) return rc;
    out->applied_steps++;

    (void)mt6639_nl_set_regdom(tr, "US");

    long rb = -1;
    if (mt6639_get_cfg(tr, ifname, "DisallowBand6G", resp, sizeof(resp), &rb) == 0) {
        out->disallow_band_6g = (int)rb;
    }
    if (mt6639_get_cfg(tr, ifname, "DbdcMode", resp, sizeof(resp), &rb) == 0) {
        out->dbdc_mode = (int)rb;
    }
    return 0;
}

int mt6639_apply_6g_320_profile(const struct mt6639_transport *tr,
                                const char *ifname,
                                const char *ap_ifname,
                                struct mt6639_6g320_result *out)
{
    if (!is_valid_ifname(ifname)) {
        return -EINVAL;
    }
    struct mt6639_6g320_result local_res;
    memset(&local_res, 0, sizeof(local_res));
    local_res.sta6g_bw_readback = -1;
    local_res.sta5g_bw_readback = -1;

    static const struct {
        const char *k;
        const char *v;
    } k_pairs[] = {
        { "DisallowBand6G",   "0"  },
        { "DisallowAcs6G",    "0"  },
        { "DisallowP2PAcs6G", "1"  },
        { "RegPwrLmtEn",      "1"  },
        { "RegPwrLmtMin",     "12" },
        { "StaEHT",           "1"  },
        { "ApEHT",            "0"  },
        { "Sta6gBw",          "6"  },
        { "Sta5gBw",          "3"  },
        { "DbdcMode",         "1"  },
        { "PowerSave",        "0"  },
        { "TWTRequester",     "0"  },
    };

    char resp[DIJUN_MT6639_PRIV_BUF_LEN];
    for (size_t i = 0; i < sizeof(k_pairs) / sizeof(k_pairs[0]); ++i) {
        int rc = mt6639_set_cfg(tr, ifname, k_pairs[i].k, k_pairs[i].v, resp, sizeof(resp));
        if (rc != 0) {
            return rc;
        }
        local_res.applied_steps++;
    }

    int rc = mt6639_reload_cfg(tr, ifname, resp, sizeof(resp));
    if (rc != 0) {
        return rc;
    }
    local_res.applied_steps++;

    rc = mt6639_get_cfg(tr, ifname, "Sta6gBw", resp, sizeof(resp), &local_res.sta6g_bw_readback);
    if (rc != 0) {
        return rc;
    }
    if (local_res.sta6g_bw_readback != MT6639_MAX_BW_320_2MHZ) {
        return -EIO;
    }
    (void)mt6639_get_cfg(tr, ifname, "Sta5gBw", resp, sizeof(resp), &local_res.sta5g_bw_readback);

    (void)mt6639_nl_set_regdom(tr, "US");
    (void)mt6639_nl_set_power_save(tr, ifname, 0);

    const char *ap_name = (ap_ifname && *ap_ifname) ? ap_ifname : "ap0";
    if (mt6639_nl_ensure_ap_iface(tr, ifname, ap_name, NULL) == 0) {
        local_res.ap0_ready = 1;
    }

    if (out) {
        *out = local_res;
    }
    return 0;
}

/* ==================== Pure nl80211 Engine (Zero iw Dependency) ==================== */

struct nl_query {
    const struct mt6639_transport *tr;
    int fd;
    int family;
    uint32_t seq;
    int64_t deadline;
};

static int64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int nla_payload_len(const struct nlattr *a)
{
    return (int)a->nla_len - (int)NLA_HDRLEN;
}

static const void *nla_payload(const struct nlattr *a)
{
    return (const char *)a + NLA_HDRLEN;
}

#define NL_ATTRS(a, ptr, left)                                                \
    for (const struct nlattr *a = (const struct nlattr *)(ptr);               \
         (left) >= (int)NLA_HDRLEN && a->nla_len >= NLA_HDRLEN &&             \
         (int)a->nla_len <= (left);                                           \
         (left) -= (int)NLA_ALIGN(a->nla_len),                                \
         a = (const struct nlattr *)((const char *)a + NLA_ALIGN(a->nla_len)))

static uint32_t attr_u32(const struct nlattr *a)
{
    uint32_t v = 0;
    memcpy(&v, nla_payload(a), sizeof(v));
    return v;
}

static uint16_t attr_u16(const struct nlattr *a)
{
    uint16_t v = 0;
    memcpy(&v, nla_payload(a), sizeof(v));
    return v;
}

static uint64_t attr_u64(const struct nlattr *a)
{
    uint64_t v = 0;
    memcpy(&v, nla_payload(a), sizeof(v));
    return v;
}

static void nl_add_attr(struct nlmsghdr *h, int type, const void *val, unsigned sz)
{
    struct nlattr *a = (struct nlattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->nla_type = (uint16_t)type;
    a->nla_len = (uint16_t)(NLA_HDRLEN + sz);
    if (sz && val) {
        memcpy((char *)a + NLA_HDRLEN, val, sz);
    }
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + NLA_ALIGN(a->nla_len);
}

static uint32_t nl_resolve_ifindex(const struct mt6639_transport *tr, const char *ifname)
{
    if (tr && tr->nametoindex) {
        return tr->nametoindex(tr->ctx, ifname);
    }
    return if_nametoindex(ifname);
}

static int nl_open(struct nl_query *q, const struct mt6639_transport *tr)
{
    memset(q, 0, sizeof(*q));
    q->tr = tr;
    q->fd = -1;
    q->deadline = monotonic_ms() + 1500;
    if (tr && tr->open_nl) {
        q->fd = tr->open_nl(tr->ctx);
        return q->fd < 0 ? q->fd : 0;
    }
    q->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (q->fd < 0) {
        return -errno;
    }
    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 350000;
    if (bind(q->fd, (struct sockaddr *)&local, sizeof(local)) != 0 ||
        setsockopt(q->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        int err = -errno;
        close(q->fd);
        q->fd = -1;
        return err;
    }
    return 0;
}

static void nl_close(struct nl_query *q)
{
    if (q->fd < 0) {
        return;
    }
    if (q->tr && q->tr->close_nl) {
        q->tr->close_nl(q->tr->ctx, q->fd);
    } else {
        close(q->fd);
    }
    q->fd = -1;
}

static int nl_send3(struct nl_query *q, int type, int cmd, int flags,
                    int a1, const void *v1, unsigned s1,
                    int a2, const void *v2, unsigned s2,
                    int a3, const void *v3, unsigned s3,
                    int split)
{
    unsigned char buf[256];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *h = (struct nlmsghdr *)buf;
    struct genlmsghdr *g = (struct genlmsghdr *)(buf + NLMSG_HDRLEN);
    h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
    h->nlmsg_type = (uint16_t)type;
    h->nlmsg_flags = (uint16_t)(NLM_F_REQUEST | flags);
    h->nlmsg_seq = ++q->seq;
    g->cmd = (uint8_t)cmd;
    g->version = 1;
    if (a1 > 0) {
        nl_add_attr(h, a1, v1, s1);
    }
    if (a2 > 0) {
        nl_add_attr(h, a2, v2, s2);
    }
    if (a3 > 0) {
        nl_add_attr(h, a3, v3, s3);
    }
    if (split) {
        nl_add_attr(h, NL80211_ATTR_SPLIT_WIPHY_DUMP, NULL, 0);
    }
    if (q->tr && q->tr->send_nl) {
        return q->tr->send_nl(q->tr->ctx, q->fd, buf, h->nlmsg_len);
    }
    struct sockaddr_nl peer;
    memset(&peer, 0, sizeof(peer));
    peer.nl_family = AF_NETLINK;
    return sendto(q->fd, buf, h->nlmsg_len, 0,
                  (struct sockaddr *)&peer, sizeof(peer)) < 0 ? -errno : 0;
}

static int nl_send(struct nl_query *q, int type, int cmd, int flags,
                   int a1, const void *v1, unsigned s1,
                   int a2, const void *v2, unsigned s2,
                   int split)
{
    return nl_send3(q, type, cmd, flags, a1, v1, s1, a2, v2, s2, 0, NULL, 0, split);
}

static int nl_recv(struct nl_query *q, unsigned char *buf, size_t cap)
{
    if (monotonic_ms() >= q->deadline) {
        return -ETIMEDOUT;
    }
    if (q->tr && q->tr->recv_nl) {
        return q->tr->recv_nl(q->tr->ctx, q->fd, buf, cap);
    }
    struct sockaddr_nl peer;
    memset(&peer, 0, sizeof(peer));
    struct iovec iov = { buf, cap };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &peer;
    msg.msg_namelen = sizeof(peer);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    ssize_t n = recvmsg(q->fd, &msg, 0);
    if (n < 0) {
        return -errno;
    }
    if (n == 0 || (msg.msg_flags & MSG_TRUNC) || peer.nl_pid != 0) {
        return -EPROTO;
    }
    return (int)n;
}

static int nl_error(const struct nlmsghdr *h, int allow_zero_ack)
{
    if (h->nlmsg_type != NLMSG_ERROR) {
        return 0;
    }
    if (h->nlmsg_len < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
        return -EPROTO;
    }
    const struct nlmsgerr *e = (const struct nlmsgerr *)NLMSG_DATA(h);
    if (e->error == 0) {
        return allow_zero_ack ? 1 : -EPROTO;
    }
    return e->error;
}

static int nl_resolve_family(struct nl_query *q, unsigned char *buf, size_t cap)
{
    int rc = nl_send(q, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 0,
                     CTRL_ATTR_FAMILY_NAME, "nl80211", 8, 0, NULL, 0, 0);
    if (rc != 0) {
        return rc;
    }
    int n = nl_recv(q, buf, cap);
    if (n < 0) {
        return n;
    }
    unsigned int rem = (unsigned int)n;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q->seq) {
            continue;
        }
        rc = nl_error(h, 0);
        if (rc != 0) {
            return rc;
        }
        if (h->nlmsg_type != GENL_ID_CTRL || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
            continue;
        }
        int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
            if ((a->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && nla_payload_len(a) == 2) {
                q->family = (int)attr_u16(a);
            }
        }
    }
    return q->family ? 0 : -ENOENT;
}

int mt6639_nl_ensure_ap_iface(const struct mt6639_transport *tr,
                              const char *phy_ifname,
                              const char *ap_ifname,
                              uint32_t *ap_ifindex_out)
{
    if (!is_valid_ifname(phy_ifname) || !is_valid_ifname(ap_ifname)) {
        return -EINVAL;
    }
    if (strcmp(phy_ifname, ap_ifname) == 0) {
        return -EINVAL;
    }

    /* Fast idempotency check: if ap_ifname already exists in kernel, verify or accept it */
    uint32_t existing_idx = nl_resolve_ifindex(tr, ap_ifname);
    if (existing_idx != 0) {
        if (ap_ifindex_out) {
            *ap_ifindex_out = existing_idx;
        }
        return 0;
    }

    uint32_t phy_ifindex = nl_resolve_ifindex(tr, phy_ifname);
    if (!phy_ifindex) {
        return -ENODEV;
    }

    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    const size_t cap = 8192;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }

    rc = nl_resolve_family(&q, buf, cap);
    if (rc != 0) {
        goto out;
    }

    /* Step 1: Query wiphy index of phy_ifname (e.g. wlan0) */
    rc = nl_send(&q, q.family, NL80211_CMD_GET_INTERFACE, 0,
                 NL80211_ATTR_IFINDEX, &phy_ifindex, 4, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, cap);
    if (n < 0) {
        rc = n;
        goto out;
    }
    uint32_t wiphy = 0;
    int got_wiphy = 0;
    unsigned int rem = (unsigned int)n;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        rc = nl_error(h, 0);
        if (rc != 0) {
            goto out;
        }
        if (h->nlmsg_type != q.family || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
            continue;
        }
        int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
            if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_WIPHY && nla_payload_len(a) == 4) {
                wiphy = attr_u32(a);
                got_wiphy = 1;
            }
        }
    }
    if (!got_wiphy) {
        rc = -EPROTO;
        goto out;
    }

    /* Step 2: Create virtual AP interface (NL80211_IFTYPE_AP = 3) via NL80211_CMD_NEW_INTERFACE */
    uint32_t iftype_ap = NL80211_IFTYPE_AP;
    unsigned ifname_sz = (unsigned)(strlen(ap_ifname) + 1U);
    rc = nl_send3(&q, q.family, NL80211_CMD_NEW_INTERFACE, NLM_F_ACK,
                  NL80211_ATTR_WIPHY, &wiphy, 4,
                  NL80211_ATTR_IFNAME, ap_ifname, ifname_sz,
                  NL80211_ATTR_IFTYPE, &iftype_ap, 4, 0);
    if (rc != 0) {
        goto out;
    }
    n = nl_recv(&q, buf, cap);
    if (n < 0) {
        rc = n;
        goto out;
    }
    rem = (unsigned int)n;
    uint32_t created_idx = 0;
    rc = -EPROTO;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        int er = nl_error(h, 1);
        if (er == 1 || er == -EEXIST) {
            rc = 0;
            break;
        }
        if (er < 0) {
            rc = er;
            break;
        }
        if (h->nlmsg_type == q.family && h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
            int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
                if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_IFINDEX && nla_payload_len(a) == 4) {
                    created_idx = attr_u32(a);
                }
            }
            rc = 0;
        }
    }
    if (rc == 0 && ap_ifindex_out) {
        if (!created_idx) {
            created_idx = nl_resolve_ifindex(tr, ap_ifname);
        }
        *ap_ifindex_out = created_idx;
    }

out:
    free(buf);
    nl_close(&q);
    return rc;
}

static void parse_band_freqs(const struct nlattr *freqs_attr, struct mt6639_nl_caps *caps)
{
    int left = nla_payload_len(freqs_attr);
    NL_ATTRS(fe, nla_payload(freqs_attr), left) {
        int n = nla_payload_len(fe);
        uint32_t mhz = 0;
        int disabled = 0;
        NL_ATTRS(fa, nla_payload(fe), n) {
            int ftype = fa->nla_type & NLA_TYPE_MASK;
            if (ftype == NL80211_FREQUENCY_ATTR_FREQ && nla_payload_len(fa) == 4) {
                mhz = attr_u32(fa);
            } else if (ftype == NL80211_FREQUENCY_ATTR_DISABLED) {
                disabled = 1;
            }
        }
        if (!disabled && mhz > 0) {
            if (mhz >= 2412 && mhz <= 2484) {
                caps->ch_2g_enabled++;
            } else if (mhz >= 5170 && mhz <= 5895) {
                caps->ch_5g_enabled++;
            } else if (mhz >= 5925 && mhz <= 7125) {
                caps->ch_6g_enabled++;
            }
        }
    }
}

static void parse_iftype_caps(const struct nlattr *entry, struct mt6639_nl_caps *caps)
{
    int left = nla_payload_len(entry);
    int station = 0, he = 0, eht = 0, eht_320 = 0, mcs_zero = 0;
    NL_ATTRS(a, nla_payload(entry), left) {
        int type = a->nla_type & NLA_TYPE_MASK;
        if (type == NL80211_BAND_IFTYPE_ATTR_IFTYPES) {
            int n = nla_payload_len(a);
            NL_ATTRS(t, nla_payload(a), n) {
                if ((t->nla_type & NLA_TYPE_MASK) == NL80211_IFTYPE_STATION) {
                    station = 1;
                }
            }
        } else if (type == NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY && nla_payload_len(a) >= 11) {
            he = 1;
        } else if (type == NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY &&
                   (nla_payload_len(a) == 8 || nla_payload_len(a) == 9)) {
            const uint8_t *phy = (const uint8_t *)nla_payload(a);
            eht = 1;
            if ((phy[0] & 0x02U) != 0) {
                eht_320 = 1;
            }
        } else if (type == NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET && nla_payload_len(a) > 0) {
            const uint8_t *mcs = (const uint8_t *)nla_payload(a);
            int len = nla_payload_len(a);
            int any_nz = 0;
            for (int i = 0; i < len; ++i) {
                if (mcs[i] != 0) {
                    any_nz = 1;
                    break;
                }
            }
            if (!any_nz) {
                mcs_zero = 1;
            }
        }
    }
    if (station) {
        caps->records++;
        caps->he |= (uint32_t)he;
        caps->eht |= (uint32_t)eht;
        caps->static_eht_320mhz_6g |= (uint32_t)eht_320;
        if (eht && mcs_zero) {
            caps->mt6639_mcs_zero_quirk = 1;
        }
    }
}

static void parse_wiphy_bands(const struct nlattr *bands_attr, struct mt6639_nl_caps *caps)
{
    int left = nla_payload_len(bands_attr);
    NL_ATTRS(band, nla_payload(bands_attr), left) {
        int n = nla_payload_len(band);
        NL_ATTRS(field, nla_payload(band), n) {
            int ftype = field->nla_type & NLA_TYPE_MASK;
            if (ftype == NL80211_BAND_ATTR_IFTYPE_DATA) {
                int m = nla_payload_len(field);
                NL_ATTRS(entry, nla_payload(field), m) {
                    parse_iftype_caps(entry, caps);
                }
            } else if (ftype == NL80211_BAND_ATTR_FREQS) {
                parse_band_freqs(field, caps);
            }
        }
    }
}

int mt6639_nl_read_caps(const struct mt6639_transport *tr,
                        const char *ifname,
                        struct mt6639_nl_caps *caps_out)
{
    if (!is_valid_ifname(ifname) || !caps_out) {
        return -EINVAL;
    }
    memset(caps_out, 0, sizeof(*caps_out));
    caps_out->ifindex = nl_resolve_ifindex(tr, ifname);
    if (!caps_out->ifindex) {
        return -ENODEV;
    }
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    const size_t cap = 65536;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }

    rc = nl_resolve_family(&q, buf, cap);
    if (rc != 0) {
        goto out;
    }

    rc = nl_send(&q, q.family, NL80211_CMD_GET_INTERFACE, 0,
                 NL80211_ATTR_IFINDEX, &caps_out->ifindex, 4, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, cap);
    if (n < 0) {
        rc = n;
        goto out;
    }
    int got_phy = 0, got_if = 0;
    unsigned int rem = (unsigned int)n;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        rc = nl_error(h, 0);
        if (rc != 0) {
            goto out;
        }
        if (h->nlmsg_type != q.family || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
            continue;
        }
        int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
            int type = a->nla_type & NLA_TYPE_MASK;
            if (nla_payload_len(a) == 4) {
                if (type == NL80211_ATTR_WIPHY) {
                    caps_out->wiphy = attr_u32(a);
                    got_phy = 1;
                } else if (type == NL80211_ATTR_IFINDEX && attr_u32(a) == caps_out->ifindex) {
                    got_if = 1;
                } else if (type == NL80211_ATTR_WIPHY_FREQ) {
                    caps_out->iface_freq_mhz = attr_u32(a);
                } else if (type == NL80211_ATTR_CHANNEL_WIDTH) {
                    caps_out->iface_chan_width = attr_u32(a);
                } else if (type == NL80211_ATTR_CENTER_FREQ1) {
                    caps_out->iface_center_freq1 = attr_u32(a);
                }
            }
        }
    }
    if (!got_phy || !got_if) {
        rc = -EPROTO;
        goto out;
    }

    rc = nl_send(&q, q.family, NL80211_CMD_GET_WIPHY, NLM_F_DUMP,
                 NL80211_ATTR_WIPHY, &caps_out->wiphy, 4, 0, NULL, 0, 1);
    if (rc != 0) {
        goto out;
    }

    int done = 0;
    while (!done) {
        n = nl_recv(&q, buf, cap);
        if (n < 0) {
            rc = n;
            goto out;
        }
        rem = (unsigned int)n;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
            if (h->nlmsg_seq != q.seq) {
                continue;
            }
            rc = nl_error(h, 0);
            if (rc != 0) {
                goto out;
            }
            if (h->nlmsg_flags & NLM_F_DUMP_INTR) {
                rc = -EINTR;
                goto out;
            }
            if (h->nlmsg_type == NLMSG_DONE) {
                done = 1;
                break;
            }
            if (h->nlmsg_type != q.family || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
                continue;
            }
            int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            int match = 0;
            const struct nlattr *bands = NULL;
            NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
                int type = a->nla_type & NLA_TYPE_MASK;
                if (type == NL80211_ATTR_WIPHY && nla_payload_len(a) == 4 &&
                    attr_u32(a) == caps_out->wiphy) {
                    match = 1;
                } else if (type == NL80211_ATTR_WIPHY_BANDS) {
                    bands = a;
                }
            }
            if (match && bands) {
                parse_wiphy_bands(bands, caps_out);
            }
        }
    }
    rc = 0;

out:
    free(buf);
    nl_close(&q);
    return rc;
}

static uint32_t parse_rate_info_100kbps(const struct nlattr *rate_attr)
{
    uint32_t bitrate32 = 0;
    uint16_t bitrate16 = 0;
    int left = nla_payload_len(rate_attr);
    NL_ATTRS(r, nla_payload(rate_attr), left) {
        int type = r->nla_type & NLA_TYPE_MASK;
        if (type == NL80211_RATE_INFO_BITRATE32 && nla_payload_len(r) == 4) {
            bitrate32 = attr_u32(r);
        } else if (type == NL80211_RATE_INFO_BITRATE && nla_payload_len(r) == 2) {
            bitrate16 = attr_u16(r);
        }
    }
    return bitrate32 ? bitrate32 : (uint32_t)bitrate16;
}

int mt6639_nl_get_station(const struct mt6639_transport *tr,
                          const char *ifname,
                          struct mt6639_nl_station *sta_out)
{
    if (!is_valid_ifname(ifname) || !sta_out) {
        return -EINVAL;
    }
    memset(sta_out, 0, sizeof(*sta_out));
    uint32_t ifindex = nl_resolve_ifindex(tr, ifname);
    if (!ifindex) {
        return -ENODEV;
    }
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    const size_t cap = 16384;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }
    rc = nl_resolve_family(&q, buf, cap);
    if (rc != 0) {
        goto out;
    }
    rc = nl_send(&q, q.family, NL80211_CMD_GET_STATION, NLM_F_DUMP,
                 NL80211_ATTR_IFINDEX, &ifindex, 4, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }

    int done = 0;
    while (!done) {
        int n = nl_recv(&q, buf, cap);
        if (n < 0) {
            rc = n;
            goto out;
        }
        unsigned int rem = (unsigned int)n;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
            if (h->nlmsg_seq != q.seq) {
                continue;
            }
            rc = nl_error(h, 0);
            if (rc != 0) {
                goto out;
            }
            if (h->nlmsg_type == NLMSG_DONE) {
                done = 1;
                break;
            }
            if (h->nlmsg_type != q.family || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
                continue;
            }
            int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
                if ((a->nla_type & NLA_TYPE_MASK) != NL80211_ATTR_STA_INFO) {
                    continue;
                }
                sta_out->connected = 1;
                int sleft = nla_payload_len(a);
                NL_ATTRS(s, nla_payload(a), sleft) {
                    int st = s->nla_type & NLA_TYPE_MASK;
                    int sl = nla_payload_len(s);
                    if (st == NL80211_STA_INFO_SIGNAL && sl == 1) {
                        sta_out->signal_dbm = (int32_t)(*(const int8_t *)nla_payload(s));
                    } else if (st == NL80211_STA_INFO_TX_BITRATE) {
                        sta_out->tx_bitrate_100kbps = parse_rate_info_100kbps(s);
                    } else if (st == NL80211_STA_INFO_RX_BITRATE) {
                        sta_out->rx_bitrate_100kbps = parse_rate_info_100kbps(s);
                    } else if (st == NL80211_STA_INFO_TX_PACKETS && sl == 4) {
                        sta_out->tx_packets = attr_u32(s);
                    } else if (st == NL80211_STA_INFO_RX_PACKETS && sl == 4) {
                        sta_out->rx_packets = attr_u32(s);
                    } else if (st == NL80211_STA_INFO_TX_RETRIES && sl == 4) {
                        sta_out->tx_retries = attr_u32(s);
                    } else if (st == NL80211_STA_INFO_TX_FAILED && sl == 4) {
                        sta_out->tx_failed = attr_u32(s);
                    } else if (st == NL80211_STA_INFO_RX_DROP_MISC && sl == 8) {
                        sta_out->rx_drop_misc = (uint32_t)attr_u64(s);
                    } else if (st == NL80211_STA_INFO_TX_BYTES64 && sl == 8) {
                        sta_out->tx_bytes = attr_u64(s);
                    } else if (st == NL80211_STA_INFO_RX_BYTES64 && sl == 8) {
                        sta_out->rx_bytes = attr_u64(s);
                    } else if (st == NL80211_STA_INFO_TX_BYTES && sl == 4 && sta_out->tx_bytes == 0) {
                        sta_out->tx_bytes = (uint64_t)attr_u32(s);
                    } else if (st == NL80211_STA_INFO_RX_BYTES && sl == 4 && sta_out->rx_bytes == 0) {
                        sta_out->rx_bytes = (uint64_t)attr_u32(s);
                    }
                }
            }
        }
    }
    rc = 0;

out:
    free(buf);
    nl_close(&q);
    return rc;
}

int mt6639_nl_set_power_save(const struct mt6639_transport *tr,
                             const char *ifname,
                             int enable_ps)
{
    if (!is_valid_ifname(ifname)) {
        return -EINVAL;
    }
    uint32_t ifindex = nl_resolve_ifindex(tr, ifname);
    if (!ifindex) {
        return -ENODEV;
    }
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    unsigned char *buf = (unsigned char *)malloc(8192);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }
    rc = nl_resolve_family(&q, buf, 8192);
    if (rc != 0) {
        goto out;
    }
    uint32_t ps_state = enable_ps ? NL80211_PS_ENABLED : NL80211_PS_DISABLED;
    rc = nl_send(&q, q.family, NL80211_CMD_SET_POWER_SAVE, NLM_F_ACK,
                 NL80211_ATTR_IFINDEX, &ifindex, 4,
                 NL80211_ATTR_PS_STATE, &ps_state, 4, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, 8192);
    if (n < 0) {
        rc = n;
        goto out;
    }
    unsigned int rem = (unsigned int)n;
    rc = -EPROTO;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        int er = nl_error(h, 1);
        if (er == 1) {
            rc = 0;
            break;
        }
        if (er < 0) {
            rc = er;
            break;
        }
    }
out:
    free(buf);
    nl_close(&q);
    return rc;
}

int mt6639_nl_get_power_save(const struct mt6639_transport *tr,
                             const char *ifname,
                             int *ps_enabled_out)
{
    if (!is_valid_ifname(ifname) || !ps_enabled_out) {
        return -EINVAL;
    }
    uint32_t ifindex = nl_resolve_ifindex(tr, ifname);
    if (!ifindex) {
        return -ENODEV;
    }
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    unsigned char *buf = (unsigned char *)malloc(8192);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }
    rc = nl_resolve_family(&q, buf, 8192);
    if (rc != 0) {
        goto out;
    }
    rc = nl_send(&q, q.family, NL80211_CMD_GET_POWER_SAVE, 0,
                 NL80211_ATTR_IFINDEX, &ifindex, 4, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, 8192);
    if (n < 0) {
        rc = n;
        goto out;
    }
    unsigned int rem = (unsigned int)n;
    rc = -EPROTO;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        int er = nl_error(h, 0);
        if (er < 0) {
            rc = er;
            break;
        }
        if (h->nlmsg_type == q.family && h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
            int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
                if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_PS_STATE &&
                    nla_payload_len(a) == 4) {
                    *ps_enabled_out = (attr_u32(a) == NL80211_PS_ENABLED) ? 1 : 0;
                    rc = 0;
                }
            }
        }
    }
out:
    free(buf);
    nl_close(&q);
    return rc;
}

int mt6639_nl_set_regdom(const struct mt6639_transport *tr, const char *alpha2)
{
    if (!alpha2 || !isupper((unsigned char)alpha2[0]) ||
        !isupper((unsigned char)alpha2[1]) || alpha2[2] != '\0') {
        return -EINVAL;
    }
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    unsigned char *buf = (unsigned char *)malloc(8192);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }
    rc = nl_resolve_family(&q, buf, 8192);
    if (rc != 0) {
        goto out;
    }
    char cc[3] = { alpha2[0], alpha2[1], '\0' };
    rc = nl_send(&q, q.family, NL80211_CMD_REQ_SET_REG, NLM_F_ACK,
                 NL80211_ATTR_REG_ALPHA2, cc, 3, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, 8192);
    if (n < 0) {
        rc = n;
        goto out;
    }
    unsigned int rem = (unsigned int)n;
    rc = -EPROTO;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        int er = nl_error(h, 1);
        if (er == 1) {
            rc = 0;
            break;
        }
        if (er < 0) {
            rc = er;
            break;
        }
    }
out:
    free(buf);
    nl_close(&q);
    return rc;
}

int mt6639_nl_get_regdom(const struct mt6639_transport *tr, char alpha2_out[3])
{
    if (!alpha2_out) {
        return -EINVAL;
    }
    alpha2_out[0] = '\0';
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    unsigned char *buf = (unsigned char *)malloc(8192);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }
    rc = nl_resolve_family(&q, buf, 8192);
    if (rc != 0) {
        goto out;
    }
    rc = nl_send(&q, q.family, NL80211_CMD_GET_REG, 0, 0, NULL, 0, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, 8192);
    if (n < 0) {
        rc = n;
        goto out;
    }
    unsigned int rem = (unsigned int)n;
    rc = -ENOENT;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        int er = nl_error(h, 0);
        if (er < 0) {
            rc = er;
            break;
        }
        if (h->nlmsg_type == q.family && h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
            int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
                if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_REG_ALPHA2 &&
                    nla_payload_len(a) >= 2) {
                    const char *cc = (const char *)nla_payload(a);
                    alpha2_out[0] = cc[0];
                    alpha2_out[1] = cc[1];
                    alpha2_out[2] = '\0';
                    rc = 0;
                }
            }
        }
    }
out:
    free(buf);
    nl_close(&q);
    return rc;
}
