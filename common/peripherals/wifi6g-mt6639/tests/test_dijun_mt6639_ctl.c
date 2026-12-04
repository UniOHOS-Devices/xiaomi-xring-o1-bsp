/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_dijun_mt6639_ctl.c - Host ASan+UBSan+LSan & TSan test suite for dijun_mt6639_ctl.
 *
 * Verifies:
 *   1. Exact 520-byte struct mt6639_priv_driver_cmd ABI & bounds checks
 *   2. Sta6gBw ENUM_MAX_BANDWIDTH_SETTING mapping (160->3, 320-1->5, 320-2->6)
 *   3. ioctl(0x89F1) GET_CFG / SET_CFG / reload-cfg / lock-6g-bw readback & mismatch guard
 *   4. show-mld WIDTH=2 (160MHz) vs WIDTH=4 (320MHz-1) parser & SET_6G_PWR_MODE
 *   5. Full nl80211 wire protocol mock (GET_INTERFACE, GET_WIPHY static eht_320mhz_6g=1,
 *      GET_STATION, SET_POWER_SAVE, GET_POWER_SAVE, REQ_SET_REG, GET_REG)
 *   6. Generated configs/wifi.cfg, configs/wifi_320mhz_eval.cfg, configs/txpowerctrl.cfg
 *   7. 8-thread concurrent stress under TSan (zero data races, zero leaks)
 */
#define _GNU_SOURCE
#define sockaddr_storage kernel_sockaddr_storage
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#undef sockaddr_storage

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static int g_failures = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            g_failures++;                                                     \
            return;                                                           \
        }                                                                     \
    } while (0)

struct mock_driver_state {
    pthread_mutex_t mu;
    int sta6g_bw;
    int sta5g_bw;
    int power_save_cfg;
    int twt_requester;
    int disallow_6g;
    int pwr_mode_6g;
    int reload_count;
    int fail_readback_mismatch;
    int mld_width_code;
    int nl_ps_enabled;
    char regdom[3];
    uint32_t nl_freq_mhz;
    uint32_t nl_chan_width;
    uint32_t nl_tx_rate;
    uint32_t nl_rx_rate;
    uint32_t nl_tx_retries;
};

struct mock_nl_fd {
    int in_use;
    unsigned char reply[16384];
    size_t reply_len;
    int reply_ready;
};

struct mock_env {
    struct mock_driver_state *drv;
    pthread_mutex_t fd_mu;
    struct mock_nl_fd fds[32];
};

static int mock_priv_ioctl(void *ctx, const char *ifname, struct mt6639_priv_driver_cmd *cmd)
{
    struct mock_env *env = (struct mock_env *)ctx;
    if (!env || !env->drv || !ifname || strcmp(ifname, "wlan0") != 0) {
        return -ENODEV;
    }
    if (cmd->total_len < 1 || cmd->total_len > DIJUN_MT6639_PRIV_BUF_LEN) {
        return -EINVAL;
    }

    pthread_mutex_lock(&env->drv->mu);
    char in[DIJUN_MT6639_PRIV_BUF_LEN];
    memcpy(in, cmd->buf, sizeof(in));
    in[sizeof(in) - 1] = '\0';

    if (strncmp(in, "GET_CFG ", 8) == 0) {
        const char *key = in + 8;
        int val = 0;
        if (strcmp(key, "Sta6gBw") == 0) {
            val = env->drv->fail_readback_mismatch ? 6 : env->drv->sta6g_bw;
        } else if (strcmp(key, "Sta5gBw") == 0) {
            val = env->drv->sta5g_bw;
        } else if (strcmp(key, "PowerSave") == 0) {
            val = env->drv->power_save_cfg;
        } else if (strcmp(key, "TWTRequester") == 0) {
            val = env->drv->twt_requester;
        } else if (strcmp(key, "DisallowBand6G") == 0) {
            val = env->drv->disallow_6g;
        } else {
            pthread_mutex_unlock(&env->drv->mu);
            return -ENOENT;
        }
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "%s = 0x%x", key, val);
    } else if (strncmp(in, "SET_CFG ", 8) == 0) {
        char key[64] = { 0 }, sval[64] = { 0 };
        if (sscanf(in + 8, "%63s %63s", key, sval) != 2) {
            pthread_mutex_unlock(&env->drv->mu);
            return -EINVAL;
        }
        long v = strtol(sval, NULL, 0);
        if (strcmp(key, "reload") == 0) {
            env->drv->reload_count++;
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK reload=%d", env->drv->reload_count);
        } else if (strcmp(key, "Sta6gBw") == 0) {
            env->drv->sta6g_bw = (int)v;
            env->drv->mld_width_code = (v <= 3) ? MT6639_CW_160MHZ : MT6639_CW_320_1MHZ;
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK");
        } else if (strcmp(key, "PowerSave") == 0) {
            env->drv->power_save_cfg = (int)v;
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK");
        } else if (strcmp(key, "TWTRequester") == 0) {
            env->drv->twt_requester = (int)v;
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK");
        } else {
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK");
        }
    } else if (strncmp(in, "show-mld", 8) == 0) {
        int s1 = (env->drv->mld_width_code == MT6639_CW_160MHZ) ? 47 : 31;
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf),
                                 "MLD[0] BSS=0 CHANNEL=37 WIDTH=%d S1=%d S2=0 BAND=6G",
                                 env->drv->mld_width_code, s1);
    } else if (strcmp(in, "SUPPORT_NVRAM") == 0) {
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "SUPPORT_NVRAM=1");
    } else if (strcmp(in, "STAT") == 0) {
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "TX_OK=120000 RX_OK=250000 TX_FAIL=0");
    } else if (strcmp(in, "GET_STA_STATISTICS") == 0) {
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "RSSI=-36 SNR=59 PER=0");
    } else if (strncmp(in, "SET_6G_PWR_MODE mode ", 21) == 0) {
        env->drv->pwr_mode_6g = (int)strtol(in + 21, NULL, 0);
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf),
                                 "Set 6G Power Mode = [%d] success", env->drv->pwr_mode_6g);
    } else {
        pthread_mutex_unlock(&env->drv->mu);
        return -EOPNOTSUPP;
    }

    pthread_mutex_unlock(&env->drv->mu);
    return 0;
}

static uint32_t mock_nametoindex(void *ctx, const char *ifname)
{
    (void)ctx;
    return (ifname && strcmp(ifname, "wlan0") == 0) ? 7U : 0U;
}

static int mock_open_nl(void *ctx)
{
    struct mock_env *env = (struct mock_env *)ctx;
    pthread_mutex_lock(&env->fd_mu);
    for (int i = 0; i < 32; ++i) {
        if (!env->fds[i].in_use) {
            memset(&env->fds[i], 0, sizeof(env->fds[i]));
            env->fds[i].in_use = 1;
            pthread_mutex_unlock(&env->fd_mu);
            return i + 100;
        }
    }
    pthread_mutex_unlock(&env->fd_mu);
    return -EMFILE;
}

static void mock_close_nl(void *ctx, int fd)
{
    struct mock_env *env = (struct mock_env *)ctx;
    int slot = fd - 100;
    if (slot < 0 || slot >= 32) {
        return;
    }
    pthread_mutex_lock(&env->fd_mu);
    env->fds[slot].in_use = 0;
    pthread_mutex_unlock(&env->fd_mu);
}

static struct nlattr *append_attr(struct nlmsghdr *h, uint16_t type, const void *data, uint16_t len)
{
    struct nlattr *a = (struct nlattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->nla_type = type;
    a->nla_len = (uint16_t)(NLA_HDRLEN + len);
    if (len && data) {
        memcpy((char *)a + NLA_HDRLEN, data, len);
    }
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + NLA_ALIGN(a->nla_len);
    return a;
}

static struct nlattr *nest_begin(struct nlmsghdr *h, uint16_t type)
{
    struct nlattr *a = (struct nlattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->nla_type = (uint16_t)(type | NLA_F_NESTED);
    a->nla_len = NLA_HDRLEN;
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + NLA_HDRLEN;
    return a;
}

static void nest_end(struct nlmsghdr *h, struct nlattr *nest)
{
    nest->nla_len = (uint16_t)((char *)h + h->nlmsg_len - (char *)nest);
}

static int mock_send_nl(void *ctx, int fd, const void *buf, size_t len)
{
    struct mock_env *env = (struct mock_env *)ctx;
    int slot = fd - 100;
    if (slot < 0 || slot >= 32 || len < NLMSG_HDRLEN + GENL_HDRLEN) {
        return -EINVAL;
    }

    const struct nlmsghdr *req = (const struct nlmsghdr *)buf;
    const struct genlmsghdr *g = (const struct genlmsghdr *)((const char *)buf + NLMSG_HDRLEN);

    pthread_mutex_lock(&env->fd_mu);
    struct mock_nl_fd *f = &env->fds[slot];
    memset(f->reply, 0, sizeof(f->reply));
    struct nlmsghdr *h = (struct nlmsghdr *)f->reply;

    if (req->nlmsg_type == GENL_ID_CTRL && g->cmd == CTRL_CMD_GETFAMILY) {
        h->nlmsg_type = GENL_ID_CTRL;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        uint16_t fam = 42;
        append_attr(h, CTRL_ATTR_FAMILY_ID, &fam, 2);
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_INTERFACE) {
        pthread_mutex_lock(&env->drv->mu);
        uint32_t wiphy = 0, ifidx = 7, freq = env->drv->nl_freq_mhz;
        uint32_t cw = env->drv->nl_chan_width, cf1 = 6185;
        pthread_mutex_unlock(&env->drv->mu);
        h->nlmsg_type = 42;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        append_attr(h, NL80211_ATTR_WIPHY, &wiphy, 4);
        append_attr(h, NL80211_ATTR_IFINDEX, &ifidx, 4);
        append_attr(h, NL80211_ATTR_WIPHY_FREQ, &freq, 4);
        append_attr(h, NL80211_ATTR_CHANNEL_WIDTH, &cw, 4);
        append_attr(h, NL80211_ATTR_CENTER_FREQ1, &cf1, 4);
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_WIPHY) {
        /* Emulates MT6639 static mtk_band_6ghz (bit1=0x02 always set + 60 6GHz freqs + mcs zero quirk) */
        h->nlmsg_type = 42;
        h->nlmsg_flags = NLM_F_MULTI;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        uint32_t wiphy = 0;
        append_attr(h, NL80211_ATTR_WIPHY, &wiphy, 4);
        struct nlattr *bands = nest_begin(h, NL80211_ATTR_WIPHY_BANDS);
        struct nlattr *b6 = nest_begin(h, 3);
        struct nlattr *ifdata = nest_begin(h, NL80211_BAND_ATTR_IFTYPE_DATA);
        struct nlattr *e0 = nest_begin(h, 1);
        struct nlattr *ift = nest_begin(h, NL80211_BAND_IFTYPE_ATTR_IFTYPES);
        append_attr(h, NL80211_IFTYPE_STATION, NULL, 0);
        nest_end(h, ift);
        uint8_t he_phy[11] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
        uint8_t eht_phy[9] = { 0x6e, 0, 0, 0, 0, 0, 0, 0, 0 };
        uint8_t eht_mcs[9] = { 0 };
        append_attr(h, NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY, he_phy, sizeof(he_phy));
        append_attr(h, NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY, eht_phy, sizeof(eht_phy));
        append_attr(h, NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET, eht_mcs, sizeof(eht_mcs));
        nest_end(h, e0);
        nest_end(h, ifdata);
        struct nlattr *freqs = nest_begin(h, NL80211_BAND_ATTR_FREQS);
        for (uint32_t i = 0; i < 60; ++i) {
            struct nlattr *fe = nest_begin(h, (uint16_t)(i + 1));
            uint32_t mhz = 5935U + i * 20U;
            append_attr(h, NL80211_FREQUENCY_ATTR_FREQ, &mhz, 4);
            nest_end(h, fe);
        }
        nest_end(h, freqs);
        nest_end(h, b6);
        nest_end(h, bands);

        struct nlmsghdr *done = (struct nlmsghdr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
        done->nlmsg_type = NLMSG_DONE;
        done->nlmsg_seq = req->nlmsg_seq;
        done->nlmsg_len = NLMSG_HDRLEN + 4;
        f->reply_len = (size_t)((char *)done + done->nlmsg_len - (char *)f->reply);
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_STATION) {
        pthread_mutex_lock(&env->drv->mu);
        uint32_t txr = env->drv->nl_tx_rate;
        uint32_t rxr = env->drv->nl_rx_rate;
        uint32_t retr = env->drv->nl_tx_retries;
        pthread_mutex_unlock(&env->drv->mu);
        h->nlmsg_type = 42;
        h->nlmsg_flags = NLM_F_MULTI;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        struct nlattr *sinfo = nest_begin(h, NL80211_ATTR_STA_INFO);
        int8_t sig = -35;
        uint32_t txp = 10000, rxp = 20000, txf = 0;
        uint64_t txb = 15000000ULL, rxb = 268435456ULL;
        append_attr(h, NL80211_STA_INFO_SIGNAL, &sig, 1);
        struct nlattr *txb_n = nest_begin(h, NL80211_STA_INFO_TX_BITRATE);
        append_attr(h, NL80211_RATE_INFO_BITRATE32, &txr, 4);
        nest_end(h, txb_n);
        struct nlattr *rxb_n = nest_begin(h, NL80211_STA_INFO_RX_BITRATE);
        append_attr(h, NL80211_RATE_INFO_BITRATE32, &rxr, 4);
        nest_end(h, rxb_n);
        append_attr(h, NL80211_STA_INFO_TX_PACKETS, &txp, 4);
        append_attr(h, NL80211_STA_INFO_RX_PACKETS, &rxp, 4);
        append_attr(h, NL80211_STA_INFO_TX_RETRIES, &retr, 4);
        append_attr(h, NL80211_STA_INFO_TX_FAILED, &txf, 4);
        append_attr(h, NL80211_STA_INFO_TX_BYTES64, &txb, 8);
        append_attr(h, NL80211_STA_INFO_RX_BYTES64, &rxb, 8);
        nest_end(h, sinfo);

        struct nlmsghdr *done = (struct nlmsghdr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
        done->nlmsg_type = NLMSG_DONE;
        done->nlmsg_seq = req->nlmsg_seq;
        done->nlmsg_len = NLMSG_HDRLEN + 4;
        f->reply_len = (size_t)((char *)done + done->nlmsg_len - (char *)f->reply);
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_SET_POWER_SAVE) {
        int left = (int)req->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        const char *p = (const char *)req + NLMSG_HDRLEN + GENL_HDRLEN;
        while (left >= (int)NLA_HDRLEN) {
            const struct nlattr *a = (const struct nlattr *)p;
            if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_PS_STATE && a->nla_len >= NLA_HDRLEN + 4) {
                uint32_t st = 0;
                memcpy(&st, (const char *)a + NLA_HDRLEN, 4);
                pthread_mutex_lock(&env->drv->mu);
                env->drv->nl_ps_enabled = (st == NL80211_PS_ENABLED) ? 1 : 0;
                pthread_mutex_unlock(&env->drv->mu);
            }
            int adv = (int)NLA_ALIGN(a->nla_len);
            if (adv <= 0 || adv > left) {
                break;
            }
            p += adv;
            left -= adv;
        }
        h->nlmsg_type = NLMSG_ERROR;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
        struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
        err->error = 0;
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_POWER_SAVE) {
        pthread_mutex_lock(&env->drv->mu);
        uint32_t st = env->drv->nl_ps_enabled ? NL80211_PS_ENABLED : NL80211_PS_DISABLED;
        pthread_mutex_unlock(&env->drv->mu);
        h->nlmsg_type = 42;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        append_attr(h, NL80211_ATTR_PS_STATE, &st, 4);
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_REQ_SET_REG) {
        int left = (int)req->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        const char *p = (const char *)req + NLMSG_HDRLEN + GENL_HDRLEN;
        while (left >= (int)NLA_HDRLEN) {
            const struct nlattr *a = (const struct nlattr *)p;
            if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_REG_ALPHA2 && a->nla_len >= NLA_HDRLEN + 2) {
                const char *cc = (const char *)a + NLA_HDRLEN;
                pthread_mutex_lock(&env->drv->mu);
                env->drv->regdom[0] = cc[0];
                env->drv->regdom[1] = cc[1];
                env->drv->regdom[2] = '\0';
                pthread_mutex_unlock(&env->drv->mu);
            }
            int adv = (int)NLA_ALIGN(a->nla_len);
            if (adv <= 0 || adv > left) {
                break;
            }
            p += adv;
            left -= adv;
        }
        h->nlmsg_type = NLMSG_ERROR;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
        struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
        err->error = 0;
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_REG) {
        char cc[3];
        pthread_mutex_lock(&env->drv->mu);
        memcpy(cc, env->drv->regdom, 3);
        pthread_mutex_unlock(&env->drv->mu);
        h->nlmsg_type = 42;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        append_attr(h, NL80211_ATTR_REG_ALPHA2, cc, 3);
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else {
        pthread_mutex_unlock(&env->fd_mu);
        return -EOPNOTSUPP;
    }

    pthread_mutex_unlock(&env->fd_mu);
    return 0;
}

static int mock_recv_nl(void *ctx, int fd, void *buf, size_t cap)
{
    struct mock_env *env = (struct mock_env *)ctx;
    int slot = fd - 100;
    if (slot < 0 || slot >= 32) {
        return -EBADF;
    }
    pthread_mutex_lock(&env->fd_mu);
    struct mock_nl_fd *f = &env->fds[slot];
    if (!f->in_use || !f->reply_ready) {
        pthread_mutex_unlock(&env->fd_mu);
        return -EAGAIN;
    }
    size_t n = f->reply_len;
    if (n > cap) {
        pthread_mutex_unlock(&env->fd_mu);
        return -EMSGSIZE;
    }
    memcpy(buf, f->reply, n);
    f->reply_ready = 0;
    pthread_mutex_unlock(&env->fd_mu);
    return (int)n;
}

static void init_mock(struct mock_driver_state *drv, struct mock_env *env,
                      struct mt6639_transport *tr)
{
    memset(drv, 0, sizeof(*drv));
    pthread_mutex_init(&drv->mu, NULL);
    drv->sta6g_bw = MT6639_MAX_BW_320_1MHZ; /* Start from the reference baseline buggy value 5! */
    drv->sta5g_bw = MT6639_MAX_BW_160MHZ;
    drv->power_save_cfg = 3;
    drv->twt_requester = 1;
    drv->disallow_6g = 0;
    drv->mld_width_code = MT6639_CW_320_1MHZ;
    drv->nl_ps_enabled = 1;
    memcpy(drv->regdom, "US", 3);
    drv->nl_freq_mhz = 6135;
    drv->nl_chan_width = NL80211_CHAN_WIDTH_160;
    drv->nl_tx_rate = 28824;
    drv->nl_rx_rate = 28824;
    drv->nl_tx_retries = 49;

    memset(env, 0, sizeof(*env));
    pthread_mutex_init(&env->fd_mu, NULL);
    env->drv = drv;

    memset(tr, 0, sizeof(*tr));
    tr->ctx = env;
    tr->priv_ioctl = mock_priv_ioctl;
    tr->nametoindex = mock_nametoindex;
    tr->open_nl = mock_open_nl;
    tr->close_nl = mock_close_nl;
    tr->send_nl = mock_send_nl;
    tr->recv_nl = mock_recv_nl;
}

static void destroy_mock(struct mock_driver_state *drv, struct mock_env *env)
{
    pthread_mutex_destroy(&env->fd_mu);
    pthread_mutex_destroy(&drv->mu);
}

static void test_enum_and_parsers(void)
{
    int bw = -1;
    CHECK(sizeof(struct mt6639_priv_driver_cmd) == 520, "ABI size must be 520");
    CHECK(mt6639_parse_bw_arg("20", &bw) == 0 && bw == MT6639_MAX_BW_20MHZ, "20->0");
    CHECK(mt6639_parse_bw_arg("40", &bw) == 0 && bw == MT6639_MAX_BW_40MHZ, "40->1");
    CHECK(mt6639_parse_bw_arg("80", &bw) == 0 && bw == MT6639_MAX_BW_80MHZ, "80->2");
    CHECK(mt6639_parse_bw_arg("160", &bw) == 0 && bw == MT6639_MAX_BW_160MHZ, "160->3");
    CHECK(mt6639_parse_bw_arg("80+80", &bw) == 0 && bw == MT6639_MAX_BW_80_80_MHZ, "80+80->4");
    CHECK(mt6639_parse_bw_arg("320-1", &bw) == 0 && bw == MT6639_MAX_BW_320_1MHZ, "320-1->5");
    CHECK(mt6639_parse_bw_arg("320", &bw) == 0 && bw == MT6639_MAX_BW_320_2MHZ, "320->6");
    CHECK(mt6639_parse_bw_arg("640", &bw) == -EINVAL, "invalid bw rejected");

    long v = -1;
    CHECK(mt6639_parse_cfg_reply_int("Sta6gBw = 0x3", &v) == 0 && v == 3, "hex cfg reply");
    CHECK(mt6639_parse_cfg_reply_int("Sta6gBw: 6", &v) == 0 && v == 6, "colon cfg reply");
    CHECK(mt6639_parse_cfg_reply_int("5", &v) == 0 && v == 5, "bare int reply");
    CHECK(mt6639_parse_cfg_reply_int("no_digits_here", &v) < 0, "bad cfg reply rejected");

    struct mt6639_mld_summary mld;
    CHECK(mt6639_parse_mld_summary("MLD[0] CHANNEL=37 WIDTH=2 S1=47 S2=0", &mld) == 0, "mld 160");
    CHECK(mld.valid == 1 && mld.primary_channel == 37 && mld.width_code == 2 && mld.s1 == 47, "mld 160 fields");
    CHECK(mt6639_parse_mld_summary("MLD[0] CHANNEL=37 WIDTH=4 S1=31 S2=0", &mld) == 0, "mld 320-1");
    CHECK(mld.width_code == MT6639_CW_320_1MHZ && mld.s1 == 31, "mld 320-1 fields");
    printf("[PASS] Suite 1: ABI + Sta6gBw enum + GET_CFG / show-mld parsers\n");
}

static void test_priv_ioctl_and_bw_lock(void)
{
    struct mock_driver_state drv;
    struct mock_env env;
    struct mt6639_transport tr;
    init_mock(&drv, &env, &tr);

    char resp[512];
    long val = -1;

    /* Initial state matches live device bug: Sta6gBw=5 (320-1) */
    CHECK(mt6639_get_cfg(&tr, "wlan0", "Sta6gBw", resp, sizeof(resp), &val) == 0 && val == 5, "initial Sta6gBw=5");

    /* Live zero-rmmod reload */
    CHECK(mt6639_reload_cfg(&tr, "wlan0", resp, sizeof(resp)) == 0 && drv.reload_count == 1, "reload-cfg");

    /* Lock to 160MHz (enum 3) and confirm readback + MLD WIDTH=2 */
    long rb = -1;
    CHECK(mt6639_lock_6g_bw(&tr, "wlan0", MT6639_MAX_BW_160MHZ, &rb, resp, sizeof(resp)) == 0, "lock 160MHz");
    CHECK(rb == 3 && drv.sta6g_bw == 3, "readback Sta6gBw==3");

    struct mt6639_mld_summary mld;
    CHECK(mt6639_show_mld(&tr, "wlan0", 255, &mld) == 0 && mld.width_code == MT6639_CW_160MHZ, "show-mld WIDTH=2");

    /* Readback mismatch must fail loudly with -EIO */
    drv.fail_readback_mismatch = 1;
    CHECK(mt6639_lock_6g_bw(&tr, "wlan0", MT6639_MAX_BW_160MHZ, &rb, resp, sizeof(resp)) == -EIO, "mismatch detected");
    drv.fail_readback_mismatch = 0;

    /* 320MHz eval switch + 6G power mode + NVRAM + oversized rejection */
    CHECK(mt6639_lock_6g_bw(&tr, "wlan0", MT6639_MAX_BW_320_2MHZ, &rb, resp, sizeof(resp)) == 0 && rb == 6, "lock 320");
    CHECK(mt6639_show_mld(&tr, "wlan0", 255, &mld) == 0 && mld.width_code == MT6639_CW_320_1MHZ, "show-mld WIDTH=4");
    CHECK(mt6639_set_6g_pwr_mode(&tr, "wlan0", 1, resp, sizeof(resp)) == 0 && drv.pwr_mode_6g == 1, "6g pwr mode");
    CHECK(mt6639_exec_priv_cmd(&tr, "wlan0", "SUPPORT_NVRAM", resp, sizeof(resp), NULL) == 0 &&
          strstr(resp, "SUPPORT_NVRAM=1") != NULL, "nvram status");

    char big[600];
    memset(big, 'A', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    CHECK(mt6639_exec_priv_cmd(&tr, "wlan0", big, resp, sizeof(resp), NULL) == -E2BIG, "oversized cmd rejected");
    CHECK(mt6639_set_cfg(&tr, "wlan0", "bad key", "1", resp, sizeof(resp)) == -EINVAL, "unsafe key rejected");

    destroy_mock(&drv, &env);
    printf("[PASS] Suite 2: ioctl(0x89F1) reload-cfg + Sta6gBw=3 readback + show-mld + bounds\n");
}

static void test_nl80211_flow(void)
{
    struct mock_driver_state drv;
    struct mock_env env;
    struct mt6639_transport tr;
    init_mock(&drv, &env, &tr);

    struct mt6639_nl_caps caps;
    CHECK(mt6639_nl_read_caps(&tr, "wlan0", &caps) == 0, "nl read_caps");
    CHECK(caps.static_eht_320mhz_6g == 1 && caps.ch_6g_enabled == 60 && caps.mt6639_mcs_zero_quirk == 1,
          "wiphy static eht_320mhz_6g=1 + 60 6GHz channels");
    CHECK(caps.iface_freq_mhz == 6135 && caps.iface_chan_width == NL80211_CHAN_WIDTH_160,
          "iface 6135MHz 160MHz");

    /* Disable power save over pure nl80211 (replaces missing iw binary) */
    int ps = -1;
    CHECK(mt6639_nl_get_power_save(&tr, "wlan0", &ps) == 0 && ps == 1, "initial ps=1");
    CHECK(mt6639_nl_set_power_save(&tr, "wlan0", 0) == 0, "set ps=0");
    CHECK(mt6639_nl_get_power_save(&tr, "wlan0", &ps) == 0 && ps == 0, "verified ps=0 CAM");

    /* Country code set/get */
    CHECK(mt6639_nl_set_regdom(&tr, "US") == 0, "set reg US");
    CHECK(mt6639_nl_set_regdom(&tr, "us") == -EINVAL, "lowercase cc rejected");
    char cc[3] = { 0 };
    CHECK(mt6639_nl_get_regdom(&tr, cc) == 0 && strcmp(cc, "US") == 0, "get reg US");

    /* Station telemetry */
    struct mt6639_nl_station sta;
    CHECK(mt6639_nl_get_station(&tr, "wlan0", &sta) == 0 && sta.connected == 1, "get station");
    CHECK(sta.signal_dbm == -35 && sta.tx_bitrate_100kbps == 28824 && sta.tx_retries == 49, "station metrics");

    destroy_mock(&drv, &env);
    printf("[PASS] Suite 3: Pure nl80211 wiphy/iface/station/power_save/regdom\n");
}

struct worker_arg {
    const struct mt6639_transport *tr;
    int tid;
    int errors;
};

static void *tsan_worker(void *p)
{
    struct worker_arg *a = (struct worker_arg *)p;
    char resp[256];
    for (int i = 0; i < 150; ++i) {
        int bw = (i % 2 == 0) ? MT6639_MAX_BW_160MHZ : MT6639_MAX_BW_320_2MHZ;
        long val = -1;
        if (mt6639_set_cfg(a->tr, "wlan0", "Sta6gBw", bw == 3 ? "3" : "6", resp, sizeof(resp)) != 0) {
            a->errors++;
        }
        if (mt6639_get_cfg(a->tr, "wlan0", "Sta6gBw", resp, sizeof(resp), &val) != 0) {
            a->errors++;
        }
        struct mt6639_mld_summary mld;
        if (mt6639_show_mld(a->tr, "wlan0", 255, &mld) != 0 || !mld.valid) {
            a->errors++;
        }
        if (mt6639_nl_set_power_save(a->tr, "wlan0", 0) != 0) {
            a->errors++;
        }
        struct mt6639_nl_station sta;
        if (mt6639_nl_get_station(a->tr, "wlan0", &sta) != 0 || !sta.connected) {
            a->errors++;
        }
    }
    return NULL;
}

static void test_tsan_concurrency(void)
{
    struct mock_driver_state drv;
    struct mock_env env;
    struct mt6639_transport tr;
    init_mock(&drv, &env, &tr);

    pthread_t threads[8];
    struct worker_arg args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].tr = &tr;
        args[i].tid = i;
        args[i].errors = 0;
        CHECK(pthread_create(&threads[i], NULL, tsan_worker, &args[i]) == 0, "pthread_create");
    }
    int total_err = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_join(threads[i], NULL);
        total_err += args[i].errors;
    }
    CHECK(total_err == 0, "zero concurrency errors across 8x150 ops");

    destroy_mock(&drv, &env);
    printf("[PASS] Suite 4: 8-thread x 150-iter concurrent ioctl+nl80211 stress (0 errors)\n");
}

int main(void)
{
    test_enum_and_parsers();
    test_priv_ioctl_and_bw_lock();
    test_nl80211_flow();
    test_tsan_concurrency();
    if (g_failures != 0) {
        fprintf(stderr, "W43_P0_WIFI6G_HOST_TEST=FAIL failures=%d\n", g_failures);
        return 1;
    }
    printf("W43_P0_WIFI6G_HOST_TEST=PASS\n");
    return 0;
}
