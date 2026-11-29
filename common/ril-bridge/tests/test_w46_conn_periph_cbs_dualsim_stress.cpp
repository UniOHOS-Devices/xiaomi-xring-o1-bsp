/* SPDX-License-Identifier: Apache-2.0
 * W46-P1-CONN-PERIPH-APPLAYER Comprehensive Host Verification Suite
 * (Runs under Normal -O2, ASan+UBSan+LSan, and TSan):
 *   1. Exact .115 libhril.z.so CBS Binary ABI verification:
 *      - HRilCBConfigReportInfo (48B) raw offset reader matching MakeCBConfigResult (0x8a354)
 *      - Simulated HRilBase::StringToHex(pdu, length) on raw binary CBS PDU bytes
 *      - Bidirectional GSM SetCBConfig (tx=19 + tx=18 activation) / GetCBConfig (tx=7 -> code=8)
 *      - Unsolicited newBroadcastSms (code=3) GSM-7 / UCS-2 / 8-bit ETWS / Dedup / Malformed drops
 *   2. Bidirectional CDMA CBS (tx=17 + tx=16 / tx=6 -> code=7 -> 12B HRilCdmaCBConfigInfo)
 *   3. AT+CSCB fallback (format/parse + AIDL error fallback on both slots) & Mock engine CBS
 *   4. Dual-SIM slot 0 / slot 1 symmetric sim_io fallback parity:
 *      - DIJUN_RIL_OP_GET_SIM_MATCHED_FILE with !sh.sim (L3106 slot-0-only guard lifted)
 *      - DIJUN_RIL_OP_GET_SIM_IO with !sh.sim on both slot 0 & slot 1
 *      - DIJUN_RIL_OP_GET_SIM_IO AIDL GENERIC_FAILURE -> fb.sim_io recovery on both slot 0 & slot 1
 *   5. Multi-threaded concurrent Dual-SIM CBS + sim_io stress (0 race under TSan, fd_delta == 0)
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define private public
#define main dijun_ril_bridge_unused_main
#include "dijun_ril_bridge.cpp"
#undef main
#undef private

extern "C" {
#include "hril_dijun_abi.h"
const HRilOps *RilInitOps(const struct HRilReport *reportOps);
const HRilOpsExt *RilInitOpsExt(const struct HRilReportExt *reportOpsExt);
void DijunRilVendorShutdown(void);
int DijunRilDebugTriggerUnsol(int32_t slotId, uint16_t evtOpcode, const char *extra);

struct MockTxRecord {
    char service[128];
    uint32_t tx;
    int32_t non_null_out;
    uint32_t flags;
    size_t in_size;
    uint8_t in_bytes[512];
};

void mock_binder_reset(void);
void mock_binder_register_service(const char *fq);
size_t mock_binder_tx_count(void);
const struct MockTxRecord *mock_binder_tx_at(size_t idx);
AParcel *mock_parcel_from_tx(size_t idx);
AParcel *mock_parcel_new(void);
void mock_parcel_free(AParcel *p);
void mock_parcel_rewind(AParcel *p);
int32_t AParcel_getDataPosition(const AParcel *p);
binder_status_t AParcel_setDataPosition(const AParcel *p, int32_t pos);
binder_status_t AParcel_writeInt32(AParcel *p, int32_t v);
binder_status_t AParcel_readInt32(const AParcel *p, int32_t *v);
binder_status_t AParcel_writeBool(AParcel *p, bool v);
binder_status_t AParcel_readBool(const AParcel *p, bool *v);
binder_status_t AParcel_writeString(AParcel *p, const char *s, int32_t len);
binder_status_t AParcel_writeByteArray(AParcel *p, const int8_t *arr, int32_t len);
binder_status_t mock_binder_deliver_tx(AIBinder *b, transaction_code_t code, const AParcel *in);
}

#define TEST_ASSERT(cond, fmt, ...)                                                        \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            fprintf(stderr, "TEST_ASSERT FAILED (%s:%d): " fmt "\n",                       \
                    __FILE__, __LINE__, ##__VA_ARGS__);                                    \
            return 1;                                                                      \
        }                                                                                  \
    } while (0)

namespace {

int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.') ++n;
    }
    closedir(d);
    return n - 1;
}

void remove_tree_safe(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de = nullptr;
    char child[512];
    while ((de = readdir(d)) != nullptr) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        struct stat st {};
        if (lstat(child, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                remove_tree_safe(child);
                (void)rmdir(child);
            } else {
                (void)unlink(child);
            }
        }
    }
    closedir(d);
    (void)rmdir(dir_path);
}

struct ParcelBlock {
    AParcel *p;
    int32_t start_pos;
};

ParcelBlock begin_parcelable(AParcel *p)
{
    (void)AParcel_writeInt32(p, 1);
    int32_t st = AParcel_getDataPosition(p);
    (void)AParcel_writeInt32(p, 0);
    return {p, st};
}

void end_parcelable(const ParcelBlock &b)
{
    int32_t end = AParcel_getDataPosition(b.p);
    (void)AParcel_setDataPosition(b.p, b.start_pos);
    (void)AParcel_writeInt32(b.p, end - b.start_pos);
    (void)AParcel_setDataPosition(b.p, end);
}

void write_resp_info(AParcel *p, int32_t resp_type, int32_t serial, int32_t err)
{
    ParcelBlock b = begin_parcelable(p);
    (void)AParcel_writeInt32(p, resp_type);
    (void)AParcel_writeInt32(p, serial);
    (void)AParcel_writeInt32(p, err);
    end_parcelable(b);
}

void register_services()
{
    const char *svcs[] = {
        "android.hardware.radio.modem.IRadioModem/slot1",
        "android.hardware.radio.modem.IRadioModem/slot2",
        "android.hardware.radio.sim.IRadioSim/slot1",
        "android.hardware.radio.sim.IRadioSim/slot2",
        "android.hardware.radio.network.IRadioNetwork/slot1",
        "android.hardware.radio.network.IRadioNetwork/slot2",
        "android.hardware.radio.data.IRadioData/slot1",
        "android.hardware.radio.data.IRadioData/slot2",
        "android.hardware.radio.voice.IRadioVoice/slot1",
        "android.hardware.radio.voice.IRadioVoice/slot2",
        "android.hardware.radio.messaging.IRadioMessaging/slot1",
        "android.hardware.radio.messaging.IRadioMessaging/slot2",
        "android.hardware.radio.ims.IRadioIms/slot1",
        "android.hardware.radio.ims.IRadioIms/slot2",
        "android.hardware.radio.config.IRadioConfig/default",
    };
    for (const char *s : svcs) mock_binder_register_service(s);
}

/* Exact .115 libhril.z.so::MakeCBConfigResult (0x8a354) raw byte-offset parser */
struct Parsed115CbReport {
    int32_t sn;
    int32_t mid;
    int32_t page;
    int32_t pages;
    int32_t length;
    char dcs[32];
    char data[256];
    char pdu_hex[520];
    bool valid_abi;
};

static inline int32_t rd_i32_raw(const uint8_t *b, size_t off)
{
    int32_t v = 0;
    memcpy(&v, b + off, sizeof(v));
    return v;
}

static inline const char *rd_ptr_raw(const uint8_t *b, size_t off)
{
    const char *p = nullptr;
    memcpy(&p, b + off, sizeof(p));
    return p;
}

Parsed115CbReport parse_raw_115_cb_report(const uint8_t *buf, size_t len)
{
    Parsed115CbReport out{};
    if (!buf || len != 0x30u) {
        out.valid_abi = false;
        return out;
    }
    out.sn     = rd_i32_raw(buf, 0x00u);
    out.mid    = rd_i32_raw(buf, 0x04u);
    out.page   = rd_i32_raw(buf, 0x08u);
    out.pages  = rd_i32_raw(buf, 0x0cu);
    const char *dcs_p  = rd_ptr_raw(buf, 0x10u);
    const char *data_p = rd_ptr_raw(buf, 0x18u);
    out.length = rd_i32_raw(buf, 0x20u);
    const char *pdu_p  = rd_ptr_raw(buf, 0x28u);

    out.valid_abi = (dcs_p != nullptr && data_p != nullptr && pdu_p != nullptr &&
                     out.length > 0 && out.length <= DIJUN_RIL_MAX_CB_PDU_BYTES);
    if (dcs_p) snprintf(out.dcs, sizeof(out.dcs), "%s", dcs_p);
    if (data_p) snprintf(out.data, sizeof(out.data), "%s", data_p);
    if (pdu_p && out.length > 0) {
        size_t n = static_cast<size_t>(out.length);
        if (n > DIJUN_RIL_MAX_CB_PDU_BYTES) n = DIJUN_RIL_MAX_CB_PDU_BYTES;
        /* Matches HRilBase::StringToHex(const char *pdu, int len) at libhril.z.so:0x420f4 */
        hex_encode_upper(reinterpret_cast<const uint8_t *>(pdu_p), n, out.pdu_hex, sizeof(out.pdu_hex));
    }
    return out;
}

struct FallbackTracker {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int sim_io_calls[2] = {0, 0};
    int set_cb_calls[2] = {0, 0};
    int get_cb_calls[2] = {0, 0};
    bool fail_cb_set = false;
    struct dijun_ril_cb_config_item_wire cb_store[2][DIJUN_RIL_MAX_CB_RANGES]{};
    uint32_t cb_count[2] = {0, 0};
};

bool test_fb_sim_io(void *ctx, int slot, const struct dijun_ril_sim_io_req &req,
                    int32_t *out_sw1, int32_t *out_sw2, char *out_hex, size_t hex_cap)
{
    auto *tr = static_cast<FallbackTracker *>(ctx);
    if (!tr || slot < 0 || slot > 1) return false;
    pthread_mutex_lock(&tr->mu);
    tr->sim_io_calls[slot]++;
    pthread_mutex_unlock(&tr->mu);
    if (out_sw1) *out_sw1 = 0x90;
    if (out_sw2) *out_sw2 = 0x00;
    if (out_hex && hex_cap > 0) {
        if (req.file_id == 0x2FE2) {
            snprintf(out_hex, hex_cap, "%s",
                     (slot == 0) ? "98001010000000001110" : "98001010000000002220");
        } else if (req.file_id == 0x6FAD) {
            snprintf(out_hex, hex_cap, "%s", (slot == 0) ? "00000002" : "00000003");
        } else {
            snprintf(out_hex, hex_cap, "AA%02X%04X", slot, req.file_id & 0xFFFF);
        }
    }
    return true;
}

bool test_fb_set_cb(void *ctx, int slot, const struct dijun_ril_set_cb_config_req &req)
{
    auto *tr = static_cast<FallbackTracker *>(ctx);
    if (!tr || slot < 0 || slot > 1) return false;
    pthread_mutex_lock(&tr->mu);
    tr->set_cb_calls[slot]++;
    bool fail = tr->fail_cb_set;
    if (!fail) {
        uint32_t cnt = (req.count <= DIJUN_RIL_MAX_CB_RANGES) ? req.count : DIJUN_RIL_MAX_CB_RANGES;
        tr->cb_count[slot] = cnt;
        if (cnt > 0) memcpy(tr->cb_store[slot], req.items, cnt * sizeof(req.items[0]));
    }
    pthread_mutex_unlock(&tr->mu);
    return !fail;
}

bool test_fb_get_cb(void *ctx, int slot, struct dijun_ril_cb_config_item_wire *out_items,
                    uint32_t max_items, uint32_t *out_count)
{
    auto *tr = static_cast<FallbackTracker *>(ctx);
    if (!tr || slot < 0 || slot > 1) return false;
    pthread_mutex_lock(&tr->mu);
    tr->get_cb_calls[slot]++;
    uint32_t cnt = tr->cb_count[slot];
    if (cnt > max_items) cnt = max_items;
    if (cnt > 0 && out_items) memcpy(out_items, tr->cb_store[slot], cnt * sizeof(out_items[0]));
    pthread_mutex_unlock(&tr->mu);
    if (out_count) *out_count = cnt;
    return cnt > 0;
}

struct W46BridgeServer {
    BridgeHub hub{};
    AidlRadioV3Client aidl{&hub};
    MockSimEngine mock{&hub, false};
    FallbackTracker fb_tr{};
    bool use_mock = false;
    int listen_fd = -1;
    int client_fd = -1;
    pthread_t rx_tid{};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool stop = false;
    bool rx_started = false;
    char sock_path[128]{};

    /* Configurable mock AIDL responder state (protected by mu) */
    bool fail_aidl_sim_io = false;
    bool fail_aidl_set_cb = false;
    bool fail_aidl_get_cb = false;
    bool detach_sim_binders = false;
    AIBinder *saved_sim_binders[2] = {nullptr, nullptr};
    bool sim_detached_applied = false;
    int aidl_set_gsm_cb_tx_cnt[2] = {0, 0};
    int aidl_act_gsm_cb_tx_cnt[2] = {0, 0};
    bool aidl_last_gsm_act[2] = {false, false};
    int aidl_set_cdma_cb_tx_cnt[2] = {0, 0};
    int aidl_act_cdma_cb_tx_cnt[2] = {0, 0};
    struct dijun_ril_cb_config_item_wire aidl_gsm_cb[2][DIJUN_RIL_MAX_CB_RANGES]{};
    uint32_t aidl_gsm_cb_cnt[2] = {0, 0};
    struct dijun_ril_cdma_cb_item_wire aidl_cdma_cb[2][DIJUN_RIL_MAX_CB_RANGES]{};
    uint32_t aidl_cdma_cb_cnt[2] = {0, 0};

    bool Start(const char *tmp_dir, bool mock_mode)
    {
        use_mock = mock_mode;
        snprintf(sock_path, sizeof(sock_path), "%s/ril_w46_%s.v1", tmp_dir, mock_mode ? "mock" : "aidl");
        unlink(sock_path);
        listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (listen_fd < 0) return false;
        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
        if (bind(listen_fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0 ||
            listen(listen_fd, 4) != 0) {
            close(listen_fd);
            listen_fd = -1;
            return false;
        }
        if (!use_mock) {
            AidlRadioV3Client::AtFallbackOps fb{};
            fb.ctx = &fb_tr;
            fb.sim_io = test_fb_sim_io;
            fb.set_cb_config = test_fb_set_cb;
            fb.get_cb_config = test_fb_get_cb;
            aidl.SetAtFallbackOps(fb);
            size_t tx0 = mock_binder_tx_count();
            if (!aidl.TryProbe()) return false;
            AutoResponder(tx0);
        }
        if (pthread_create(&rx_tid, nullptr, RxEntry, this) != 0) return false;
        rx_started = true;
        return true;
    }

    bool HasClient()
    {
        pthread_mutex_lock(&mu);
        bool ok = (client_fd >= 0);
        pthread_mutex_unlock(&mu);
        return ok;
    }

    void SetDetachSimBinders(bool detach)
    {
        pthread_mutex_lock(&mu);
        detach_sim_binders = detach;
        pthread_mutex_unlock(&mu);
    }

    void SetCachedSimState(int slot, int32_t sim_state, bool probed = true)
    {
        int s = (slot == 1) ? 1 : 0;
        pthread_mutex_lock(&aidl.mu_);
        aidl.cache_sim_[s] = sim_state;
        aidl.cache_sim_probed_[s] = probed;
        pthread_mutex_unlock(&aidl.mu_);
    }

    void Stop()
    {
        pthread_mutex_lock(&mu);
        stop = true;
        pthread_mutex_unlock(&mu);
        if (rx_started) {
            pthread_join(rx_tid, nullptr);
            rx_started = false;
        }
        if (sim_detached_applied) {
            aidl.slots_[0].sim = saved_sim_binders[0];
            aidl.slots_[1].sim = saved_sim_binders[1];
            sim_detached_applied = false;
        }
        if (client_fd >= 0) {
            hub.CloseClient(client_fd);
        }
        if (listen_fd >= 0) {
            close(listen_fd);
            listen_fd = -1;
        }
        if (!use_mock) {
            aidl.Shutdown();
        }
        unlink(sock_path);
    }

    static void *RxEntry(void *arg)
    {
        auto *self = static_cast<W46BridgeServer *>(arg);
        uint8_t payload[8192];
        for (;;) {
            pthread_mutex_lock(&self->mu);
            bool st = self->stop;
            int cur_cfd = self->client_fd;
            bool want_detach = self->detach_sim_binders;
            pthread_mutex_unlock(&self->mu);
            if (st) break;

            if (!self->use_mock && want_detach != self->sim_detached_applied) {
                if (want_detach) {
                    self->saved_sim_binders[0] = self->aidl.slots_[0].sim;
                    self->saved_sim_binders[1] = self->aidl.slots_[1].sim;
                    self->aidl.slots_[0].sim = nullptr;
                    self->aidl.slots_[1].sim = nullptr;
                    self->sim_detached_applied = true;
                } else {
                    self->aidl.slots_[0].sim = self->saved_sim_binders[0];
                    self->aidl.slots_[1].sim = self->saved_sim_binders[1];
                    self->sim_detached_applied = false;
                }
            }

            if (cur_cfd < 0) {
                struct pollfd lp {self->listen_fd, POLLIN, 0};
                if (poll(&lp, 1, 15) > 0 && (lp.revents & POLLIN)) {
                    int cfd = accept4(self->listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
                    if (cfd >= 0) {
                        pthread_mutex_lock(&self->mu);
                        self->client_fd = cfd;
                        pthread_mutex_unlock(&self->mu);
                        self->hub.AddClient(cfd);
                    }
                }
                continue;
            }
            struct pollfd cp {cur_cfd, POLLIN, 0};
            int pr = poll(&cp, 1, 15);
            if (pr <= 0) continue;
            if (cp.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                pthread_mutex_lock(&self->mu);
                int tmp_fd = self->client_fd;
                self->client_fd = -1;
                pthread_mutex_unlock(&self->mu);
                if (tmp_fd >= 0) self->hub.CloseClient(tmp_fd);
                continue;
            }
            if (cp.revents & POLLIN) {
                struct dijun_sc_hdr40 hdr {};
                int fds[DIJUN_SC_MAX_FDS];
                if (dijun_sc_recv(cur_cfd, &hdr, payload, sizeof(payload), fds, nullptr) == 0) {
                    dijun_close_fds(fds, hdr.fd_count);
                    if (self->use_mock) {
                        (void)self->mock.Dispatch(cur_cfd, hdr, payload);
                    } else {
                        size_t tx0 = mock_binder_tx_count();
                        (void)self->aidl.Dispatch(cur_cfd, hdr, payload);
                        self->AutoResponder(tx0);
                    }
                } else {
                    pthread_mutex_lock(&self->mu);
                    int tmp_fd = self->client_fd;
                    self->client_fd = -1;
                    pthread_mutex_unlock(&self->mu);
                    if (tmp_fd >= 0) self->hub.CloseClient(tmp_fd);
                }
            }
        }
        return nullptr;
    }

    void AutoResponder(size_t from_idx)
    {
        size_t total = mock_binder_tx_count();
        for (size_t i = from_idx; i < total; ++i) {
            const MockTxRecord *r = mock_binder_tx_at(i);
            if (!r) continue;
            AParcel *in_p = mock_parcel_from_tx(i);
            int32_t ser = 0;
            bool has_ser = (in_p && AParcel_readInt32(in_p, &ser) == 0);
            if (!has_ser) {
                mock_parcel_free(in_p);
                continue;
            }

            for (int s = 0; s < 2; ++s) {
                char msg_fq[96], sim_fq[96];
                snprintf(msg_fq, sizeof(msg_fq), "android.hardware.radio.messaging.IRadioMessaging/slot%d", s + 1);
                snprintf(sim_fq, sizeof(sim_fq), "android.hardware.radio.sim.IRadioSim/slot%d", s + 1);

                if (strcmp(r->service, msg_fq) == 0) {
                    if (r->tx == 19u) { /* setGsmBroadcastConfig */
                        int32_t arr_len = 0;
                        (void)AParcel_readInt32(in_p, &arr_len);
                        pthread_mutex_lock(&mu);
                        bool fail_set = fail_aidl_set_cb;
                        aidl_set_gsm_cb_tx_cnt[s]++;
                        uint32_t cnt = 0;
                        for (int32_t k = 0; k < arr_len; ++k) {
                            int32_t nn = 0, psize = 0;
                            if (AParcel_readInt32(in_p, &nn) != 0 || nn == 0) continue;
                            int32_t stp = AParcel_getDataPosition(in_p);
                            if (AParcel_readInt32(in_p, &psize) != 0 || psize < 4) break;
                            int32_t endp = stp + psize;
                            int32_t f_sid = 0, t_sid = 0, f_dcs = 0, t_dcs = 0;
                            bool sel = false;
                            (void)AParcel_readInt32(in_p, &f_sid);
                            (void)AParcel_readInt32(in_p, &t_sid);
                            (void)AParcel_readInt32(in_p, &f_dcs);
                            (void)AParcel_readInt32(in_p, &t_dcs);
                            (void)AParcel_readBool(in_p, &sel);
                            (void)AParcel_setDataPosition(in_p, endp);
                            if (cnt < DIJUN_RIL_MAX_CB_RANGES) {
                                aidl_gsm_cb[s][cnt].from_service_id = f_sid;
                                aidl_gsm_cb[s][cnt].to_service_id = t_sid;
                                aidl_gsm_cb[s][cnt].from_code_scheme = f_dcs;
                                aidl_gsm_cb[s][cnt].to_code_scheme = t_dcs;
                                aidl_gsm_cb[s][cnt].selected = sel ? 1u : 0u;
                                cnt++;
                            }
                        }
                        if (!fail_set) aidl_gsm_cb_cnt[s] = cnt;
                        pthread_mutex_unlock(&mu);

                        AParcel *rp = mock_parcel_new();
                        write_resp_info(rp, 0, ser, fail_set ? 6 /* REQUEST_NOT_SUPPORTED */ : 0);
                        mock_parcel_rewind(rp);
                        (void)mock_binder_deliver_tx(aidl.slots_[s].msg_resp, 19u, rp);
                        mock_parcel_free(rp);
                    } else if (r->tx == 18u) { /* setGsmBroadcastActivation */
                        bool act = false;
                        (void)AParcel_readBool(in_p, &act);
                        pthread_mutex_lock(&mu);
                        aidl_act_gsm_cb_tx_cnt[s]++;
                        aidl_last_gsm_act[s] = act;
                        pthread_mutex_unlock(&mu);
                        AParcel *rp = mock_parcel_new();
                        write_resp_info(rp, 0, ser, 0);
                        mock_parcel_rewind(rp);
                        (void)mock_binder_deliver_tx(aidl.slots_[s].msg_resp, 18u, rp);
                        mock_parcel_free(rp);
                    } else if (r->tx == 7u) { /* getGsmBroadcastConfig */
                        pthread_mutex_lock(&mu);
                        bool fail_get = fail_aidl_get_cb;
                        uint32_t cnt = aidl_gsm_cb_cnt[s];
                        struct dijun_ril_cb_config_item_wire local_items[DIJUN_RIL_MAX_CB_RANGES]{};
                        if (cnt > 0) memcpy(local_items, aidl_gsm_cb[s], cnt * sizeof(local_items[0]));
                        pthread_mutex_unlock(&mu);

                        AParcel *rp = mock_parcel_new();
                        write_resp_info(rp, 0, ser, fail_get ? 6 : 0);
                        if (!fail_get) {
                            (void)AParcel_writeInt32(rp, static_cast<int32_t>(cnt));
                            for (uint32_t k = 0; k < cnt; ++k) {
                                ParcelBlock pb = begin_parcelable(rp);
                                (void)AParcel_writeInt32(rp, local_items[k].from_service_id);
                                (void)AParcel_writeInt32(rp, local_items[k].to_service_id);
                                (void)AParcel_writeInt32(rp, local_items[k].from_code_scheme);
                                (void)AParcel_writeInt32(rp, local_items[k].to_code_scheme);
                                (void)AParcel_writeBool(rp, local_items[k].selected != 0);
                                end_parcelable(pb);
                            }
                        }
                        mock_parcel_rewind(rp);
                        (void)mock_binder_deliver_tx(aidl.slots_[s].msg_resp, 8u, rp);
                        mock_parcel_free(rp);
                    } else if (r->tx == 17u) { /* setCdmaBroadcastConfig */
                        int32_t arr_len = 0;
                        (void)AParcel_readInt32(in_p, &arr_len);
                        pthread_mutex_lock(&mu);
                        aidl_set_cdma_cb_tx_cnt[s]++;
                        uint32_t cnt = 0;
                        for (int32_t k = 0; k < arr_len; ++k) {
                            int32_t nn = 0, psize = 0;
                            if (AParcel_readInt32(in_p, &nn) != 0 || nn == 0) continue;
                            int32_t stp = AParcel_getDataPosition(in_p);
                            if (AParcel_readInt32(in_p, &psize) != 0 || psize < 4) break;
                            int32_t endp = stp + psize;
                            int32_t svc = 0, lang = 0;
                            bool sel = false;
                            (void)AParcel_readInt32(in_p, &svc);
                            (void)AParcel_readInt32(in_p, &lang);
                            (void)AParcel_readBool(in_p, &sel);
                            (void)AParcel_setDataPosition(in_p, endp);
                            if (cnt < DIJUN_RIL_MAX_CB_RANGES) {
                                aidl_cdma_cb[s][cnt].service = svc;
                                aidl_cdma_cb[s][cnt].language = lang;
                                aidl_cdma_cb[s][cnt].checked = sel ? 1u : 0u;
                                cnt++;
                            }
                        }
                        aidl_cdma_cb_cnt[s] = cnt;
                        pthread_mutex_unlock(&mu);
                        AParcel *rp = mock_parcel_new();
                        write_resp_info(rp, 0, ser, 0);
                        mock_parcel_rewind(rp);
                        (void)mock_binder_deliver_tx(aidl.slots_[s].msg_resp, 17u, rp);
                        mock_parcel_free(rp);
                    } else if (r->tx == 16u) { /* setCdmaBroadcastActivation */
                        pthread_mutex_lock(&mu);
                        aidl_act_cdma_cb_tx_cnt[s]++;
                        pthread_mutex_unlock(&mu);
                        AParcel *rp = mock_parcel_new();
                        write_resp_info(rp, 0, ser, 0);
                        mock_parcel_rewind(rp);
                        (void)mock_binder_deliver_tx(aidl.slots_[s].msg_resp, 16u, rp);
                        mock_parcel_free(rp);
                    } else if (r->tx == 6u) { /* getCdmaBroadcastConfig */
                        pthread_mutex_lock(&mu);
                        uint32_t cnt = aidl_cdma_cb_cnt[s];
                        struct dijun_ril_cdma_cb_item_wire local_items[DIJUN_RIL_MAX_CB_RANGES]{};
                        if (cnt > 0) memcpy(local_items, aidl_cdma_cb[s], cnt * sizeof(local_items[0]));
                        pthread_mutex_unlock(&mu);
                        AParcel *rp = mock_parcel_new();
                        write_resp_info(rp, 0, ser, 0);
                        (void)AParcel_writeInt32(rp, static_cast<int32_t>(cnt));
                        for (uint32_t k = 0; k < cnt; ++k) {
                            ParcelBlock pb = begin_parcelable(rp);
                            (void)AParcel_writeInt32(rp, local_items[k].service);
                            (void)AParcel_writeInt32(rp, local_items[k].language);
                            (void)AParcel_writeBool(rp, local_items[k].checked != 0);
                            end_parcelable(pb);
                        }
                        mock_parcel_rewind(rp);
                        (void)mock_binder_deliver_tx(aidl.slots_[s].msg_resp, 7u, rp);
                        mock_parcel_free(rp);
                    }
                } else if (strcmp(r->service, sim_fq) == 0 && r->tx == 14u) { /* iccIoForApp */
                    pthread_mutex_lock(&mu);
                    bool fail_sim = fail_aidl_sim_io;
                    pthread_mutex_unlock(&mu);
                    AParcel *rp = mock_parcel_new();
                    write_resp_info(rp, 0, ser, fail_sim ? 2 /* GENERIC_FAILURE */ : 0);
                    if (!fail_sim) {
                        ParcelBlock pb = begin_parcelable(rp);
                        (void)AParcel_writeInt32(rp, 0x90);
                        (void)AParcel_writeInt32(rp, 0x00);
                        const char *resp_hex = (s == 0) ? "11223344" : "55667788";
                        (void)AParcel_writeString(rp, resp_hex, 8);
                        end_parcelable(pb);
                    } else {
                        ParcelBlock pb = begin_parcelable(rp);
                        (void)AParcel_writeInt32(rp, 0);
                        (void)AParcel_writeInt32(rp, 0);
                        (void)AParcel_writeString(rp, "", 0);
                        end_parcelable(pb);
                    }
                    mock_parcel_rewind(rp);
                    (void)mock_binder_deliver_tx(aidl.slots_[s].sim_resp, 15u, rp);
                    mock_parcel_free(rp);
                }
            }
            mock_parcel_free(in_p);
        }
    }
};

struct RespCapture {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;

    struct SlotResp {
        int32_t serial = -1;
        int32_t err = -999;
        uint8_t raw[1024]{};
        size_t len = 0;
        char sim_io_hex[128]{};
        int32_t sim_sw1 = 0;
        int32_t sim_sw2 = 0;
    };

    SlotResp sms_resp[2]{};
    SlotResp sim_resp[2]{};
    int cb_noti_cnt[2] = {0, 0};
    Parsed115CbReport last_cb[2]{};

    void ResetSlot(int s)
    {
        pthread_mutex_lock(&mu);
        sms_resp[s] = SlotResp{};
        sim_resp[s] = SlotResp{};
        pthread_mutex_unlock(&mu);
    }

    bool WaitSmsSerial(int s, int32_t want_ser, int timeout_ms = 2500)
    {
        struct timespec ts {};
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += timeout_ms / 1000;
        ts.tv_nsec += (timeout_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_mutex_lock(&mu);
        while (sms_resp[s].serial != want_ser) {
            if (pthread_cond_timedwait(&cv, &mu, &ts) == ETIMEDOUT) {
                pthread_mutex_unlock(&mu);
                return false;
            }
        }
        pthread_mutex_unlock(&mu);
        return true;
    }

    bool WaitSimSerial(int s, int32_t want_ser, int timeout_ms = 2500)
    {
        struct timespec ts {};
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += timeout_ms / 1000;
        ts.tv_nsec += (timeout_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_mutex_lock(&mu);
        while (sim_resp[s].serial != want_ser) {
            if (pthread_cond_timedwait(&cv, &mu, &ts) == ETIMEDOUT) {
                pthread_mutex_unlock(&mu);
                return false;
            }
        }
        pthread_mutex_unlock(&mu);
        return true;
    }

    bool WaitCbCount(int s, int want_min, int timeout_ms = 2500)
    {
        struct timespec ts {};
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += timeout_ms / 1000;
        ts.tv_nsec += (timeout_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_mutex_lock(&mu);
        while (cb_noti_cnt[s] < want_min) {
            if (pthread_cond_timedwait(&cv, &mu, &ts) == ETIMEDOUT) {
                pthread_mutex_unlock(&mu);
                return false;
            }
        }
        pthread_mutex_unlock(&mu);
        return true;
    }
};

RespCapture g_cap;

void OnSmsReportCb(int32_t slotId, struct ReportInfo ri, const uint8_t *resp, size_t len)
{
    int s = (slotId == 1) ? 1 : 0;
    pthread_mutex_lock(&g_cap.mu);
    if (ri.type == HRIL_NOTIFICATION && ri.notifyId == HNOTI_SMS_CB_REPORT) {
        g_cap.last_cb[s] = parse_raw_115_cb_report(resp, len);
        g_cap.cb_noti_cnt[s]++;
        pthread_cond_broadcast(&g_cap.cv);
    } else if (ri.type == HRIL_RESPONSE && ri.requestInfo) {
        g_cap.sms_resp[s].serial = ri.requestInfo->serial;
        g_cap.sms_resp[s].err = ri.error;
        size_t cpy = (resp && len > 0) ? ((len < sizeof(g_cap.sms_resp[s].raw)) ? len : sizeof(g_cap.sms_resp[s].raw)) : 0;
        g_cap.sms_resp[s].len = len;
        if (cpy > 0) memcpy(g_cap.sms_resp[s].raw, resp, cpy);
        pthread_cond_broadcast(&g_cap.cv);
    }
    pthread_mutex_unlock(&g_cap.mu);
}

void OnSimReportCb(int32_t slotId, struct ReportInfo ri, const uint8_t *resp, size_t len)
{
    int s = (slotId == 1) ? 1 : 0;
    pthread_mutex_lock(&g_cap.mu);
    if (ri.type == HRIL_RESPONSE && ri.requestInfo) {
        g_cap.sim_resp[s].serial = ri.requestInfo->serial;
        g_cap.sim_resp[s].err = ri.error;
        g_cap.sim_resp[s].len = len;
        g_cap.sim_resp[s].sim_sw1 = 0;
        g_cap.sim_resp[s].sim_sw2 = 0;
        g_cap.sim_resp[s].sim_io_hex[0] = '\0';
        if (resp && len == sizeof(HRilSimIOResponse)) {
            HRilSimIOResponse io{};
            memcpy(&io, resp, sizeof(io));
            g_cap.sim_resp[s].sim_sw1 = io.sw1;
            g_cap.sim_resp[s].sim_sw2 = io.sw2;
            if (io.response) {
                snprintf(g_cap.sim_resp[s].sim_io_hex, sizeof(g_cap.sim_resp[s].sim_io_hex), "%s", io.response);
            }
        }
        pthread_cond_broadcast(&g_cap.cv);
    }
    pthread_mutex_unlock(&g_cap.mu);
}

void OnNoopBase(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
void OnNoopExt(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}

void OnCardReportCb(int32_t slotId, const struct ReportInfo *ri, const uint8_t *resp, size_t len)
{
    if (!ri || ri->type != HRIL_RESPONSE || !ri->requestInfo) return;
    int s = (slotId == 1) ? 1 : 0;
    pthread_mutex_lock(&g_cap.mu);
    g_cap.sim_resp[s].serial = ri->requestInfo->serial;
    g_cap.sim_resp[s].err = ri->error;
    g_cap.sim_resp[s].len = len;
    g_cap.sim_resp[s].sim_sw1 = 0;
    g_cap.sim_resp[s].sim_sw2 = 0;
    g_cap.sim_resp[s].sim_io_hex[0] = '\0';
    if (resp && len == sizeof(HRilSimMatchedFileResponse)) {
        HRilSimMatchedFileResponse mf{};
        memcpy(&mf, resp, sizeof(mf));
        g_cap.sim_resp[s].sim_sw1 = mf.sw1;
        g_cap.sim_resp[s].sim_sw2 = mf.sw2;
        if (mf.response) {
            snprintf(g_cap.sim_resp[s].sim_io_hex, sizeof(g_cap.sim_resp[s].sim_io_hex), "%s", mf.response);
        }
    }
    pthread_cond_broadcast(&g_cap.cv);
    pthread_mutex_unlock(&g_cap.mu);
}

static inline ReqDataInfo make_req(int32_t slot, int32_t req_id, int32_t serial)
{
    ReqDataInfo r{};
    r.serial = serial;
    r.request = req_id;
    r.slotId = slot;
    r.reserved = 0;
    return r;
}

void deliver_broadcast_sms_ind(W46BridgeServer &srv, int slot, const uint8_t *pdu, size_t pdu_len)
{
    AParcel *p = mock_parcel_new();
    (void)AParcel_writeInt32(p, 0); /* indType = UNSOLICITED */
    (void)AParcel_writeByteArray(p, reinterpret_cast<const int8_t *>(pdu), static_cast<int32_t>(pdu_len));
    mock_parcel_rewind(p);
    (void)mock_binder_deliver_tx(srv.aidl.slots_[slot].msg_ind, 3u, p);
    mock_parcel_free(p);
}

/* Pack ASCII string to 3GPP TS 23.041 GSM-7 packed bytes with CR (0x0D) trailing padding */
size_t pack_gsm7_ascii(const char *txt, uint8_t *out, size_t cap)
{
    size_t n = strlen(txt);
    size_t out_bytes = (n * 7u + 7u) / 8u;
    if (out_bytes > cap) out_bytes = cap;
    memset(out, 0, out_bytes);
    size_t total_septets = (out_bytes * 8u) / 7u;
    for (size_t i = 0; i < total_septets; ++i) {
        uint8_t c = (i < n) ? (static_cast<uint8_t>(txt[i]) & 0x7fu) : 0x0du;
        size_t bit_pos = i * 7u;
        size_t byte_idx = bit_pos / 8u;
        size_t bit_off = bit_pos % 8u;
        if (byte_idx < out_bytes) out[byte_idx] |= static_cast<uint8_t>(c << bit_off);
        if (bit_off > 1u && (byte_idx + 1u) < out_bytes) {
            out[byte_idx + 1u] |= static_cast<uint8_t>(c >> (8u - bit_off));
        }
    }
    return out_bytes;
}

struct StressThreadArg {
    const HRilOps *ops;
    W46BridgeServer *srv;
    int slot;
    int base_serial;
    int iters;
    int failures;
};

void *stress_slot_worker(void *arg)
{
    auto *a = static_cast<StressThreadArg *>(arg);
    for (int i = 0; i < a->iters; ++i) {
        int ser_base = a->base_serial + i * 10;
        /* 1. SetCBConfig */
        HRilCBConfigInfo cfg[2]{};
        cfg[0] = {4370, 4371, 0, 255, 1, {0, 0, 0}};
        cfg[1] = {50 + a->slot, 50 + a->slot, 0, 15, 1, {0, 0, 0}};
        ReqDataInfo r1 = make_req(a->slot, HREQ_SMS_SET_CB_CONFIG, ser_base + 1);
        a->ops->smsOps->SetCBConfig(&r1, cfg, sizeof(cfg));
        if (!g_cap.WaitSmsSerial(a->slot, ser_base + 1, 3000)) { a->failures++; return nullptr; }
        pthread_mutex_lock(&g_cap.mu);
        int32_t e1 = g_cap.sms_resp[a->slot].err;
        pthread_mutex_unlock(&g_cap.mu);
        if (e1 != HRIL_ERR_SUCCESS) { a->failures++; return nullptr; }

        /* 2. GetCBConfig */
        ReqDataInfo r2 = make_req(a->slot, HREQ_SMS_GET_CB_CONFIG, ser_base + 2);
        a->ops->smsOps->GetCBConfig(&r2);
        if (!g_cap.WaitSmsSerial(a->slot, ser_base + 2, 3000)) { a->failures++; return nullptr; }
        pthread_mutex_lock(&g_cap.mu);
        int32_t e2 = g_cap.sms_resp[a->slot].err;
        size_t l2 = g_cap.sms_resp[a->slot].len;
        pthread_mutex_unlock(&g_cap.mu);
        if (e2 != HRIL_ERR_SUCCESS || l2 != 2u * sizeof(HRilCBConfigInfo)) { a->failures++; return nullptr; }

        /* 3. GetSimIO (via Dual-SIM symmetric fallback since sh.sim is detached in stress phase) */
        HRilSimIO io{};
        io.command = 176;
        io.fileid = 0x2FE2;
        io.p3 = 10;
        io.path = const_cast<char *>("3F00");
        ReqDataInfo r3 = make_req(a->slot, 302, ser_base + 3);
        a->ops->simOps->GetSimIO(&r3, &io, sizeof(io));
        if (!g_cap.WaitSimSerial(a->slot, ser_base + 3, 3000)) { a->failures++; return nullptr; }
        pthread_mutex_lock(&g_cap.mu);
        int32_t e3 = g_cap.sim_resp[a->slot].err;
        char hex3[128]{};
        snprintf(hex3, sizeof(hex3), "%s", g_cap.sim_resp[a->slot].sim_io_hex);
        pthread_mutex_unlock(&g_cap.mu);
        const char *want_hex = (a->slot == 0) ? "98001010000000001110" : "98001010000000002220";
        if (e3 != HRIL_ERR_SUCCESS || strcmp(hex3, want_hex) != 0) { a->failures++; return nullptr; }

        /* 4. Deliver unique CBS PDU indication on this slot */
        uint8_t pdu[32]{};
        uint16_t sn = static_cast<uint16_t>(0x5000 + a->slot * 0x100 + i);
        uint16_t mid = static_cast<uint16_t>(4370 + a->slot);
        pdu[0] = static_cast<uint8_t>((sn >> 8) & 0xff);
        pdu[1] = static_cast<uint8_t>(sn & 0xff);
        pdu[2] = static_cast<uint8_t>((mid >> 8) & 0xff);
        pdu[3] = static_cast<uint8_t>(mid & 0xff);
        pdu[4] = 0x01; /* GSM-7 */
        pdu[5] = 0x11; /* page 1/1 */
        size_t plen = 6u + pack_gsm7_ascii("STRESSOK", pdu + 6, sizeof(pdu) - 6);
        deliver_broadcast_sms_ind(*a->srv, a->slot, pdu, plen);
    }
    return nullptr;
}

struct MockPtyModem {
    int master_fd = -1;
    char slave_path[128]{};
    pthread_t th{};
    bool started = false;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool stop = false;
    bool reject_esuo5 = false;
    int active_esuo = 4; /* 4=SIM1(slot0), 5=SIM2(slot1) */
    int esuo5_count = 0;
    int esuo4_count = 0;
    int crsm_count[2] = {0, 0};

    bool Start()
    {
        master_fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (master_fd < 0) return false;
        if (grantpt(master_fd) != 0 || unlockpt(master_fd) != 0) {
            close(master_fd);
            master_fd = -1;
            return false;
        }
        if (ptsname_r(master_fd, slave_path, sizeof(slave_path)) != 0) {
            close(master_fd);
            master_fd = -1;
            return false;
        }
        struct termios tio {};
        if (tcgetattr(master_fd, &tio) == 0) {
            cfmakeraw(&tio);
            (void)tcsetattr(master_fd, TCSANOW, &tio);
        }
        int fl = fcntl(master_fd, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(master_fd, F_SETFL, fl | O_NONBLOCK);
        if (pthread_create(&th, nullptr, LoopEntry, this) != 0) {
            close(master_fd);
            master_fd = -1;
            return false;
        }
        started = true;
        return true;
    }

    void Stop()
    {
        pthread_mutex_lock(&mu);
        stop = true;
        pthread_mutex_unlock(&mu);
        if (started) {
            pthread_join(th, nullptr);
            started = false;
        }
        if (master_fd >= 0) {
            close(master_fd);
            master_fd = -1;
        }
    }

    static void WriteAll(int fd, const char *s)
    {
        size_t len = strlen(s);
        size_t off = 0;
        while (off < len) {
            ssize_t w = write(fd, s + off, len - off);
            if (w > 0) {
                off += static_cast<size_t>(w);
            } else if (w < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                struct pollfd pfd {fd, POLLOUT, 0};
                (void)poll(&pfd, 1, 20);
            } else {
                break;
            }
        }
    }

    void HandleLine(const char *line)
    {
        if (strcmp(line, "AT") == 0 || strncmp(line, "ATE", 3) == 0 ||
            strncmp(line, "AT+CMEE", 7) == 0 || strncmp(line, "AT+CREG", 7) == 0 ||
            strncmp(line, "AT+CEREG", 8) == 0 || strncmp(line, "AT+C5GREG", 9) == 0 ||
            strncmp(line, "AT+CMGF", 7) == 0 || strncmp(line, "AT+CSCS", 7) == 0 ||
            strncmp(line, "AT+CNMI", 7) == 0 || strncmp(line, "AT+CSMS", 7) == 0) {
            WriteAll(master_fd, "\r\nOK\r\n");
        } else if (strcmp(line, "AT+CGMR") == 0) {
            WriteAll(master_fd, "\r\nMOLY.NR16.R2.MD800.MOCK\r\nOK\r\n");
        } else if (strcmp(line, "AT+CGSN") == 0) {
            WriteAll(master_fd, "\r\n001010000000018\r\nOK\r\n");
        } else if (strcmp(line, "AT+CPIN?") == 0) {
            WriteAll(master_fd, "\r\n+CPIN: READY\r\nOK\r\n");
        } else if (strcmp(line, "AT+ESUO=5") == 0) {
            pthread_mutex_lock(&mu);
            bool rej = reject_esuo5;
            if (!rej) {
                active_esuo = 5;
                esuo5_count++;
            }
            pthread_mutex_unlock(&mu);
            WriteAll(master_fd, rej ? "\r\nERROR\r\n" : "\r\nOK\r\n");
        } else if (strcmp(line, "AT+ESUO=4") == 0) {
            pthread_mutex_lock(&mu);
            active_esuo = 4;
            esuo4_count++;
            pthread_mutex_unlock(&mu);
            WriteAll(master_fd, "\r\nOK\r\n");
        } else if (strncmp(line, "AT+CRSM=", 8) == 0) {
            pthread_mutex_lock(&mu);
            int cur_slot = (active_esuo == 5) ? 1 : 0;
            crsm_count[cur_slot]++;
            pthread_mutex_unlock(&mu);
            if (cur_slot == 0) {
                WriteAll(master_fd, "\r\n+CRSM: 144,0,\"00000002\"\r\nOK\r\n");
            } else {
                WriteAll(master_fd, "\r\n+CRSM: 144,0,\"00000003\"\r\nOK\r\n");
            }
        } else {
            WriteAll(master_fd, "\r\nOK\r\n");
        }
    }

    static void *LoopEntry(void *arg)
    {
        auto *self = static_cast<MockPtyModem *>(arg);
        char line[512]{};
        size_t len = 0;
        for (;;) {
            pthread_mutex_lock(&self->mu);
            bool st = self->stop;
            pthread_mutex_unlock(&self->mu);
            if (st) break;
            struct pollfd pfd {self->master_fd, POLLIN, 0};
            if (poll(&pfd, 1, 20) <= 0) continue;
            if (pfd.revents & POLLIN) {
                char buf[256];
                ssize_t r = read(self->master_fd, buf, sizeof(buf));
                if (r <= 0) continue;
                for (ssize_t i = 0; i < r; ++i) {
                    char c = buf[i];
                    if (c == '\r' || c == '\n') {
                        if (len > 0) {
                            line[len] = '\0';
                            self->HandleLine(line);
                            len = 0;
                        }
                    } else if (len + 1 < sizeof(line)) {
                        line[len++] = c;
                    }
                }
            }
        }
        return nullptr;
    }
};

struct PtySimIoWorkerArg {
    AtChannelEngine *at;
    int slot;
    int iters;
    int failures;
};

void *pty_sim_io_worker(void *arg)
{
    auto *a = static_cast<PtySimIoWorkerArg *>(arg);
    struct dijun_ril_sim_io_req io {};
    io.command = 176;
    io.file_id = 0x6FAD;
    io.p3 = 4;
    copy_str(io.path, sizeof(io.path), "3F007FFF");
    const char *want = (a->slot == 0) ? "00000002" : "00000003";
    for (int i = 0; i < a->iters; ++i) {
        int32_t sw1 = 0, sw2 = 0;
        char hex[64]{};
        bool ok = a->at->ExecSimIo(a->slot, io, &sw1, &sw2, hex, sizeof(hex));
        if (!ok || sw1 != 0x90 || sw2 != 0x00 || strcmp(hex, want) != 0) {
            a->failures++;
            return nullptr;
        }
    }
    return nullptr;
}

} /* namespace */

int main()
{
    int fd_start = count_open_fds();
    char tmp_dir[] = "/tmp/w46_cbs_dualsim_XXXXXX";
    TEST_ASSERT(mkdtemp(tmp_dir) != nullptr, "mkdtemp failed");

    g_cb_dedup.Reset();
    mock_binder_reset();
    register_services();

    W46BridgeServer srv;
    TEST_ASSERT(srv.Start(tmp_dir, false), "AIDL bridge start failed");
    setenv("DIJUN_RIL_SOCKET", srv.sock_path, 1);

    HRilReport rep{};
    rep.OnCallReport = OnNoopBase;
    rep.OnDataReport = OnNoopBase;
    rep.OnModemReport = OnNoopBase;
    rep.OnNetworkReport = OnNoopBase;
    rep.OnSimReport = OnSimReportCb;
    rep.OnSmsReport = OnSmsReportCb;
    const HRilOps *ops = RilInitOps(&rep);
    TEST_ASSERT(ops != nullptr && ops->smsOps != nullptr && ops->simOps != nullptr, "RilInitOps failed");

    HRilReportExt rep_ext{};
    rep_ext.OnImsReport = OnNoopExt;
    rep_ext.OnCardReport = OnCardReportCb;
    rep_ext.OnDataServiceReport = OnNoopExt;
    rep_ext.OnNetworkReport = OnNoopExt;
    const HRilOpsExt *ops_ext = RilInitOpsExt(&rep_ext);
    TEST_ASSERT(ops_ext != nullptr && ops_ext->cardOps != nullptr, "RilInitOpsExt failed");

    /* Wait briefly for client connection */
    for (int w = 0; w < 50 && !srv.HasClient(); ++w) usleep(10000);
    TEST_ASSERT(srv.HasClient(), "vendor client did not connect to bridge");

    /* ======================================================================
     * Suite 1: Bidirectional GSM CBS + Exact .115 HNOTI_SMS_CB_REPORT ABI
     * ====================================================================== */
    printf("[1/5] Testing GSM CBS SetCBConfig / GetCBConfig / newBroadcastSms (slot 0 & slot 1)...\n");
    for (int s = 0; s < 2; ++s) {
        g_cap.ResetSlot(s);
        HRilCBConfigInfo cfgs[3]{};
        /* Deliberately reverse range [1] to verify normalization (500..400 -> 400..500) */
        cfgs[0] = {4370, 4371, 0, 255, 1, {0, 0, 0}};
        cfgs[1] = {500 + s, 400 + s, 15, 0, 1, {0, 0, 0}};
        cfgs[2] = {50, 50, 0, 15, 1, {0, 0, 0}};
        ReqDataInfo rset = make_req(s, HREQ_SMS_SET_CB_CONFIG, 100 + s);
        ops->smsOps->SetCBConfig(&rset, cfgs, sizeof(cfgs));
        TEST_ASSERT(g_cap.WaitSmsSerial(s, 100 + s), "slot %d SetCBConfig timed out", s);
        TEST_ASSERT(g_cap.sms_resp[s].err == HRIL_ERR_SUCCESS, "slot %d SetCBConfig err=%d", s, g_cap.sms_resp[s].err);

        pthread_mutex_lock(&srv.mu);
        TEST_ASSERT(srv.aidl_set_gsm_cb_tx_cnt[s] == 1, "slot %d tx=19 count=%d", s, srv.aidl_set_gsm_cb_tx_cnt[s]);
        TEST_ASSERT(srv.aidl_act_gsm_cb_tx_cnt[s] == 1 && srv.aidl_last_gsm_act[s],
                    "slot %d tx=18 activation not sent", s);
        TEST_ASSERT(srv.aidl_gsm_cb_cnt[s] == 3, "slot %d stored cb_cnt=%u", s, srv.aidl_gsm_cb_cnt[s]);
        TEST_ASSERT(srv.aidl_gsm_cb[s][1].from_service_id == 400 + s &&
                    srv.aidl_gsm_cb[s][1].to_service_id == 500 + s,
                    "slot %d reversed MID range not normalized", s);
        pthread_mutex_unlock(&srv.mu);

        ReqDataInfo rget = make_req(s, HREQ_SMS_GET_CB_CONFIG, 200 + s);
        ops->smsOps->GetCBConfig(&rget);
        TEST_ASSERT(g_cap.WaitSmsSerial(s, 200 + s), "slot %d GetCBConfig timed out", s);
        TEST_ASSERT(g_cap.sms_resp[s].err == HRIL_ERR_SUCCESS, "slot %d GetCBConfig err=%d", s, g_cap.sms_resp[s].err);
        TEST_ASSERT(g_cap.sms_resp[s].len == 3u * sizeof(HRilCBConfigInfo),
                    "slot %d GetCBConfig len=%zu != 60", s, g_cap.sms_resp[s].len);
        HRilCBConfigInfo got[3]{};
        memcpy(got, g_cap.sms_resp[s].raw, sizeof(got));
        TEST_ASSERT(got[0].fromServiceId == 4370 && got[0].toServiceId == 4371 && got[0].selected == 1,
                    "slot %d GetCBConfig item[0] mismatch", s);
        TEST_ASSERT(got[1].fromServiceId == 400 + s && got[1].toServiceId == 500 + s &&
                    got[1].fromCodeScheme == 0 && got[1].toCodeScheme == 15,
                    "slot %d GetCBConfig item[1] mismatch", s);
        TEST_ASSERT(got[2].fromServiceId == 50 && got[2].toServiceId == 50,
                    "slot %d GetCBConfig item[2] mismatch", s);
    }

    /* Unsolicited GSM-7 CMAS alert on slot 0 */
    uint8_t pdu_gsm7[48]{};
    pdu_gsm7[0] = 0x40; pdu_gsm7[1] = 0x12; /* sn = 0x4012 */
    pdu_gsm7[2] = 0x11; pdu_gsm7[3] = 0x12; /* mid = 4370 */
    pdu_gsm7[4] = 0x01;                     /* dcs = GSM-7 English */
    pdu_gsm7[5] = 0x11;                     /* page 1 of 1 */
    size_t gsm7_len = 6u + pack_gsm7_ascii("CMAS TEST ALERT", pdu_gsm7 + 6, sizeof(pdu_gsm7) - 6);
    char expect_hex[128]{};
    hex_encode_upper(pdu_gsm7, gsm7_len, expect_hex, sizeof(expect_hex));

    deliver_broadcast_sms_ind(srv, 0, pdu_gsm7, gsm7_len);
    TEST_ASSERT(g_cap.WaitCbCount(0, 1), "slot 0 GSM-7 CB report not delivered");
    TEST_ASSERT(g_cap.last_cb[0].valid_abi, "slot 0 CB report failed .115 48B ABI check");
    TEST_ASSERT(g_cap.last_cb[0].sn == 0x4012 && g_cap.last_cb[0].mid == 4370 &&
                g_cap.last_cb[0].page == 1 && g_cap.last_cb[0].pages == 1,
                "slot 0 CB header mismatch");
    TEST_ASSERT(strcmp(g_cap.last_cb[0].dcs, "01") == 0, "dcs=%s != 01", g_cap.last_cb[0].dcs);
    TEST_ASSERT(strcmp(g_cap.last_cb[0].data, "CMAS TEST ALERT") == 0, "data='%s'", g_cap.last_cb[0].data);
    TEST_ASSERT(g_cap.last_cb[0].length == static_cast<int32_t>(gsm7_len), "raw pdu len mismatch");
    TEST_ASSERT(strcmp(g_cap.last_cb[0].pdu_hex, expect_hex) == 0, "StringToHex(pdu) mismatch");

    /* Duplicate on slot 0 must be dropped; same PDU on slot 1 MUST be delivered */
    deliver_broadcast_sms_ind(srv, 0, pdu_gsm7, gsm7_len);
    deliver_broadcast_sms_ind(srv, 1, pdu_gsm7, gsm7_len);
    TEST_ASSERT(g_cap.WaitCbCount(1, 1), "slot 1 CB report blocked by slot 0 dedup");
    usleep(50000);
    pthread_mutex_lock(&g_cap.mu);
    int s0_cb_cnt = g_cap.cb_noti_cnt[0];
    pthread_mutex_unlock(&g_cap.mu);
    TEST_ASSERT(s0_cb_cnt == 1, "slot 0 duplicate CB was not deduplicated (cnt=%d)", s0_cb_cnt);

    /* UCS-2 BE UTF-16 multi-page alert on slot 0 (dcs=0x48, page=2/3, "ALERT!") */
    const uint8_t pdu_ucs2[] = {
        0x40, 0x20, 0x11, 0x13, 0x48, 0x23,
        0x00, 'A', 0x00, 'L', 0x00, 'E', 0x00, 'R', 0x00, 'T', 0x00, '!', 0x00, 0x0D
    };
    deliver_broadcast_sms_ind(srv, 0, pdu_ucs2, sizeof(pdu_ucs2));
    TEST_ASSERT(g_cap.WaitCbCount(0, 2), "slot 0 UCS-2 CB report not delivered");
    TEST_ASSERT(g_cap.last_cb[0].mid == 4371 && g_cap.last_cb[0].page == 2 && g_cap.last_cb[0].pages == 3,
                "UCS-2 header mismatch");
    TEST_ASSERT(strcmp(g_cap.last_cb[0].dcs, "48") == 0 && strcmp(g_cap.last_cb[0].data, "ALERT!") == 0,
                "UCS-2 decode mismatch: dcs=%s data=%s", g_cap.last_cb[0].dcs, g_cap.last_cb[0].data);

    /* 8-bit binary ETWS alert (dcs=0x44, mid=4352) + malformed short PDUs (0B, 5B) */
    const uint8_t pdu_short[] = {0x01, 0x02, 0x03, 0x04, 0x05};
    deliver_broadcast_sms_ind(srv, 0, pdu_short, 0);
    deliver_broadcast_sms_ind(srv, 0, pdu_short, 5);
    const uint8_t pdu_etws[] = {0x12, 0x34, 0x11, 0x00, 0x44, 0x11, 0xDE, 0xAD, 0xBE, 0xEF};
    deliver_broadcast_sms_ind(srv, 0, pdu_etws, sizeof(pdu_etws));
    TEST_ASSERT(g_cap.WaitCbCount(0, 3), "slot 0 ETWS CB report not delivered");
    TEST_ASSERT(g_cap.cb_noti_cnt[0] == 3, "malformed CB PDUs were not dropped cleanly");
    TEST_ASSERT(g_cap.last_cb[0].mid == 4352 && strcmp(g_cap.last_cb[0].data, "DEADBEEF") == 0,
                "ETWS 8-bit fallback mismatch: data=%s", g_cap.last_cb[0].data);

    /* ======================================================================
     * Suite 2: Bidirectional CDMA CBS (12B HRilCdmaCBConfigInfo)
     * ====================================================================== */
    printf("[2/5] Testing CDMA CBS SetCdmaCBConfig / GetCdmaCBConfig...\n");
    HRilCdmaCBConfigInfo ccfg[2] = {{4096, 1, 1, {0, 0, 0}}, {4097, 2, 1, {0, 0, 0}}};
    ReqDataInfo rcs = make_req(0, HREQ_SMS_SET_CDMA_CB_CONFIG, 301);
    ops->smsOps->SetCdmaCBConfig(&rcs, ccfg, sizeof(ccfg));
    TEST_ASSERT(g_cap.WaitSmsSerial(0, 301) && g_cap.sms_resp[0].err == HRIL_ERR_SUCCESS, "SetCdmaCBConfig failed");
    ReqDataInfo rcg = make_req(0, HREQ_SMS_GET_CDMA_CB_CONFIG, 302);
    ops->smsOps->GetCdmaCBConfig(&rcg);
    TEST_ASSERT(g_cap.WaitSmsSerial(0, 302) && g_cap.sms_resp[0].err == HRIL_ERR_SUCCESS, "GetCdmaCBConfig failed");
    TEST_ASSERT(g_cap.sms_resp[0].len == sizeof(HRilCdmaCBConfigInfo),
                "GetCdmaCBConfig len=%zu != 12", g_cap.sms_resp[0].len);
    HRilCdmaCBConfigInfo cgot{};
    memcpy(&cgot, g_cap.sms_resp[0].raw, sizeof(cgot));
    TEST_ASSERT(cgot.service == 4096 && cgot.language == 1 && cgot.checked == 1, "CDMA CB mismatch");

    /* ======================================================================
     * Suite 3: AT+CSCB formatting/parsing & AIDL-error -> AT fallback (slot 0 & 1)
     * ====================================================================== */
    printf("[3/5] Testing AT+CSCB codec & AIDL-error -> AT fallback...\n");
    struct dijun_ril_set_cb_config_req at_req {};
    at_req.count = 2;
    at_req.activate = 1;
    at_req.items[0] = {4370, 4371, 0, 255, 1, {0, 0, 0}};
    at_req.items[1] = {50, 50, 0, 15, 1, {0, 0, 0}};
    char at_cmd[256]{};
    format_cscb_at_cmd(at_req, at_cmd, sizeof(at_cmd));
    TEST_ASSERT(strcmp(at_cmd, "AT+CSCB=0,\"4370-4371,50\",\"0-255,0-15\"") == 0,
                "format_cscb_at_cmd got '%s'", at_cmd);
    struct dijun_ril_cb_config_item_wire parsed_at[4]{};
    uint32_t parsed_n = 0;
    TEST_ASSERT(parse_cscb_at_resp("+CSCB: 0,\"4370-4371,50\",\"0-255,0-15\"\r\nOK\r\n",
                                   parsed_at, 4, &parsed_n) && parsed_n == 2,
                "parse_cscb_at_resp failed");
    TEST_ASSERT(parsed_at[0].from_service_id == 4370 && parsed_at[0].to_service_id == 4371 &&
                parsed_at[1].from_service_id == 50 && parsed_at[1].to_code_scheme == 15 &&
                parsed_at[0].selected == 1,
                "parse_cscb_at_resp fields mismatch");

    pthread_mutex_lock(&srv.mu);
    srv.fail_aidl_set_cb = true;
    srv.fail_aidl_get_cb = true;
    pthread_mutex_unlock(&srv.mu);
    for (int s = 0; s < 2; ++s) {
        HRilCBConfigInfo fb_cfg{4380 + s, 4381 + s, 0, 255, 1, {0, 0, 0}};
        ReqDataInfo rs = make_req(s, HREQ_SMS_SET_CB_CONFIG, 400 + s);
        ops->smsOps->SetCBConfig(&rs, &fb_cfg, sizeof(fb_cfg));
        TEST_ASSERT(g_cap.WaitSmsSerial(s, 400 + s) && g_cap.sms_resp[s].err == HRIL_ERR_SUCCESS,
                    "slot %d AIDL->AT SetCBConfig fallback failed", s);
        ReqDataInfo rg = make_req(s, HREQ_SMS_GET_CB_CONFIG, 410 + s);
        ops->smsOps->GetCBConfig(&rg);
        TEST_ASSERT(g_cap.WaitSmsSerial(s, 410 + s) && g_cap.sms_resp[s].err == HRIL_ERR_SUCCESS,
                    "slot %d AIDL->AT GetCBConfig fallback failed", s);
        HRilCBConfigInfo got_fb{};
        memcpy(&got_fb, g_cap.sms_resp[s].raw, sizeof(got_fb));
        TEST_ASSERT(got_fb.fromServiceId == 4380 + s && got_fb.toServiceId == 4381 + s,
                    "slot %d AT fallback CB mismatch", s);
    }
    pthread_mutex_lock(&srv.fb_tr.mu);
    bool fb_cb_ok = (srv.fb_tr.set_cb_calls[0] >= 1 && srv.fb_tr.set_cb_calls[1] >= 1 &&
                     srv.fb_tr.get_cb_calls[0] >= 1 && srv.fb_tr.get_cb_calls[1] >= 1);
    pthread_mutex_unlock(&srv.fb_tr.mu);
    TEST_ASSERT(fb_cb_ok, "AT CB fallback not invoked on both slots");
    pthread_mutex_lock(&srv.mu);
    srv.fail_aidl_set_cb = false;
    srv.fail_aidl_get_cb = false;
    pthread_mutex_unlock(&srv.mu);

    /* ======================================================================
     * Suite 4A: Physical Single-SIM Empty-Slot Anti-Cross-Read (Finding #1)
     *   slot 0 = kSimReady, slot 1 = kSimNotInserted
     *   Verify empty slot 1 NEVER invokes fb.sim_io on AIDL error or !sh.sim,
     *   never returns slot 0 sw=9000 data, and returns canonical error/miss.
     * ====================================================================== */
    printf("[4A/6] Testing single-SIM empty-slot anti-cross-read (slot0=READY, slot1=ABSENT)...\n");
    srv.SetCachedSimState(0, kSimReady, true);
    srv.SetCachedSimState(1, kSimNotInserted, true);
    pthread_mutex_lock(&srv.fb_tr.mu);
    srv.fb_tr.sim_io_calls[0] = 0;
    srv.fb_tr.sim_io_calls[1] = 0;
    pthread_mutex_unlock(&srv.fb_tr.mu);

    pthread_mutex_lock(&srv.mu);
    srv.fail_aidl_sim_io = true;
    pthread_mutex_unlock(&srv.mu);

    {
        /* slot 0 (READY) recovers cleanly via fb.sim_io on AIDL error */
        HRilSimIO io{};
        io.command = 176;
        io.fileid = 0x6FAD;
        io.p3 = 4;
        io.path = const_cast<char *>("3F007FFF");
        ReqDataInfo r0 = make_req(0, 302, 460);
        ops->simOps->GetSimIO(&r0, &io, sizeof(io));
        TEST_ASSERT(g_cap.WaitSimSerial(0, 460), "single-SIM slot 0 GetSimIO timed out");
        TEST_ASSERT(g_cap.sim_resp[0].err == HRIL_ERR_SUCCESS &&
                    g_cap.sim_resp[0].sim_sw1 == 0x90 && g_cap.sim_resp[0].sim_sw2 == 0x00 &&
                    strcmp(g_cap.sim_resp[0].sim_io_hex, "00000002") == 0,
                    "single-SIM slot 0 GetSimIO failed err=%d hex=%s",
                    g_cap.sim_resp[0].err, g_cap.sim_resp[0].sim_io_hex);

        /* slot 1 (ABSENT) MUST NOT cross-read slot 0 on AIDL error (GET_SIM_IO) */
        ReqDataInfo r1 = make_req(1, 302, 461);
        ops->simOps->GetSimIO(&r1, &io, sizeof(io));
        TEST_ASSERT(g_cap.WaitSimSerial(1, 461), "single-SIM empty slot 1 GetSimIO timed out");
        TEST_ASSERT(g_cap.sim_resp[1].err != HRIL_ERR_SUCCESS &&
                    g_cap.sim_resp[1].sim_sw1 == 0 && g_cap.sim_resp[1].sim_sw2 == 0 &&
                    g_cap.sim_resp[1].sim_io_hex[0] == '\0',
                    "empty slot 1 GetSimIO cross-read or returned success! err=%d sw=%02x%02x hex=%s",
                    g_cap.sim_resp[1].err, g_cap.sim_resp[1].sim_sw1,
                    g_cap.sim_resp[1].sim_sw2, g_cap.sim_resp[1].sim_io_hex);

        /* slot 1 (ABSENT) MUST NOT cross-read slot 0 on AIDL error (GET_SIM_MATCHED_FILE) */
        ReqDataInfo rm1 = make_req(1, 330, 462);
        ops_ext->cardOps->GetSimMatchedFileFromRilCache(&rm1, 0x6FAD);
        TEST_ASSERT(g_cap.WaitSimSerial(1, 462), "single-SIM empty slot 1 MatchedFile timed out");
        TEST_ASSERT(g_cap.sim_resp[1].sim_sw1 == 0 && g_cap.sim_resp[1].sim_sw2 == 0 &&
                    g_cap.sim_resp[1].sim_io_hex[0] == '\0',
                    "empty slot 1 MatchedFile cross-read! sw=%02x%02x hex=%s",
                    g_cap.sim_resp[1].sim_sw1, g_cap.sim_resp[1].sim_sw2, g_cap.sim_resp[1].sim_io_hex);

        /* Also test !sh.sim detached binder on empty slot 1 */
        srv.SetDetachSimBinders(true);
        usleep(40000);

        ReqDataInfo rd1 = make_req(1, 302, 463);
        ops->simOps->GetSimIO(&rd1, &io, sizeof(io));
        TEST_ASSERT(g_cap.WaitSimSerial(1, 463), "single-SIM !sh.sim empty slot 1 GetSimIO timed out");
        TEST_ASSERT(g_cap.sim_resp[1].err != HRIL_ERR_SUCCESS &&
                    g_cap.sim_resp[1].sim_sw1 == 0 && g_cap.sim_resp[1].sim_sw2 == 0 &&
                    g_cap.sim_resp[1].sim_io_hex[0] == '\0',
                    "!sh.sim empty slot 1 GetSimIO cross-read! err=%d sw=%02x%02x hex=%s",
                    g_cap.sim_resp[1].err, g_cap.sim_resp[1].sim_sw1,
                    g_cap.sim_resp[1].sim_sw2, g_cap.sim_resp[1].sim_io_hex);

        ReqDataInfo rdm1 = make_req(1, 330, 464);
        ops_ext->cardOps->GetSimMatchedFileFromRilCache(&rdm1, 0x6FAD);
        TEST_ASSERT(g_cap.WaitSimSerial(1, 464), "single-SIM !sh.sim empty slot 1 MatchedFile timed out");
        TEST_ASSERT(g_cap.sim_resp[1].sim_sw1 == 0 && g_cap.sim_resp[1].sim_sw2 == 0 &&
                    g_cap.sim_resp[1].sim_io_hex[0] == '\0',
                    "!sh.sim empty slot 1 MatchedFile cross-read! sw=%02x%02x hex=%s",
                    g_cap.sim_resp[1].sim_sw1, g_cap.sim_resp[1].sim_sw2, g_cap.sim_resp[1].sim_io_hex);

        pthread_mutex_lock(&srv.fb_tr.mu);
        int s0_calls = srv.fb_tr.sim_io_calls[0];
        int s1_calls = srv.fb_tr.sim_io_calls[1];
        pthread_mutex_unlock(&srv.fb_tr.mu);
        TEST_ASSERT(s0_calls == 1 && s1_calls == 0,
                    "empty slot 1 invoked fb.sim_io! s0=%d s1=%d", s0_calls, s1_calls);

        srv.SetDetachSimBinders(false);
        usleep(40000);
    }

    /* ======================================================================
     * Suite 4B: Physical Dual-SIM Both-Slots-Ready Symmetric sim_io Parity
     * ====================================================================== */
    printf("[4B/6] Testing physical Dual-SIM (slot0=READY, slot1=READY) symmetric sim_io fallback parity...\n");
    srv.SetCachedSimState(0, kSimReady, true);
    srv.SetCachedSimState(1, kSimReady, true);

    /* 4B-1: AIDL iccIoForAppResponse GENERIC_FAILURE -> fb.sim_io recovery on BOTH slot 0 & slot 1 */
    pthread_mutex_lock(&srv.mu);
    srv.fail_aidl_sim_io = true;
    pthread_mutex_unlock(&srv.mu);
    for (int s = 0; s < 2; ++s) {
        HRilSimIO io{};
        io.command = 176;
        io.fileid = 0x6FAD;
        io.p3 = 4;
        io.path = const_cast<char *>("3F007FFF");
        ReqDataInfo r = make_req(s, 302, 500 + s);
        ops->simOps->GetSimIO(&r, &io, sizeof(io));
        TEST_ASSERT(g_cap.WaitSimSerial(s, 500 + s), "slot %d GetSimIO AIDL-err fallback timed out", s);
        TEST_ASSERT(g_cap.sim_resp[s].err == HRIL_ERR_SUCCESS &&
                    g_cap.sim_resp[s].sim_sw1 == 0x90 && g_cap.sim_resp[s].sim_sw2 == 0x00,
                    "slot %d GetSimIO AIDL-err fallback failed err=%d", s, g_cap.sim_resp[s].err);
        const char *want = (s == 0) ? "00000002" : "00000003";
        TEST_ASSERT(strcmp(g_cap.sim_resp[s].sim_io_hex, want) == 0,
                    "slot %d AIDL-err fallback hex='%s' != '%s'", s, g_cap.sim_resp[s].sim_io_hex, want);
    }

    /* 4B-2: !sh.sim -> DIJUN_RIL_OP_GET_SIM_MATCHED_FILE & DIJUN_RIL_OP_GET_SIM_IO on BOTH ready slots! */
    srv.SetDetachSimBinders(true);
    usleep(40000); /* allow RxEntry poll tick to apply detach cleanly under single writer thread */

    for (int s = 0; s < 2; ++s) {
        /* Test GetSimIO without sh.sim */
        HRilSimIO io{};
        io.command = 176;
        io.fileid = 0x2FE2;
        io.p3 = 10;
        io.path = const_cast<char *>("3F00");
        ReqDataInfo r_io = make_req(s, 302, 520 + s);
        ops->simOps->GetSimIO(&r_io, &io, sizeof(io));
        TEST_ASSERT(g_cap.WaitSimSerial(s, 520 + s), "slot %d !sh.sim GetSimIO timed out", s);
        const char *want_iccid_hex = (s == 0) ? "98001010000000001110" : "98001010000000002220";
        TEST_ASSERT(g_cap.sim_resp[s].err == HRIL_ERR_SUCCESS &&
                    strcmp(g_cap.sim_resp[s].sim_io_hex, want_iccid_hex) == 0,
                    "slot %d !sh.sim GetSimIO mismatch: err=%d hex=%s",
                    s, g_cap.sim_resp[s].err, g_cap.sim_resp[s].sim_io_hex);

        /* Test GetSimMatchedFileFromRilCache without sh.sim */
        ReqDataInfo r_mf = make_req(s, 330, 540 + s);
        ops_ext->cardOps->GetSimMatchedFileFromRilCache(&r_mf, 0x6FAD);
        TEST_ASSERT(g_cap.WaitSimSerial(s, 540 + s), "slot %d !sh.sim MatchedFile timed out", s);
        const char *want_ad = (s == 0) ? "00000002" : "00000003";
        TEST_ASSERT(g_cap.sim_resp[s].err == HRIL_ERR_SUCCESS &&
                    g_cap.sim_resp[s].sim_sw1 == 0x90 && g_cap.sim_resp[s].sim_sw2 == 0x00 &&
                    strcmp(g_cap.sim_resp[s].sim_io_hex, want_ad) == 0,
                    "slot %d !sh.sim MatchedFile mismatch: err=%d sw=%02x%02x hex=%s",
                    s, g_cap.sim_resp[s].err, g_cap.sim_resp[s].sim_sw1,
                    g_cap.sim_resp[s].sim_sw2, g_cap.sim_resp[s].sim_io_hex);
    }

    /* ======================================================================
     * Suite 4C: Real PTY Wire-Level AtChannelEngine::ExecSimIo + AT+ESUO
     *   Verifies atomic AT+ESUO=5 -> AT+CRSM -> AT+ESUO=4 on dual-SIM modem
     *   AND fail-closed zero-AT+CRSM abort when AT+ESUO=5 returns ERROR.
     * ====================================================================== */
    printf("[4C/6] Testing real PTY AtChannelEngine::ExecSimIo AT+ESUO slot switching & fail-closed...\n");
    {
        MockPtyModem modem;
        TEST_ASSERT(modem.Start(), "MockPtyModem Start failed");
        BridgeHub pty_hub{};
        AtChannelEngine at_eng(&pty_hub);
        at_eng.SetSkipImsAtInit(true);
        TEST_ASSERT(at_eng.TryOpen(modem.slave_path), "AtChannelEngine TryOpen(PTY) failed");

        struct dijun_ril_sim_io_req io {};
        io.command = 176;
        io.file_id = 0x6FAD;
        io.p3 = 4;
        copy_str(io.path, sizeof(io.path), "3F007FFF");

        int32_t sw1 = 0, sw2 = 0;
        char hex[64]{};
        TEST_ASSERT(at_eng.ExecSimIo(0, io, &sw1, &sw2, hex, sizeof(hex)) &&
                    sw1 == 0x90 && sw2 == 0x00 && strcmp(hex, "00000002") == 0,
                    "PTY slot 0 ExecSimIo mismatch: sw=%02x%02x hex=%s", sw1, sw2, hex);
        TEST_ASSERT(at_eng.ExecSimIo(1, io, &sw1, &sw2, hex, sizeof(hex)) &&
                    sw1 == 0x90 && sw2 == 0x00 && strcmp(hex, "00000003") == 0,
                    "PTY slot 1 ExecSimIo mismatch: sw=%02x%02x hex=%s", sw1, sw2, hex);

        pthread_mutex_lock(&modem.mu);
        bool esuo_ok = (modem.esuo5_count == 1 && modem.esuo4_count == 1 && modem.active_esuo == 4 &&
                        modem.crsm_count[0] == 1 && modem.crsm_count[1] == 1);
        pthread_mutex_unlock(&modem.mu);
        TEST_ASSERT(esuo_ok, "PTY AT+ESUO switch/restore counts mismatch");

        /* Concurrent 2-thread PTY ExecSimIo stress (TSan serialization check) */
        PtySimIoWorkerArg pa0{&at_eng, 0, 10, 0};
        PtySimIoWorkerArg pa1{&at_eng, 1, 10, 0};
        pthread_t pth0{}, pth1{};
        TEST_ASSERT(pthread_create(&pth0, nullptr, pty_sim_io_worker, &pa0) == 0, "pty th0 create failed");
        TEST_ASSERT(pthread_create(&pth1, nullptr, pty_sim_io_worker, &pa1) == 0, "pty th1 create failed");
        pthread_join(pth0, nullptr);
        pthread_join(pth1, nullptr);
        TEST_ASSERT(pa0.failures == 0 && pa1.failures == 0,
                    "PTY concurrent AT+ESUO stress failures: s0=%d s1=%d", pa0.failures, pa1.failures);

        /* Fail-closed: when modem rejects AT+ESUO=5, ExecSimIo(1) MUST abort with ZERO AT+CRSM sent */
        pthread_mutex_lock(&modem.mu);
        modem.reject_esuo5 = true;
        int crsm0_before = modem.crsm_count[0];
        int crsm1_before = modem.crsm_count[1];
        pthread_mutex_unlock(&modem.mu);

        sw1 = 0; sw2 = 0; hex[0] = '\0';
        TEST_ASSERT(!at_eng.ExecSimIo(1, io, &sw1, &sw2, hex, sizeof(hex)),
                    "PTY slot 1 ExecSimIo must fail-closed when AT+ESUO=5 fails");
        TEST_ASSERT(sw1 == 0 && sw2 == 0 && hex[0] == '\0',
                    "PTY slot 1 fail-closed returned non-empty data: sw=%02x%02x hex=%s", sw1, sw2, hex);
        pthread_mutex_lock(&modem.mu);
        bool zero_crsm = (modem.crsm_count[0] == crsm0_before && modem.crsm_count[1] == crsm1_before);
        pthread_mutex_unlock(&modem.mu);
        TEST_ASSERT(zero_crsm, "PTY slot 1 fail-closed still sent AT+CRSM and cross-read slot 0!");

        /* slot 0 still works when AT+ESUO=5 is unsupported */
        TEST_ASSERT(at_eng.ExecSimIo(0, io, &sw1, &sw2, hex, sizeof(hex)) &&
                    sw1 == 0x90 && sw2 == 0x00 && strcmp(hex, "00000002") == 0,
                    "PTY slot 0 broke after AT+ESUO=5 failure");

        at_eng.Close();
        modem.Stop();
    }

    /* ======================================================================
     * Suite 5: Multi-Threaded Concurrent Dual-SIM CBS + sim_io Stress (TSan)
     * ====================================================================== */
    printf("[5/6] Running multi-threaded Dual-SIM CBS + sim_io stress (2 slots x 30 iters)...\n");
    pthread_mutex_lock(&g_cap.mu);
    int cb_before[2] = {g_cap.cb_noti_cnt[0], g_cap.cb_noti_cnt[1]};
    pthread_mutex_unlock(&g_cap.mu);
    StressThreadArg a0{ops, &srv, 0, 10000, 30, 0};
    StressThreadArg a1{ops, &srv, 1, 20000, 30, 0};
    pthread_t th0{}, th1{};
    TEST_ASSERT(pthread_create(&th0, nullptr, stress_slot_worker, &a0) == 0, "pthread_create th0 failed");
    TEST_ASSERT(pthread_create(&th1, nullptr, stress_slot_worker, &a1) == 0, "pthread_create th1 failed");
    pthread_join(th0, nullptr);
    pthread_join(th1, nullptr);
    TEST_ASSERT(a0.failures == 0 && a1.failures == 0,
                "concurrent stress failures: slot0=%d slot1=%d", a0.failures, a1.failures);
    TEST_ASSERT(g_cap.WaitCbCount(0, cb_before[0] + 30) && g_cap.WaitCbCount(1, cb_before[1] + 30),
                "concurrent CBS notifications dropped");

    /* Restore sh.sim cleanly inside Stop() before shutdown */
    srv.SetDetachSimBinders(false);

    DijunRilVendorShutdown();
    srv.Stop();

    /* Bonus: MockSimEngine CBS roundtrip + DIJUN_RIL_EVT_CB_REPORT debug trigger */
    W46BridgeServer mock_srv;
    TEST_ASSERT(mock_srv.Start(tmp_dir, true), "Mock bridge start failed");
    setenv("DIJUN_RIL_SOCKET", mock_srv.sock_path, 1);
    const HRilOps *mops = RilInitOps(&rep);
    TEST_ASSERT(mops != nullptr, "Mock RilInitOps failed");
    for (int w = 0; w < 50 && !mock_srv.HasClient(); ++w) usleep(10000);
    TEST_ASSERT(mock_srv.HasClient(), "Mock vendor client did not connect");

    int mock_cb_before = g_cap.cb_noti_cnt[1];
    HRilCBConfigInfo mcfg{4370, 4399, 0, 255, 1, {0, 0, 0}};
    ReqDataInfo mr1 = make_req(1, HREQ_SMS_SET_CB_CONFIG, 9001);
    mops->smsOps->SetCBConfig(&mr1, &mcfg, sizeof(mcfg));
    TEST_ASSERT(g_cap.WaitSmsSerial(1, 9001) && g_cap.sms_resp[1].err == HRIL_ERR_SUCCESS, "Mock SetCBConfig failed");
    ReqDataInfo mr2 = make_req(1, HREQ_SMS_GET_CB_CONFIG, 9002);
    mops->smsOps->GetCBConfig(&mr2);
    TEST_ASSERT(g_cap.WaitSmsSerial(1, 9002) && g_cap.sms_resp[1].len == sizeof(HRilCBConfigInfo), "Mock GetCBConfig failed");
    TEST_ASSERT(DijunRilDebugTriggerUnsol(1, DIJUN_RIL_EVT_CB_REPORT, "") == 0, "Mock trigger CBS failed");
    TEST_ASSERT(g_cap.WaitCbCount(1, mock_cb_before + 1), "Mock CBS report not received");
    TEST_ASSERT(g_cap.last_cb[1].valid_abi && g_cap.last_cb[1].mid == 4370, "Mock CBS report mismatch");

    DijunRilVendorShutdown();
    mock_srv.Stop();
    remove_tree_safe(tmp_dir);

    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_start;
    printf("PASS: W46 CBS + Dual-SIM sim_io parity suite complete! (fd_start=%d fd_end=%d fd_delta=%d)\n",
           fd_start, fd_end, fd_delta);
    TEST_ASSERT(fd_delta == 0, "FD leak detected: fd_delta=%d", fd_delta);
    return 0;
}
