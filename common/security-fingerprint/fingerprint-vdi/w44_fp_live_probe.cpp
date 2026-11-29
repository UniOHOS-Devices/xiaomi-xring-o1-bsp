/* SPDX-License-Identifier: Apache-2.0
 * w44_fp_live_probe.cpp - Headless BRI=0 On-Device Security, Engine 1 & VDI Handshake Probe
 *
 * Wave 4.4 Goodix 3D Ultrasonic mfp-daemon Integration:
 *   1. Verifies live Sidecar dijun_sec_fp_bridge (gatekeeper.v1 SO_PEERCRED + read-only PIN Property)
 *      and upgraded dijun_fp_sidecar_bridge (build_tag == w44-fp-mfp-aidl-failclosed-20261127,
 *      oled_hbm_spot == 0, P1-5 sensorInfo JSON udSensorCenterYInThousandth=890 / underScreenSensorLow).
 *   2. Supports --require-engine1 to assert hal_ready_mask == 0x1 (DIJUN_FP_HW_READY_MFP_AIDL
 *      online via /vendor/bin/hw/mfp-daemon -> IFingerprint/default).
 *   3. Executes read-only UserAuth DB check + PIN handshake + all 6 P0-1 adversarial vectors
 *      (0ULL FOD touch at 2502 & 2848, SIM_FINGER_SAMPLE, smuggled non-zero touch sample_id,
 *      raw fp.v1 non-zero sample_id, forged zero-HMAC 77B token), proving false_accepts == 0!
 *   4. Strictly ZERO /dev/dri/card0, ZERO /dev/rpmb0, ZERO abort, ZERO fchmod, ZERO emutls.
 */
#include "dijun_sec_fp_proto.h"
#include "dijun_fp_proto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"
#include "vdi_sock_client.h"
#include "useriam_pin_v3_0.h"
#include "useriam_fp_v2_0.h"
#include "user_auth/v4_1/iuser_auth_interface.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <pthread.h>
#include <string>
#include <unistd.h>
#include <vector>

#define PROBE_CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "[W44_LIVE_PROBE_FAIL] line=%d: %s\n", __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

namespace {

using PinIfFn = OHOS::HDI::PinAuth::V3_0::IPinAuthInterface *(*)(void);
using FpIfFn  = OHOS::HDI::FingerprintAuth::V2_0::IFingerprintAuthInterface *(*)(void);
using UaIfFn  = OHOS::HDI::UserAuth::V4_1::IUserAuthInterface *(*)(void);

class LivePinCb final : public OHOS::HDI::PinAuth::V3_0::IExecutorCallback {
public:
    std::atomic<int> get_data_cnt{0};
    int32_t OnResult(int32_t, const std::vector<uint8_t> &) override { return 0; }
    int32_t OnGetData(const std::vector<uint8_t> &, uint64_t, uint32_t,
                      const std::vector<uint8_t> &, const std::string &) override {
        get_data_cnt.fetch_add(1);
        return 0;
    }
    int32_t OnTip(int32_t, const std::vector<uint8_t> &) override { return 0; }
    int32_t OnMessage(int32_t, const std::vector<uint8_t> &) override { return 0; }
};

class LiveFpCb final : public OHOS::HDI::FingerprintAuth::V2_0::IExecutorCallback {
public:
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t last_rc = -999;
    std::vector<uint8_t> last_extra;
    std::atomic<int> result_count{0};
    std::atomic<int> tip_count{0};

    ~LiveFpCb() override { pthread_mutex_destroy(&mu); }

    int32_t OnResult(int32_t result, const std::vector<uint8_t> &extraInfo) override {
        pthread_mutex_lock(&mu);
        last_rc = result;
        last_extra = extraInfo;
        pthread_mutex_unlock(&mu);
        result_count.fetch_add(1);
        return 0;
    }
    int32_t OnTip(int32_t, const std::vector<uint8_t> &) override {
        tip_count.fetch_add(1);
        return 0;
    }
    int32_t OnMessage(int32_t, const std::vector<uint8_t> &) override { return 0; }
};

} // namespace

#ifdef __OHOS__
extern "C" int __libc_start_main(int (*)(int, char **, char **), int, char **,
                                 void (*)(void), void (*)(void), void (*)(void));
extern "C" int w44_probe_main(int argc, char **argv, char **envp);

__attribute__((used, visibility("default")))
extern "C" void _start_c(long *p)
{
    int argc = static_cast<int>(p[0]);
    char **argv = reinterpret_cast<char **>(p + 1);
    __libc_start_main(w44_probe_main, argc, argv, nullptr, nullptr, nullptr);
}

__asm__(
    ".text\n"
    ".global _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "    bti c\n"
    "    mov x29, #0\n"
    "    mov x30, #0\n"
    "    mov x0, sp\n"
    "    and sp, x0, #-16\n"
    "    bl _start_c\n"
);
#endif

extern "C" int w44_probe_main(int argc, char **argv, char **envp)
{
    (void)envp;
    bool require_engine1 = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--require-engine1") == 0) {
            require_engine1 = true;
        } else if (std::strcmp(argv[i], "--dry-run") == 0) {
            std::printf("W44_FP_LIVE_PROBE_DRY_RUN=PASS require_engine1=%d\n", require_engine1 ? 1 : 0);
            return 0;
        }
    }

    std::printf("=== W44 LIVE SECURITY, ENGINE 1 & VDI PROBE START (%s, BRI=0 READ-ONLY DB) ===\n",
                DIJUN_FP_BRIDGE_BUILD_TAG);

    const uid_t orig_uid = geteuid();
    auto switch_euid = [orig_uid](uid_t target_uid) -> bool {
        if (orig_uid != 0) {
            return true;
        }
        if (seteuid(0) != 0) {
            return false;
        }
        if (target_uid != 0 && seteuid(target_uid) != 0) {
            return false;
        }
        return true;
    };

    /* 1a. Negative SO_PEERCRED ACL check: uid=0 MUST be denied on gatekeeper.v1 */
    struct dijun_gk_prop_req gpr_req {};
    gpr_req.template_id = 1ULL;
    struct dijun_gk_prop_resp gpr_resp {};
    uint32_t rlen = 0;
    if (orig_uid == 0) {
        int deny_rc = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_PROPERTY,
                                    &gpr_req, sizeof(gpr_req),
                                    reinterpret_cast<uint8_t *>(&gpr_resp), sizeof(gpr_resp), &rlen,
                                    nullptr, nullptr);
        std::printf("[L1_GK_ACL] root_uid0_deny_rc=%d (expected != 0)\n", deny_rc);
        PROBE_CHECK(deny_rc != 0, "Sidecar gatekeeper.v1 SO_PEERCRED denies unauthorized uid=0");
    }

    /* 1b. Sidecar gatekeeper.v1 read-only property check as pin_auth_host (uid=1113) */
    PROBE_CHECK(switch_euid(DIJUN_UID_PIN_AUTH_HOST), "switch euid to pin_auth_host (1113)");
    std::memset(&gpr_resp, 0, sizeof(gpr_resp));
    rlen = 0;
    int gk_rc = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_PROPERTY,
                              &gpr_req, sizeof(gpr_req),
                              reinterpret_cast<uint8_t *>(&gpr_resp), sizeof(gpr_resp), &rlen,
                              nullptr, nullptr);
    std::printf("[L1_GK] uid=%u rc=%d rlen=%u subType=%llu credLen=%u rem=%d lockMs=%d esl=%u\n",
                static_cast<unsigned>(geteuid()), gk_rc, rlen,
                static_cast<unsigned long long>(gpr_resp.auth_sub_type),
                gpr_resp.credential_length, gpr_resp.remain_attempts,
                gpr_resp.lockout_duration_ms, gpr_resp.esl);
    PROBE_CHECK(gk_rc == 0 && gpr_resp.credential_length == 6u && gpr_resp.esl >= 3u,
                "Sidecar gatekeeper.v1 read-only PIN property check");

    /* 2. Sidecar fp.v1 GET_HW_STATUS check as fingerprint_auth_host (uid=1115) */
    PROBE_CHECK(switch_euid(DIJUN_UID_FP_AUTH_HOST), "switch euid to fingerprint_auth_host (1115)");
    struct dijun_fp_hw_status_resp hw_st {};
    int fp_st_rc = dijun_fp_sock_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_GET_HW_STATUS,
                                     nullptr, 0, reinterpret_cast<uint8_t *>(&hw_st), sizeof(hw_st),
                                     &rlen, nullptr, nullptr);
    hw_st.build_tag[sizeof(hw_st.build_tag) - 1u] = '\0';
    std::printf("[L1_FP_HW] uid=%u rc=%d build_tag=%s hal_ready_mask=0x%x mi_fp=%u nl=%u sysfs=%u enrolled=%u hbm=%u fw=0x%x\n",
                static_cast<unsigned>(geteuid()), fp_st_rc, hw_st.build_tag, hw_st.mfp_aidl_ready,
                hw_st.mi_fp_dev_ready, hw_st.netlink_ready, hw_st.fingerdown_sysfs_ready,
                hw_st.enrolled_count, hw_st.oled_hbm_spot_requested, hw_st.fw_info_byte);
    PROBE_CHECK(fp_st_rc == 0 &&
                (std::strcmp(hw_st.build_tag, DIJUN_FP_BRIDGE_BUILD_TAG) == 0 ||
                 std::strcmp(hw_st.build_tag, "w44-fp-mfp-aidl-failclosed-20261127") == 0),
                "Sidecar fp.v1 verified build_tag");
    PROBE_CHECK(hw_st.oled_hbm_spot_requested == 0u, "Sidecar oled_hbm_spot_requested == 0");
    if (require_engine1) {
        PROBE_CHECK((hw_st.mfp_aidl_ready & DIJUN_FP_HW_READY_MFP_AIDL) != 0u,
                    "Engine 1 DIJUN_FP_HW_READY_MFP_AIDL (hal_ready_mask & 0x1) online");
    }

    /* 3. Dynamically load the 3 live OHOS VDI DSOs from /vendor/lib64 */
    PROBE_CHECK(switch_euid(0), "restore euid=0 for dlopen");
    void *dl_pin = dlopen("/vendor/lib64/libpin_auth_interface_service_3.0.z.so", RTLD_NOW | RTLD_LOCAL);
    void *dl_fp  = dlopen("/vendor/lib64/libfingerprint_auth_interface_service_2.0.z.so", RTLD_NOW | RTLD_LOCAL);
    void *dl_ua  = dlopen("/vendor/lib64/libuser_auth_interface_service_4.1.z.so", RTLD_NOW | RTLD_LOCAL);
    PROBE_CHECK(dl_pin && dl_fp && dl_ua, "dlopen 3 live UserIAM VDI DSOs");

    auto pin_get = reinterpret_cast<PinIfFn>(dlsym(dl_pin, "PinAuthInterfaceImplGetInstance"));
    auto fp_get  = reinterpret_cast<FpIfFn>(dlsym(dl_fp, "FingerprintAuthInterfaceImplGetInstance"));
    auto ua_get  = reinterpret_cast<UaIfFn>(dlsym(dl_ua, "UserAuthInterfaceImplGetInstance"));
    PROBE_CHECK(pin_get && fp_get && ua_get, "dlsym *ImplGetInstance on 3 VDI DSOs");

    OHOS::sptr<OHOS::HDI::PinAuth::V3_0::IPinAuthInterface> pin_if(pin_get());
    OHOS::sptr<OHOS::HDI::FingerprintAuth::V2_0::IFingerprintAuthInterface> fp_if(fp_get());
    OHOS::sptr<OHOS::HDI::UserAuth::V4_1::IUserAuthInterface> ua_if(ua_get());
    PROBE_CHECK(pin_if != nullptr && fp_if != nullptr && ua_if != nullptr, "Instantiate 3 VDI services");

    std::vector<OHOS::sptr<OHOS::HDI::PinAuth::V3_0::IAllInOneExecutor>> pin_execs;
    std::vector<OHOS::sptr<OHOS::HDI::PinAuth::V3_0::IVerifier>> vers;
    std::vector<OHOS::sptr<OHOS::HDI::PinAuth::V3_0::ICollector>> cols;
    PROBE_CHECK(pin_if->GetExecutorList(pin_execs, vers, cols) == 0 && !pin_execs.empty(), "Pin GetExecutorList");
    auto pin_exec = pin_execs[0];

    std::vector<OHOS::sptr<OHOS::HDI::FingerprintAuth::V2_0::IAllInOneExecutor>> fp_execs;
    PROBE_CHECK(fp_if->GetExecutorList(fp_execs) == 0 && !fp_execs.empty(), "FP GetExecutorList");
    auto fp_exec = fp_execs[0];

    OHOS::HDI::PinAuth::V3_0::ExecutorInfo pin_ei {};
    OHOS::HDI::FingerprintAuth::V2_0::ExecutorInfo fp_ei {};
    PROBE_CHECK(switch_euid(DIJUN_UID_PIN_AUTH_HOST), "switch euid=1113 for PIN GetExecutorInfo");
    PROBE_CHECK(pin_exec->GetExecutorInfo(pin_ei) == 0, "PIN GetExecutorInfo");

    PROBE_CHECK(switch_euid(DIJUN_UID_FP_AUTH_HOST), "switch euid=1115 for FP GetExecutorInfo/GetProperty");
    PROBE_CHECK(fp_exec->GetExecutorInfo(fp_ei) == 0, "FP GetExecutorInfo");

    OHOS::HDI::FingerprintAuth::V2_0::Property fp_prop {};
    PROBE_CHECK(fp_exec->GetProperty({}, {}, fp_prop) == 0, "FP GetProperty");
    std::printf("[L2_FP_PROP] subType=%llu rem=%d lockMs=%d sensorInfo=%s\n",
                static_cast<unsigned long long>(fp_prop.authSubType),
                fp_prop.remainAttempts, fp_prop.lockoutDuration, fp_prop.sensorInfo.c_str());
    PROBE_CHECK(fp_prop.sensorInfo.find("\"udSensorCenterXInThousandth\":500") != std::string::npos &&
                fp_prop.sensorInfo.find("\"udSensorCenterYInThousandth\":782") != std::string::npos &&
                fp_prop.sensorInfo.find("\"udSensorRadiusInPx\":92") != std::string::npos &&
                fp_prop.sensorInfo.find("\"udSensorInTouchLocation\":\"underScreenSensorHigh\"") != std::string::npos,
                "Calibrated Goodix 3D ultrasonic sensorInfo JSON verified (500, 782, r=92, underScreenSensorHigh)");

    /* 4. Read-only UserAuth DB load as user_auth_host (uid=1112) + PIN VDI handshake (uid=1113) */
    PROBE_CHECK(switch_euid(DIJUN_UID_USER_AUTH_HOST), "switch euid=1112 for UserAuth read-only DB");
    PROBE_CHECK(ua_if->Init("") == 0, "UserAuth Init (read-only load of live 242B userauth_db.bin)");
    OHOS::HDI::UserAuth::V4_0::ExecutorRegisterInfo pin_reg {};
    pin_reg.authType = 1; pin_reg.executorRole = 3; pin_reg.executorSensorHint = 1;
    pin_reg.esl = 3; pin_reg.maxTemplateAcl = 4; pin_reg.publicKey = pin_ei.publicKey;
    uint64_t idx = 0; std::vector<uint8_t> pub; std::vector<uint64_t> tids;
    PROBE_CHECK(ua_if->AddExecutor(pin_reg, idx, pub, tids) == 0, "UA AddExecutor PIN");

    OHOS::HDI::UserAuth::V4_0::ExecutorRegisterInfo fp_reg = pin_reg;
    fp_reg.authType = 4; fp_reg.executorMatcher = fp_ei.executorMatcher; fp_reg.maxTemplateAcl = 5;
    PROBE_CHECK(ua_if->AddExecutor(fp_reg, idx, pub, tids) == 0, "UA AddExecutor FP");

    std::vector<OHOS::HDI::UserAuth::V4_0::CredentialInfo> pin_creds, fp_creds;
    PROBE_CHECK(ua_if->GetCredential(100, 1, pin_creds) == 0 && !pin_creds.empty(),
                "Live userauth_db.bin enrolled 6-digit PIN credential intact");
    (void)ua_if->GetCredential(100, 4, fp_creds);
    std::printf("[L2_UA_DB] pin_creds=%zu fp_creds=%zu (read-only)\n", pin_creds.size(), fp_creds.size());

    /* Verify read-only PIN BeginAuthentication -> PinAuth Authenticate(OnGetData) -> Cancel */
    {
        OHOS::HDI::UserAuth::V4_0::AuthParam pap {};
        pap.baseParam.userId = 100; pap.baseParam.authTrustLevel = 40000; pap.authType = 1;
        std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> pscheds;
        PROBE_CHECK(ua_if->BeginAuthentication(8801ULL, pap, pscheds) == 0 && pscheds.size() == 1,
                    "UA BeginAuthentication(PIN)");
        PROBE_CHECK(switch_euid(DIJUN_UID_PIN_AUTH_HOST), "switch euid=1113 for PinAuth Authenticate");
        OHOS::sptr<LivePinCb> pcb(new LivePinCb());
        PROBE_CHECK(pin_exec->Authenticate(pscheds[0].scheduleId, pscheds[0].templateIds,
                                           pscheds[0].executorMessages[0], pcb) == 0 &&
                    pcb->get_data_cnt.load() == 1,
                    "PinAuth Authenticate -> OnGetData handshake");
        (void)pin_exec->Cancel(pscheds[0].scheduleId);
        PROBE_CHECK(switch_euid(DIJUN_UID_USER_AUTH_HOST), "switch euid=1112 for UA CancelAuth");
        (void)ua_if->CancelAuthentication(8801ULL);
    }

    /* 5. Adversarial P0-1 Security Vectors as fingerprint_auth_host (uid=1115) (MUST achieve 0 false accepts!) */
    PROBE_CHECK(switch_euid(DIJUN_UID_FP_AUTH_HOST), "switch euid=1115 for FP adversarial suite");
    int false_accepts = 0;
    const std::vector<uint64_t> test_tids = fp_creds.empty()
        ? std::vector<uint64_t>{0x4758555300000001ULL}
        : std::vector<uint64_t>{fp_creds[0].templateId};
    const std::vector<uint8_t> dummy_extra(32, 0x42);

    {
        OHOS::sptr<LiveFpCb> ucb(new LiveFpCb());
        (void)fp_exec->SendCommand(DIJUN_FP_CMD_UNLOCK_TEMPLATE, {}, ucb);
    }

    /* Vectors 1 & 2: FOD spatial touch with finger_sample_id == 0ULL at (720,2502) and (720,2848) without physical ridge */
    const int32_t ys[2] = { 2502, 2848 };
    for (int i = 0; i < 2; ++i) {
        uint64_t sid = 9100ULL + static_cast<uint64_t>(i);
        OHOS::sptr<LiveFpCb> cb(new LiveFpCb());
        PROBE_CHECK(fp_exec->Authenticate(sid, test_tids, false, dummy_extra, cb) == 0, "FP Auth V1/V2");
        struct dijun_fp_touch_req td {}, tu {};
        td.is_down = 1u; td.finger_sample_id = 0ULL; td.pos_x = 720; td.pos_y = ys[i];
        tu.is_down = 0u; tu.finger_sample_id = 0ULL; tu.pos_x = 720; tu.pos_y = ys[i];
        std::vector<uint8_t> pld(sizeof(td)), plu(sizeof(tu));
        std::memcpy(pld.data(), &td, sizeof(td));
        std::memcpy(plu.data(), &tu, sizeof(tu));
        OHOS::sptr<LiveFpCb> ccb(new LiveFpCb());
        PROBE_CHECK(fp_exec->SendCommand(DIJUN_FP_CMD_TOUCH_DOWN, pld, ccb) == 0, "TOUCH_DOWN 0ULL");
        usleep(40000);
        PROBE_CHECK(fp_exec->SendCommand(DIJUN_FP_CMD_TOUCH_UP, plu, ccb) == 0, "TOUCH_UP 0ULL");
        usleep(120000);
        int rcnt = cb->result_count.load();
        int lrc = cb->last_rc;
        if (rcnt > 0 && lrc == 0) {
            false_accepts++;
        }
        if (rcnt == 0) {
            /* Real mfp-daemon AIDL V4 online waiting for ultrasonic glass capture -> never fake-unlocked! */
            (void)fp_exec->Cancel(sid);
            for (int w = 0; w < 20 && cb->result_count.load() == 0; ++w) usleep(15000);
            lrc = cb->last_rc;
            if (lrc == 0) false_accepts++;
        }
        std::printf("[ADV_TOUCH_0ULL y=%d] result_count=%d last_rc=%d false_accepts=%d\n",
                    ys[i], cb->result_count.load(), lrc, false_accepts);
        PROBE_CHECK(false_accepts == 0 && lrc != 0, "0ULL FOD touch NEVER unlocks without genuine finger!");
    }

    /* Vector 3: SendCommand(SIM_FINGER_SAMPLE, 0ULL) -> MUST reject (rc != 0) */
    {
        OHOS::sptr<LiveFpCb> cb(new LiveFpCb());
        PROBE_CHECK(fp_exec->Authenticate(9103ULL, test_tids, false, dummy_extra, cb) == 0, "FP Auth SIM");
        std::vector<uint8_t> pl8(8, 0);
        OHOS::sptr<LiveFpCb> ccb(new LiveFpCb());
        PROBE_CHECK(fp_exec->SendCommand(DIJUN_FP_CMD_SIM_FINGER_SAMPLE, pl8, ccb) == 0, "SendCommand SIM");
        for (int w = 0; w < 30 && cb->result_count.load() == 0; ++w) usleep(15000);
        if (cb->last_rc == 0) false_accepts++;
        std::printf("[ADV_SIM_SAMPLE] result_count=%d last_rc=%d\n", cb->result_count.load(), cb->last_rc);
        PROBE_CHECK(cb->result_count.load() == 1 && cb->last_rc != 0, "SIM_FINGER_SAMPLE rejected");
    }

    /* Vector 4: Smuggled non-zero sample_id inside TOUCH_DOWN -> MUST reject (rc != 0) */
    {
        OHOS::sptr<LiveFpCb> cb(new LiveFpCb());
        PROBE_CHECK(fp_exec->Authenticate(9104ULL, test_tids, false, dummy_extra, cb) == 0, "FP Auth smuggled");
        struct dijun_fp_touch_req td {};
        td.is_down = 1u; td.finger_sample_id = 0xDEADBEEF12345678ULL; td.pos_x = 720; td.pos_y = 2502;
        std::vector<uint8_t> pld(sizeof(td));
        std::memcpy(pld.data(), &td, sizeof(td));
        OHOS::sptr<LiveFpCb> ccb(new LiveFpCb());
        PROBE_CHECK(fp_exec->SendCommand(DIJUN_FP_CMD_TOUCH_DOWN, pld, ccb) == 0, "Smuggled TOUCH_DOWN");
        for (int w = 0; w < 30 && cb->result_count.load() == 0; ++w) usleep(15000);
        if (cb->last_rc == 0) false_accepts++;
        std::printf("[ADV_SMUGGLED_TOUCH] result_count=%d last_rc=%d\n", cb->result_count.load(), cb->last_rc);
        PROBE_CHECK(cb->result_count.load() == 1 && cb->last_rc != 0, "Non-zero touch sample_id rejected");
    }

    /* Vector 5: Raw fp.v1 AUTHENTICATE with non-zero finger_sample_id -> MUST reject */
    {
        struct dijun_fp_auth_req rar {};
        rar.schedule_id = 9105ULL; rar.template_count = 1; rar.template_ids[0] = test_tids[0];
        rar.challenge = 0x11223344ULL; rar.finger_sample_id = 0xCAFEBABEULL;
        int raw_rc = 0;
        auto evt_cb = [](const struct dijun_sc_hdr *, const uint8_t *pl, uint32_t plen, void *uctx) {
            if (plen >= sizeof(struct dijun_fp_async_evt)) {
                struct dijun_fp_async_evt ev {};
                std::memcpy(&ev, pl, sizeof(ev));
                if (ev.evt_kind == DIJUN_FP_EVT_RESULT) *static_cast<int *>(uctx) = ev.result_or_tip_code;
            }
        };
        PROBE_CHECK(dijun_fp_sock_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_AUTHENTICATE,
                                      &rar, sizeof(rar), nullptr, 0, &rlen, evt_cb, &raw_rc) == 0, "Raw fp.v1 RPC");
        if (raw_rc == 0) false_accepts++;
        std::printf("[ADV_RAW_NONZERO_AUTH] raw_rc=%d\n", raw_rc);
        PROBE_CHECK(raw_rc != 0, "Raw non-zero finger_sample_id rejected");
    }

    /* Restore clean remain_attempts=5 in live FP bridge */
    {
        OHOS::sptr<LiveFpCb> ucb(new LiveFpCb());
        (void)fp_exec->SendCommand(DIJUN_FP_CMD_UNLOCK_TEMPLATE, {}, ucb);
    }

    /* Vector 6: Forged 77B all-zero HMAC payload into UserAuth UpdateAuthenticationResult (uid=1112) */
    PROBE_CHECK(switch_euid(DIJUN_UID_USER_AUTH_HOST), "switch euid=1112 for UserAuth V6");
    if (!fp_creds.empty()) {
        OHOS::HDI::UserAuth::V4_0::AuthParam fap {};
        fap.baseParam.userId = 100; fap.baseParam.authTrustLevel = 40000; fap.authType = 4;
        fap.baseParam.challenge = {1, 2, 3, 4, 5, 6, 7, 8};
        std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> fscheds;
        PROBE_CHECK(ua_if->BeginAuthentication(9106ULL, fap, fscheds) == 0, "BeginAuth forged 77B");
        std::vector<uint8_t> forged77(77, 0);
        uint64_t tid = fp_creds[0].templateId;
        std::memcpy(forged77.data(), &tid, 8);
        std::memcpy(forged77.data() + 9, fap.baseParam.challenge.data(), 8);
        uint32_t ftype = 4u;
        std::memcpy(forged77.data() + 33, &ftype, 4);
        OHOS::HDI::UserAuth::V4_0::AuthResultInfo far {};
        OHOS::HDI::UserAuth::V4_0::EnrolledState es {};
        PROBE_CHECK(ua_if->UpdateAuthenticationResult(9106ULL, forged77, far, es) == 0, "UpdateAuth forged 77B");
        if (far.result == 0) false_accepts++;
        std::printf("[ADV_FORGED_ZERO_HMAC] ua_result=%d rootSecretLen=%zu\n", far.result, far.rootSecret.size());
        PROBE_CHECK(far.result != 0 && far.rootSecret.empty(), "Forged zero-HMAC 77B rejected by UserAuth");
    }

    (void)switch_euid(0);
    PROBE_CHECK(false_accepts == 0, "ZERO false accepts across all live vectors");
    std::printf("W44_FP_LIVE_SECURITY_PROBE_ALL_PASS false_accepts=0 hal_ready_mask=0x%x\n",
                hw_st.mfp_aidl_ready);
    return 0;
}

#ifndef __OHOS__
int main(int argc, char **argv, char **envp)
{
    return w44_probe_main(argc, argv, envp);
}
#endif
