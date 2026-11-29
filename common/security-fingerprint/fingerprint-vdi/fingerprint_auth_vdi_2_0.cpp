/* SPDX-License-Identifier: Apache-2.0
 * fingerprint_auth_vdi_2_0.cpp - Wave 4.3 Pure OHOS musl VDI
 * Target: /vendor/lib64/libfingerprint_auth_interface_service_2.0.z.so
 *
 * Security-Hardened Biometric VDI (Wave 4.3 P0-1 + P1-5):
 *   - Defense-in-depth HardwareAuthToken gate: rejects any OnResult(0) whose
 *     template_id == 0, version != 0, hmac is all-zero, or hmac carries a failure tag.
 *   - Strips synthetic sample_id injection from extraInfo: Enroll/Authenticate/Identify
 *     always set finger_sample_id = 0ULL (real hardware session only).
 *   - Reports P1-5 uplifted sensorInfo JSON (udSensorCenterYInThousandth=890,
 *     udSensorInTouchLocation="underScreenSensorLow") lifting BouncerView keypad +127vp.
 *   - Strictly ZERO OLED HBM illumination spot, ZERO fchmod, ZERO abort, ZERO emutls.
 */
#include "useriam_fp_v2_0.h"
#include "dijun_fp_sock_client.h"
#include "dijun_fp_diag.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <errno.h>
#include <new>
#include <pthread.h>
#include <unistd.h>

namespace OHOS {
namespace HDI {
namespace FingerprintAuth {
namespace V2_0 {

namespace {

static constexpr const char *kFpDiagRole = "w49b-t3-fp-vdi-20261129";

struct FpEventDispatchCtx {
    sptr<IExecutorCallback> cb;
    sptr<ISaCommandCallback> sa_cb;
};

static bool isValidSuccessFpEvent(const struct dijun_fp_async_evt &ev)
{
    if (ev.result_or_tip_code != 0 || ev.template_id == 0ULL) {
        return false;
    }
    if (ev.auth_token.version != 0u) {
        return false;
    }
    if (std::memcmp(ev.auth_token.hmac, "DJFFW4", 6u) == 0) {
        return false;
    }
    uint8_t nonzero = 0u;
    for (size_t i = 0; i < sizeof(ev.auth_token.hmac); ++i) {
        nonzero |= ev.auth_token.hmac[i];
    }
    return nonzero != 0u;
}

static void appendFpAttrU32(std::vector<uint8_t> &out, uint32_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xffu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xffu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xffu));
}

static void appendFpAttrTlv(std::vector<uint8_t> &out, uint32_t key, const void *data, uint32_t len)
{
    appendFpAttrU32(out, key);
    appendFpAttrU32(out, len);
    const auto *p = static_cast<const uint8_t *>(data);
    out.insert(out.end(), p, p + len);
}

static std::vector<uint8_t> packFpResultAttributes(const struct dijun_fp_async_evt &ev, int32_t effRc)
{
    std::vector<uint8_t> out;
    out.reserve(160);
    uint32_t rcU32 = static_cast<uint32_t>(effRc);
    uint32_t remU32 = static_cast<uint32_t>(ev.remain_attempts < 0 ? 0 : ev.remain_attempts);
    uint32_t frzSec = ev.lockout_duration_ms > 0 ? static_cast<uint32_t>((ev.lockout_duration_ms + 999) / 1000) : 0u;
    appendFpAttrTlv(out, 100001u, &rcU32, 4u);

    uint8_t sig[sizeof(uint64_t) + sizeof(ev.auth_token)];
    std::memset(sig, 0, sizeof(sig));
    uint64_t tid = (effRc == 0) ? ev.template_id : 0ULL;
    std::memcpy(sig, &tid, sizeof(uint64_t));
    if (effRc == 0) {
        std::memcpy(sig + sizeof(uint64_t), &ev.auth_token, sizeof(ev.auth_token));
    } else {
        struct dijun_hw_auth_token failTok;
        std::memset(&failTok, 0, sizeof(failTok));
        failTok.version = 0xFEu;
        failTok.authenticator_id = 0ULL;
        failTok.authenticator_type = 0xFFFF0004u;
        failTok.challenge = (static_cast<uint64_t>(remU32) << 32) | static_cast<uint64_t>(rcU32);
        static constexpr uint8_t kFailTag[8] = {'D', 'J', 'F', 'F', 'W', '4', '3', '!'};
        std::memcpy(failTok.hmac, kFailTag, sizeof(kFailTag));
        std::memcpy(failTok.hmac + 8, &rcU32, 4u);
        std::memcpy(failTok.hmac + 12, &remU32, 4u);
        std::memcpy(failTok.hmac + 16, &frzSec, 4u);
        std::memcpy(sig + sizeof(uint64_t), &failTok, sizeof(failTok));
    }
    appendFpAttrTlv(out, 100004u, sig, static_cast<uint32_t>(sizeof(sig)));
    appendFpAttrTlv(out, 100008u, &tid, static_cast<uint32_t>(sizeof(uint64_t)));
    appendFpAttrTlv(out, 100009u, &remU32, 4u);
    appendFpAttrTlv(out, 100010u, &frzSec, 4u);
    return out;
}

static std::vector<uint8_t> packFpCommandAttributes(int32_t resultCode,
                                                    const void *extraPayload,
                                                    uint32_t extraLen)
{
    std::vector<uint8_t> out;
    out.reserve(64u + extraLen);
    uint32_t rcU32 = static_cast<uint32_t>(resultCode);
    uint32_t remU32 = 5u;
    uint32_t frzSec = 0u;
    appendFpAttrTlv(out, 100001u, &rcU32, 4u);
    appendFpAttrTlv(out, 100009u, &remU32, 4u);
    appendFpAttrTlv(out, 100010u, &frzSec, 4u);
    if (extraPayload != nullptr && extraLen > 0u) {
        appendFpAttrTlv(out, 100023u, extraPayload, extraLen);
    }
    return out;
}

static bool unpack_fp_async_evt(const uint8_t *payload, uint32_t payload_len, struct dijun_fp_async_evt &ev)
{
    if (payload == nullptr || payload_len < sizeof(struct dijun_fp_async_evt)) {
        return false;
    }
    std::memcpy(&ev, payload, sizeof(ev));
    return true;
}

static void dispatch_fp_evt(const struct dijun_sc_hdr *hdr,
                            const uint8_t *payload,
                            uint32_t payload_len,
                            void *user_ctx)
{
    (void)hdr;
    auto *ctx = static_cast<FpEventDispatchCtx *>(user_ctx);
    struct dijun_fp_async_evt ev;
    if (!ctx || !unpack_fp_async_evt(payload, payload_len, ev)) {
        return;
    }

    if (ev.evt_kind == DIJUN_FP_EVT_TIP) {
        if (ev.result_or_tip_code == DIJUN_FP_TIP_OHOS_SINGLE_PRESS_RESULT) {
            uint32_t authRes = ev.remaining_pct;
            if (authRes == DIJUN_FP_ACQ_RES_SUCCESS && ev.template_id == 0ULL) {
                authRes = DIJUN_FP_ACQ_RES_FAIL;
            }
            uint32_t uid = ev.remaining_samples ? ev.remaining_samples : 100u;
            int32_t remAtt = ev.remain_attempts < 0 ? 0 : ev.remain_attempts;
            int32_t lockMs = ev.lockout_duration_ms < 0 ? 0 : ev.lockout_duration_ms;
            char jbuf[160];
            int jlen = std::snprintf(
                jbuf, sizeof(jbuf),
                "{\"authResult\":%u,\"authRemainAttempts\":%d,\"lockoutDuration\":%d,\"userId\":%u}",
                authRes, remAtt, lockMs, uid);
            if (jlen < 0) {
                jlen = 0;
            } else if (static_cast<size_t>(jlen) >= sizeof(jbuf)) {
                jlen = static_cast<int>(sizeof(jbuf) - 1u);
            }
            dijun_fp_diag::Log(kFpDiagRole,
                               "OnTip10001 sched=%llu authResult=%u rem=%d lockMs=%d uid=%u hbm=%u",
                               static_cast<unsigned long long>(ev.schedule_id),
                               authRes, remAtt, lockMs, uid, ev.oled_hbm_spot);
            if (ctx->cb != nullptr) {
                std::vector<uint8_t> tipExtra(reinterpret_cast<const uint8_t *>(jbuf),
                                              reinterpret_cast<const uint8_t *>(jbuf) + jlen);
                ctx->cb->OnTip(DIJUN_FP_TIP_OHOS_SINGLE_PRESS_RESULT, tipExtra);
            }
            usleep(20000);
        } else if (ev.result_or_tip_code == DIJUN_FP_TIP_OHOS_FINGER_DOWN ||
                   ev.result_or_tip_code == DIJUN_FP_TIP_OHOS_FINGER_UP) {
            dijun_fp_diag::Log(kFpDiagRole, "OnTip sched=%llu code=%d hbm=%u",
                               static_cast<unsigned long long>(ev.schedule_id),
                               ev.result_or_tip_code, ev.oled_hbm_spot);
            if (ctx->cb != nullptr) {
                std::vector<uint8_t> emptyExtra;
                ctx->cb->OnTip(ev.result_or_tip_code, emptyExtra);
            }
        } else {
            uint32_t enrollPct = ev.remaining_pct <= 100u ? (100u - ev.remaining_pct) : 100u;
            uint32_t remSamples = ev.remaining_samples;
            char jbuf[96];
            int jlen = std::snprintf(jbuf, sizeof(jbuf),
                                     "{\"enrollPercentage\":%u,\"remainingSamples\":%u}",
                                     enrollPct, remSamples);
            if (jlen < 0) {
                jlen = 0;
            } else if (static_cast<size_t>(jlen) >= sizeof(jbuf)) {
                jlen = static_cast<int>(sizeof(jbuf) - 1u);
            }
            dijun_fp_diag::Log(kFpDiagRole, "OnTip sched=%llu code=%d enrollPct=%u remSamples=%u hbm=%u",
                               static_cast<unsigned long long>(ev.schedule_id),
                               ev.result_or_tip_code, enrollPct, remSamples, ev.oled_hbm_spot);
            if (ctx->cb != nullptr) {
                std::vector<uint8_t> tipExtra(reinterpret_cast<const uint8_t *>(jbuf),
                                              reinterpret_cast<const uint8_t *>(jbuf) + jlen);
                ctx->cb->OnTip(ev.result_or_tip_code, tipExtra);
            }
        }
    } else if (ev.evt_kind == DIJUN_FP_EVT_RESULT) {
        int32_t effRc = ev.result_or_tip_code;
        if (effRc == 0 && !isValidSuccessFpEvent(ev)) {
            effRc = 1;
            dijun_fp_diag::Log(kFpDiagRole, "SECURITY_BLOCK invalid OnResult(0) sched=%llu tid=%llu -> forced rc=1",
                               static_cast<unsigned long long>(ev.schedule_id),
                               static_cast<unsigned long long>(ev.template_id));
        }
        dijun_fp_diag::Log(kFpDiagRole, "OnResult sched=%llu rc=%d remain=%d lockMs=%d hbm=%u",
                           static_cast<unsigned long long>(ev.schedule_id),
                           effRc, ev.remain_attempts,
                           ev.lockout_duration_ms, ev.oled_hbm_spot);
        if (ctx->cb != nullptr) {
            ctx->cb->OnResult(effRc, packFpResultAttributes(ev, effRc));
        }
    } else if (ev.evt_kind == DIJUN_FP_EVT_LONG_PRESS) {
        uint32_t dur_ms = ev.remaining_pct;
        dijun_fp_diag::Log(kFpDiagRole, "long_press_wheel=1 sched=%llu durMs=%u tmpl=%llu hbm=%u",
                           static_cast<unsigned long long>(ev.schedule_id),
                           dur_ms, static_cast<unsigned long long>(ev.template_id),
                           ev.oled_hbm_spot);
        if (ctx->cb != nullptr) {
            char lpJson[128];
            int lplen = std::snprintf(lpJson, sizeof(lpJson),
                                      "{\"shortcutWheel\":1,\"pressDurationMs\":%u,\"templateId\":%llu}",
                                      dur_ms, static_cast<unsigned long long>(ev.template_id));
            if (lplen < 0) {
                lplen = 0;
            } else if (static_cast<size_t>(lplen) >= sizeof(lpJson)) {
                lplen = static_cast<int>(sizeof(lpJson) - 1u);
            }
            std::vector<uint8_t> lpExtra(reinterpret_cast<const uint8_t *>(lpJson),
                                         reinterpret_cast<const uint8_t *>(lpJson) + lplen);
            ctx->cb->OnTip(DIJUN_FP_TIP_LONG_PRESS_WHEEL, lpExtra);
        }
        if (ctx->sa_cb != nullptr) {
            SaCommand cmd;
            std::memset(&cmd, 0, sizeof(cmd));
            cmd.id = DIJUN_FP_SA_CMD_SHORTCUT_WHEEL;
            std::memcpy(cmd.param.raw, &dur_ms, sizeof(uint32_t));
            std::memcpy(cmd.param.raw + 4u, &ev.template_id, sizeof(uint64_t));
            std::vector<SaCommand> cmds;
            cmds.push_back(cmd);
            ctx->sa_cb->OnSaCommands(cmds);
        }
    }
}

static void parse_extra_challenge_inner(uint64_t scheduleId,
                                        const std::vector<uint8_t> &extraInfo,
                                        uint64_t *out_challenge,
                                        uint32_t *out_user_id)
{
    /* FP-BUG-05: Priority exact check for 32-byte HarmonyOS UserAuth BuildExecutorExtraInfo
     * ([0..8)=challenge, [8..16)=scheduleId, [16..20)=userId/callerSubInfo) so random challenge
     * bytes never collide with TLV tag numbers [100000..100300]. */
    if (extraInfo.size() == 32u && scheduleId != 0ULL) {
        uint64_t embedded_sched = 0ULL;
        std::memcpy(&embedded_sched, extraInfo.data() + 8u, 8u);
        if (embedded_sched == scheduleId) {
            if (out_challenge != nullptr) {
                std::memcpy(out_challenge, extraInfo.data(), 8u);
            }
            if (out_user_id != nullptr) {
                uint32_t uid = 0u;
                std::memcpy(&uid, extraInfo.data() + 16u, 4u);
                if (uid > 0u && uid <= 999999u) {
                    *out_user_id = uid;
                }
            }
            return;
        }
    }

    size_t off = 0;
    bool looksTlv = !extraInfo.empty();
    bool recognizedTlv = false;
    while (looksTlv && off + 8u <= extraInfo.size()) {
        uint32_t k = 0, l = 0;
        std::memcpy(&k, extraInfo.data() + off, 4u);
        std::memcpy(&l, extraInfo.data() + off + 4u, 4u);
        if (k < 100000u || k > 100300u || l > extraInfo.size() - off - 8u) {
            looksTlv = false;
            break;
        }
        const uint8_t *v = extraInfo.data() + off + 8u;
        if ((k == 100002u || k == 100020u) && l == 4u && out_user_id != nullptr) {
            uint32_t uid = 0u;
            std::memcpy(&uid, v, 4u);
            if (uid > 0u && uid <= 999999u) {
                *out_user_id = uid;
            }
            recognizedTlv = true;
        } else if ((k == 100006u || k == 100007u) && l == 8u && out_challenge != nullptr) {
            std::memcpy(out_challenge, v, 8u);
            recognizedTlv = true;
        } else if ((k == 100044u || k == 100023u || k == 100004u) && l >= 8u) {
            std::vector<uint8_t> inner(v, v + l);
            parse_extra_challenge_inner(scheduleId, inner, out_challenge, out_user_id);
            recognizedTlv = true;
        }
        off += 8u + l;
    }
    if (looksTlv && recognizedTlv && off == extraInfo.size()) {
        return;
    }
    if (extraInfo.size() == 32u) {
        if (out_challenge != nullptr) {
            std::memcpy(out_challenge, extraInfo.data(), 8u);
        }
        if (out_user_id != nullptr) {
            uint32_t uid = 0u;
            std::memcpy(&uid, extraInfo.data() + 16u, 4u);
            if (uid > 0u && uid <= 999999u) {
                *out_user_id = uid;
            }
        }
        return;
    }
    if (extraInfo.size() >= 8u && out_challenge != nullptr) {
        std::memcpy(out_challenge, extraInfo.data(), 8u);
    }
}

struct AsyncWaitArg {
    int fd;
    sptr<IExecutorCallback> cb;
    sptr<ISaCommandCallback> sa_cb;
    bool keep_open_after_result;
    std::atomic<bool> *stop_flag;
};

static void *fp_async_wait_thread(void *raw)
{
    auto *arg = static_cast<AsyncWaitArg *>(raw);
    FpEventDispatchCtx dctx{arg->cb, arg->sa_cb};
    uint8_t buf[1024];
    while (!arg->stop_flag->load(std::memory_order_acquire)) {
        struct dijun_sc_hdr hdr;
        std::memset(&hdr, 0, sizeof(hdr));
        int rc = dijun_fp_sock_recv(arg->fd, &hdr, buf, sizeof(buf), 200);
        if (rc == -ETIMEDOUT) {
            continue;
        }
        if (rc != 0) {
            break;
        }
        if (hdr.msg_type == DIJUN_MSG_ASYNC_EVT) {
            dispatch_fp_evt(&hdr, buf, hdr.payload_len, &dctx);
            struct dijun_fp_async_evt ev;
            if (unpack_fp_async_evt(buf, hdr.payload_len, ev)) {
                if (ev.evt_kind == DIJUN_FP_EVT_RESULT && !arg->keep_open_after_result) {
                    close(arg->fd);
                    delete arg;
                    return nullptr;
                }
            }
        }
    }
    /* Drain any queued async events (e.g., Cancel OnResult(2)) before closing socket */
    for (int drain = 0; drain < 4; ++drain) {
        struct dijun_sc_hdr hdr;
        std::memset(&hdr, 0, sizeof(hdr));
        if (dijun_fp_sock_recv(arg->fd, &hdr, buf, sizeof(buf), 25) != 0) {
            break;
        }
        if (hdr.msg_type == DIJUN_MSG_ASYNC_EVT) {
            dispatch_fp_evt(&hdr, buf, hdr.payload_len, &dctx);
        }
    }
    close(arg->fd);
    delete arg;
    return nullptr;
}

} // namespace

class GoodixUltrasonicExecutorImpl final : public IAllInOneExecutor {
public:
    GoodixUltrasonicExecutorImpl()
    {
        pthread_mutex_init(&mu_, nullptr);
    }

    ~GoodixUltrasonicExecutorImpl() override
    {
        joinPendingWorker();
        pthread_mutex_destroy(&mu_);
    }

    int32_t GetExecutorInfo(ExecutorInfo &info) override
    {
        struct dijun_fp_info_resp resp;
        std::memset(&resp, 0, sizeof(resp));
        uint32_t rlen = 0;
        int32_t rc = dijun_fp_sock_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP,
                                       DIJUN_FP_OP_GET_EXECUTOR_INFO,
                                       nullptr, 0,
                                       reinterpret_cast<uint8_t *>(&resp), sizeof(resp), &rlen,
                                       nullptr, nullptr);
        const uint32_t minInfoLen = static_cast<uint32_t>(offsetof(struct dijun_fp_info_resp, sensor_info));
        if (rc != 0 || rlen < minInfoLen) {
            int32_t err = rc != 0 ? rc : -EIO;
            dijun_fp_diag::Log(kFpDiagRole, "GetExecutorInfo err rc=%d rlen=%u", err, rlen);
            return err;
        }
        info.sensorId        = resp.sensor_id;
        info.executorMatcher = resp.executor_matcher;
        info.maxTemplateAcl  = resp.max_template_acl >= 4u ? resp.max_template_acl : 5u;
        info.executorRole    = resp.executor_role;
        info.authType        = resp.auth_type;
        info.esl             = resp.esl >= 3 ? resp.esl : 3;
        info.publicKey.assign(resp.public_key, resp.public_key + 32);
        info.extraInfo.clear();
        dijun_fp_diag::Log(kFpDiagRole, "GetExecutorInfo rev=postw48-fp-us-dualmode-20261128 sensor=%u authType=%d acl=%u esl=%d ultrasonic=%u rc=0",
                           info.sensorId, info.authType, info.maxTemplateAcl, info.esl, resp.ultrasonic_flag);
        return 0;
    }

    int32_t OnRegisterFinish(const std::vector<uint64_t> &templateIdList,
                             const std::vector<uint8_t> &frameworkPublicKey,
                             const std::vector<uint8_t> &extraInfo) override
    {
        int32_t rc = SetCachedTemplates(templateIdList);
        dijun_fp_diag::Log(kFpDiagRole, "OnRegisterFinish tmpls=%zu fwPubLen=%zu extraLen=%zu rc=%d",
                           templateIdList.size(), frameworkPublicKey.size(), extraInfo.size(), rc);
        return rc;
    }

    int32_t Enroll(uint64_t scheduleId,
                   const std::vector<uint8_t> &extraInfo,
                   const sptr<IExecutorCallback> &callbackObj) override
    {
        if (callbackObj == nullptr) {
            return -EINVAL;
        }
        uint64_t chal = 0x4758454E524F4C4CULL ^ scheduleId;
        uint32_t user_id = 100u;
        parse_extra_challenge_inner(scheduleId, extraInfo, &chal, &user_id);

        struct dijun_fp_enroll_req req;
        std::memset(&req, 0, sizeof(req));
        req.schedule_id      = scheduleId;
        req.user_id          = user_id;
        req.total_steps      = 4u;
        req.challenge        = chal;
        req.finger_sample_id = DIJUN_FP_SAMPLE_TOUCH_ONLY; /* Strictly 0ULL */

        int32_t rc = startPendingAsyncOp(DIJUN_FP_OP_ENROLL_START, &req, sizeof(req), callbackObj, false);
        dijun_fp_diag::Log(kFpDiagRole, "Enroll sched=%llu uid=%u rc=%d",
                           static_cast<unsigned long long>(scheduleId), user_id, rc);
        return rc;
    }

    int32_t Authenticate(uint64_t scheduleId,
                         const std::vector<uint64_t> &templateIdList,
                         bool endAfterFirstFail,
                         const std::vector<uint8_t> &extraInfo,
                         const sptr<IExecutorCallback> &callbackObj) override
    {
        if (callbackObj == nullptr) {
            return -EINVAL;
        }
        uint64_t chal = 0x4758415554484348ULL ^ scheduleId;
        uint32_t user_id = 100u;
        parse_extra_challenge_inner(scheduleId, extraInfo, &chal, &user_id);

        struct dijun_fp_auth_req req;
        std::memset(&req, 0, sizeof(req));
        req.schedule_id          = scheduleId;
        req.template_count       = static_cast<uint32_t>(templateIdList.size() > 8 ? 8 : templateIdList.size());
        req.end_after_first_fail = ((user_id & 0xFFFFu) << 16) | (endAfterFirstFail ? 1u : 0u);
        for (uint32_t i = 0; i < req.template_count; ++i) {
            req.template_ids[i] = templateIdList[i];
        }
        req.challenge        = chal;
        req.finger_sample_id = DIJUN_FP_SAMPLE_TOUCH_ONLY; /* Strictly 0ULL */

        int32_t rc = startPendingAsyncOp(DIJUN_FP_OP_AUTHENTICATE, &req, sizeof(req), callbackObj, false);
        dijun_fp_diag::Log(kFpDiagRole, "Authenticate sched=%llu uid=%u tmpls=%zu rc=%d",
                           static_cast<unsigned long long>(scheduleId), user_id, templateIdList.size(), rc);
        return rc;
    }

    int32_t Identify(uint64_t scheduleId,
                     const std::vector<uint8_t> &extraInfo,
                     const sptr<IExecutorCallback> &callbackObj) override
    {
        if (callbackObj == nullptr) {
            return -EINVAL;
        }
        uint64_t chal = 0x47584944454E5431ULL ^ scheduleId;
        uint32_t user_id = 100u;
        parse_extra_challenge_inner(scheduleId, extraInfo, &chal, &user_id);

        struct dijun_fp_auth_req req;
        std::memset(&req, 0, sizeof(req));
        req.schedule_id          = scheduleId;
        req.end_after_first_fail = ((user_id & 0xFFFFu) << 16);
        req.challenge            = chal;
        req.finger_sample_id     = DIJUN_FP_SAMPLE_TOUCH_ONLY;

        int32_t rc = startPendingAsyncOp(DIJUN_FP_OP_IDENTIFY, &req, sizeof(req), callbackObj, false);
        dijun_fp_diag::Log(kFpDiagRole, "Identify sched=%llu rc=%d",
                           static_cast<unsigned long long>(scheduleId), rc);
        return rc;
    }

    int32_t Cancel(uint64_t scheduleId) override
    {
        struct dijun_fp_cancel_req req = { scheduleId };
        uint32_t rlen = 0;
        int32_t rc = dijun_fp_sock_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP,
                                       DIJUN_FP_OP_CANCEL,
                                       &req, sizeof(req), nullptr, 0, &rlen, nullptr, nullptr);
        joinPendingWorker();
        dijun_fp_diag::Log(kFpDiagRole, "Cancel sched=%llu rc=%d",
                           static_cast<unsigned long long>(scheduleId), rc);
        return rc;
    }

    int32_t SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg) override
    {
        (void)scheduleId;
        (void)srcRole;
        (void)msg;
        return 0;
    }

    int32_t Delete(const std::vector<uint64_t> &templateIdList) override
    {
        struct dijun_fp_delete_req req;
        std::memset(&req, 0, sizeof(req));
        req.template_count = static_cast<uint32_t>(templateIdList.size() > 8 ? 8 : templateIdList.size());
        for (uint32_t i = 0; i < req.template_count; ++i) {
            req.template_ids[i] = templateIdList[i];
        }
        uint32_t rlen = 0;
        int32_t rc = dijun_fp_sock_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP,
                                       DIJUN_FP_OP_DELETE,
                                       &req, sizeof(req), nullptr, 0, &rlen, nullptr, nullptr);
        dijun_fp_diag::Log(kFpDiagRole, "Delete cnt=%u rc=%d", req.template_count, rc);
        return rc;
    }

    int32_t SendCommand(int32_t commandId,
                        const std::vector<uint8_t> &extraInfo,
                        const sptr<IExecutorCallback> &callbackObj) override
    {
        if (commandId == DIJUN_FP_CMD_TOUCH_DOWN || commandId == DIJUN_FP_CMD_TOUCH_UP) {
            struct dijun_fp_touch_req treq;
            std::memset(&treq, 0, sizeof(treq));
            treq.is_down = (commandId == DIJUN_FP_CMD_TOUCH_DOWN) ? 1u : 0u;
            if (extraInfo.size() >= sizeof(struct dijun_fp_touch_req)) {
                std::memcpy(&treq, extraInfo.data(), sizeof(treq));
                treq.is_down = (commandId == DIJUN_FP_CMD_TOUCH_DOWN) ? 1u : 0u;
            }
            struct dijun_fp_touch_resp tresp;
            std::memset(&tresp, 0, sizeof(tresp));
            uint32_t rlen = 0;
            FpEventDispatchCtx dctx{callbackObj, getSaCb()};
            int32_t rc = dijun_fp_sock_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP,
                                           DIJUN_FP_OP_TOUCH_EVENT,
                                           &treq, sizeof(treq),
                                           reinterpret_cast<uint8_t *>(&tresp), sizeof(tresp), &rlen,
                                           dispatch_fp_evt, &dctx);
            dijun_fp_diag::Log(kFpDiagRole, "TouchEvent down=%u durMs=%u longPress=%u wheelCnt=%u hbm=%u rc=%d",
                               treq.is_down, tresp.press_duration_ms, tresp.long_press_triggered,
                               tresp.wheel_trigger_count, tresp.oled_hbm_spot, rc);
            if (callbackObj != nullptr) {
                callbackObj->OnResult(rc == 0 ? 0 : 1,
                                      packFpCommandAttributes(rc == 0 ? 0 : 1, &tresp, sizeof(tresp)));
            }
            return rc;
        }

        struct dijun_fp_screen_cmd_req req;
        std::memset(&req, 0, sizeof(req));
        req.command_id = commandId;
        if (extraInfo.size() >= sizeof(uint64_t)) {
            std::memcpy(&req.finger_sample_id, extraInfo.data(), sizeof(uint64_t));
        }

        struct dijun_fp_screen_cmd_resp resp;
        std::memset(&resp, 0, sizeof(resp));
        uint32_t rlen = 0;
        int32_t rc = dijun_fp_sock_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP,
                                       DIJUN_FP_OP_SCREEN_COMMAND,
                                       &req, sizeof(req),
                                       reinterpret_cast<uint8_t *>(&resp), sizeof(resp), &rlen,
                                       nullptr, nullptr);
        dijun_fp_diag::Log(kFpDiagRole, "SendCommand cmd=%d screen=%u hbm=%u locked=%u rc=%d",
                           commandId, resp.screen_state, resp.oled_hbm_spot_requested,
                           resp.templates_locked, rc);
        if (callbackObj != nullptr) {
            callbackObj->OnResult(rc == 0 ? 0 : 1,
                                  packFpCommandAttributes(rc == 0 ? 0 : 1, &resp, sizeof(resp)));
        }
        return rc;
    }

    int32_t GetProperty(const std::vector<uint64_t> &templateIdList,
                        const std::vector<int32_t> &propertyTypes,
                        Property &property) override
    {
        (void)propertyTypes;
        struct dijun_fp_prop_req req;
        std::memset(&req, 0, sizeof(req));
        req.template_count = static_cast<uint32_t>(templateIdList.size() > 8 ? 8 : templateIdList.size());
        for (uint32_t i = 0; i < req.template_count; ++i) {
            req.template_ids[i] = templateIdList[i];
        }

        struct dijun_fp_prop_resp resp;
        std::memset(&resp, 0, sizeof(resp));
        uint32_t rlen = 0;
        int32_t rc = dijun_fp_sock_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP,
                                       DIJUN_FP_OP_GET_PROPERTY,
                                       &req, sizeof(req),
                                       reinterpret_cast<uint8_t *>(&resp), sizeof(resp), &rlen,
                                       nullptr, nullptr);
        const uint32_t minPropLen = static_cast<uint32_t>(offsetof(struct dijun_fp_prop_resp, enrollment_progress));
        if (rc != 0 || rlen < minPropLen) {
            return rc != 0 ? rc : -EIO;
        }
        property.authSubType     = resp.auth_sub_type ? resp.auth_sub_type : 20000ULL;
        property.lockoutDuration = resp.lockout_duration_ms;
        property.remainAttempts  = resp.remain_attempts;
        if (rlen >= sizeof(resp)) {
            resp.enrollment_progress[sizeof(resp.enrollment_progress) - 1u] = '\0';
            resp.sensor_info[sizeof(resp.sensor_info) - 1u] = '\0';
            property.enrollmentProgress = (resp.enrollment_progress[0] == '{')
                                          ? resp.enrollment_progress
                                          : DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON;
            const bool calibrated = (resp.sensor_info[0] == '{' &&
                                     std::strstr(resp.sensor_info, "\"udSensorCenterYInThousandth\":782") != nullptr &&
                                     std::strstr(resp.sensor_info, "\"udSensorRadiusInPx\":92") != nullptr);
            property.sensorInfo         = calibrated
                                          ? resp.sensor_info
                                          : DIJUN_FP_SENSOR_INFO_JSON;
        } else {
            property.enrollmentProgress = DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON;
            property.sensorInfo         = DIJUN_FP_SENSOR_INFO_JSON;
        }
        return 0;
    }

    int32_t SetCachedTemplates(const std::vector<uint64_t> &templateIdList) override
    {
        struct dijun_fp_delete_req req;
        std::memset(&req, 0, sizeof(req));
        req.template_count = static_cast<uint32_t>(templateIdList.size() > 8 ? 8 : templateIdList.size());
        for (uint32_t i = 0; i < req.template_count; ++i) {
            req.template_ids[i] = templateIdList[i];
        }
        uint32_t rlen = 0;
        return dijun_fp_sock_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP,
                                 DIJUN_FP_OP_SET_CACHED_TMPLS,
                                 &req, sizeof(req), nullptr, 0, &rlen, nullptr, nullptr);
    }

    int32_t RegisterSaCommandCallback(const sptr<ISaCommandCallback> &callbackObj) override
    {
        pthread_mutex_lock(&mu_);
        sa_cb_ = callbackObj;
        pthread_mutex_unlock(&mu_);
        dijun_fp_diag::Log(kFpDiagRole, "RegisterSaCommandCallback registered=%d", callbackObj != nullptr ? 1 : 0);
        return 0;
    }

private:
    sptr<ISaCommandCallback> getSaCb()
    {
        pthread_mutex_lock(&mu_);
        sptr<ISaCommandCallback> ret = sa_cb_;
        pthread_mutex_unlock(&mu_);
        return ret;
    }

    void joinPendingWorker()
    {
        pthread_t th = 0;
        bool need_join = false;
        pthread_mutex_lock(&mu_);
        if (has_worker_) {
            worker_stop_.store(true, std::memory_order_release);
            th = worker_th_;
            has_worker_ = false;
            need_join = true;
        }
        pthread_mutex_unlock(&mu_);
        if (need_join) {
            pthread_join(th, nullptr);
        }
    }

    int32_t startPendingAsyncOp(uint16_t opcode,
                                const void *req,
                                uint32_t req_len,
                                const sptr<IExecutorCallback> &cb,
                                bool keep_open_after_result)
    {
        joinPendingWorker();
        int fd = dijun_fp_sock_connect(DIJUN_FP_SOCK_NAME);
        if (fd < 0) {
            return fd;
        }
        int rc = dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, opcode, 1u, req, req_len);
        if (rc != 0) {
            close(fd);
            return rc;
        }
        /* Drain any immediate async event that arrived BEFORE or AFTER DIJUN_MSG_RESP */
        FpEventDispatchCtx dctx{cb, getSaCb()};
        bool got_resp = false;
        bool already_finished = false;
        uint8_t rx[1024];
        for (int iter = 0; iter < 8 && !got_resp; ++iter) {
            struct dijun_sc_hdr rhdr;
            std::memset(&rhdr, 0, sizeof(rhdr));
            rc = dijun_fp_sock_recv(fd, &rhdr, rx, sizeof(rx), 5000);
            if (rc != 0) {
                close(fd);
                return rc;
            }
            if (rhdr.msg_type == DIJUN_MSG_ASYNC_EVT) {
                dispatch_fp_evt(&rhdr, rx, rhdr.payload_len, &dctx);
                struct dijun_fp_async_evt ev;
                if (unpack_fp_async_evt(rx, rhdr.payload_len, ev) && ev.evt_kind == DIJUN_FP_EVT_RESULT) {
                    already_finished = true;
                }
            } else if (rhdr.msg_type == DIJUN_MSG_RESP) {
                if (rhdr.status != 0) {
                    close(fd);
                    return rhdr.status;
                }
                got_resp = true;
            }
        }
        if (already_finished && !keep_open_after_result) {
            close(fd);
            return 0;
        }

        worker_stop_.store(false, std::memory_order_release);
        auto *warg = new (std::nothrow) AsyncWaitArg{fd, cb, getSaCb(), keep_open_after_result, &worker_stop_};
        if (!warg) {
            close(fd);
            return -ENOMEM;
        }
        pthread_mutex_lock(&mu_);
        if (pthread_create(&worker_th_, nullptr, fp_async_wait_thread, warg) != 0) {
            pthread_mutex_unlock(&mu_);
            close(fd);
            delete warg;
            return -EAGAIN;
        }
        has_worker_ = true;
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    pthread_mutex_t mu_;
    bool has_worker_ = false;
    pthread_t worker_th_ = 0;
    std::atomic<bool> worker_stop_{false};
    sptr<ISaCommandCallback> sa_cb_ = nullptr;
};

class FingerprintAuthInterfaceService final : public IFingerprintAuthInterface {
public:
    FingerprintAuthInterfaceService() = default;
    ~FingerprintAuthInterfaceService() override = default;

    int32_t GetExecutorList(std::vector<sptr<IAllInOneExecutor>> &executorList) override
    {
        executorList.clear();
        sptr<IAllInOneExecutor> exec(new (std::nothrow) GoodixUltrasonicExecutorImpl());
        if (exec == nullptr) {
            return -ENOMEM;
        }
        executorList.push_back(exec);
        return 0;
    }
};

} // namespace V2_0
} // namespace FingerprintAuth
} // namespace HDI
} // namespace OHOS

extern "C" {

__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t CallSiteTypeId, void *TargetAddr, void *DiagData)
{
    (void)CallSiteTypeId;
    (void)TargetAddr;
    (void)DiagData;
}

__attribute__((visibility("default")))
OHOS::HDI::FingerprintAuth::V2_0::IFingerprintAuthInterface *FingerprintAuthInterfaceImplGetInstance(void)
{
    return new (std::nothrow) OHOS::HDI::FingerprintAuth::V2_0::FingerprintAuthInterfaceService();
}

} // extern "C"
