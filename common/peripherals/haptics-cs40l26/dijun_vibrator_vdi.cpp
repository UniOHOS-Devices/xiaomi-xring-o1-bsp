/* SPDX-License-Identifier: Apache-2.0 */
// Pure OHOS musl Vibrator VDI implementation (libhdi_vibrator_impl.z.so) for dijun CS40L26A.
// Exports hdfVdiDesc (8-byte pointer to HdfVibratorVdiWrapper) with exact 35-slot vtable (296 bytes).
#include "dijun_vibrator_vdi.h"

#include "cs40l26_evdev.h"
#include "dijun_vibrator_log.h"

#include <new>
#include <pthread.h>

namespace OHOS {
namespace HDI {
namespace Vibrator {
namespace V1_1 {

class VibratorImpl final : public IVibratorInterfaceVdi {
public:
    VibratorImpl() noexcept = default;
    ~VibratorImpl() override = default;

    int32_t Init() override
    {
        dijun_vib::VibLog(dijun_vib::VibLogLevel::INFO, "VibratorImpl::Init()");
        return engine_.Init();
    }

    int32_t StartOnce(uint32_t duration) override
    {
        return engine_.StartOnce(duration);
    }

    int32_t Start(const std::string &effectType) override
    {
        return engine_.StartEffect(effectType, 100U);
    }

    int32_t Stop(HdfVibratorModeVdi mode) override
    {
        return engine_.StopMode(mode);
    }

    int32_t GetVibratorInfo(std::vector<HdfVibratorInfoVdi> &vibratorInfo) override
    {
        return FillSingleVibratorInfo(-1, 1, vibratorInfo);
    }

    int32_t GetDeviceVibratorInfo(std::vector<HdfVibratorInfoVdi> &vibratorInfo) override
    {
        return FillSingleVibratorInfo(0, 1, vibratorInfo);
    }

    int32_t EnableVibratorModulation(uint32_t duration, uint16_t intensity, int16_t frequency) override
    {
        return engine_.EnableVibratorModulation(duration, intensity, frequency);
    }

    int32_t EnableCompositeEffect(const HdfCompositeEffectVdi &effect) override
    {
        return engine_.EnableCompositeEffect(effect);
    }

    int32_t GetEffectInfo(const std::string &effectType, HdfEffectInfoVdi &effectInfo) override
    {
        return engine_.GetEffectInfo(effectType, effectInfo);
    }

    int32_t IsVibratorRunning(bool &state) override
    {
        return engine_.IsVibratorRunning(state);
    }

    int32_t PlayHapticPattern(const HapticPaketVdi &pkg) override
    {
        return engine_.PlayHapticPattern(pkg, 0U, false);
    }

    int32_t GetHapticCapacity(HapticCapacityVdi &capacity) override
    {
        capacity.isSupportHdHaptic = true;
        capacity.isSupportPresetMapping = true;
        capacity.isSupportTimeDelay = true;
        return HDF_SUCCESS;
    }

    int32_t GetHapticStartUpTime(int32_t mode, int32_t &startUpTime) override
    {
        (void)mode;
        // W45 dual-style: hyperos_crisp -> 3 ms, hmos_gentle -> 4 ms
        startUpTime = engine_.GetHapticStartUpTimeMs();
        return HDF_SUCCESS;
    }

    int32_t StartByIntensity(const std::string &effectType, uint16_t intensity) override
    {
        return engine_.StartEffect(effectType, intensity);
    }

    int32_t GetAllWaveInfo(int32_t vibratorId, std::vector<V2_0::HdfWaveInformation> &info) override
    {
        return engine_.PopulateWaveInfo(vibratorId, info);
    }

    // DeviceVibratorInfo product-mode overloads (+0x088..+0x0e8)
    int32_t StartOnce(const V2_0::DeviceVibratorInfo &dev, uint32_t duration) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return StartOnce(duration);
    }

    int32_t Start(const V2_0::DeviceVibratorInfo &dev, const std::string &effectType) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return Start(effectType);
    }

    int32_t Stop(const V2_0::DeviceVibratorInfo &dev, HdfVibratorModeVdi mode) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return Stop(mode);
    }

    int32_t EnableVibratorModulation(const V2_0::DeviceVibratorInfo &dev, uint32_t duration,
                                     uint16_t intensity, int16_t frequency) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return EnableVibratorModulation(duration, intensity, frequency);
    }

    int32_t EnableCompositeEffect(const V2_0::DeviceVibratorInfo &dev,
                                  const HdfCompositeEffectVdi &effect) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return EnableCompositeEffect(effect);
    }

    int32_t GetEffectInfo(const V2_0::DeviceVibratorInfo &dev, const std::string &effectType,
                          HdfEffectInfoVdi &effectInfo) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return GetEffectInfo(effectType, effectInfo);
    }

    int32_t IsVibratorRunning(const V2_0::DeviceVibratorInfo &dev, bool &state) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return IsVibratorRunning(state);
    }

    int32_t PlayHapticPattern(const V2_0::DeviceVibratorInfo &dev, const HapticPaketVdi &pkg) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return PlayHapticPattern(pkg);
    }

    int32_t GetHapticCapacity(const V2_0::DeviceVibratorInfo &dev, HapticCapacityVdi &capacity) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return GetHapticCapacity(capacity);
    }

    int32_t GetHapticStartUpTime(const V2_0::DeviceVibratorInfo &dev, int32_t mode,
                                 int32_t &startUpTime) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return GetHapticStartUpTime(mode, startUpTime);
    }

    int32_t StartByIntensity(const V2_0::DeviceVibratorInfo &dev, const std::string &effectType,
                             uint16_t intensity) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return StartByIntensity(effectType, intensity);
    }

    int32_t GetAllWaveInfo(const V2_0::DeviceVibratorInfo &dev, int32_t vibratorId,
                           std::vector<V2_0::HdfWaveInformation> &info) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return GetAllWaveInfo(vibratorId, info);
    }

    int32_t GetDeviceVibratorInfo(const V2_0::DeviceVibratorInfo &dev,
                                  std::vector<HdfVibratorInfoVdi> &vibratorInfo) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return FillSingleVibratorInfo(dev.deviceId, dev.vibratorId <= 0 ? 1 : dev.vibratorId, vibratorInfo);
    }

    // Plug callbacks & Session APIs (+0x0f0..+0x110)
    int32_t RegVibratorPlugCallback(const sptr<V2_0::IVibratorPlugCallback> &cbObj) override
    {
        (void)cbObj;
        return HDF_SUCCESS;
    }

    int32_t UnRegVibratorPlugCallback(const sptr<V2_0::IVibratorPlugCallback> &cbObj) override
    {
        (void)cbObj;
        return HDF_SUCCESS;
    }

    int32_t PlayPatternBySessionId(const V2_0::DeviceVibratorInfo &dev, uint32_t sessionId,
                                   const HapticPaketVdi &pkg) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return engine_.PlayHapticPattern(pkg, sessionId, true);
    }

    int32_t PlayPackageBySession(const V2_0::DeviceVibratorInfo &dev, uint32_t sessionId,
                                 const VibratorPackageVdi &package) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return engine_.PlayPackageBySession(sessionId, package);
    }

    int32_t StopVibrateBySessionId(const V2_0::DeviceVibratorInfo &dev, uint32_t sessionId) override
    {
        if (!IsLocalMotorValid(dev)) {
            return HDF_ERR_INVALID_PARAM;
        }
        return engine_.StopBySessionId(sessionId);
    }

private:
    static bool IsLocalMotorValid(const V2_0::DeviceVibratorInfo &dev) noexcept
    {
        return dev.deviceId >= -1 && dev.vibratorId >= -1;
    }

    static int32_t FillSingleVibratorInfo(int32_t dev_id, int32_t vib_id,
                                          std::vector<HdfVibratorInfoVdi> &out) noexcept
    {
        out.clear();
        HdfVibratorInfoVdi info {};
        info.isSupportIntensity = true;
        info.isSupportFrequency = true;
        info.intensityMaxValue = 100U;
        info.intensityMinValue = 1U;
        info.frequencyMaxValue = 250;
        info.frequencyMinValue = 100;
        info.reservedPad = 0;
        info.deviceId = dev_id;
        info.vibratorId = vib_id;
        info.position = 0;
        info.isLocal = 1;
        out.push_back(info);
        return HDF_SUCCESS;
    }

    dijun_vib::Cs40l26EvdevEngine engine_;
};

} // namespace V1_1
} // namespace Vibrator
} // namespace HDI
} // namespace OHOS

namespace {

using OHOS::HDI::Vibrator::V1_1::HDF_ERR_INVALID_PARAM;
using OHOS::HDI::Vibrator::V1_1::HDF_FAILURE;
using OHOS::HDI::Vibrator::V1_1::HDF_SUCCESS;
using OHOS::HDI::Vibrator::V1_1::HdfVibratorVdiWrapper;
using OHOS::HDI::Vibrator::V1_1::VibratorImpl;

pthread_mutex_t g_vdi_mu = PTHREAD_MUTEX_INITIALIZER;
uint32_t g_vdi_refcnt = 0U;

int32_t CreateVibratorVdiInstance(struct HdfVdiBase *vdiBase)
{
    if (vdiBase == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    auto *wrapper = reinterpret_cast<HdfVibratorVdiWrapper *>(vdiBase);
    ::pthread_mutex_lock(&g_vdi_mu);
    if (wrapper->vibratorModule == nullptr) {
        auto *inst = new (std::nothrow) VibratorImpl();
        if (inst == nullptr) {
            ::pthread_mutex_unlock(&g_vdi_mu);
            return HDF_FAILURE;
        }
        wrapper->vibratorModule = inst;
        dijun_vib::VibLog(dijun_vib::VibLogLevel::INFO, "CreateVibratorVdiInstance allocated VibratorImpl");
    }
    ++g_vdi_refcnt;
    ::pthread_mutex_unlock(&g_vdi_mu);
    return HDF_SUCCESS;
}

int32_t DestoryVibratorVdiInstance(struct HdfVdiBase *vdiBase)
{
    if (vdiBase == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    auto *wrapper = reinterpret_cast<HdfVibratorVdiWrapper *>(vdiBase);
    ::pthread_mutex_lock(&g_vdi_mu);
    if (g_vdi_refcnt > 0U) {
        --g_vdi_refcnt;
    }
    if (g_vdi_refcnt == 0U && wrapper->vibratorModule != nullptr) {
        delete wrapper->vibratorModule;
        wrapper->vibratorModule = nullptr;
        dijun_vib::VibLog(dijun_vib::VibLogLevel::INFO, "DestoryVibratorVdiInstance released VibratorImpl");
    }
    ::pthread_mutex_unlock(&g_vdi_mu);
    return HDF_SUCCESS;
}

HdfVibratorVdiWrapper g_vibrator_vdi_wrapper = {
    {
        1U,
        "vibrator_service",
        &CreateVibratorVdiInstance,
        &DestoryVibratorVdiInstance,
    },
    nullptr,
};

} // namespace

extern "C" __attribute__((visibility("default"))) struct HdfVdiBase *hdfVdiDesc = &g_vibrator_vdi_wrapper.base;
