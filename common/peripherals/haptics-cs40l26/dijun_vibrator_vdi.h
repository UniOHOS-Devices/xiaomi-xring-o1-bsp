/* SPDX-License-Identifier: Apache-2.0 */
// Exact binary-compatible VDI header for OpenHarmony .115 Vibrator HDI Service 2.0.
// Verified byte-for-byte against donor libvibrator_interface_service_2.0.z.so & libhdi_vibrator_impl.z.so.
#ifndef DIJUN_VIBRATOR_VDI_H
#define DIJUN_VIBRATOR_VDI_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

extern "C" {

struct HdfVdiBase {
    uint32_t moduleVersion;
    const char *moduleName;
    int32_t (*CreateVdiInstance)(struct HdfVdiBase *vdiBase);
    int32_t (*DestoryVdiInstance)(struct HdfVdiBase *vdiBase);
};

} // extern "C"

static_assert(sizeof(HdfVdiBase) == 32, "HdfVdiBase size mismatch");
static_assert(offsetof(HdfVdiBase, moduleVersion) == 0, "moduleVersion offset mismatch");
static_assert(offsetof(HdfVdiBase, moduleName) == 8, "moduleName offset mismatch");
static_assert(offsetof(HdfVdiBase, CreateVdiInstance) == 16, "CreateVdiInstance offset mismatch");
static_assert(offsetof(HdfVdiBase, DestoryVdiInstance) == 24, "DestoryVdiInstance offset mismatch");

namespace OHOS {

template <typename T>
class sptr {
public:
    T *refs_ = nullptr;
    T *GetRefPtr() const noexcept { return refs_; }
};
static_assert(sizeof(sptr<void>) == 8, "OHOS::sptr must be a single pointer");

namespace HDI {
namespace Vibrator {

namespace V2_0 {

class IVibratorPlugCallback;

struct DeviceVibratorInfo {
    int32_t deviceId;
    int32_t vibratorId;
};
static_assert(sizeof(DeviceVibratorInfo) == 8, "DeviceVibratorInfo must be 8 bytes");
static_assert(offsetof(DeviceVibratorInfo, deviceId) == 0, "deviceId offset mismatch");
static_assert(offsetof(DeviceVibratorInfo, vibratorId) == 4, "vibratorId offset mismatch");

struct HdfWaveInformation {
    int32_t vibratorId;
    int32_t waveId;
    float intensity;
    float frequency;
    int32_t duration;
    int32_t reserved;
};
static_assert(sizeof(HdfWaveInformation) == 24, "HdfWaveInformation must be 24 bytes (0x18)");
static_assert(offsetof(HdfWaveInformation, vibratorId) == 0, "vibratorId offset mismatch");
static_assert(offsetof(HdfWaveInformation, waveId) == 4, "waveId offset mismatch");
static_assert(offsetof(HdfWaveInformation, intensity) == 8, "intensity offset mismatch");
static_assert(offsetof(HdfWaveInformation, frequency) == 12, "frequency offset mismatch");
static_assert(offsetof(HdfWaveInformation, duration) == 16, "duration offset mismatch");
static_assert(offsetof(HdfWaveInformation, reserved) == 20, "reserved offset mismatch");

} // namespace V2_0

namespace V1_1 {

constexpr int32_t HDF_SUCCESS = 0;
constexpr int32_t HDF_FAILURE = -1;
constexpr int32_t HDF_ERR_INVALID_PARAM = -2;
constexpr int32_t HDF_ERR_NOT_SUPPORT = -3;

enum HdfVibratorModeVdi : int32_t {
    HDF_VIBRATOR_MODE_ONCE = 0,
    HDF_VIBRATOR_MODE_PRESET = 1,
    HDF_VIBRATOR_MODE_HDHAPTIC = 2,
    HDF_VIBRATOR_MODE_ALL = 3,
    HDF_VIBRATOR_MODE_BUTT = 4,
};

enum HdfEffectTypeVdi : int32_t {
    HDF_EFFECT_TYPE_TIME = 0,
    HDF_EFFECT_TYPE_PRIMITIVE = 1,
    HDF_EFFECT_TYPE_BUTT = 2,
};

enum EVENT_TYPE : int32_t {
    CONTINUOUS = 0,
    TRANSIENT = 1,
};

struct HdfVibratorInfoVdi {
    bool isSupportIntensity;
    bool isSupportFrequency;
    uint16_t intensityMaxValue;
    uint16_t intensityMinValue;
    int16_t frequencyMaxValue;
    int16_t frequencyMinValue;
    int16_t reservedPad;
    int32_t deviceId;
    int32_t vibratorId;
    int32_t position;
    int32_t isLocal;
};
static_assert(sizeof(HdfVibratorInfoVdi) == 28, "HdfVibratorInfoVdi must be 28 bytes (0x1c)");
static_assert(offsetof(HdfVibratorInfoVdi, isSupportIntensity) == 0, "offset mismatch");
static_assert(offsetof(HdfVibratorInfoVdi, isSupportFrequency) == 1, "offset mismatch");
static_assert(offsetof(HdfVibratorInfoVdi, intensityMaxValue) == 2, "offset mismatch");
static_assert(offsetof(HdfVibratorInfoVdi, intensityMinValue) == 4, "offset mismatch");
static_assert(offsetof(HdfVibratorInfoVdi, frequencyMaxValue) == 6, "offset mismatch");
static_assert(offsetof(HdfVibratorInfoVdi, frequencyMinValue) == 8, "offset mismatch");
static_assert(offsetof(HdfVibratorInfoVdi, deviceId) == 12, "offset mismatch");
static_assert(offsetof(HdfVibratorInfoVdi, vibratorId) == 16, "offset mismatch");
static_assert(offsetof(HdfVibratorInfoVdi, position) == 20, "offset mismatch");
static_assert(offsetof(HdfVibratorInfoVdi, isLocal) == 24, "offset mismatch");

struct TimeEffectVdi {
    int32_t delay;
    int32_t time;
    uint16_t intensity;
    int16_t frequency;
};
static_assert(sizeof(TimeEffectVdi) == 12, "TimeEffectVdi must be 12 bytes (0x0c)");

struct PrimitiveEffectVdi {
    int32_t delay;
    int32_t effectId;
    uint16_t intensity;
    uint16_t reserved;
};
static_assert(sizeof(PrimitiveEffectVdi) == 12, "PrimitiveEffectVdi must be 12 bytes (0x0c)");

union CompositeEffectVdi {
    TimeEffectVdi timeEffect;
    PrimitiveEffectVdi primitiveEffect;
};
static_assert(sizeof(CompositeEffectVdi) == 12, "CompositeEffectVdi must be 12 bytes (0x0c)");

struct HdfCompositeEffectVdi {
    int32_t type;
    std::vector<CompositeEffectVdi> compositeEffects;
};
static_assert(sizeof(HdfCompositeEffectVdi) == 32, "HdfCompositeEffectVdi must be 32 bytes");
static_assert(offsetof(HdfCompositeEffectVdi, compositeEffects) == 8, "compositeEffects offset mismatch");

struct HdfEffectInfoVdi {
    int32_t duration;
    bool isSupportEffect;
};
static_assert(sizeof(HdfEffectInfoVdi) == 8, "HdfEffectInfoVdi must be 8 bytes");
static_assert(offsetof(HdfEffectInfoVdi, duration) == 0, "duration offset mismatch");
static_assert(offsetof(HdfEffectInfoVdi, isSupportEffect) == 4, "isSupportEffect offset mismatch");

struct HapticCapacityVdi {
    bool isSupportHdHaptic;
    bool isSupportPresetMapping;
    bool isSupportTimeDelay;
};
static_assert(sizeof(HapticCapacityVdi) == 3, "HapticCapacityVdi must be 3 bytes");

struct CurvePointVdi {
    int32_t time;
    int32_t intensity;
    int32_t frequency;
};
static_assert(sizeof(CurvePointVdi) == 12, "CurvePointVdi must be 12 bytes (0x0c)");

struct HapticEventVdi {
    EVENT_TYPE type;
    int32_t time;
    int32_t duration;
    int32_t intensity;
    int32_t frequency;
    int32_t index;
    int32_t pointNum;
    std::vector<CurvePointVdi> points;
};
static_assert(sizeof(HapticEventVdi) == 56, "HapticEventVdi must be 56 bytes (0x38)");
static_assert(offsetof(HapticEventVdi, type) == 0, "type offset mismatch");
static_assert(offsetof(HapticEventVdi, time) == 4, "time offset mismatch");
static_assert(offsetof(HapticEventVdi, duration) == 8, "duration offset mismatch");
static_assert(offsetof(HapticEventVdi, intensity) == 12, "intensity offset mismatch");
static_assert(offsetof(HapticEventVdi, frequency) == 16, "frequency offset mismatch");
static_assert(offsetof(HapticEventVdi, index) == 20, "index offset mismatch");
static_assert(offsetof(HapticEventVdi, pointNum) == 24, "pointNum offset mismatch");
static_assert(offsetof(HapticEventVdi, points) == 32, "points offset mismatch");

struct HapticPaketVdi {
    int32_t time;
    int32_t eventNum;
    std::vector<HapticEventVdi> events;
};
static_assert(sizeof(HapticPaketVdi) == 32, "HapticPaketVdi must be 32 bytes");
static_assert(offsetof(HapticPaketVdi, time) == 0, "time offset mismatch");
static_assert(offsetof(HapticPaketVdi, eventNum) == 4, "eventNum offset mismatch");
static_assert(offsetof(HapticPaketVdi, events) == 8, "events offset mismatch");

struct VibratorPackageVdi {
    int32_t patternNum;
    int32_t packageDuration;
    std::vector<HapticPaketVdi> patterns;
};
static_assert(sizeof(VibratorPackageVdi) == 32, "VibratorPackageVdi must be 32 bytes");
static_assert(offsetof(VibratorPackageVdi, patternNum) == 0, "patternNum offset mismatch");
static_assert(offsetof(VibratorPackageVdi, packageDuration) == 4, "packageDuration offset mismatch");
static_assert(offsetof(VibratorPackageVdi, patterns) == 8, "patterns offset mismatch");

// Exact 35-slot virtual interface (vtable size = 37 * 8 = 296 bytes with -fno-rtti)
class IVibratorInterfaceVdi {
public:
    virtual ~IVibratorInterfaceVdi() = default;                                                                 // vfn[0..1] +0x000..+0x008
    virtual int32_t Init() = 0;                                                                                 // vfn[2]    +0x010
    virtual int32_t StartOnce(uint32_t duration) = 0;                                                           // vfn[3]    +0x018
    virtual int32_t Start(const std::string &effectType) = 0;                                                   // vfn[4]    +0x020
    virtual int32_t Stop(HdfVibratorModeVdi mode) = 0;                                                          // vfn[5]    +0x028
    virtual int32_t GetVibratorInfo(std::vector<HdfVibratorInfoVdi> &vibratorInfo) = 0;                         // vfn[6]    +0x030
    virtual int32_t GetDeviceVibratorInfo(std::vector<HdfVibratorInfoVdi> &vibratorInfo) = 0;                   // vfn[7]    +0x038
    virtual int32_t EnableVibratorModulation(uint32_t duration, uint16_t intensity, int16_t frequency) = 0;     // vfn[8]    +0x040
    virtual int32_t EnableCompositeEffect(const HdfCompositeEffectVdi &effect) = 0;                             // vfn[9]    +0x048
    virtual int32_t GetEffectInfo(const std::string &effectType, HdfEffectInfoVdi &effectInfo) = 0;             // vfn[10]   +0x050
    virtual int32_t IsVibratorRunning(bool &state) = 0;                                                         // vfn[11]   +0x058
    virtual int32_t PlayHapticPattern(const HapticPaketVdi &pkg) = 0;                                           // vfn[12]   +0x060
    virtual int32_t GetHapticCapacity(HapticCapacityVdi &capacity) = 0;                                         // vfn[13]   +0x068
    virtual int32_t GetHapticStartUpTime(int32_t mode, int32_t &startUpTime) = 0;                               // vfn[14]   +0x070
    virtual int32_t StartByIntensity(const std::string &effectType, uint16_t intensity) = 0;                    // vfn[15]   +0x078
    virtual int32_t GetAllWaveInfo(int32_t vibratorId, std::vector<V2_0::HdfWaveInformation> &info) = 0;        // vfn[16]   +0x080

    // Product-mode DeviceVibratorInfo overloads (+0x088..+0x0e8)
    virtual int32_t StartOnce(const V2_0::DeviceVibratorInfo &dev, uint32_t duration) = 0;                      // vfn[17]   +0x088
    virtual int32_t Start(const V2_0::DeviceVibratorInfo &dev, const std::string &effectType) = 0;              // vfn[18]   +0x090
    virtual int32_t Stop(const V2_0::DeviceVibratorInfo &dev, HdfVibratorModeVdi mode) = 0;                     // vfn[19]   +0x098
    virtual int32_t EnableVibratorModulation(const V2_0::DeviceVibratorInfo &dev, uint32_t duration,
                                             uint16_t intensity, int16_t frequency) = 0;                        // vfn[20]   +0x0a0
    virtual int32_t EnableCompositeEffect(const V2_0::DeviceVibratorInfo &dev,
                                          const HdfCompositeEffectVdi &effect) = 0;                             // vfn[21]   +0x0a8
    virtual int32_t GetEffectInfo(const V2_0::DeviceVibratorInfo &dev, const std::string &effectType,
                                  HdfEffectInfoVdi &effectInfo) = 0;                                            // vfn[22]   +0x0b0
    virtual int32_t IsVibratorRunning(const V2_0::DeviceVibratorInfo &dev, bool &state) = 0;                    // vfn[23]   +0x0b8
    virtual int32_t PlayHapticPattern(const V2_0::DeviceVibratorInfo &dev, const HapticPaketVdi &pkg) = 0;      // vfn[24]   +0x0c0
    virtual int32_t GetHapticCapacity(const V2_0::DeviceVibratorInfo &dev, HapticCapacityVdi &capacity) = 0;    // vfn[25]   +0x0c8
    virtual int32_t GetHapticStartUpTime(const V2_0::DeviceVibratorInfo &dev, int32_t mode,
                                         int32_t &startUpTime) = 0;                                             // vfn[26]   +0x0d0
    virtual int32_t StartByIntensity(const V2_0::DeviceVibratorInfo &dev, const std::string &effectType,
                                     uint16_t intensity) = 0;                                                   // vfn[27]   +0x0d8
    virtual int32_t GetAllWaveInfo(const V2_0::DeviceVibratorInfo &dev, int32_t vibratorId,
                                   std::vector<V2_0::HdfWaveInformation> &info) = 0;                            // vfn[28]   +0x0e0
    virtual int32_t GetDeviceVibratorInfo(const V2_0::DeviceVibratorInfo &dev,
                                          std::vector<HdfVibratorInfoVdi> &vibratorInfo) = 0;                   // vfn[29]   +0x0e8

    // Plug callbacks & Session APIs (+0x0f0..+0x110)
    virtual int32_t RegVibratorPlugCallback(const sptr<V2_0::IVibratorPlugCallback> &cbObj) = 0;                // vfn[30]   +0x0f0
    virtual int32_t UnRegVibratorPlugCallback(const sptr<V2_0::IVibratorPlugCallback> &cbObj) = 0;              // vfn[31]   +0x0f8
    virtual int32_t PlayPatternBySessionId(const V2_0::DeviceVibratorInfo &dev, uint32_t sessionId,
                                           const HapticPaketVdi &pkg) = 0;                                      // vfn[32]   +0x100
    virtual int32_t PlayPackageBySession(const V2_0::DeviceVibratorInfo &dev, uint32_t sessionId,
                                         const VibratorPackageVdi &package) = 0;                                // vfn[33]   +0x108
    virtual int32_t StopVibrateBySessionId(const V2_0::DeviceVibratorInfo &dev, uint32_t sessionId) = 0;        // vfn[34]   +0x110
};

struct HdfVibratorVdiWrapper {
    struct HdfVdiBase base;
    IVibratorInterfaceVdi *vibratorModule;
};
static_assert(sizeof(HdfVibratorVdiWrapper) == 40, "HdfVibratorVdiWrapper must be 40 bytes");
static_assert(offsetof(HdfVibratorVdiWrapper, vibratorModule) == 32, "vibratorModule must sit at +0x20");

} // namespace V1_1
} // namespace Vibrator
} // namespace HDI
} // namespace OHOS

#endif // DIJUN_VIBRATOR_VDI_H
