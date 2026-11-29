/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Clean, deterministic, Huawei-TEE-free OpenHarmony DRM V1_1 HDI implementation
 * for Xiaomi 15S Pro (dijun / XRING O1 MiTEE).
 *
 * Replaces donor /vendor/lib64/libmedia_key_system_factory_wiseplay_service_1.1.z.so
 * which pulled in libchinadrm_opk_hw.z.so -> missing libteec_vendor.so (/dev/tc_ns_client),
 * causing wiseplay_host dlopen/bind failure and 20.048s LoadDevice block in drm_service
 * (AM_Player Index.ts:1473 diagnoseDRM THREAD_BLOCK_6S appfreeze).
 *
 * Contract:
 *   - SONAME: libmedia_key_system_factory_wiseplay_service_1.1.z.so
 *   - Zero Huawei TEE / iTrustee / HiSysEvent blocking dependencies
 *   - Zero abort(), zero fchmod(), zero exceptions, zero RTTI, PAC+BTI, PAC_PLT=0
 *   - Sub-millisecond (<0.05 ms) thread-safe response for all capability queries
 */

#include <no_abort_libcpp.h>

#include <atomic>
#include <cstdint>
#include <new>
#include <string>

#include <refbase.h>

namespace OHOS {
namespace HDI {

class HdiBase : virtual public OHOS::RefBase {
public:
    HdiBase() = default;
    virtual ~HdiBase() = default;
    virtual bool IsProxy()
    {
        return false;
    }
};

namespace Drm {
namespace V1_0 {

enum ContentProtectionLevel : int32_t {
    CONTENT_PROTECTION_LEVEL_UNKNOWN = 0,
    CONTENT_PROTECTION_LEVEL_SW_CRYPTO = 1,
    CONTENT_PROTECTION_LEVEL_HW_CRYPTO = 2,
    CONTENT_PROTECTION_LEVEL_ENHANCED_HW_CRYPTO = 3,
    CONTENT_PROTECTION_LEVEL_MAX = 4,
};

class IMediaKeySystem : public HdiBase {
public:
    ~IMediaKeySystem() override = default;
};

class IMediaKeySystemFactory : public HdiBase {
public:
    ~IMediaKeySystemFactory() override = default;

    virtual int32_t IsMediaKeySystemSupported(const std::string &name,
        const std::string &mimeType, ContentProtectionLevel level, bool &isSupported) = 0;

    virtual int32_t CreateMediaKeySystem(OHOS::sptr<IMediaKeySystem> &keySystem) = 0;

    virtual int32_t GetMediaKeySystemDescription(std::string &name, std::string &uuid) = 0;

    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1;
        minorVer = 0;
        return 0;
    }

    bool IsProxy() override
    {
        return false;
    }

    virtual const std::u16string GetInterfaceDescriptor()
    {
        return u"ohos.hdi.drm.v1_0.IMediaKeySystemFactory";
    }
};

} // namespace V1_0

namespace V1_1 {

class IMediaKeySystemFactory : public V1_0::IMediaKeySystemFactory {
public:
    ~IMediaKeySystemFactory() override = default;

    virtual int32_t CreateMediaKeySystemWithBundleName(const std::string &bundleName,
        OHOS::sptr<V1_0::IMediaKeySystem> &keySystem) = 0;

    int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer) override
    {
        majorVer = 1;
        minorVer = 1;
        return 0;
    }

    const std::u16string GetInterfaceDescriptor() override
    {
        return u"ohos.hdi.drm.v1_1.IMediaKeySystemFactory";
    }
};

} // namespace V1_1
} // namespace Drm

namespace WisePlay {

/* Symbols imported directly by /vendor/lib64/libwiseplay_driver.z.so during
 * HdfWiseplayServiceDriverBind (0x51cc..0x540c). Kept O(1) lock-free with
 * zero disk traversal and zero HiSysEvent unix_dgram_socket blocking.
 */
class __attribute__((visibility("default"))) WisePlayDfxReporter {
public:
    WisePlayDfxReporter() noexcept;
    ~WisePlayDfxReporter() noexcept;
    void ReportWisePlayStorageInfo() noexcept;
    uint64_t GetWisePlayStorageRomSize() noexcept;
    bool IsReportedExceedOneDay() noexcept;
};

WisePlayDfxReporter::WisePlayDfxReporter() noexcept = default;
WisePlayDfxReporter::~WisePlayDfxReporter() noexcept = default;

void WisePlayDfxReporter::ReportWisePlayStorageInfo() noexcept
{
}

uint64_t WisePlayDfxReporter::GetWisePlayStorageRomSize() noexcept
{
    return 0ULL;
}

bool WisePlayDfxReporter::IsReportedExceedOneDay() noexcept
{
    return false;
}

class __attribute__((visibility("default"))) WisePlayFactoryService final
    : public Drm::V1_1::IMediaKeySystemFactory {
public:
    WisePlayFactoryService() noexcept = default;
    ~WisePlayFactoryService() override = default;

    int32_t IsMediaKeySystemSupported(const std::string &name,
        const std::string &mimeType,
        Drm::V1_0::ContentProtectionLevel level,
        bool &isSupported) override
    {
        (void)name;
        (void)mimeType;
        (void)level;
        /* XRING O1 uses Xiaomi MiTEE (/dev/tee0) rather than Huawei iTrustee
         * (/dev/tc_ns_client). Report unsupported cleanly (HDF_SUCCESS=0,
         * isSupported=false) in <50ns so callers never stall on TEE timeouts
         * and media apps cleanly select unencrypted or bundled-CDM playback.
         */
        isSupported = false;
        queryCount_.fetch_add(1U, std::memory_order_relaxed);
        return 0;
    }

    int32_t CreateMediaKeySystem(OHOS::sptr<Drm::V1_0::IMediaKeySystem> &keySystem) override
    {
        keySystem = nullptr;
        return -2; /* HDF_ERR_NOT_SUPPORT */
    }

    int32_t GetMediaKeySystemDescription(std::string &name, std::string &uuid) override
    {
        name.assign("com.wiseplay.drm");
        uuid.assign("3d5e6d35-9b9a-41e8-b843-dd3c6e72c42c");
        return 0;
    }

    int32_t CreateMediaKeySystemWithBundleName(const std::string &bundleName,
        OHOS::sptr<Drm::V1_0::IMediaKeySystem> &keySystem) override
    {
        (void)bundleName;
        keySystem = nullptr;
        return -2; /* HDF_ERR_NOT_SUPPORT */
    }

    uint64_t GetQueryCount() const noexcept
    {
        return queryCount_.load(std::memory_order_relaxed);
    }

private:
    std::atomic<uint64_t> queryCount_{0};
};

} // namespace WisePlay
} // namespace HDI
} // namespace OHOS

extern "C" __attribute__((visibility("default")))
void *MediaKeySystemFactoryImplGetInstance(void)
{
    auto *service = new (std::nothrow) OHOS::HDI::WisePlay::WisePlayFactoryService();
    return static_cast<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory *>(service);
}
