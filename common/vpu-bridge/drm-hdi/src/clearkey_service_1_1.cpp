/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Standalone OpenHarmony DRM V1_1 ClearKey 1.1 Factory Service
 * SONAME: libmedia_key_system_factory_clearkey_service_1.1.z.so
 *
 * Implements W3C EME ClearKey ("org.w3.clearkey" / "com.clearplay.drm",
 * UUID e2719d58-a985-b3c9-781a-b030af78d30e) with exact .115 vtable ABI.
 */
#include "clearkey_core.h"

namespace OHOS {
namespace HDI {
namespace Drm {
namespace ClearKey {

class __attribute__((visibility("default"))) ClearKeyFactoryService final
    : public V1_1::IMediaKeySystemFactory {
public:
    explicit ClearKeyFactoryService(bool closeDecryptFds = true) noexcept
        : closeDecryptFds_(closeDecryptFds)
    {
    }

    ~ClearKeyFactoryService() override = default;

    int32_t IsMediaKeySystemSupported(const std::string &name,
        const std::string &mimeType,
        V1_0::ContentProtectionLevel level,
        bool &isSupported) override
    {
        (void)mimeType;
        isSupported = IsClearKeySchemeName(name) &&
                      (level <= V1_0::CONTENT_PROTECTION_LEVEL_SW_CRYPTO);
        queryCount_.fetch_add(1U, std::memory_order_relaxed);
        return DRM_HDF_SUCCESS;
    }

    int32_t CreateMediaKeySystem(OHOS::sptr<V1_0::IMediaKeySystem> &keySystem) override
    {
        return CreateMediaKeySystemWithBundleName("", keySystem);
    }

    int32_t GetMediaKeySystemDescription(std::string &name, std::string &uuid) override
    {
        name.assign("org.w3.clearkey");
        uuid.assign("e2719d58-a985-b3c9-781a-b030af78d30e");
        return DRM_HDF_SUCCESS;
    }

    int32_t CreateMediaKeySystemWithBundleName(const std::string &bundleName,
        OHOS::sptr<V1_0::IMediaKeySystem> &keySystem) override
    {
        OHOS::sptr<ClearKeySystemImpl> inst =
            new (std::nothrow) ClearKeySystemImpl(bundleName, closeDecryptFds_);
        if (inst == nullptr) {
            keySystem = nullptr;
            return DRM_HDF_FAILURE;
        }
        keySystem = inst;
        return DRM_HDF_SUCCESS;
    }

    uint64_t GetQueryCount() const noexcept
    {
        return queryCount_.load(std::memory_order_relaxed);
    }

private:
    bool closeDecryptFds_{true};
    std::atomic<uint64_t> queryCount_{0};
};

} // namespace ClearKey
} // namespace Drm
} // namespace HDI
} // namespace OHOS

#ifndef DIJUN_DRM_HOST_TEST
extern "C" __attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t callSiteTypeId, void *targetAddr, void *diagData)
{
    (void)callSiteTypeId;
    (void)targetAddr;
    (void)diagData;
}
#endif

extern "C" __attribute__((visibility("default")))
void *ClearKeyMediaKeySystemFactoryCreateForTest(int closeDecryptFds)
{
    auto *service = new (std::nothrow) OHOS::HDI::Drm::ClearKey::ClearKeyFactoryService(closeDecryptFds != 0);
    return static_cast<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory *>(service);
}

#ifndef DIJUN_DRM_COMBINED_HOST_TU
extern "C" __attribute__((visibility("default")))
void *MediaKeySystemFactoryImplGetInstance(void)
{
    auto *service = new (std::nothrow) OHOS::HDI::Drm::ClearKey::ClearKeyFactoryService(true);
    return static_cast<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory *>(service);
}
#endif
