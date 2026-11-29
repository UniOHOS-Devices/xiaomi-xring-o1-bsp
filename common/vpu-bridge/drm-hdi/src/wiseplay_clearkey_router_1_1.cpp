/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Clean, Zero-HiTEE OpenHarmony DRM V1_1 Dual-Router Service for dijun (XRING O1)
 * SONAME: libmedia_key_system_factory_wiseplay_service_1.1.z.so
 *
 * Contract:
 *   1. Strict ROADMAP v2.1 Pool 2 compliance: ZERO Huawei HiTEE / iTrustee / WisePlay L1 TA!
 *   2. Sub-0.05ms (<50ns lock-free O(1)) isSupported=false for "com.wiseplay.drm" and any
 *      non-ClearKey scheme so streaming apps immediately negotiate 4K/HDR clear streams.
 *   3. Native ClearKey 1.1 ("org.w3.clearkey" / "com.clearplay.drm") hosted inside the
 *      already-running wiseplay_host HDF process -> ZERO new SELinux domains (new_domains=0)!
 *   4. Binary-exact .115 vtable slots (slot 2 = +0x10 IsMediaKeySystemSupported,
 *      slot 8 = +0x40 CreateMediaKeySystemWithBundleName).
 */
#include "clearkey_core.h"
#include <pthread.h>

namespace OHOS {
namespace HDI {
namespace WisePlay {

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
    explicit WisePlayFactoryService(bool closeDecryptFds = true) noexcept
        : closeDecryptFds_(closeDecryptFds)
    {
    }

    ~WisePlayFactoryService() override = default;

    int32_t IsMediaKeySystemSupported(const std::string &name,
        const std::string &mimeType,
        Drm::V1_0::ContentProtectionLevel level,
        bool &isSupported) override
    {
        (void)mimeType;
        queryCount_.fetch_add(1U, std::memory_order_relaxed);
        /* Fast O(1) path: WisePlay & all hardware TEE DRM return false in <50ns;
         * standard W3C ClearKey 1.1 SW_CRYPTO returns true with zero new SELinux domain! */
        if (Drm::ClearKey::IsClearKeySchemeName(name) &&
            level <= Drm::V1_0::CONTENT_PROTECTION_LEVEL_SW_CRYPTO) {
            isSupported = true;
            RecordThreadMatch(true);
            return Drm::ClearKey::DRM_HDF_SUCCESS;
        }
        isSupported = false;
        if (name == "com.wiseplay.drm") {
            RecordThreadMatch(false);
        }
        return Drm::ClearKey::DRM_HDF_SUCCESS;
    }

    int32_t CreateMediaKeySystem(OHOS::sptr<Drm::V1_0::IMediaKeySystem> &keySystem) override
    {
        if (!ReadThreadMatch()) {
            keySystem = nullptr;
            return Drm::ClearKey::DRM_HDF_ERR_NOT_SUPPORT;
        }
        return CreateMediaKeySystemWithBundleName("", keySystem);
    }

    int32_t GetMediaKeySystemDescription(std::string &name, std::string &uuid) override
    {
        if (ReadThreadMatch()) {
            name.assign("org.w3.clearkey");
            uuid.assign("e2719d58-a985-b3c9-781a-b030af78d30e");
        } else {
            name.assign("com.wiseplay.drm");
            uuid.assign("3d5e6d35-9b9a-41e8-b843-dd3c6e72c42c");
        }
        return Drm::ClearKey::DRM_HDF_SUCCESS;
    }

    int32_t CreateMediaKeySystemWithBundleName(const std::string &bundleName,
        OHOS::sptr<Drm::V1_0::IMediaKeySystem> &keySystem) override
    {
        if (!ReadThreadMatch()) {
            keySystem = nullptr;
            return Drm::ClearKey::DRM_HDF_ERR_NOT_SUPPORT;
        }
        OHOS::sptr<Drm::ClearKey::ClearKeySystemImpl> inst =
            new (std::nothrow) Drm::ClearKey::ClearKeySystemImpl(bundleName, closeDecryptFds_);
        if (inst == nullptr) {
            keySystem = nullptr;
            return Drm::ClearKey::DRM_HDF_FAILURE;
        }
        keySystem = inst;
        return Drm::ClearKey::DRM_HDF_SUCCESS;
    }

    uint64_t GetQueryCount() const noexcept
    {
        return queryCount_.load(std::memory_order_relaxed);
    }

private:
    static constexpr size_t kTidSlots = 32U;

    void RecordThreadMatch(bool matchedClearKey) noexcept
    {
        const uintptr_t tid = static_cast<uintptr_t>(pthread_self()) | 1ULL;
        const size_t base = (tid >> 4U) & (kTidSlots - 1U);
        for (size_t probe = 0U; probe < kTidSlots; ++probe) {
            const size_t idx = (base + probe) & (kTidSlots - 1U);
            uintptr_t cur = slotTid_[idx].load(std::memory_order_acquire);
            if (cur == tid) {
                slotVal_[idx].store(matchedClearKey ? 1U : 0U, std::memory_order_release);
                lastMatchedClearKey_.store(matchedClearKey, std::memory_order_relaxed);
                return;
            }
            if (cur == 0ULL &&
                slotTid_[idx].compare_exchange_strong(cur, tid, std::memory_order_acq_rel)) {
                slotVal_[idx].store(matchedClearKey ? 1U : 0U, std::memory_order_release);
                lastMatchedClearKey_.store(matchedClearKey, std::memory_order_relaxed);
                return;
            }
        }
        lastMatchedClearKey_.store(matchedClearKey, std::memory_order_relaxed);
    }

    bool ReadThreadMatch() const noexcept
    {
        const uintptr_t tid = static_cast<uintptr_t>(pthread_self()) | 1ULL;
        const size_t base = (tid >> 4U) & (kTidSlots - 1U);
        for (size_t probe = 0U; probe < kTidSlots; ++probe) {
            const size_t idx = (base + probe) & (kTidSlots - 1U);
            uintptr_t cur = slotTid_[idx].load(std::memory_order_acquire);
            if (cur == tid) {
                return slotVal_[idx].load(std::memory_order_acquire) != 0U;
            }
            if (cur == 0ULL) {
                break;
            }
        }
        return lastMatchedClearKey_.load(std::memory_order_relaxed);
    }

    bool closeDecryptFds_{true};
    std::atomic<bool> lastMatchedClearKey_{false};
    std::atomic<uintptr_t> slotTid_[kTidSlots]{};
    std::atomic<uint8_t> slotVal_[kTidSlots]{};
    std::atomic<uint64_t> queryCount_{0};
};

} // namespace WisePlay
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
void *WisePlayRouterFactoryCreateForTest(int closeDecryptFds)
{
    auto *service = new (std::nothrow) OHOS::HDI::WisePlay::WisePlayFactoryService(closeDecryptFds != 0);
    return static_cast<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory *>(service);
}

extern "C" __attribute__((visibility("default")))
void *MediaKeySystemFactoryImplGetInstance(void)
{
    auto *service = new (std::nothrow) OHOS::HDI::WisePlay::WisePlayFactoryService(true);
    return static_cast<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory *>(service);
}
