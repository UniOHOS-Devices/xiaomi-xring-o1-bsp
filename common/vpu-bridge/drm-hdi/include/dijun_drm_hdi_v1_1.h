/* SPDX-License-Identifier: Apache-2.0 */
/*
 * OpenHarmony 6.0 / 7.0 (.115) DRM HDI V1_0 & V1_1 Binary-Exact C++ ABI Header
 *
 * Verified instruction-by-instruction against donor .115 libdrm_stub_1.0.z.so,
 * libdrm_stub_1.1.z.so, and libdrm_service.so:
 *   - HdiBase has ONLY virtual ~HdiBase() (slots 0, 1); IsProxy() and
 *     GetInterfaceDescriptor() sit at the end of each interface vtable so
 *     first method is always at vtable + 0x10 (slot 2) and V1_1
 *     CreateMediaKeySystemWithBundleName is at vtable + 0x40 (slot 8).
 *   - Struct sizes under libc++ (std::__h):
 *       DrmBuffer           = 28 bytes
 *       Pattern             = 8 bytes
 *       SubSample           = 8 bytes
 *       CryptoInfo          = 88 bytes (0x58)
 *       MediaKeyRequestInfo = 80 bytes (0x50)
 *       MediaKeyRequest     = 56 bytes (0x38)
 */
#ifndef DIJUN_DRM_HDI_V1_1_H
#define DIJUN_DRM_HDI_V1_1_H

#ifndef DIJUN_DRM_HOST_TEST
#include <no_abort_libcpp.h>
#endif

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include <refbase.h>

namespace OHOS {
namespace HDI {

class HdiBase : virtual public OHOS::RefBase {
public:
    HdiBase() = default;
    virtual ~HdiBase() = default;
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

enum MediaKeyType : int32_t {
    MEDIA_KEY_TYPE_OFFLINE = 0,
    MEDIA_KEY_TYPE_ONLINE = 1,
};

enum MediaKeyRequestType : int32_t {
    MEDIA_KEY_REQUEST_TYPE_UNKNOWN = 0,
    MEDIA_KEY_REQUEST_TYPE_INITIAL = 1,
    MEDIA_KEY_REQUEST_TYPE_RENEWAL = 2,
    MEDIA_KEY_REQUEST_TYPE_RELEASE = 3,
    MEDIA_KEY_REQUEST_TYPE_NONE = 4,
    MEDIA_KEY_REQUEST_TYPE_UPDATE = 5,
};

enum EventType : int32_t {
    EVENTTYPE_PROVISIONREQUIRED = 0,
    EVENTTYPE_KEYNEEDED = 1,
    EVENTTYPE_KEYEXPIRED = 2,
    EVENTTYPE_VENDOR_DEFINED = 3,
    EVENTTYPE_KEYSESSION_RECLAIMED = 4,
    EVENTTYPE_EXPIRATIONUPDATE = 5,
    EVENTTYPE_KEYCHANGE = 6,
    EVENTTYPE_KEYSESSION_LOST = 7,
};

enum CryptoAlgorithmType : int32_t {
    ALGTYPE_UNENCRYPTED = 0,
    ALGTYPE_SM4_CBC = 1,
    ALGTYPE_SM4_CTR = 2,
    ALGTYPE_AES_CBC = 3,
    ALGTYPE_AES_WV = 4,
    ALGTYPE_AES_CTR = 5,
};

enum CertificateStatus : int32_t {
    CERT_STATUS_PROVISIONED = 0,
    CERT_STATUS_NOT_PROVISIONED = 1,
    CERT_STATUS_EXPIRED = 2,
    CERT_STATUS_INVALID = 3,
    CERT_STATUS_UNAVAILABLE = 4,
};

enum OfflineMediaKeyStatus : int32_t {
    OFFLINE_MEDIA_KEY_STATUS_UNKNOWN = 0,
    OFFLINE_MEDIA_KEY_STATUS_USABLE = 1,
    OFFLINE_MEDIA_KEY_STATUS_INACTIVE = 2,
};

enum MediaKeySessionKeyStatus : int32_t {
    MEDIA_KEY_SESSION_KEY_STATUS_USABLE = 0,
    MEDIA_KEY_SESSION_KEY_STATUS_EXPIRED = 1,
    MEDIA_KEY_SESSION_KEY_STATUS_OUTPUT_NOT_ALLOWED = 2,
    MEDIA_KEY_SESSION_KEY_STATUS_STATUS_PENDING = 3,
    MEDIA_KEY_SESSION_KEY_STATUS_INTERNAL_ERROR = 4,
    MEDIA_KEY_SESSION_KEY_STATUS_USABLE_IN_FUTURE = 5,
};

struct MediaKeyRequestInfo {
    MediaKeyType mediaKeyType;
    std::string mimeType;
    std::vector<uint8_t> initData;
    std::map<std::string, std::string> optionalData;
};

struct MediaKeyRequest {
    MediaKeyRequestType requestType;
    std::vector<uint8_t> data;
    std::string defaultUrl;
};

struct Pattern {
    uint32_t encryptBlocks;
    uint32_t skipBlocks;
};

struct SubSample {
    uint32_t clearHeaderLen;
    uint32_t payLoadLen;
};

struct CryptoInfo {
    CryptoAlgorithmType type;
    std::vector<uint8_t> keyId;
    std::vector<uint8_t> iv;
    Pattern pattern;
    std::vector<SubSample> subSamples;
};

struct DrmBuffer {
    uint32_t bufferType;
    int32_t fd;
    uint32_t bufferLen;
    uint32_t allocLen;
    uint32_t filledLen;
    uint32_t offset;
    uint32_t sharedMemType;
};

static_assert(sizeof(Pattern) == 8U, "Pattern must be 8 bytes");
static_assert(sizeof(SubSample) == 8U, "SubSample must be 8 bytes");
static_assert(sizeof(DrmBuffer) == 28U, "DrmBuffer must be 28 bytes");
#if !defined(DIJUN_DRM_HOST_TEST)
static_assert(sizeof(MediaKeyRequest) == 56U, "MediaKeyRequest must be 56 bytes on OHOS libc++");
static_assert(offsetof(MediaKeyRequest, data) == 8U, "MediaKeyRequest::data @ +0x08");
static_assert(offsetof(MediaKeyRequest, defaultUrl) == 32U, "MediaKeyRequest::defaultUrl @ +0x20");
static_assert(sizeof(MediaKeyRequestInfo) == 80U, "MediaKeyRequestInfo must be 80 bytes on OHOS libc++");
static_assert(offsetof(MediaKeyRequestInfo, mimeType) == 8U, "MediaKeyRequestInfo::mimeType @ +0x08");
static_assert(offsetof(MediaKeyRequestInfo, initData) == 32U, "MediaKeyRequestInfo::initData @ +0x20");
static_assert(offsetof(MediaKeyRequestInfo, optionalData) == 56U, "MediaKeyRequestInfo::optionalData @ +0x38");
static_assert(sizeof(CryptoInfo) == 88U, "CryptoInfo must be 88 bytes on OHOS libc++");
static_assert(offsetof(CryptoInfo, keyId) == 8U, "CryptoInfo::keyId @ +0x08");
static_assert(offsetof(CryptoInfo, iv) == 32U, "CryptoInfo::iv @ +0x20");
static_assert(offsetof(CryptoInfo, pattern) == 56U, "CryptoInfo::pattern @ +0x38");
static_assert(offsetof(CryptoInfo, subSamples) == 64U, "CryptoInfo::subSamples @ +0x40");
#endif

class IOemCertificate : public HdiBase {
public:
    ~IOemCertificate() override = default;
    virtual int32_t GetOemProvisionRequest(std::string &defaultUrl, std::vector<uint8_t> &request) = 0;
    virtual int32_t ProvideOemProvisionResponse(const std::vector<uint8_t> &response) = 0;
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1;
        minorVer = 0;
        return 0;
    }
    virtual bool IsProxy()
    {
        return false;
    }
    virtual const std::u16string GetInterfaceDescriptor()
    {
        return u"ohos.hdi.drm.v1_0.IOemCertificate";
    }
};

class IMediaDecryptModule : public HdiBase {
public:
    ~IMediaDecryptModule() override = default;
    /* slot 2 (+0x10) */
    virtual int32_t DecryptMediaData(bool secure, const CryptoInfo &cryptoInfo,
        const DrmBuffer &srcBuffer, const DrmBuffer &destBuffer) = 0;
    /* slot 3 (+0x18) */
    virtual int32_t Release() = 0;
    /* slot 4 (+0x20) */
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1;
        minorVer = 0;
        return 0;
    }
    /* slot 5 (+0x28) */
    virtual bool IsProxy()
    {
        return false;
    }
    /* slot 6 (+0x30) */
    virtual const std::u16string GetInterfaceDescriptor()
    {
        return u"ohos.hdi.drm.v1_0.IMediaDecryptModule";
    }
};

class IMediaKeySessionCallback : public HdiBase {
public:
    ~IMediaKeySessionCallback() override = default;
    virtual int32_t SendEvent(EventType eventType, int32_t extra, const std::vector<uint8_t> &data) = 0;
    virtual int32_t SendEventKeyChange(
        const std::map<std::vector<uint8_t>, MediaKeySessionKeyStatus> &keyStatus,
        bool newKeysAvailable) = 0;
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1;
        minorVer = 0;
        return 0;
    }
    virtual bool IsProxy()
    {
        return false;
    }
    virtual const std::u16string GetInterfaceDescriptor()
    {
        return u"ohos.hdi.drm.v1_0.IMediaKeySessionCallback";
    }
};

class IMediaKeySession : public HdiBase {
public:
    ~IMediaKeySession() override = default;
    /* slot 2 (+0x10) */
    virtual int32_t GenerateMediaKeyRequest(const MediaKeyRequestInfo &mediaKeyRequestInfo,
        MediaKeyRequest &mediaKeyRequest) = 0;
    /* slot 3 (+0x18) */
    virtual int32_t ProcessMediaKeyResponse(const std::vector<uint8_t> &mediaKeyResponse,
        std::vector<uint8_t> &mediaKeyId) = 0;
    /* slot 4 (+0x20) */
    virtual int32_t CheckMediaKeyStatus(std::map<std::string, std::string> &mediaKeyStatus) = 0;
    /* slot 5 (+0x28) */
    virtual int32_t ClearMediaKeys() = 0;
    /* slot 6 (+0x30) */
    virtual int32_t GetOfflineReleaseRequest(const std::vector<uint8_t> &mediaKeyId,
        std::vector<uint8_t> &releaseRequest) = 0;
    /* slot 7 (+0x38) */
    virtual int32_t ProcessOfflineReleaseResponse(const std::vector<uint8_t> &mediaKeyId,
        const std::vector<uint8_t> &response) = 0;
    /* slot 8 (+0x40) */
    virtual int32_t RestoreOfflineMediaKeys(const std::vector<uint8_t> &mediaKeyId) = 0;
    /* slot 9 (+0x48) */
    virtual int32_t GetContentProtectionLevel(ContentProtectionLevel &level) = 0;
    /* slot 10 (+0x50) */
    virtual int32_t RequiresSecureDecoderModule(const std::string &mimeType, bool &required) = 0;
    /* slot 11 (+0x58) */
    virtual int32_t SetCallback(const OHOS::sptr<IMediaKeySessionCallback> &sessionCallback) = 0;
    /* slot 12 (+0x60) */
    virtual int32_t GetMediaDecryptModule(OHOS::sptr<IMediaDecryptModule> &decryptModule) = 0;
    /* slot 13 (+0x68) */
    virtual int32_t Destroy() = 0;
    /* slot 14 (+0x70) */
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1;
        minorVer = 0;
        return 0;
    }
    /* slot 15 (+0x78) */
    virtual bool IsProxy()
    {
        return false;
    }
    /* slot 16 (+0x80) */
    virtual const std::u16string GetInterfaceDescriptor()
    {
        return u"ohos.hdi.drm.v1_0.IMediaKeySession";
    }
};

class IMediaKeySystemCallback : public HdiBase {
public:
    ~IMediaKeySystemCallback() override = default;
    virtual int32_t SendEvent(EventType eventType, int32_t extra, const std::vector<uint8_t> &data) = 0;
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1;
        minorVer = 0;
        return 0;
    }
    virtual bool IsProxy()
    {
        return false;
    }
    virtual const std::u16string GetInterfaceDescriptor()
    {
        return u"ohos.hdi.drm.v1_0.IMediaKeySystemCallback";
    }
};

class IMediaKeySystem : public HdiBase {
public:
    ~IMediaKeySystem() override = default;
    /* slot 2 (+0x10) */
    virtual int32_t GetConfigurationString(const std::string &name, std::string &value) = 0;
    /* slot 3 (+0x18) */
    virtual int32_t SetConfigurationString(const std::string &name, const std::string &value) = 0;
    /* slot 4 (+0x20) */
    virtual int32_t GetConfigurationByteArray(const std::string &name, std::vector<uint8_t> &value) = 0;
    /* slot 5 (+0x28) */
    virtual int32_t SetConfigurationByteArray(const std::string &name, const std::vector<uint8_t> &value) = 0;
    /* slot 6 (+0x30) */
    virtual int32_t GetStatistics(std::map<std::string, std::string> &statistics) = 0;
    /* slot 7 (+0x38) */
    virtual int32_t GetMaxContentProtectionLevel(ContentProtectionLevel &level) = 0;
    /* slot 8 (+0x40) */
    virtual int32_t GenerateKeySystemRequest(std::string &defaultUrl, std::vector<uint8_t> &request) = 0;
    /* slot 9 (+0x48) */
    virtual int32_t ProcessKeySystemResponse(const std::vector<uint8_t> &response) = 0;
    /* slot 10 (+0x50) */
    virtual int32_t GetOemCertificateStatus(CertificateStatus &status) = 0;
    /* slot 11 (+0x58) */
    virtual int32_t SetCallback(const OHOS::sptr<IMediaKeySystemCallback> &systemCallback) = 0;
    /* slot 12 (+0x60) */
    virtual int32_t CreateMediaKeySession(ContentProtectionLevel level,
        OHOS::sptr<IMediaKeySession> &keySession) = 0;
    /* slot 13 (+0x68) */
    virtual int32_t GetOfflineMediaKeyIds(std::vector<std::vector<uint8_t>> &mediaKeyIds) = 0;
    /* slot 14 (+0x70) */
    virtual int32_t GetOfflineMediaKeyStatus(const std::vector<uint8_t> &mediaKeyId,
        OfflineMediaKeyStatus &mediaKeyStatus) = 0;
    /* slot 15 (+0x78) */
    virtual int32_t ClearOfflineMediaKeys(const std::vector<uint8_t> &mediaKeyId) = 0;
    /* slot 16 (+0x80) */
    virtual int32_t GetOemCertificate(OHOS::sptr<IOemCertificate> &oemCert) = 0;
    /* slot 17 (+0x88) */
    virtual int32_t Destroy() = 0;
    /* slot 18 (+0x90) */
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1;
        minorVer = 0;
        return 0;
    }
    /* slot 19 (+0x98) */
    virtual bool IsProxy()
    {
        return false;
    }
    /* slot 20 (+0xa0) */
    virtual const std::u16string GetInterfaceDescriptor()
    {
        return u"ohos.hdi.drm.v1_0.IMediaKeySystem";
    }
};

class IMediaKeySystemFactory : public HdiBase {
public:
    ~IMediaKeySystemFactory() override = default;
    /* slot 2 (+0x10) */
    virtual int32_t IsMediaKeySystemSupported(const std::string &name,
        const std::string &mimeType, ContentProtectionLevel level, bool &isSupported) = 0;
    /* slot 3 (+0x18) */
    virtual int32_t CreateMediaKeySystem(OHOS::sptr<IMediaKeySystem> &keySystem) = 0;
    /* slot 4 (+0x20) */
    virtual int32_t GetMediaKeySystemDescription(std::string &name, std::string &uuid) = 0;
    /* slot 5 (+0x28) */
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1;
        minorVer = 0;
        return 0;
    }
    /* slot 6 (+0x30) */
    virtual bool IsProxy()
    {
        return false;
    }
    /* slot 7 (+0x38) */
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

    /* slot 8 (+0x40) - verified against libdrm_stub_1.1.z.so @ 0x7258 */
    virtual int32_t CreateMediaKeySystemWithBundleName(const std::string &bundleName,
        OHOS::sptr<V1_0::IMediaKeySystem> &keySystem) = 0;
};

} // namespace V1_1
} // namespace Drm
} // namespace HDI
} // namespace OHOS

#endif /* DIJUN_DRM_HDI_V1_1_H */
