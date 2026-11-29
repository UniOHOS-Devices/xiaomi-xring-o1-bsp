/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_OHOS_IPC_MIN_H
#define DIJUN_OHOS_IPC_MIN_H

#include <hdi_base.h>
#include <refbase.h>
#include <stddef.h>
#include <stdint.h>
#include <string>

namespace OHOS {

class Parcel;

class Parcelable : public virtual RefBase {
public:
    Parcelable() = default;
    ~Parcelable() override = default;
    virtual bool Marshalling(Parcel &parcel) const = 0;
    bool asRemote_ = false;
    mutable uint8_t behavior_ = 0;
};

class IRemoteObject : public virtual Parcelable, public virtual RefBase {
public:
    virtual int32_t GetObjectRefCount() = 0;
    const std::u16string descriptor_;
protected:
    IRemoteObject() = default;
    ~IRemoteObject() override = default;
};

class IPCSkeleton {
public:
    static bool SetMaxWorkThreadNum(int maxThreadNum);
    static void JoinWorkThread();
    static void StopWorkThread();
};

namespace HDI {

class ObjectCollector {
public:
    static ObjectCollector &GetInstance();
    sptr<IRemoteObject> GetOrNewObject(const sptr<HdiBase> &interface, const std::u16string &interfaceName);
    bool RemoveObject(const sptr<HdiBase> &interface);
};

} // namespace HDI
} // namespace OHOS

/* Verified at `.115` `libhdf_ipc_adapter.z.so:0xc2c0` (`add x2, x19, #0x20`) */
struct DijunHdfRemoteHolder {
    uint64_t reserved_hdr[4]; /* +0x00..+0x1f */
    OHOS::sptr<OHOS::IRemoteObject> remote; /* +0x20 */
};
static_assert(offsetof(DijunHdfRemoteHolder, remote) == 0x20, "remote sptr must sit at +0x20");

extern "C" int32_t HdfRemoteAdapterAddService(const char *name, struct DijunHdfRemoteHolder *holder);

#endif /* DIJUN_OHOS_IPC_MIN_H */
