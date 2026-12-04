/* SPDX-License-Identifier: Apache-2.0
 * refbase_host_shim.cpp - Independent Host OHOS::RefBase / RefCounter / WeakRefCounter
 * implementation matching refbase.h for Normal + ASan+UBSan+LSan + TSan host verification.
 */
#include "refbase.h"

namespace OHOS {

RefCounter::RefCounter()
    : atomicStrong_(INITIAL_PRIMARY_VALUE),
      atomicWeak_(0),
      atomicRefCount_(1),
      atomicFlags_(0),
      atomicAttempt_(0),
      callback_(nullptr)
{
}

RefCounter::RefCounter(RefCounter *counter)
    : atomicStrong_(counter ? counter->atomicStrong_.load(std::memory_order_relaxed) : INITIAL_PRIMARY_VALUE),
      atomicWeak_(counter ? counter->atomicWeak_.load(std::memory_order_relaxed) : 0),
      atomicRefCount_(counter ? counter->atomicRefCount_.load(std::memory_order_relaxed) : 1),
      atomicFlags_(counter ? counter->atomicFlags_.load(std::memory_order_relaxed) : 0),
      atomicAttempt_(counter ? counter->atomicAttempt_.load(std::memory_order_relaxed) : 0),
      callback_(nullptr)
{
}

RefCounter &RefCounter::operator=(const RefCounter &counter)
{
    if (this != &counter) {
        atomicStrong_.store(counter.atomicStrong_.load(std::memory_order_relaxed), std::memory_order_relaxed);
        atomicWeak_.store(counter.atomicWeak_.load(std::memory_order_relaxed), std::memory_order_relaxed);
        atomicRefCount_.store(counter.atomicRefCount_.load(std::memory_order_relaxed), std::memory_order_relaxed);
        atomicFlags_.store(counter.atomicFlags_.load(std::memory_order_relaxed), std::memory_order_relaxed);
        atomicAttempt_.store(counter.atomicAttempt_.load(std::memory_order_relaxed), std::memory_order_relaxed);
        callback_ = counter.callback_;
    }
    return *this;
}

RefCounter::~RefCounter() = default;

void RefCounter::SetCallback(const RefPtrCallback &callback)
{
    callback_ = callback;
}

void RefCounter::RemoveCallback()
{
    callback_ = nullptr;
}

bool RefCounter::IsRefPtrValid()
{
    return static_cast<bool>(callback_);
}

int RefCounter::GetRefCount()
{
    return atomicRefCount_.load(std::memory_order_relaxed);
}

void RefCounter::IncRefCount()
{
    atomicRefCount_.fetch_add(1, std::memory_order_relaxed);
}

void RefCounter::DecRefCount()
{
    if (atomicRefCount_.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        delete this;
    }
}

int RefCounter::IncStrongRefCount(const void * /*objectId*/)
{
    int cur = atomicStrong_.load(std::memory_order_relaxed);
    while (cur >= 0) {
        int next = (cur == INITIAL_PRIMARY_VALUE) ? 1 : (cur + 1);
        if (atomicStrong_.compare_exchange_weak(
                cur, next, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            return cur;
        }
    }
    return cur;
}

int RefCounter::DecStrongRefCount(const void * /*objectId*/)
{
    int cur = atomicStrong_.load(std::memory_order_relaxed);
    if (cur == INITIAL_PRIMARY_VALUE || cur <= 0) {
        return cur;
    }
    return atomicStrong_.fetch_sub(1, std::memory_order_acq_rel);
}

int RefCounter::GetStrongRefCount()
{
    return atomicStrong_.load(std::memory_order_relaxed);
}

int RefCounter::IncWeakRefCount(const void * /*objectId*/)
{
    return atomicWeak_.fetch_add(1, std::memory_order_relaxed);
}

int RefCounter::DecWeakRefCount(const void * /*objectId*/)
{
    const int cur = atomicWeak_.fetch_sub(1, std::memory_order_acq_rel);
    if (cur == 1) {
        const int strong = atomicStrong_.load(std::memory_order_acquire);
        if ((strong == INITIAL_PRIMARY_VALUE || IsLifeTimeExtended()) && callback_) {
            RefPtrCallback cb = callback_;
            callback_ = nullptr;
            cb();
        }
    }
    return cur;
}

int RefCounter::GetWeakRefCount()
{
    return atomicWeak_.load(std::memory_order_relaxed);
}

void RefCounter::SetAttemptAcquire()
{
    atomicAttempt_.fetch_add(1, std::memory_order_relaxed);
}

bool RefCounter::IsAttemptAcquireSet()
{
    return atomicAttempt_.load(std::memory_order_relaxed) > 0;
}

void RefCounter::ClearAttemptAcquire()
{
    atomicAttempt_.store(0, std::memory_order_relaxed);
}

bool RefCounter::AttemptIncStrongRef(const void *objectId, int &outCount)
{
    IncWeakRefCount(objectId);
    int cur = atomicStrong_.load(std::memory_order_relaxed);
    while (cur > 0 && cur != INITIAL_PRIMARY_VALUE) {
        if (atomicStrong_.compare_exchange_weak(
                cur, cur + 1, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            outCount = cur;
            return true;
        }
    }
    while (cur == INITIAL_PRIMARY_VALUE) {
        if (atomicStrong_.compare_exchange_weak(
                cur, 1, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            outCount = INITIAL_PRIMARY_VALUE;
            return true;
        }
    }
    DecWeakRefCount(objectId);
    return false;
}

bool RefCounter::AttemptIncStrong(const void *objectId)
{
    int outCount = 0;
    if (AttemptIncStrongRef(objectId, outCount)) {
        SetAttemptAcquire();
        return true;
    }
    return false;
}

bool RefCounter::IsLifeTimeExtended()
{
    return (atomicFlags_.load(std::memory_order_relaxed) & FLAG_EXTEND_LIFE_TIME) != 0u;
}

void RefCounter::ExtendObjectLifetime()
{
    atomicFlags_.fetch_or(FLAG_EXTEND_LIFE_TIME, std::memory_order_relaxed);
}

WeakRefCounter::WeakRefCounter(RefCounter *counter, void *cookie)
    : atomicWeak_(0), refCounter_(counter), cookie_(cookie)
{
    if (refCounter_ != nullptr) {
        refCounter_->IncRefCount();
    }
}

WeakRefCounter::~WeakRefCounter()
{
    if (refCounter_ != nullptr) {
        refCounter_->DecRefCount();
        refCounter_ = nullptr;
    }
}

void *WeakRefCounter::GetRefPtr()
{
    if (refCounter_ != nullptr && refCounter_->IsRefPtrValid()) {
        return cookie_;
    }
    return nullptr;
}

void WeakRefCounter::IncWeakRefCount(const void *objectId)
{
    if (atomicWeak_.fetch_add(1, std::memory_order_relaxed) == 0 && refCounter_ != nullptr) {
        refCounter_->IncWeakRefCount(objectId);
    }
}

void WeakRefCounter::DecWeakRefCount(const void *objectId)
{
    if (atomicWeak_.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        if (refCounter_ != nullptr) {
            refCounter_->DecWeakRefCount(objectId);
        }
        delete this;
    }
}

int WeakRefCounter::GetWeakRefCount() const
{
    return atomicWeak_.load(std::memory_order_relaxed);
}

bool WeakRefCounter::AttemptIncStrongRef(const void *objectId)
{
    int unuse = 0;
    return (refCounter_ != nullptr) && refCounter_->AttemptIncStrongRef(objectId, unuse);
}

RefBase::RefBase() : refs_(new RefCounter())
{
    refs_->SetCallback([this]() { this->RefPtrCallback(); });
}

RefBase::RefBase(const RefBase &) : refs_(new RefCounter())
{
    refs_->SetCallback([this]() { this->RefPtrCallback(); });
}

RefBase &RefBase::operator=(const RefBase &)
{
    if (refs_ != nullptr) {
        refs_->RemoveCallback();
        refs_->DecRefCount();
    }
    refs_ = new RefCounter();
    refs_->SetCallback([this]() { this->RefPtrCallback(); });
    return *this;
}

RefBase::RefBase(RefBase &&other) noexcept : refs_(other.refs_)
{
    other.refs_ = nullptr;
    if (refs_ != nullptr) {
        refs_->SetCallback([this]() { this->RefPtrCallback(); });
    }
}

RefBase &RefBase::operator=(RefBase &&other) noexcept
{
    if (this != &other) {
        if (refs_ != nullptr) {
            refs_->RemoveCallback();
            refs_->DecRefCount();
        }
        refs_ = other.refs_;
        other.refs_ = nullptr;
        if (refs_ != nullptr) {
            refs_->SetCallback([this]() { this->RefPtrCallback(); });
        }
    }
    return *this;
}

RefBase::~RefBase()
{
    if (refs_ != nullptr) {
        refs_->RemoveCallback();
        refs_->DecRefCount();
        refs_ = nullptr;
    }
}

void RefBase::RefPtrCallback()
{
    delete this;
}

void RefBase::ExtendObjectLifetime()
{
    if (refs_ != nullptr) {
        refs_->ExtendObjectLifetime();
    }
}

void RefBase::IncStrongRef(const void *objectId)
{
    if (refs_ == nullptr) {
        return;
    }
    refs_->IncWeakRefCount(objectId);
    const int cur = refs_->IncStrongRefCount(objectId);
    if (cur == INITIAL_PRIMARY_VALUE) {
        OnFirstStrongRef(objectId);
    }
}

void RefBase::DecStrongRef(const void *objectId)
{
    RefCounter *const r = refs_;
    if (r == nullptr) {
        return;
    }
    r->IncRefCount();
    const int cur = r->DecStrongRefCount(objectId);
    if (cur == 1) {
        OnLastStrongRef(objectId);
        if (!r->IsLifeTimeExtended() && r->IsRefPtrValid()) {
            this->RefPtrCallback();
        }
    }
    r->DecWeakRefCount(objectId);
    r->DecRefCount();
}

int RefBase::GetSptrRefCount()
{
    return (refs_ != nullptr) ? refs_->GetStrongRefCount() : 0;
}

WeakRefCounter *RefBase::CreateWeakRef(void *cookie)
{
    return (refs_ != nullptr) ? new WeakRefCounter(refs_, cookie) : nullptr;
}

RefCounter *RefBase::GetRefCounter() const
{
    return refs_;
}

void RefBase::IncWeakRef(const void *objectId)
{
    if (refs_ != nullptr) {
        refs_->IncWeakRefCount(objectId);
    }
}

void RefBase::DecWeakRef(const void *objectId)
{
    if (refs_ != nullptr) {
        refs_->DecWeakRefCount(objectId);
    }
}

int RefBase::GetWptrRefCount()
{
    return (refs_ != nullptr) ? refs_->GetWeakRefCount() : 0;
}

bool RefBase::AttemptAcquire(const void *objectId)
{
    if (refs_ == nullptr) {
        return false;
    }
    int count = 0;
    if (refs_->AttemptIncStrongRef(objectId, count)) {
        refs_->SetAttemptAcquire();
        if (count == INITIAL_PRIMARY_VALUE) {
            OnFirstStrongRef(objectId);
        }
        return true;
    }
    return false;
}

bool RefBase::AttemptIncStrongRef(const void *objectId)
{
    if (refs_ != nullptr && OnAttemptPromoted(objectId)) {
        int count = 0;
        if (refs_->AttemptIncStrongRef(objectId, count)) {
            if (count == INITIAL_PRIMARY_VALUE) {
                OnFirstStrongRef(objectId);
            }
            return true;
        }
    }
    return false;
}

bool RefBase::AttemptIncStrong(const void *objectId)
{
    return (refs_ != nullptr) && refs_->AttemptIncStrong(objectId);
}

bool RefBase::IsAttemptAcquireSet()
{
    return (refs_ != nullptr) && refs_->IsAttemptAcquireSet();
}

bool RefBase::IsExtendLifeTimeSet()
{
    return (refs_ != nullptr) && refs_->IsLifeTimeExtended();
}

void RefBase::OnFirstStrongRef(const void *) {}
void RefBase::OnLastStrongRef(const void *) {}
void RefBase::OnLastWeakRef(const void *) {}
bool RefBase::OnAttemptPromoted(const void *) { return true; }
bool RefBase::CanPromote() { return true; }

} // namespace OHOS
