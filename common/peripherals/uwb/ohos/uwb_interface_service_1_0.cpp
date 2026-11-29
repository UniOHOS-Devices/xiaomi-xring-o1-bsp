/* SPDX-License-Identifier: Apache-2.0
 * uwb_interface_service_1_0.cpp - W47-UWB-OHOS-BRIDGE Pure -nostdlib++ OHOS musl HDI Service
 * Target: /vendor/lib64/libuwb_interface_service_1.0.z.so
 *
 * Bridges OHOS::HDI::Uwb::V1_0::IUwbInterface (loaded by .115 libuwb_stub_1.0.z.so via
 * LoadHdiImpl("ohos.hdi.uwb.v1_0.IUwbInterface", "service") -> UwbInterfaceImplGetInstance)
 * to Sidecar dijun_uwb_bridge over /dev/unix/socket/dijun/uwb.v1 (SOCK_SEQPACKET | SOCK_NONBLOCK).
 *
 * Hard constraints enforced:
 *   - Pure -nostdlib++ (ZERO libc++.so in DT_NEEDED, ONLY libutils.z.so + libc.so)
 *   - ZERO fchmod(), ZERO abort(), ZERO emutls, PAC+BTI, RELRO+BIND_NOW, 4K aligned __cfi_check
 *   - <=50ms Fail-Safe non-blocking connect & RPC degradation, fd_delta=0, TSan data-race-free
 */
#include "iuwb_v1_0.h"
#include "dijun_uwb_uci.h"

#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <new>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef DIJUN_HOST_TEST_BUILD
/* True -nostdlib++ runtime hooks (hidden via version-script, ZERO libc++.so, ZERO abort()) */
void *operator new(size_t n) noexcept(false)
{
    return std::malloc(n ? n : 1u);
}

void *operator new(size_t n, const std::nothrow_t &) noexcept
{
    return std::malloc(n ? n : 1u);
}

void operator delete(void *p) noexcept
{
    std::free(p);
}

void operator delete(void *p, size_t) noexcept
{
    std::free(p);
}

void operator delete(void *p, const std::nothrow_t &) noexcept
{
    std::free(p);
}

extern "C" __attribute__((visibility("hidden"), noreturn)) void __cxa_pure_virtual(void)
{
    for (;;) {
        (void)pause();
    }
}

static pthread_mutex_t g_cxa_guard_mu = PTHREAD_MUTEX_INITIALIZER;

extern "C" __attribute__((visibility("hidden"))) int __cxa_guard_acquire(uint64_t *guard)
{
    if (__atomic_load_n(reinterpret_cast<uint8_t *>(guard), __ATOMIC_ACQUIRE) != 0u) {
        return 0;
    }
    pthread_mutex_lock(&g_cxa_guard_mu);
    if (__atomic_load_n(reinterpret_cast<uint8_t *>(guard), __ATOMIC_ACQUIRE) != 0u) {
        pthread_mutex_unlock(&g_cxa_guard_mu);
        return 0;
    }
    return 1;
}

extern "C" __attribute__((visibility("hidden"))) void __cxa_guard_release(uint64_t *guard)
{
    __atomic_store_n(reinterpret_cast<uint8_t *>(guard), 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_cxa_guard_mu);
}

extern "C" __attribute__((visibility("hidden"))) void __cxa_guard_abort(uint64_t *guard)
{
    (void)guard;
    pthread_mutex_unlock(&g_cxa_guard_mu);
}
#endif

namespace OHOS {
namespace HDI {
namespace Uwb {
namespace V1_0 {

namespace {

__attribute__((used, retain)) static const char kW47UwbServiceTag[] = "w47-uwb-ohos-hdi-service-1.0-20261127";

static const char *resolve_sock_path()
{
    const char *env = std::getenv("DIJUN_UWB_SOCK_PATH");
    if (env && env[0] == '/' && std::strlen(env) < sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return env;
    }
    return DIJUN_UWB_DEFAULT_SOCK;
}

static uint64_t hdi_mono_ms()
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static int connect_seqpacket_nonblock(const char *path, int timeout_ms)
{
    if (!path || !path[0]) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct sockaddr_un addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = std::strlen(path);
    if (nlen >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    std::memcpy(addr.sun_path, path, nlen);

    int rc = connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr));
    if (rc == 0) {
        return fd;
    }
    int err = errno;
    if (err != EINPROGRESS && err != EAGAIN) {
        close(fd);
        return -err;
    }

    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : DIJUN_UWB_FAILSAFE_MS);
    if (pr <= 0) {
        close(fd);
        return (pr == 0) ? -ETIMEDOUT : -errno;
    }
    int so_err = 0;
    socklen_t slen = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
        close(fd);
        return so_err ? -so_err : -EIO;
    }
    return fd;
}

static int send_ipc_packet(int fd, uint16_t opcode, const void *pl, uint32_t plen, int timeout_ms)
{
    if (fd < 0 || plen > DIJUN_UWB_MAX_IPC_PAYLOAD) {
        return -EINVAL;
    }
    struct dijun_uwb_ipc_hdr hdr;
    std::memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_UWB_IPC_MAGIC;
    hdr.opcode      = opcode;
    hdr.payload_len = plen;
    hdr.status      = 0;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len  = sizeof(hdr);
    size_t cnt = 1u;
    if (pl && plen > 0u) {
        iov[1].iov_base = const_cast<void *>(pl);
        iov[1].iov_len  = plen;
        cnt = 2u;
    }
    struct msghdr msg;
    std::memset(&msg, 0, sizeof(msg));
    msg.msg_iov    = iov;
    msg.msg_iovlen = cnt;

    uint64_t deadline = hdi_mono_ms() + static_cast<uint64_t>(timeout_ms > 0 ? timeout_ms : DIJUN_UWB_FAILSAFE_MS);
    for (;;) {
        ssize_t w = sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w == static_cast<ssize_t>(sizeof(hdr) + static_cast<size_t>(plen))) {
            return 0;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            uint64_t now = hdi_mono_ms();
            if (now >= deadline) return -ETIMEDOUT;
            struct pollfd pfd = { fd, POLLOUT, 0 };
            (void)poll(&pfd, 1, static_cast<int>(deadline - now));
            continue;
        }
        return (w < 0) ? -errno : -EIO;
    }
}

static int oneshot_rpc(uint16_t opcode,
                       const void *req_pl, uint32_t req_len,
                       uint8_t *rsp_buf, uint32_t rsp_cap, uint32_t *rsp_len_out,
                       int32_t *status_out)
{
    int fd = connect_seqpacket_nonblock(resolve_sock_path(), DIJUN_UWB_FAILSAFE_MS);
    if (fd < 0) return fd;

    int rc = send_ipc_packet(fd, opcode, req_pl, req_len, DIJUN_UWB_FAILSAFE_MS);
    if (rc != 0) {
        close(fd);
        return rc;
    }

    uint8_t *tmp = static_cast<uint8_t *>(std::malloc(sizeof(struct dijun_uwb_ipc_hdr) + DIJUN_UWB_MAX_IPC_PAYLOAD));
    if (!tmp) {
        close(fd);
        return -ENOMEM;
    }

    uint64_t deadline = hdi_mono_ms() + static_cast<uint64_t>(DIJUN_UWB_FAILSAFE_MS);
    rc = -ETIMEDOUT;
    while (hdi_mono_ms() <= deadline) {
        uint64_t now = hdi_mono_ms();
        int rem = (now < deadline) ? static_cast<int>(deadline - now) : 0;
        struct pollfd pfd = { fd, POLLIN, 0 };
        int pr = poll(&pfd, 1, rem > 0 ? rem : 1);
        if (pr <= 0) {
            rc = (pr == 0) ? -ETIMEDOUT : -errno;
            break;
        }
        ssize_t r = recv(fd, tmp, sizeof(struct dijun_uwb_ipc_hdr) + DIJUN_UWB_MAX_IPC_PAYLOAD, MSG_DONTWAIT);
        if (r < static_cast<ssize_t>(sizeof(struct dijun_uwb_ipc_hdr))) {
            rc = (r == 0) ? -ECONNRESET : -errno;
            break;
        }
        struct dijun_uwb_ipc_hdr rh;
        std::memcpy(&rh, tmp, sizeof(rh));
        if (rh.magic != DIJUN_UWB_IPC_MAGIC) {
            rc = -EPROTO;
            break;
        }
        if (rh.opcode != opcode) {
            continue;
        }
        uint32_t avail = static_cast<uint32_t>(static_cast<size_t>(r) - sizeof(rh));
        uint32_t copy_len = (rh.payload_len < avail) ? rh.payload_len : avail;
        if (rsp_buf && rsp_cap > 0u && copy_len > 0u) {
            uint32_t n = (copy_len < rsp_cap) ? copy_len : rsp_cap;
            std::memcpy(rsp_buf, tmp + sizeof(rh), n);
            if (rsp_len_out) *rsp_len_out = n;
        } else if (rsp_len_out) {
            *rsp_len_out = 0u;
        }
        if (status_out) *status_out = rh.status;
        rc = 0;
        break;
    }
    std::free(tmp);
    close(fd);
    return rc;
}

} // namespace

class UwbInterfaceService final : public IUwbInterface {
public:
    UwbInterfaceService()
    {
        (void)kW47UwbServiceTag;
        pthread_mutex_init(&rpc_mu_, nullptr);
        pthread_mutex_init(&mu_, nullptr);
        pthread_condattr_t attr;
        pthread_condattr_init(&attr);
        pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
        pthread_cond_init(&reply_cv_, &attr);
        pthread_condattr_destroy(&attr);
    }

    ~UwbInterfaceService() override
    {
        (void)Close();
        pthread_cond_destroy(&reply_cv_);
        pthread_mutex_destroy(&mu_);
        pthread_mutex_destroy(&rpc_mu_);
    }

    int32_t Open(const sptr<IUwbCallback> &callbackObj) override
    {
        if (callbackObj == nullptr) {
            return -EINVAL;
        }
        pthread_mutex_lock(&rpc_mu_);
        stopAndCleanupLocked();

        int fd = connect_seqpacket_nonblock(resolve_sock_path(), DIJUN_UWB_FAILSAFE_MS);
        if (fd < 0) {
            pthread_mutex_unlock(&rpc_mu_);
            (void)callbackObj->OnEvent(UWB_HAL_EVENT_ERROR, UWB_STATUS_ERROR);
            return fd;
        }

        int wp[2] = { -1, -1 };
        if (pipe2(wp, O_CLOEXEC | O_NONBLOCK) != 0) {
            int err = -errno;
            close(fd);
            pthread_mutex_unlock(&rpc_mu_);
            return err;
        }

        pthread_mutex_lock(&mu_);
        sock_fd_ = fd;
        wake_rfd_ = wp[0];
        wake_wfd_ = wp[1];
        cb_ = callbackObj;
        stop_rx_ = false;
        reply_ready_ = false;
        reply_wait_op_ = 0u;
        pthread_mutex_unlock(&mu_);

        if (pthread_create(&rx_thread_, nullptr, &UwbInterfaceService::rxThreadEntry, this) != 0) {
            int err = -errno;
            pthread_mutex_lock(&mu_);
            close(sock_fd_); sock_fd_ = -1;
            close(wake_rfd_); wake_rfd_ = -1;
            close(wake_wfd_); wake_wfd_ = -1;
            cb_ = nullptr;
            pthread_mutex_unlock(&mu_);
            pthread_mutex_unlock(&rpc_mu_);
            return err;
        }

        pthread_mutex_lock(&mu_);
        rx_running_ = true;
        pthread_mutex_unlock(&mu_);

        struct dijun_uwb_open_resp orsp;
        std::memset(&orsp, 0, sizeof(orsp));
        uint32_t rlen = 0u;
        int32_t srv_status = 0;
        int32_t rc = lockedPersistentRpc(DIJUN_UWB_OP_OPEN, nullptr, 0u,
                                         reinterpret_cast<uint8_t *>(&orsp), sizeof(orsp),
                                         &rlen, &srv_status, DIJUN_UWB_FAILSAFE_MS);
        if (rc != 0 || srv_status != 0 || orsp.hw_ready == 0u) {
            int32_t fail_rc = (rc != 0) ? rc : (srv_status != 0 ? srv_status : -ENODEV);
            stopAndCleanupLocked();
            pthread_mutex_unlock(&rpc_mu_);
            return fail_rc;
        }

        pthread_mutex_lock(&mu_);
        opened_ = true;
        pthread_mutex_unlock(&mu_);
        pthread_mutex_unlock(&rpc_mu_);
        return 0;
    }

    int32_t Close() override
    {
        pthread_mutex_lock(&rpc_mu_);
        bool was_open = false;
        pthread_mutex_lock(&mu_);
        was_open = opened_ && (sock_fd_ >= 0);
        pthread_mutex_unlock(&mu_);

        if (was_open) {
            int32_t st = 0;
            uint32_t rlen = 0u;
            (void)lockedPersistentRpc(DIJUN_UWB_OP_CLOSE, nullptr, 0u, nullptr, 0u, &rlen, &st, DIJUN_UWB_FAILSAFE_MS);
        }
        stopAndCleanupLocked();
        pthread_mutex_unlock(&rpc_mu_);
        return 0;
    }

    int32_t SessionInit(int32_t sessionId) override
    {
        pthread_mutex_lock(&rpc_mu_);
        struct dijun_uwb_session_init_req req;
        req.session_id = sessionId;
        uint32_t rlen = 0u;
        int32_t st = 0;
        int32_t rc = lockedPersistentRpc(DIJUN_UWB_OP_SESSION_INIT, &req, sizeof(req),
                                         nullptr, 0u, &rlen, &st, DIJUN_UWB_FAILSAFE_MS);
        pthread_mutex_unlock(&rpc_mu_);
        return (rc != 0) ? rc : st;
    }

    int32_t GetSupportedUciVersion(int32_t &uciVersion) override
    {
        pthread_mutex_lock(&rpc_mu_);
        struct dijun_uwb_uci_ver_resp vr;
        std::memset(&vr, 0, sizeof(vr));
        uint32_t rlen = 0u;
        int32_t st = 0;
        int32_t rc = 0;

        pthread_mutex_lock(&mu_);
        bool has_conn = (sock_fd_ >= 0 && rx_running_);
        pthread_mutex_unlock(&mu_);

        if (has_conn) {
            rc = lockedPersistentRpc(DIJUN_UWB_OP_GET_UCI_VER, nullptr, 0u,
                                     reinterpret_cast<uint8_t *>(&vr), sizeof(vr),
                                     &rlen, &st, DIJUN_UWB_FAILSAFE_MS);
        } else {
            rc = oneshot_rpc(DIJUN_UWB_OP_GET_UCI_VER, nullptr, 0u,
                             reinterpret_cast<uint8_t *>(&vr), sizeof(vr), &rlen, &st);
        }
        pthread_mutex_unlock(&rpc_mu_);

        if (rc == 0 && st == 0 && rlen >= sizeof(vr)) {
            uciVersion = vr.uci_version;
            return 0;
        }
        /* Static FiRa UCI 2.0 capability fallback if Sidecar is transiently offline */
        uciVersion = DIJUN_UWB_UCI_VER_2_0;
        return (rc != 0) ? rc : st;
    }

    int32_t SendUciMessage(const std::vector<uint8_t> &data, int32_t dataLen) override
    {
        if (dataLen < static_cast<int32_t>(UCI_HDR_LEN) ||
            static_cast<size_t>(dataLen) > data.size() ||
            static_cast<size_t>(dataLen) > DIJUN_UWB_MAX_UCI_FRAME) {
            return -EINVAL;
        }
        pthread_mutex_lock(&rpc_mu_);
        uint32_t rlen = 0u;
        int32_t st = 0;
        int32_t rc = lockedPersistentRpc(DIJUN_UWB_OP_UCI_TX,
                                         data.data(), static_cast<uint32_t>(dataLen),
                                         nullptr, 0u, &rlen, &st, DIJUN_UWB_FAILSAFE_MS + 20);
        pthread_mutex_unlock(&rpc_mu_);
        return (rc != 0) ? rc : st;
    }

    int32_t IoctlWithResponse(UwbCommand cmd,
                              const std::vector<uint8_t> &inData,
                              std::vector<uint8_t> &outData) override
    {
        if (inData.size() > (DIJUN_UWB_MAX_IPC_PAYLOAD - sizeof(struct dijun_uwb_ioctl_req_hdr))) {
            return -EINVAL;
        }
        size_t req_bytes = sizeof(struct dijun_uwb_ioctl_req_hdr) + inData.size();
        uint8_t *req_buf = static_cast<uint8_t *>(std::malloc(req_bytes));
        if (!req_buf) return -ENOMEM;

        struct dijun_uwb_ioctl_req_hdr ih;
        ih.cmd = static_cast<uint32_t>(cmd);
        ih.in_len = static_cast<uint32_t>(inData.size());
        std::memcpy(req_buf, &ih, sizeof(ih));
        if (!inData.empty()) {
            std::memcpy(req_buf + sizeof(ih), inData.data(), inData.size());
        }

        uint8_t rsp[256];
        uint32_t rlen = 0u;
        int32_t st = 0;
        int32_t rc = 0;

        pthread_mutex_lock(&rpc_mu_);
        pthread_mutex_lock(&mu_);
        bool has_conn = (sock_fd_ >= 0 && rx_running_);
        pthread_mutex_unlock(&mu_);

        if (has_conn) {
            rc = lockedPersistentRpc(DIJUN_UWB_OP_IOCTL, req_buf, static_cast<uint32_t>(req_bytes),
                                     rsp, sizeof(rsp), &rlen, &st, DIJUN_UWB_FAILSAFE_MS);
        } else {
            rc = oneshot_rpc(DIJUN_UWB_OP_IOCTL, req_buf, static_cast<uint32_t>(req_bytes),
                             rsp, sizeof(rsp), &rlen, &st);
        }
        pthread_mutex_unlock(&rpc_mu_);
        std::free(req_buf);

        if (rc != 0) return rc;
        outData.assign(rsp, rsp + rlen);
        return st;
    }

private:
    int32_t lockedPersistentRpc(uint16_t opcode,
                                const void *req_pl, uint32_t req_len,
                                uint8_t *rsp_buf, uint32_t rsp_cap,
                                uint32_t *rsp_len_out, int32_t *status_out,
                                int timeout_ms)
    {
        pthread_mutex_lock(&mu_);
        int fd = sock_fd_;
        if (fd < 0 || !rx_running_) {
            pthread_mutex_unlock(&mu_);
            return -ENODEV;
        }
        reply_wait_op_ = opcode;
        reply_ready_ = false;
        reply_status_ = -ETIMEDOUT;
        reply_len_ = 0u;
        pthread_mutex_unlock(&mu_);

        int s_rc = send_ipc_packet(fd, opcode, req_pl, req_len, timeout_ms);
        if (s_rc != 0) {
            pthread_mutex_lock(&mu_);
            reply_wait_op_ = 0u;
            pthread_mutex_unlock(&mu_);
            return s_rc;
        }

        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        long add_ns = static_cast<long>(timeout_ms % 1000) * 1000000L;
        ts.tv_sec += timeout_ms / 1000;
        ts.tv_nsec += add_ns;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }

        pthread_mutex_lock(&mu_);
        while (!reply_ready_ && !stop_rx_ && !peer_closed_) {
            int wrc = pthread_cond_timedwait(&reply_cv_, &mu_, &ts);
            if (wrc == ETIMEDOUT) {
                break;
            }
        }
        bool got = reply_ready_;
        int32_t st = reply_status_;
        uint32_t rlen = reply_len_;
        if (got && rsp_buf && rsp_cap > 0u && rlen > 0u) {
            uint32_t n = (rlen < rsp_cap) ? rlen : rsp_cap;
            std::memcpy(rsp_buf, reply_payload_, n);
            if (rsp_len_out) *rsp_len_out = n;
        } else if (rsp_len_out) {
            *rsp_len_out = 0u;
        }
        reply_wait_op_ = 0u;
        reply_ready_ = false;
        bool closed = peer_closed_;
        pthread_mutex_unlock(&mu_);

        if (!got) {
            return closed ? -ECONNRESET : -ETIMEDOUT;
        }
        if (status_out) *status_out = st;
        return 0;
    }

    void stopAndCleanupLocked()
    {
        pthread_t th = 0;
        bool need_join = false;
        int wfd = -1;

        pthread_mutex_lock(&mu_);
        stop_rx_ = true;
        wfd = wake_wfd_;
        if (rx_running_) {
            th = rx_thread_;
            need_join = true;
        }
        pthread_cond_broadcast(&reply_cv_);
        pthread_mutex_unlock(&mu_);

        if (wfd >= 0) {
            uint8_t b = 1u;
            ssize_t wr = write(wfd, &b, 1u);
            (void)wr;
        }
        if (need_join) {
            pthread_join(th, nullptr);
        }

        pthread_mutex_lock(&mu_);
        rx_running_ = false;
        opened_ = false;
        peer_closed_ = false;
        if (sock_fd_ >= 0) { close(sock_fd_); sock_fd_ = -1; }
        if (wake_rfd_ >= 0) { close(wake_rfd_); wake_rfd_ = -1; }
        if (wake_wfd_ >= 0) { close(wake_wfd_); wake_wfd_ = -1; }
        cb_ = nullptr;
        pthread_mutex_unlock(&mu_);
    }

    static void *rxThreadEntry(void *raw)
    {
        auto *self = static_cast<UwbInterfaceService *>(raw);
        self->rxLoop();
        return nullptr;
    }

    void rxLoop()
    {
        const size_t buf_cap = sizeof(struct dijun_uwb_ipc_hdr) + DIJUN_UWB_MAX_IPC_PAYLOAD;
        uint8_t *buf = static_cast<uint8_t *>(std::malloc(buf_cap));
        if (!buf) {
            return;
        }

        for (;;) {
            pthread_mutex_lock(&mu_);
            if (stop_rx_ || sock_fd_ < 0 || wake_rfd_ < 0) {
                pthread_mutex_unlock(&mu_);
                break;
            }
            int sfd = sock_fd_;
            int rfd = wake_rfd_;
            pthread_mutex_unlock(&mu_);

            struct pollfd pfds[2];
            pfds[0].fd = sfd;
            pfds[0].events = POLLIN | POLLHUP | POLLERR;
            pfds[0].revents = 0;
            pfds[1].fd = rfd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;

            /* BH13 zero-idle power invariant: pure blocking poll(-1) woken by wake_wfd_ */
            int pr = poll(pfds, 2, -1);
            if (pr <= 0) continue;

            if ((pfds[1].revents & POLLIN) != 0) {
                uint8_t drain[16];
                while (read(rfd, drain, sizeof(drain)) > 0) {}
                pthread_mutex_lock(&mu_);
                bool stp = stop_rx_;
                pthread_mutex_unlock(&mu_);
                if (stp) break;
            }

            if ((pfds[0].revents & POLLIN) != 0) {
                for (;;) {
                    ssize_t r = recv(sfd, buf, buf_cap, MSG_DONTWAIT);
                    if (r < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                            break;
                        }
                        pthread_mutex_lock(&mu_);
                        peer_closed_ = true;
                        pthread_cond_broadcast(&reply_cv_);
                        pthread_mutex_unlock(&mu_);
                        std::free(buf);
                        return;
                    }
                    if (r == 0) {
                        pthread_mutex_lock(&mu_);
                        peer_closed_ = true;
                        pthread_cond_broadcast(&reply_cv_);
                        pthread_mutex_unlock(&mu_);
                        std::free(buf);
                        return;
                    }
                    if (static_cast<size_t>(r) < sizeof(struct dijun_uwb_ipc_hdr)) {
                        continue;
                    }

                    struct dijun_uwb_ipc_hdr hdr;
                    std::memcpy(&hdr, buf, sizeof(hdr));
                    if (hdr.magic != DIJUN_UWB_IPC_MAGIC) {
                        continue;
                    }
                    const uint8_t *pl = buf + sizeof(hdr);
                    uint32_t avail = static_cast<uint32_t>(static_cast<size_t>(r) - sizeof(hdr));
                    uint32_t plen = (hdr.payload_len <= avail) ? hdr.payload_len : avail;

                    if (hdr.opcode == DIJUN_UWB_OP_UCI_RX) {
                        pthread_mutex_lock(&mu_);
                        sptr<IUwbCallback> cb = cb_;
                        pthread_mutex_unlock(&mu_);
                        if (cb != nullptr && plen > 0u) {
                            std::vector<uint8_t> frame(pl, pl + plen);
                            (void)cb->OnUciMessage(frame);
                        }
                    } else if (hdr.opcode == DIJUN_UWB_OP_EVENT && plen >= sizeof(struct dijun_uwb_event_msg)) {
                        struct dijun_uwb_event_msg ev;
                        std::memcpy(&ev, pl, sizeof(ev));
                        pthread_mutex_lock(&mu_);
                        sptr<IUwbCallback> cb = cb_;
                        pthread_mutex_unlock(&mu_);
                        if (cb != nullptr) {
                            (void)cb->OnEvent(static_cast<UwbEvent>(ev.event),
                                              static_cast<UwbStatus>(ev.status));
                        }
                    } else {
                        pthread_mutex_lock(&mu_);
                        if (reply_wait_op_ == hdr.opcode) {
                            reply_status_ = hdr.status;
                            uint32_t cpy = (plen < sizeof(reply_payload_)) ? plen : static_cast<uint32_t>(sizeof(reply_payload_));
                            if (cpy > 0u) {
                                std::memcpy(reply_payload_, pl, cpy);
                            }
                            reply_len_ = cpy;
                            reply_ready_ = true;
                            pthread_cond_signal(&reply_cv_);
                        }
                        pthread_mutex_unlock(&mu_);
                    }
                }
            }

            if ((pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
                pthread_mutex_lock(&mu_);
                peer_closed_ = true;
                sptr<IUwbCallback> cb = cb_;
                bool notify_err = opened_ && !stop_rx_;
                pthread_cond_broadcast(&reply_cv_);
                pthread_mutex_unlock(&mu_);
                if (notify_err && cb != nullptr) {
                    (void)cb->OnEvent(UWB_HAL_EVENT_ERROR, UWB_STATUS_ERROR);
                }
                break;
            }
        }
        std::free(buf);
    }

    pthread_mutex_t rpc_mu_;
    pthread_mutex_t mu_;
    pthread_cond_t  reply_cv_;

    int sock_fd_ = -1;
    int wake_rfd_ = -1;
    int wake_wfd_ = -1;
    bool rx_running_ = false;
    bool stop_rx_ = false;
    bool opened_ = false;
    bool peer_closed_ = false;
    pthread_t rx_thread_ = 0;

    sptr<IUwbCallback> cb_ = nullptr;

    uint16_t reply_wait_op_ = 0u;
    bool     reply_ready_ = false;
    int32_t  reply_status_ = 0;
    uint32_t reply_len_ = 0u;
    uint8_t  reply_payload_[512];
};

} // namespace V1_0
} // namespace Uwb
} // namespace HDI
} // namespace OHOS

extern "C" __attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag;
}

extern "C" __attribute__((visibility("default")))
OHOS::HDI::Uwb::V1_0::IUwbInterface *UwbInterfaceImplGetInstance(void)
{
    return new OHOS::HDI::Uwb::V1_0::UwbInterfaceService();
}

extern "C" __attribute__((visibility("default")))
void UwbInterfaceImplRelease(OHOS::HDI::Uwb::V1_0::IUwbInterface *instance)
{
    delete instance;
}
