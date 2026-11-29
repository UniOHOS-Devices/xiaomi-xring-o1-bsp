/* SPDX-License-Identifier: Apache-2.0
 * libsecure_element_ca.c - OHOS musl Secure Element VDI (libsecure_element_ca.z.so)
 *
 * Matches .115 libsecure_element_ca_proxy.z.so EXACT 8 C symbols + 4096B __cfi_check:
 *   - VendorSecureElementOnStart
 *   - VendorSecureElementCaInit
 *   - VendorSecureElementCaUninit
 *   - VendorSecureElementCaGetAtr
 *   - VendorSecureElementCaOpenLogicalChannel
 *   - VendorSecureElementCaOpenBasicChannel
 *   - VendorSecureElementCaCloseChannel
 *   - VendorSecureElementCaTransmit
 *
 * Wave 4.9B BUG-NFC-3B closure:
 *   - Lazy UDS reconnection on /dev/unix/socket/dijun/ese.v1 so early-boot
 *     HdfSeInterfaceDriverInit succeeds even before Sidecar dijun_ese_bridge binds ese.v1;
 *   - Transparently issues DIJUN_ESE_MSG_INIT upon first real APDU/ATR/Channel operation
 *     or after bridge reconnect, while strictly propagating Fail-Closed errors
 *     (DIJUN_SE_ERR_UNAVAILABLE) when real hardware eSE1 is absent.
 *   - DT_NEEDED strictly [libc.so], zero fchmod, zero abort, zero emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include "dijun_nfc_hce_proto.h"

static pthread_mutex_t g_se_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_se_fd = -1;
static int g_se_init_requested = 0;
static int g_se_remote_inited = 0;
static uint32_t g_se_seq = 1U;

#ifndef DIJUN_HOST_TEST_BUILD
__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}
#endif

static const char *get_ese_sock_path(void)
{
    const char *env = getenv("DIJUN_ESE_SOCK");
    return (env && *env) ? env : DIJUN_ESE_SIDECAR_SOCK;
}

static int connect_ese_unix(const char *path, int timeout_ms)
{
    if (!path || strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);

    int rc = connect(fd, (struct sockaddr *)&sun, sizeof(sun));
    if (rc < 0 && errno == EINPROGRESS) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0) {
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            close(fd);
            return -1;
        }
    } else if (rc < 0) {
        close(fd);
        return -1;
    }

    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

static int write_full_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_full_fd(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n == 0) return -1;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static void close_conn_locked(void)
{
    if (g_se_fd >= 0) {
        close(g_se_fd);
        g_se_fd = -1;
    }
    g_se_remote_inited = 0;
}

static int ese_rpc_once_locked(uint16_t type, uint8_t p2_or_chan,
                               const uint8_t *req_pl, uint32_t req_len,
                               uint8_t *rsp_buf, uint32_t *rsp_len_inout,
                               uint8_t *out_chan)
{
    if (req_len > DIJUN_ESE_MAX_PAYLOAD) return DIJUN_SE_ERR_INVALID_ARG;
    if (g_se_fd < 0) {
        g_se_fd = connect_ese_unix(get_ese_sock_path(), 300);
        if (g_se_fd < 0) return DIJUN_SE_ERR_UNAVAILABLE;
        g_se_remote_inited = 0;
    }

    struct dijun_ese_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_ESE_MAGIC;
    hdr.type = type;
    hdr.p2_or_chan = p2_or_chan;
    hdr.seq = g_se_seq++;
    hdr.payload_len = req_len;

    if (write_full_fd(g_se_fd, &hdr, sizeof(hdr)) != 0 ||
        (req_len > 0U && req_pl && write_full_fd(g_se_fd, req_pl, req_len) != 0)) {
        close_conn_locked();
        return DIJUN_SE_ERR_IO;
    }

    struct dijun_ese_hdr rh;
    if (read_full_fd(g_se_fd, &rh, sizeof(rh)) != 0 ||
        rh.magic != DIJUN_ESE_MAGIC || rh.type != DIJUN_ESE_MSG_REPLY ||
        rh.seq != hdr.seq || rh.payload_len > DIJUN_ESE_MAX_PAYLOAD) {
        close_conn_locked();
        return DIJUN_SE_ERR_IO;
    }

    uint8_t tmp[DIJUN_ESE_MAX_PAYLOAD];
    if (rh.payload_len > 0U) {
        if (read_full_fd(g_se_fd, tmp, rh.payload_len) != 0) {
            close_conn_locked();
            return DIJUN_SE_ERR_IO;
        }
    }

    if (rsp_len_inout) {
        uint32_t cap = *rsp_len_inout;
        uint32_t cpy = (rh.payload_len <= cap) ? rh.payload_len : cap;
        if (rsp_buf && cpy > 0U) {
            memcpy(rsp_buf, tmp, cpy);
        }
        *rsp_len_inout = cpy;
    }
    if (out_chan) {
        *out_chan = rh.p2_or_chan;
    }
    return rh.status;
}

static int ese_rpc_locked(uint16_t type, uint8_t p2_or_chan,
                          const uint8_t *req_pl, uint32_t req_len,
                          uint8_t *rsp_buf, uint32_t *rsp_len_inout,
                          uint8_t *out_chan)
{
    uint32_t orig_cap = rsp_len_inout ? *rsp_len_inout : 0U;
    int rc = ese_rpc_once_locked(type, p2_or_chan, req_pl, req_len, rsp_buf, rsp_len_inout, out_chan);
    if (rc == DIJUN_SE_ERR_IO) {
        if (rsp_len_inout) *rsp_len_inout = orig_cap;
        rc = ese_rpc_once_locked(type, p2_or_chan, req_pl, req_len, rsp_buf, rsp_len_inout, out_chan);
    }
    return rc;
}

static int ese_ensure_inited_locked(void)
{
    if (g_se_remote_inited && g_se_fd >= 0) {
        return DIJUN_SE_OK;
    }
    int rc = ese_rpc_locked(DIJUN_ESE_MSG_INIT, 0U, NULL, 0U, NULL, NULL, NULL);
    if (rc == DIJUN_SE_OK) {
        g_se_remote_inited = 1;
    }
    return rc;
}

__attribute__((visibility("default")))
int VendorSecureElementOnStart(void)
{
    pthread_mutex_lock(&g_se_mu);
    int rc = ese_rpc_locked(DIJUN_ESE_MSG_ON_START, 0U, NULL, 0U, NULL, NULL, NULL);
    /* Succeed during early boot when ese.v1 is not yet bound; lazy reconnect handles ops */
    if (rc == DIJUN_SE_ERR_UNAVAILABLE || rc == DIJUN_SE_ERR_IO) {
        rc = DIJUN_SE_OK;
    }
    pthread_mutex_unlock(&g_se_mu);
    return (rc == DIJUN_SE_OK) ? 0 : rc;
}

__attribute__((visibility("default")))
int VendorSecureElementCaInit(void)
{
    pthread_mutex_lock(&g_se_mu);
    g_se_init_requested = 1;
    int rc = ese_rpc_locked(DIJUN_ESE_MSG_INIT, 0U, NULL, 0U, NULL, NULL, NULL);
    if (rc == DIJUN_SE_OK) {
        g_se_remote_inited = 1;
    } else if (g_se_fd < 0 && (rc == DIJUN_SE_ERR_UNAVAILABLE || rc == DIJUN_SE_ERR_IO)) {
        /* Early boot race: ese.v1 socket not yet listening -> defer INIT lazily to first op */
        g_se_remote_inited = 0;
        rc = DIJUN_SE_OK;
    }
    pthread_mutex_unlock(&g_se_mu);
    return (rc == DIJUN_SE_OK) ? 0 : rc;
}

__attribute__((visibility("default")))
int VendorSecureElementCaUninit(void)
{
    pthread_mutex_lock(&g_se_mu);
    g_se_init_requested = 0;
    if (g_se_fd >= 0) {
        (void)ese_rpc_once_locked(DIJUN_ESE_MSG_UNINIT, 0U, NULL, 0U, NULL, NULL, NULL);
    }
    close_conn_locked();
    pthread_mutex_unlock(&g_se_mu);
    return 0;
}

__attribute__((visibility("default")))
int VendorSecureElementCaGetAtr(uint8_t *atr, uint32_t *atrLen)
{
    if (!atr || !atrLen || *atrLen == 0U) return DIJUN_SE_ERR_INVALID_ARG;
    pthread_mutex_lock(&g_se_mu);
    if (g_se_init_requested && !g_se_remote_inited) {
        (void)ese_ensure_inited_locked();
    }
    int rc = ese_rpc_locked(DIJUN_ESE_MSG_GET_ATR, 0U, NULL, 0U, atr, atrLen, NULL);
    if (rc != DIJUN_SE_OK) {
        *atrLen = 0U;
    }
    pthread_mutex_unlock(&g_se_mu);
    return (rc == DIJUN_SE_OK) ? 0 : rc;
}

__attribute__((visibility("default")))
int VendorSecureElementCaOpenLogicalChannel(uint8_t *aid, uint32_t aidLen, uint8_t p2,
                                            uint8_t *rsp, uint32_t *rspLen, uint32_t *channelNum)
{
    if (!rsp || !rspLen || *rspLen == 0U || !channelNum) return DIJUN_SE_ERR_INVALID_ARG;
    if (aidLen > 0U && !aid) return DIJUN_SE_ERR_INVALID_ARG;
    uint8_t ch = 0U;
    uint32_t orig_cap = *rspLen;
    pthread_mutex_lock(&g_se_mu);
    int rc = ese_ensure_inited_locked();
    if (rc == DIJUN_SE_OK) {
        *rspLen = orig_cap;
        rc = ese_rpc_locked(DIJUN_ESE_MSG_OPEN_LOGICAL, p2, aid, aidLen, rsp, rspLen, &ch);
    } else {
        *rspLen = 0U;
    }
    pthread_mutex_unlock(&g_se_mu);
    *channelNum = (rc == DIJUN_SE_OK) ? (uint32_t)ch : 0U;
    return (rc == DIJUN_SE_OK) ? 0 : rc;
}

__attribute__((visibility("default")))
int VendorSecureElementCaOpenBasicChannel(uint8_t *aid, uint32_t aidLen,
                                          uint8_t *rsp, uint32_t *rspLen)
{
    if (!rsp || !rspLen || *rspLen == 0U) return DIJUN_SE_ERR_INVALID_ARG;
    if (aidLen > 0U && !aid) return DIJUN_SE_ERR_INVALID_ARG;
    uint32_t orig_cap = *rspLen;
    pthread_mutex_lock(&g_se_mu);
    int rc = ese_ensure_inited_locked();
    if (rc == DIJUN_SE_OK) {
        *rspLen = orig_cap;
        rc = ese_rpc_locked(DIJUN_ESE_MSG_OPEN_BASIC, 0U, aid, aidLen, rsp, rspLen, NULL);
    } else {
        *rspLen = 0U;
    }
    pthread_mutex_unlock(&g_se_mu);
    return (rc == DIJUN_SE_OK) ? 0 : rc;
}

__attribute__((visibility("default")))
int VendorSecureElementCaCloseChannel(uint32_t channelNum)
{
    if (channelNum > 255U) return DIJUN_SE_ERR_INVALID_ARG;
    pthread_mutex_lock(&g_se_mu);
    int rc = ese_rpc_locked(DIJUN_ESE_MSG_CLOSE_CHANNEL, (uint8_t)channelNum, NULL, 0U, NULL, NULL, NULL);
    pthread_mutex_unlock(&g_se_mu);
    return (rc == DIJUN_SE_OK) ? 0 : rc;
}

__attribute__((visibility("default")))
int VendorSecureElementCaTransmit(uint8_t *cmd, uint32_t cmdLen,
                                  uint8_t *rsp, uint32_t *rspLen)
{
    if (!cmd || cmdLen == 0U || !rsp || !rspLen || *rspLen == 0U) return DIJUN_SE_ERR_INVALID_ARG;
    uint32_t orig_cap = *rspLen;
    pthread_mutex_lock(&g_se_mu);
    int rc = ese_ensure_inited_locked();
    if (rc == DIJUN_SE_OK) {
        *rspLen = orig_cap;
        rc = ese_rpc_locked(DIJUN_ESE_MSG_TRANSMIT, 0U, cmd, cmdLen, rsp, rspLen, NULL);
    } else {
        *rspLen = 0U;
    }
    pthread_mutex_unlock(&g_se_mu);
    return (rc == DIJUN_SE_OK) ? 0 : rc;
}
