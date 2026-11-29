/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_wire_io.h - Unix Domain Socket (AF_UNIX SOCK_SEQPACKET) + SCM_RIGHTS
 *                       Framing Helpers for Layer B (Server) & Layer C (Client)
 *
 * Task: W44-VPU-V2-IMPL (100% pure offline NO_LOCK)
 *
 * Kept strictly OUTSIDE src/vpu_hw_core/ so libdijun_vpu_hw_core has ZERO
 * socket / sendmsg / recvmsg symbols.
 * ============================================================================ */

#ifndef DIJUN_VPU_WIRE_IO_H
#define DIJUN_VPU_WIRE_IO_H

#include "../vpu_hw_core/dijun_vpu_proto_v2.h"

#include <sys/socket.h>
#include <sys/uio.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline int dijun_vpu_send_msg(int sock, const struct dijun_vpu_hdr *hdr,
                                     const void *payload, const int *fds, uint16_t nfds)
{
    if (!hdr || nfds > DIJUN_VPU_MAX_FDS || hdr->payload_len > DIJUN_VPU_MAX_PAYLOAD) {
        return -EINVAL;
    }

    struct iovec iov[2];
    iov[0].iov_base = (void *)(uintptr_t)hdr;
    iov[0].iov_len  = sizeof(*hdr);
    iov[1].iov_base = (void *)(uintptr_t)payload;
    iov[1].iov_len  = hdr->payload_len;

    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * DIJUN_VPU_MAX_FDS)];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = (hdr->payload_len > 0u && payload != NULL) ? 2u : 1u;

    if (nfds > 0u && fds != NULL) {
        msg.msg_control = cbuf.buf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
        memcpy(CMSG_DATA(cm), fds, sizeof(int) * nfds);
    }

    for (;;) {
        ssize_t n = sendmsg(sock, &msg, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        return (n == (ssize_t)(sizeof(*hdr) + hdr->payload_len)) ? 0 : -EIO;
    }
}

static inline int dijun_vpu_recv_msg(int sock, struct dijun_vpu_hdr *out_hdr,
                                     void *payload, size_t payload_cap,
                                     int *out_fds, uint16_t *out_nfds)
{
    if (!out_hdr) return -EINVAL;
    if (out_nfds) *out_nfds = 0u;
    if (out_fds) {
        for (size_t i = 0u; i < DIJUN_VPU_MAX_FDS; i++) out_fds[i] = -1;
    }

    uint8_t raw[sizeof(struct dijun_vpu_hdr) + DIJUN_VPU_MAX_PAYLOAD];
    struct iovec iov;
    iov.iov_base = raw;
    iov.iov_len = sizeof(raw);

    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * DIJUN_VPU_MAX_FDS)];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1u;
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof(cbuf.buf);

    ssize_t n = -1;
    for (;;) {
        n = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        break;
    }
    if (n == 0) return -ECONNRESET;

    int rx_fds[DIJUN_VPU_MAX_FDS];
    uint16_t rx_nfds = 0u;
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#endif
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t data_len = (size_t)cm->cmsg_len - (size_t)CMSG_LEN(0);
            size_t cnt = data_len / sizeof(int);
            int tmp[DIJUN_VPU_MAX_FDS];
            size_t cpy = (cnt <= DIJUN_VPU_MAX_FDS) ? cnt : DIJUN_VPU_MAX_FDS;
            memcpy(tmp, CMSG_DATA(cm), cpy * sizeof(int));
            for (size_t i = 0u; i < cpy; i++) {
                if (rx_nfds < DIJUN_VPU_MAX_FDS) {
                    rx_fds[rx_nfds++] = tmp[i];
                } else if (tmp[i] >= 0) {
                    close(tmp[i]);
                }
            }
        }
    }

    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 ||
        (size_t)n < sizeof(struct dijun_vpu_hdr)) {
        for (uint16_t i = 0u; i < rx_nfds; i++) if (rx_fds[i] >= 0) close(rx_fds[i]);
        return -EPROTO;
    }

    memcpy(out_hdr, raw, sizeof(*out_hdr));
    if (out_hdr->magic != DIJUN_VPU_MAGIC ||
        (out_hdr->version != DIJUN_VPU_PROTO_VER &&
         out_hdr->version != DIJUN_VPU_PROTO_VER_V2) ||
        out_hdr->subsys != DIJUN_SUBSYS_VPU ||
        out_hdr->fd_count != rx_nfds ||
        (size_t)n != sizeof(*out_hdr) + (size_t)out_hdr->payload_len ||
        (size_t)out_hdr->payload_len > payload_cap) {
        for (uint16_t i = 0u; i < rx_nfds; i++) if (rx_fds[i] >= 0) close(rx_fds[i]);
        return -EPROTO;
    }

    if (out_hdr->payload_len > 0u && payload != NULL) {
        memcpy(payload, raw + sizeof(*out_hdr), out_hdr->payload_len);
    }
    if (out_fds && out_nfds) {
        for (uint16_t i = 0u; i < rx_nfds; i++) out_fds[i] = rx_fds[i];
        *out_nfds = rx_nfds;
    } else {
        for (uint16_t i = 0u; i < rx_nfds; i++) if (rx_fds[i] >= 0) close(rx_fds[i]);
    }
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPU_WIRE_IO_H */
