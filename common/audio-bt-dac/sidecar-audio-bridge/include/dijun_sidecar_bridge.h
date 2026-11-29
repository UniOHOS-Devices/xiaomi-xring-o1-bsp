/* SPDX-License-Identifier: Apache-2.0
 * dijun_sidecar_bridge.h — Multi-endpoint 24B SOCK_SEQPACKET + SCM_RIGHTS + SO_PEERCRED
 * cross-runtime server with SessionReaper & Stage B audio.v1 backend.
 */
#ifndef DIJUN_SIDECAR_BRIDGE_H
#define DIJUN_SIDECAR_BRIDGE_H

#include "dijun_sidecar_protocol.h"
#include "xr_audio_backend.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_BRIDGE_ENDPOINTS    6
#define DIJUN_BRIDGE_MAX_SESSIONS 32
#define DIJUN_SESSION_MAX_STREAMS 8
#define DIJUN_SESSION_MAX_FDS     16

struct dijun_bridge_cfg {
    const char *sock_dir;       /* default "/dev/unix/socket/dijun" */
    uint32_t    stage_mask;
    bool        audio_only;     /* if true, bind only audio.v1 (xr_audio_server mode) */
    bool        mock_audio;     /* true for offline host ASan tests */
    bool        enable_extra_uid;
    uid_t       extra_allowed_uid;
    int         deny_endpoint_subsys; /* optional subsys where extra_allowed_uid is NOT allowed */
};

struct dijun_client_session {
    bool     active;
    int      fd;
    uint8_t  endpoint_subsys;
    uid_t    peer_uid;
    gid_t    peer_gid;
    pid_t    peer_pid;
    uint32_t audio_streams[DIJUN_SESSION_MAX_STREAMS];
    int      held_fds[DIJUN_SESSION_MAX_FDS];
    bool     owns_bt_offload;
    bool     owns_bt_lhdcv5;
};

struct dijun_bridge_server {
    struct dijun_bridge_cfg cfg;
    int      epoll_fd;
    int      listen_fds[DIJUN_BRIDGE_ENDPOINTS];
    uint8_t  listen_subsys[DIJUN_BRIDGE_ENDPOINTS];
    char     listen_paths[DIJUN_BRIDGE_ENDPOINTS][256];
    uint64_t start_mono_ms;

    struct dijun_client_session sessions[DIJUN_BRIDGE_MAX_SESSIONS];
    struct xr_audio_ctx audio;

    uint32_t active_sessions;
    uint32_t reaped_sessions;
    uint32_t reaped_streams;
    uint32_t rejected_FormatOrCred;
};

int  dijun_bridge_init(struct dijun_bridge_server *srv, const struct dijun_bridge_cfg *cfg);
int  dijun_bridge_poll_once(struct dijun_bridge_server *srv, int timeout_ms);
void dijun_bridge_shutdown(struct dijun_bridge_server *srv);

/* Client/test helper: send/recv 24B SEQPACKET frame with optional SCM_RIGHTS fds */
int dijun_sc_send_frame(int fd, const struct dijun_sc_hdr *hdr,
                        const void *payload, const int *fds, size_t fd_cnt);
int dijun_sc_recv_frame(int fd, struct dijun_sc_hdr *hdr,
                        void *payload_buf, size_t payload_cap,
                        int *out_fds, size_t max_fds, size_t *out_fd_cnt);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SIDECAR_BRIDGE_H */
