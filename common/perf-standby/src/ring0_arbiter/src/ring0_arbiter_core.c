/* SPDX-License-Identifier: Apache-2.0
 * ring0_arbiter_core.c - Module 2: Tri-OS Hardware Resource Ring-0 Audio Arbiter
 * (Chapter 7 Guardrail 4: VoLTE / Emergency Call < 5ms Preemption & Auto-Restore).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w41_fusion.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static const char *call_state_str(ring0_call_state_t st) {
    switch (st) {
        case RING0_CALL_IDLE:      return "IDLE";
        case RING0_CALL_RINGING:   return "RINGING";
        case RING0_CALL_ACTIVE:    return "ACTIVE";
        case RING0_CALL_EMERGENCY: return "EMERGENCY";
        default:                   return "UNKNOWN";
    }
}

static bool is_ring0_call(ring0_call_state_t st) {
    return (st == RING0_CALL_RINGING ||
            st == RING0_CALL_ACTIVE ||
            st == RING0_CALL_EMERGENCY);
}

static int fast_write_ctrl_fd(int *fd_slot, const char *path, const char *msg) {
    size_t len = strlen(msg);
    if (*fd_slot < 0) {
        int nfd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (nfd >= 0) {
            *fd_slot = nfd;
        }
    }
    if (*fd_slot >= 0) {
        (void)ftruncate(*fd_slot, 0);
        ssize_t w = pwrite(*fd_slot, msg, len, 0);
        if (w == (ssize_t)len) {
            return W41_OK;
        }
        close(*fd_slot);
        *fd_slot = -1;
    }
    return w41_write_text_direct(path, msg, len);
}

static void notify_dgram_nonblock(const char *sock_path, const char *payload) {
    if (!sock_path || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return;
    }
    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sfd < 0) {
        return;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    w41_str_copy(addr.sun_path, sizeof(addr.sun_path), sock_path);
    (void)sendto(sfd, payload, strlen(payload), MSG_DONTWAIT | MSG_NOSIGNAL,
                 (const struct sockaddr *)&addr, sizeof(addr));
    close(sfd);
}

static void persist_arbiter_status_locked(ring0_arbiter_t *arb) {
    char buf[768];
    int n = snprintf(
        buf, sizeof(buf),
        "{\"ok\":true,\"call_state\":\"%s\",\"ring0_locked\":%s,"
        "\"cs35l43_hmos_exclusive\":%s,\"mic_hmos_exclusive\":%s,"
        "\"anco_suspended\":%s,\"linux_suspended\":%s,"
        "\"anco_playing\":%s,\"linux_playing\":%s,\"wine_playing\":%s,"
        "\"preempt_count\":%llu,\"restore_count\":%llu,"
        "\"last_preempt_us\":%llu,\"max_preempt_us\":%llu}\n",
        call_state_str(arb->call_state),
        arb->ring0_locked ? "true" : "false",
        arb->cs35l43_owned_by_hmos_call ? "true" : "false",
        arb->mic_owned_by_hmos_call ? "true" : "false",
        arb->anco_suspended ? "true" : "false",
        arb->linux_suspended ? "true" : "false",
        arb->anco_stream_playing ? "true" : "false",
        arb->linux_stream_playing ? "true" : "false",
        arb->wine_stream_playing ? "true" : "false",
        (unsigned long long)arb->preempt_count,
        (unsigned long long)arb->restore_count,
        (unsigned long long)arb->last_preempt_latency_us,
        (unsigned long long)arb->max_preempt_latency_us);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)w41_write_text_direct(arb->status_path, buf, (size_t)n);
    }
}

int ring0_arbiter_init(ring0_arbiter_t *arb, const char *sysroot) {
    if (!arb) {
        return W41_ERR_ARG;
    }
    memset(arb, 0, sizeof(*arb));
    pthread_mutex_init(&arb->lock, NULL);
    arb->anco_ctrl_fd = -1;
    arb->linux_ctrl_fd = -1;
    arb->call_state = RING0_CALL_IDLE;

    w41_str_copy(arb->sysroot, sizeof(arb->sysroot), (sysroot && sysroot[0]) ? sysroot : "/");

    if (w41_join_root(arb->anco_ctrl_path, sizeof(arb->anco_ctrl_path),
                      arb->sysroot, RING0_ANCO_CTRL_REL) != W41_OK ||
        w41_join_root(arb->linux_ctrl_path, sizeof(arb->linux_ctrl_path),
                      arb->sysroot, RING0_LINUX_CTRL_REL) != W41_OK ||
        w41_join_root(arb->linux_sock_path, sizeof(arb->linux_sock_path),
                      arb->sysroot, "/data/linux-chroot/run/dijun_audio_arbiter.sock") != W41_OK ||
        w41_join_root(arb->status_path, sizeof(arb->status_path),
                      arb->sysroot, RING0_STATUS_REL) != W41_OK) {
        pthread_mutex_destroy(&arb->lock);
        return W41_ERR_NAMETOOLONG;
    }

    (void)fast_write_ctrl_fd(&arb->anco_ctrl_fd, arb->anco_ctrl_path,
                             "RING0_PREEMPT=0\nACTION=IDLE\n");
    (void)fast_write_ctrl_fd(&arb->linux_ctrl_fd, arb->linux_ctrl_path,
                             "RING0_PREEMPT=0\nACTION=IDLE\n");
    persist_arbiter_status_locked(arb);
    return W41_OK;
}

void ring0_arbiter_destroy(ring0_arbiter_t *arb) {
    if (!arb) {
        return;
    }
    pthread_mutex_lock(&arb->lock);
    if (arb->anco_ctrl_fd >= 0) {
        close(arb->anco_ctrl_fd);
        arb->anco_ctrl_fd = -1;
    }
    if (arb->linux_ctrl_fd >= 0) {
        close(arb->linux_ctrl_fd);
        arb->linux_ctrl_fd = -1;
    }
    pthread_mutex_unlock(&arb->lock);
    pthread_mutex_destroy(&arb->lock);
}

int ring0_arbiter_set_guest_streams(ring0_arbiter_t *arb,
                                    bool anco_playing, bool linux_playing, bool wine_playing) {
    if (!arb) {
        return W41_ERR_ARG;
    }
    pthread_mutex_lock(&arb->lock);
    if (arb->ring0_locked) {
        /* While Ring-0 VoLTE/Emergency owns CS35L43 & Mic, new guest stream attempts
         * are immediately held suspended and queued for post-call restoration if requested. */
        if (anco_playing) arb->saved_anco_playing = true;
        if (linux_playing) arb->saved_linux_playing = true;
        if (wine_playing) arb->saved_wine_playing = true;
        arb->anco_stream_playing = false;
        arb->linux_stream_playing = false;
        arb->wine_stream_playing = false;
        arb->anco_suspended = true;
        arb->linux_suspended = true;
    } else {
        arb->anco_stream_playing = anco_playing;
        arb->linux_stream_playing = linux_playing;
        arb->wine_stream_playing = wine_playing;
    }
    persist_arbiter_status_locked(arb);
    pthread_mutex_unlock(&arb->lock);
    return W41_OK;
}

int ring0_arbiter_on_call_state(ring0_arbiter_t *arb, ring0_call_state_t new_state,
                                uint64_t *out_latency_us) {
    if (!arb) {
        return W41_ERR_ARG;
    }
    pthread_mutex_lock(&arb->lock);
    uint64_t t0_us = w41_mono_us();
    bool was_call = is_ring0_call(arb->call_state);
    bool now_call = is_ring0_call(new_state);
    int rc = W41_OK;

    if (!was_call && now_call) {
        /* Entering Ring-0 VoLTE / Emergency Call: snapshot active guest streams ONLY once */
        arb->saved_anco_playing = arb->anco_stream_playing;
        arb->saved_linux_playing = arb->linux_stream_playing;
        arb->saved_wine_playing = arb->wine_stream_playing;

        arb->ring0_locked = true;
        arb->cs35l43_owned_by_hmos_call = true;
        arb->mic_owned_by_hmos_call = true;
        arb->anco_suspended = true;
        arb->linux_suspended = true;
        arb->anco_stream_playing = false;
        arb->linux_stream_playing = false;
        arb->wine_stream_playing = false;

        int rc1 = fast_write_ctrl_fd(
            &arb->anco_ctrl_fd, arb->anco_ctrl_path,
            "RING0_PREEMPT=1\nACTION=YIELD_CS35L43_AND_MIC\nOWNER=HMOS_VOLTE\n");
        int rc2 = fast_write_ctrl_fd(
            &arb->linux_ctrl_fd, arb->linux_ctrl_path,
            "RING0_PREEMPT=1\nACTION=SUSPEND_PIPEWIRE_WINE\nOWNER=HMOS_VOLTE\n");
        notify_dgram_nonblock(arb->linux_sock_path, "SUSPEND_RING0");
        if (rc1 != W41_OK) rc = rc1;
        else if (rc2 != W41_OK) rc = rc2;

        uint64_t dt_us = w41_mono_us() - t0_us;
        arb->last_preempt_latency_us = dt_us;
        if (dt_us > arb->max_preempt_latency_us) {
            arb->max_preempt_latency_us = dt_us;
        }
        arb->preempt_count++;
        if (out_latency_us) {
            *out_latency_us = dt_us;
        }
    } else if (was_call && !now_call) {
        /* Call ended (Hangup -> IDLE): release CS35L43 & Mic and restore previously active streams */
        arb->ring0_locked = false;
        arb->cs35l43_owned_by_hmos_call = false;
        arb->mic_owned_by_hmos_call = false;
        arb->anco_suspended = false;
        arb->linux_suspended = false;

        arb->anco_stream_playing = arb->saved_anco_playing;
        arb->linux_stream_playing = arb->saved_linux_playing;
        arb->wine_stream_playing = arb->saved_wine_playing;

        const char *anco_msg = arb->saved_anco_playing
            ? "RING0_PREEMPT=0\nACTION=RESUME_PREVIOUS\n"
            : "RING0_PREEMPT=0\nACTION=STAY_IDLE\n";
        const char *linux_msg = (arb->saved_linux_playing || arb->saved_wine_playing)
            ? "RING0_PREEMPT=0\nACTION=RESUME_PREVIOUS\n"
            : "RING0_PREEMPT=0\nACTION=STAY_IDLE\n";

        (void)fast_write_ctrl_fd(&arb->anco_ctrl_fd, arb->anco_ctrl_path, anco_msg);
        (void)fast_write_ctrl_fd(&arb->linux_ctrl_fd, arb->linux_ctrl_path, linux_msg);
        if (arb->saved_linux_playing || arb->saved_wine_playing) {
            notify_dgram_nonblock(arb->linux_sock_path, "RESUME_RING0");
        }

        arb->saved_anco_playing = false;
        arb->saved_linux_playing = false;
        arb->saved_wine_playing = false;
        arb->restore_count++;
        if (out_latency_us) {
            *out_latency_us = w41_mono_us() - t0_us;
        }
    } else {
        /* RINGING -> ACTIVE or IDLE -> IDLE: keep saved_* snapshot intact */
        if (out_latency_us) {
            *out_latency_us = w41_mono_us() - t0_us;
        }
        if (new_state == arb->call_state) {
            pthread_mutex_unlock(&arb->lock);
            return W41_OK;
        }
    }

    arb->call_state = new_state;
    persist_arbiter_status_locked(arb);
    pthread_mutex_unlock(&arb->lock);
    return rc;
}

int ring0_arbiter_format_status(ring0_arbiter_t *arb, char *out_json, size_t cap) {
    if (!arb || !out_json || cap < 128) {
        return W41_ERR_ARG;
    }
    pthread_mutex_lock(&arb->lock);
    int n = snprintf(
        out_json, cap,
        "{\"ok\":true,\"call_state\":\"%s\",\"ring0_locked\":%s,"
        "\"cs35l43_hmos_exclusive\":%s,\"mic_hmos_exclusive\":%s,"
        "\"anco_suspended\":%s,\"linux_suspended\":%s,"
        "\"anco_playing\":%s,\"linux_playing\":%s,\"wine_playing\":%s,"
        "\"preempt_count\":%llu,\"restore_count\":%llu,"
        "\"last_preempt_us\":%llu,\"max_preempt_us\":%llu}",
        call_state_str(arb->call_state),
        arb->ring0_locked ? "true" : "false",
        arb->cs35l43_owned_by_hmos_call ? "true" : "false",
        arb->mic_owned_by_hmos_call ? "true" : "false",
        arb->anco_suspended ? "true" : "false",
        arb->linux_suspended ? "true" : "false",
        arb->anco_stream_playing ? "true" : "false",
        arb->linux_stream_playing ? "true" : "false",
        arb->wine_stream_playing ? "true" : "false",
        (unsigned long long)arb->preempt_count,
        (unsigned long long)arb->restore_count,
        (unsigned long long)arb->last_preempt_latency_us,
        (unsigned long long)arb->max_preempt_latency_us);
    pthread_mutex_unlock(&arb->lock);
    return (n > 0 && (size_t)n < cap) ? W41_OK : W41_ERR_NAMETOOLONG;
}

int ring0_arbiter_handle_ipc_line(ring0_arbiter_t *arb, const char *cmd_line,
                                  char *reply, size_t reply_cap) {
    if (!arb || !cmd_line || !reply || reply_cap < 128) {
        return W41_ERR_ARG;
    }
    uint64_t lat = 0;
    if (strcmp(cmd_line, "CALL RINGING") == 0) {
        (void)ring0_arbiter_on_call_state(arb, RING0_CALL_RINGING, &lat);
        return ring0_arbiter_format_status(arb, reply, reply_cap);
    }
    if (strcmp(cmd_line, "CALL ACTIVE") == 0) {
        (void)ring0_arbiter_on_call_state(arb, RING0_CALL_ACTIVE, &lat);
        return ring0_arbiter_format_status(arb, reply, reply_cap);
    }
    if (strcmp(cmd_line, "CALL EMERGENCY") == 0) {
        (void)ring0_arbiter_on_call_state(arb, RING0_CALL_EMERGENCY, &lat);
        return ring0_arbiter_format_status(arb, reply, reply_cap);
    }
    if (strcmp(cmd_line, "CALL IDLE") == 0 || strcmp(cmd_line, "HANGUP") == 0) {
        (void)ring0_arbiter_on_call_state(arb, RING0_CALL_IDLE, &lat);
        return ring0_arbiter_format_status(arb, reply, reply_cap);
    }
    if (strncmp(cmd_line, "STREAMS ", 8) == 0) {
        bool a = (strstr(cmd_line, "anco=1") != NULL);
        bool l = (strstr(cmd_line, "linux=1") != NULL);
        bool w = (strstr(cmd_line, "wine=1") != NULL);
        (void)ring0_arbiter_set_guest_streams(arb, a, l, w);
        return ring0_arbiter_format_status(arb, reply, reply_cap);
    }
    if (strcmp(cmd_line, "STATUS") == 0) {
        return ring0_arbiter_format_status(arb, reply, reply_cap);
    }
    snprintf(reply, reply_cap, "{\"ok\":false,\"err\":\"unknown_cmd\"}");
    return W41_ERR_ARG;
}
