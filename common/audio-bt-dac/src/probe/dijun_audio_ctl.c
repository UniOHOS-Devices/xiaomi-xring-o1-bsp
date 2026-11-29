/* SPDX-License-Identifier: Apache-2.0
 * dijun_audio_ctl.c - Zero-daemon one-shot CLI controller & diagnostic probe for Post-W48
 * Full-Power Dual-Speaker Acoustics, Original/SpatialDap toggle, 200% Outdoor Boost, Landscape L/R,
 * External USB DAC Bit-Perfect state, and Wireless Lossless BT Grand Slam capabilities.
 * Pure C11 OHOS musl binary, zero abort(), zero fchmod(), PAC+BTI clean.
 */
#define _GNU_SOURCE
#include "dijun_sidecar_protocol.h"
#include "dijun_btaudio_offload_shim.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static int ctl_rpc(const char *sock_path, uint16_t opcode,
                   const void *req, uint32_t req_len,
                   void *resp, uint32_t resp_cap, uint32_t *out_len) {
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) { close(fd); return -ENAMETOOLONG; }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }

    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.subsys = DIJUN_SUBSYS_AUDIO;
    hdr.msg_type = DIJUN_MSG_REQ;
    hdr.opcode = opcode;
    hdr.req_id = 1u;
    hdr.payload_len = req_len;

    struct iovec siov[2] = {
        { .iov_base = &hdr, .iov_len = sizeof(hdr) },
        { .iov_base = (void *)req, .iov_len = req_len },
    };
    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov = siov;
    smsg.msg_iovlen = req_len ? 2 : 1;
    if (sendmsg(fd, &smsg, MSG_NOSIGNAL) != (ssize_t)(sizeof(hdr) + req_len)) {
        close(fd);
        return -EIO;
    }

    uint8_t rbuf[sizeof(struct dijun_sc_hdr) + 512];
    ssize_t rn = recv(fd, rbuf, sizeof(rbuf), 0);
    close(fd);
    if (rn < (ssize_t)sizeof(struct dijun_sc_hdr)) return -EPROTO;

    struct dijun_sc_hdr rhdr;
    memcpy(&rhdr, rbuf, sizeof(rhdr));
    if (rhdr.magic != DIJUN_SC_MAGIC || rhdr.req_id != 1u) return -EPROTO;
    if (rhdr.status != 0) return rhdr.status;
    if (rhdr.payload_len > 0u && resp && resp_cap >= rhdr.payload_len) {
        memcpy(resp, rbuf + sizeof(rhdr), rhdr.payload_len);
    }
    if (out_len) *out_len = rhdr.payload_len;
    return 0;
}

static void print_profile(const struct dijun_audio_profile_cfg *p, bool as_json) {
    const char *sm = (p->sound_mode == DIJUN_SOUND_MODE_SPATIAL_DAP) ? "spatial_dap" : "original";
    if (as_json) {
        printf("{\"speaker_full_power\":%u,\"calr_valid\":%u,\"b_amp_gain\":%u,\"t_amp_gain\":%u,"
               "\"b_dig_vol\":%u,\"t_dig_vol\":%u,\"outdoor_boost_200\":%u,\"sound_mode\":\"%s\","
               "\"spatial_dap_engine\":%u,\"auto_rotate_lr\":%u,\"rotation_deg\":%u,\"lr_swapped\":%u,"
               "\"usb_dac_bit_perfect\":%u,\"usb_dac_dop_dsd\":%u,\"headset_mute_ramp_ms\":%u}\n",
               p->speaker_full_power, p->calr_valid, p->active_b_amp_gain, p->active_t_amp_gain,
               p->active_b_dig_vol, p->active_t_dig_vol, p->outdoor_boost_200, sm,
               p->spatial_dap_engine_state, p->auto_rotate_lr, p->rotation_deg, p->lr_swapped_active,
               p->usb_dac_bit_perfect, p->usb_dac_dop_dsd, p->headset_mute_ramp_ms);
    } else {
        printf("audio_profile full_pwr=%u calr=%u gain=%u/%u dig=%u/%u outdoor200=%u "
               "sound=%s(eng=%u) rot=%u(swap=%u) usb_bp=%u dop=%u ramp=%ums\n",
               p->speaker_full_power, p->calr_valid, p->active_b_amp_gain, p->active_t_amp_gain,
               p->active_b_dig_vol, p->active_t_dig_vol, p->outdoor_boost_200,
               sm, p->spatial_dap_engine_state, p->rotation_deg, p->lr_swapped_active,
               p->usb_dac_bit_perfect, p->usb_dac_dop_dsd, p->headset_mute_ramp_ms);
    }
}

int main(int argc, char **argv) {
    const char *sock_path = getenv("DIJUN_AUDIO_SOCK_PATH");
    if (!sock_path || !sock_path[0]) sock_path = DIJUN_SC_SOCK_DIR "/audio.v1";
    bool as_json = false;
    bool query_profile = false;
    bool set_profile = false;
    bool query_dac = false;
    bool show_grandslam = false;

    int set_full_pwr = -1, set_outdoor = -1, set_sound = -1, set_rot = -1;
    int set_auto_lr = -1, set_usb_bp = -1, set_dop = -1, set_ramp = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) sock_path = argv[++i];
        else if (strcmp(argv[i], "--json") == 0) as_json = true;
        else if (strcmp(argv[i], "--get-profile") == 0 || strcmp(argv[i], "--status") == 0) query_profile = true;
        else if (strcmp(argv[i], "--usb-dac") == 0) query_dac = true;
        else if (strcmp(argv[i], "--bt-grandslam") == 0) show_grandslam = true;
        else if (strcmp(argv[i], "--full-power") == 0 && i + 1 < argc) { set_full_pwr = atoi(argv[++i]); set_profile = true; }
        else if (strcmp(argv[i], "--outdoor-200") == 0 && i + 1 < argc) { set_outdoor = atoi(argv[++i]); set_profile = true; }
        else if (strcmp(argv[i], "--sound-mode") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            set_sound = (strcmp(v, "spatial_dap") == 0 || strcmp(v, "1") == 0) ? 1 : 0;
            set_profile = true;
        }
        else if (strcmp(argv[i], "--rotation") == 0 && i + 1 < argc) { set_rot = atoi(argv[++i]); set_profile = true; }
        else if (strcmp(argv[i], "--auto-rotate-lr") == 0 && i + 1 < argc) { set_auto_lr = atoi(argv[++i]); set_profile = true; }
        else if (strcmp(argv[i], "--usb-bit-perfect") == 0 && i + 1 < argc) { set_usb_bp = atoi(argv[++i]); set_profile = true; }
        else if (strcmp(argv[i], "--usb-dop-dsd") == 0 && i + 1 < argc) { set_dop = atoi(argv[++i]); set_profile = true; }
        else if (strcmp(argv[i], "--ramp-ms") == 0 && i + 1 < argc) { set_ramp = atoi(argv[++i]); set_profile = true; }
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: dijun_audio_ctl [--sock PATH] [--json] [--get-profile] [--usb-dac] [--bt-grandslam]\n"
                   "       [--full-power 0|1] [--outdoor-200 0|1] [--sound-mode original|spatial_dap]\n"
                   "       [--rotation 0|90|180|270] [--auto-rotate-lr 0|1] [--usb-bit-perfect 0|1]\n");
            return 0;
        } else {
            fprintf(stderr, "ERR: unknown arg %s\n", argv[i]);
            return 2;
        }
    }

    if (show_grandslam) {
        uint8_t ie[11];
        dijun_bt_lhdcv5_get_source_ie(ie);
        uint32_t mask = dijun_bt_grandslam_local_cap_mask(true, true);
        printf("bt_grandslam codecs=LHDC_V5,L2HC,LDAC,LC3,AAC,SBC mask=0x%02x lhdcv5_ie=", mask);
        for (int k = 0; k < 11; k++) printf("%02x", ie[k]);
        printf("\n");
        if (!query_profile && !set_profile && !query_dac) return 0;
    }

    if (!query_profile && !set_profile && !query_dac) query_profile = true;

    if (set_profile) {
        struct dijun_audio_profile_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        int rc = ctl_rpc(sock_path, DIJUN_AUDIO_OP_GET_AUDIO_PROFILE, NULL, 0, &cfg, sizeof(cfg), NULL);
        if (rc != 0) { fprintf(stderr, "ERR: get_profile rc=%d\n", rc); return 1; }
        if (set_full_pwr >= 0) cfg.speaker_full_power = set_full_pwr ? 1u : 0u;
        if (set_outdoor >= 0)  cfg.outdoor_boost_200 = set_outdoor ? 1u : 0u;
        if (set_sound >= 0)    cfg.sound_mode = (uint32_t)set_sound;
        if (set_rot >= 0)      cfg.rotation_deg = (uint32_t)set_rot;
        if (set_auto_lr >= 0)  cfg.auto_rotate_lr = set_auto_lr ? 1u : 0u;
        if (set_usb_bp >= 0)   cfg.usb_dac_bit_perfect = set_usb_bp ? 1u : 0u;
        if (set_dop >= 0)      cfg.usb_dac_dop_dsd = set_dop ? 1u : 0u;
        if (set_ramp >= 0)     cfg.headset_mute_ramp_ms = (uint32_t)set_ramp;
        rc = ctl_rpc(sock_path, DIJUN_AUDIO_OP_SET_AUDIO_PROFILE, &cfg, sizeof(cfg), &cfg, sizeof(cfg), NULL);
        if (rc != 0) { fprintf(stderr, "ERR: set_profile rc=%d\n", rc); return 1; }
        print_profile(&cfg, as_json);
    } else if (query_profile) {
        struct dijun_audio_profile_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        int rc = ctl_rpc(sock_path, DIJUN_AUDIO_OP_GET_AUDIO_PROFILE, NULL, 0, &cfg, sizeof(cfg), NULL);
        if (rc != 0) { fprintf(stderr, "ERR: get_profile rc=%d\n", rc); return 1; }
        print_profile(&cfg, as_json);
    }

    if (query_dac) {
        struct dijun_usb_dac_state_resp dac;
        memset(&dac, 0, sizeof(dac));
        int rc = ctl_rpc(sock_path, DIJUN_AUDIO_OP_GET_USB_DAC_STATE, NULL, 0, &dac, sizeof(dac), NULL);
        if (rc != 0) { fprintf(stderr, "ERR: get_usb_dac rc=%d\n", rc); return 1; }
        if (as_json) {
            printf("{\"connected\":%u,\"card\":%d,\"bit_perfect\":%u,\"rate_hz\":%u,\"bits\":%u,"
                   "\"alsa_fmt\":%u,\"dop_dsd\":%u,\"max_rate_hz\":%u,\"name\":\"%s\",\"usb_id\":\"%s\"}\n",
                   dac.connected, dac.card_idx, dac.bit_perfect_active, dac.active_rate_hz, dac.active_bits,
                   dac.active_alsa_fmt, dac.dop_dsd_active, dac.max_rate_hz, dac.card_name, dac.usb_id);
        } else {
            printf("usb_dac conn=%u card=%d bp=%u rate=%uHz bits=%u fmt=%u dop=%u max=%uHz name=%s id=%s\n",
                   dac.connected, dac.card_idx, dac.bit_perfect_active, dac.active_rate_hz, dac.active_bits,
                   dac.active_alsa_fmt, dac.dop_dsd_active, dac.max_rate_hz, dac.card_name, dac.usb_id);
        }
    }
    return 0;
}
