/* SPDX-License-Identifier: Apache-2.0
 * dp_ws_v2_core.c - Hardened Type-C DP-1 4K60 Workstation Guard Daemon v2:
 *   1. Strictly ZERO open/close on /dev/dri/card0 (only read-only /sys/class/drm/card0-DP-1/{status,edid,modes});
 *   2. Full binary EDID 1.3/1.4 + CTA-861 extension parser (4K60 VIC 97 / DTD & HDR10 ST2084 detection);
 *   3. Internal OLED BRI=0 pure-black 240Hz precision multi-touch trackpad mapping;
 *   4. Automatic dijun_smart_chg_daemon 80% bypass charging linkage ("dp" / BYPASS80 1);
 *   5. Single Type-C port wireless debug escape hatch liveness monitor (wlan0 + TCP debug listener)
 *      with degraded visibility protection & timeout / 5-finger emergency auto-fallback!
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_dp_ws_v2.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static float clamp_f32(float v, float lo, float hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

uint32_t dp2_audit_self_card0_fds(void) {
    uint32_t hits = 0;
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char p[128], tgt[W41R5_PATH_MAX];
        snprintf(p, sizeof(p), "/proc/self/fd/%s", de->d_name);
        ssize_t n = readlink(p, tgt, sizeof(tgt) - 1);
        if (n > 0) {
            tgt[n] = '\0';
            if (strstr(tgt, "card0") != NULL) {
                hits++;
            }
        }
    }
    closedir(d);
    return hits;
}

int dp2_parse_edid_bytes(const uint8_t *raw, size_t len, dp2_edid_info_t *out_info) {
    if (!out_info) return W41R5_ERR_ARG;
    memset(out_info, 0, sizeof(*out_info));
    if (!raw || len < 128U) return W41R5_ERR_IO;

    out_info->raw_bytes = (uint32_t)len;
    static const uint8_t kEdidMagic[8] = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 };
    if (memcmp(raw, kEdidMagic, 8) != 0) {
        return W41R5_ERR_IO;
    }
    out_info->valid_header = true;

    uint8_t sum = 0;
    for (size_t i = 0; i < 128U; ++i) sum = (uint8_t)(sum + raw[i]);
    out_info->checksum_ok = (sum == 0U);

    /* Decode 3-letter PNP Vendor ID at bytes 8..9 (big-endian 5-bit ASCII) */
    uint16_t mfg = (uint16_t)(((uint16_t)raw[8] << 8) | raw[9]);
    out_info->vendor_pnp[0] = (char)('@' + ((mfg >> 10) & 0x1FU));
    out_info->vendor_pnp[1] = (char)('@' + ((mfg >> 5) & 0x1FU));
    out_info->vendor_pnp[2] = (char)('@' + (mfg & 0x1FU));
    out_info->vendor_pnp[3] = '\0';

    /* Inspect 4 x 18-byte Detailed Timing / Monitor Descriptors at 54..125 */
    for (size_t d = 0; d < 4U; ++d) {
        const uint8_t *blk = raw + 54U + d * 18U;
        uint16_t pclk_10khz = (uint16_t)(blk[0] | ((uint16_t)blk[1] << 8));
        if (pclk_10khz != 0) {
            /* Detailed Timing Descriptor (DTD) */
            uint32_t hactive = (uint32_t)blk[2] | (((uint32_t)(blk[4] >> 4) & 0xFU) << 8);
            uint32_t hblank  = (uint32_t)blk[3] | (((uint32_t)blk[4] & 0xFU) << 8);
            uint32_t vactive = (uint32_t)blk[5] | (((uint32_t)(blk[7] >> 4) & 0xFU) << 8);
            uint32_t vblank  = (uint32_t)blk[6] | (((uint32_t)blk[7] & 0xFU) << 8);
            uint32_t htotal = hactive + hblank;
            uint32_t vtotal = vactive + vblank;
            uint32_t vhz = 60U;
            if (htotal > 0 && vtotal > 0) {
                uint64_t hz_num = (uint64_t)pclk_10khz * 10000ULL + ((uint64_t)htotal * vtotal / 2ULL);
                vhz = (uint32_t)(hz_num / ((uint64_t)htotal * vtotal));
            }
            if (out_info->pref_width == 0 && hactive >= 640U && vactive >= 480U) {
                out_info->pref_width = hactive;
                out_info->pref_height = vactive;
                out_info->pref_vrefresh_hz = vhz;
            }
            if (hactive >= 3840U && vactive >= 2160U && vhz >= 59U) {
                out_info->supports_4k60 = true;
            }
        } else if (blk[2] == 0 && blk[3] == 0xFC) {
            /* Monitor Name Descriptor (0xFC) */
            size_t ni = 0;
            for (size_t k = 5; k < 18 && ni + 1 < sizeof(out_info->monitor_name); ++k) {
                uint8_t ch = blk[k];
                if (ch == 0x0A || ch == 0x00) break;
                if (ch >= 0x20 && ch < 0x7F) {
                    out_info->monitor_name[ni++] = (char)ch;
                }
            }
            while (ni > 0 && out_info->monitor_name[ni - 1] == ' ') --ni;
            out_info->monitor_name[ni] = '\0';
        }
    }

    /* Parse CTA-861 Extension Block (if present at 128..255) for 4K60 VIC 97/107 & HDR10 PQ */
    uint8_t num_ext = raw[126];
    for (uint8_t e = 0; e < num_ext && (size_t)(e + 2U) * 128U <= len; ++e) {
        const uint8_t *ext = raw + (size_t)(e + 1U) * 128U;
        if (ext[0] != 0x02U) continue; /* CTA-861 tag */
        uint8_t dtd_off = ext[2];
        if (dtd_off < 4U || dtd_off > 127U) continue;
        size_t pos = 4U;
        while (pos < dtd_off) {
            uint8_t hdr = ext[pos++];
            uint8_t btag = (hdr >> 5) & 0x7U;
            uint8_t blen = hdr & 0x1FU;
            if (pos + blen > dtd_off) break;
            if (btag == 2U) { /* Video Data Block: Short Video Descriptors */
                for (uint8_t k = 0; k < blen; ++k) {
                    uint8_t vic = ext[pos + k] & 0x7FU;
                    if (vic == 97U || vic == 107U || vic == 118U) {
                        out_info->supports_4k60 = true;
                        if (out_info->pref_width < 3840U) {
                            out_info->pref_width = 3840U;
                            out_info->pref_height = 2160U;
                            out_info->pref_vrefresh_hz = 60U;
                        }
                    }
                }
            } else if (btag == 7U && blen >= 2U) { /* Use Extended Tag */
                uint8_t ext_tag = ext[pos];
                if (ext_tag == 0x06U && blen >= 3U) {
                    /* HDR Static Metadata Data Block: byte 2 bit 2 = SMPTE ST2084 (HDR10 PQ) */
                    uint8_t eotf = ext[pos + 1U];
                    if (eotf & 0x04U) {
                        out_info->supports_hdr10_pq = true;
                    }
                }
            }
            pos += blen;
        }
    }

    return out_info->checksum_ok ? W41R5_OK : W41R5_ERR_IO;
}

static void parse_dp_modes_and_edid_locked(dp2_workstation_t *ws, uint32_t *out_w, uint32_t *out_h, uint32_t *out_hz) {
    *out_w = DP2_DEFAULT_EXT_WIDTH;
    *out_h = DP2_DEFAULT_EXT_HEIGHT;
    *out_hz = 60U;

    uint8_t edid_raw[512];
    size_t edid_len = 0;
    if (w41r5_read_file(ws->dp_edid_path, edid_raw, sizeof(edid_raw), &edid_len) == W41R5_OK &&
        edid_len >= 128U) {
        if (dp2_parse_edid_bytes(edid_raw, edid_len, &ws->edid) == W41R5_OK) {
            if (ws->edid.supports_4k60) {
                *out_w = 3840U;
                *out_h = 2160U;
                *out_hz = 60U;
                return;
            }
            if (ws->edid.pref_width >= 640U && ws->edid.pref_height >= 480U) {
                *out_w = ws->edid.pref_width;
                *out_h = ws->edid.pref_height;
                *out_hz = ws->edid.pref_vrefresh_hz ? ws->edid.pref_vrefresh_hz : 60U;
            }
        }
    }

    char modes_buf[1024];
    if (w41r5_read_text(ws->dp_modes_path, modes_buf, sizeof(modes_buf), NULL) == W41R5_OK) {
        /* Prefer 3840x2160 -> 2560x1440 -> first valid WxH mode */
        if (strstr(modes_buf, "3840x2160") != NULL) {
            *out_w = 3840U; *out_h = 2160U; *out_hz = 60U;
        } else if (strstr(modes_buf, "2560x1440") != NULL) {
            *out_w = 2560U; *out_h = 1440U; *out_hz = 60U;
        } else {
            unsigned int mw = 0, mh = 0;
            if (sscanf(modes_buf, "%ux%u", &mw, &mh) == 2 &&
                mw >= 640U && mh >= 480U && mw <= 8192U && mh <= 8192U) {
                *out_w = mw;
                *out_h = mh;
            }
        }
    }
}

static bool has_debug_tcp_listener(const char *proc_tcp_txt) {
    if (!proc_tcp_txt || !proc_tcp_txt[0]) return false;
    /* Listen state in /proc/net/tcp{,6} is " 0A " with common wireless debug/admin hex ports:
     * :15B3 (5555 adbd/hdc), :2206 (8710 hdcd), :0016 (22 ssh), :1F56 (8022 sshd), :46A8 (18088 ws-ctl) */
    static const char *const kDebugPorts[] = { ":15B3 ", ":2206 ", ":0016 ", ":1F56 ", ":46A8 " };
    const char *p = proc_tcp_txt;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0 && llen < 512) {
            char line[512];
            memcpy(line, p, llen);
            line[llen] = '\0';
            if (strstr(line, " 0A ") != NULL) {
                for (size_t i = 0; i < sizeof(kDebugPorts) / sizeof(kDebugPorts[0]); ++i) {
                    if (strstr(line, kDebugPorts[i]) != NULL) return true;
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return false;
}

static bool check_escape_hatch_unlocked(const dp2_workstation_t *ws) {
    /* 1. Explicit operator override file */
    struct stat st;
    if (stat(ws->escape_override_path, &st) == 0 && S_ISREG(st.st_mode)) {
        return true;
    }
    /* 2. Check wlan0 operstate == "up" AND at least one active debug TCP listener */
    char oper[32] = {0};
    if (w41r5_read_text(ws->wlan_oper_path, oper, sizeof(oper), NULL) != W41R5_OK) {
        return false;
    }
    if (strstr(oper, "up") == NULL) {
        return false;
    }
    char tcp_buf[16384];
    if (w41r5_read_text(ws->proc_tcp_path, tcp_buf, sizeof(tcp_buf), NULL) == W41R5_OK &&
        has_debug_tcp_listener(tcp_buf)) {
        return true;
    }
    if (w41r5_read_text(ws->proc_tcp6_path, tcp_buf, sizeof(tcp_buf), NULL) == W41R5_OK &&
        has_debug_tcp_listener(tcp_buf)) {
        return true;
    }
    return false;
}

bool dp2_check_wireless_escape_hatch(dp2_workstation_t *ws) {
    if (!ws) return false;
    bool ok = check_escape_hatch_unlocked(ws);
    pthread_mutex_lock(&ws->lock);
    ws->wireless_escape_alive = ok;
    pthread_mutex_unlock(&ws->lock);
    return ok;
}

static const char *escape_state_name(dp2_escape_state_t s) {
    switch (s) {
        case DP2_ESC_STANDBY:               return "STANDBY";
        case DP2_ESC_WIRELESS_ALIVE:        return "WIRELESS_ALIVE";
        case DP2_ESC_DEGRADED_KEEP_VISIBLE: return "DEGRADED_KEEP_INTERNAL_VISIBLE";
        case DP2_ESC_TIMEOUT_AUTO_FALLBACK: return "TIMEOUT_AUTO_FALLBACK";
        case DP2_ESC_EMERGENCY_TRIGGERED:   return "EMERGENCY_TRIGGERED";
    }
    return "UNKNOWN";
}

static void persist_state_locked(dp2_workstation_t *ws) {
    ws->card0_fd_violations = dp2_audit_self_card0_fds();
    char esc_sc[64], esc_mon[64], esc_pnp[16];
    w41r5_json_escape(ws->saved_smart_chg_mode, esc_sc, sizeof(esc_sc));
    w41r5_json_escape(ws->edid.monitor_name[0] ? ws->edid.monitor_name : "Generic-DP-4K", esc_mon, sizeof(esc_mon));
    w41r5_json_escape(ws->edid.vendor_pnp[0] ? ws->edid.vendor_pnp : "UNK", esc_pnp, sizeof(esc_pnp));

    char json[1280];
    int n = snprintf(
        json, sizeof(json),
        "{\"ok\":true,\"version\":\"2.0-w41r5\",\"dp_connected\":%s,"
        "\"trackpad_240hz_bri0\":%s,\"bypass80_active\":%s,"
        "\"ext_width\":%u,\"ext_height\":%u,\"ext_refresh_hz\":%u,"
        "\"edid_4k60\":%s,\"edid_hdr10\":%s,\"edid_vendor\":\"%s\",\"edid_name\":\"%s\","
        "\"wireless_escape_alive\":%s,\"escape_state\":\"%s\","
        "\"auto_fallback_cnt\":%llu,\"card0_fd_violations\":%u,"
        "\"cursor_x\":%.1f,\"cursor_y\":%.1f,\"saved_brightness\":%ld,"
        "\"saved_smart_chg\":\"%s\",\"connect_cnt\":%llu,\"disconnect_cnt\":%llu,"
        "\"samples_240hz\":%llu}\n",
        ws->dp_connected ? "true" : "false",
        ws->trackpad_mode_active ? "true" : "false",
        ws->bypass80_active ? "true" : "false",
        ws->ext_width, ws->ext_height, ws->ext_refresh_hz,
        ws->edid.supports_4k60 ? "true" : "false",
        ws->edid.supports_hdr10_pq ? "true" : "false",
        esc_pnp, esc_mon,
        ws->wireless_escape_alive ? "true" : "false",
        escape_state_name(ws->escape_state),
        (unsigned long long)ws->auto_fallback_count,
        ws->card0_fd_violations,
        (double)ws->cursor_x, (double)ws->cursor_y,
        ws->saved_brightness, esc_sc,
        (unsigned long long)ws->hotplug_connect_count,
        (unsigned long long)ws->hotplug_disconnect_count,
        (unsigned long long)ws->samples_240hz_processed);
    if (n > 0 && (size_t)n < sizeof(json)) {
        if (strcmp(ws->last_persisted_json, json) == 0) {
            return;
        }
        if (w41r5_write_text_direct(ws->state_json_path, json, (size_t)n) == W41R5_OK) {
            w41r5_str_copy(ws->last_persisted_json, sizeof(ws->last_persisted_json), json);
        }
    }
}

int dp2_workstation_init(dp2_workstation_t *ws, const char *sysroot,
                         bool unattended_bri_zero, uint64_t escape_timeout_ms) {
    if (!ws) return W41R5_ERR_ARG;
    memset(ws, 0, sizeof(*ws));
    pthread_mutex_init(&ws->lock, NULL);

    ws->unattended_bri_zero_lock = unattended_bri_zero;
    ws->escape_timeout_ms = (escape_timeout_ms > 0) ? escape_timeout_ms : DP2_DEFAULT_ESCAPE_TIMEOUT_MS;
    ws->saved_brightness = DP2_DEFAULT_SAFE_RESTORE_BRI;
    w41r5_str_copy(ws->saved_smart_chg_mode, sizeof(ws->saved_smart_chg_mode), "auto");
    ws->ext_width = DP2_DEFAULT_EXT_WIDTH;
    ws->ext_height = DP2_DEFAULT_EXT_HEIGHT;
    ws->ext_refresh_hz = 60U;
    ws->cursor_x = (float)(DP2_DEFAULT_EXT_WIDTH / 2U);
    ws->cursor_y = (float)(DP2_DEFAULT_EXT_HEIGHT / 2U);

    w41r5_str_copy(ws->sysroot, sizeof(ws->sysroot), (sysroot && sysroot[0]) ? sysroot : "/");

    if (w41r5_join_root(ws->dp_status_path, sizeof(ws->dp_status_path), ws->sysroot, "/sys/class/drm/card0-DP-1/status") != W41R5_OK ||
        w41r5_join_root(ws->dp_edid_path, sizeof(ws->dp_edid_path), ws->sysroot, "/sys/class/drm/card0-DP-1/edid") != W41R5_OK ||
        w41r5_join_root(ws->dp_modes_path, sizeof(ws->dp_modes_path), ws->sysroot, "/sys/class/drm/card0-DP-1/modes") != W41R5_OK ||
        w41r5_join_root(ws->bri_path, sizeof(ws->bri_path), ws->sysroot, "/sys/class/backlight/panel0-backlight/brightness") != W41R5_OK ||
        w41r5_join_root(ws->smart_chg_mode_path, sizeof(ws->smart_chg_mode_path), ws->sysroot, "/data/vendor/dijun_smart_chg.mode") != W41R5_OK ||
        w41r5_join_root(ws->sovereign_sock_path, sizeof(ws->sovereign_sock_path), ws->sysroot, "/data/vendor/dijun/sovereign.sock") != W41R5_OK ||
        w41r5_join_root(ws->wlan_oper_path, sizeof(ws->wlan_oper_path), ws->sysroot, "/sys/class/net/wlan0/operstate") != W41R5_OK ||
        w41r5_join_root(ws->proc_tcp_path, sizeof(ws->proc_tcp_path), ws->sysroot, "/proc/net/tcp") != W41R5_OK ||
        w41r5_join_root(ws->proc_tcp6_path, sizeof(ws->proc_tcp6_path), ws->sysroot, "/proc/net/tcp6") != W41R5_OK ||
        w41r5_join_root(ws->escape_override_path, sizeof(ws->escape_override_path), ws->sysroot, "/data/vendor/dijun/fusion/dp_escape_override") != W41R5_OK ||
        w41r5_join_root(ws->emergency_flag_path, sizeof(ws->emergency_flag_path), ws->sysroot, "/data/local/tmp/.dp_emergency_fallback") != W41R5_OK ||
        w41r5_join_root(ws->state_json_path, sizeof(ws->state_json_path), ws->sysroot, "/data/vendor/dijun/fusion/dp_workstation.status") != W41R5_OK) {
        pthread_mutex_destroy(&ws->lock);
        return W41R5_ERR_NAMETOOLONG;
    }

    ws->wireless_escape_alive = check_escape_hatch_unlocked(ws);
    persist_state_locked(ws);
    return W41R5_OK;
}

static void restore_internal_and_chg_locked(dp2_workstation_t *ws) {
    ws->trackpad_mode_active = false;
    ws->tracking_active = false;

    char bri_buf[24];
    long restore_bri = ws->unattended_bri_zero_lock ? 0L : ws->saved_brightness;
    int bn = snprintf(bri_buf, sizeof(bri_buf), "%ld\n", restore_bri);
    if (bn > 0) {
        (void)w41r5_write_text_direct(ws->bri_path, bri_buf, (size_t)bn);
    }

    if (ws->bypass80_active) {
        ws->bypass80_active = false;
        char sc_buf[40];
        int sn = snprintf(sc_buf, sizeof(sc_buf), "%s\n", ws->saved_smart_chg_mode);
        if (sn > 0) {
            (void)w41r5_write_text_direct(ws->smart_chg_mode_path, sc_buf, (size_t)sn);
        }
        (void)w41r5_unix_send_cmd(ws->sovereign_sock_path, "BYPASS80 0", NULL, 0, 100);
    }
}

void dp2_workstation_destroy(dp2_workstation_t *ws) {
    if (!ws) return;
    pthread_mutex_lock(&ws->lock);
    if (ws->dp_connected || ws->trackpad_mode_active || ws->bypass80_active) {
        ws->dp_connected = false;
        restore_internal_and_chg_locked(ws);
        persist_state_locked(ws);
    }
    pthread_mutex_unlock(&ws->lock);
    pthread_mutex_destroy(&ws->lock);
}

int dp2_workstation_emergency_fallback(dp2_workstation_t *ws, dp2_escape_state_t reason) {
    if (!ws) return W41R5_ERR_ARG;
    pthread_mutex_lock(&ws->lock);
    ws->escape_state = reason;
    ws->auto_fallback_count++;
    restore_internal_and_chg_locked(ws);
    persist_state_locked(ws);
    pthread_mutex_unlock(&ws->lock);
    return W41R5_OK;
}

int dp2_workstation_set_connected(dp2_workstation_t *ws, bool connected,
                                  uint32_t ext_w, uint32_t ext_h, uint64_t now_ms) {
    if (!ws) return W41R5_ERR_ARG;

    /* Fast path (BH#13): when DP is unplugged and already disconnected, skip 16KB
     * /proc/net/tcp{,6} scans, /proc/self/fd audits, and status file rewrites! */
    pthread_mutex_lock(&ws->lock);
    if (!connected && !ws->dp_connected) {
        pthread_mutex_unlock(&ws->lock);
        return W41R5_OK;
    }
    pthread_mutex_unlock(&ws->lock);

    bool esc_ok = check_escape_hatch_unlocked(ws);

    pthread_mutex_lock(&ws->lock);
    ws->wireless_escape_alive = esc_ok;

    if (connected && !ws->dp_connected) {
        long cur_bri = -1;
        if (w41r5_read_long(ws->bri_path, &cur_bri) == W41R5_OK && cur_bri > 0 && cur_bri <= 16383L) {
            ws->saved_brightness = cur_bri;
        } else {
            ws->saved_brightness = DP2_DEFAULT_SAFE_RESTORE_BRI;
        }

        uint32_t parsed_w = 0, parsed_h = 0, parsed_hz = 60U;
        parse_dp_modes_and_edid_locked(ws, &parsed_w, &parsed_h, &parsed_hz);
        ws->ext_width = (ext_w >= 640U) ? ext_w : parsed_w;
        ws->ext_height = (ext_h >= 480U) ? ext_h : parsed_h;
        ws->ext_refresh_hz = parsed_hz;

        /* Save previous smart_chg mode & activate 80% Bypass ("dp") */
        char prev_mode[32] = {0};
        if (w41r5_read_text(ws->smart_chg_mode_path, prev_mode, sizeof(prev_mode), NULL) == W41R5_OK) {
            size_t ml = strlen(prev_mode);
            while (ml > 0 && (prev_mode[ml - 1] == '\n' || prev_mode[ml - 1] == '\r' || prev_mode[ml - 1] == ' ')) {
                prev_mode[--ml] = '\0';
            }
            if (ml > 0 && strcmp(prev_mode, "dp") != 0 && strcmp(prev_mode, "bypass80") != 0) {
                w41r5_str_copy(ws->saved_smart_chg_mode, sizeof(ws->saved_smart_chg_mode), prev_mode);
            }
        }
        (void)w41r5_write_text_direct(ws->smart_chg_mode_path, "dp\n", 3);
        (void)w41r5_unix_send_cmd(ws->sovereign_sock_path, "BYPASS80 1", NULL, 0, 100);
        ws->bypass80_active = true;

        /* Single Type-C Escape Hatch Gate:
         * Only lock internal OLED into BRI=0 pure-black trackpad if wireless escape hatch is alive
         * OR unattended_bri_zero_lock (silent test mode) is explicitly set! Otherwise keep low 5% BRI=819
         * so user never gets stranded on a single Type-C port without debug/touch visibility! */
        if (esc_ok || ws->unattended_bri_zero_lock) {
            (void)w41r5_write_text_direct(ws->bri_path, "0\n", 2);
            ws->trackpad_mode_active = true;
            ws->escape_state = DP2_ESC_WIRELESS_ALIVE;
            ws->escape_lost_since_ms = 0ULL;
        } else {
            char low_bri[16];
            int ln = snprintf(low_bri, sizeof(low_bri), "%ld\n", (long)DP2_DEFAULT_SAFE_RESTORE_BRI);
            if (ln > 0) (void)w41r5_write_text_direct(ws->bri_path, low_bri, (size_t)ln);
            ws->trackpad_mode_active = false;
            ws->escape_state = DP2_ESC_DEGRADED_KEEP_VISIBLE;
            ws->escape_lost_since_ms = now_ms;
        }

        ws->cursor_x = (float)(ws->ext_width / 2U);
        ws->cursor_y = (float)(ws->ext_height / 2U);
        ws->subpixel_rem_x = 0.0f;
        ws->subpixel_rem_y = 0.0f;
        ws->dp_connected = true;
        ws->hotplug_connect_count++;
    } else if (!connected && ws->dp_connected) {
        ws->dp_connected = false;
        ws->escape_state = DP2_ESC_STANDBY;
        ws->escape_lost_since_ms = 0ULL;
        restore_internal_and_chg_locked(ws);
        ws->hotplug_disconnect_count++;
    }

    persist_state_locked(ws);
    pthread_mutex_unlock(&ws->lock);
    return W41R5_OK;
}

int dp2_workstation_watchdog_tick(dp2_workstation_t *ws, uint64_t now_ms) {
    if (!ws) return W41R5_ERR_ARG;

    /* Check emergency fallback trigger file */
    struct stat st;
    if (stat(ws->emergency_flag_path, &st) == 0) {
        (void)unlink(ws->emergency_flag_path);
        return dp2_workstation_emergency_fallback(ws, DP2_ESC_EMERGENCY_TRIGGERED);
    }

    /* Fast path (BH#13): wireless escape watchdog is only needed while DP-1 is connected! */
    pthread_mutex_lock(&ws->lock);
    bool active_dp = (ws->dp_connected || ws->trackpad_mode_active);
    pthread_mutex_unlock(&ws->lock);
    if (!active_dp) {
        return W41R5_OK;
    }

    bool esc_ok = check_escape_hatch_unlocked(ws);
    pthread_mutex_lock(&ws->lock);
    ws->wireless_escape_alive = esc_ok;

    if (ws->dp_connected && ws->trackpad_mode_active) {
        if (esc_ok) {
            ws->escape_lost_since_ms = 0ULL;
            ws->escape_state = DP2_ESC_WIRELESS_ALIVE;
        } else {
            if (ws->escape_lost_since_ms == 0ULL) {
                ws->escape_lost_since_ms = now_ms;
            } else if (now_ms >= ws->escape_lost_since_ms &&
                       (now_ms - ws->escape_lost_since_ms) >= ws->escape_timeout_ms) {
                /* Wireless debug lost beyond timeout while single Type-C port is occupied by DP:
                 * Auto-fallback out of BRI=0 trackpad trap! */
                ws->escape_state = DP2_ESC_TIMEOUT_AUTO_FALLBACK;
                ws->auto_fallback_count++;
                restore_internal_and_chg_locked(ws);
                persist_state_locked(ws);
            }
        }
    }
    pthread_mutex_unlock(&ws->lock);
    return W41R5_OK;
}

int dp2_workstation_poll_hotplug(dp2_workstation_t *ws, uint64_t now_ms) {
    if (!ws) return W41R5_ERR_ARG;
    char status_buf[64];
    if (w41r5_read_text(ws->dp_status_path, status_buf, sizeof(status_buf), NULL) == W41R5_OK) {
        bool is_conn = false;
        if (strstr(status_buf, "disconnected") != NULL) {
            is_conn = false;
        } else if (strstr(status_buf, "connected") != NULL) {
            is_conn = true;
        }
        (void)dp2_workstation_set_connected(ws, is_conn, 0, 0, now_ms);
    }
    return dp2_workstation_watchdog_tick(ws, now_ms);
}

static void normalize_panel_xy(float raw_x, float raw_y, float *nx, float *ny) {
    if (raw_x > 4096.0f || raw_y > 4096.0f) {
        *nx = raw_x * 0.01f;
        *ny = raw_y * 0.01f;
    } else {
        *nx = raw_x;
        *ny = raw_y;
    }
}

int dp2_workstation_feed_touch_240hz(dp2_workstation_t *ws, const dp2_touch_sample_t *sample,
                                     dp2_pointer_out_t *out_ev) {
    if (!ws || !sample || !out_ev) return W41R5_ERR_ARG;
    memset(out_ev, 0, sizeof(*out_ev));

    /* 5-finger emergency fallback gesture */
    if (sample->finger_count >= 5U) {
        (void)dp2_workstation_emergency_fallback(ws, DP2_ESC_EMERGENCY_TRIGGERED);
        out_ev->gesture = DP2_GESTURE_EMERGENCY_RESTORE;
        return W41R5_OK;
    }

    pthread_mutex_lock(&ws->lock);
    if (!ws->trackpad_mode_active) {
        out_ev->cursor_x = ws->cursor_x;
        out_ev->cursor_y = ws->cursor_y;
        pthread_mutex_unlock(&ws->lock);
        return W41R5_OK;
    }

    ws->samples_240hz_processed++;
    float x0 = 0.0f, y0 = 0.0f, x1 = 0.0f, y1 = 0.0f;
    normalize_panel_xy(sample->x0, sample->y0, &x0, &y0);
    normalize_panel_xy(sample->x1, sample->y1, &x1, &y1);

    if (sample->is_down_edge || (!ws->tracking_active && sample->finger_count > 0)) {
        ws->tracking_active = true;
        ws->max_fingers_seen = sample->finger_count;
        ws->start_x0 = x0; ws->start_y0 = y0;
        ws->prev_x0 = x0;  ws->prev_y0 = y0;
        ws->prev_mid_x = (sample->finger_count >= 2) ? (0.5f * (x0 + x1)) : x0;
        ws->prev_mid_y = (sample->finger_count >= 2) ? (0.5f * (y0 + y1)) : y0;
        ws->total_travel_px = 0.0f;
        ws->gesture_start_us = sample->timestamp_us;
        ws->prev_sample_us = sample->timestamp_us;
        out_ev->cursor_x = ws->cursor_x;
        out_ev->cursor_y = ws->cursor_y;
        pthread_mutex_unlock(&ws->lock);
        return W41R5_OK;
    }

    if (sample->finger_count > ws->max_fingers_seen) {
        ws->max_fingers_seen = sample->finger_count;
        if (sample->finger_count >= 2) {
            ws->prev_mid_x = 0.5f * (x0 + x1);
            ws->prev_mid_y = 0.5f * (y0 + y1);
        }
    }

    if (sample->is_up_edge || sample->finger_count == 0) {
        uint64_t dur_us = (sample->timestamp_us >= ws->gesture_start_us)
            ? (sample->timestamp_us - ws->gesture_start_us) : 0ULL;
        if (ws->tracking_active) {
            if (ws->max_fingers_seen == 1 && dur_us <= 180000ULL && ws->total_travel_px < 12.0f) {
                out_ev->gesture = DP2_GESTURE_CLICK_LEFT;
            } else if (ws->max_fingers_seen == 2 && dur_us <= 220000ULL && ws->total_travel_px < 18.0f) {
                out_ev->gesture = DP2_GESTURE_CLICK_RIGHT;
            }
        }
        ws->tracking_active = false;
        ws->max_fingers_seen = 0;
        out_ev->cursor_x = ws->cursor_x;
        out_ev->cursor_y = ws->cursor_y;
        pthread_mutex_unlock(&ws->lock);
        return W41R5_OK;
    }

    uint64_t dt_us = (sample->timestamp_us > ws->prev_sample_us)
        ? (sample->timestamp_us - ws->prev_sample_us) : 4166ULL;
    float dt_ms = (float)dt_us * 0.001f;
    if (dt_ms < 0.5f) dt_ms = 0.5f;

    if (sample->finger_count == 1 && ws->max_fingers_seen == 1) {
        float raw_dx = x0 - ws->prev_x0;
        float raw_dy = y0 - ws->prev_y0;
        float dist = sqrtf(raw_dx * raw_dx + raw_dy * raw_dy);
        ws->total_travel_px += dist;

        float speed = clamp_f32(dist / dt_ms, 0.0f, 4.5f);
        float scale_base = (float)ws->ext_width / (float)DP2_INTERNAL_WIDTH;
        float gain = 0.55f * scale_base + 0.72f * speed;

        float eff_dx = raw_dx * gain + ws->subpixel_rem_x;
        float eff_dy = raw_dy * gain + ws->subpixel_rem_y;
        float step_x = (float)((int)eff_dx);
        float step_y = (float)((int)eff_dy);
        ws->subpixel_rem_x = eff_dx - step_x;
        ws->subpixel_rem_y = eff_dy - step_y;

        ws->cursor_x = clamp_f32(ws->cursor_x + step_x, 0.0f, (float)(ws->ext_width - 1U));
        ws->cursor_y = clamp_f32(ws->cursor_y + step_y, 0.0f, (float)(ws->ext_height - 1U));

        out_ev->gesture = DP2_GESTURE_MOVE;
        out_ev->delta_x = step_x;
        out_ev->delta_y = step_y;
    } else if (sample->finger_count == 2) {
        float mid_x = 0.5f * (x0 + x1);
        float mid_y = 0.5f * (y0 + y1);
        float mdx = mid_x - ws->prev_mid_x;
        float mdy = mid_y - ws->prev_mid_y;
        ws->total_travel_px += sqrtf(mdx * mdx + mdy * mdy);
        ws->prev_mid_x = mid_x;
        ws->prev_mid_y = mid_y;
        if (fabsf(mdx) > 0.5f || fabsf(mdy) > 0.5f) {
            out_ev->gesture = DP2_GESTURE_SCROLL_WHEEL;
            out_ev->wheel_dx = mdx * 1.5f;
            out_ev->wheel_dy = mdy * 1.5f;
        }
    } else if (sample->finger_count >= 3) {
        float total_dy = y0 - ws->start_y0;
        ws->total_travel_px += fabsf(y0 - ws->prev_y0);
        if (total_dy < -60.0f) {
            out_ev->gesture = DP2_GESTURE_SWIPE3_FREEFORM;
        }
    }

    ws->prev_x0 = x0;
    ws->prev_y0 = y0;
    ws->prev_sample_us = sample->timestamp_us;
    out_ev->cursor_x = ws->cursor_x;
    out_ev->cursor_y = ws->cursor_y;
    pthread_mutex_unlock(&ws->lock);
    return W41R5_OK;
}

int dp2_workstation_format_status(dp2_workstation_t *ws, char *out_json, size_t cap) {
    if (!ws || !out_json || cap < 256) return W41R5_ERR_ARG;
    pthread_mutex_lock(&ws->lock);
    ws->card0_fd_violations = dp2_audit_self_card0_fds();
    char esc_sc[64], esc_mon[64], esc_pnp[16];
    w41r5_json_escape(ws->saved_smart_chg_mode, esc_sc, sizeof(esc_sc));
    w41r5_json_escape(ws->edid.monitor_name[0] ? ws->edid.monitor_name : "Generic-DP-4K", esc_mon, sizeof(esc_mon));
    w41r5_json_escape(ws->edid.vendor_pnp[0] ? ws->edid.vendor_pnp : "UNK", esc_pnp, sizeof(esc_pnp));

    int n = snprintf(
        out_json, cap,
        "{\"ok\":true,\"version\":\"2.0-w41r5\",\"dp_connected\":%s,"
        "\"trackpad_240hz_bri0\":%s,\"bypass80_active\":%s,"
        "\"ext_width\":%u,\"ext_height\":%u,\"ext_refresh_hz\":%u,"
        "\"edid_4k60\":%s,\"edid_hdr10\":%s,\"edid_vendor\":\"%s\",\"edid_name\":\"%s\","
        "\"wireless_escape_alive\":%s,\"escape_state\":\"%s\","
        "\"auto_fallback_cnt\":%llu,\"card0_fd_violations\":%u,"
        "\"cursor_x\":%.1f,\"cursor_y\":%.1f,\"saved_brightness\":%ld,"
        "\"saved_smart_chg\":\"%s\",\"connect_cnt\":%llu,\"disconnect_cnt\":%llu,"
        "\"samples_240hz\":%llu}",
        ws->dp_connected ? "true" : "false",
        ws->trackpad_mode_active ? "true" : "false",
        ws->bypass80_active ? "true" : "false",
        ws->ext_width, ws->ext_height, ws->ext_refresh_hz,
        ws->edid.supports_4k60 ? "true" : "false",
        ws->edid.supports_hdr10_pq ? "true" : "false",
        esc_pnp, esc_mon,
        ws->wireless_escape_alive ? "true" : "false",
        escape_state_name(ws->escape_state),
        (unsigned long long)ws->auto_fallback_count,
        ws->card0_fd_violations,
        (double)ws->cursor_x, (double)ws->cursor_y,
        ws->saved_brightness, esc_sc,
        (unsigned long long)ws->hotplug_connect_count,
        (unsigned long long)ws->hotplug_disconnect_count,
        (unsigned long long)ws->samples_240hz_processed);
    pthread_mutex_unlock(&ws->lock);
    return (n > 0 && (size_t)n < cap) ? W41R5_OK : W41R5_ERR_NAMETOOLONG;
}

int dp2_workstation_handle_ipc_line(dp2_workstation_t *ws, const char *cmd_line,
                                    uint64_t now_ms, char *reply, size_t reply_cap) {
    if (!ws || !cmd_line || !reply || reply_cap < 256) return W41R5_ERR_ARG;
    if (strcmp(cmd_line, "STATUS") == 0 || strcmp(cmd_line, "EDID") == 0) {
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    if (strcmp(cmd_line, "POLL") == 0 || strcmp(cmd_line, "ESCAPE_CHECK") == 0) {
        (void)dp2_workstation_poll_hotplug(ws, now_ms);
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    if (strcmp(cmd_line, "SIM_PLUG_4K") == 0) {
        (void)dp2_workstation_set_connected(ws, true, 3840U, 2160U, now_ms);
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    if (strcmp(cmd_line, "SIM_UNPLUG") == 0) {
        (void)dp2_workstation_set_connected(ws, false, 0, 0, now_ms);
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    if (strcmp(cmd_line, "EMERGENCY_RESTORE") == 0) {
        (void)dp2_workstation_emergency_fallback(ws, DP2_ESC_EMERGENCY_TRIGGERED);
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    snprintf(reply, reply_cap, "{\"ok\":false,\"err\":\"unknown_cmd\"}");
    return W41R5_ERR_ARG;
}

int dp2_bind_control_socket(const char *sock_path) {
    if (!sock_path || sock_path[0] == '\0') return -1;
    if (strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return -1;

    const char *sl = strrchr(sock_path, '/');
    if (sl && sl > sock_path) {
        char sdir[W41R5_PATH_MAX];
        size_t dlen = (size_t)(sl - sock_path);
        if (dlen < sizeof(sdir)) {
            memcpy(sdir, sock_path, dlen);
            sdir[dlen] = '\0';
            (void)w41r5_mkdir_p(sdir, 0755);
            (void)chmod(sdir, 0755);
        }
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    (void)unlink(sock_path);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    w41r5_str_copy(addr.sun_path, sizeof(addr.sun_path), sock_path);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 8) != 0) {
        close(lfd);
        return -1;
    }
    (void)chmod(sock_path, 0666);
    return lfd;
}
