/* SPDX-License-Identifier: Apache-2.0
 * dijun_uwb_uci.c - Wave 4.9B NXP SR200 SPI + FiRa UCI 2.0 State Machine
 * ZERO fchmod(), ZERO abort(), ZERO emutls, ZERO fake firmware probes.
 *
 * Wave 4.9B Fixes:
 *   1. BUG-UWB-3E: Cold power-up strictly pulses SR200_PWR_DISABLE(0) -> 10ms ->
 *      SR200_PWR_ENABLE(1) so SR200 reliably enters HBCI ROM bootloader.
 *   2. BUG-UWB-3E: Loads real SR200 firmware from /mnt/vendor/uwb_fw/libsr200t_fw.so
 *      (fallback /odm/firmware/uwb/libsr200t_fw.so, /vendor/firmware/uwb/libsr200t_fw.so,
 *      with ELF64 .dynsym binary extraction support); completely deletes 64-byte fake
 *      HBCI probe string and fails-closed (-ENOENT) when real firmware is missing.
 *   3. BUG-UWB-3F: Exposes get_poll_fd() + non-blocking timeout_ms==0 read_raw() so
 *      dijun_uwb_server_run polls dev_fd (POLLIN) and streams async ranging NTFs in real time.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_uwb_uci.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef sigev_notify_thread_id
#define sigev_notify_thread_id _sigev_un._tid
#endif

static volatile sig_atomic_t g_sr200_read_alarm_fired = 0;
static void sr200_read_sigalrm_handler(int sig)
{
    (void)sig;
    g_sr200_read_alarm_fired = 1;
}

static uint64_t uwb_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void uwb_sleep_10ms(void)
{
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
    (void)nanosleep(&ts, NULL);
}

static const char *uwb_resolve_fw_so_path(const char *preferred, char *buf, size_t cap)
{
    static const char *const kCands[4] = {
        "/mnt/vendor/uwb_fw/libsr200t_fw.so",
        "/mnt/vendor/uwb_fw/libsr200_fw.so",
        "/odm/firmware/uwb/libsr200t_fw.so",
        "/vendor/firmware/uwb/libsr200t_fw.so",
    };
    if (preferred && preferred[0] && access(preferred, R_OK) == 0) {
        snprintf(buf, cap, "%s", preferred);
        return buf;
    }
    const char *env_fw = getenv("DIJUN_UWB_FW_SO");
    if (env_fw && env_fw[0] && access(env_fw, R_OK) == 0) {
        snprintf(buf, cap, "%s", env_fw);
        return buf;
    }
    for (size_t i = 0; i < 4u; ++i) {
        if (access(kCands[i], R_OK) == 0) {
            snprintf(buf, cap, "%s", kCands[i]);
            return buf;
        }
    }
    if (preferred && preferred[0]) {
        snprintf(buf, cap, "%s", preferred);
        return buf;
    }
    snprintf(buf, cap, "%s", DIJUN_UWB_DEFAULT_FW_SO);
    return buf;
}

/* Safe ELF64 .dynsym/.rodata fallback loader for libsr200t_fw.so (also works cross-arch) */
static uint8_t *uwb_extract_elf64_fw_blob(const char *path, uint32_t *out_len,
                                          bool *out_has_v2, bool *out_has_v1)
{
    if (out_len) *out_len = 0u;
    if (out_has_v2) *out_has_v2 = false;
    if (out_has_v1) *out_has_v1 = false;
    if (!path || !path[0]) return NULL;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr) ||
        st.st_size > (off_t)(4 * 1024 * 1024)) {
        close(fd);
        return NULL;
    }
    size_t fsz = (size_t)st.st_size;
    uint8_t *raw = (uint8_t *)malloc(fsz);
    if (!raw) {
        close(fd);
        return NULL;
    }
    size_t got = 0u;
    while (got < fsz) {
        ssize_t r = read(fd, raw + got, fsz - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != fsz || memcmp(raw, ELFMAG, SELFMAG) != 0 || raw[EI_CLASS] != ELFCLASS64) {
        free(raw);
        return NULL;
    }

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)raw;
    if (eh->e_shoff == 0 || eh->e_shentsize != sizeof(Elf64_Shdr) ||
        eh->e_shoff + (size_t)eh->e_shnum * sizeof(Elf64_Shdr) > fsz) {
        free(raw);
        return NULL;
    }
    const Elf64_Shdr *shdrs = (const Elf64_Shdr *)(raw + eh->e_shoff);
    uint64_t v2_va = 0, v2_sz = 0, v1_va = 0, v1_sz = 0;

    for (uint16_t i = 0; i < eh->e_shnum; ++i) {
        if (shdrs[i].sh_type != SHT_DYNSYM && shdrs[i].sh_type != SHT_SYMTAB) continue;
        if (shdrs[i].sh_link >= eh->e_shnum) continue;
        const Elf64_Shdr *str_sh = &shdrs[shdrs[i].sh_link];
        if (shdrs[i].sh_offset + shdrs[i].sh_size > fsz ||
            str_sh->sh_offset + str_sh->sh_size > fsz ||
            shdrs[i].sh_entsize < sizeof(Elf64_Sym)) {
            continue;
        }
        const char *strtab = (const char *)(raw + str_sh->sh_offset);
        size_t nsyms = shdrs[i].sh_size / shdrs[i].sh_entsize;
        for (size_t s = 0; s < nsyms; ++s) {
            const Elf64_Sym *sym = (const Elf64_Sym *)(raw + shdrs[i].sh_offset + s * shdrs[i].sh_entsize);
            if (sym->st_name >= str_sh->sh_size || sym->st_shndx == SHN_UNDEF) continue;
            const char *nm = strtab + sym->st_name;
            if (strcmp(nm, "heliosA1V2EncryptedProdFwImage") == 0 && sym->st_size > 0) {
                v2_va = sym->st_value;
                v2_sz = sym->st_size;
                if (out_has_v2) *out_has_v2 = true;
            } else if (strcmp(nm, "heliosA1V1EncryptedProdFwImage") == 0 && sym->st_size > 0) {
                v1_va = sym->st_value;
                v1_sz = sym->st_size;
                if (out_has_v1) *out_has_v1 = true;
            }
        }
    }

    uint64_t target_va = (v2_sz > 0 && v2_sz <= SR200_FW_MAX_BYTES) ? v2_va : v1_va;
    uint64_t target_sz = (v2_sz > 0 && v2_sz <= SR200_FW_MAX_BYTES) ? v2_sz : v1_sz;
    uint8_t *blob = NULL;
    if (target_sz > 0 && target_sz <= SR200_FW_MAX_BYTES) {
        for (uint16_t i = 0; i < eh->e_shnum; ++i) {
            if (shdrs[i].sh_type == SHT_NOBITS) continue;
            uint64_t sva = shdrs[i].sh_addr;
            uint64_t ssz = shdrs[i].sh_size;
            if (target_va >= sva && target_va + target_sz <= sva + ssz) {
                uint64_t foff = shdrs[i].sh_offset + (target_va - sva);
                if (foff + target_sz <= fsz) {
                    blob = (uint8_t *)malloc((size_t)target_sz);
                    if (blob) {
                        memcpy(blob, raw + foff, (size_t)target_sz);
                        if (out_len) *out_len = (uint32_t)target_sz;
                    }
                    break;
                }
            }
        }
    }
    free(raw);
    return blob;
}

int uci_encode_frame(uint8_t mt, uint8_t pbf, uint8_t gid, uint8_t oid,
                     const uint8_t *payload, uint8_t payload_len,
                     uint8_t *out_buf, size_t out_cap)
{
    if (!out_buf || out_cap < (size_t)UCI_HDR_LEN + (size_t)payload_len) {
        return -ENOSPC;
    }
    out_buf[0] = (uint8_t)(((mt & 0x07u) << 5) | ((pbf & 0x01u) << 4) | (gid & 0x0Fu));
    out_buf[1] = (uint8_t)(oid & 0x3Fu);
    out_buf[2] = 0x00u;
    out_buf[3] = payload_len;
    if (payload_len > 0u && payload) {
        memcpy(out_buf + UCI_HDR_LEN, payload, payload_len);
    }
    return (int)(UCI_HDR_LEN + payload_len);
}

int uci_send_segmented(struct uwb_transport *tr,
                       uint8_t mt, uint8_t gid, uint8_t oid,
                       const uint8_t *payload, size_t payload_len,
                       uint32_t *out_seg_count)
{
    if (!tr || !tr->write_raw || payload_len > UCI_MAX_REASM_PAYLOAD) {
        return -EINVAL;
    }
    if (payload_len > 0u && !payload) {
        return -EINVAL;
    }

    uint8_t seg[UCI_HDR_LEN + UCI_MAX_SEG_PAYLOAD];
    uint32_t segs = 0u;

    if (payload_len == 0u) {
        int n = uci_encode_frame(mt, 0u, gid, oid, NULL, 0u, seg, sizeof(seg));
        if (n < 0) return n;
        int w = tr->write_raw(tr->ctx, seg, (size_t)n);
        if (w != n) return (w < 0) ? w : -EIO;
        if (out_seg_count) *out_seg_count = 1u;
        return 0;
    }

    size_t off = 0u;
    while (off < payload_len) {
        size_t rem = payload_len - off;
        uint8_t chunk = (rem > UCI_MAX_SEG_PAYLOAD) ? (uint8_t)UCI_MAX_SEG_PAYLOAD : (uint8_t)rem;
        uint8_t pbf = (rem > UCI_MAX_SEG_PAYLOAD) ? 1u : 0u;
        int n = uci_encode_frame(mt, pbf, gid, oid, payload + off, chunk, seg, sizeof(seg));
        if (n < 0) return n;
        int w = tr->write_raw(tr->ctx, seg, (size_t)n);
        if (w != n) return (w < 0) ? w : -EIO;
        off += chunk;
        segs++;
    }
    if (out_seg_count) *out_seg_count = segs;
    return 0;
}

int uci_reassembler_feed(struct uci_reassembler *r,
                         const uint8_t *raw_seg, size_t raw_len,
                         struct uci_packet *out_pkt)
{
    if (!r || !raw_seg || !out_pkt || raw_len < UCI_HDR_LEN) {
        return -EINVAL;
    }
    uint8_t mt   = (uint8_t)((raw_seg[0] >> 5) & 0x07u);
    uint8_t pbf  = (uint8_t)((raw_seg[0] >> 4) & 0x01u);
    uint8_t gid  = (uint8_t)(raw_seg[0] & 0x0Fu);
    uint8_t oid  = (uint8_t)(raw_seg[1] & 0x3Fu);
    uint8_t plen = raw_seg[3];

    if (raw_len < (size_t)UCI_HDR_LEN + (size_t)plen) {
        return -EPROTO;
    }

    if (!r->in_progress) {
        r->mt  = mt;
        r->gid = gid;
        r->oid = oid;
        r->len = 0u;
    } else if (r->mt != mt || r->gid != gid || r->oid != oid) {
        r->in_progress = false;
        r->len = 0u;
        return -EPROTO;
    }

    if ((size_t)r->len + (size_t)plen > sizeof(r->buf)) {
        r->in_progress = false;
        r->len = 0u;
        return -EMSGSIZE;
    }
    if (plen > 0u) {
        memcpy(r->buf + r->len, raw_seg + UCI_HDR_LEN, plen);
        r->len = (uint16_t)(r->len + plen);
    }

    if (pbf != 0u) {
        r->in_progress = true;
        return 0;
    }

    out_pkt->mt          = r->mt;
    out_pkt->pbf         = 0u;
    out_pkt->gid         = r->gid;
    out_pkt->oid         = r->oid;
    out_pkt->payload_len = r->len;
    if (r->len > 0u) {
        memcpy(out_pkt->payload, r->buf, r->len);
    }
    r->in_progress = false;
    r->len         = 0u;
    return 1;
}

int uci_parse_device_info(const struct uci_packet *pkt, struct uwb_device_info *out)
{
    if (!pkt || !out || pkt->payload_len < 10u) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    const uint8_t *p = pkt->payload;
    out->status          = p[0];
    out->uci_generic_ver = (uint16_t)((uint16_t)p[1] | ((uint16_t)p[2] << 8));
    out->mac_ver         = (uint16_t)((uint16_t)p[3] | ((uint16_t)p[4] << 8));
    out->phy_ver         = (uint16_t)((uint16_t)p[5] | ((uint16_t)p[6] << 8));
    out->uci_test_ver    = (uint16_t)((uint16_t)p[7] | ((uint16_t)p[8] << 8));
    uint8_t vlen = p[9];
    if (10u + (size_t)vlen > pkt->payload_len) {
        return -EPROTO;
    }
    out->vendor_len = vlen < sizeof(out->vendor_info) ? vlen : (uint8_t)sizeof(out->vendor_info);
    if (out->vendor_len > 0u) {
        memcpy(out->vendor_info, p + 10, out->vendor_len);
    }
    return (out->status == UCI_STATUS_OK) ? 0 : -EIO;
}

int uci_parse_ranging_ntf(const struct uci_packet *pkt, struct uwb_ranging_sample *out)
{
    if (!pkt || !out || pkt->payload_len < 36u) {
        return -EINVAL;
    }
    const uint8_t *p = pkt->payload;
    memset(out, 0, sizeof(*out));
    out->seq_num = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    out->session_id = (uint32_t)p[4] | ((uint32_t)p[5] << 8) | ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24);
    uint8_t n_meas = p[24];
    if (n_meas == 0u) {
        return -ENODATA;
    }
    const uint8_t *m = p + 25;
    out->status             = m[2];
    out->nlos               = m[3];
    out->distance_cm        = (uint16_t)((uint16_t)m[4] | ((uint16_t)m[5] << 8));
    out->aoa_azimuth_q9_7   = (int16_t)((uint16_t)m[6] | ((uint16_t)m[7] << 8));
    out->aoa_elevation_q9_7 = (int16_t)((uint16_t)m[9] | ((uint16_t)m[10] << 8));
    return 0;
}

void uwb_probe_fw_manifest(const char *fw_so_path,
                           const char *nxp_conf_path,
                           const char *uci_conf_path,
                           struct uwb_fw_manifest_info *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    char resolved_fw[256];
    const char *eff_fw = uwb_resolve_fw_so_path(fw_so_path, resolved_fw, sizeof(resolved_fw));
    snprintf(out->fw_path, sizeof(out->fw_path), "%s", eff_fw);
    if (access(eff_fw, R_OK) == 0) {
        out->fw_so_present = 1u;
        void *dl = dlopen(eff_fw, RTLD_LAZY | RTLD_LOCAL);
        if (dl) {
            if (dlsym(dl, "heliosA1V2EncryptedProdFwImage") != NULL ||
                dlsym(dl, "gUWBManifest") != NULL) {
                out->has_a1v2_fw = 1u;
            }
            if (dlsym(dl, "heliosA1V1EncryptedProdFwImage") != NULL) {
                out->has_a1v1_fw = 1u;
                const uint32_t *len_sym = (const uint32_t *)dlsym(dl, "heliosA1V1EncryptedProdFwImageLen");
                if (len_sym) {
                    out->a1v1_fw_len = *len_sym;
                }
            }
            dlclose(dl);
        } else {
            uint32_t elen = 0u;
            bool hv2 = false, hv1 = false;
            uint8_t *eblob = uwb_extract_elf64_fw_blob(eff_fw, &elen, &hv2, &hv1);
            if (eblob) {
                if (hv2) out->has_a1v2_fw = 1u;
                if (hv1) {
                    out->has_a1v1_fw = 1u;
                    out->a1v1_fw_len = elen;
                }
                free(eblob);
            }
        }
    }
    if (nxp_conf_path && access(nxp_conf_path, R_OK) == 0) {
        out->nxp_conf_present = 1u;
    }
    if (uci_conf_path && access(uci_conf_path, R_OK) == 0) {
        out->uci_conf_present = 1u;
    }
}

int uwb_sr200_coldboot_fw_download(struct uwb_transport *tr,
                                   const char *fw_so_path,
                                   int timeout_ms,
                                   uint32_t *out_fw_bytes,
                                   bool *out_uci_ready)
{
    if (out_fw_bytes) *out_fw_bytes = 0u;
    if (out_uci_ready) *out_uci_ready = false;
    if (!tr || !tr->set_fwd_mode || !tr->write_raw || !tr->read_raw) {
        return -EINVAL;
    }
    int budget = (timeout_ms > 0) ? timeout_ms : DIJUN_UWB_FAILSAFE_MS;

    /* 1. Enter HBCI download mode (SR200_SET_FWD(1)) & query whether chip needs coldboot FW */
    int rc = tr->set_fwd_mode(tr->ctx, 1u);
    if (rc != 0) {
        return rc;
    }

    uint8_t hbci_q[4] = { SR200_HBCI_CLS_QUERY, SR200_HBCI_INS_QUERY_ST, 0x00u, 0x00u };
    int wq = tr->write_raw(tr->ctx, hbci_q, sizeof(hbci_q));
    uint8_t ack[16];
    int rq = (wq == (int)sizeof(hbci_q)) ? tr->read_raw(tr->ctx, ack, sizeof(ack), budget) : -EIO;

    if (!(rq >= 4 && ack[0] == SR200_HBCI_CLS_QUERY && ack[1] == SR200_HBCI_ACK_OK)) {
        /* Chip declined HBCI (already warm-booted in UCI mode): restore UCI mode cleanly */
        (void)tr->set_fwd_mode(tr->ctx, 0u);
        return 0;
    }

    /* 2. BUG-UWB-3E: Load ONLY real encrypted SR200 firmware from /mnt/vendor/uwb_fw
     *    (fallback /odm/firmware/uwb, /vendor/firmware/uwb). ZERO fake 64B probe! */
    char resolved_fw[256];
    const char *eff_fw = uwb_resolve_fw_so_path(fw_so_path, resolved_fw, sizeof(resolved_fw));
    void *dl = NULL;
    uint8_t *owned_blob = NULL;
    const uint8_t *fw_ptr = NULL;
    uint32_t fw_len = 0u;

    if (access(eff_fw, R_OK) == 0) {
        dl = dlopen(eff_fw, RTLD_LAZY | RTLD_LOCAL);
        if (dl) {
            const uint8_t *v2_img = (const uint8_t *)dlsym(dl, "heliosA1V2EncryptedProdFwImage");
            const uint32_t *v2_len = (const uint32_t *)dlsym(dl, "heliosA1V2EncryptedProdFwImageLen");
            if (v2_img && v2_len && *v2_len > 64u && *v2_len <= SR200_FW_MAX_BYTES) {
                fw_ptr = v2_img;
                fw_len = *v2_len;
            } else {
                const uint8_t *v1_img = (const uint8_t *)dlsym(dl, "heliosA1V1EncryptedProdFwImage");
                const uint32_t *v1_len = (const uint32_t *)dlsym(dl, "heliosA1V1EncryptedProdFwImageLen");
                if (v1_img && v1_len && *v1_len > 64u && *v1_len <= SR200_FW_MAX_BYTES) {
                    fw_ptr = v1_img;
                    fw_len = *v1_len;
                }
            }
        }
        if (!fw_ptr || fw_len == 0u) {
            owned_blob = uwb_extract_elf64_fw_blob(eff_fw, &fw_len, NULL, NULL);
            if (owned_blob && fw_len > 64u) {
                fw_ptr = owned_blob;
            }
        }
    }

    if (!fw_ptr || fw_len == 0u) {
        /* BUG-UWB-3E Fail-Closed: NEVER transmit fake probe bytes to SR200! */
        (void)tr->set_fwd_mode(tr->ctx, 0u);
        if (owned_blob) free(owned_blob);
        if (dl) dlclose(dl);
        return -ENOENT;
    }

    /* 3. Stream verified firmware image in bounded HBCI chunks */
    uint32_t sent_bytes = 0u;
    uint8_t *pkt = (uint8_t *)malloc(4u + SR200_HBCI_CHUNK_MAX);
    if (!pkt) {
        (void)tr->set_fwd_mode(tr->ctx, 0u);
        if (owned_blob) free(owned_blob);
        if (dl) dlclose(dl);
        return -ENOMEM;
    }
    uint32_t off = 0u;
    while (off < fw_len) {
        uint32_t rem = fw_len - off;
        uint32_t chunk = (rem > SR200_HBCI_CHUNK_MAX) ? SR200_HBCI_CHUNK_MAX : rem;
        pkt[0] = SR200_HBCI_CLS_IMAGE;
        pkt[1] = SR200_HBCI_INS_IMAGE_DATA;
        pkt[2] = (uint8_t)(chunk & 0xFFu);
        pkt[3] = (uint8_t)((chunk >> 8) & 0xFFu);
        memcpy(pkt + 4u, fw_ptr + off, chunk);
        int wc = tr->write_raw(tr->ctx, pkt, 4u + chunk);
        if (wc != (int)(4u + chunk)) {
            rc = (wc < 0) ? wc : -EIO;
            break;
        }
        int ra = tr->read_raw(tr->ctx, ack, sizeof(ack), budget);
        if (ra < 4 || ack[1] != SR200_HBCI_ACK_OK) {
            rc = (ra < 0) ? ra : -EPROTO;
            break;
        }
        off += chunk;
        sent_bytes = off;
    }
    free(pkt);

    /* 4. Return SR200 to UCI IRQ mode (SR200_SET_FWD(0)) */
    (void)tr->set_fwd_mode(tr->ctx, 0u);
    if (owned_blob) free(owned_blob);
    if (dl) dlclose(dl);
    if (rc != 0) {
        return rc;
    }

    /* 5. Confirm CORE_DEVICE_STATUS_NTF(UCI_DEV_STATE_READY) */
    if (sent_bytes > 0u) {
        uint8_t rx[UCI_HDR_LEN + UCI_MAX_SEG_PAYLOAD];
        struct uci_reassembler reasm;
        struct uci_packet upkt;
        memset(&reasm, 0, sizeof(reasm));
        memset(&upkt, 0, sizeof(upkt));
        int rn = tr->read_raw(tr->ctx, rx, sizeof(rx), budget);
        if (rn >= (int)UCI_HDR_LEN &&
            uci_reassembler_feed(&reasm, rx, (size_t)rn, &upkt) == 1 &&
            upkt.mt == UCI_MT_NTF &&
            upkt.gid == UCI_GID_CORE &&
            upkt.oid == UCI_OID_CORE_DEVICE_STATUS &&
            upkt.payload_len >= 1u &&
            upkt.payload[0] == UCI_DEV_STATE_READY) {
            if (out_uci_ready) *out_uci_ready = true;
        }
    }
    if (out_fw_bytes) *out_fw_bytes = sent_bytes;
    return 0;
}

static int uwb_exchange_cmd(struct uwb_transport *tr,
                            struct uci_reassembler *reasm,
                            uint8_t gid, uint8_t oid,
                            const uint8_t *payload, size_t plen,
                            struct uci_packet *out_rsp,
                            uint32_t *frag_counter)
{
    int wrc = uci_send_segmented(tr, UCI_MT_CMD, gid, oid, payload, plen, NULL);
    if (wrc != 0) return wrc;

    uint8_t rx[UCI_HDR_LEN + UCI_MAX_SEG_PAYLOAD];
    for (int tries = 0; tries < 24; ++tries) {
        int r = tr->read_raw(tr->ctx, rx, sizeof(rx), DIJUN_UWB_FAILSAFE_MS);
        if (r <= 0) return (r < 0) ? r : -ETIMEDOUT;
        int rc = uci_reassembler_feed(reasm, rx, (size_t)r, out_rsp);
        if (rc < 0) return rc;
        if (rc == 0) {
            if (frag_counter) (*frag_counter)++;
            continue;
        }
        if (out_rsp->mt == UCI_MT_RSP && out_rsp->gid == gid && out_rsp->oid == oid) {
            return 0;
        }
    }
    return -ETIMEDOUT;
}

static int uwb_wait_ntf(struct uwb_transport *tr,
                        struct uci_reassembler *reasm,
                        uint8_t gid, uint8_t oid,
                        struct uci_packet *out_ntf,
                        uint32_t *frag_counter)
{
    uint8_t rx[UCI_HDR_LEN + UCI_MAX_SEG_PAYLOAD];
    for (int tries = 0; tries < 24; ++tries) {
        int r = tr->read_raw(tr->ctx, rx, sizeof(rx), DIJUN_UWB_FAILSAFE_MS);
        if (r <= 0) return (r < 0) ? r : -ETIMEDOUT;
        int rc = uci_reassembler_feed(reasm, rx, (size_t)r, out_ntf);
        if (rc < 0) return rc;
        if (rc == 0) {
            if (frag_counter) (*frag_counter)++;
            continue;
        }
        if (out_ntf->mt == UCI_MT_NTF && out_ntf->gid == gid && out_ntf->oid == oid) {
            return 0;
        }
    }
    return -ETIMEDOUT;
}

int uwb_run_uci_selftest(struct uwb_transport *tr,
                         const char *fw_so_path,
                         const char *nxp_conf_path,
                         const char *uci_conf_path,
                         struct uwb_selftest_report *rep)
{
    if (!tr || !rep) return -EINVAL;
    memset(rep, 0, sizeof(*rep));
    uwb_probe_fw_manifest(fw_so_path, nxp_conf_path, uci_conf_path, &rep->fw);

    int orc = tr->open_dev(tr->ctx);
    if (orc != 0) {
        return orc;
    }
    /* BUG-UWB-3E: Mandatory 0 -> 10ms -> 1 hardware reset pulse */
    (void)tr->set_power(tr->ctx, SR200_PWR_DISABLE);
    uwb_sleep_10ms();
    int prc = tr->set_power(tr->ctx, SR200_PWR_ENABLE);
    if (prc != 0) {
        tr->close_dev(tr->ctx);
        return prc;
    }
    (void)tr->set_fwd_mode(tr->ctx, 0u);

    struct uci_reassembler *reasm = (struct uci_reassembler *)calloc(1, sizeof(*reasm));
    struct uci_packet *pkt = (struct uci_packet *)calloc(1, sizeof(*pkt));
    if (!reasm || !pkt) {
        free(reasm);
        free(pkt);
        (void)tr->set_power(tr->ctx, SR200_PWR_DISABLE);
        tr->close_dev(tr->ctx);
        return -ENOMEM;
    }

    int rc = 0;
    uint8_t rst_cfg = 0x00u;
    rc = uwb_exchange_cmd(tr, reasm, UCI_GID_CORE, UCI_OID_CORE_RESET, &rst_cfg, 1u, pkt, &rep->pbf_fragments_reassembled);
    if (rc == 0 && pkt->payload_len >= 1u && pkt->payload[0] == UCI_STATUS_OK) {
        rep->reset_ok = 1u;
    } else {
        if (rc == 0) rc = -EIO;
        goto out;
    }

    rc = uwb_wait_ntf(tr, reasm, UCI_GID_CORE, UCI_OID_CORE_DEVICE_STATUS, pkt, &rep->pbf_fragments_reassembled);
    if (rc == 0 && pkt->payload_len >= 1u && pkt->payload[0] == UCI_DEV_STATE_READY) {
        rep->dev_state_ready = 1u;
    } else {
        if (rc == 0) rc = -EIO;
        goto out;
    }

    rc = uwb_exchange_cmd(tr, reasm, UCI_GID_CORE, UCI_OID_CORE_GET_DEVICE_INFO, NULL, 0u, pkt, &rep->pbf_fragments_reassembled);
    if (rc == 0 && uci_parse_device_info(pkt, &rep->dev_info) == 0) {
        rep->dev_info_ok = 1u;
    } else {
        if (rc == 0) rc = -EIO;
        goto out;
    }

    uint8_t sinit[5] = { 0x44u, 0x33u, 0x22u, 0x11u, 0x00u };
    rc = uwb_exchange_cmd(tr, reasm, UCI_GID_SESSION_CFG, UCI_OID_SESSION_INIT, sinit, 5u, pkt, &rep->pbf_fragments_reassembled);
    if (rc == 0 && pkt->payload_len >= 1u && pkt->payload[0] == UCI_STATUS_OK) {
        rep->session_init_ok = 1u;
    } else {
        if (rc == 0) rc = -EIO;
        goto out;
    }

    uint8_t scfg[14] = {
        0x44u, 0x33u, 0x22u, 0x11u,
        0x03u,
        0x04u, 0x01u, 0x09u,
        0x01u, 0x01u, 0x02u,
        0x14u, 0x01u, 0x0Au
    };
    rc = uwb_exchange_cmd(tr, reasm, UCI_GID_SESSION_CFG, UCI_OID_SESSION_SET_APP_CONFIG, scfg, 14u, pkt, &rep->pbf_fragments_reassembled);
    if (rc == 0 && pkt->payload_len >= 1u && pkt->payload[0] == UCI_STATUS_OK) {
        rep->session_cfg_ok = 1u;
    } else {
        if (rc == 0) rc = -EIO;
        goto out;
    }

    uint8_t sid[4] = { 0x44u, 0x33u, 0x22u, 0x11u };
    rc = uwb_exchange_cmd(tr, reasm, UCI_GID_SESSION_CTRL, UCI_OID_SESSION_START, sid, 4u, pkt, &rep->pbf_fragments_reassembled);
    if (rc == 0 && pkt->payload_len >= 1u && pkt->payload[0] == UCI_STATUS_OK) {
        rep->session_start_ok = 1u;
    } else {
        if (rc == 0) rc = -EIO;
        goto out;
    }

    rc = uwb_wait_ntf(tr, reasm, UCI_GID_SESSION_CTRL, UCI_OID_SESSION_START, pkt, &rep->pbf_fragments_reassembled);
    if (rc == 0 && uci_parse_ranging_ntf(pkt, &rep->sample) == 0) {
        rep->ranging_ntf_ok = 1u;
    }

    rc = uwb_exchange_cmd(tr, reasm, UCI_GID_SESSION_CTRL, UCI_OID_SESSION_STOP, sid, 4u, pkt, &rep->pbf_fragments_reassembled);
    if (rc == 0 && pkt->payload_len >= 1u && pkt->payload[0] == UCI_STATUS_OK) {
        rep->session_stop_ok = 1u;
    }
    rc = uwb_exchange_cmd(tr, reasm, UCI_GID_SESSION_CFG, UCI_OID_SESSION_DEINIT, sid, 4u, pkt, &rep->pbf_fragments_reassembled);
    if (rc == 0 && pkt->payload_len >= 1u && pkt->payload[0] == UCI_STATUS_OK) {
        rep->session_deinit_ok = 1u;
    }

out:
    (void)tr->set_power(tr->ctx, SR200_ABORT_READ_PENDING);
    (void)tr->set_power(tr->ctx, SR200_PWR_DISABLE);
    tr->close_dev(tr->ctx);
    free(reasm);
    free(pkt);
    return rc;
}

/* ================= Real /dev/sr200 SPI Transport ================= */
struct sr200_dev_ctx {
    char path[128];
    int  fd;
};

static int sr200_open(void *raw)
{
    struct sr200_dev_ctx *c = (struct sr200_dev_ctx *)raw;
    if (!c) return -EINVAL;
    if (c->fd >= 0) return 0;
    int fd = open(c->path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    c->fd = fd;
    return 0;
}

static void sr200_close(void *raw)
{
    struct sr200_dev_ctx *c = (struct sr200_dev_ctx *)raw;
    if (c && c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
}

static int sr200_get_poll_fd(void *raw)
{
    struct sr200_dev_ctx *c = (struct sr200_dev_ctx *)raw;
    return c ? c->fd : -1;
}

static int sr200_set_pwr(void *raw, uint32_t state)
{
    struct sr200_dev_ctx *c = (struct sr200_dev_ctx *)raw;
    if (!c || c->fd < 0) return -ENODEV;
    int rc = ioctl(c->fd, SR200_SET_PWR, (unsigned long)state);
    return (rc < 0) ? -errno : 0;
}

static int sr200_set_fwd(void *raw, uint32_t en)
{
    struct sr200_dev_ctx *c = (struct sr200_dev_ctx *)raw;
    if (!c || c->fd < 0) return -ENODEV;
    int rc = ioctl(c->fd, SR200_SET_FWD, (unsigned long)en);
    return (rc < 0) ? -errno : 0;
}

static int sr200_write(void *raw, const uint8_t *buf, size_t len)
{
    struct sr200_dev_ctx *c = (struct sr200_dev_ctx *)raw;
    if (!c || c->fd < 0) return -ENODEV;
    ssize_t w = write(c->fd, buf, len);
    return (w < 0) ? -errno : (int)w;
}

static int sr200_read(void *raw, uint8_t *buf, size_t cap, int timeout_ms)
{
    struct sr200_dev_ctx *c = (struct sr200_dev_ctx *)raw;
    if (!c || c->fd < 0) return -ENODEV;

    /* Non-blocking fast probe used when poll(dev_fd, POLLIN) wakes event loop */
    if (timeout_ms == 0) {
        struct sigaction sa_new, sa_old;
        memset(&sa_new, 0, sizeof(sa_new));
        sa_new.sa_handler = sr200_read_sigalrm_handler;
        sigemptyset(&sa_new.sa_mask);
        sa_new.sa_flags = 0;
        bool sig_installed = (sigaction(SIGALRM, &sa_new, &sa_old) == 0);

        timer_t tmr = (timer_t)0;
        bool tmr_created = false;
        struct sigevent sev;
        memset(&sev, 0, sizeof(sev));
        sev.sigev_notify = SIGEV_THREAD_ID;
        sev.sigev_signo = SIGALRM;
        sev.sigev_notify_thread_id = (pid_t)syscall(SYS_gettid);
        if (timer_create(CLOCK_MONOTONIC, &sev, &tmr) == 0) {
            tmr_created = true;
            struct itimerspec its;
            memset(&its, 0, sizeof(its));
            its.it_value.tv_nsec = 2000000L; /* 2ms guard if driver ignores O_NONBLOCK */
            (void)timer_settime(tmr, 0, &its, NULL);
        }
        g_sr200_read_alarm_fired = 0;
        ssize_t r = read(c->fd, buf, cap);
        int err = errno;
        if (tmr_created) {
            (void)timer_delete(tmr);
        }
        if (sig_installed) {
            (void)sigaction(SIGALRM, &sa_old, NULL);
        }
        if (r > 0) return (int)r;
        if (r == 0) return -EAGAIN;
        if (err == EINTR) {
            (void)ioctl(c->fd, SR200_SET_PWR, (unsigned long)SR200_ABORT_READ_PENDING);
            return -EAGAIN;
        }
        return -err;
    }

    if (timeout_ms < 0) timeout_ms = 10;
    if (timeout_ms > DIJUN_UWB_FAILSAFE_MS) timeout_ms = DIJUN_UWB_FAILSAFE_MS;

    struct sigaction sa_new, sa_old;
    memset(&sa_new, 0, sizeof(sa_new));
    sa_new.sa_handler = sr200_read_sigalrm_handler;
    sigemptyset(&sa_new.sa_mask);
    sa_new.sa_flags = 0;
    bool sig_installed = (sigaction(SIGALRM, &sa_new, &sa_old) == 0);

    timer_t tmr = (timer_t)0;
    bool tmr_created = false;
    struct sigevent sev;
    memset(&sev, 0, sizeof(sev));
    sev.sigev_notify = SIGEV_THREAD_ID;
    sev.sigev_signo = SIGALRM;
    sev.sigev_notify_thread_id = (pid_t)syscall(SYS_gettid);
    if (timer_create(CLOCK_MONOTONIC, &sev, &tmr) == 0) {
        tmr_created = true;
    }

    uint64_t deadline = uwb_mono_ms() + (uint64_t)timeout_ms;
    int ret = -ETIMEDOUT;
    for (;;) {
        uint64_t now = uwb_mono_ms();
        if (now >= deadline) {
            ret = -ETIMEDOUT;
            break;
        }
        uint64_t rem_ms = deadline - now;
        if (rem_ms == 0u) rem_ms = 1u;
        g_sr200_read_alarm_fired = 0;
        if (tmr_created) {
            struct itimerspec its;
            memset(&its, 0, sizeof(its));
            its.it_value.tv_sec = (time_t)(rem_ms / 1000u);
            its.it_value.tv_nsec = (long)((rem_ms % 1000u) * 1000000ULL);
            (void)timer_settime(tmr, 0, &its, NULL);
        }
        ssize_t r = read(c->fd, buf, cap);
        if (tmr_created) {
            struct itimerspec dis;
            memset(&dis, 0, sizeof(dis));
            (void)timer_settime(tmr, 0, &dis, NULL);
        }
        if (r > 0) {
            ret = (int)r;
            break;
        }
        if (r == 0) {
            ret = -EIO;
            break;
        }
        int err = errno;
        if (err == EINTR) {
            (void)ioctl(c->fd, SR200_SET_PWR, (unsigned long)SR200_ABORT_READ_PENDING);
            ret = g_sr200_read_alarm_fired ? -ETIMEDOUT : -EINTR;
            break;
        }
        if (err != EAGAIN && err != EWOULDBLOCK) {
            ret = -err;
            break;
        }
        if (uwb_mono_ms() >= deadline) {
            ret = -ETIMEDOUT;
            break;
        }
        struct timespec slp = { .tv_sec = 0, .tv_nsec = 1000000L };
        (void)nanosleep(&slp, NULL);
    }

    if (tmr_created) {
        (void)timer_delete(tmr);
    }
    if (sig_installed) {
        (void)sigaction(SIGALRM, &sa_old, NULL);
    }
    return ret;
}

void uwb_init_sr200_transport(struct uwb_transport *tr, const char *dev_path)
{
    struct sr200_dev_ctx *c = (struct sr200_dev_ctx *)calloc(1, sizeof(*c));
    if (!c) {
        memset(tr, 0, sizeof(*tr));
        return;
    }
    c->fd = -1;
    snprintf(c->path, sizeof(c->path), "%s", (dev_path && dev_path[0]) ? dev_path : DIJUN_UWB_DEFAULT_DEV);
    tr->ctx          = c;
    tr->open_dev     = sr200_open;
    tr->close_dev    = sr200_close;
    tr->set_power    = sr200_set_pwr;
    tr->set_fwd_mode = sr200_set_fwd;
    tr->write_raw    = sr200_write;
    tr->read_raw     = sr200_read;
    tr->get_poll_fd  = sr200_get_poll_fd;
}

void uwb_free_sr200_transport(struct uwb_transport *tr)
{
    if (!tr || !tr->ctx) return;
    sr200_close(tr->ctx);
    free(tr->ctx);
    tr->ctx = NULL;
}

/* ================= Deterministic Mock SR200 Transport ================= */
#define MOCK_Q_CAP 64

struct mock_sr200_ctx {
    pthread_mutex_t mu;
    bool            opened;
    bool            fragment_dev_info;
    bool            coldboot_needed;
    bool            hbci_fw_received;
    enum uwb_mock_fault fault;
    uint32_t        pwr_state;
    uint32_t        fwd_mode;
    int             ntf_rfd;
    int             ntf_wfd;
    uint32_t        async_seq;
    uint8_t         queue[MOCK_Q_CAP][UCI_HDR_LEN + UCI_MAX_SEG_PAYLOAD];
    size_t          qlen[MOCK_Q_CAP];
    uint32_t        qhead;
    uint32_t        qtail;
    struct uci_reassembler rx_cmd_reasm;
    struct uwb_mock_telemetry tel;
};

static void mock_signal_ntf_pipe_locked(struct mock_sr200_ctx *m)
{
    if (m->ntf_wfd >= 0) {
        uint8_t b = 1u;
        ssize_t w = write(m->ntf_wfd, &b, 1u);
        (void)w;
    }
}

static void mock_drain_ntf_pipe_if_empty_locked(struct mock_sr200_ctx *m)
{
    if (m->qhead >= m->qtail && m->ntf_rfd >= 0) {
        uint8_t d[32];
        while (read(m->ntf_rfd, d, sizeof(d)) > 0) {}
    }
}

static void mock_push_raw_locked(struct mock_sr200_ctx *m, const uint8_t *raw_bytes, size_t len)
{
    if ((m->qtail - m->qhead) >= MOCK_Q_CAP || len == 0u || len > sizeof(m->queue[0])) {
        return;
    }
    uint32_t idx = m->qtail % MOCK_Q_CAP;
    memcpy(m->queue[idx], raw_bytes, len);
    m->qlen[idx] = len;
    m->qtail++;
    mock_signal_ntf_pipe_locked(m);
}

static void mock_push_locked(struct mock_sr200_ctx *m, uint8_t mt, uint8_t pbf,
                             uint8_t gid, uint8_t oid, const uint8_t *pl, uint8_t len)
{
    if ((m->qtail - m->qhead) >= MOCK_Q_CAP) {
        return;
    }
    uint32_t idx = m->qtail % MOCK_Q_CAP;
    int n = uci_encode_frame(mt, pbf, gid, oid, pl, len, m->queue[idx], sizeof(m->queue[idx]));
    if (n > 0) {
        m->qlen[idx] = (size_t)n;
        m->qtail++;
        mock_signal_ntf_pipe_locked(m);
    }
}

static int mock_open(void *raw)
{
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)raw;
    if (!m) return -EINVAL;
    pthread_mutex_lock(&m->mu);
    if (m->fault == UWB_MOCK_FAULT_MISSING) {
        pthread_mutex_unlock(&m->mu);
        return -ENOENT;
    }
    if (m->fault == UWB_MOCK_FAULT_BUSY) {
        pthread_mutex_unlock(&m->mu);
        return -EBUSY;
    }
    m->opened = true;
    m->qhead = 0u;
    m->qtail = 0u;
    mock_drain_ntf_pipe_if_empty_locked(m);
    memset(&m->rx_cmd_reasm, 0, sizeof(m->rx_cmd_reasm));
    m->tel.open_count++;
    m->tel.opened = 1u;
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static void mock_close(void *raw)
{
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)raw;
    if (!m) return;
    pthread_mutex_lock(&m->mu);
    if (m->opened) {
        m->opened = false;
        m->qhead = 0u;
        m->qtail = 0u;
        mock_drain_ntf_pipe_if_empty_locked(m);
        m->tel.close_count++;
        m->tel.opened = 0u;
    }
    pthread_mutex_unlock(&m->mu);
}

static int mock_get_poll_fd(void *raw)
{
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)raw;
    if (!m) return -1;
    pthread_mutex_lock(&m->mu);
    int fd = m->opened ? m->ntf_rfd : -1;
    pthread_mutex_unlock(&m->mu);
    return fd;
}

static int mock_pwr(void *raw, uint32_t st)
{
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)raw;
    if (!m) return -EINVAL;
    pthread_mutex_lock(&m->mu);
    m->pwr_state = st;
    m->tel.last_pwr_state = st;
    if (st == SR200_PWR_ENABLE) {
        m->tel.pwr_on_count++;
    } else if (st == SR200_PWR_DISABLE) {
        m->tel.pwr_off_count++;
    } else if (st == SR200_ABORT_READ_PENDING) {
        m->tel.abort_read_count++;
    }
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static int mock_fwd(void *raw, uint32_t en)
{
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)raw;
    if (!m) return -EINVAL;
    pthread_mutex_lock(&m->mu);
    uint32_t prev = m->fwd_mode;
    m->fwd_mode = en;
    if (en != 0u) {
        m->tel.fwd_enable_count++;
    } else {
        m->tel.fwd_disable_count++;
        if (prev != 0u && m->hbci_fw_received) {
            m->coldboot_needed = false;
            m->hbci_fw_received = false;
            uint8_t rdy = UCI_DEV_STATE_READY;
            mock_push_locked(m, UCI_MT_NTF, 0u, UCI_GID_CORE, UCI_OID_CORE_DEVICE_STATUS, &rdy, 1u);
            m->tel.coldboot_ready_ntf_sent++;
        }
    }
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int mock_write(void *raw, const uint8_t *buf, size_t len)
{
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)raw;
    if (!m || !buf || len < UCI_HDR_LEN) return -EINVAL;

    pthread_mutex_lock(&m->mu);
    if (!m->opened) {
        pthread_mutex_unlock(&m->mu);
        return -ENODEV;
    }

    if (m->fwd_mode != 0u) {
        if (!m->coldboot_needed) {
            pthread_mutex_unlock(&m->mu);
            return (int)len;
        }
        if (buf[0] == SR200_HBCI_CLS_QUERY && buf[1] == SR200_HBCI_INS_QUERY_ST) {
            uint8_t ack[4] = { SR200_HBCI_CLS_QUERY, SR200_HBCI_ACK_OK, 0x00u, 0x00u };
            mock_push_raw_locked(m, ack, sizeof(ack));
            pthread_mutex_unlock(&m->mu);
            return (int)len;
        }
        if (buf[0] == SR200_HBCI_CLS_IMAGE && buf[1] == SR200_HBCI_INS_IMAGE_DATA) {
            m->tel.hbci_chunks_seen++;
            m->hbci_fw_received = true;
            uint8_t ack[4] = { SR200_HBCI_CLS_IMAGE, SR200_HBCI_ACK_OK, 0x00u, 0x00u };
            mock_push_raw_locked(m, ack, sizeof(ack));
            pthread_mutex_unlock(&m->mu);
            return (int)len;
        }
        pthread_mutex_unlock(&m->mu);
        return -EPROTO;
    }
    uint8_t pbf = (uint8_t)((buf[0] >> 4) & 0x01u);
    if (pbf != 0u) {
        m->tel.tx_pbf_segments_seen++;
    }

    struct uci_packet cmd;
    memset(&cmd, 0, sizeof(cmd));
    int rrc = uci_reassembler_feed(&m->rx_cmd_reasm, buf, len, &cmd);
    if (rrc < 0) {
        pthread_mutex_unlock(&m->mu);
        return rrc;
    }
    if (rrc == 0) {
        pthread_mutex_unlock(&m->mu);
        return (int)len;
    }
    if (cmd.payload_len > UCI_MAX_SEG_PAYLOAD) {
        m->tel.tx_pbf_reassembled_cmds++;
    }

    uint8_t ok = UCI_STATUS_OK;
    if (cmd.gid == UCI_GID_CORE && cmd.oid == UCI_OID_CORE_RESET) {
        mock_push_locked(m, UCI_MT_RSP, 0u, UCI_GID_CORE, UCI_OID_CORE_RESET, &ok, 1u);
        uint8_t rdy = UCI_DEV_STATE_READY;
        mock_push_locked(m, UCI_MT_NTF, 0u, UCI_GID_CORE, UCI_OID_CORE_DEVICE_STATUS, &rdy, 1u);
    } else if (cmd.gid == UCI_GID_CORE && cmd.oid == UCI_OID_CORE_GET_DEVICE_INFO) {
        static const char vstr[] = "NXP-SR200-A1V2-FW01.31";
        uint8_t info[10 + 22];
        info[0] = UCI_STATUS_OK;
        info[1] = 0x02u; info[2] = 0x00u;
        info[3] = 0x02u; info[4] = 0x00u;
        info[5] = 0x02u; info[6] = 0x00u;
        info[7] = 0x01u; info[8] = 0x00u;
        info[9] = 22u;
        memcpy(info + 10, vstr, 22u);
        if (m->fragment_dev_info) {
            mock_push_locked(m, UCI_MT_RSP, 1u, UCI_GID_CORE, UCI_OID_CORE_GET_DEVICE_INFO, info, 16u);
            mock_push_locked(m, UCI_MT_RSP, 0u, UCI_GID_CORE, UCI_OID_CORE_GET_DEVICE_INFO, info + 16u, 16u);
        } else {
            mock_push_locked(m, UCI_MT_RSP, 0u, UCI_GID_CORE, UCI_OID_CORE_GET_DEVICE_INFO, info, (uint8_t)sizeof(info));
        }
    } else if (cmd.gid == UCI_GID_CORE && cmd.oid == UCI_OID_CORE_GET_CAPS_INFO) {
        uint8_t seg1[250];
        uint8_t seg2[250];
        uint8_t seg3[100];
        memset(seg1, 0xA1, sizeof(seg1));
        memset(seg2, 0xB2, sizeof(seg2));
        memset(seg3, 0xC3, sizeof(seg3));
        seg1[0] = UCI_STATUS_OK;
        seg1[1] = 0x03u;
        mock_push_locked(m, UCI_MT_RSP, 1u, UCI_GID_CORE, UCI_OID_CORE_GET_CAPS_INFO, seg1, (uint8_t)sizeof(seg1));
        mock_push_locked(m, UCI_MT_RSP, 1u, UCI_GID_CORE, UCI_OID_CORE_GET_CAPS_INFO, seg2, (uint8_t)sizeof(seg2));
        mock_push_locked(m, UCI_MT_RSP, 0u, UCI_GID_CORE, UCI_OID_CORE_GET_CAPS_INFO, seg3, (uint8_t)sizeof(seg3));
    } else if (cmd.gid == UCI_GID_CORE && cmd.oid == UCI_OID_CORE_SET_CONFIG) {
        uint8_t rsp[2] = { UCI_STATUS_OK, 0x00u };
        mock_push_locked(m, UCI_MT_RSP, 0u, UCI_GID_CORE, UCI_OID_CORE_SET_CONFIG, rsp, 2u);
    } else if (cmd.gid == UCI_GID_SESSION_CFG && cmd.oid == UCI_OID_SESSION_INIT) {
        mock_push_locked(m, UCI_MT_RSP, 0u, UCI_GID_SESSION_CFG, UCI_OID_SESSION_INIT, &ok, 1u);
    } else if (cmd.gid == UCI_GID_SESSION_CFG && cmd.oid == UCI_OID_SESSION_SET_APP_CONFIG) {
        uint8_t rsp[2] = { UCI_STATUS_OK, 0x00u };
        mock_push_locked(m, UCI_MT_RSP, 0u, UCI_GID_SESSION_CFG, UCI_OID_SESSION_SET_APP_CONFIG, rsp, 2u);
    } else if (cmd.gid == UCI_GID_SESSION_CTRL && cmd.oid == UCI_OID_SESSION_START) {
        uint32_t sid = (cmd.payload_len >= 4u) ? read_le32(cmd.payload) : 0x11223344u;
        mock_push_locked(m, UCI_MT_RSP, 0u, UCI_GID_SESSION_CTRL, UCI_OID_SESSION_START, &ok, 1u);
        uint8_t ntf[40];
        memset(ntf, 0, sizeof(ntf));
        ntf[0] = 0x01u;
        ntf[4] = (uint8_t)(sid & 0xFFu);
        ntf[5] = (uint8_t)((sid >> 8) & 0xFFu);
        ntf[6] = (uint8_t)((sid >> 16) & 0xFFu);
        ntf[7] = (uint8_t)((sid >> 24) & 0xFFu);
        ntf[24] = 1u;
        ntf[25] = 0x01u; ntf[26] = 0x00u;
        ntf[27] = UCI_STATUS_OK;
        ntf[28] = 0u;
        ntf[29] = 0x96u; ntf[30] = 0x00u;
        ntf[31] = 0x00u; ntf[32] = 0x0Au;
        ntf[33] = 95u;
        ntf[34] = 0x80u; ntf[35] = 0x02u;
        mock_push_locked(m, UCI_MT_NTF, 0u, UCI_GID_SESSION_CTRL, UCI_OID_SESSION_START, ntf, (uint8_t)sizeof(ntf));
    } else if (cmd.gid == UCI_GID_SESSION_CTRL && cmd.oid == UCI_OID_SESSION_STOP) {
        if (cmd.payload_len >= 4u) {
            m->tel.last_stopped_session_id = read_le32(cmd.payload);
        }
        m->tel.session_stop_count++;
        mock_push_locked(m, UCI_MT_RSP, 0u, UCI_GID_SESSION_CTRL, UCI_OID_SESSION_STOP, &ok, 1u);
    } else if (cmd.gid == UCI_GID_SESSION_CFG && cmd.oid == UCI_OID_SESSION_DEINIT) {
        if (cmd.payload_len >= 4u) {
            m->tel.last_deinited_session_id = read_le32(cmd.payload);
        }
        m->tel.session_deinit_count++;
        mock_push_locked(m, UCI_MT_RSP, 0u, UCI_GID_SESSION_CFG, UCI_OID_SESSION_DEINIT, &ok, 1u);
    } else {
        mock_push_locked(m, UCI_MT_RSP, 0u, cmd.gid, cmd.oid, &ok, 1u);
    }

    pthread_mutex_unlock(&m->mu);
    return (int)len;
}

static int mock_read(void *raw, uint8_t *buf, size_t cap, int timeout_ms)
{
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)raw;
    if (!m || !buf) return -EINVAL;

    pthread_mutex_lock(&m->mu);
    if (m->fault == UWB_MOCK_FAULT_TIMEOUT) {
        pthread_mutex_unlock(&m->mu);
        if (timeout_ms > 0) {
            int ms = (timeout_ms > 15) ? 15 : timeout_ms;
            struct timespec slp = { .tv_sec = 0, .tv_nsec = (long)ms * 1000000L };
            (void)nanosleep(&slp, NULL);
        }
        return -ETIMEDOUT;
    }
    if (m->qhead >= m->qtail) {
        mock_drain_ntf_pipe_if_empty_locked(m);
        pthread_mutex_unlock(&m->mu);
        return (timeout_ms == 0) ? -EAGAIN : -ETIMEDOUT;
    }
    uint32_t idx = m->qhead % MOCK_Q_CAP;
    size_t n = m->qlen[idx];
    if (n > cap) {
        pthread_mutex_unlock(&m->mu);
        return -ENOSPC;
    }
    memcpy(buf, m->queue[idx], n);
    m->qhead++;
    mock_drain_ntf_pipe_if_empty_locked(m);
    pthread_mutex_unlock(&m->mu);
    return (int)n;
}

int uwb_mock_inject_ranging_ntf(struct uwb_transport *tr, uint32_t session_id,
                                uint16_t distance_cm, int16_t azimuth_q9_7)
{
    if (!tr || !tr->ctx) return -EINVAL;
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)tr->ctx;
    pthread_mutex_lock(&m->mu);
    if (!m->opened) {
        pthread_mutex_unlock(&m->mu);
        return -ENODEV;
    }
    uint32_t seq = ++m->async_seq;
    uint8_t ntf[40];
    memset(ntf, 0, sizeof(ntf));
    ntf[0] = (uint8_t)(seq & 0xFFu);
    ntf[1] = (uint8_t)((seq >> 8) & 0xFFu);
    ntf[2] = (uint8_t)((seq >> 16) & 0xFFu);
    ntf[3] = (uint8_t)((seq >> 24) & 0xFFu);
    ntf[4] = (uint8_t)(session_id & 0xFFu);
    ntf[5] = (uint8_t)((session_id >> 8) & 0xFFu);
    ntf[6] = (uint8_t)((session_id >> 16) & 0xFFu);
    ntf[7] = (uint8_t)((session_id >> 24) & 0xFFu);
    ntf[24] = 1u;
    ntf[25] = 0x01u; ntf[26] = 0x00u;
    ntf[27] = UCI_STATUS_OK;
    ntf[28] = 0u;
    ntf[29] = (uint8_t)(distance_cm & 0xFFu);
    ntf[30] = (uint8_t)((distance_cm >> 8) & 0xFFu);
    ntf[31] = (uint8_t)((uint16_t)azimuth_q9_7 & 0xFFu);
    ntf[32] = (uint8_t)(((uint16_t)azimuth_q9_7 >> 8) & 0xFFu);
    ntf[33] = 95u;
    ntf[34] = 0x80u; ntf[35] = 0x02u;
    mock_push_locked(m, UCI_MT_NTF, 0u, UCI_GID_SESSION_CTRL, UCI_OID_SESSION_START, ntf, (uint8_t)sizeof(ntf));
    pthread_mutex_unlock(&m->mu);
    return 0;
}

void uwb_init_mock_transport(struct uwb_transport *tr, bool fragment_dev_info)
{
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)calloc(1, sizeof(*m));
    if (!m) {
        memset(tr, 0, sizeof(*tr));
        return;
    }
    pthread_mutex_init(&m->mu, NULL);
    m->fragment_dev_info = fragment_dev_info;
    m->ntf_rfd = -1;
    m->ntf_wfd = -1;
    int p[2] = { -1, -1 };
    if (pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0) {
        m->ntf_rfd = p[0];
        m->ntf_wfd = p[1];
    }
    tr->ctx          = m;
    tr->open_dev     = mock_open;
    tr->close_dev    = mock_close;
    tr->set_power    = mock_pwr;
    tr->set_fwd_mode = mock_fwd;
    tr->write_raw    = mock_write;
    tr->read_raw     = mock_read;
    tr->get_poll_fd  = mock_get_poll_fd;
}

void uwb_mock_set_fault(struct uwb_transport *tr, enum uwb_mock_fault fault)
{
    if (!tr || !tr->ctx) return;
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)tr->ctx;
    pthread_mutex_lock(&m->mu);
    m->fault = fault;
    pthread_mutex_unlock(&m->mu);
}

void uwb_mock_set_coldboot_needed(struct uwb_transport *tr, bool needed)
{
    if (!tr || !tr->ctx) return;
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)tr->ctx;
    pthread_mutex_lock(&m->mu);
    m->coldboot_needed = needed;
    m->hbci_fw_received = false;
    pthread_mutex_unlock(&m->mu);
}

void uwb_mock_get_telemetry(const struct uwb_transport *tr, struct uwb_mock_telemetry *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!tr || !tr->ctx) return;
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)tr->ctx;
    pthread_mutex_lock(&m->mu);
    *out = m->tel;
    pthread_mutex_unlock(&m->mu);
}

void uwb_free_mock_transport(struct uwb_transport *tr)
{
    if (!tr || !tr->ctx) return;
    struct mock_sr200_ctx *m = (struct mock_sr200_ctx *)tr->ctx;
    if (m->ntf_rfd >= 0) close(m->ntf_rfd);
    if (m->ntf_wfd >= 0) close(m->ntf_wfd);
    pthread_mutex_destroy(&m->mu);
    free(m);
    tr->ctx = NULL;
}
