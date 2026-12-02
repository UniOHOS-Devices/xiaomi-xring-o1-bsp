/* SPDX-License-Identifier: Apache-2.0
 * xring_stage1_router.c - Upgraded v22 `init_boot_b` Stage-1 Router Core
 */
#define _GNU_SOURCE
#include "xring_stage1_router.h"
#include "rec_boot_ctrl.h"
#include "rec_lz4.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void s1_set_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0) return;
    snprintf(buf, cap, "%s", msg ? msg : "");
}

static uint32_t rd_le32_u(const uint8_t p[4]) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int ensure_dir_0755(const char *full_path) {
    if (mkdir(full_path, 0755) != 0 && errno != EEXIST) return -1;
    if (chmod(full_path, 0755) != 0) return -2;
    struct stat st;
    if (lstat(full_path, &st) != 0 || !S_ISDIR(st.st_mode)) return -3;
    if ((st.st_mode & 0777) != 0755) return -4;
    return 0;
}

int stage1_prepare_early_devfs(const char *root_prefix) {
    const char *pfx = (root_prefix && root_prefix[0] && strcmp(root_prefix, "/") != 0)
                          ? root_prefix
                          : "";
    static const char *const kDirs[] = {
        "/dev",
        "/dev/pts",
        "/dev/input",
        "/dev/block",
        "/dev/block/by-name",
        "/dev/block/mapper",
        "/dev/mapper",
        "/dev/usb-ffs",
        "/dev/usb-ffs/fastboot",
        "/dev/usb-ffs/hdc",
        "/run"
    };
    for (size_t i = 0; i < sizeof(kDirs) / sizeof(kDirs[0]); ++i) {
        char p[512];
        snprintf(p, sizeof(p), "%s%s", pfx, kDirs[i]);
        if (ensure_dir_0755(p) != 0) return -1;
    }
    return 0;
}

static stage1_slot_t parse_slot_in_text(const char *txt) {
    if (!txt || !txt[0]) return STAGE1_SLOT_UNKNOWN;
    const char *p = strstr(txt, "androidboot.slot_suffix");
    while (p != NULL) {
        p += strlen("androidboot.slot_suffix");
        while (*p == ' ' || *p == '\t' || *p == '=' || *p == '"') p++;
        if (strncmp(p, "_b", 2) == 0 &&
            (p[2] == '\0' || p[2] == '"' || isspace((unsigned char)p[2]) || p[2] == ';')) {
            return STAGE1_SLOT_B;
        }
        if (strncmp(p, "_a", 2) == 0 &&
            (p[2] == '\0' || p[2] == '"' || isspace((unsigned char)p[2]) || p[2] == ';')) {
            return STAGE1_SLOT_A;
        }
        p = strstr(p, "androidboot.slot_suffix");
    }
    return STAGE1_SLOT_UNKNOWN;
}

stage1_slot_t stage1_detect_active_slot(const char *cmdline, const char *bootconfig) {
    stage1_slot_t s_cmd = parse_slot_in_text(cmdline);
    stage1_slot_t s_bc  = parse_slot_in_text(bootconfig);
    if (s_cmd != STAGE1_SLOT_UNKNOWN && s_bc != STAGE1_SLOT_UNKNOWN && s_cmd != s_bc) {
        return STAGE1_SLOT_UNKNOWN;
    }
    if (s_cmd != STAGE1_SLOT_UNKNOWN) return s_cmd;
    if (s_bc  != STAGE1_SLOT_UNKNOWN) return s_bc;
    return STAGE1_SLOT_UNKNOWN;
}

static int boot_text_requests_recovery(const char *txt) {
    if (!txt || !txt[0]) return 0;
    if (strstr(txt, "bootmode=recovery") != NULL ||
        strstr(txt, "androidboot.mode=recovery") != NULL) {
        return 1;
    }
    const char *fnb = strstr(txt, "androidboot.force_normal_boot");
    if (fnb != NULL) {
        fnb += strlen("androidboot.force_normal_boot");
        while (*fnb == ' ' || *fnb == '\t' || *fnb == '=' || *fnb == '"') fnb++;
        if (*fnb == '0') return 1;
    }
    return 0;
}

int stage1_decide_route_v22(const char *misc_path,
                            int volup_pressed,
                            const char *cmdline,
                            const char *bootconfig,
                            stage1_route_plan_t *out_plan) {
    if (!out_plan) return -1;
    memset(out_plan, 0, sizeof(*out_plan));
    out_plan->active_slot = stage1_detect_active_slot(cmdline, bootconfig);

    if (out_plan->active_slot == STAGE1_SLOT_UNKNOWN) {
        out_plan->route = STAGE1_ROUTE_FAIL_CLOSED_HOLD;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "slot_unknown_fail_closed");
        return 0;
    }
    if (out_plan->active_slot == STAGE1_SLOT_A) {
        out_plan->route = STAGE1_ROUTE_STOCK_A_PASSTHROUGH;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "slot_a_non_destructive");
        return 0;
    }

    /* Priority 1: misc + 0x1000 `DJBC` one-shot command block */
    if (misc_path && misc_path[0]) {
        djbc_block_t cmd;
        if (djbc_consume_oneshot(misc_path, &cmd) == 1) {
            out_plan->djbc_consumed = 1;
            if (cmd.target_mode == DJBC_MODE_FASTBOOTD) {
                out_plan->route = STAGE1_ROUTE_FASTBOOTD;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_fastbootd");
                return 0;
            }
            if (cmd.target_mode == DJBC_MODE_WIPE_DATA) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_WIPE_DATA;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_wipe_data");
                return 0;
            }
            if (cmd.target_mode == DJBC_MODE_AUTO_OTA) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_AUTO_OTA;
                snprintf(out_plan->ota_pkg_path, sizeof(out_plan->ota_pkg_path), "%s", cmd.ota_pkg_path);
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_auto_ota");
                return 0;
            }
            if (cmd.target_mode == DJBC_MODE_RECOVERY) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_recovery_ui");
                return 0;
            }
        }

        /* Priority 2: Standard `bootloader_message` BCB at misc + 0x0000
         * (e.g. HarmonyOS Settings `boot-updater\nrecovery\n--user_wipe_data`).
         * Note: we do NOT clear BCB here; Recovery clears BCB ONLY AFTER `mkfs.f2fs`
         * or OTA completes so power-loss mid-wipe automatically resumes! */
        rec_bcb_msg_t bcb;
        rec_bcb_parsed_t parsed;
        if (rec_bcb_read(misc_path, &bcb) == 0 &&
            rec_bcb_parse(&bcb, &parsed) == 0 &&
            parsed.action != REC_BCB_ACTION_NONE) {
            out_plan->bcb_matched = 1;
            if (parsed.action == REC_BCB_ACTION_WIPE_DATA) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_WIPE_DATA;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "bcb_user_wipe_data");
                return 0;
            }
            if (parsed.action == REC_BCB_ACTION_FASTBOOTD) {
                out_plan->route = STAGE1_ROUTE_FASTBOOTD;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "bcb_fastbootd");
                return 0;
            }
            if (parsed.action == REC_BCB_ACTION_UPDATE_PKG) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_AUTO_OTA;
                snprintf(out_plan->ota_pkg_path, sizeof(out_plan->ota_pkg_path),
                         "%s", parsed.update_pkg_path);
                snprintf(out_plan->reason, sizeof(out_plan->reason), "bcb_update_package");
                return 0;
            }
            out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
            snprintf(out_plan->reason, sizeof(out_plan->reason), "bcb_boot_recovery");
            return 0;
        }
    }

    /* Priority 3: Physical `KEY_VOLUMEUP` held during `500ms` window */
    if (volup_pressed) {
        out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "key_volumeup_500ms");
        return 0;
    }

    /* Priority 4: Bootloader `bootmode=recovery` / `force_normal_boot=0` */
    if (boot_text_requests_recovery(cmdline) || boot_text_requests_recovery(bootconfig)) {
        out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "bootconfig_recovery_mode");
        return 0;
    }

    out_plan->route = STAGE1_ROUTE_HMOS_MAIN;
    snprintf(out_plan->reason, sizeof(out_plan->reason), "normal_hmos_main");
    return 0;
}

static uint32_t parse_hex8(const char s[8], int *ok) {
    uint32_t v = 0;
    for (int i = 0; i < 8; ++i) {
        char c = s[i];
        uint32_t nib = 0;
        if (c >= '0' && c <= '9') nib = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') nib = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') nib = (uint32_t)(c - 'A' + 10);
        else { *ok = 0; return 0; }
        v = (v << 4) | nib;
    }
    *ok = 1;
    return v;
}

static size_t align4_up(size_t x) {
    return (x + 3U) & ~((size_t)3U);
}

static int mkdir_parents_0755(const char *full_file_path) {
    char tmp[512];
    size_t len = strlen(full_file_path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, full_file_path, len + 1U);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            (void)chmod(tmp, 0755);
            tmp[i] = '/';
        }
    }
    return 0;
}

static int unpack_newc_cpio(const uint8_t *cpio, size_t cpio_len,
                            const char *dest_root, uint32_t *out_count,
                            char *err_buf, size_t err_cap) {
    size_t pos = 0;
    uint32_t files = 0;

    while (pos + 110U <= cpio_len) {
        const char *hdr = (const char *)(cpio + pos);
        if (memcmp(hdr, "070701", 6U) != 0 && memcmp(hdr, "070702", 6U) != 0) {
            int all_z = 1;
            for (size_t k = pos; k < cpio_len; ++k) {
                if (cpio[k] != 0) { all_z = 0; break; }
            }
            if (all_z) break;
            s1_set_err(err_buf, err_cap, "corrupt newc cpio header magic");
            return -1;
        }

        int ok1 = 0, ok2 = 0, ok3 = 0;
        uint32_t mode     = parse_hex8(hdr + 14, &ok1);
        uint32_t filesize = parse_hex8(hdr + 54, &ok2);
        uint32_t namesize = parse_hex8(hdr + 94, &ok3);
        if (!ok1 || !ok2 || !ok3 || namesize == 0 || namesize > 256U) {
            s1_set_err(err_buf, err_cap, "invalid cpio hex field");
            return -2;
        }

        pos += 110U;
        if (namesize > cpio_len - pos) {
            s1_set_err(err_buf, err_cap, "truncated cpio entry name");
            return -3;
        }

        char rel_name[260];
        memcpy(rel_name, cpio + pos, namesize);
        rel_name[namesize - 1U] = '\0';
        pos = align4_up(pos + namesize);

        if (strcmp(rel_name, "TRAILER!!!") == 0) break;
        if (filesize > cpio_len - pos) {
            s1_set_err(err_buf, err_cap, "truncated cpio entry payload");
            return -4;
        }
        const uint8_t *payload = cpio + pos;
        pos = align4_up(pos + filesize);

        const char *clean = rel_name;
        while (clean[0] == '.' && clean[1] == '/') clean += 2;
        while (clean[0] == '/') clean++;
        if (clean[0] == '\0' || strcmp(clean, ".") == 0) continue;
        if (strstr(clean, "..") != NULL) {
            s1_set_err(err_buf, err_cap, "BLOCKED: path traversal in recovery cpio");
            return -5;
        }

        char full[512];
        int fn = snprintf(full, sizeof(full), "%s/%s", dest_root, clean);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) return -6;
        if (mkdir_parents_0755(full) != 0) return -7;

        uint32_t ftype = mode & S_IFMT;
        uint32_t perm  = mode & 0777U;
        if (ftype == S_IFDIR) {
            if (mkdir(full, 0755) != 0 && errno != EEXIST) return -8;
            (void)chmod(full, perm ? perm : 0755U);
        } else if (ftype == S_IFLNK) {
            char target[260];
            if (filesize >= sizeof(target)) return -9;
            memcpy(target, payload, filesize);
            target[filesize] = '\0';
            (void)unlink(full);
            if (symlink(target, full) != 0) return -9;
            files++;
        } else if (ftype == S_IFREG) {
            int ofd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (ofd < 0) return -10;
            size_t sent = 0;
            while (sent < filesize) {
                ssize_t w = write(ofd, payload + sent, filesize - sent);
                if (w <= 0) {
                    close(ofd);
                    return -10;
                }
                sent += (size_t)w;
            }
            close(ofd);
            /* Strictly path-based chmod() (NEVER fchmod()) per ELF gate */
            (void)chmod(full, perm ? perm : 0644U);
            files++;
        }
    }

    if (out_count) *out_count = files;
    return 0;
}

int stage1_unpack_recovery_bootimg(const char *recovery_img_path,
                                   const char *dest_root_dir,
                                   uint32_t *out_files_unpacked,
                                   char *err_buf, size_t err_cap) {
    if (!recovery_img_path || !dest_root_dir) return -1;
    int fd = open(recovery_img_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        s1_set_err(err_buf, err_cap, "cannot open recovery_b image");
        return -2;
    }

    uint8_t bhdr[4096];
    ssize_t hr = pread(fd, bhdr, sizeof(bhdr), 0);
    if (hr < 64 || memcmp(bhdr, "ANDROID!", 8U) != 0) {
        close(fd);
        s1_set_err(err_buf, err_cap, "invalid ANDROID! boot header magic");
        return -3;
    }

    uint32_t kernel_sz  = rd_le32_u(bhdr + 8);
    uint32_t ramdisk_sz = rd_le32_u(bhdr + 12);
    uint32_t hdr_ver    = rd_le32_u(bhdr + 40);
    if ((hdr_ver != 3U && hdr_ver != 4U) || ramdisk_sz < 16U ||
        ramdisk_sz > (96U * 1024U * 1024U)) {
        close(fd);
        s1_set_err(err_buf, err_cap, "unsupported boot header version or ramdisk_size");
        return -4;
    }

    const size_t page_sz = 4096U;
    size_t kpages = ((size_t)kernel_sz + page_sz - 1U) / page_sz;
    off_t rd_off = (off_t)((1U + kpages) * page_sz);

    uint8_t *comp = (uint8_t *)malloc(ramdisk_sz);
    if (!comp) {
        close(fd);
        return -5;
    }
    size_t got = 0;
    while (got < ramdisk_sz) {
        ssize_t r = pread(fd, comp + got, ramdisk_sz - got, rd_off + (off_t)got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != ramdisk_sz) {
        free(comp);
        s1_set_err(err_buf, err_cap, "short read on recovery_b ramdisk");
        return -6;
    }

    uint8_t *cpio_buf = NULL;
    size_t cpio_len = 0;
    int lrc = rec_lz4_legacy_decompress(comp, ramdisk_sz,
                                        192U * 1024U * 1024U,
                                        &cpio_buf, &cpio_len);
    free(comp);
    if (lrc != 0 || !cpio_buf || cpio_len < 110U) {
        free(cpio_buf);
        s1_set_err(err_buf, err_cap, "LZ4-legacy (02214c18) decompression failed");
        return -7;
    }

    if (mkdir(dest_root_dir, 0755) != 0 && errno != EEXIST) {
        free(cpio_buf);
        return -8;
    }
    (void)chmod(dest_root_dir, 0755);

    uint32_t unpacked = 0;
    int crc = unpack_newc_cpio(cpio_buf, cpio_len, dest_root_dir, &unpacked, err_buf, err_cap);
    free(cpio_buf);
    if (crc != 0) return -9;

    char init_path[512];
    snprintf(init_path, sizeof(init_path), "%s/init", dest_root_dir);
    struct stat ist;
    if (lstat(init_path, &ist) != 0) {
        s1_set_err(err_buf, err_cap, "unpacked recovery ramdisk missing /init");
        return -10;
    }

    if (out_files_unpacked) *out_files_unpacked = unpacked;
    s1_set_err(err_buf, err_cap, "");
    return 0;
}

int stage1_prepare_recovery_or_fallback(const char *recovery_img_path,
                                        const char *dest_root_dir,
                                        stage1_route_plan_t *io_plan,
                                        char *err_buf, size_t err_cap) {
    if (!io_plan) return -1;
    if (io_plan->route != STAGE1_ROUTE_RECOVERY_UI &&
        io_plan->route != STAGE1_ROUTE_RECOVERY_AUTO_OTA &&
        io_plan->route != STAGE1_ROUTE_FASTBOOTD &&
        io_plan->route != STAGE1_ROUTE_RECOVERY_WIPE_DATA) {
        return 0;
    }

    uint32_t files = 0;
    int rc = stage1_unpack_recovery_bootimg(recovery_img_path, dest_root_dir,
                                            &files, err_buf, err_cap);
    if (rc != 0) {
        io_plan->route = STAGE1_ROUTE_HMOS_MAIN;
        io_plan->fallback_from_corrupt_recovery = 1;
        snprintf(io_plan->reason, sizeof(io_plan->reason), "fallback_hmos_corrupt_recovery");
        return 1;
    }

    char run_dir[512], mode_file[512];
    snprintf(run_dir, sizeof(run_dir), "%s/run", dest_root_dir);
    (void)mkdir(run_dir, 0755);
    (void)chmod(run_dir, 0755);
    snprintf(mode_file, sizeof(mode_file), "%s/run/dijun_recovery_mode", dest_root_dir);
    int mfd = open(mode_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (mfd >= 0) {
        char mline[192];
        if (io_plan->route == STAGE1_ROUTE_FASTBOOTD) {
            snprintf(mline, sizeof(mline), "fastbootd\n");
        } else if (io_plan->route == STAGE1_ROUTE_RECOVERY_WIPE_DATA) {
            snprintf(mline, sizeof(mline), "wipe_data\n");
        } else if (io_plan->route == STAGE1_ROUTE_RECOVERY_AUTO_OTA) {
            snprintf(mline, sizeof(mline), "auto_ota:%s\n", io_plan->ota_pkg_path);
        } else {
            snprintf(mline, sizeof(mline), "ui\n");
        }
        ssize_t wr = write(mfd, mline, strlen(mline));
        (void)wr;
        close(mfd);
    }
    return 0;
}
