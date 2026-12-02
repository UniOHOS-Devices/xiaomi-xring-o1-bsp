/* SPDX-License-Identifier: Apache-2.0
 * test_recovery_suite.c - Comprehensive 3-Mode Host Verification Suite
 * (`Normal`, `ASan+UBSan+LSan`, `TSan`) for UniOHOS Recovery.
 *
 * Verifies all Hardware, UX & Round-3 Functional Usability Closures with
 * `failed == 0` and `fd_delta == 0`.
 */
#define _GNU_SOURCE
#include "rec_boot_ctrl.h"
#include "rec_crypto.h"
#include "rec_fastbootd.h"
#include "rec_file_mgr.h"
#include "rec_hdc_sideload.h"
#include "rec_i18n.h"
#include "rec_intro_anim.h"
#include "rec_liblp.h"
#include "rec_lz4.h"
#include "rec_ota_engine.h"
#include "rec_pin_auth.h"
#include "rec_screen_guard.h"
#include "rec_sdf_icons.h"
#include "rec_storage_box.h"
#include "rec_terminal.h"
#include "rec_ui.h"
#include "rec_wifi.h"
#include "xring_drm_fb.h"
#include "xring_haptics.h"
#include "xring_input_haptics.h"
#include "xring_platform.h"
#include "xring_stage1_router.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define T_ASSERT(cond, msg) do { \
    if (cond) { \
        g_passed++; \
    } else { \
        g_failed++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __func__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        int fd = atoi(de->d_name);
        if (fd != dfd) count++;
    }
    closedir(d);
    return count;
}

static void write_file_str(const char *path, const char *s, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        ssize_t wr = write(fd, s, strlen(s));
        (void)wr;
        close(fd);
        (void)chmod(path, mode);
    }
}

static void write_file_bin(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t wr = write(fd, buf, len);
        (void)wr;
        close(fd);
    }
}

static void put_le16_t(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32_t(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/* Build a minimal uncompressed-literal LZ4-legacy (02214c18) + ANDROID! v4 boot image */
static void build_mock_recovery_bootimg_v4(const char *img_path) {
    static const char kInitPayload[] = "#!/bin/sh\necho mock_rec_init\n";
    const char *name = "init";
    size_t nsz = strlen(name) + 1U;
    size_t fsz = sizeof(kInitPayload) - 1U;

    uint8_t cpio[1024];
    memset(cpio, 0, sizeof(cpio));
    size_t pos = 0;

    int hn = snprintf((char *)(cpio + pos), 111,
                      "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
                      1U, 0100755U, 0U, 0U, 1U, 0U, (unsigned)fsz, 0U, 0U, 0U, 0U, (unsigned)nsz, 0U);
    (void)hn;
    pos += 110U;
    memcpy(cpio + pos, name, nsz);
    pos = (pos + nsz + 3U) & ~((size_t)3U);
    memcpy(cpio + pos, kInitPayload, fsz);
    pos = (pos + fsz + 3U) & ~((size_t)3U);

    const char *tr = "TRAILER!!!";
    size_t tr_nsz = strlen(tr) + 1U;
    snprintf((char *)(cpio + pos), 111,
             "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
             0U, 0U, 0U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, (unsigned)tr_nsz, 0U);
    pos += 110U;
    memcpy(cpio + pos, tr, tr_nsz);
    pos = (pos + tr_nsz + 3U) & ~((size_t)3U);

    /* Encode cpio[0..pos) as single pure-literal LZ4-legacy block:
     * magic 02214c18 + chunk_sz + [token = 0xF0, ext_len..., literals] */
    uint8_t lz4_buf[1280];
    size_t lpos = 0;
    put_le32_t(lz4_buf + lpos, REC_LZ4_LEGACY_MAGIC);
    lpos += 4U;

    uint8_t blk[1200];
    size_t bpos = 0;
    if (pos < 15U) {
        blk[bpos++] = (uint8_t)(pos << 4);
    } else {
        blk[bpos++] = 0xF0U;
        size_t rem = pos - 15U;
        while (rem >= 255U) {
            blk[bpos++] = 255U;
            rem -= 255U;
        }
        blk[bpos++] = (uint8_t)rem;
    }
    memcpy(blk + bpos, cpio, pos);
    bpos += pos;

    put_le32_t(lz4_buf + lpos, (uint32_t)bpos);
    lpos += 4U;
    memcpy(lz4_buf + lpos, blk, bpos);
    lpos += bpos;

    uint8_t img[8192];
    memset(img, 0, sizeof(img));
    memcpy(img, "ANDROID!", 8U);
    put_le32_t(img + 8,  0U);              /* kernel_size = 0 */
    put_le32_t(img + 12, (uint32_t)lpos);  /* ramdisk_size */
    put_le32_t(img + 20, 1580U);           /* v4 header_size */
    put_le32_t(img + 40, 4U);              /* header_version = 4 */
    memcpy(img + 4096U, lz4_buf, lpos);

    write_file_bin(img_path, img, sizeof(img));
}

/* T01: uevent PARTNAME block linker + non-devtmpfs sysfs char populator */
static void test_t01_block_and_devfs_linker(const char *td) {
    xring_set_unprivileged_test_mode(1);

    char root[384], sys_r[420], sys_blk[440], dev_d[420], by_name[440];
    snprintf(root,    sizeof(root),    "%s/t01", td);
    snprintf(sys_r,   sizeof(sys_r),   "%s/sys", root);
    snprintf(sys_blk, sizeof(sys_blk), "%s/class/block", sys_r);
    snprintf(dev_d,   sizeof(dev_d),   "%s/dev", root);
    snprintf(by_name, sizeof(by_name), "%s/block/by-name", dev_d);
    (void)mkdir(root, 0755);

    /* Verify umask(0077) immunity in stage1_prepare_early_devfs */
    mode_t old_um = umask(0077);
    T_ASSERT(stage1_prepare_early_devfs(root) == 0, "stage1_prepare_early_devfs succeeds under umask 0077");
    umask(old_um);

    struct stat dst;
    T_ASSERT(stat(dev_d, &dst) == 0 && (dst.st_mode & 0777) == 0755, "/dev forced to 0755 despite umask 0077");

    static const struct {
        const char *bdev;
        unsigned maj;
        unsigned min;
        const char *part;
    } kParts[] = {
        { "sda11", 8, 11, "misc" },
        { "sda29", 8, 29, "super" },
        { "sda31", 8, 31, "userdata" },
        { "sdb2",  8, 18, "boot_b" },
        { "sdb4",  8, 20, "init_boot_b" },
        { "sdb6",  8, 22, "vendor_boot_b" },
        { "sdb8",  8, 24, "recovery_b" }
    };

    char p[512], uev[256];
    snprintf(p, sizeof(p), "%s/class", sys_r); (void)mkdir(sys_r, 0755); (void)mkdir(p, 0755);
    (void)mkdir(sys_blk, 0755);

    for (size_t i = 0; i < sizeof(kParts) / sizeof(kParts[0]); ++i) {
        snprintf(p, sizeof(p), "%s/%s", sys_blk, kParts[i].bdev);
        (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/%s/uevent", sys_blk, kParts[i].bdev);
        snprintf(uev, sizeof(uev), "MAJOR=%u\nMINOR=%u\nDEVNAME=%s\nPARTNAME=%s\n",
                 kParts[i].maj, kParts[i].min, kParts[i].bdev, kParts[i].part);
        write_file_str(p, uev, 0644);
    }

    int linked = rec_populate_block_by_name(sys_blk, dev_d, by_name);
    T_ASSERT(linked == 7, "rec_populate_block_by_name creates all 7 partition symlinks");

    char ltarget[512] = {0};
    snprintf(p, sizeof(p), "%s/userdata", by_name);
    ssize_t rl = readlink(p, ltarget, sizeof(ltarget) - 1U);
    T_ASSERT(rl > 0 && strstr(ltarget, "/dev/sda31") != NULL, "by-name/userdata points to /dev/sda31");

    /* Mock sysfs char nodes for non-devtmpfs 6.18.32-4k */
    const char *dirs[] = {
        "class/drm", "class/drm/card1",
        "class/input", "class/input/event3",
        "class/watchdog", "class/watchdog/watchdog0",
        "class/tty", "class/tty/ttyGS0",
        "class/misc", "class/misc/device-mapper", "class/misc/fuse"
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        snprintf(p, sizeof(p), "%s/%s", sys_r, dirs[i]);
        (void)mkdir(p, 0755);
    }
    snprintf(p, sizeof(p), "%s/class/drm/card1/dev", sys_r);          write_file_str(p, "226:1\n", 0644);
    snprintf(p, sizeof(p), "%s/class/input/event3/dev", sys_r);       write_file_str(p, "13:67\n", 0644);
    snprintf(p, sizeof(p), "%s/class/watchdog/watchdog0/dev", sys_r); write_file_str(p, "248:0\n", 0644);
    snprintf(p, sizeof(p), "%s/class/tty/ttyGS0/dev", sys_r);         write_file_str(p, "240:0\n", 0644);
    snprintf(p, sizeof(p), "%s/class/misc/device-mapper/dev", sys_r); write_file_str(p, "10:236\n", 0644);
    snprintf(p, sizeof(p), "%s/class/misc/fuse/dev", sys_r);          write_file_str(p, "10:229\n", 0644);

    int cnodes = xring_populate_sysfs_dev_nodes(sys_r, dev_d);
    T_ASSERT(cnodes >= 15, "xring_populate_sysfs_dev_nodes populates core + sysfs char nodes");
    snprintf(p, sizeof(p), "%s/dri/card1", dev_d);      T_ASSERT(access(p, F_OK) == 0, "dynamic dri/card1 created");
    snprintf(p, sizeof(p), "%s/mapper/control", dev_d); T_ASSERT(access(p, F_OK) == 0, "mapper/control created");
    snprintf(p, sizeof(p), "%s/ttyGS0", dev_d);         T_ASSERT(access(p, F_OK) == 0, "ttyGS0 created");
}

/* T02: bootconfig hwid parser + stage1-init v22 4-way router + bootimg unpacker */
static void test_t02_stage1_router_and_bcb(const char *td) {
    char hwid_out[256];
    const char *bc_good =
        "androidboot.slot_suffix = \"_b\"\n"
        "androidboot.hwid_value = \"0x90000\"\n"
        "androidboot.hwproject = \"0x1\"\n"
        "androidboot.hwversion = \"1.9.0\"\n"
        "androidboot.hwproductname = \"dijun\"\n";
    T_ASSERT(xring_parse_hwid_bootconfig(bc_good, hwid_out, sizeof(hwid_out)) == 0, "parse valid bootconfig");
    T_ASSERT(strstr(hwid_out, "project=0x1 ") != NULL, "hwid.ko receives numeric project=0x1");

    const char *bc_bad_proj = "androidboot.hwproject = \"O1_dijun\"\n";
    (void)xring_parse_hwid_bootconfig(bc_bad_proj, hwid_out, sizeof(hwid_out));
    T_ASSERT(strstr(hwid_out, "project=0x1 ") != NULL, "rejects non-uint O1_dijun -> safe numeric 0x1");

    char misc_p[384], err[128];
    snprintf(misc_p, sizeof(misc_p), "%s/mock_misc.img", td);
    uint8_t zero8k[8192];
    memset(zero8k, 0, sizeof(zero8k));
    write_file_bin(misc_p, zero8k, sizeof(zero8k));

    stage1_route_plan_t plan;
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_a", "", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_STOCK_A_PASSTHROUGH, "slot _a non-destructive passthrough");

    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_a", "androidboot.slot_suffix=\"_b\"", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_FAIL_CLOSED_HOLD, "disagreeing cmdline/bootconfig fails closed");

    /* HarmonyOS Settings standard BCB `--user_wipe_data` */
    T_ASSERT(rec_bcb_write(misc_p, "boot-updater", "recovery\n--user_wipe_data\n") == 0, "write standard BCB");
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_b", "", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_WIPE_DATA && plan.bcb_matched == 1,
             "stage1 routes standard BCB --user_wipe_data to WIPE_DATA");

    /* BCB must remain intact until Recovery finishes mkfs.f2fs! */
    rec_bcb_msg_t peek_bcb;
    T_ASSERT(rec_bcb_read(misc_p, &peek_bcb) == 0 && strcmp(peek_bcb.command, "boot-updater") == 0,
             "BCB preserved across stage1 peek for power-loss safety");
    T_ASSERT(rec_bcb_clear(misc_p) == 0, "rec_bcb_clear wipes BCB after completion");
    T_ASSERT(rec_bcb_read(misc_p, &peek_bcb) == 0 && peek_bcb.command[0] == '\0', "BCB command cleared");

    /* DJBC one-shot routing & consumption */
    T_ASSERT(djbc_write_oneshot(misc_p, DJBC_MODE_FASTBOOTD, NULL, 42U, err, sizeof(err)) == 0, "write DJBC");
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_b", "", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_FASTBOOTD && plan.djbc_consumed == 1, "DJBC fastbootd routed");
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_b", "", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN, "DJBC consumed one-shot -> next boot normal HMOS");

    /* Physical KEY_VOLUMEUP & bootloader force_normal_boot=0 */
    (void)stage1_decide_route_v22(misc_p, 1, "androidboot.slot_suffix=_b", "", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI, "500ms VolUp routes to Recovery UI");
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_b", "androidboot.force_normal_boot = \"0\"\n", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI, "force_normal_boot=0 routes to Recovery UI");

    /* Bootimg v4 LZ4-legacy unpack + corrupt fallback */
    char rec_img[384], unpack_dir[384], mode_f[420];
    snprintf(rec_img,    sizeof(rec_img),    "%s/mock_rec_v4.img", td);
    snprintf(unpack_dir, sizeof(unpack_dir), "%s/unpacked_rec", td);
    build_mock_recovery_bootimg_v4(rec_img);

    plan.route = STAGE1_ROUTE_RECOVERY_WIPE_DATA;
    T_ASSERT(stage1_prepare_recovery_or_fallback(rec_img, unpack_dir, &plan, err, sizeof(err)) == 0,
             "unpack valid ANDROID! v4 LZ4-legacy recovery image");
    snprintf(mode_f, sizeof(mode_f), "%s/run/dijun_recovery_mode", unpack_dir);
    T_ASSERT(access(mode_f, R_OK) == 0, "stage1 writes /run/dijun_recovery_mode");

    write_file_str(rec_img, "CORRUPT_IMAGE", 0644);
    plan.route = STAGE1_ROUTE_RECOVERY_UI;
    T_ASSERT(stage1_prepare_recovery_or_fallback(rec_img, unpack_dir, &plan, err, sizeof(err)) == 1 &&
             plan.route == STAGE1_ROUTE_HMOS_MAIN && plan.fallback_from_corrupt_recovery == 1,
             "corrupt recovery_b falls back safely to HarmonyOS main");
}

typedef struct {
    uint32_t mapped_calls;
    char last_name[64];
    uint64_t last_size;
} dm_hook_capture_t;

static int test_dm_hook(const char *part_name, uint64_t start_byte, uint64_t size_bytes, void *ctx) {
    (void)start_byte;
    dm_hook_capture_t *cap = (dm_hook_capture_t *)ctx;
    cap->mapped_calls++;
    snprintf(cap->last_name, sizeof(cap->last_name), "%s", part_name);
    cap->last_size = size_bytes;
    return 0;
}

/* T03 & T04: liblp super CRUD + 512 MiB Fastbootd raw/sparse + partition guard */
static void test_t03_t04_liblp_and_fastbootd(const char *td) {
    char super_p[384], by_name[384], mapper_d[384], boot_b_p[420], err[128];
    snprintf(super_p,  sizeof(super_p),  "%s/mock_super.img", td);
    snprintf(by_name,  sizeof(by_name),  "%s/fb_byname", td);
    snprintf(mapper_d, sizeof(mapper_d), "%s/fb_mapper", td);
    (void)mkdir(by_name, 0755);
    (void)mkdir(mapper_d, 0755);

    snprintf(boot_b_p, sizeof(boot_b_p), "%s/boot_b", by_name);
    uint8_t zero1m[1024 * 1024];
    memset(zero1m, 0, sizeof(zero1m));
    write_file_bin(boot_b_p, zero1m, sizeof(zero1m));

    const uint64_t super_bytes = 64ULL * 1024ULL * 1024ULL;
    T_ASSERT(rec_lp_init_empty_super_file(super_p, super_bytes, 65536U, 2U) == 0,
             "init 64 MiB super image with 0x616c4467 geometry + 0x414c5030 v10.2 slots");

    rec_lp_metadata_t meta;
    T_ASSERT(rec_lp_parse_super(super_p, 1U, &meta, err, sizeof(err)) == 0, "parse super slot 1 (_b)");
    T_ASSERT(rec_lp_create_partition(&meta, "system_a", 4096U, err, sizeof(err)) < 0,
             "liblp blocks mutating *_a logical partition");
    T_ASSERT(rec_lp_create_partition(&meta, "system_b", 4ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0,
             "liblp creates system_b");
    T_ASSERT(rec_lp_resize_partition(&meta, "system_b", 8ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0,
             "liblp resizes system_b to 8 MiB");
    T_ASSERT(rec_lp_write_super_slot(super_p, 1U, &meta, err, sizeof(err)) == 0, "persist super slot 1");

    dm_hook_capture_t dm_cap;
    memset(&dm_cap, 0, sizeof(dm_cap));
    uint32_t mapped = 0;
    T_ASSERT(rec_lp_sync_dm_linear(&meta, super_p, NULL, NULL, mapper_d, test_dm_hook, &dm_cap, &mapped) == 0 &&
             mapped == 1U && dm_cap.last_size == 8ULL * 1024ULL * 1024ULL,
             "rec_lp_sync_dm_linear maps system_b (8 MiB)");

    /* Initialize 512 MiB Fastbootd */
    rec_fastbootd_ctx_t fb;
    T_ASSERT(rec_fastbootd_init(&fb, 0U, by_name, mapper_d, super_p) == 0, "rec_fastbootd_init succeeds");
    T_ASSERT(fb.dl_cap == FB_DL_PRIMARY_BYTES, "fastbootd allocates full 512 MiB buffer");
    fb.dm_test_hook = test_dm_hook;
    fb.dm_test_ctx  = &dm_cap;

    char resp[FB_RESP_CAP];
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:max-download-size", resp);
    T_ASSERT(strcmp(resp, "OKAY0x20000000") == 0, "getvar:max-download-size == 0x20000000");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:is-userspace", resp);
    T_ASSERT(strcmp(resp, "OKAYyes") == 0, "getvar:is-userspace == yes");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:all", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0 && fb.info_count >= 8U, "getvar:all emits multi-INFO + OKAY");

    /* Logical partition CRUD via fastbootd protocol */
    (void)rec_fastbootd_handle_cmd(&fb, "create-logical-partition:vendor_b:2097152", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0, "fastbootd create-logical-partition:vendor_b");
    (void)rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:vendor_b:4194304", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0, "fastbootd resize-logical-partition:vendor_b");
    (void)rec_fastbootd_handle_cmd(&fb, "delete-logical-partition:vendor_b", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0, "fastbootd delete-logical-partition:vendor_b");
    (void)rec_fastbootd_handle_cmd(&fb, "delete-logical-partition:system_a", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "fastbootd blocks deleting system_a");

    /* Ironclad Partition Blocklist */
    static const char *const kBlockedTargets[] = {
        "flash:gpt", "flash:sda", "flash:xloader_b", "flash:bl2_b", "flash:uefi_b",
        "flash:tee_b", "flash:persist", "flash:nvdata", "flash:boot_a", "flash:system_a"
    };
    for (size_t i = 0; i < sizeof(kBlockedTargets) / sizeof(kBlockedTargets[0]); ++i) {
        (void)rec_fastbootd_handle_cmd(&fb, kBlockedTargets[i], resp);
        T_ASSERT(strncmp(resp, "FAIL", 4) == 0, kBlockedTargets[i]);
    }

    /* Low-battery (<15%) super flash guard */
    uint8_t dummy64[64];
    memset(dummy64, 0x5AU, sizeof(dummy64));
    (void)rec_fastbootd_handle_cmd(&fb, "download:00000040", resp);
    T_ASSERT(strcmp(resp, "DATA00000040") == 0, "download handshake DATA00000040");
    (void)rec_fastbootd_feed_download(&fb, dummy64, sizeof(dummy64), resp);
    T_ASSERT(strcmp(resp, "OKAY") == 0, "download feed OKAY");

    fb.battery_valid = 1;
    fb.battery_pct = 12;
    (void)rec_fastbootd_handle_cmd(&fb, "flash:super", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "<15% battery blocks super flash");
    fb.battery_pct = 85;

    /* Android Sparse v1.0 (RAW + FILL + DONT_CARE + CRC32) streaming flash onto boot_b */
    uint8_t raw_blk[4096];
    memset(raw_blk, 0xA5U, sizeof(raw_blk));
    uint32_t fill_val = 0x11223344U;
    uint8_t fill_blk[4096];
    for (size_t i = 0; i < 4096U; i += 4U) put_le32_t(fill_blk + i, fill_val);
    uint8_t zero_blk[4096];
    memset(zero_blk, 0, sizeof(zero_blk));

    uint32_t crc = 0;
    crc = rec_crc32_update(crc, raw_blk, 4096U);
    crc = rec_crc32_update(crc, fill_blk, 4096U);
    crc = rec_crc32_update(crc, zero_blk, 4096U);

    uint8_t sparse[28 + 12 + 4096 + 12 + 4 + 12 + 12 + 4];
    size_t sp = 0;
    memset(sparse, 0, sizeof(sparse));
    put_le32_t(sparse + 0,  FB_SPARSE_HEADER_MAGIC);
    put_le16_t(sparse + 4,  1U);     /* major = 1 */
    put_le16_t(sparse + 6,  0U);     /* minor = 0 */
    put_le16_t(sparse + 8,  28U);    /* file_hdr_sz */
    put_le16_t(sparse + 10, 12U);    /* chunk_hdr_sz */
    put_le32_t(sparse + 12, 4096U);  /* blk_sz */
    put_le32_t(sparse + 16, 3U);     /* total_blks */
    put_le32_t(sparse + 20, 4U);     /* total_chunks */
    put_le32_t(sparse + 24, crc);    /* image_checksum */
    sp = 28U;

    /* Chunk 1: RAW 1 blk */
    put_le16_t(sparse + sp + 0, FB_CHUNK_TYPE_RAW);
    put_le32_t(sparse + sp + 4, 1U);
    put_le32_t(sparse + sp + 8, 12U + 4096U);
    memcpy(sparse + sp + 12U, raw_blk, 4096U);
    sp += 12U + 4096U;

    /* Chunk 2: FILL 1 blk */
    put_le16_t(sparse + sp + 0, FB_CHUNK_TYPE_FILL);
    put_le32_t(sparse + sp + 4, 1U);
    put_le32_t(sparse + sp + 8, 16U);
    put_le32_t(sparse + sp + 12U, fill_val);
    sp += 16U;

    /* Chunk 3: DONT_CARE 1 blk */
    put_le16_t(sparse + sp + 0, FB_CHUNK_TYPE_DONT_CARE);
    put_le32_t(sparse + sp + 4, 1U);
    put_le32_t(sparse + sp + 8, 12U);
    sp += 12U;

    /* Chunk 4: CRC32 */
    put_le16_t(sparse + sp + 0, FB_CHUNK_TYPE_CRC32);
    put_le32_t(sparse + sp + 4, 0U);
    put_le32_t(sparse + sp + 8, 16U);
    put_le32_t(sparse + sp + 12U, crc);
    sp += 16U;

    char dl_cmd[32];
    snprintf(dl_cmd, sizeof(dl_cmd), "download:%08zx", sp);
    (void)rec_fastbootd_handle_cmd(&fb, dl_cmd, resp);
    (void)rec_fastbootd_feed_download(&fb, sparse, sp, resp);
    (void)rec_fastbootd_handle_cmd(&fb, "flash:boot_b", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0, "sparse v1.0 flash:boot_b succeeds");

    /* Corrupt sparse CRC32 -> must be rejected */
    put_le32_t(sparse + sp - 4U, crc ^ 0xFFFFFFFFU);
    (void)rec_fastbootd_handle_cmd(&fb, dl_cmd, resp);
    (void)rec_fastbootd_feed_download(&fb, sparse, sp, resp);
    (void)rec_fastbootd_handle_cmd(&fb, "flash:boot_b", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "corrupt sparse CRC32 rejected");

    rec_fastbootd_free(&fb);
}

/* T05: Read-only slot & power/thermal sysfs telemetry (zero GPT writes) */
static void test_t05_readonly_telemetry_and_slot(const char *td) {
    char sroot[384], p[512], cmd_p[420], bc_p[420];
    snprintf(sroot, sizeof(sroot), "%s/t05_sys", td);
    const char *sub[] = {
        "", "/class", "/class/power_supply", "/class/power_supply/battery",
        "/class/thermal", "/class/thermal/thermal_zone6",
        "/devices", "/devices/platform", "/devices/platform/soc",
        "/devices/platform/soc/e0200000.ufshci"
    };
    for (size_t i = 0; i < sizeof(sub) / sizeof(sub[0]); ++i) {
        snprintf(p, sizeof(p), "%s%s", sroot, sub[i]);
        (void)mkdir(p, 0755);
    }
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/capacity", sroot);    write_file_str(p, "88\n", 0644);
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/voltage_now", sroot); write_file_str(p, "4250000\n", 0644);
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/current_now", sroot); write_file_str(p, "4000000\n", 0644);
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/temp", sroot);        write_file_str(p, "312\n", 0644);
    snprintf(p, sizeof(p), "%s/class/thermal/thermal_zone6/temp", sroot);       write_file_str(p, "37800\n", 0644);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e0200000.ufshci/bootlu_sel", sroot); write_file_str(p, "2\n", 0644);

    snprintf(cmd_p, sizeof(cmd_p), "%s/t05_cmdline", td);
    snprintf(bc_p,  sizeof(bc_p),  "%s/t05_bootconfig", td);
    write_file_str(cmd_p, "console=tty0 androidboot.slot_suffix=_b\n", 0644);
    write_file_str(bc_p,  "androidboot.slot_suffix = \"_b\"\n", 0644);

    xring_telemetry_raw_t tel;
    T_ASSERT(xring_poll_telemetry_readonly(sroot, cmd_p, bc_p, &tel) == 0, "poll telemetry readonly");
    T_ASSERT(strcmp(tel.active_slot, "B") == 0 && tel.bootlu_sel == 2, "slot B + bootlu_sel=2 detected");
    T_ASSERT(tel.battery_valid == 1 && tel.battery_pct == 88 && tel.voltage_mv == 4250, "battery metrics parsed");
    T_ASSERT(tel.power_mw == 17000 && tel.soc_temp_deci_c == 378, "wattage 17.0W + thermal_zone6 37.8C");
}

/* T06 & T07: "yes" QWERTY wipe guard, mock mkfs.f2fs (-b & non--b), fsck, SELinux, boot backup/restore */
static void test_t06_t07_storage_and_boot_backup(const char *td) {
    rec_wipe_yes_sm_t sm;
    rec_wipe_yes_reset(&sm);
    T_ASSERT(rec_wipe_yes_is_confirmed(&sm) == 0, "empty wipe sm not confirmed");
    (void)rec_wipe_yes_push_char(&sm, 'y');
    (void)rec_wipe_yes_push_char(&sm, 'e');
    T_ASSERT(rec_wipe_yes_is_confirmed(&sm) == 0, "'ye' not confirmed");
    (void)rec_wipe_yes_push_char(&sm, 'x');
    T_ASSERT(rec_wipe_yes_is_confirmed(&sm) == 0, "'yex' not confirmed");
    rec_wipe_yes_backspace(&sm);
    (void)rec_wipe_yes_push_char(&sm, 's');
    T_ASSERT(rec_wipe_yes_is_confirmed(&sm) == 1, "exact 'yes' confirmed");
    (void)rec_wipe_yes_push_char(&sm, 's');
    T_ASSERT(rec_wipe_yes_is_confirmed(&sm) == 0, "'yess' rejected");

    /* Mock userdata, /metadata canary, mock mkfs.f2fs (both -b and .115 non--b) & fsck.f2fs */
    char udata[384], meta_canary[384], mkfs_b[384], mkfs_115[384], fsck_sh[384], arg_log[384];
    snprintf(udata,       sizeof(udata),       "%s/mock_userdata.blk", td);
    snprintf(meta_canary, sizeof(meta_canary), "%s/mock_metadata_canary", td);
    snprintf(mkfs_b,      sizeof(mkfs_b),      "%s/mock_mkfs_with_b.sh", td);
    snprintf(mkfs_115,    sizeof(mkfs_115),    "%s/mock_mkfs_115_nob.sh", td);
    snprintf(fsck_sh,     sizeof(fsck_sh),     "%s/mock_fsck.sh", td);
    snprintf(arg_log,     sizeof(arg_log),     "%s/mkfs_args.log", td);

    write_file_str(udata, "OLD_USERDATA", 0644);
    write_file_str(meta_canary, "METADATA_MUST_SURVIVE", 0644);

    char script_buf[512];
    snprintf(script_buf, sizeof(script_buf),
             "#!/bin/sh\nif [ \"$1\" = \"-h\" ]; then echo \"  -b blksize\"; exit 1; fi\n"
             "echo \"$*\" > \"%s\"\nexit 0\n", arg_log);
    write_file_str(mkfs_b, script_buf, 0755);

    snprintf(script_buf, sizeof(script_buf),
             "#!/bin/sh\nif [ \"$1\" = \"-h\" ]; then echo \"  -w wanted\"; exit 1; fi\n"
             "for a in \"$@\"; do if [ \"$a\" = \"-b\" ]; then exit 22; fi; done\n"
             "echo \"$*\" > \"%s\"\nexit 0\n", arg_log);
    write_file_str(mkfs_115, script_buf, 0755);
    write_file_str(fsck_sh, "#!/bin/sh\nif [ \"$1\" = \"-a\" ]; then exit 0; fi\nexit 2\n", 0755);

    char status[224];
    T_ASSERT(rec_storage_format_userdata_f2fs_v2(udata, NULL, mkfs_b, &sm, 0, status, sizeof(status)) < 0,
             "blocks mkfs.f2fs when yes_sm != 'yes'");

    rec_wipe_yes_reset(&sm);
    (void)rec_wipe_yes_push_char(&sm, 'y');
    (void)rec_wipe_yes_push_char(&sm, 'e');
    (void)rec_wipe_yes_push_char(&sm, 's');
    T_ASSERT(rec_storage_format_userdata_f2fs_v2(udata, NULL, mkfs_b, &sm, 0, status, sizeof(status)) == 0,
             "formats userdata with -b 4096 when supported");
    T_ASSERT(rec_storage_format_userdata_f2fs_v2(udata, NULL, mkfs_115, NULL, 1, status, sizeof(status)) == 0,
             "formats userdata cleanly on donor .115 mkfs.f2fs without -b flag");
    T_ASSERT(access(meta_canary, R_OK) == 0, "/metadata canary untouched by wipe");

    /* Lossless fsck.f2fs -a + hotbind stage cleanup + SELinux Phase-1/2 switch */
    char vdir[384], stage_f[420];
    snprintf(vdir, sizeof(vdir), "%s/dijun_vendor", td);
    (void)mkdir(vdir, 0755);
    snprintf(stage_f, sizeof(stage_f), "%s/w49_hotbind_stage", vdir);
    (void)mkdir(stage_f, 0755);
    snprintf(stage_f, sizeof(stage_f), "%s/w49_hotbind_stage/stale.so", vdir);
    write_file_str(stage_f, "stale", 0644);

    rec_maint_stats_t mst;
    T_ASSERT(rec_storage_lossless_fsck_and_clean(udata, fsck_sh, vdir, NULL, &mst, status, sizeof(status)) == 0 &&
             mst.removed_files >= 1U, "fsck.f2fs -a + hotbind cleanup succeeds");

    T_ASSERT(rec_storage_set_selinux_phase(vdir, 1) == 0 && rec_storage_get_selinux_phase(vdir) == 1,
             "SELinux Phase-1 rescue switch active");
    snprintf(stage_f, sizeof(stage_f), "%s/disable_enforcing", vdir);
    T_ASSERT(access(stage_f, F_OK) == 0, "Phase-1 creates disable_enforcing flag");
    T_ASSERT(rec_storage_set_selinux_phase(vdir, 2) == 0 && rec_storage_get_selinux_phase(vdir) == 2 &&
             access(stage_f, F_OK) != 0, "Phase-2 removes disable_enforcing flag");

    /* Boot Partition Quick Backup & 1-Second SHA-256 Verified Restore */
    char byn[384], bk_dir[384], p[440];
    snprintf(byn,    sizeof(byn),    "%s/bk_byname", td);
    snprintf(bk_dir, sizeof(bk_dir), "%s/RecoveryBackup", td);
    (void)mkdir(byn, 0755);

    const char *bparts[3] = { "boot_b", "init_boot_b", "vendor_boot_b" };
    for (int i = 0; i < 3; ++i) {
        uint8_t img[4096];
        memset(img, (int)(0x31 + i), sizeof(img));
        snprintf(p, sizeof(p), "%s/%s", byn, bparts[i]);
        write_file_bin(p, img, sizeof(img));
    }
    const char *cal_parts[4] = { "persist", "nvdata", "nvcfg", "metadata" };
    for (int i = 0; i < 4; ++i) {
        snprintf(p, sizeof(p), "%s/%s", byn, cal_parts[i]);
        write_file_str(p, "CALIB_READONLY_DATA", 0644);
    }

    uint32_t bk_cnt = 0;
    T_ASSERT(rec_storage_backup_boot_chain_b(byn, bk_dir, &bk_cnt, status, sizeof(status)) == 0 && bk_cnt == 3U,
             "backup boot_b + init_boot_b + vendor_boot_b + SHA256SUMS");

    /* Flip 1 byte in backed-up init_boot_b.img -> restore MUST abort before touching targets! */
    snprintf(p, sizeof(p), "%s/init_boot_b.img", bk_dir);
    int cfd = open(p, O_RDWR | O_CLOEXEC);
    uint8_t orig_b = 0;
    if (cfd >= 0) {
        (void)pread(cfd, &orig_b, 1, 100);
        uint8_t flip_b = (uint8_t)(orig_b ^ 0xFFU);
        (void)pwrite(cfd, &flip_b, 1, 100);
        close(cfd);
    }
    T_ASSERT(rec_storage_restore_boot_chain_b(bk_dir, byn, &bk_cnt, status, sizeof(status)) < 0,
             "1-byte tampered backup image rejected before restore");

    /* Restore valid byte -> verified restore succeeds */
    cfd = open(p, O_RDWR | O_CLOEXEC);
    if (cfd >= 0) {
        (void)pwrite(cfd, &orig_b, 1, 100);
        close(cfd);
    }
    T_ASSERT(rec_storage_restore_boot_chain_b(bk_dir, byn, &bk_cnt, status, sizeof(status)) == 0 && bk_cnt == 3U,
             "SHA-256 verified boot chain restore succeeds");

    /* Pstore + system log + calibration rescue bundle export + Log Viewer tail */
    char pst_dir[384], dlog_dir[384], rlog_p[384], bdl_dir[384];
    snprintf(pst_dir,  sizeof(pst_dir),  "%s/pstore", td);
    snprintf(dlog_dir, sizeof(dlog_dir), "%s/data_log", td);
    snprintf(rlog_p,   sizeof(rlog_p),   "%s/recovery.log", td);
    snprintf(bdl_dir,  sizeof(bdl_dir),  "%s/rescue_bundle", td);
    (void)mkdir(pst_dir, 0755);
    (void)mkdir(dlog_dir, 0755);
    snprintf(p, sizeof(p), "%s/console-ramoops-0", pst_dir);
    write_file_str(p, "[12.345] pstore panic log tail ok\n", 0644);
    snprintf(p, sizeof(p), "%s/faultlog", dlog_dir);
    (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/faultlog/cppcrash-1.txt", dlog_dir);
    write_file_str(p, "faultlog sample\n", 0644);
    write_file_str(rlog_p, "[0.001s] recovery log ok\n", 0644);

    rec_export_stats_t est;
    T_ASSERT(rec_storage_export_rescue_bundle(pst_dir, dlog_dir, rlog_p, byn, bdl_dir, &est) == 0 &&
             est.pstore_files == 1U && est.calibration_parts == 4U && est.total_manifest_entries >= 6U,
             "export rescue bundle with SHA256SUMS");

    char tail_buf[1024];
    T_ASSERT(rec_storage_read_log_tail(pst_dir, 1, tail_buf, sizeof(tail_buf)) > 0 &&
             strstr(tail_buf, "pstore panic log tail ok") != NULL,
             "Log Viewer reads pstore console-ramoops tail");

    /* 3-state SELinux mode + orthogonal developer_mode contract + dmesg tail + single log export */
    T_ASSERT(rec_storage_set_selinux_mode(vdir, REC_SELINUX_ENFORCING_AUDIT) == 0 &&
             rec_storage_get_selinux_mode(vdir) == REC_SELINUX_ENFORCING_AUDIT,
             "SELinux 3-state Enforcing Audit mode persisted");
    {
        char cpath[384], cbuf[256] = {0};
        snprintf(cpath, sizeof(cpath), "%s/selinux_phase.conf", vdir);
        int cfd = open(cpath, O_RDONLY | O_CLOEXEC);
        if (cfd >= 0) { (void)read(cfd, cbuf, sizeof(cbuf) - 1U); close(cfd); }
        T_ASSERT(strstr(cbuf, "selinux_phase=2") != NULL && strstr(cbuf, "developer_mode=1") != NULL,
                 "Enforcing Audit keeps selinux_phase=2 + developer_mode=1 orthogonal contract");
    }
    T_ASSERT(rec_storage_set_selinux_mode(vdir, REC_SELINUX_ENFORCING) == 0 &&
             rec_storage_get_selinux_mode(vdir) == REC_SELINUX_ENFORCING,
             "SELinux 3-state strict Enforcing mode persisted");

    char dmesg_mock[384], saved_log[384];
    snprintf(dmesg_mock, sizeof(dmesg_mock), "%s/mock_dmesg.txt", td);
    write_file_str(dmesg_mock, "[   10.123] xring-drm CRTC-0 120fps OK\n", 0644);
    T_ASSERT(rec_storage_read_dmesg_tail(dmesg_mock, tail_buf, sizeof(tail_buf)) > 0 &&
             strstr(tail_buf, "120fps OK") != NULL,
             "Log Viewer reads dmesg tail");
    T_ASSERT(rec_storage_export_log_text(bdl_dir, "dmesg_export.log", tail_buf, saved_log, sizeof(saved_log)) == 0 &&
             access(saved_log, R_OK) == 0,
             "Log Viewer exports log file to storage");

    /* Backup set discovery (`manifest.txt`) + selective multi-partition restore + A/B/A+B `.img` flash */
    rec_backup_set_entry_t sets[REC_MAX_BACKUP_SETS];
    uint32_t set_cnt = rec_storage_scan_backup_sets(bk_dir, NULL, sets);
    T_ASSERT(set_cnt == 1U && sets[0].part_count == 3U && sets[0].has_sha256sums == 1,
             "rec_storage_scan_backup_sets discovers backup set with SHA256SUMS");

    uint32_t sel_restored = 0U;
    T_ASSERT(rec_storage_restore_selected_ex(bk_dir, byn, REC_BK_BIT_INIT_BOOT_B, 1,
                                             NULL, NULL, &sel_restored, status, sizeof(status)) == 0 &&
             sel_restored == 1U,
             "selective single-partition restore (init_boot_b only) succeeds");

    char boot_a_p[420], src_img_p[420], sha_out[65];
    snprintf(boot_a_p, sizeof(boot_a_p), "%s/boot_a", byn);
    snprintf(src_img_p, sizeof(src_img_p), "%s/new_boot.img", td);
    uint8_t new_boot[4096];
    memset(new_boot, 0x77, sizeof(new_boot));
    write_file_bin(boot_a_p, new_boot, sizeof(new_boot));
    memset(new_boot, 0x99, sizeof(new_boot));
    write_file_bin(src_img_p, new_boot, sizeof(new_boot));

    uint64_t wr_bytes = 0ULL;
    T_ASSERT(rec_storage_is_img_flash_target_allowed("boot_a", NULL) == 1 &&
             rec_storage_is_img_flash_target_allowed("boot_b", NULL) == 1 &&
             rec_storage_is_img_flash_target_allowed("xloader_b", NULL) == 0 &&
             rec_storage_is_img_flash_target_allowed("gpt", NULL) == 0 &&
             rec_storage_is_img_flash_target_allowed("persist", NULL) == 0,
             "img flash whitelist allows A/B boot while permanently blocking L2/GPT/calibration");
    T_ASSERT(rec_storage_flash_image_slot_ex(src_img_p, 0U, REC_FLASH_SLOT_BOTH, 1,
                                             byn, NULL, NULL, NULL, NULL,
                                             sha_out, &wr_bytes, status, sizeof(status)) == 0 &&
             wr_bytes == 8192ULL,
             "rec_storage_flash_image_slot_ex writes Both A+B slots cleanly");
}

static void headless_present_cb(int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                                const uint8_t *px_map, int is_last, void *ctx) {
    xring_drm_present_rect((xring_drm_ctx_t *)ctx, x1, y1, x2, y2, px_map, is_last);
}

/* T08: Closed-loop 6-digit PIN + CS40L26A 10%-snap DVL PWLE + 120fps DRM & ALS Auto-Brightness */
static void test_t08_pin_haptics_and_display(const char *td) {
    uint8_t dk[32];
    static const uint8_t kExpectedRfc6070c2[8] = {
        0xAEU, 0x4DU, 0x0CU, 0x95U, 0xAFU, 0x6BU, 0x46U, 0xD3U
    };
    T_ASSERT(rec_pbkdf2_hmac_sha256((const uint8_t *)"password", 8U,
                                    (const uint8_t *)"salt", 4U, 2U, dk, sizeof(dk)) == 0 &&
             memcmp(dk, kExpectedRfc6070c2, 8U) == 0,
             "PBKDF2-HMAC-SHA256 matches RFC test vector");

    rec_pin_state_t pin;
    T_ASSERT(rec_pin_load_state(NULL, &pin) == 0 && !pin.configured && pin.unlocked == 1,
             "absent recovery_pin.hash -> t=0s passwordless unlocked");

    char pin_p[384];
    snprintf(pin_p, sizeof(pin_p), "%s/recovery_pin.hash", td);
    uint8_t salt[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    T_ASSERT(rec_pin_write_hash_file(pin_p, "258036", salt, 2000U) == 0, "persist 6-digit PIN hash");
    T_ASSERT(rec_pin_load_state(pin_p, &pin) == 0 && pin.configured == 1 && pin.unlocked == 0,
             "load configured PIN state -> locked for sensitive debug");
    T_ASSERT(rec_pin_is_action_permitted(&pin, REC_AUTH_FREE_ALWAYS) == 1 &&
             rec_pin_is_action_permitted(&pin, REC_AUTH_DEBUG_SENSITIVE) == 0,
             "anti-brick guarantee: reboot/poweroff/fastbootd/wipe ALWAYS free while sensitive locked");
    T_ASSERT(rec_pin_verify_unlock(&pin, "000000") == 0 && pin.failed_attempts == 1U, "wrong PIN rejected");
    T_ASSERT(rec_pin_verify_unlock(&pin, "258036") == 1 &&
             rec_pin_is_action_permitted(&pin, REC_AUTH_DEBUG_SENSITIVE) == 1,
             "valid 6-digit PIN unlocks sensitive debug operations");
    /* Verify rec_pin_verify_current still checks candidate PIN even when unlocked == 1 */
    T_ASSERT(rec_pin_verify_current(&pin, "111111") == 0 &&
             rec_pin_verify_current(&pin, "258036") == 1,
             "rec_pin_verify_current enforces current PIN check for modify/clear");
    rec_pin_lock_session(&pin);
    T_ASSERT(pin.configured == 1 && pin.unlocked == 0,
             "rec_pin_lock_session re-locks configured session on wake");
    T_ASSERT(rec_pin_clear_hash_file(pin_p, &pin) == 0 && !pin.configured && pin.unlocked == 1 &&
             access(pin_p, F_OK) != 0,
             "rec_pin_clear_hash_file removes password cleanly");
    (void)rec_pin_write_hash_file(pin_p, "258036", salt, 2000U);

    /* CS40L26A 5-segment DVL PWLE + 5.25ms CLAB brake + 10% magnetic snap */
    T_ASSERT(xring_haptics_snap_strength_pct(4) == 10U &&
             xring_haptics_snap_strength_pct(66) == 70U &&
             xring_haptics_snap_strength_pct(74) == 70U &&
             xring_haptics_snap_strength_pct(98) == 100U,
             "vibration slider snaps cleanly to 10%..100% magnetic grid");

    int16_t pwle[32];
    T_ASSERT(xring_haptics_encode_pwle(6U, 5U, 24U, 64U, 26U, 185U, 128U, pwle) == 0,
             "encode 5-seg CS40L26A DVL PWLE with 64% VBST ceiling + 6.0ms 30Hz CLAB brake");
    struct ff_effect eff;
    memset(&eff, 0, sizeof(eff));
    eff.type = FF_PERIODIC;
    eff.u.periodic.waveform = FF_CUSTOM;
    eff.u.periodic.custom_len = 32U;
    eff.u.periodic.custom_data = pwle;
    T_ASSERT(xring_haptics_validate_effect(&eff) == 0, "valid 64% DVL + CLAB PWLE accepted by firewall");
    eff.type = FF_RUMBLE;
    T_ASSERT(xring_haptics_validate_effect(&eff) < 0, "FF_RUMBLE strictly blocked");

    /* 1440x3200 @ 120fps mode selector + default-ON ALS auto-brightness + pure #000000 blank */
    struct xr_drm_mode_modeinfo modes[2];
    memset(modes, 0, sizeof(modes));
    modes[0].hdisplay = 1440; modes[0].vdisplay = 3200; modes[0].vrefresh = 60;
    modes[1].hdisplay = 1440; modes[1].vdisplay = 3200; modes[1].vrefresh = 120;
    T_ASSERT(xring_drm_pick_preferred_mode(modes, 2U) == 1U,
             "DRM mode picker prioritizes 1440x3200 @ 120fps");

    char bl_dir[384], max_p[420], als_sys[384], als_dev[440], als_in[460];
    snprintf(bl_dir,  sizeof(bl_dir),  "%s/bl", td);
    snprintf(als_sys, sizeof(als_sys), "%s/als_sys", td);
    snprintf(als_dev, sizeof(als_dev), "%s/bus/iio/devices/iio:device0", als_sys);
    (void)mkdir(bl_dir, 0755);
    snprintf(max_p, sizeof(max_p), "%s/max_brightness", bl_dir);
    write_file_str(max_p, "16383\n", 0644);

    char subp[440];
    snprintf(subp, sizeof(subp), "%s/bus", als_sys); (void)mkdir(als_sys, 0755); (void)mkdir(subp, 0755);
    snprintf(subp, sizeof(subp), "%s/bus/iio", als_sys); (void)mkdir(subp, 0755);
    snprintf(subp, sizeof(subp), "%s/bus/iio/devices", als_sys); (void)mkdir(subp, 0755);
    (void)mkdir(als_dev, 0755);
    snprintf(als_in, sizeof(als_in), "%s/in_illuminance_input", als_dev);
    write_file_str(als_in, "420\n", 0644);

    xring_drm_ctx_t drm;
    T_ASSERT(xring_drm_init(&drm, 1, bl_dir, 1000ULL) == 0 && drm.auto_brightness == 1,
             "DRM init enables ALS auto_brightness by default");
    T_ASSERT(xring_drm_poll_als_auto_brightness(&drm, als_sys, NULL) >= 0 &&
             drm.als_valid == 1 && drm.brightness_pct >= 40U,
             "ALS illuminance sensor smoothly drives panel brightness");
    T_ASSERT(xring_drm_set_blanked(&drm, 1) == 0 && drm.current_brightness == 0U &&
             drm.shadow_fb[0] == 0U,
             "blanking forces BRI=0 and clears framebuffer to pure #000000");
    (void)xring_drm_set_blanked(&drm, 0);
    xring_drm_destroy(&drm);
}

/* T09: Screen Guard (`15s..5m/Never` idle blank, `task_inhibit`, DT2W, `>=75%` Slide-to-Unlock) */
static void test_t09_screen_guard_dt2w_and_unlock(void) {
    rec_screen_guard_t g;
    rec_screen_guard_init(&g, 1000ULL);
    rec_screen_guard_set_track_rect(&g, 160, 2660, 1120, 184, 156);
    T_ASSERT(g.timeout_ms == 30000U && g.state == REC_SCR_ACTIVE_UNLOCKED, "default 30s timeout active");

    /* Task inhibit blocks idle blanking during long flash/backup/sideload */
    rec_screen_guard_set_task_inhibit(&g, 1, 1000ULL);
    T_ASSERT(rec_screen_guard_tick(&g, 45000ULL) == REC_GUARD_EV_NONE &&
             g.state == REC_SCR_ACTIVE_UNLOCKED,
             "task_inhibit prevents screen blanking during active flash/backup");

    rec_screen_guard_set_task_inhibit(&g, 0, 45000ULL);
    T_ASSERT(rec_screen_guard_tick(&g, 76000ULL) == REC_GUARD_EV_BLANKED &&
             g.state == REC_SCR_BLANKED_LOCKED,
             "30s inactivity transitions to BLANKED_LOCKED");

    /* DT2W: two taps within 80..380ms & <160px wakes to AWAKE_LOCKED without passing touch */
    int32_t lvx = 0, lvy = 0, lvp = 1;
    (void)rec_screen_guard_feed_touch(&g, 700, 1500, 1, 80000ULL, &lvx, &lvy, &lvp);
    T_ASSERT(lvp == 0 && g.state == REC_SCR_BLANKED_LOCKED, "first tap on blank screen swallowed");
    (void)rec_screen_guard_feed_touch(&g, 700, 1500, 0, 80050ULL, &lvx, &lvy, &lvp);
    rec_guard_event_t ev = rec_screen_guard_feed_touch(&g, 720, 1510, 1, 80220ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_WOKE_LOCKED && g.state == REC_SCR_AWAKE_LOCKED && lvp == 0,
             "second DT2W tap wakes to AWAKE_LOCKED without misfiring UI");
    (void)rec_screen_guard_feed_touch(&g, 720, 1510, 0, 80260ULL, &lvx, &lvy, &lvp);

    /* >= 58% Slide-to-Unlock completes unlock immediately upon crossing threshold */
    (void)rec_screen_guard_feed_touch(&g, 220, 2740, 1, 81000ULL, &lvx, &lvy, &lvp);
    ev = rec_screen_guard_feed_touch(&g, 1100, 2740, 1, 81200ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_UNLOCKED && g.state == REC_SCR_ACTIVE_UNLOCKED && lvp == 0,
             ">=58% slide travel unlocks screen cleanly and swallows touch");
    (void)rec_screen_guard_feed_touch(&g, 1100, 2740, 0, 81250ULL, &lvx, &lvy, &lvp);

    /* Full-screen Left & Right Edge-Swipe Back Gesture with live progress + release trigger + cancel! */
    ev = rec_screen_guard_feed_touch(&g, 20, 1600, 1, 82000ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_PROGRESS && g.edge_side == 1 && lvp == 0,
             "left edge touch starts animated edge-back indicator");
    ev = rec_screen_guard_feed_touch(&g, 160, 1610, 1, 82080ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_PROGRESS && g.edge_permille == 1000 && g.edge_ready_tick_pending == 1 && lvp == 0,
             "left edge inward swipe reaches 100% ready threshold with haptic tick");
    ev = rec_screen_guard_feed_touch(&g, 160, 1610, 0, 82120ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_BACK && g.edge_side == 0 && lvp == 0,
             "lifting after threshold fires REC_GUARD_EV_EDGE_BACK cleanly");

    /* Drag inward then pull back toward bezel and lift -> cancels cleanly without firing back! */
    ev = rec_screen_guard_feed_touch(&g, 1420, 1600, 1, 82500ULL, &lvx, &lvy, &lvp);
    ev = rec_screen_guard_feed_touch(&g, 1340, 1600, 1, 82540ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_PROGRESS && g.edge_permille < 1000 && g.edge_side == 2,
             "partial right edge drag updates indicator below threshold");
    ev = rec_screen_guard_feed_touch(&g, 1390, 1600, 0, 82580ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_PROGRESS && g.edge_side == 0 && lvp == 0,
             "releasing below threshold cancels edge-back cleanly");

    ev = rec_screen_guard_feed_touch(&g, 1420, 1600, 1, 83000ULL, &lvx, &lvy, &lvp);
    ev = rec_screen_guard_feed_touch(&g, 1280, 1590, 1, 83080ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_PROGRESS && g.edge_permille == 1000 && g.edge_side == 2,
             "right edge inward swipe reaches 100% ready threshold");
    ev = rec_screen_guard_feed_touch(&g, 1280, 1590, 0, 83120ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_BACK && g.edge_side == 0 && lvp == 0,
             "right edge lift after threshold fires REC_GUARD_EV_EDGE_BACK");

    ev = rec_screen_guard_feed_touch(&g, 300, 1180, 1, 84000ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_NONE && lvp == 1, "mid-screen slider drag passes straight to LVGL");
    ev = rec_screen_guard_feed_touch(&g, 900, 1180, 1, 84080ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_NONE && lvp == 1, "mid-screen horizontal drag never misfires edge-back");
    (void)rec_screen_guard_feed_touch(&g, 900, 1180, 0, 84120ULL, &lvx, &lvy, &lvp);
}

/* T10: Dual-Slot Preflight Inspection & `ab_slot_bootable_ctrl` Safe Hardware Switch */
static void test_t10_dual_slot_preflight_and_hw_switch(const char *td) {
    char byn[384], super_p[384], misc_p[384], sb_dev[384], sys_r[384], p[460], err[160];
    snprintf(byn,     sizeof(byn),     "%s/slot_byname", td);
    snprintf(super_p, sizeof(super_p), "%s/slot_super.img", td);
    snprintf(misc_p,  sizeof(misc_p),  "%s/slot_misc.img", td);
    snprintf(sb_dev,  sizeof(sb_dev),  "%s/mock_slot_bootable", td);
    snprintf(sys_r,   sizeof(sys_r),   "%s/slot_sys", td);
    (void)mkdir(byn, 0755);

    uint8_t zero16k[16384];
    memset(zero16k, 0, sizeof(zero16k));
    write_file_bin(misc_p, zero16k, sizeof(zero16k));
    write_file_str(sb_dev, "", 0644);

    snprintf(p, sizeof(p), "%s/devices", sys_r); (void)mkdir(sys_r, 0755); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs/bootlu_sel", sys_r);
    write_file_str(p, "2\n", 0644);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e0200000.ufshci", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e0200000.ufshci/bootlu_sel", sys_r);
    write_file_str(p, "2\n", 0644);

    /* Populate healthy Slot B (`ANDROID!`, `VNDRBOOT`, `super` slot 1 `system_b` = 4 MiB) & missing Slot A */
    uint8_t bimg[4096], vimg[4096];
    memset(bimg, 0, sizeof(bimg)); memcpy(bimg, "ANDROID!", 8U);
    memset(vimg, 0, sizeof(vimg)); memcpy(vimg, "VNDRBOOT", 8U);
    snprintf(p, sizeof(p), "%s/boot_b", byn);        write_file_bin(p, bimg, sizeof(bimg));
    snprintf(p, sizeof(p), "%s/init_boot_b", byn);   write_file_bin(p, bimg, sizeof(bimg));
    snprintf(p, sizeof(p), "%s/vendor_boot_b", byn); write_file_bin(p, vimg, sizeof(vimg));

    (void)rec_lp_init_empty_super_file(super_p, 32ULL * 1024ULL * 1024ULL, 65536U, 2U);
    rec_lp_metadata_t lp1;
    (void)rec_lp_parse_super(super_p, 1U, &lp1, err, sizeof(err));
    (void)rec_lp_create_partition(&lp1, "system_b", 4ULL * 1024ULL * 1024ULL, err, sizeof(err));
    (void)rec_lp_write_super_slot(super_p, 1U, &lp1, err, sizeof(err));

    rec_slot_health_t ha, hb;
    T_ASSERT(rec_boot_ctrl_inspect_slot(byn, super_p, 'b', &hb) == 0 && hb.all_healthy == 1 &&
             hb.system_lp_bytes == 4ULL * 1024ULL * 1024ULL,
             "Slot B preflight inspection reports healthy boot + system_b");
    T_ASSERT(rec_boot_ctrl_inspect_slot(byn, super_p, 'a', &ha) == 0 && ha.all_healthy == 0,
             "Slot A preflight inspection detects missing boot/system images");

    /* Switch slot to `_a`, verify `/dev/slot_bootable`, `bootlu_sel`, and `BCAB`, then undo to `_b` */
    T_ASSERT(rec_boot_ctrl_switch_slot_hw(misc_p, sb_dev, sys_r, "_a", 101U, err, sizeof(err)) == 0,
             "rec_boot_ctrl_switch_slot_hw stages Slot A");
    char active_suf[4] = {0};
    T_ASSERT(rec_bcab_read_active_slot(misc_p, active_suf) == 0 && strcmp(active_suf, "_a") == 0,
             "BCAB CRC32 slot record updated to _a");

    char rbuf[32] = {0};
    int sfd = open(sb_dev, O_RDONLY | O_CLOEXEC);
    if (sfd >= 0) { ssize_t n = read(sfd, rbuf, sizeof(rbuf) - 1U); (void)n; close(sfd); }
    T_ASSERT(strncmp(rbuf, "0 1", 3) == 0, "/dev/slot_bootable received exact '0 1\\0' payload");

    T_ASSERT(rec_boot_ctrl_switch_slot_hw(misc_p, sb_dev, sys_r, "_b", 102U, err, sizeof(err)) == 0 &&
             rec_bcab_read_active_slot(misc_p, active_suf) == 0 && strcmp(active_suf, "_b") == 0,
             "one-tap undo restores Slot B cleanly");
    {
        char bbuf[16] = {0};
        snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs/bootlu_sel", sys_r);
        int bfd = open(p, O_RDONLY | O_CLOEXEC);
        if (bfd >= 0) { (void)read(bfd, bbuf, sizeof(bbuf) - 1U); close(bfd); }
        T_ASSERT(bbuf[0] == '2', "real XRING O1 e1a40000.dwc_ufs/xring-ufs/bootlu_sel updated to 2");
    }
}

/* T11: HDC Sideload, File Manager, Terminal, Homologous Intro Anim & Unified LVGL Views */
static int noop_hdc_tx(const rec_hdc_pkt_hdr_t *hdr, const uint8_t *payload, size_t len, void *ctx) {
    (void)hdr; (void)payload; (void)len; (void)ctx;
    return 0;
}

static void test_t11_hdc_fm_terminal_intro_and_ui(const char *td) {
    /* 1. OpenHarmony `ffs.hdc` descriptors + streaming sideload */
    uint8_t desc[256];
    T_ASSERT(rec_hdc_build_ffs_descriptors(desc, sizeof(desc)) > 32U,
             "build FunctionFS v2 descriptors for OpenHarmony ffs.hdc");

    char sl_pkg[384];
    snprintf(sl_pkg, sizeof(sl_pkg), "%s/hdc_rx.bin", td);
    rec_hdc_sideload_t sl;
    T_ASSERT(rec_hdc_sideload_init(&sl, sl_pkg, 1, noop_hdc_tx, NULL) == 0, "init HDC sideload");

    rec_hdc_pkt_hdr_t h_open;
    memset(&h_open, 0, sizeof(h_open));
    const char *open_str = "sideload:12";
    h_open.command = HDC_WIRE_CMD_OPEN;
    h_open.arg0 = 1U;
    h_open.data_length = (uint32_t)strlen(open_str);
    h_open.data_check = rec_hdc_payload_checksum((const uint8_t *)open_str, strlen(open_str));
    h_open.magic = h_open.command ^ 0xFFFFFFFFU;
    (void)rec_hdc_sideload_feed_packet(&sl, &h_open, (const uint8_t *)open_str, strlen(open_str));

    const char *chunk12 = "UNIOHOS_REC!";
    rec_hdc_pkt_hdr_t h_wr;
    memset(&h_wr, 0, sizeof(h_wr));
    h_wr.command = HDC_WIRE_CMD_WRTE;
    h_wr.data_length = 12U;
    h_wr.data_check = rec_hdc_payload_checksum((const uint8_t *)chunk12, 12U);
    h_wr.magic = h_wr.command ^ 0xFFFFFFFFU;
    (void)rec_hdc_sideload_feed_packet(&sl, &h_wr, (const uint8_t *)chunk12, 12U);
    T_ASSERT(sl.state == REC_HDC_COMPLETED && sl.progress_pct == 100U,
             "HDC sideload completes streaming to 100%");
    rec_hdc_sideload_close(&sl);

    /* 2. File Manager ops + Mount / RO guard */
    char fm_d1[384], fm_d2[384], fm_f[420];
    snprintf(fm_d1, sizeof(fm_d1), "%s/fm_int", td);
    snprintf(fm_d2, sizeof(fm_d2), "%s/fm_otg", td);
    (void)mkdir(fm_d1, 0755);
    (void)mkdir(fm_d2, 0755);
    snprintf(fm_f, sizeof(fm_f), "%s/sample.img", fm_d1);
    write_file_str(fm_f, "IMG_PAYLOAD", 0644);

    rec_file_mgr_t fm;
    rec_fm_init(&fm);
    rec_fm_set_root_override(&fm, REC_FM_ROOT_INTERNAL, fm_d1);
    rec_fm_set_root_override(&fm, REC_FM_ROOT_OTG, fm_d2);
    T_ASSERT(rec_fm_switch_root(&fm, REC_FM_ROOT_INTERNAL) == 0 && fm.entry_count == 1U,
             "File Manager lists Internal directory");
    T_ASSERT(rec_fm_stage_clipboard(&fm, 0) == 0 &&
             rec_fm_switch_root(&fm, REC_FM_ROOT_OTG) == 0 &&
             rec_fm_paste_clipboard(&fm) == 0 && fm.entry_count == 1U,
             "File Manager copies file across roots via clipboard");

    rec_mount_table_t mt;
    memset(&mt, 0, sizeof(mt));
    int um_id = -1, is_ro = 0;
    T_ASSERT(rec_fm_check_mount_access(&fm, fm_d2, &mt, &um_id, &is_ro) == 1 &&
             um_id == (int)REC_MNT_ID_USB_OTG,
             "File Manager detects unmounted OTG partition for one-tap mount prompt");
    mt.mounted[REC_MNT_ID_SYSTEM] = 1;
    T_ASSERT(rec_fm_check_mount_access(&fm, "/mnt/system/bin", &mt, &um_id, &is_ro) == 0 && is_ro == 1,
             "File Manager enforces read-only guard on EROFS /mnt/system");

    /* 3. Humanized Terminal (`cd`, `TAB` completion, `CTRL+U`, history) */
    rec_terminal_t term;
    rec_term_init(&term, fm_d1);
    T_ASSERT(rec_term_execute(&term, "echo TERM_REC_OK") == 0 &&
             rec_term_wait_done(&term, 1500U) == 0 &&
             strstr(term.out_buf, "TERM_REC_OK") != NULL,
             "Terminal executes command and captures output");
    rec_term_input_set(&term, "cat sam");
    T_ASSERT(rec_term_tab_complete(&term) > 0 && strstr(term.cmd_buf, "sample.img") != NULL,
             "Terminal TAB completes filename in cwd");
    term.ctrl_armed = 1;
    (void)rec_term_input_push_char(&term, 'u');
    T_ASSERT(term.cmd_len == 0U && term.ctrl_armed == 0, "CTRL+U clears terminal input line");
    rec_term_history_step(&term, -1);
    T_ASSERT(strcmp(term.cmd_buf, "echo TERM_REC_OK") == 0, "Terminal Up recalls command history");
    rec_term_destroy(&term);

    /* 4. Homologous `uniohos_scene` Intro Animation + Unified LVGL Views */
    char bl_dir[384];
    snprintf(bl_dir, sizeof(bl_dir), "%s/ui_bl", td);
    (void)mkdir(bl_dir, 0755);
    xring_drm_ctx_t drm;
    (void)xring_drm_init(&drm, 1, bl_dir, 0ULL);

    rec_pin_state_t pin;
    (void)rec_pin_load_state(NULL, &pin);
    rec_ui_ctx_t ui;
    T_ASSERT(rec_ui_init(&ui, NULL, REC_THEME_OLED_DARK, &pin, headless_present_cb, NULL, &drm) == 0,
             "LVGL UI initializes in default OLED Pure Black theme");
    T_ASSERT(ui.backup_part_mask == REC_BK_MASK_DEFAULT && ui.auto_brightness == 1 &&
             ui.haptic_strength_pct == 70U,
             "defaults: 11-part backup all checked, auto brightness ON, 70% haptics");
    rec_ui_tick(&ui, 32U);

    xring_fb_stats_t st_dark, st_light, st_hdc100;
    xring_drm_compute_stats(&drm, REC_BG_OLED_DARK_RGB24, &st_dark);
    T_ASSERT(st_dark.non_bg_pixels > 100000ULL && st_dark.accent_blue_pixels > 15000ULL,
             "OLED Dark home renders UniOHOS halo, 2x2 tiles & 5-row grouped list");

    /* Verify homologous intro frame rendering ("UniOHOS" + "Recovery" wordmarks & zero-ghosting pure-black exit) */
    uint32_t *anim_fb = (uint32_t *)malloc(XRING_FB_SIZE_BYTES);
    T_ASSERT(anim_fb != NULL, "allocate intro frame test buffer");
    if (anim_fb) {
        rec_intro_render_frame(anim_fb, drm.shadow_fb, 900U);
        uint64_t blue_px = 0ULL;
        for (size_t i = 0; i < (size_t)XRING_FB_WIDTH * XRING_FB_HEIGHT; i += 16U) {
            uint32_t c = anim_fb[i];
            if ((c & 0xFFU) > 120U) blue_px++;
        }
        T_ASSERT(blue_px > 50ULL, "uniohos_scene t=900ms (0.80x C2) renders sapphire capillary liquid field");

        /* t=2225ms: verify pure-white "UniOHOS" (y~1938) & "Recovery" (y~2021) wordmarks rendered */
        rec_intro_render_frame(anim_fb, drm.shadow_fb, 2225U);
        uint64_t uni_white = 0ULL, rec_white = 0ULL;
        for (int32_t y = 1895; y <= 1985; ++y) {
            for (int32_t x = 440; x <= 1000; ++x) {
                uint32_t c = anim_fb[(size_t)y * XRING_FB_WIDTH + (size_t)x];
                if (((c >> 16) & 0xFFU) > 200U && ((c >> 8) & 0xFFU) > 200U && (c & 0xFFU) > 200U) uni_white++;
            }
        }
        for (int32_t y = 1990; y <= 2065; ++y) {
            for (int32_t x = 500; x <= 940; ++x) {
                uint32_t c = anim_fb[(size_t)y * XRING_FB_WIDTH + (size_t)x];
                if (((c >> 16) & 0xFFU) > 180U && ((c >> 8) & 0xFFU) > 180U && (c & 0xFFU) > 180U) rec_white++;
            }
        }
        T_ASSERT(uni_white > 1200ULL && rec_white > 600ULL,
                 "t=2225ms renders crisp pure-white UniOHOS and Recovery SDF wordmarks");

        /* t=2850ms: exact boundary (u_t=2.28 / 0.80) MUST be pure #000000 (zero ghosting!) */
        rec_intro_render_frame(anim_fb, drm.shadow_fb, 2850U);
        uint64_t mid_nonblack = 0ULL;
        for (size_t i = 0; i < (size_t)XRING_FB_WIDTH * XRING_FB_HEIGHT; i += 32U) {
            if ((anim_fb[i] & 0x00FFFFFFU) != 0U) mid_nonblack++;
        }
        T_ASSERT(mid_nonblack == 0ULL,
                 "t=2850ms zero-ghosting gate: emblem fully dissolved to #000000 before Home UI fades in");

        /* Multi-threaded worker pool parity + dirty-band tracking (Normal / ASan / TSan) */
        uint32_t *anim_mt = (uint32_t *)calloc(XRING_FB_WIDTH * XRING_FB_HEIGHT, sizeof(uint32_t));
        rec_intro_pool_t *pool = rec_intro_pool_create(4U);
        T_ASSERT(anim_mt != NULL && pool != NULL, "create 4-thread intro worker pool");
        if (anim_mt && pool) {
            int32_t py0 = 0, py1 = (int32_t)XRING_FB_HEIGHT - 1;
            int32_t dy0 = 0, dy1 = -1;
            rec_intro_render_frame(anim_fb, drm.shadow_fb, 900U);
            rec_intro_render_frame_mt(pool, anim_mt, drm.shadow_fb, 900U, py0, py1, &dy0, &dy1);
            T_ASSERT(dy0 > 800 && dy1 < 2400 &&
                     memcmp(anim_fb, anim_mt, XRING_FB_SIZE_BYTES) == 0,
                     "MT t=900ms produces bit-identical frame and tight dirty band");
            py0 = dy0; py1 = dy1;
            rec_intro_render_frame(anim_fb, drm.shadow_fb, 2225U);
            rec_intro_render_frame_mt(pool, anim_mt, drm.shadow_fb, 2225U, py0, py1, &dy0, &dy1);
            T_ASSERT(memcmp(anim_fb, anim_mt, XRING_FB_SIZE_BYTES) == 0,
                     "MT t=2225ms (emblem + wordmarks) bit-identical with incremental clear");
            py0 = dy0; py1 = dy1;
            rec_intro_render_frame(anim_fb, drm.shadow_fb, 2850U);
            rec_intro_render_frame_mt(pool, anim_mt, drm.shadow_fb, 2850U, py0, py1, &dy0, &dy1);
            T_ASSERT(memcmp(anim_fb, anim_mt, XRING_FB_SIZE_BYTES) == 0,
                     "MT t=2850ms cleanly clears previous band to pure #000000");
        }
        rec_intro_pool_destroy(pool);
        free(anim_mt);
        free(anim_fb);
    }

    rec_ui_set_theme(&ui, REC_THEME_HMOS_LIGHT);
    rec_ui_tick(&ui, 32U);
    xring_drm_compute_stats(&drm, REC_BG_HMOS_LIGHT_RGB24, &st_light);
    T_ASSERT(st_light.non_bg_pixels > 100000ULL && st_light.frame_crc32 != st_dark.frame_crc32,
             "Soft Light #F1F3F5 theme renders distinct floating cards");

    /* Verify 100% HDC Sideload renders full closed 360-degree ring */
    rec_ui_set_theme(&ui, REC_THEME_OLED_DARK);
    rec_ui_show_view(&ui, REC_VIEW_HDC_SIDELOAD);
    rec_ui_update_hdc_state(&ui, 2, 100U, "更新完成", "[done] 100%");
    rec_ui_tick(&ui, 32U);
    xring_drm_compute_stats(&drm, REC_BG_OLED_DARK_RGB24, &st_hdc100);
    T_ASSERT(st_hdc100.ready_green_pixels > 8000ULL && st_hdc100.accent_blue_pixels > 20000ULL,
             "HDC 100% renders full closed 360-degree green ring + primary action button");

    /* Step focus across all 11 Home items */
    rec_ui_show_view(&ui, REC_VIEW_HOME);
    for (int i = 0; i < REC_UI_HOME_ITEMS; ++i) {
        rec_ui_focus_step(&ui, +1);
    }
    T_ASSERT(ui.focused_home_idx == 0, "VolDown wraps cleanly across all 11 Home items");

    /* Verify Settings manual brightness slider drag immediately turns OFF auto_brightness */
    rec_ui_show_view(&ui, REC_VIEW_SETTINGS);
    rec_ui_tick(&ui, 16U);
    T_ASSERT(ui.auto_brightness == 1, "Settings starts with auto_brightness ON");
    /* Brightness slider is at (56+64 .. 56+1264, 828+344) => y = 1188, drag x = 600 -> 900 */
    rec_ui_set_pointer(&ui, 600, 1188, 1);
    rec_ui_tick(&ui, 24U);
    rec_ui_set_pointer(&ui, 920, 1188, 1);
    rec_ui_tick(&ui, 24U);
    rec_ui_set_pointer(&ui, 920, 1188, 0);
    rec_ui_tick(&ui, 24U);
    T_ASSERT(ui.auto_brightness == 0 && rec_ui_pop_action(&ui) == REC_ACT_APPLY_SETTINGS_HW,
             "dragging manual brightness slider turns OFF auto_brightness in real time");

    /* Verify Vibration slider drag updates 10 tick dots + queues HW pulse + honest no-ALS mode */
    rec_ui_set_pointer(&ui, 1200, 654, 1);
    rec_ui_tick(&ui, 24U);
    rec_ui_set_pointer(&ui, 1200, 654, 0);
    rec_ui_tick(&ui, 24U);
    T_ASSERT(ui.haptic_strength_pct >= 90U && ui.vib_test_pulse_pending == 1 &&
             rec_ui_pop_action(&ui) == REC_ACT_APPLY_SETTINGS_HW,
             "dragging vibration slider snaps to 90-100%, lights tick dots & queues live HW test pulse");

    rec_ui_set_als_available(&ui, 0);
    rec_ui_tick(&ui, 16U);
    T_ASSERT(ui.als_available == 0 && ui.auto_brightness == 0 && ui.sw_set_auto_bri == NULL,
             "honest no-ALS Recovery mode hides fake auto-brightness switch");
    T_ASSERT(rec_icons_get(&ui.icons, REC_ICON_NAV_BACK) != NULL &&
             rec_icons_get(&ui.icons, REC_ICON_NAV_HOME) != NULL,
             "16x SDF minimalist Back and Home bottom nav icons generated cleanly");

    /* Verify universal rec_ui_trigger_back across nested sheets & USB protocol pages */
    rec_ui_show_view(&ui, REC_VIEW_SLEEP_PICKER);
    rec_ui_trigger_back(&ui);
    T_ASSERT(ui.current_view == REC_VIEW_SETTINGS, "edge/nav back closes sleep picker back to Settings");
    rec_ui_trigger_back(&ui);
    T_ASSERT(ui.current_view == REC_VIEW_HOME, "edge/nav back returns from Settings to Home");
    rec_ui_show_view(&ui, REC_VIEW_HDC_SIDELOAD);
    rec_ui_trigger_back(&ui);
    T_ASSERT(ui.current_view == REC_VIEW_HOME && rec_ui_pop_action(&ui) == REC_ACT_STOP_SIDELOAD,
             "back from HDC Sideload restores ACM+HDC cleanly");

    /* Verify mandatory secondary confirmation for Power Off and Reboot actions */
    rec_ui_show_view(&ui, REC_VIEW_HOME);
    rec_ui_tick(&ui, 16U);
    /* Tap Home bottom-right Power Off capsule (740..1376, 2864..3020) -> MUST open confirm sheet, NOT execute! */
    rec_ui_set_pointer(&ui, 1050, 2940, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1050, 2940, 0); rec_ui_tick(&ui, 20U);
    T_ASSERT(ui.current_view == REC_VIEW_POWER_CONFIRM &&
             ui.pending_power_action == REC_ACT_POWER_OFF &&
             rec_ui_pop_action(&ui) == REC_ACT_NONE,
             "Power Off opens mandatory secondary confirmation instead of shutting down directly");
    /* Cancel via back returns cleanly to Home with zero power action dispatched */
    rec_ui_trigger_back(&ui);
    T_ASSERT(ui.current_view == REC_VIEW_HOME &&
             ui.pending_power_action == REC_ACT_NONE &&
             rec_ui_pop_action(&ui) == REC_ACT_NONE,
             "canceling Power Off confirmation returns safely without shutting down");
    /* Re-open Power Off confirmation and tap Confirm button (36+704+308=1048, 2240+560+84=2884) */
    rec_ui_set_pointer(&ui, 1050, 2940, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1050, 2940, 0); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1048, 2884, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1048, 2884, 0); rec_ui_tick(&ui, 20U);
    T_ASSERT(rec_ui_pop_action(&ui) == REC_ACT_POWER_OFF,
             "tapping Confirm in secondary sheet dispatches REC_ACT_POWER_OFF");

    /* Verify Home subtitle removes 120Hz and retains Active Slot, plus adjustable terminal keyboard height */
    T_ASSERT(strstr(rec_tr(REC_LANG_ZH, REC_STR_SLOT_RUN_ONLY_FMT), "Hz") == NULL &&
             strstr(rec_tr(REC_LANG_EN, REC_STR_SLOT_RUN_ONLY_FMT), "Hz") == NULL,
             "Home slot subtitle omits unnecessary 120Hz suffix");

    rec_ui_show_view(&ui, REC_VIEW_TERMINAL);
    rec_ui_tick(&ui, 16U);
    T_ASSERT(ui.term_kb_height_lvl == 1U, "terminal keyboard defaults to Standard normal-IME height");
    /* Tap `-` height adjuster (736+10+50=796, 178+9+34=221) -> Compact (0) */
    rec_ui_set_pointer(&ui, 796, 221, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 796, 221, 0); rec_ui_tick(&ui, 20U);
    T_ASSERT(ui.term_kb_height_lvl == 0U, "tapping '-' switches terminal keyboard to Compact height");
    /* Tap `+` twice (736+306+50=1092, 221) -> Standard (1) -> Tall (2) */
    rec_ui_set_pointer(&ui, 1092, 221, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1092, 221, 0); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1092, 221, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1092, 221, 0); rec_ui_tick(&ui, 20U);
    T_ASSERT(ui.term_kb_height_lvl == 2U, "tapping '+' switches terminal keyboard to Tall height");

    /* Verify Format Data built-in touch English QWERTY keyboard types 'y','e','s' */
    rec_wipe_yes_reset(&ui.wipe_sm);
    rec_ui_show_view(&ui, REC_VIEW_WIPE_YES);
    rec_ui_tick(&ui, 16U);
    /* Sheet y=1980, x=36; row 0 ('qwertyuiop'): y=1980+544=2524 (center 2580);
     * row 1 ('asdfghjkl'): y=1980+672=2652 (center 2708) */
    const int32_t yes_pts[3][2] = { { 779, 2580 }, { 392, 2580 }, { 327, 2708 } };
    for (int k = 0; k < 3; ++k) {
        rec_ui_set_pointer(&ui, yes_pts[k][0], yes_pts[k][1], 1);
        rec_ui_tick(&ui, 20U);
        rec_ui_set_pointer(&ui, yes_pts[k][0], yes_pts[k][1], 0);
        rec_ui_tick(&ui, 20U);
    }
    T_ASSERT(rec_wipe_yes_is_confirmed(&ui.wipe_sm) == 1,
             "Format Data built-in touch English keyboard types 'yes' and unlocks Format");

    rec_ui_destroy(&ui);

    /* Verify Dual-Scene Mandatory 6-Digit Password Gate (Cold Boot + Wake Unlock + Current-PIN Re-Verify) */
    char ui_pin_p[384];
    snprintf(ui_pin_p, sizeof(ui_pin_p), "%s/ui_pin_gate.hash", td);
    uint8_t ui_salt[16] = { 9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6 };
    (void)rec_pin_write_hash_file(ui_pin_p, "135790", ui_salt, 1500U);
    rec_pin_state_t gpin;
    T_ASSERT(rec_pin_load_state(ui_pin_p, &gpin) == 0 && gpin.configured == 1 && gpin.unlocked == 0,
             "load configured PIN for mandatory UI gate test");

    rec_ui_ctx_t gui;
    T_ASSERT(rec_ui_init(&gui, NULL, REC_THEME_OLED_DARK, &gpin, headless_present_cb, NULL, &drm) == 0,
             "init UI with configured locked PIN");
    T_ASSERT(gui.pin_gate_locked == 1 && gui.current_view == REC_VIEW_PIN_PAD,
             "Scene A (cold boot): configured PIN forces full-screen REC_VIEW_PIN_PAD");
    rec_ui_show_view(&gui, REC_VIEW_HOME);
    rec_ui_activate_focused(&gui);
    T_ASSERT(gui.current_view == REC_VIEW_PIN_PAD && gui.pin_gate_locked == 1,
             "mandatory PIN gate blocks view escape and physical Power key bypass");

    /* Tap '1','3','5','7','9','0' on mandatory PIN keypad (pad_y0=840, step_y=232, x=168+col*384, w=336, h=196) */
    const int32_t boot_digits[6][2] = {
        { 336, 938 },  /* '1': col 0, row 0 */
        { 1104, 938 }, /* '3': col 2, row 0 */
        { 720, 1170 }, /* '5': col 1, row 1 */
        { 336, 1402 }, /* '7': col 0, row 2 */
        { 1104, 1402 },/* '9': col 2, row 2 */
        { 720, 1634 }  /* '0': col 1, row 3 */
    };
    rec_ui_tick(&gui, 16U);
    for (int d = 0; d < 6; ++d) {
        rec_ui_set_pointer(&gui, boot_digits[d][0], boot_digits[d][1], 1);
        rec_ui_tick(&gui, 20U);
        rec_ui_set_pointer(&gui, boot_digits[d][0], boot_digits[d][1], 0);
        rec_ui_tick(&gui, 20U);
    }
    T_ASSERT(gui.pin_gate_locked == 0 && gui.current_view == REC_VIEW_HOME && gpin.unlocked == 1,
             "Scene A: entering valid 6-digit password unlocks mandatory gate to Home");

    /* Scene B (wake from idle blank + Slide-to-Unlock while on Settings): must re-lock and resume Settings */
    rec_ui_show_view(&gui, REC_VIEW_SETTINGS);
    rec_ui_enforce_pin_gate(&gui, gui.current_view);
    rec_ui_tick(&gui, 16U);
    T_ASSERT(gui.pin_gate_locked == 1 && gui.current_view == REC_VIEW_PIN_PAD && gpin.unlocked == 0,
             "Scene B (wake Slide-to-Unlock): re-locks session and forces REC_VIEW_PIN_PAD");
    for (int d = 0; d < 6; ++d) {
        rec_ui_set_pointer(&gui, boot_digits[d][0], boot_digits[d][1], 1);
        rec_ui_tick(&gui, 20U);
        rec_ui_set_pointer(&gui, boot_digits[d][0], boot_digits[d][1], 0);
        rec_ui_tick(&gui, 20U);
    }
    T_ASSERT(gui.pin_gate_locked == 0 && gui.current_view == REC_VIEW_SETTINGS && gpin.unlocked == 1,
             "Scene B: verifying 6-digit password after wake resumes previous view");

    /* Scene C (Advanced -> Disable PIN requires verifying current 6-digit PIN first) */
    rec_ui_show_view(&gui, REC_VIEW_ADVANCED);
    rec_ui_tick(&gui, 16U);
    /* Tap Recovery PIN card on Advanced (x=600, y=720) -> enters REC_PIN_MODE_VERIFY_FOR_CHANGE */
    rec_ui_set_pointer(&gui, 600, 720, 1);
    rec_ui_tick(&gui, 20U);
    rec_ui_set_pointer(&gui, 600, 720, 0);
    rec_ui_tick(&gui, 20U);
    T_ASSERT(gui.current_view == REC_VIEW_PIN_PAD && gui.pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CHANGE,
             "Advanced -> Recovery PIN requires current password before changing");

    /* Tap bottom-right 'Disable PIN' pill (x=1050, y=2940) -> enters REC_PIN_MODE_VERIFY_FOR_CLEAR (does NOT clear yet!) */
    rec_ui_set_pointer(&gui, 1050, 2940, 1);
    rec_ui_tick(&gui, 20U);
    rec_ui_set_pointer(&gui, 1050, 2940, 0);
    rec_ui_tick(&gui, 20U);
    T_ASSERT(gui.pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CLEAR && rec_ui_pop_action(&gui) == REC_ACT_NONE,
             "tapping Disable PIN demands current 6-digit password before clearing");

    /* Enter current 6-digit PIN on management keypad (pad_y0=620, step_y=224) */
    const int32_t mgmt_digits[6][2] = {
        { 336, 718 },  /* '1' */
        { 1104, 718 }, /* '3' */
        { 720, 942 },  /* '5' */
        { 336, 1166 }, /* '7' */
        { 1104, 1166 },/* '9' */
        { 720, 1390 }  /* '0' */
    };
    for (int d = 0; d < 6; ++d) {
        rec_ui_set_pointer(&gui, mgmt_digits[d][0], mgmt_digits[d][1], 1);
        rec_ui_tick(&gui, 20U);
        rec_ui_set_pointer(&gui, mgmt_digits[d][0], mgmt_digits[d][1], 0);
        rec_ui_tick(&gui, 20U);
    }
    T_ASSERT(gui.pin_clear_verified == 1 && rec_ui_pop_action(&gui) == REC_ACT_PIN_CLEAR_EXISTING,
             "verifying current 6-digit password authorizes REC_ACT_PIN_CLEAR_EXISTING");

    rec_ui_destroy(&gui);
    xring_drm_destroy(&drm);
}

/* T12: Built-in reboot/poweroff multi-call CLI (BCAB intact), Multi-part Sparse super
 *      with dm-linear teardown/re-sync, and transient MS_RDONLY boot PIN probe + umount2(0) */
typedef struct {
    uint32_t teardown_calls;
    uint32_t map_calls;
    char last_teardown[64];
    char mapped_names[8][64];
    uint64_t mapped_sizes[8];
} super_dm_seq_t;

static void test_super_teardown_cb(const char *part_name, void *ctx) {
    super_dm_seq_t *seq = (super_dm_seq_t *)ctx;
    seq->teardown_calls++;
    snprintf(seq->last_teardown, sizeof(seq->last_teardown), "%s", part_name);
}

static int test_super_map_cb(const char *part_name, uint64_t start_byte,
                             uint64_t size_bytes, void *ctx) {
    (void)start_byte;
    super_dm_seq_t *seq = (super_dm_seq_t *)ctx;
    if (seq->map_calls < 8U) {
        snprintf(seq->mapped_names[seq->map_calls], 64U, "%s", part_name);
        seq->mapped_sizes[seq->map_calls] = size_bytes;
    }
    seq->map_calls++;
    return 0;
}

static size_t build_sparse_window_v1(const uint8_t *full_img, uint32_t total_blks,
                                     uint32_t raw_start_blk, uint32_t raw_blk_cnt,
                                     uint8_t *out_sparse, size_t out_cap) {
    const uint32_t blk_sz = 4096U;
    uint32_t num_chunks = 0U;
    uint32_t pre_dc = raw_start_blk;
    uint32_t post_dc = total_blks - (raw_start_blk + raw_blk_cnt);
    if (pre_dc > 0U) num_chunks++;
    if (raw_blk_cnt > 0U) num_chunks++;
    if (post_dc > 0U) num_chunks++;
    num_chunks++; /* trailing CRC32 chunk */

    size_t needed = 28U + (size_t)num_chunks * 12U + (size_t)raw_blk_cnt * blk_sz + 4U;
    if (needed > out_cap) return 0U;

    uint8_t zero_blk[4096];
    memset(zero_blk, 0, sizeof(zero_blk));

    uint32_t crc = 0U;
    for (uint32_t b = 0; b < pre_dc; ++b) {
        crc = rec_crc32_update(crc, zero_blk, blk_sz);
    }
    if (raw_blk_cnt > 0U) {
        crc = rec_crc32_update(crc, full_img + (size_t)raw_start_blk * blk_sz,
                               (size_t)raw_blk_cnt * blk_sz);
    }
    for (uint32_t b = 0; b < post_dc; ++b) {
        crc = rec_crc32_update(crc, zero_blk, blk_sz);
    }

    memset(out_sparse, 0, 28U);
    put_le32_t(out_sparse + 0,  FB_SPARSE_HEADER_MAGIC);
    put_le16_t(out_sparse + 4,  1U);
    put_le16_t(out_sparse + 6,  0U);
    put_le16_t(out_sparse + 8,  28U);
    put_le16_t(out_sparse + 10, 12U);
    put_le32_t(out_sparse + 12, blk_sz);
    put_le32_t(out_sparse + 16, total_blks);
    put_le32_t(out_sparse + 20, num_chunks);
    put_le32_t(out_sparse + 24, crc);

    size_t pos = 28U;
    if (pre_dc > 0U) {
        put_le16_t(out_sparse + pos + 0, FB_CHUNK_TYPE_DONT_CARE);
        put_le32_t(out_sparse + pos + 4, pre_dc);
        put_le32_t(out_sparse + pos + 8, 12U);
        pos += 12U;
    }
    if (raw_blk_cnt > 0U) {
        size_t pay = (size_t)raw_blk_cnt * blk_sz;
        put_le16_t(out_sparse + pos + 0, FB_CHUNK_TYPE_RAW);
        put_le32_t(out_sparse + pos + 4, raw_blk_cnt);
        put_le32_t(out_sparse + pos + 8, (uint32_t)(12U + pay));
        memcpy(out_sparse + pos + 12U, full_img + (size_t)raw_start_blk * blk_sz, pay);
        pos += 12U + pay;
    }
    if (post_dc > 0U) {
        put_le16_t(out_sparse + pos + 0, FB_CHUNK_TYPE_DONT_CARE);
        put_le32_t(out_sparse + pos + 4, post_dc);
        put_le32_t(out_sparse + pos + 8, 12U);
        pos += 12U;
    }
    put_le16_t(out_sparse + pos + 0, FB_CHUNK_TYPE_CRC32);
    put_le32_t(out_sparse + pos + 4, 0U);
    put_le32_t(out_sparse + pos + 8, 16U);
    put_le32_t(out_sparse + pos + 12U, crc);
    pos += 16U;
    return pos;
}

typedef struct {
    char backing_vendor_dir[384];
    int currently_mounted;
    uint32_t ro_mount_calls;
    uint32_t rw_mount_violations;
    uint32_t umount_zero_calls;
} ro_probe_mock_t;

static int mock_userdata_ro_mount(const char *src, const char *target,
                                  const char *fstype, unsigned long flags,
                                  const void *data, void *user_ctx) {
    (void)src;
    (void)data;
    ro_probe_mock_t *m = (ro_probe_mock_t *)user_ctx;
    if (!fstype || strcmp(fstype, "f2fs") != 0) return -1;
    const unsigned long req = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOATIME;
    if ((flags & req) != req) {
        m->rw_mount_violations++;
        return -1;
    }
    m->ro_mount_calls++;
    m->currently_mounted = 1;

    char vdir[448], ddir[448];
    snprintf(vdir, sizeof(vdir), "%s/vendor", target);
    snprintf(ddir, sizeof(ddir), "%s/vendor/dijun", target);
    (void)mkdir(vdir, 0755);
    (void)mkdir(ddir, 0755);

    static const char *const kFiles[] = {
        "recovery_pin.hash", "sensor_als_prox.state", "selinux_phase.conf"
    };
    for (size_t i = 0; i < sizeof(kFiles) / sizeof(kFiles[0]); ++i) {
        char sp[512], dp[512];
        snprintf(sp, sizeof(sp), "%s/%s", m->backing_vendor_dir, kFiles[i]);
        snprintf(dp, sizeof(dp), "%s/%s", ddir, kFiles[i]);
        int sfd = open(sp, O_RDONLY | O_CLOEXEC);
        if (sfd >= 0) {
            uint8_t buf[512];
            ssize_t r = read(sfd, buf, sizeof(buf));
            close(sfd);
            if (r > 0) write_file_bin(dp, buf, (size_t)r);
        }
    }
    return 0;
}

static int mock_userdata_ro_umount2(const char *target, int flags, void *user_ctx) {
    ro_probe_mock_t *m = (ro_probe_mock_t *)user_ctx;
    if (flags == 0) {
        m->umount_zero_calls++;
    }
    char ddir[448], vdir[448], fp[512];
    snprintf(ddir, sizeof(ddir), "%s/vendor/dijun", target);
    snprintf(vdir, sizeof(vdir), "%s/vendor", target);
    static const char *const kFiles[] = {
        "recovery_pin.hash", "sensor_als_prox.state", "selinux_phase.conf"
    };
    for (size_t i = 0; i < sizeof(kFiles) / sizeof(kFiles[0]); ++i) {
        snprintf(fp, sizeof(fp), "%s/%s", ddir, kFiles[i]);
        (void)unlink(fp);
    }
    (void)rmdir(ddir);
    (void)rmdir(vdir);
    m->currently_mounted = 0;
    return 0;
}

static void read_small_text(const char *path, char *out, size_t cap) {
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t r = read(fd, out, cap - 1U);
    close(fd);
    if (r > 0) out[r] = '\0';
}

static void test_t12_multicall_power_multisparse_and_ro_probe(const char *td) {
    /* === 1. Built-in /bin/reboot & /bin/poweroff multi-call + 0x0800 BCAB intact === */
    char pwr_root[384], p[512], misc_p[512], bri_p[512], udc_p[512], st_p[512];
    snprintf(pwr_root, sizeof(pwr_root), "%s/t12_pwr", td);
    const char *dirs[] = {
        "", "/dev", "/dev/block", "/dev/block/by-name",
        "/sys", "/sys/class", "/sys/class/backlight", "/sys/class/backlight/panel0-backlight",
        "/config", "/config/usb_gadget", "/config/usb_gadget/g1", "/bin"
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        snprintf(p, sizeof(p), "%s%s", pwr_root, dirs[i]);
        (void)mkdir(p, 0755);
    }
    snprintf(misc_p, sizeof(misc_p), "%s/dev/block/by-name/misc", pwr_root);
    snprintf(bri_p,  sizeof(bri_p),  "%s/sys/class/backlight/panel0-backlight/brightness", pwr_root);
    snprintf(udc_p,  sizeof(udc_p),  "%s/config/usb_gadget/g1/UDC", pwr_root);
    snprintf(st_p,   sizeof(st_p),   "%s/dry_run_power.state", pwr_root);

    uint8_t misc_seed[8192];
    uint8_t expected_bcab[2048];
    memset(misc_seed, 0, sizeof(misc_seed));
    for (size_t i = 0; i < sizeof(expected_bcab); ++i) {
        expected_bcab[i] = (uint8_t)((i * 37U + 0x5AU) & 0xFFU);
    }
    memcpy(expected_bcab, "BCAB_SLOT_B_GUARD", 17U);
    memcpy(misc_seed + REC_BCAB_OFFSET, expected_bcab, sizeof(expected_bcab));

    struct {
        const char *a0;
        const char *a1;
        const char *a2;
        xring_pwr_cmd_t expect_cmd;
        uint32_t expect_djbc_mode;
        const char *expect_kcall;
    } kCases[] = {
        { "/bin/reboot",            NULL,         NULL,         XRING_PWR_CMD_REBOOT_SYSTEM,     DJBC_MODE_NORMAL,    "xring_reboot_system" },
        { "reboot",                 "-f",         NULL,         XRING_PWR_CMD_REBOOT_SYSTEM,     DJBC_MODE_NORMAL,    "xring_reboot_system" },
        { "/bin/reboot",            "system",     NULL,         XRING_PWR_CMD_REBOOT_SYSTEM,     DJBC_MODE_NORMAL,    "xring_reboot_system" },
        { "/bin/reboot",            "bootloader", NULL,         XRING_PWR_CMD_REBOOT_BOOTLOADER, DJBC_MODE_NORMAL,    "xring_reboot_bootloader" },
        { "reboot",                 "-f",         "bootloader", XRING_PWR_CMD_REBOOT_BOOTLOADER, DJBC_MODE_NORMAL,    "xring_reboot_bootloader" },
        { "/bin/reboot",            "recovery",   NULL,         XRING_PWR_CMD_REBOOT_RECOVERY,   DJBC_MODE_RECOVERY,  "xring_reboot_system" },
        { "/bin/reboot",            "fastboot",   NULL,         XRING_PWR_CMD_REBOOT_FASTBOOTD,  DJBC_MODE_FASTBOOTD, "xring_reboot_system" },
        { "/bin/reboot",            "fastbootd",  NULL,         XRING_PWR_CMD_REBOOT_FASTBOOTD,  DJBC_MODE_FASTBOOTD, "xring_reboot_system" },
        { "/bin/poweroff",          NULL,         NULL,         XRING_PWR_CMD_POWEROFF,          DJBC_MODE_NORMAL,    "xring_power_off" },
        { "poweroff",               "-f",         NULL,         XRING_PWR_CMD_POWEROFF,          DJBC_MODE_NORMAL,    "xring_power_off" },
        { "/sbin/dijun-recovery",   "--reboot",            NULL, XRING_PWR_CMD_REBOOT_SYSTEM,     DJBC_MODE_NORMAL,    "xring_reboot_system" },
        { "/sbin/dijun-recovery",   "--reboot-bootloader", NULL, XRING_PWR_CMD_REBOOT_BOOTLOADER, DJBC_MODE_NORMAL,    "xring_reboot_bootloader" },
        { "/sbin/dijun-recovery",   "--reboot-recovery",   NULL, XRING_PWR_CMD_REBOOT_RECOVERY,   DJBC_MODE_RECOVERY,  "xring_reboot_system" },
        { "/sbin/dijun-recovery",   "--reboot-fastbootd",  NULL, XRING_PWR_CMD_REBOOT_FASTBOOTD,  DJBC_MODE_FASTBOOTD, "xring_reboot_system" },
        { "/sbin/dijun-recovery",   "--poweroff",          NULL, XRING_PWR_CMD_POWEROFF,          DJBC_MODE_NORMAL,    "xring_power_off" }
    };

    char wmt_p[512];
    snprintf(wmt_p, sizeof(wmt_p), "%s/dev/wmtWifi", pwr_root);

    for (size_t c = 0; c < sizeof(kCases) / sizeof(kCases[0]); ++c) {
        /* Pre-dirty BCB, backlight, UDC, and active wmtWifi before each run */
        memset(misc_seed, 0, sizeof(misc_seed));
        memcpy(misc_seed, "STALE_BCB_CMD", 14U);
        memcpy(misc_seed + REC_BCAB_OFFSET, expected_bcab, sizeof(expected_bcab));
        write_file_bin(misc_p, misc_seed, sizeof(misc_seed));
        write_file_str(bri_p, "4096\n", 0644);
        write_file_str(udc_p, "e1ac0000.dwc3\n", 0644);
        write_file_str(wmt_p, "1", 0644);

        char *av[8];
        int ac = 0;
        av[ac++] = (char *)(uintptr_t)kCases[c].a0;
        if (kCases[c].a1) av[ac++] = (char *)(uintptr_t)kCases[c].a1;
        if (kCases[c].a2) av[ac++] = (char *)(uintptr_t)kCases[c].a2;
        av[ac++] = (char *)"--dry-run-root";
        av[ac++] = pwr_root;
        av[ac] = NULL;

        xring_pwr_cmd_t parsed_cmd = XRING_PWR_CMD_NONE;
        const char *dry_out = NULL;
        T_ASSERT(xring_parse_multicall_power_args(ac, av, &parsed_cmd, &dry_out) == 0 &&
                 parsed_cmd == kCases[c].expect_cmd &&
                 dry_out != NULL && strcmp(dry_out, pwr_root) == 0,
                 "parse multicall reboot/poweroff variant");
        T_ASSERT(xring_execute_multicall_power(parsed_cmd, dry_out) == 0,
                 "execute dry-run multicall power transition");

        rec_bcb_msg_t bcb_after;
        T_ASSERT(rec_bcb_read(misc_p, &bcb_after) == 0 &&
                 bcb_after.command[0] == '\0' && bcb_after.recovery[0] == '\0',
                 "misc 0x0000 BCB cleanly cleared (no cold-hang boot-recovery)");

        if (kCases[c].expect_djbc_mode != DJBC_MODE_NORMAL) {
            djbc_block_t djbc_after;
            memset(&djbc_after, 0, sizeof(djbc_after));
            T_ASSERT(djbc_peek_oneshot(misc_p, &djbc_after) == 1 &&
                     djbc_after.target_mode == kCases[c].expect_djbc_mode,
                     "misc 0x1000 one-shot DJBC armed for recovery/fastbootd reboot");
        }

        int mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
        uint8_t got_bcab[2048];
        memset(got_bcab, 0, sizeof(got_bcab));
        if (mfd >= 0) {
            ssize_t rr = pread(mfd, got_bcab, sizeof(got_bcab), (off_t)REC_BCAB_OFFSET);
            (void)rr;
            close(mfd);
        }
        T_ASSERT(memcmp(got_bcab, expected_bcab, sizeof(expected_bcab)) == 0,
                 "0x0800 BCAB slot block 100% untouched across reboot/poweroff");

        char bri_txt[32], udc_txt[32], wmt_txt[32], st_txt[256];
        read_small_text(bri_p, bri_txt, sizeof(bri_txt));
        read_small_text(udc_p, udc_txt, sizeof(udc_txt));
        read_small_text(wmt_p, wmt_txt, sizeof(wmt_txt));
        read_small_text(st_p,  st_txt,  sizeof(st_txt));
        T_ASSERT(strcmp(bri_txt, "0\n") == 0 && strcmp(udc_txt, "\n") == 0 &&
                 strcmp(wmt_txt, "0") == 0 &&
                 strstr(st_txt, "wifi_teardown=1") != NULL &&
                 strstr(st_txt, kCases[c].expect_kcall) != NULL,
                 "MT6639 wmtWifi torn down, BRI=0 written, UDC unbound, and exact kernel call selected");
    }

    /* Reject malformed reboot target */
    {
        char *bad_av[] = { (char *)"reboot", (char *)"invalid_mode", NULL };
        xring_pwr_cmd_t bad_cmd = XRING_PWR_CMD_NONE;
        T_ASSERT(xring_parse_multicall_power_args(2, bad_av, &bad_cmd, NULL) < 0,
                 "reboot rejects unknown target argument");
    }

    /* Optional real process-level symlink execv check if DIJUN_RECOVERY_HOST_BIN is provided */
    const char *host_rec_bin = getenv("DIJUN_RECOVERY_HOST_BIN");
    if (host_rec_bin && access(host_rec_bin, X_OK) == 0) {
        char ln_reb[512], ln_poff[512];
        snprintf(ln_reb,  sizeof(ln_reb),  "%s/bin/reboot", pwr_root);
        snprintf(ln_poff, sizeof(ln_poff), "%s/bin/poweroff", pwr_root);
        (void)unlink(ln_reb);
        (void)unlink(ln_poff);
        T_ASSERT(symlink(host_rec_bin, ln_reb) == 0 && symlink(host_rec_bin, ln_poff) == 0,
                 "create /bin/reboot and /bin/poweroff symlinks to dijun-recovery");

        memset(misc_seed, 0, sizeof(misc_seed));
        memcpy(misc_seed + REC_BCAB_OFFSET, expected_bcab, sizeof(expected_bcab));
        write_file_bin(misc_p, misc_seed, sizeof(misc_seed));
        write_file_str(bri_p, "2048\n", 0644);
        write_file_str(udc_p, "e1ac0000.dwc3\n", 0644);
        write_file_str(wmt_p, "1", 0644);
        pid_t pid = fork();
        if (pid == 0) {
            char * const eav[] = { ln_reb, (char *)"fastboot", (char *)"--dry-run-root", pwr_root, NULL };
            execv(ln_reb, eav);
            _exit(127);
        }
        int wst = 0;
        T_ASSERT(pid > 0 && waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
                 "non-PID1 /bin/reboot fastboot symlink execv exits 0 before PID1 gate");
        rec_bcb_msg_t bcb_fb;
        djbc_block_t djbc_fb;
        memset(&djbc_fb, 0, sizeof(djbc_fb));
        T_ASSERT(rec_bcb_read(misc_p, &bcb_fb) == 0 && bcb_fb.command[0] == '\0' &&
                 djbc_peek_oneshot(misc_p, &djbc_fb) == 1 &&
                 djbc_fb.target_mode == DJBC_MODE_FASTBOOTD,
                 "execv /bin/reboot fastboot arms one-shot DJBC_MODE_FASTBOOTD with clean BCB");
    }

    /* === 2. Multi-part Sparse super (RAW + DONT_CARE across 3 parts) + dm teardown/resync === */
    char sp_dir[384], byn_dir[448], map_dir[448], tgt_super[512], ref_super[512], err[128];
    snprintf(sp_dir,    sizeof(sp_dir),    "%s/t12_super", td);
    snprintf(byn_dir,   sizeof(byn_dir),   "%s/byname", sp_dir);
    snprintf(map_dir,   sizeof(map_dir),   "%s/mapper", sp_dir);
    snprintf(tgt_super, sizeof(tgt_super), "%s/super", byn_dir);
    snprintf(ref_super, sizeof(ref_super), "%s/expected_super.img", sp_dir);
    (void)mkdir(sp_dir, 0755);
    (void)mkdir(byn_dir, 0755);
    (void)mkdir(map_dir, 0755);

    const uint32_t super_blks = 1024U; /* 4 MiB = 1024 * 4096B */
    const uint64_t super_sz   = (uint64_t)super_blks * 4096ULL;

    /* Seed old super with stale `legacy_b` + `system_a` sentinel symlink in mapper_dir */
    T_ASSERT(rec_lp_init_empty_super_file(tgt_super, super_sz, 65536U, 2U) == 0, "init old super");
    rec_lp_metadata_t old_meta;
    (void)rec_lp_parse_super(tgt_super, 1U, &old_meta, err, sizeof(err));
    (void)rec_lp_create_partition(&old_meta, "legacy_b", 256U * 1024U, err, sizeof(err));
    (void)rec_lp_write_super_slot(tgt_super, 1U, &old_meta, err, sizeof(err));

    char stale_b_ln[512], slot_a_ln[512];
    snprintf(stale_b_ln, sizeof(stale_b_ln), "%s/legacy_b", map_dir);
    snprintf(slot_a_ln,  sizeof(slot_a_ln),  "%s/system_a", map_dir);
    (void)symlink("/dev/null", stale_b_ln);
    (void)symlink("/dev/null", slot_a_ln);

    /* Build reference 4 MiB super image with `system_b` (1 MiB) + `vendor_b` (512 KiB) & payload */
    T_ASSERT(rec_lp_init_empty_super_file(ref_super, super_sz, 65536U, 2U) == 0, "init reference super");
    rec_lp_metadata_t ref_meta;
    (void)rec_lp_parse_super(ref_super, 1U, &ref_meta, err, sizeof(err));
    T_ASSERT(rec_lp_create_partition(&ref_meta, "system_b", 1024U * 1024U, err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&ref_meta, "vendor_b", 512U * 1024U, err, sizeof(err)) == 0 &&
             rec_lp_write_super_slot(ref_super, 1U, &ref_meta, err, sizeof(err)) == 0,
             "populate reference super partitions");

    uint8_t *exp_buf = (uint8_t *)malloc((size_t)super_sz);
    uint8_t *got_buf = (uint8_t *)malloc((size_t)super_sz);
    uint8_t *sp_buf  = (uint8_t *)malloc((size_t)super_sz + 4096U);
    T_ASSERT(exp_buf != NULL && got_buf != NULL && sp_buf != NULL, "alloc multi-sparse buffers");

    if (exp_buf && got_buf && sp_buf) {
        int rfd = open(ref_super, O_RDWR | O_CLOEXEC);
        T_ASSERT(rfd >= 0 && pread(rfd, exp_buf, (size_t)super_sz, 0) == (ssize_t)super_sz,
                 "read reference super header");
        /* Fill extents [256..960) with deterministic non-zero pattern; leave [960..1024) zero */
        for (size_t off = 256U * 4096U; off < 960U * 4096U; ++off) {
            exp_buf[off] = (uint8_t)(((off >> 12) * 131U + (off & 0xFFU) + 17U) & 0xFFU);
        }
        if (rfd >= 0) close(rfd);

        /* Pre-contaminate target super tail lightly at [256..960) while keeping [960..1024) zero */
        int tfd = open(tgt_super, O_RDWR | O_CLOEXEC);
        if (tfd >= 0) {
            uint8_t junk[4096];
            memset(junk, 0xEE, sizeof(junk));
            for (uint32_t b = 256U; b < 960U; ++b) {
                ssize_t wr = pwrite(tfd, junk, sizeof(junk), (off_t)b * 4096);
                (void)wr;
            }
            close(tfd);
        }

        rec_fastbootd_ctx_t fb;
        T_ASSERT(rec_fastbootd_init(&fb, 16U * 1024U * 1024U, byn_dir, map_dir, tgt_super) == 0,
                 "init fastbootd with seeded old super");
        super_dm_seq_t dm_seq;
        memset(&dm_seq, 0, sizeof(dm_seq));
        fb.dm_teardown_hook = test_super_teardown_cb;
        fb.dm_test_hook = test_super_map_cb;
        fb.dm_test_ctx = &dm_seq;
        fb.battery_valid = 1;
        fb.battery_pct = 88;

        const uint32_t kSlices[3][2] = {
            { 0U,   256U }, /* Part 1/3: RAW [0..256), DONT_CARE [256..1024) */
            { 256U, 384U }, /* Part 2/3: DONT_CARE [0..256), RAW [256..640), DONT_CARE [640..1024) */
            { 640U, 320U }  /* Part 3/3: DONT_CARE [0..640), RAW [640..960), DONT_CARE [960..1024) */
        };

        for (int s = 0; s < 3; ++s) {
            dm_seq.map_calls = 0U;
            size_t slen = build_sparse_window_v1(exp_buf, super_blks,
                                                 kSlices[s][0], kSlices[s][1],
                                                 sp_buf, (size_t)super_sz + 4096U);
            T_ASSERT(slen > 28U, "encode multi-part sparse super slice");

            char dl_cmd[32], resp[FB_RESP_CAP];
            snprintf(dl_cmd, sizeof(dl_cmd), "download:%08zx", slen);
            (void)rec_fastbootd_handle_cmd(&fb, dl_cmd, resp);
            (void)rec_fastbootd_feed_download(&fb, sp_buf, slen, resp);
            T_ASSERT(strcmp(resp, "OKAY") == 0, "feed sparse super slice");

            (void)rec_fastbootd_handle_cmd(&fb, "flash:super", resp);
            T_ASSERT(strcmp(resp, "OKAY") == 0, "flash:super sparse slice OKAY");
        }

        struct stat st_ln;
        T_ASSERT(lstat(stale_b_ln, &st_ln) != 0 && lstat(slot_a_ln, &st_ln) == 0,
                 "stale legacy_b mapper torn down while *_a sentinel preserved");
        T_ASSERT(fb.super_dm_teardowns == 3U && dm_seq.teardown_calls >= 3U &&
                 fb.has_lp_meta == 1 && dm_seq.map_calls == 2U &&
                 strcmp(dm_seq.mapped_names[0], "system_b") == 0 &&
                 dm_seq.mapped_sizes[0] == 1024ULL * 1024ULL &&
                 strcmp(dm_seq.mapped_names[1], "vendor_b") == 0 &&
                 dm_seq.mapped_sizes[1] == 512ULL * 1024ULL,
                 "dm-linear torn down before flash:super and re-synced to new system_b + vendor_b");

        int gfd = open(tgt_super, O_RDONLY | O_CLOEXEC);
        ssize_t gr = (gfd >= 0) ? pread(gfd, got_buf, (size_t)super_sz, 0) : -1;
        if (gfd >= 0) close(gfd);
        T_ASSERT(gr == (ssize_t)super_sz && memcmp(got_buf, exp_buf, (size_t)super_sz) == 0,
                 "3-part multi-sparse super image matches expected raw image byte-for-byte");

        rec_fastbootd_free(&fb);
    }
    free(sp_buf);
    free(got_buf);
    free(exp_buf);

    /* === 3. Cold-boot transient MS_RDONLY PIN/ALS probe + immediate umount2(/data, 0) === */
    char ro_dir[384], blk_stub[448], mnt_d[448], cache_d[448], pin_src[512], als_src[512], sel_src[512];
    snprintf(ro_dir,   sizeof(ro_dir),   "%s/t12_ro_probe", td);
    snprintf(blk_stub, sizeof(blk_stub), "%s/userdata_blk", ro_dir);
    snprintf(mnt_d,    sizeof(mnt_d),    "%s/data_mnt", ro_dir);
    snprintf(cache_d,  sizeof(cache_d),  "%s/cfg_cache", ro_dir);
    (void)mkdir(ro_dir, 0755);
    write_file_str(blk_stub, "MOCK_F2FS_BLK", 0644);

    ro_probe_mock_t pm;
    memset(&pm, 0, sizeof(pm));
    snprintf(pm.backing_vendor_dir, sizeof(pm.backing_vendor_dir), "%s/backing_dijun", ro_dir);
    (void)mkdir(pm.backing_vendor_dir, 0755);

    snprintf(pin_src, sizeof(pin_src), "%s/recovery_pin.hash", pm.backing_vendor_dir);
    snprintf(als_src, sizeof(als_src), "%s/sensor_als_prox.state", pm.backing_vendor_dir);
    snprintf(sel_src, sizeof(sel_src), "%s/selinux_phase.conf", pm.backing_vendor_dir);

    uint8_t salt[REC_PIN_SALT_BYTES];
    for (size_t i = 0; i < sizeof(salt); ++i) salt[i] = (uint8_t)(0x31U + i);
    T_ASSERT(rec_pin_write_hash_file(pin_src, "619428", salt, REC_PIN_MIN_ITERS) == 0,
             "seed 6-digit PIN hash in backing userdata");
    write_file_str(als_src, "ambient_lux=420.0\n", 0644);
    write_file_str(sel_src, "phase=1\nmode=permissive\nfull_audit=1\n", 0644);

    int probed_ok = 0;
    T_ASSERT(xring_probe_userdata_configs_ro(blk_stub, mnt_d, cache_d,
                                             mock_userdata_ro_mount,
                                             mock_userdata_ro_umount2,
                                             &pm, &probed_ok) == 0 &&
             probed_ok == 1,
             "transient RO userdata boot config probe succeeds");
    T_ASSERT(pm.ro_mount_calls == 1U && pm.rw_mount_violations == 0U &&
             pm.umount_zero_calls == 1U && pm.currently_mounted == 0,
             "userdata mounted strictly MS_RDONLY and immediately unmounted via umount2(0)");

    char unmounted_check[512], cached_pin_p[512];
    snprintf(unmounted_check, sizeof(unmounted_check), "%s/vendor/dijun/recovery_pin.hash", mnt_d);
    snprintf(cached_pin_p,    sizeof(cached_pin_p),    "%s/recovery_pin.hash", cache_d);
    T_ASSERT(access(unmounted_check, F_OK) != 0 && access(cached_pin_p, R_OK) == 0,
             "/data mountpoint is empty/unmounted while tmpfs PIN cache is ready");

    rec_pin_state_t boot_pin;
    T_ASSERT(rec_pin_load_state(cached_pin_p, &boot_pin) == 0 &&
             boot_pin.configured == 1 && boot_pin.unlocked == 0 &&
             rec_pin_verify_unlock(&boot_pin, "000000") == 0 &&
             rec_pin_verify_unlock(&boot_pin, "619428") == 1,
             "boot PIN loaded from RO-probed cache enforces and verifies 6-digit PIN");
    T_ASSERT(rec_storage_get_selinux_mode(cache_d) == REC_SELINUX_PERMISSIVE,
             "SELinux rescue mode preserved in tmpfs cache while /data remains unmounted");
}

/* T09: 8-Thread TSan Concurrency Stress Test */
typedef struct {
    const char *super_path;
    const char *pin_hash_path;
    int thread_ok;
} tsan_worker_arg_t;

static void *tsan_worker_fn(void *vp) {
    tsan_worker_arg_t *arg = (tsan_worker_arg_t *)vp;
    int ok = 1;
    for (int iter = 0; iter < 16; ++iter) {
        rec_pin_state_t ps;
        if (rec_pin_load_state(arg->pin_hash_path, &ps) != 0) ok = 0;
        if (rec_pin_verify_unlock(&ps, "258036") != 1) ok = 0;

        djbc_block_t in_b, out_b;
        uint8_t raw[DJBC_BLOCK_SIZE];
        memset(&in_b, 0, sizeof(in_b));
        in_b.flags = DJBC_FLAG_ONESHOT;
        in_b.target_mode = DJBC_MODE_RECOVERY;
        memcpy(in_b.slot_hint, "_b", 3U);
        in_b.nonce = (uint32_t)iter;
        if (djbc_pack_block(&in_b, raw) != 0 || djbc_unpack_block(raw, &out_b) != 1) ok = 0;

        rec_lp_metadata_t meta;
        char err[64];
        if (rec_lp_parse_super(arg->super_path, 1U, &meta, err, sizeof(err)) != 0) ok = 0;

        uint8_t leaves[64];
        uint8_t root[32];
        memset(leaves, (int)iter, sizeof(leaves));
        if (sota_compute_merkle_root(leaves, 2U, root) != 0) ok = 0;
    }
    arg->thread_ok = ok;
    return NULL;
}

static void test_t09_tsan_concurrency(const char *td) {
    char super_p[384], pin_p[384];
    snprintf(super_p, sizeof(super_p), "%s/mock_super.img", td);
    snprintf(pin_p,   sizeof(pin_p),   "%s/recovery_pin.hash", td);

    pthread_t tids[8];
    tsan_worker_arg_t args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].super_path = super_p;
        args[i].pin_hash_path = pin_p;
        args[i].thread_ok = 0;
        T_ASSERT(pthread_create(&tids[i], NULL, tsan_worker_fn, &args[i]) == 0, "spawn TSan worker");
    }
    for (int i = 0; i < 8; ++i) {
        (void)pthread_join(tids[i], NULL);
        T_ASSERT(args[i].thread_ok == 1, "TSan concurrent worker completed race-free");
    }
}

static void test_t13_wifi_dhcp_and_wireless_hdc(void) {
    /* 1. UTF-8 & escaped Chinese SSID decoding + hex encoding */
    uint8_t raw[33] = {0};
    char utf8[96] = {0};
    size_t rlen = rec_wifi_decode_wpa_ssid("\\xe5\\xb7\\xa5\\xe4\\xbd\\x9c\\xe5\\xae\\xa4WiFi", raw, 32U, utf8, sizeof(utf8));
    T_ASSERT(rlen == 13U && strcmp(utf8, "工作室WiFi") == 0, "decodes wpa_supplicant UTF-8 Chinese SSID cleanly");
    char hex[80] = {0};
    rec_wifi_encode_hex(raw, rlen, hex, sizeof(hex));
    T_ASSERT(strcmp(hex, "e5b7a5e4bd9ce5aea457694669") == 0, "encodes SSID to lossless wpa_supplicant hex");

    /* 2. Scan result parsing, 5GHz dedup preference, RSSI sort, and security classification */
    const char *scan =
        "bssid / frequency / signal level / flags / ssid\n"
        "00:11:22:33:44:01\t2437\t-48\t[WPA2-PSK-CCMP][ESS]\tDualBand\n"
        "00:11:22:33:44:02\t5180\t-51\t[WPA2-PSK+SAE-CCMP][ESS]\tDualBand\n"
        "00:11:22:33:44:03\t2412\t-60\t[ESS]\tOpenGuest\n"
        "00:11:22:33:44:04\t6155\t-45\t[WPA2-SAE-CCMP][ESS]\tWiFi7-6G\n";
    rec_wifi_ap_t aps[8];
    uint32_t cnt = rec_wifi_parse_scan_results(scan, NULL, aps, 8U);
    T_ASSERT(cnt == 3U, "deduplicates same-SSID 2.4G/5G APs into 3 unique networks");
    T_ASSERT(strcmp(aps[0].ssid, "WiFi7-6G") == 0 && aps[0].sec == REC_WIFI_SEC_WPA3 && aps[0].freq_mhz == 6155,
             "sorts strongest 6GHz WPA3 AP first");
    T_ASSERT(strcmp(aps[1].ssid, "DualBand") == 0 && aps[1].freq_mhz == 5180 && aps[1].sec == REC_WIFI_SEC_WPA3,
             "prefers 5GHz BSSID over 2.4GHz within 6dBm");
    T_ASSERT(strcmp(aps[2].ssid, "OpenGuest") == 0 && aps[2].sec == REC_WIFI_SEC_OPEN,
             "classifies open network cleanly");

    /* 2b. 6GHz AP preservation under tight table capacity */
    const char *scan_6g_keep =
        "bssid / frequency / signal level / flags / ssid\n"
        "00:11:22:33:44:10\t2412\t-35\t[WPA2-PSK-CCMP][ESS]\tStrong2G-A\n"
        "00:11:22:33:44:11\t2437\t-38\t[WPA2-PSK-CCMP][ESS]\tStrong2G-B\n"
        "00:11:22:33:44:12\t6135\t-52\t[WPA2-SAE-CCMP][SAE-H2E][ESS]\tHome-6G\n";
    rec_wifi_ap_t tight[2];
    uint32_t tcnt = rec_wifi_parse_scan_results(scan_6g_keep, NULL, tight, 2U);
    T_ASSERT(tcnt == 2U && (tight[0].freq_mhz == 6135 || tight[1].freq_mhz == 6135),
             "preserves 6GHz AP even when scan table reaches max_aps");

    /* 2c. Strongest BSSID selection & locking across same-SSID multi-node Mesh (order-independent) */
    T_ASSERT(rec_wifi_is_valid_bssid("aa:bb:cc:dd:ee:02") == 1 &&
             rec_wifi_is_valid_bssid("00:00:00:00:00:00") == 0 &&
             rec_wifi_is_valid_bssid("ff:ff:ff:ff:ff:ff") == 0 &&
             rec_wifi_is_valid_bssid("bad-bssid") == 0,
             "validates unicast BSSID format and rejects zero/broadcast/malformed MACs");
    const char *scan_mesh_a =
        "bssid / frequency / signal level / flags / ssid\n"
        "00:11:22:33:44:91\t6855\t-89\t[WPA2-SAE-CCMP][ESS]\tMesh-6G\n"
        "00:11:22:33:44:92\t6135\t-33\t[WPA2-SAE-CCMP][ESS]\tMesh-6G\n"
        "00:11:22:33:44:93\t6455\t-61\t[WPA2-SAE-CCMP][ESS]\tMesh-6G\n"
        "00:11:22:33:44:81\t5180\t-51\t[WPA2-PSK+SAE-CCMP][ESS]\tSymBand\n"
        "00:11:22:33:44:82\t2437\t-48\t[WPA2-PSK-CCMP][ESS]\tSymBand\n";
    rec_wifi_ap_t best_mesh;
    T_ASSERT(rec_wifi_pick_best_bssid(scan_mesh_a, (const uint8_t *)"Mesh-6G", 7U, &best_mesh) == 1 &&
             strcmp(best_mesh.bssid, "00:11:22:33:44:92") == 0 &&
             best_mesh.freq_mhz == 6135 && best_mesh.rssi_dbm == -33,
             "picks strongest nearby 6GHz Mesh BSSID over weak far -89dBm sibling");
    rec_wifi_ap_t best_sym;
    T_ASSERT(rec_wifi_pick_best_bssid(scan_mesh_a, (const uint8_t *)"SymBand", 7U, &best_sym) == 1 &&
             strcmp(best_sym.bssid, "00:11:22:33:44:81") == 0 && best_sym.freq_mhz == 5180,
             "prefers 5GHz over 2.4GHz within 6dBm symmetrically regardless of scan order");
    rec_wifi_ap_t mesh_list[4];
    uint32_t mcnt = rec_wifi_parse_scan_results(scan_mesh_a, NULL, mesh_list, 4U);
    T_ASSERT(mcnt == 2U && strcmp(mesh_list[0].bssid, "00:11:22:33:44:92") == 0 &&
             strcmp(mesh_list[1].bssid, "00:11:22:33:44:81") == 0,
             "scan deduplication also locks onto strongest Mesh BSSID");

    /* 3. RFC 2131 DHCPv4 reply parser */
    uint8_t dpkt[300];
    memset(dpkt, 0, sizeof(dpkt));
    dpkt[0] = 2U; dpkt[1] = 1U; dpkt[2] = 6U;
    dpkt[4] = 0x12U; dpkt[5] = 0x34U; dpkt[6] = 0x56U; dpkt[7] = 0x78U; /* xid */
    dpkt[16] = 192U; dpkt[17] = 168U; dpkt[18] = 88U; dpkt[19] = 42U;  /* yiaddr */
    dpkt[236] = 0x63U; dpkt[237] = 0x82U; dpkt[238] = 0x53U; dpkt[239] = 0x63U; /* magic */
    size_t o = 240U;
    dpkt[o++] = 53U; dpkt[o++] = 1U; dpkt[o++] = 5U; /* DHCPACK */
    dpkt[o++] = 1U;  dpkt[o++] = 4U; dpkt[o++] = 255U; dpkt[o++] = 255U; dpkt[o++] = 255U; dpkt[o++] = 0U;
    dpkt[o++] = 3U;  dpkt[o++] = 4U; dpkt[o++] = 192U; dpkt[o++] = 168U; dpkt[o++] = 88U;  dpkt[o++] = 1U;
    dpkt[o++] = 6U;  dpkt[o++] = 4U; dpkt[o++] = 223U; dpkt[o++] = 5U;   dpkt[o++] = 5U;   dpkt[o++] = 5U;
    dpkt[o++] = 54U; dpkt[o++] = 4U; dpkt[o++] = 192U; dpkt[o++] = 168U; dpkt[o++] = 88U;  dpkt[o++] = 1U;
    dpkt[o++] = 255U;
    uint8_t mt = 0U;
    uint32_t yi = 0U, mk = 0U, gw = 0U, dns = 0U, srv = 0U;
    T_ASSERT(rec_wifi_dhcp4_parse_reply(dpkt, sizeof(dpkt), 0x12345678U, &mt, &yi, &mk, &gw, &dns, &srv) == 0 &&
             mt == 5U && ntohl(yi) == 0xC0A8582AU && ntohl(gw) == 0xC0A85801U && ntohl(dns) == 0xDF050505U,
             "parses RFC 2131 DHCPACK options cleanly");
    T_ASSERT(rec_wifi_dhcp4_parse_reply(dpkt, sizeof(dpkt), 0xDEADBEEFU, &mt, &yi, &mk, &gw, &dns, &srv) != 0,
             "rejects DHCP reply with mismatched XID");

    /* 4. Full async background worker lifecycle (TSan + ASan + fd_delta verified) */
    rec_wifi_ctx_t wf;
    T_ASSERT(rec_wifi_init(&wf, /*headless_sim=*/1) == 0, "rec_wifi_init headless sim succeeds");
    rec_wifi_snapshot_t snap;
    rec_wifi_get_snapshot(&wf, &snap);
    T_ASSERT(snap.enabled == 0 && snap.state == REC_WIFI_OFF && snap.wireless_hdc_active == 0,
             "Wi-Fi starts OFF by default at boot");

    rec_wifi_request_enable(&wf, 1);
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.state == REC_WIFI_READY && snap.ap_count >= 3U) break;
        usleep(10000);
    }
    T_ASSERT(snap.enabled == 1 && snap.state == REC_WIFI_READY && snap.ap_count == 4U,
             "async enable + scan populates 4 simulated APs without blocking UI");

    /* Short password rejected cleanly */
    rec_wifi_request_connect(&wf, &snap.aps[0], "12345");
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.state == REC_WIFI_ERROR) break;
        usleep(10000);
    }
    T_ASSERT(snap.state == REC_WIFI_ERROR && snap.wireless_hdc_active == 0,
             "rejects <8-char WPA password without activating wireless HDC");

    /* Valid connect to 6GHz AP locks strongest sibling BSSID + 320MHz telemetry + Wireless HDC :5555 */
    int idx6g = 0;
    for (uint32_t i = 0U; i < snap.ap_count; ++i) {
        if (snap.aps[i].freq_mhz >= 5925) { idx6g = (int)i; break; }
    }
    T_ASSERT(strcmp(snap.aps[idx6g].bssid, "aa:bb:cc:dd:ee:02") == 0 && snap.aps[idx6g].freq_mhz == 6155,
             "sim scan picks near 6155MHz -54dBm sibling over far 6855MHz -89dBm node");
    /* Even if UI hands in a stale weak BSSID, worker refreshes strongest BSSID before connecting */
    rec_wifi_ap_t stale_req = snap.aps[idx6g];
    snprintf(stale_req.bssid, sizeof(stale_req.bssid), "aa:bb:cc:dd:ee:99");
    stale_req.freq_mhz = 6855;
    rec_wifi_request_connect(&wf, &stale_req, "UniOHOS2026");
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.state == REC_WIFI_CONNECTED && snap.wireless_hdc_active == 1) break;
        usleep(10000);
    }
    T_ASSERT(snap.state == REC_WIFI_CONNECTED && strcmp(snap.ip_addr, "192.168.1.168") == 0 &&
             strcmp(snap.connected_bssid, "aa:bb:cc:dd:ee:02") == 0 &&
             snap.connected_freq_mhz == 6155 && snap.connected_bw_mhz == 320 && snap.connected_link_mbps == 5764 &&
             snap.wireless_hdc_active == 1 && snap.wireless_hdc_port == 5555U,
             "connect locks strongest BSSID, obtains IPv4, 6GHz 320MHz telemetry, and activates Wireless HDC :5555");

    /* PIN lock revokes Wireless HDC automatically */
    rec_wifi_set_pin_allowed(&wf, 0);
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.wireless_hdc_active == 0) break;
        usleep(10000);
    }
    T_ASSERT(snap.wireless_hdc_active == 0, "PIN lock revokes active Wireless HDC session");

    rec_wifi_request_enable(&wf, 0);
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.state == REC_WIFI_OFF && snap.enabled == 0) break;
        usleep(10000);
    }
    T_ASSERT(snap.state == REC_WIFI_OFF && snap.ap_count == 0U, "disable resets Wi-Fi state cleanly");
    rec_wifi_destroy(&wf);
}

int main(void) {
    printf("=== UniOHOS Recovery 3-Mode Host Verification Suite ===\n");
    fflush(stdout);

    int fd_before = count_open_fds();

    char tmpl[] = "/tmp/uniohos_rec_test_XXXXXX";
    char *td = mkdtemp(tmpl);
    if (!td) {
        fprintf(stderr, "mkdtemp failed\n");
        return 1;
    }

    test_t01_block_and_devfs_linker(td);
    test_t02_stage1_router_and_bcb(td);
    test_t03_t04_liblp_and_fastbootd(td);
    test_t05_readonly_telemetry_and_slot(td);
    test_t06_t07_storage_and_boot_backup(td);
    test_t08_pin_haptics_and_display(td);
    test_t09_screen_guard_dt2w_and_unlock();
    test_t10_dual_slot_preflight_and_hw_switch(td);
    test_t11_hdc_fm_terminal_intro_and_ui(td);
    test_t12_multicall_power_multisparse_and_ro_probe(td);
    test_t09_tsan_concurrency(td);
    test_t13_wifi_dhcp_and_wireless_hdc();

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    /* Allow 0 leak; clamp negative if sanitizer closed startup probe fd */
    if (fd_delta < 0) fd_delta = 0;
    T_ASSERT(fd_delta == 0, "zero file descriptor leak across entire test suite");

    printf("TEST_SUMMARY passed=%d failed=%d fd_delta=%d\n", g_passed, g_failed, fd_delta);
    return (g_failed == 0 && fd_delta == 0) ? 0 : 1;
}
