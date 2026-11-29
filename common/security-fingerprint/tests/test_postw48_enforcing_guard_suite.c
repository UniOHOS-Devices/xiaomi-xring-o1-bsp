/* SPDX-License-Identifier: Apache-2.0
 * test_postw48_enforcing_guard_suite.c - 3-Mode Host Suite (Normal/ASan+UBSan+LSan/TSan)
 * Covers Pillar 2: dijun_enforcing_boot_guard (5 core vital signs, BOOT_ENFORCING_OK 0% CPU exit,
 * timeout rescue -> Permissive=0 + real AVC capture + BRI=0, heartbeat keepalive renewal,
 * crash-loop >=3 detection, Recovery disable_enforcing reset flag, concurrency + fd_delta == 0).
 */
#define _GNU_SOURCE
#include "dijun_enforcing_boot_guard.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[BG_SUITE_FAIL] line=%d: %s\n", __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (readdir(d) != NULL) cnt++;
    closedir(d);
    return cnt - 3;
}

static int mkdir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int write_str(const char *path, const char *s) {
    char parent[512];
    snprintf(parent, sizeof(parent), "%s", path);
    char *sl = strrchr(parent, '/');
    if (sl && sl != parent) { *sl = '\0'; (void)mkdir_p(parent); }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static int read_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return 0;
}

static void rm_tree(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char p[512];
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree(p);
            rmdir(p);
        } else {
            unlink(p);
        }
    }
    closedir(d);
    rmdir(dir);
}

static void add_mock_proc(const char *root, int pid, const char *comm, const char *cmdline) {
    char p1[512], p2[512];
    snprintf(p1, sizeof(p1), "%s/proc/%d/comm", root, pid);
    snprintf(p2, sizeof(p2), "%s/proc/%d/cmdline", root, pid);
    (void)write_str(p1, comm);
    (void)write_str(p2, cmdline);
}

static void seed_all_5_vitals(const char *root) {
    add_mock_proc(root, 1001, "com.ohos.sceneb\n", "com.ohos.sceneboard");
    add_mock_proc(root, 1002, "foundation\n", "/system/bin/foundation");
    add_mock_proc(root, 1003, "composer_host\n", "/vendor/bin/composer_host");
    add_mock_proc(root, 1004, "riladapter_host\n", "/vendor/bin/riladapter_host");
    add_mock_proc(root, 1005, "useriam\n", "/system/bin/useriam");
    add_mock_proc(root, 1006, "user_auth_host\n", "/vendor/bin/user_auth_host");
    char p[512];
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/wms_ready.state", root);
    (void)write_str(p, "1\n");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/composer_frames.state", root);
    (void)write_str(p, "120\n");
    snprintf(p, sizeof(p), "%s/sys/fs/selinux/enforce", root);
    (void)write_str(p, "1\n");
    snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/brightness", root);
    (void)write_str(p, "512\n");
}

struct HbThreadArg {
    char root[256];
    char hb_path[320];
};

static void *hb_renew_and_heal_thread(void *raw) {
    struct HbThreadArg *a = (struct HbThreadArg *)raw;
    usleep(600000);
    (void)write_str(a->hb_path, "1\n");
    usleep(600000);
    (void)write_str(a->hb_path, "2\n");
    /* Bring the missing 5th vital sign online AFTER initial 1s timeout was renewed */
    add_mock_proc(a->root, 1006, "user_auth_host\n", "/vendor/bin/user_auth_host");
    return NULL;
}

static void *crash_loop_thread(void *raw) {
    const char *root = (const char *)raw;
    for (int i = 1; i <= 4; ++i) {
        usleep(35000);
        char oldp[512];
        snprintf(oldp, sizeof(oldp), "%s/proc/%d", root, 1003 + i - 1);
        rm_tree(oldp);
        add_mock_proc(root, 1003 + i, "composer_host\n", "/vendor/bin/composer_host");
    }
    return NULL;
}

struct TsanArg {
    char root[256];
    int fails;
};

static void *tsan_vitals_worker(void *raw) {
    struct TsanArg *a = (struct TsanArg *)raw;
    const char *sample_avc =
        "[10.1] audit(1700000.1:10): avc: denied { read } for pid=1 scontext=u:r:a:s0 tcontext=u:r:b:s0 tclass=file permissive=0\n"
        "[10.2] audit(1700000.2:11): avc: granted { read } for pid=1 scontext=u:r:a:s0 tcontext=u:r:b:s0 tclass=file\n";
    for (int i = 0; i < 100; ++i) {
        struct dijun_bg_vitals v;
        uint64_t pf = 0;
        if (dijun_bg_check_vitals(a->root, &pf, &v) != 0 || !v.all_healthy) a->fails++;
        char out[512];
        uint32_t cnt = 0;
        if (dijun_bg_extract_avc_denied(sample_avc, out, sizeof(out), &cnt) != 0 || cnt != 1u) a->fails++;
    }
    return NULL;
}

int main(void) {
    const int fd_start = count_open_fds();
    char tmpl[] = "/tmp/postw48_bg_suite_XXXXXX";
    char *base = mkdtemp(tmpl);
    CHECK(base != NULL, "mkdtemp");

    /* T1: Healthy 5 vital signs -> writes BOOT_ENFORCING_OK and exits 0 (0% runtime CPU) */
    {
        char r1[320]; snprintf(r1, sizeof(r1), "%s/t1", base);
        seed_all_5_vitals(r1);
        struct dijun_bg_cfg cfg; dijun_bg_default_cfg(&cfg);
        cfg.sys_root = r1; cfg.timeout_sec = 3u; cfg.poll_ms = 20u; cfg.stable_ticks = 2u;
        struct dijun_bg_result res;
        CHECK(dijun_bg_run(&cfg, &res) == DIJUN_BG_OUTCOME_OK, "T1: healthy 5 vitals pass");
        CHECK(res.ok_marker_written && res.post_enforce == 1 && res.last_vitals.all_healthy,
              "T1: BOOT_ENFORCING_OK written & enforce=1");
        char okp[400], okbuf[512];
        snprintf(okp, sizeof(okp), "%s/data/vendor/dijun/BOOT_ENFORCING_OK", r1);
        CHECK(read_str(okp, okbuf, sizeof(okbuf)) == 0 && strstr(okbuf, "BOOT_ENFORCING_OK") != NULL,
              "T1: marker content valid");
    }

    /* T2: Missing SceneBoard -> timeout auto-rescue to Permissive=0 + real AVC capture + BRI=0 */
    {
        char r2[320]; snprintf(r2, sizeof(r2), "%s/t2", base);
        seed_all_5_vitals(r2);
        char sbp[400]; snprintf(sbp, sizeof(sbp), "%s/proc/1001", r2);
        rm_tree(sbp);
        char avc_in[400]; snprintf(avc_in, sizeof(avc_in), "%s/mock_kmsg.log", r2);
        const char *kmsg =
            "[ 12.10] audit(1700000.10:1): avc: denied { write } for pid=1001 comm=\"sceneboard\" scontext=u:r:sceneboard_hap:s0 tcontext=u:object_r:data_vendor:s0 tclass=file permissive=0\n"
            "[ 12.11] audit(1700000.11:2): avc: granted { read } for pid=1002 scontext=u:r:foundation:s0 tcontext=u:object_r:sys_file:s0 tclass=file\n"
            "[ 12.12] benign log mentioning denied without real avc\n";
        CHECK(write_str(avc_in, kmsg) == 0, "Write mock kmsg");

        struct dijun_bg_cfg cfg; dijun_bg_default_cfg(&cfg);
        cfg.sys_root = r2; cfg.timeout_sec = 1u; cfg.poll_ms = 25u; cfg.avc_source_file = avc_in;
        struct dijun_bg_result res;
        CHECK(dijun_bg_run(&cfg, &res) == DIJUN_BG_OUTCOME_TIMEOUT_RESCUE, "T2: timeout rescue rc=10");
        CHECK(res.post_enforce == 0 && res.avc_lines_captured == 1u, "T2: enforce=0 & 1 real AVC captured");
        char brip[400], brib[32], avco[400], avcb[1024];
        snprintf(brip, sizeof(brip), "%s/sys/class/backlight/panel0-backlight/brightness", r2);
        snprintf(avco, sizeof(avco), "%s/data/vendor/dijun/last_enforcing_avc.log", r2);
        CHECK(read_str(brip, brib, sizeof(brib)) == 0 && brib[0] == '0', "T2: BRI=0 guard enforced");
        CHECK(read_str(avco, avcb, sizeof(avcb)) == 0 && strstr(avcb, "sceneboard_hap") != NULL &&
              strstr(avcb, "granted") == NULL, "T2: last_enforcing_avc.log has real denied only");
    }

    /* T3: Heartbeat renewal extends 1s window until 5th vital sign arrives -> BOOT_ENFORCING_OK */
    {
        char r3[320]; snprintf(r3, sizeof(r3), "%s/t3", base);
        seed_all_5_vitals(r3);
        char uap[400]; snprintf(uap, sizeof(uap), "%s/proc/1006", r3);
        rm_tree(uap);
        struct HbThreadArg hba;
        snprintf(hba.root, sizeof(hba.root), "%s", r3);
        snprintf(hba.hb_path, sizeof(hba.hb_path), "%s/data/vendor/dijun/enforcing_guard/boot_heartbeat.seq", r3);
        CHECK(write_str(hba.hb_path, "0\n") == 0, "Seed hb=0");
        pthread_t th;
        CHECK(pthread_create(&th, NULL, hb_renew_and_heal_thread, &hba) == 0, "Spawn hb thread");

        struct dijun_bg_cfg cfg; dijun_bg_default_cfg(&cfg);
        cfg.sys_root = r3; cfg.timeout_sec = 1u; cfg.poll_ms = 50u; cfg.stable_ticks = 2u;
        struct dijun_bg_result res;
        int rc = dijun_bg_run(&cfg, &res);
        pthread_join(th, NULL);
        CHECK(rc == DIJUN_BG_OUTCOME_OK && res.heartbeats_seen >= 1u && res.ok_marker_written,
              "T3: heartbeat renewal kept guard alive until healthy commit");
    }

    /* T4: Crash-loop detection (>= 3 PID respawns) triggers immediate rescue before timeout */
    {
        char r4[320]; snprintf(r4, sizeof(r4), "%s/t4", base);
        seed_all_5_vitals(r4);
        /* Keep user_auth_host absent so guard stays watching while composer_host crash-loops */
        char uap[400]; snprintf(uap, sizeof(uap), "%s/proc/1006", r4);
        rm_tree(uap);
        pthread_t th;
        CHECK(pthread_create(&th, NULL, crash_loop_thread, r4) == 0, "Spawn crash-loop thread");
        struct dijun_bg_cfg cfg; dijun_bg_default_cfg(&cfg);
        cfg.sys_root = r4; cfg.timeout_sec = 5u; cfg.poll_ms = 15u; cfg.crash_loop_limit = 3u;
        struct dijun_bg_result res;
        int rc = dijun_bg_run(&cfg, &res);
        pthread_join(th, NULL);
        CHECK(rc == DIJUN_BG_OUTCOME_CRASHLOOP_RESCUE && res.post_enforce == 0 && res.max_respawns >= 3u,
              "T4: crash-loop >=3 immediate Permissive=0 rescue");
    }

    /* T5: Recovery one-click disable_enforcing flag -> immediate Permissive=0 */
    {
        char r5[320]; snprintf(r5, sizeof(r5), "%s/t5", base);
        seed_all_5_vitals(r5);
        char df[400]; snprintf(df, sizeof(df), "%s/data/vendor/dijun/disable_enforcing", r5);
        CHECK(write_str(df, "1\n") == 0, "Write disable_enforcing");
        struct dijun_bg_cfg cfg; dijun_bg_default_cfg(&cfg);
        cfg.sys_root = r5; cfg.timeout_sec = 5u; cfg.poll_ms = 20u;
        struct dijun_bg_result res;
        CHECK(dijun_bg_run(&cfg, &res) == DIJUN_BG_OUTCOME_RECOVERY_RESET && res.post_enforce == 0,
              "T5: Recovery disable_enforcing immediate rescue");
    }

    /* T6: 4-thread TSan concurrency stress */
    {
        char r6[320]; snprintf(r6, sizeof(r6), "%s/t6", base);
        seed_all_5_vitals(r6);
        struct TsanArg args[4];
        pthread_t ths[4];
        for (int i = 0; i < 4; ++i) {
            snprintf(args[i].root, sizeof(args[i].root), "%s", r6);
            args[i].fails = 0;
            CHECK(pthread_create(&ths[i], NULL, tsan_vitals_worker, &args[i]) == 0, "Spawn tsan");
        }
        for (int i = 0; i < 4; ++i) {
            pthread_join(ths[i], NULL);
            CHECK(args[i].fails == 0, "T6: zero concurrency failures");
        }
    }

    /* T7 (Post-Wave 4.8 R2): Exact real 15-char SceneBoard comm "ohos.sceneboard" with empty cmdline */
    {
        char r7[320]; snprintf(r7, sizeof(r7), "%s/t7", base);
        seed_all_5_vitals(r7);
        char sbp[400]; snprintf(sbp, sizeof(sbp), "%s/proc/1001", r7);
        rm_tree(sbp);
        add_mock_proc(r7, 7021, "ohos.sceneboard\n", "");
        struct dijun_bg_vitals v7;
        uint64_t pf7 = 0;
        CHECK(dijun_bg_check_vitals(r7, &pf7, &v7) == 0 && v7.all_healthy && v7.sceneboard_pid == 7021,
              "T7: real comm ohos.sceneboard matched without cmdline");
    }

    rm_tree(base);
    const int fd_end = count_open_fds();
    CHECK(fd_start == fd_end, "Zero FD leaks (fd_delta == 0)");
    printf("POSTW48_ENFORCING_GUARD_SUITE_ALL_PASS fd_delta=%d\n", fd_end - fd_start);
    return 0;
}
