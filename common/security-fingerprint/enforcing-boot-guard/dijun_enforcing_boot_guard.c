/* SPDX-License-Identifier: Apache-2.0
 * dijun_enforcing_boot_guard.c - Post-Wave 4.8 Cold-Boot SELinux Enforcing 90s Self-Rescue Watchdog
 *
 * Strictly zero fchmod(), zero abort(), zero __thread/emutls, zero system()/popen().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_enforcing_boot_guard.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define BG_PATH_MAX 512

static volatile sig_atomic_t g_bg_stop = 0;

#ifndef DIJUN_ENFORCING_BOOT_GUARD_LIB_ONLY
static void on_bg_signal(int sig)
{
    (void)sig;
    g_bg_stop = 1;
}
#endif

static uint64_t bg_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void bg_sleep_ms(uint32_t ms)
{
    if (ms == 0u) return;
    struct timespec req;
    req.tv_sec  = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {
        if (g_bg_stop) break;
    }
}

static void bg_str_copy(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int bg_join_root(char *out, size_t cap, const char *sys_root, const char *rel)
{
    if (!out || cap == 0u || !rel) return -EINVAL;
    if (!sys_root || sys_root[0] == '\0' || strcmp(sys_root, "/") == 0) {
        int n = snprintf(out, cap, "%s", rel);
        return (n > 0 && (size_t)n < cap) ? 0 : -ENAMETOOLONG;
    }
    size_t slen = strlen(sys_root);
    while (slen > 1u && sys_root[slen - 1u] == '/') slen--;
    int n = snprintf(out, cap, "%.*s%s%s", (int)slen, sys_root,
                     (rel[0] == '/') ? "" : "/", rel);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENAMETOOLONG;
}

static int bg_mkdir_p_parent(const char *file_path)
{
    if (!file_path || file_path[0] != '/') return -EINVAL;
    char tmp[BG_PATH_MAX];
    bg_str_copy(tmp, sizeof(tmp), file_path);
    char *last = strrchr(tmp, '/');
    if (!last || last == tmp) return 0;
    *last = '\0';
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -errno;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -errno;
    }
    return 0;
}

static int bg_read_bounded(const char *path, char *buf, size_t cap, size_t *out_len)
{
    if (out_len) *out_len = 0u;
    if (!path || !buf || cap < 2u) return -EINVAL;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t off = 0u;
    while (off + 1u < cap) {
        ssize_t r = read(fd, buf + off, cap - 1u - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    close(fd);
    buf[off] = '\0';
    if (out_len) *out_len = off;
    return 0;
}

static int bg_write_atomic(const char *path, const char *data, size_t len, mode_t mode)
{
    if (!path || !data) return -EINVAL;
    (void)bg_mkdir_p_parent(path);
    char tmp[BG_PATH_MAX + 32];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return -ENAMETOOLONG;

    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return -errno;

    size_t off = 0u;
    int rc = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        off += (size_t)w;
    }
    if (rc == 0 && fsync(fd) != 0 && errno != EINVAL) {
        rc = -errno;
    }
    close(fd);
    if (rc != 0) {
        (void)unlink(tmp);
        return rc;
    }
    (void)chmod(tmp, mode);
    if (rename(tmp, path) != 0) {
        int e = -errno;
        (void)unlink(tmp);
        return e;
    }
    return 0;
}

static int32_t bg_read_enforce(const char *enf_path)
{
    char buf[16];
    if (bg_read_bounded(enf_path, buf, sizeof(buf), NULL) != 0) {
        return -1;
    }
    if (buf[0] == '1') return 1;
    if (buf[0] == '0') return 0;
    return -1;
}

static int bg_write_enforce(const char *enf_path, int32_t val)
{
    int fd = open(enf_path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    const char c = val ? '1' : '0';
    ssize_t w = write(fd, &c, 1u);
    int err = (w == 1) ? 0 : (errno ? -errno : -EIO);
    close(fd);
    return err;
}

static void bg_bri_zero(const struct dijun_bg_cfg *cfg)
{
    if (!cfg || cfg->keep_screen || cfg->dry_run) return;
    if (cfg->bri_file && cfg->bri_file[0]) {
        int fd = open(cfg->bri_file, O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t w = write(fd, "0\n", 2u);
            (void)w;
            close(fd);
        }
        return;
    }
    static const char *const kBriNodes[] = {
        "/sys/class/backlight/panel0-backlight/brightness",
        "/sys/class/leds/lcd-backlight/brightness",
        "/sys/class/mi_display/disp-DSI-0/doze_brightness"
    };
    for (size_t i = 0u; i < sizeof(kBriNodes) / sizeof(kBriNodes[0]); ++i) {
        char p[BG_PATH_MAX];
        if (bg_join_root(p, sizeof(p), cfg->sys_root, kBriNodes[i]) != 0) continue;
        int fd = open(p, O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t w = write(fd, "0\n", 2u);
            (void)w;
            close(fd);
        }
    }
}

bool dijun_bg_is_real_avc_denied(const char *line)
{
    if (!line || !line[0]) return false;
    if (strstr(line, "avc:") == NULL || strstr(line, "denied") == NULL) return false;
    if (strstr(line, "granted") != NULL) return false;
    const char *aud = strstr(line, "audit(");
    if (!aud) return false;
    const char *sc = strstr(aud, "scontext=u:");
    const char *tc = strstr(aud, "tcontext=u:");
    const char *cl = strstr(aud, "tclass=");
    const char *lb = strchr(aud, '{');
    const char *rb = lb ? strchr(lb, '}') : NULL;
    if (!sc || !tc || !cl || !lb || !rb || rb <= lb + 1) return false;
    return true;
}

int dijun_bg_extract_avc_denied(const char *raw_text, char *out_buf, size_t out_cap,
                                uint32_t *out_count)
{
    if (out_count) *out_count = 0u;
    if (!raw_text || !out_buf || out_cap < 2u) return -EINVAL;
    out_buf[0] = '\0';

    size_t opos = 0u;
    uint32_t cnt = 0u;
    const char *p = raw_text;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[768];
        size_t clen = (len < sizeof(line) - 1u) ? len : (sizeof(line) - 1u);
        memcpy(line, p, clen);
        if (clen > 0u && line[clen - 1u] == '\r') clen--;
        line[clen] = '\0';

        if (dijun_bg_is_real_avc_denied(line)) {
            cnt++;
            if (opos + clen + 2u < out_cap) {
                memcpy(out_buf + opos, line, clen);
                opos += clen;
                out_buf[opos++] = '\n';
                out_buf[opos] = '\0';
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    if (out_count) *out_count = cnt;
    return 0;
}

static uint32_t capture_avc_log(const struct dijun_bg_cfg *cfg, const char *avc_out_path)
{
    static const size_t kRawCap = 262144u;
    char *raw = (char *)malloc(kRawCap);
    char *filtered = (char *)malloc(65536u);
    if (!raw || !filtered) {
        free(raw);
        free(filtered);
        return 0u;
    }
    raw[0] = '\0';
    filtered[0] = '\0';

    bool got_raw = false;
    if (cfg->avc_source_file && cfg->avc_source_file[0]) {
        got_raw = (bg_read_bounded(cfg->avc_source_file, raw, kRawCap, NULL) == 0);
    } else if (!cfg->sys_root || strcmp(cfg->sys_root, "/") == 0) {
#ifdef SYS_syslog
        /* SYSLOG_ACTION_READ_ALL (3): non-destructive read of kernel ring buffer */
        long n = syscall(SYS_syslog, 3, raw, (int)(kRawCap - 1u));
        if (n > 0) {
            raw[n] = '\0';
            got_raw = true;
        }
#endif
    } else {
        char kmsg_mock[BG_PATH_MAX];
        if (bg_join_root(kmsg_mock, sizeof(kmsg_mock), cfg->sys_root, "/var/log/kmsg") == 0) {
            got_raw = (bg_read_bounded(kmsg_mock, raw, kRawCap, NULL) == 0);
        }
    }

    uint32_t avc_cnt = 0u;
    if (got_raw) {
        (void)dijun_bg_extract_avc_denied(raw, filtered, 65536u, &avc_cnt);
    }

    char header[256];
    int hlen = snprintf(header, sizeof(header),
                        "# Post-Wave 4.8 Enforcing Boot Guard AVC Rescue Dump\n"
                        "# version=%s avc_denied_count=%u\n",
                        DIJUN_BOOT_GUARD_VERSION, avc_cnt);
    if (hlen < 0) hlen = 0;

    size_t flen = strlen(filtered);
    size_t total = (size_t)hlen + flen;
    char *full = (char *)malloc(total + 1u);
    if (full) {
        memcpy(full, header, (size_t)hlen);
        if (flen > 0u) memcpy(full + hlen, filtered, flen);
        full[total] = '\0';
        (void)bg_write_atomic(avc_out_path, full, total, 0644);
        free(full);
    }

    free(raw);
    free(filtered);
    return avc_cnt;
}

static void trim_crlf(char *s)
{
    size_t n = strlen(s);
    while (n > 0u && (s[n - 1u] == '\n' || s[n - 1u] == '\r' || s[n - 1u] == ' ')) {
        s[--n] = '\0';
    }
}

int dijun_bg_check_vitals(const char *sys_root, uint64_t *io_prev_frames,
                          struct dijun_bg_vitals *out_v)
{
    if (!out_v) return -EINVAL;
    memset(out_v, 0, sizeof(*out_v));

    char proc_dir[BG_PATH_MAX];
    if (bg_join_root(proc_dir, sizeof(proc_dir), sys_root, "/proc") != 0) {
        return -ENAMETOOLONG;
    }

    DIR *d = opendir(proc_dir);
    if (!d) {
        bg_str_copy(out_v->missing_summary, sizeof(out_v->missing_summary), "proc_unreadable");
        return -errno;
    }

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        pid_t pid = (pid_t)atoi(de->d_name);
        if (pid <= 1) continue;

        char comm_p[BG_PATH_MAX], cmd_p[BG_PATH_MAX];
        char comm[128] = "", cmd[256] = "";
        snprintf(comm_p, sizeof(comm_p), "%s/%d/comm", proc_dir, (int)pid);
        if (bg_read_bounded(comm_p, comm, sizeof(comm), NULL) == 0) {
            trim_crlf(comm);
        }
        snprintf(cmd_p, sizeof(cmd_p), "%s/%d/cmdline", proc_dir, (int)pid);
        (void)bg_read_bounded(cmd_p, cmd, sizeof(cmd), NULL);

        const char *base = strrchr(cmd, '/');
        base = base ? (base + 1) : cmd;

        if (strcmp(comm, "ohos.sceneboard") == 0 ||
            strcmp(comm, "sceneboard") == 0 ||
            strcmp(comm, "com.ohos.sceneb") == 0 ||
            strstr(cmd, "com.ohos.sceneboard") != NULL ||
            strcmp(base, "sceneboard") == 0) {
            if (out_v->sceneboard_pid <= 0) out_v->sceneboard_pid = pid;
        } else if (strcmp(comm, "foundation") == 0 || strcmp(base, "foundation") == 0) {
            if (out_v->foundation_pid <= 0) out_v->foundation_pid = pid;
        } else if (strcmp(comm, "composer_host") == 0 || strcmp(base, "composer_host") == 0) {
            if (out_v->composer_pid <= 0) out_v->composer_pid = pid;
        } else if (strcmp(comm, "riladapter_host") == 0 ||
                   strcmp(base, "riladapter_host") == 0 ||
                   strcmp(comm, "dijun_ril_bridg") == 0 ||
                   strcmp(base, "dijun_ril_bridge") == 0) {
            if (out_v->ril_pid <= 0) out_v->ril_pid = pid;
        } else if (strcmp(comm, "useriam") == 0 || strcmp(base, "useriam") == 0) {
            if (out_v->useriam_pid <= 0) out_v->useriam_pid = pid;
        } else if (strcmp(comm, "user_auth_host") == 0 || strcmp(base, "user_auth_host") == 0) {
            if (out_v->user_auth_host_pid <= 0) out_v->user_auth_host_pid = pid;
        }
    }
    closedir(d);

    /* Vital 1 extra check: SceneBoard window readiness marker (if present, must not be "0") */
    out_v->sceneboard_window_ready = (out_v->sceneboard_pid > 1);
    char wms_p[BG_PATH_MAX], wms_buf[32];
    if (bg_join_root(wms_p, sizeof(wms_p), sys_root, "/data/vendor/dijun/wms_ready.state") == 0 &&
        bg_read_bounded(wms_p, wms_buf, sizeof(wms_buf), NULL) == 0) {
        trim_crlf(wms_buf);
        if (strcmp(wms_buf, "0") == 0 || strcmp(wms_buf, "false") == 0) {
            out_v->sceneboard_window_ready = false;
        }
    }

    /* Vital 3 extra check: composer_host frame submission check (if frame counter file exists) */
    out_v->composer_frame_ok = (out_v->composer_pid > 1);
    char frm_p[BG_PATH_MAX], frm_buf[64];
    if (bg_join_root(frm_p, sizeof(frm_p), sys_root, "/data/vendor/dijun/composer_frames.state") == 0 &&
        bg_read_bounded(frm_p, frm_buf, sizeof(frm_buf), NULL) == 0) {
        trim_crlf(frm_buf);
        unsigned long long fc = strtoull(frm_buf, NULL, 10);
        out_v->composer_frame_count = (uint64_t)fc;
        if (fc == 0ULL) {
            out_v->composer_frame_ok = false;
        } else if (io_prev_frames && *io_prev_frames > 0ULL && fc < *io_prev_frames) {
            out_v->composer_frame_ok = false;
        }
        if (io_prev_frames) {
            *io_prev_frames = (uint64_t)fc;
        }
    }

    bool v1 = (out_v->sceneboard_pid > 1 && out_v->sceneboard_window_ready);
    bool v2 = (out_v->foundation_pid > 1);
    bool v3 = (out_v->composer_pid > 1 && out_v->composer_frame_ok);
    bool v4 = (out_v->ril_pid > 1);
    bool v5 = (out_v->useriam_pid > 1 && out_v->user_auth_host_pid > 1);

    out_v->all_healthy = (v1 && v2 && v3 && v4 && v5);
    if (!out_v->all_healthy) {
        char tmp[160] = "";
        size_t off = 0u;
        const char *miss[5];
        size_t mc = 0u;
        if (!v1) miss[mc++] = "sceneboard";
        if (!v2) miss[mc++] = "foundation";
        if (!v3) miss[mc++] = "composer_host";
        if (!v4) miss[mc++] = "riladapter_host";
        if (!v5) miss[mc++] = "userauth_sa931";
        for (size_t i = 0u; i < mc; ++i) {
            int w = snprintf(tmp + off, sizeof(tmp) - off, "%s%s", (i == 0u) ? "" : ",", miss[i]);
            if (w > 0 && off + (size_t)w < sizeof(tmp)) off += (size_t)w;
        }
        bg_str_copy(out_v->missing_summary, sizeof(out_v->missing_summary), tmp);
    } else {
        bg_str_copy(out_v->missing_summary, sizeof(out_v->missing_summary), "none");
    }
    return 0;
}

void dijun_bg_default_cfg(struct dijun_bg_cfg *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->sys_root         = "/";
    cfg->timeout_sec      = DIJUN_BOOT_GUARD_DEFAULT_TIMEOUT;
    cfg->poll_ms          = DIJUN_BOOT_GUARD_DEFAULT_POLL_MS;
    cfg->stable_ticks     = DIJUN_BOOT_GUARD_STABLE_TICKS;
    cfg->crash_loop_limit = DIJUN_BOOT_GUARD_CRASH_LOOP_MAX;
}

static void resolve_cfg_path(char *dst, size_t cap, const char *override_p,
                             const char *sys_root, const char *def_rel)
{
    if (override_p && override_p[0]) {
        bg_str_copy(dst, cap, override_p);
    } else {
        (void)bg_join_root(dst, cap, sys_root, def_rel);
    }
}

static void write_guard_state_json(const char *path, const struct dijun_bg_cfg *cfg,
                                   const struct dijun_bg_result *res)
{
    char buf[1024];
    int n = snprintf(
        buf, sizeof(buf),
        "{\"schema\":\"dijun.postw48.enforcing_boot_guard.v1\","
        "\"version\":\"%s\","
        "\"outcome\":%d,"
        "\"reason\":\"%s\","
        "\"timeout_sec\":%u,"
        "\"elapsed_ms\":%u,"
        "\"pre_enforce\":%d,"
        "\"post_enforce\":%d,"
        "\"heartbeats_seen\":%u,"
        "\"avc_lines_captured\":%u,"
        "\"max_respawns\":%u,"
        "\"ok_marker_written\":%s,"
        "\"vitals\":{\"sceneboard_pid\":%d,\"foundation_pid\":%d,\"composer_pid\":%d,"
        "\"ril_pid\":%d,\"useriam_pid\":%d,\"user_auth_host_pid\":%d,"
        "\"all_healthy\":%s,\"missing\":\"%s\"}}\n",
        DIJUN_BOOT_GUARD_VERSION,
        (int)res->outcome,
        res->reason,
        cfg->timeout_sec,
        res->elapsed_ms,
        res->pre_enforce,
        res->post_enforce,
        res->heartbeats_seen,
        res->avc_lines_captured,
        res->max_respawns,
        res->ok_marker_written ? "true" : "false",
        (int)res->last_vitals.sceneboard_pid,
        (int)res->last_vitals.foundation_pid,
        (int)res->last_vitals.composer_pid,
        (int)res->last_vitals.ril_pid,
        (int)res->last_vitals.useriam_pid,
        (int)res->last_vitals.user_auth_host_pid,
        res->last_vitals.all_healthy ? "true" : "false",
        res->last_vitals.missing_summary);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)bg_write_atomic(path, buf, (size_t)n, 0644);
    }
}

int dijun_bg_run(const struct dijun_bg_cfg *in_cfg, struct dijun_bg_result *out_res)
{
    struct dijun_bg_cfg cfg;
    dijun_bg_default_cfg(&cfg);
    if (in_cfg) {
        cfg = *in_cfg;
        if (!cfg.sys_root || !cfg.sys_root[0]) cfg.sys_root = "/";
        if (cfg.timeout_sec == 0u || cfg.timeout_sec > 900u) cfg.timeout_sec = DIJUN_BOOT_GUARD_DEFAULT_TIMEOUT;
        if (cfg.poll_ms < 5u || cfg.poll_ms > 5000u) cfg.poll_ms = DIJUN_BOOT_GUARD_DEFAULT_POLL_MS;
        if (cfg.stable_ticks == 0u) cfg.stable_ticks = DIJUN_BOOT_GUARD_STABLE_TICKS;
        if (cfg.crash_loop_limit < 2u) cfg.crash_loop_limit = DIJUN_BOOT_GUARD_CRASH_LOOP_MAX;
    }

    struct dijun_bg_result res;
    memset(&res, 0, sizeof(res));
    res.pre_enforce  = -1;
    res.post_enforce = -1;

    char enf_p[BG_PATH_MAX], ok_p[BG_PATH_MAX], avc_p[BG_PATH_MAX];
    char dis_p[BG_PATH_MAX], fpm_p[BG_PATH_MAX], st_p[BG_PATH_MAX], hb_p[BG_PATH_MAX];
    resolve_cfg_path(enf_p, sizeof(enf_p), cfg.enforce_file,      cfg.sys_root, DIJUN_BG_DEFAULT_ENFORCE_FILE);
    resolve_cfg_path(ok_p,  sizeof(ok_p),  cfg.ok_file,           cfg.sys_root, DIJUN_BG_DEFAULT_OK_FILE);
    resolve_cfg_path(avc_p, sizeof(avc_p), cfg.avc_out_file,      cfg.sys_root, DIJUN_BG_DEFAULT_AVC_OUT);
    resolve_cfg_path(dis_p, sizeof(dis_p), cfg.disable_flag_file, cfg.sys_root, DIJUN_BG_DEFAULT_DISABLE_FLAG);
    resolve_cfg_path(fpm_p, sizeof(fpm_p), cfg.force_perm_file,   cfg.sys_root, DIJUN_BG_DEFAULT_FORCE_PERM);
    resolve_cfg_path(st_p,  sizeof(st_p),  cfg.state_json_file,   cfg.sys_root, DIJUN_BG_DEFAULT_STATE_JSON);
    resolve_cfg_path(hb_p,  sizeof(hb_p),  cfg.heartbeat_file,    cfg.sys_root, DIJUN_BG_DEFAULT_HEARTBEAT);

    if (cfg.dry_run) {
        res.outcome = DIJUN_BG_OUTCOME_DRY_RUN;
        bg_str_copy(res.reason, sizeof(res.reason), "dry_run_ok");
        if (out_res) *out_res = res;
        return 0;
    }

    res.pre_enforce = bg_read_enforce(enf_p);
    uint64_t t_start = bg_mono_ms();
    uint64_t t_last_hb = t_start;
    uint64_t timeout_ms = (uint64_t)cfg.timeout_sec * 1000ULL;

    char last_hb_val[64] = "";
    if (bg_read_bounded(hb_p, last_hb_val, sizeof(last_hb_val), NULL) == 0) {
        trim_crlf(last_hb_val);
    }

    pid_t prev_pids[6] = { 0, 0, 0, 0, 0, 0 };
    uint32_t respawns[6] = { 0, 0, 0, 0, 0, 0 };
    static const char *const kSvcNames[6] = {
        "sceneboard", "foundation", "composer_host",
        "riladapter_host", "useriam", "user_auth_host"
    };
    uint64_t prev_frames = 0ULL;
    uint32_t healthy_streak = 0u;

    for (;;) {
        /* 1. Recovery one-click reset flag / emergency force-permissive check */
        if (access(dis_p, F_OK) == 0 || access(fpm_p, F_OK) == 0) {
            (void)bg_write_enforce(enf_p, 0);
            bg_bri_zero(&cfg);
            res.avc_lines_captured = capture_avc_log(&cfg, avc_p);
            res.post_enforce       = bg_read_enforce(enf_p);
            res.elapsed_ms         = (uint32_t)(bg_mono_ms() - t_start);
            res.outcome            = DIJUN_BG_OUTCOME_RECOVERY_RESET;
            bg_str_copy(res.reason, sizeof(res.reason),
                        access(dis_p, F_OK) == 0 ? "recovery_disable_enforcing" : "force_permissive_flag");
            write_guard_state_json(st_p, &cfg, &res);
            if (out_res) *out_res = res;
            return (int)res.outcome;
        }

        /* 2. Heartbeat renewal check */
        char cur_hb[64] = "";
        if (bg_read_bounded(hb_p, cur_hb, sizeof(cur_hb), NULL) == 0) {
            trim_crlf(cur_hb);
            if (cur_hb[0] != '\0' && strcmp(cur_hb, last_hb_val) != 0) {
                bg_str_copy(last_hb_val, sizeof(last_hb_val), cur_hb);
                res.heartbeats_seen++;
                t_last_hb = bg_mono_ms();
            }
        }

        /* 3. Inspect all 5 core vital signs */
        struct dijun_bg_vitals v;
        (void)dijun_bg_check_vitals(cfg.sys_root, &prev_frames, &v);
        res.last_vitals = v;

        pid_t cur_pids[6] = {
            v.sceneboard_pid, v.foundation_pid, v.composer_pid,
            v.ril_pid, v.useriam_pid, v.user_auth_host_pid
        };
        int crash_idx = -1;
        for (int i = 0; i < 6; ++i) {
            if (prev_pids[i] > 1 && cur_pids[i] > 1 && cur_pids[i] != prev_pids[i]) {
                respawns[i]++;
                if (respawns[i] > res.max_respawns) {
                    res.max_respawns = respawns[i];
                }
                if (respawns[i] >= cfg.crash_loop_limit) {
                    crash_idx = i;
                }
            }
            if (cur_pids[i] > 1) {
                prev_pids[i] = cur_pids[i];
            }
        }

        if (crash_idx >= 0) {
            (void)bg_write_enforce(enf_p, 0);
            bg_bri_zero(&cfg);
            res.avc_lines_captured = capture_avc_log(&cfg, avc_p);
            res.post_enforce       = bg_read_enforce(enf_p);
            res.elapsed_ms         = (uint32_t)(bg_mono_ms() - t_start);
            res.outcome            = DIJUN_BG_OUTCOME_CRASHLOOP_RESCUE;
            snprintf(res.reason, sizeof(res.reason), "crash_loop_%s", kSvcNames[crash_idx]);
            write_guard_state_json(st_p, &cfg, &res);
            if (out_res) *out_res = res;
            return (int)res.outcome;
        }

        if (v.all_healthy) {
            healthy_streak++;
            if (healthy_streak >= cfg.stable_ticks) {
                res.post_enforce = bg_read_enforce(enf_p);
                res.elapsed_ms   = (uint32_t)(bg_mono_ms() - t_start);
                char ok_body[512];
                int okn = snprintf(
                    ok_body, sizeof(ok_body),
                    "{\"status\":\"BOOT_ENFORCING_OK\",\"version\":\"%s\","
                    "\"enforce\":%d,\"elapsed_ms\":%u,\"heartbeats\":%u,"
                    "\"sceneboard_pid\":%d,\"foundation_pid\":%d,\"composer_pid\":%d,"
                    "\"ril_pid\":%d,\"useriam_pid\":%d,\"user_auth_host_pid\":%d}\n",
                    DIJUN_BOOT_GUARD_VERSION,
                    res.post_enforce,
                    res.elapsed_ms,
                    res.heartbeats_seen,
                    (int)v.sceneboard_pid, (int)v.foundation_pid, (int)v.composer_pid,
                    (int)v.ril_pid, (int)v.useriam_pid, (int)v.user_auth_host_pid);
                if (okn > 0 && (size_t)okn < sizeof(ok_body)) {
                    res.ok_marker_written = (bg_write_atomic(ok_p, ok_body, (size_t)okn, 0644) == 0);
                }
                res.outcome = DIJUN_BG_OUTCOME_OK;
                bg_str_copy(res.reason, sizeof(res.reason), "all_5_vitals_healthy");
                write_guard_state_json(st_p, &cfg, &res);
                if (out_res) *out_res = res;
                return 0;
            }
        } else {
            healthy_streak = 0u;
        }

        uint64_t now = bg_mono_ms();
        if (g_bg_stop || (now >= t_last_hb && (now - t_last_hb) >= timeout_ms)) {
            (void)bg_write_enforce(enf_p, 0);
            bg_bri_zero(&cfg);
            res.avc_lines_captured = capture_avc_log(&cfg, avc_p);
            res.post_enforce       = bg_read_enforce(enf_p);
            res.elapsed_ms         = (uint32_t)(now - t_start);
            res.outcome            = DIJUN_BG_OUTCOME_TIMEOUT_RESCUE;
            snprintf(res.reason, sizeof(res.reason),
                     g_bg_stop ? "signal_rescue" : "timeout_missing_%s",
                     v.missing_summary[0] ? v.missing_summary : "unknown");
            write_guard_state_json(st_p, &cfg, &res);
            if (out_res) *out_res = res;
            return (int)res.outcome;
        }

        bg_sleep_ms(cfg.poll_ms);
    }
}

#ifndef DIJUN_ENFORCING_BOOT_GUARD_LIB_ONLY
int main(int argc, char **argv)
{
    struct dijun_bg_cfg cfg;
    dijun_bg_default_cfg(&cfg);
    if (getenv("FORCE_DRY_RUN") && strcmp(getenv("FORCE_DRY_RUN"), "1") == 0) {
        cfg.dry_run = true;
    }

    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--version") == 0) {
            printf("dijun_enforcing_boot_guard %s\n", DIJUN_BOOT_GUARD_VERSION);
            return 0;
        } else if (strcmp(a, "--dry-run") == 0) {
            cfg.dry_run = true;
        } else if (strcmp(a, "--keep-screen") == 0) {
            cfg.keep_screen = true;
        } else if (strcmp(a, "--timeout") == 0 && i + 1 < argc) {
            cfg.timeout_sec = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strncmp(a, "--timeout=", 10) == 0) {
            cfg.timeout_sec = (uint32_t)strtoul(a + 10, NULL, 10);
        } else if (strcmp(a, "--poll-ms") == 0 && i + 1 < argc) {
            cfg.poll_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strncmp(a, "--poll-ms=", 10) == 0) {
            cfg.poll_ms = (uint32_t)strtoul(a + 10, NULL, 10);
        } else if (strcmp(a, "--stable-ticks") == 0 && i + 1 < argc) {
            cfg.stable_ticks = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(a, "--crash-limit") == 0 && i + 1 < argc) {
            cfg.crash_loop_limit = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(a, "--sys-root") == 0 && i + 1 < argc) {
            cfg.sys_root = argv[++i];
        } else if (strcmp(a, "--enforce-file") == 0 && i + 1 < argc) {
            cfg.enforce_file = argv[++i];
        } else if (strcmp(a, "--ok-file") == 0 && i + 1 < argc) {
            cfg.ok_file = argv[++i];
        } else if (strcmp(a, "--avc-out") == 0 && i + 1 < argc) {
            cfg.avc_out_file = argv[++i];
        } else if (strcmp(a, "--avc-source") == 0 && i + 1 < argc) {
            cfg.avc_source_file = argv[++i];
        } else if (strcmp(a, "--disable-flag") == 0 && i + 1 < argc) {
            cfg.disable_flag_file = argv[++i];
        } else if (strcmp(a, "--state-json") == 0 && i + 1 < argc) {
            cfg.state_json_file = argv[++i];
        } else if (strcmp(a, "--heartbeat-file") == 0 && i + 1 < argc) {
            cfg.heartbeat_file = argv[++i];
        } else if (strcmp(a, "--bri-file") == 0 && i + 1 < argc) {
            cfg.bri_file = argv[++i];
        } else {
            fprintf(stderr, "Usage: %s [--dry-run] [--version] [--timeout 90] [--poll-ms 1000] "
                            "[--stable-ticks 2] [--crash-limit 3] [--sys-root /] [--keep-screen]\n",
                    argv[0]);
            return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_bg_signal);
    signal(SIGINT, on_bg_signal);

    struct dijun_bg_result res;
    int rc = dijun_bg_run(&cfg, &res);
    printf("BOOT_GUARD outcome=%d reason=%s pre_enforce=%d post_enforce=%d "
           "elapsed_ms=%u hb=%u avc=%u ok_written=%d missing=%s\n",
           rc, res.reason, res.pre_enforce, res.post_enforce,
           res.elapsed_ms, res.heartbeats_seen, res.avc_lines_captured,
           res.ok_marker_written ? 1 : 0,
           res.last_vitals.missing_summary[0] ? res.last_vitals.missing_summary : "none");
    return rc;
}
#endif
