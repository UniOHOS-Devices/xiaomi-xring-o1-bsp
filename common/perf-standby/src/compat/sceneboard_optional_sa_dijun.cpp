/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sceneboard_optional_sa_dijun.cpp -- Wave 4.6 P1 KEEP_STOCK_SCENEBOARD Adapter
 *
 * Strict KEEP_STOCK_SCENEBOARD policy:
 *   - Zero modifications to stock /system/app/SceneBoard/SceneBoard.hap (daaa41c5...).
 *   - Loaded via LD_PRELOAD; activates ONLY when /proc/self/cmdline == "com.ohos.sceneboard".
 *   - Intercepts OHOS::SystemAbilityManagerProxy::CheckSystemAbility(int, bool&, int&)
 *     matching .115 libsamgr_proxy.z.so AArch64 x8 indirect-return ABI (RemoteRefCarrier).
 *   - ALWAYS invokes the real RTLD_NEXT CheckSystemAbility IPC first.
 *   - If the SA is alive (non-null pointer, e.g., eager pasteboard_service SA 3701),
 *     the real object is returned untouched with zero interference.
 *   - ONLY when the real call returns nullptr AND the SA ID is in the dijun optional
 *     allowlist, *error is set to 1 so SceneBoard exits its synchronous retry loop cleanly
 *     without fabricating fake proxy objects or spinning standby CPU/hilogd.
 *
 * Thread-safe (TSan clean), zero FD leak, zero abort/fchmod/emutls, rate-limited HiLog.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace {

constexpr size_t kMaxAllowlistEntries = 64;
constexpr size_t kMaxConfigBytes = 4096;
constexpr uint64_t kConfigReloadIntervalMs = 1000ULL;
constexpr uint64_t kLogCooldownMs = 60000ULL;

constexpr const char *kTargetSym =
    "_ZN4OHOS25SystemAbilityManagerProxy18CheckSystemAbilityEiRbRi";

constexpr const char *kDefaultListPaths[] = {
    "/data/vendor/dijun/sceneboard_optional_sa.list",
    "/vendor/etc/dijun/sceneboard_optional_sa.list",
    "/compat/etc/sceneboard-optional-sa.list",
};

struct AllowlistCache {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int ids[kMaxAllowlistEntries] = {};
    uint64_t last_log_ms[kMaxAllowlistEntries] = {};
    size_t count = 0;
    uint64_t last_stat_ms = 0;
    time_t last_mtime_sec = 0;
    long last_mtime_nsec = 0;
    off_t last_size = -1;
    int active_path_idx = -1;
    bool loaded_once = false;
    uint64_t intercept_hits = 0;
    uint64_t passthrough_hits = 0;
    uint64_t reload_count = 0;
};

static AllowlistCache g_cache;
static void *g_next_check = nullptr;
static void *g_hilog_print = nullptr;

static pthread_once_t g_proc_once = PTHREAD_ONCE_INIT;
static int g_is_sceneboard = 0;

#ifdef DIJUN_OPTIONAL_SA_TEST
static pthread_mutex_t g_test_override_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_test_cmdline_path[256] = {};
static char g_test_list_path[256] = {};
static void *g_test_next_fn = nullptr;
static void *g_test_hilog_fn = nullptr;
static int g_test_override_proc_flag = -1; /* -1=read cmdline, 0=false, 1=true */
#endif

static uint64_t monotonic_ms()
{
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static bool read_cmdline_is_sceneboard(const char *path)
{
    char cmd[128] = {};
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
    close(fd);
    if (n <= 0) {
        return false;
    }
    cmd[n] = '\0';
    return strcmp(cmd, "com.ohos.sceneboard") == 0;
}

static void init_proc_identity()
{
    g_is_sceneboard = read_cmdline_is_sceneboard("/proc/self/cmdline") ? 1 : 0;
}

static bool is_sceneboard_process()
{
#ifdef DIJUN_OPTIONAL_SA_TEST
    pthread_mutex_lock(&g_test_override_mu);
    int flag = g_test_override_proc_flag;
    char cpath[256];
    memcpy(cpath, g_test_cmdline_path, sizeof(cpath));
    pthread_mutex_unlock(&g_test_override_mu);
    if (flag >= 0) {
        return flag != 0;
    }
    if (cpath[0] != '\0') {
        return read_cmdline_is_sceneboard(cpath);
    }
#endif
    pthread_once(&g_proc_once, init_proc_identity);
    return g_is_sceneboard != 0;
}

static size_t parse_allowlist_text(const char *text, size_t len, int *out_ids, size_t max_ids)
{
    size_t count = 0;
    size_t pos = 0;
    while (pos < len && count < max_ids) {
        /* Find end of current line */
        size_t line_end = pos;
        while (line_end < len && text[line_end] != '\n') {
            line_end++;
        }
        const char *p = text + pos;
        const char *end = text + line_end;
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\r')) {
            p++;
        }
        while (p < end) {
            if (*p == '#') {
                break;
            }
            if (*p == ' ' || *p == '\t' || *p == '\r' || *p == ',') {
                p++;
                continue;
            }
            char tok[32];
            size_t tlen = 0;
            while (p < end && *p != ' ' && *p != '\t' && *p != '\r' && *p != ',' && *p != '#') {
                if (tlen + 1 < sizeof(tok)) {
                    tok[tlen++] = *p;
                } else {
                    /* Token too long -> malformed token, skip rest of line */
                    tlen = 0;
                    break;
                }
                p++;
            }
            if (tlen == 0) {
                break;
            }
            tok[tlen] = '\0';
            char *num_end = nullptr;
            errno = 0;
            long val = strtol(tok, &num_end, 10);
            if (errno == 0 && num_end != tok && *num_end == '\0' && val > 0 && val <= 0x7fffffffL) {
                bool dup = false;
                for (size_t k = 0; k < count; k++) {
                    if (out_ids[k] == static_cast<int>(val)) {
                        dup = true;
                        break;
                    }
                }
                if (!dup && count < max_ids) {
                    out_ids[count++] = static_cast<int>(val);
                }
            }
        }
        pos = (line_end < len) ? (line_end + 1) : len;
    }
    return count;
}

static bool resolve_active_list_path(char *out_path, size_t cap, int *out_idx, struct stat *out_st)
{
#ifdef DIJUN_OPTIONAL_SA_TEST
    pthread_mutex_lock(&g_test_override_mu);
    char tpath[256];
    memcpy(tpath, g_test_list_path, sizeof(tpath));
    pthread_mutex_unlock(&g_test_override_mu);
    if (tpath[0] != '\0') {
        if (stat(tpath, out_st) == 0 && S_ISREG(out_st->st_mode)) {
            strncpy(out_path, tpath, cap - 1);
            out_path[cap - 1] = '\0';
            *out_idx = 99;
            return true;
        }
        return false;
    }
#endif
    const size_t npaths = sizeof(kDefaultListPaths) / sizeof(kDefaultListPaths[0]);
    for (size_t i = 0; i < npaths; i++) {
        if (stat(kDefaultListPaths[i], out_st) == 0 && S_ISREG(out_st->st_mode)) {
            strncpy(out_path, kDefaultListPaths[i], cap - 1);
            out_path[cap - 1] = '\0';
            *out_idx = static_cast<int>(i);
            return true;
        }
    }
    return false;
}

static bool check_allowlist_and_should_log(int sa_id, bool *out_should_log)
{
    *out_should_log = false;
    uint64_t now = monotonic_ms();

    pthread_mutex_lock(&g_cache.mu);
    bool need_stat = !g_cache.loaded_once ||
                     now < g_cache.last_stat_ms ||
                     (now - g_cache.last_stat_ms) >= kConfigReloadIntervalMs;
    if (need_stat) {
        g_cache.last_stat_ms = now;
        char path[256] = {};
        int idx = -1;
        struct stat st;
        if (!resolve_active_list_path(path, sizeof(path), &idx, &st)) {
            g_cache.count = 0;
            g_cache.active_path_idx = -1;
            g_cache.last_size = -1;
            g_cache.loaded_once = true;
        } else {
            bool changed = !g_cache.loaded_once ||
                           idx != g_cache.active_path_idx ||
                           st.st_mtim.tv_sec != g_cache.last_mtime_sec ||
                           st.st_mtim.tv_nsec != g_cache.last_mtime_nsec ||
                           st.st_size != g_cache.last_size;
            if (changed) {
                int fd = open(path, O_RDONLY | O_CLOEXEC);
                if (fd >= 0) {
                    char buf[kMaxConfigBytes];
                    ssize_t n = read(fd, buf, sizeof(buf) - 1);
                    close(fd);
                    if (n > 0 && n < static_cast<ssize_t>(sizeof(buf) - 1)) {
                        buf[n] = '\0';
                        int new_ids[kMaxAllowlistEntries] = {};
                        size_t new_cnt = parse_allowlist_text(
                            buf, static_cast<size_t>(n), new_ids, kMaxAllowlistEntries);
                        uint64_t new_log_ms[kMaxAllowlistEntries] = {};
                        for (size_t i = 0; i < new_cnt; i++) {
                            for (size_t j = 0; j < g_cache.count; j++) {
                                if (g_cache.ids[j] == new_ids[i]) {
                                    new_log_ms[i] = g_cache.last_log_ms[j];
                                    break;
                                }
                            }
                        }
                        memcpy(g_cache.ids, new_ids, sizeof(new_ids));
                        memcpy(g_cache.last_log_ms, new_log_ms, sizeof(new_log_ms));
                        g_cache.count = new_cnt;
                    } else {
                        g_cache.count = 0;
                    }
                    g_cache.active_path_idx = idx;
                    g_cache.last_mtime_sec = st.st_mtim.tv_sec;
                    g_cache.last_mtime_nsec = st.st_mtim.tv_nsec;
                    g_cache.last_size = st.st_size;
                    g_cache.loaded_once = true;
                    g_cache.reload_count++;
                }
            }
        }
    }

    bool matched = false;
    for (size_t i = 0; i < g_cache.count; i++) {
        if (g_cache.ids[i] == sa_id) {
            matched = true;
            g_cache.intercept_hits++;
            if (g_cache.last_log_ms[i] == 0ULL ||
                now < g_cache.last_log_ms[i] ||
                (now - g_cache.last_log_ms[i]) >= kLogCooldownMs) {
                g_cache.last_log_ms[i] = (now > 0ULL) ? now : 1ULL;
                *out_should_log = true;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_cache.mu);
    return matched;
}

using HiLogPrintFn = int (*)(int, int, unsigned int, const char *, const char *, ...);

static HiLogPrintFn resolve_hilog_print()
{
#ifdef DIJUN_OPTIONAL_SA_TEST
    pthread_mutex_lock(&g_test_override_mu);
    void *tfn = g_test_hilog_fn;
    pthread_mutex_unlock(&g_test_override_mu);
    if (tfn) {
        return reinterpret_cast<HiLogPrintFn>(tfn);
    }
#endif
    void *fn = __atomic_load_n(&g_hilog_print, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = dlsym(RTLD_DEFAULT, "HiLogPrint");
        if (fn) {
            __atomic_store_n(&g_hilog_print, fn, __ATOMIC_RELEASE);
        }
    }
    return reinterpret_cast<HiLogPrintFn>(fn);
}

} // namespace

// ABI carrier matching OHOS::sptr<IRemoteObject> (single pointer + nontrivial destructor =>
// AArch64 x8 indirect-result return convention, verified against .115 libsamgr_proxy.z.so:0x20f0c).
// Never acquires/releases extra refcounts; donor constructs result and caller destroys it.
struct RemoteRefCarrier {
    void *pointer = nullptr;
    ~RemoteRefCarrier() {}
};

using NextCheckFn = RemoteRefCarrier (*)(void *, int, bool *, int *);

#ifdef DIJUN_OPTIONAL_SA_TEST
extern "C" void dijun_optional_sa_test_reset(
    const char *cmdline_path,
    const char *list_path,
    int force_sceneboard_flag,
    void *next_fn,
    void *hilog_fn)
{
    pthread_mutex_lock(&g_test_override_mu);
    memset(g_test_cmdline_path, 0, sizeof(g_test_cmdline_path));
    memset(g_test_list_path, 0, sizeof(g_test_list_path));
    if (cmdline_path) {
        strncpy(g_test_cmdline_path, cmdline_path, sizeof(g_test_cmdline_path) - 1);
    }
    if (list_path) {
        strncpy(g_test_list_path, list_path, sizeof(g_test_list_path) - 1);
    }
    g_test_override_proc_flag = force_sceneboard_flag;
    g_test_next_fn = next_fn;
    g_test_hilog_fn = hilog_fn;
    pthread_mutex_unlock(&g_test_override_mu);

    pthread_mutex_lock(&g_cache.mu);
    memset(g_cache.ids, 0, sizeof(g_cache.ids));
    memset(g_cache.last_log_ms, 0, sizeof(g_cache.last_log_ms));
    g_cache.count = 0;
    g_cache.last_stat_ms = 0;
    g_cache.last_mtime_sec = 0;
    g_cache.last_mtime_nsec = 0;
    g_cache.last_size = -1;
    g_cache.active_path_idx = -1;
    g_cache.loaded_once = false;
    g_cache.intercept_hits = 0;
    g_cache.passthrough_hits = 0;
    g_cache.reload_count = 0;
    pthread_mutex_unlock(&g_cache.mu);

    __atomic_store_n(&g_next_check, nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&g_hilog_print, nullptr, __ATOMIC_RELEASE);
}

extern "C" void dijun_optional_sa_test_force_expire_stat()
{
    pthread_mutex_lock(&g_cache.mu);
    g_cache.last_stat_ms = 0;
    pthread_mutex_unlock(&g_cache.mu);
}

extern "C" void dijun_optional_sa_test_stats(
    uint64_t *out_intercepts,
    uint64_t *out_passthroughs,
    uint64_t *out_reloads,
    size_t *out_count)
{
    pthread_mutex_lock(&g_cache.mu);
    if (out_intercepts) *out_intercepts = g_cache.intercept_hits;
    if (out_passthroughs) *out_passthroughs = g_cache.passthrough_hits;
    if (out_reloads) *out_reloads = g_cache.reload_count;
    if (out_count) *out_count = g_cache.count;
    pthread_mutex_unlock(&g_cache.mu);
}
#endif

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wreturn-type-c-linkage"
#endif
extern "C" __attribute__((visibility("default")))
RemoteRefCarrier dijun_sceneboard_optional_check(void *, int, bool *, int *)
    __asm__("_ZN4OHOS25SystemAbilityManagerProxy18CheckSystemAbilityEiRbRi");

extern "C" __attribute__((visibility("default")))
RemoteRefCarrier dijun_sceneboard_optional_check(void *self, int id, bool *exists, int *error)
{
    void *symbol = nullptr;
#ifdef DIJUN_OPTIONAL_SA_TEST
    pthread_mutex_lock(&g_test_override_mu);
    symbol = g_test_next_fn;
    pthread_mutex_unlock(&g_test_override_mu);
#endif
    if (!symbol) {
        symbol = __atomic_load_n(&g_next_check, __ATOMIC_ACQUIRE);
    }
    if (!symbol) {
        symbol = dlsym(RTLD_NEXT, kTargetSym);
        if (symbol) {
            __atomic_store_n(&g_next_check, symbol, __ATOMIC_RELEASE);
        }
    }
    if (!symbol) {
        if (exists) {
            *exists = false;
        }
        if (error) {
            *error = 1;
        }
        return {};
    }

    RemoteRefCarrier result = reinterpret_cast<NextCheckFn>(symbol)(self, id, exists, error);
    if (result.pointer) {
        pthread_mutex_lock(&g_cache.mu);
        g_cache.passthrough_hits++;
        pthread_mutex_unlock(&g_cache.mu);
        return result;
    }

    if (error && is_sceneboard_process()) {
        bool should_log = false;
        if (check_allowlist_and_should_log(id, &should_log)) {
            *error = 1;
            if (should_log) {
                HiLogPrintFn print_fn = resolve_hilog_print();
                if (print_fn) {
                    print_fn(3, 5, 0xD001810U, "DIJUN_OPTIONAL_SA",
                             "absent optional SA %{public}d: stop SceneBoard retry", id);
                }
            }
        }
    }
    return result;
}
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
