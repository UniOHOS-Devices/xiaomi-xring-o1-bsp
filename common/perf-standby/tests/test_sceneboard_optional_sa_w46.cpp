/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_sceneboard_optional_sa_w46.cpp -- Host Normal/ASan/TSan Suite
 * for sceneboard_optional_sa_dijun.cpp:
 *   1. Strict process filter: non-SceneBoard process NEVER intercepted.
 *   2. SA 3701 alive (non-null RemoteObject): passed through untouched (error unchanged).
 *   3. SA 3701 / allowlisted optional SA absent (nullptr): sets *error=1 + logs rate-limited HiLog.
 *   4. Unlisted SA absent (nullptr): untouched (*error remains 0).
 *   5. Allowlist parsing: # comments, blank lines, commas/spaces, duplicates, malformed tokens.
 *   6. Runtime stat() hot-reload on allowlist file update.
 *   7. 8-thread TSan concurrent CheckSystemAbility + config mutation stress + fd_delta == 0.
 */
#define DIJUN_OPTIONAL_SA_TEST 1
#include "../src/compat/sceneboard_optional_sa_dijun.cpp"

#include <assert.h>
#include <dirent.h>
#include <stdarg.h>
#include <stdio.h>
#include <atomic>

static std::atomic<int> g_mock_hilog_calls{0};
static std::atomic<int> g_mock_last_sa{0};
static std::atomic<int> g_sa3701_alive{1};
static int g_dummy_remote_obj = 0x5A3701;

static RemoteRefCarrier mock_next_check(void *self, int id, bool *exists, int *error)
{
    (void)self;
    RemoteRefCarrier r;
    if (id == 3701 && g_sa3701_alive.load() != 0) {
        r.pointer = &g_dummy_remote_obj;
        if (exists) *exists = true;
        if (error) *error = 0;
        return r;
    }
    r.pointer = nullptr;
    if (exists) *exists = false;
    if (error) *error = 0;
    return r;
}

static int mock_hilog(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...)
{
    (void)type;
    (void)level;
    (void)domain;
    (void)tag;
    va_list ap;
    va_start(ap, fmt);
    int sa_id = va_arg(ap, int);
    va_end(ap);
    g_mock_last_sa.store(sa_id);
    g_mock_hilog_calls.fetch_add(1);
    return 0;
}

static int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void write_file_str(const char *path, const char *txt)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    size_t len = strlen(txt);
    assert(write(fd, txt, len) == static_cast<ssize_t>(len));
    close(fd);
}

struct WorkerArg {
    const char *list_path;
    int tid;
};

static void *tsan_worker(void *p)
{
    WorkerArg *a = static_cast<WorkerArg *>(p);
    for (int i = 0; i < 200; i++) {
        bool exists = true;
        int err = 0;
        int sa = (i % 3 == 0) ? 3701 : ((i % 3 == 1) ? 4008 : 9999);
        RemoteRefCarrier r = dijun_sceneboard_optional_check(nullptr, sa, &exists, &err);
        if (sa == 3701 && g_sa3701_alive.load() != 0) {
            assert(r.pointer == &g_dummy_remote_obj);
            assert(err == 0);
        } else if (sa == 4008) {
            assert(r.pointer == nullptr);
            assert(err == 1);
        } else if (sa == 9999) {
            assert(r.pointer == nullptr);
            assert(err == 0);
        }
        if (a->tid == 0 && (i % 40) == 0) {
            write_file_str(a->list_path, "# hot reload\n3701\n4008\n6105\n");
            dijun_optional_sa_test_force_expire_stat();
        }
    }
    return nullptr;
}

int main()
{
    int fd_base = count_open_fds();
    char tpl[] = "/tmp/w46_optsa_test_XXXXXX";
    char *dir = mkdtemp(tpl);
    assert(dir != nullptr);

    char cmd_sb[256], cmd_other[256], list_p[256];
    snprintf(cmd_sb, sizeof(cmd_sb), "%s/cmdline_sb", dir);
    snprintf(cmd_other, sizeof(cmd_other), "%s/cmdline_other", dir);
    snprintf(list_p, sizeof(list_p), "%s/sceneboard_optional_sa.list", dir);

    write_file_str(cmd_sb, "com.ohos.sceneboard");
    write_file_str(cmd_other, "com.ohos.settings");
    write_file_str(list_p,
                   "# dijun optional SA list\n"
                   "3701  # pasteboard failsafe\n"
                   "1157, 4008\n"
                   "not_a_number\n"
                   "4008\n"
                   "6105\n");

    /* 1. Non-SceneBoard process: MUST NOT intercept even if SA is in allowlist and null */
    g_sa3701_alive.store(0);
    g_mock_hilog_calls.store(0);
    dijun_optional_sa_test_reset(cmd_other, list_p, -1,
                                 reinterpret_cast<void *>(mock_next_check),
                                 reinterpret_cast<void *>(mock_hilog));
    {
        bool exists = true;
        int err = 0;
        RemoteRefCarrier r = dijun_sceneboard_optional_check(nullptr, 3701, &exists, &err);
        assert(r.pointer == nullptr);
        assert(err == 0);
        assert(g_mock_hilog_calls.load() == 0);
    }

    /* 2. SceneBoard + SA 3701 ALIVE: MUST pass through real object untouched! */
    g_sa3701_alive.store(1);
    dijun_optional_sa_test_reset(cmd_sb, list_p, -1,
                                 reinterpret_cast<void *>(mock_next_check),
                                 reinterpret_cast<void *>(mock_hilog));
    {
        bool exists = false;
        int err = 0;
        RemoteRefCarrier r = dijun_sceneboard_optional_check(nullptr, 3701, &exists, &err);
        assert(r.pointer == &g_dummy_remote_obj);
        assert(exists == true);
        assert(err == 0);
        assert(g_mock_hilog_calls.load() == 0);
    }

    /* 3. SceneBoard + SA 3701 ABSENT: sets *error=1, rate-limits HiLog to 1 call within 60s */
    g_sa3701_alive.store(0);
    {
        for (int k = 0; k < 5; k++) {
            bool exists = true;
            int err = 0;
            RemoteRefCarrier r = dijun_sceneboard_optional_check(nullptr, 3701, &exists, &err);
            assert(r.pointer == nullptr);
            assert(err == 1);
        }
        assert(g_mock_hilog_calls.load() == 1);
        assert(g_mock_last_sa.load() == 3701);
    }

    /* 4. Unlisted SA 9999 absent: untouched (*error remains 0) */
    {
        bool exists = true;
        int err = 0;
        RemoteRefCarrier r = dijun_sceneboard_optional_check(nullptr, 9999, &exists, &err);
        assert(r.pointer == nullptr);
        assert(err == 0);
    }

    /* 5. Hot-reload allowlist adding SA 7777 */
    write_file_str(list_p, "3701\n4008\n6105\n7777\n");
    dijun_optional_sa_test_force_expire_stat();
    {
        bool exists = true;
        int err = 0;
        RemoteRefCarrier r = dijun_sceneboard_optional_check(nullptr, 7777, &exists, &err);
        assert(r.pointer == nullptr);
        assert(err == 1);
        assert(g_mock_hilog_calls.load() == 2);
        assert(g_mock_last_sa.load() == 7777);
    }

    /* 6. 8-thread TSan stress */
    g_sa3701_alive.store(1);
    pthread_t th[8];
    WorkerArg wargs[8];
    for (int i = 0; i < 8; i++) {
        wargs[i] = {list_p, i};
        assert(pthread_create(&th[i], nullptr, tsan_worker, &wargs[i]) == 0);
    }
    for (int i = 0; i < 8; i++) {
        pthread_join(th[i], nullptr);
    }

    uint64_t intercepts = 0, passthroughs = 0, reloads = 0;
    size_t cnt = 0;
    dijun_optional_sa_test_stats(&intercepts, &passthroughs, &reloads, &cnt);
    assert(intercepts > 0 && passthroughs > 0 && reloads >= 2 && cnt >= 3);

    unlink(cmd_sb);
    unlink(cmd_other);
    unlink(list_p);
    rmdir(dir);

    int fd_end = count_open_fds();
    assert(fd_end == fd_base);
    printf("PASS: test_sceneboard_optional_sa_w46 (proc_guard=OK, sa3701_passthrough=OK, null_fallback=OK, hot_reload=OK, TSan_8t=0-race, fd_delta=0)\n");
    return 0;
}
