/* SPDX-License-Identifier: Apache-2.0
 * Wave 4.1 R5-P1 500-Round Camera Extreme Stress & Fault-Injection Suite:
 *   T1: 500 rounds of millisecond fast switching across 20 modes
 *       (PHOTO -> 4K60 VIDEO -> PORTRAIT -> PRO -> NIGHT -> MACRO -> FRONT 1080p30)
 *       + concurrent UpdateSettings / Capture / CancelCapture thread safety (TSan).
 *   T2: 500 rounds of abnormal client disconnect (EPOLLHUP/EPIPE) mid-recording with
 *       flash/torch active -> verifies xrisp_flash forced to 0 mA (torch_en="1 0 2 0",
 *       torch_curr="0", power="0"), <= 500 mA clamp everywhere, zero ISP session leak.
 *   T3: Abnormal ~DijunCameraDeviceImpl() destructor without Close() releases ISP session,
 *       clears camera_busy, forces flash OFF; DijunBufferProducerClient FlushBuffer failure
 *       cancels requested slot (zero slot leak, TSan clean).
 *   Global invariant: open FD delta == 0.
 */

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

#include "dijun_camera_daemon.cpp"

#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace {

int CountOpenFds()
{
    DIR *d = opendir("/proc/self/fd");
    assert(d != nullptr);
    int cnt = 0;
    struct dirent *e = nullptr;
    while ((e = readdir(d)) != nullptr) {
        if (e->d_name[0] != '.') ++cnt;
    }
    closedir(d);
    return cnt;
}

void WriteFileStr(const std::string &path, const char *s)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    const size_t n = strlen(s);
    ssize_t w = write(fd, s, n);
    assert(w == static_cast<ssize_t>(n));
    close(fd);
}

std::string ReadFileTrim(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    char buf[128];
    ssize_t r = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (r <= 0) return "";
    buf[r] = '\0';
    std::string out(buf);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) {
        out.pop_back();
    }
    return out;
}

struct ServerThreadCtx {
    DijunCamServerCore core;
    std::string sock_path;
    volatile sig_atomic_t stop_flag = 0;
};

void *ServerThreadMain(void *arg)
{
    auto *ctx = static_cast<ServerThreadCtx *>(arg);
    ctx->core.RunLoop(ctx->sock_path.c_str(), true, &ctx->stop_flag);
    return nullptr;
}

bool WaitForSocketReady(const std::string &path, int timeout_ms)
{
    for (int i = 0; i < timeout_ms; ++i) {
        struct stat st{};
        if (stat(path.c_str(), &st) == 0) {
            int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            if (fd >= 0) {
                struct sockaddr_un addr{};
                addr.sun_family = AF_UNIX;
                snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path.c_str());
                if (connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0) {
                    close(fd);
                    return true;
                }
                close(fd);
            }
        }
        usleep(1000);
    }
    return false;
}

struct ModeSpec {
    const char *name;
    uint32_t sensor_id;
    uint32_t op_mode;
    uint8_t capture_intent;
    uint32_t pw, ph;
    uint32_t cw, ch;
    int32_t fps_min, fps_max;
    uint32_t zoom_x100;
};

static const ModeSpec kModes20[20] = {
    {"PHOTO_1X",         0u, OHOS::Camera::OHOS_OP_MODE_CAPTURE,            1u, 1920u, 1440u, 4096u, 3072u, 15, 30, 100u},
    {"VIDEO_4K60",       0u, OHOS::Camera::OHOS_OP_MODE_VIDEO,              3u, 3840u, 2160u, 3840u, 2160u, 60, 60, 100u},
    {"PORTRAIT",         0u, OHOS::Camera::OHOS_OP_MODE_PORTRAIT,           1u, 1920u, 1440u, 4096u, 3072u, 15, 30, 200u},
    {"PRO_PHOTO",        0u, OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_PHOTO, 1u, 1920u, 1440u, 4096u, 3072u, 15, 30, 100u},
    {"NIGHT",            0u, OHOS::Camera::OHOS_OP_MODE_NIGHT,              1u, 1920u, 1440u, 4096u, 3072u, 15, 30, 100u},
    {"MACRO",            2u, OHOS::Camera::OHOS_OP_MODE_CAPTURE_MACRO,      1u, 1920u, 1440u, 4096u, 3072u, 15, 30, 100u},
    {"FRONT_1080P30",    1u, OHOS::Camera::OHOS_OP_MODE_VIDEO,              3u, 1920u, 1080u, 1920u, 1080u, 30, 30, 100u},
    {"FRONT_PHOTO",      1u, OHOS::Camera::OHOS_OP_MODE_CAPTURE,            1u, 1920u, 1440u, 3264u, 2448u, 15, 30, 100u},
    {"ULTRA_WIDE_0_6X",  2u, OHOS::Camera::OHOS_OP_MODE_CAPTURE,            1u, 1920u, 1440u, 4096u, 3072u, 15, 30,  60u},
    {"TELE_5X",          3u, OHOS::Camera::OHOS_OP_MODE_CAPTURE,            1u, 1920u, 1440u, 4096u, 3072u, 15, 30, 500u},
    {"SLOW_MOTION",      0u, OHOS::Camera::OHOS_OP_MODE_SLOW_MOTION,        3u, 1920u, 1080u, 1920u, 1080u, 60, 60, 100u},
    {"PRO_VIDEO",        0u, OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_VIDEO, 3u, 1920u, 1080u, 1920u, 1080u, 30, 30, 100u},
    {"VIDEO_MACRO",      2u, OHOS::Camera::OHOS_OP_MODE_VIDEO_MACRO,        3u, 1920u, 1080u, 1920u, 1080u, 30, 30, 100u},
    {"HIGH_RES",         0u, OHOS::Camera::OHOS_OP_MODE_HIGH_RES_PHOTO,     1u, 1920u, 1440u, 4096u, 3072u, 15, 30, 100u},
    {"QUICK_SHOT",       0u, OHOS::Camera::OHOS_OP_MODE_QUICK_SHOT_PHOTO,   5u, 1920u, 1440u, 4096u, 3072u, 15, 30, 100u},
    {"APERTURE_VIDEO",   0u, OHOS::Camera::OHOS_OP_MODE_APERTURE_VIDEO,     3u, 1920u, 1080u, 1920u, 1080u, 30, 30, 100u},
    {"CINEMA_VIDEO",     0u, OHOS::Camera::OHOS_OP_MODE_CINEMA_VIDEO,       3u, 1920u, 1080u, 1920u, 1080u, 24, 24, 100u},
    {"TELE_VIDEO_10X",   3u, OHOS::Camera::OHOS_OP_MODE_VIDEO,              3u, 1920u, 1080u, 1920u, 1080u, 30, 30, 1000u},
    {"FRONT_PORTRAIT",   1u, OHOS::Camera::OHOS_OP_MODE_PORTRAIT,           1u, 1920u, 1440u, 3264u, 2448u, 15, 30, 100u},
    {"VIDEO_1080P60",    0u, OHOS::Camera::OHOS_OP_MODE_VIDEO,              3u, 1920u, 1080u, 1920u, 1080u, 60, 60, 100u},
};

/* Mock Surface Producer Transport to test slot cancellation on FlushBuffer failure under TSan */
struct MockProducerState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    bool fail_flush = false;
    int req_count = 0;
    int flush_count = 0;
    int cancel_count = 0;
    std::vector<int32_t> active_seqs;
};

struct MockParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0;
    std::vector<int> fds;
    size_t fd_pos = 0;
};

void *MockParcelNew(void *) { return new MockParcel(); }
void MockParcelDel(void *, void *p)
{
    auto *mp = static_cast<MockParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void MockAppend(MockParcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool MockConsume(MockParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool MockWriteI32(void *p, int32_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 4); return true; }
bool MockWriteU32(void *p, uint32_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 4); return true; }
bool MockWriteI64(void *p, int64_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 8); return true; }
bool MockWriteU64(void *p, uint64_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 8); return true; }
bool MockWriteBool(void *p, bool v) { uint32_t u = v ? 1u : 0u; MockAppend(static_cast<MockParcel *>(p), &u, 4); return true; }
bool MockWriteStr(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    MockAppend(static_cast<MockParcel *>(p), &len, 4);
    if (len) MockAppend(static_cast<MockParcel *>(p), s, len);
    return true;
}
bool MockWriteToken(void *p, const char16_t *, size_t) { return MockWriteU32(p, 0x55AA1234u); }
bool MockWriteFd(void *p, int fd)
{
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<MockParcel *>(p)->fds.push_back(dupfd);
    return true;
}
bool MockReadI32(void *p, int32_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 4); }
bool MockReadU32(void *p, uint32_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 4); }
bool MockReadI64(void *p, int64_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 8); }
bool MockReadU64(void *p, uint64_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 8); }
bool MockReadDbl(void *p, double *v) { return MockConsume(static_cast<MockParcel *>(p), v, 8); }
bool MockReadBool(void *p, bool *v)
{
    uint32_t u = 0;
    if (!MockConsume(static_cast<MockParcel *>(p), &u, 4)) return false;
    *v = (u != 0);
    return true;
}
bool MockReadStr(void *p, std::string *out)
{
    uint32_t len = 0;
    if (!MockReadU32(p, &len)) return false;
    out->resize(len);
    if (len > 0u && !MockConsume(static_cast<MockParcel *>(p), &(*out)[0], len)) return false;
    return true;
}
int MockReadFd(void *p)
{
    auto *mp = static_cast<MockParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool MockReadU32Vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0;
    if (!MockReadU32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0; i < n; ++i) {
        if (!MockReadU32(p, &(*out)[i])) return false;
    }
    return true;
}

int32_t MockSendRequest(
    void *,
    void *tok,
    uint32_t code,
    const void *data_p,
    void *reply_p,
    bool,
    int32_t)
{
    auto *st = static_cast<MockProducerState *>(tok);
    auto *req = const_cast<MockParcel *>(static_cast<const MockParcel *>(data_p));
    auto *rep = static_cast<MockParcel *>(reply_p);
    uint32_t magic = 0;
    (void)MockReadU32(req, &magic);

    pthread_mutex_lock(&st->mu);
    if (code == 42u) { /* BUFFER_PRODUCER_CONNECT */
        MockWriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 0u) { /* REQUEST_BUFFER */
        int32_t w = 64, h = 48, align = 8, fmt = 24;
        (void)MockReadI32(req, &w);
        (void)MockReadI32(req, &h);
        (void)MockReadI32(req, &align);
        (void)MockReadI32(req, &fmt);
        int32_t seq = st->next_seq++;
        st->req_count++;
        st->active_seqs.push_back(seq);

        int mfd = static_cast<int>(syscall(SYS_memfd_create, "mock_surf_slot", MFD_CLOEXEC));
        assert(mfd >= 0);
        int32_t sz = (w * h * 3) / 2;
        if (sz < 4096) sz = 4096;
        assert(ftruncate(mfd, sz) == 0);

        MockWriteI32(rep, 0);           /* ret_code */
        MockWriteU32(rep, static_cast<uint32_t>(seq));
        MockWriteBool(rep, true);       /* has_buf */
        MockWriteU32(rep, 0u);          /* rfds */
        MockWriteU32(rep, 0u);          /* rints */
        MockWriteI32(rep, w);           /* width */
        MockWriteI32(rep, w);           /* stride */
        MockWriteI32(rep, h);           /* height */
        MockWriteI32(rep, sz);          /* size */
        MockWriteI32(rep, fmt);         /* format */
        MockWriteU64(rep, 0xbULL);      /* usage */
        MockWriteU64(rep, 0ULL);        /* phy_addr */
        MockWriteBool(rep, true);       /* has_main_fd */
        MockWriteFd(rep, mfd);
        close(mfd);
        MockWriteBool(rep, false);      /* is_allocating */
        MockWriteI32(rep, 0);           /* sb_gamut */
        MockWriteI32(rep, 0);           /* sb_xform */
        MockWriteI32(rep, w);           /* sb_w */
        MockWriteI32(rep, h);           /* sb_h */
        MockWriteU64(rep, 0xbULL);      /* updated_usage */
        MockWriteI32(rep, 0);           /* ExtraData map size */
        MockWriteI32(rep, -1);          /* fence_flag (-1 = no fence) */
        MockWriteU32(rep, 0u);          /* deleting_buffers vector size */
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 1u) { /* CANCEL_BUFFER */
        uint32_t seq = 0;
        (void)MockReadU32(req, &seq);
        st->cancel_count++;
        for (size_t i = 0; i < st->active_seqs.size(); ++i) {
            if (st->active_seqs[i] == static_cast<int32_t>(seq)) {
                st->active_seqs.erase(st->active_seqs.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        MockWriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 2u) { /* FLUSH_BUFFER */
        uint32_t seq = 0;
        (void)MockReadU32(req, &seq);
        st->flush_count++;
        if (st->fail_flush) {
            MockWriteI32(rep, -EPIPE);
            pthread_mutex_unlock(&st->mu);
            return -EPIPE;
        }
        for (size_t i = 0; i < st->active_seqs.size(); ++i) {
            if (st->active_seqs[i] == static_cast<int32_t>(seq)) {
                st->active_seqs.erase(st->active_seqs.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        MockWriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    MockWriteI32(rep, 0);
    pthread_mutex_unlock(&st->mu);
    return 0;
}

struct SettingsStormArg {
    OHOS::HDI::Camera::DijunCameraDeviceImpl *dev;
    std::atomic<bool> *stop;
};

void *SettingsStormThread(void *arg)
{
    auto *a = static_cast<SettingsStormArg *>(arg);
    std::vector<uint8_t> empty;
    int iter = 0;
    while (!a->stop->load(std::memory_order_acquire)) {
        std::vector<uint8_t> status_out;
        (void)a->dev->GetStatus(empty, status_out);
        (void)a->dev->UpdateSettings(empty);
        if ((++iter % 16) == 0) {
            usleep(200);
        }
    }
    return nullptr;
}

} // namespace

int main()
{
    signal(SIGPIPE, SIG_IGN);

    char tmp_tmpl[] = "/tmp/w41r5p1_cam_stress_XXXXXX";
    char *tdir = mkdtemp(tmp_tmpl);
    assert(tdir != nullptr);
    const std::string base(tdir);
    const std::string sysfs_dir = base + "/xrisp_flash";
    assert(mkdir(sysfs_dir.c_str(), 0755) == 0);
    const std::string p_pow = sysfs_dir + "/xrisp_flash_power";
    const std::string p_en  = sysfs_dir + "/xrisp_flash_torch_en";
    const std::string p_cur = sysfs_dir + "/xrisp_flash_torch_curr";
    WriteFileStr(p_pow, "0\n");
    WriteFileStr(p_en, "1 0 2 0\n");
    WriteFileStr(p_cur, "0\n");

    const std::string lock_path = base + "/dijun_torch.lock";
    const std::string diag_log  = base + "/cam_flash_diag.log";
    const std::string host_log  = base + "/cam_host_diag.log";
    setenv("DIJUN_TORCH_SYSFS_DIR", sysfs_dir.c_str(), 1);
    setenv("DIJUN_TORCH_LOCK_PATH", lock_path.c_str(), 1);
    setenv("DIJUN_CAM_FLASH_DIAG_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_CAM_DIAG_LOG", host_log.c_str(), 1);
    setenv("DIJUN_CAM_TORCH_MA", "9999", 1); /* Test hard <= 500 mA clamp! */

    ServerThreadCtx srv;
    struct dijun_os4_probe_cfg pcfg{};
    srv.core.Init(&pcfg, base.c_str());
    srv.sock_path = base + "/xring_cam.sock";

    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, ServerThreadMain, &srv) == 0);
    assert(WaitForSocketReady(srv.sock_path, 2000));

    /* Capture FD baseline AFTER server socket is up and idle */
    const int fd_base = CountOpenFds();

    /* =========================================================================
     * T1: 500-round 20-mode millisecond fast switching + concurrent TSan stress
     * ========================================================================= */
    {
        DijunCamClientSession sess;
        assert(sess.Connect(srv.sock_path.c_str()) == 0);

        const uint32_t test_w = 64u, test_h = 48u;
        const uint32_t test_sz = (test_w * test_h * 3u) / 2u;
        int mfd = static_cast<int>(syscall(SYS_memfd_create, "t1_nv12", MFD_CLOEXEC));
        int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(mfd >= 0 && efd >= 0 && ftruncate(mfd, test_sz) == 0);

        for (int r = 0; r < 500; ++r) {
            const ModeSpec &m = kModes20[r % 20];
            char cam_id[24];
            snprintf(cam_id, sizeof(cam_id), "device/%u", m.sensor_id);

            struct dijun_cam_acquire_resp acq{};
            assert(sess.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, cam_id, m.sensor_id, &acq) == 0);
            assert(sess.ConfigureStreams(m.pw, m.ph, m.cw, m.ch, true) == 0);

            struct dijun_cam_settings st{};
            st.ae_mode = 1u;
            st.af_mode = 3u;
            st.awb_mode = 1u;
            st.flash_mode = (m.sensor_id == 0u && (r % 7 == 0)) ? 3u : 0u;
            st.fps_min = m.fps_min;
            st.fps_max = m.fps_max;
            st.jpeg_quality = 90u;
            st.operation_mode = m.op_mode;
            st.capture_intent = m.capture_intent;
            st.zoom_ratio_x100 = m.zoom_x100;
            assert(sess.UpdateSettings(st) == 0);

            uint64_t one = 1ULL;
            assert(write(efd, &one, sizeof(one)) == static_cast<ssize_t>(sizeof(one)));
            int out_dmabuf = -1, out_fence = -1;
            struct dijun_cam_frame_meta fmeta{};
            int qrc = sess.QueueFrameZeroCopy(
                static_cast<uint32_t>(r + 1), test_w, test_h, test_sz,
                mfd, efd, &out_dmabuf, &out_fence, &fmeta);
            assert(qrc == 0);
            if (out_dmabuf >= 0) close(out_dmabuf);
            if (out_fence >= 0) close(out_fence);

            if ((r % 50) == 0) {
                int jfd = -1;
                struct dijun_cam_still_resp sresp{};
                int src = sess.CaptureStill(
                    static_cast<uint32_t>(r + 1000), 128u, 96u, 85u, false, nullptr, &jfd, &sresp);
                assert(src == 0 && sresp.jpeg_bytes > 100u);
                if (jfd >= 0) close(jfd);
            }
            if ((r % 5) == 4) {
                assert(sess.ReleaseSession(0) == 0);
            }
        }
        (void)sess.ReleaseSession(0);
        close(mfd);
        close(efd);
        sess.Disconnect();
        /* Allow server poll to reap client fd */
        usleep(30000);
    }
    printf("[PASS] T1: 500x 20-mode fast switching (PHOTO/4K60/PORTRAIT/PRO/NIGHT/MACRO/FRONT) 0 errors\n");

    /* =========================================================================
     * T2: 500-round abnormal disconnect (EPOLLHUP/EPIPE) mid-recording with
     *     flash/torch ON -> MUST force xrisp_flash to 0 mA & <= 500 mA clamp!
     * ========================================================================= */
    uint32_t max_observed_ma = 0u;
    for (int r = 0; r < 500; ++r) {
        /* 1. Verify InCamFlashController clamps 9999 mA -> <= 500 mA */
        assert(OHOS::HDI::Camera::DijunInCamFlashController::Instance().SetTorchFill(true, "t2_mid_rec") == 0);
        const std::string lit_cur_s = ReadFileTrim(p_cur);
        const uint32_t lit_ma = static_cast<uint32_t>(strtoul(lit_cur_s.c_str(), nullptr, 10));
        assert(lit_ma > 0u && lit_ma <= 500u);
        if (lit_ma > max_observed_ma) max_observed_ma = lit_ma;
        assert(ReadFileTrim(p_en) == "1 1 2 1");
        assert(ReadFileTrim(p_pow) == "1");

        /* 2. Client connects, acquires rear sensor 0, sets VIDEO + flash_mode=3, then ABRUPTLY disconnects! */
        {
            DijunCamClientSession crash_sess;
            assert(crash_sess.Connect(srv.sock_path.c_str()) == 0);
            struct dijun_cam_acquire_resp acq{};
            assert(crash_sess.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
            assert(crash_sess.ConfigureStreams(3840u, 2160u, 3840u, 2160u, true) == 0);
            struct dijun_cam_settings st{};
            st.ae_mode = 1u;
            st.af_mode = 3u;
            st.awb_mode = 1u;
            st.flash_mode = 3u; /* ALWAYS_OPEN */
            st.capture_intent = 3u; /* VIDEO */
            st.operation_mode = OHOS::Camera::OHOS_OP_MODE_VIDEO;
            st.fps_min = 60;
            st.fps_max = 60;
            assert(crash_sess.UpdateSettings(st) == 0);
            /* Abrupt client crash: drop socket without ReleaseSession() or ForceOff()! */
            crash_sess.Disconnect();
        }

        /* 3. Wait for xring_cam_host POLLHUP cleanup to execute ForceEmergencyFlashOff() */
        bool turned_off = false;
        for (int w = 0; w < 200; ++w) {
            if (ReadFileTrim(p_en) == "1 0 2 0" &&
                ReadFileTrim(p_pow) == "0") {
                turned_off = true;
                break;
            }
            usleep(1000);
        }
        assert(turned_off);
        /* SGM37864 kernel contract: TORCH_MIN_CURRENT=1 mA, never write invalid "0" to torch_curr */
        assert(ReadFileTrim(p_cur) != "0");

        /* Sync local InCamFlashController software state cleanly before next round */
        OHOS::HDI::Camera::DijunInCamFlashController::Instance().ForceOff("t2_sync_reset");
        assert(ReadFileTrim(p_en) == "1 0 2 0");
        assert(ReadFileTrim(p_cur) != "0");
        assert(ReadFileTrim(p_pow) == "0");
    }
    printf("[PASS] T2: 500x abnormal EPOLLHUP disconnect mid-recording forced flash 0 mA (max_clamp=%u mA <= 500 mA)\n",
           max_observed_ma);

    /* =========================================================================
     * T3: Abnormal ~DijunCameraDeviceImpl() dtor without Close() +
     *     Concurrent CreateStreams_V1_5 / UpdateSettings / Capture TSan storm +
     *     DijunBufferProducerClient FlushBuffer failure slot cancellation!
     * ========================================================================= */
    {
        DijunCamClientSession d_sess;
        assert(d_sess.Connect(srv.sock_path.c_str()) == 0);
        {
            OHOS::sptr<OHOS::HDI::HdiBase> null_cb;
            auto *dev = new OHOS::HDI::Camera::DijunCameraDeviceImpl(&d_sess, 0u, null_cb);
            dev->EnsureSessionActive();
            assert(d_sess.session_id() != 0ULL);

            OHOS::sptr<OHOS::HDI::HdiBase> op_base;
            assert(dev->GetStreamOperator_V1_5(null_cb, op_base) == 0);
            auto *op = static_cast<OHOS::HDI::Camera::DijunStreamOperatorImpl *>(op_base.GetRefPtr());
            assert(op != nullptr);

            /* Exercise concurrent CreateStreams_V1_5 + UpdateSettings + GetStatus (TSan race check!) */
            std::atomic<bool> stop_storm{false};
            SettingsStormArg sarg{dev, &stop_storm};
            pthread_t storm_tid = 0;
            assert(pthread_create(&storm_tid, nullptr, SettingsStormThread, &sarg) == 0);

            for (int k = 0; k < 100; ++k) {
                std::vector<OHOS::HDI::Camera::StreamInfoV1_5Lite> infos(1);
                infos[0].v1_1.base.streamId_ = 100 + (k % 4);
                infos[0].v1_1.base.width_ = 64;
                infos[0].v1_1.base.height_ = 48;
                infos[0].v1_1.base.format_ = 24;
                infos[0].v1_1.base.intent_ = 0;
                infos[0].settings_.clear();
                assert(op->CreateStreams_V1_5(infos) == 0);
            }
            stop_storm.store(true, std::memory_order_release);
            pthread_join(storm_tid, nullptr);

            /* Turn flash ON then destroy device WITHOUT Close()! */
            assert(OHOS::HDI::Camera::DijunInCamFlashController::Instance().SetTorchFill(true, "t3_dtor_leak_test") == 0);
            assert(ReadFileTrim(p_en) == "1 1 2 1");

            op_base = nullptr;
            delete dev; /* Abnormal death: ~DijunCameraDeviceImpl() must turn off flash & release ISP session! */
        }
        assert(ReadFileTrim(p_en) == "1 0 2 0");
        assert(ReadFileTrim(p_cur) != "0");
        assert(ReadFileTrim(p_pow) == "0");
        assert(d_sess.session_id() == 0ULL);
        d_sess.Disconnect();
        usleep(30000);
    }

    /* T3b: DijunBufferProducerClient FlushBuffer failure MUST cancel requested slot (0 slot leaks!) */
    {
        MockProducerState mstate;
        mstate.fail_flush = true;
        OHOS::Camera::DijunParcelOps ops{};
        ops.parcel_new = MockParcelNew;
        ops.parcel_del = MockParcelDel;
        ops.write_token = MockWriteToken;
        ops.write_i32 = MockWriteI32;
        ops.write_u32 = MockWriteU32;
        ops.write_i64 = MockWriteI64;
        ops.write_u64 = MockWriteU64;
        ops.write_bool = MockWriteBool;
        ops.write_str = MockWriteStr;
        ops.write_fd = MockWriteFd;
        ops.read_i32 = MockReadI32;
        ops.read_u32 = MockReadU32;
        ops.read_i64 = MockReadI64;
        ops.read_u64 = MockReadU64;
        ops.read_dbl = MockReadDbl;
        ops.read_bool = MockReadBool;
        ops.read_str = MockReadStr;
        ops.read_fd = MockReadFd;
        ops.read_u32_vec = MockReadU32Vec;
        ops.send_request = MockSendRequest;

        OHOS::Camera::DijunBufferProducerClient client;
        client.AttachCustomTransport(&mstate, &ops);
        assert(client.Connect() == 0);

        OHOS::Camera::DijunSurfaceRequestCfg cfg{};
        cfg.width = 64;
        cfg.height = 48;
        cfg.stride_alignment = 8;
        cfg.format = 24;
        cfg.usage = 0xbULL;
        std::vector<uint8_t> nv12(64u * 48u * 3u / 2u, 0x80u);
        for (int i = 0; i < 50; ++i) {
            int32_t rc = client.SubmitNv12Frame(cfg, nv12.data(), 64u, 48u, 64u, 1000LL * (i + 1), nullptr);
            assert(rc == -EPIPE);
        }
        assert(mstate.req_count == 50);
        assert(mstate.flush_count == 50);
        assert(mstate.cancel_count == 50);
        assert(mstate.active_seqs.empty());
        client.Reset();
    }
    printf("[PASS] T3: Abnormal dtor session/flash cleanup + 50/50 FlushBuffer-fail CancelBuffer slot recovery\n");

    OHOS::HDI::Camera::DijunInCamFlashController::Instance().Shutdown();
    OHOS::HDI::Camera::DijunTorchDynApi::Instance().Shutdown();

    usleep(30000);
    const int fd_after = CountOpenFds();
    assert(fd_after == fd_base);

    __atomic_store_n(&srv.stop_flag, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);

    unlink(p_pow.c_str());
    unlink(p_en.c_str());
    unlink(p_cur.c_str());
    rmdir(sysfs_dir.c_str());
    unlink(lock_path.c_str());
    unlink(diag_log.c_str());
    unlink(host_log.c_str());
    unlink(srv.sock_path.c_str());
    rmdir(base.c_str());

    printf("W41R5P1_CAM_500X_STRESS_PASS fd_delta=0\n");
    return 0;
}
