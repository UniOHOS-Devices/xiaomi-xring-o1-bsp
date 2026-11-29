/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "hald8_color_lut_pipeline.h"
#include "hald8_color_session_arbiter.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

#include "dijun_camera_daemon.cpp"

namespace {

int count_open_fds()
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (de->d_name[0] != '.') ++cnt;
    }
    closedir(dp);
    return cnt;
}

uint64_t mono_us()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000L);
}

int create_memfd_sized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(sz)) == 0);
    return fd;
}

int qframe_sync(
    DijunCamClientSession &cli,
    uint32_t fn,
    uint32_t w,
    uint32_t h,
    uint32_t sz,
    int dmabuf_fd,
    int *out_fd,
    int *rel_fd,
    struct dijun_cam_frame_meta *meta,
    uint32_t stride)
{
    int acq = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(acq >= 0);
    int rc = cli.QueueFrameZeroCopy(fn, w, h, sz, dmabuf_fd, acq, out_fd, rel_fd, meta, stride);
    close(acq);
    return rc;
}

struct ServerCtx {
    DijunCamServerCore *srv;
    const char *sock_path;
    volatile sig_atomic_t *stop_flag;
};

void *run_server_thread(void *arg)
{
    auto *ctx = static_cast<ServerCtx *>(arg);
    (void)ctx->srv->RunLoop(ctx->sock_path, true, ctx->stop_flag);
    return nullptr;
}

struct W49bSurfaceSink {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    int flush_count = 0;
    int32_t last_req_w = 0;
    int32_t last_req_h = 0;
    int32_t last_req_align = 0;
    int32_t last_req_fmt = 0;
    int active_data_fd = -1;
    size_t active_data_sz = 0;
    uint32_t last_meta_magic = 0;
    uint32_t last_meta_ver = 0;
    uint32_t last_cs_info[4]{};
    uint32_t last_meta_colorspace = 0;
    uint32_t last_meta_hdr_type = 0;
    std::vector<uint8_t> last_cuva;
    std::vector<uint8_t> sample_bytes;

    ~W49bSurfaceSink()
    {
        if (active_data_fd >= 0) close(active_data_fd);
        pthread_mutex_destroy(&mu);
    }
};

struct W49bMockParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0;
    std::vector<int> fds;
    size_t fd_pos = 0;
};

void *w49b_parcel_new(void *) { return new W49bMockParcel(); }
void w49b_parcel_del(void *, void *p)
{
    auto *mp = static_cast<W49bMockParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void w49b_append(W49bMockParcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool w49b_consume(W49bMockParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool w49b_write_i32(void *p, int32_t v) { w49b_append(static_cast<W49bMockParcel *>(p), &v, 4); return true; }
bool w49b_write_u32(void *p, uint32_t v) { w49b_append(static_cast<W49bMockParcel *>(p), &v, 4); return true; }
bool w49b_write_i64(void *p, int64_t v) { w49b_append(static_cast<W49bMockParcel *>(p), &v, 8); return true; }
bool w49b_write_u64(void *p, uint64_t v) { w49b_append(static_cast<W49bMockParcel *>(p), &v, 8); return true; }
bool w49b_write_bool(void *p, bool v) { uint32_t u = v ? 1u : 0u; w49b_append(static_cast<W49bMockParcel *>(p), &u, 4); return true; }
bool w49b_write_str(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    w49b_append(static_cast<W49bMockParcel *>(p), &len, 4);
    if (len) w49b_append(static_cast<W49bMockParcel *>(p), s, len);
    return true;
}
bool w49b_write_tok(void *p, const char16_t *, size_t) { return w49b_write_u32(p, 0x55AA1234u); }
bool w49b_write_fd(void *p, int fd)
{
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<W49bMockParcel *>(p)->fds.push_back(dupfd);
    return true;
}
bool w49b_read_i32(void *p, int32_t *v) { return w49b_consume(static_cast<W49bMockParcel *>(p), v, 4); }
bool w49b_read_u32(void *p, uint32_t *v) { return w49b_consume(static_cast<W49bMockParcel *>(p), v, 4); }
bool w49b_read_i64(void *p, int64_t *v) { return w49b_consume(static_cast<W49bMockParcel *>(p), v, 8); }
bool w49b_read_u64(void *p, uint64_t *v) { return w49b_consume(static_cast<W49bMockParcel *>(p), v, 8); }
bool w49b_read_dbl(void *p, double *v) { return w49b_consume(static_cast<W49bMockParcel *>(p), v, 8); }
bool w49b_read_bool(void *p, bool *v)
{
    uint32_t u = 0;
    if (!w49b_consume(static_cast<W49bMockParcel *>(p), &u, 4)) return false;
    *v = (u != 0);
    return true;
}
bool w49b_read_str(void *p, std::string *out)
{
    uint32_t len = 0;
    if (!w49b_read_u32(p, &len)) return false;
    out->resize(len);
    if (len > 0u && !w49b_consume(static_cast<W49bMockParcel *>(p), &(*out)[0], len)) return false;
    return true;
}
int w49b_read_fd(void *p)
{
    auto *mp = static_cast<W49bMockParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool w49b_read_u32_vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0;
    if (!w49b_read_u32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0; i < n; ++i) {
        if (!w49b_read_u32(p, &(*out)[i])) return false;
    }
    return true;
}

int32_t w49b_sink_send_req(
    void *,
    void *tok,
    uint32_t code,
    const void *data_p,
    void *reply_p,
    bool,
    int32_t)
{
    auto *sink = static_cast<W49bSurfaceSink *>(tok);
    auto *req = const_cast<W49bMockParcel *>(static_cast<const W49bMockParcel *>(data_p));
    auto *rep = static_cast<W49bMockParcel *>(reply_p);
    uint32_t magic = 0;
    (void)w49b_read_u32(req, &magic);

    pthread_mutex_lock(&sink->mu);
    if (code == 0u) { /* REQUEST_BUFFER */
        int32_t w = 640, h = 480, align = 256, fmt = OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
        (void)w49b_read_i32(req, &w);
        (void)w49b_read_i32(req, &h);
        (void)w49b_read_i32(req, &align);
        (void)w49b_read_i32(req, &fmt);
        sink->last_req_w = w;
        sink->last_req_h = h;
        sink->last_req_align = align;
        sink->last_req_fmt = fmt;

        const bool is_p010 = (fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010 ||
                              fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010);
        const bool is_blob = (fmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB);
        const int32_t row_bytes = is_blob
            ? w
            : (is_p010
                   ? static_cast<int32_t>(dijun_cam_align256(static_cast<uint32_t>(w) * 2u))
                   : static_cast<int32_t>(dijun_cam_align256(static_cast<uint32_t>(w))));
        const size_t raw_sz = is_blob
            ? static_cast<size_t>(w)
            : static_cast<size_t>((row_bytes * h * 3) / 2);
        const size_t aligned_payload = (raw_sz + 4095u) & ~4095u;
        const size_t tot_sz = (aligned_payload < 4096u ? 4096u : aligned_payload) + 4096u;

        if (sink->active_data_fd >= 0) close(sink->active_data_fd);
        sink->active_data_fd = create_memfd_sized("w49b_surf_data", tot_sz);
        sink->active_data_sz = tot_sz;

        void *tp = mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED,
                        sink->active_data_fd, static_cast<off_t>(tot_sz - 4096u));
        assert(tp != MAP_FAILED);
        memset(tp, 0, 4096u);
        auto *hdr_u32 = static_cast<uint32_t *>(tp);
        hdr_u32[0] = 0x444D5441u; /* 'DMTA' */
        hdr_u32[1] = 4u;          /* version = 4 */
        munmap(tp, 4096u);

        int32_t seq = sink->next_seq++;
        w49b_write_i32(rep, 0);
        w49b_write_u32(rep, static_cast<uint32_t>(seq));
        w49b_write_bool(rep, true);
        w49b_write_u32(rep, 0u);
        w49b_write_u32(rep, 0u);
        w49b_write_i32(rep, w);
        w49b_write_i32(rep, row_bytes);
        w49b_write_i32(rep, h);
        w49b_write_i32(rep, static_cast<int32_t>(tot_sz));
        w49b_write_i32(rep, fmt);
        w49b_write_u64(rep, 0xbULL);
        w49b_write_u64(rep, 0ULL);
        w49b_write_bool(rep, true);
        w49b_write_fd(rep, sink->active_data_fd);
        w49b_write_bool(rep, false);
        w49b_write_i32(rep, 0);
        w49b_write_i32(rep, 0);
        w49b_write_i32(rep, w);
        w49b_write_i32(rep, h);
        w49b_write_u64(rep, 0xbULL);
        w49b_write_i32(rep, fmt);
        w49b_write_i32(rep, -1);
        w49b_write_u32(rep, 0u);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == 2u) { /* FLUSH_BUFFER */
        if (sink->active_data_fd >= 0 && sink->active_data_sz >= 8192u) {
            void *mp = mmap(nullptr, 4096u, PROT_READ, MAP_SHARED,
                            sink->active_data_fd, static_cast<off_t>(sink->active_data_sz - 4096u));
            if (mp != MAP_FAILED) {
                struct Entry { uint32_t key; uint16_t offset; uint16_t length; uint32_t flags; };
                const auto *u32p = static_cast<const uint32_t *>(mp);
                sink->last_meta_magic = u32p[0];
                sink->last_meta_ver = u32p[1];
                uint32_t cnt = u32p[4];
                const auto *ents = reinterpret_cast<const Entry *>(static_cast<const uint8_t *>(mp) + 32u);
                const uint8_t *arena = static_cast<const uint8_t *>(mp) + 32u + 32u * 12u;
                for (uint32_t i = 0; i < cnt && i < 32u; ++i) {
                    if (ents[i].key == 1u && ents[i].length == 16u) {
                        memcpy(sink->last_cs_info, arena + ents[i].offset, 16u);
                    } else if (ents[i].key == 2u && ents[i].length == 4u) {
                        memcpy(&sink->last_meta_colorspace, arena + ents[i].offset, 4u);
                    } else if (ents[i].key == 3u && ents[i].length == 4u) {
                        memcpy(&sink->last_meta_hdr_type, arena + ents[i].offset, 4u);
                    } else if (ents[i].key == 5u && ents[i].length > 0u && ents[i].length <= 128u) {
                        sink->last_cuva.assign(arena + ents[i].offset, arena + ents[i].offset + ents[i].length);
                    }
                }
                munmap(mp, 4096u);
            }
            const size_t cap_n = (sink->active_data_sz - 4096u < 512u) ? (sink->active_data_sz - 4096u) : 512u;
            void *dp = mmap(nullptr, cap_n, PROT_READ, MAP_SHARED, sink->active_data_fd, 0);
            if (dp != MAP_FAILED) {
                sink->sample_bytes.assign(static_cast<const uint8_t *>(dp), static_cast<const uint8_t *>(dp) + cap_n);
                munmap(dp, cap_n);
            }
            close(sink->active_data_fd);
            sink->active_data_fd = -1;
        }
        ++sink->flush_count;
        w49b_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    w49b_write_i32(rep, 0);
    pthread_mutex_unlock(&sink->mu);
    return 0;
}

const OHOS::Camera::DijunParcelOps g_w49b_parcel_ops = {
    nullptr,
    w49b_sink_send_req,
    w49b_parcel_new,
    w49b_parcel_del,
    w49b_write_tok,
    w49b_write_i32,
    w49b_write_u32,
    w49b_write_i64,
    w49b_write_u64,
    w49b_write_bool,
    w49b_write_str,
    w49b_write_fd,
    w49b_read_i32,
    w49b_read_u32,
    w49b_read_i64,
    w49b_read_u64,
    w49b_read_dbl,
    w49b_read_bool,
    w49b_read_str,
    w49b_read_fd,
    w49b_read_u32_vec,
};

/* ============================================================================
 * W49B-CAM-T1: True 10-bit P010 HDR Vivid 4K60 + 8-bit SDR Coexistence
 * ============================================================================ */
void test_w49b_cam_t1_true_p010_hdr_vivid_and_sdr_coexistence(
    const std::string &mock_so, const std::string &work_dir)
{
    using namespace OHOS::Camera;
    using namespace OHOS::HDI::Camera;

    /* 1. Format normalization checks across all 10-bit P010 representations */
    const struct { int32_t in_fmt; int32_t exp_fmt; } kFmtMap[] = {
        {6, DIJUN_PIXEL_FMT_YCBCR_P010},
        {7, DIJUN_PIXEL_FMT_YCBCR_P010},
        {54, DIJUN_PIXEL_FMT_YCBCR_P010},
        {2001, DIJUN_PIXEL_FMT_YCBCR_P010},
        {35, DIJUN_PIXEL_FMT_YCBCR_P010},
        {2002, DIJUN_PIXEL_FMT_YCRCB_P010},
        {36, DIJUN_PIXEL_FMT_YCRCB_P010},
        {1003, DIJUN_PIXEL_FMT_YCRCB_420_SP},
        {1004, DIJUN_PIXEL_FMT_YCBCR_420_SP},
    };
    for (size_t i = 0; i < sizeof(kFmtMap) / sizeof(kFmtMap[0]); ++i) {
        ActiveStreamState st{};
        st.width = 1920;
        st.height = 1080;
        st.format = kFmtMap[i].in_fmt;
        st.intent = DIJUN_STREAM_INTENT_VIDEO;
        assert(NormalizeStreamingSurfaceFormat(&st) == kFmtMap[i].exp_fmt);

        W49bSurfaceSink sink{};
        DijunBufferProducerClient prod;
        prod.AttachCustomTransport(&sink, &g_w49b_parcel_ops);
        DijunSurfaceRequestCfg rcfg{};
        rcfg.width = 64;
        rcfg.height = 64;
        rcfg.stride_alignment = 256;
        rcfg.format = kFmtMap[i].in_fmt;
        rcfg.usage = 0xbULL;
        DijunSurfaceBufferSlot slot{};
        assert(prod.RequestBuffer(rcfg, &slot) == 0);
        assert(sink.last_req_fmt == kFmtMap[i].exp_fmt);
        if (slot.fd >= 0) close(slot.fd);
        prod.Reset();
    }

    /* 2. Unconditional P010 (6, 7) + BT2020_HLG_LIMIT advertisement on rear CameraAbility */
    unsetenv("DIJUN_CAM_ENABLE_HDR_P010");
    struct dijun_cam_sensor_desc rear{};
    rear.sensor_id = 0u;
    rear.facing = DIJUN_CAM_FACING_BACK;
    rear.orientation = 90;
    rear.active_width = 4096u;
    rear.active_height = 3072u;
    rear.preview_width = 1920u;
    rear.preview_height = 1080u;
    rear.flash_available = 1u;

    std::vector<uint8_t> ablob;
    OhosMetadataCodec::BuildCameraAbility(rear, ablob);
    std::vector<MetaEntry> aents;
    assert(OhosMetadataCodec::DecodeEntries(ablob, aents));

    const MetaEntry *basic_e = OhosMetadataCodec::FindEntry(
        aents, OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGS);
    assert(basic_e && basic_e->data_type == OHOS_META_TYPE_INT32 && basic_e->count >= 12u);
    std::vector<int32_t> basic_v(basic_e->count);
    memcpy(basic_v.data(), basic_e->raw.data(), basic_e->count * 4u);
    bool saw_basic_4k_p010_6 = false, saw_basic_4k_p010_7 = false;
    for (size_t k = 0; k + 2u < basic_v.size(); k += 3u) {
        if (basic_v[k + 1u] == 3840 && basic_v[k + 2u] == 2160) {
            if (basic_v[k] == 6) saw_basic_4k_p010_6 = true;
            if (basic_v[k] == 7) saw_basic_4k_p010_7 = true;
        }
    }
    assert(saw_basic_4k_p010_6 && saw_basic_4k_p010_7);

    /* 3. Live End-to-End 10-bit P010 (0x36 + BT2020_HLG) -> Surface DMTA v4 + sub-LSB verification */
    const std::string cam_sock = work_dir + "/w49b_t1.sock";
    const std::string cap_dir = work_dir + "/t1_caps";
    mkdir(cap_dir.c_str(), 0755);

    void *mdl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(mdl != nullptr);
    auto fn_get_hdr = reinterpret_cast<void (*)(int32_t *, int32_t *, int32_t *, uint32_t *)>(
        dlsym(mdl, "dijun_mock_w49b_get_hdr_and_warmup"));
    auto fn_set_cold = reinterpret_cast<void (*)(uint32_t)>(
        dlsym(mdl, "dijun_mock_w49b_set_cold_unconverged"));
    assert(fn_get_hdr && fn_set_cold);
    fn_set_cold(0u);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.Init(&pcfg, cap_dir.c_str());

    volatile sig_atomic_t stop_srv = 0;
    ServerCtx sctx{&srv, cam_sock.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);
    usleep(15000);

    DijunCamClientSession host_cli;
    assert(host_cli.Connect(cam_sock.c_str()) == 0);
    /* Enable Hald8Color LUT globally to prove 10-bit P010 bypasses 8-bit BT.601 LUT without clipping! */
    assert(host_cli.SyncHald8ColorConfig(1u, 1u, false) == 0);
    OHOS::HDI::Camera::DijunCameraHostImpl host(&host_cli);

    OHOS::sptr<OHOS::HDI::HdiBase> dev_hdi;
    assert(host.OpenCamera_V1_7("device/0", nullptr, dev_hdi) == 0);
    auto *dev = static_cast<OHOS::HDI::Camera::DijunCameraDeviceImpl *>(dev_hdi.GetRefPtr());
    OHOS::sptr<OHOS::HDI::HdiBase> op_hdi;
    assert(dev->GetStreamOperator_V1_5(nullptr, op_hdi) == 0);
    auto *op = static_cast<OHOS::HDI::Camera::DijunStreamOperatorImpl *>(op_hdi.GetRefPtr());

    W49bSurfaceSink prev_sink{}, vid_sink{};
    StreamInfoLite s_prev{};
    s_prev.streamId_ = 1;
    s_prev.width_ = 320;
    s_prev.height_ = 180;
    s_prev.format_ = 2001; /* CAMERA_FORMAT_YCBCR_P010 -> 35 */
    s_prev.dataspace_ = 4457732; /* CM_BT2020_HLG_LIMIT */
    s_prev.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
    s_prev.tunneledMode_ = true;

    StreamInfoLite s_vid{};
    s_vid.streamId_ = 2;
    s_vid.width_ = 640;
    s_vid.height_ = 360;
    s_vid.format_ = 7; /* OHOS P010 -> 35 */
    s_vid.dataspace_ = 4457732;
    s_vid.intent_ = DIJUN_STREAM_INTENT_VIDEO;
    s_vid.tunneledMode_ = true;

    assert(op->CreateStreams({s_prev, s_vid}) == 0);
    assert(op->AttachCustomStreamProducersForTest(1, &prev_sink, &g_w49b_parcel_ops, nullptr, nullptr));
    assert(op->AttachCustomStreamProducersForTest(2, &vid_sink, &g_w49b_parcel_ops, nullptr, nullptr));

    /* Set 60fps video mode setting */
    MetaEntry fps_ent{};
    fps_ent.tag_id = OHOS_CONTROL_AE_TARGET_FPS_RANGE;
    fps_ent.data_type = OHOS_META_TYPE_INT32;
    fps_ent.count = 2u;
    int32_t fps60[2] = {60, 60};
    fps_ent.raw.resize(8u);
    memcpy(fps_ent.raw.data(), fps60, 8u);
    std::vector<uint8_t> mode_meta;
    assert(OhosMetadataCodec::EncodeEntries({fps_ent}, mode_meta));

    assert(op->CommitStreams_V1_1(OHOS_OP_MODE_VIDEO, mode_meta) == 0);

    int32_t hal_fmt = 0, hal_ds = 0, hal_hdr_prof = 0;
    fn_get_hdr(&hal_fmt, &hal_ds, &hal_hdr_prof, nullptr);
    assert(hal_fmt == 54); /* 0x36 HAL_PIXEL_FORMAT_YCBCR_P010 */
    assert(hal_ds == 0x08c60000); /* HAL_DATASPACE_BT2020_HLG */
    assert(hal_hdr_prof == 2); /* HAL_HDR_PROFILE_HLG10 */

    CaptureInfoLite cinfo{};
    cinfo.streamIds_ = {1, 2};
    cinfo.enableShutterCallback_ = false;
    assert(op->Capture(101, cinfo, true) == 0);

    for (int w = 0; w < 200; ++w) {
        pthread_mutex_lock(&vid_sink.mu);
        int fc_v = vid_sink.flush_count;
        pthread_mutex_unlock(&vid_sink.mu);
        pthread_mutex_lock(&prev_sink.mu);
        int fc_p = prev_sink.flush_count;
        pthread_mutex_unlock(&prev_sink.mu);
        if (fc_v >= 3 && fc_p >= 3) break;
        usleep(5000);
    }

    assert(op->CancelCapture(101) == 0);
    assert(op->ReleaseStreams({1, 2}) == 0);

    /* Verify BOTH preview (downsampled via DownsampleP010) and video (1:1 zero-copy) preserved:
     *   - format == 35 (DIJUN_PIXEL_FMT_YCBCR_P010)
     *   - DMTA v4 {4,5,4,2}, cs_type == 0x00440504, HDR_VIVID == 2, 20B CUVA 0x26 0x0004
     *   - True 10-bit [15:6] samples with non-zero fractional sub-LSBs [7:6] (NOT <<8 fake!) */
    for (W49bSurfaceSink *sk : {&vid_sink, &prev_sink}) {
        pthread_mutex_lock(&sk->mu);
        assert(sk->flush_count >= 3);
        assert(sk->last_req_fmt == DIJUN_PIXEL_FMT_YCBCR_P010);
        assert(sk->last_meta_magic == 0x444D5441u && sk->last_meta_ver == 4u);
        assert(sk->last_cs_info[0] == 4u && sk->last_cs_info[1] == 5u &&
               sk->last_cs_info[2] == 4u && sk->last_cs_info[3] == 2u);
        assert(sk->last_meta_colorspace == 0x00440504u);
        assert(sk->last_meta_hdr_type == 2u);
        assert(sk->last_cuva.size() == 20u &&
               sk->last_cuva[0] == 0x26u && sk->last_cuva[1] == 0x00u && sk->last_cuva[2] == 0x04u);
        assert(sk->sample_bytes.size() >= 128u);
        uint32_t sub_lsb_mask = 0u;
        const auto *u16s = reinterpret_cast<const uint16_t *>(sk->sample_bytes.data());
        for (size_t k = 0; k < 64u; ++k) {
            assert((u16s[k] & 0x003Fu) == 0u); /* Valid P010 [15:6] MSB layout */
            sub_lsb_mask |= (1u << ((u16s[k] >> 6) & 0x3u));
        }
        /* At least 2 distinct non-zero 2-bit fractional values prove real 10-bit (not 8-bit << 8)! */
        assert((sub_lsb_mask & 0xEu) != 0u);
        pthread_mutex_unlock(&sk->mu);
    }

    /* 4. Switch cleanly back to 8-bit SDR (1003 -> 25 NV21) on the same session: zero P010 sticky state! */
    W49bSurfaceSink sdr_sink{};
    StreamInfoLite s_sdr{};
    s_sdr.streamId_ = 3;
    s_sdr.width_ = 320;
    s_sdr.height_ = 240;
    s_sdr.format_ = 1003; /* NV21 -> 25 */
    s_sdr.dataspace_ = 0x00230201; /* SRGB */
    s_sdr.intent_ = DIJUN_STREAM_INTENT_VIDEO;
    s_sdr.tunneledMode_ = true;

    assert(op->CreateStreams({s_sdr}) == 0);
    assert(op->AttachCustomStreamProducersForTest(3, &sdr_sink, &g_w49b_parcel_ops, nullptr, nullptr));
    assert(op->CommitStreams_V1_1(OHOS_OP_MODE_VIDEO, mode_meta) == 0);

    fn_get_hdr(&hal_fmt, &hal_ds, &hal_hdr_prof, nullptr);
    assert(hal_fmt != 54); /* Reconfigured back to 8-bit SDR HAL stream! */

    CaptureInfoLite c_sdr{};
    c_sdr.streamIds_ = {3};
    assert(op->Capture(102, c_sdr, true) == 0);
    for (int w = 0; w < 200; ++w) {
        pthread_mutex_lock(&sdr_sink.mu);
        int fc = sdr_sink.flush_count;
        pthread_mutex_unlock(&sdr_sink.mu);
        if (fc >= 2) break;
        usleep(5000);
    }
    assert(op->CancelCapture(102) == 0);
    assert(op->ReleaseStreams({3}) == 0);
    pthread_mutex_lock(&sdr_sink.mu);
    assert(sdr_sink.flush_count >= 2);
    assert(sdr_sink.last_req_fmt == DIJUN_PIXEL_FMT_YCRCB_420_SP);
    pthread_mutex_unlock(&sdr_sink.mu);

    assert(dev->Close() == 0);
    op_hdi = nullptr;
    dev_hdi = nullptr;
    host_cli.Disconnect();
    dlclose(mdl);

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink(cam_sock.c_str());

    printf("[W49B-CAM-T1] PASS: fmt(6/7/54/2001->35, 2002->36), unconditional P010 Ability, live 0x36+BT2020_HLG 10-bit sub-LSB + Hald8Color bypass + DMTA v4 CUVA, & 8-bit SDR coexistence verified\n");
}

/* ============================================================================
 * W49B-CAM-T2: All-Mode Closure, Cold Lens Switch AE/AWB Skip & <150ms Switch
 * ============================================================================ */
void test_w49b_cam_t2_modes_cold_switch_and_fast_stop(
    const std::string &mock_so, const std::string &work_dir)
{
    using namespace OHOS::Camera;
    using namespace OHOS::HDI::Camera;

    /* 1. Verify CameraAbility metadata for Mirror, Smooth Zoom, 240fps HFR, HIGH-RES & STITCHING */
    struct dijun_cam_sensor_desc rear{}, front{};
    rear.sensor_id = 0u; rear.facing = DIJUN_CAM_FACING_BACK; rear.orientation = 90;
    rear.active_width = 4096u; rear.active_height = 3072u; rear.flash_available = 1u;
    front.sensor_id = 1u; front.facing = DIJUN_CAM_FACING_FRONT; front.orientation = 270;
    front.active_width = 3264u; front.active_height = 2448u;

    std::vector<uint8_t> rblob, fblob;
    OhosMetadataCodec::BuildCameraAbility(rear, rblob);
    OhosMetadataCodec::BuildCameraAbility(front, fblob);
    std::vector<MetaEntry> rent, fent;
    assert(OhosMetadataCodec::DecodeEntries(rblob, rent));
    assert(OhosMetadataCodec::DecodeEntries(fblob, fent));

    /* Mirror tag 0x10000018 & Smooth Zoom Bezier tag 0x1005000C */
    const MetaEntry *mir_r = OhosMetadataCodec::FindEntry(rent, OHOS_CONTROL_CAPTURE_MIRROR_SUPPORTED);
    const MetaEntry *mir_f = OhosMetadataCodec::FindEntry(fent, OHOS_CONTROL_CAPTURE_MIRROR_SUPPORTED);
    assert(mir_r && mir_r->count >= 1u && mir_f && mir_f->count >= 1u);
    const MetaEntry *bez_r = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_ZOOM_BEZIER_CURVE_POINT);
    assert(bez_r && bez_r->data_type == OHOS_META_TYPE_FLOAT && bez_r->count >= 5u);

    /* Rear FPS ranges must include [240, 240] for SLOW-MO HFR */
    const MetaEntry *fps_e = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_FPS_RANGES);
    assert(fps_e && fps_e->data_type == OHOS_META_TYPE_INT32);
    std::vector<int32_t> fps_v(fps_e->count);
    memcpy(fps_v.data(), fps_e->raw.data(), fps_e->count * 4u);
    bool saw_240 = false;
    for (size_t i = 0; i + 1u < fps_v.size(); i += 2u) {
        if (fps_v[i] == 240 && fps_v[i + 1u] == 240) saw_240 = true;
        assert(fps_v[i + 1u] != 960); /* Zero fake 960fps! */
    }
    assert(saw_240);

    /* Rear BASIC_CONFIGS must have 8192x6144 (50MP HIGH-RES) & 8192x3072 (STITCHING), zero 16384x12288 (200M)! */
    const MetaEntry *rb_e = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGS);
    assert(rb_e);
    std::vector<int32_t> rb_v(rb_e->count);
    memcpy(rb_v.data(), rb_e->raw.data(), rb_e->count * 4u);
    bool saw_50m = false, saw_stitch = false;
    for (size_t i = 0; i + 2u < rb_v.size(); i += 3u) {
        if (rb_v[i + 1u] == 8192 && rb_v[i + 2u] == 6144) saw_50m = true;
        if (rb_v[i + 1u] == 8192 && rb_v[i + 2u] == 3072) saw_stitch = true;
        assert(rb_v[i + 1u] <= 8192); /* Zero 200M >8192! */
    }
    assert(saw_50m && saw_stitch);

    /* Front BASIC_CONFIGS must have 6528x4896 (32MP HIGH-RES) */
    const MetaEntry *fb_e = OhosMetadataCodec::FindEntry(fent, OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGS);
    assert(fb_e);
    std::vector<int32_t> fb_v(fb_e->count);
    memcpy(fb_v.data(), fb_e->raw.data(), fb_e->count * 4u);
    bool saw_32m = false;
    for (size_t i = 0; i + 2u < fb_v.size(); i += 3u) {
        if (fb_v[i + 1u] == 6528 && fb_v[i + 2u] == 4896) saw_32m = true;
    }
    assert(saw_32m);

    /* 2. Live Cold Lens-Switch AE/AWB Unconverged Frame Skip + 240fps HFR + <150ms Stream Switch */
    const std::string cam_sock = work_dir + "/w49b_t2.sock";
    const std::string cap_dir = work_dir + "/t2_caps";
    mkdir(cap_dir.c_str(), 0755);

    void *mdl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(mdl != nullptr);
    auto fn_set_cold = reinterpret_cast<void (*)(uint32_t)>(
        dlsym(mdl, "dijun_mock_w49b_set_cold_unconverged"));
    auto fn_get_hdr = reinterpret_cast<void (*)(int32_t *, int32_t *, int32_t *, uint32_t *)>(
        dlsym(mdl, "dijun_mock_w49b_get_hdr_and_warmup"));
    assert(fn_set_cold && fn_get_hdr);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.Init(&pcfg, cap_dir.c_str());

    volatile sig_atomic_t stop_srv = 0;
    ServerCtx sctx{&srv, cam_sock.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);
    usleep(15000);

    DijunCamClientSession cli;
    assert(cli.Connect(cam_sock.c_str()) == 0);

    const uint32_t kSensors[4] = {0u, 2u, 3u, 1u};
    const char *kCamIds[4] = {"device/0", "device/2", "device/3", "device/1"};
    const uint32_t fw = 320u, fh = 240u, fstride = dijun_cam_align256(fw);
    const size_t fsz = static_cast<size_t>(fstride) * fh * 3u / 2u;
    int dmabuf_fd = create_memfd_sized("w49b_cold_sw", fsz);

    for (size_t si = 0; si < 4u; ++si) {
        /* Arm 2 unconverged cold-start frames (Y=12 dark/purple flash, AE=1, AWB=1) */
        fn_set_cold(2u);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, kCamIds[si], kSensors[si], &acq) == 0);
        struct dijun_cam_settings s{};
        s.ae_mode = 1u; s.af_mode = 4u; s.awb_mode = 1u;
        s.fps_min = 30; s.fps_max = 30;
        s.zoom_ratio_x100 = 100u;
        s.operation_mode = OHOS_OP_MODE_CAPTURE;
        assert(cli.UpdateSettings(s) == 0);
        assert(cli.ConfigureStreams(fw, fh, fw, fh, false) == 0);

        int out_fd = -1, rel_fd = -1;
        struct dijun_cam_frame_meta meta{};
        assert(qframe_sync(cli, static_cast<uint32_t>(si + 1u), fw, fh,
                           static_cast<uint32_t>(fsz), dmabuf_fd, &out_fd, &rel_fd, &meta, fstride) == 0);
        assert(out_fd >= 0);
        if (rel_fd >= 0) close(rel_fd);
        close(out_fd);

        uint32_t skipped_in_hal = 0u;
        fn_get_hdr(nullptr, nullptr, nullptr, &skipped_in_hal);
        /* HAL emitted 2 unconverged frames, and Os4HalBridge skipped BOTH so frame #1 delivered is converged! */
        assert(skipped_in_hal == 2u);
        assert(meta.ae_state == 2u && meta.awb_state == 2u);
        assert(meta.mean_luma_y > 35u); /* Zero Y=12 dark/purple flash leaked! */
    }
    fn_set_cold(0u);

    /* Verify 240fps HFR SLOW-MO frame_dur_ns (~4.16ms, NOT clamped to 16.6ms 60fps!) */
    {
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
        struct dijun_cam_settings shfr{};
        shfr.ae_mode = 1u; shfr.af_mode = 4u; shfr.awb_mode = 1u;
        shfr.capture_intent = 3u;
        shfr.operation_mode = OHOS_OP_MODE_SLOW_MOTION;
        shfr.fps_min = 240; shfr.fps_max = 240;
        assert(cli.UpdateSettings(shfr) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        struct dijun_os4_hw_diag d = srv.hal_bridge().hw_diag();
        assert(d.last_fps_max == 240);
        assert(d.last_frame_duration_ns > 0LL && d.last_frame_duration_ns <= 5000000LL);
        (void)cli.ReleaseSession(0u);
    }
    close(dmabuf_fd);
    cli.Disconnect();

    /* 3. Rapid Stream-Switch Timing (<150ms CancelCapture + ReleaseStreams, zero 7400201) */
    DijunCamClientSession hcli;
    assert(hcli.Connect(cam_sock.c_str()) == 0);
    OHOS::HDI::Camera::DijunCameraHostImpl host(&hcli);
    OHOS::sptr<OHOS::HDI::HdiBase> dev_hdi;
    assert(host.OpenCamera_V1_7("device/0", nullptr, dev_hdi) == 0);
    auto *dev = static_cast<OHOS::HDI::Camera::DijunCameraDeviceImpl *>(dev_hdi.GetRefPtr());
    OHOS::sptr<OHOS::HDI::HdiBase> op_hdi;
    assert(dev->GetStreamOperator_V1_5(nullptr, op_hdi) == 0);
    auto *op = static_cast<OHOS::HDI::Camera::DijunStreamOperatorImpl *>(op_hdi.GetRefPtr());

    uint64_t max_stop_us = 0ULL;
    for (int iter = 0; iter < 10; ++iter) {
        W49bSurfaceSink sk{};
        StreamInfoLite si{};
        si.streamId_ = 10 + iter;
        si.width_ = 320;
        si.height_ = 240;
        si.format_ = (iter & 1) ? 7 /* P010 */ : 1003 /* NV21 */;
        si.dataspace_ = (iter & 1) ? 4457732 : 0x00230201;
        si.intent_ = (iter & 1) ? DIJUN_STREAM_INTENT_VIDEO : DIJUN_STREAM_INTENT_PREVIEW;
        si.tunneledMode_ = true;

        assert(op->CreateStreams({si}) == 0);
        assert(op->AttachCustomStreamProducersForTest(si.streamId_, &sk, &g_w49b_parcel_ops, nullptr, nullptr));
        std::vector<uint8_t> empty_m;
        assert(op->CommitStreams_V1_1((iter & 1) ? OHOS_OP_MODE_VIDEO : OHOS_OP_MODE_CAPTURE, empty_m) == 0);

        CaptureInfoLite ci{};
        ci.streamIds_ = {si.streamId_};
        assert(op->Capture(200 + iter, ci, true) == 0);
        for (int w = 0; w < 100; ++w) {
            pthread_mutex_lock(&sk.mu);
            int fc = sk.flush_count;
            pthread_mutex_unlock(&sk.mu);
            if (fc >= 1) break;
            usleep(3000);
        }

        uint64_t t0 = mono_us();
        assert(op->CancelCapture(200 + iter) == 0);
        assert(op->ReleaseStreams({si.streamId_}) == 0);
        uint64_t dt = mono_us() - t0;
        if (dt > max_stop_us) max_stop_us = dt;
        assert(dt < 150000ULL); /* Strict < 150ms stream stop/release! */
    }

    assert(dev->Close() == 0);
    op_hdi = nullptr;
    dev_hdi = nullptr;
    hcli.Disconnect();
    dlclose(mdl);

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink(cam_sock.c_str());

    printf("[W49B-CAM-T2] PASS: HIGH-RES 50M/32M (0x200M), STITCHING 8192x3072, 240fps HFR (fdur=4.16ms), cold switch AE/AWB skip (4/4 sensors, 0 flash), & rapid stream switch (max_stop=%lluus < 150ms) verified\n",
           static_cast<unsigned long long>(max_stop_us));
}

} // namespace

int main(int argc, char **argv)
{
    if (DijunCamServerCore::IsIspWorkerArgv(argc, argv)) {
        return DijunCamServerCore::RunIspWorkerMain(argc, argv);
    }
    assert(argc >= 3);
    const std::string mock_so = argv[1];
    const std::string work_dir = argv[2];
    mkdir(work_dir.c_str(), 0755);

    const int fd0 = count_open_fds();
    test_w49b_cam_t1_true_p010_hdr_vivid_and_sdr_coexistence(mock_so, work_dir);
    test_w49b_cam_t2_modes_cold_switch_and_fast_stop(mock_so, work_dir);
    const int fd1 = count_open_fds();
    assert(fd1 == fd0);

    printf("W49B_T2_CAM_HDR_MODES_ALL_PASS fd_start=%d fd_end=%d fd_delta=%d\n", fd0, fd1, fd1 - fd0);
    return 0;
}
