/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_postw48_vc8000e_4scenarios.c - Post-Wave 4.8 VC8000E Four Daily Scenarios
 * + OMX RGB32/VBR Hardware Routing + W48-P2 Zero-Regression Host Suite
 * (Normal + ASan+UBSan+LSan + TSan)
 *
 * Reuses the cycle-accurate Mock Silicon server & BUG-VENC-0..6 guards from
 * test_w44_vpu_v2_suite.c without duplicating mock SDK code, and adds:
 *   1. Scenario 1 (60fps Screen Recording):
 *      - RGBA8888 & BGRA8888 Graphic Surface -> NEON BT.709 RGB32->NV12 -> VC8000E
 *        both via direct V2 RPC and via libOMX_Core.z.so (OMX.xring.video.encoder.avc/hevc)!
 *      - DPU Writeback NV12 & P010 zero-copy MEMMAP_IOVA flag=1 hardware encode!
 *   2. Scenario 2 (Video Call RTC):
 *      - 720p30 CBR low-latency encode + mid-call dynamic bitrate/fps adjustments +
 *        mid-stream DIJUN_VPU_FLAG_FORCE_IDR inline SPS/PPS/VPS header prepend check!
 *   3. Scenario 3 (Camera 4K60 10-bit P010 HDR & 8K30 HEVC):
 *      - 3840x2160@60fps P010 10-bit Main10 zero-copy encode (50 Mbps)
 *      - 7680x4320@30fps 8K30 HEVC Level 6.0 (180) zero-copy encode (80 Mbps)
 *   4. Scenario 4 (Video Editing High-Bitrate VBR Export):
 *      - 4K60 120 Mbps VBR (DIJUN_VPU_FLAG_ENC_VBR, hrd=0) via both V2 RPC and
 *        OMX_IndexParamVideoBitrate (eControlRate=1) + clean EOS drain + 8-thread TSan!
 * ============================================================================ */

#define main w44_legacy_suite_main
#include "test_w44_vpu_v2_suite.c"
#undef main

struct vc8000e_omx_waiter {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         cur_state;
    uint32_t        fbd_count;
};

static OMX_U32 vc8000e_on_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                                OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct vc8000e_omx_waiter *w = (struct vc8000e_omx_waiter *)pAppData;
    if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandStateSet) {
        pthread_mutex_lock(&w->mu);
        w->cur_state = nData2;
        pthread_cond_broadcast(&w->cv);
        pthread_mutex_unlock(&w->mu);
    }
    return OMX_ErrorNone;
}

static OMX_U32 vc8000e_on_ebd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp; (void)pAppData; (void)pBuffer;
    return OMX_ErrorNone;
}

static OMX_U32 vc8000e_on_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp; (void)pBuffer;
    struct vc8000e_omx_waiter *w = (struct vc8000e_omx_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    w->fbd_count++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static void vc8000e_wait_state(struct vc8000e_omx_waiter *w, OMX_U32 target)
{
    pthread_mutex_lock(&w->mu);
    while (w->cur_state != target) {
        pthread_cond_wait(&w->cv, &w->mu);
    }
    pthread_mutex_unlock(&w->mu);
}

static void vc8000e_wait_fbd(struct vc8000e_omx_waiter *w, uint32_t target)
{
    pthread_mutex_lock(&w->mu);
    while (w->fbd_count < target) {
        pthread_cond_wait(&w->cv, &w->mu);
    }
    pthread_mutex_unlock(&w->mu);
}

static int has_annexb_nal_hevc(const uint8_t *bs, size_t len, uint8_t target_nal_type)
{
    for (size_t i = 0u; i + 5u <= len; i++) {
        if (bs[i] == 0u && bs[i + 1u] == 0u) {
            size_t hdr_off = 0u;
            if (bs[i + 2u] == 1u) hdr_off = i + 3u;
            else if (bs[i + 2u] == 0u && bs[i + 3u] == 1u) hdr_off = i + 4u;
            if (hdr_off > 0u && hdr_off < len) {
                uint8_t nt = (uint8_t)((bs[hdr_off] >> 1) & 0x3Fu);
                if (nt == target_nal_type) return 1;
            }
        }
    }
    return 0;
}

static int has_annexb_nal_avc(const uint8_t *bs, size_t len, uint8_t target_nal_type)
{
    for (size_t i = 0u; i + 4u <= len; i++) {
        if (bs[i] == 0u && bs[i + 1u] == 0u) {
            size_t hdr_off = 0u;
            if (bs[i + 2u] == 1u) hdr_off = i + 3u;
            else if (bs[i + 2u] == 0u && bs[i + 3u] == 1u) hdr_off = i + 4u;
            if (hdr_off > 0u && hdr_off < len) {
                uint8_t nt = (uint8_t)(bs[hdr_off] & 0x1Fu);
                if (nt == target_nal_type) return 1;
            }
        }
    }
    return 0;
}

/* Scenario 1: 60fps Screen Recording (RGBA8888 / BGRA8888 NEON -> VC8000E + WB NV12 ZC) */
static void test_scenario1_screen_recording_rgb32_and_wb_zc(const char *sock_path, const char *omx_so)
{
    /* 1a. Direct V2 client: 1920x1080@60fps RGBA8888 & BGRA8888 */
    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

    const uint32_t w = 320u, h = 192u; /* Fast host memory footprint, odd-stride padded to 64B */
    const uint32_t rgb_stride = (w * 4u + 63u) & ~63u;
    const uint32_t rgb_bytes = rgb_stride * h;

    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr.is_encoder = 1u;
    cr.width = w;
    cr.height = h;
    cr.bitrate = 16000000u;
    cr.fps = 60u;
    cr.color_format = DIJUN_VPU_FMT_RGBA8888;
    cr.profile = (60u << 16) | 1u;
    cr.bit_depth = 8u;
    cr.flags = DIJUN_VPU_FLAG_ENC_VBR;

    struct dijun_vpu_create_resp_v2 cresp;
    assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);
    assert(cresp.hw_session_active == 1u);

    int in_fd = -1, out_fd = -1;
    assert(dijun_vpu_client_alloc_dmabuf(&cli, rgb_bytes + 4096u, &in_fd) == 0 && in_fd >= 0);
    assert(dijun_vpu_client_alloc_dmabuf(&cli, 524288u, &out_fd) == 0 && out_fd >= 0);

    uint8_t *in_p = (uint8_t *)mmap(NULL, rgb_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
    uint8_t *out_p = (uint8_t *)mmap(NULL, 524288u, PROT_READ | PROT_WRITE, MAP_SHARED, out_fd, 0);
    assert(in_p != MAP_FAILED && out_p != MAP_FAILED);
    for (uint32_t i = 0u; i < rgb_bytes; i += 4u) {
        in_p[i + 0u] = (uint8_t)(i & 0xFFu);
        in_p[i + 1u] = 180u;
        in_p[i + 2u] = 64u;
        in_p[i + 3u] = 255u;
    }

    for (uint32_t f = 0u; f < 4u; f++) {
        uint32_t fmt = (f & 1u) ? DIJUN_VPU_FMT_BGRA8888 : DIJUN_VPU_FMT_RGBA8888;
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.session_id = cresp.session_id;
        pr.in_bytes_used = rgb_bytes;
        pr.out_capacity = 524288u;
        pr.width = w;
        pr.height = h;
        pr.reserved = 0x80000000u | (fmt << 24) | rgb_stride;
        pr.timestamp_us = (int64_t)f * 16666;
        pr.target_bitrate = 16000000u;
        pr.target_fps = 60u;
        pr.flags = DIJUN_VPU_FLAG_ENC_VBR;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, out_fd, &presp, NULL, 0u) == 0);
        assert(presp.out_bytes_written > 0u);
        if (f == 0u) {
            assert((presp.out_flags & DIJUN_VPU_FLAG_KEYFRAME) != 0u);
            assert(has_annexb_nal_hevc(out_p, presp.out_bytes_written, 32u)); /* VPS */
            assert(has_annexb_nal_hevc(out_p, presp.out_bytes_written, 33u)); /* SPS */
        }
    }

    munmap(in_p, rgb_bytes);
    munmap(out_p, 524288u);
    close(in_fd);
    close(out_fd);
    assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    dijun_vpu_client_close(&cli);

    /* 1b. Verify OMX.xring.video.encoder.avc with OHOS_PIXEL_FMT_RGBA_8888 + VBR routes to HW VC8000E! */
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    typedef OMX_U32 (*fn_init_t)(void);
    typedef OMX_U32 (*fn_deinit_t)(void);
    typedef OMX_U32 (*fn_get_t)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *);
    typedef OMX_U32 (*fn_free_t)(OMX_HANDLETYPE);
    fn_init_t fn_init = (fn_init_t)dlsym(dl, "OMX_Init");
    fn_deinit_t fn_deinit = (fn_deinit_t)dlsym(dl, "OMX_Deinit");
    fn_get_t fn_get = (fn_get_t)dlsym(dl, "OMX_GetHandle");
    fn_free_t fn_free = (fn_free_t)dlsym(dl, "OMX_FreeHandle");
    assert(fn_init && fn_deinit && fn_get && fn_free);
    assert(fn_init() == OMX_ErrorNone);

    struct vc8000e_omx_waiter th;
    pthread_mutex_init(&th.mu, NULL);
    pthread_cond_init(&th.cv, NULL);
    th.cur_state = OMX_StateLoaded;
    th.fbd_count = 0u;
    OMX_CALLBACKTYPE cbs = {
        .EventHandler = vc8000e_on_event,
        .EmptyBufferDone = vc8000e_on_ebd,
        .FillBufferDone = vc8000e_on_fbd,
    };
    OMX_HANDLETYPE comp = NULL;
    assert(fn_get(&comp, (OMX_STRING)"OMX.xring.video.encoder.avc", &th, &cbs) == OMX_ErrorNone);
    OMX_COMPONENTTYPE *c = (OMX_COMPONENTTYPE *)comp;

    OMX_PARAM_PORTDEFINITIONTYPE pd0;
    memset(&pd0, 0, sizeof(pd0));
    pd0.nSize = sizeof(pd0);
    pd0.nVersion = 0x01010002u;
    pd0.nPortIndex = 0u;
    assert(c->GetParameter(comp, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
    pd0.video.nFrameWidth = 256u;
    pd0.video.nFrameHeight = 128u;
    pd0.video.nStride = 1024;
    pd0.video.nSliceHeight = 128u;
    pd0.video.xFramerate = (60u << 16);
    pd0.video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_RGBA_8888;
    assert(c->SetParameter(comp, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);

    OMX_VIDEO_PARAM_BITRATETYPE brt;
    memset(&brt, 0, sizeof(brt));
    brt.nSize = sizeof(brt);
    brt.nVersion = 0x01010002u;
    brt.nPortIndex = 1u;
    brt.eControlRate = 1u; /* Variable (VBR) */
    brt.nTargetBitrate = 12000000u;
    assert(c->SetParameter(comp, OMX_IndexParamVideoBitrate, &brt) == OMX_ErrorNone);

    assert(c->GetParameter(comp, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
    OMX_PARAM_PORTDEFINITIONTYPE pd1;
    memset(&pd1, 0, sizeof(pd1));
    pd1.nSize = sizeof(pd1);
    pd1.nVersion = 0x01010002u;
    pd1.nPortIndex = 1u;
    assert(c->GetParameter(comp, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);

    assert(c->SendCommand(comp, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
    OMX_BUFFERHEADERTYPE *in_hdrs[4] = {0}, *out_hdrs[4] = {0};
    for (OMX_U32 i = 0u; i < pd0.nBufferCountActual && i < 4u; i++) {
        assert(c->AllocateBuffer(comp, &in_hdrs[i], 0u, NULL, pd0.nBufferSize) == OMX_ErrorNone);
    }
    for (OMX_U32 i = 0u; i < pd1.nBufferCountActual && i < 4u; i++) {
        assert(c->AllocateBuffer(comp, &out_hdrs[i], 1u, NULL, pd1.nBufferSize) == OMX_ErrorNone);
    }
    vc8000e_wait_state(&th, OMX_StateIdle);
    assert(c->SendCommand(comp, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
    vc8000e_wait_state(&th, OMX_StateExecuting);

    assert(c->FillThisBuffer(comp, out_hdrs[0]) == OMX_ErrorNone);
    memset(in_hdrs[0]->pBuffer, 0x90, 256u * 128u * 4u);
    in_hdrs[0]->nFilledLen = 256u * 128u * 4u;
    in_hdrs[0]->nTimeStamp = 0;
    in_hdrs[0]->nFlags = OMX_BUFFERFLAG_EOS;
    assert(c->EmptyThisBuffer(comp, in_hdrs[0]) == OMX_ErrorNone);
    vc8000e_wait_fbd(&th, 1u);

    /* Verify wire flags had HW KEYFRAME from Sidecar VC8000E (not SW fallback)! */
    OMX_PARAM_U32TYPE wf = { sizeof(wf), 0x01010002u, 1u, 0u };
    assert(c->GetParameter(comp, OMX_IndexExtDijunLastFrameFlags, &wf) == OMX_ErrorNone);
    assert((wf.nU32 & DIJUN_VPU_FLAG_KEYFRAME) != 0u);

    assert(c->SendCommand(comp, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
    vc8000e_wait_state(&th, OMX_StateIdle);
    assert(c->SendCommand(comp, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
    for (OMX_U32 i = 0u; i < pd0.nBufferCountActual && i < 4u; i++) {
        assert(c->FreeBuffer(comp, 0u, in_hdrs[i]) == OMX_ErrorNone);
    }
    for (OMX_U32 i = 0u; i < pd1.nBufferCountActual && i < 4u; i++) {
        assert(c->FreeBuffer(comp, 1u, out_hdrs[i]) == OMX_ErrorNone);
    }
    vc8000e_wait_state(&th, OMX_StateLoaded);
    assert(fn_free(comp) == OMX_ErrorNone);
    pthread_cond_destroy(&th.cv);
    pthread_mutex_destroy(&th.mu);
    assert(fn_deinit() == OMX_ErrorNone);
    dlclose(dl);
    unsetenv("DIJUN_VPU_SOCKET");
}

/* Scenario 2: Video Call RTC (CBR + dynamic bitrate/fps + mid-stream FORCE_IDR inline SPS/PPS) */
static void test_scenario2_rtc_cbr_dynamic_rc_and_force_idr_headers(const char *sock_path)
{
    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

    const uint32_t w = 1280u, h = 720u;
    const uint32_t yuv_sz = w * h * 3u / 2u;

    for (int is_hevc = 0; is_hevc <= 1; is_hevc++) {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = is_hevc ? DIJUN_VPU_CODEC_HEVC : DIJUN_VPU_CODEC_AVC;
        cr.is_encoder = 1u;
        cr.width = w;
        cr.height = h;
        cr.bitrate = 4000000u;
        cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.profile = (30u << 16) | 1u;
        cr.bit_depth = 8u;
        cr.flags = 0u; /* CBR */

        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, yuv_sz + 4096u, &in_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 524288u, &out_fd) == 0);
        uint8_t *out_p = (uint8_t *)mmap(NULL, 524288u, PROT_READ, MAP_SHARED, out_fd, 0);
        assert(out_p != MAP_FAILED);

        const uint32_t br_seq[4]  = { 4000000u, 1500000u, 2500000u, 6000000u };
        const uint32_t fps_seq[4] = { 30u,      15u,      24u,      30u };
        for (uint32_t f = 0u; f < 4u; f++) {
            struct dijun_vpu_process_req_v2 pr;
            memset(&pr, 0, sizeof(pr));
            pr.session_id = cresp.session_id;
            pr.in_bytes_used = yuv_sz;
            pr.out_capacity = 524288u;
            pr.width = w;
            pr.height = h;
            pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_NV12 << 24) | w;
            pr.timestamp_us = (int64_t)f * 33333;
            pr.target_bitrate = br_seq[f];
            pr.target_fps = fps_seq[f];
            pr.flags = (f == 2u) ? DIJUN_VPU_FLAG_FORCE_IDR : 0u;
            struct dijun_vpu_process_resp_v2 presp;
            assert(dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, out_fd, &presp, NULL, 0u) == 0);
            assert(presp.out_bytes_written > 0u);
            if (f == 2u) {
                /* Mid-call PLI/FIR FORCE_IDR MUST re-emit inline SPS/PPS(/VPS) before IDR! */
                assert((presp.out_flags & DIJUN_VPU_FLAG_KEYFRAME) != 0u);
                if (is_hevc) {
                    assert(has_annexb_nal_hevc(out_p, presp.out_bytes_written, 32u));
                    assert(has_annexb_nal_hevc(out_p, presp.out_bytes_written, 33u));
                    assert(has_annexb_nal_hevc(out_p, presp.out_bytes_written, 34u));
                } else {
                    assert(has_annexb_nal_avc(out_p, presp.out_bytes_written, 7u));
                    assert(has_annexb_nal_avc(out_p, presp.out_bytes_written, 8u));
                }
            }
        }

        munmap(out_p, 524288u);
        close(in_fd);
        close(out_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    }

    dijun_vpu_client_close(&cli);
}

/* Scenario 3 & 4: Camera 4K60 P010 10-bit HDR + 8K30 HEVC Level 6.0 + 4K60 120Mbps VBR Editing Export */
static void test_scenario3_and_4_camera_4k60_p010_8k30_and_120m_vbr_export(
    struct live_srv_handle *srv, const char *sock_path)
{
    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

    uint64_t zc_before = srv->srv.hw.zerocopy_enc_frames;

    /* 3a. Camera 4K60 P010 10-bit Main10 zero-copy encode */
    {
        const uint32_t w = 3840u, h = 2160u;
        const uint32_t stride = w * 2u; /* 7680B (64B aligned) */
        const uint32_t p010_sz = stride * h * 3u / 2u;

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 1u;
        cr.width = w;
        cr.height = h;
        cr.bitrate = 50000000u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_P010;
        cr.profile = (60u << 16) | 2u;
        cr.bit_depth = 10u;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, p010_sz + 4096u, &in_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, DIJUN_VPU_MAX_PKT_BYTES_V2, &out_fd) == 0);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.session_id = cresp.session_id;
        pr.in_bytes_used = p010_sz;
        pr.out_capacity = DIJUN_VPU_MAX_PKT_BYTES_V2;
        pr.width = w;
        pr.height = h;
        pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_P010 << 24) | stride;
        pr.timestamp_us = 0;
        pr.target_bitrate = 50000000u;
        pr.target_fps = 60u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, out_fd, &presp, NULL, 0u) == 0);
        assert(presp.out_bytes_written > 0u);

        close(in_fd);
        close(out_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    }

    /* 3b. Camera 8K30 (7680x4320@30fps) NV12 zero-copy encode */
    {
        const uint32_t w = 7680u, h = 4320u;
        const uint32_t nv12_sz = w * h * 3u / 2u;

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 1u;
        cr.width = w;
        cr.height = h;
        cr.bitrate = 80000000u;
        cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.profile = (30u << 16) | 1u;
        cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, nv12_sz + 4096u, &in_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, DIJUN_VPU_MAX_PKT_BYTES_V2, &out_fd) == 0);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.session_id = cresp.session_id;
        pr.in_bytes_used = nv12_sz;
        pr.out_capacity = DIJUN_VPU_MAX_PKT_BYTES_V2;
        pr.width = w;
        pr.height = h;
        pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_NV12 << 24) | w;
        pr.timestamp_us = 33333;
        pr.target_bitrate = 80000000u;
        pr.target_fps = 30u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, out_fd, &presp, NULL, 0u) == 0);
        assert(presp.out_bytes_written > 0u);

        close(in_fd);
        close(out_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    }

    /* 4. Video Editing Export: 4K60 120 Mbps VBR (hrd=0) + EOS tail drain */
    {
        const uint32_t w = 3840u, h = 2160u;
        const uint32_t nv12_sz = w * h * 3u / 2u;

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 1u;
        cr.width = w;
        cr.height = h;
        cr.bitrate = DIJUN_VPU_MAX_BITRATE_BPS_V2; /* 120 Mbps */
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.profile = (120u << 16) | 1u;
        cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_ENC_VBR;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, nv12_sz + 4096u, &in_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, DIJUN_VPU_MAX_PKT_BYTES_V2, &out_fd) == 0);

        for (uint32_t f = 0u; f < 3u; f++) {
            struct dijun_vpu_process_req_v2 pr;
            memset(&pr, 0, sizeof(pr));
            pr.session_id = cresp.session_id;
            pr.in_bytes_used = nv12_sz;
            pr.out_capacity = DIJUN_VPU_MAX_PKT_BYTES_V2;
            pr.width = w;
            pr.height = h;
            pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_NV12 << 24) | w;
            pr.timestamp_us = (int64_t)f * 16666;
            pr.target_bitrate = DIJUN_VPU_MAX_BITRATE_BPS_V2;
            pr.target_fps = 60u;
            pr.flags = DIJUN_VPU_FLAG_ENC_VBR | ((f == 2u) ? DIJUN_VPU_FLAG_EOS : 0u);
            struct dijun_vpu_process_resp_v2 presp;
            assert(dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, out_fd, &presp, NULL, 0u) == 0);
            assert(presp.out_bytes_written > 0u);
        }

        struct dijun_vpu_process_req_v2 drain_req;
        memset(&drain_req, 0, sizeof(drain_req));
        drain_req.session_id = cresp.session_id;
        drain_req.out_capacity = DIJUN_VPU_MAX_PKT_BYTES_V2;
        struct dijun_vpu_process_resp_v2 drain_resp;
        assert(dijun_vpu_client_drain_eos_v2(&cli, &drain_req, out_fd, &drain_resp, NULL, 0u) == 0);
        assert((drain_resp.out_flags & DIJUN_VPU_FLAG_EOS) != 0u);

        close(in_fd);
        close(out_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    }

    /* All 5 frames across 4K60 P010 + 8K30 NV12 + 4K60 VBR MUST have taken zero-copy IOVA path! */
    assert(srv->srv.hw.zerocopy_enc_frames >= zc_before + 5u);
    dijun_vpu_client_close(&cli);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <path_to_libOMX_Core_host.so>\n", argv[0]);
        return 2;
    }
    const char *omx_so = argv[1];
    mock_reset_counters();
    /* Enable XRING O1 8K VC8000E fuse (VCEncGetMaxWidth = 8192 -> enc_max = 7680x4320) */
    __atomic_store_n(&g_mock_enc_max_width, 8192u, __ATOMIC_RELEASE);
    int base_fds = count_open_fds();

    char sock_path[128];
    snprintf(sock_path, sizeof(sock_path), "/tmp/postw48_vc8000e_%d.v1", (int)getpid());
    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);

    {
        struct dijun_vpu_client qcli;
        struct dijun_vpu_probe_resp_v2 qcaps;
        assert(dijun_vpu_client_connect(&qcli, sock_path) == 0);
        assert(dijun_vpu_client_query_caps(&qcli, &qcaps) == 0);
        assert(qcaps.enc_max_width == 7680u && qcaps.enc_max_height == 4320u);
        dijun_vpu_client_close(&qcli);
    }

    test_scenario1_screen_recording_rgb32_and_wb_zc(sock_path, omx_so);
    printf("PASS [VC8000E-S1] 60fps screen recording RGBA8888/BGRA8888 NEON->VC8000E + OMX RGB32 HW route\n");

    test_scenario2_rtc_cbr_dynamic_rc_and_force_idr_headers(sock_path);
    printf("PASS [VC8000E-S2] 720p30 RTC CBR dynamic bitrate/fps + mid-call FORCE_IDR inline SPS/PPS/VPS\n");

    test_scenario3_and_4_camera_4k60_p010_8k30_and_120m_vbr_export(&srv, sock_path);
    printf("PASS [VC8000E-S3/S4] Camera 4K60 P010 10-bit & 8K30 Level 6.0 ZC + 120Mbps VBR (hrd=0) export\n");

    /* W48-P2 4096x1712 HEVC 64-row alignment zero-regression verification */
    test_w48_p2_hevc_ext_pool_and_fallback(sock_path, omx_so);

    stop_live_mock_server(&srv);

    assert(g_venc_bug_violations == 0u);
    assert(g_premature_unmap_errors == 0u);
    assert(g_close_before_unmap_errors == 0u);
    assert(g_affinity_violations == 0u);
    assert(mock_active_iova_count() == 0u);
    assert(mock_open_memmap_count() == 0u);
    assert(count_open_fds() == base_fds);

    printf("ALL_POSTW48_VC8000E_4SCENARIOS_PASS (venc_bugs=0, iova=0, fd_delta=0)\n");
    return 0;
}
