/* SPDX-License-Identifier: Apache-2.0 */
#include "cam_server_core.h"
#include "jpeg_encoder.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#ifndef SYS_close_range
#if defined(__aarch64__) || defined(__x86_64__)
#define SYS_close_range 436
#endif
#endif

struct IspWorkerPlacementTag {};
inline void *operator new(size_t, void *p, IspWorkerPlacementTag) noexcept
{
    return p;
}

namespace {

enum IspWorkerOpcode : uint16_t {
    DIJUN_ISP_WKR_EVT_READY        = 0xF001u,
    DIJUN_ISP_WKR_OP_CONFIGURE     = 0xF010u,
    DIJUN_ISP_WKR_OP_UPDATE_SET    = 0xF011u,
    DIJUN_ISP_WKR_OP_STOP_STREAM   = 0xF012u,
    DIJUN_ISP_WKR_OP_RENDER_FRAME  = 0xF013u,
    DIJUN_ISP_WKR_OP_CAPTURE_STILL = 0xF014u,
    DIJUN_ISP_WKR_OP_QUERY_DIAG    = 0xF015u,
    DIJUN_ISP_WKR_OP_YIELD_EXIT    = 0xF01Fu,
};

struct IspWorkerReadyMsg {
    uint32_t failed_sensor_mask;
    struct dijun_os4_hal_status status;
    struct dijun_os4_hw_diag hw_diag;
};

struct IspWorkerConfigReq {
    uint32_t sensor_id;
    uint32_t preview_w;
    uint32_t preview_h;
    uint32_t preview_fmt;
    uint32_t capture_w;
    uint32_t capture_h;
    uint32_t rel_zoom_x100;
    uint32_t sat_smooth_frames;
    uint8_t  ois_on;
    uint8_t  sat_from_sid;
    uint8_t  sat_to_sid;
    uint8_t  pad0;
    struct dijun_cam_settings settings;
};

struct IspWorkerSettingsReq {
    struct dijun_cam_settings settings;
    uint32_t rel_zoom_x100;
    uint32_t sat_smooth_frames;
    uint8_t  ois_on;
    uint8_t  update_fps;
    uint8_t  sat_from_sid;
    uint8_t  sat_to_sid;
};

struct IspWorkerStateResp {
    int32_t  rc;
    uint32_t failed_sensor_mask;
    struct dijun_os4_hal_status status;
    struct dijun_os4_hw_diag hw_diag;
};

struct IspWorkerRenderReq {
    struct dijun_isp_render_params params;
    uint32_t buf_bytes;
};

struct IspWorkerRenderResp {
    int32_t  rrc;
    uint32_t failed_sensor_mask;
    Os4HalBridge::dijun_hw_result_meta hwm;
    struct dijun_os4_hw_diag hw_diag;
};

struct IspWorkerStillReq {
    struct dijun_isp_render_params params;
    uint32_t flash_flags;
    uint32_t buf_bytes;
};

struct IspWorkerStillResp {
    int32_t  rrc;
    Os4HalBridge::dijun_flash_converge_stats fstats;
    Os4HalBridge::dijun_hw_result_meta hwm;
    struct dijun_os4_hw_diag hw_diag;
};

[[noreturn]] void isp_worker_raw_exit(int code)
{
    for (;;) {
        syscall(SYS_exit_group, code);
    }
}

void isp_worker_sigterm_fast_exit(int)
{
    isp_worker_raw_exit(0);
}

uint32_t collect_bridge_failed_mask(const Os4HalBridge &br)
{
    uint32_t mask = 0u;
    for (uint32_t i = 0u; i < DIJUN_CAM_MAX_SENSORS; ++i) {
        if (br.IsSensorFailed(i)) {
            mask |= (1u << i);
        }
    }
    return mask;
}

uint64_t monotonic_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000ULL);
}

uint64_t monotonic_ns()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

void copy_cstr(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

int create_signaled_fence_fd()
{
    return eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
}

int create_memfd_sized(const char *name, size_t bytes)
{
    int mfd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (mfd < 0) {
        return -errno;
    }
    if (bytes > 0 && ftruncate(mfd, static_cast<off_t>(bytes)) != 0) {
        int err = -errno;
        close(mfd);
        return err;
    }
    return mfd;
}

class MmapGuard {
public:
    MmapGuard() : ptr_(nullptr), len_(0) {}
    ~MmapGuard() { Reset(); }

    MmapGuard(const MmapGuard &) = delete;
    MmapGuard &operator=(const MmapGuard &) = delete;

    uint8_t *AllocAnon(size_t len)
    {
        Reset();
        if (len == 0) {
            return nullptr;
        }
        void *p = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            return nullptr;
        }
        ptr_ = static_cast<uint8_t *>(p);
        len_ = len;
        return ptr_;
    }

    uint8_t *MapFd(int fd, size_t len)
    {
        Reset();
        if (fd < 0 || len == 0) {
            return nullptr;
        }
        void *p = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) {
            return nullptr;
        }
        ptr_ = static_cast<uint8_t *>(p);
        len_ = len;
        return ptr_;
    }

    void Reset()
    {
        if (ptr_ && len_ > 0) {
            munmap(ptr_, len_);
        }
        ptr_ = nullptr;
        len_ = 0;
    }

private:
    uint8_t *ptr_;
    size_t   len_;
};

int send_status_reply(int fd, const struct dijun_sc_hdr40 &req, int32_t status, const void *payload, uint32_t len)
{
    struct dijun_sc_hdr40 resp{};
    resp.subsys = DIJUN_SC_SUBSYS_CAM;
    resp.opcode = req.opcode;
    resp.flags = DIJUN_SC_FLAG_RESP;
    resp.seq_id = req.seq_id;
    resp.status = status;
    resp.payload_len = len;
    resp.session_handle = req.session_handle;
    return dijun_sc_send(fd, &resp, payload, nullptr, 0);
}

uint32_t compute_sensor_mask(const struct dijun_cam_sensor_desc sensors[DIJUN_CAM_MAX_SENSORS])
{
    uint32_t mask = 0;
    for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
        if (sensors[i].online) {
            mask |= (1u << i);
        }
    }
    return mask;
}

} // namespace

DijunCamServerCore::DijunCamServerCore()
    : async_probe_requested_(false),
      hal_published_(false),
      async_probe_state_(0),
      probe_thread_started_(false),
      probe_thread_(0),
      probe_wake_fd_(-1),
      preflight_pid_(-1),
      preflight_pipe_fd_(-1),
      preflight_state_(0),
      preflight_rx_buf_{},
      preflight_rx_len_(0),
      probe_start_ms_(0),
      probe_timeout_ms_(static_cast<uint64_t>(DIJUN_DEFAULT_PREFLIGHT_TIMEOUT_MS)),
      probe_timed_out_(false),
      async_cfg_{},
      async_provider_{},
      async_mapper_{},
      async_xrisp_{},
      async_isp_fw_{},
      next_sid_(0x43414D0000000001ULL),
      next_dps_seq_(1),
      active_sid_(0),
      active_route_(DIJUN_CAM_ROUTE_NONE),
      active_priority_(0),
      base_sensor_id_(0),
      active_sensor_id_(0),
      logical_zoom_x100_(100u),
      active_zoom_x100_(100u),
      lens_switch_count_(0u),
      handoff_smooth_frames_(0u),
      owner_fd_(-1),
      preempt_pending_(false),
      pending_cfd_(-1),
      pending_hdr_{},
      pending_req_{},
      preempt_deadline_ms_(0),
      preview_w_(1920),
      preview_h_(1080),
      preview_fmt_(DIJUN_CAM_WIRE_FMT_NV12),
      capture_w_(4096),
      capture_h_(3072),
      dps_enabled_(true),
      exit_on_route_b_(false),
      dps_jobs_{},
      route_b_handover_count_(0u),
      route_a_reclaim_count_(0u),
      borrow_frame_count_(0u),
      dps_completed_count_(0u),
      last_handover_us_(0ULL),
      max_handover_us_(0ULL),
      closed_xrisp_fds_last_(0u),
      isolated_worker_mode_(false),
      worker_state_(0),
      worker_pid_(-1),
      worker_sock_fd_(-1),
      worker_seq_gen_(1u),
      worker_generation_(0u),
      worker_crash_streak_(0u),
      worker_spawn_ms_(0ULL),
      worker_preflight_passed_once_(false),
      worker_stream_configured_(false),
      worker_failed_sensor_mask_(0u),
      worker_last_status_{},
      worker_last_hw_diag_{},
      worker_last_hw_meta_{},
      worker_exe_path_{}
{
    copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), "/data/local/tmp");
    copy_cstr(worker_exe_path_, sizeof(worker_exe_path_), "/proc/self/exe");
    memset(&settings_, 0, sizeof(settings_));
    settings_.ae_mode = 1;
    settings_.af_mode = 3;
    settings_.awb_mode = 1;
    settings_.fps_min = 15;
    settings_.fps_max = 60;
    settings_.jpeg_quality = 90;
    settings_.zoom_ratio_x100 = 100u;
    memset(sensors_, 0, sizeof(sensors_));
}

DijunCamServerCore::~DijunCamServerCore()
{
    if (isolated_worker_mode_) {
        CloseAndReapIspWorker(true, nullptr, nullptr);
    }
    CleanupPreflightChild();
    JoinOrDetachAsyncProbe(true);
    if (probe_wake_fd_ >= 0) {
        close(probe_wake_fd_);
        probe_wake_fd_ = -1;
    }
    if (!isolated_worker_mode_ &&
        (!async_probe_requested_ ||
         __atomic_load_n(&async_probe_state_, __ATOMIC_ACQUIRE) == 2)) {
        hal_bridge_.Shutdown();
    }
    fallback_bridge_.Shutdown();
    hald8_color_lut_.Shutdown();
}

void DijunCamServerCore::PopulateDefaultSensors(uint32_t backend)
{
    /* Canonical dijun (Xiaomi 15S Pro / XRING O1) physical sensor layout */
    struct {
        uint32_t id;
        uint32_t facing;
        int32_t  orient;
        uint32_t aw;
        uint32_t ah;
        uint32_t pw;
        uint32_t ph;
        uint8_t  flash;
        const char *cam_id;
        const char *name;
    } static const kDefs[DIJUN_CAM_MAX_SENSORS] = {
        {0u, DIJUN_CAM_FACING_BACK,  90,  4096u, 3072u, 1920u, 1080u, 1u, "device/0", "ovx9100"},
        {1u, DIJUN_CAM_FACING_FRONT, 270, 3264u, 2448u, 1920u, 1080u, 0u, "device/1", "ov32b"},
        {2u, DIJUN_CAM_FACING_BACK,  90,  4080u, 3072u, 1920u, 1080u, 0u, "device/2", "s5kjn1"},
        {3u, DIJUN_CAM_FACING_BACK,  90,  4096u, 3072u, 1920u, 1080u, 0u, "device/3", "imx858"},
        {4u, DIJUN_CAM_FACING_BACK,  90,  4096u, 3072u, 1920u, 1080u, 1u, "device/4", "ovx9100_wide"},
    };

    for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
        sensors_[i].sensor_id = kDefs[i].id;
        sensors_[i].facing = kDefs[i].facing;
        sensors_[i].orientation = kDefs[i].orient;
        sensors_[i].active_width = kDefs[i].aw;
        sensors_[i].active_height = kDefs[i].ah;
        sensors_[i].preview_width = kDefs[i].pw;
        sensors_[i].preview_height = kDefs[i].ph;
        sensors_[i].hal_backend = backend;
        sensors_[i].flash_available = kDefs[i].flash;
        sensors_[i].online = 1u;
        copy_cstr(sensors_[i].camera_id, sizeof(sensors_[i].camera_id), kDefs[i].cam_id);
        copy_cstr(sensors_[i].sensor_name, sizeof(sensors_[i].sensor_name), kDefs[i].name);
    }
}

void DijunCamServerCore::Init(const struct dijun_os4_probe_cfg *hal_cfg, const char *jpeg_dump_dir)
{
    if (jpeg_dump_dir && jpeg_dump_dir[0]) {
        copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), jpeg_dump_dir);
    }

    async_probe_requested_ = false;
    hal_published_ = true;
    __atomic_store_n(&async_probe_state_, 2, __ATOMIC_RELEASE);

    hal_bridge_.Init(hal_cfg);
    (void)hald8_color_lut_.Init(nullptr);
    PopulateDefaultSensors(hal_bridge_.status().backend);
}

void DijunCamServerCore::InitAsync(const struct dijun_os4_probe_cfg *hal_cfg, const char *jpeg_dump_dir)
{
    if (jpeg_dump_dir && jpeg_dump_dir[0]) {
        copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), jpeg_dump_dir);
    }
    (void)hald8_color_lut_.Init(nullptr);

    CleanupPreflightChild();
    preflight_state_ = 0;
    preflight_rx_len_ = 0;
    memset(preflight_rx_buf_, 0, sizeof(preflight_rx_buf_));

    struct dijun_os4_probe_cfg sw_cfg{};
    sw_cfg.enable_hw_probe = 0;
    sw_cfg.quiet_internal_init = 1;
    fallback_bridge_.Init(&sw_cfg);
    fallback_bridge_.SetFallbackTag("os4_hw_initializing");

    probe_timeout_ms_ = static_cast<uint64_t>(DIJUN_DEFAULT_PREFLIGHT_TIMEOUT_MS);
    if (hal_cfg && hal_cfg->preflight_timeout_ms >= 50u && hal_cfg->preflight_timeout_ms <= 30000u) {
        probe_timeout_ms_ = static_cast<uint64_t>(hal_cfg->preflight_timeout_ms);
    } else {
        const char *env_to = getenv("DIJUN_HAL_PROBE_TIMEOUT_MS");
        if (env_to && env_to[0]) {
            unsigned long long parsed = strtoull(env_to, nullptr, 10);
            if (parsed >= 50ULL && parsed <= 30000ULL) {
                probe_timeout_ms_ = static_cast<uint64_t>(parsed);
            }
        }
    }
    probe_start_ms_ = 0;
    probe_timed_out_ = false;

    memset(&async_cfg_, 0, sizeof(async_cfg_));
    if (hal_cfg) {
        async_cfg_.enable_hw_probe = hal_cfg->enable_hw_probe;
        async_cfg_.require_xrisp_dev = hal_cfg->require_xrisp_dev;
        async_cfg_.skip_fork_preflight = hal_cfg->skip_fork_preflight;
        async_cfg_.preflight_timeout_ms = hal_cfg->preflight_timeout_ms;
        if (hal_cfg->provider_so_path && hal_cfg->provider_so_path[0]) {
            copy_cstr(async_provider_, sizeof(async_provider_), hal_cfg->provider_so_path);
            async_cfg_.provider_so_path = async_provider_;
        }
        if (hal_cfg->mapper_so_path && hal_cfg->mapper_so_path[0]) {
            copy_cstr(async_mapper_, sizeof(async_mapper_), hal_cfg->mapper_so_path);
            async_cfg_.mapper_so_path = async_mapper_;
        }
        if (hal_cfg->xrisp_dev_path && hal_cfg->xrisp_dev_path[0]) {
            copy_cstr(async_xrisp_, sizeof(async_xrisp_), hal_cfg->xrisp_dev_path);
            async_cfg_.xrisp_dev_path = async_xrisp_;
        }
        if (hal_cfg->isp_fw_path && hal_cfg->isp_fw_path[0]) {
            copy_cstr(async_isp_fw_, sizeof(async_isp_fw_), hal_cfg->isp_fw_path);
            async_cfg_.isp_fw_path = async_isp_fw_;
        }
    }

    async_probe_requested_ = true;
    isolated_worker_mode_ = false;
    hal_published_ = false;
    __atomic_store_n(&async_probe_state_, 0, __ATOMIC_RELEASE);
    PopulateDefaultSensors(DIJUN_CAM_BACKEND_DEGRADED_SW);
}

void DijunCamServerCore::InitIsolatedWorker(
    const struct dijun_os4_probe_cfg *hal_cfg,
    const char *jpeg_dump_dir,
    const char *worker_exe_path)
{
    CloseAndReapIspWorker(true, nullptr, nullptr);
    CleanupPreflightChild();

    if (jpeg_dump_dir && jpeg_dump_dir[0]) {
        copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), jpeg_dump_dir);
    }
    copy_cstr(
        worker_exe_path_,
        sizeof(worker_exe_path_),
        (worker_exe_path && worker_exe_path[0]) ? worker_exe_path : "/proc/self/exe");

    (void)hald8_color_lut_.Init(nullptr);

    struct dijun_os4_probe_cfg sw_cfg{};
    sw_cfg.enable_hw_probe = 0;
    sw_cfg.quiet_internal_init = 1;
    fallback_bridge_.Init(&sw_cfg);
    fallback_bridge_.SetFallbackTag("os4_hw_initializing");

    probe_timeout_ms_ = static_cast<uint64_t>(DIJUN_DEFAULT_PREFLIGHT_TIMEOUT_MS);
    if (hal_cfg && hal_cfg->preflight_timeout_ms >= 50u && hal_cfg->preflight_timeout_ms <= 30000u) {
        probe_timeout_ms_ = static_cast<uint64_t>(hal_cfg->preflight_timeout_ms);
    } else {
        const char *env_to = getenv("DIJUN_HAL_PROBE_TIMEOUT_MS");
        if (env_to && env_to[0]) {
            unsigned long long parsed = strtoull(env_to, nullptr, 10);
            if (parsed >= 50ULL && parsed <= 30000ULL) {
                probe_timeout_ms_ = static_cast<uint64_t>(parsed);
            }
        }
    }

    memset(&async_cfg_, 0, sizeof(async_cfg_));
    async_provider_[0] = '\0';
    async_mapper_[0] = '\0';
    async_xrisp_[0] = '\0';
    async_isp_fw_[0] = '\0';
    if (hal_cfg) {
        async_cfg_.enable_hw_probe = hal_cfg->enable_hw_probe;
        async_cfg_.require_xrisp_dev = hal_cfg->require_xrisp_dev;
        async_cfg_.skip_fork_preflight = hal_cfg->skip_fork_preflight;
        async_cfg_.preflight_timeout_ms = hal_cfg->preflight_timeout_ms;
        if (hal_cfg->provider_so_path && hal_cfg->provider_so_path[0]) {
            copy_cstr(async_provider_, sizeof(async_provider_), hal_cfg->provider_so_path);
            async_cfg_.provider_so_path = async_provider_;
        }
        if (hal_cfg->mapper_so_path && hal_cfg->mapper_so_path[0]) {
            copy_cstr(async_mapper_, sizeof(async_mapper_), hal_cfg->mapper_so_path);
            async_cfg_.mapper_so_path = async_mapper_;
        }
        if (hal_cfg->xrisp_dev_path && hal_cfg->xrisp_dev_path[0]) {
            copy_cstr(async_xrisp_, sizeof(async_xrisp_), hal_cfg->xrisp_dev_path);
            async_cfg_.xrisp_dev_path = async_xrisp_;
        }
        if (hal_cfg->isp_fw_path && hal_cfg->isp_fw_path[0]) {
            copy_cstr(async_isp_fw_, sizeof(async_isp_fw_), hal_cfg->isp_fw_path);
            async_cfg_.isp_fw_path = async_isp_fw_;
        }
    }

    isolated_worker_mode_ = true;
    async_probe_requested_ = false;
    hal_published_ = false;
    worker_state_ = 0;
    worker_pid_ = -1;
    worker_sock_fd_ = -1;
    worker_seq_gen_ = 1u;
    worker_generation_ = 0u;
    worker_crash_streak_ = 0u;
    worker_spawn_ms_ = 0ULL;
    worker_preflight_passed_once_ = false;
    worker_stream_configured_ = false;
    worker_failed_sensor_mask_ = 0u;
    memset(&worker_last_status_, 0, sizeof(worker_last_status_));
    memset(&worker_last_hw_diag_, 0, sizeof(worker_last_hw_diag_));
    memset(&worker_last_hw_meta_, 0, sizeof(worker_last_hw_meta_));
    worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "os4_hw_initializing");
    PopulateDefaultSensors(DIJUN_CAM_BACKEND_DEGRADED_SW);
}

bool DijunCamServerCore::IsIspWorkerArgv(int argc, char **argv)
{
    if (argc < 3 || !argv) {
        return false;
    }
    for (int i = 1; i < argc; ++i) {
        if (argv[i] && strcmp(argv[i], "--isp-worker-fd") == 0) {
            return true;
        }
    }
    return false;
}

int DijunCamServerCore::RunIspWorkerMain(int argc, char **argv)
{
    (void)prctl(PR_SET_NAME, reinterpret_cast<unsigned long>("xring_isp_wkr"), 0UL, 0UL, 0UL);
    (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_DFL);

    struct sigaction sa{};
    sa.sa_handler = isp_worker_sigterm_fast_exit;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, nullptr);
    (void)sigaction(SIGINT, &sa, nullptr);

    int ipc_fd = -1;
    const char *main_pid_str = nullptr;
    const char *provider_so = nullptr;
    const char *mapper_so = nullptr;
    const char *xrisp_dev = nullptr;
    const char *isp_fw = nullptr;
    uint32_t preflight_timeout_ms = 0u;
    uint8_t skip_preflight = 0u;
    uint8_t require_xrisp = 1u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--isp-worker-fd") == 0 && i + 1 < argc) {
            ipc_fd = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--main-pid") == 0 && i + 1 < argc) {
            main_pid_str = argv[++i];
        } else if (strcmp(argv[i], "--provider-so") == 0 && i + 1 < argc) {
            provider_so = argv[++i];
        } else if (strcmp(argv[i], "--mapper-so") == 0 && i + 1 < argc) {
            mapper_so = argv[++i];
        } else if (strcmp(argv[i], "--xrisp-dev") == 0 && i + 1 < argc) {
            xrisp_dev = argv[++i];
        } else if (strcmp(argv[i], "--isp-fw") == 0 && i + 1 < argc) {
            isp_fw = argv[++i];
        } else if (strcmp(argv[i], "--preflight-timeout-ms") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], nullptr, 10);
            if (v >= 50UL && v <= 30000UL) {
                preflight_timeout_ms = static_cast<uint32_t>(v);
            }
        } else if (strcmp(argv[i], "--skip-preflight") == 0) {
            skip_preflight = 1u;
        } else if (strcmp(argv[i], "--no-require-xrisp") == 0) {
            require_xrisp = 0u;
        }
    }

    if (ipc_fd < 0) {
        isp_worker_raw_exit(2);
    }
    (void)fcntl(ipc_fd, F_SETFD, FD_CLOEXEC);
    if (main_pid_str && main_pid_str[0]) {
        setenv("DIJUN_CAM_HOST_MAIN_PID", main_pid_str, 1);
    }

    Os4HalBridge::InstallHostCrashLogger();

    alignas(Os4HalBridge) static uint8_t s_worker_bridge_storage[sizeof(Os4HalBridge)];
    Os4HalBridge *bridge = new (s_worker_bridge_storage, IspWorkerPlacementTag{}) Os4HalBridge();

    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = provider_so;
    cfg.mapper_so_path = mapper_so;
    cfg.xrisp_dev_path = xrisp_dev;
    cfg.isp_fw_path = isp_fw;
    cfg.enable_hw_probe = 1u;
    cfg.require_xrisp_dev = require_xrisp;
    cfg.skip_fork_preflight = skip_preflight;
    cfg.preflight_timeout_ms = preflight_timeout_ms;

    bridge->Init(&cfg);

    {
        struct IspWorkerReadyMsg rdy{};
        rdy.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
        rdy.status = bridge->status_snapshot();
        rdy.hw_diag = bridge->hw_diag();
        struct dijun_sc_hdr40 ehdr{};
        ehdr.subsys = DIJUN_SC_SUBSYS_CAM;
        ehdr.opcode = DIJUN_ISP_WKR_EVT_READY;
        ehdr.flags = DIJUN_SC_FLAG_EVT;
        ehdr.payload_len = sizeof(rdy);
        if (dijun_sc_send(ipc_fd, &ehdr, &rdy, nullptr, 0) != 0) {
            isp_worker_raw_exit(0);
        }
    }

    uint8_t rx_buf[4096];
    for (;;) {
        struct pollfd pfd{};
        pfd.fd = ipc_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            isp_worker_raw_exit(0);
        }
        if (pfd.revents & POLLIN) {
            struct dijun_sc_hdr40 hdr{};
            int rx_fds[DIJUN_SC_MAX_FDS];
            int rc = dijun_sc_recv(ipc_fd, &hdr, rx_buf, sizeof(rx_buf), rx_fds, nullptr);
            if (rc != 0) {
                isp_worker_raw_exit(0);
            }

            if (hdr.opcode == DIJUN_ISP_WKR_OP_YIELD_EXIT) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                uint32_t closed_fds = Os4HalBridge::CountOpenXrispFdsForPid(0, xrisp_dev);
                (void)send_status_reply(ipc_fd, hdr, 0, &closed_fds, sizeof(closed_fds));
                close(ipc_fd);
                isp_worker_raw_exit(0);
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_CONFIGURE) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                if (hdr.payload_len < sizeof(struct IspWorkerConfigReq)) {
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
                struct IspWorkerConfigReq creq{};
                memcpy(&creq, rx_buf, sizeof(creq));
                if (creq.sat_smooth_frames > 0u) {
                    bridge->SetSatTransitionHint(creq.sat_from_sid, creq.sat_to_sid, creq.sat_smooth_frames);
                }
                bridge->UpdateZoomAndOis(creq.rel_zoom_x100, creq.settings.video_stab_mode, creq.ois_on != 0u);
                bridge->Update3ASettings(creq.settings);
                (void)bridge->UpdateFpsRange(creq.settings.fps_min, creq.settings.fps_max);
                int crc = bridge->ConfigureStream(
                    creq.sensor_id, creq.preview_w, creq.preview_h, creq.capture_w, creq.capture_h);
                (void)bridge->UpdateFpsRange(creq.settings.fps_min, creq.settings.fps_max);
                bridge->Update3ASettings(creq.settings);

                struct IspWorkerStateResp sresp{};
                sresp.rc = crc;
                sresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                sresp.status = bridge->status_snapshot();
                sresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &sresp, sizeof(sresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_UPDATE_SET) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                if (hdr.payload_len < sizeof(struct IspWorkerSettingsReq)) {
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
                struct IspWorkerSettingsReq sreq{};
                memcpy(&sreq, rx_buf, sizeof(sreq));
                if (sreq.sat_smooth_frames > 0u) {
                    bridge->SetSatTransitionHint(sreq.sat_from_sid, sreq.sat_to_sid, sreq.sat_smooth_frames);
                }
                bridge->UpdateZoomAndOis(sreq.rel_zoom_x100, sreq.settings.video_stab_mode, sreq.ois_on != 0u);
                bridge->Update3ASettings(sreq.settings);
                if (sreq.update_fps != 0u) {
                    (void)bridge->UpdateFpsRange(sreq.settings.fps_min, sreq.settings.fps_max);
                }
                struct IspWorkerStateResp sresp{};
                sresp.rc = 0;
                sresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                sresp.status = bridge->status_snapshot();
                sresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &sresp, sizeof(sresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_STOP_STREAM) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                uint8_t clear_last = (hdr.payload_len >= 1u) ? rx_buf[0] : 0u;
                bridge->StopStream();
                if (clear_last != 0u) {
                    bridge->ClearLastValidFrame();
                }
                struct IspWorkerStateResp sresp{};
                sresp.rc = 0;
                sresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                sresp.status = bridge->status_snapshot();
                sresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &sresp, sizeof(sresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_RENDER_FRAME) {
                int target_fd = (hdr.fd_count >= 1u) ? rx_fds[0] : -1;
                if (hdr.fd_count > 1u) {
                    dijun_close_fds(&rx_fds[1], hdr.fd_count - 1u);
                }
                if (hdr.payload_len < sizeof(struct IspWorkerRenderReq) || target_fd < 0) {
                    if (target_fd >= 0) close(target_fd);
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
                struct IspWorkerRenderReq rreq{};
                memcpy(&rreq, rx_buf, sizeof(rreq));
                MmapGuard map;
                uint8_t *px = map.MapFd(target_fd, rreq.buf_bytes);
                if (!px) {
                    close(target_fd);
                    (void)send_status_reply(ipc_fd, hdr, -EFAULT, nullptr, 0);
                    continue;
                }
                int rrc = bridge->RenderOrCaptureFrame(&rreq.params, px, rreq.buf_bytes, target_fd);
                map.Reset();
                close(target_fd);

                struct IspWorkerRenderResp rresp{};
                rresp.rrc = rrc;
                rresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                bridge->GetLatestHwMeta(&rresp.hwm);
                rresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &rresp, sizeof(rresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_CAPTURE_STILL) {
                int target_fd = (hdr.fd_count >= 1u) ? rx_fds[0] : -1;
                if (hdr.fd_count > 1u) {
                    dijun_close_fds(&rx_fds[1], hdr.fd_count - 1u);
                }
                if (hdr.payload_len < sizeof(struct IspWorkerStillReq) || target_fd < 0) {
                    if (target_fd >= 0) close(target_fd);
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
                struct IspWorkerStillReq sreq{};
                memcpy(&sreq, rx_buf, sizeof(sreq));
                MmapGuard map;
                uint8_t *px = map.MapFd(target_fd, sreq.buf_bytes);
                if (!px) {
                    close(target_fd);
                    (void)send_status_reply(ipc_fd, hdr, -EFAULT, nullptr, 0);
                    continue;
                }
                struct IspWorkerStillResp stresp{};
                if (sreq.flash_flags != 0u) {
                    stresp.rrc = bridge->CaptureStillWithFlashAeConvergence(
                        &sreq.params, sreq.flash_flags, px, sreq.buf_bytes, &stresp.fstats);
                } else {
                    stresp.rrc = bridge->CaptureStillConverged(
                        &sreq.params, px, sreq.buf_bytes, &stresp.fstats);
                }
                map.Reset();
                close(target_fd);
                bridge->GetLatestHwMeta(&stresp.hwm);
                stresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &stresp, sizeof(stresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_QUERY_DIAG) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                bridge->RefreshPeripheralTelemetry();
                (void)bridge->EvaluateAiAwbGuard(nullptr);
                struct IspWorkerStateResp sresp{};
                sresp.rc = 0;
                sresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                sresp.status = bridge->status_snapshot();
                sresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &sresp, sizeof(sresp));
            } else {
                dijun_close_fds(rx_fds, hdr.fd_count);
                (void)send_status_reply(ipc_fd, hdr, -ENOSYS, nullptr, 0);
            }
            continue;
        }
        if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
            isp_worker_raw_exit(0);
        }
    }
}

int DijunCamServerCore::SpawnIspWorker()
{
    if (!isolated_worker_mode_) {
        return 0;
    }
    if (worker_pid_ > 0 || worker_sock_fd_ >= 0) {
        CloseAndReapIspWorker(false, nullptr, nullptr);
    }

    if (!async_cfg_.enable_hw_probe) {
        worker_state_ = 3;
        worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "hw_probe_disabled");
        fallback_bridge_.SetFallbackTag("hw_probe_disabled");
        for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
            sensors_[i].hal_backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        }
        hal_published_ = true;
        return 0;
    }

    struct dijun_os4_hal_status node_st{};
    (void)Os4HalBridge::ProbeHardwareNodesStatic(&async_cfg_, &node_st);
    if (async_cfg_.require_xrisp_dev && !node_st.xrisp_present) {
        worker_state_ = 3;
        worker_last_status_ = node_st;
        worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "xrisp_node_absent");
        fallback_bridge_.SetFallbackTag("xrisp_node_absent");
        for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
            sensors_[i].hal_backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        }
        hal_published_ = true;
        return 0;
    }

    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) != 0) {
        int err = -errno;
        worker_state_ = 3;
        worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "worker_socketpair_failed");
        hal_published_ = true;
        return err;
    }
    (void)fcntl(sv[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(sv[1], F_SETFD, 0);

    char fd_str[16]{};
    char main_pid_str[16]{};
    char pf_to_str[24]{};
    snprintf(fd_str, sizeof(fd_str), "%d", sv[1]);
    snprintf(main_pid_str, sizeof(main_pid_str), "%d", static_cast<int>(getpid()));
    snprintf(pf_to_str, sizeof(pf_to_str), "%llu", static_cast<unsigned long long>(probe_timeout_ms_));

    const bool skip_pf = (worker_preflight_passed_once_ || async_cfg_.skip_fork_preflight != 0u);

    const char *raw_argv[20];
    size_t ac = 0u;
    raw_argv[ac++] = "xring_isp_worker";
    raw_argv[ac++] = "--isp-worker-fd";
    raw_argv[ac++] = fd_str;
    raw_argv[ac++] = "--main-pid";
    raw_argv[ac++] = main_pid_str;
    raw_argv[ac++] = "--preflight-timeout-ms";
    raw_argv[ac++] = pf_to_str;
    if (skip_pf) {
        raw_argv[ac++] = "--skip-preflight";
    }
    if (!async_cfg_.require_xrisp_dev) {
        raw_argv[ac++] = "--no-require-xrisp";
    }
    if (async_provider_[0]) {
        raw_argv[ac++] = "--provider-so";
        raw_argv[ac++] = async_provider_;
    }
    if (async_mapper_[0]) {
        raw_argv[ac++] = "--mapper-so";
        raw_argv[ac++] = async_mapper_;
    }
    if (async_xrisp_[0]) {
        raw_argv[ac++] = "--xrisp-dev";
        raw_argv[ac++] = async_xrisp_;
    }
    if (async_isp_fw_[0]) {
        raw_argv[ac++] = "--isp-fw";
        raw_argv[ac++] = async_isp_fw_;
    }
    raw_argv[ac] = nullptr;

    fflush(nullptr);
    pid_t pid = fork();
    if (pid < 0) {
        int err = -errno;
        close(sv[0]);
        close(sv[1]);
        worker_state_ = 3;
        worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "worker_fork_failed");
        hal_published_ = true;
        return err;
    }
    if (pid == 0) {
        /* Async-signal-safe child exec prologue:
         * Release ALL inherited parent fds (cam.v1.lock flock, listen_fd, borrow_sock, clients)
         * except sv[1], set PDEATHSIG, and execv fresh xring_isp_worker image! */
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL);
        close(sv[0]);
        bool closed_via_range = false;
#ifdef SYS_close_range
        int cr1 = 0;
        if (sv[1] > 3) {
            cr1 = static_cast<int>(syscall(SYS_close_range, 3u, static_cast<unsigned int>(sv[1] - 1), 0u));
        }
        int cr2 = static_cast<int>(syscall(SYS_close_range, static_cast<unsigned int>(sv[1] + 1), ~0u, 0u));
        if (cr1 == 0 && cr2 == 0) {
            closed_via_range = true;
        }
#endif
        if (!closed_via_range) {
            for (int fd = 3; fd < 1024; ++fd) {
                if (fd != sv[1]) {
                    (void)close(fd);
                }
            }
        }
        execv(worker_exe_path_, const_cast<char *const *>(raw_argv));
        isp_worker_raw_exit(127);
    }

    close(sv[1]);
    worker_pid_ = pid;
    worker_sock_fd_ = sv[0];
    worker_state_ = 1; /* starting */
    worker_spawn_ms_ = monotonic_ms();
    worker_stream_configured_ = false;
    worker_failed_sensor_mask_ = 0u;
    ++worker_generation_;
    hal_published_ = false;
    worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "os4_hw_initializing");
    Os4HalBridge::WriteDiagLine(
        "isp_worker_spawned: worker_pid=%d generation=%u skip_preflight=%u exe=%s",
        static_cast<int>(pid),
        worker_generation_,
        skip_pf ? 1u : 0u,
        worker_exe_path_);
    return 0;
}

int DijunCamServerCore::EnsureIspWorkerStarted()
{
    if (!isolated_worker_mode_) {
        return 0;
    }
    if (worker_state_ == 0 && worker_pid_ <= 0) {
        return SpawnIspWorker();
    }
    return 0;
}

void DijunCamServerCore::CloseAndReapIspWorker(
    bool fast_yield_route_b,
    uint32_t *out_closed_fds,
    uint64_t *out_elapsed_us)
{
    if (out_closed_fds) *out_closed_fds = 0u;
    if (out_elapsed_us) *out_elapsed_us = 0ULL;

    const uint64_t t0_ns = monotonic_ns();
    uint32_t closed_fds = 0u;

    if (worker_pid_ > 0) {
        closed_fds = Os4HalBridge::CountOpenXrispFdsForPid(
            static_cast<int32_t>(worker_pid_),
            async_xrisp_[0] ? async_xrisp_ : nullptr);
    }

    if (worker_sock_fd_ >= 0 && worker_pid_ > 0) {
        struct dijun_sc_hdr40 yhdr{};
        yhdr.subsys = DIJUN_SC_SUBSYS_CAM;
        yhdr.opcode = DIJUN_ISP_WKR_OP_YIELD_EXIT;
        yhdr.flags = DIJUN_SC_FLAG_REQ;
        yhdr.seq_id = worker_seq_gen_++;
        if (dijun_sc_send(worker_sock_fd_, &yhdr, nullptr, nullptr, 0) == 0) {
            struct pollfd pfd{worker_sock_fd_, POLLIN, 0};
            if (poll(&pfd, 1, fast_yield_route_b ? 12 : 25) > 0 && (pfd.revents & POLLIN)) {
                struct dijun_sc_hdr40 rhdr{};
                uint32_t rep_fds = 0u;
                int rx_fds[DIJUN_SC_MAX_FDS];
                if (dijun_sc_recv(worker_sock_fd_, &rhdr, &rep_fds, sizeof(rep_fds), rx_fds, nullptr) == 0) {
                    dijun_close_fds(rx_fds, rhdr.fd_count);
                    if (rep_fds > closed_fds) {
                        closed_fds = rep_fds;
                    }
                }
            }
        }
    }

    if (worker_sock_fd_ >= 0) {
        close(worker_sock_fd_);
        worker_sock_fd_ = -1;
    }

    if (worker_pid_ > 0) {
        const pid_t target_pid = worker_pid_;
        int ws = 0;
        pid_t wr = waitpid(target_pid, &ws, WNOHANG);
        for (int spin = 0; wr == 0 && spin < 10; ++spin) {
            usleep(1000);
            wr = waitpid(target_pid, &ws, WNOHANG);
        }
        if (wr == 0) {
            /* Escalate to SIGTERM (async-signal-safe SYS_exit_group(0) in worker) */
            (void)kill(target_pid, SIGTERM);
            for (int spin = 0; wr == 0 && spin < 20; ++spin) {
                usleep(1000);
                wr = waitpid(target_pid, &ws, WNOHANG);
            }
        }
        if (wr == 0) {
            /* Hard <= 40 ms guarantee: SIGKILL + blocking waitpid -> 0 zombies & 100% kernel fd release */
            (void)kill(target_pid, SIGKILL);
            while ((wr = waitpid(target_pid, &ws, 0)) < 0 && errno == EINTR) {}
        }
        worker_pid_ = -1;
        Os4HalBridge::WriteDiagLine(
            "isp_worker_terminated: pid=%d route_b=%u closed_xrisp_fds=%u elapsed_us=%llu",
            static_cast<int>(target_pid),
            fast_yield_route_b ? 1u : 0u,
            closed_fds,
            static_cast<unsigned long long>((monotonic_ns() - t0_ns) / 1000ULL));
    }

    worker_stream_configured_ = false;
    if (out_closed_fds) *out_closed_fds = closed_fds;
    if (out_elapsed_us) *out_elapsed_us = (monotonic_ns() - t0_ns) / 1000ULL;
}

void DijunCamServerCore::PumpIspWorkerEvents(int wait_ms)
{
    if (!isolated_worker_mode_) {
        return;
    }
    if (worker_sock_fd_ >= 0) {
        struct pollfd pfd{worker_sock_fd_, POLLIN, 0};
        int pr = poll(&pfd, 1, wait_ms);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            uint8_t buf[2048];
            struct dijun_sc_hdr40 hdr{};
            int rx_fds[DIJUN_SC_MAX_FDS];
            if (dijun_sc_recv(worker_sock_fd_, &hdr, buf, sizeof(buf), rx_fds, nullptr) == 0) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                if (hdr.opcode == DIJUN_ISP_WKR_EVT_READY &&
                    hdr.payload_len >= sizeof(struct IspWorkerReadyMsg)) {
                    struct IspWorkerReadyMsg rdy{};
                    memcpy(&rdy, buf, sizeof(rdy));
                    worker_failed_sensor_mask_ = rdy.failed_sensor_mask;
                    worker_last_status_ = rdy.status;
                    worker_last_hw_diag_ = rdy.hw_diag;
                    for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
                        sensors_[i].hal_backend = rdy.status.backend;
                    }
                    if (rdy.status.backend == DIJUN_CAM_BACKEND_OS4_HW) {
                        worker_preflight_passed_once_ = true;
                        worker_state_ = 2; /* ready */
                        worker_crash_streak_ = 0u;
                    } else {
                        worker_state_ = 3; /* degraded */
                        fallback_bridge_.SetFallbackTag(rdy.status.reason);
                    }
                    hal_published_ = true;
                    Os4HalBridge::WriteDiagLine(
                        "isp_worker_ready: worker_pid=%d generation=%u backend=%u reason=%s",
                        static_cast<int>(worker_pid_),
                        worker_generation_,
                        rdy.status.backend,
                        rdy.status.reason);
                    return;
                }
            }
        }
    }

    if (worker_pid_ > 0) {
        int ws = 0;
        pid_t wr = waitpid(worker_pid_, &ws, WNOHANG);
        if (wr == worker_pid_) {
            const pid_t dead_pid = worker_pid_;
            worker_pid_ = -1;
            if (worker_sock_fd_ >= 0) {
                close(worker_sock_fd_);
                worker_sock_fd_ = -1;
            }
            worker_stream_configured_ = false;
            if (worker_state_ != 4 && active_route_ != DIJUN_CAM_ROUTE_ANCO_B) {
                ++worker_crash_streak_;
                Os4HalBridge::WriteHostEventLine(
                    "isp_worker_unexpected_exit: pid=%d wstatus=0x%x streak=%u",
                    static_cast<int>(dead_pid), ws, worker_crash_streak_);
                if (worker_crash_streak_ <= 3u) {
                    worker_state_ = 0;
                    (void)SpawnIspWorker();
                } else {
                    worker_state_ = 3;
                    worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
                    copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "worker_crash_fallback");
                    fallback_bridge_.SetFallbackTag("worker_crash_fallback");
                    hal_published_ = true;
                }
            }
            return;
        }
        if (worker_state_ == 1 && worker_spawn_ms_ > 0ULL) {
            const uint64_t elapsed = monotonic_ms() - worker_spawn_ms_;
            if (elapsed >= probe_timeout_ms_ + 500ULL) {
                Os4HalBridge::WriteHostEventLine(
                    "isp_worker_init_timeout: worker_pid=%d elapsed_ms=%llu action=fallback_degraded_sw",
                    static_cast<int>(worker_pid_),
                    static_cast<unsigned long long>(elapsed));
                CloseAndReapIspWorker(false, nullptr, nullptr);
                worker_state_ = 3;
                worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
                copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "hal_probe_timeout_fallback");
                fallback_bridge_.SetFallbackTag("hal_probe_timeout_fallback");
                hal_published_ = true;
            }
        }
    }
}

bool DijunCamServerCore::WaitIspWorkerReadyBounded(uint32_t max_wait_ms)
{
    if (!isolated_worker_mode_) {
        return false;
    }
    (void)EnsureIspWorkerStarted();
    if (worker_state_ == 2) {
        return true;
    }
    if (worker_state_ != 1) {
        return false;
    }
    uint32_t budget = max_wait_ms;
    if (budget > static_cast<uint32_t>(probe_timeout_ms_ + 250ULL)) {
        budget = static_cast<uint32_t>(probe_timeout_ms_ + 250ULL);
    }
    const uint64_t t0 = monotonic_ms();
    while (worker_state_ == 1) {
        const uint64_t now = monotonic_ms();
        if (now >= t0 + budget) {
            break;
        }
        int step = static_cast<int>((t0 + budget) - now);
        if (step > 20) step = 20;
        PumpIspWorkerEvents(step);
    }
    return (worker_state_ == 2);
}

int DijunCamServerCore::WorkerRpc(
    uint16_t opcode,
    const void *req_payload,
    uint32_t req_len,
    const int *tx_fds,
    uint16_t tx_fd_count,
    void *resp_payload,
    size_t resp_cap,
    int timeout_ms)
{
    if (worker_sock_fd_ < 0 || worker_state_ != 2) {
        return -ENOTCONN;
    }
    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = opcode;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.fd_count = tx_fd_count;
    hdr.seq_id = worker_seq_gen_++;
    hdr.payload_len = req_len;

    int rc = dijun_sc_send(worker_sock_fd_, &hdr, req_payload, tx_fds, 0);
    if (rc != 0) {
        PumpIspWorkerEvents(0);
        return rc;
    }

    uint8_t scratch[2048];
    const uint64_t t0 = monotonic_ms();
    const uint64_t budget = (timeout_ms > 0) ? static_cast<uint64_t>(timeout_ms) : 2000ULL;
    while (worker_sock_fd_ >= 0) {
        const uint64_t now = monotonic_ms();
        if (now >= t0 + budget) {
            return -ETIMEDOUT;
        }
        int step = static_cast<int>((t0 + budget) - now);
        if (step > 25) step = 25;
        struct pollfd pfd{worker_sock_fd_, POLLIN, 0};
        int pr = poll(&pfd, 1, step);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (pr == 0) {
            continue;
        }
        if (pfd.revents & POLLIN) {
            struct dijun_sc_hdr40 rhdr{};
            int rx_fds[DIJUN_SC_MAX_FDS];
            int rrc = dijun_sc_recv(worker_sock_fd_, &rhdr, scratch, sizeof(scratch), rx_fds, nullptr);
            if (rrc != 0) {
                PumpIspWorkerEvents(0);
                return rrc;
            }
            dijun_close_fds(rx_fds, rhdr.fd_count);
            if (rhdr.opcode == DIJUN_ISP_WKR_EVT_READY &&
                rhdr.payload_len >= sizeof(struct IspWorkerReadyMsg)) {
                struct IspWorkerReadyMsg rdy{};
                memcpy(&rdy, scratch, sizeof(rdy));
                worker_failed_sensor_mask_ = rdy.failed_sensor_mask;
                worker_last_status_ = rdy.status;
                worker_last_hw_diag_ = rdy.hw_diag;
                continue;
            }
            if (rhdr.seq_id == hdr.seq_id && rhdr.opcode == opcode) {
                if (resp_payload && resp_cap > 0u && rhdr.payload_len > 0u) {
                    const size_t cp = (rhdr.payload_len <= resp_cap) ? rhdr.payload_len : resp_cap;
                    memcpy(resp_payload, scratch, cp);
                }
                return rhdr.status;
            }
            continue;
        }
        if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
            PumpIspWorkerEvents(0);
            return -ECONNRESET;
        }
    }
    return -ENOTCONN;
}

bool DijunCamServerCore::IsEffectiveSensorFailed(uint32_t sensor_id) const
{
    if (isolated_worker_mode_) {
        return (sensor_id < 32u) && ((worker_failed_sensor_mask_ & (1u << sensor_id)) != 0u);
    }
    return hal_bridge_.IsSensorFailed(sensor_id);
}

int DijunCamServerCore::WorkerConfigureCurrentLocked()
{
    if (!WaitIspWorkerReadyBounded(4000u)) {
        return 0;
    }
    struct IspWorkerConfigReq creq{};
    creq.sensor_id = active_sensor_id_;
    creq.preview_w = preview_w_;
    creq.preview_h = preview_h_;
    creq.preview_fmt = preview_fmt_;
    creq.capture_w = capture_w_;
    creq.capture_h = capture_h_;
    creq.rel_zoom_x100 = active_zoom_x100_;
    creq.sat_smooth_frames = handoff_smooth_frames_;
    creq.sat_from_sid = static_cast<uint8_t>(base_sensor_id_);
    creq.sat_to_sid = static_cast<uint8_t>(active_sensor_id_);
    const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
    creq.ois_on = (ois_cap && settings_.ois_mode != 2u) ? 1u : 0u;
    creq.settings = settings_;

    struct IspWorkerStateResp sresp{};
    int rpc = WorkerRpc(DIJUN_ISP_WKR_OP_CONFIGURE, &creq, sizeof(creq), nullptr, 0u, &sresp, sizeof(sresp), 4500);
    if (rpc != 0) {
        return rpc;
    }
    worker_failed_sensor_mask_ = sresp.failed_sensor_mask;
    worker_last_status_ = sresp.status;
    worker_last_hw_diag_ = sresp.hw_diag;
    worker_stream_configured_ = (sresp.rc == 0);
    return sresp.rc;
}

void *DijunCamServerCore::HalProbeThreadEntry(void *arg)
{
    DijunCamServerCore *self = static_cast<DijunCamServerCore *>(arg);
    self->hal_bridge_.Init(&self->async_cfg_);
    __atomic_store_n(&self->async_probe_state_, 2, __ATOMIC_RELEASE);
    int wfd = __atomic_load_n(&self->probe_wake_fd_, __ATOMIC_ACQUIRE);
    if (wfd >= 0) {
        uint64_t one = 1ULL;
        (void)write(wfd, &one, sizeof(one));
    }
    return nullptr;
}

void DijunCamServerCore::CleanupPreflightChild()
{
    if (preflight_pid_ > 0) {
        int ws = 0;
        pid_t wr = waitpid(preflight_pid_, &ws, WNOHANG);
        if (wr == 0) {
            (void)kill(preflight_pid_, SIGKILL);
            while (waitpid(preflight_pid_, &ws, 0) < 0 && errno == EINTR) {}
        }
        preflight_pid_ = -1;
    }
    if (preflight_pipe_fd_ >= 0) {
        close(preflight_pipe_fd_);
        preflight_pipe_fd_ = -1;
    }
}

void DijunCamServerCore::FinalizePreflightFailure(const char *reason, const char *stage, int32_t err, bool is_timeout)
{
    if (is_timeout) {
        probe_timed_out_ = true;
    }
    fallback_bridge_.SetFallbackTag(reason);
    hal_bridge_.ForceDegradedStatus(reason, stage, err);
    for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
        sensors_[i].hal_backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    }
    __atomic_store_n(&async_probe_state_, 2, __ATOMIC_RELEASE);
    hal_published_ = true;
}

void DijunCamServerCore::StartInProcessHalProbeThread()
{
    if (probe_thread_started_) {
        return;
    }
    /* Give Phase 2 in-process HW init a fresh full probe_timeout_ms_ budget after preflight PASS */
    probe_start_ms_ = monotonic_ms();
    probe_timed_out_ = false;
    if (probe_wake_fd_ < 0) {
        int efd = static_cast<int>(syscall(SYS_eventfd2, 0U, EFD_NONBLOCK | EFD_CLOEXEC));
        __atomic_store_n(&probe_wake_fd_, efd, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&async_probe_state_, 1, __ATOMIC_RELEASE);
    if (pthread_create(&probe_thread_, nullptr, HalProbeThreadEntry, this) == 0) {
        probe_thread_started_ = true;
    } else {
        FinalizePreflightFailure("probe_thread_create_failed", "pthread_create", -EAGAIN, false);
    }
}

void DijunCamServerCore::StartAsyncHalProbeIfNeeded(int listen_fd)
{
    if (!async_probe_requested_ || hal_published_ || probe_thread_started_ || preflight_state_ != 0) {
        return;
    }
    probe_start_ms_ = monotonic_ms();
    probe_timed_out_ = false;
    Os4HalBridge::WriteDiagLine(
        "async_probe_start: timeout_ms=%llu fork_preflight=%u",
        static_cast<unsigned long long>(probe_timeout_ms_),
        async_cfg_.skip_fork_preflight ? 0u : 1u);

    if (!async_cfg_.enable_hw_probe) {
        FinalizePreflightFailure("hw_probe_disabled", "hw_probe_disabled", 0, false);
        return;
    }

    struct dijun_os4_hal_status node_st{};
    (void)Os4HalBridge::ProbeHardwareNodesStatic(&async_cfg_, &node_st);
    if (async_cfg_.require_xrisp_dev && !node_st.xrisp_present) {
        Os4HalBridge::WriteDiagLine("init_step=fallback reason=xrisp_node_absent");
        FinalizePreflightFailure("xrisp_node_absent", "xrisp_node_absent", -ENOENT, false);
        return;
    }

    if (async_cfg_.skip_fork_preflight) {
        preflight_state_ = 2;
        StartInProcessHalProbeThread();
        return;
    }

    /* P0 进程隔离预检：在启动任何后台线程之前先 fork() 一次性预检子进程，
       彻底隔离原厂 librcam_rci_module.so RciModule.cpp:476 abort() 风险！ */
    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        Os4HalBridge::WriteHostEventLine(
            "preflight_fork_failed: pipe2 errno=%d action=stay_degraded_sw", errno);
        preflight_state_ = 3;
        FinalizePreflightFailure("preflight_pipe_failed", "preflight_pipe", -errno, false);
        return;
    }

    fflush(nullptr); /* Flush parent stdio buffers before fork() to avoid duplicated output on child abort() */
    pid_t pid = fork();
    if (pid < 0) {
        int err = errno;
        close(pfd[0]);
        close(pfd[1]);
        Os4HalBridge::WriteHostEventLine(
            "preflight_fork_failed: fork errno=%d action=stay_degraded_sw", err);
        preflight_state_ = 3;
        FinalizePreflightFailure("preflight_fork_failed", "preflight_fork", -err, false);
        return;
    }
    if (pid == 0) {
        /* Child: close parent fds before running vendor HAL preflight */
        if (listen_fd >= 0) close(listen_fd);
        if (probe_wake_fd_ >= 0) close(probe_wake_fd_);
        close(pfd[0]);
        Os4HalBridge::RunPreflightChildAndExit(&async_cfg_, pfd[1]);
    }

    /* Parent: non-blocking watch in RunLoop poll() */
    close(pfd[1]);
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
    preflight_pid_ = pid;
    preflight_pipe_fd_ = pfd[0];
    preflight_rx_len_ = 0u;
    memset(preflight_rx_buf_, 0, sizeof(preflight_rx_buf_));
    preflight_state_ = 1;
    Os4HalBridge::WriteDiagLine(
        "preflight_async_forked: child_pid=%d timeout_ms=%llu",
        static_cast<int>(pid),
        static_cast<unsigned long long>(probe_timeout_ms_));
}

void DijunCamServerCore::SyncAsyncProbeCompletion()
{
    if (!async_probe_requested_ || hal_published_) {
        return;
    }

    /* Phase 1: Monitor fork() isolated preflight child without blocking RunLoop */
    if (preflight_state_ == 1 && preflight_pid_ > 0) {
        bool pipe_eof = false;
        if (preflight_pipe_fd_ >= 0) {
            while (preflight_rx_len_ < sizeof(preflight_rx_buf_)) {
                ssize_t n = read(preflight_pipe_fd_,
                                 preflight_rx_buf_ + preflight_rx_len_,
                                 sizeof(preflight_rx_buf_) - preflight_rx_len_);
                if (n > 0) {
                    preflight_rx_len_ += static_cast<size_t>(n);
                } else if (n == 0) {
                    pipe_eof = true;
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
        }

        int wstatus = 0;
        pid_t wr = waitpid(preflight_pid_, &wstatus, WNOHANG);
        if (wr == 0 && pipe_eof) {
            /* Child closed write end (normal exit or signal death); reap promptly to avoid busy-poll */
            for (int spin = 0; spin < 20 && wr == 0; ++spin) {
                usleep(1000);
                wr = waitpid(preflight_pid_, &wstatus, WNOHANG);
            }
        }

        if (wr == preflight_pid_) {
            const pid_t reaped_pid = preflight_pid_;
            preflight_pid_ = -1;
            if (preflight_pipe_fd_ >= 0) {
                while (preflight_rx_len_ < sizeof(preflight_rx_buf_)) {
                    ssize_t n = read(preflight_pipe_fd_,
                                     preflight_rx_buf_ + preflight_rx_len_,
                                     sizeof(preflight_rx_buf_) - preflight_rx_len_);
                    if (n > 0) {
                        preflight_rx_len_ += static_cast<size_t>(n);
                    } else if (n < 0 && errno == EINTR) {
                        continue;
                    } else {
                        break;
                    }
                }
                close(preflight_pipe_fd_);
                preflight_pipe_fd_ = -1;
            }

            const uint64_t elapsed = probe_start_ms_ ? (monotonic_ms() - probe_start_ms_) : 0ULL;
            struct dijun_os4_preflight_result parsed{};
            bool has_valid_res = false;
            if (preflight_rx_len_ == sizeof(parsed)) {
                memcpy(&parsed, preflight_rx_buf_, sizeof(parsed));
                if (parsed.magic == DIJUN_OS4_PREFLIGHT_MAGIC) {
                    has_valid_res = true;
                }
            }

            const int crash_sig =
                WIFSIGNALED(wstatus)
                    ? WTERMSIG(wstatus)
                    : ((has_valid_res && parsed.crash_sig > 0) ? parsed.crash_sig : 0);
            if (crash_sig > 0) {
                char reason[64]{};
                if (crash_sig == SIGABRT) {
                    copy_cstr(reason, sizeof(reason), "preflight_child_sigabrt");
                } else {
                    snprintf(reason, sizeof(reason), "preflight_child_sig_%d", crash_sig);
                }
                preflight_state_ = 3;
                Os4HalBridge::WriteHostEventLine(
                    "preflight_result: status=CRASHED child_pid=%d signal=%d(%s) elapsed_ms=%llu detail=%s action=stay_degraded_sw",
                    static_cast<int>(reaped_pid),
                    crash_sig,
                    Os4HalBridge::SignalName(crash_sig),
                    static_cast<unsigned long long>(elapsed),
                    (has_valid_res && parsed.detail[0]) ? parsed.detail : "<none>");
                FinalizePreflightFailure(reason, "preflight_child_crashed", -EFAULT, false);
                return;
            }

            const int ecode = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
            if (ecode == 0 && has_valid_res && parsed.rc == 0 && parsed.hw_camera_count > 0u) {
                preflight_state_ = 2;
                Os4HalBridge::WriteDiagLine(
                    "preflight_result: status=PASS child_pid=%d hw_cams=%u mapper_loaded=%u elapsed_ms=%llu action=enter_os4_hw",
                    static_cast<int>(reaped_pid),
                    parsed.hw_camera_count,
                    parsed.mapper_loaded,
                    static_cast<unsigned long long>(elapsed));
                /* Child verified safe + hardware cameras present; parent now enters in-process HW init */
                async_cfg_.skip_fork_preflight = 1u;
                StartInProcessHalProbeThread();
                return;
            }

            preflight_state_ = 3;
            const char *fail_reason =
                (has_valid_res && parsed.reason[0]) ? parsed.reason : "preflight_child_failed";
            const char *fail_stage =
                (has_valid_res && parsed.stage[0]) ? parsed.stage : "preflight_child_failed";
            const int32_t fail_err = (has_valid_res && parsed.rc < 0) ? parsed.rc : -ENODEV;
            Os4HalBridge::WriteHostEventLine(
                "preflight_result: status=FAILED child_pid=%d exit_code=%d rc=%d reason=%s hw_cams=%u detail=%s elapsed_ms=%llu action=stay_degraded_sw",
                static_cast<int>(reaped_pid),
                ecode,
                fail_err,
                fail_reason,
                has_valid_res ? parsed.hw_camera_count : 0u,
                has_valid_res ? parsed.detail : "",
                static_cast<unsigned long long>(elapsed));
            FinalizePreflightFailure(fail_reason, fail_stage, fail_err, false);
            return;
        }

        if (probe_start_ms_ > 0ULL) {
            uint64_t elapsed = monotonic_ms() - probe_start_ms_;
            if (elapsed >= probe_timeout_ms_) {
                const pid_t hung_pid = preflight_pid_;
                Os4HalBridge::WriteHostEventLine(
                    "hal_probe_timeout: elapsed_ms=%llu timeout_ms=%llu child_pid=%d action=fallback_render_nonblocking",
                    static_cast<unsigned long long>(elapsed),
                    static_cast<unsigned long long>(probe_timeout_ms_),
                    static_cast<int>(hung_pid));
                CleanupPreflightChild();
                preflight_state_ = 4;
                FinalizePreflightFailure("hal_probe_timeout_fallback", "preflight_timeout", -ETIMEDOUT, true);
                return;
            }
        }
        return;
    }

    /* Phase 2: In-process HalProbeThread completion (only reached after preflight PASS) */
    if (__atomic_load_n(&async_probe_state_, __ATOMIC_ACQUIRE) == 2) {
        struct dijun_os4_hal_status st = hal_bridge_.status_snapshot();
        for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
            sensors_[i].hal_backend = st.backend;
        }
        hal_published_ = true;
        Os4HalBridge::WriteDiagLine(
            "async_probe_completed: backend=%u reason=%s elapsed_ms=%llu",
            st.backend,
            st.reason,
            static_cast<unsigned long long>(probe_start_ms_ ? (monotonic_ms() - probe_start_ms_) : 0ULL));
        return;
    }
    if (!probe_timed_out_ && probe_start_ms_ > 0ULL) {
        uint64_t elapsed = monotonic_ms() - probe_start_ms_;
        if (elapsed >= probe_timeout_ms_) {
            probe_timed_out_ = true;
            fallback_bridge_.SetFallbackTag("hal_probe_timeout_fallback");
            Os4HalBridge::WriteDiagLine(
                "hal_probe_timeout: elapsed_ms=%llu timeout_ms=%llu action=fallback_render_nonblocking",
                static_cast<unsigned long long>(elapsed),
                static_cast<unsigned long long>(probe_timeout_ms_));
        }
    }
}

void DijunCamServerCore::JoinOrDetachAsyncProbe(bool is_stopping)
{
    if (!probe_thread_started_) {
        return;
    }
    /* Wait briefly for probe thread so normal shutdowns / unit tests join cleanly (0 LSan leaks).
     * If vendor HAL dlopen/Init is stuck in futex wait during SIGTERM, detach rather than hang. */
    int wait_ms = is_stopping ? 200 : 1000;
    const char *env_join = getenv("DIJUN_PROBE_JOIN_WAIT_MS");
    if (env_join && env_join[0]) {
        int parsed = atoi(env_join);
        if (parsed >= 20 && parsed <= 10000) {
            wait_ms = parsed;
        }
    }
    while (wait_ms > 0 && __atomic_load_n(&async_probe_state_, __ATOMIC_ACQUIRE) != 2) {
        usleep(5000);
        wait_ms -= 5;
    }
    if (__atomic_load_n(&async_probe_state_, __ATOMIC_ACQUIRE) == 2) {
        (void)pthread_join(probe_thread_, nullptr);
    } else {
        (void)pthread_detach(probe_thread_);
    }
    probe_thread_started_ = false;
}

struct dijun_os4_hal_status DijunCamServerCore::hal_status()
{
    if (isolated_worker_mode_) {
        PumpIspWorkerEvents(0);
        if (worker_state_ == 4) {
            struct dijun_os4_hal_status st = worker_last_status_;
            st.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
            st.provider_loaded = 0u;
            copy_cstr(st.reason, sizeof(st.reason), "yielded_to_route_b_hald8_color");
            return st;
        }
        if (hal_published_) {
            return worker_last_status_;
        }
        struct dijun_os4_hal_status st{};
        st.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(st.reason, sizeof(st.reason), "os4_hw_initializing");
        return st;
    }
    SyncAsyncProbeCompletion();
    if (!async_probe_requested_ || hal_published_) {
        return hal_bridge_.status_snapshot();
    }
    struct dijun_os4_hal_status st{};
    st.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_cstr(st.reason, sizeof(st.reason),
              probe_timed_out_ ? "hal_probe_timeout_fallback" : "os4_hw_initializing");
    return st;
}

int DijunCamServerCore::RenderFrameSafe(
    const struct dijun_isp_render_params *params,
    uint8_t *nv12_buf,
    size_t buf_bytes,
    int dmabuf_fd)
{
    if (isolated_worker_mode_) {
        if (WaitIspWorkerReadyBounded(3500u)) {
            int temp_mfd = -1;
            int send_fd = dmabuf_fd;
            if (send_fd < 0) {
                temp_mfd = create_memfd_sized("dijun_wkr_aux", buf_bytes);
                send_fd = temp_mfd;
            }
            if (send_fd >= 0) {
                struct IspWorkerRenderReq rreq{};
                rreq.params = *params;
                rreq.buf_bytes = static_cast<uint32_t>(buf_bytes);
                struct IspWorkerRenderResp rresp{};
                int tx_fds[1] = {send_fd};
                int rpc = WorkerRpc(
                    DIJUN_ISP_WKR_OP_RENDER_FRAME,
                    &rreq, sizeof(rreq),
                    tx_fds, 1u,
                    &rresp, sizeof(rresp),
                    4000);
                if (rpc == 0) {
                    if (temp_mfd >= 0) {
                        MmapGuard tmap;
                        uint8_t *tp = tmap.MapFd(temp_mfd, buf_bytes);
                        if (tp && nv12_buf) {
                            memcpy(nv12_buf, tp, buf_bytes);
                        }
                        tmap.Reset();
                        close(temp_mfd);
                    }
                    worker_failed_sensor_mask_ = rresp.failed_sensor_mask;
                    worker_last_hw_meta_ = rresp.hwm;
                    worker_last_hw_diag_ = rresp.hw_diag;
                    if (active_sensor_id_ != base_sensor_id_ && IsEffectiveSensorFailed(active_sensor_id_)) {
                        active_sensor_id_ = base_sensor_id_;
                        RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
                    }
                    return rresp.rrc;
                }
                if (temp_mfd >= 0) {
                    close(temp_mfd);
                }
            }
        }
        return fallback_bridge_.RenderOrCaptureFrame(params, nv12_buf, buf_bytes, dmabuf_fd);
    }
    SyncAsyncProbeCompletion();
    if (!async_probe_requested_ || hal_published_) {
        int rc = hal_bridge_.RenderOrCaptureFrame(params, nv12_buf, buf_bytes, dmabuf_fd);
        if (active_sensor_id_ != base_sensor_id_ && hal_bridge_.IsSensorFailed(active_sensor_id_)) {
            active_sensor_id_ = base_sensor_id_;
            RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
        }
        return rc;
    }
    return fallback_bridge_.RenderOrCaptureFrame(params, nv12_buf, buf_bytes, dmabuf_fd);
}

void DijunCamServerCore::RouteZoomAndConfigureLocked(uint32_t requested_z100, bool allow_configure)
{
    uint32_t z100 = (requested_z100 >= 50u && requested_z100 <= 3000u) ? requested_z100 : 100u;
    logical_zoom_x100_ = z100;

    uint32_t target_sid = base_sensor_id_;
    uint32_t rel_zoom = 100u;

    /* Post-Wave 4.8 True SAT Multi-Sensor Zoom Routing + 2x/10x ISZ + Optical Parallax Handoff:
     *   0.50x..0.94x -> s5kjn1 ultra-wide (sensor 2, 14mm 0.6x native, hysteresis out at 0.98x)
     *   0.95x..4.79x -> ovx9100 main wide (sensor 0, 24mm 1.0x + 2.0x..4.79x 50MP 1:1 ISZ crop)
     *   >= 4.80x     -> semco_imx858 5x periscope tele (sensor 3, 120mm 5.0x + 10.0x..30x 50MP 1:1 ISZ, hysteresis down at 4.60x)
     */
    if (base_sensor_id_ == 0u) {
        const bool is_macro_mode =
            (settings_.operation_mode == 8u /* CAPTURE_MACRO */ ||
             settings_.operation_mode == 9u /* VIDEO_MACRO */);
        const uint32_t uw_exit_thresh = (active_sensor_id_ == 2u) ? 98u : 95u;
        const uint32_t tele_enter_thresh = (active_sensor_id_ == 3u) ? 460u : 480u;
        if (is_macro_mode && z100 <= 180u && !IsEffectiveSensorFailed(2u)) {
            target_sid = 2u; /* S5KJN1 Ultra-Wide Macro close-focus routing */
            rel_zoom = (z100 * 166u + 50u) / 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
        } else if (z100 < uw_exit_thresh && !IsEffectiveSensorFailed(2u)) {
            target_sid = 2u; /* S5KJN1 Ultra-Wide */
            rel_zoom = (z100 >= 60u) ? ((z100 * 100u + 30u) / 60u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
        } else if (z100 >= tele_enter_thresh && !IsEffectiveSensorFailed(3u)) {
            target_sid = 3u; /* IMX858 5x Periscope Telephoto */
            rel_zoom = (z100 >= 500u) ? ((z100 * 100u + 250u) / 500u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
            if (rel_zoom > 600u) rel_zoom = 600u; /* 5x * 6x = 30x */
        } else {
            target_sid = 0u; /* OVX9100 Main Wide (1x..4.79x incl. 2x 50MP ISZ) */
            rel_zoom = (z100 >= 100u) ? z100 : 100u;
        }
    } else {
        target_sid = base_sensor_id_;
        rel_zoom = (z100 >= 100u) ? z100 : 100u;
    }

    const uint32_t prev_sid = active_sensor_id_;
    if (isolated_worker_mode_) {
        if (IsEffectiveSensorFailed(target_sid) && target_sid != base_sensor_id_) {
            target_sid = base_sensor_id_;
            rel_zoom = (z100 >= 100u) ? z100 : 100u;
        }
        active_sensor_id_ = target_sid;
        active_zoom_x100_ = rel_zoom;
        if (active_sensor_id_ != prev_sid) {
            ++lens_switch_count_;
            handoff_smooth_frames_ = 8u;
        }
        if (allow_configure && active_sensor_id_ != prev_sid && preview_w_ > 0u && preview_h_ > 0u) {
            int crc = WorkerConfigureCurrentLocked();
            if (crc != 0 && active_sensor_id_ != base_sensor_id_) {
                active_sensor_id_ = base_sensor_id_;
                active_zoom_x100_ = (z100 >= 100u) ? z100 : 100u;
                (void)WorkerConfigureCurrentLocked();
            }
        }
        return;
    }

    if (allow_configure && target_sid != active_sensor_id_ && preview_w_ > 0u && preview_h_ > 0u) {
        SyncAsyncProbeCompletion();
        if (!async_probe_requested_ || hal_published_) {
            int crc = hal_bridge_.ConfigureStream(target_sid, preview_w_, preview_h_, capture_w_, capture_h_);
            if (crc != 0 && target_sid != base_sensor_id_) {
                target_sid = base_sensor_id_;
                rel_zoom = (z100 >= 100u) ? z100 : 100u;
                (void)hal_bridge_.ConfigureStream(target_sid, preview_w_, preview_h_, capture_w_, capture_h_);
            }
        }
    } else if (hal_bridge_.IsSensorFailed(target_sid) && target_sid != base_sensor_id_) {
        target_sid = base_sensor_id_;
        rel_zoom = (z100 >= 100u) ? z100 : 100u;
    }

    active_sensor_id_ = target_sid;
    active_zoom_x100_ = rel_zoom;
    if (active_sensor_id_ != prev_sid) {
        ++lens_switch_count_;
        handoff_smooth_frames_ = 8u;
        if (!async_probe_requested_ || hal_published_) {
            hal_bridge_.SetSatTransitionHint(prev_sid, active_sensor_id_, 8u);
        }
    }
    const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
    const bool ois_on = ois_cap && (settings_.ois_mode != 2u);
    if (!async_probe_requested_ || hal_published_) {
        hal_bridge_.UpdateZoomAndOis(active_zoom_x100_, settings_.video_stab_mode, ois_on);
    }
}

void DijunCamServerCore::FillRenderParamsLocked(
    uint32_t frame_num,
    uint32_t w,
    uint32_t h,
    uint32_t stride,
    uint32_t exp_us,
    uint32_t iso,
    struct dijun_isp_render_params *out) const
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->sensor_id = active_sensor_id_;
    out->frame_number = frame_num;
    out->width = w;
    out->height = h;
    out->stride = stride ? stride : w;
    out->exposure_us = ((settings_.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_EXP) != 0u &&
                        settings_.manual_exposure_ns >= 1000ULL)
                           ? static_cast<uint32_t>(settings_.manual_exposure_ns / 1000ULL)
                           : exp_us;
    out->iso_gain = ((settings_.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_ISO) != 0u &&
                     settings_.manual_iso > 0u)
                        ? settings_.manual_iso
                        : iso;
    out->crop_x = settings_.crop_x;
    out->crop_y = settings_.crop_y;
    out->crop_w = settings_.crop_w;
    out->crop_h = settings_.crop_h;
    out->ae_mode = settings_.ae_mode;
    out->af_mode = settings_.af_mode;
    out->awb_mode = settings_.awb_mode;
    out->fps_min = settings_.fps_min;
    out->fps_max = settings_.fps_max;

    uint32_t eff_zoom = active_zoom_x100_;
    if (eff_zoom < 100u) eff_zoom = 100u;
    if (eff_zoom == 100u && logical_zoom_x100_ == 100u && settings_.crop_w > 0u) {
        const struct dijun_cam_sensor_desc *sdesc = FindSensor(active_sensor_id_);
        const uint32_t base_w = (sdesc && sdesc->active_width > 0u) ? sdesc->active_width : 4096u;
        if (base_w > settings_.crop_w) {
            eff_zoom = (base_w * 100u) / settings_.crop_w;
        }
    }
    out->zoom_ratio_x100 = eff_zoom;
}

const struct dijun_cam_sensor_desc *DijunCamServerCore::FindSensor(uint32_t sensor_id) const
{
    if (sensor_id >= DIJUN_CAM_MAX_SENSORS) {
        return nullptr;
    }
    return &sensors_[sensor_id];
}

void DijunCamServerCore::BuildEnumResponse(struct dijun_cam_enum_resp *out)
{
    if (!out) {
        return;
    }
    struct dijun_os4_hal_status st = hal_status();
    memset(out, 0, sizeof(*out));
    out->count = DIJUN_CAM_MAX_SENSORS;
    out->hal_backend = st.backend;
    copy_cstr(out->probe_reason, sizeof(out->probe_reason), st.reason);
    memcpy(out->sensors, sensors_, sizeof(sensors_));
}

void DijunCamServerCore::ResetSettingsToDefaultsLocked()
{
    memset(&settings_, 0, sizeof(settings_));
    settings_.ae_mode = 1u;
    settings_.af_mode = 3u;
    settings_.awb_mode = 1u;
    settings_.flash_mode = 0u;
    settings_.fps_min = 15;
    settings_.fps_max = 30;
    settings_.jpeg_quality = 90u;
    settings_.capture_intent = 1u;
    settings_.operation_mode = 0u;
}

void DijunCamServerCore::ForceEmergencyFlashOff(const char *reason)
{
    const char *sdir = getenv("DIJUN_TORCH_SYSFS_DIR");
    if (!sdir || !sdir[0]) {
        sdir = "/sys/kernel/xrisp/xrisp_flash";
    }
    char p_en[256], p_pow[256];
    int n1 = snprintf(p_en, sizeof(p_en), "%s/xrisp_flash_torch_en", sdir);
    int n3 = snprintf(p_pow, sizeof(p_pow), "%s/xrisp_flash_power", sdir);
    if (n1 <= 0 || static_cast<size_t>(n1) >= sizeof(p_en) ||
        n3 <= 0 || static_cast<size_t>(n3) >= sizeof(p_pow)) {
        return;
    }
    if (access(p_en, W_OK) != 0 || access(p_pow, W_OK) != 0) {
        return;
    }

    const char *lp = getenv("DIJUN_TORCH_LOCK_PATH");
    if (!lp || !lp[0]) {
        lp = "/data/vendor/dijun_torch.lock";
    }
    int lfd = open(lp, O_CREAT | O_RDWR | O_CLOEXEC, 0660);
    if (lfd >= 0) {
        (void)flock(lfd, LOCK_EX);
    }

    auto write_node = [](const char *path, const char *val) -> int {
        int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
        if (fd < 0) {
            fd = open(path, O_WRONLY | O_CLOEXEC);
        }
        if (fd < 0) return -errno;
        const size_t len = strlen(val);
        ssize_t wr = write(fd, val, len);
        int err = (wr < 0) ? -errno : ((static_cast<size_t>(wr) == len) ? 0 : -EIO);
        close(fd);
        return err;
    };

    /* W43-CAM Root-Cause Fix for xrisp_flash SGM37864 -EINVAL (-22):
     * 1) Kernel xrisp_flash_sgm37864_dev.c enforces TORCH_MIN_CURRENT = 1 mA (1..500 mA);
     *    writing "0\n" to xrisp_flash_torch_curr ALWAYS returns -EINVAL (-22) and must NEVER be done!
     * 2) xrisp_flash_power is write-only (show == NULL), so read() fails on real hardware;
     *    xrisp_flash_power_down() safely clamps power_cnt < 0 back to 0 and returns 0.
     * 3) Strict shutoff order: disable channels ("1 0 2 0\n") BEFORE cutting power ("0\n"). */
    int rc_en = write_node(p_en, "1 0 2 0\n");
    int rc_pow = write_node(p_pow, "0\n");
    if (lfd >= 0) {
        (void)flock(lfd, LOCK_UN);
        close(lfd);
    }
    Os4HalBridge::WriteHostEventLine(
        "emergency_flash_off: reason=%s flash_mode=%u rc_en=%d rc_pow=%d",
        reason ? reason : "unknown",
        static_cast<unsigned>(settings_.flash_mode), rc_en, rc_pow);
}

void DijunCamServerCore::ResetSessionLocked(bool force_flash_off, bool skip_hw_stop)
{
    if (!skip_hw_stop) {
        if (isolated_worker_mode_) {
            PumpIspWorkerEvents(0);
            if (worker_state_ == 2 && worker_stream_configured_) {
                uint8_t clr = 0u;
                struct IspWorkerStateResp sresp{};
                (void)WorkerRpc(DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr), nullptr, 0u, &sresp, sizeof(sresp), 500);
                worker_stream_configured_ = false;
            }
        } else {
            SyncAsyncProbeCompletion();
            if (!async_probe_requested_ || hal_published_) {
                hal_bridge_.StopStream();
            }
        }
    }
    if (force_flash_off || settings_.flash_mode != 0u) {
        ForceEmergencyFlashOff(force_flash_off ? "owner_client_disconnect" : "session_reset_flash_active");
    }
    ResetSettingsToDefaultsLocked();
    preview_fmt_ = DIJUN_CAM_WIRE_FMT_NV12;
    active_sid_ = 0;
    active_route_ = DIJUN_CAM_ROUTE_NONE;
    active_priority_ = 0;
    base_sensor_id_ = 0;
    active_sensor_id_ = 0;
    logical_zoom_x100_ = 100u;
    active_zoom_x100_ = 100u;
    lens_switch_count_ = 0u;
    handoff_smooth_frames_ = 0u;
    owner_fd_ = -1;
}

void DijunCamServerCore::BroadcastDeviceAvailable(int (&clients)[kMaxClients], int skip_fd)
{
    for (size_t i = 0; i < kMaxClients; ++i) {
        if (clients[i] >= 0 && clients[i] != skip_fd) {
            struct dijun_sc_hdr40 evt{};
            evt.subsys = DIJUN_SC_SUBSYS_CAM;
            evt.opcode = DIJUN_CAM_EVT_DEVICE_AVAILABLE;
            evt.flags = DIJUN_SC_FLAG_EVT;
            (void)dijun_sc_send(clients[i], &evt, nullptr, nullptr, 0);
        }
    }
}

void DijunCamServerCore::HandleAcquire(
    int cfd,
    int (&clients)[kMaxClients],
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload)
{
    (void)clients;
    if (hdr.payload_len < sizeof(struct dijun_cam_acquire_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_acquire_req req{};
    memcpy(&req, payload, sizeof(req));
    if (req.sensor_id == 5u) {
        req.sensor_id = 1u;
    } else if (req.sensor_id == 4u) {
        req.sensor_id = 0u;
    }
    if (req.sensor_id >= DIJUN_CAM_MAX_SENSORS) {
        (void)send_status_reply(cfd, hdr, -ENODEV, nullptr, 0);
        return;
    }

    const uint64_t t0_ns = monotonic_ns();
    uint32_t eff_prio = req.priority;
    if (eff_prio == 0) {
        eff_prio = (req.route == DIJUN_CAM_ROUTE_ANCO_B)
                       ? static_cast<uint32_t>(DIJUN_CAM_PRIO_ANCO_HALD8_COLOR_B)
                       : ((req.route == DIJUN_CAM_ROUTE_A_SHARE)
                              ? static_cast<uint32_t>(DIJUN_CAM_PRIO_A_SHARE)
                              : static_cast<uint32_t>(DIJUN_CAM_PRIO_HMOS_A));
    }

    /* Route A-Share (ordinary container apps) never takes ISP session ownership; use BorrowFrame */
    if (req.route == DIJUN_CAM_ROUTE_A_SHARE) {
        struct dijun_cam_acquire_resp sresp{};
        sresp.session_id = active_sid_ ? active_sid_ : 0x43414D5348415245ULL;
        sresp.granted_route = DIJUN_CAM_ROUTE_A_SHARE;
        sresp.sensor_mask = compute_sensor_mask(sensors_);
        sresp.isp_hw_version = 0x00010100u;
        sresp.reserved = hal_status().backend;
        (void)send_status_reply(cfd, hdr, 0, &sresp, sizeof(sresp));
        return;
    }

    const bool need_preempt_other =
        (active_sid_ != 0 && owner_fd_ >= 0 && owner_fd_ != cfd) &&
        ((req.route == DIJUN_CAM_ROUTE_ANCO_B && active_route_ != DIJUN_CAM_ROUTE_ANCO_B && eff_prio >= active_priority_) ||
         (eff_prio > active_priority_));

    if (need_preempt_other) {
        const uint32_t victim_prev_route = active_route_;
        struct dijun_cam_preempt_evt pevt{};
        pevt.victim_session_id = active_sid_;
        pevt.new_owner_route = req.route;
        pevt.deadline_ms = 50u;

        struct dijun_sc_hdr40 ehdr{};
        ehdr.subsys = DIJUN_SC_SUBSYS_CAM;
        ehdr.opcode = DIJUN_CAM_EVT_PREEMPTED;
        ehdr.flags = DIJUN_SC_FLAG_EVT;
        ehdr.payload_len = sizeof(pevt);
        ehdr.session_handle = active_sid_;
        (void)dijun_sc_send(owner_fd_, &ehdr, &pevt, nullptr, 0);

        /* Immediately reset server-side session & flash (<60ms deterministic handover guarantee:
         * when Route B preempts Route A, skip synchronous StopStream() and immediately terminate
         * the isolated ISP worker subprocess or run short-timeout ReleaseIspForRouteB!) */
        ResetSessionLocked(true, req.route == DIJUN_CAM_ROUTE_ANCO_B);
        preempt_pending_ = false;
        pending_cfd_ = -1;

        if (victim_prev_route == DIJUN_CAM_ROUTE_ANCO_B && req.route == DIJUN_CAM_ROUTE_HMOS_A) {
            if (isolated_worker_mode_) {
                worker_state_ = 0;
                (void)SpawnIspWorker();
            } else {
                (void)hal_bridge_.ReacquireIspAfterRouteB();
            }
            ++route_a_reclaim_count_;
        }
    }

    if (active_sid_ == 0 || owner_fd_ == cfd) {
        if (owner_fd_ == cfd && active_sid_ != 0 && req.sensor_id != active_sensor_id_) {
            if (isolated_worker_mode_) {
                PumpIspWorkerEvents(0);
                if (worker_state_ == 2) {
                    uint8_t clr = 1u;
                    struct IspWorkerStateResp sresp{};
                    (void)WorkerRpc(DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr), nullptr, 0u, &sresp, sizeof(sresp), 500);
                    worker_stream_configured_ = false;
                }
            } else {
                SyncAsyncProbeCompletion();
                if (!async_probe_requested_ || hal_published_) {
                    hal_bridge_.StopStream();
                    hal_bridge_.ClearLastValidFrame();
                }
            }
            if (req.sensor_id == 1u && settings_.flash_mode != 0u) {
                ForceEmergencyFlashOff("switch_to_front_sensor");
                settings_.flash_mode = 0u;
            }
            ResetSettingsToDefaultsLocked();
        }

        if (req.route == DIJUN_CAM_ROUTE_ANCO_B) {
            uint32_t closed_fds = 0u;
            uint64_t yield_us = 0ULL;
            if (isolated_worker_mode_) {
                CloseAndReapIspWorker(true, &closed_fds, &yield_us);
                worker_state_ = 4; /* yielded_route_b */
                worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
                worker_last_status_.provider_loaded = 0u;
                copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "yielded_to_route_b_hald8_color");
            } else {
                SyncAsyncProbeCompletion();
                (void)hal_bridge_.ReleaseIspForRouteB(40u, &closed_fds, &yield_us);
            }
            uint64_t total_us = (monotonic_ns() - t0_ns) / 1000ULL;
            if (total_us == 0ULL) total_us = 1ULL;
            last_handover_us_ = total_us;
            if (total_us > max_handover_us_) max_handover_us_ = total_us;
            closed_xrisp_fds_last_ = closed_fds;
            ++route_b_handover_count_;
            Os4HalBridge::WriteDiagLine(
                "arbiter_route_b_granted: sid=0x%llx prio=%u handover_us=%llu closed_xrisp_fds=%u count=%u",
                static_cast<unsigned long long>(next_sid_), eff_prio,
                static_cast<unsigned long long>(total_us), closed_fds, route_b_handover_count_);
        } else if (req.route == DIJUN_CAM_ROUTE_HMOS_A) {
            if (isolated_worker_mode_) {
                if (worker_state_ == 4) {
                    worker_state_ = 0;
                    (void)SpawnIspWorker();
                    ++route_a_reclaim_count_;
                } else {
                    (void)EnsureIspWorkerStarted();
                }
            } else if (hal_bridge_.is_isp_yielded_to_route_b()) {
                (void)hal_bridge_.ReacquireIspAfterRouteB();
                ++route_a_reclaim_count_;
            }
        }

        active_sid_ = next_sid_++;
        active_route_ = req.route;
        active_priority_ = eff_prio;
        base_sensor_id_ = req.sensor_id;
        active_sensor_id_ = req.sensor_id;
        logical_zoom_x100_ = 100u;
        active_zoom_x100_ = 100u;
        owner_fd_ = cfd;

        struct dijun_cam_acquire_resp resp{};
        resp.session_id = active_sid_;
        resp.granted_route = active_route_;
        resp.sensor_mask = compute_sensor_mask(sensors_);
        resp.isp_hw_version = 0x00010100u;
        resp.reserved = (isolated_worker_mode_ && req.route == DIJUN_CAM_ROUTE_HMOS_A && worker_preflight_passed_once_)
                            ? static_cast<uint32_t>(DIJUN_CAM_BACKEND_OS4_HW)
                            : hal_status().backend;
        (void)send_status_reply(cfd, hdr, 0, &resp, sizeof(resp));
        return;
    }

    (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
}

void DijunCamServerCore::HandleRelease(
    int cfd,
    int (&clients)[kMaxClients],
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_release_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_release_req req{};
    memcpy(&req, payload, sizeof(req));
    uint32_t prev_route = active_route_;
    bool released_active = false;

    if ((owner_fd_ == cfd || (req.session_id != 0ULL && req.session_id == active_sid_)) &&
        (req.session_id == 0 || req.session_id == active_sid_)) {
        ResetSessionLocked();
        released_active = true;
    }
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);

    if (preempt_pending_ && pending_cfd_ >= 0 && active_sid_ == 0) {
        int new_fd = pending_cfd_;
        struct dijun_sc_hdr40 nhdr = pending_hdr_;
        struct dijun_cam_acquire_req nreq = pending_req_;
        preempt_pending_ = false;
        pending_cfd_ = -1;
        HandleAcquire(new_fd, clients, nhdr, reinterpret_cast<const uint8_t *>(&nreq));
        return;
    }

    if (released_active && prev_route == DIJUN_CAM_ROUTE_ANCO_B && active_sid_ == 0) {
        if (isolated_worker_mode_) {
            worker_state_ = 0;
            (void)SpawnIspWorker();
        } else {
            (void)hal_bridge_.ReacquireIspAfterRouteB();
        }
        ++route_a_reclaim_count_;
        BroadcastDeviceAvailable(clients, cfd);
    }
}

void DijunCamServerCore::HandleConfigure(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_stream_cfg_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_stream_cfg_req cfg{};
    memcpy(&cfg, payload, sizeof(cfg));
    if (cfd != owner_fd_ || cfg.session_id != active_sid_) {
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }
    preview_w_ = cfg.preview_width ? cfg.preview_width : 1920u;
    preview_h_ = cfg.preview_height ? cfg.preview_height : 1080u;
    preview_fmt_ = (cfg.preview_format == DIJUN_CAM_WIRE_FMT_P010 && base_sensor_id_ != 1u)
                       ? DIJUN_CAM_WIRE_FMT_P010
                       : DIJUN_CAM_WIRE_FMT_NV12;
    if (preview_fmt_ == DIJUN_CAM_WIRE_FMT_P010) {
        settings_.hdr_vivid_enable = 1u;
    } else if (cfg.preview_format == DIJUN_CAM_WIRE_FMT_NV12) {
        settings_.hdr_vivid_enable = 0u;
    }
    capture_w_ = cfg.capture_width ? cfg.capture_width : 4096u;
    capture_h_ = cfg.capture_height ? cfg.capture_height : 3072u;
    dps_enabled_ = (cfg.dps_enabled != 0);

    if (isolated_worker_mode_) {
        RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
        int crc = WorkerConfigureCurrentLocked();
        if (crc != 0 && active_sensor_id_ != base_sensor_id_) {
            active_sensor_id_ = base_sensor_id_;
            RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
            (void)WorkerConfigureCurrentLocked();
        }
        (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
        return;
    }

    SyncAsyncProbeCompletion();
    RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
    if (!async_probe_requested_ || hal_published_) {
        hal_bridge_.Update3ASettings(settings_);
        (void)hal_bridge_.UpdateFpsRange(settings_.fps_min, settings_.fps_max);
        int crc = hal_bridge_.ConfigureStream(active_sensor_id_, preview_w_, preview_h_, capture_w_, capture_h_);
        if (crc != 0 && active_sensor_id_ != base_sensor_id_) {
            active_sensor_id_ = base_sensor_id_;
            RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
            (void)hal_bridge_.ConfigureStream(active_sensor_id_, preview_w_, preview_h_, capture_w_, capture_h_);
        }
        (void)hal_bridge_.UpdateFpsRange(settings_.fps_min, settings_.fps_max);
        hal_bridge_.Update3ASettings(settings_);
    }
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
}

void DijunCamServerCore::HandleStopStream(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_stop_stream_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_stop_stream_req req{};
    memcpy(&req, payload, sizeof(req));
    if (cfd != owner_fd_ || (req.session_id != 0ULL && req.session_id != active_sid_)) {
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }
    if (isolated_worker_mode_) {
        PumpIspWorkerEvents(0);
        if (worker_state_ == 2) {
            uint8_t clr = 0u;
            struct IspWorkerStateResp sresp{};
            (void)WorkerRpc(DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr), nullptr, 0u, &sresp, sizeof(sresp), 500);
            worker_stream_configured_ = false;
        }
    } else {
        SyncAsyncProbeCompletion();
        if (!async_probe_requested_ || hal_published_) {
            hal_bridge_.StopStream();
        }
    }
    if (settings_.flash_mode != 0u) {
        ForceEmergencyFlashOff("stop_stream_reset");
        settings_.flash_mode = 0u;
    }
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
}

void DijunCamServerCore::HandleEnumCameras(int cfd, const struct dijun_sc_hdr40 &hdr)
{
    struct dijun_cam_enum_resp resp{};
    BuildEnumResponse(&resp);
    (void)send_status_reply(cfd, hdr, 0, &resp, sizeof(resp));
}

void DijunCamServerCore::HandleGetAbility(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_ability_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_ability_req req{};
    memcpy(&req, payload, sizeof(req));
    uint32_t sid = req.sensor_id;
    bool is_front_wide_alias = (sid == 5u);
    if (req.camera_id[0] != '\0') {
        if (strcmp(req.camera_id, "device/0") == 0 || strcmp(req.camera_id, "0") == 0) sid = 0u;
        else if (strcmp(req.camera_id, "device/1") == 0 || strcmp(req.camera_id, "1") == 0) sid = 1u;
        else if (strcmp(req.camera_id, "device/2") == 0 || strcmp(req.camera_id, "2") == 0) sid = 2u;
        else if (strcmp(req.camera_id, "device/3") == 0 || strcmp(req.camera_id, "3") == 0) sid = 3u;
        else if (strcmp(req.camera_id, "device/4") == 0 || strcmp(req.camera_id, "4") == 0) sid = 4u;
        else if (strcmp(req.camera_id, "device/5") == 0 || strcmp(req.camera_id, "5") == 0) {
            sid = 1u;
            is_front_wide_alias = true;
        }
    }
    if (sid == 5u) {
        sid = 1u;
        is_front_wide_alias = true;
    }
    const struct dijun_cam_sensor_desc *desc = FindSensor(sid);
    if (!desc) {
        (void)send_status_reply(cfd, hdr, -ENODEV, nullptr, 0);
        return;
    }
    struct dijun_cam_sensor_desc out_desc = *desc;
    if (is_front_wide_alias) {
        out_desc.sensor_id = 5u;
        out_desc.facing = DIJUN_CAM_FACING_FRONT;
        copy_cstr(out_desc.camera_id, sizeof(out_desc.camera_id), "device/5");
        copy_cstr(out_desc.sensor_name, sizeof(out_desc.sensor_name), "ov32b_wide");
    }
    (void)send_status_reply(cfd, hdr, 0, &out_desc, sizeof(out_desc));
}

void DijunCamServerCore::HandleUpdateSettings(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    constexpr size_t kLegacySettingsSize = __builtin_offsetof(struct dijun_cam_settings, zoom_ratio_x100);
    if (hdr.payload_len < kLegacySettingsSize) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_settings req{};
    size_t copy_len = (hdr.payload_len < sizeof(req)) ? hdr.payload_len : sizeof(req);
    memcpy(&req, payload, copy_len);
    if (cfd != owner_fd_ || (req.session_id != 0 && req.session_id != active_sid_)) {
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }
    const int32_t prev_fmin = settings_.fps_min;
    const int32_t prev_fmax = settings_.fps_max;
    settings_ = req;
    settings_.session_id = active_sid_;
    if (settings_.jpeg_quality == 0u || settings_.jpeg_quality > 100u) {
        settings_.jpeg_quality = 90u;
    }
    if (settings_.fps_min <= 0 || settings_.fps_min > 240) {
        settings_.fps_min = prev_fmin > 0 ? prev_fmin : 15;
    }
    if (settings_.fps_max < settings_.fps_min || settings_.fps_max > 240) {
        settings_.fps_max = prev_fmax >= settings_.fps_min ? prev_fmax : 30;
    }
    if (base_sensor_id_ == 1u && settings_.fps_max > 60) {
        settings_.fps_max = 60;
        if (settings_.fps_min > 60) {
            settings_.fps_min = 30;
        }
    }
    if (settings_.capture_intent == 3u) {
        if (settings_.fps_max >= 24 && settings_.fps_min < settings_.fps_max) {
            settings_.fps_min = settings_.fps_max;
        }
    }

    uint32_t req_z100 = req.zoom_ratio_x100;
    if (req_z100 < 50u || req_z100 > 10000u) {
        req_z100 = 100u;
        const struct dijun_cam_sensor_desc *bdesc = FindSensor(base_sensor_id_);
        const uint32_t bw = (bdesc && bdesc->active_width > 0u) ? bdesc->active_width : 4096u;
        if (settings_.crop_w > 0u && bw > settings_.crop_w) {
            req_z100 = (bw * 100u) / settings_.crop_w;
        }
    }
    settings_.zoom_ratio_x100 = req_z100;
    const uint32_t prev_sid_before_route = active_sensor_id_;
    RouteZoomAndConfigureLocked(req_z100, true);

    if (isolated_worker_mode_) {
        if (WaitIspWorkerReadyBounded(3500u)) {
            struct IspWorkerSettingsReq sreq{};
            sreq.settings = settings_;
            sreq.rel_zoom_x100 = active_zoom_x100_;
            sreq.sat_smooth_frames = (active_sensor_id_ != prev_sid_before_route) ? 8u : 0u;
            sreq.sat_from_sid = static_cast<uint8_t>(prev_sid_before_route);
            sreq.sat_to_sid = static_cast<uint8_t>(active_sensor_id_);
            const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
            sreq.ois_on = (ois_cap && settings_.ois_mode != 2u) ? 1u : 0u;
            sreq.update_fps =
                (settings_.fps_min != prev_fmin || settings_.fps_max != prev_fmax || settings_.capture_intent == 3u)
                    ? 1u
                    : 0u;
            struct IspWorkerStateResp sresp{};
            if (WorkerRpc(DIJUN_ISP_WKR_OP_UPDATE_SET, &sreq, sizeof(sreq), nullptr, 0u, &sresp, sizeof(sresp), 2500) == 0) {
                worker_failed_sensor_mask_ = sresp.failed_sensor_mask;
                worker_last_status_ = sresp.status;
                worker_last_hw_diag_ = sresp.hw_diag;
            }
        }
        (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
        return;
    }

    SyncAsyncProbeCompletion();
    if (!async_probe_requested_ || hal_published_) {
        hal_bridge_.Update3ASettings(settings_);
        if (settings_.fps_min != prev_fmin || settings_.fps_max != prev_fmax || settings_.capture_intent == 3u) {
            (void)hal_bridge_.UpdateFpsRange(settings_.fps_min, settings_.fps_max);
        }
    }
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
}

void DijunCamServerCore::HandleQueueFrame(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload,
    int rx_fds[DIJUN_SC_MAX_FDS])
{
    int dmabuf_fd = (hdr.fd_count >= 1) ? rx_fds[0] : -1;
    int acq_fence = (hdr.fd_count >= 2) ? rx_fds[1] : -1;
    if (hdr.fd_count > 2) {
        dijun_close_fds(&rx_fds[2], hdr.fd_count - 2);
    }

    if (hdr.payload_len < sizeof(struct dijun_cam_frame_req) || dmabuf_fd < 0 || acq_fence < 0) {
        if (dmabuf_fd >= 0) close(dmabuf_fd);
        if (acq_fence >= 0) close(acq_fence);
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }

    struct dijun_cam_frame_req req{};
    memcpy(&req, payload, sizeof(req));
    const size_t min_p010_unpadded =
        (static_cast<size_t>(req.width) * 2u * static_cast<size_t>(req.height) * 3u) / 2u;
    const bool is_p010_req =
        (active_sensor_id_ != 1u) &&
        (preview_fmt_ == DIJUN_CAM_WIRE_FMT_P010 || settings_.hdr_vivid_enable != 0u) &&
        (req.byte_size >= min_p010_unpadded);
    const uint32_t min_row_bytes = is_p010_req ? (req.width * 2u) : req.width;
    uint32_t eff_stride = req.stride ? req.stride : min_row_bytes;
    if (eff_stride < min_row_bytes) {
        eff_stride = min_row_bytes;
    }
    const size_t min_frame_bytes =
        (static_cast<size_t>(eff_stride) * static_cast<size_t>(req.height) * 3u) / 2u;
    if (cfd != owner_fd_ || req.session_id != active_sid_ ||
        req.width < 2u || req.height < 2u ||
        req.byte_size < min_frame_bytes || req.byte_size > (96u * 1024u * 1024u)) {
        close(dmabuf_fd);
        close(acq_fence);
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }

    uint64_t val = 0;
    (void)read(acq_fence, &val, sizeof(val));
    close(acq_fence);

    MmapGuard map;
    uint8_t *pixels = map.MapFd(dmabuf_fd, req.byte_size);
    if (!pixels) {
        close(dmabuf_fd);
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    struct dijun_isp_render_params rparams{};
    FillRenderParamsLocked(
        req.frame_number,
        req.width,
        req.height,
        eff_stride,
        10000u + (req.frame_number & 0xFFu) * 50u,
        (active_sensor_id_ == 1u) ? 200u : 100u,
        &rparams);
    rparams.want_p010 = is_p010_req ? 1u : 0u;
    rparams.hdr_vivid = is_p010_req ? 1u : 0u;

    int rrc = RenderFrameSafe(&rparams, pixels, req.byte_size, dmabuf_fd);
    if (handoff_smooth_frames_ > 0u) {
        --handoff_smooth_frames_;
    }
    if (rrc < 0) {
        map.Reset();
        close(dmabuf_fd);
        (void)send_status_reply(cfd, hdr, rrc, nullptr, 0);
        return;
    }

    uint8_t applied_style = DIJUN_HALD8_COLOR_STYLE_BYPASS;
    if (!is_p010_req) {
        applied_style = hald8_color_lut_.ResolveEffectiveStyle(
            settings_.hald8_color_color_style, settings_.hald8_color_style_set != 0u);
        const char *live_lut_env = getenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW");
        const bool want_live_lut =
            (settings_.hald8_color_style_set != 0u) ||
            (live_lut_env && live_lut_env[0] == '1') ||
            (applied_style == DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE);
        if (want_live_lut) {
            (void)hald8_color_lut_.ApplyToNv12(
                pixels,
                req.width,
                req.height,
                eff_stride,
                settings_.hald8_color_color_style,
                settings_.hald8_color_style_set != 0u,
                &applied_style);
        }
    }

    uint32_t csum = 0u;
    const uint32_t active_row_b = is_p010_req ? (req.width * 2u) : req.width;
    const size_t active_y_pixels = static_cast<size_t>(req.width) * static_cast<size_t>(req.height);
    if (eff_stride == active_row_b) {
        size_t csum_len = static_cast<size_t>(active_row_b) * static_cast<size_t>(req.height);
        if (csum_len > req.byte_size) {
            csum_len = req.byte_size;
        }
        if (active_y_pixels <= (1920u * 1080u)) {
            csum = dijun_fnv1a32(pixels, csum_len);
        } else {
            /* W38-R4 4K60 optimization: stride-sample 64B blocks every 1024B to save ~700 MB/s CPU hash overhead */
            uint32_t h = 2166136261u;
            for (size_t off = 0u; off < csum_len; off += 1024u) {
                const size_t blk = (off + 64u <= csum_len) ? 64u : (csum_len - off);
                for (size_t k = 0u; k < blk; ++k) {
                    h ^= pixels[off + k];
                    h *= 16777619u;
                }
            }
            csum = h;
        }
    } else {
        /* Post-W48 256B row-stride aware hash: sample ONLY [0..active_row_b) active bytes per row,
         * never reading right-hand DMA padding [active_row_b..eff_stride). */
        uint32_t h = 2166136261u;
        const uint32_t row_step = (active_y_pixels <= (1920u * 1080u)) ? 1u : 8u;
        for (uint32_t ry = 0u; ry < req.height; ry += row_step) {
            const uint8_t *row_p = pixels + static_cast<size_t>(ry) * static_cast<size_t>(eff_stride);
            const uint32_t col_step = (active_y_pixels <= (1920u * 1080u)) ? 1u : 4u;
            for (uint32_t rx = 0u; rx < active_row_b; rx += col_step) {
                h ^= row_p[rx];
                h *= 16777619u;
            }
        }
        csum = h;
    }
    uint8_t sampled_mean_y = 0u;
    if (is_p010_req) {
        Os4HalBridge::MeasureP010LumaStats(
            pixels, req.width, req.height, eff_stride,
            &sampled_mean_y, nullptr);
    } else {
        Os4HalBridge::MeasureNv12LumaStats(
            pixels, req.width, req.height, eff_stride,
            &sampled_mean_y, nullptr);
    }
    map.Reset();

    int rel_fence = create_signaled_fence_fd();
    if (rel_fence < 0) {
        close(dmabuf_fd);
        (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
        return;
    }

    struct dijun_cam_frame_meta meta{};
    meta.session_id = active_sid_;
    meta.stream_id = req.stream_id;
    meta.frame_number = req.frame_number;
    meta.sensor_timestamp_ns = monotonic_ns();
    meta.exposure_us = rparams.exposure_us;
    meta.analog_gain_iso = rparams.iso_gain;
    meta.focus_state = 1u;
    meta.awb_state = 0u;
    meta.ae_state = 2u;
    meta.mean_luma_y = sampled_mean_y;
    if (rrc == 0) {
        Os4HalBridge::dijun_hw_result_meta hwm{};
        if (isolated_worker_mode_) {
            hwm = worker_last_hw_meta_;
        } else {
            hal_bridge_.GetLatestHwMeta(&hwm);
        }
        if (hwm.valid) {
            if (hwm.exposure_us > 0u) meta.exposure_us = hwm.exposure_us;
            if (hwm.iso_gain > 0u) meta.analog_gain_iso = hwm.iso_gain;
            meta.focus_state = hwm.focus_state;
            meta.awb_state = hwm.awb_state;
            meta.ae_state = hwm.ae_state;
        }
    }
    meta.pixel_checksum_fnv1a = csum;
    meta.byte_size = req.byte_size;
    meta.crop_x = settings_.crop_x;
    meta.crop_y = settings_.crop_y;
    meta.crop_w = settings_.crop_w;
    meta.crop_h = settings_.crop_h;
    meta.ae_mode = settings_.ae_mode;
    meta.af_mode = settings_.af_mode;
    meta.awb_mode = settings_.awb_mode;
    meta.flash_mode = (settings_.flash_mode <= 3u) ? settings_.flash_mode : 0u;
    meta.flash_state = (base_sensor_id_ == 0u || base_sensor_id_ == 4u) ? 1u : 0u;
    meta.operation_mode = settings_.operation_mode;
    meta.wb_kelvin = settings_.manual_wb_kelvin;
    meta.focus_distance_diopters =
        ((settings_.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_FOCUS) != 0u) ? settings_.manual_focus_distance : 1.0f;
    {
        struct dijun_os4_hw_diag hwd = isolated_worker_mode_ ? worker_last_hw_diag_ : hal_bridge_.hw_diag();
        meta.antibanding_mode = hwd.last_antibanding_mode;
        meta.ois_active = hwd.ois_active_mode;
        meta.tof_available = hwd.tof_node_present;
        meta.flicker_detected_hz = hwd.flicker_detected_hz;
        meta.tof_distance_mm = hwd.tof_distance_mm;
        meta.npu_aiawb_gate = hwd.npu_aiawb_gate;
        meta.bayer_cfa_pattern = hwd.bayer_cfa_pattern;
        meta.ois_gyro_ts_ns = hwd.ois_gyro_sync_ts_ns;
        meta.isz_mode = hwd.isz_active_mode;
        meta.sat_mode_active = static_cast<uint8_t>(
            (hwd.sat_node_present ? 1u : 0u) |
            (hwd.sat_dual_standby_ready ? 2u : 0u) |
            ((handoff_smooth_frames_ > 0u) ? 4u : 0u));
        meta.applied_hald8_color_style = applied_style;
        meta.hdr_vivid_p010 = is_p010_req ? 1u : 0u;
        meta.parallax_comp_dx = hwd.parallax_dx_px;
        meta.parallax_comp_dy = hwd.parallax_dy_px;
    }
    meta.hal_backend = (rrc == 0)
                           ? static_cast<uint8_t>(DIJUN_CAM_BACKEND_OS4_HW)
                           : static_cast<uint8_t>(DIJUN_CAM_BACKEND_DEGRADED_SW);

    struct dijun_sc_hdr40 rhdr{};
    rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
    rhdr.opcode = DIJUN_CAM_EVT_FRAME_READY;
    rhdr.flags = DIJUN_SC_FLAG_RESP;
    rhdr.seq_id = hdr.seq_id;
    rhdr.fd_count = 2;
    rhdr.payload_len = sizeof(meta);
    rhdr.session_handle = active_sid_;
    rhdr.fd_roles[0] = DIJUN_SC_FD_DMABUF;
    rhdr.fd_roles[1] = DIJUN_SC_FD_REL_FENCE;

    int out_fds[2] = {dmabuf_fd, rel_fence};
    (void)dijun_sc_send(cfd, &rhdr, &meta, out_fds, 2);
    close(dmabuf_fd);
    close(rel_fence);
}

void DijunCamServerCore::HandleQuickView(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload,
    int rx_fds[DIJUN_SC_MAX_FDS])
{
    int qv_fd = (hdr.fd_count >= 1) ? rx_fds[0] : -1;
    int acq_fence = (hdr.fd_count >= 2) ? rx_fds[1] : -1;
    if (hdr.fd_count > 2) {
        dijun_close_fds(&rx_fds[2], hdr.fd_count - 2);
    }

    if (hdr.payload_len < sizeof(struct dijun_cam_quickview_req) || qv_fd < 0 || acq_fence < 0) {
        if (qv_fd >= 0) close(qv_fd);
        if (acq_fence >= 0) close(acq_fence);
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }

    struct dijun_cam_quickview_req req{};
    memcpy(&req, payload, sizeof(req));
    if (cfd != owner_fd_ || req.session_id != active_sid_ || req.qv_byte_size == 0 || req.qv_byte_size > (32u * 1024u * 1024u)) {
        close(qv_fd);
        close(acq_fence);
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }

    uint64_t val = 0;
    (void)read(acq_fence, &val, sizeof(val));
    close(acq_fence);

    MmapGuard map;
    uint8_t *px = map.MapFd(qv_fd, req.qv_byte_size);
    if (!px) {
        close(qv_fd);
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    const uint32_t aligned_qv_stride = dijun_cam_align256(req.qv_width);
    const size_t aligned_qv_bytes =
        (static_cast<size_t>(aligned_qv_stride) * static_cast<size_t>(req.qv_height) * 3u) / 2u;
    const uint32_t qv_stride =
        (req.qv_width > 0u && req.qv_byte_size >= aligned_qv_bytes) ? aligned_qv_stride : req.qv_width;
    const size_t min_qv_bytes =
        (static_cast<size_t>(qv_stride) * static_cast<size_t>(req.qv_height) * 3u) / 2u;
    if (req.qv_width < 2u || req.qv_height < 2u || req.qv_byte_size < min_qv_bytes) {
        map.Reset();
        close(qv_fd);
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }

    struct dijun_isp_render_params rparams{};
    FillRenderParamsLocked(
        req.capture_seq,
        req.qv_width,
        req.qv_height,
        qv_stride,
        8000u,
        100u,
        &rparams);
    (void)RenderFrameSafe(&rparams, px, req.qv_byte_size, qv_fd);
    (void)hald8_color_lut_.ApplyToNv12(
        px,
        req.qv_width,
        req.qv_height,
        qv_stride,
        settings_.hald8_color_color_style,
        settings_.hald8_color_style_set != 0u,
        nullptr);
    uint32_t qv_csum = 2166136261u;
    for (uint32_t ry = 0u; ry < req.qv_height; ++ry) {
        const uint8_t *row_p = px + static_cast<size_t>(ry) * static_cast<size_t>(qv_stride);
        for (uint32_t rx = 0u; rx < req.qv_width; ++rx) {
            qv_csum ^= row_p[rx];
            qv_csum *= 16777619u;
        }
    }
    map.Reset();

    char image_id[32];
    uint32_t job_seq = next_dps_seq_++;
    snprintf(image_id, sizeof(image_id), "DJ_DPS_%04u", job_seq);

    size_t slot_idx = kMaxDpsJobs;
    for (size_t i = 0; i < kMaxDpsJobs; ++i) {
        if (!dps_jobs_[i].active) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx >= kMaxDpsJobs) {
        slot_idx = job_seq % kMaxDpsJobs;
    }
    dps_jobs_[slot_idx].active = true;
    dps_jobs_[slot_idx].owner_fd = cfd;
    dps_jobs_[slot_idx].session_id = active_sid_;
    dps_jobs_[slot_idx].sensor_id = active_sensor_id_;
    dps_jobs_[slot_idx].full_w = req.full_width ? req.full_width : capture_w_;
    dps_jobs_[slot_idx].full_h = req.full_height ? req.full_height : capture_h_;
    dps_jobs_[slot_idx].zoom_x100 = logical_zoom_x100_;
    dps_jobs_[slot_idx].isz_mode = isolated_worker_mode_
                                       ? worker_last_hw_diag_.isz_active_mode
                                       : hal_bridge_.hw_diag().isz_active_mode;
    dps_jobs_[slot_idx].hald8_color_style = settings_.hald8_color_color_style;
    dps_jobs_[slot_idx].hald8_color_style_set = settings_.hald8_color_style_set;
    dps_jobs_[slot_idx].mivi_mode = settings_.dps_mivi_mode;
    dps_jobs_[slot_idx].jpeg_orient = settings_.jpeg_orientation;
    dps_jobs_[slot_idx].jpeg_qual = settings_.jpeg_quality ? settings_.jpeg_quality : 92u;
    copy_cstr(dps_jobs_[slot_idx].image_id, sizeof(dps_jobs_[slot_idx].image_id), image_id);

    int rel_fence = create_signaled_fence_fd();
    if (rel_fence < 0) {
        close(qv_fd);
        (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
        return;
    }

    struct dijun_cam_quickview_resp resp{};
    resp.session_id = active_sid_;
    resp.capture_seq = req.capture_seq;
    resp.qv_checksum_fnv1a = qv_csum;
    copy_cstr(resp.image_id, sizeof(resp.image_id), image_id);

    struct dijun_sc_hdr40 rhdr{};
    rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
    rhdr.opcode = DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW;
    rhdr.flags = DIJUN_SC_FLAG_RESP;
    rhdr.seq_id = hdr.seq_id;
    rhdr.fd_count = 2;
    rhdr.payload_len = sizeof(resp);
    rhdr.session_handle = active_sid_;
    rhdr.fd_roles[0] = DIJUN_SC_FD_DMABUF;
    rhdr.fd_roles[1] = DIJUN_SC_FD_REL_FENCE;

    int out_fds[2] = {qv_fd, rel_fence};
    (void)dijun_sc_send(cfd, &rhdr, &resp, out_fds, 2);
    close(qv_fd);
    close(rel_fence);
}

void DijunCamServerCore::HandleDpsProcess(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_dps_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_dps_req req{};
    memcpy(&req, payload, sizeof(req));

    DpsJob *found = nullptr;
    for (size_t i = 0; i < kMaxDpsJobs; ++i) {
        if (dps_jobs_[i].active && strcmp(dps_jobs_[i].image_id, req.image_id) == 0) {
            found = &dps_jobs_[i];
            break;
        }
    }
    if (!found) {
        (void)send_status_reply(cfd, hdr, -ENOENT, nullptr, 0);
        return;
    }

    uint32_t w = found->full_w ? found->full_w : 1280u;
    uint32_t h = found->full_h ? found->full_h : 960u;
    w &= ~1u;
    h &= ~1u;
    if (w < 16u || h < 16u || w > 8192u || h > 6144u) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    const uint32_t hq_stride = dijun_cam_align256(w);
    const uint64_t raw_byte_size =
        (static_cast<uint64_t>(hq_stride) * static_cast<uint64_t>(h) * 3ULL) / 2ULL;
    if (raw_byte_size == 0ULL || raw_byte_size > (64ULL * 1024ULL * 1024ULL)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    const uint32_t byte_size = static_cast<uint32_t>(raw_byte_size);

    int hq_fd = create_memfd_sized("dijun_dps_hq", byte_size);
    if (hq_fd < 0) {
        (void)send_status_reply(cfd, hdr, hq_fd, nullptr, 0);
        return;
    }

    MmapGuard map;
    uint8_t *hq = map.MapFd(hq_fd, byte_size);
    if (!hq) {
        close(hq_fd);
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    /* Post-Wave 4.8 Stage-2 MIVI 4-Frame Multi-Frame Temporal/HDR Refinement:
     *   Frame 0 (EV0 base) + Frame 1 (EV0 temporal denoise) +
     *   Frame 2 (EV-1 highlight recovery) + Frame 3 (EV+1 shadow lift),
     *   streaming-accumulated into `hq` with bounded scratch memory. */
    MmapGuard aux_map;
    uint8_t *aux = aux_map.AllocAnon(byte_size);
    const uint32_t mivi_exps[4] = {12000u, 12000u, 6000u, 22000u};
    const uint32_t mivi_isos[4] = {64u, 64u, 50u, 125u};

    struct dijun_isp_render_params rparams{};
    rparams.sensor_id = found->sensor_id;
    rparams.frame_number = 900u;
    rparams.width = w;
    rparams.height = h;
    rparams.stride = hq_stride;
    rparams.exposure_us = mivi_exps[0];
    rparams.iso_gain = mivi_isos[0];
    rparams.zoom_ratio_x100 = found->zoom_x100 ? found->zoom_x100 : 100u;
    (void)RenderFrameSafe(&rparams, hq, byte_size, hq_fd);

    uint8_t merged_frames = 1u;
    if (aux != nullptr) {
        const size_t uv_off = static_cast<size_t>(hq_stride) * static_cast<size_t>(h);
        const uint32_t uv_h = h >> 1;
        for (uint32_t fi = 1u; fi < 4u; ++fi) {
            rparams.frame_number = 900u + fi;
            rparams.exposure_us = mivi_exps[fi];
            rparams.iso_gain = mivi_isos[fi];
            if (RenderFrameSafe(&rparams, aux, byte_size, -1) < 0) {
                break;
            }
            for (uint32_t y = 0u; y < h; ++y) {
                uint8_t *dy = hq + static_cast<size_t>(y) * hq_stride;
                const uint8_t *sy = aux + static_cast<size_t>(y) * hq_stride;
                if (fi == 1u) {
                    /* Temporal denoise pass (50/50 EV0 blend) */
                    for (uint32_t x = 0u; x < w; ++x) {
                        dy[x] = static_cast<uint8_t>((static_cast<uint32_t>(dy[x]) + sy[x] + 1u) >> 1);
                    }
                } else if (fi == 2u) {
                    /* EV-1 highlight recovery on clipped/near-clipped regions (Y > 216) */
                    for (uint32_t x = 0u; x < w; ++x) {
                        const uint32_t base_v = dy[x];
                        if (base_v > 216u) {
                            dy[x] = static_cast<uint8_t>((base_v * 2u + static_cast<uint32_t>(sy[x]) * 2u + 2u) >> 2);
                        } else {
                            dy[x] = static_cast<uint8_t>((base_v * 3u + static_cast<uint32_t>(sy[x]) + 2u) >> 2);
                        }
                    }
                } else {
                    /* EV+1 shadow lift on deep shadows (Y < 52) + local detail micro-contrast */
                    for (uint32_t x = 0u; x < w; ++x) {
                        const uint32_t base_v = dy[x];
                        uint32_t fused = (base_v < 52u)
                                             ? ((base_v * 2u + static_cast<uint32_t>(sy[x]) * 2u + 2u) >> 2)
                                             : ((base_v * 5u + static_cast<uint32_t>(sy[x]) + 3u) / 6u);
                        if (x > 0u && x + 1u < w) {
                            int32_t lap = static_cast<int32_t>(fused) * 2 -
                                          static_cast<int32_t>(dy[x - 1u]) -
                                          static_cast<int32_t>(dy[x + 1u]);
                            int32_t sharp = static_cast<int32_t>(fused) + (lap >> 3);
                            if (sharp < 0) sharp = 0;
                            if (sharp > 255) sharp = 255;
                            fused = static_cast<uint32_t>(sharp);
                        }
                        dy[x] = static_cast<uint8_t>(fused);
                    }
                }
            }
            for (uint32_t y = 0u; y < uv_h; ++y) {
                uint8_t *duv = hq + uv_off + static_cast<size_t>(y) * hq_stride;
                const uint8_t *suv = aux + uv_off + static_cast<size_t>(y) * hq_stride;
                for (uint32_t x = 0u; x < w; ++x) {
                    duv[x] = static_cast<uint8_t>((static_cast<uint32_t>(duv[x]) * 3u + suv[x] + 2u) >> 2);
                }
            }
            ++merged_frames;
        }
        aux_map.Reset();
    }

    uint8_t applied_style = DIJUN_HALD8_COLOR_STYLE_BYPASS;
    (void)hald8_color_lut_.ApplyToNv12(
        hq,
        w,
        h,
        hq_stride,
        found->hald8_color_style,
        found->hald8_color_style_set != 0u,
        &applied_style);

    uint32_t hq_csum = 2166136261u;
    const uint32_t row_step = (static_cast<size_t>(w) * h <= (1920u * 1080u)) ? 1u : 4u;
    for (uint32_t ry = 0u; ry < h; ry += row_step) {
        const uint8_t *row_p = hq + static_cast<size_t>(ry) * static_cast<size_t>(hq_stride);
        for (uint32_t rx = 0u; rx < w; rx += row_step) {
            hq_csum ^= row_p[rx];
            hq_csum *= 16777619u;
        }
    }
    map.Reset();

    int rel_fence = create_signaled_fence_fd();
    if (rel_fence < 0) {
        close(hq_fd);
        (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
        return;
    }

    ++dps_completed_count_;
    struct dijun_cam_dps_done_msg done{};
    done.session_id = found->session_id;
    done.width = w;
    done.height = h;
    done.byte_size = byte_size;
    done.hq_checksum_fnv1a = hq_csum;
    copy_cstr(done.image_id, sizeof(done.image_id), found->image_id);
    done.row_stride = hq_stride;
    done.hq_jpeg_bytes = 0u;
    done.mivi_merged_frames = merged_frames;
    done.applied_hald8_color_style = applied_style;
    done.isz_mode_used = found->isz_mode;
    done.output_is_jpeg = 0u;
    found->active = false;

    struct dijun_sc_hdr40 rhdr{};
    rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
    rhdr.opcode = DIJUN_CAM_EVT_DPS_PROCESS_DONE_EXT;
    rhdr.flags = DIJUN_SC_FLAG_RESP;
    rhdr.seq_id = hdr.seq_id;
    rhdr.fd_count = 2;
    rhdr.payload_len = sizeof(done);
    rhdr.session_handle = done.session_id;
    rhdr.fd_roles[0] = DIJUN_SC_FD_DMABUF;
    rhdr.fd_roles[1] = DIJUN_SC_FD_REL_FENCE;

    int out_fds[2] = {hq_fd, rel_fence};
    (void)dijun_sc_send(cfd, &rhdr, &done, out_fds, 2);
    close(hq_fd);
    close(rel_fence);
}

void DijunCamServerCore::HandleCaptureStill(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_still_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_still_req req{};
    memcpy(&req, payload, sizeof(req));
    if (cfd != owner_fd_ || req.session_id != active_sid_) {
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }

    uint32_t w = req.width ? req.width : 1280u;
    uint32_t h = req.height ? req.height : 720u;
    if ((w & 1u) != 0u) w &= ~1u;
    if ((h & 1u) != 0u) h &= ~1u;
    if (w < 16u || h < 16u || w > 8192u || h > 6144u) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }

    const uint32_t cap_stride = dijun_cam_align256(w);
    size_t nv12_bytes = static_cast<size_t>(cap_stride) * static_cast<size_t>(h + h / 2u);
    int nv12_mfd = -1;
    MmapGuard nv12_map;
    uint8_t *nv12_buf = nullptr;
    if (isolated_worker_mode_) {
        nv12_mfd = create_memfd_sized("dijun_still_nv12", nv12_bytes);
        if (nv12_mfd >= 0) {
            nv12_buf = nv12_map.MapFd(nv12_mfd, nv12_bytes);
        }
    } else {
        nv12_buf = nv12_map.AllocAnon(nv12_bytes);
    }
    if (!nv12_buf) {
        if (nv12_mfd >= 0) close(nv12_mfd);
        (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
        return;
    }

    struct dijun_isp_render_params rparams{};
    FillRenderParamsLocked(
        req.capture_seq,
        w,
        h,
        cap_stride,
        15000u,
        (active_sensor_id_ == 1u) ? 160u : 100u,
        &rparams);

    const uint32_t flash_flags =
        req.dump_to_disk & (DIJUN_STILL_FLAG_FLASH_AE_CONVERGE | DIJUN_STILL_FLAG_FLASH_TORCH_FILL);
    Os4HalBridge::dijun_flash_converge_stats fstats{};
    int rc = 0;
    if (isolated_worker_mode_) {
        bool did_wkr = false;
        if (nv12_mfd >= 0 && WaitIspWorkerReadyBounded(3500u)) {
            struct IspWorkerStillReq sreq{};
            sreq.params = rparams;
            sreq.flash_flags = flash_flags;
            sreq.buf_bytes = static_cast<uint32_t>(nv12_bytes);
            struct IspWorkerStillResp stresp{};
            int tx_fds[1] = {nv12_mfd};
            if (WorkerRpc(
                    DIJUN_ISP_WKR_OP_CAPTURE_STILL,
                    &sreq, sizeof(sreq),
                    tx_fds, 1u,
                    &stresp, sizeof(stresp),
                    5000) == 0) {
                rc = stresp.rrc;
                fstats = stresp.fstats;
                worker_last_hw_meta_ = stresp.hwm;
                worker_last_hw_diag_ = stresp.hw_diag;
                did_wkr = true;
            }
        }
        if (!did_wkr) {
            rc = fallback_bridge_.RenderOrCaptureFrame(&rparams, nv12_buf, nv12_bytes, nv12_mfd);
            if (rc >= 0) {
                Os4HalBridge::MeasureNv12LumaStats(nv12_buf, w, h, cap_stride, &fstats.mean_y, &fstats.clip245_pct);
            }
        }
        if (nv12_mfd >= 0) {
            close(nv12_mfd);
            nv12_mfd = -1;
        }
    } else if (flash_flags != 0u) {
        SyncAsyncProbeCompletion();
        if (!async_probe_requested_ || hal_published_) {
            rc = hal_bridge_.CaptureStillWithFlashAeConvergence(
                &rparams, flash_flags, nv12_buf, nv12_bytes, &fstats);
        } else {
            struct dijun_isp_render_params sw_p = rparams;
            sw_p.exposure_us = 6500u;
            sw_p.iso_gain = 100u;
            rc = fallback_bridge_.RenderOrCaptureFrame(&sw_p, nv12_buf, nv12_bytes, 0);
            fstats.converged_exposure_us = sw_p.exposure_us;
            fstats.converged_iso_gain = sw_p.iso_gain;
            fstats.ae_converged = 1u;
            Os4HalBridge::MeasureNv12LumaStats(nv12_buf, w, h, cap_stride, &fstats.mean_y, &fstats.clip245_pct);
        }
    } else {
        SyncAsyncProbeCompletion();
        if (!async_probe_requested_ || hal_published_) {
            rc = hal_bridge_.CaptureStillConverged(&rparams, nv12_buf, nv12_bytes, &fstats);
        } else {
            rc = fallback_bridge_.RenderOrCaptureFrame(&rparams, nv12_buf, nv12_bytes, 0);
            if (rc >= 0) {
                Os4HalBridge::MeasureNv12LumaStats(nv12_buf, w, h, cap_stride, &fstats.mean_y, &fstats.clip245_pct);
            }
        }
    }
    if (rc < 0) {
        (void)send_status_reply(cfd, hdr, rc, nullptr, 0);
        return;
    }
    const uint32_t still_backend = (rc == 0) ? DIJUN_CAM_BACKEND_OS4_HW : DIJUN_CAM_BACKEND_DEGRADED_SW;
    const bool want_dng =
        ((req.dump_to_disk & DIJUN_STILL_FLAG_FORMAT_DNG) != 0u) && (active_sensor_id_ != 1u);

    uint8_t applied_style = DIJUN_HALD8_COLOR_STYLE_BYPASS;
    if (!want_dng) {
        /* Post-W48 5x / 2x / 1.5x / 1x Portrait radial edge-preserving bokeh refinement (opMode == 3) */
        if (settings_.operation_mode == 3u && w >= 64u && h >= 64u) {
            const int64_t cx = static_cast<int64_t>(w / 2u);
            const int64_t cy = static_cast<int64_t>(h / 2u);
            const int64_t rx2 = (static_cast<int64_t>(w) * static_cast<int64_t>(w)) / 9LL + 1LL;
            const int64_t ry2 = (static_cast<int64_t>(h) * static_cast<int64_t>(h)) / 9LL + 1LL;
            for (uint32_t y = 1u; y + 1u < h; ++y) {
                const int64_t dy = static_cast<int64_t>(y) - cy;
                const int64_t ny_q10 = (dy * dy * 1024LL) / ry2;
                uint8_t *row_cur = nv12_buf + static_cast<size_t>(y) * cap_stride;
                const uint8_t *row_up = row_cur - cap_stride;
                const uint8_t *row_dn = row_cur + cap_stride;
                for (uint32_t x = 2u; x + 2u < w; ++x) {
                    const int64_t dx = static_cast<int64_t>(x) - cx;
                    const int64_t r_q10 = (dx * dx * 1024LL) / rx2 + ny_q10;
                    if (r_q10 > 1024LL) {
                        const uint32_t blur =
                            (static_cast<uint32_t>(row_cur[x - 2u]) +
                             static_cast<uint32_t>(row_cur[x + 2u]) +
                             static_cast<uint32_t>(row_up[x]) +
                             static_cast<uint32_t>(row_dn[x]) + 2u) >> 2;
                        const uint32_t w_blur = (r_q10 > 2048LL) ? 3u : 2u;
                        row_cur[x] = static_cast<uint8_t>(
                            (static_cast<uint32_t>(row_cur[x]) * (4u - w_blur) + blur * w_blur + 2u) >> 2);
                    }
                }
            }
        }
        (void)hald8_color_lut_.ApplyToNv12(
            nv12_buf,
            w,
            h,
            cap_stride,
            settings_.hald8_color_color_style,
            settings_.hald8_color_style_set != 0u,
            &applied_style);
    }

    size_t jpeg_cap = want_dng ? (static_cast<size_t>(w) * static_cast<size_t>(h) * 2u + 8192u)
                               : (nv12_bytes + 8192u);
    int jpeg_fd = create_memfd_sized(want_dng ? "dijun_still_dng" : "dijun_still_jpeg", jpeg_cap);
    if (jpeg_fd < 0) {
        (void)send_status_reply(cfd, hdr, jpeg_fd, nullptr, 0);
        return;
    }

    MmapGuard jpeg_map;
    uint8_t *jpeg_ptr = jpeg_map.MapFd(jpeg_fd, jpeg_cap);
    if (!jpeg_ptr) {
        close(jpeg_fd);
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    struct timespec rt_ts{};
    (void)clock_gettime(CLOCK_REALTIME, &rt_ts);
    struct dijun_jpeg_exif_info exif{};
    exif.orientation_deg = settings_.jpeg_orientation;
    exif.exposure_us = rparams.exposure_us;
    exif.iso_speed = rparams.iso_gain;
    if (fstats.converged_exposure_us > 0u) {
        exif.exposure_us = fstats.converged_exposure_us;
        if (fstats.converged_iso_gain > 0u) {
            exif.iso_speed = fstats.converged_iso_gain;
        }
    } else if (rc == 0) {
        Os4HalBridge::dijun_hw_result_meta hwm{};
        if (isolated_worker_mode_) {
            hwm = worker_last_hw_meta_;
        } else {
            hal_bridge_.GetLatestHwMeta(&hwm);
        }
        if (hwm.valid) {
            if (hwm.exposure_us > 0u) exif.exposure_us = hwm.exposure_us;
            if (hwm.iso_gain > 0u) exif.iso_speed = hwm.iso_gain;
        }
    }
    exif.sensor_id = active_sensor_id_;
    exif.timestamp_sec = static_cast<int64_t>(rt_ts.tv_sec);
    exif.subsec_ms = static_cast<uint16_t>((rt_ts.tv_nsec / 1000000L) % 1000L);
    if (active_sensor_id_ == 1u) {
        exif.focal_length_x100 = 260u;
        exif.focal_35mm = 26u;
    } else if (active_sensor_id_ == 2u) {
        exif.focal_length_x100 = 200u;
        exif.focal_35mm = 14u;
    } else if (active_sensor_id_ == 3u) {
        exif.focal_length_x100 = 2200u;
        exif.focal_35mm = (logical_zoom_x100_ >= 1000u)
                              ? static_cast<uint16_t>((24u * logical_zoom_x100_ + 50u) / 100u)
                              : 120u;
    } else {
        exif.focal_length_x100 = 670u;
        exif.focal_35mm = (logical_zoom_x100_ > 105u)
                              ? static_cast<uint16_t>((24u * logical_zoom_x100_ + 50u) / 100u)
                              : 24u;
    }

    size_t jpeg_len = 0;
    if (want_dng) {
        struct dijun_dng_meta_info dng_meta{};
        dng_meta.exif = exif;
        dng_meta.cfa_pattern = 3u; /* RGGB */
        dng_meta.black_level[0] = 64u;
        dng_meta.black_level[1] = 64u;
        dng_meta.black_level[2] = 64u;
        dng_meta.black_level[3] = 64u;
        dng_meta.white_level = 1023u;
        rc = dijun_nv12_encode_bayer_dng(nv12_buf, w, h, cap_stride, &dng_meta, jpeg_ptr, jpeg_cap, &jpeg_len);
    } else {
        uint32_t qual = req.jpeg_quality ? req.jpeg_quality : settings_.jpeg_quality;
        rc = dijun_nv12_encode_jpeg_with_exif(nv12_buf, w, h, cap_stride, qual, &exif, jpeg_ptr, jpeg_cap, &jpeg_len);
    }
    nv12_map.Reset();
    if (rc != 0 || jpeg_len == 0) {
        jpeg_map.Reset();
        close(jpeg_fd);
        (void)send_status_reply(cfd, hdr, (rc != 0) ? rc : -EIO, nullptr, 0);
        return;
    }

    uint32_t jpeg_csum = dijun_fnv1a32(jpeg_ptr, jpeg_len);

    struct dijun_cam_still_resp resp{};
    resp.session_id = active_sid_;
    resp.capture_seq = req.capture_seq;
    resp.width = w;
    resp.height = h;
    resp.jpeg_bytes = static_cast<uint32_t>(jpeg_len);
    resp.jpeg_checksum_fnv1a = jpeg_csum;
    resp.hal_backend = still_backend;
    resp.converged_exposure_us = exif.exposure_us;
    resp.converged_iso = exif.iso_speed;
    resp.drained_stale_frames = fstats.drained_stale_frames;
    resp.converged_mean_y = fstats.mean_y;
    resp.clip245_pct = fstats.clip245_pct;
    resp.ae_converged = fstats.ae_converged;
    resp.tone_rolloff_applied = fstats.tone_rolloff_applied;
    resp.output_format = want_dng ? 1u : 0u;
    resp.bayer_cfa_pattern = 3u;
    resp.applied_hald8_color_style = applied_style;
    resp.isz_mode_used = isolated_worker_mode_
                             ? worker_last_hw_diag_.isz_active_mode
                             : hal_bridge_.hw_diag().isz_active_mode;

    if ((req.dump_to_disk & DIJUN_STILL_FLAG_SAVE_DISK) != 0u) {
        char path_buf[sizeof(resp.saved_path)];
        if (req.out_path[0] != '\0') {
            copy_cstr(path_buf, sizeof(path_buf), req.out_path);
        } else {
            const struct dijun_cam_sensor_desc *sdesc = FindSensor(active_sensor_id_);
            const char *sname = sdesc ? sdesc->sensor_name : "sensor";
            snprintf(path_buf, sizeof(path_buf), "%.80s/IMG_%.16s_%04u.%s",
                     jpeg_dump_dir_, sname, req.capture_seq, want_dng ? "dng" : "jpg");
        }
        int wrc = dijun_write_file_exact(path_buf, jpeg_ptr, jpeg_len);
        if (wrc == 0) {
            resp.saved_to_disk = 1u;
            copy_cstr(resp.saved_path, sizeof(resp.saved_path), path_buf);
        } else {
            jpeg_map.Reset();
            close(jpeg_fd);
            (void)send_status_reply(cfd, hdr, wrc, nullptr, 0);
            return;
        }
    }

    jpeg_map.Reset();
    if (ftruncate(jpeg_fd, static_cast<off_t>(jpeg_len)) != 0) {
        close(jpeg_fd);
        (void)send_status_reply(cfd, hdr, -EIO, nullptr, 0);
        return;
    }

    struct dijun_sc_hdr40 rhdr{};
    rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
    rhdr.opcode = DIJUN_CAM_OP_CAPTURE_STILL;
    rhdr.flags = DIJUN_SC_FLAG_RESP;
    rhdr.seq_id = hdr.seq_id;
    rhdr.fd_count = 1;
    rhdr.payload_len = sizeof(resp);
    rhdr.session_handle = active_sid_;
    rhdr.fd_roles[0] = DIJUN_SC_FD_SEALED_MEMFD;

    int out_fds[1] = {jpeg_fd};
    (void)dijun_sc_send(cfd, &rhdr, &resp, out_fds, 1);
    close(jpeg_fd);
}

void DijunCamServerCore::HandleSetColorCube(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload,
    int rx_fds[DIJUN_SC_MAX_FDS])
{
    int cube_fd = (hdr.fd_count >= 1) ? rx_fds[0] : -1;
    if (hdr.fd_count > 1) {
        dijun_close_fds(&rx_fds[1], hdr.fd_count - 1);
    }
    if (hdr.payload_len < sizeof(struct dijun_cam_color_cube_req)) {
        if (cube_fd >= 0) close(cube_fd);
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_color_cube_req req{};
    memcpy(&req, payload, sizeof(req));
    int rc = hald8_color_lut_.SetCustomColorCube(cube_fd, req.byte_size, req.enable != 0u);
    if (cube_fd >= 0) {
        close(cube_fd);
    }
    (void)send_status_reply(cfd, hdr, rc, nullptr, 0);
}

void DijunCamServerCore::HandleSyncHald8ColorConfig(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_hald8_color_cfg_sync_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_hald8_color_cfg_sync_req req{};
    memcpy(&req, payload, sizeof(req));
    int rc = hald8_color_lut_.SetGlobalRuntimeOverride(
        req.global_enabled, req.default_style, req.persist_shared != 0u);
    (void)send_status_reply(cfd, hdr, rc, nullptr, 0);
}

void DijunCamServerCore::HandleBorrowFrame(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_borrow_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_borrow_req req{};
    memcpy(&req, payload, sizeof(req));
    uint32_t bw = req.width ? req.width : 1280u;
    uint32_t bh = req.height ? req.height : 720u;
    bw &= ~1u;
    bh &= ~1u;
    if (bw < 16u || bh < 16u || bw > 4096u || bh > 3072u) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    uint32_t b_stride = req.row_stride ? req.row_stride : dijun_cam_align256(bw);
    if (b_stride < bw) {
        b_stride = dijun_cam_align256(bw);
    }
    const uint32_t byte_size = (b_stride * bh * 3u) / 2u;
    int mfd = create_memfd_sized("dijun_borrow_nv12", byte_size);
    if (mfd < 0) {
        (void)send_status_reply(cfd, hdr, mfd, nullptr, 0);
        return;
    }
    MmapGuard map;
    uint8_t *px = map.MapFd(mfd, byte_size);
    if (!px) {
        close(mfd);
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    /* Non-preempting Route A-Share frame borrow:
     * NEVER acquires /dev/xrisp-manager and NEVER preempts Route A or Route B! */
    struct dijun_isp_render_params rp{};
    rp.sensor_id = (req.sensor_id <= 4u) ? req.sensor_id : 0u;
    rp.frame_number = borrow_frame_count_ + 1u;
    rp.width = bw;
    rp.height = bh;
    rp.stride = b_stride;
    rp.exposure_us = 12000u;
    rp.iso_gain = 100u;
    rp.zoom_ratio_x100 = 100u;
    const bool isp_yielded = isolated_worker_mode_
                                 ? (worker_state_ == 4)
                                 : hal_bridge_.is_isp_yielded_to_route_b();
    if (active_route_ == DIJUN_CAM_ROUTE_ANCO_B || isp_yielded) {
        (void)fallback_bridge_.RenderOrCaptureFrame(&rp, px, byte_size, mfd);
    } else if (active_route_ == DIJUN_CAM_ROUTE_HMOS_A) {
        (void)RenderFrameSafe(&rp, px, byte_size, mfd);
    } else {
        (void)fallback_bridge_.RenderOrCaptureFrame(&rp, px, byte_size, mfd);
    }
    uint32_t csum = 2166136261u;
    for (uint32_t ry = 0u; ry < bh; ry += 4u) {
        const uint8_t *row_p = px + static_cast<size_t>(ry) * b_stride;
        for (uint32_t rx = 0u; rx < bw; rx += 4u) {
            csum ^= row_p[rx];
            csum *= 16777619u;
        }
    }
    map.Reset();

    ++borrow_frame_count_;
    struct dijun_cam_borrow_resp resp{};
    resp.width = bw;
    resp.height = bh;
    resp.row_stride = b_stride;
    resp.byte_size = byte_size;
    resp.checksum_fnv1a = csum;
    resp.source_route = active_route_ ? active_route_ : static_cast<uint32_t>(DIJUN_CAM_ROUTE_A_SHARE);

    struct dijun_sc_hdr40 rhdr{};
    rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
    rhdr.opcode = DIJUN_CAM_OP_BORROW_FRAME;
    rhdr.flags = DIJUN_SC_FLAG_RESP;
    rhdr.seq_id = hdr.seq_id;
    rhdr.fd_count = 1;
    rhdr.payload_len = sizeof(resp);
    rhdr.fd_roles[0] = DIJUN_SC_FD_DMABUF;

    int out_fds[1] = {mfd};
    (void)dijun_sc_send(cfd, &rhdr, &resp, out_fds, 1);
    close(mfd);
}

void DijunCamServerCore::GetArbiterDiag(struct dijun_cam_arbiter_diag_resp *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    hald8_color_lut_.RefreshRuntimeConfig();
    struct dijun_os4_hw_diag hwd{};
    if (isolated_worker_mode_) {
        if (worker_state_ == 1) {
            (void)WaitIspWorkerReadyBounded(1500u);
        } else {
            PumpIspWorkerEvents(0);
        }
        if (worker_state_ == 2) {
            struct IspWorkerStateResp sresp{};
            if (WorkerRpc(DIJUN_ISP_WKR_OP_QUERY_DIAG, nullptr, 0u, nullptr, 0u, &sresp, sizeof(sresp), 300) == 0) {
                worker_failed_sensor_mask_ = sresp.failed_sensor_mask;
                worker_last_status_ = sresp.status;
                worker_last_hw_diag_ = sresp.hw_diag;
            }
        }
        hwd = worker_last_hw_diag_;
    } else {
        hwd = hal_bridge_.hw_diag();
    }
    struct dijun_hald8_color_lut_stats lst = hald8_color_lut_.stats();
    out->active_route = active_route_;
    out->active_priority = active_priority_;
    out->active_session_id = active_sid_;
    out->isp_yielded_to_route_b = isolated_worker_mode_
                                      ? ((worker_state_ == 4) ? 1u : 0u)
                                      : (hal_bridge_.is_isp_yielded_to_route_b() ? 1u : 0u);
    out->route_b_handover_count = route_b_handover_count_;
    out->route_a_reclaim_count = route_a_reclaim_count_;
    out->borrow_frame_count = borrow_frame_count_;
    out->last_handover_us = last_handover_us_;
    out->max_handover_us = max_handover_us_;
    out->closed_xrisp_fds_last = closed_xrisp_fds_last_;
    out->sat_node_present = hwd.sat_node_present;
    out->isz_mode_active = hwd.isz_active_mode;
    out->npu_aiawb_gate = hwd.npu_aiawb_gate;
    out->hald8_color_global_enabled = lst.global_enabled;
    out->hald8_color_last_style = lst.last_applied_style;
    out->dps_completed_count = dps_completed_count_;
    out->isp_worker_pid = (isolated_worker_mode_ && worker_pid_ > 0) ? static_cast<int32_t>(worker_pid_) : 0;
    out->isp_worker_generation = isolated_worker_mode_ ? worker_generation_ : 0u;
}

void DijunCamServerCore::HandleGetArbiterDiag(int cfd, const struct dijun_sc_hdr40 &hdr)
{
    struct dijun_cam_arbiter_diag_resp resp{};
    GetArbiterDiag(&resp);
    (void)send_status_reply(cfd, hdr, 0, &resp, sizeof(resp));
}

void DijunCamServerCore::HandleFrame(
    int cfd,
    int (&clients)[kMaxClients],
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload,
    int rx_fds[DIJUN_SC_MAX_FDS])
{
    if (hdr.flags & DIJUN_SC_FLAG_PING) {
        dijun_close_fds(rx_fds, hdr.fd_count);
        (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
        return;
    }

    switch (hdr.opcode) {
    case DIJUN_CAM_OP_ACQUIRE_SESSION:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleAcquire(cfd, clients, hdr, payload);
        break;
    case DIJUN_CAM_OP_RELEASE_SESSION:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleRelease(cfd, clients, hdr, payload);
        break;
    case DIJUN_CAM_OP_CONFIGURE_STREAMS:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleConfigure(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_STOP_STREAM:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleStopStream(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_SET_COLOR_CUBE:
        HandleSetColorCube(cfd, hdr, payload, rx_fds);
        break;
    case DIJUN_CAM_OP_SYNC_HALD8_COLOR_CONFIG:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleSyncHald8ColorConfig(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_ENUM_CAMERAS:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleEnumCameras(cfd, hdr);
        break;
    case DIJUN_CAM_OP_GET_ABILITY:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleGetAbility(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_UPDATE_SETTINGS:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleUpdateSettings(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_QUEUE_FRAME:
        HandleQueueFrame(cfd, hdr, payload, rx_fds);
        break;
    case DIJUN_CAM_OP_BORROW_FRAME:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleBorrowFrame(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW:
        HandleQuickView(cfd, hdr, payload, rx_fds);
        break;
    case DIJUN_CAM_OP_DPS_PROCESS_IMAGE:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleDpsProcess(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_CAPTURE_STILL:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleCaptureStill(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_GET_ARBITER_DIAG:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleGetArbiterDiag(cfd, hdr);
        break;
    default:
        dijun_close_fds(rx_fds, hdr.fd_count);
        (void)send_status_reply(cfd, hdr, -ENOSYS, nullptr, 0);
        break;
    }
}

void DijunCamServerCore::OnClientClosed(int cfd, int (&clients)[kMaxClients])
{
    uint32_t prev_route = active_route_;
    for (size_t i = 0; i < kMaxDpsJobs; ++i) {
        if (dps_jobs_[i].active && dps_jobs_[i].owner_fd == cfd) {
            dps_jobs_[i].active = false;
        }
    }
    if (preempt_pending_ && pending_cfd_ == cfd) {
        preempt_pending_ = false;
        pending_cfd_ = -1;
    }
    if (owner_fd_ == cfd) {
        /* Safety-critical: force flash/torch LED to 0 mA on ANY abnormal owner disconnect even if
         * flash was lit directly via DijunInCamFlashController without a prior UpdateSettings(). */
        ResetSessionLocked(true);
        if (preempt_pending_ && pending_cfd_ >= 0) {
            int new_fd = pending_cfd_;
            struct dijun_sc_hdr40 nhdr = pending_hdr_;
            struct dijun_cam_acquire_req nreq = pending_req_;
            preempt_pending_ = false;
            pending_cfd_ = -1;
            HandleAcquire(new_fd, clients, nhdr, reinterpret_cast<const uint8_t *>(&nreq));
            return;
        }
        if (prev_route == DIJUN_CAM_ROUTE_ANCO_B) {
            if (isolated_worker_mode_) {
                worker_state_ = 0;
                (void)SpawnIspWorker();
            } else {
                SyncAsyncProbeCompletion();
                if (!async_probe_requested_ || hal_published_) {
                    (void)hal_bridge_.ReacquireIspAfterRouteB();
                }
            }
            ++route_a_reclaim_count_;
            BroadcastDeviceAvailable(clients, cfd);
        }
    }
}

void DijunCamServerCore::TickWatchdog(int (&clients)[kMaxClients])
{
    if (preempt_pending_ && pending_cfd_ >= 0 && monotonic_ms() >= preempt_deadline_ms_) {
        ResetSessionLocked();
        int new_fd = pending_cfd_;
        struct dijun_sc_hdr40 nhdr = pending_hdr_;
        struct dijun_cam_acquire_req nreq = pending_req_;
        preempt_pending_ = false;
        pending_cfd_ = -1;
        HandleAcquire(new_fd, clients, nhdr, reinterpret_cast<const uint8_t *>(&nreq));
    }
}

int DijunCamServerCore::RunLoop(const char *sock_path, bool allow_self_uid, volatile sig_atomic_t *stop_flag)
{
    if (!sock_path || !sock_path[0]) {
        sock_path = DIJUN_CAM_SOCKET_PATH;
    }

    /* P1 Single-Instance flock Guard:
     * Acquire non-blocking exclusive flock BEFORE unlinking or binding cam.v1 / camera_borrow.sock
     * so transient duplicate spawns cleanly exit 0 without unlinking live sockets! */
    char lock_path[128]{};
    if (strcmp(sock_path, DIJUN_CAM_SOCKET_PATH) == 0) {
        copy_cstr(lock_path, sizeof(lock_path), DIJUN_CAM_LOCK_PATH);
    } else {
        snprintf(lock_path, sizeof(lock_path), "%.118s.lock", sock_path);
    }
    int lock_fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0664);
    if (lock_fd >= 0) {
        if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0 &&
            (errno == EWOULDBLOCK || errno == EAGAIN)) {
            Os4HalBridge::WriteHostEventLine(
                "instance_locked: lock_path=%s sock=%s action=exit_clean_0",
                lock_path, sock_path);
            close(lock_fd);
            return 0;
        }
    }

    int listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listen_fd < 0) {
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(listen_fd);
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }
    copy_cstr(addr.sun_path, sizeof(addr.sun_path), sock_path);

    /* 安全清理残余死 socket（仅当 lstat 确认为 S_ISSOCK 时 unlink，防误删常规文件/目录） */
    struct stat stale_st{};
    if (lstat(sock_path, &stale_st) == 0) {
        if (S_ISSOCK(stale_st.st_mode)) {
            int urc = unlink(sock_path);
            Os4HalBridge::WriteDiagLine(
                "socket_prepare: stale_socket_unlinked path=%s rc=%d errno=%d",
                sock_path, urc, (urc == 0) ? 0 : errno);
        } else {
            Os4HalBridge::WriteHostEventLine(
                "socket_prepare: refuse_unlink_non_socket path=%s mode=0%o",
                sock_path, static_cast<unsigned>(stale_st.st_mode));
            close(listen_fd);
            if (lock_fd >= 0) close(lock_fd);
            return 1;
        }
    }

    if (bind(listen_fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        Os4HalBridge::WriteHostEventLine("socket_prepare: bind failed path=%s errno=%d", sock_path, errno);
        close(listen_fd);
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }
    (void)chmod(sock_path, 0666);

    if (listen(listen_fd, 8) != 0) {
        Os4HalBridge::WriteHostEventLine("socket_prepare: listen failed path=%s errno=%d", sock_path, errno);
        close(listen_fd);
        (void)unlink(sock_path);
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }

    /* P1-CAM-BORROW-SOCK-DEFAULT:
     * Hard-default DIJUN_CAMERA_BORROW_SOCK to /dev/unix/socket/dijun/camera_borrow.sock
     * (or <dir>/camera_borrow.sock when sock_path ends with /cam.v1, or <sock_path>.borrow)
     * without requiring any environment variable! */
    int borrow_listen_fd = -1;
    char borrow_sock_path[108]{};
    const char *env_bsock = getenv("DIJUN_CAMERA_BORROW_SOCK");
    if (env_bsock && env_bsock[0]) {
        if (strcmp(env_bsock, "0") != 0 &&
            strcmp(env_bsock, "off") != 0 &&
            strcmp(env_bsock, "none") != 0 &&
            strlen(env_bsock) < sizeof(addr.sun_path) &&
            strcmp(env_bsock, sock_path) != 0) {
            copy_cstr(borrow_sock_path, sizeof(borrow_sock_path), env_bsock);
        }
    } else if (strcmp(sock_path, DIJUN_CAM_SOCKET_PATH) == 0) {
        copy_cstr(borrow_sock_path, sizeof(borrow_sock_path), DIJUN_CAM_BORROW_SOCKET_PATH);
    } else {
        const size_t slen = strlen(sock_path);
        if (slen > 7u && strcmp(sock_path + slen - 7u, "/cam.v1") == 0 &&
            (slen - 7u + 19u) < sizeof(addr.sun_path)) {
            memcpy(borrow_sock_path, sock_path, slen - 7u);
            copy_cstr(borrow_sock_path + (slen - 7u),
                      sizeof(borrow_sock_path) - (slen - 7u),
                      "/camera_borrow.sock");
        } else if (slen + 7u < sizeof(addr.sun_path)) {
            snprintf(borrow_sock_path, sizeof(borrow_sock_path), "%s.borrow", sock_path);
        }
    }

    if (borrow_sock_path[0] && strcmp(borrow_sock_path, sock_path) != 0) {
        struct stat bst{};
        if (lstat(borrow_sock_path, &bst) == 0 && S_ISSOCK(bst.st_mode)) {
            (void)unlink(borrow_sock_path);
        }
        int bfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (bfd >= 0) {
            struct sockaddr_un baddr{};
            baddr.sun_family = AF_UNIX;
            copy_cstr(baddr.sun_path, sizeof(baddr.sun_path), borrow_sock_path);
            if (bind(bfd, reinterpret_cast<const struct sockaddr *>(&baddr), sizeof(baddr)) == 0 &&
                listen(bfd, 4) == 0) {
                (void)chmod(borrow_sock_path, 0666);
                borrow_listen_fd = bfd;
                Os4HalBridge::WriteDiagLine("socket_prepare: borrow_socket_ready path=%s", borrow_sock_path);
            } else {
                close(bfd);
                borrow_sock_path[0] = '\0';
            }
        }
    }

    /* Spawn isolated xring_isp_worker (or legacy async preflight) AFTER sockets are bound & listening. */
    if (isolated_worker_mode_) {
        (void)EnsureIspWorkerStarted();
    } else {
        StartAsyncHalProbeIfNeeded(listen_fd);
    }

    const uid_t uid_allowlist[4] = {0u, 1013u, 1047u, 3028u};
    int clients[kMaxClients];
    for (size_t i = 0; i < kMaxClients; ++i) {
        clients[i] = -1;
    }

    uint8_t payload[4096];
    while (!stop_flag || !__atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
        if (isolated_worker_mode_) {
            PumpIspWorkerEvents(0);
        } else {
            SyncAsyncProbeCompletion();
        }
        TickWatchdog(clients);

        struct pollfd pfds[5 + kMaxClients];
        pfds[0].fd = listen_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        for (size_t i = 0; i < kMaxClients; ++i) {
            pfds[1 + i].fd = clients[i];
            pfds[1 + i].events = (clients[i] >= 0) ? POLLIN : 0;
            pfds[1 + i].revents = 0;
        }
        int wfd = __atomic_load_n(&probe_wake_fd_, __ATOMIC_ACQUIRE);
        pfds[1 + kMaxClients].fd = (!isolated_worker_mode_ && wfd >= 0 && !hal_published_) ? wfd : -1;
        pfds[1 + kMaxClients].events = (pfds[1 + kMaxClients].fd >= 0) ? POLLIN : 0;
        pfds[1 + kMaxClients].revents = 0;

        pfds[2 + kMaxClients].fd = (!isolated_worker_mode_ && preflight_state_ == 1 && preflight_pipe_fd_ >= 0) ? preflight_pipe_fd_ : -1;
        pfds[2 + kMaxClients].events = (pfds[2 + kMaxClients].fd >= 0) ? POLLIN : 0;
        pfds[2 + kMaxClients].revents = 0;

        pfds[3 + kMaxClients].fd = borrow_listen_fd;
        pfds[3 + kMaxClients].events = (borrow_listen_fd >= 0) ? POLLIN : 0;
        pfds[3 + kMaxClients].revents = 0;

        pfds[4 + kMaxClients].fd = (isolated_worker_mode_ && worker_sock_fd_ >= 0) ? worker_sock_fd_ : -1;
        pfds[4 + kMaxClients].events = (pfds[4 + kMaxClients].fd >= 0) ? POLLIN : 0;
        pfds[4 + kMaxClients].revents = 0;

        int pr = poll(pfds, 5 + kMaxClients, 25);
        if (pr <= 0) {
            continue;
        }
        if (isolated_worker_mode_ && (pfds[4 + kMaxClients].revents & (POLLIN | POLLHUP | POLLERR))) {
            PumpIspWorkerEvents(0);
        }
        if (!isolated_worker_mode_ && (pfds[2 + kMaxClients].revents & (POLLIN | POLLHUP | POLLERR))) {
            SyncAsyncProbeCompletion();
        }
        if (!isolated_worker_mode_ && (pfds[1 + kMaxClients].revents & POLLIN)) {
            uint64_t val = 0;
            while (read(wfd, &val, sizeof(val)) > 0) {}
            SyncAsyncProbeCompletion();
        }

        auto accept_client_from = [&](int lfd) {
            int cfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd >= 0) {
                uid_t peer_uid = 0;
                pid_t peer_pid = 0;
                if (lfd == listen_fd &&
                    dijun_sc_check_peercred(cfd, uid_allowlist, 4, allow_self_uid ? 1 : 0, &peer_uid, &peer_pid) != 0) {
                    close(cfd);
                } else {
                    bool placed = false;
                    for (size_t i = 0; i < kMaxClients; ++i) {
                        if (clients[i] < 0) {
                            clients[i] = cfd;
                            placed = true;
                            break;
                        }
                    }
                    if (!placed) {
                        close(cfd);
                    }
                }
            }
        };

        if (pfds[0].revents & POLLIN) {
            accept_client_from(listen_fd);
        }
        if (borrow_listen_fd >= 0 && (pfds[3 + kMaxClients].revents & POLLIN)) {
            accept_client_from(borrow_listen_fd);
        }

        for (size_t i = 0; i < kMaxClients; ++i) {
            int cfd = clients[i];
            if (cfd < 0) {
                continue;
            }
            if (pfds[1 + i].revents & (POLLHUP | POLLERR | POLLNVAL)) {
                OnClientClosed(cfd, clients);
                close(cfd);
                clients[i] = -1;
                continue;
            }
            if (pfds[1 + i].revents & POLLIN) {
                struct dijun_sc_hdr40 hdr{};
                int rx_fds[DIJUN_SC_MAX_FDS];
                int rc = dijun_sc_recv(cfd, &hdr, payload, sizeof(payload), rx_fds, nullptr);
                if (rc == 0) {
                    HandleFrame(cfd, clients, hdr, payload, rx_fds);
                } else if (rc != -EAGAIN && rc != -EINTR) {
                    OnClientClosed(cfd, clients);
                    close(cfd);
                    clients[i] = -1;
                }
            }
        }
    }

    for (size_t i = 0; i < kMaxClients; ++i) {
        if (clients[i] >= 0) {
            OnClientClosed(clients[i], clients);
            close(clients[i]);
            clients[i] = -1;
        }
    }
    if (borrow_listen_fd >= 0) {
        close(borrow_listen_fd);
        if (borrow_sock_path[0]) {
            (void)unlink(borrow_sock_path);
        }
    }
    close(listen_fd);
    (void)unlink(sock_path);
    if (isolated_worker_mode_) {
        CloseAndReapIspWorker(true, nullptr, nullptr);
    } else {
        CleanupPreflightChild();
        JoinOrDetachAsyncProbe(stop_flag && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE));
    }
    if (probe_wake_fd_ >= 0) {
        close(probe_wake_fd_);
        probe_wake_fd_ = -1;
    }
    if (lock_fd >= 0) {
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
    }
    return 0;
}
