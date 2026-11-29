/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_sensor_bridge.cpp — Cross-runtime SOCK_SEQPACKET Sensor Bridge Server
 *   (/vendor/bin/dijun_sensor_bridge, Bionic [vendor] PIE + host ASan/UBSan test target).
 *
 * Wave 3.3 (2026-11-20):
 *   1. Fixed ID 260/261 collision: PEDOMETER_DETECTION=265, PEDOMETER=266,
 *      MAGNETIC_FIELD_UNCALIBRATED=261 (strictly matching .115 libsensor_service.z.so).
 *   2. Expanded catalog from 9 -> 22 sensors covering all XRING SensorHub fusion &
 *      uncalibrated sensors: ORIENTATION(256), GRAVITY(257), LINEAR_ACCELERATION(258),
 *      ROTATION_VECTOR(259), MAG_UNCAL(261), GAME_ROTATION_VECTOR(262),
 *      GYRO_UNCAL(263), SIGNIFICANT_MOTION(264), PEDOMETER_DETECTION(265),
 *      PEDOMETER(266), GEOMAGNETIC_ROTATION_VECTOR(277), DEVICE_ORIENTATION(279),
 *      ACCEL_UNCAL(281), COLOR(14), SAR(15).
 *   3. Fixed SetBatch 1ms clamp defect: now clamps strictly to per-sensor min_delay_ns
 *      (and max_delay_ns ceiling when valid).
 *   4. Audited TCS3720 ALS channels (Light=5, LightStrm=33171007, LightBoled=33171111,
 *      BackLight=33171055, Cct=33171088): floors abnormal ALS maxRange (<=1000 -> 65535.0f)
 *      and writes capped 128 KiB diagnostics to /data/vendor/sensor_bridge_diag.log.
 *   5. Ref-counted alias routing for GEOMAGNETIC_ROTATION_VECTOR(277) -> Rotv(11) when
 *      xr_sensor_hal.so does not register standalone Android type 20.
 */
#include "dijun_sensor_wire.h"

#include <atomic>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <mutex>
#include <new>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr const char *kBridgeBuildTag = "w49b-t3-sensor-mrc-a-20261129";
constexpr const char *kDefaultSubHalPath = "/vendor/lib64/hw/xr_sensor_hal.so";
constexpr const char *kDefaultBridgeLogPath = "/data/vendor/sensor_bridge_diag.log";
constexpr off_t kMaxBridgeLogBytes = 128 * 1024;
constexpr size_t kSensorCount = DIJUN_SENSOR_CATALOG_COUNT;
constexpr size_t kMaxClients = 16U;
constexpr uint32_t kSubHal21VersionMajorMask = 0xFFFF0000U;
constexpr uint32_t kSubHal21ExpectedMajor = 0x02010000U;

/* XRING / Xiaomi custom Android sensor types verified from xr_sensor_hal.so .init_array */
constexpr int32_t kXrTypeLightStrm     = 33171007;
constexpr int32_t kXrTypeLightBoled    = 33171111;
constexpr int32_t kXrTypeBackLight     = 33171055;
constexpr int32_t kXrTypeBackLightStrm = 33171085;
constexpr int32_t kXrTypeCct           = 33171088;
constexpr int32_t kXrTypeSar           = 33171015;
constexpr int32_t kXrTypeDigitalHall   = 33171101;
constexpr int32_t kXrTypeHall          = 33171131;

constexpr int64_t kAlsPrimaryFreshNs      = 1500000000LL; /* 1.5s */
constexpr int64_t kAlsPrimaryCrossfadeNs  = 1000000000LL; /* 1.0s..1.5s C1 cross-fade to aux */
constexpr int64_t kAlsAuxFreshNs          = 2500000000LL; /* 2.5s */
constexpr int64_t kAlsHeartbeatNs         = 500000000LL;  /* 500ms (< 3s DisplayPowerBrightness timeout) */
constexpr int64_t kAlsAuxMinEmitNs        = 40000000LL;   /* 40ms smooth frame cadence */
constexpr int64_t kAlsAuxMaxEmitNs        = 200000000LL;  /* 200ms */
constexpr int64_t kAlsColorStandaloneWaitNs = 120000000LL;/* 120ms wait before standalone COLOR(14) without ALS(5) */
constexpr int64_t kAlsWarmupZeroIgnoreNs    = 150000000LL;/* 150ms ignore warmup 0.0 flush sentinel on ENABLE(5) */
constexpr float kAlsDefaultColdStartLux   = 18.0f;        /* Conservative indoor default only before any real front sample */

/* LightBoled (front under-display raw ALS) Hermite outdoor boost + Schmitt occlusion + C1 soft-knee */
constexpr size_t kAuxSlotLightStrm      = 0U;
constexpr size_t kAuxSlotBackLightStrm  = 1U;
constexpr size_t kAuxSlotBackLight      = 2U;
constexpr size_t kAuxSlotLightBoled     = 3U;

constexpr float kBoledBoostStartLux     = 25200.0f; /* Max-brightness OLED leakage ceiling */
constexpr float kBoledBoostFullLux      = 31200.0f; /* High-lux transition reference */
constexpr float kBoledBoostGain         = 1.65f;    /* Bright outdoor 70k -> ~33.4k (<40k deadzone) */
constexpr float kBoledBoostCalibGateLux = 1200.0f;  /* Require calibrated FRONT ALS >= 1200 lux when front is alive */
constexpr float kBoledLowLuxSlope       = 0.085f;   /* Linear low-lux mapping for OLED-subtracted LightBoled */
constexpr float kBoledMidNetStart       = 2000.0f;  /* End of pure linear indoor LightBoled segment (170 lux) */
constexpr float kBoledMidNetEnd         = 6000.0f;  /* End of C1 cubic transition to outdoor gain (2596.7 lux) */
constexpr float kAlsSoftKneeStartLux    = 24000.0f; /* 1:1 below 24k, C1 soft knee above */
constexpr float kAlsSoftKneeSpanLux     = 12000.0f; /* Asymptote 36000 (< .115 40k deadzone) */
constexpr float kBoledBaselineMinLux    = 14000.0f; /* Steady high-brightness OLED leakage baseline floor */
constexpr float kBoledOcclEnterMaxLux   = 11600.0f; /* Occlusion entry ceiling */
constexpr float kBoledOcclEnterRatio    = 0.56f;    /* <56% of leakage baseline enters front occlusion */
constexpr float kBoledOcclExitMinLux    = 14800.0f; /* Schmitt hysteresis exit floor */
constexpr float kBoledOcclExitRatio     = 0.74f;    /* >=74% of leakage baseline exits occlusion */
constexpr float kOcclusionScale         = 0.12f;    /* Occlusion attenuation scale */
constexpr float kOcclusionMaxLux        = 2.0f;     /* Occlusion dark cap */

/* Wave 4.3 P1-3: Continuous-zero front stall handover + OLED backlight calibration + Torch exclusion */
constexpr int64_t kAlsFrontStallHandoverNs = 2000000000LL; /* 2.0s continuous 0 -> BackLight/Boled handover */
constexpr int64_t kBacklightCacheTtlNs     = 80000000LL;   /* 80ms backlight sysfs cache */
constexpr int64_t kTorchPollTtlNs          = 50000000LL;   /* 50ms torch state cache */
constexpr int64_t kTorchCooldownNs         = 2500000000LL; /* 2.5s post-off anti-rebound window */
constexpr float   kDefaultBacklightMax     = 16383.0f;     /* dijun panel0-backlight max_brightness */
constexpr const char *kDefaultBacklightPath    = "/sys/class/backlight/panel0-backlight/brightness";
constexpr const char *kDefaultBacklightMaxPath = "/sys/class/backlight/panel0-backlight/max_brightness";
constexpr const char *kDefaultTorchSysfsDir    = "/sys/kernel/xrisp/xrisp_flash";
constexpr const char *kFallbackTorchSysfsDir   = "/sys/devices/platform/18500000.xrisp_flash";
constexpr const char *kDefaultTorchStatePath   = "/data/vendor/torch_state";
constexpr const char *kDefaultTorchDiagLogPath = "/data/vendor/torch_diag.log";
constexpr const char *kDefaultBaroAltPath      = "/data/vendor/gnss/baro_alt_m.txt";

/* Post-Wave 4.8 Topic 10 360-degree C1 continuous Dual-ALS contract:
 * Front under-display TCS3720 + LightBoled (33171111) fuse continuously across [0..70000] lux;
 * Rear sip2326lr1n (33171055/33171085) provides C1-smooth one-way backlight assist starting from
 * indoor window/lamp backlighting (backLux >= 8.0 lux && backLux >= 2.5 * frontLux). */
constexpr float kDualAlsBackBrightLux    = 8.0f;    /* Indoor+outdoor 360 backlight onset (>=8 lux) */
constexpr float kDualAlsBackFullLux      = 24.0f;   /* C1 smooth onset completion lux */
constexpr float kDualAlsBackRatioThresh  = 2.5f;    /* 360-degree backlight ratio gate (back > 2.5 * front) */
constexpr float kDualAlsBackAssistGain   = 0.24f;   /* One-way upward lift on excess backLux */
constexpr float kDualAlsColorAssistGain  = 0.26f;   /* values[10] (+0x28) lift for .115 UpdateMultipleLuxBuffer */
constexpr float kDualAlsBackMaxAddLux    = 480.0f;  /* Absolute additive lift ceiling */
constexpr const char *kDefaultBriUserOffsetPath = "/data/vendor/dijun/brightness_user_offset.conf";
constexpr int64_t kDualAlsBackMaxHoldNs  = 1600000000LL; /* Bounded 1.6s rear sample freshness */
constexpr float kAlsSmoothTauUpMs        = 80.0f;   /* Log-domain brighten time constant */
constexpr float kAlsSmoothTauDownMs      = 240.0f;  /* Log-domain darken time constant */
constexpr float kAlsSmoothTauOcclMs      = 65.0f;   /* Occlusion rapid darken time constant */
constexpr float kAlsMaxLogStepPer50Ms    = 1.30f;   /* Brighten max log step per 50ms */
constexpr float kAlsMaxDownLogStepPer50Ms = 0.45f;  /* Darken smooth log step per 50ms */

/* lsm6dsvq320x 200Hz Wave 3.8 R4 Back-Tap detector (morphology + pre/post motion silence):
 *   1. Pre-150ms & Post-80ms strict freeze: |gyro| > 0.85 rad/s OR gravity tilt > 12 deg -> 100% freeze
 *   2. Crisp impulse morphology: HPF Z peak >= 5.2 m/s^2, FWHM <= 25.0 ms, Z-energy >= 68%, kurtosis >= 4.2
 *   3. Exact cadence: NO [75ms, 112ms) blind spot; inter-peak [115ms, 420ms], 260ms double/triple window, 1200ms cooldown */
constexpr float kBackTapHpAlpha          = 0.85f;      /* 200Hz 1st-order HPF removing gravity */
constexpr float kBackTapGravLpAlpha      = 0.94f;      /* 200Hz gravity LPF (tau ~80ms) */
constexpr float kBackTapPulseEnterThresh = 2.0f;       /* Pulse envelope entry (< 0.5 * 5.2) for sub-5ms FWHM */
constexpr float kBackTapPeakThresh       = 5.2f;       /* Crisp Z-axis HPF main peak >= 5.2 m/s^2 */
constexpr float kBackTapMinFwhmMs        = 1.5f;       /* Minimum valid FWHM (reject glitch) */
constexpr float kBackTapMaxFwhmMs        = 25.0f;      /* Maximum crisp impulse FWHM <= 25.0 ms */
constexpr float kBackTapZEnergyMinRatio  = 0.68f;      /* Z-axis HF energy / 3-axis HF energy >= 68% */
constexpr float kBackTapKurtosisMin      = 4.2f;       /* 90ms local kurtosis >= 4.2 (sharp knock vs broad wave/typing) */
constexpr float kBackTapGyroMaxRadS      = 0.85f;      /* |gyro| > 0.85 rad/s -> 100% freeze */
constexpr float kBackTapGyroMaxSq        = kBackTapGyroMaxRadS * kBackTapGyroMaxRadS; /* 0.7225 rad^2/s^2 */
constexpr float kBackTapTiltCosMin       = 0.9781476f; /* cos(12 deg): rapid gravity tilt -> 100% freeze */
constexpr int64_t kBackTapPreMotionNs    = 150000000LL;/* Pre-tap 150ms motion silence window */
constexpr int64_t kBackTapPostMotionNs   = 80000000LL; /* Post-tap 80ms motion silence window */
constexpr int64_t kBackTapRefractoryNs   = 75000000LL; /* 75ms single-tap bipolar rebound merge */
constexpr int64_t kBackTapMinGapNs       = 115000000LL;/* Natural double/triple min inter-peak gap 115ms */
constexpr int64_t kBackTapMaxGapNs       = 420000000LL;/* Natural double/triple max inter-peak gap 420ms */
constexpr int64_t kBackTapConfirmNs      = 260000000LL;/* Post-2nd-tap 260ms observation window (double vs triple) */
constexpr int64_t kBackTapTriggerCoolNs  = 1200000000LL;/* 1200ms clean post-trigger cooldown */
constexpr int64_t kScreenCacheTtlNs      = 500000000LL;/* 500ms screen-on state cache */
constexpr int64_t kBackTapAccelDelayNs   = 5000000LL;  /* 200Hz (5ms) hardware accel keepalive */
constexpr int64_t kBackTapGyroDelayNs    = 10000000LL; /* 100Hz (10ms) hardware gyro keepalive */
constexpr const char *kDefaultBackTapEvtPath = "/data/vendor/dijun_backtap.evt";
constexpr const char *kDefaultBackTapConfPath = "/data/vendor/backtap_action.conf";
constexpr const char *kDefaultScreenStatePath = "/sys/class/drm/card0-DSI-1/enabled";

enum class BackTapAction : uint8_t {
    kNone = 0,
    kScreenshot = 1,    /* KEY_VOLUMEDOWN + KEY_POWER -> OHOS shortcut_key_screenshot */
    kNotification = 2,  /* KEY_LEFTMETA + KEY_N -> OHOS system_hotkeys Notification Center */
    kCamera = 3,        /* KEY_CAMERA */
    kHome = 4,          /* KEY_HOMEPAGE */
};

/* XRING app_router_hal ioctl magic 0x7A (shub_app_router_hal_entry.c:30-54) */
#define XR_SHUB_ROUTER_MAGIC 0x7A
#define XR_SHUB_GET_CLIENT_LEFT _IO(XR_SHUB_ROUTER_MAGIC, 1)

enum class PostureMode : int {
    kCycle = 0,
    kPortrait = 1,
    kLandscape = 2,
};

struct BridgeConfig {
    const char *sock_path = DIJUN_SENSOR_SOCK_DEFAULT;
    const char *subhal_path = kDefaultSubHalPath;
    const char *ready_file = nullptr;
    int requested_backend = 0; /* 0=auto, 1=sim, 2=subhal */
    PostureMode posture = PostureMode::kPortrait;
    uint32_t switch_frames = 50U;
    bool quiet = false;
};

struct RuntimeSensor {
    struct dijun_sensor_meta_wire meta;
    bool enabled;
    bool has_subhal;
    bool alias_uses_rotv;   /* true for GEOMAGNETIC_ROTATION_VECTOR(277) when SubHAL lacks type 20 */
    bool derived_from_rotv; /* true for ORIENTATION(256) derived from ROTATION_VECTOR(259) */
    bool derived_from_accmag; /* true for ORIENTATION(256) derived from ACCEL(1)+MAG(6) */
    bool first_event_logged;
    bool als_nonzero_logged;
    bool baro_valid_logged;
    int32_t subhal_handle;
    int32_t android_type;
    uint32_t subhal_flags;
    int64_t sampling_ns;
    int64_t report_ns;
    int32_t mode;
    uint32_t option;
    int64_t next_due_mono_ns;
    int64_t last_client_emit_mono_ns;
    uint64_t emitted_count;
};

constexpr size_t kAlsAuxSlotCount = 4U;

struct AlsAuxChannel {
    int32_t android_type = 0;
    const char *label = "";
    int32_t handle = -1;
    uint32_t flags = 0U;
    int64_t min_delay_ns = 50000000LL;
    int64_t max_delay_ns = 1000000000LL;
    bool activated = false;
    bool has_sample = false;
    float last_lux = 0.0f;
    int64_t last_mono_ns = 0LL;
    bool nonzero_logged = false;
};

struct AlsAuxHandles {
    AlsAuxChannel channels[kAlsAuxSlotCount] {
        {kXrTypeLightStrm,     "LightStrm",     -1, 0U, 50000000LL, 1000000000LL, false, false, 0.0f, 0LL, false},
        {kXrTypeBackLightStrm, "BackLightStrm", -1, 0U, 50000000LL, 1000000000LL, false, false, 0.0f, 0LL, false},
        {kXrTypeBackLight,     "BackLight",     -1, 0U, 50000000LL, 1000000000LL, false, false, 0.0f, 0LL, false},
        {kXrTypeLightBoled,    "LightBoled",    -1, 0U, 50000000LL, 1000000000LL, false, false, 0.0f, 0LL, false},
    };
    int32_t cct_handle = -1;
    bool fallback_enabled = true;
    float last_cct_kelvin = 5200.0f;
    float last_back_lux = 0.0f;
    bool has_back_lux = false;
    int64_t last_color_emit_mono_ns = 0LL;
    float last_color_back_lux = -1.0f;
    bool front_emitted_in_session = false;
    bool color_deferred_until_front = false;
    int64_t color_enable_mono_ns = 0LL;
    bool persistent_front_valid = false;
    float persistent_front_lux = kAlsDefaultColdStartLux;
    float persistent_front_cct = 5200.0f;
    int64_t persistent_front_mono_ns = 0LL;
    int64_t als_disable_mono_ns = 0LL;
    bool bootstrap_awaiting_real_hw = false;
    bool stale_bootstrap = false;
    bool color_force_override = false;
    bool primary_has_sample = false;
    int64_t primary_last_mono_ns = 0LL;
    float primary_last_lux = 0.0f;
    int64_t primary_last_nonzero_mono_ns = 0LL;
    /* Wave 4.3 P1-3: sliding-window front stall handover (replaces permanent latch) */
    int64_t front_calib_last_nonzero_mono_ns = 0LL;
    int64_t front_calib_zero_since_mono_ns = 0LL;
    bool front_handover_logged = false;
    /* Cached OLED backlight brightness for LightBoled bottom-noise subtraction */
    int64_t backlight_cache_mono_ns = 0LL;
    bool backlight_cache_valid = false;
    float backlight_cache_norm = 1.0f;
    float backlight_max_cached = kDefaultBacklightMax;
    /* Torch / xrisp_flash mutual-exclusion & post-off anti-rebound cooldown state */
    int64_t torch_poll_mono_ns = 0LL;
    bool torch_sysfs_wo_detected = false;
    int64_t torch_sysfs_reprobe_mono_ns = 0LL;
    off_t torch_diag_last_size = -1;
    time_t torch_diag_last_mtime = 0;
    bool torch_diag_active = false;
    int64_t torch_diag_off_mono_ns = 0LL;
    bool torch_active = false;
    bool torch_cooling = false;
    int64_t torch_last_active_mono_ns = 0LL;
    float torch_pre_lux = kAlsDefaultColdStartLux;
    bool torch_logged_active = false;
    bool torch_logged_cooling = false;
    /* Barometer ISA altitude snapshot throttle for indoor NLP calibration */
    int64_t baro_export_mono_ns = 0LL;
    float baro_export_last_hpa = 0.0f;
    bool last_cct_lux_valid = false;
    float last_cct_lux = 0.0f;
    int64_t last_cct_lux_mono_ns = 0LL;
    int64_t enable_mono_ns = 0LL;
    float boled_baseline_lux = 0.0f;
    bool prox_near = false;
    bool has_emitted = false;
    float last_emitted_lux = 0.0f;
    int64_t last_emit_mono_ns = 0LL;
    float smooth_lux = 0.0f;
    float target_lux = 0.0f;
    int64_t last_smooth_mono_ns = 0LL;
    int64_t last_hev_ts_ns = 0LL;
    bool smooth_pending = false;
    const AlsAuxChannel *last_src_ch = nullptr;
    uint64_t aux_emit_count = 0ULL;
    bool aux_fused_logged = false;
    bool front_boost_active = false;
    bool front_occluded_active = false;
    bool dual_als_active = false;
    bool occl_latched = false;
    bool prox_initialized = false;
    int64_t prox_last_change_mono_ns = 0LL;
    int64_t user_offset_poll_mono_ns = 0LL;
    time_t user_offset_mtime = 0;
    off_t user_offset_size = -1;
    float user_offset_scale = 1.0f;
    float user_offset_bias_lux = 0.0f;
};

static constexpr size_t kBackTapAccRingCap  = 64U; /* 320ms @ 200Hz */
static constexpr size_t kBackTapGyroRingCap = 64U; /* 640ms @ 100Hz */
static constexpr size_t kBackTapPulseCap    = 32U; /* 160ms max single pulse envelope */

struct BackTapAccSample {
    int64_t ts_ns = 0LL;
    float hp_x = 0.0f;
    float hp_y = 0.0f;
    float hp_z = 0.0f;
    float gx = 0.0f;
    float gy = 0.0f;
    float gz = 0.0f;
};

struct BackTapGyroSample {
    int64_t ts_ns = 0LL;
    float norm_sq = 0.0f;
};

struct BackTapPulsePoint {
    int64_t ts_ns = 0LL;
    float abs_z = 0.0f;
};

struct BackTapCandidate {
    bool active = false;
    int64_t peak_ts_ns = 0LL;
    int64_t confirm_at_ts_ns = 0LL;
    float peak_z = 0.0f;
    float ref_gx = 0.0f;
    float ref_gy = 0.0f;
    float ref_gz = 0.0f;
};

struct BackTapState {
    bool initialized = false;
    float prev_ax = 0.0f;
    float prev_ay = 0.0f;
    float prev_az = 0.0f;
    float hp_x = 0.0f;
    float hp_y = 0.0f;
    float hp_z = 0.0f;
    float grav_x = 0.0f;
    float grav_y = 0.0f;
    float grav_z = 9.81f;
    float prev_abs_z = 0.0f;
    int64_t prev_sample_ts_ns = 0LL;
    int64_t last_sample_ts_ns = 0LL;

    BackTapAccSample acc_ring[kBackTapAccRingCap] {};
    size_t acc_ring_head = 0U;
    size_t acc_ring_count = 0U;

    BackTapGyroSample gyro_ring[kBackTapGyroRingCap] {};
    size_t gyro_ring_head = 0U;
    size_t gyro_ring_count = 0U;
    int64_t last_motion_freeze_ts_ns = 0LL;

    bool in_pulse = false;
    BackTapPulsePoint pulse_pts[kBackTapPulseCap] {};
    size_t pulse_count = 0U;
    size_t pulse_peak_idx = 0U;
    float cur_pulse_peak_z = 0.0f;
    int64_t cur_pulse_start_ts_ns = 0LL;
    float cur_pulse_start_gx = 0.0f;
    float cur_pulse_start_gy = 0.0f;
    float cur_pulse_start_gz = 0.0f;

    BackTapCandidate pending_cand {};
    int64_t last_accepted_peak_ts_ns = 0LL;
    int64_t last_valid_tap_ts_ns = 0LL;
    int64_t trigger_cool_until_ts_ns = 0LL;
    uint32_t tap_count = 0U;
    float pending_peak_z = 0.0f;
    int64_t pending_boot_ts_ns = 0LL;
    uint64_t total_double_taps = 0ULL;
    uint64_t total_triple_taps = 0ULL;
    uint64_t total_suppressed = 0ULL;
    uint64_t total_motion_frozen = 0ULL;
    uint64_t total_morph_rejected = 0ULL;
    bool cached_screen_on = true;
    int64_t screen_cache_mono_ns = 0LL;
    bool internal_accel_active = false;
    bool internal_accel_batched = false;
    bool internal_gyro_active = false;
    bool internal_gyro_batched = false;
    bool action_enabled = true;
    BackTapAction double_action = BackTapAction::kScreenshot;
    BackTapAction triple_action = BackTapAction::kNotification;
    int64_t conf_cache_mono_ns = 0LL;
    bool pending_triple_fire = false;
    float pending_triple_peak_z = 0.0f;
    int64_t pending_triple_boot_ts_ns = 0LL;
};

struct OrientationFusionState {
    bool has_mag_accuracy = false;
    uint32_t last_mag_accuracy = 3U;
    bool has_acc = false;
    float last_acc[3] {0.0f, 0.0f, 9.80665f};
    bool has_mag = false;
    float last_mag[3] {0.0f, 25.0f, -40.0f};
    bool has_rotv = false;
    float last_quat[4] {0.0f, 0.0f, 0.0f, 1.0f};
    bool internal_rotv_active = false;
    bool internal_acc_active = false;
    bool internal_mag_active = false;
};

struct PedometerBaselineState {
    bool has_baseline = false;
    uint64_t last_raw_steps = 0ULL;
    uint64_t step_offset = 0ULL;
    uint64_t max_emitted_steps = 0ULL;
};

/* Strictly monotonic piecewise OLED under-display transmittance compensation for TCS3720.
 * Recovers ~43% low-lux glass attenuation (0.62 -> 1.08, 1.13 -> 1.97) while keeping 0.0 -> 0.0
 * and converging smoothly to 1.0x pass-through above 120 lux (min slope = 0.9185 > 0 everywhere). */
float CalibrateFrontUnderDisplayLux(float raw_lux) noexcept
{
    if (raw_lux <= 0.01f) {
        return (raw_lux > 0.0f) ? raw_lux : 0.0f;
    }
    if (raw_lux <= 5.0f) {
        return 0.01f + (raw_lux - 0.01f) * 1.75f;
    }
    if (raw_lux <= 25.0f) {
        return 8.7425f + (raw_lux - 5.0f) * 1.20f;
    }
    if (raw_lux <= 120.0f) {
        return 32.7425f + (raw_lux - 25.0f) * 0.9185f;
    }
    return raw_lux;
}

/* Gentle one-way strong-backlight assist ONLY when rear sip2326lr1n sees extreme backlight:
 *   !prox_near && back_lux > 350.0 lux (>= 300 lux) && back_lux > 4.0 * front_lux.
 * Never pulls brightness down and has 0.0% effect in normal indoor/outdoor scenes. */
float SmoothStep(float e0, float e1, float x) noexcept;

float ComputeStrongBacklightAssist(float front_lux, float back_lux, bool prox_near,
                                   float gain, bool *out_assisted) noexcept
{
    if (out_assisted != nullptr) {
        *out_assisted = false;
    }
    const float safe_front = (front_lux > 0.0f) ? front_lux : 0.0f;
    if (prox_near || back_lux <= kDualAlsBackBrightLux) {
        return safe_front;
    }
    const float gate_lux = kDualAlsBackRatioThresh * safe_front;
    if (back_lux <= gate_lux) {
        return safe_front;
    }
    const float w_abs = SmoothStep(kDualAlsBackBrightLux, kDualAlsBackFullLux, back_lux);
    const float w_rat = SmoothStep(gate_lux, gate_lux + safe_front * 0.75f + 6.0f, back_lux);
    const float excess = back_lux - gate_lux;
    float add = excess * gain * w_abs * w_rat;
    const float rel_cap = safe_front * 2.2f + 65.0f;
    const float max_add = (rel_cap < kDualAlsBackMaxAddLux) ? rel_cap : kDualAlsBackMaxAddLux;
    if (add > max_add) {
        add = max_add;
    }
    if (add <= 0.02f) {
        return safe_front;
    }
    if (out_assisted != nullptr) {
        *out_assisted = true;
    }
    return safe_front + add;
}

float SmoothStep(float e0, float e1, float x) noexcept
{
    if (e1 <= e0) {
        return (x >= e1) ? 1.0f : 0.0f;
    }
    float t = (x - e0) / (e1 - e0);
    if (t <= 0.0f) {
        return 0.0f;
    }
    if (t >= 1.0f) {
        return 1.0f;
    }
    return t * t * (3.0f - 2.0f * t);
}

float CompressHighLux(float lux) noexcept
{
    if (lux <= kAlsSoftKneeStartLux) {
        return (lux > 0.0f) ? lux : 0.0f;
    }
    const float excess = lux - kAlsSoftKneeStartLux;
    return kAlsSoftKneeStartLux + (kAlsSoftKneeSpanLux * excess) / (excess + kAlsSoftKneeSpanLux);
}

/* Pure float ISA pressure->altitude (meters, P0=1013.25 hPa) with zero libm dependency */
float InlineLogf(float x) noexcept
{
    if (x <= 0.0f) {
        return 0.0f;
    }
    int k = 0;
    float m = x;
    constexpr float kSqrt2 = 1.41421356f;
    constexpr float kInvSqrt2 = 0.70710678f;
    while (m > kSqrt2 && k < 32) {
        m *= 0.5f;
        ++k;
    }
    while (m < kInvSqrt2 && k > -32) {
        m *= 2.0f;
        --k;
    }
    const float u = (m - 1.0f) / (m + 1.0f);
    const float u2 = u * u;
    const float sum = 1.0f + u2 * (1.0f / 3.0f + u2 * (1.0f / 5.0f + u2 * (1.0f / 7.0f + u2 / 9.0f)));
    return static_cast<float>(k) * 0.69314718f + 2.0f * u * sum;
}

float InlineExpf(float z) noexcept
{
    if (z > 20.0f) {
        z = 20.0f;
    } else if (z < -20.0f) {
        z = -20.0f;
    }
    constexpr float kLn2 = 0.69314718f;
    constexpr float kInvLn2 = 1.44269504f;
    const int k = static_cast<int>(z * kInvLn2 + (z >= 0.0f ? 0.5f : -0.5f));
    const float r = z - static_cast<float>(k) * kLn2;
    float term = 1.0f;
    float acc = 1.0f;
    for (int n = 1; n <= 8; ++n) {
        term *= r / static_cast<float>(n);
        acc += term;
    }
    if (k > 0) {
        for (int i = 0; i < k; ++i) {
            acc *= 2.0f;
        }
    } else if (k < 0) {
        for (int i = 0; i < -k; ++i) {
            acc *= 0.5f;
        }
    }
    return acc;
}

float ComputeIsaAltitudeMeters(float hpa) noexcept
{
    if (hpa < 200.0f || hpa > 1200.0f) {
        return 0.0f;
    }
    const float ratio = hpa / 1013.25f;
    const float pow_val = InlineExpf(0.19026324f * InlineLogf(ratio));
    return 44330.77f * (1.0f - pow_val);
}

/*
 * ABI-exact Android HIDL Sensors V2.1 / libstdc++ (__1) shims verified by disassembly of
 * OS4.0.5.0 xr_sensor_hal.so, android.hardware.sensors@2.0-ScopedWakelock.so, and libutils.so.
 */
struct HidlStringAbi {
    const char *mBuffer;
    uint32_t mSize;
    bool mOwnsBuffer;
    uint8_t pad[3];
};
static_assert(sizeof(HidlStringAbi) == 16, "HidlStringAbi must match hidl_string (16B)");

struct SensorInfo2_1Abi {
    int32_t sensorHandle;
    uint32_t pad0;
    HidlStringAbi name;
    HidlStringAbi vendor;
    int32_t version;
    int32_t type;
    HidlStringAbi typeAsString;
    float maxRange;
    float resolution;
    float power;
    int32_t minDelay;
    uint32_t fifoReservedEventCount;
    uint32_t fifoMaxEventCount;
    HidlStringAbi requiredPermission;
    int32_t maxDelay;
    uint32_t flags;
};
static_assert(sizeof(SensorInfo2_1Abi) == 0x70, "SensorInfo2_1Abi must be 112 bytes");
static_assert(offsetof(SensorInfo2_1Abi, name) == 0x08, "name offset");
static_assert(offsetof(SensorInfo2_1Abi, vendor) == 0x18, "vendor offset");
static_assert(offsetof(SensorInfo2_1Abi, version) == 0x28, "version offset");
static_assert(offsetof(SensorInfo2_1Abi, type) == 0x2c, "type offset");
static_assert(offsetof(SensorInfo2_1Abi, typeAsString) == 0x30, "typeAsString offset");
static_assert(offsetof(SensorInfo2_1Abi, maxRange) == 0x40, "maxRange offset");
static_assert(offsetof(SensorInfo2_1Abi, minDelay) == 0x4c, "minDelay offset");
static_assert(offsetof(SensorInfo2_1Abi, requiredPermission) == 0x58, "requiredPermission offset");
static_assert(offsetof(SensorInfo2_1Abi, maxDelay) == 0x68, "maxDelay offset");
static_assert(offsetof(SensorInfo2_1Abi, flags) == 0x6c, "flags offset");

template <typename T>
struct HidlVecAbi {
    const T *mBuffer;
    uint32_t mSize;
    bool mOwnsBuffer;
    uint8_t pad[3];
};
static_assert(sizeof(HidlVecAbi<SensorInfo2_1Abi>) == 16, "hidl_vec must be 16 bytes");

struct Event2_1Abi {
    int64_t timestamp;
    int32_t sensorHandle;
    int32_t sensorType;
    alignas(8) uint8_t payload[64];
};
static_assert(sizeof(Event2_1Abi) == 0x50, "V2_1::Event must be 80 bytes");

struct Libcxx1VectorSpan {
    const Event2_1Abi *begin;
    const Event2_1Abi *end;
    const Event2_1Abi *end_cap;
};

struct HidlReturnResult {
    alignas(8) uint8_t raw[32];
    uint8_t is_ok;
    int32_t val;
    HidlReturnResult() noexcept : raw{}, is_ok(0), val(0) {}
    ~HidlReturnResult() noexcept {}
};
static_assert(sizeof(HidlReturnResult) == 40, "Return<Result> must be 40 bytes");

struct HidlReturnVoid {
    alignas(8) uint8_t raw[32];
    uint8_t is_ok;
    uint8_t pad[7];
    HidlReturnVoid() noexcept : raw{}, is_ok(0), pad{} {}
    ~HidlReturnVoid() noexcept {}
};
static_assert(sizeof(HidlReturnVoid) == 40, "Return<void> must be 40 bytes");

struct ScopedWakelockAbi {
    void *vptr;
    void *ref_counter;
    int64_t token;
    uint8_t locked;
    uint8_t pad[7];
};
static_assert(sizeof(ScopedWakelockAbi) == 32, "ScopedWakelock must be 32 bytes");

struct HidlSensorListCallable {
    void **vptr;
    std::vector<SensorInfo2_1Abi> *out_sensors;
    std::vector<char> *string_arena;
};

struct Libcxx1FuncSensorList {
    alignas(16) uint8_t buf[32];
    HidlSensorListCallable *f_ptr;
    uint8_t pad[8];
    ~Libcxx1FuncSensorList() noexcept {}
};
static_assert(offsetof(Libcxx1FuncSensorList, f_ptr) == 0x20, "libc++1 __f_ offset must be 0x20");

class SensorBridgeServer;

struct LibutilsRefBaseFns {
    void *utils_dl = nullptr;
    void *wakelock_dl = nullptr;
    void (*refbase_ctor)(void *) = nullptr;
    void (*refbase_dtor)(void *) = nullptr;
    void (*refbase_inc_strong)(const void *, const void *) = nullptr;
    void (*refbase_dec_strong)(const void *, const void *) = nullptr;
    void (*wakelock_ctor)(void *, void *, bool) = nullptr;
};

struct BridgeCallbackVtableBlock {
    int64_t vbase_offset;
    int64_t top_offset;
    void *rtti;
    void *slots[20];
};

struct BridgeCallbackObject {
    void **vptr;
    SensorBridgeServer *server;
    LibutilsRefBaseFns ref_fns;
    std::atomic<int32_t> fallback_strong{0};
    alignas(16) uint8_t refbase_storage[64];
};

struct RefBaseVtableBlock {
    void *slots[6];
};

std::atomic<bool> g_sig_stop{false};
pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
bool g_diag_capped = false;

void RotateBridgeDiagLogIfCapped() noexcept
{
    const char *path = ::getenv("DIJUN_SENSOR_BRIDGE_LOG");
    if (path == nullptr || path[0] == '\0') {
        path = kDefaultBridgeLogPath;
    }
    ::pthread_mutex_lock(&g_diag_mu);
    struct stat st {};
    if (::stat(path, &st) == 0 && st.st_size >= kMaxBridgeLogBytes) {
        int fd = ::open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            ::close(fd);
        }
    }
    g_diag_capped = false;
    ::pthread_mutex_unlock(&g_diag_mu);
}

void BridgeDiagLog(const char *fmt, ...) noexcept
{
    const char *path = ::getenv("DIJUN_SENSOR_BRIDGE_LOG");
    if (path == nullptr || path[0] == '\0') {
        path = kDefaultBridgeLogPath;
    }
    ::pthread_mutex_lock(&g_diag_mu);
    if (g_diag_capped) {
        ::pthread_mutex_unlock(&g_diag_mu);
        return;
    }
    int fd = ::open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        struct stat st {};
        if (::fstat(fd, &st) == 0 && st.st_size >= kMaxBridgeLogBytes) {
            const char cap[] = "[sensor-bridge] capped=1 (128KiB limit reached)\n";
            (void)::write(fd, cap, sizeof(cap) - 1U);
            g_diag_capped = true;
            ::close(fd);
            ::pthread_mutex_unlock(&g_diag_mu);
            return;
        }
        struct timespec ts {};
        (void)::clock_gettime(CLOCK_BOOTTIME, &ts);
        char buf[512];
        int pfx = ::snprintf(buf, sizeof(buf), "[%lld.%06ld] ",
                             static_cast<long long>(ts.tv_sec),
                             static_cast<long>(ts.tv_nsec / 1000L));
        if (pfx < 0) {
            pfx = 0;
        } else if (static_cast<size_t>(pfx) >= sizeof(buf)) {
            pfx = static_cast<int>(sizeof(buf) - 1U);
        }
        va_list ap;
        va_start(ap, fmt);
        int body = ::vsnprintf(buf + pfx, sizeof(buf) - static_cast<size_t>(pfx), fmt, ap);
        va_end(ap);
        size_t total = static_cast<size_t>(pfx) + (body > 0 ? static_cast<size_t>(body) : 0U);
        if (total >= sizeof(buf) - 1U) {
            total = sizeof(buf) - 2U;
        }
        buf[total++] = '\n';
        (void)::write(fd, buf, total);
        ::close(fd);
    }
    ::pthread_mutex_unlock(&g_diag_mu);
}

void OnSignal(int)
{
    g_sig_stop.store(true, std::memory_order_release);
}

int64_t NowNs(clockid_t clk) noexcept
{
    struct timespec ts {};
    if (::clock_gettime(clk, &ts) != 0) {
        return 0;
    }
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

void CopyStr(char *dst, size_t cap, const char *src) noexcept
{
    if (cap == 0U) {
        return;
    }
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    size_t n = ::strlen(src);
    if (n >= cap) {
        n = cap - 1U;
    }
    ::memcpy(dst, src, n);
    dst[n] = '\0';
}

bool ContainsAsciiNoCase(const char *hay, const char *needle) noexcept
{
    if (hay == nullptr || needle == nullptr || needle[0] == '\0') {
        return false;
    }
    const size_t nlen = ::strlen(needle);
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] != '\0' &&
               std::tolower(static_cast<unsigned char>(hay[i + j])) ==
                   std::tolower(static_cast<unsigned char>(needle[j]))) {
            ++j;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

bool IsFiniteFloat(float v) noexcept
{
    uint32_t bits = 0U;
    std::memcpy(&bits, &v, sizeof(bits));
    return (bits & 0x7f800000U) != 0x7f800000U;
}

bool IsHallCoverLockEnabled() noexcept
{
    const char *env = ::getenv("DIJUN_HALL_COVER_LOCK_ENABLE");
    return (env != nullptr && env[0] == '1' && env[1] == '\0');
}

void NormalizeSubHalQuaternion(const uint8_t payload[64], float out_q[4]) noexcept
{
    float raw[4] {};
    std::memcpy(raw, payload, sizeof(raw));
    float x = IsFiniteFloat(raw[0]) ? raw[0] : 0.0f;
    float y = IsFiniteFloat(raw[1]) ? raw[1] : 0.0f;
    float z = IsFiniteFloat(raw[2]) ? raw[2] : 0.0f;
    float w = IsFiniteFloat(raw[3]) ? raw[3] : 0.0f;
    const float xyz_sq = x * x + y * y + z * z;
    if (std::fabs(w) <= 1e-6f) {
        w = (xyz_sq < 1.0f) ? std::sqrt(1.0f - xyz_sq) : 0.0f;
    }
    const float norm_sq = xyz_sq + w * w;
    if (norm_sq > 1e-12f) {
        const float inv = 1.0f / std::sqrt(norm_sq);
        out_q[0] = x * inv;
        out_q[1] = y * inv;
        out_q[2] = z * inv;
        out_q[3] = w * inv;
    } else {
        out_q[0] = 0.0f;
        out_q[1] = 0.0f;
        out_q[2] = 0.0f;
        out_q[3] = 1.0f;
    }
}

void MatrixToOrientationDeg(const float R[9], float out_deg[3]) noexcept
{
    constexpr float kRadToDeg = 57.29577951308232f;
    const float horiz_sq = R[1] * R[1] + R[4] * R[4];
    float az_rad = (horiz_sq >= 1e-4f) ? std::atan2(R[1], R[4]) : std::atan2(-R[2], -R[5]);
    float az_deg = std::fmod(az_rad * kRadToDeg + 360.0f, 360.0f);
    if (az_deg < 0.0f) {
        az_deg += 360.0f;
    } else if (az_deg >= 360.0f) {
        az_deg -= 360.0f;
    }
    float pitch_deg = std::atan2(-R[7], R[8]) * kRadToDeg;
    float neg_r6 = -R[6];
    if (neg_r6 < -1.0f) {
        neg_r6 = -1.0f;
    } else if (neg_r6 > 1.0f) {
        neg_r6 = 1.0f;
    }
    float roll_deg = std::asin(neg_r6) * kRadToDeg;
    out_deg[0] = az_deg;
    out_deg[1] = pitch_deg;
    out_deg[2] = roll_deg;
}

void QuaternionToOrientationDeg(const float q[4], float out_deg[3]) noexcept
{
    const float qx = q[0];
    const float qy = q[1];
    const float qz = q[2];
    const float qw = q[3];
    float R[9];
    R[0] = 1.0f - 2.0f * (qy * qy + qz * qz);
    R[1] = 2.0f * (qx * qy - qz * qw);
    R[2] = 2.0f * (qx * qz + qy * qw);
    R[3] = 2.0f * (qx * qy + qz * qw);
    R[4] = 1.0f - 2.0f * (qx * qx + qz * qz);
    R[5] = 2.0f * (qy * qz - qx * qw);
    R[6] = 2.0f * (qx * qz - qy * qw);
    R[7] = 2.0f * (qy * qz + qx * qw);
    R[8] = 1.0f - 2.0f * (qx * qx + qy * qy);
    MatrixToOrientationDeg(R, out_deg);
}

bool AccelMagToOrientationDeg(const float acc[3], const float mag[3], float out_deg[3]) noexcept
{
    float ax = acc[0], ay = acc[1], az = acc[2];
    const float mx = mag[0], my = mag[1], mz = mag[2];
    const float a_sq = ax * ax + ay * ay + az * az;
    if (a_sq < 1e-4f) {
        return false;
    }
    float ex = my * az - mz * ay;
    float ey = mz * ax - mx * az;
    float ez = mx * ay - my * ax;
    const float e_sq = ex * ex + ey * ey + ez * ez;
    if (e_sq < 1e-6f) {
        return false;
    }
    const float inv_e = 1.0f / std::sqrt(e_sq);
    ex *= inv_e;
    ey *= inv_e;
    ez *= inv_e;
    const float inv_a = 1.0f / std::sqrt(a_sq);
    ax *= inv_a;
    ay *= inv_a;
    az *= inv_a;
    const float nx = ay * ez - az * ey;
    const float ny = az * ex - ax * ez;
    const float nz = ax * ey - ay * ex;
    const float R[9] = {
        ex, ey, ez,
        nx, ny, nz,
        ax, ay, az,
    };
    MatrixToOrientationDeg(R, out_deg);
    return true;
}

int32_t MapAndroidTypeToOhosId(int32_t android_type, const char *type_as_str, const char *name) noexcept
{
    switch (android_type) {
        case 1:  return DIJUN_OHOS_SENSOR_ACCELEROMETER;
        case 2:  return DIJUN_OHOS_SENSOR_MAGNETIC_FIELD;
        case 3:  return DIJUN_OHOS_SENSOR_ORIENTATION;
        case 4:  return DIJUN_OHOS_SENSOR_GYROSCOPE;
        case 5:  return DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
        case 6:  return DIJUN_OHOS_SENSOR_BAROMETER;
        case 8:  return DIJUN_OHOS_SENSOR_PROXIMITY;
        case 9:  return DIJUN_OHOS_SENSOR_GRAVITY;
        case 10: return DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION;
        case 11: return DIJUN_OHOS_SENSOR_ROTATION_VECTOR;
        case 14: return DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED;
        case 15: return DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR;
        case 16: return DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED;
        case 17: return DIJUN_OHOS_SENSOR_SIGNIFICANT_MOTION;
        case 18: return DIJUN_OHOS_SENSOR_PEDOMETER_DETECTION;
        case 19: return DIJUN_OHOS_SENSOR_PEDOMETER;
        case 20: return DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR;
        case 27: return DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION;
        case 35: return DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED;
        case 36: return DIJUN_OHOS_SENSOR_HALL;
        case kXrTypeHall:
        case kXrTypeDigitalHall:
            return DIJUN_OHOS_SENSOR_HALL;
        case kXrTypeCct:
            return DIJUN_OHOS_SENSOR_COLOR;
        case kXrTypeSar:
            return DIJUN_OHOS_SENSOR_SAR;
        default:
            if (ContainsAsciiNoCase(type_as_str, "hall") || ContainsAsciiNoCase(name, "hall")) {
                return DIJUN_OHOS_SENSOR_HALL;
            }
            return -1;
    }
}

bool IsAllowedPeerUid(uid_t peer_uid) noexcept
{
    const uid_t self_uid = ::getuid();
    return peer_uid == 0U ||       /* root */
           peer_uid == 1000U ||    /* system */
           peer_uid == 3033U ||    /* sensor_host (.115 /system/etc/passwd) */
           peer_uid == 3035U ||    /* light_host */
           peer_uid == 6688U ||    /* sensor SA */
           peer_uid == 7050U ||    /* light_sensor */
           peer_uid == self_uid;   /* host unit-test runner UID */
}

bool CheckPeerCred(int fd, uid_t *out_uid, pid_t *out_pid) noexcept
{
    struct ucred cr {};
    socklen_t len = sizeof(cr);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0 || len != sizeof(cr)) {
        return false;
    }
    if (out_uid != nullptr) {
        *out_uid = cr.uid;
    }
    if (out_pid != nullptr) {
        *out_pid = cr.pid;
    }
    return IsAllowedPeerUid(cr.uid);
}

bool SendWireFrame(int fd, uint16_t opcode, uint16_t flags, uint32_t seq_id,
                   int32_t status, const void *payload, uint32_t payload_len) noexcept
{
    if (fd < 0 || payload_len > DIJUN_SENSOR_MAX_PAYLOAD) {
        return false;
    }
    struct dijun_sc_hdr24 hdr {};
    hdr.magic = DIJUN_SC_WIRE_MAGIC;
    hdr.version = DIJUN_SC_WIRE_VERSION;
    hdr.subsys = DIJUN_SC_SUBSYS_SENSOR;
    hdr.fd_count = 0U;
    hdr.opcode = opcode;
    hdr.flags = flags;
    hdr.seq_id = seq_id;
    hdr.status = status;
    hdr.payload_len = payload_len;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len = sizeof(hdr);
    int iovcnt = 1;
    if (payload != nullptr && payload_len > 0U) {
        iov[1].iov_base = const_cast<void *>(payload);
        iov[1].iov_len = payload_len;
        iovcnt = 2;
    }
    struct msghdr msg {};
    msg.msg_iov = iov;
    msg.msg_iovlen = static_cast<size_t>(iovcnt);
    ssize_t want = static_cast<ssize_t>(sizeof(hdr) + payload_len);
    for (int attempt = 0; attempt < 4; ++attempt) {
        ssize_t n = ::sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n == want) {
            return true;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd { fd, POLLOUT, 0 };
            if (::poll(&pfd, 1U, 2) > 0 && (pfd.revents & POLLOUT) != 0) {
                continue;
            }
        }
        break;
    }
    return false;
}

int EnsureParentDirs(const char *file_path) noexcept
{
    char tmp[256];
    size_t len = ::strlen(file_path);
    if (len == 0U || len >= sizeof(tmp)) {
        return -1;
    }
    ::memcpy(tmp, file_path, len + 1U);
    for (size_t i = 1U; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (::mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                /* ignore intermediate EACCES on read-only prefixes like /dev */
            }
            tmp[i] = '/';
        }
    }
    return 0;
}

/* Callable vtable helpers for std::__1::function */
HidlSensorListCallable *CallableClone0(HidlSensorListCallable *self) noexcept { return self; }
void CallableClone1(HidlSensorListCallable *, HidlSensorListCallable *) noexcept {}
void CallableNoop(HidlSensorListCallable *) noexcept {}

void CallableInvokeSensorsList(HidlSensorListCallable *self, const HidlVecAbi<SensorInfo2_1Abi> *vec) noexcept
{
    if (self == nullptr || vec == nullptr || vec->mBuffer == nullptr || vec->mSize == 0U ||
        self->out_sensors == nullptr || self->string_arena == nullptr) {
        return;
    }
    self->out_sensors->reserve(vec->mSize);
    for (uint32_t i = 0; i < vec->mSize; ++i) {
        SensorInfo2_1Abi copy = vec->mBuffer[i];
        auto stash_str = [&](HidlStringAbi &s) -> uint32_t {
            uint32_t off = static_cast<uint32_t>(self->string_arena->size());
            const char *src = (s.mBuffer != nullptr) ? s.mBuffer : "";
            size_t len = ::strlen(src);
            self->string_arena->insert(self->string_arena->end(), src, src + len + 1U);
            return off;
        };
        uint32_t n_off = stash_str(copy.name);
        uint32_t v_off = stash_str(copy.vendor);
        uint32_t t_off = stash_str(copy.typeAsString);
        uint32_t p_off = stash_str(copy.requiredPermission);
        copy.name.mBuffer = reinterpret_cast<const char *>(static_cast<uintptr_t>(n_off));
        copy.vendor.mBuffer = reinterpret_cast<const char *>(static_cast<uintptr_t>(v_off));
        copy.typeAsString.mBuffer = reinterpret_cast<const char *>(static_cast<uintptr_t>(t_off));
        copy.requiredPermission.mBuffer = reinterpret_cast<const char *>(static_cast<uintptr_t>(p_off));
        copy.name.mOwnsBuffer = false;
        copy.vendor.mOwnsBuffer = false;
        copy.typeAsString.mOwnsBuffer = false;
        copy.requiredPermission.mOwnsBuffer = false;
        self->out_sensors->push_back(copy);
    }
}

void *g_callable_vtable[8] = {
    reinterpret_cast<void *>(&CallableClone0),
    reinterpret_cast<void *>(&CallableClone1),
    reinterpret_cast<void *>(&CallableNoop),
    reinterpret_cast<void *>(&CallableNoop),
    reinterpret_cast<void *>(&CallableNoop),
    reinterpret_cast<void *>(&CallableNoop),
    reinterpret_cast<void *>(&CallableInvokeSensorsList),
    reinterpret_cast<void *>(&CallableNoop),
};

class SensorBridgeServer {
public:
    explicit SensorBridgeServer(const BridgeConfig &cfg) noexcept
        : cfg_(cfg),
          listen_fd_(-1),
          wake_efd_(-1),
          subhal_dl_(nullptr),
          subhal_fn_(nullptr),
          subhal_iface_(nullptr),
          cb_obj_(nullptr),
          active_backend_(DIJUN_SENSOR_BACKEND_SIM),
          sim_running_(false)
    {
        InitCatalog();
    }

    ~SensorBridgeServer()
    {
        Shutdown();
    }

    bool Init() noexcept
    {
        RotateBridgeDiagLogIfCapped();
        BridgeDiagLog("bridge-build=%s pid=%d uid=%u sock=%s req_backend=%d catalog=%zu",
                      kBridgeBuildTag, static_cast<int>(::getpid()),
                      static_cast<unsigned>(::getuid()), cfg_.sock_path,
                      cfg_.requested_backend, kSensorCount);

        wake_efd_ = ::eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wake_efd_ < 0) {
            return false;
        }

        if (cfg_.requested_backend != 1) {
            if (TryLoadXringSubHal()) {
                active_backend_ = DIJUN_SENSOR_BACKEND_SUBHAL;
                subhal_reprobe_pending_ = false;
            } else {
                if (cfg_.requested_backend == 2 && !cfg_.quiet) {
                    std::fprintf(stderr, "[sensor-bridge] subhal requested but unavailable at startup, scheduling background reprobe\n");
                }
                active_backend_ = DIJUN_SENSOR_BACKEND_SIM;
                ScheduleNextSubHalReprobe(NowNs(CLOCK_MONOTONIC));
            }
        }

        (void)EnsureParentDirs(cfg_.sock_path);
        struct sockaddr_un addr {};
        size_t slen = ::strlen(cfg_.sock_path);
        if (slen == 0U || slen >= sizeof(addr.sun_path)) {
            return false;
        }
        (void)::unlink(cfg_.sock_path);

        listen_fd_ = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (listen_fd_ < 0) {
            return false;
        }
        addr.sun_family = AF_UNIX;
        ::memcpy(addr.sun_path, cfg_.sock_path, slen + 1U);
        if (::bind(listen_fd_, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
            return false;
        }
        (void)::chmod(cfg_.sock_path, 0666);
        if (::listen(listen_fd_, 16) != 0) {
            return false;
        }

        if (::pthread_create(&sim_tid_, nullptr, &SensorBridgeServer::SimThreadEntry, this) != 0) {
            return false;
        }
        sim_running_ = true;

        /* Pre-register virtual uinput device at daemon startup so ueventd + multimodalinput
         * finish inotify enumeration well before the user performs the first back-tap. */
        if (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL) {
            std::lock_guard<std::mutex> ulk(uinput_mu_);
            int ufd = EnsureBackTapUinput();
            BridgeDiagLog("backtap-uinput-prereg fd=%d real=%d", ufd, backtap_uinput_is_real_ ? 1 : 0);
        }

        if (cfg_.ready_file != nullptr && cfg_.ready_file[0] != '\0') {
            int rfd = ::open(cfg_.ready_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (rfd >= 0) {
                const char ok[] = "READY\n";
                (void)::write(rfd, ok, sizeof(ok) - 1U);
                ::close(rfd);
            }
        }
        BridgeDiagLog("listening sock=%s active_backend=%u", cfg_.sock_path, active_backend_);
        if (!cfg_.quiet) {
            std::fprintf(stderr, "[sensor-bridge] listening on %s backend=%u sensors=%zu build=%s\n",
                         cfg_.sock_path, active_backend_, kSensorCount, kBridgeBuildTag);
        }
        return true;
    }

    int RunLoop() noexcept
    {
        std::vector<struct pollfd> pfds;
        pfds.reserve(2U + kMaxClients);

        while (!g_sig_stop.load(std::memory_order_acquire)) {
            TryRecoverSubHalIfNeeded();
            pfds.clear();
            pfds.push_back({wake_efd_, POLLIN, 0});
            pfds.push_back({listen_fd_, POLLIN, 0});

            bool pending_smooth = false;
            {
                std::lock_guard<std::mutex> lk(mu_);
                pending_smooth = als_aux_.smooth_pending ||
                                 (backtap_.tap_count >= 2U) ||
                                 backtap_.pending_cand.active ||
                                 (als_aux_.fallback_enabled &&
                                  als_aux_.primary_last_nonzero_mono_ns > 0LL &&
                                  als_aux_.primary_last_lux >= 0.01f);
                for (const auto &c : clients_) {
                    pfds.push_back({c.fd, POLLIN | POLLHUP | POLLERR, 0});
                }
            }

            int poll_ms = pending_smooth ? 40 : (subhal_reprobe_pending_ ? 50 : 200);
            int prc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), poll_ms);
            if (prc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (prc > 0) {
                if ((pfds[0].revents & POLLIN) != 0) {
                    uint64_t v = 0U;
                    (void)::read(wake_efd_, &v, sizeof(v));
                    if (g_sig_stop.load(std::memory_order_acquire)) {
                        break;
                    }
                }
                if ((pfds[1].revents & POLLIN) != 0) {
                    AcceptPending();
                }
                for (size_t i = 2U; i < pfds.size(); ++i) {
                    if (pfds[i].revents != 0) {
                        HandleClientIo(pfds[i].fd, pfds[i].revents);
                    }
                }
            }
            FlushPendingSmoothAls();
            FlushPendingBackTap();
            SyncBackTapAccelKeepalive();
            SyncDerivedOrientationDeps();
        }
        return 0;
    }

    void RequestStop() noexcept
    {
        g_sig_stop.store(true, std::memory_order_release);
        if (wake_efd_ >= 0) {
            uint64_t one = 1U;
            (void)::write(wake_efd_, &one, sizeof(one));
        }
    }

    void Shutdown() noexcept
    {
        RequestStop();
        if (sim_running_) {
            (void)::pthread_join(sim_tid_, nullptr);
            sim_running_ = false;
        }
        CloseBackTapUinput();
        TeardownSubHal();
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (auto &c : clients_) {
                if (c.fd >= 0) {
                    ::close(c.fd);
                    c.fd = -1;
                }
            }
            clients_.clear();
        }
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            (void)::unlink(cfg_.sock_path);
        }
        if (wake_efd_ >= 0) {
            ::close(wake_efd_);
            wake_efd_ = -1;
        }
    }

    /* Invoked asynchronously by SensorsHwSubHal / IHalProxyCallback::postEvents */
    void HandleSubHalEvents(const Libcxx1VectorSpan *events_vec) noexcept
    {
        if (events_vec == nullptr || events_vec->begin == nullptr || events_vec->end == nullptr) {
            return;
        }
        if (events_vec->end < events_vec->begin) {
            return;
        }
        const ptrdiff_t count = events_vec->end - events_vec->begin;
        if (count <= 0 || count > 1024) {
            return;
        }

        std::vector<struct dijun_sensor_event_wire> out_frames;
        out_frames.reserve(static_cast<size_t>(count));
        const int64_t fallback_ts = NowNs(CLOCK_BOOTTIME);
        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        int64_t latest_imu_ts = 0LL;

        {
            std::lock_guard<std::mutex> lk(mu_);
            for (ptrdiff_t i = 0; i < count; ++i) {
                const Event2_1Abi &hev = events_vec->begin[i];
                /* Filter Android SENSOR_TYPE_META_DATA (FLUSH_COMPLETE) before handle lookup */
                if (hev.sensorType == 0) {
                    continue;
                }
                const int64_t sample_ts = (hev.timestamp > 0LL) ? hev.timestamp : fallback_ts;

                RuntimeSensor *rt = FindSensorBySubHalHandleLocked(hev.sensorHandle);
                if (rt == nullptr) {
                    AlsAuxChannel *aux = FindAuxChannelByEventLocked(hev.sensorHandle, hev.sensorType);
                    if (aux != nullptr) {
                        float aux_lux = 0.0f;
                        std::memcpy(&aux_lux, hev.payload, sizeof(aux_lux));
                        if (IsFiniteFloat(aux_lux) && aux_lux >= 0.0f) {
                            aux->has_sample = true;
                            aux->last_lux = aux_lux;
                            aux->last_mono_ns = mono_now;
                            if (aux->android_type == kXrTypeLightStrm) {
                                NoteFrontCalibSampleLocked(aux_lux, mono_now, false);
                            }
                            if (aux->android_type == kXrTypeBackLight ||
                                aux->android_type == kXrTypeBackLightStrm) {
                                als_aux_.last_back_lux = aux_lux;
                                als_aux_.has_back_lux = true;
                            }
                            if (aux->android_type == kXrTypeLightBoled &&
                                !als_aux_.occl_latched &&
                                !als_aux_.prox_near &&
                                aux_lux >= kBoledBaselineMinLux &&
                                aux_lux <= kBoledBoostStartLux) {
                                if (als_aux_.boled_baseline_lux <= 0.0f) {
                                    als_aux_.boled_baseline_lux = aux_lux;
                                } else {
                                    als_aux_.boled_baseline_lux =
                                        als_aux_.boled_baseline_lux * 0.92f + aux_lux * 0.08f;
                                }
                            }
                            if (!aux->nonzero_logged && aux_lux >= 0.01f) {
                                aux->nonzero_logged = true;
                                BridgeDiagLog("aux-als-sample name=%s type=%d h=%d lux=%.4f",
                                              aux->label, hev.sensorType, hev.sensorHandle, aux_lux);
                            }
                            struct dijun_sensor_event_wire fused_w {};
                            if (MaybeBuildAuxFusedAlsLocked(hev.timestamp, fallback_ts, mono_now, &fused_w)) {
                                out_frames.push_back(fused_w);
                            }
                            struct dijun_sensor_event_wire color_w {};
                            if (MaybeBuildCompanionColorLocked(hev.timestamp, fallback_ts, mono_now, &color_w)) {
                                out_frames.push_back(color_w);
                            }
                        }
                        continue;
                    }
                    int32_t mapped_id = MapAndroidTypeToOhosId(hev.sensorType, nullptr, nullptr);
                    if (mapped_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                        RuntimeSensor *als_primary = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
                        if (als_primary != nullptr && als_primary->has_subhal &&
                            als_primary->subhal_handle >= 0 &&
                            hev.sensorHandle != als_primary->subhal_handle) {
                            /* SENS-BUG-04: Never let a secondary/rear TYPE_LIGHT handle overwrite primary front ALS(5) */
                            float sec_lux = 0.0f;
                            std::memcpy(&sec_lux, hev.payload, sizeof(sec_lux));
                            if (IsFiniteFloat(sec_lux) && sec_lux >= 0.0f) {
                                als_aux_.last_back_lux = sec_lux;
                                als_aux_.has_back_lux = true;
                            }
                            continue;
                        }
                    }
                    if (mapped_id > 0) {
                        rt = FindSensorLocked(mapped_id);
                    }
                }
                if (rt == nullptr) {
                    continue;
                }

                /* Update cached CCT Kelvin (and secondary front lux when Cct reports [lux, cct]) */
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_COLOR) {
                    float cct_vals[2] {};
                    std::memcpy(cct_vals, hev.payload, sizeof(cct_vals));
                    if (IsFiniteFloat(cct_vals[1]) && cct_vals[1] >= 1000.0f && cct_vals[1] <= 20000.0f) {
                        als_aux_.last_cct_kelvin = cct_vals[1];
                        als_aux_.persistent_front_cct = cct_vals[1];
                        if (IsFiniteFloat(cct_vals[0]) && cct_vals[0] >= 0.01f && cct_vals[0] <= 65535.0f) {
                            als_aux_.last_cct_lux = cct_vals[0];
                            als_aux_.last_cct_lux_mono_ns = mono_now;
                            als_aux_.last_cct_lux_valid = true;
                            if (als_aux_.fallback_enabled) {
                                struct dijun_sensor_event_wire cct_als_w {};
                                if (MaybeBuildAuxFusedAlsLocked(hev.timestamp, fallback_ts, mono_now, &cct_als_w)) {
                                    out_frames.push_back(cct_als_w);
                                }
                            }
                        }
                    } else if (IsFiniteFloat(cct_vals[0]) && cct_vals[0] >= 1000.0f && cct_vals[0] <= 20000.0f) {
                        als_aux_.last_cct_kelvin = cct_vals[0];
                        als_aux_.persistent_front_cct = cct_vals[0];
                    }
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
                    float pval = 5.0f;
                    std::memcpy(&pval, hev.payload, sizeof(pval));
                    if (IsFiniteFloat(pval) && pval >= 0.0f) {
                        const float near_thresh = (rt->meta.max_range > 1.0f && rt->meta.max_range <= 10.0f)
                                                      ? (rt->meta.max_range * 0.5f)
                                                      : 1.0f;
                        const bool is_near = (pval < near_thresh);
                        if (!als_aux_.prox_initialized || is_near != als_aux_.prox_near) {
                            als_aux_.prox_initialized = true;
                            als_aux_.prox_near = is_near;
                            als_aux_.prox_last_change_mono_ns = mono_now;
                            BridgeDiagLog("prox-transition near=%d raw=%.3f norm=%.1f",
                                          is_near ? 1 : 0, pval, is_near ? 0.0f : 5.0f);
                        }
                    }
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE) {
                    float gvec[3] {};
                    std::memcpy(gvec, hev.payload, sizeof(gvec));
                    if (IsFiniteFloat(gvec[0]) && IsFiniteFloat(gvec[1]) && IsFiniteFloat(gvec[2])) {
                        ProcessBackTapGyroLocked(gvec, sample_ts);
                        if (sample_ts > latest_imu_ts) {
                            latest_imu_ts = sample_ts;
                        }
                    }
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER) {
                    float avec[3] {};
                    std::memcpy(avec, hev.payload, sizeof(avec));
                    if (IsFiniteFloat(avec[0]) && IsFiniteFloat(avec[1]) && IsFiniteFloat(avec[2])) {
                        fusion_.last_acc[0] = avec[0];
                        fusion_.last_acc[1] = avec[1];
                        fusion_.last_acc[2] = avec[2];
                        fusion_.has_acc = true;
                        ProcessBackTapAccelLocked(avec, mono_now, sample_ts);
                        if (sample_ts > latest_imu_ts) {
                            latest_imu_ts = sample_ts;
                        }
                    }
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD) {
                    float mvec[3] {};
                    std::memcpy(mvec, hev.payload, sizeof(mvec));
                    if (IsFiniteFloat(mvec[0]) && IsFiniteFloat(mvec[1]) && IsFiniteFloat(mvec[2])) {
                        fusion_.last_mag[0] = mvec[0];
                        fusion_.last_mag[1] = mvec[1];
                        fusion_.last_mag[2] = mvec[2];
                        fusion_.has_mag = true;
                    }
                }

                /* Check if GEOMAGNETIC_ROTATION_VECTOR(277) is aliased to ROTATION_VECTOR(259) */
                RuntimeSensor *geomag_alias = nullptr;
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ROTATION_VECTOR) {
                    RuntimeSensor *gm = FindSensorLocked(DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR);
                    if (gm != nullptr && gm->alias_uses_rotv && gm->enabled) {
                        geomag_alias = gm;
                    }
                }

                RuntimeSensor *derived_ori = FindSensorLocked(DIJUN_OHOS_SENSOR_ORIENTATION);
                const bool ori_wants_derived =
                    (derived_ori != nullptr && derived_ori->enabled && !derived_ori->has_subhal);
                const bool needed_for_derived_ori =
                    ori_wants_derived &&
                    (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ROTATION_VECTOR ||
                     rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER ||
                     rt->meta.sensor_id == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD);

                if (!rt->enabled && geomag_alias == nullptr && !needed_for_derived_ori) {
                    continue;
                }

                struct dijun_sensor_event_wire w {};
                if (!PackSubHalEventLocked(rt, hev, fallback_ts, mono_now, &w)) {
                    continue;
                }

                if (rt->enabled) {
                    /* When internal 200Hz Accel / 100Hz Gyro keepalive runs faster than an OHOS
                     * client's requested batch rate, decimate client frames to honor rt->sampling_ns. */
                    bool forward_client = true;
                    if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER &&
                        (backtap_.internal_accel_active || fusion_.internal_acc_active) &&
                        rt->sampling_ns > (kBackTapAccelDelayNs * 2LL) &&
                        rt->last_client_emit_mono_ns > 0LL) {
                        const int64_t min_gap = (rt->sampling_ns * 85LL) / 100LL;
                        if ((mono_now - rt->last_client_emit_mono_ns) < min_gap) {
                            forward_client = false;
                        }
                    } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE &&
                               backtap_.internal_gyro_active &&
                               rt->sampling_ns > (kBackTapGyroDelayNs * 2LL) &&
                               rt->last_client_emit_mono_ns > 0LL) {
                        const int64_t min_gap = (rt->sampling_ns * 85LL) / 100LL;
                        if ((mono_now - rt->last_client_emit_mono_ns) < min_gap) {
                            forward_client = false;
                        }
                    }
                    if (forward_client) {
                        rt->last_client_emit_mono_ns = mono_now;
                        LogSubHalSampleLocked(rt, w);
                        out_frames.push_back(w);
                    }
                    if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                        struct dijun_sensor_event_wire color_w {};
                        if (MaybeBuildCompanionColorLocked(hev.timestamp, fallback_ts, mono_now, &color_w)) {
                            out_frames.push_back(color_w);
                        }
                    }
                }
                if (geomag_alias != nullptr) {
                    struct dijun_sensor_event_wire gw = w;
                    gw.sensor_id = DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR;
                    gw.option = fusion_.has_mag_accuracy ? fusion_.last_mag_accuracy : w.option;
                    gw.mode = geomag_alias->mode;
                    LogSubHalSampleLocked(geomag_alias, gw);
                    out_frames.push_back(gw);
                }
                if (needed_for_derived_ori) {
                    struct dijun_sensor_event_wire ori_w {};
                    if (MaybeBuildDerivedOrientationLocked(derived_ori, rt->meta.sensor_id, sample_ts, mono_now, &ori_w)) {
                        LogSubHalSampleLocked(derived_ori, ori_w);
                        out_frames.push_back(ori_w);
                    }
                }
            }
        }

        for (const auto &ev : out_frames) {
            BroadcastEvent(ev);
        }
        FlushPendingBackTapAt(latest_imu_ts > 0LL ? latest_imu_ts : fallback_ts);
    }

    static bool IsAuxAlsFallbackEnabledEnv() noexcept
    {
        const char *fb = ::getenv("DIJUN_ALS_FALLBACK_STRM");
        if (fb != nullptr && fb[0] == '0' && fb[1] == '\0') {
            return false;
        }
        return true;
    }

    AlsAuxChannel *FindAuxChannelByTypeLocked(int32_t android_type) noexcept
    {
        for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
            if (als_aux_.channels[i].android_type == android_type) {
                return &als_aux_.channels[i];
            }
        }
        return nullptr;
    }

    AlsAuxChannel *FindAuxChannelByEventLocked(int32_t sensor_handle, int32_t sensor_type) noexcept
    {
        for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
            const AlsAuxChannel &ch = als_aux_.channels[i];
            if ((ch.handle >= 0 && ch.handle == sensor_handle) || ch.android_type == sensor_type) {
                return &als_aux_.channels[i];
            }
        }
        return nullptr;
    }

    static float AbsDiff(float a, float b) noexcept
    {
        return (a >= b) ? (a - b) : (b - a);
    }

    static int64_t ClampAuxBatchNs(const AlsAuxChannel &ch, int64_t req_ns) noexcept
    {
        int64_t eff = (req_ns >= kAlsAuxMinEmitNs) ? req_ns : kAlsAuxMinEmitNs;
        if (ch.min_delay_ns > eff) {
            eff = ch.min_delay_ns;
        }
        if (ch.max_delay_ns > 0LL && ch.max_delay_ns >= ch.min_delay_ns && eff > ch.max_delay_ns) {
            eff = ch.max_delay_ns;
        }
        return eff;
    }

    float ReadFreshRawBackLuxLocked(int64_t mono_now) const noexcept
    {
        auto is_back_fresh = [mono_now](const AlsAuxChannel &ch) noexcept -> bool {
            return ch.has_sample && ch.activated &&
                   (mono_now - ch.last_mono_ns) >= 0LL &&
                   (mono_now - ch.last_mono_ns) <= kDualAlsBackMaxHoldNs;
        };
        const AlsAuxChannel &ch_bks = als_aux_.channels[kAuxSlotBackLightStrm];
        const AlsAuxChannel &ch_bk = als_aux_.channels[kAuxSlotBackLight];
        float raw_back = 0.0f;
        if (is_back_fresh(ch_bks) && ch_bks.last_lux > raw_back) {
            raw_back = ch_bks.last_lux;
        }
        if (is_back_fresh(ch_bk) && ch_bk.last_lux > raw_back) {
            raw_back = ch_bk.last_lux;
        }
        return raw_back;
    }

    static int64_t ResolveEnvMsClamped(const char *env_name, int64_t def_ms, int64_t min_ms, int64_t max_ms) noexcept
    {
        const char *env = ::getenv(env_name);
        if (env != nullptr && env[0] != '\0') {
            char *end = nullptr;
            long long v = ::strtoll(env, &end, 10);
            if (end != env && v >= min_ms && v <= max_ms) {
                return static_cast<int64_t>(v) * 1000000LL;
            }
        }
        return def_ms * 1000000LL;
    }

    static int64_t ResolveAlsFrontStallNs() noexcept
    {
        return ResolveEnvMsClamped("DIJUN_ALS_FRONT_STALL_MS", kAlsFrontStallHandoverNs / 1000000LL, 20LL, 30000LL);
    }

    static int64_t ResolveTorchCooldownNs() noexcept
    {
        return ResolveEnvMsClamped("DIJUN_ALS_TORCH_COOLDOWN_MS", kTorchCooldownNs / 1000000LL, 50LL, 30000LL);
    }

    static int64_t ResolveBacklightCacheTtlNs() noexcept
    {
        return ResolveEnvMsClamped("DIJUN_BACKLIGHT_CACHE_MS", kBacklightCacheTtlNs / 1000000LL, 0LL, 5000LL);
    }

    static int64_t ResolveTorchPollTtlNs() noexcept
    {
        return ResolveEnvMsClamped("DIJUN_ALS_TORCH_POLL_MS", kTorchPollTtlNs / 1000000LL, 0LL, 5000LL);
    }

    /* Update continuous-zero sliding-window tracker for calibrated front ALS (h=20 & h=88).
     * Never permanently latches; a single glitch spike followed by 2.0s of 0.0 hands back over. */
    void NoteFrontCalibSampleLocked(float raw_lux, int64_t mono_now, bool is_primary) noexcept
    {
        if (raw_lux >= 0.01f) {
            als_aux_.front_calib_last_nonzero_mono_ns = mono_now;
            als_aux_.front_calib_zero_since_mono_ns = 0LL;
            als_aux_.front_handover_logged = false;
            return;
        }
        /* Check if the sibling calibrated front channel is freshly non-zero */
        bool sibling_alive = false;
        if (is_primary) {
            const AlsAuxChannel &ch_strm = als_aux_.channels[kAuxSlotLightStrm];
            sibling_alive = ch_strm.has_sample && ch_strm.last_lux >= 0.01f &&
                            (mono_now - ch_strm.last_mono_ns) >= 0LL &&
                            (mono_now - ch_strm.last_mono_ns) <= kAlsPrimaryFreshNs;
        } else {
            sibling_alive = als_aux_.primary_has_sample && als_aux_.primary_last_lux >= 0.01f &&
                            (mono_now - als_aux_.primary_last_mono_ns) >= 0LL &&
                            (mono_now - als_aux_.primary_last_mono_ns) <= kAlsPrimaryFreshNs;
        }
        if (!sibling_alive && als_aux_.front_calib_zero_since_mono_ns <= 0LL) {
            als_aux_.front_calib_zero_since_mono_ns = mono_now;
        }
    }

    bool IsFrontCalibHandoverReadyLocked(int64_t mono_now) noexcept
    {
        if (als_aux_.front_calib_last_nonzero_mono_ns <= 0LL) {
            return true; /* Never observed real calibrated front > 0 yet -> immediate handover */
        }
        const int64_t stall_ns = ResolveAlsFrontStallNs();
        if (als_aux_.front_calib_zero_since_mono_ns > 0LL) {
            return (mono_now - als_aux_.front_calib_zero_since_mono_ns) >= stall_ns;
        }
        return (mono_now - als_aux_.front_calib_last_nonzero_mono_ns) >= stall_ns;
    }

    static bool ReadSysfsUint64(const char *path, uint64_t *out_val) noexcept
    {
        if (path == nullptr || path[0] == '\0' || out_val == nullptr) {
            return false;
        }
        int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return false;
        }
        char buf[64] {};
        ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
        ::close(fd);
        if (n <= 0) {
            return false;
        }
        buf[n] = '\0';
        const char *p = buf;
        while (*p != '\0' && !std::isdigit(static_cast<unsigned char>(*p))) {
            ++p;
        }
        if (*p == '\0') {
            return false;
        }
        char *end = nullptr;
        unsigned long long v = ::strtoull(p, &end, 10);
        if (end == p) {
            return false;
        }
        *out_val = static_cast<uint64_t>(v);
        return true;
    }

    float ReadPanelBacklightNormLocked(int64_t mono_now, bool *out_valid) noexcept
    {
        const int64_t ttl_ns = ResolveBacklightCacheTtlNs();
        if (ttl_ns > 0LL && als_aux_.backlight_cache_mono_ns > 0LL &&
            (mono_now - als_aux_.backlight_cache_mono_ns) >= 0LL &&
            (mono_now - als_aux_.backlight_cache_mono_ns) < ttl_ns) {
            if (out_valid != nullptr) {
                *out_valid = als_aux_.backlight_cache_valid;
            }
            return als_aux_.backlight_cache_norm;
        }
        als_aux_.backlight_cache_mono_ns = mono_now;

        const char *bpath = ::getenv("DIJUN_BACKLIGHT_PATH");
        if (bpath == nullptr || bpath[0] == '\0') {
            bpath = kDefaultBacklightPath;
        }
        const char *mpath = ::getenv("DIJUN_BACKLIGHT_MAX_PATH");
        if (mpath == nullptr || mpath[0] == '\0') {
            mpath = kDefaultBacklightMaxPath;
        }
        uint64_t max_v = 0ULL;
        if (ReadSysfsUint64(mpath, &max_v) && max_v >= 100ULL && max_v <= 655350ULL) {
            als_aux_.backlight_max_cached = static_cast<float>(max_v);
        }
        uint64_t bri_v = 0ULL;
        if (!ReadSysfsUint64(bpath, &bri_v)) {
            /* Conservative high-brightness fallback (25200 floor) if sysfs node is absent */
            als_aux_.backlight_cache_valid = false;
            als_aux_.backlight_cache_norm = 1.0f;
            if (out_valid != nullptr) {
                *out_valid = false;
            }
            return 1.0f;
        }
        float norm = static_cast<float>(bri_v) /
                     ((als_aux_.backlight_max_cached > 1.0f) ? als_aux_.backlight_max_cached : kDefaultBacklightMax);
        if (norm < 0.0f) {
            norm = 0.0f;
        } else if (norm > 1.0f) {
            norm = 1.0f;
        }
        als_aux_.backlight_cache_valid = true;
        als_aux_.backlight_cache_norm = norm;
        if (out_valid != nullptr) {
            *out_valid = true;
        }
        return norm;
    }

    /* Piece-wise calibrated OLED self-leakage floor for under-display TCS3720 LightBoled (h=200):
     *   bri_norm = 0.00          ->   220 (dark offset)
     *   bri_norm = 0.0375 (614)  ->   426 (live indoor LightBoled 526..964 yields positive net 100..538!)
     *   bri_norm = 0.12  (1966)  ->   880
     *   bri_norm = 0.45  (7372)  -> 12500
     *   bri_norm = 1.00 (16383)  -> 25200 (100% immune to full-brightness OLED leakage 15.8k..24.7k) */
    static float ComputeBoledOledFloor(float bri_norm) noexcept
    {
        if (!IsFiniteFloat(bri_norm) || bri_norm >= 1.0f) {
            return kBoledBoostStartLux;
        }
        if (bri_norm <= 0.0f) {
            return 220.0f;
        }
        if (bri_norm <= 0.12f) {
            return 220.0f + (bri_norm / 0.12f) * (880.0f - 220.0f);
        }
        if (bri_norm <= 0.45f) {
            return 880.0f + ((bri_norm - 0.12f) / 0.33f) * (12500.0f - 880.0f);
        }
        return 12500.0f + ((bri_norm - 0.45f) / 0.55f) * (kBoledBoostStartLux - 12500.0f);
    }

    /* C1-smooth strictly monotonic OLED-subtracted ambient lux curve replacing blunt 25200 cutoff:
     *   - Low-illuminance linear segment (net 0..2000): net * 0.085 -> 0..170 lux
     *     (e.g. indoor bri=614, LightBoled 526..964 -> 8.5..45.7 lux monotonically!)
     *   - Smooth C1 cubic transition (net 2000..6000): slope increases 0.085 -> 1.65 (170..2596.7 lux)
     *   - High-illuminance segment (net > 6000): 2596.7 + (net - 6000) * 1.65 (soft-knee < 36,000) */
    static float ComputeOledCompensatedBoledLux(float boled_raw, float bri_norm) noexcept
    {
        const float floor_raw = ComputeBoledOledFloor(bri_norm);
        if (!IsFiniteFloat(boled_raw) || boled_raw <= floor_raw) {
            return 0.0f;
        }
        const float net = boled_raw - floor_raw;
        if (net <= kBoledMidNetStart) {
            return net * kBoledLowLuxSlope;
        }
        const float base_mid = kBoledMidNetStart * kBoledLowLuxSlope; /* 170.0 lux */
        const float span = kBoledMidNetEnd - kBoledMidNetStart;      /* 4000.0 */
        const float dslope = kBoledBoostGain - kBoledLowLuxSlope;    /* 1.565 */
        if (net <= kBoledMidNetEnd) {
            const float u = (net - kBoledMidNetStart) / span;
            return base_mid + span * (kBoledLowLuxSlope * u + (dslope / 3.0f) * u * u * u);
        }
        const float base_hi = base_mid + span * (kBoledLowLuxSlope + dslope / 3.0f); /* 2596.67 lux */
        return base_hi + (net - kBoledMidNetEnd) * kBoledBoostGain;
    }

    static bool ParseTorchEnText(const char *s) noexcept
    {
        if (s == nullptr) {
            return false;
        }
        int nums[8] {};
        int cnt = 0;
        const char *p = s;
        while (*p != '\0' && cnt < 8) {
            while (*p != '\0' && !std::isdigit(static_cast<unsigned char>(*p)) && *p != '-') {
                ++p;
            }
            if (*p == '\0') {
                break;
            }
            char *end = nullptr;
            long v = ::strtol(p, &end, 10);
            if (end == p) {
                break;
            }
            nums[cnt++] = static_cast<int>(v);
            p = end;
        }
        if (cnt == 1) {
            return nums[0] > 0;
        }
        if (cnt >= 2) {
            /* Format "1 1 2 1" (LED1=1, LED2=1) vs "1 0 2 0" (both OFF) */
            for (int i = 1; i < cnt; i += 2) {
                if (nums[i] > 0) {
                    return true;
                }
            }
            return false;
        }
        return (std::strstr(s, "on") != nullptr || std::strstr(s, "ON") != nullptr ||
                std::strstr(s, "true") != nullptr);
    }

    static bool ParseTorchPowerText(const char *s) noexcept
    {
        if (s == nullptr) {
            return false;
        }
        const char *p = s;
        while (*p != '\0' && !std::isdigit(static_cast<unsigned char>(*p)) && *p != '-') {
            ++p;
        }
        if (*p != '\0') {
            return ::strtol(p, nullptr, 10) > 0;
        }
        return (std::strstr(s, "on") != nullptr || std::strstr(s, "ON") != nullptr);
    }

    static bool TryReadSmallText(const char *path, char *buf, size_t cap, int *out_errno) noexcept
    {
        if (out_errno != nullptr) {
            *out_errno = 0;
        }
        int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            if (out_errno != nullptr) {
                *out_errno = errno;
            }
            return false;
        }
        ssize_t n = ::read(fd, buf, cap - 1U);
        int rerr = (n < 0) ? errno : 0;
        ::close(fd);
        if (n <= 0) {
            if (out_errno != nullptr) {
                *out_errno = rerr;
            }
            return false;
        }
        buf[n] = '\0';
        return true;
    }

    /* Inspect /data/vendor/torch_diag.log (or DIJUN_TORCH_DIAG_LOG) tail ONLY when stat() changes.
     * Essential on stock XRING kernel where xrisp_flash sysfs nodes are write-only (show == NULL). */
    void PollTorchDiagLogLocked(int64_t mono_now) noexcept
    {
        const char *lpath = ::getenv("DIJUN_TORCH_DIAG_LOG");
        if (lpath == nullptr || lpath[0] == '\0') {
            lpath = kDefaultTorchDiagLogPath;
        }
        struct stat st {};
        if (::stat(lpath, &st) != 0 || st.st_size <= 0) {
            als_aux_.torch_diag_active = false;
            als_aux_.torch_diag_last_size = -1;
            return;
        }
        if (st.st_size == als_aux_.torch_diag_last_size && st.st_mtime == als_aux_.torch_diag_last_mtime) {
            /* Guard against watchdog expiration (> 6 min old ON entry with no OFF) */
            if (als_aux_.torch_diag_active && als_aux_.torch_last_active_mono_ns > 0LL &&
                (mono_now - als_aux_.torch_last_active_mono_ns) > 360000000000LL) {
                als_aux_.torch_diag_active = false;
            }
            return;
        }
        als_aux_.torch_diag_last_size = st.st_size;
        als_aux_.torch_diag_last_mtime = st.st_mtime;

        int fd = ::open(lpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return;
        }
        off_t start_off = (st.st_size > 2048) ? (st.st_size - 2048) : 0;
        if (start_off > 0) {
            (void)::lseek(fd, start_off, SEEK_SET);
        }
        char buf[2049] {};
        ssize_t n = ::read(fd, buf, 2048U);
        ::close(fd);
        if (n <= 0) {
            return;
        }
        buf[n] = '\0';

        const uint64_t mono_now_ms = (mono_now > 0LL) ? static_cast<uint64_t>(mono_now / 1000000LL) : 0ULL;
        bool active = false;
        int64_t latest_off_ns = als_aux_.torch_diag_off_mono_ns;
        char *p = buf;
        if (start_off > 0) {
            char *nl = std::strchr(p, '\n');
            if (nl != nullptr) {
                p = nl + 1;
            }
        }
        while (*p != '\0') {
            char *eol = std::strchr(p, '\n');
            if (eol != nullptr) {
                *eol++ = '\0';
            }
            if (*p == '[') {
                char *endp = nullptr;
                unsigned long long ts_ms = ::strtoull(p + 1, &endp, 10);
                if (endp != (p + 1) && ts_ms <= mono_now_ms + 5000ULL) {
                    const uint64_t age_ms = (mono_now_ms >= ts_ms) ? (mono_now_ms - ts_ms) : 0ULL;
                    if (std::strstr(p, "torch ON") != nullptr ||
                        std::strstr(p, "[incam_flash] ON") != nullptr) {
                        active = (age_ms <= 360000ULL);
                    } else if (std::strstr(p, "torch OFF") != nullptr ||
                               std::strstr(p, "[incam_flash] OFF") != nullptr) {
                        active = false;
                        const int64_t off_ns = static_cast<int64_t>(ts_ms) * 1000000LL;
                        if (off_ns > latest_off_ns) {
                            latest_off_ns = off_ns;
                        }
                    } else if (std::strstr(p, "init ok") != nullptr) {
                        active = false;
                    }
                }
            }
            if (eol == nullptr) {
                break;
            }
            p = eol;
        }
        als_aux_.torch_diag_active = active;
        als_aux_.torch_diag_off_mono_ns = latest_off_ns;
    }

    /* Unified Torch / xrisp_flash mutual-exclusion & post-off cooldown check:
     *   Layer 1: Readable xrisp_flash sysfs (xrisp_flash_torch_en / xrisp_flash_power, env DIJUN_TORCH_SYSFS_DIR)
     *   Layer 2: Explicit torch state file (DIJUN_TORCH_STATE_PATH / /data/vendor/torch_state)
     *   Layer 3: Live /data/vendor/torch_diag.log tail (handles write-only stock xrisp_flash sysfs!) */
    bool IsTorchSuppressedLocked(int64_t mono_now, bool *out_active = nullptr, bool *out_cooling = nullptr) noexcept
    {
        const int64_t poll_ttl = ResolveTorchPollTtlNs();
        const int64_t cool_ns = ResolveTorchCooldownNs();
        if (poll_ttl <= 0LL || als_aux_.torch_poll_mono_ns <= 0LL ||
            (mono_now - als_aux_.torch_poll_mono_ns) < 0LL ||
            (mono_now - als_aux_.torch_poll_mono_ns) >= poll_ttl) {
            als_aux_.torch_poll_mono_ns = mono_now;

            bool sysfs_active = false;
            bool state_active = false;
            const char *active_src = "none";

            /* Layer 1: Sysfs xrisp_flash_torch_en / xrisp_flash_power (when readable) */
            const bool env_sysfs_set = (::getenv("DIJUN_TORCH_SYSFS_DIR") != nullptr);
            if (!als_aux_.torch_sysfs_wo_detected || env_sysfs_set ||
                (mono_now - als_aux_.torch_sysfs_reprobe_mono_ns) >= 10000000000LL) {
                als_aux_.torch_sysfs_reprobe_mono_ns = mono_now;
                const char *sdir = ::getenv("DIJUN_TORCH_SYSFS_DIR");
                if (sdir == nullptr || sdir[0] == '\0') {
                    sdir = (::access(kDefaultTorchSysfsDir, F_OK) == 0) ? kDefaultTorchSysfsDir : kFallbackTorchSysfsDir;
                }
                char p_en[256] {};
                char p_pw[256] {};
                std::snprintf(p_en, sizeof(p_en), "%s/xrisp_flash_torch_en", sdir);
                std::snprintf(p_pw, sizeof(p_pw), "%s/xrisp_flash_power", sdir);
                char tbuf[128] {};
                int err_en = 0;
                int err_pw = 0;
                bool rd_en = TryReadSmallText(p_en, tbuf, sizeof(tbuf), &err_en);
                if (rd_en) {
                    als_aux_.torch_sysfs_wo_detected = false;
                    if (ParseTorchEnText(tbuf)) {
                        sysfs_active = true;
                        active_src = "sysfs_torch_en";
                    }
                }
                if (!sysfs_active) {
                    bool rd_pw = TryReadSmallText(p_pw, tbuf, sizeof(tbuf), &err_pw);
                    if (rd_pw) {
                        als_aux_.torch_sysfs_wo_detected = false;
                        if (ParseTorchPowerText(tbuf)) {
                            sysfs_active = true;
                            active_src = "sysfs_power";
                        }
                    } else if (!rd_en && (err_en == EIO || err_en == EACCES) &&
                               (err_pw == EIO || err_pw == EACCES)) {
                        als_aux_.torch_sysfs_wo_detected = true;
                    }
                }
            }

            /* Layer 2: Explicit torch state file (if present) */
            const char *st_path = ::getenv("DIJUN_TORCH_STATE_PATH");
            if (st_path == nullptr || st_path[0] == '\0') {
                st_path = kDefaultTorchStatePath;
            }
            char sbuf[64] {};
            if (TryReadSmallText(st_path, sbuf, sizeof(sbuf), nullptr)) {
                if (ParseTorchPowerText(sbuf)) {
                    state_active = true;
                    active_src = "state_file";
                }
            }

            /* Layer 3: Live torch_diag.log tail (works on write-only stock kernel) */
            PollTorchDiagLogLocked(mono_now);
            if (!sysfs_active && !state_active && als_aux_.torch_diag_active) {
                active_src = "torch_diag";
            }

            const bool prev_active = als_aux_.torch_active;
            const bool now_active = sysfs_active || state_active || als_aux_.torch_diag_active;
            if (now_active) {
                if (!prev_active) {
                    const float pre = als_aux_.has_emitted
                                          ? als_aux_.last_emitted_lux
                                          : (als_aux_.persistent_front_valid ? als_aux_.persistent_front_lux
                                                                             : kAlsDefaultColdStartLux);
                    als_aux_.torch_pre_lux = (pre >= 0.0f && pre <= 5000.0f) ? pre : kAlsDefaultColdStartLux;
                }
                als_aux_.torch_last_active_mono_ns = mono_now;
            }
            als_aux_.torch_active = now_active;

            bool cooling = false;
            if (!now_active) {
                if (als_aux_.torch_last_active_mono_ns > 0LL &&
                    (mono_now - als_aux_.torch_last_active_mono_ns) >= 0LL &&
                    (mono_now - als_aux_.torch_last_active_mono_ns) < cool_ns) {
                    cooling = true;
                } else if (als_aux_.torch_diag_off_mono_ns > 0LL &&
                           (mono_now - als_aux_.torch_diag_off_mono_ns) >= 0LL &&
                           (mono_now - als_aux_.torch_diag_off_mono_ns) < cool_ns) {
                    cooling = true;
                }
            }
            als_aux_.torch_cooling = cooling;

            if (now_active != als_aux_.torch_logged_active || cooling != als_aux_.torch_logged_cooling) {
                als_aux_.torch_logged_active = now_active;
                als_aux_.torch_logged_cooling = cooling;
                BridgeDiagLog("als-torch-suppress active=%d cool=%d pre_lux=%.2f src=%s",
                              now_active ? 1 : 0, cooling ? 1 : 0, als_aux_.torch_pre_lux, active_src);
            }
        }
        if (out_active != nullptr) {
            *out_active = als_aux_.torch_active;
        }
        if (out_cooling != nullptr) {
            *out_cooling = als_aux_.torch_cooling;
        }
        return als_aux_.torch_active || als_aux_.torch_cooling;
    }

    float ApplyUserBrightnessOffsetLocked(int64_t mono_now, float base_lux) noexcept
    {
        if (base_lux <= 0.0f) {
            return 0.0f;
        }
        if (als_aux_.user_offset_poll_mono_ns <= 0LL ||
            (mono_now - als_aux_.user_offset_poll_mono_ns) >= 500000000LL) {
            als_aux_.user_offset_poll_mono_ns = mono_now;
            const char *upath = ::getenv("DIJUN_BRIGHTNESS_OFFSET_CONF");
            if (upath == nullptr || upath[0] == '\0') {
                upath = kDefaultBriUserOffsetPath;
            }
            struct stat st {};
            if (::stat(upath, &st) != 0 || st.st_size <= 0) {
                als_aux_.user_offset_scale = 1.0f;
                als_aux_.user_offset_bias_lux = 0.0f;
                als_aux_.user_offset_size = -1;
            } else if (st.st_mtime != als_aux_.user_offset_mtime || st.st_size != als_aux_.user_offset_size) {
                als_aux_.user_offset_mtime = st.st_mtime;
                als_aux_.user_offset_size = st.st_size;
                char obuf[256] {};
                if (TryReadSmallText(upath, obuf, sizeof(obuf), nullptr)) {
                    float scale = 1.0f;
                    float bias = 0.0f;
                    const char *ps = std::strstr(obuf, "offset_scale_permil=");
                    if (ps != nullptr) {
                        long pm = ::strtol(ps + 20, nullptr, 10);
                        if (pm >= 500L && pm <= 2000L) {
                            scale = static_cast<float>(pm) / 1000.0f;
                        }
                    }
                    const char *pb = std::strstr(obuf, "offset_lux_bias=");
                    if (pb != nullptr) {
                        float bv = ::strtof(pb + 16, nullptr);
                        if (IsFiniteFloat(bv) && bv >= -50.0f && bv <= 200.0f) {
                            bias = bv;
                        }
                    }
                    als_aux_.user_offset_scale = scale;
                    als_aux_.user_offset_bias_lux = bias;
                }
            }
        }
        float adj = base_lux * als_aux_.user_offset_scale + als_aux_.user_offset_bias_lux;
        return (adj > 0.01f) ? adj : 0.01f;
    }

    bool PickFusedAuxLuxLocked(int64_t mono_now, float *out_lux, const AlsAuxChannel **out_src,
                               bool *out_boost = nullptr, bool *out_occl = nullptr,
                               bool *out_dual = nullptr) noexcept
    {
        if (out_boost != nullptr) {
            *out_boost = false;
        }
        if (out_occl != nullptr) {
            *out_occl = false;
        }
        if (out_dual != nullptr) {
            *out_dual = false;
        }

        auto is_fresh = [mono_now](const AlsAuxChannel &ch) noexcept -> bool {
            return ch.has_sample && (mono_now - ch.last_mono_ns) >= 0LL &&
                   (mono_now - ch.last_mono_ns) <= kAlsAuxFreshNs;
        };

        const AlsAuxChannel &ch_strm = als_aux_.channels[kAuxSlotLightStrm];
        const AlsAuxChannel &ch_boled = als_aux_.channels[kAuxSlotLightBoled];
        const AlsAuxChannel &ch_back = als_aux_.channels[kAuxSlotBackLight];

        /* 1. Front under-display TCS3720 is ALWAYS the primary source. */
        const bool primary_fresh =
            als_aux_.primary_has_sample &&
            als_aux_.primary_last_mono_ns > 0LL &&
            (mono_now - als_aux_.primary_last_mono_ns) >= 0LL &&
            (mono_now - als_aux_.primary_last_mono_ns) <= kAlsPrimaryFreshNs;
        const bool strm_fresh = is_fresh(ch_strm);
        const bool cct_lux_fresh =
            als_aux_.last_cct_lux_valid &&
            als_aux_.last_cct_lux >= 0.01f &&
            als_aux_.last_cct_lux_mono_ns > 0LL &&
            (mono_now - als_aux_.last_cct_lux_mono_ns) >= 0LL &&
            (mono_now - als_aux_.last_cct_lux_mono_ns) <= kAlsAuxFreshNs;

        bool have_front = false;
        float front_raw_lux = 0.0f;
        const AlsAuxChannel *base_src = &ch_strm;

        if (primary_fresh && strm_fresh) {
            have_front = true;
            if (als_aux_.primary_last_lux >= 0.01f) {
                front_raw_lux = als_aux_.primary_last_lux;
            } else if (ch_strm.last_lux >= 0.01f) {
                front_raw_lux = ch_strm.last_lux;
            } else {
                front_raw_lux = 0.0f;
            }
            base_src = &ch_strm;
        } else if (primary_fresh) {
            have_front = true;
            front_raw_lux = als_aux_.primary_last_lux;
            base_src = &ch_strm;
        } else if (strm_fresh) {
            have_front = true;
            front_raw_lux = ch_strm.last_lux;
            base_src = &ch_strm;
        } else if (als_aux_.persistent_front_valid) {
            have_front = true;
            front_raw_lux = als_aux_.persistent_front_lux;
            base_src = &ch_strm;
        }

        const bool boled_fresh = is_fresh(ch_boled);
        const float boled_raw = boled_fresh ? ch_boled.last_lux : 0.0f;
        bool has_valid_bri = false;
        const float bri_norm = ReadPanelBacklightNormLocked(mono_now, &has_valid_bri);
        const float boled_cal_lux = (boled_fresh && !als_aux_.prox_near)
                                        ? ComputeOledCompensatedBoledLux(boled_raw, bri_norm)
                                        : 0.0f;

        /* Torch mutual exclusion: while rear flash/torch is ON or in 2.5s post-off cooldown,
         * hard-suppress rear BackLight AND clamp torch-reflected LightBoled spikes to pre-torch lux! */
        const bool torch_suppressed = IsTorchSuppressedLocked(mono_now);
        const float raw_back_lux = torch_suppressed ? 0.0f : ReadFreshRawBackLuxLocked(mono_now);
        const float safe_boled_lux =
            (torch_suppressed && boled_cal_lux > als_aux_.torch_pre_lux)
                ? als_aux_.torch_pre_lux
                : boled_cal_lux;
        const bool front_handover_ready = IsFrontCalibHandoverReadyLocked(mono_now);

        if (!have_front) {
            if (boled_fresh && !als_aux_.prox_near && safe_boled_lux >= 0.05f) {
                float out_v = safe_boled_lux;
                if (!torch_suppressed && front_handover_ready && raw_back_lux >= 0.5f && out_v < 300.0f) {
                    out_v = 0.60f * out_v + 0.40f * raw_back_lux;
                }
                *out_lux = CompressHighLux(out_v);
                if (out_boost != nullptr) {
                    *out_boost = (boled_raw > kBoledBoostStartLux && !torch_suppressed);
                }
                *out_src = &ch_boled;
                return true;
            }
            if (cct_lux_fresh && !als_aux_.prox_near) {
                *out_lux = CompressHighLux(CalibrateFrontUnderDisplayLux(als_aux_.last_cct_lux));
                *out_src = &ch_strm;
                return true;
            }
            if (front_handover_ready && !torch_suppressed && !als_aux_.prox_near && raw_back_lux >= 0.5f) {
                *out_lux = CompressHighLux(raw_back_lux);
                if (out_dual != nullptr) {
                    *out_dual = true;
                }
                *out_src = &ch_back;
                return true;
            }
            if (!boled_fresh) {
                return false;
            }
            *out_lux = 0.0f;
            *out_src = &ch_boled;
            return true;
        }

        /* 2. Apply C1-monotonic under-display TCS3720 transmittance compensation */
        float front_cal = (primary_fresh || strm_fresh)
                              ? CalibrateFrontUnderDisplayLux(front_raw_lux)
                              : front_raw_lux;

        /* 3. Post-Wave 4.8 Topic 10 C1-continuous full-span LightBoled + 360 Dual-ALS fusion:
         *    - Eliminates the [0.01, 1200) lux LightBoled deadzone: whenever calibrated front is alive
         *      (>= 0.01 lux) and OLED-compensated LightBoled (safe_boled_lux) reads higher ambient light,
         *      C1-smoothly blend safe_boled_lux across indoor -> outdoor [0..70,000] lux!
         *    - Preserves 2.0s zero-stall debounce after transient front glitches when boled <= OLED floor. */
        const bool front_stalled_zero = (front_cal < 0.01f);
        const bool direct_boled_outdoor =
            front_stalled_zero && !als_aux_.prox_near && boled_fresh &&
            (boled_raw > kBoledBoostStartLux) && (safe_boled_lux >= 0.05f);
        const bool boled_indoor_linear =
            front_stalled_zero && front_handover_ready && !als_aux_.prox_near &&
            boled_fresh && has_valid_bri && (safe_boled_lux >= 0.05f);
        const bool boled_continuous_assist =
            !front_stalled_zero && !als_aux_.prox_near && !torch_suppressed &&
            boled_fresh && has_valid_bri && (safe_boled_lux > front_cal);
        const float w_boost = (boled_fresh && !als_aux_.prox_near && !torch_suppressed)
                                  ? SmoothStep(kBoledBoostStartLux, kBoledBoostFullLux, boled_raw)
                                  : 0.0f;
        float boost_lux = 0.0f;
        if (direct_boled_outdoor) {
            boost_lux = safe_boled_lux;
        } else if (boled_continuous_assist) {
            const float w_cont = SmoothStep(0.5f, 8.0f, safe_boled_lux);
            const float blend = 0.65f + 0.35f * w_boost;
            boost_lux = w_cont * blend * (safe_boled_lux - front_cal);
        } else if (w_boost > 0.0f && (front_cal >= kBoledBoostCalibGateLux) && boled_raw > kBoledBoostStartLux) {
            boost_lux = w_boost * (boled_raw - kBoledBoostStartLux) * kBoledBoostGain;
        }

        /* 4. Schmitt hysteresis front occlusion detection */
        const bool base_valid = (als_aux_.boled_baseline_lux >= kBoledBaselineMinLux);
        if (w_boost > 0.05f || direct_boled_outdoor || boled_indoor_linear) {
            als_aux_.occl_latched = false;
        } else if (als_aux_.prox_near) {
            als_aux_.occl_latched = true;
        } else if (boled_fresh && base_valid) {
            const float enter_thresh = (als_aux_.boled_baseline_lux * kBoledOcclEnterRatio < kBoledOcclEnterMaxLux)
                                           ? (als_aux_.boled_baseline_lux * kBoledOcclEnterRatio)
                                           : kBoledOcclEnterMaxLux;
            const float exit_thresh = (als_aux_.boled_baseline_lux * kBoledOcclExitRatio > kBoledOcclExitMinLux)
                                          ? (als_aux_.boled_baseline_lux * kBoledOcclExitRatio)
                                          : kBoledOcclExitMinLux;
            if (!als_aux_.occl_latched && boled_raw <= enter_thresh) {
                als_aux_.occl_latched = true;
            } else if (als_aux_.occl_latched && boled_raw >= exit_thresh) {
                als_aux_.occl_latched = false;
            }
        } else {
            als_aux_.occl_latched = false;
        }

        /* 5. Combine front + OLED-calibrated LightBoled + stalled-front BackLight + torch-safe assist */
        float unified = front_cal + boost_lux;
        if (direct_boled_outdoor) {
            base_src = &ch_boled;
            if (out_boost != nullptr) {
                *out_boost = !torch_suppressed;
            }
        } else if (boled_indoor_linear) {
            unified = safe_boled_lux;
            if (!torch_suppressed && !als_aux_.occl_latched && raw_back_lux >= 0.5f && unified < 300.0f) {
                unified = 0.60f * unified + 0.40f * raw_back_lux;
            }
            base_src = &ch_boled;
            if (!als_aux_.front_handover_logged) {
                als_aux_.front_handover_logged = true;
                BridgeDiagLog("als-boled-linear-handover bri=%.3f boled=%.1f back=%.1f lux=%.2f",
                              bri_norm, boled_raw, raw_back_lux, unified);
            }
        } else if (front_stalled_zero && !als_aux_.prox_near && cct_lux_fresh) {
            unified = CalibrateFrontUnderDisplayLux(als_aux_.last_cct_lux);
        } else if (front_stalled_zero && front_handover_ready && !torch_suppressed &&
                   !als_aux_.prox_near && !als_aux_.occl_latched && raw_back_lux >= 0.5f) {
            unified = raw_back_lux;
            base_src = &ch_back;
            if (out_dual != nullptr) {
                *out_dual = true;
            }
            if (!als_aux_.front_handover_logged) {
                als_aux_.front_handover_logged = true;
                BridgeDiagLog("als-backlight-handover stall_zero=1 back=%.2f", raw_back_lux);
            }
        } else if (w_boost > 0.05f && out_boost != nullptr) {
            *out_boost = true;
        } else if (als_aux_.occl_latched) {
            if (front_cal > 0.0f) {
                float occ = front_cal * kOcclusionScale;
                if (occ > kOcclusionMaxLux) {
                    occ = kOcclusionMaxLux;
                }
                unified = occ;
                if (out_occl != nullptr) {
                    *out_occl = true;
                }
            }
            if (!als_aux_.prox_near && !torch_suppressed) {
                bool assisted = false;
                const float lifted = ComputeStrongBacklightAssist(unified, raw_back_lux, false,
                                                                  kDualAlsBackAssistGain, &assisted);
                if (assisted) {
                    unified = lifted;
                    if (out_dual != nullptr) {
                        *out_dual = true;
                    }
                    if (out_occl != nullptr) {
                        *out_occl = false;
                    }
                }
            }
        } else if (!torch_suppressed && (!front_stalled_zero || front_handover_ready)) {
            bool assisted = false;
            const float lifted = ComputeStrongBacklightAssist(unified, raw_back_lux, als_aux_.prox_near,
                                                              kDualAlsBackAssistGain, &assisted);
            if (assisted) {
                unified = lifted;
                if (out_dual != nullptr) {
                    *out_dual = true;
                }
            }
        }

        unified = ApplyUserBrightnessOffsetLocked(mono_now, unified);
        *out_lux = CompressHighLux(unified);
        *out_src = (base_src != nullptr) ? base_src : &ch_strm;
        return true;
    }

    static int64_t ResolveAlsStaleBootstrapNs() noexcept
    {
        const char *env = ::getenv("DIJUN_ALS_STALE_BOOTSTRAP_MS");
        if (env != nullptr && env[0] != '\0') {
            char *end = nullptr;
            long long ms = ::strtoll(env, &end, 10);
            if (end != env && ms >= 1LL && ms <= 600000LL) {
                return static_cast<int64_t>(ms) * 1000000LL;
            }
        }
        return 30000000000LL; /* 30s default cross-environment cache freshness window */
    }

    bool MaybeBuildAuxFusedAlsLocked(int64_t hev_ts, int64_t fallback_ts, int64_t mono_now,
                                     struct dijun_sensor_event_wire *out) noexcept
    {
        if (!als_aux_.fallback_enabled || out == nullptr) {
            return false;
        }
        RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
        if (als_rt == nullptr || !als_rt->enabled) {
            return false;
        }

        const bool primary_real_fresh =
            als_aux_.primary_has_sample &&
            als_aux_.primary_last_mono_ns > 0LL &&
            (mono_now - als_aux_.primary_last_mono_ns) >= 0LL &&
            (mono_now - als_aux_.primary_last_mono_ns) <= kAlsPrimaryFreshNs;
        const AlsAuxChannel &ch_strm_ref = als_aux_.channels[kAuxSlotLightStrm];
        const bool strm_real_fresh =
            ch_strm_ref.has_sample &&
            ch_strm_ref.last_mono_ns > 0LL &&
            (mono_now - ch_strm_ref.last_mono_ns) >= 0LL &&
            (mono_now - ch_strm_ref.last_mono_ns) <= kAlsAuxFreshNs;
        const bool real_hw_front = primary_real_fresh || strm_real_fresh;

        float target_lux = 0.0f;
        const AlsAuxChannel *src_ch = nullptr;
        bool is_boost = false;
        bool is_occl = false;
        bool is_dual = false;
        if (!PickFusedAuxLuxLocked(mono_now, &target_lux, &src_ch, &is_boost, &is_occl, &is_dual) || src_ch == nullptr) {
            return false;
        }

        als_aux_.target_lux = target_lux;
        als_aux_.last_src_ch = src_ch;
        if (hev_ts > 0LL) {
            als_aux_.last_hev_ts_ns = hev_ts;
        }

        const bool in_warmup_window =
            (als_aux_.enable_mono_ns > 0LL) &&
            ((mono_now - als_aux_.enable_mono_ns) >= 0LL) &&
            ((mono_now - als_aux_.enable_mono_ns) < kAlsWarmupZeroIgnoreNs);
        const bool warmup_zero_flush = in_warmup_window && real_hw_front && (target_lux < 0.01f);
        if (warmup_zero_flush && als_aux_.has_emitted) {
            /* Ignore initial 0.0000 flush sentinel right after ENABLE(5) so it neither poisons
             * stale_bootstrap nor drags brightness to zero before real optical readings arrive. */
            return false;
        }
        const bool real_hw_override_src =
            (real_hw_front && !warmup_zero_flush) ||
            ((is_boost || is_dual || (src_ch == &als_aux_.channels[kAuxSlotLightBoled])) &&
             (target_lux >= 0.01f));

        bool bootstrap_zero_delay_override = false;
        if (real_hw_override_src && als_aux_.bootstrap_awaiting_real_hw) {
            const float l_cur = InlineLogf(1.0f + als_aux_.smooth_lux);
            const float l_tgt = InlineLogf(1.0f + target_lux);
            if (als_aux_.stale_bootstrap || (AbsDiff(l_tgt, l_cur) >= 1.5f)) {
                bootstrap_zero_delay_override = true;
            }
            als_aux_.bootstrap_awaiting_real_hw = false;
            als_aux_.stale_bootstrap = false;
        }

        const bool was_pending = als_aux_.smooth_pending;
        if (!als_aux_.has_emitted || bootstrap_zero_delay_override) {
            als_aux_.smooth_lux = target_lux;
            als_aux_.last_smooth_mono_ns = mono_now;
            als_aux_.smooth_pending = false;
        } else {
            const int64_t elapsed_smooth =
                (als_aux_.last_smooth_mono_ns > 0LL) ? (mono_now - als_aux_.last_smooth_mono_ns) : kAlsAuxMinEmitNs;
            if (!was_pending || elapsed_smooth >= 20000000LL) {
                float dt_ms = was_pending ? (static_cast<float>(elapsed_smooth) / 1000000.0f) : 40.0f;
                if (dt_ms < 20.0f) {
                    dt_ms = 20.0f;
                } else if (dt_ms > 200.0f) {
                    dt_ms = 200.0f;
                }
                const float l_cur = InlineLogf(1.0f + als_aux_.smooth_lux);
                const float l_tgt = InlineLogf(1.0f + target_lux);
                const float diff_ln = l_tgt - l_cur;
                if (AbsDiff(l_tgt, l_cur) <= 0.025f) {
                    als_aux_.smooth_lux = target_lux;
                    als_aux_.smooth_pending = false;
                } else {
                    float tau_ms = (diff_ln >= 0.0f)
                                       ? kAlsSmoothTauUpMs
                                       : (is_occl ? kAlsSmoothTauOcclMs : kAlsSmoothTauDownMs);
                    float alpha = 1.0f - InlineExpf(-dt_ms / tau_ms);
                    if (alpha < 0.05f) {
                        alpha = 0.05f;
                    } else if (alpha > 0.95f) {
                        alpha = 0.95f;
                    }
                    float step_ln = alpha * diff_ln;
                    const float max_step_up = kAlsMaxLogStepPer50Ms * (dt_ms / 50.0f);
                    const float max_step_dn = (is_occl ? kAlsMaxLogStepPer50Ms : kAlsMaxDownLogStepPer50Ms) * (dt_ms / 50.0f);
                    if (step_ln > max_step_up) {
                        step_ln = max_step_up;
                    } else if (step_ln < -max_step_dn) {
                        step_ln = -max_step_dn;
                    }
                    float l_next = l_cur + step_ln;
                    float next_lux = InlineExpf(l_next) - 1.0f;
                    if (next_lux < 0.0f) {
                        next_lux = 0.0f;
                    }
                    if (AbsDiff(l_tgt, l_next) <= 0.025f || (target_lux <= 0.05f && next_lux <= 0.15f)) {
                        als_aux_.smooth_lux = target_lux;
                        als_aux_.smooth_pending = false;
                    } else {
                        als_aux_.smooth_lux = next_lux;
                        als_aux_.smooth_pending = true;
                    }
                }
                als_aux_.last_smooth_mono_ns = mono_now;
            }
        }

        const float emit_lux = als_aux_.smooth_lux;
        int64_t min_emit = als_rt->sampling_ns;
        if (min_emit < kAlsAuxMinEmitNs) {
            min_emit = kAlsAuxMinEmitNs;
        }
        if (min_emit > kAlsAuxMaxEmitNs) {
            min_emit = kAlsAuxMaxEmitNs;
        }
        const int64_t elapsed = (als_aux_.has_emitted) ? (mono_now - als_aux_.last_emit_mono_ns) : kAlsHeartbeatNs;
        const float rel_thresh = (als_aux_.last_emitted_lux * 0.04f > 0.15f)
                                     ? (als_aux_.last_emitted_lux * 0.04f)
                                     : 0.15f;
        const bool zero_transition =
            ((als_aux_.last_emitted_lux < 0.01f) != (emit_lux < 0.01f));
        const bool final_snap_diff =
            !als_aux_.smooth_pending && (AbsDiff(emit_lux, als_aux_.last_emitted_lux) >= 0.05f);
        const bool sig_change =
            !als_aux_.has_emitted ||
            zero_transition ||
            final_snap_diff ||
            (AbsDiff(emit_lux, als_aux_.last_emitted_lux) >= rel_thresh);
        const bool first_nonzero_override =
            (als_aux_.last_emitted_lux < 0.01f) && (emit_lux >= 0.01f) && !als_aux_.aux_fused_logged;
        const bool due_change =
            bootstrap_zero_delay_override ||
            (sig_change && ((elapsed >= min_emit) || first_nonzero_override));
        const bool due_heartbeat = (elapsed >= kAlsHeartbeatNs);
        if (als_aux_.has_emitted && !due_change && !due_heartbeat) {
            return false;
        }

        struct dijun_sensor_event_wire w {};
        w.sensor_id = DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
        w.version = 1;
        w.timestamp_ns = (hev_ts > 0) ? hev_ts : fallback_ts;
        w.option = als_rt->option;
        w.mode = als_rt->mode;
        w.values[0] = emit_lux;
        w.values[1] = als_aux_.last_cct_kelvin;
        w.values[2] = 2.0f;
        w.data_len = 3U * sizeof(float);

        als_aux_.has_emitted = true;
        als_aux_.front_emitted_in_session = true;
        als_aux_.last_emitted_lux = emit_lux;
        als_aux_.last_emit_mono_ns = mono_now;
        if (real_hw_override_src) {
            als_aux_.persistent_front_valid = true;
            als_aux_.persistent_front_lux = emit_lux;
            als_aux_.persistent_front_cct = als_aux_.last_cct_kelvin;
            als_aux_.persistent_front_mono_ns = mono_now;
        }
        if (bootstrap_zero_delay_override) {
            als_aux_.color_force_override = true;
            BridgeDiagLog("als-stale-bootstrap-override src=%s lux=%.2f", src_ch->label, emit_lux);
        }
        als_aux_.aux_emit_count++;
        if (!als_aux_.aux_fused_logged) {
            als_aux_.aux_fused_logged = true;
            BridgeDiagLog("als-aux-fused-first src=%s h=%d lux=%.4f cct=%.1f",
                          src_ch->label, src_ch->handle, emit_lux, als_aux_.last_cct_kelvin);
        }
        if (is_boost != als_aux_.front_boost_active) {
            als_aux_.front_boost_active = is_boost;
            BridgeDiagLog("als-front-boost=%d src=%s boled=%.1f fused=%.2f",
                          is_boost ? 1 : 0, src_ch->label,
                          als_aux_.channels[kAuxSlotLightBoled].last_lux, emit_lux);
        }
        if (is_occl != als_aux_.front_occluded_active) {
            als_aux_.front_occluded_active = is_occl;
            BridgeDiagLog("als-front-occl=%d src=%s boled=%.1f base_boled=%.1f fused=%.2f",
                          is_occl ? 1 : 0, src_ch->label,
                          als_aux_.channels[kAuxSlotLightBoled].last_lux,
                          als_aux_.boled_baseline_lux, emit_lux);
        }
        if (is_dual != als_aux_.dual_als_active) {
            als_aux_.dual_als_active = is_dual;
            BridgeDiagLog("als-strong-backlight=%d src=%s front_occl=%d back=%.2f fused=%.2f",
                          is_dual ? 1 : 0, src_ch->label,
                          als_aux_.occl_latched ? 1 : 0,
                          als_aux_.channels[kAuxSlotBackLight].last_lux, emit_lux);
        }
        LogSubHalSampleLocked(als_rt, w);
        *out = w;
        return true;
    }

    /*
     * Verified against .115 libbrightness_wrapper.z.so:0xd0b54..0xd0de0 (AmbientColorSensorCallback)
     * and 0xd0f0c -> 0xdf890 (UpdateMultipleLuxBuffer):
     *   - Checks event->sensorTypeId == 14 (0xe) and event->dataLen >= 11 (cmp w3, #0xb)
     *   - Loads float s8 from [event->data + 0x28] (values[10], byte offset 40!) as backLux.
     *   - Wave 3.8 R4 Front-Dominant Contract:
     *     Under normal indoor/outdoor scenes (raw_back <= 350 lux OR raw_back <= 4 * front_lux),
     *     values[10] strictly tracks calibrated front_lux so .115 UpdateMultipleLuxBuffer never
     *     inverts front/back weighting. Only genuine strong backlight (back > 350 && back > 4*front)
     *     applies a gentle one-way upward lift.
     */
    float ResolveBackLuxForColorLocked(int64_t mono_now, float front_lux) noexcept
    {
        const float safe_front = (IsFiniteFloat(front_lux) && front_lux >= 0.0f) ? front_lux : 0.0f;
        if (IsTorchSuppressedLocked(mono_now)) {
            return CompressHighLux(safe_front);
        }
        float raw_back = ReadFreshRawBackLuxLocked(mono_now);
        if (raw_back <= 0.0f && als_aux_.has_back_lux && als_aux_.last_back_lux > 0.0f) {
            raw_back = als_aux_.last_back_lux;
        }
        const float eff_back = ComputeStrongBacklightAssist(safe_front, raw_back, als_aux_.prox_near,
                                                            kDualAlsColorAssistGain, nullptr);
        return CompressHighLux(eff_back);
    }

    static void FillColorEventPayload(struct dijun_sensor_event_wire &w,
                                      float cct_kelvin, float front_lux, float back_lux) noexcept
    {
        const float safe_cct = (IsFiniteFloat(cct_kelvin) && cct_kelvin >= 1000.0f && cct_kelvin <= 25000.0f)
                                   ? cct_kelvin
                                   : 5200.0f;
        const float safe_front = (IsFiniteFloat(front_lux) && front_lux >= 0.0f) ? front_lux : 0.0f;
        const float safe_back = (IsFiniteFloat(back_lux) && back_lux >= 0.0f) ? back_lux : safe_front;
        for (size_t i = 0U; i < 12U; ++i) {
            w.values[i] = 0.0f;
        }
        w.values[0] = safe_cct;    /* Standard OHOS ColorData::cct */
        w.values[1] = safe_front;  /* Standard OHOS ColorData::lux */
        w.values[2] = safe_front * 0.33f;
        w.values[3] = safe_front * 0.34f;
        w.values[4] = safe_front * 0.33f;
        w.values[10] = safe_back;  /* +0x28: .115 AmbientColorSensorCallback -> UpdateMultipleLuxBuffer backLux */
        w.values[11] = safe_cct;
        w.data_len = 12U * sizeof(float); /* 48 bytes (>= 44B required for [x8, #0x28], zero OOB) */
    }

    bool CanEmitColorLocked(int64_t mono_now) const noexcept
    {
        const RuntimeSensor *als_rt = nullptr;
        for (size_t i = 0U; i < kSensorCount; ++i) {
            if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                als_rt = &sensors_[i];
                break;
            }
        }
        /* Hard ordering barrier: NEVER let COLOR(14) initialize fusion before front ALS(5)! */
        if (als_aux_.front_emitted_in_session) {
            return true;
        }
        if (als_rt != nullptr && als_rt->enabled) {
            return false;
        }
        /* If ALS(5) is not enabled yet (e.g. powermgr enabled COLOR(14) 2ms before ALS(5)),
         * wait kAlsColorStandaloneWaitNs before allowing standalone COLOR(14) frames. */
        if (als_aux_.color_enable_mono_ns > 0LL &&
            (mono_now - als_aux_.color_enable_mono_ns) < kAlsColorStandaloneWaitNs) {
            return false;
        }
        return true;
    }

    bool MaybeBuildCompanionColorLocked(int64_t hev_ts, int64_t fallback_ts, int64_t mono_now,
                                        struct dijun_sensor_event_wire *out) noexcept
    {
        if (out == nullptr) {
            return false;
        }
        RuntimeSensor *col_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR);
        if (col_rt == nullptr || !col_rt->enabled) {
            return false;
        }
        if (!CanEmitColorLocked(mono_now)) {
            return false;
        }
        const float front_lux = als_aux_.has_emitted
                                    ? als_aux_.last_emitted_lux
                                    : (als_aux_.persistent_front_valid ? als_aux_.persistent_front_lux
                                                                       : kAlsDefaultColdStartLux);
        const float back_lux = ResolveBackLuxForColorLocked(mono_now, front_lux);
        const int64_t elapsed = (als_aux_.last_color_emit_mono_ns > 0LL)
                                    ? (mono_now - als_aux_.last_color_emit_mono_ns)
                                    : kAlsHeartbeatNs;
        const float rel_th = (als_aux_.last_color_back_lux > 0.0f && als_aux_.last_color_back_lux * 0.05f > 0.2f)
                                 ? (als_aux_.last_color_back_lux * 0.05f)
                                 : 0.2f;
        const bool first_emit =
            (als_aux_.last_color_emit_mono_ns <= 0LL) ||
            als_aux_.color_deferred_until_front ||
            als_aux_.color_force_override;
        const bool changed = first_emit || (AbsDiff(back_lux, als_aux_.last_color_back_lux) >= rel_th);
        if (!first_emit && !changed && elapsed < kAlsHeartbeatNs) {
            return false;
        }
        if (!first_emit && elapsed < 60000000LL) {
            return false;
        }
        struct dijun_sensor_event_wire cw {};
        cw.sensor_id = DIJUN_OHOS_SENSOR_COLOR;
        cw.version = 1;
        cw.timestamp_ns = (hev_ts > 0LL) ? hev_ts : fallback_ts;
        cw.option = col_rt->option;
        cw.mode = col_rt->mode;
        FillColorEventPayload(cw, als_aux_.last_cct_kelvin, front_lux, back_lux);
        als_aux_.last_color_emit_mono_ns = mono_now;
        als_aux_.last_color_back_lux = back_lux;
        als_aux_.color_deferred_until_front = false;
        als_aux_.color_force_override = false;
        LogSubHalSampleLocked(col_rt, cw);
        *out = cw;
        return true;
    }

    void FlushPendingSmoothAls() noexcept
    {
        struct dijun_sensor_event_wire w {};
        struct dijun_sensor_event_wire cw {};
        bool emit = false;
        bool emit_color = false;
        const int64_t fallback_ts = NowNs(CLOCK_BOOTTIME);
        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        {
            std::lock_guard<std::mutex> lk(mu_);
            const bool primary_fading =
                (als_aux_.primary_last_nonzero_mono_ns > 0LL) &&
                (als_aux_.primary_last_lux >= 0.01f) &&
                ((mono_now - als_aux_.primary_last_nonzero_mono_ns) >= kAlsPrimaryCrossfadeNs) &&
                ((mono_now - als_aux_.primary_last_nonzero_mono_ns) <= (kAlsPrimaryFreshNs + 150000000LL));
            if (als_aux_.fallback_enabled && (als_aux_.smooth_pending || primary_fading)) {
                emit = MaybeBuildAuxFusedAlsLocked(0LL, fallback_ts, mono_now, &w);
                if (emit) {
                    emit_color = MaybeBuildCompanionColorLocked(0LL, fallback_ts, mono_now, &cw);
                }
            }
            if (!emit_color && als_aux_.color_deferred_until_front) {
                emit_color = MaybeBuildCompanionColorLocked(0LL, fallback_ts, mono_now, &cw);
            }
        }
        if (emit) {
            BroadcastEvent(w);
        }
        if (emit_color) {
            BroadcastEvent(cw);
        }
    }

    bool IsScreenOnCachedLocked(int64_t mono_now) noexcept
    {
        if (backtap_.screen_cache_mono_ns > 0LL &&
            (mono_now - backtap_.screen_cache_mono_ns) < kScreenCacheTtlNs) {
            return backtap_.cached_screen_on;
        }
        backtap_.screen_cache_mono_ns = mono_now;
        const char *spath = ::getenv("DIJUN_SCREEN_STATE_PATH");
        if (spath == nullptr || spath[0] == '\0') {
            spath = kDefaultScreenStatePath;
        }
        int fd = ::open(spath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            backtap_.cached_screen_on = true;
            return true;
        }
        char buf[32] {};
        ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
        ::close(fd);
        if (n <= 0) {
            return backtap_.cached_screen_on;
        }
        buf[n] = '\0';
        if (std::strncmp(buf, "disabled", 8U) == 0 || buf[0] == '0') {
            backtap_.cached_screen_on = false;
        } else {
            backtap_.cached_screen_on = true;
        }
        return backtap_.cached_screen_on;
    }

    static const char *BackTapActionName(BackTapAction act) noexcept
    {
        switch (act) {
            case BackTapAction::kScreenshot:   return "screenshot";
            case BackTapAction::kNotification: return "notification";
            case BackTapAction::kCamera:       return "camera";
            case BackTapAction::kHome:         return "home";
            default:                           return "none";
        }
    }

    static BackTapAction ParseBackTapAction(const char *s) noexcept
    {
        if (s == nullptr) {
            return BackTapAction::kNone;
        }
        if (std::strncmp(s, "screenshot", 10U) == 0) {
            return BackTapAction::kScreenshot;
        }
        if (std::strncmp(s, "notification", 12U) == 0) {
            return BackTapAction::kNotification;
        }
        if (std::strncmp(s, "camera", 6U) == 0) {
            return BackTapAction::kCamera;
        }
        if (std::strncmp(s, "home", 4U) == 0) {
            return BackTapAction::kHome;
        }
        return BackTapAction::kNone;
    }

    void RefreshBackTapConfigLocked(int64_t mono_now) noexcept
    {
        if (backtap_.conf_cache_mono_ns > 0LL &&
            (mono_now - backtap_.conf_cache_mono_ns) < 5000000000LL) {
            return;
        }
        backtap_.conf_cache_mono_ns = mono_now;
        const char *cpath = ::getenv("DIJUN_BACKTAP_CONF_PATH");
        if (cpath == nullptr || cpath[0] == '\0') {
            cpath = kDefaultBackTapConfPath;
        }
        int fd = ::open(cpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return;
        }
        char buf[512] {};
        ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
        ::close(fd);
        if (n <= 0) {
            return;
        }
        buf[n] = '\0';
        char *p = buf;
        while (*p != '\0') {
            char *eol = p;
            while (*eol != '\0' && *eol != '\n' && *eol != '\r') {
                ++eol;
            }
            if (*eol != '\0') {
                *eol++ = '\0';
            }
            while (*p == ' ' || *p == '\t') {
                ++p;
            }
            if (std::strncmp(p, "double_tap=", 11U) == 0) {
                backtap_.double_action = ParseBackTapAction(p + 11U);
            } else if (std::strncmp(p, "triple_tap=", 11U) == 0) {
                backtap_.triple_action = ParseBackTapAction(p + 11U);
            } else if (std::strncmp(p, "enabled=", 8U) == 0) {
                backtap_.action_enabled = (p[8] != '0');
            }
            p = eol;
        }
    }

    int EnsureBackTapUinput() noexcept
    {
        if (backtap_uinput_fd_ >= 0) {
            return backtap_uinput_fd_;
        }
        const char *upath = ::getenv("DIJUN_BACKTAP_UINPUT_PATH");
        const bool is_mock_sink = (upath != nullptr && upath[0] != '\0' &&
                                   std::strcmp(upath, "/dev/uinput") != 0);
        if (upath == nullptr || upath[0] == '\0') {
            upath = "/dev/uinput";
        }
        int fd = is_mock_sink
                     ? ::open(upath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644)
                     : ::open(upath, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            return -1;
        }
        if (!is_mock_sink) {
            static constexpr uint16_t kKeys[] = {
                KEY_VOLUMEDOWN, KEY_POWER, KEY_LEFTMETA, KEY_N, KEY_CAMERA, KEY_HOMEPAGE, KEY_SYSRQ
            };
            bool ok = (::ioctl(fd, UI_SET_EVBIT, EV_KEY) == 0) &&
                      (::ioctl(fd, UI_SET_EVBIT, EV_SYN) == 0);
            for (size_t i = 0U; ok && i < (sizeof(kKeys) / sizeof(kKeys[0])); ++i) {
                ok = (::ioctl(fd, UI_SET_KEYBIT, static_cast<int>(kKeys[i])) == 0);
            }
            if (ok) {
                struct uinput_setup usetup {};
                usetup.id.bustype = BUS_VIRTUAL;
                usetup.id.vendor = 0x2717U;
                usetup.id.product = 0x5B7AU;
                usetup.id.version = 1U;
                CopyStr(usetup.name, sizeof(usetup.name), "dijun-backtap-input");
                ok = (::ioctl(fd, UI_DEV_SETUP, &usetup) == 0) &&
                     (::ioctl(fd, UI_DEV_CREATE) == 0);
            }
            if (!ok) {
                ::close(fd);
                return -1;
            }
#ifdef UI_GET_SYSNAME
            char sysname[64] {};
            if (::ioctl(fd, UI_GET_SYSNAME(sizeof(sysname)), sysname) >= 0 && sysname[0] != '\0') {
                char devnode[96] {};
                ::snprintf(devnode, sizeof(devnode), "/dev/input/%s", sysname);
                /* Ensure OHOS multimodalinput (uid=6696 input, gid=6696 input) can open immediately */
                (void)::chown(devnode, 6696U, 6696U);
                (void)::chmod(devnode, 0660);
            }
#endif
            backtap_uinput_is_real_ = true;
        } else {
            backtap_uinput_is_real_ = false;
        }
        backtap_uinput_fd_ = fd;
        return fd;
    }

    void CloseBackTapUinput() noexcept
    {
        if (backtap_uinput_fd_ >= 0) {
            if (backtap_uinput_is_real_) {
                (void)::ioctl(backtap_uinput_fd_, UI_DEV_DESTROY);
            }
            ::close(backtap_uinput_fd_);
            backtap_uinput_fd_ = -1;
            backtap_uinput_is_real_ = false;
        }
    }

    static bool WriteUinputEv(int fd, uint16_t type, uint16_t code, int32_t value) noexcept
    {
        struct input_event ev {};
        struct timespec ts {};
        ::clock_gettime(CLOCK_MONOTONIC, &ts);
        ev.input_event_sec = ts.tv_sec;
        ev.input_event_usec = ts.tv_nsec / 1000L;
        ev.type = type;
        ev.code = code;
        ev.value = value;
        return ::write(fd, &ev, sizeof(ev)) == static_cast<ssize_t>(sizeof(ev));
    }

    static void SleepShortNs(long ns) noexcept
    {
        struct timespec ts { 0, ns };
        (void)::nanosleep(&ts, nullptr);
    }

    int DispatchBackTapAction(BackTapAction action) noexcept
    {
        if (action == BackTapAction::kNone) {
            return 0;
        }
        int fd = EnsureBackTapUinput();
        if (fd < 0) {
            return -errno;
        }
        uint16_t k1 = 0U;
        uint16_t k2 = 0U;
        switch (action) {
            case BackTapAction::kScreenshot:
                /* Verified in .115 /system/variant/phone/base/etc/multimodalinput/ability_launch_config.json:223-251:
                 * SequenceKeyHandler requires distinct sequential SYN_REPORT frames:
                 *   1) keyCode 17 (KEY_VOLUMEDOWN=114) DOWN
                 *   2) delay <= 200ms -> keyCode 18 (KEY_POWER=116) DOWN -> launches com.huawei.hmos.screenshot
                 * Hold < 500ms (avoids vassistant) and release k2 before k1 so powermgr never locks screen. */
                k1 = KEY_VOLUMEDOWN;
                k2 = KEY_POWER;
                break;
            case BackTapAction::kNotification:
                /* Verified in .115 system_hotkeys_config.json & system_keys_config.json:20-22:
                 * preKeys=[2076 (KEY_LEFTMETA=125)], finalKey=2030 (KEY_N=49) -> Notification Center */
                k1 = KEY_LEFTMETA;
                k2 = KEY_N;
                break;
            case BackTapAction::kCamera:
                k1 = KEY_CAMERA;
                break;
            case BackTapAction::kHome:
                k1 = KEY_HOMEPAGE;
                break;
            default:
                return 0;
        }
        bool ok = WriteUinputEv(fd, EV_KEY, k1, 1) &&
                  WriteUinputEv(fd, EV_SYN, SYN_REPORT, 0);
        if (k2 != 0U) {
            if (backtap_uinput_is_real_) {
                SleepShortNs(25000000L); /* 25ms preKey lead (< 200ms SequenceKeyHandler limit) */
            }
            ok = ok && WriteUinputEv(fd, EV_KEY, k2, 1) &&
                 WriteUinputEv(fd, EV_SYN, SYN_REPORT, 0);
        }
        if (backtap_uinput_is_real_) {
            SleepShortNs(75000000L); /* 75ms hold (< 500ms vassistant threshold) */
        }
        if (k2 != 0U) {
            ok = ok && WriteUinputEv(fd, EV_KEY, k2, 0) &&
                 WriteUinputEv(fd, EV_SYN, SYN_REPORT, 0);
            if (backtap_uinput_is_real_) {
                SleepShortNs(15000000L);
            }
        }
        ok = ok && WriteUinputEv(fd, EV_KEY, k1, 0) &&
             WriteUinputEv(fd, EV_SYN, SYN_REPORT, 0);
        return ok ? 0 : -EIO;
    }

    void SyncBackTapAccelKeepalive() noexcept
    {
        if (active_backend_ != DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        int32_t acc_handle = -1;
        bool need_acc_activate = false;
        bool acc_activate_val = false;
        bool need_acc_batch = false;
        int64_t acc_batch_ns = kBackTapAccelDelayNs;
        int64_t acc_report_ns = 0LL;

        int32_t gyr_handle = -1;
        bool need_gyr_activate = false;
        bool gyr_activate_val = false;
        bool need_gyr_batch = false;
        int64_t gyr_batch_ns = kBackTapGyroDelayNs;
        int64_t gyr_report_ns = 0LL;

        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        {
            std::lock_guard<std::mutex> lk(mu_);
            RefreshBackTapConfigLocked(mono_now);
            const bool screen_on = IsScreenOnCachedLocked(mono_now);
            const bool want_active = backtap_.action_enabled && screen_on && !als_aux_.prox_near;

            RuntimeSensor *acc = FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER);
            if (acc != nullptr && acc->has_subhal && acc->subhal_handle >= 0) {
                if (want_active && (!backtap_.internal_accel_active || !backtap_.internal_accel_batched)) {
                    const bool was_active = backtap_.internal_accel_active;
                    backtap_.internal_accel_active = true;
                    backtap_.internal_accel_batched = true;
                    acc_handle = acc->subhal_handle;
                    int64_t min_d = (acc->meta.min_delay_ns > 0) ? acc->meta.min_delay_ns : 2500000LL;
                    int64_t fast_ns = (acc->enabled && acc->sampling_ns > 0 && acc->sampling_ns < kBackTapAccelDelayNs)
                                          ? acc->sampling_ns
                                          : kBackTapAccelDelayNs;
                    if (fast_ns < min_d) {
                        fast_ns = min_d;
                    }
                    acc_batch_ns = fast_ns;
                    need_acc_batch = true;
                    if (!was_active && !acc->enabled) {
                        need_acc_activate = true;
                        acc_activate_val = true;
                    }
                } else if (!want_active && backtap_.internal_accel_active) {
                    backtap_.internal_accel_active = false;
                    backtap_.internal_accel_batched = false;
                    acc_handle = acc->subhal_handle;
                    if (!acc->enabled && !IsHandleStillNeededLocked(acc->subhal_handle)) {
                        need_acc_activate = true;
                        acc_activate_val = false;
                    } else if (acc->enabled) {
                        acc_batch_ns = acc->sampling_ns > 0 ? acc->sampling_ns : 20000000LL;
                        acc_report_ns = acc->report_ns;
                        need_acc_batch = true;
                    }
                }
            }

            /* Co-activate 100Hz Gyroscope whenever back-tap keepalive is active so the
             * strict 0.85 rad/s pre-150ms/post-80ms motion freeze gate is NEVER blind on desktop! */
            RuntimeSensor *gyr = FindSensorLocked(DIJUN_OHOS_SENSOR_GYROSCOPE);
            if (gyr != nullptr && gyr->has_subhal && gyr->subhal_handle >= 0) {
                if (want_active && (!backtap_.internal_gyro_active || !backtap_.internal_gyro_batched)) {
                    const bool was_active = backtap_.internal_gyro_active;
                    backtap_.internal_gyro_active = true;
                    backtap_.internal_gyro_batched = true;
                    gyr_handle = gyr->subhal_handle;
                    int64_t min_d = (gyr->meta.min_delay_ns > 0) ? gyr->meta.min_delay_ns : 2500000LL;
                    int64_t fast_ns = (gyr->enabled && gyr->sampling_ns > 0 && gyr->sampling_ns < kBackTapGyroDelayNs)
                                          ? gyr->sampling_ns
                                          : kBackTapGyroDelayNs;
                    if (fast_ns < min_d) {
                        fast_ns = min_d;
                    }
                    gyr_batch_ns = fast_ns;
                    need_gyr_batch = true;
                    if (!was_active && !gyr->enabled) {
                        need_gyr_activate = true;
                        gyr_activate_val = true;
                    }
                } else if (!want_active && backtap_.internal_gyro_active) {
                    backtap_.internal_gyro_active = false;
                    backtap_.internal_gyro_batched = false;
                    gyr_handle = gyr->subhal_handle;
                    if (!gyr->enabled && !IsHandleStillNeededLocked(gyr->subhal_handle)) {
                        need_gyr_activate = true;
                        gyr_activate_val = false;
                    } else if (gyr->enabled) {
                        gyr_batch_ns = gyr->sampling_ns > 0 ? gyr->sampling_ns : 20000000LL;
                        gyr_report_ns = gyr->report_ns;
                        need_gyr_batch = true;
                    }
                }
            }
        }
        if (need_acc_batch && acc_handle >= 0) {
            (void)CallSubHalBatch(acc_handle, acc_batch_ns, acc_report_ns);
        }
        if (need_acc_activate && acc_handle >= 0) {
            int32_t rc = CallSubHalActivate(acc_handle, acc_activate_val);
            if (acc_activate_val && rc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                backtap_.internal_accel_active = false;
                backtap_.internal_accel_batched = false;
            }
            BridgeDiagLog("backtap-accel-keepalive h=%d en=%d batch_ns=%lld rc=%d",
                          acc_handle, acc_activate_val ? 1 : 0,
                          static_cast<long long>(acc_batch_ns), rc);
        }
        if (need_gyr_batch && gyr_handle >= 0) {
            (void)CallSubHalBatch(gyr_handle, gyr_batch_ns, gyr_report_ns);
        }
        if (need_gyr_activate && gyr_handle >= 0) {
            int32_t rc = CallSubHalActivate(gyr_handle, gyr_activate_val);
            if (gyr_activate_val && rc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                backtap_.internal_gyro_active = false;
                backtap_.internal_gyro_batched = false;
            }
            BridgeDiagLog("backtap-gyro-keepalive h=%d en=%d batch_ns=%lld rc=%d",
                          gyr_handle, gyr_activate_val ? 1 : 0,
                          static_cast<long long>(gyr_batch_ns), rc);
        }
    }

    void EmitBackTapEvent(uint32_t tap_count, float peak_z, int64_t boot_ts,
                          BackTapAction act, bool act_en) noexcept
    {
        int uinput_rc = 0;
        {
            std::lock_guard<std::mutex> ulk(uinput_mu_);
            if (act_en && act != BackTapAction::kNone) {
                uinput_rc = DispatchBackTapAction(act);
            } else {
                act = BackTapAction::kNone;
            }
        }
        const char *act_name = BackTapActionName(act);

        const char *epath = ::getenv("DIJUN_BACKTAP_EVENT_PATH");
        if (epath == nullptr || epath[0] == '\0') {
            epath = kDefaultBackTapEvtPath;
        }
        int fd = ::open(epath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (fd >= 0) {
            char line[224];
            int len = ::snprintf(line, sizeof(line),
                                 "event=BACK_%s_TAP taps=%u action=%s uinput_rc=%d peak_z=%.2f ts_ns=%lld\n",
                                 (tap_count >= 3U) ? "TRIPLE" : "DOUBLE",
                                 tap_count, act_name, uinput_rc, peak_z,
                                 static_cast<long long>(boot_ts));
            if (len > 0) {
                size_t ulen = (static_cast<size_t>(len) < sizeof(line))
                                  ? static_cast<size_t>(len)
                                  : (sizeof(line) - 1U);
                (void)::write(fd, line, ulen);
            }
            ::close(fd);
        }
        BridgeDiagLog("backtap-trigger taps=%u action=%s uinput_rc=%d peak_z=%.2f ts_ns=%lld",
                      tap_count, act_name, uinput_rc, peak_z, static_cast<long long>(boot_ts));
    }

    static bool IsGravityTiltExceeded(float ax, float ay, float az,
                                      float bx, float by, float bz) noexcept
    {
        const float n1 = ax * ax + ay * ay + az * az;
        const float n2 = bx * bx + by * by + bz * bz;
        if (n1 < 1.0f || n2 < 1.0f) {
            return false;
        }
        const float dot = ax * bx + ay * by + az * bz;
        if (dot <= 0.0f) {
            return true;
        }
        constexpr float kCosMinSq = kBackTapTiltCosMin * kBackTapTiltCosMin;
        return (dot * dot) < (kCosMinSq * n1 * n2);
    }

    void ResetBackTapPendingLocked() noexcept
    {
        backtap_.tap_count = 0U;
        backtap_.in_pulse = false;
        backtap_.pulse_count = 0U;
        backtap_.cur_pulse_peak_z = 0.0f;
        backtap_.pending_cand.active = false;
    }

    bool HasMotionFreezeInWindowLocked(int64_t win_start_ns, int64_t win_end_ns,
                                       float ref_gx, float ref_gy, float ref_gz) const noexcept
    {
        if (backtap_.last_motion_freeze_ts_ns > 0LL &&
            backtap_.last_motion_freeze_ts_ns >= win_start_ns &&
            backtap_.last_motion_freeze_ts_ns <= win_end_ns) {
            return true;
        }
        for (size_t i = 0U; i < backtap_.gyro_ring_count; ++i) {
            const BackTapGyroSample &gs = backtap_.gyro_ring[i];
            if (gs.ts_ns >= win_start_ns && gs.ts_ns <= win_end_ns &&
                gs.norm_sq > kBackTapGyroMaxSq) {
                return true;
            }
        }
        bool have_earliest = false;
        int64_t earliest_ts = 0LL;
        float e_gx = ref_gx;
        float e_gy = ref_gy;
        float e_gz = ref_gz;
        for (size_t i = 0U; i < backtap_.acc_ring_count; ++i) {
            const BackTapAccSample &as = backtap_.acc_ring[i];
            if (as.ts_ns < win_start_ns || as.ts_ns > win_end_ns) {
                continue;
            }
            if (IsGravityTiltExceeded(ref_gx, ref_gy, ref_gz, as.gx, as.gy, as.gz)) {
                return true;
            }
            if (!have_earliest || as.ts_ns < earliest_ts) {
                have_earliest = true;
                earliest_ts = as.ts_ns;
                e_gx = as.gx;
                e_gy = as.gy;
                e_gz = as.gz;
            }
        }
        if (have_earliest) {
            for (size_t i = 0U; i < backtap_.acc_ring_count; ++i) {
                const BackTapAccSample &as = backtap_.acc_ring[i];
                if (as.ts_ns < win_start_ns || as.ts_ns > win_end_ns) {
                    continue;
                }
                if (IsGravityTiltExceeded(e_gx, e_gy, e_gz, as.gx, as.gy, as.gz)) {
                    return true;
                }
            }
        }
        return false;
    }

    void ProcessBackTapGyroLocked(const float gvec[3], int64_t sample_ts_ns) noexcept
    {
        const float norm_sq = gvec[0] * gvec[0] + gvec[1] * gvec[1] + gvec[2] * gvec[2];
        backtap_.gyro_ring[backtap_.gyro_ring_head] = { sample_ts_ns, norm_sq };
        backtap_.gyro_ring_head = (backtap_.gyro_ring_head + 1U) % kBackTapGyroRingCap;
        if (backtap_.gyro_ring_count < kBackTapGyroRingCap) {
            backtap_.gyro_ring_count++;
        }
        if (norm_sq > kBackTapGyroMaxSq) {
            backtap_.last_motion_freeze_ts_ns = sample_ts_ns;
            if (backtap_.pending_cand.active || backtap_.tap_count > 0U || backtap_.in_pulse) {
                ResetBackTapPendingLocked();
                backtap_.total_motion_frozen++;
                backtap_.total_suppressed++;
            }
        }
    }

    void CommitConfirmedTapLocked(int64_t tap_ts_ns, float peak_z) noexcept
    {
        if (tap_ts_ns < backtap_.trigger_cool_until_ts_ns) {
            backtap_.total_suppressed++;
            return;
        }
        backtap_.last_accepted_peak_ts_ns = tap_ts_ns;
        if (backtap_.tap_count == 0U) {
            backtap_.tap_count = 1U;
            backtap_.last_valid_tap_ts_ns = tap_ts_ns;
            backtap_.pending_peak_z = peak_z;
            backtap_.pending_boot_ts_ns = tap_ts_ns;
            return;
        }
        const int64_t gap = tap_ts_ns - backtap_.last_valid_tap_ts_ns;
        if (gap >= kBackTapMinGapNs && gap <= kBackTapMaxGapNs) {
            backtap_.tap_count++;
            backtap_.last_valid_tap_ts_ns = tap_ts_ns;
            if (peak_z > backtap_.pending_peak_z) {
                backtap_.pending_peak_z = peak_z;
            }
            backtap_.pending_boot_ts_ns = tap_ts_ns;
            if (backtap_.tap_count >= 3U) {
                backtap_.pending_triple_fire = true;
                backtap_.pending_triple_peak_z = backtap_.pending_peak_z;
                backtap_.pending_triple_boot_ts_ns = backtap_.pending_boot_ts_ns;
                backtap_.tap_count = 0U;
                backtap_.trigger_cool_until_ts_ns = tap_ts_ns + kBackTapTriggerCoolNs;
                backtap_.total_triple_taps++;
            }
        } else if (gap > kBackTapMaxGapNs) {
            backtap_.tap_count = 1U;
            backtap_.last_valid_tap_ts_ns = tap_ts_ns;
            backtap_.pending_peak_z = peak_z;
            backtap_.pending_boot_ts_ns = tap_ts_ns;
        }
        /* Note: if gap < 115ms (e.g. residual ringing), do NOT trigger any typing lockout
         * and do NOT wipe tap_count — the next natural tap in [115ms, 420ms] still matches cleanly. */
    }

    void TryPromoteCandidateLocked(int64_t now_ts_ns) noexcept
    {
        if (!backtap_.pending_cand.active) {
            return;
        }
        const BackTapCandidate &c = backtap_.pending_cand;
        /* Continuous post-80ms watch: abort immediately if gyro or gravity tilt violated */
        if (HasMotionFreezeInWindowLocked(c.peak_ts_ns - kBackTapPreMotionNs, now_ts_ns,
                                          c.ref_gx, c.ref_gy, c.ref_gz)) {
            ResetBackTapPendingLocked();
            backtap_.total_motion_frozen++;
            backtap_.total_suppressed++;
            return;
        }
        if (now_ts_ns < c.confirm_at_ts_ns) {
            return;
        }
        const int64_t peak_ts = c.peak_ts_ns;
        const float peak_z = c.peak_z;
        backtap_.pending_cand.active = false;
        CommitConfirmedTapLocked(peak_ts, peak_z);
    }

    bool EvaluatePulseMorphologyLocked(int64_t pulse_end_ts_ns, float *out_peak_z,
                                       int64_t *out_peak_ts_ns) const noexcept
    {
        if (backtap_.pulse_count < 2U || backtap_.pulse_peak_idx >= backtap_.pulse_count) {
            return false;
        }
        const float peak_z = backtap_.cur_pulse_peak_z;
        if (peak_z < kBackTapPeakThresh) {
            return false;
        }
        const size_t pidx = backtap_.pulse_peak_idx;
        const int64_t peak_ts = backtap_.pulse_pts[pidx].ts_ns;
        const float half_val = peak_z * 0.5f;

        /* 1. Linear-interpolated FWHM (Full Width at Half Maximum) <= 25.0 ms */
        double t_rise_ms = static_cast<double>(backtap_.pulse_pts[0].ts_ns) * 1e-6;
        bool found_rise = false;
        for (size_t k = pidx; k > 0U; --k) {
            const float v_hi = backtap_.pulse_pts[k].abs_z;
            const float v_lo = backtap_.pulse_pts[k - 1U].abs_z;
            if (v_lo < half_val && v_hi >= half_val && (v_hi - v_lo) > 1e-4f) {
                const double t0 = static_cast<double>(backtap_.pulse_pts[k - 1U].ts_ns) * 1e-6;
                const double t1 = static_cast<double>(backtap_.pulse_pts[k].ts_ns) * 1e-6;
                const double frac = static_cast<double>(half_val - v_lo) / static_cast<double>(v_hi - v_lo);
                t_rise_ms = t0 + frac * (t1 - t0);
                found_rise = true;
                break;
            }
        }
        if (!found_rise) {
            t_rise_ms = static_cast<double>(backtap_.pulse_pts[0].ts_ns) * 1e-6;
        }

        double t_fall_ms = static_cast<double>(backtap_.pulse_pts[backtap_.pulse_count - 1U].ts_ns) * 1e-6;
        bool found_fall = false;
        for (size_t k = pidx; k + 1U < backtap_.pulse_count; ++k) {
            const float v_hi = backtap_.pulse_pts[k].abs_z;
            const float v_lo = backtap_.pulse_pts[k + 1U].abs_z;
            if (v_hi >= half_val && v_lo < half_val && (v_hi - v_lo) > 1e-4f) {
                const double t0 = static_cast<double>(backtap_.pulse_pts[k].ts_ns) * 1e-6;
                const double t1 = static_cast<double>(backtap_.pulse_pts[k + 1U].ts_ns) * 1e-6;
                const double frac = static_cast<double>(v_hi - half_val) / static_cast<double>(v_hi - v_lo);
                t_fall_ms = t0 + frac * (t1 - t0);
                found_fall = true;
                break;
            }
        }
        if (!found_fall) {
            t_fall_ms = static_cast<double>(backtap_.pulse_pts[backtap_.pulse_count - 1U].ts_ns) * 1e-6;
        }
        const float fwhm_ms = static_cast<float>(t_fall_ms - t_rise_ms);
        if (fwhm_ms < kBackTapMinFwhmMs || fwhm_ms > kBackTapMaxFwhmMs) {
            return false;
        }

        /* 2. Z-axis HF energy ratio >= 68% within +-15ms around peak */
        float ez = 0.0f;
        float etot = 0.0f;
        const int64_t e_lo = peak_ts - 15000000LL;
        const int64_t e_hi = peak_ts + 15000000LL;
        for (size_t i = 0U; i < backtap_.acc_ring_count; ++i) {
            const BackTapAccSample &s = backtap_.acc_ring[i];
            if (s.ts_ns >= e_lo && s.ts_ns <= e_hi) {
                const float z2 = s.hp_z * s.hp_z;
                const float tot2 = s.hp_x * s.hp_x + s.hp_y * s.hp_y + z2;
                ez += z2;
                etot += tot2;
            }
        }
        if (etot <= 0.01f || (ez / etot) < kBackTapZEnergyMinRatio) {
            return false;
        }

        /* 3. Local 90ms kurtosis >= 4.2 (strictly < 115ms min inter-tap gap so fast taps never collide) */
        const int64_t k_lo = pulse_end_ts_ns - 90000000LL;
        size_t kn = 0U;
        double sum = 0.0;
        for (size_t i = 0U; i < backtap_.acc_ring_count; ++i) {
            const BackTapAccSample &s = backtap_.acc_ring[i];
            if (s.ts_ns >= k_lo && s.ts_ns <= pulse_end_ts_ns) {
                sum += static_cast<double>(s.hp_z);
                kn++;
            }
        }
        if (kn >= 8U) {
            const double mean = sum / static_cast<double>(kn);
            double m2 = 0.0;
            double m4 = 0.0;
            for (size_t i = 0U; i < backtap_.acc_ring_count; ++i) {
                const BackTapAccSample &s = backtap_.acc_ring[i];
                if (s.ts_ns >= k_lo && s.ts_ns <= pulse_end_ts_ns) {
                    const double d = static_cast<double>(s.hp_z) - mean;
                    const double d2 = d * d;
                    m2 += d2;
                    m4 += d2 * d2;
                }
            }
            m2 /= static_cast<double>(kn);
            m4 /= static_cast<double>(kn);
            if (m2 > 1e-4) {
                const float kurt = static_cast<float>(m4 / (m2 * m2));
                if (kurt < kBackTapKurtosisMin) {
                    return false;
                }
            }
        }

        *out_peak_z = peak_z;
        *out_peak_ts_ns = peak_ts;
        return true;
    }

    void ProcessBackTapAccelLocked(const float avec[3], int64_t mono_now, int64_t sample_ts_ns) noexcept
    {
        if (!backtap_.initialized ||
            (backtap_.prev_sample_ts_ns > 0LL &&
             (sample_ts_ns < backtap_.prev_sample_ts_ns ||
              (sample_ts_ns - backtap_.prev_sample_ts_ns) > 2000000000LL))) {
            backtap_.initialized = true;
            backtap_.prev_ax = avec[0];
            backtap_.prev_ay = avec[1];
            backtap_.prev_az = avec[2];
            backtap_.hp_x = 0.0f;
            backtap_.hp_y = 0.0f;
            backtap_.hp_z = 0.0f;
            backtap_.grav_x = avec[0];
            backtap_.grav_y = avec[1];
            backtap_.grav_z = avec[2];
            backtap_.prev_abs_z = 0.0f;
            backtap_.prev_sample_ts_ns = sample_ts_ns;
            backtap_.last_sample_ts_ns = sample_ts_ns;
            backtap_.acc_ring_head = 0U;
            backtap_.acc_ring_count = 0U;
            ResetBackTapPendingLocked();
            return;
        }

        /* O(1) 200Hz 1st-order high-pass filter removing gravity + LPF gravity tracker */
        backtap_.hp_x = kBackTapHpAlpha * (backtap_.hp_x + avec[0] - backtap_.prev_ax);
        backtap_.hp_y = kBackTapHpAlpha * (backtap_.hp_y + avec[1] - backtap_.prev_ay);
        backtap_.hp_z = kBackTapHpAlpha * (backtap_.hp_z + avec[2] - backtap_.prev_az);
        backtap_.prev_ax = avec[0];
        backtap_.prev_ay = avec[1];
        backtap_.prev_az = avec[2];

        const float prev_gx = backtap_.grav_x;
        const float prev_gy = backtap_.grav_y;
        const float prev_gz = backtap_.grav_z;
        backtap_.grav_x = kBackTapGravLpAlpha * backtap_.grav_x + (1.0f - kBackTapGravLpAlpha) * avec[0];
        backtap_.grav_y = kBackTapGravLpAlpha * backtap_.grav_y + (1.0f - kBackTapGravLpAlpha) * avec[1];
        backtap_.grav_z = kBackTapGravLpAlpha * backtap_.grav_z + (1.0f - kBackTapGravLpAlpha) * avec[2];

        backtap_.acc_ring[backtap_.acc_ring_head] = {
            sample_ts_ns,
            backtap_.hp_x, backtap_.hp_y, backtap_.hp_z,
            backtap_.grav_x, backtap_.grav_y, backtap_.grav_z
        };
        backtap_.acc_ring_head = (backtap_.acc_ring_head + 1U) % kBackTapAccRingCap;
        if (backtap_.acc_ring_count < kBackTapAccRingCap) {
            backtap_.acc_ring_count++;
        }

        const float abs_z = (backtap_.hp_z >= 0.0f) ? backtap_.hp_z : -backtap_.hp_z;
        const float prev_abs = backtap_.prev_abs_z;
        const int64_t prev_ts = backtap_.prev_sample_ts_ns;
        backtap_.prev_abs_z = abs_z;
        backtap_.prev_sample_ts_ns = sample_ts_ns;
        backtap_.last_sample_ts_ns = sample_ts_ns;

        /* Gate 1 & 2: Screen must be ON and not near ear (proximity) */
        if (!IsScreenOnCachedLocked(mono_now) || als_aux_.prox_near) {
            ResetBackTapPendingLocked();
            return;
        }

        /* Promote any prior candidate whose post-80ms window has cleanly elapsed */
        TryPromoteCandidateLocked(sample_ts_ns);

        /* Pulse envelope capture starting at kBackTapPulseEnterThresh (2.0 m/s^2) */
        if (abs_z >= kBackTapPulseEnterThresh) {
            if (!backtap_.in_pulse) {
                backtap_.in_pulse = true;
                backtap_.pulse_count = 0U;
                backtap_.cur_pulse_start_ts_ns = sample_ts_ns;
                backtap_.cur_pulse_start_gx = prev_gx;
                backtap_.cur_pulse_start_gy = prev_gy;
                backtap_.cur_pulse_start_gz = prev_gz;
                if (prev_ts > 0LL && (sample_ts_ns - prev_ts) <= 25000000LL) {
                    backtap_.pulse_pts[backtap_.pulse_count++] = { prev_ts, prev_abs };
                }
                backtap_.pulse_peak_idx = backtap_.pulse_count;
                backtap_.cur_pulse_peak_z = abs_z;
                backtap_.pulse_pts[backtap_.pulse_count++] = { sample_ts_ns, abs_z };
            } else if (backtap_.pulse_count + 1U < kBackTapPulseCap) {
                if (abs_z > backtap_.cur_pulse_peak_z) {
                    backtap_.cur_pulse_peak_z = abs_z;
                    backtap_.pulse_peak_idx = backtap_.pulse_count;
                }
                backtap_.pulse_pts[backtap_.pulse_count++] = { sample_ts_ns, abs_z };
            } else {
                /* Impulse exceeded 150ms -> definitely wide motion/bump, abort */
                backtap_.in_pulse = false;
                backtap_.pulse_count = 0U;
                backtap_.cur_pulse_peak_z = 0.0f;
                backtap_.total_morph_rejected++;
                backtap_.total_suppressed++;
            }
            return;
        }
        if (!backtap_.in_pulse) {
            return;
        }

        /* Falling edge: append tail sample for linear-interpolated FWHM, then evaluate morphology */
        if (backtap_.pulse_count < kBackTapPulseCap) {
            backtap_.pulse_pts[backtap_.pulse_count++] = { sample_ts_ns, abs_z };
        }
        backtap_.in_pulse = false;

        float peak_z = 0.0f;
        int64_t peak_ts = sample_ts_ns;
        const bool morph_ok = EvaluatePulseMorphologyLocked(sample_ts_ns, &peak_z, &peak_ts);
        backtap_.pulse_count = 0U;
        backtap_.cur_pulse_peak_z = 0.0f;
        if (!morph_ok) {
            if (peak_z >= kBackTapPulseEnterThresh) {
                backtap_.total_morph_rejected++;
            }
            return;
        }

        /* Absorb single-tap mechanical bipolar rebound (< 75ms after primary peak) */
        if (backtap_.pending_cand.active &&
            (peak_ts - backtap_.pending_cand.peak_ts_ns) < kBackTapRefractoryNs) {
            if (peak_z > backtap_.pending_cand.peak_z) {
                backtap_.pending_cand.peak_z = peak_z;
            }
            return;
        }
        if (backtap_.last_accepted_peak_ts_ns > 0LL &&
            (peak_ts - backtap_.last_accepted_peak_ts_ns) < kBackTapRefractoryNs) {
            return;
        }

        /* Pre-150ms strict motion & gravity-tilt silence gate */
        if (HasMotionFreezeInWindowLocked(backtap_.cur_pulse_start_ts_ns - kBackTapPreMotionNs,
                                          sample_ts_ns,
                                          backtap_.cur_pulse_start_gx,
                                          backtap_.cur_pulse_start_gy,
                                          backtap_.cur_pulse_start_gz)) {
            ResetBackTapPendingLocked();
            backtap_.total_motion_frozen++;
            backtap_.total_suppressed++;
            return;
        }

        if (peak_ts < backtap_.trigger_cool_until_ts_ns) {
            backtap_.total_suppressed++;
            return;
        }

        /* If an older candidate was waiting >= 80ms, promote it first before staging this new tap */
        if (backtap_.pending_cand.active) {
            TryPromoteCandidateLocked(peak_ts);
        }

        /* Stage candidate for post-80ms motion-silence confirmation */
        backtap_.pending_cand.active = true;
        backtap_.pending_cand.peak_ts_ns = peak_ts;
        backtap_.pending_cand.confirm_at_ts_ns = peak_ts + kBackTapPostMotionNs;
        backtap_.pending_cand.peak_z = peak_z;
        backtap_.pending_cand.ref_gx = backtap_.cur_pulse_start_gx;
        backtap_.pending_cand.ref_gy = backtap_.cur_pulse_start_gy;
        backtap_.pending_cand.ref_gz = backtap_.cur_pulse_start_gz;
    }

    void FlushPendingBackTapAt(int64_t now_ts_ns) noexcept
    {
        uint32_t fire_taps = 0U;
        float fire_peak = 0.0f;
        int64_t fire_ts = 0LL;
        BackTapAction fire_act = BackTapAction::kNone;
        bool fire_act_en = true;
        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        {
            std::lock_guard<std::mutex> lk(mu_);
            RefreshBackTapConfigLocked(mono_now);
            TryPromoteCandidateLocked(now_ts_ns);

            if (backtap_.pending_triple_fire) {
                backtap_.pending_triple_fire = false;
                fire_taps = 3U;
                fire_peak = backtap_.pending_triple_peak_z;
                fire_ts = backtap_.pending_triple_boot_ts_ns;
                fire_act = backtap_.triple_action;
                fire_act_en = backtap_.action_enabled;
            } else if (backtap_.tap_count == 2U &&
                       !backtap_.pending_cand.active &&
                       !backtap_.in_pulse &&
                       (now_ts_ns - backtap_.last_valid_tap_ts_ns) >= kBackTapConfirmNs) {
                fire_taps = 2U;
                fire_peak = backtap_.pending_peak_z;
                fire_ts = backtap_.pending_boot_ts_ns;
                fire_act = backtap_.double_action;
                fire_act_en = backtap_.action_enabled;
                backtap_.tap_count = 0U;
                backtap_.trigger_cool_until_ts_ns = now_ts_ns + kBackTapTriggerCoolNs;
                backtap_.total_double_taps++;
            } else if (backtap_.tap_count == 1U &&
                       !backtap_.pending_cand.active &&
                       !backtap_.in_pulse &&
                       (now_ts_ns - backtap_.last_valid_tap_ts_ns) > kBackTapMaxGapNs) {
                backtap_.tap_count = 0U;
            }
        }
        if (fire_taps >= 2U) {
            EmitBackTapEvent(fire_taps, fire_peak, fire_ts, fire_act, fire_act_en);
        }
    }

    void FlushPendingBackTap() noexcept
    {
        int64_t now_ts = NowNs(CLOCK_BOOTTIME);
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (backtap_.last_sample_ts_ns > now_ts) {
                now_ts = backtap_.last_sample_ts_ns;
            }
        }
        FlushPendingBackTapAt(now_ts);
    }

    static BridgeCallbackObject *CallbackFromSubObj(void *refbase_ptr) noexcept
    {
        uint8_t *p = static_cast<uint8_t *>(refbase_ptr);
        return reinterpret_cast<BridgeCallbackObject *>(p - offsetof(BridgeCallbackObject, refbase_storage));
    }

private:
    struct ClientConn {
        int fd;
        uid_t uid;
        pid_t pid;
        bool subscribed;
        int32_t group_id;
    };

    using FnGetSubHal21 = void *(*)(uint32_t *version);
    using FnSubHalActivate = HidlReturnResult (*)(void *self, int32_t sensor_handle, bool enabled);
    using FnSubHalBatch = HidlReturnResult (*)(void *self, int32_t sensor_handle, int64_t sampling_ns, int64_t report_ns);
    using FnSubHalFlush = HidlReturnResult (*)(void *self, int32_t sensor_handle);
    using FnSubHalGetSensorsList = HidlReturnVoid (*)(void *self, const Libcxx1FuncSensorList &cb);
    using FnSubHalInitialize = HidlReturnResult (*)(void *self, void *const *sp_callback);

    static constexpr size_t kSlotActivate = 0x78U / sizeof(void *);         /* 15 */
    static constexpr size_t kSlotBatch = 0x88U / sizeof(void *);            /* 17 */
    static constexpr size_t kSlotFlush = 0x90U / sizeof(void *);            /* 18 */
    static constexpr size_t kSlotGetSensorsList21 = 0xb8U / sizeof(void *); /* 23 */
    static constexpr size_t kSlotInitialize = 0xd8U / sizeof(void *);       /* 27 */

    static void RefBaseDtor0(void *refbase_ptr) noexcept
    {
        BridgeCallbackObject *obj = CallbackFromSubObj(refbase_ptr);
        if (obj->ref_fns.refbase_dtor != nullptr) {
            obj->ref_fns.refbase_dtor(refbase_ptr);
        }
    }

    static void RefBaseDtor1(void *refbase_ptr) noexcept
    {
        BridgeCallbackObject *obj = CallbackFromSubObj(refbase_ptr);
        if (obj->ref_fns.refbase_dtor != nullptr) {
            obj->ref_fns.refbase_dtor(refbase_ptr);
        }
        delete obj;
    }

    static void RefBaseOnFirstRef(void *) noexcept {}
    static void RefBaseOnLastStrongRef(void *, const void *) noexcept {}
    static bool RefBaseOnIncStrongAttempted(void *, uint32_t, const void *) noexcept { return true; }
    static void RefBaseOnLastWeakRef(void *, const void *) noexcept {}

    static RefBaseVtableBlock &RefBaseVtable() noexcept
    {
        static RefBaseVtableBlock vt = {{
            reinterpret_cast<void *>(&RefBaseDtor0),
            reinterpret_cast<void *>(&RefBaseDtor1),
            reinterpret_cast<void *>(&RefBaseOnFirstRef),
            reinterpret_cast<void *>(&RefBaseOnLastStrongRef),
            reinterpret_cast<void *>(&RefBaseOnIncStrongAttempted),
            reinterpret_cast<void *>(&RefBaseOnLastWeakRef),
        }};
        return vt;
    }

    static void CbUnusedMethod() noexcept {}

    static void CbPostEvents(BridgeCallbackObject *cb, const Libcxx1VectorSpan *events_vec,
                             ScopedWakelockAbi /*wakelock_by_ptr_or_value*/ *) noexcept
    {
        if (cb != nullptr && cb->server != nullptr) {
            cb->server->HandleSubHalEvents(events_vec);
        }
    }

    static ScopedWakelockAbi CbCreateScopedWakelock(BridgeCallbackObject *cb, bool lock) noexcept
    {
        (void)lock;
        ScopedWakelockAbi wl {};
        if (cb != nullptr && cb->ref_fns.wakelock_ctor != nullptr) {
            cb->ref_fns.wakelock_ctor(&wl, nullptr, false);
        }
        return wl;
    }

    static BridgeCallbackVtableBlock &CallbackVtable() noexcept
    {
        static BridgeCallbackVtableBlock blk = []() {
            BridgeCallbackVtableBlock b {};
            b.vbase_offset = static_cast<int64_t>(offsetof(BridgeCallbackObject, refbase_storage));
            b.top_offset = 0;
            b.rtti = nullptr;
            for (size_t i = 0; i < 20U; ++i) {
                b.slots[i] = reinterpret_cast<void *>(&CbUnusedMethod);
            }
            /* IHalProxyCallback slots verified in xr_sensor_hal.so:0x299ac (+0x88) and 0x299cc (+0x80) */
            b.slots[0x80U / sizeof(void *)] = reinterpret_cast<void *>(&CbPostEvents);
            b.slots[0x88U / sizeof(void *)] = reinterpret_cast<void *>(&CbCreateScopedWakelock);
            return b;
        }();
        return blk;
    }

    BridgeCallbackObject *CreateCallbackObject() noexcept
    {
        BridgeCallbackObject *obj = new (std::nothrow) BridgeCallbackObject{};
        if (obj == nullptr) {
            return nullptr;
        }
        obj->vptr = CallbackVtable().slots;
        obj->server = this;
        std::memset(obj->refbase_storage, 0, sizeof(obj->refbase_storage));

        obj->ref_fns.utils_dl = ::dlopen("libutils.so", RTLD_NOLOAD | RTLD_LAZY);
        obj->ref_fns.wakelock_dl = ::dlopen("android.hardware.sensors@2.0-ScopedWakelock.so", RTLD_NOLOAD | RTLD_LAZY);

        if (obj->ref_fns.utils_dl != nullptr) {
            obj->ref_fns.refbase_ctor = reinterpret_cast<void (*)(void *)>(
                ::dlsym(obj->ref_fns.utils_dl, "_ZN7android7RefBaseC2Ev"));
            obj->ref_fns.refbase_dtor = reinterpret_cast<void (*)(void *)>(
                ::dlsym(obj->ref_fns.utils_dl, "_ZN7android7RefBaseD2Ev"));
            obj->ref_fns.refbase_inc_strong = reinterpret_cast<void (*)(const void *, const void *)>(
                ::dlsym(obj->ref_fns.utils_dl, "_ZNK7android7RefBase9incStrongEPKv"));
            obj->ref_fns.refbase_dec_strong = reinterpret_cast<void (*)(const void *, const void *)>(
                ::dlsym(obj->ref_fns.utils_dl, "_ZNK7android7RefBase9decStrongEPKv"));
        }
        if (obj->ref_fns.wakelock_dl != nullptr) {
            obj->ref_fns.wakelock_ctor = reinterpret_cast<void (*)(void *, void *, bool)>(
                ::dlsym(obj->ref_fns.wakelock_dl,
                        "_ZN7android8hardware7sensors4V2_014implementation14ScopedWakelockC2EPNS3_25IScopedWakelockRefCounterEb"));
        }

        if (obj->ref_fns.refbase_ctor != nullptr && obj->ref_fns.refbase_inc_strong != nullptr &&
            obj->ref_fns.refbase_dec_strong != nullptr && obj->ref_fns.refbase_dtor != nullptr) {
            obj->ref_fns.refbase_ctor(obj->refbase_storage);
            *reinterpret_cast<void **>(obj->refbase_storage) = RefBaseVtable().slots;
            obj->ref_fns.refbase_inc_strong(obj->refbase_storage, obj);
        } else {
            obj->fallback_strong.store(1, std::memory_order_release);
        }
        return obj;
    }

    void ReleaseCallbackObject(BridgeCallbackObject *obj) noexcept
    {
        if (obj == nullptr) {
            return;
        }
        if (obj->ref_fns.refbase_dec_strong != nullptr) {
            obj->ref_fns.refbase_dec_strong(obj->refbase_storage, obj);
        } else {
            if (obj->fallback_strong.fetch_sub(1, std::memory_order_acq_rel) <= 1) {
                delete obj;
            }
        }
    }

    void **SubHalVtable() const noexcept
    {
        return (subhal_iface_ != nullptr) ? *reinterpret_cast<void ***>(subhal_iface_) : nullptr;
    }

    int32_t CallSubHalActivate(int32_t handle, bool enabled) noexcept
    {
        void **vt = SubHalVtable();
        if (vt == nullptr || vt[kSlotActivate] == nullptr) {
            return -ENOSYS;
        }
        auto fn = reinterpret_cast<FnSubHalActivate>(vt[kSlotActivate]);
        HidlReturnResult ret = fn(subhal_iface_, handle, enabled);
        return (ret.val == 0) ? 0 : -EIO;
    }

    int32_t CallSubHalBatch(int32_t handle, int64_t sampling_ns, int64_t report_ns) noexcept
    {
        void **vt = SubHalVtable();
        if (vt == nullptr || vt[kSlotBatch] == nullptr) {
            return -ENOSYS;
        }
        auto fn = reinterpret_cast<FnSubHalBatch>(vt[kSlotBatch]);
        HidlReturnResult ret = fn(subhal_iface_, handle, sampling_ns, report_ns);
        return (ret.val == 0) ? 0 : -EIO;
    }

    int32_t CallSubHalFlush(int32_t handle) noexcept
    {
        void **vt = SubHalVtable();
        if (vt == nullptr || vt[kSlotFlush] == nullptr) {
            return -ENOSYS;
        }
        auto fn = reinterpret_cast<FnSubHalFlush>(vt[kSlotFlush]);
        HidlReturnResult ret = fn(subhal_iface_, handle);
        return (ret.val == 0) ? 0 : -EIO;
    }

    bool PackSubHalEventLocked(const RuntimeSensor *rt, const Event2_1Abi &hev,
                               int64_t fallback_ts, int64_t mono_now,
                               struct dijun_sensor_event_wire *out) noexcept
    {
        if (rt == nullptr || out == nullptr) {
            return false;
        }
        struct dijun_sensor_event_wire w {};
        w.sensor_id = rt->meta.sensor_id;
        w.version = 1;
        w.timestamp_ns = (hev.timestamp > 0) ? hev.timestamp : fallback_ts;
        w.option = rt->option;
        w.mode = rt->mode;

        switch (rt->meta.sensor_id) {
            case DIJUN_OHOS_SENSOR_ACCELEROMETER:
            case DIJUN_OHOS_SENSOR_GYROSCOPE:
            case DIJUN_OHOS_SENSOR_MAGNETIC_FIELD:
            case DIJUN_OHOS_SENSOR_ORIENTATION:
            case DIJUN_OHOS_SENSOR_GRAVITY:
            case DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION: {
                float vec3[3] {};
                std::memcpy(vec3, hev.payload, sizeof(vec3));
                int8_t raw_status = 0;
                std::memcpy(&raw_status, hev.payload + 12U, sizeof(raw_status));
                const uint32_t acc = (raw_status < 0)
                                         ? 0U
                                         : (raw_status > 3 ? 3U : static_cast<uint32_t>(raw_status));
                w.option = acc;
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD) {
                    fusion_.last_mag_accuracy = acc;
                    fusion_.has_mag_accuracy = true;
                }
                w.values[0] = IsFiniteFloat(vec3[0]) ? vec3[0] : 0.0f;
                w.values[1] = IsFiniteFloat(vec3[1]) ? vec3[1] : 0.0f;
                w.values[2] = IsFiniteFloat(vec3[2]) ? vec3[2] : 0.0f;
                w.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR: {
                float norm_q[4] {};
                NormalizeSubHalQuaternion(hev.payload, norm_q);
                w.values[0] = norm_q[0];
                w.values[1] = norm_q[1];
                w.values[2] = norm_q[2];
                w.values[3] = norm_q[3];
                w.data_len = 4U * sizeof(float);
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ROTATION_VECTOR) {
                    std::memcpy(fusion_.last_quat, norm_q, sizeof(norm_q));
                    fusion_.has_rotv = true;
                }
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR) {
                    w.option = 3U;
                } else if (fusion_.has_mag_accuracy) {
                    w.option = fusion_.last_mag_accuracy;
                } else {
                    float heading_err = -1.0f;
                    std::memcpy(&heading_err, hev.payload + 16U, sizeof(heading_err));
                    if (IsFiniteFloat(heading_err) && heading_err >= 0.0f) {
                        w.option = (heading_err <= 0.27f) ? 3U : ((heading_err <= 0.62f) ? 2U : ((heading_err <= 1.05f) ? 1U : 0U));
                    } else {
                        w.option = 3U;
                    }
                }
                break;
            }
            case DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED:
            case DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED:
            case DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED: {
                float vec6[6] {};
                std::memcpy(vec6, hev.payload, sizeof(vec6));
                for (size_t k = 0U; k < 6U; ++k) {
                    w.values[k] = IsFiniteFloat(vec6[k]) ? vec6[k] : 0.0f;
                }
                w.data_len = 6U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_AMBIENT_LIGHT: {
                float lux = 0.0f;
                std::memcpy(&lux, hev.payload, sizeof(lux));
                if (IsFiniteFloat(lux) && lux >= 0.0f) {
                    als_aux_.primary_has_sample = true;
                    als_aux_.primary_last_mono_ns = mono_now;
                    als_aux_.primary_last_lux = lux;
                    if (lux >= 0.01f) {
                        als_aux_.primary_last_nonzero_mono_ns = mono_now;
                    }
                    NoteFrontCalibSampleLocked(lux, mono_now, true);
                }
                if (als_aux_.fallback_enabled) {
                    struct dijun_sensor_event_wire fused_w {};
                    if (MaybeBuildAuxFusedAlsLocked(hev.timestamp, fallback_ts, mono_now, &fused_w)) {
                        w = fused_w;
                        break;
                    }
                    return false;
                }
                const bool lux_valid = IsFiniteFloat(lux) && (lux >= 0.0f);
                const float cal_lux = lux_valid ? CompressHighLux(CalibrateFrontUnderDisplayLux(lux)) : 0.0f;
                w.values[0] = cal_lux;
                w.values[1] = als_aux_.last_cct_kelvin;
                /* HMOS libbrightness_wrapper UpdateMultipleLuxBuffer (0xbfa88..0xbfb6c) tests bit 1 */
                w.values[2] = lux_valid ? 2.0f : 0.0f;
                w.data_len = 3U * sizeof(float);
                als_aux_.has_emitted = true;
                als_aux_.front_emitted_in_session = true;
                als_aux_.last_emitted_lux = w.values[0];
                als_aux_.last_emit_mono_ns = mono_now;
                als_aux_.persistent_front_valid = true;
                als_aux_.persistent_front_lux = w.values[0];
                als_aux_.persistent_front_cct = als_aux_.last_cct_kelvin;
                als_aux_.persistent_front_mono_ns = mono_now;
                if (als_aux_.bootstrap_awaiting_real_hw) {
                    if (als_aux_.stale_bootstrap) {
                        als_aux_.color_force_override = true;
                    }
                    als_aux_.bootstrap_awaiting_real_hw = false;
                    als_aux_.stale_bootstrap = false;
                }
                break;
            }
            case DIJUN_OHOS_SENSOR_COLOR: {
                if (!CanEmitColorLocked(mono_now)) {
                    return false;
                }
                float vals[2] {};
                std::memcpy(vals, hev.payload, sizeof(vals));
                const float raw_lux = (IsFiniteFloat(vals[0]) && vals[0] >= 0.0f) ? vals[0] : 0.0f;
                const float cct_k = (IsFiniteFloat(vals[1]) && vals[1] >= 1000.0f && vals[1] <= 25000.0f)
                                        ? vals[1]
                                        : als_aux_.last_cct_kelvin;
                const float front_lux = als_aux_.has_emitted
                                            ? als_aux_.last_emitted_lux
                                            : (als_aux_.persistent_front_valid
                                                   ? als_aux_.persistent_front_lux
                                                   : CalibrateFrontUnderDisplayLux(raw_lux));
                const float back_lux = ResolveBackLuxForColorLocked(mono_now, front_lux);
                FillColorEventPayload(w, cct_k, front_lux, back_lux);
                als_aux_.last_color_emit_mono_ns = mono_now;
                als_aux_.last_color_back_lux = back_lux;
                als_aux_.color_deferred_until_front = false;
                break;
            }
            case DIJUN_OHOS_SENSOR_BAROMETER: {
                float vals[2] {};
                std::memcpy(vals, hev.payload, sizeof(vals));
                if (!IsFiniteFloat(vals[0]) || vals[0] <= 0.0f) {
                    /* Drop unready 0.0 hPa warm-up sentinel frame so first-event logs actual pressure */
                    return false;
                }
                float hpa = vals[0];
                if (hpa > 2000.0f && hpa <= 120000.0f) {
                    hpa /= 100.0f; /* Normalize Pa -> hPa */
                }
                if (hpa < 200.0f || hpa > 1200.0f) {
                    return false;
                }
                w.values[0] = hpa;
                w.values[1] = (IsFiniteFloat(vals[1]) && vals[1] != 0.0f) ? vals[1] : 25.0f;
                w.data_len = 2U * sizeof(float);
                /* Rate-limited atomic ISA altitude snapshot for indoor NLP altitude calibration */
                if ((als_aux_.baro_export_mono_ns <= 0LL) ||
                    ((mono_now - als_aux_.baro_export_mono_ns) >= 5000000000LL) ||
                    (AbsDiff(hpa, als_aux_.baro_export_last_hpa) >= 0.30f)) {
                    const char *bpath = ::getenv("DIJUN_GNSS_BARO_ALT_PATH");
                    if (bpath == nullptr || bpath[0] == '\0') {
                        bpath = kDefaultBaroAltPath;
                    }
                    char tmp_p[280] {};
                    int tn = std::snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%d",
                                           bpath, static_cast<int>(::getpid()));
                    if (tn > 0 && static_cast<size_t>(tn) < sizeof(tmp_p)) {
                        int bfd = ::open(tmp_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                        if (bfd >= 0) {
                            char lbuf[64] {};
                            int ln = std::snprintf(lbuf, sizeof(lbuf), "%.2f,%.1f,%lld\n",
                                                   hpa, ComputeIsaAltitudeMeters(hpa),
                                                   static_cast<long long>(mono_now / 1000000000LL));
                            if (ln > 0) {
                                ssize_t wr = ::write(bfd, lbuf, static_cast<size_t>(ln));
                                (void)wr;
                            }
                            ::close(bfd);
                            if (::rename(tmp_p, bpath) != 0) {
                                (void)::unlink(tmp_p);
                            }
                        }
                    }
                    als_aux_.baro_export_mono_ns = mono_now;
                    als_aux_.baro_export_last_hpa = hpa;
                }
                break;
            }
            case DIJUN_OHOS_SENSOR_PEDOMETER: {
                uint64_t raw_steps = 0ULL;
                std::memcpy(&raw_steps, hev.payload, sizeof(raw_steps));
                if (pedometer_.has_baseline && raw_steps < pedometer_.last_raw_steps) {
                    pedometer_.step_offset = pedometer_.max_emitted_steps;
                }
                pedometer_.last_raw_steps = raw_steps;
                pedometer_.has_baseline = true;
                uint64_t total_steps = pedometer_.step_offset + raw_steps;
                if (total_steps < pedometer_.max_emitted_steps) {
                    total_steps = pedometer_.max_emitted_steps;
                }
                pedometer_.max_emitted_steps = total_steps;
                w.values[0] = static_cast<float>(total_steps);
                w.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_PROXIMITY: {
                float val = 5.0f;
                std::memcpy(&val, hev.payload, sizeof(val));
                const float near_thresh = (rt->meta.max_range > 1.0f && rt->meta.max_range <= 10.0f)
                                              ? (rt->meta.max_range * 0.5f)
                                              : 1.0f;
                const bool near = IsFiniteFloat(val) && (val >= 0.0f) && (val < near_thresh);
                /* Exact .115 libpowermgrservice.z.so:0xb2b38 proximity contract:
                 * fcvtzs w20, s0 -> 0=OnClose (screen off), 5=OnAway (wake), dataLen=4B */
                w.values[0] = near ? 0.0f : 5.0f;
                w.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_HALL: {
                float val = 1.0f;
                std::memcpy(&val, hev.payload, sizeof(val));
                if (IsHallCoverLockEnabled() && rt->android_type != 36) {
                    w.values[0] = (IsFiniteFloat(val) && val <= 0.0f) ? 0.0f : 1.0f;
                } else {
                    /* SENS-BUG-04: dijun bar-phone anti-false-lock guard (1.0f = cover open) */
                    w.values[0] = 1.0f;
                }
                w.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_SAR:
            case DIJUN_OHOS_SENSOR_SIGNIFICANT_MOTION:
            case DIJUN_OHOS_SENSOR_PEDOMETER_DETECTION:
            case DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION:
            default: {
                float val = 0.0f;
                std::memcpy(&val, hev.payload, sizeof(val));
                w.values[0] = IsFiniteFloat(val) ? val : 0.0f;
                w.data_len = sizeof(float);
                break;
            }
        }
        *out = w;
        return true;
    }

    void LogSubHalSampleLocked(RuntimeSensor *rt, const struct dijun_sensor_event_wire &w) noexcept
    {
        if (rt == nullptr) {
            return;
        }
        if (!rt->first_event_logged) {
            rt->first_event_logged = true;
            BridgeDiagLog("subhal-first id=%d h=%d len=%u v=(%.4f,%.4f,%.4f,%.4f)",
                          w.sensor_id, rt->subhal_handle, w.data_len,
                          w.values[0], w.values[1], w.values[2], w.values[3]);
        }
        if (w.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT &&
            !rt->als_nonzero_logged && IsFiniteFloat(w.values[0]) && w.values[0] >= 0.01f) {
            rt->als_nonzero_logged = true;
            BridgeDiagLog("subhal-als-nonzero lux=%.4f cct=%.1f conf=%.1f",
                          w.values[0], w.values[1], w.values[2]);
        }
        if (w.sensor_id == DIJUN_OHOS_SENSOR_BAROMETER &&
            !rt->baro_valid_logged && w.values[0] >= 200.0f && w.values[0] <= 1200.0f) {
            rt->baro_valid_logged = true;
            BridgeDiagLog("subhal-baro-valid hpa=%.3f alt_m=%.1f temp_c=%.1f",
                          w.values[0], ComputeIsaAltitudeMeters(w.values[0]), w.values[1]);
        }
    }

    void InitCatalog() noexcept
    {
        const bool mock_flag = (cfg_.requested_backend == 1);
        auto set_s = [&](size_t idx, const char *nm, const char *vnd, const char *fw, const char *hw,
                         int32_t id, float range, float acc, float pwr, int64_t min_d, int64_t max_d, uint32_t fifo) {
            RuntimeSensor &r = sensors_[idx];
            std::memset(&r, 0, sizeof(r));
            CopyStr(r.meta.sensor_name, sizeof(r.meta.sensor_name), nm);
            CopyStr(r.meta.vendor_name, sizeof(r.meta.vendor_name), vnd);
            CopyStr(r.meta.firmware_ver, sizeof(r.meta.firmware_ver), fw);
            CopyStr(r.meta.hardware_ver, sizeof(r.meta.hardware_ver), hw);
            r.meta.sensor_type_id = id;
            r.meta.sensor_id = id;
            r.meta.max_range = range;
            r.meta.accuracy = acc;
            r.meta.power = pwr;
            r.meta.min_delay_ns = min_d;
            r.meta.max_delay_ns = max_d;
            r.meta.fifo_max_events = fifo;
            r.meta.is_mock = mock_flag ? 1U : 0U;
            r.enabled = false;
            r.has_subhal = false;
            r.alias_uses_rotv = false;
            r.derived_from_rotv = false;
            r.derived_from_accmag = false;
            r.first_event_logged = false;
            r.als_nonzero_logged = false;
            r.subhal_handle = -1;
            r.android_type = 0;
            r.subhal_flags = 0U;
            r.sampling_ns = (min_d > 0) ? min_d : 20000000LL;
            r.report_ns = 0LL;
            r.mode = DIJUN_SENSOR_MODE_REALTIME;
            r.option = 0U;
            r.next_due_mono_ns = 0LL;
            r.emitted_count = 0ULL;
        };

        set_s(0,  "LSM6DSV320X Accelerometer", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
              DIJUN_OHOS_SENSOR_ACCELEROMETER, 156.9064f, 0.004788f, 0.19f, 2500000LL, 200000000LL, 4096U);
        set_s(1,  "LSM6DSV320X Gyroscope", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
              DIJUN_OHOS_SENSOR_GYROSCOPE, 34.906585f, 0.001222f, 0.65f, 2500000LL, 200000000LL, 4096U);
        set_s(2,  "TCS3720 Ambient Light Sensor", "ams-OSRAM", "2.1.0", "O1-TCS3720-ALS",
              DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 65535.0f, 0.1f, 0.12f, 10000000LL, 1000000000LL, 0U);
        set_s(3,  "ict1531x Magnetometer", "TDK", "1.0.2", "O1-ICT1531X",
              DIJUN_OHOS_SENSOR_MAGNETIC_FIELD, 3000.0f, 0.15f, 0.25f, 20000000LL, 200000000LL, 512U);
        set_s(4,  "SPL07 Barometer", "Goertek", "1.0.1", "O1-SPL07",
              DIJUN_OHOS_SENSOR_BAROMETER, 1100.0f, 0.001f, 0.05f, 40000000LL, 1000000000LL, 256U);
        set_s(5,  "SIP2326 Hall Sensor", "SiliconMit", "1.0.0", "O1-SIP2326",
              DIJUN_OHOS_SENSOR_HALL, 1.0f, 1.0f, 0.01f, 0LL, 0LL, 0U);
        set_s(6,  "TCS3720 Proximity Sensor", "ams-OSRAM", "2.1.0", "O1-TCS3720-PROX",
              DIJUN_OHOS_SENSOR_PROXIMITY, 5.0f, 5.0f, 0.15f, 100000000LL, 1000000000LL, 0U);
        set_s(7,  "TCS3720 Color Sensor", "ams-OSRAM", "2.1.0", "O1-TCS3720-CCT",
              DIJUN_OHOS_SENSOR_COLOR, 65535.0f, 1.0f, 0.12f, 100000000LL, 1000000000LL, 0U);
        set_s(8,  "XRING SAR Sensor", "XRING-SensorHub", "4.0.5", "O1-SHUB-SAR",
              DIJUN_OHOS_SENSOR_SAR, 5.0f, 1.0f, 0.05f, 0LL, 0LL, 0U);
        set_s(9,  "XRING Orientation", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_ORIENTATION, 360.0f, 0.01f, 0.90f, 5000000LL, 200000000LL, 256U);
        set_s(10, "XRING Gravity", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_GRAVITY, 19.6133f, 0.004788f, 0.45f, 5000000LL, 200000000LL, 256U);
        set_s(11, "XRING Linear Acceleration", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION, 156.9064f, 0.004788f, 0.45f, 5000000LL, 200000000LL, 256U);
        set_s(12, "XRING Rotation Vector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_ROTATION_VECTOR, 1.0f, 0.001f, 0.90f, 5000000LL, 200000000LL, 256U);
        set_s(13, "ict1531x Uncalibrated Magnetometer", "TDK", "1.0.2", "O1-ICT1531X",
              DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED, 3000.0f, 0.15f, 0.25f, 20000000LL, 200000000LL, 512U);
        set_s(14, "XRING Game Rotation Vector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR, 1.0f, 0.001f, 0.70f, 5000000LL, 200000000LL, 256U);
        set_s(15, "LSM6DSV320X Uncalibrated Gyroscope", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
              DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED, 34.906585f, 0.001222f, 0.65f, 2500000LL, 200000000LL, 4096U);
        set_s(16, "XRING Significant Motion", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_SIGNIFICANT_MOTION, 1.0f, 1.0f, 0.03f, 0LL, 0LL, 0U);
        set_s(17, "XRING Step Detector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_PEDOMETER_DETECTION, 1.0f, 1.0f, 0.03f, 0LL, 0LL, 0U);
        set_s(18, "XRING Step Counter", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_PEDOMETER, 4294967296.0f, 1.0f, 0.03f, 0LL, 0LL, 0U);
        set_s(19, "XRING Geomagnetic Rotation Vector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR, 1.0f, 0.001f, 0.45f, 10000000LL, 200000000LL, 256U);
        set_s(20, "XRING Device Orientation", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION, 3.0f, 1.0f, 0.05f, 0LL, 0LL, 0U);
        set_s(21, "LSM6DSV320X Uncalibrated Accelerometer", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
              DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED, 156.9064f, 0.004788f, 0.19f, 2500000LL, 200000000LL, 4096U);
    }

    bool TryLoadXringSubHal() noexcept
    {
        const bool is_default_hal = (std::strcmp(cfg_.subhal_path, kDefaultSubHalPath) == 0);
        if (is_default_hal) {
#if defined(DIJUN_HOST_TEST)
            return false;
#else
            int rfd = ::open("/dev/app_router_hal", O_RDWR | O_CLOEXEC);
            if (rfd < 0) {
                BridgeDiagLog("subhal skip: open(/dev/app_router_hal) errno=%d", errno);
                return false;
            }
            ::close(rfd);
#endif
        }

        void *dl = ::dlopen(cfg_.subhal_path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
        if (dl == nullptr) {
            BridgeDiagLog("subhal dlopen failed: %s", cfg_.subhal_path);
            return false;
        }
        void *sym = ::dlsym(dl, "sensorsHalGetSubHal_2_1");
        if (sym == nullptr) {
            ::dlclose(dl);
            return false;
        }

        uint32_t subhal_ver = 0U;
        auto get_subhal = reinterpret_cast<FnGetSubHal21>(sym);
        void *iface = get_subhal(&subhal_ver);
        if (iface == nullptr || (subhal_ver & kSubHal21VersionMajorMask) != kSubHal21ExpectedMajor) {
            ::dlclose(dl);
            return false;
        }

        void **vt = *reinterpret_cast<void ***>(iface);
        if (vt == nullptr || vt[kSlotInitialize] == nullptr || vt[kSlotGetSensorsList21] == nullptr) {
            ::dlclose(dl);
            return false;
        }

        BridgeCallbackObject *cb_obj = CreateCallbackObject();
        if (cb_obj == nullptr) {
            ::dlclose(dl);
            return false;
        }

        subhal_dl_ = dl;
        subhal_fn_ = sym;
        subhal_iface_ = iface;
        cb_obj_ = cb_obj;

        void *cb_raw_ptr = static_cast<void *>(cb_obj);
        auto init_fn = reinterpret_cast<FnSubHalInitialize>(vt[kSlotInitialize]);
        HidlReturnResult init_ret = init_fn(iface, &cb_raw_ptr);
        if (init_ret.val != 0) {
            TeardownSubHal();
            return false;
        }

        std::vector<SensorInfo2_1Abi> listed;
        std::vector<char> str_arena;
        HidlSensorListCallable callable {g_callable_vtable, &listed, &str_arena};
        Libcxx1FuncSensorList fn_arg {};
        fn_arg.f_ptr = &callable;

        auto list_fn = reinterpret_cast<FnSubHalGetSensorsList>(vt[kSlotGetSensorsList21]);
        (void)list_fn(iface, fn_arg);

        size_t mapped_count = 0U;
        {
            std::lock_guard<std::mutex> lk(mu_);
            const bool prev_prox_init = als_aux_.prox_initialized;
            const bool prev_prox_near = als_aux_.prox_near;
            als_aux_ = AlsAuxHandles{};
            als_aux_.fallback_enabled = IsAuxAlsFallbackEnabledEnv();
            als_aux_.prox_initialized = prev_prox_init;
            als_aux_.prox_near = prev_prox_near;
            fusion_.has_rotv = false;
            for (const auto &info : listed) {
                const char *nm = str_arena.data() + reinterpret_cast<uintptr_t>(info.name.mBuffer);
                const char *vn = str_arena.data() + reinterpret_cast<uintptr_t>(info.vendor.mBuffer);
                const char *ts = str_arena.data() + reinterpret_cast<uintptr_t>(info.typeAsString.mBuffer);

                /* Track auxiliary TCS3720 / XRING optical channels for ALS fusion (prefer Non-wakeup handle) */
                AlsAuxChannel *aux_ch = FindAuxChannelByTypeLocked(info.type);
                if (aux_ch != nullptr) {
                    const bool new_wakeup = (info.flags & 1U) != 0U;
                    const bool cur_wakeup = (aux_ch->flags & 1U) != 0U;
                    const bool should_take = (aux_ch->handle < 0) || (cur_wakeup && !new_wakeup);
                    if (should_take) {
                        aux_ch->handle = info.sensorHandle;
                        aux_ch->flags = info.flags;
                        aux_ch->min_delay_ns = (info.minDelay > 0) ? (static_cast<int64_t>(info.minDelay) * 1000LL) : kAlsAuxMinEmitNs;
                        aux_ch->max_delay_ns = (info.maxDelay > 0) ? (static_cast<int64_t>(info.maxDelay) * 1000LL) : 1000000000LL;
                    }
                    BridgeDiagLog("aux-als %s h=%d wakeup=%u picked_h=%d maxRange=%.2f minDelay_us=%d name=%.40s",
                                  aux_ch->label, info.sensorHandle, new_wakeup ? 1U : 0U, aux_ch->handle,
                                  info.maxRange, info.minDelay, nm);
                } else if (info.type == kXrTypeCct) {
                    als_aux_.cct_handle = info.sensorHandle;
                }

                int32_t ohos_id = MapAndroidTypeToOhosId(info.type, ts, nm);
                if (ohos_id < 0) {
                    continue;
                }
                /* SENS-BUG-04: Never let a rear/back light channel claim primary front AMBIENT_LIGHT(5) */
                if (ohos_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT &&
                    (ContainsAsciiNoCase(nm, "back") || ContainsAsciiNoCase(nm, "rear") ||
                     ContainsAsciiNoCase(ts, "back") || ContainsAsciiNoCase(ts, "rear"))) {
                    AlsAuxChannel &bk = als_aux_.channels[kAuxSlotBackLight];
                    if (bk.handle < 0) {
                        bk.handle = info.sensorHandle;
                        bk.flags = info.flags;
                        bk.min_delay_ns = (info.minDelay > 0) ? (static_cast<int64_t>(info.minDelay) * 1000LL) : kAlsAuxMinEmitNs;
                        bk.max_delay_ns = (info.maxDelay > 0) ? (static_cast<int64_t>(info.maxDelay) * 1000LL) : 1000000000LL;
                    }
                    continue;
                }
                RuntimeSensor *rt = FindSensorLocked(ohos_id);
                if (rt == nullptr) {
                    continue;
                }
                const bool new_is_wakeup = (info.flags & 1U) != 0U;
                const bool cur_is_wakeup = (rt->subhal_flags & 1U) != 0U;
                if (rt->has_subhal) {
                    /* For HALL: prefer genuine XRING Hall(33171131/33171101) over HingeAngle(36) */
                    if (ohos_id == DIJUN_OHOS_SENSOR_HALL &&
                        (rt->android_type == kXrTypeHall || rt->android_type == kXrTypeDigitalHall) &&
                        info.type == 36) {
                        continue;
                    }
                    if (ohos_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
                        /* For call proximity: prefer WAKE_UP handle so ear-away wakes screen reliably */
                        if (cur_is_wakeup && !new_is_wakeup) {
                            continue;
                        }
                    } else if (!cur_is_wakeup && new_is_wakeup) {
                        continue; /* prefer non-wakeup primary sensor handle */
                    }
                } else {
                    ++mapped_count;
                }

                rt->has_subhal = true;
                rt->alias_uses_rotv = false;
                rt->derived_from_rotv = false;
                rt->derived_from_accmag = false;
                rt->subhal_handle = info.sensorHandle;
                rt->android_type = info.type;
                rt->subhal_flags = info.flags;
                CopyStr(rt->meta.sensor_name, sizeof(rt->meta.sensor_name), nm);
                CopyStr(rt->meta.vendor_name, sizeof(rt->meta.vendor_name), vn);
                if (ohos_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
                    BridgeDiagLog("prox-catalog h=%d wakeup=%u maxRange=%.2f name=%.40s",
                                  info.sensorHandle, new_is_wakeup ? 1U : 0U, info.maxRange, nm);
                }

                float eff_range = info.maxRange;
                if (ohos_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT &&
                    (!IsFiniteFloat(eff_range) || eff_range <= 1000.0f)) {
                    BridgeDiagLog("als max_range_raw=%.2f -> reported=65535.00 (prevent truncation)",
                                  info.maxRange);
                    eff_range = 65535.0f;
                }
                rt->meta.max_range = eff_range;
                rt->meta.accuracy = info.resolution;
                rt->meta.power = info.power;
                rt->meta.min_delay_ns = (info.minDelay > 0) ? (static_cast<int64_t>(info.minDelay) * 1000LL) : 0LL;
                rt->meta.max_delay_ns = (info.maxDelay > 0) ? (static_cast<int64_t>(info.maxDelay) * 1000LL) : 0LL;
                rt->meta.fifo_max_events = info.fifoMaxEventCount;
                rt->meta.is_mock = 0U;
                BridgeDiagLog("subhal-map ohos=%d <= atype=%d h=%d range=%.2f min_ns=%lld name=%.40s",
                              ohos_id, info.type, info.sensorHandle, eff_range,
                              static_cast<long long>(rt->meta.min_delay_ns), nm);
            }

            /* Alias GEOMAGNETIC_ROTATION_VECTOR(277) onto Rotv(259) if SubHAL did not expose type 20 */
            RuntimeSensor *gm = FindSensorLocked(DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR);
            RuntimeSensor *rv = FindSensorLocked(DIJUN_OHOS_SENSOR_ROTATION_VECTOR);
            if (gm != nullptr && !gm->has_subhal && rv != nullptr && rv->has_subhal) {
                gm->alias_uses_rotv = true;
                gm->subhal_handle = rv->subhal_handle;
                gm->android_type = rv->android_type;
                gm->meta.min_delay_ns = rv->meta.min_delay_ns;
                gm->meta.max_delay_ns = rv->meta.max_delay_ns;
                gm->meta.is_mock = 0U;
                BridgeDiagLog("subhal-alias ohos=277 -> Rotv(ohos=259 h=%d)", rv->subhal_handle);
            }

            /* SENS-BUG-01: Derive ORIENTATION(256) from ROTATION_VECTOR(259) or ACCEL(1)+MAG(6)
             * when OS4 xr_sensor_hal.so omits deprecated Android type 3 */
            RuntimeSensor *ori = FindSensorLocked(DIJUN_OHOS_SENSOR_ORIENTATION);
            RuntimeSensor *acc = FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER);
            RuntimeSensor *mag = FindSensorLocked(DIJUN_OHOS_SENSOR_MAGNETIC_FIELD);
            if (ori != nullptr && !ori->has_subhal) {
                if (rv != nullptr && rv->has_subhal) {
                    ori->derived_from_rotv = true;
                    ori->meta.min_delay_ns = rv->meta.min_delay_ns > 0 ? rv->meta.min_delay_ns : 5000000LL;
                    ori->meta.max_delay_ns = rv->meta.max_delay_ns > 0 ? rv->meta.max_delay_ns : 200000000LL;
                    ori->meta.is_mock = 0U;
                    BridgeDiagLog("subhal-derive ohos=256 <= Rotv(ohos=259 h=%d)", rv->subhal_handle);
                } else if (acc != nullptr && acc->has_subhal && mag != nullptr && mag->has_subhal) {
                    ori->derived_from_accmag = true;
                    ori->meta.min_delay_ns = mag->meta.min_delay_ns > 0 ? mag->meta.min_delay_ns : 20000000LL;
                    ori->meta.max_delay_ns = mag->meta.max_delay_ns > 0 ? mag->meta.max_delay_ns : 200000000LL;
                    ori->meta.is_mock = 0U;
                    BridgeDiagLog("subhal-derive ohos=256 <= Accel(h=%d)+Mag(h=%d)",
                                  acc->subhal_handle, mag->subhal_handle);
                }
            }
        }

        BridgeDiagLog("subhal-ready total_listed=%zu mapped=%zu als_fallback=%d",
                      listed.size(), mapped_count, als_aux_.fallback_enabled ? 1 : 0);
        if (mapped_count == 0U) {
            TeardownSubHal();
            return false;
        }
        return true;
    }

    bool MaybeBuildDerivedOrientationLocked(RuntimeSensor *ori, int32_t trigger_sid,
                                            int64_t sample_ts, int64_t mono_now,
                                            struct dijun_sensor_event_wire *out) noexcept
    {
        if (ori == nullptr || !ori->enabled || ori->has_subhal || out == nullptr) {
            return false;
        }
        float deg[3] {};
        bool have_deg = false;
        if (trigger_sid == DIJUN_OHOS_SENSOR_ROTATION_VECTOR && fusion_.has_rotv) {
            QuaternionToOrientationDeg(fusion_.last_quat, deg);
            have_deg = true;
        } else if (!fusion_.has_rotv &&
                   (trigger_sid == DIJUN_OHOS_SENSOR_ACCELEROMETER ||
                    trigger_sid == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD) &&
                   fusion_.has_acc && fusion_.has_mag) {
            have_deg = AccelMagToOrientationDeg(fusion_.last_acc, fusion_.last_mag, deg);
        }
        if (!have_deg) {
            return false;
        }
        if (ori->sampling_ns > 0LL && ori->last_client_emit_mono_ns > 0LL) {
            const int64_t min_gap = (ori->sampling_ns * 85LL) / 100LL;
            if ((mono_now - ori->last_client_emit_mono_ns) < min_gap) {
                return false;
            }
        }
        ori->last_client_emit_mono_ns = mono_now;
        struct dijun_sensor_event_wire w {};
        w.sensor_id = DIJUN_OHOS_SENSOR_ORIENTATION;
        w.version = 1;
        w.timestamp_ns = sample_ts;
        w.option = fusion_.has_mag_accuracy ? fusion_.last_mag_accuracy : 3U;
        w.mode = ori->mode;
        w.values[0] = deg[0];
        w.values[1] = deg[1];
        w.values[2] = deg[2];
        w.data_len = 3U * sizeof(float);
        *out = w;
        return true;
    }

    void SyncDerivedOrientationDeps() noexcept
    {
        if (active_backend_ != DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        struct DepOp {
            int32_t handle;
            int64_t batch_ns;
            bool need_batch;
            bool need_act;
            bool act_val;
        };
        std::vector<DepOp> ops;
        {
            std::lock_guard<std::mutex> lk(mu_);
            RuntimeSensor *ori = FindSensorLocked(DIJUN_OHOS_SENSOR_ORIENTATION);
            const bool want = (ori != nullptr && ori->enabled && !ori->has_subhal);
            const int64_t req_ns = (ori != nullptr && ori->sampling_ns > 0) ? ori->sampling_ns : 20000000LL;

            auto sync_one = [&](int32_t sid, bool want_dep, bool &internal_flag) {
                RuntimeSensor *dep = FindSensorLocked(sid);
                if (dep == nullptr || !dep->has_subhal || dep->subhal_handle < 0) {
                    return;
                }
                if (want_dep && !internal_flag) {
                    const bool was_needed = IsHandleStillNeededLocked(dep->subhal_handle);
                    internal_flag = true;
                    int64_t min_d = dep->meta.min_delay_ns > 0 ? dep->meta.min_delay_ns : 5000000LL;
                    int64_t b_ns = (dep->enabled && dep->sampling_ns > 0 && dep->sampling_ns < req_ns)
                                       ? dep->sampling_ns
                                       : req_ns;
                    if (sid == DIJUN_OHOS_SENSOR_ACCELEROMETER && backtap_.internal_accel_active &&
                        b_ns > kBackTapAccelDelayNs) {
                        b_ns = kBackTapAccelDelayNs;
                    }
                    if (b_ns < min_d) {
                        b_ns = min_d;
                    }
                    ops.push_back({dep->subhal_handle, b_ns, true, !was_needed, true});
                } else if (!want_dep && internal_flag) {
                    internal_flag = false;
                    const bool still_needed = IsHandleStillNeededLocked(dep->subhal_handle);
                    if (!still_needed) {
                        ops.push_back({dep->subhal_handle, 0LL, false, true, false});
                    }
                }
            };

            const bool want_rotv = want && ori->derived_from_rotv;
            const bool want_acc = want && (ori->derived_from_accmag || !ori->derived_from_rotv);
            const bool want_mag = want && (ori->derived_from_rotv || ori->derived_from_accmag);
            sync_one(DIJUN_OHOS_SENSOR_ROTATION_VECTOR, want_rotv, fusion_.internal_rotv_active);
            sync_one(DIJUN_OHOS_SENSOR_ACCELEROMETER, want_acc, fusion_.internal_acc_active);
            sync_one(DIJUN_OHOS_SENSOR_MAGNETIC_FIELD, want_mag, fusion_.internal_mag_active);
        }
        for (const auto &op : ops) {
            if (op.need_batch) {
                (void)CallSubHalBatch(op.handle, op.batch_ns, 0LL);
            }
            if (op.need_act) {
                (void)CallSubHalActivate(op.handle, op.act_val);
            }
        }
    }

    int64_t ComputeSubHalReprobeDelayNs() const noexcept
    {
        const char *env_ms = ::getenv("DIJUN_SENSOR_REPROBE_INTERVAL_MS");
        if (env_ms != nullptr && env_ms[0] != '\0') {
            long v = ::strtol(env_ms, nullptr, 10);
            if (v >= 10L && v <= 60000L) {
                return static_cast<int64_t>(v) * 1000000LL;
            }
        }
        static constexpr int64_t kBackoffMs[4] = {1000LL, 2000LL, 3000LL, 5000LL};
        size_t idx = (subhal_reprobe_attempts_ < 4U) ? subhal_reprobe_attempts_ : 3U;
        return kBackoffMs[idx] * 1000000LL;
    }

    void ScheduleNextSubHalReprobe(int64_t mono_now) noexcept
    {
        if (cfg_.requested_backend == 1) {
            subhal_reprobe_pending_ = false;
            return;
        }
        subhal_reprobe_pending_ = true;
        next_subhal_reprobe_mono_ns_ = mono_now + ComputeSubHalReprobeDelayNs();
        ++subhal_reprobe_attempts_;
    }

    void ActivateMappedSubHalSubscriptions() noexcept
    {
        struct SubHalReplayOp {
            int32_t handle;
            int64_t sampling_ns;
            int64_t report_ns;
        };
        struct AuxReplayOp {
            size_t idx;
            const char *label;
            int32_t handle;
            int64_t batch_ns;
        };
        std::vector<SubHalReplayOp> ops;
        std::vector<AuxReplayOp> aux_ops;
        {
            std::lock_guard<std::mutex> ulk(uinput_mu_);
            int ufd = EnsureBackTapUinput();
            BridgeDiagLog("backtap-uinput-hotreg fd=%d real=%d", ufd, backtap_uinput_is_real_ ? 1 : 0);
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            active_backend_ = DIJUN_SENSOR_BACKEND_SUBHAL;
            subhal_reprobe_pending_ = false;
            RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
            RuntimeSensor *col_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR);
            const bool want_aux = als_aux_.fallback_enabled &&
                                  ((als_rt != nullptr && als_rt->enabled) ||
                                   (col_rt != nullptr && col_rt->enabled));
            int64_t aux_ref_ns = (als_rt != nullptr && als_rt->sampling_ns > 0)
                                     ? als_rt->sampling_ns
                                     : 100000000LL;
            for (size_t i = 0U; i < kSensorCount; ++i) {
                RuntimeSensor &s = sensors_[i];
                if (!s.enabled || (!s.has_subhal && !s.alias_uses_rotv) || s.subhal_handle < 0) {
                    continue;
                }
                int64_t min_ns = s.meta.min_delay_ns > 0 ? s.meta.min_delay_ns : 1000000LL;
                int64_t def_ns = min_ns > 20000000LL ? min_ns : 20000000LL;
                int64_t eff_ns = s.sampling_ns > 0 ? s.sampling_ns : def_ns;
                if (eff_ns < min_ns) {
                    eff_ns = min_ns;
                }
                if (s.meta.max_delay_ns > 0 && s.meta.max_delay_ns >= min_ns && eff_ns > s.meta.max_delay_ns) {
                    eff_ns = s.meta.max_delay_ns;
                }
                s.sampling_ns = eff_ns;
                s.last_client_emit_mono_ns = 0LL;
                s.first_event_logged = false;

                bool merged = false;
                for (auto &existing : ops) {
                    if (existing.handle == s.subhal_handle) {
                        if (eff_ns < existing.sampling_ns) {
                            existing.sampling_ns = eff_ns;
                        }
                        merged = true;
                        break;
                    }
                }
                if (!merged) {
                    ops.push_back({s.subhal_handle, eff_ns, s.report_ns});
                }
            }
            if (want_aux) {
                for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                    AlsAuxChannel &ch = als_aux_.channels[i];
                    if (ch.handle >= 0 && !ch.activated) {
                        aux_ops.push_back({i, ch.label, ch.handle, ClampAuxBatchNs(ch, aux_ref_ns)});
                    }
                }
            }
        }

        for (const auto &op : ops) {
            (void)CallSubHalBatch(op.handle, op.sampling_ns, op.report_ns);
            int32_t arc = CallSubHalActivate(op.handle, true);
            if (arc == 0) {
                (void)CallSubHalFlush(op.handle);
            }
            BridgeDiagLog("subhal-hot-replay h=%d ns=%lld rc=%d",
                          op.handle, static_cast<long long>(op.sampling_ns), arc);
        }
        for (const auto &aop : aux_ops) {
            (void)CallSubHalBatch(aop.handle, aop.batch_ns, 0LL);
            int32_t arc = CallSubHalActivate(aop.handle, true);
            if (arc == 0) {
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    als_aux_.channels[aop.idx].activated = true;
                }
                (void)CallSubHalFlush(aop.handle);
            }
            BridgeDiagLog("subhal-hot-replay-aux name=%s h=%d rc=%d", aop.label, aop.handle, arc);
        }
        SyncBackTapAccelKeepalive();
        SyncDerivedOrientationDeps();
        WakeSim();
        BridgeDiagLog("subhal-hot-switch sim->subhal attempts=%u replayed=%zu aux=%zu",
                      subhal_reprobe_attempts_, ops.size(), aux_ops.size());
    }

    void TryRecoverSubHalIfNeeded() noexcept
    {
        if (!subhal_reprobe_pending_ || cfg_.requested_backend == 1 ||
            active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        if (next_subhal_reprobe_mono_ns_ > 0LL && mono_now < next_subhal_reprobe_mono_ns_) {
            return;
        }
        if (TryLoadXringSubHal()) {
            ActivateMappedSubHalSubscriptions();
        } else {
            ScheduleNextSubHalReprobe(mono_now);
        }
    }

    void TeardownSubHal() noexcept
    {
        if (subhal_iface_ != nullptr) {
            std::vector<int32_t> active_handles;
            {
                std::lock_guard<std::mutex> lk(mu_);
                for (size_t i = 0U; i < kSensorCount; ++i) {
                    if ((sensors_[i].has_subhal || sensors_[i].alias_uses_rotv) &&
                        sensors_[i].subhal_handle >= 0) {
                        const bool internal_acc =
                            (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER) &&
                            (backtap_.internal_accel_active || fusion_.internal_acc_active);
                        const bool internal_gyr =
                            (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE) &&
                            backtap_.internal_gyro_active;
                        const bool internal_rotv =
                            (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_ROTATION_VECTOR) &&
                            fusion_.internal_rotv_active;
                        const bool internal_mag =
                            (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD) &&
                            fusion_.internal_mag_active;
                        if (sensors_[i].enabled || internal_acc || internal_gyr || internal_rotv || internal_mag) {
                            bool dup = false;
                            for (int32_t h : active_handles) {
                                if (h == sensors_[i].subhal_handle) {
                                    dup = true;
                                    break;
                                }
                            }
                            if (!dup) {
                                active_handles.push_back(sensors_[i].subhal_handle);
                            }
                        }
                    }
                }
                backtap_.internal_accel_active = false;
                backtap_.internal_accel_batched = false;
                backtap_.internal_gyro_active = false;
                backtap_.internal_gyro_batched = false;
                fusion_.internal_rotv_active = false;
                fusion_.internal_acc_active = false;
                fusion_.internal_mag_active = false;
                for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                    if (als_aux_.channels[i].activated && als_aux_.channels[i].handle >= 0) {
                        active_handles.push_back(als_aux_.channels[i].handle);
                        als_aux_.channels[i].activated = false;
                    }
                }
            }
            for (int32_t h : active_handles) {
                (void)CallSubHalActivate(h, false);
            }

            void **vt = SubHalVtable();
            if (vt != nullptr && vt[kSlotInitialize] != nullptr) {
                void *null_cb = nullptr;
                auto init_fn = reinterpret_cast<FnSubHalInitialize>(vt[kSlotInitialize]);
                (void)init_fn(subhal_iface_, &null_cb);
            }
            subhal_iface_ = nullptr;
        }
        if (cb_obj_ != nullptr) {
            BridgeCallbackObject *tmp = cb_obj_;
            cb_obj_ = nullptr;
            ReleaseCallbackObject(tmp);
        }
        if (subhal_dl_ != nullptr) {
            ::dlclose(subhal_dl_);
            subhal_dl_ = nullptr;
            subhal_fn_ = nullptr;
        }
    }

    void AcceptPending() noexcept
    {
        for (;;) {
            int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (cfd < 0) {
                break;
            }
            uid_t peer_uid = 0U;
            pid_t peer_pid = 0;
            if (!CheckPeerCred(cfd, &peer_uid, &peer_pid)) {
                if (!cfg_.quiet) {
                    std::fprintf(stderr, "[sensor-bridge] REJECT unauthorized peer uid=%u pid=%d\n",
                                 static_cast<unsigned>(peer_uid), static_cast<int>(peer_pid));
                }
                ::close(cfd);
                continue;
            }
            std::lock_guard<std::mutex> lk(mu_);
            if (clients_.size() >= kMaxClients) {
                ::close(cfd);
                continue;
            }
            int sndbuf = 262144;
            (void)::setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
            clients_.push_back({cfd, peer_uid, peer_pid, false, 0});
        }
    }

    void RemoveClientLocked(int fd) noexcept
    {
        for (size_t i = 0U; i < clients_.size(); ++i) {
            if (clients_[i].fd == fd) {
                ::close(clients_[i].fd);
                clients_[i] = clients_.back();
                clients_.pop_back();
                return;
            }
        }
    }

    RuntimeSensor *FindSensorLocked(int32_t sensor_id) noexcept
    {
        for (size_t i = 0U; i < kSensorCount; ++i) {
            if (sensors_[i].meta.sensor_id == sensor_id) {
                return &sensors_[i];
            }
        }
        return nullptr;
    }

    RuntimeSensor *FindSensorBySubHalHandleLocked(int32_t subhal_handle) noexcept
    {
        for (size_t i = 0U; i < kSensorCount; ++i) {
            if (sensors_[i].has_subhal && !sensors_[i].alias_uses_rotv &&
                sensors_[i].subhal_handle == subhal_handle) {
                return &sensors_[i];
            }
        }
        return nullptr;
    }

    bool IsHandleStillNeededLocked(int32_t subhal_handle) const noexcept
    {
        for (size_t i = 0U; i < kSensorCount; ++i) {
            if ((sensors_[i].has_subhal || sensors_[i].alias_uses_rotv) &&
                sensors_[i].subhal_handle == subhal_handle) {
                if (sensors_[i].enabled) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER &&
                    (backtap_.internal_accel_active || fusion_.internal_acc_active)) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE &&
                    backtap_.internal_gyro_active) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_ROTATION_VECTOR &&
                    fusion_.internal_rotv_active) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD &&
                    fusion_.internal_mag_active) {
                    return true;
                }
            }
        }
        return false;
    }

    void HandleClientIo(int fd, short revents) noexcept
    {
        if ((revents & (POLLHUP | POLLERR | POLLNVAL)) != 0 && (revents & POLLIN) == 0) {
            std::lock_guard<std::mutex> lk(mu_);
            RemoveClientLocked(fd);
            return;
        }

        uint8_t buf[sizeof(struct dijun_sc_hdr24) + DIJUN_SENSOR_MAX_PAYLOAD];
        ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            }
            std::lock_guard<std::mutex> lk(mu_);
            RemoveClientLocked(fd);
            return;
        }
        if (static_cast<size_t>(n) < sizeof(struct dijun_sc_hdr24)) {
            std::lock_guard<std::mutex> lk(mu_);
            RemoveClientLocked(fd);
            return;
        }

        struct dijun_sc_hdr24 hdr {};
        std::memcpy(&hdr, buf, sizeof(hdr));
        size_t plen = static_cast<size_t>(n) - sizeof(hdr);
        if (hdr.magic != DIJUN_SC_WIRE_MAGIC ||
            hdr.version != DIJUN_SC_WIRE_VERSION ||
            hdr.subsys != DIJUN_SC_SUBSYS_SENSOR ||
            hdr.payload_len != plen) {
            std::lock_guard<std::mutex> lk(mu_);
            RemoveClientLocked(fd);
            return;
        }

        const uint8_t *payload = buf + sizeof(hdr);
        ProcessCommand(fd, hdr, payload, plen);
    }

    void ProcessCommand(int fd, const struct dijun_sc_hdr24 &hdr,
                        const uint8_t *payload, size_t plen) noexcept
    {
        switch (hdr.opcode) {
            case DIJUN_SENSOR_OP_HELLO: {
                struct dijun_sensor_hello_rsp rsp {};
                rsp.backend_kind = active_backend_;
                rsp.sensor_count = static_cast<uint32_t>(kSensorCount);
                CopyStr(rsp.build_tag, sizeof(rsp.build_tag), kBridgeBuildTag);
                (void)SendWireFrame(fd, DIJUN_SENSOR_OP_HELLO, DIJUN_SC_FLAG_RSP,
                                    hdr.seq_id, 0, &rsp, sizeof(rsp));
                break;
            }
            case DIJUN_SENSOR_OP_GET_SENSORS: {
                struct dijun_sensor_meta_wire metas[kSensorCount];
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    for (size_t i = 0U; i < kSensorCount; ++i) {
                        metas[i] = sensors_[i].meta;
                    }
                }
                (void)SendWireFrame(fd, DIJUN_SENSOR_OP_GET_SENSORS, DIJUN_SC_FLAG_RSP,
                                    hdr.seq_id, 0, metas, sizeof(metas));
                break;
            }
            case DIJUN_SENSOR_OP_SET_BATCH: {
                if (plen != sizeof(struct dijun_sensor_batch_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_batch_req req {};
                std::memcpy(&req, payload, sizeof(req));
                int32_t st = 0;
                bool forward_subhal = false;
                int32_t subhal_h = -1;
                int64_t eff_ns = 0;
                struct AuxBatchOp {
                    int32_t handle;
                    int64_t eff_ns;
                };
                std::vector<AuxBatchOp> aux_batches;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    RuntimeSensor *s = FindSensorLocked(req.sensor_id);
                    if (s == nullptr || req.sampling_ns < 0) {
                        st = -EINVAL;
                    } else {
                        /* Clamp strictly to per-sensor min_delay_ns (fixing Wave 3.2 1ms bug) */
                        int64_t min_ns = s->meta.min_delay_ns > 0 ? s->meta.min_delay_ns : 1000000LL;
                        int64_t default_ns = min_ns > 20000000LL ? min_ns : 20000000LL;
                        eff_ns = req.sampling_ns > 0 ? req.sampling_ns : default_ns;
                        if (eff_ns < min_ns) {
                            eff_ns = min_ns;
                        }
                        if (s->meta.max_delay_ns > 0 && s->meta.max_delay_ns >= min_ns &&
                            eff_ns > s->meta.max_delay_ns) {
                            eff_ns = s->meta.max_delay_ns;
                        }
                        s->sampling_ns = eff_ns;
                        s->report_ns = req.report_ns;
                        s->next_due_mono_ns = NowNs(CLOCK_MONOTONIC);
                        s->last_client_emit_mono_ns = 0LL;
                        if (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL &&
                            (s->has_subhal || s->alias_uses_rotv) && s->subhal_handle >= 0) {
                            forward_subhal = true;
                            subhal_h = s->subhal_handle;
                            /* Do not let slow client SetBatch downgrade hardware Accel(200Hz)/Gyro(100Hz)
                             * while back-tap keepalive is active! */
                            if (req.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER &&
                                backtap_.internal_accel_active &&
                                eff_ns > kBackTapAccelDelayNs) {
                                eff_ns = (kBackTapAccelDelayNs >= min_ns) ? kBackTapAccelDelayNs : min_ns;
                            } else if (req.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE &&
                                       backtap_.internal_gyro_active &&
                                       eff_ns > kBackTapGyroDelayNs) {
                                eff_ns = (kBackTapGyroDelayNs >= min_ns) ? kBackTapGyroDelayNs : min_ns;
                            }
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT &&
                            active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL &&
                            als_aux_.fallback_enabled) {
                            for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                                const AlsAuxChannel &ch = als_aux_.channels[i];
                                if (ch.handle >= 0) {
                                    aux_batches.push_back({ch.handle, ClampAuxBatchNs(ch, eff_ns)});
                                }
                            }
                        }
                    }
                }
                if (forward_subhal) {
                    st = CallSubHalBatch(subhal_h, eff_ns, req.report_ns);
                }
                for (const auto &ab : aux_batches) {
                    (void)CallSubHalBatch(ab.handle, ab.eff_ns, req.report_ns);
                }
                if (req.sensor_id == DIJUN_OHOS_SENSOR_ORIENTATION) {
                    SyncDerivedOrientationDeps();
                }
                WakeSim();
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, st, nullptr, 0U);
                break;
            }
            case DIJUN_SENSOR_OP_ENABLE: {
                if (plen != sizeof(struct dijun_sensor_enable_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_enable_req req {};
                std::memcpy(&req, payload, sizeof(req));
                int32_t st = 0;
                bool forward_subhal = false;
                bool subhal_en = false;
                int32_t subhal_h = -1;
                bool want_en = (req.enable != 0);
                struct AuxToggleOp {
                    size_t idx;
                    const char *label;
                    int32_t handle;
                    int64_t batch_ns;
                    bool enable;
                };
                std::vector<AuxToggleOp> aux_ops;
                bool emit_initial_prox = false;
                struct dijun_sensor_event_wire init_prox_ev {};
                bool emit_initial_als = false;
                struct dijun_sensor_event_wire init_als_ev {};
                bool emit_initial_color = false;
                struct dijun_sensor_event_wire init_color_ev {};
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    RuntimeSensor *s = FindSensorLocked(req.sensor_id);
                    if (s == nullptr) {
                        st = -EINVAL;
                    } else {
                        const bool has_subhal_ref =
                            (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL) &&
                            (s->has_subhal || s->alias_uses_rotv) && (s->subhal_handle >= 0);
                        const bool was_needed = has_subhal_ref ? IsHandleStillNeededLocked(s->subhal_handle) : false;
                        s->enabled = want_en;
                        if (s->enabled) {
                            s->next_due_mono_ns = NowNs(CLOCK_MONOTONIC);
                            s->last_client_emit_mono_ns = 0LL;
                            s->first_event_logged = false;
                        }
                        if (has_subhal_ref) {
                            subhal_h = s->subhal_handle;
                            const bool now_needed = IsHandleStillNeededLocked(subhal_h);
                            if (!was_needed && now_needed) {
                                forward_subhal = true;
                                subhal_en = true;
                            } else if (was_needed && !now_needed) {
                                forward_subhal = true;
                                subhal_en = false;
                            }
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY && want_en) {
                            /* Immediately publish initial proximity state (0.0f=NEAR, 5.0f=FAR, 4B)
                             * so .115 RunningLockMgr::ProximityController synchronizes without delay. */
                            emit_initial_prox = true;
                            init_prox_ev.sensor_id = DIJUN_OHOS_SENSOR_PROXIMITY;
                            init_prox_ev.version = 1;
                            init_prox_ev.timestamp_ns = NowNs(CLOCK_BOOTTIME);
                            init_prox_ev.option = s->option;
                            init_prox_ev.mode = s->mode;
                            init_prox_ev.data_len = sizeof(float);
                            init_prox_ev.values[0] = (als_aux_.prox_initialized && als_aux_.prox_near) ? 0.0f : 5.0f;
                            BridgeDiagLog("prox-enable-init near=%d val=%.1f dataLen=%u",
                                          (als_aux_.prox_initialized && als_aux_.prox_near) ? 1 : 0,
                                          init_prox_ev.values[0], init_prox_ev.data_len);
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_COLOR) {
                            const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
                            als_aux_.last_color_emit_mono_ns = 0LL;
                            als_aux_.last_color_back_lux = -1.0f;
                            als_aux_.color_enable_mono_ns = want_en ? mono_now : 0LL;
                            if (want_en) {
                                /* STRICT ORDERING BARRIER: Never let COLOR(14)/backLux initialize
                                 * DisplayPowerBrightness fusion before front ALS(5) reports! */
                                if (als_aux_.front_emitted_in_session) {
                                    const float front_lux = als_aux_.has_emitted
                                                                ? als_aux_.last_emitted_lux
                                                                : als_aux_.persistent_front_lux;
                                    const float back_lux = ResolveBackLuxForColorLocked(mono_now, front_lux);
                                    emit_initial_color = true;
                                    init_color_ev.sensor_id = DIJUN_OHOS_SENSOR_COLOR;
                                    init_color_ev.version = 1;
                                    init_color_ev.timestamp_ns = NowNs(CLOCK_BOOTTIME);
                                    init_color_ev.option = s->option;
                                    init_color_ev.mode = s->mode;
                                    FillColorEventPayload(init_color_ev, als_aux_.last_cct_kelvin, front_lux, back_lux);
                                    als_aux_.last_color_emit_mono_ns = mono_now;
                                    als_aux_.last_color_back_lux = back_lux;
                                    als_aux_.color_deferred_until_front = false;
                                    BridgeDiagLog("color-enable-init cct=%.1f front=%.2f back=%.2f dataLen=%u",
                                                  init_color_ev.values[0], front_lux, back_lux, init_color_ev.data_len);
                                } else {
                                    als_aux_.color_deferred_until_front = true;
                                    BridgeDiagLog("color-enable-deferred waiting-for-front-als5");
                                }
                            } else {
                                als_aux_.color_deferred_until_front = false;
                            }
                            RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
                            const bool any_als_color_en = want_en || (als_rt != nullptr && als_rt->enabled);
                            if (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL && als_aux_.fallback_enabled) {
                                for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                                    AlsAuxChannel &ch = als_aux_.channels[i];
                                    if (ch.handle >= 0 && ch.activated != any_als_color_en) {
                                        aux_ops.push_back({
                                            i, ch.label, ch.handle,
                                            ClampAuxBatchNs(ch, s->sampling_ns), any_als_color_en
                                        });
                                        if (!any_als_color_en) {
                                            ch.activated = false;
                                        }
                                    }
                                }
                            }
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                            const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
                            const int64_t boot_now = NowNs(CLOCK_BOOTTIME);
                            RuntimeSensor *col_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR);
                            const bool keep_aux_for_color = (!want_en && col_rt != nullptr && col_rt->enabled);
                            als_aux_.primary_has_sample = false;
                            als_aux_.primary_last_mono_ns = 0LL;
                            als_aux_.primary_last_lux = 0.0f;
                            als_aux_.primary_last_nonzero_mono_ns = 0LL;
                            als_aux_.front_calib_zero_since_mono_ns = 0LL;
                            als_aux_.front_handover_logged = false;
                            als_aux_.enable_mono_ns = want_en ? mono_now : 0LL;
                            als_aux_.boled_baseline_lux = 0.0f;
                            /* Do NOT clobber als_aux_.prox_near OR persistent_front_lux when ALS toggles! */
                            als_aux_.has_emitted = false;
                            als_aux_.front_emitted_in_session = false;
                            als_aux_.last_emitted_lux = 0.0f;
                            als_aux_.last_emit_mono_ns = 0LL;
                            als_aux_.smooth_lux = 0.0f;
                            als_aux_.target_lux = 0.0f;
                            als_aux_.last_smooth_mono_ns = 0LL;
                            als_aux_.last_hev_ts_ns = 0LL;
                            als_aux_.smooth_pending = false;
                            als_aux_.last_src_ch = nullptr;
                            als_aux_.aux_fused_logged = false;
                            als_aux_.front_boost_active = false;
                            als_aux_.front_occluded_active = false;
                            als_aux_.dual_als_active = false;
                            als_aux_.occl_latched = false;
                            if (!keep_aux_for_color) {
                                for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                                    als_aux_.channels[i].has_sample = false;
                                    als_aux_.channels[i].last_lux = 0.0f;
                                    als_aux_.channels[i].last_mono_ns = 0LL;
                                    als_aux_.channels[i].nonzero_logged = false;
                                }
                            }
                            if (want_en) {
                                /* Immediately publish cached front ALS(5) first frame (<20ms, zero 264ms timeout!)
                                 * BEFORE any COLOR(14) event can reach DisplayPowerBrightness!
                                 * Mark stale_bootstrap when off-duration or cache age exceeds stale threshold (>30s)
                                 * so the first real hardware sample overrides at zero added delay. */
                                const int64_t stale_ns = ResolveAlsStaleBootstrapNs();
                                const bool cache_age_stale =
                                    !als_aux_.persistent_front_valid ||
                                    als_aux_.persistent_front_mono_ns <= 0LL ||
                                    (mono_now - als_aux_.persistent_front_mono_ns) >= stale_ns;
                                const bool off_dur_stale =
                                    (als_aux_.als_disable_mono_ns > 0LL) &&
                                    ((mono_now - als_aux_.als_disable_mono_ns) >= stale_ns);
                                als_aux_.bootstrap_awaiting_real_hw = true;
                                als_aux_.stale_bootstrap = (cache_age_stale || off_dur_stale);
                                als_aux_.color_force_override = false;

                                const float init_front_lux = als_aux_.persistent_front_valid
                                                                 ? als_aux_.persistent_front_lux
                                                                 : kAlsDefaultColdStartLux;
                                const float init_cct = als_aux_.persistent_front_cct;
                                emit_initial_als = true;
                                init_als_ev.sensor_id = DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
                                init_als_ev.version = 1;
                                init_als_ev.timestamp_ns = boot_now;
                                init_als_ev.option = s->option;
                                init_als_ev.mode = s->mode;
                                init_als_ev.values[0] = init_front_lux;
                                init_als_ev.values[1] = init_cct;
                                init_als_ev.values[2] = 2.0f;
                                init_als_ev.data_len = 3U * sizeof(float);

                                als_aux_.has_emitted = true;
                                als_aux_.front_emitted_in_session = true;
                                als_aux_.last_emitted_lux = init_front_lux;
                                als_aux_.smooth_lux = init_front_lux;
                                als_aux_.target_lux = init_front_lux;
                                als_aux_.last_emit_mono_ns = mono_now;
                                als_aux_.last_smooth_mono_ns = mono_now;
                                BridgeDiagLog("als-enable-init-front lux=%.2f cct=%.1f cached=%d stale=%d",
                                              init_front_lux, init_cct,
                                              als_aux_.persistent_front_valid ? 1 : 0,
                                              als_aux_.stale_bootstrap ? 1 : 0);

                                /* If COLOR(14) was enabled earlier and deferred waiting for front ALS(5),
                                 * build its companion frame NOW so it emits strictly AFTER init_als_ev! */
                                if (col_rt != nullptr && col_rt->enabled && als_aux_.color_deferred_until_front) {
                                    const float back_lux = ResolveBackLuxForColorLocked(mono_now, init_front_lux);
                                    emit_initial_color = true;
                                    init_color_ev.sensor_id = DIJUN_OHOS_SENSOR_COLOR;
                                    init_color_ev.version = 1;
                                    init_color_ev.timestamp_ns = boot_now + 1000000LL; /* +1ms strictly after sid=5 */
                                    init_color_ev.option = col_rt->option;
                                    init_color_ev.mode = col_rt->mode;
                                    FillColorEventPayload(init_color_ev, init_cct, init_front_lux, back_lux);
                                    als_aux_.last_color_emit_mono_ns = mono_now;
                                    als_aux_.last_color_back_lux = back_lux;
                                    als_aux_.color_deferred_until_front = false;
                                }
                            } else {
                                als_aux_.als_disable_mono_ns = mono_now;
                                als_aux_.bootstrap_awaiting_real_hw = false;
                                als_aux_.stale_bootstrap = false;
                                als_aux_.color_force_override = false;
                            }
                            const bool want_aux = want_en || keep_aux_for_color;
                            if (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL &&
                                (want_aux ? als_aux_.fallback_enabled : true)) {
                                for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                                    AlsAuxChannel &ch = als_aux_.channels[i];
                                    if (ch.handle >= 0 && ch.activated != want_aux) {
                                        aux_ops.push_back({
                                            i, ch.label, ch.handle,
                                            ClampAuxBatchNs(ch, s->sampling_ns), want_aux
                                        });
                                        if (!want_aux) {
                                            ch.activated = false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if (forward_subhal) {
                    st = CallSubHalActivate(subhal_h, subhal_en);
                    if (st == 0 && subhal_en) {
                        (void)CallSubHalFlush(subhal_h);
                    }
                }
                for (const auto &op : aux_ops) {
                    if (op.enable) {
                        (void)CallSubHalBatch(op.handle, op.batch_ns, 0LL);
                    }
                    int32_t arc = CallSubHalActivate(op.handle, op.enable);
                    if (op.enable && arc == 0) {
                        {
                            std::lock_guard<std::mutex> lk(mu_);
                            als_aux_.channels[op.idx].activated = true;
                        }
                        (void)CallSubHalFlush(op.handle);
                    }
                    BridgeDiagLog("als-aux-activate name=%s h=%d en=%d rc=%d",
                                  op.label, op.handle, op.enable ? 1 : 0, arc);
                }
                SyncDerivedOrientationDeps();
                WakeSim();
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, st, nullptr, 0U);
                if (emit_initial_prox && st == 0) {
                    BroadcastEvent(init_prox_ev);
                }
                /* Strictly broadcast front ALS(5) BEFORE any companion COLOR(14)! */
                if (emit_initial_als && st == 0) {
                    BroadcastEvent(init_als_ev);
                }
                if (emit_initial_color && st == 0) {
                    BroadcastEvent(init_color_ev);
                }
                break;
            }
            case DIJUN_SENSOR_OP_SET_MODE: {
                if (plen != sizeof(struct dijun_sensor_mode_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_mode_req req {};
                std::memcpy(&req, payload, sizeof(req));
                int32_t st = 0;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    RuntimeSensor *s = FindSensorLocked(req.sensor_id);
                    if (s == nullptr) {
                        st = -EINVAL;
                    } else {
                        s->mode = req.mode;
                    }
                }
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, st, nullptr, 0U);
                break;
            }
            case DIJUN_SENSOR_OP_SET_OPTION: {
                if (plen != sizeof(struct dijun_sensor_option_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_option_req req {};
                std::memcpy(&req, payload, sizeof(req));
                int32_t st = 0;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    RuntimeSensor *s = FindSensorLocked(req.sensor_id);
                    if (s == nullptr) {
                        st = -EINVAL;
                    } else {
                        s->option = req.option;
                    }
                }
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, st, nullptr, 0U);
                break;
            }
            case DIJUN_SENSOR_OP_SUBSCRIBE: {
                if (plen != sizeof(struct dijun_sensor_subscribe_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_subscribe_req req {};
                std::memcpy(&req, payload, sizeof(req));
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    for (auto &c : clients_) {
                        if (c.fd == fd) {
                            c.subscribed = (req.subscribe != 0);
                            c.group_id = req.group_id;
                            break;
                        }
                    }
                }
                WakeSim();
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, 0, nullptr, 0U);
                break;
            }
            case DIJUN_SENSOR_OP_INJECT_EVENT: {
                if (plen != sizeof(struct dijun_sensor_event_wire)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_event_wire ev {};
                std::memcpy(&ev, payload, sizeof(ev));
                if (ev.timestamp_ns == 0) {
                    ev.timestamp_ns = NowNs(CLOCK_BOOTTIME);
                }
                if (ev.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
                    const bool is_near = IsFiniteFloat(ev.values[0]) && (ev.values[0] >= 0.0f) && (ev.values[0] < 2.5f);
                    {
                        std::lock_guard<std::mutex> lk(mu_);
                        als_aux_.prox_initialized = true;
                        als_aux_.prox_near = is_near;
                        als_aux_.prox_last_change_mono_ns = NowNs(CLOCK_MONOTONIC);
                    }
                    ev.values[0] = is_near ? 0.0f : 5.0f;
                    ev.data_len = sizeof(float);
                }
                BroadcastEvent(ev);
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, 0, nullptr, 0U);
                break;
            }
            default:
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -ENOSYS, nullptr, 0U);
                break;
        }
    }

    void WakeSim() noexcept
    {
        if (wake_efd_ >= 0) {
            uint64_t one = 1U;
            (void)::write(wake_efd_, &one, sizeof(one));
        }
    }

    void BroadcastEvent(const struct dijun_sensor_event_wire &ev) noexcept
    {
        std::lock_guard<std::mutex> lk(mu_);
        uint32_t seq = ++event_seq_;
        for (const auto &c : clients_) {
            if (c.subscribed && c.fd >= 0) {
                (void)SendWireFrame(c.fd, DIJUN_SENSOR_OP_EVENT, DIJUN_SC_FLAG_EVENT,
                                    seq, 0, &ev, sizeof(ev));
            }
        }
    }

    struct dijun_sensor_event_wire BuildSynthSampleLocked(RuntimeSensor &s, int64_t boot_ns) noexcept
    {
        struct dijun_sensor_event_wire ev {};
        ev.sensor_id = s.meta.sensor_id;
        ev.version = 1;
        ev.timestamp_ns = boot_ns;
        ev.option = s.option;
        ev.mode = s.mode;

        const uint64_t n = s.emitted_count++;
        switch (s.meta.sensor_id) {
            case DIJUN_OHOS_SENSOR_ACCELEROMETER: {
                bool landscape = false;
                if (cfg_.posture == PostureMode::kLandscape) {
                    landscape = true;
                } else if (cfg_.posture == PostureMode::kCycle && cfg_.switch_frames > 0U) {
                    landscape = ((n / cfg_.switch_frames) % 2ULL) == 1ULL;
                }
                const float micro_ripple = 0.01f * static_cast<float>(static_cast<int>(n % 5ULL) - 2);
                if (!landscape) {
                    ev.values[0] = 0.02f + micro_ripple;
                    ev.values[1] = 9.80665f;
                    ev.values[2] = 0.12f;
                } else {
                    ev.values[0] = 9.80665f;
                    ev.values[1] = 0.02f + micro_ripple;
                    ev.values[2] = 0.12f;
                }
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_GYROSCOPE: {
                ev.values[0] = 0.002f;
                ev.values[1] = -0.001f;
                ev.values[2] = 0.0005f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_AMBIENT_LIGHT: {
                static constexpr float kLuxSteps[4] = {60.0f, 140.0f, 240.0f, 90.0f};
                uint32_t step = (cfg_.switch_frames > 0U)
                                    ? static_cast<uint32_t>((n / (cfg_.switch_frames / 2U + 1U)) % 4ULL)
                                    : static_cast<uint32_t>(n % 4ULL);
                ev.values[0] = kLuxSteps[step] + static_cast<float>(n % 5ULL);
                ev.values[1] = 5200.0f;
                ev.values[2] = 2.0f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_MAGNETIC_FIELD: {
                ev.values[0] = 22.4f;
                ev.values[1] = -6.8f;
                ev.values[2] = -41.2f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_BAROMETER: {
                ev.values[0] = 1013.25f;
                ev.values[1] = 24.8f;
                ev.data_len = 2U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_COLOR: {
                FillColorEventPayload(ev, 5200.0f, 140.0f, 140.0f);
                break;
            }
            case DIJUN_OHOS_SENSOR_ORIENTATION: {
                ev.values[0] = static_cast<float>((n * 5ULL) % 360ULL);
                ev.values[1] = 0.5f;
                ev.values[2] = -0.2f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_GRAVITY: {
                ev.values[0] = 0.0f;
                ev.values[1] = 9.80665f;
                ev.values[2] = 0.0f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION: {
                ev.values[0] = 0.01f;
                ev.values[1] = -0.01f;
                ev.values[2] = 0.02f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR: {
                ev.values[0] = 0.0f;
                ev.values[1] = 0.0f;
                ev.values[2] = 0.0f;
                ev.values[3] = 1.0f;
                ev.data_len = 4U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED: {
                ev.values[0] = 22.4f;
                ev.values[1] = -6.8f;
                ev.values[2] = -41.2f;
                ev.values[3] = 0.5f;
                ev.values[4] = -0.2f;
                ev.values[5] = 0.1f;
                ev.data_len = 6U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED: {
                ev.values[0] = 0.002f;
                ev.values[1] = -0.001f;
                ev.values[2] = 0.0005f;
                ev.values[3] = 0.0001f;
                ev.values[4] = -0.0001f;
                ev.values[5] = 0.00005f;
                ev.data_len = 6U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED: {
                ev.values[0] = 0.02f;
                ev.values[1] = 9.80665f;
                ev.values[2] = 0.12f;
                ev.values[3] = 0.01f;
                ev.values[4] = -0.01f;
                ev.values[5] = 0.005f;
                ev.data_len = 6U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_HALL: {
                ev.values[0] = 1.0f;
                ev.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_PROXIMITY: {
                ev.values[0] = 5.0f;
                ev.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_SAR:
            case DIJUN_OHOS_SENSOR_SIGNIFICANT_MOTION:
            case DIJUN_OHOS_SENSOR_PEDOMETER_DETECTION: {
                ev.values[0] = 1.0f;
                ev.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION: {
                ev.values[0] = 0.0f;
                ev.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_PEDOMETER:
            default: {
                ev.values[0] = static_cast<float>(100ULL + n);
                ev.data_len = sizeof(float);
                break;
            }
        }
        return ev;
    }

    static void *SimThreadEntry(void *arg) noexcept
    {
        static_cast<SensorBridgeServer *>(arg)->SimLoop();
        return nullptr;
    }

    void SimLoop() noexcept
    {
        std::vector<struct dijun_sensor_event_wire> due_events;
        due_events.reserve(kSensorCount);

        while (!g_sig_stop.load(std::memory_order_acquire)) {
            due_events.clear();
            int64_t sleep_ns = 50000000LL; /* 50 ms idle poll */

            {
                const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
                const int64_t boot_now = NowNs(CLOCK_BOOTTIME);
                std::lock_guard<std::mutex> lk(mu_);
                bool has_sub = false;
                for (const auto &c : clients_) {
                    if (c.subscribed) {
                        has_sub = true;
                        break;
                    }
                }
                if (has_sub) {
                    if (active_backend_ == DIJUN_SENSOR_BACKEND_SIM && cfg_.requested_backend == 1) {
                        for (size_t i = 0U; i < kSensorCount; ++i) {
                            RuntimeSensor &s = sensors_[i];
                            if (!s.enabled) {
                                continue;
                            }
                            int64_t period = s.sampling_ns > 0 ? s.sampling_ns : 20000000LL;
                            if (s.next_due_mono_ns <= 0 || mono_now >= s.next_due_mono_ns) {
                                due_events.push_back(BuildSynthSampleLocked(s, boot_now));
                                s.next_due_mono_ns = mono_now + period;
                            }
                            int64_t rem = s.next_due_mono_ns - mono_now;
                            if (rem < sleep_ns) {
                                sleep_ns = rem > 500000LL ? rem : 500000LL;
                            }
                        }
                    } else if (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL) {
                        struct dijun_sensor_event_wire fused_w {};
                        if (MaybeBuildAuxFusedAlsLocked(0LL, boot_now, mono_now, &fused_w)) {
                            due_events.push_back(fused_w);
                        }
                        struct dijun_sensor_event_wire color_w {};
                        if (MaybeBuildCompanionColorLocked(0LL, boot_now, mono_now, &color_w)) {
                            due_events.push_back(color_w);
                        }
                    }
                }
            }

            for (const auto &ev : due_events) {
                BroadcastEvent(ev);
            }

            struct timespec req_ts {};
            req_ts.tv_sec = static_cast<time_t>(sleep_ns / 1000000000LL);
            req_ts.tv_nsec = static_cast<long>(sleep_ns % 1000000000LL);
            (void)::nanosleep(&req_ts, nullptr);
        }
    }

    BridgeConfig cfg_;
    std::mutex mu_;
    std::mutex uinput_mu_;
    int listen_fd_;
    int wake_efd_;
    int backtap_uinput_fd_ = -1;
    bool backtap_uinput_is_real_ = false;
    void *subhal_dl_;
    void *subhal_fn_;
    void *subhal_iface_;
    BridgeCallbackObject *cb_obj_;
    uint32_t active_backend_;
    bool subhal_reprobe_pending_ = false;
    uint32_t subhal_reprobe_attempts_ = 0U;
    int64_t next_subhal_reprobe_mono_ns_ = 0LL;
    pthread_t sim_tid_ {};
    bool sim_running_;
    uint32_t event_seq_ = 0U;
    AlsAuxHandles als_aux_ {};
    BackTapState backtap_ {};
    OrientationFusionState fusion_ {};
    PedometerBaselineState pedometer_ {};
    RuntimeSensor sensors_[kSensorCount] {};
    std::vector<ClientConn> clients_;
};

} // namespace

#ifndef DIJUN_SENSOR_BRIDGE_NO_MAIN
int main(int argc, char **argv)
{
    BridgeConfig cfg {};
    const char *env_sock = ::getenv("DIJUN_SENSOR_SOCK");
    if (env_sock != nullptr && env_sock[0] != '\0') {
        cfg.sock_path = env_sock;
    }

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            cfg.sock_path = argv[++i];
        } else if (std::strcmp(argv[i], "--subhal-path") == 0 && i + 1 < argc) {
            cfg.subhal_path = argv[++i];
        } else if (std::strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            cfg.ready_file = argv[++i];
        } else if (std::strcmp(argv[i], "--backend=sim") == 0) {
            cfg.requested_backend = 1;
        } else if (std::strcmp(argv[i], "--backend=subhal") == 0) {
            cfg.requested_backend = 2;
        } else if (std::strcmp(argv[i], "--backend=auto") == 0) {
            cfg.requested_backend = 0;
        } else if (std::strcmp(argv[i], "--posture=portrait") == 0) {
            cfg.posture = PostureMode::kPortrait;
        } else if (std::strcmp(argv[i], "--posture=landscape") == 0) {
            cfg.posture = PostureMode::kLandscape;
        } else if (std::strcmp(argv[i], "--posture=cycle") == 0) {
            cfg.posture = PostureMode::kCycle;
        } else if (std::strcmp(argv[i], "--switch-frames") == 0 && i + 1 < argc) {
            cfg.switch_frames = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--quiet") == 0) {
            cfg.quiet = true;
        } else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            std::printf("Usage: dijun_sensor_bridge [--socket <path>] [--backend=auto|subhal|sim]\n"
                        "                           [--subhal-path <so>] [--posture=cycle|portrait|landscape]\n"
                        "                           [--switch-frames <N>] [--ready-file <path>] [--quiet]\n");
            return 0;
        }
    }

    std::signal(SIGINT, OnSignal);
    std::signal(SIGTERM, OnSignal);
    std::signal(SIGPIPE, SIG_IGN);

    SensorBridgeServer server(cfg);
    if (!server.Init()) {
        return 1;
    }
    int rc = server.RunLoop();
    server.Shutdown();
    return rc;
}
#endif
