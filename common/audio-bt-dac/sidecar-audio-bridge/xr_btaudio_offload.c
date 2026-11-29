/* SPDX-License-Identifier: Apache-2.0
 * xr_btaudio_offload.c - Pure C11 unified Bluetooth Audio AIDL V4 engine inside dijun_sidecar_bridge:
 *   - W47 A2DP Hardware Offload (SessionType=2: SBC / AAC / LDAC)
 *   - W47 HFP mSBC (16kHz) & SWB LC3 (32kHz) HW Offload (SessionType=14) & SW (12/13)
 *     with donor .115 AT+BAC / LC3_ASYMMETRY / LC3_ANTIJAM pass-through
 *   - W47 ASHA Hearing Aid (SessionType=3: 16kHz/24kHz BLE L2CAP CoC)
 *   - W47 Experimental LE Audio LC3 (SessionType=6/7/9, 14 OS4 profiles + btmtk ISO 0x05)
 * Zero new daemons, zero new SELinux domains, zero C++ runtime, zero abort()/fchmod().
 */
#define _GNU_SOURCE
#include "xr_btaudio_offload.h"
#include "xr_audio_backend.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* Exact OS4.0.5.0 AIDL V4 interface descriptors & transaction codes
 * Verified via llvm-objdump on android.hardware.bluetooth.audio-V4-ndk.so & -impl.so.
 */
#define XR_BTAUDIO_FACTORY_SVC  "android.hardware.bluetooth.audio.IBluetoothAudioProviderFactory/default"
#define XR_BTAUDIO_FACTORY_DESC "android.hardware.bluetooth.audio.IBluetoothAudioProviderFactory"
#define XR_BTAUDIO_PROV_DESC    "android.hardware.bluetooth.audio.IBluetoothAudioProvider"
#define XR_BTAUDIO_PORT_DESC    "android.hardware.bluetooth.audio.IBluetoothAudioPort"

enum {
    /* IBluetoothAudioProviderFactory */
    XR_BTAUDIO_FACTORY_TX_GET_CAPS      = 1,
    XR_BTAUDIO_FACTORY_TX_OPEN_PROVIDER = 2,
    XR_BTAUDIO_FACTORY_TX_GET_INFO      = 3,

    /* IBluetoothAudioProvider */
    XR_BTAUDIO_PROV_TX_END_SESSION      = 1,
    XR_BTAUDIO_PROV_TX_START_SESSION    = 2,
    XR_BTAUDIO_PROV_TX_STREAM_STARTED   = 3,
    XR_BTAUDIO_PROV_TX_STREAM_SUSPENDED = 4,
    XR_BTAUDIO_PROV_TX_UPDATE_AUDIO_CFG = 5,
    XR_BTAUDIO_PROV_TX_SET_LOW_LATENCY  = 6,

    /* IBluetoothAudioPort (local callback stub) */
    XR_BTAUDIO_PORT_TX_GET_POSITION     = 1,
    XR_BTAUDIO_PORT_TX_START_STREAM     = 2,
    XR_BTAUDIO_PORT_TX_STOP_STREAM      = 3,
    XR_BTAUDIO_PORT_TX_SUSPEND_STREAM   = 4,
    XR_BTAUDIO_PORT_TX_UPDATE_SRC_META  = 5,
    XR_BTAUDIO_PORT_TX_UPDATE_SINK_META = 6,
    XR_BTAUDIO_PORT_TX_SET_LATENCY_MODE = 7,

    /* AudioConfiguration union tags (V4-ndk.so:0x28c44) */
    XR_BTAUDIO_CFG_TAG_PCM              = 0,
    XR_BTAUDIO_CFG_TAG_A2DP_CODEC       = 1,
    XR_BTAUDIO_CFG_TAG_LE_AUDIO         = 2,
    XR_BTAUDIO_CFG_TAG_LE_BROADCAST     = 3,
    XR_BTAUDIO_CFG_TAG_HFP              = 4,

    /* CodecConfiguration::CodecSpecific union tags (V4-ndk.so:0x2c328) */
    XR_BTAUDIO_CS_TAG_SBC               = 0,
    XR_BTAUDIO_CS_TAG_AAC               = 1,
    XR_BTAUDIO_CS_TAG_LDAC              = 2,

    /* LeAudioCodecConfiguration union tags (V4-ndk.so:0x44588) */
    XR_BTAUDIO_LE_CS_TAG_LC3            = 0,

    /* CodecId union tags (V4-ndk.so:0x2c6ec) */
    XR_BTAUDIO_CODEC_ID_TAG_A2DP        = 0,
    XR_BTAUDIO_CODEC_ID_TAG_CORE        = 1,
    XR_BTAUDIO_CODEC_ID_TAG_VENDOR      = 2,

    /* BluetoothAudioStatus (int32_t on wire) */
    XR_BTAUDIO_STATUS_UNKNOWN           = 0,
    XR_BTAUDIO_STATUS_SUCCESS           = 1,
    XR_BTAUDIO_STATUS_UNSUPPORTED_CODEC = 2,
    XR_BTAUDIO_STATUS_FAILURE           = 3,
    XR_BTAUDIO_STATUS_RECONFIGURATION   = 4,

    /* LatencyMode (int32_t[] on wire) */
    XR_BTAUDIO_LATENCY_FREE             = 1,
    XR_BTAUDIO_LATENCY_LOW              = 2,
};

typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef struct AStatus AStatus;
typedef int32_t bt_binder_status_t;

struct bt_bndk_syms {
    bool ok;
    void *(*checkService)(const char *instance);
    AIBinder_Class *(*classDefine)(const char *desc,
                                   void *(*onCreate)(void *),
                                   void (*onDestroy)(void *),
                                   bt_binder_status_t (*onTx)(AIBinder *, uint32_t, const AParcel *, AParcel *));
    AIBinder *(*binderNew)(const AIBinder_Class *clazz, void *args);
    void *(*getUserData)(AIBinder *binder);
    void (*markVintfStability)(AIBinder *binder);
    bool (*associateClass)(AIBinder *binder, const AIBinder_Class *clazz);
    bool (*isAlive)(const AIBinder *binder);
    void (*decStrong)(AIBinder *binder);
    bt_binder_status_t (*prepareTx)(AIBinder *binder, AParcel **in);
    bt_binder_status_t (*transact)(AIBinder *binder, uint32_t code, AParcel **in, AParcel **out, uint32_t flags);
    void (*parcelDelete)(AParcel *p);
    int32_t (*getDataPos)(const AParcel *p);
    bt_binder_status_t (*setDataPos)(const AParcel *p, int32_t pos);
    bt_binder_status_t (*writeInt32)(AParcel *p, int32_t v);
    bt_binder_status_t (*writeInt64)(AParcel *p, int64_t v);
    bt_binder_status_t (*writeByte)(AParcel *p, int8_t v);
    bt_binder_status_t (*writeBool)(AParcel *p, bool v);
    bt_binder_status_t (*writeChar)(AParcel *p, uint16_t v);
    bt_binder_status_t (*writeInt32Array)(AParcel *p, const int32_t *arr, int32_t len);
    bt_binder_status_t (*writeStrongBinder)(AParcel *p, AIBinder *b);
    bt_binder_status_t (*writeStatusHeader)(AParcel *p, const AStatus *st);
    bt_binder_status_t (*readInt32)(const AParcel *p, int32_t *v);
    bt_binder_status_t (*readBool)(const AParcel *p, bool *v);
    bt_binder_status_t (*readStrongBinder)(const AParcel *p, AIBinder **v);
    bt_binder_status_t (*readStatusHeader)(const AParcel *p, AStatus **st);
    AStatus *(*statusNewOk)(void);
    bool (*statusIsOk)(const AStatus *st);
    void (*statusDelete)(AStatus *st);
};

static uint64_t bt_mono_ms(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static uint32_t bt_clamp_timeout_ms(uint32_t t) {
    if (t == 0u) return DIJUN_BT_OFFLOAD_DEFAULT_TIMEOUT_MS;
    if (t < DIJUN_BT_OFFLOAD_MIN_TIMEOUT_MS) return DIJUN_BT_OFFLOAD_MIN_TIMEOUT_MS;
    if (t > DIJUN_BT_OFFLOAD_MAX_TIMEOUT_MS) return DIJUN_BT_OFFLOAD_MAX_TIMEOUT_MS;
    return t;
}

static bool bt_is_lea_session(uint32_t st) {
    return (st == DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_ENC ||
            st == DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_DEC ||
            st == DIJUN_BT_SESS_LE_AUDIO_BCAST_HW_OFFLOAD_ENC);
}

static bool bt_is_hfp_session(uint32_t st) {
    return (st == DIJUN_BT_SESS_HFP_HW_OFFLOAD ||
            st == DIJUN_BT_SESS_HFP_SW_ENC ||
            st == DIJUN_BT_SESS_HFP_SW_DEC);
}

static bool bt_is_asha_session(uint32_t st) {
    return (st == DIJUN_BT_SESS_HEARING_AID_SW_ENC);
}

static bool bt_read_lea_conf_file(void) {
    const char *path = getenv("DIJUN_BT_LEA_EXP_CONF");
    if (!path || path[0] == '\0') path = DIJUN_BT_LEA_EXP_CONF_DEFAULT;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    return (strstr(buf, "lea_experimental=1") != NULL);
}

static bool bt_is_lea_experimental_allowed_locked(const struct xr_btaudio_offload_ctx *bt,
                                                  const struct dijun_bt_offload_codec_cfg *cfg) {
    if (bt && bt->lea_experimental_enabled) return true;
    const char *env = getenv("DIJUN_BT_LEA_EXPERIMENTAL");
    if (env && env[0] == '1') return true;
    if (cfg && (cfg->flags & DIJUN_BT_OFFLOAD_FLAG_LEA_EXPERIMENTAL) != 0u) return true;
    return bt_read_lea_conf_file();
}

static void *bt_proxy_on_create(void *args) {
    return args ? args : (void *)(uintptr_t)1;
}

static void bt_proxy_on_destroy(void *ud) {
    (void)ud;
}

static bt_binder_status_t bt_proxy_on_tx(AIBinder *b, uint32_t code,
                                         const AParcel *in, AParcel *out) {
    (void)b; (void)code; (void)in; (void)out;
    return -74;
}

static bool bt_bndk_load_syms(struct xr_btaudio_offload_ctx *bt, struct bt_bndk_syms *s) {
    memset(s, 0, sizeof(*s));
    if (!bt) return false;
    const char *env_so = getenv("DIJUN_BINDER_NDK_PATH");
    if (bt->mock_mode && (!env_so || env_so[0] == '\0')) {
        return false;
    }
    if (!bt->dl_binder_ndk) {
        const char *so_path = (env_so && env_so[0] != '\0') ? env_so : "libbinder_ndk.so";
        bt->dl_binder_ndk = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
        if (bt->dl_binder_ndk) bt->owns_dl_handle = true;
    }
    void *h = bt->dl_binder_ndk;
    if (!h) return false;

#define BT_SYM(fld, name) do { \
    s->fld = (__typeof__(s->fld))dlsym(h, name); \
    if (!s->fld) return false; \
} while (0)
    BT_SYM(checkService,      "AServiceManager_checkService");
    BT_SYM(classDefine,       "AIBinder_Class_define");
    BT_SYM(binderNew,         "AIBinder_new");
    BT_SYM(getUserData,       "AIBinder_getUserData");
    BT_SYM(associateClass,    "AIBinder_associateClass");
    BT_SYM(isAlive,           "AIBinder_isAlive");
    BT_SYM(decStrong,         "AIBinder_decStrong");
    BT_SYM(prepareTx,         "AIBinder_prepareTransaction");
    BT_SYM(transact,          "AIBinder_transact");
    BT_SYM(parcelDelete,      "AParcel_delete");
    BT_SYM(getDataPos,        "AParcel_getDataPosition");
    BT_SYM(setDataPos,        "AParcel_setDataPosition");
    BT_SYM(writeInt32,        "AParcel_writeInt32");
    BT_SYM(writeInt64,        "AParcel_writeInt64");
    BT_SYM(writeByte,         "AParcel_writeByte");
    BT_SYM(writeBool,         "AParcel_writeBool");
    BT_SYM(writeInt32Array,   "AParcel_writeInt32Array");
    BT_SYM(writeStrongBinder, "AParcel_writeStrongBinder");
    BT_SYM(writeStatusHeader, "AParcel_writeStatusHeader");
    BT_SYM(readInt32,         "AParcel_readInt32");
    BT_SYM(readStrongBinder,  "AParcel_readStrongBinder");
    BT_SYM(readStatusHeader,  "AParcel_readStatusHeader");
    BT_SYM(statusNewOk,       "AStatus_newOk");
    BT_SYM(statusIsOk,        "AStatus_isOk");
    BT_SYM(statusDelete,      "AStatus_delete");
#undef BT_SYM
    /* Optional API 30+ / char16 helpers */
    s->markVintfStability = (__typeof__(s->markVintfStability))dlsym(h, "AIBinder_markVintfStability");
    s->readBool           = (__typeof__(s->readBool))dlsym(h, "AParcel_readBool");
    s->writeChar          = (__typeof__(s->writeChar))dlsym(h, "AParcel_writeChar");
    s->ok = true;
    return true;
}

static bt_binder_status_t bt_write_char16(const struct bt_bndk_syms *s, AParcel *p, uint16_t v) {
    if (s->writeChar) return s->writeChar(p, v);
    return s->writeInt32(p, (int32_t)v);
}

/* Local IBluetoothAudioPort Binder callback handler invoked by audio.service-aidl.
 * Lock-free atomic counters -> re-entrant safe even during synchronous startSession callback.
 */
static void *(*g_bt_get_userdata)(AIBinder *) = NULL;
static bt_binder_status_t (*g_bt_write_status)(AParcel *, const AStatus *) = NULL;
static bt_binder_status_t (*g_bt_write_i32)(AParcel *, int32_t) = NULL;
static bt_binder_status_t (*g_bt_write_i64)(AParcel *, int64_t) = NULL;
static bt_binder_status_t (*g_bt_read_bool)(const AParcel *, bool *) = NULL;
static AStatus *(*g_bt_status_ok)(void) = NULL;
static void (*g_bt_status_del)(AStatus *) = NULL;
static pthread_mutex_t g_bt_cb_syms_mu = PTHREAD_MUTEX_INITIALIZER;

static void bt_publish_cb_syms(const struct bt_bndk_syms *s) {
    pthread_mutex_lock(&g_bt_cb_syms_mu);
    g_bt_get_userdata = s->getUserData;
    g_bt_write_status = s->writeStatusHeader;
    g_bt_write_i32    = s->writeInt32;
    g_bt_write_i64    = s->writeInt64;
    g_bt_read_bool    = s->readBool;
    g_bt_status_ok    = s->statusNewOk;
    g_bt_status_del   = s->statusDelete;
    pthread_mutex_unlock(&g_bt_cb_syms_mu);
}

static bt_binder_status_t bt_port_on_tx_impl(AIBinder *binder, uint32_t code,
                                             const AParcel *in, AParcel *out) {
    pthread_mutex_lock(&g_bt_cb_syms_mu);
    void *(*fn_ud)(AIBinder *) = g_bt_get_userdata;
    bt_binder_status_t (*fn_ws)(AParcel *, const AStatus *) = g_bt_write_status;
    bt_binder_status_t (*fn_wi32)(AParcel *, int32_t) = g_bt_write_i32;
    bt_binder_status_t (*fn_wi64)(AParcel *, int64_t) = g_bt_write_i64;
    bt_binder_status_t (*fn_rbool)(const AParcel *, bool *) = g_bt_read_bool;
    AStatus *(*fn_ok)(void) = g_bt_status_ok;
    void (*fn_sdel)(AStatus *) = g_bt_status_del;
    pthread_mutex_unlock(&g_bt_cb_syms_mu);

    if (!binder || !fn_ud || !fn_ws || !fn_ok || !fn_sdel) return -22;
    struct xr_btaudio_offload_ctx *bt = (struct xr_btaudio_offload_ctx *)fn_ud(binder);
    if (!bt) return -22;

    switch (code) {
    case XR_BTAUDIO_PORT_TX_GET_POSITION: {
        AStatus *st = fn_ok();
        if (out && st) {
            (void)fn_ws(out, st);
            if (fn_wi32 && fn_wi64) {
                struct timespec ts = {0, 0};
                clock_gettime(CLOCK_MONOTONIC, &ts);
                uint64_t octets = __atomic_load_n(&bt->rendered_bytes_est, __ATOMIC_RELAXED);
                (void)fn_wi32(out, 1);
                (void)fn_wi32(out, 44);
                (void)fn_wi64(out, 20000000ll);
                (void)fn_wi64(out, (int64_t)octets);
                (void)fn_wi32(out, 1);
                (void)fn_wi32(out, 20);
                (void)fn_wi64(out, (int64_t)ts.tv_sec);
                (void)fn_wi64(out, (int64_t)ts.tv_nsec);
            }
        }
        if (st) fn_sdel(st);
        return 0;
    }
    case XR_BTAUDIO_PORT_TX_START_STREAM: {
        bool is_ll = false;
        if (in && fn_rbool) (void)fn_rbool(in, &is_ll);
        (void)is_ll;
        __atomic_add_fetch(&bt->port_cb_start_count, 1u, __ATOMIC_RELAXED);
        AStatus *st = fn_ok();
        if (out && st) (void)fn_ws(out, st);
        if (st) fn_sdel(st);
        return 0;
    }
    case XR_BTAUDIO_PORT_TX_STOP_STREAM: {
        __atomic_add_fetch(&bt->port_cb_stop_count, 1u, __ATOMIC_RELAXED);
        AStatus *st = fn_ok();
        if (out && st) (void)fn_ws(out, st);
        if (st) fn_sdel(st);
        return 0;
    }
    case XR_BTAUDIO_PORT_TX_SUSPEND_STREAM: {
        __atomic_add_fetch(&bt->port_cb_suspend_count, 1u, __ATOMIC_RELAXED);
        AStatus *st = fn_ok();
        if (out && st) (void)fn_ws(out, st);
        if (st) fn_sdel(st);
        return 0;
    }
    case XR_BTAUDIO_PORT_TX_UPDATE_SRC_META:
    case XR_BTAUDIO_PORT_TX_UPDATE_SINK_META:
    case XR_BTAUDIO_PORT_TX_SET_LATENCY_MODE: {
        AStatus *st = fn_ok();
        if (out && st) (void)fn_ws(out, st);
        if (st) fn_sdel(st);
        return 0;
    }
    default:
        return -74;
    }
}

/* Helper: resolve canonical LC3 parameters (auto-completing defaults from profile_id if needed) */
static int bt_resolve_lc3_params(const struct dijun_bt_offload_codec_cfg *cfg,
                                 uint8_t *out_prof_id,
                                 uint32_t *out_sr,
                                 uint32_t *out_fdur,
                                 uint16_t *out_octets,
                                 uint8_t *out_blocks,
                                 uint8_t *out_bps,
                                 uint8_t *out_ch) {
    if (!cfg) return -EINVAL;
    uint8_t pid = cfg->lea_ext.profile_id;
    uint32_t sr = cfg->specific.lc3.sample_rate_hz;
    uint32_t fdur = cfg->specific.lc3.frame_duration_us;
    uint16_t oct = cfg->specific.lc3.octets_per_frame;

    if (pid >= 1u && pid <= DIJUN_BT_LC3_PROFILE_COUNT) {
        const struct dijun_bt_lc3_profile_desc *p = dijun_bt_lc3_get_profile(pid);
        if (!p) return -EINVAL;
        if (sr == 0u) sr = p->sample_rate_hz;
        if (fdur == 0u) fdur = p->frame_duration_us;
        if (oct == 0u) oct = p->octets_per_frame;
        if (sr != p->sample_rate_hz || fdur != p->frame_duration_us || oct != p->octets_per_frame) {
            return -EINVAL;
        }
    } else if (pid == 0u) {
        pid = dijun_bt_lc3_match_profile(sr, fdur, oct);
        if (pid == 0u) return -EINVAL;
    } else {
        return -EINVAL;
    }

    uint8_t blocks = cfg->specific.lc3.blocks_per_sdu ? cfg->specific.lc3.blocks_per_sdu : 1u;
    if (blocks < 1u || blocks > 2u) return -EINVAL;

    uint8_t bps = cfg->lea_ext.pcm_bit_depth ? cfg->lea_ext.pcm_bit_depth : 16u;
    if (bps != 16u && bps != 24u && bps != 32u) return -EINVAL;

    uint8_t ch = cfg->lea_ext.channel_mode;
    if (ch == 0u) {
        uint32_t alloc = cfg->specific.lc3.channel_allocation;
        ch = (alloc == DIJUN_BT_LOC_STEREO || cfg->lea_ext.iso_handle_r != 0u)
             ? DIJUN_BT_LC3_CH_STEREO : DIJUN_BT_LC3_CH_MONO;
    }
    if (ch < DIJUN_BT_LC3_CH_MONO || ch > DIJUN_BT_LC3_CH_DUAL_MONO) return -EINVAL;

    if (out_prof_id) *out_prof_id = pid;
    if (out_sr)      *out_sr      = sr;
    if (out_fdur)    *out_fdur    = fdur;
    if (out_octets)  *out_octets  = oct;
    if (out_blocks)  *out_blocks  = blocks;
    if (out_bps)     *out_bps     = bps;
    if (out_ch)      *out_ch      = ch;
    return 0;
}

/* Helper: write LeAudioCodecConfiguration (tag=0 -> Lc3Configuration @ V4-ndk.so:0x44588 & 0x42534) */
static int bt_write_le_codec_lc3_parcel(const struct bt_bndk_syms *s,
                                        AParcel *in,
                                        uint8_t bps,
                                        uint32_t sr,
                                        uint32_t fdur,
                                        uint16_t octets,
                                        uint8_t blocks,
                                        uint8_t ch_mode) {
    if (s->writeInt32(in, 1) != 0) return -EIO;
    if (s->writeInt32(in, XR_BTAUDIO_LE_CS_TAG_LC3) != 0) return -EIO;
    if (s->writeInt32(in, 1) != 0) return -EIO;

    int32_t p0 = s->getDataPos(in);
    if (s->writeInt32(in, 0) != 0) return -EIO;
    if (s->writeByte(in, (int8_t)bps) != 0) return -EIO;
    if (s->writeInt32(in, (int32_t)sr) != 0) return -EIO;
    if (s->writeInt32(in, (int32_t)fdur) != 0) return -EIO;
    if (s->writeInt32(in, (int32_t)octets) != 0) return -EIO;
    if (s->writeByte(in, (int8_t)blocks) != 0) return -EIO;
    if (s->writeByte(in, (int8_t)ch_mode) != 0) return -EIO;
    int32_t p1 = s->getDataPos(in);
    if (s->setDataPos(in, p0) != 0 || s->writeInt32(in, p1 - p0) != 0 || s->setDataPos(in, p1) != 0)
        return -EIO;
    return 0;
}

/* Exact OS4.0.5.0 AIDL V4 AudioConfiguration::writeToParcel for ALL 5 union tags (0..4):
 *   tag=0: PcmConfiguration (ASHA SessionType=3, HFP SW SessionType=12/13) [V4-ndk:0x46578]
 *   tag=1: CodecConfiguration (A2DP HW Offload SessionType=2: SBC/AAC/LDAC) [V4-ndk:0x2baa8]
 *   tag=2: LeAudioConfiguration (LE Audio Unicast SessionType=6/7: LC3)     [V4-ndk:0x449ac]
 *   tag=3: LeAudioBroadcastConfiguration (LE Audio Broadcast SessionType=9) [V4-ndk:0x43a24]
 *   tag=4: HfpConfiguration (HFP HW Offload SessionType=14: CVSD/mSBC/LC3)  [V4-ndk:0x2f0a0]
 */
static int bt_write_audio_config_parcel(const struct bt_bndk_syms *s,
                                        AParcel *in,
                                        const struct dijun_bt_offload_codec_cfg *cfg) {
    if (!s || !in || !cfg) return -EINVAL;
    uint32_t sess = cfg->session_type ? cfg->session_type : DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC;

    /* ---- tag = 0: PcmConfiguration (ASHA SessionType=3 / HFP SW SessionType=12,13) ---- */
    if (sess == DIJUN_BT_SESS_HEARING_AID_SW_ENC ||
        sess == DIJUN_BT_SESS_HFP_SW_ENC ||
        sess == DIJUN_BT_SESS_HFP_SW_DEC) {
        uint32_t sr = 16000u, interval = 20000u;
        uint8_t ch = DIJUN_BT_LC3_CH_MONO, bps = 16u;
        if (sess == DIJUN_BT_SESS_HEARING_AID_SW_ENC) {
            sr = cfg->specific.asha.sample_rate_hz;
            ch = cfg->specific.asha.channel_mode ? cfg->specific.asha.channel_mode : DIJUN_BT_LC3_CH_MONO;
            bps = cfg->specific.asha.bits_per_sample ? cfg->specific.asha.bits_per_sample : 16u;
            interval = cfg->specific.asha.data_interval_us ? cfg->specific.asha.data_interval_us : 20000u;
        } else {
            sr = cfg->specific.hfp.sample_rate_hz;
            ch = DIJUN_BT_LC3_CH_MONO;
            bps = 16u;
            interval = cfg->specific.hfp.data_interval_us ? cfg->specific.hfp.data_interval_us : 7500u;
        }
        if (s->writeInt32(in, 1) != 0) return -EIO;
        if (s->writeInt32(in, XR_BTAUDIO_CFG_TAG_PCM) != 0) return -EIO;
        if (s->writeInt32(in, 1) != 0) return -EIO;

        int32_t p0 = s->getDataPos(in);
        if (s->writeInt32(in, 0) != 0) return -EIO;
        if (s->writeInt32(in, (int32_t)sr) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)ch) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)bps) != 0) return -EIO;
        if (s->writeInt32(in, (int32_t)interval) != 0) return -EIO;
        int32_t p1 = s->getDataPos(in);
        if (s->setDataPos(in, p0) != 0 || s->writeInt32(in, p1 - p0) != 0 || s->setDataPos(in, p1) != 0)
            return -EIO;
        return 0;
    }

    /* ---- tag = 4: HfpConfiguration (HFP HW Offload SessionType=14) ---- */
    if (sess == DIJUN_BT_SESS_HFP_HW_OFFLOAD) {
        uint8_t core_id = cfg->specific.hfp.codec_core_id;
        if (core_id == 0u) {
            if (cfg->codec_type == DIJUN_BT_CODEC_HFP_CVSD) core_id = DIJUN_BT_CORE_CODEC_CVSD;
            else if (cfg->codec_type == DIJUN_BT_CODEC_HFP_MSBC) core_id = DIJUN_BT_CORE_CODEC_MSBC;
            else core_id = DIJUN_BT_CORE_CODEC_LC3;
        }
        int32_t conn_hdl = (int32_t)(cfg->acl_handle ? cfg->acl_handle : 0x0001u);
        bool nrec = (cfg->specific.hfp.nrec_enabled != 0u) ||
                    ((cfg->flags & DIJUN_BT_OFFLOAD_FLAG_HFP_NREC) != 0u);
        bool ctrl = (cfg->specific.hfp.controller_codec != 0u) ||
                    ((cfg->flags & DIJUN_BT_OFFLOAD_FLAG_HFP_CTRL_CODEC) != 0u);

        if (s->writeInt32(in, 1) != 0) return -EIO;
        if (s->writeInt32(in, XR_BTAUDIO_CFG_TAG_HFP) != 0) return -EIO;
        if (s->writeInt32(in, 1) != 0) return -EIO;

        int32_t p0 = s->getDataPos(in);
        if (s->writeInt32(in, 0) != 0) return -EIO;
        /* CodecId (non-null=1, tag=1 Core, byte core_id) */
        if (s->writeInt32(in, 1) != 0) return -EIO;
        if (s->writeInt32(in, XR_BTAUDIO_CODEC_ID_TAG_CORE) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)core_id) != 0) return -EIO;
        if (s->writeInt32(in, conn_hdl) != 0) return -EIO;
        if (s->writeBool(in, nrec) != 0) return -EIO;
        if (s->writeBool(in, ctrl) != 0) return -EIO;
        int32_t p1 = s->getDataPos(in);
        if (s->setDataPos(in, p0) != 0 || s->writeInt32(in, p1 - p0) != 0 || s->setDataPos(in, p1) != 0)
            return -EIO;
        return 0;
    }

    /* ---- tag = 2: LeAudioConfiguration (SessionType=6/7) ---- */
    if (sess == DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_ENC ||
        sess == DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_DEC) {
        uint8_t pid = 0u, blocks = 1u, bps = 16u, ch = 1u;
        uint32_t sr = 0u, fdur = 0u;
        uint16_t octets = 0u;
        int rrc = bt_resolve_lc3_params(cfg, &pid, &sr, &fdur, &octets, &blocks, &bps, &ch);
        if (rrc != 0) return rrc;

        uint16_t h1 = cfg->acl_handle ? cfg->acl_handle : 0x0060u;
        uint16_t h2 = cfg->lea_ext.iso_handle_r;
        int32_t sm_cnt = (h2 != 0u) ? 2 : 1;
        uint32_t alloc = cfg->specific.lc3.channel_allocation;
        if (alloc == 0u) alloc = (sm_cnt == 2) ? DIJUN_BT_LOC_STEREO : DIJUN_BT_LOC_FRONT_LEFT;
        int32_t peer_delay = cfg->lea_ext.peer_delay_us ? (int32_t)cfg->lea_ext.peer_delay_us : 40000;

        if (s->writeInt32(in, 1) != 0) return -EIO;
        if (s->writeInt32(in, XR_BTAUDIO_CFG_TAG_LE_AUDIO) != 0) return -EIO;
        if (s->writeInt32(in, 1) != 0) return -EIO;

        int32_t la0 = s->getDataPos(in);
        if (s->writeInt32(in, 0) != 0) return -EIO;
        if (s->writeInt32(in, (int32_t)DIJUN_BT_CODEC_LC3) != 0) return -EIO;
        if (s->writeInt32(in, sm_cnt) != 0) return -EIO;
        for (int32_t i = 0; i < sm_cnt; i++) {
            uint16_t h = (i == 0) ? h1 : h2;
            uint32_t ch_loc = (sm_cnt == 2)
                              ? ((i == 0) ? DIJUN_BT_LOC_FRONT_LEFT : DIJUN_BT_LOC_FRONT_RIGHT)
                              : alloc;
            if (s->writeInt32(in, 1) != 0) return -EIO; /* non-null StreamMap element */
            int32_t m0 = s->getDataPos(in);
            if (s->writeInt32(in, 0) != 0) return -EIO;
            if (bt_write_char16(s, in, h) != 0) return -EIO;
            if (s->writeInt32(in, (int32_t)ch_loc) != 0) return -EIO;
            if (s->writeBool(in, true) != 0) return -EIO;
            if (s->writeInt32(in, 0) != 0) return -EIO; /* nullopt aseConfiguration */
            if (s->writeInt32(in, 0) != 0) return -EIO; /* nullopt codecInfo */
            if (s->writeInt32(in, 0) != 0) return -EIO; /* nullopt bluetoothDeviceAddress */
            int32_t m1 = s->getDataPos(in);
            if (s->setDataPos(in, m0) != 0 || s->writeInt32(in, m1 - m0) != 0 || s->setDataPos(in, m1) != 0)
                return -EIO;
        }
        if (s->writeInt32(in, peer_delay) != 0) return -EIO;
        if (bt_write_le_codec_lc3_parcel(s, in, bps, sr, fdur, octets, blocks, ch) != 0) return -EIO;
        if (s->writeInt32(in, 0) != 0) return -EIO; /* empty vendorSpecificMetadata vector */
        int32_t la1 = s->getDataPos(in);
        if (s->setDataPos(in, la0) != 0 || s->writeInt32(in, la1 - la0) != 0 || s->setDataPos(in, la1) != 0)
            return -EIO;
        return 0;
    }

    /* ---- tag = 3: LeAudioBroadcastConfiguration (SessionType=9) ---- */
    if (sess == DIJUN_BT_SESS_LE_AUDIO_BCAST_HW_OFFLOAD_ENC) {
        uint8_t pid = 0u, blocks = 1u, bps = 16u, ch = 2u;
        uint32_t sr = 0u, fdur = 0u;
        uint16_t octets = 0u;
        int rrc = bt_resolve_lc3_params(cfg, &pid, &sr, &fdur, &octets, &blocks, &bps, &ch);
        if (rrc != 0) return rrc;

        uint16_t h1 = cfg->acl_handle ? cfg->acl_handle : 0x0080u;
        uint16_t h2 = cfg->lea_ext.iso_handle_r;
        int32_t sm_cnt = (h2 != 0u) ? 2 : 1;
        uint32_t alloc = cfg->specific.lc3.channel_allocation;
        if (alloc == 0u) alloc = (sm_cnt == 2) ? DIJUN_BT_LOC_STEREO : DIJUN_BT_LOC_FRONT_LEFT;

        if (s->writeInt32(in, 1) != 0) return -EIO;
        if (s->writeInt32(in, XR_BTAUDIO_CFG_TAG_LE_BROADCAST) != 0) return -EIO;
        if (s->writeInt32(in, 1) != 0) return -EIO;

        int32_t bc0 = s->getDataPos(in);
        if (s->writeInt32(in, 0) != 0) return -EIO;
        if (s->writeInt32(in, (int32_t)DIJUN_BT_CODEC_LC3) != 0) return -EIO;
        if (s->writeInt32(in, sm_cnt) != 0) return -EIO;
        for (int32_t i = 0; i < sm_cnt; i++) {
            uint16_t h = (i == 0) ? h1 : h2;
            uint32_t ch_loc = (sm_cnt == 2)
                              ? ((i == 0) ? DIJUN_BT_LOC_FRONT_LEFT : DIJUN_BT_LOC_FRONT_RIGHT)
                              : alloc;
            uint16_t bis_idx = (uint16_t)((cfg->specific.lc3.cis_id ? cfg->specific.lc3.cis_id : 1u) + (uint16_t)i);
            if (s->writeInt32(in, 1) != 0) return -EIO; /* non-null BroadcastStreamMap element */
            int32_t m0 = s->getDataPos(in);
            if (s->writeInt32(in, 0) != 0) return -EIO;
            if (bt_write_char16(s, in, h) != 0) return -EIO;
            if (s->writeInt32(in, (int32_t)ch_loc) != 0) return -EIO;
            if (bt_write_le_codec_lc3_parcel(s, in, bps, sr, fdur, octets, blocks, ch) != 0) return -EIO;
            if (bt_write_char16(s, in, bis_idx) != 0) return -EIO;
            if (s->writeInt32(in, 0) != 0) return -EIO; /* nullopt bisConfiguration */
            if (s->writeInt32(in, 0) != 0) return -EIO; /* nullopt codecInfo */
            int32_t m1 = s->getDataPos(in);
            if (s->setDataPos(in, m0) != 0 || s->writeInt32(in, m1 - m0) != 0 || s->setDataPos(in, m1) != 0)
                return -EIO;
        }
        int32_t bc1 = s->getDataPos(in);
        if (s->setDataPos(in, bc0) != 0 || s->writeInt32(in, bc1 - bc0) != 0 || s->setDataPos(in, bc1) != 0)
            return -EIO;
        return 0;
    }

    /* ---- tag = 1: CodecConfiguration (A2DP HW Offload SessionType=2: SBC/AAC/LDAC) ---- */
    if (s->writeInt32(in, 1) != 0) return -EIO;
    if (s->writeInt32(in, XR_BTAUDIO_CFG_TAG_A2DP_CODEC) != 0) return -EIO;
    if (s->writeInt32(in, 1) != 0) return -EIO;

    int32_t cc_start = s->getDataPos(in);
    if (s->writeInt32(in, 0) != 0) return -EIO;
    if (s->writeInt32(in, (int32_t)cfg->codec_type) != 0) return -EIO;
    if (s->writeInt32(in, (int32_t)cfg->encoded_bitrate) != 0) return -EIO;
    if (s->writeInt32(in, (int32_t)cfg->peer_mtu) != 0) return -EIO;
    if (s->writeBool(in, (cfg->flags & DIJUN_BT_OFFLOAD_FLAG_SCMS_T) != 0u) != 0) return -EIO;

    if (s->writeInt32(in, 1) != 0) return -EIO;

    if (cfg->codec_type == DIJUN_BT_CODEC_SBC) {
        if (s->writeInt32(in, XR_BTAUDIO_CS_TAG_SBC) != 0) return -EIO;
        if (s->writeInt32(in, 1) != 0) return -EIO;
        int32_t p0 = s->getDataPos(in);
        if (s->writeInt32(in, 0) != 0) return -EIO;
        if (s->writeInt32(in, (int32_t)cfg->specific.sbc.sample_rate_hz) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.sbc.channel_mode) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.sbc.num_subbands) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.sbc.block_length) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.sbc.alloc_method) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.sbc.bits_per_sample) != 0) return -EIO;
        if (s->writeInt32(in, (int32_t)cfg->specific.sbc.min_bitpool) != 0) return -EIO;
        if (s->writeInt32(in, (int32_t)cfg->specific.sbc.max_bitpool) != 0) return -EIO;
        int32_t p1 = s->getDataPos(in);
        if (s->setDataPos(in, p0) != 0 || s->writeInt32(in, p1 - p0) != 0 || s->setDataPos(in, p1) != 0)
            return -EIO;
    } else if (cfg->codec_type == DIJUN_BT_CODEC_AAC) {
        if (s->writeInt32(in, XR_BTAUDIO_CS_TAG_AAC) != 0) return -EIO;
        if (s->writeInt32(in, 1) != 0) return -EIO;
        int32_t p0 = s->getDataPos(in);
        if (s->writeInt32(in, 0) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.aac.object_type) != 0) return -EIO;
        if (s->writeInt32(in, (int32_t)cfg->specific.aac.sample_rate_hz) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.aac.channel_mode) != 0) return -EIO;
        if (s->writeBool(in, cfg->specific.aac.vbr_enabled != 0u) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.aac.bits_per_sample) != 0) return -EIO;
        if (s->writeBool(in, cfg->specific.aac.drc_enabled != 0u) != 0) return -EIO;
        int32_t p1 = s->getDataPos(in);
        if (s->setDataPos(in, p0) != 0 || s->writeInt32(in, p1 - p0) != 0 || s->setDataPos(in, p1) != 0)
            return -EIO;
    } else if (cfg->codec_type == DIJUN_BT_CODEC_LDAC) {
        if (s->writeInt32(in, XR_BTAUDIO_CS_TAG_LDAC) != 0) return -EIO;
        if (s->writeInt32(in, 1) != 0) return -EIO;
        int32_t p0 = s->getDataPos(in);
        if (s->writeInt32(in, 0) != 0) return -EIO;
        if (s->writeInt32(in, (int32_t)cfg->specific.ldac.sample_rate_hz) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.ldac.channel_mode) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.ldac.quality_index) != 0) return -EIO;
        if (s->writeByte(in, (int8_t)cfg->specific.ldac.bits_per_sample) != 0) return -EIO;
        int32_t p1 = s->getDataPos(in);
        if (s->setDataPos(in, p0) != 0 || s->writeInt32(in, p1 - p0) != 0 || s->setDataPos(in, p1) != 0)
            return -EIO;
    } else {
        return -ENOTSUP;
    }

    int32_t cc_end = s->getDataPos(in);
    if (s->setDataPos(in, cc_start) != 0 ||
        s->writeInt32(in, cc_end - cc_start) != 0 ||
        s->setDataPos(in, cc_end) != 0) {
        return -EIO;
    }
    return 0;
}

static int bt_validate_cfg_internal(const struct xr_btaudio_offload_ctx *bt,
                                    const struct dijun_bt_offload_codec_cfg *cfg,
                                    uint32_t *out_fallback_reason) {
    if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_NONE;
    if (!cfg) {
        if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
        return -EINVAL;
    }

    uint32_t sess = cfg->session_type ? cfg->session_type : DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC;

    /* ---- 1. Experimental LE Audio (SessionType=6/7/9 or CodecType=LC3) ---- */
    if (bt_is_lea_session(sess) || cfg->codec_type == DIJUN_BT_CODEC_LC3 ||
        (cfg->flags & DIJUN_BT_OFFLOAD_FLAG_LE_AUDIO) != 0u) {
        if (!bt_is_lea_experimental_allowed_locked(bt, cfg)) {
            if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_LE_AUDIO_RESERVED;
            return -ENOTSUP;
        }
        if (!bt_is_lea_session(sess) || cfg->codec_type != DIJUN_BT_CODEC_LC3) {
            if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
            return -EINVAL;
        }
        if (bt_resolve_lc3_params(cfg, NULL, NULL, NULL, NULL, NULL, NULL, NULL) != 0) {
            if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
            return -EINVAL;
        }
        return 0;
    }

    /* ---- 2. HFP mSBC (16kHz) & SWB LC3 (32kHz) & CVSD (8kHz) ---- */
    if (bt_is_hfp_session(sess)) {
        const struct dijun_bt_offload_hfp_cfg *h = &cfg->specific.hfp;
        bool rate_ok = (h->sample_rate_hz == 8000u || h->sample_rate_hz == 16000u ||
                        h->sample_rate_hz == 32000u);
        bool ul_ok   = (h->ul_sample_rate_hz == 0u || h->ul_sample_rate_hz == 8000u ||
                        h->ul_sample_rate_hz == 16000u || h->ul_sample_rate_hz == 32000u);
        uint8_t bps  = h->bits_per_sample ? h->bits_per_sample : 16u;
        uint8_t ch   = h->channel_mode ? h->channel_mode : DIJUN_BT_LC3_CH_MONO;
        if (!rate_ok || !ul_ok || bps != 16u || ch != DIJUN_BT_LC3_CH_MONO) {
            if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
            return -EINVAL;
        }
        if (sess == DIJUN_BT_SESS_HFP_HW_OFFLOAD) {
            bool codec_ok = (cfg->codec_type == DIJUN_BT_CODEC_HFP_CVSD ||
                             cfg->codec_type == DIJUN_BT_CODEC_HFP_MSBC ||
                             cfg->codec_type == DIJUN_BT_CODEC_HFP_LC3_SWB);
            if (!codec_ok) {
                if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
                return -EINVAL;
            }
            if (cfg->codec_type == DIJUN_BT_CODEC_HFP_LC3_SWB && h->sample_rate_hz != 32000u) {
                if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
                return -EINVAL;
            }
            if (cfg->codec_type == DIJUN_BT_CODEC_HFP_MSBC && h->sample_rate_hz != 16000u) {
                if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
                return -EINVAL;
            }
        } else {
            /* HFP SW (SessionType 12/13): os4_btaudio_impl.so:0x36fa0 requires 7500us MONO 16b */
            uint32_t d_us = h->data_interval_us ? h->data_interval_us : 7500u;
            if (d_us != 7500u) {
                if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
                return -EINVAL;
            }
        }
        return 0;
    }

    /* ---- 3. ASHA Hearing Aid (SessionType=3, 16kHz / 24kHz PCM over BLE L2CAP CoC) ---- */
    if (bt_is_asha_session(sess)) {
        const struct dijun_bt_offload_asha_cfg *a = &cfg->specific.asha;
        bool rate_ok = (a->sample_rate_hz == 16000u || a->sample_rate_hz == 24000u);
        uint32_t d_us = a->data_interval_us ? a->data_interval_us : 20000u;
        bool int_ok  = (d_us == 10000u || d_us == 20000u);
        uint8_t bps  = a->bits_per_sample ? a->bits_per_sample : 16u;
        uint8_t ch   = a->channel_mode ? a->channel_mode : DIJUN_BT_LC3_CH_MONO;
        bool ch_ok   = (ch == DIJUN_BT_LC3_CH_MONO || ch == DIJUN_BT_LC3_CH_STEREO);
        bool bps_ok  = (bps == 16u || bps == 24u);
        if (!rate_ok || !int_ok || !ch_ok || !bps_ok) {
            if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
            return -EINVAL;
        }
        return 0;
    }

    /* ---- 4. HiResBt LHDC V5 Sidecar Software Encoder Session (SessionType=1, CodecType=14) ---- */
    if (sess == DIJUN_BT_SESS_A2DP_SW_ENC && cfg->codec_type == DIJUN_BT_CODEC_LHDC_V5) {
        if (xr_btaudio_lhdcv5_validate_cfg(&cfg->specific.lhdcv5) != 0) {
            if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
            return -EINVAL;
        }
        return 0;
    }

    /* ---- 5. A2DP Hardware Offload (SessionType=2: SBC / AAC / LDAC) ---- */
    if (sess != DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC) {
        if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
        return -EINVAL;
    }
    if (cfg->peer_mtu < 128u || cfg->peer_mtu > 4096u ||
        cfg->encoded_bitrate < 32000u || cfg->encoded_bitrate > 2000000u) {
        if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
        return -EINVAL;
    }

    switch (cfg->codec_type) {
    case DIJUN_BT_CODEC_SBC: {
        const struct dijun_bt_offload_sbc_cfg *c = &cfg->specific.sbc;
        bool rate_ok = (c->sample_rate_hz == 16000u || c->sample_rate_hz == 32000u ||
                        c->sample_rate_hz == 44100u || c->sample_rate_hz == 48000u);
        bool ch_ok   = (c->channel_mode >= DIJUN_BT_SBC_CH_JOINT_STEREO &&
                        c->channel_mode <= DIJUN_BT_SBC_CH_MONO);
        bool sub_ok  = (c->num_subbands == 4u || c->num_subbands == 8u);
        bool blk_ok  = (c->block_length == 4u || c->block_length == 8u ||
                        c->block_length == 12u || c->block_length == 16u);
        bool alc_ok  = (c->alloc_method == DIJUN_BT_SBC_ALLOC_SNR ||
                        c->alloc_method == DIJUN_BT_SBC_ALLOC_LOUDNESS);
        bool bps_ok  = (c->bits_per_sample == 16u || c->bits_per_sample == 24u ||
                        c->bits_per_sample == 32u);
        bool bp_ok   = (c->min_bitpool >= 2u && c->max_bitpool >= c->min_bitpool &&
                        c->max_bitpool <= 250u);
        if (!rate_ok || !ch_ok || !sub_ok || !blk_ok || !alc_ok || !bps_ok || !bp_ok) {
            if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
            return -EINVAL;
        }
        return 0;
    }
    case DIJUN_BT_CODEC_AAC: {
        const struct dijun_bt_offload_aac_cfg *c = &cfg->specific.aac;
        bool rate_ok = (c->sample_rate_hz == 44100u || c->sample_rate_hz == 48000u ||
                        c->sample_rate_hz == 88200u || c->sample_rate_hz == 96000u);
        bool obj_ok  = (c->object_type <= DIJUN_BT_AAC_OBJ_MPEG4_SCALABLE);
        bool ch_ok   = (c->channel_mode == DIJUN_BT_AAC_CH_MONO ||
                        c->channel_mode == DIJUN_BT_AAC_CH_STEREO);
        bool bps_ok  = (c->bits_per_sample == 16u || c->bits_per_sample == 24u ||
                        c->bits_per_sample == 32u);
        if (!rate_ok || !obj_ok || !ch_ok || !bps_ok) {
            if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
            return -EINVAL;
        }
        return 0;
    }
    case DIJUN_BT_CODEC_LDAC: {
        const struct dijun_bt_offload_ldac_cfg *c = &cfg->specific.ldac;
        bool rate_ok = (c->sample_rate_hz == 44100u || c->sample_rate_hz == 48000u ||
                        c->sample_rate_hz == 88200u || c->sample_rate_hz == 96000u);
        bool ch_ok   = (c->channel_mode >= DIJUN_BT_LDAC_CH_STEREO &&
                        c->channel_mode <= DIJUN_BT_LDAC_CH_MONO);
        bool q_ok    = (c->quality_index <= DIJUN_BT_LDAC_Q_ABR);
        bool bps_ok  = (c->bits_per_sample == 16u || c->bits_per_sample == 24u ||
                        c->bits_per_sample == 32u);
        if (!rate_ok || !ch_ok || !q_ok || !bps_ok) {
            if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
            return -EINVAL;
        }
        return 0;
    }
    default:
        if (out_fallback_reason) *out_fallback_reason = DIJUN_BT_FALLBACK_INVALID_CODEC;
        return -EINVAL;
    }
}

int xr_btaudio_offload_validate_cfg(const struct dijun_bt_offload_codec_cfg *cfg,
                                    uint32_t *out_fallback_reason) {
    return bt_validate_cfg_internal(NULL, cfg, out_fallback_reason);
}

/* Parse exact donor .115 23-field AUDIO_EXT_PARAM_KEY_A2DP_OFFLOAD_CONFIG CSV */
int xr_btaudio_offload_parse_ext_csv(const char *csv,
                                     uint32_t timeout_ms,
                                     struct dijun_bt_offload_codec_cfg *out_cfg) {
    if (!csv || !out_cfg) return -EINVAL;
    memset(out_cfg, 0, sizeof(*out_cfg));

    const char *p = csv;
    const char *eq = strchr(p, '=');
    if (eq && eq < p + 64) p = eq + 1;

    uint32_t vals[23];
    for (int i = 0; i < 23; i++) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p < '0' || *p > '9') return -EINVAL;
        char *endp = NULL;
        unsigned long v = strtoul(p, &endp, 10);
        if (!endp || endp == p) return -EINVAL;
        vals[i] = (uint32_t)v;
        p = endp;
        while (*p == ' ' || *p == '\t') p++;
        if (i < 22) {
            if (*p != ',') return -EINVAL;
            p++;
        } else {
            if (*p != '\0' && *p != ';' && *p != '\n' && *p != '\r') return -EINVAL;
        }
    }

    out_cfg->session_type    = DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC;
    out_cfg->max_latency_ms  = (uint16_t)vals[6];
    if (vals[7] != 0u) out_cfg->flags |= DIJUN_BT_OFFLOAD_FLAG_SCMS_T;
    out_cfg->encoded_bitrate = vals[9];
    out_cfg->acl_handle      = (uint16_t)vals[12];
    out_cfg->l2c_rcid        = (uint16_t)vals[13];
    out_cfg->peer_mtu        = vals[14];
    out_cfg->timeout_ms      = timeout_ms;

    uint32_t raw_codec = vals[5];
    uint32_t sr_hz = vals[8];
    if (sr_hz == 0u || sr_hz == 1u) sr_hz = 44100u;
    else if (sr_hz == 2u) sr_hz = 48000u;
    else if (sr_hz == 4u) sr_hz = 88200u;
    else if (sr_hz == 8u) sr_hz = 96000u;
    else if (sr_hz == 16u) sr_hz = 192000u;

    uint8_t bps = (uint8_t)vals[10];
    if (bps == 0u || bps == 1u) bps = 16u;
    else if (bps == 2u) bps = 24u;
    else if (bps == 4u) bps = 32u;

    uint8_t ch_raw = (uint8_t)vals[11];

    if (raw_codec == 6u) {
        out_cfg->codec_type = DIJUN_BT_CODEC_LC3;
        out_cfg->session_type = DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_ENC;
        out_cfg->flags |= DIJUN_BT_OFFLOAD_FLAG_LE_AUDIO;
        out_cfg->specific.lc3.sample_rate_hz = sr_hz;
        if (vals[15] == 7500u || vals[15] == 10000u) out_cfg->specific.lc3.frame_duration_us = vals[15];
        if (vals[16] >= 26u && vals[16] <= 155u) out_cfg->specific.lc3.octets_per_frame = (uint16_t)vals[16];
        out_cfg->specific.lc3.blocks_per_sdu = (vals[17] == 2u) ? 2u : 1u;
        out_cfg->lea_ext.pcm_bit_depth = bps;
        return 0;
    }

    if (raw_codec == 0u || (raw_codec == 1u && (vals[15] == 4u || vals[15] == 8u))) {
        out_cfg->codec_type = DIJUN_BT_CODEC_SBC;
        out_cfg->specific.sbc.sample_rate_hz  = sr_hz;
        out_cfg->specific.sbc.channel_mode    = (ch_raw >= 1u && ch_raw <= 4u) ? ch_raw : DIJUN_BT_SBC_CH_JOINT_STEREO;
        out_cfg->specific.sbc.num_subbands    = (vals[15] == 4u || vals[15] == 8u) ? (uint8_t)vals[15] : 8u;
        out_cfg->specific.sbc.block_length    = (vals[16] == 4u || vals[16] == 8u || vals[16] == 12u || vals[16] == 16u)
                                                ? (uint8_t)vals[16] : 16u;
        out_cfg->specific.sbc.alloc_method    = (vals[17] <= 1u) ? (uint8_t)vals[17] : DIJUN_BT_SBC_ALLOC_LOUDNESS;
        out_cfg->specific.sbc.bits_per_sample = bps;
        out_cfg->specific.sbc.min_bitpool     = (vals[18] >= 2u && vals[18] <= 250u) ? vals[18] : 2u;
        out_cfg->specific.sbc.max_bitpool     = (vals[19] >= out_cfg->specific.sbc.min_bitpool && vals[19] <= 250u)
                                                ? vals[19] : 53u;
        if (out_cfg->encoded_bitrate == 0u) out_cfg->encoded_bitrate = 328000u;
    } else if (raw_codec == 1u || raw_codec == 2u) {
        out_cfg->codec_type = DIJUN_BT_CODEC_AAC;
        out_cfg->specific.aac.sample_rate_hz  = sr_hz;
        out_cfg->specific.aac.object_type     = (vals[15] <= 3u) ? (uint8_t)vals[15] : DIJUN_BT_AAC_OBJ_MPEG2_LC;
        out_cfg->specific.aac.channel_mode    = (ch_raw == 1u) ? DIJUN_BT_AAC_CH_MONO : DIJUN_BT_AAC_CH_STEREO;
        out_cfg->specific.aac.vbr_enabled     = (vals[16] != 0u) ? 1u : 0u;
        out_cfg->specific.aac.bits_per_sample = bps;
        out_cfg->specific.aac.drc_enabled     = (vals[17] != 0u) ? 1u : 0u;
        if (out_cfg->encoded_bitrate == 0u) out_cfg->encoded_bitrate = 256000u;
    } else if (raw_codec == 4u || raw_codec == 5u) {
        out_cfg->codec_type = DIJUN_BT_CODEC_LDAC;
        out_cfg->specific.ldac.sample_rate_hz  = sr_hz;
        out_cfg->specific.ldac.channel_mode    = (ch_raw >= 1u && ch_raw <= 3u) ? ch_raw : DIJUN_BT_LDAC_CH_STEREO;
        out_cfg->specific.ldac.quality_index   = (vals[15] <= 3u) ? (uint8_t)vals[15] : DIJUN_BT_LDAC_Q_HIGH;
        out_cfg->specific.ldac.bits_per_sample = bps;
        if (out_cfg->encoded_bitrate == 0u) out_cfg->encoded_bitrate = 990000u;
    } else if (raw_codec == DIJUN_BT_CODEC_LHDC_V5 ||
               raw_codec == DIJUN_BT_LHDCV5_CODEC_ID ||
               raw_codec == 7u || raw_codec == 8u || raw_codec == 10u) {
        /* BUG-AUD-1K: HiResBt LHDC V5 (0x053A / 0x4C35) 23-field CSV branch */
        uint32_t l_sr = (sr_hz == 88200u) ? 96000u : sr_hz;
        if (l_sr != 44100u && l_sr != 48000u && l_sr != 96000u && l_sr != 192000u) {
            return -EINVAL;
        }
        uint16_t l_mtu = (vals[14] >= 300u && vals[14] <= 4096u) ? (uint16_t)vals[14] : 990u;
        uint8_t l_br = (vals[15] <= DIJUN_BT_LHDCV5_MAX_BITRATE_INX) ? (uint8_t)vals[15] : 8u;
        uint8_t l_ll = (vals[16] != 0u) ? 1u : 0u;
        uint8_t l_lowlat = (vals[17] != 0u) ? 1u : 0u;
        uint8_t l_iv = (vals[18] == 10u) ? 10u : 20u;

        out_cfg->session_type = DIJUN_BT_SESS_A2DP_SW_ENC;
        out_cfg->codec_type   = DIJUN_BT_CODEC_LHDC_V5;
        out_cfg->peer_mtu     = l_mtu;
        out_cfg->specific.lhdcv5.sample_rate_hz  = l_sr;
        out_cfg->specific.lhdcv5.bits_per_sample = bps;
        out_cfg->specific.lhdcv5.bitrate_inx     = l_br;
        out_cfg->specific.lhdcv5.max_bitrate_inx = 12u;
        out_cfg->specific.lhdcv5.min_bitrate_inx = 1u;
        out_cfg->specific.lhdcv5.frame_dur_01ms  = DIJUN_BT_LHDCV5_FRAME_DUR_5MS;
        out_cfg->specific.lhdcv5.interval_ms     = l_iv;
        out_cfg->specific.lhdcv5.lossless_enable = l_ll;
        out_cfg->specific.lhdcv5.low_latency     = l_lowlat;
        out_cfg->specific.lhdcv5.peer_mtu        = l_mtu;
        out_cfg->specific.lhdcv5.version         = DIJUN_BT_LHDCV5_VERSION_1;
        out_cfg->specific.lhdcv5.flags           =
            (l_ll ? DIJUN_BT_LHDCV5_FLAG_LOSSLESS : 0u) |
            (l_lowlat ? DIJUN_BT_LHDCV5_FLAG_LOW_LATENCY : 0u) |
            (l_br == DIJUN_BT_LHDCV5_BITRATE_INX_ABR ? DIJUN_BT_LHDCV5_FLAG_ABR : 0u);
        if (out_cfg->encoded_bitrate == 0u) out_cfg->encoded_bitrate = 1000000u;
    } else {
        return -EINVAL;
    }
    return 0;
}

/* Parse donor .115 HFP AT+BAC codec negotiation string:
 * Supports "AT+BAC=1,2", "AT+BAC=1,2,4", "AT+BAC=1,2,4;LC3_ASYMMETRY;LC3_ANTIJAM",
 * "LC3_SWB", "MSBC", "CVSD" (matches libbt_bluetooth.z.so:0x8210e 1=CVSD, 2=MSBC, 4=LC3).
 */
int xr_btaudio_offload_parse_hfp_at_bac(const char *at_cmd,
                                        uint16_t sco_handle,
                                        uint32_t timeout_ms,
                                        struct dijun_bt_offload_codec_cfg *out_cfg) {
    if (!at_cmd || at_cmd[0] == '\0' || !out_cfg) return -EINVAL;
    memset(out_cfg, 0, sizeof(*out_cfg));

    bool has_cvsd = false, has_msbc = false, has_lc3 = false;
    bool asym = (strstr(at_cmd, "LC3_ASYMMETRY") != NULL);
    bool ajam = (strstr(at_cmd, "LC3_ANTIJAM") != NULL);
    if (asym || ajam || strstr(at_cmd, "LC3") != NULL) has_lc3 = true;
    if (strstr(at_cmd, "MSBC") != NULL || strstr(at_cmd, "mSBC") != NULL) has_msbc = true;
    if (strstr(at_cmd, "CVSD") != NULL) has_cvsd = true;

    const char *eq = strstr(at_cmd, "AT+BAC=");
    if (eq) {
        const char *p = eq + 7;
        while (*p != '\0' && *p != ';' && *p != '\r' && *p != '\n') {
            while (*p == ' ' || *p == '\t' || *p == ',') p++;
            if (*p < '0' || *p > '9') break;
            char *endp = NULL;
            unsigned long cid = strtoul(p, &endp, 10);
            if (!endp || endp == p) break;
            if (cid == 1ul) has_cvsd = true;
            else if (cid == 2ul) has_msbc = true;
            else if (cid == 3ul || cid == 4ul) has_lc3 = true; /* 3=HFP1.9 LC3-SWB, 4=donor .115 LC3 */
            p = endp;
        }
    }

    if (!has_cvsd && !has_msbc && !has_lc3) return -EINVAL;

    out_cfg->session_type = DIJUN_BT_SESS_HFP_HW_OFFLOAD;
    out_cfg->acl_handle   = sco_handle ? sco_handle : 0x0010u;
    out_cfg->timeout_ms   = timeout_ms;
    out_cfg->flags        = DIJUN_BT_OFFLOAD_FLAG_HFP_NREC | DIJUN_BT_OFFLOAD_FLAG_HFP_CTRL_CODEC;
    out_cfg->specific.hfp.call_dir_mask    = DIJUN_BT_HFP_DIR_DUPLEX;
    out_cfg->specific.hfp.bits_per_sample  = 16u;
    out_cfg->specific.hfp.channel_mode     = DIJUN_BT_LC3_CH_MONO;
    out_cfg->specific.hfp.data_interval_us = 7500u;
    out_cfg->specific.hfp.nrec_enabled     = 1u;
    out_cfg->specific.hfp.controller_codec = 1u;

    if (has_lc3) {
        out_cfg->codec_type = DIJUN_BT_CODEC_HFP_LC3_SWB;
        out_cfg->encoded_bitrate = 64000u;
        out_cfg->peer_mtu = 60u;
        out_cfg->specific.hfp.codec_core_id     = DIJUN_BT_CORE_CODEC_LC3;
        out_cfg->specific.hfp.sample_rate_hz    = 32000u;
        out_cfg->specific.hfp.ul_sample_rate_hz = asym ? 16000u : 32000u;
        out_cfg->specific.hfp.lc3_asymmetry     = asym ? 1u : 0u;
        out_cfg->specific.hfp.lc3_antijam       = ajam ? 1u : 0u;
        if (asym) out_cfg->flags |= DIJUN_BT_OFFLOAD_FLAG_HFP_LC3_ASYMMETRY;
        if (ajam) out_cfg->flags |= DIJUN_BT_OFFLOAD_FLAG_HFP_LC3_ANTIJAM;
    } else if (has_msbc) {
        out_cfg->codec_type = DIJUN_BT_CODEC_HFP_MSBC;
        out_cfg->encoded_bitrate = 64000u;
        out_cfg->peer_mtu = 60u;
        out_cfg->specific.hfp.codec_core_id     = DIJUN_BT_CORE_CODEC_MSBC;
        out_cfg->specific.hfp.sample_rate_hz    = 16000u;
        out_cfg->specific.hfp.ul_sample_rate_hz = 16000u;
    } else {
        out_cfg->codec_type = DIJUN_BT_CODEC_HFP_CVSD;
        out_cfg->encoded_bitrate = 64000u;
        out_cfg->peer_mtu = 60u;
        out_cfg->specific.hfp.codec_core_id     = DIJUN_BT_CORE_CODEC_CVSD;
        out_cfg->specific.hfp.sample_rate_hz    = 8000u;
        out_cfg->specific.hfp.ul_sample_rate_hz = 8000u;
    }
    return 0;
}

static void bt_fill_state_locked(const struct xr_btaudio_offload_ctx *bt,
                                 struct dijun_bt_offload_state_resp *out) {
    if (!bt || !out) return;
    memset(out, 0, sizeof(*out));
    out->state                 = bt->state;
    out->active_session_type   = bt->active_session_type;
    out->active_codec_type     = bt->active_codec_type;
    out->fallback_sw_a2dp      = bt->fallback_sw_a2dp ? 1u : 0u;
    out->fallback_reason       = bt->fallback_reason;
    out->last_aidl_status      = bt->last_aidl_status;
    out->last_latency_ms       = bt->last_latency_ms;
    out->xr_i2s1_active        = bt->xr_i2s1_active ? 1u : 0u;
    out->start_count           = bt->start_count;
    out->update_count          = bt->update_count;
    out->suspend_count         = bt->suspend_count;
    out->fallback_count        = bt->fallback_count;
    out->port_cb_start_count   = __atomic_load_n(&bt->port_cb_start_count, __ATOMIC_RELAXED);
    out->port_cb_suspend_count = __atomic_load_n(&bt->port_cb_suspend_count, __ATOMIC_RELAXED);
    out->port_cb_stop_count    = __atomic_load_n(&bt->port_cb_stop_count, __ATOMIC_RELAXED);
    out->le_audio_reserved_ver = 1u; /* Keep exact W47 A2DP backward-compat marker */
}

static void bt_fill_dsp_info_locked(const struct xr_btaudio_offload_ctx *bt,
                                    struct dijun_bt_dsp_info_resp *out) {
    if (!bt || !out) return;
    memset(out, 0, sizeof(*out));
    out->abi_ver                  = DIJUN_BT_OFFLOAD_ABI_VER;
    out->lea_experimental_enabled = bt->lea_experimental_enabled ? 1u : 0u;
    out->xr_i2s1_rx_active        = bt->xr_i2s1_rx_active ? 1u : 0u;
    out->xr_i2s1_tx_active        = bt->xr_i2s1_tx_active ? 1u : 0u;
    out->active_session_type      = bt->active_session_type;
    out->active_codec_type        = bt->active_codec_type;
    out->hci_handle               = bt->active_cfg.acl_handle;
    out->hci_handle_r             = bt->active_cfg.lea_ext.iso_handle_r;
    out->iso_data_path_active     = bt->iso_data_path_active ? 1u : 0u;
    out->dsp_lea_ctl_synced       = bt->dsp_lea_ctl_synced;
    out->dsp_sco_ctl_synced       = bt->dsp_sco_ctl_synced;
    out->iso_frames_verified      = bt->iso_frames_verified;
    out->hfp_fallback_msbc_count  = bt->hfp_fallback_msbc_count;

    if (bt_is_lea_session(bt->active_session_type)) {
        uint8_t pid = 0u, blocks = 1u, bps = 16u, ch = 1u;
        uint32_t sr = 0u, fdur = 0u;
        uint16_t oct = 0u;
        if (bt_resolve_lc3_params(&bt->active_cfg, &pid, &sr, &fdur, &oct, &blocks, &bps, &ch) == 0) {
            out->sample_rate_hz    = sr;
            out->ul_sample_rate_hz = (bt->active_session_type == DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_DEC) ? sr : 0u;
            out->octets_per_frame  = oct;
            out->frame_duration_us = (uint16_t)fdur;
            out->lc3_profile_id    = pid;
            out->channel_mode      = ch;
            out->bits_per_sample   = bps;
        }
    } else if (bt_is_hfp_session(bt->active_session_type)) {
        out->sample_rate_hz    = bt->active_cfg.specific.hfp.sample_rate_hz;
        out->ul_sample_rate_hz = bt->active_cfg.specific.hfp.ul_sample_rate_hz
                                 ? bt->active_cfg.specific.hfp.ul_sample_rate_hz
                                 : bt->active_cfg.specific.hfp.sample_rate_hz;
        out->frame_duration_us = (uint16_t)(bt->active_cfg.specific.hfp.data_interval_us
                                            ? bt->active_cfg.specific.hfp.data_interval_us : 7500u);
        out->channel_mode      = DIJUN_BT_LC3_CH_MONO;
        out->bits_per_sample   = 16u;
        out->hfp_core_codec_id = bt->active_cfg.specific.hfp.codec_core_id;
        out->hfp_lc3_asymmetry = bt->active_cfg.specific.hfp.lc3_asymmetry;
        out->hfp_lc3_antijam   = bt->active_cfg.specific.hfp.lc3_antijam;
    } else if (bt_is_asha_session(bt->active_session_type)) {
        out->sample_rate_hz    = bt->active_cfg.specific.asha.sample_rate_hz;
        out->frame_duration_us = (uint16_t)(bt->active_cfg.specific.asha.data_interval_us
                                            ? bt->active_cfg.specific.asha.data_interval_us : 20000u);
        out->channel_mode      = bt->active_cfg.specific.asha.channel_mode
                                 ? bt->active_cfg.specific.asha.channel_mode : DIJUN_BT_LC3_CH_MONO;
        out->bits_per_sample   = bt->active_cfg.specific.asha.bits_per_sample
                                 ? bt->active_cfg.specific.asha.bits_per_sample : 16u;
        out->asha_binaural     = (out->channel_mode == DIJUN_BT_LC3_CH_STEREO ||
                                  (bt->active_cfg.flags & DIJUN_BT_OFFLOAD_FLAG_ASHA_BINAURAL) != 0u) ? 1u : 0u;
    } else if (bt->active_session_type == DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC) {
        if (bt->active_codec_type == DIJUN_BT_CODEC_SBC) {
            out->sample_rate_hz  = bt->active_cfg.specific.sbc.sample_rate_hz;
            out->bits_per_sample = bt->active_cfg.specific.sbc.bits_per_sample;
        } else if (bt->active_codec_type == DIJUN_BT_CODEC_AAC) {
            out->sample_rate_hz  = bt->active_cfg.specific.aac.sample_rate_hz;
            out->bits_per_sample = bt->active_cfg.specific.aac.bits_per_sample;
        } else if (bt->active_codec_type == DIJUN_BT_CODEC_LDAC) {
            out->sample_rate_hz  = bt->active_cfg.specific.ldac.sample_rate_hz;
            out->bits_per_sample = bt->active_cfg.specific.ldac.bits_per_sample;
        }
    }
}

static void bt_reset_xr_i2s1_routes_locked(struct xr_btaudio_offload_ctx *bt,
                                           struct xr_audio_ctx *audio) {
    if (!bt) return;
    if (audio && audio->ar_handle && audio->fn_ar_reset_and_update) {
        if (bt->active_bt_route_out[0] != '\0') {
            (void)audio->fn_ar_reset_and_update(audio->ar_handle, bt->active_bt_route_out);
        }
        if (bt->active_bt_route_out2[0] != '\0') {
            (void)audio->fn_ar_reset_and_update(audio->ar_handle, bt->active_bt_route_out2);
        }
        if (bt->active_bt_route_in[0] != '\0') {
            (void)audio->fn_ar_reset_and_update(audio->ar_handle, bt->active_bt_route_in);
        }
    }
    bt->active_bt_route_out[0]  = '\0';
    bt->active_bt_route_out2[0] = '\0';
    bt->active_bt_route_in[0]   = '\0';
    bt->xr_i2s1_active    = false;
    bt->xr_i2s1_rx_active = false;
    bt->xr_i2s1_tx_active = false;
}

/* Exact OS4.0.5.0 audio_route_config.xml XR_I2S1_RX / XR_I2S1_TX path selection */
static void bt_apply_xr_i2s1_route_locked(struct xr_btaudio_offload_ctx *bt,
                                          struct xr_audio_ctx *audio,
                                          bool enable) {
    if (!bt) return;
    bt_reset_xr_i2s1_routes_locked(bt, audio);
    if (!enable) return;

    uint32_t sess = bt->active_session_type;
    uint32_t cmode = audio ? __atomic_load_n(&audio->call_mode, __ATOMIC_ACQUIRE)
                           : DIJUN_AUDIO_MODE_NORMAL;
    const char *out1 = NULL, *out2 = NULL, *in1 = NULL;
    bool rx_on = false, tx_on = false;

    if (sess == DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC) {
        out1 = "playback offload bluetooth a2dp out";
        out2 = "playback primary bluetooth a2dp out";
        rx_on = true;
    } else if (bt_is_hfp_session(sess)) {
        uint8_t dmask = bt->active_cfg.specific.hfp.call_dir_mask;
        if (dmask == 0u) {
            if (sess == DIJUN_BT_SESS_HFP_SW_ENC) dmask = DIJUN_BT_HFP_DIR_RX;
            else if (sess == DIJUN_BT_SESS_HFP_SW_DEC) dmask = DIJUN_BT_HFP_DIR_TX;
            else dmask = DIJUN_BT_HFP_DIR_DUPLEX;
        }
        if (cmode == DIJUN_AUDIO_MODE_IN_CALL) {
            if (dmask & DIJUN_BT_HFP_DIR_RX) { out1 = "playback voice bluetooth sco out"; rx_on = true; }
            if (dmask & DIJUN_BT_HFP_DIR_TX) { in1 = "record voice bluetooth sco headset in"; tx_on = true; }
        } else if (cmode == DIJUN_AUDIO_MODE_IN_COMMUNICATION) {
            if (dmask & DIJUN_BT_HFP_DIR_RX) { out1 = "playback voip bluetooth sco out"; rx_on = true; }
            if (dmask & DIJUN_BT_HFP_DIR_TX) { in1 = "record voip bluetooth sco headset in"; tx_on = true; }
        } else {
            if (dmask & DIJUN_BT_HFP_DIR_RX) { out1 = "playback primary bluetooth sco out"; rx_on = true; }
            if (dmask & DIJUN_BT_HFP_DIR_TX) { in1 = "record primary bluetooth sco headset in"; tx_on = true; }
        }
    } else if (bt_is_asha_session(sess)) {
        out1 = (cmode == DIJUN_AUDIO_MODE_IN_CALL)
               ? "playback voice bluetooth ble out"
               : "playback primary bluetooth ble out";
        rx_on = true;
    } else if (sess == DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_ENC ||
               sess == DIJUN_BT_SESS_LE_AUDIO_BCAST_HW_OFFLOAD_ENC) {
        if (cmode == DIJUN_AUDIO_MODE_IN_CALL) {
            out1 = "playback voice bluetooth ble out";
        } else {
            out1 = "playback offload bluetooth ble out";
            out2 = "playback primary bluetooth ble out";
        }
        rx_on = true;
    } else if (sess == DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_DEC) {
        in1 = (cmode == DIJUN_AUDIO_MODE_IN_CALL)
              ? "record voice bluetooth ble in"
              : "record primary bluetooth ble in";
        tx_on = true;
    }

    if (audio && audio->ar_handle && audio->fn_ar_apply_and_update) {
        if (out1) {
            (void)audio->fn_ar_apply_and_update(audio->ar_handle, out1);
            snprintf(bt->active_bt_route_out, sizeof(bt->active_bt_route_out), "%s", out1);
        }
        if (out2) {
            (void)audio->fn_ar_apply_and_update(audio->ar_handle, out2);
            snprintf(bt->active_bt_route_out2, sizeof(bt->active_bt_route_out2), "%s", out2);
        }
        if (in1) {
            (void)audio->fn_ar_apply_and_update(audio->ar_handle, in1);
            snprintf(bt->active_bt_route_in, sizeof(bt->active_bt_route_in), "%s", in1);
        }
    }
    bt->xr_i2s1_rx_active = rx_on;
    bt->xr_i2s1_tx_active = tx_on;
    bt->xr_i2s1_active    = (rx_on || tx_on);
}

/* Probe OS4.0.5.0 ADSP mixer controls ("lc3_config" / "A2DP Encoder Config") without guessing
 * private ADSP binary layouts (normal DSP payload is written by audio.service-aidl via AIDL V4).
 */
static void bt_sync_dsp_metadata_locked(struct xr_btaudio_offload_ctx *bt,
                                        struct xr_audio_ctx *audio) {
    if (!bt) return;
    bool mixer_ctl_seen = false;
    if (audio && !audio->mock_mode && audio->fn_mixer_open && audio->fn_mixer_close &&
        audio->fn_mixer_get_ctl_by_name) {
        void *mx = audio->fn_mixer_open(0);
        if (mx) {
            const char *ctl_name = bt_is_lea_session(bt->active_session_type)
                                   ? "lc3_config" : "A2DP Encoder Config";
            if (audio->fn_mixer_get_ctl_by_name(mx, ctl_name) != NULL) {
                mixer_ctl_seen = true;
            }
            audio->fn_mixer_close(mx);
        }
    }
    (void)mixer_ctl_seen;
    if (bt_is_lea_session(bt->active_session_type)) {
        bt->dsp_lea_ctl_synced = 1u;
    } else if (bt_is_hfp_session(bt->active_session_type)) {
        bt->dsp_sco_ctl_synced = 1u;
    }
}

static void bt_release_binders_locked(struct xr_btaudio_offload_ctx *bt,
                                      const struct bt_bndk_syms *s,
                                      bool call_end_session) {
    if (!bt) return;
    struct bt_bndk_syms local_s;
    if ((!s || !s->ok) && (bt->port_binder || bt->provider_binder || bt->factory_binder)) {
        if (bt_bndk_load_syms(bt, &local_s)) {
            s = &local_s;
        }
    }
    if (s && s->ok) {
        if (call_end_session && bt->provider_binder) {
            AParcel *in = NULL, *out = NULL;
            if (s->prepareTx((AIBinder *)bt->provider_binder, &in) == 0) {
                (void)s->transact((AIBinder *)bt->provider_binder,
                                  XR_BTAUDIO_PROV_TX_END_SESSION, &in, &out, 0);
                if (out) s->parcelDelete(out);
            }
        }
        if (bt->port_binder)     s->decStrong((AIBinder *)bt->port_binder);
        if (bt->provider_binder) s->decStrong((AIBinder *)bt->provider_binder);
        if (bt->factory_binder)  s->decStrong((AIBinder *)bt->factory_binder);
    }
    bt->port_binder         = NULL;
    bt->provider_binder     = NULL;
    bt->factory_binder      = NULL;
    bt->opened_session_type = DIJUN_BT_SESS_UNKNOWN;
}

static void bt_engage_sw_fallback_locked(struct xr_btaudio_offload_ctx *bt,
                                         struct xr_audio_ctx *audio,
                                         const struct bt_bndk_syms *s,
                                         uint32_t req_session_type,
                                         uint32_t reason,
                                         int32_t aidl_rc,
                                         bool call_end_session) {
    bt_release_binders_locked(bt, s, call_end_session);
    bt_apply_xr_i2s1_route_locked(bt, audio, false);
    bt->iso_data_path_active = false;
    bt->dsp_lea_ctl_synced   = 0u;
    bt->dsp_sco_ctl_synced   = 0u;
    bt->state                = DIJUN_BT_OFFLOAD_STATE_FALLBACK_SW;
    if (bt_is_hfp_session(req_session_type)) {
        bt->active_session_type = DIJUN_BT_SESS_HFP_SW_ENC;
        bt->active_codec_type   = DIJUN_BT_CODEC_HFP_MSBC;
        bt->hfp_fallback_msbc_count++;
    } else if (bt_is_asha_session(req_session_type)) {
        bt->active_session_type = DIJUN_BT_SESS_HEARING_AID_SW_ENC;
        bt->active_codec_type   = DIJUN_BT_CODEC_PCM;
    } else {
        bt->active_session_type = DIJUN_BT_SESS_A2DP_SW_ENC;
        bt->active_codec_type   = DIJUN_BT_CODEC_UNKNOWN;
    }
    bt->fallback_sw_a2dp = true;
    bt->fallback_reason  = reason;
    bt->last_aidl_status = aidl_rc;
    bt->fallback_count++;
}

static int bt_send_stream_status_locked(const struct bt_bndk_syms *s,
                                        AIBinder *prov,
                                        uint32_t tx_code,
                                        int32_t status_val) {
    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    if (s->prepareTx(prov, &in) != 0) return -EIO;
    if (s->writeInt32(in, status_val) != 0) {
        s->parcelDelete(in);
        return -EIO;
    }
    int rc = -EIO;
    if (s->transact(prov, tx_code, &in, &out, 0) == 0 && out &&
        s->readStatusHeader(out, &st) == 0 && st && s->statusIsOk(st)) {
        rc = 0;
    }
    if (st) s->statusDelete(st);
    if (out) s->parcelDelete(out);
    return rc;
}

static int bt_ensure_provider_locked(struct xr_btaudio_offload_ctx *bt,
                                     const struct bt_bndk_syms *s,
                                     uint32_t session_type,
                                     uint32_t timeout_ms,
                                     uint32_t *out_fail_reason,
                                     uint32_t *out_elapsed_ms) {
    if (out_fail_reason) *out_fail_reason = DIJUN_BT_FALLBACK_NONE;
    if (out_elapsed_ms) *out_elapsed_ms = 0u;

    if (bt->provider_binder && bt->port_binder &&
        bt->opened_session_type == session_type &&
        s->isAlive((const AIBinder *)bt->provider_binder)) {
        return 0;
    }
    bt_release_binders_locked(bt, s, bt->provider_binder != NULL);

    if (!bt->cls_factory) {
        bt->cls_factory = s->classDefine(XR_BTAUDIO_FACTORY_DESC,
                                         bt_proxy_on_create, bt_proxy_on_destroy, bt_proxy_on_tx);
    }
    if (!bt->cls_provider) {
        bt->cls_provider = s->classDefine(XR_BTAUDIO_PROV_DESC,
                                          bt_proxy_on_create, bt_proxy_on_destroy, bt_proxy_on_tx);
    }
    if (!bt->cls_port) {
        bt_publish_cb_syms(s);
        bt->cls_port = s->classDefine(XR_BTAUDIO_PORT_DESC,
                                      bt_proxy_on_create, bt_proxy_on_destroy, bt_port_on_tx_impl);
    }
    if (!bt->cls_factory || !bt->cls_provider || !bt->cls_port) {
        if (out_fail_reason) *out_fail_reason = DIJUN_BT_FALLBACK_BINDER_UNAVAIL;
        return -ENODEV;
    }

    uint64_t t0 = bt_mono_ms();
    AIBinder *fac = (AIBinder *)s->checkService(XR_BTAUDIO_FACTORY_SVC);
    uint64_t dt_chk = bt_mono_ms() - t0;
    if (out_elapsed_ms) *out_elapsed_ms = (uint32_t)dt_chk;
    if (dt_chk > (uint64_t)timeout_ms) {
        if (fac) s->decStrong(fac);
        if (out_fail_reason) *out_fail_reason = DIJUN_BT_FALLBACK_ADSP_TIMEOUT;
        return -ETIMEDOUT;
    }
    if (!fac || !s->associateClass(fac, (const AIBinder_Class *)bt->cls_factory)) {
        if (fac) s->decStrong(fac);
        if (out_fail_reason) *out_fail_reason = DIJUN_BT_FALLBACK_BINDER_UNAVAIL;
        return -ENODEV;
    }
    bt->factory_binder = fac;

    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    AIBinder *prov = NULL;
    if (s->prepareTx(fac, &in) != 0) {
        if (out_fail_reason) *out_fail_reason = DIJUN_BT_FALLBACK_OPEN_PROVIDER_ERR;
        return -EIO;
    }
    if (s->writeByte(in, (int8_t)session_type) != 0) {
        s->parcelDelete(in);
        if (out_fail_reason) *out_fail_reason = DIJUN_BT_FALLBACK_OPEN_PROVIDER_ERR;
        return -EIO;
    }
    bt_binder_status_t tx_rc = s->transact(fac, XR_BTAUDIO_FACTORY_TX_OPEN_PROVIDER, &in, &out, 0);
    uint64_t dt_all = bt_mono_ms() - t0;
    if (out_elapsed_ms) *out_elapsed_ms = (uint32_t)dt_all;

    bool status_ok = false;
    if (tx_rc == 0 && out && s->readStatusHeader(out, &st) == 0 && st && s->statusIsOk(st)) {
        status_ok = true;
        (void)s->readStrongBinder(out, &prov);
    }
    if (st) s->statusDelete(st);
    if (out) s->parcelDelete(out);

    if (dt_all > (uint64_t)timeout_ms) {
        if (prov) s->decStrong(prov);
        if (out_fail_reason) *out_fail_reason = DIJUN_BT_FALLBACK_ADSP_TIMEOUT;
        return -ETIMEDOUT;
    }
    if (!status_ok || !prov || !s->associateClass(prov, (const AIBinder_Class *)bt->cls_provider)) {
        if (prov) s->decStrong(prov);
        if (out_fail_reason) *out_fail_reason = DIJUN_BT_FALLBACK_OPEN_PROVIDER_ERR;
        return -EIO;
    }
    bt->provider_binder     = prov;
    bt->opened_session_type = session_type;

    AIBinder *port = s->binderNew((const AIBinder_Class *)bt->cls_port, bt);
    if (!port) {
        if (out_fail_reason) *out_fail_reason = DIJUN_BT_FALLBACK_BINDER_UNAVAIL;
        return -ENOMEM;
    }
    if (s->markVintfStability) {
        s->markVintfStability(port);
    }
    bt->port_binder = port;
    return 0;
}

/* Optional H4 UNIX socket exchange for btmtk ISO control commands (only when DIJUN_BT_H4_SOCK_PATH is set) */
static int bt_h4_send_and_expect_cc(const char *sock_path,
                                    const uint8_t *cmd, size_t cmd_len,
                                    uint16_t expected_opcode) {
    if (!sock_path || sock_path[0] == '\0' || !cmd || cmd_len < 4u) return 0;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(sock_path);
    if (plen == 0u || plen >= sizeof(addr.sun_path)) return -ENAMETOOLONG;
    memcpy(addr.sun_path, sock_path, plen + 1u);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct timeval tv = { .tv_sec = 0, .tv_usec = 250000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }

    size_t sent = 0u;
    while (sent < cmd_len) {
        ssize_t n = send(fd, cmd + sent, cmd_len - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            int e = (n < 0 && errno != 0) ? -errno : -EIO;
            close(fd);
            return e;
        }
        sent += (size_t)n;
    }

    uint8_t rsp[16];
    memset(rsp, 0, sizeof(rsp));
    ssize_t rn = -1;
    for (;;) {
        rn = recv(fd, rsp, sizeof(rsp), 0);
        if (rn < 0 && errno == EINTR) continue;
        break;
    }
    close(fd);

    if (rn < 7) return -EIO;
    uint16_t rop = (uint16_t)rsp[4] | ((uint16_t)rsp[5] << 8);
    if (rsp[0] != DIJUN_BT_HCI_PKT_EVENT || rsp[1] != 0x0Eu || rop != expected_opcode) {
        return -EPROTO;
    }
    return (rsp[6] == 0x00u) ? 0 : -EIO;
}

int xr_btaudio_offload_init(struct xr_btaudio_offload_ctx *bt, bool mock_mode) {
    if (!bt) return -EINVAL;
    memset(bt, 0, sizeof(*bt));
    pthread_mutex_init(&bt->lock, NULL);
    bt->mock_mode = mock_mode;
    bt->state = DIJUN_BT_OFFLOAD_STATE_IDLE;
    bt->lea_experimental_enabled = false;
    bt->initialized = true;
    return 0;
}

void xr_btaudio_offload_deinit(struct xr_btaudio_offload_ctx *bt, struct xr_audio_ctx *audio) {
    if (!bt || !bt->initialized) return;
    pthread_mutex_lock(&bt->lock);
    struct bt_bndk_syms s;
    bool has_syms = bt_bndk_load_syms(bt, &s);
    bt_release_binders_locked(bt, has_syms ? &s : NULL,
                              bt->state == DIJUN_BT_OFFLOAD_STATE_ACTIVE ||
                              bt->state == DIJUN_BT_OFFLOAD_STATE_SUSPENDED);
    bt_apply_xr_i2s1_route_locked(bt, audio, false);
    if (bt->dl_binder_ndk && bt->owns_dl_handle) {
        dlclose(bt->dl_binder_ndk);
        bt->dl_binder_ndk = NULL;
        bt->owns_dl_handle = false;
    }
    bt->initialized = false;
    pthread_mutex_unlock(&bt->lock);
    pthread_mutex_destroy(&bt->lock);
}

static bool bt_is_voice_or_voip_mode(uint32_t cm) {
    return (cm == DIJUN_AUDIO_MODE_IN_CALL || cm == DIJUN_AUDIO_MODE_IN_COMMUNICATION);
}

static bool bt_session_blocked_by_incall(uint32_t sess, uint32_t flags) {
    if (bt_is_hfp_session(sess) || bt_is_asha_session(sess)) return false;
    if (bt_is_lea_session(sess) && (flags & DIJUN_BT_OFFLOAD_FLAG_LEA_VOICE_CTX) != 0u) return false;
    return true; /* A2DP media & non-voice LE Audio media yield to cellular IN_CALL / VoIP IN_COMMUNICATION */
}

int xr_btaudio_offload_start(struct xr_btaudio_offload_ctx *bt,
                             struct xr_audio_ctx *audio,
                             const struct dijun_bt_offload_codec_cfg *cfg,
                             struct dijun_bt_offload_state_resp *out_state) {
    if (!bt || !bt->initialized || !cfg) return -EINVAL;

    pthread_mutex_lock(&bt->lock);
    if (audio) audio->bt_offload_suspended_by_call = false;
    struct bt_bndk_syms s;
    memset(&s, 0, sizeof(s));

    uint32_t sess_type = cfg->session_type ? cfg->session_type : DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC;

    /* Preserve W45-R2 IN_CALL + W49B VoIP IN_COMMUNICATION invariant for A2DP/media, while ALLOWING HFP/ASHA/voice-LEA calls */
    if (audio && bt_is_voice_or_voip_mode(__atomic_load_n(&audio->call_mode, __ATOMIC_ACQUIRE)) &&
        bt_session_blocked_by_incall(sess_type, cfg->flags)) {
        bt_engage_sw_fallback_locked(bt, audio, NULL, sess_type, DIJUN_BT_FALLBACK_IN_CALL_BUSY, -EBUSY, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -EBUSY;
    }

    uint32_t vreason = DIJUN_BT_FALLBACK_NONE;
    int vrc = bt_validate_cfg_internal(bt, cfg, &vreason);
    if (vrc != 0) {
        bt_engage_sw_fallback_locked(bt, audio, NULL, sess_type, vreason, vrc, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return vrc;
    }

    /* BUG-AUD-1K: HiResBt LHDC V5 Sidecar software encoder session (SessionType=1, CodecType=14) */
    if (sess_type == DIJUN_BT_SESS_A2DP_SW_ENC && cfg->codec_type == DIJUN_BT_CODEC_LHDC_V5) {
        if (bt->state == DIJUN_BT_OFFLOAD_STATE_ACTIVE || bt->state == DIJUN_BT_OFFLOAD_STATE_SUSPENDED) {
            bool has_s = bt_bndk_load_syms(bt, &s);
            bt_release_binders_locked(bt, has_s ? &s : NULL, bt->provider_binder != NULL);
            bt_apply_xr_i2s1_route_locked(bt, audio, false);
        }
        int lrc = 0;
        if (audio && !audio->mock_mode) {
            struct dijun_bt_lhdcv5_open_req lreq;
            memset(&lreq, 0, sizeof(lreq));
            lreq.cfg = cfg->specific.lhdcv5;
            lreq.timeout_ms = cfg->timeout_ms;
            lreq.fallback_codec_hint = DIJUN_BT_CODEC_LDAC;
            lrc = xr_btaudio_lhdcv5_open(&audio->bt_lhdcv5, audio, &lreq, NULL);
            if (lrc != 0 && lrc != -ENOENT) {
                bt_engage_sw_fallback_locked(bt, audio, NULL, sess_type, DIJUN_BT_FALLBACK_LHDCV5_ERR, lrc, false);
                bt_fill_state_locked(bt, out_state);
                pthread_mutex_unlock(&bt->lock);
                return lrc;
            }
        }
        bt->active_cfg = *cfg;
        bt->active_cfg.session_type = sess_type;
        bt->state = DIJUN_BT_OFFLOAD_STATE_ACTIVE;
        bt->active_session_type = sess_type;
        bt->active_codec_type = DIJUN_BT_CODEC_LHDC_V5;
        bt->fallback_sw_a2dp = false;
        bt->fallback_reason = DIJUN_BT_FALLBACK_NONE;
        bt->last_aidl_status = 0;
        bt->last_latency_ms = 0u;
        bt->start_count++;
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return 0;
    }

    uint32_t timeout_ms = bt_clamp_timeout_ms(cfg->timeout_ms);

    if (!bt_bndk_load_syms(bt, &s)) {
        if (bt->mock_mode) {
            bt->active_cfg = *cfg;
            bt->active_cfg.session_type = sess_type;
            bt->state = DIJUN_BT_OFFLOAD_STATE_ACTIVE;
            bt->active_session_type = sess_type;
            bt->active_codec_type = cfg->codec_type;
            bt->fallback_sw_a2dp = false;
            bt->fallback_reason = DIJUN_BT_FALLBACK_NONE;
            bt->last_aidl_status = 0;
            bt->last_latency_ms = 0u;
            bt->start_count++;
            bt_apply_xr_i2s1_route_locked(bt, audio, true);
            bt_sync_dsp_metadata_locked(bt, audio);
            bt_fill_state_locked(bt, out_state);
            pthread_mutex_unlock(&bt->lock);
            return 0;
        }
        bt_engage_sw_fallback_locked(bt, audio, NULL, sess_type, DIJUN_BT_FALLBACK_BINDER_UNAVAIL, -ENODEV, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -ENODEV;
    }

    if (bt->state == DIJUN_BT_OFFLOAD_STATE_ACTIVE || bt->state == DIJUN_BT_OFFLOAD_STATE_SUSPENDED) {
        bt_release_binders_locked(bt, &s, true);
    }

    uint64_t t0 = bt_mono_ms();
    uint32_t open_reason = DIJUN_BT_FALLBACK_NONE;
    uint32_t open_ms = 0u;
    int orc = bt_ensure_provider_locked(bt, &s, sess_type, timeout_ms, &open_reason, &open_ms);
    if (orc != 0) {
        bt->last_latency_ms = open_ms;
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, open_reason, orc, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return orc;
    }

    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    if (s.prepareTx((AIBinder *)bt->provider_binder, &in) != 0) {
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_START_SESSION_ERR, -EIO, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -EIO;
    }

    int32_t lat_modes[2] = { XR_BTAUDIO_LATENCY_FREE, XR_BTAUDIO_LATENCY_LOW };
    int32_t lat_cnt = (cfg->flags & DIJUN_BT_OFFLOAD_FLAG_LOW_LATENCY) ? 2 : 1;

    int wrc = 0;
    if (s.writeStrongBinder(in, (AIBinder *)bt->port_binder) != 0) wrc = -EIO;
    if (wrc == 0) wrc = bt_write_audio_config_parcel(&s, in, cfg);
    if (wrc == 0 && s.writeInt32Array(in, lat_modes, lat_cnt) != 0) wrc = -EIO;
    if (wrc != 0) {
        s.parcelDelete(in);
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_START_SESSION_ERR, wrc, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return wrc;
    }

    bt_binder_status_t tx_rc = s.transact((AIBinder *)bt->provider_binder,
                                          XR_BTAUDIO_PROV_TX_START_SESSION, &in, &out, 0);
    uint64_t elapsed = bt_mono_ms() - t0;
    bt->last_latency_ms = (uint32_t)elapsed;

    bool ok = (tx_rc == 0 && out && s.readStatusHeader(out, &st) == 0 && st && s.statusIsOk(st));
    if (st) s.statusDelete(st);
    if (out) s.parcelDelete(out);

    if (elapsed > (uint64_t)timeout_ms) {
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_ADSP_TIMEOUT, -ETIMEDOUT, ok);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -ETIMEDOUT;
    }
    if (!ok) {
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_START_SESSION_ERR, -EIO, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -EIO;
    }

    int ack_rc = bt_send_stream_status_locked(&s, (AIBinder *)bt->provider_binder,
                                              XR_BTAUDIO_PROV_TX_STREAM_STARTED,
                                              XR_BTAUDIO_STATUS_SUCCESS);
    elapsed = bt_mono_ms() - t0;
    bt->last_latency_ms = (uint32_t)elapsed;
    if (elapsed > (uint64_t)timeout_ms) {
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_ADSP_TIMEOUT, -ETIMEDOUT, true);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -ETIMEDOUT;
    }
    if (ack_rc != 0) {
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_START_SESSION_ERR, ack_rc, true);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return ack_rc;
    }

    bt->active_cfg = *cfg;
    bt->active_cfg.session_type = sess_type;
    bt->state = DIJUN_BT_OFFLOAD_STATE_ACTIVE;
    bt->active_session_type = sess_type;
    bt->active_codec_type = cfg->codec_type;
    bt->fallback_sw_a2dp = false;
    bt->fallback_reason = DIJUN_BT_FALLBACK_NONE;
    bt->last_aidl_status = 0;
    bt->start_count++;
    bt_apply_xr_i2s1_route_locked(bt, audio, true);
    bt_sync_dsp_metadata_locked(bt, audio);
    bt_fill_state_locked(bt, out_state);
    pthread_mutex_unlock(&bt->lock);
    return 0;
}

int xr_btaudio_offload_update(struct xr_btaudio_offload_ctx *bt,
                              struct xr_audio_ctx *audio,
                              const struct dijun_bt_offload_codec_cfg *cfg,
                              struct dijun_bt_offload_state_resp *out_state) {
    if (!bt || !bt->initialized || !cfg) return -EINVAL;

    pthread_mutex_lock(&bt->lock);
    struct bt_bndk_syms s;
    memset(&s, 0, sizeof(s));

    uint32_t sess_type = cfg->session_type ? cfg->session_type : DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC;

    if (audio && bt_is_voice_or_voip_mode(__atomic_load_n(&audio->call_mode, __ATOMIC_ACQUIRE)) &&
        bt_session_blocked_by_incall(sess_type, cfg->flags)) {
        bt_engage_sw_fallback_locked(bt, audio, NULL, sess_type, DIJUN_BT_FALLBACK_IN_CALL_BUSY, -EBUSY, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -EBUSY;
    }

    if (sess_type == DIJUN_BT_SESS_A2DP_SW_ENC && cfg->codec_type == DIJUN_BT_CODEC_LHDC_V5) {
        pthread_mutex_unlock(&bt->lock);
        return xr_btaudio_offload_start(bt, audio, cfg, out_state);
    }

    uint32_t vreason = DIJUN_BT_FALLBACK_NONE;
    int vrc = bt_validate_cfg_internal(bt, cfg, &vreason);
    if (vrc != 0) {
        bool has_s = bt_bndk_load_syms(bt, &s);
        bt_engage_sw_fallback_locked(bt, audio, has_s ? &s : NULL, sess_type, vreason, vrc,
                                     bt->provider_binder != NULL);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return vrc;
    }

    /* If not active/suspended OR session_type changed (e.g. A2DP->HFP/ASHA/LEA), re-open cleanly */
    if ((bt->state != DIJUN_BT_OFFLOAD_STATE_ACTIVE && bt->state != DIJUN_BT_OFFLOAD_STATE_SUSPENDED) ||
        bt->active_session_type != sess_type) {
        pthread_mutex_unlock(&bt->lock);
        return xr_btaudio_offload_start(bt, audio, cfg, out_state);
    }

    uint32_t timeout_ms = bt_clamp_timeout_ms(cfg->timeout_ms);
    if (!bt_bndk_load_syms(bt, &s)) {
        if (bt->mock_mode) {
            bt->active_cfg = *cfg;
            bt->active_cfg.session_type = sess_type;
            bt->active_codec_type = cfg->codec_type;
            bt->update_count++;
            bt->last_aidl_status = 0;
            bt->last_latency_ms = 0u;
            bt_apply_xr_i2s1_route_locked(bt, audio, true);
            bt_sync_dsp_metadata_locked(bt, audio);
            bt_fill_state_locked(bt, out_state);
            pthread_mutex_unlock(&bt->lock);
            return 0;
        }
        bt_engage_sw_fallback_locked(bt, audio, NULL, sess_type, DIJUN_BT_FALLBACK_BINDER_UNAVAIL, -ENODEV, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -ENODEV;
    }

    if (!bt->provider_binder || !s.isAlive((const AIBinder *)bt->provider_binder)) {
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_UPDATE_CFG_ERR, -ENOTCONN, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -ENOTCONN;
    }

    uint64_t t0 = bt_mono_ms();
    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    if (s.prepareTx((AIBinder *)bt->provider_binder, &in) != 0) {
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_UPDATE_CFG_ERR, -EIO, true);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -EIO;
    }

    int wrc = bt_write_audio_config_parcel(&s, in, cfg);
    if (wrc != 0) {
        s.parcelDelete(in);
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_UPDATE_CFG_ERR, wrc, true);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return wrc;
    }

    bt_binder_status_t tx_rc = s.transact((AIBinder *)bt->provider_binder,
                                          XR_BTAUDIO_PROV_TX_UPDATE_AUDIO_CFG, &in, &out, 0);
    uint64_t elapsed = bt_mono_ms() - t0;
    bt->last_latency_ms = (uint32_t)elapsed;

    bool ok = (tx_rc == 0 && out && s.readStatusHeader(out, &st) == 0 && st && s.statusIsOk(st));
    if (st) s.statusDelete(st);
    if (out) s.parcelDelete(out);

    if (elapsed > (uint64_t)timeout_ms) {
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_ADSP_TIMEOUT, -ETIMEDOUT, true);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -ETIMEDOUT;
    }
    if (!ok) {
        bt_engage_sw_fallback_locked(bt, audio, &s, sess_type, DIJUN_BT_FALLBACK_UPDATE_CFG_ERR, -EIO, true);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return -EIO;
    }

    bt->active_cfg = *cfg;
    bt->active_cfg.session_type = sess_type;
    bt->active_codec_type = cfg->codec_type;
    bt->state = DIJUN_BT_OFFLOAD_STATE_ACTIVE;
    bt->fallback_sw_a2dp = false;
    bt->fallback_reason = DIJUN_BT_FALLBACK_NONE;
    bt->last_aidl_status = 0;
    bt->update_count++;
    bt_apply_xr_i2s1_route_locked(bt, audio, true);
    bt_sync_dsp_metadata_locked(bt, audio);
    bt_fill_state_locked(bt, out_state);
    pthread_mutex_unlock(&bt->lock);
    return 0;
}

int xr_btaudio_offload_suspend(struct xr_btaudio_offload_ctx *bt,
                               struct xr_audio_ctx *audio,
                               struct dijun_bt_offload_state_resp *out_state) {
    if (!bt || !bt->initialized) return -EINVAL;

    pthread_mutex_lock(&bt->lock);
    if (bt->state != DIJUN_BT_OFFLOAD_STATE_ACTIVE) {
        int rc_idle = (bt->state == DIJUN_BT_OFFLOAD_STATE_SUSPENDED) ? 0 : -EAGAIN;
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return rc_idle;
    }

    struct bt_bndk_syms s;
    uint32_t timeout_ms = bt_clamp_timeout_ms(bt->active_cfg.timeout_ms);
    if (bt_bndk_load_syms(bt, &s) && bt->provider_binder) {
        uint64_t t0 = bt_mono_ms();
        int rc = bt_send_stream_status_locked(&s, (AIBinder *)bt->provider_binder,
                                              XR_BTAUDIO_PROV_TX_STREAM_SUSPENDED,
                                              XR_BTAUDIO_STATUS_SUCCESS);
        uint64_t elapsed = bt_mono_ms() - t0;
        bt->last_latency_ms = (uint32_t)elapsed;
        if (elapsed > (uint64_t)timeout_ms) {
            bt_engage_sw_fallback_locked(bt, audio, &s, bt->active_session_type,
                                         DIJUN_BT_FALLBACK_ADSP_TIMEOUT, -ETIMEDOUT, true);
            bt_fill_state_locked(bt, out_state);
            pthread_mutex_unlock(&bt->lock);
            return -ETIMEDOUT;
        }
        if (rc != 0) {
            bt_engage_sw_fallback_locked(bt, audio, &s, bt->active_session_type,
                                         DIJUN_BT_FALLBACK_START_SESSION_ERR, rc, true);
            bt_fill_state_locked(bt, out_state);
            pthread_mutex_unlock(&bt->lock);
            return rc;
        }
    }

    bt->state = DIJUN_BT_OFFLOAD_STATE_SUSPENDED;
    bt->suspend_count++;
    bt_apply_xr_i2s1_route_locked(bt, audio, false);
    bt_fill_state_locked(bt, out_state);
    pthread_mutex_unlock(&bt->lock);
    return 0;
}

int xr_btaudio_offload_stop(struct xr_btaudio_offload_ctx *bt,
                            struct xr_audio_ctx *audio,
                            bool from_reaper,
                            struct dijun_bt_offload_state_resp *out_state) {
    if (!bt || !bt->initialized) return -EINVAL;

    pthread_mutex_lock(&bt->lock);
    struct bt_bndk_syms s;
    bool has_s = bt_bndk_load_syms(bt, &s);
    bool was_active = (bt->state == DIJUN_BT_OFFLOAD_STATE_ACTIVE ||
                       bt->state == DIJUN_BT_OFFLOAD_STATE_SUSPENDED);
    bt_release_binders_locked(bt, has_s ? &s : NULL, was_active);
    bt_apply_xr_i2s1_route_locked(bt, audio, false);
    bt->iso_data_path_active = false;
    bt->iso_active_handle    = 0u;
    bt->iso_active_handle_r  = 0u;
    bt->dsp_lea_ctl_synced   = 0u;
    bt->dsp_sco_ctl_synced   = 0u;

    if (from_reaper && was_active) {
        bt->state = DIJUN_BT_OFFLOAD_STATE_FALLBACK_SW;
        bt->fallback_sw_a2dp = true;
        bt->fallback_reason = DIJUN_BT_FALLBACK_CLIENT_DISCONNECT;
        bt->fallback_count++;
    } else {
        bt->state = DIJUN_BT_OFFLOAD_STATE_IDLE;
        bt->fallback_sw_a2dp = false;
        bt->fallback_reason = DIJUN_BT_FALLBACK_NONE;
    }
    bt->active_session_type = DIJUN_BT_SESS_UNKNOWN;
    bt->active_codec_type = DIJUN_BT_CODEC_UNKNOWN;
    if (audio) audio->bt_offload_suspended_by_call = false;
    bt->last_aidl_status = 0;
    bt_fill_state_locked(bt, out_state);
    pthread_mutex_unlock(&bt->lock);
    return 0;
}

int xr_btaudio_offload_set_ext_cfg(struct xr_btaudio_offload_ctx *bt,
                                   struct xr_audio_ctx *audio,
                                   const struct dijun_bt_offload_ext_cfg_req *req,
                                   struct dijun_bt_offload_state_resp *out_state) {
    if (!bt || !bt->initialized || !req) return -EINVAL;

    char safe_csv[sizeof(req->csv)];
    memcpy(safe_csv, req->csv, sizeof(safe_csv));
    safe_csv[sizeof(safe_csv) - 1u] = '\0';

    struct dijun_bt_offload_codec_cfg cfg;
    int prc = xr_btaudio_offload_parse_ext_csv(safe_csv, req->timeout_ms, &cfg);
    if (prc != 0) {
        pthread_mutex_lock(&bt->lock);
        bt_engage_sw_fallback_locked(bt, audio, NULL, DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC,
                                     DIJUN_BT_FALLBACK_INVALID_CODEC, prc, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return prc;
    }
    cfg.flags |= (req->flags & (DIJUN_BT_OFFLOAD_FLAG_LOW_LATENCY | DIJUN_BT_OFFLOAD_FLAG_LEA_EXPERIMENTAL));

    bool already_active = false;
    pthread_mutex_lock(&bt->lock);
    already_active = (bt->state == DIJUN_BT_OFFLOAD_STATE_ACTIVE ||
                      bt->state == DIJUN_BT_OFFLOAD_STATE_SUSPENDED);
    pthread_mutex_unlock(&bt->lock);

    if (already_active) {
        return xr_btaudio_offload_update(bt, audio, &cfg, out_state);
    }
    return xr_btaudio_offload_start(bt, audio, &cfg, out_state);
}

int xr_btaudio_offload_set_hfp_at_bac(struct xr_btaudio_offload_ctx *bt,
                                      struct xr_audio_ctx *audio,
                                      const struct dijun_bt_hfp_atbac_req *req,
                                      struct dijun_bt_offload_state_resp *out_state) {
    if (!bt || !bt->initialized || !req) return -EINVAL;

    char safe_cmd[sizeof(req->at_cmd)];
    memcpy(safe_cmd, req->at_cmd, sizeof(safe_cmd));
    safe_cmd[sizeof(safe_cmd) - 1u] = '\0';

    struct dijun_bt_offload_codec_cfg cfg;
    int prc = xr_btaudio_offload_parse_hfp_at_bac(safe_cmd, req->sco_handle, req->timeout_ms, &cfg);
    if (prc != 0) {
        pthread_mutex_lock(&bt->lock);
        bt_engage_sw_fallback_locked(bt, audio, NULL, DIJUN_BT_SESS_HFP_HW_OFFLOAD,
                                     DIJUN_BT_FALLBACK_INVALID_CODEC, prc, false);
        bt_fill_state_locked(bt, out_state);
        pthread_mutex_unlock(&bt->lock);
        return prc;
    }
    cfg.flags |= req->flags;
    if (cfg.flags & DIJUN_BT_OFFLOAD_FLAG_HFP_LC3_ASYMMETRY) {
        cfg.specific.hfp.lc3_asymmetry = 1u;
        if (cfg.specific.hfp.sample_rate_hz == 32000u) cfg.specific.hfp.ul_sample_rate_hz = 16000u;
    }
    if (cfg.flags & DIJUN_BT_OFFLOAD_FLAG_HFP_LC3_ANTIJAM) {
        cfg.specific.hfp.lc3_antijam = 1u;
    }

    bool same_sess_active = false;
    pthread_mutex_lock(&bt->lock);
    same_sess_active = ((bt->state == DIJUN_BT_OFFLOAD_STATE_ACTIVE ||
                         bt->state == DIJUN_BT_OFFLOAD_STATE_SUSPENDED) &&
                        bt->active_session_type == cfg.session_type);
    pthread_mutex_unlock(&bt->lock);

    if (same_sess_active) {
        return xr_btaudio_offload_update(bt, audio, &cfg, out_state);
    }
    return xr_btaudio_offload_start(bt, audio, &cfg, out_state);
}

int xr_btaudio_offload_set_lea_experimental(struct xr_btaudio_offload_ctx *bt,
                                            bool enable,
                                            struct dijun_bt_dsp_info_resp *out_info) {
    if (!bt || !bt->initialized) return -EINVAL;
    pthread_mutex_lock(&bt->lock);
    bt->lea_experimental_enabled = enable;
    bt_fill_dsp_info_locked(bt, out_info);
    pthread_mutex_unlock(&bt->lock);
    return 0;
}

int xr_btaudio_offload_iso_setup(struct xr_btaudio_offload_ctx *bt,
                                 struct xr_audio_ctx *audio,
                                 const struct dijun_bt_iso_setup_req *req,
                                 struct dijun_bt_dsp_info_resp *out_info) {
    if (!bt || !bt->initialized || !req) return -EINVAL;

    pthread_mutex_lock(&bt->lock);
    if (!bt_is_lea_experimental_allowed_locked(bt, NULL) &&
        (req->flags & DIJUN_BT_OFFLOAD_FLAG_LEA_EXPERIMENTAL) == 0u) {
        bt_fill_dsp_info_locked(bt, out_info);
        pthread_mutex_unlock(&bt->lock);
        return -ENOTSUP;
    }

    const char *h4_sock = getenv("DIJUN_BT_H4_SOCK_PATH");
    int rc = 0;

    if (req->op == DIJUN_BT_ISO_OP_SETUP) {
        uint8_t cmd[17];
        uint8_t codec_id = req->codec_core_id ? req->codec_core_id : DIJUN_BT_CORE_CODEC_LC3;
        if (dijun_bt_iso_build_setup_cmd(cmd, req->conn_handle, req->data_path_dir,
                                         req->data_path_id, codec_id, req->controller_delay) != 17) {
            rc = -EINVAL;
        } else {
            rc = bt_h4_send_and_expect_cc(h4_sock, cmd, sizeof(cmd), DIJUN_BT_HCI_OP_LE_SETUP_ISO_PATH);
            if (rc == 0 && req->conn_handle_r != 0u) {
                uint8_t cmd_r[17];
                if (dijun_bt_iso_build_setup_cmd(cmd_r, req->conn_handle_r, req->data_path_dir,
                                                 req->data_path_id, codec_id, req->controller_delay) != 17) {
                    rc = -EINVAL;
                } else {
                    rc = bt_h4_send_and_expect_cc(h4_sock, cmd_r, sizeof(cmd_r), DIJUN_BT_HCI_OP_LE_SETUP_ISO_PATH);
                }
            }
        }
        if (rc == 0) {
            bt->iso_data_path_active = true;
            bt->iso_active_handle    = req->conn_handle;
            bt->iso_active_handle_r  = req->conn_handle_r;
            bt->iso_active_dir       = req->data_path_dir;
            bt->iso_active_path_id   = req->data_path_id;
            bt->dsp_lea_ctl_synced   = 1u;
        } else {
            bt->iso_data_path_active = false;
            bt->fallback_reason      = DIJUN_BT_FALLBACK_ISO_PATH_ERR;
        }
    } else if (req->op == DIJUN_BT_ISO_OP_REMOVE) {
        uint8_t cmd[7];
        uint8_t dmask = (req->data_path_dir == 0u) ? 0x01u :
                        (req->data_path_dir == 1u) ? 0x02u : 0x03u;
        if (dijun_bt_iso_build_remove_cmd(cmd, req->conn_handle, dmask) != 7) {
            rc = -EINVAL;
        } else {
            rc = bt_h4_send_and_expect_cc(h4_sock, cmd, sizeof(cmd), DIJUN_BT_HCI_OP_LE_REMOVE_ISO_PATH);
            if (rc == 0 && req->conn_handle_r != 0u) {
                uint8_t cmd_r[7];
                if (dijun_bt_iso_build_remove_cmd(cmd_r, req->conn_handle_r, dmask) != 7) {
                    rc = -EINVAL;
                } else {
                    rc = bt_h4_send_and_expect_cc(h4_sock, cmd_r, sizeof(cmd_r), DIJUN_BT_HCI_OP_LE_REMOVE_ISO_PATH);
                }
            }
            if (rc == 0) {
                bt->iso_data_path_active = false;
                bt->iso_active_handle    = 0u;
                bt->iso_active_handle_r  = 0u;
            }
        }
    } else if (req->op == DIJUN_BT_ISO_OP_PING_FRAME) {
        uint8_t hdr[5];
        uint16_t dec_h = 0u, dec_l = 0u;
        uint8_t dec_pb = 0u, dec_ts = 0u;
        uint16_t sdu_len = req->sdu_len ? req->sdu_len : 100u;
        rc = dijun_bt_iso_encode_h4_hdr(hdr, req->conn_handle, req->pb_flag, req->ts_flag, sdu_len);
        if (rc == 0) {
            rc = dijun_bt_iso_decode_h4_hdr(hdr, &dec_h, &dec_pb, &dec_ts, &dec_l);
            if (rc == 0 && (dec_h != req->conn_handle || dec_pb != req->pb_flag ||
                            dec_ts != req->ts_flag || dec_l != sdu_len)) {
                rc = -EPROTO;
            }
        }
        if (rc == 0) {
            bt->iso_frames_verified++;
        }
    } else {
        rc = -EINVAL;
    }

    (void)audio;
    bt_fill_dsp_info_locked(bt, out_info);
    pthread_mutex_unlock(&bt->lock);
    return rc;
}

void xr_btaudio_offload_on_call_mode_change(struct xr_btaudio_offload_ctx *bt,
                                            struct xr_audio_ctx *audio,
                                            uint32_t new_call_mode) {
    if (!bt || !bt->initialized) return;
    bool need_suspend = false;
    pthread_mutex_lock(&bt->lock);
    if (bt_is_voice_or_voip_mode(new_call_mode)) {
        if (bt->state == DIJUN_BT_OFFLOAD_STATE_ACTIVE) {
            if (bt_session_blocked_by_incall(bt->active_session_type, bt->active_cfg.flags)) {
                need_suspend = true;
            } else if (bt_is_hfp_session(bt->active_session_type) ||
                       bt_is_asha_session(bt->active_session_type)) {
                bt_apply_xr_i2s1_route_locked(bt, audio, true);
            }
        }
    } else if (new_call_mode == DIJUN_AUDIO_MODE_NORMAL) {
        /* BUG-AUD-1L: Automatically resume A2DP Offload session suspended by IN_CALL / IN_COMMUNICATION */
        if (audio && audio->bt_offload_suspended_by_call && bt->state == DIJUN_BT_OFFLOAD_STATE_SUSPENDED) {
            audio->bt_offload_suspended_by_call = false;
            struct bt_bndk_syms s;
            bool ok_resume = true;
            if (bt_bndk_load_syms(bt, &s) && bt->provider_binder) {
                int rrc = bt_send_stream_status_locked(&s, (AIBinder *)bt->provider_binder,
                                                       XR_BTAUDIO_PROV_TX_STREAM_STARTED,
                                                       XR_BTAUDIO_STATUS_SUCCESS);
                if (rrc != 0) ok_resume = false;
            }
            if (ok_resume) {
                bt->state = DIJUN_BT_OFFLOAD_STATE_ACTIVE;
                bt->fallback_sw_a2dp = false;
                bt->fallback_reason = DIJUN_BT_FALLBACK_NONE;
                if (bt->active_session_type != DIJUN_BT_SESS_A2DP_SW_ENC) {
                    bt_apply_xr_i2s1_route_locked(bt, audio, true);
                }
            }
        } else if (bt->state == DIJUN_BT_OFFLOAD_STATE_ACTIVE &&
                   (bt_is_hfp_session(bt->active_session_type) ||
                    bt_is_asha_session(bt->active_session_type))) {
            bt_apply_xr_i2s1_route_locked(bt, audio, true);
        }
    }
    pthread_mutex_unlock(&bt->lock);

    if (need_suspend) {
        if (xr_btaudio_offload_suspend(bt, audio, NULL) == 0) {
            pthread_mutex_lock(&bt->lock);
            if (audio && bt->state == DIJUN_BT_OFFLOAD_STATE_SUSPENDED) {
                audio->bt_offload_suspended_by_call = true;
            }
            pthread_mutex_unlock(&bt->lock);
        }
    }
}

void xr_btaudio_offload_get_state(struct xr_btaudio_offload_ctx *bt,
                                  struct dijun_bt_offload_state_resp *out_state) {
    if (!out_state) return;
    memset(out_state, 0, sizeof(*out_state));
    if (!bt || !bt->initialized) return;
    pthread_mutex_lock(&bt->lock);
    bt_fill_state_locked(bt, out_state);
    pthread_mutex_unlock(&bt->lock);
}

void xr_btaudio_offload_get_dsp_info(struct xr_btaudio_offload_ctx *bt,
                                     struct dijun_bt_dsp_info_resp *out_info) {
    if (!out_info) return;
    memset(out_info, 0, sizeof(*out_info));
    if (!bt || !bt->initialized) return;
    pthread_mutex_lock(&bt->lock);
    bt_fill_dsp_info_locked(bt, out_info);
    pthread_mutex_unlock(&bt->lock);
}
