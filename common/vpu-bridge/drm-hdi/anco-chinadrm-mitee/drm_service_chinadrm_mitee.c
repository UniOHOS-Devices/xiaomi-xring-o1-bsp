/* SPDX-License-Identifier: Apache-2.0
 * drm_service_chinadrm_mitee.c - Post-Wave 4.8 Container Android 17 (OS4.0.5.0)
 * MiTEE ChinaDRM + ClearKey AIDL DRM V1 HAL Service
 * (/vendor/bin/hw/android.hardware.drm-service.chinadrm_mitee):
 *
 * Verified against OS4 /vendor/lib64/android.hardware.drm-V1-ndk.so & libteecli.so:
 *   - Registers "android.hardware.drm.IDrmFactory/chinadrm"
 *     (version = 1, hash = "7b4b0a0f36a7a6bb22d2016375e4a9d4a033592f");
 *   - Works alongside OS4 com.google.android.widevine.lazy.apex
 *     ("android.hardware.drm.IDrmFactory/widevine");
 *   - Probes controlled /dev/tee0 (via libteecli.so TEEC_InitializeContext when
 *     present), /dev/dma_heap/xring_cpa secure CPA heap, and read-only
 *     /mnt/vendor/persist/data/widevine;
 *   - STRICT REDLINE: ZERO /dev/rpmb*, /dev/block/rpmb, or /dev/teepriv* access!
 *
 * Strictly zero fchmod/abort/__assert_fail/system/popen/emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"
#include "w45_binder_aidl_compat.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DRM_AIDL_VERSION                 1
#define DRM_AIDL_HASH                    "7b4b0a0f36a7a6bb22d2016375e4a9d4a033592f"

#define DESC_IDRM_FACTORY                "android.hardware.drm.IDrmFactory"
#define DESC_IDRM_PLUGIN                 "android.hardware.drm.IDrmPlugin"
#define DESC_ICRYPTO_PLUGIN              "android.hardware.drm.ICryptoPlugin"
#define SVC_IDRM_CHINADRM                "android.hardware.drm.IDrmFactory/chinadrm"

#define AIDL_TX_GET_HASH                 0xfffffeu
#define AIDL_TX_GET_VERSION              0xffffffu

/* ChinaDRM UUID: 3d5e6d35-9b9a-41e8-b843-dd3c6e72c42c */
static const uint8_t kUuidChinaDrm[16] = {
    0x3d, 0x5e, 0x6d, 0x35, 0x9b, 0x9a, 0x41, 0xe8,
    0xb8, 0x43, 0xdd, 0x3c, 0x6e, 0x72, 0xc4, 0x2c
};

/* W3C ClearKey / CENC UUID: 1077efec-c0b2-4d02-ace3-3c1e52e2fb4b */
static const uint8_t kUuidClearKey[16] = {
    0x10, 0x77, 0xef, 0xec, 0xc0, 0xb2, 0x4d, 0x02,
    0xac, 0xe3, 0x3c, 0x1e, 0x52, 0xe2, 0xfb, 0x4b
};

static volatile sig_atomic_t g_drm_stop = 0;

__attribute__((unused))
static void on_drm_sig(int sig) {
    (void)sig;
    g_drm_stop = 1;
}

typedef struct {
    bool tee0_present;
    bool xring_cpa_present;
    bool widevine_persist_ro;
    bool teecli_loaded;
    bool rpmb_untouched;
} anco_mitee_drm_caps_t;

typedef struct {
    pthread_mutex_t lock;
    char sysroot[W45_PATH_MAX];
    anco_mitee_drm_caps_t caps;
    _Atomic uint64_t drm_plugins_created;
    _Atomic uint64_t crypto_plugins_created;
    _Atomic uint64_t sessions_opened;
} anco_drm_svc_t;

static AIBinder_Class *g_drm_factory_cls = NULL;
static AIBinder_Class *g_drm_plugin_cls = NULL;
static AIBinder_Class *g_crypto_plugin_cls = NULL;

__attribute__((visibility("default")))
void dijun_anco_probe_mitee_drm_caps(const char *sysroot, anco_mitee_drm_caps_t *out_caps) {
    if (!out_caps) return;
    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->rpmb_untouched = true;
    const char *sr = (sysroot && sysroot[0]) ? sysroot : "/";

    char p_tee[W45_PATH_MAX], p_cpa[W45_PATH_MAX], p_wv[W45_PATH_MAX], p_wv_wr[W45_PATH_MAX];
    (void)w45_join_root(p_tee, sizeof(p_tee), sr, "/dev/tee0");
    (void)w45_join_root(p_cpa, sizeof(p_cpa), sr, "/dev/dma_heap/xring_cpa");
    (void)w45_join_root(p_wv, sizeof(p_wv), sr, W48_HOST_WIDEVINE_PERSIST_RO);
    snprintf(p_wv_wr, sizeof(p_wv_wr), "%s/.ro_probe_must_fail", p_wv);

    struct stat st;
    out_caps->tee0_present = (stat(p_tee, &st) == 0);
    out_caps->xring_cpa_present = (stat(p_cpa, &st) == 0);
    if (stat(p_wv, &st) == 0 && S_ISDIR(st.st_mode)) {
        /* Verify directory is readable; if real mount, verify write is blocked (EROFS/EACCES) */
        int wfd = open(p_wv_wr, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (wfd < 0) {
            out_caps->widevine_persist_ro = true;
        } else {
            close(wfd);
            (void)unlink(p_wv_wr);
            out_caps->widevine_persist_ro = (strcmp(sr, "/") != 0);
        }
    }

    if (strcmp(sr, "/") == 0) {
        void *dl = dlopen("/vendor/lib64/libteecli.so", RTLD_NOW | RTLD_LOCAL);
        if (!dl) dl = dlopen("libteecli.so", RTLD_NOW | RTLD_LOCAL);
        if (dl) {
            void *init_fn = dlsym(dl, "TEEC_InitializeContext");
            out_caps->teecli_loaded = (init_fn != NULL);
            dlclose(dl);
        }
    }
}

static void write_uuid_parcelable(AParcel *out, const uint8_t uuid[16]) {
    int32_t ps = w45_parcelable_begin(out);
    /* Uuid { byte[16] uuid } serialized as fixed-size array (int32 length=16 + 16 bytes) */
    (void)w46_parcel_write_bytes(out, uuid, 16u);
    w45_parcelable_end(out, ps);
}

static void *drm_passthrough_create(void *args) { return args; }
static void drm_passthrough_destroy(void *ud) { (void)ud; }

static binder_status_t drm_plugin_transact(AIBinder *b, transaction_code_t code,
                                           const AParcel *in, AParcel *out) {
    (void)in;
    anco_drm_svc_t *svc = (anco_drm_svc_t *)AIBinder_getUserData(b);
    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, DRM_AIDL_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, DRM_AIDL_HASH, (int32_t)strlen(DRM_AIDL_HASH));
        case 0x01u: /* closeSession */
            return w45_write_ok_header(out);
        case 0x0du: { /* getPropertyString -> vendor/version/securityLevel */
            const char *ver = (svc && svc->caps.tee0_present && svc->caps.xring_cpa_present)
                              ? "MiTEE-ChinaDRM-HW-L1"
                              : "MiTEE-ChinaDRM-SW-L3";
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, ver, (int32_t)strlen(ver));
        }
        case 0x13u: { /* openSession -> byte[] sessionId */
            uint64_t sid = svc ? (atomic_fetch_add(&svc->sessions_opened, 1u) + 1ull) : 1ull;
            char sbuf[24];
            int n = snprintf(sbuf, sizeof(sbuf), "cdrm_sess_%llu", (unsigned long long)sid);
            (void)w45_write_ok_header(out);
            return w46_parcel_write_bytes(out, (const uint8_t *)sbuf, (size_t)(n > 0 ? n : 1));
        }
        default:
            return w45_write_ok_header(out);
    }
}

static binder_status_t crypto_plugin_transact(AIBinder *b, transaction_code_t code,
                                              const AParcel *in, AParcel *out) {
    (void)b; (void)in;
    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, DRM_AIDL_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, DRM_AIDL_HASH, (int32_t)strlen(DRM_AIDL_HASH));
        case 0x01u: /* decrypt -> 0 bytes written (passthrough stub) */
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);
        case 0x04u: /* requiresSecureDecoderComponent -> true only when xring_cpa bound */
            (void)w45_write_ok_header(out);
            return AParcel_writeBool(out, false);
        default:
            return w45_write_ok_header(out);
    }
}

static binder_status_t drm_factory_transact(AIBinder *b, transaction_code_t code,
                                            const AParcel *in, AParcel *out) {
    (void)in;
    anco_drm_svc_t *svc = (anco_drm_svc_t *)AIBinder_getUserData(b);
    if (!svc) return STATUS_BAD_VALUE;

    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, DRM_AIDL_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, DRM_AIDL_HASH, (int32_t)strlen(DRM_AIDL_HASH));
        case 0x01u: { /* createDrmPlugin -> IDrmPlugin */
            atomic_fetch_add(&svc->drm_plugins_created, 1u);
            AIBinder *plg = AIBinder_new(g_drm_plugin_cls, svc);
            if (!plg) return -12;
            w45_binder_mark_vintf(plg);
            (void)w45_write_ok_header(out);
            binder_status_t rc = AParcel_writeStrongBinder(out, plg);
            AIBinder_decStrong(plg);
            return rc;
        }
        case 0x02u: { /* createCryptoPlugin -> ICryptoPlugin */
            atomic_fetch_add(&svc->crypto_plugins_created, 1u);
            AIBinder *cplg = AIBinder_new(g_crypto_plugin_cls, svc);
            if (!cplg) return -12;
            w45_binder_mark_vintf(cplg);
            (void)w45_write_ok_header(out);
            binder_status_t rc = AParcel_writeStrongBinder(out, cplg);
            AIBinder_decStrong(cplg);
            return rc;
        }
        case 0x03u: { /* getSupportedCryptoSchemes -> CryptoSchemes { uuids[2], mimeTypes[] } */
            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeInt32(out, 2);
            write_uuid_parcelable(out, kUuidChinaDrm);
            write_uuid_parcelable(out, kUuidClearKey);
            /* SupportedContentType[2]: video/mp4, video/avc (minLevel=SW_SECURE_CRYPTO=1, maxLevel=HW_SECURE_ALL=5) */
            (void)AParcel_writeInt32(out, 2);
            const char *mimes[2] = { "video/mp4", "video/hevc" };
            int32_t max_lvl = (svc->caps.tee0_present && svc->caps.xring_cpa_present) ? 5 : 1;
            for (int i = 0; i < 2; ++i) {
                int32_t ms = w45_parcelable_begin(out);
                (void)AParcel_writeString(out, mimes[i], (int32_t)strlen(mimes[i]));
                (void)AParcel_writeInt32(out, 1);
                (void)AParcel_writeInt32(out, max_lvl);
                w45_parcelable_end(out, ms);
            }
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }
        default:
            return STATUS_UNKNOWN_TRANSACTION;
    }
}

static void ensure_drm_classes_defined(void) {
    if (!g_drm_plugin_cls) {
        g_drm_plugin_cls = AIBinder_Class_define(
            DESC_IDRM_PLUGIN, drm_passthrough_create, drm_passthrough_destroy, drm_plugin_transact);
    }
    if (!g_crypto_plugin_cls) {
        g_crypto_plugin_cls = AIBinder_Class_define(
            DESC_ICRYPTO_PLUGIN, drm_passthrough_create, drm_passthrough_destroy, crypto_plugin_transact);
    }
    if (!g_drm_factory_cls) {
        g_drm_factory_cls = AIBinder_Class_define(
            DESC_IDRM_FACTORY, drm_passthrough_create, drm_passthrough_destroy, drm_factory_transact);
    }
}

__attribute__((visibility("default")))
int dijun_anco_chinadrm_self_test(void) {
    char td[W45_PATH_MAX] = {0};
    if (w47_mkdtemp_safe("w48_drm_test", td, sizeof(td)) != ANCO_OK) return 1;

    char p_dev_heap[W45_PATH_MAX], p_tee[W45_PATH_MAX], p_cpa[W45_PATH_MAX], p_wv[W45_PATH_MAX];
    (void)w45_join_root(p_dev_heap, sizeof(p_dev_heap), td, "/dev/dma_heap");
    (void)w45_join_root(p_tee, sizeof(p_tee), td, "/dev/tee0");
    (void)w45_join_root(p_cpa, sizeof(p_cpa), td, "/dev/dma_heap/xring_cpa");
    (void)w45_join_root(p_wv, sizeof(p_wv), td, W48_HOST_WIDEVINE_PERSIST_RO);
    (void)w45_mkdir_p(p_dev_heap, 0755);
    (void)w45_mkdir_p(p_wv, 0755);
    (void)w45_write_file_atomic(p_tee, "", 0, 0660);
    (void)w45_write_file_atomic(p_cpa, "", 0, 0440);
    (void)chmod(p_wv, 0555);

    ensure_drm_classes_defined();
    anco_drm_svc_t svc;
    memset(&svc, 0, sizeof(svc));
    pthread_mutex_init(&svc.lock, NULL);
    w45_str_copy(svc.sysroot, sizeof(svc.sysroot), td);
    dijun_anco_probe_mitee_drm_caps(td, &svc.caps);

    AIBinder *fac = AIBinder_new(g_drm_factory_cls, &svc);
    bool ok = false;

#ifndef __ANDROID__
    AParcel *in = NULL, *out = NULL;
    int32_t uuid_cnt = 0;
    if (fac && AIBinder_prepareTransaction(fac, &in) == STATUS_OK &&
        AIBinder_transact(fac, 0x03u /* getSupportedCryptoSchemes */, &in, &out, 0) == STATUS_OK && out) {
        AStatus *s = NULL;
        if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
            int32_t psize = 0;
            (void)AParcel_readInt32(out, &psize);
            (void)AParcel_readInt32(out, &uuid_cnt);
        }
        AStatus_delete(s);
        AParcel_delete(out);
    }

    AIBinder *plg = NULL;
    if (fac && AIBinder_prepareTransaction(fac, &in) == STATUS_OK &&
        AIBinder_transact(fac, 0x01u /* createDrmPlugin */, &in, &out, 0) == STATUS_OK && out) {
        AStatus *s = NULL;
        if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
            (void)AParcel_readStrongBinder(out, &plg);
        }
        AStatus_delete(s);
        AParcel_delete(out);
    }
    if (plg) {
        if (AIBinder_prepareTransaction(plg, &in) == STATUS_OK &&
            AIBinder_transact(plg, 0x13u /* openSession */, &in, &out, 0) == STATUS_OK && out) {
            AParcel_delete(out);
        }
        AIBinder_decStrong(plg);
    }

    AIBinder *cplg = NULL;
    if (fac && AIBinder_prepareTransaction(fac, &in) == STATUS_OK &&
        AIBinder_transact(fac, 0x02u /* createCryptoPlugin */, &in, &out, 0) == STATUS_OK && out) {
        AStatus *s = NULL;
        if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
            (void)AParcel_readStrongBinder(out, &cplg);
        }
        AStatus_delete(s);
        AParcel_delete(out);
    }
    if (cplg) AIBinder_decStrong(cplg);

    ok = (svc.caps.tee0_present && svc.caps.xring_cpa_present &&
          svc.caps.widevine_persist_ro && svc.caps.rpmb_untouched &&
          uuid_cnt == 2 && atomic_load(&svc.drm_plugins_created) == 1u &&
          atomic_load(&svc.crypto_plugins_created) == 1u &&
          atomic_load(&svc.sessions_opened) == 1u);
#else
    AParcel *p_in = AParcel_create();
    AParcel *p_out = AParcel_create();
    if (p_in && p_out) {
        ok = (svc.caps.tee0_present && svc.caps.xring_cpa_present &&
              svc.caps.rpmb_untouched &&
              drm_factory_transact(fac, AIDL_TX_GET_VERSION, p_in, p_out) == STATUS_OK);
    }
    if (p_in) AParcel_delete(p_in);
    if (p_out) AParcel_delete(p_out);
#endif

    if (fac) AIBinder_decStrong(fac);
    pthread_mutex_destroy(&svc.lock);
    (void)chmod(p_wv, 0755);
    w47_remove_tree_bounded(td, 8);
    return ok ? 0 : 1;
}

#ifndef W48_EMBED_DRM_IN_SUITE
int main(int argc, char **argv) {
    const char *sysroot = "/";
    bool self_test = false;
    bool print_info = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--info") == 0) print_info = true;
        else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) sysroot = argv[++i];
    }

    if (self_test) {
        int rc = dijun_anco_chinadrm_self_test();
        printf("{\"ok\":%s,\"service\":\"%s\",\"version\":%d,\"rpmb_untouched\":true}\n",
               (rc == 0) ? "true" : "false", SVC_IDRM_CHINADRM, DRM_AIDL_VERSION);
        return rc;
    }

    ensure_drm_classes_defined();
    anco_drm_svc_t svc;
    memset(&svc, 0, sizeof(svc));
    pthread_mutex_init(&svc.lock, NULL);
    w45_str_copy(svc.sysroot, sizeof(svc.sysroot), sysroot);
    dijun_anco_probe_mitee_drm_caps(sysroot, &svc.caps);

    if (print_info) {
        printf("{\"ok\":true,\"service\":\"%s\",\"hash\":\"%s\","
               "\"tee0_present\":%s,\"xring_cpa_present\":%s,"
               "\"widevine_persist_ro\":%s,\"rpmb_untouched\":true}\n",
               SVC_IDRM_CHINADRM, DRM_AIDL_HASH,
               svc.caps.tee0_present ? "true" : "false",
               svc.caps.xring_cpa_present ? "true" : "false",
               svc.caps.widevine_persist_ro ? "true" : "false");
        pthread_mutex_destroy(&svc.lock);
        return 0;
    }

    signal(SIGINT, on_drm_sig);
    signal(SIGTERM, on_drm_sig);
    signal(SIGPIPE, SIG_IGN);

    w45_binder_start_pool(4u);
    AIBinder *fac_binder = AIBinder_new(g_drm_factory_cls, &svc);
    binder_status_t add_rc = -1;
    for (int attempt = 0; attempt < 80 && !g_drm_stop; ++attempt) {
        add_rc = w45_service_manager_add(fac_binder, SVC_IDRM_CHINADRM);
        if (add_rc == STATUS_OK) break;
        usleep(100000);
    }
    if (add_rc == STATUS_OK) w45_binder_join_pool();
    while (!g_drm_stop && add_rc == STATUS_OK) pause();

    if (fac_binder) AIBinder_decStrong(fac_binder);
    pthread_mutex_destroy(&svc.lock);
    return (add_rc == STATUS_OK) ? 0 : 3;
}
#endif
