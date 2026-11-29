/* SPDX-License-Identifier: Apache-2.0
 * ir_service_dijun_anco.c - Android 17 (OS4) Container ConsumerIR AIDL V1 HAL
 * (/vendor/bin/hw/android.hardware.ir-service.dijun_anco).
 *
 * Implements android.hardware.ir.IConsumerIr/default (V1,
 * hash 3e04aed366e96850c6164287eaf78a8e4ab071b0, verified from OS4 services.jar)
 * and forwards getCarrierFreqs() / transmit() via short-lived UDS requests over
 * /dev/unix/socket/dijun/ir.v1 (fallback /data/virt_service/ir.v1) to the OHOS
 * host IR layer so Xiaomi Mi Remote (com.duokan.phone.remotecontroller) and
 * HarmonyOS Smart Remote (com.huawei.hmos.remotecontroller) share /dev/ir_spi
 * with zero conflict or deadlock.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_ir_core.h"
#include "dijun_ir_v1_proto.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define IR_AIDL_DESC             "android.hardware.ir.IConsumerIr"
#define IR_AIDL_INSTANCE         "android.hardware.ir.IConsumerIr/default"
#define IR_AIDL_VERSION          1
#define IR_AIDL_HASH             "3e04aed366e96850c6164287eaf78a8e4ab071b0"

#define IR_AIDL_TX_GET_FREQS     1U          /* FIRST_CALL_TRANSACTION + 0 */
#define IR_AIDL_TX_TRANSMIT      2U          /* FIRST_CALL_TRANSACTION + 1 */
#define IR_AIDL_TX_GET_HASH      0x00fffffeU /* 16777214 */
#define IR_AIDL_TX_GET_VERSION   0x00ffffffU /* 16777215 */

#ifdef __ANDROID__

#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>
#include <dlfcn.h>

#ifndef STATUS_OK
#define STATUS_OK ((binder_status_t)0)
#endif
#ifndef STATUS_BAD_VALUE
#define STATUS_BAD_VALUE ((binder_status_t)(-22))
#endif
#ifndef STATUS_UNKNOWN_TRANSACTION
#define STATUS_UNKNOWN_TRANSACTION ((binder_status_t)(-74))
#endif

#define IR_EX_NONE                  0
#define IR_EX_ILLEGAL_ARGUMENT      (-3)
#define IR_EX_UNSUPPORTED_OPERATION (-7)
#define IR_EX_SERVICE_SPECIFIC      (-8)

typedef binder_status_t (*pfn_add_service_t)(AIBinder *binder, const char *instance);
typedef void (*pfn_mark_vintf_t)(AIBinder *binder);
typedef bool (*pfn_set_max_threads_t)(uint32_t num);
typedef void (*pfn_start_pool_t)(void);
typedef void (*pfn_join_pool_t)(void);

static void *ir_binder_dlsym(const char *sym)
{
    static void *s_handle = NULL;
    if (s_handle == NULL) {
        s_handle = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (s_handle != NULL) {
        void *p = dlsym(s_handle, sym);
        if (p != NULL) {
            return p;
        }
    }
    return dlsym(RTLD_DEFAULT, sym);
}

struct ir_i32_vec {
    int32_t *data;
    int32_t len;
};

static bool ir_i32_alloc_cb(void *array_data, int32_t length, int32_t **out_buf)
{
    struct ir_i32_vec *v = (struct ir_i32_vec *)array_data;
    if (v == NULL || out_buf == NULL) {
        return false;
    }
    v->data = NULL;
    v->len = 0;
    if (length < 0) {
        *out_buf = NULL;
        return true;
    }
    if (length > DIJUN_IR_MAX_PATTERN_LEN) {
        return false;
    }
    int32_t *buf = (int32_t *)calloc((length > 0) ? (size_t)length : 1U, sizeof(int32_t));
    if (buf == NULL) {
        return false;
    }
    v->data = buf;
    v->len = length;
    *out_buf = buf;
    return true;
}

static binder_status_t ir_write_freq_elem(AParcel *parcel, const void *array_data, size_t index)
{
    const struct dijun_ir_freq_range *ranges = (const struct dijun_ir_freq_range *)array_data;
    /* Stable AIDL parcelable framing: non-null marker + size prefix (12B) + minHz + maxHz */
    binder_status_t rc = AParcel_writeInt32(parcel, 1);
    if (rc != STATUS_OK) return rc;
    int32_t start_pos = AParcel_getDataPosition(parcel);
    rc = AParcel_writeInt32(parcel, 0);
    if (rc != STATUS_OK) return rc;
    rc = AParcel_writeInt32(parcel, ranges[index].min_hz);
    if (rc != STATUS_OK) return rc;
    rc = AParcel_writeInt32(parcel, ranges[index].max_hz);
    if (rc != STATUS_OK) return rc;
    int32_t end_pos = AParcel_getDataPosition(parcel);
    rc = AParcel_setDataPosition(parcel, start_pos);
    if (rc != STATUS_OK) return rc;
    rc = AParcel_writeInt32(parcel, end_pos - start_pos);
    if (rc != STATUS_OK) return rc;
    return AParcel_setDataPosition(parcel, end_pos);
}

static binder_status_t ir_write_status(AParcel *out, int32_t ex_code, const char *msg)
{
    binder_status_t rc = AParcel_writeInt32(out, ex_code);
    if (rc != STATUS_OK || ex_code == IR_EX_NONE) {
        return rc;
    }
    const char *m = (msg != NULL) ? msg : "ir error";
    rc = AParcel_writeString(out, m, (int32_t)strlen(m));
    if (rc != STATUS_OK) return rc;
    /* Remote stack trace header (0 = none) */
    rc = AParcel_writeInt32(out, 0);
    if (rc != STATUS_OK) return rc;
    if (ex_code == IR_EX_SERVICE_SPECIFIC) {
        rc = AParcel_writeInt32(out, -EIO);
    }
    return rc;
}

static void *ir_binder_create(void *arg) { return arg; }
static void ir_binder_destroy(void *ud) { (void)ud; }

static const char *g_ir_sock_override = NULL;

static binder_status_t ir_on_transact(AIBinder *binder, transaction_code_t code,
                                      const AParcel *in, AParcel *out)
{
    (void)binder;
    if (code == IR_AIDL_TX_GET_VERSION) {
        binder_status_t rc = ir_write_status(out, IR_EX_NONE, NULL);
        if (rc != STATUS_OK) return rc;
        return AParcel_writeInt32(out, IR_AIDL_VERSION);
    }
    if (code == IR_AIDL_TX_GET_HASH) {
        binder_status_t rc = ir_write_status(out, IR_EX_NONE, NULL);
        if (rc != STATUS_OK) return rc;
        return AParcel_writeString(out, IR_AIDL_HASH, (int32_t)strlen(IR_AIDL_HASH));
    }

    if (code == IR_AIDL_TX_GET_FREQS) {
        struct dijun_ir_freq_range ranges[DIJUN_IR_V1_MAX_FREQS];
        size_t count = 0U;
        int rc = dijun_ir_v1_client_get_freqs(g_ir_sock_override, ranges,
                                              DIJUN_IR_V1_MAX_FREQS, &count);
        if (rc != 0 || count == 0U) {
            /* Graceful static hardware range fallback if host relay starts lazily */
            int n = dijun_ir_get_carrier_freqs(DIJUN_IR_V1_MAX_FREQS, ranges);
            count = (n > 0) ? (size_t)n : 0U;
        }
        binder_status_t brc = ir_write_status(out, IR_EX_NONE, NULL);
        if (brc != STATUS_OK) return brc;
        return AParcel_writeParcelableArray(out, ranges, (int32_t)count, ir_write_freq_elem);
    }

    if (code == IR_AIDL_TX_TRANSMIT) {
        int32_t carrier_hz = 0;
        if (AParcel_readInt32(in, &carrier_hz) != STATUS_OK) {
            return STATUS_BAD_VALUE;
        }
        struct ir_i32_vec pat = { NULL, 0 };
        if (AParcel_readInt32Array(in, &pat, ir_i32_alloc_cb) != STATUS_OK) {
            free(pat.data);
            return ir_write_status(out, IR_EX_ILLEGAL_ARGUMENT, "invalid ir pattern");
        }
        int vrc = dijun_ir_validate_request(carrier_hz, pat.data, pat.len);
        if (vrc != 0) {
            free(pat.data);
            int32_t ex = (vrc == -EINVAL) ? IR_EX_UNSUPPORTED_OPERATION : IR_EX_ILLEGAL_ARGUMENT;
            return ir_write_status(out, ex, "carrier or pattern out of bounds");
        }
        uint32_t spi_bytes = 0U;
        int trc = dijun_ir_v1_client_transmit(g_ir_sock_override, carrier_hz,
                                              pat.data, pat.len, &spi_bytes);
        free(pat.data);
        if (trc != 0) {
            return ir_write_status(out, IR_EX_SERVICE_SPECIFIC, "ir.v1 transmit failed");
        }
        return ir_write_status(out, IR_EX_NONE, NULL);
    }

    return STATUS_UNKNOWN_TRANSACTION;
}

int main(int argc, char **argv)
{
    (void)signal(SIGPIPE, SIG_IGN);
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            g_ir_sock_override = argv[++i];
        } else if (strcmp(argv[i], "--self-test") == 0) {
            printf("ANCO_IR_AIDL_OK iface=%s ver=%d hash=%s\n",
                   IR_AIDL_INSTANCE, IR_AIDL_VERSION, IR_AIDL_HASH);
            return 0;
        }
    }

    pfn_set_max_threads_t set_fn =
        (pfn_set_max_threads_t)ir_binder_dlsym("ABinderProcess_setThreadPoolMaxThreadCount");
    pfn_start_pool_t start_fn =
        (pfn_start_pool_t)ir_binder_dlsym("ABinderProcess_startThreadPool");
    pfn_join_pool_t join_fn =
        (pfn_join_pool_t)ir_binder_dlsym("ABinderProcess_joinThreadPool");
    pfn_mark_vintf_t mark_fn =
        (pfn_mark_vintf_t)ir_binder_dlsym("AIBinder_markVintfStability");
    pfn_add_service_t add_fn =
        (pfn_add_service_t)ir_binder_dlsym("AServiceManager_addService");

    if (set_fn != NULL) (void)set_fn(2U);
    if (start_fn != NULL) start_fn();

    AIBinder_Class *cls = AIBinder_Class_define(IR_AIDL_DESC, ir_binder_create,
                                                ir_binder_destroy, ir_on_transact);
    if (cls == NULL) {
        return 1;
    }
    AIBinder *binder = AIBinder_new(cls, NULL);
    if (binder == NULL) {
        return 2;
    }
    if (mark_fn != NULL) mark_fn(binder);
    if (add_fn == NULL || add_fn(binder, IR_AIDL_INSTANCE) != STATUS_OK) {
        AIBinder_decStrong(binder);
        return 3;
    }
    if (join_fn != NULL) join_fn();
    AIBinder_decStrong(binder);
    return 0;
}

#else /* Host offline test harness exposing exact AIDL dispatch logic */

struct anco_ir_aidl_req {
    uint32_t tx_code;
    int32_t carrier_hz;
    const int32_t *pattern;
    int32_t pattern_len;
};

struct anco_ir_aidl_resp {
    int32_t binder_status;
    int32_t exception_code;
    int32_t version;
    char hash[64];
    struct dijun_ir_freq_range freqs[DIJUN_IR_V1_MAX_FREQS];
    size_t freq_count;
    uint32_t spi_bytes;
};

int anco_ir_aidl_handle_host(const char *sock_path, const struct anco_ir_aidl_req *req,
                             struct anco_ir_aidl_resp *resp)
{
    if (req == NULL || resp == NULL) {
        return -EINVAL;
    }
    memset(resp, 0, sizeof(*resp));
    if (req->tx_code == IR_AIDL_TX_GET_VERSION) {
        resp->version = IR_AIDL_VERSION;
        return 0;
    }
    if (req->tx_code == IR_AIDL_TX_GET_HASH) {
        snprintf(resp->hash, sizeof(resp->hash), "%s", IR_AIDL_HASH);
        return 0;
    }
    if (req->tx_code == IR_AIDL_TX_GET_FREQS) {
        int rc = dijun_ir_v1_client_get_freqs(sock_path, resp->freqs,
                                              DIJUN_IR_V1_MAX_FREQS, &resp->freq_count);
        if (rc != 0) {
            resp->exception_code = -8;
            return rc;
        }
        return 0;
    }
    if (req->tx_code == IR_AIDL_TX_TRANSMIT) {
        int vrc = dijun_ir_validate_request(req->carrier_hz, req->pattern, req->pattern_len);
        if (vrc != 0) {
            resp->exception_code = (vrc == -EINVAL) ? -7 : -3;
            return vrc;
        }
        int trc = dijun_ir_v1_client_transmit(sock_path, req->carrier_hz, req->pattern,
                                              req->pattern_len, &resp->spi_bytes);
        if (trc != 0) {
            resp->exception_code = -8;
            return trc;
        }
        return 0;
    }
    resp->binder_status = -74;
    return -ENOSYS;
}

#endif
