/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_HDF_DEVMGR_REG_H
#define DIJUN_HDF_DEVMGR_REG_H

/* ============================================================================
 * HDF DevSvcManager (hdf_devmgr, SA ID 5100) Registration Helper
 *
 * Verified byte-for-byte against HMOS 207.0.0.115:
 *   - libcamera_daemon.so:0xa2d0b0..0xa2d648 ("camera_service", devClass=0x40)
 *   - libcamera_daemon.so:0xaa7724..0xaa7a64 ("camera_image_process_service", devClass=1)
 *   - libhdf_ipc_adapter.z.so:0xcbf8 (HdfRemoteAdapterGetSa), 0x185e8 (WriteRemoteService)
 *   - libhdf_utils.z.so:0x17e08 (HdfSbufWriteRemoteService)
 *   - hdf_devmgr:0x1106c..0x11150 (DEVSVC_MANAGER_ADD_SERVICE = 1)
 *
 * Pure C++17 & C-ABI friendly; zero abort/assert/exit imports.
 * ============================================================================ */

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_DEVSVC_MANAGER_SA_ID       5100
#define DIJUN_DEVSVC_MANAGER_ADD_SERVICE 1
#define DIJUN_DEVICE_CLASS_DEFAULT       1u
#define DIJUN_DEVICE_CLASS_CAMERA        0x40u
#define DIJUN_SBUF_IPC                   1u
#define DIJUN_ISERVICE_MANAGER_DESC      "HDI.IServiceManager.V1_0"

struct HdfObject {
    int32_t objectId;
};

struct HdfRemoteService;
struct HdfSBuf;

struct HdfRemoteDispatcher {
    int (*Dispatch)(struct HdfRemoteService *, int, struct HdfSBuf *, struct HdfSBuf *);
    int (*DispatchAsync)(struct HdfRemoteService *, int, struct HdfSBuf *, struct HdfSBuf *);
};

struct HdfRemoteService {
    struct HdfObject object;
    struct HdfObject *target;
    struct HdfRemoteDispatcher *dispatcher;
    uint64_t index;
};

struct DijunHdfDevmgrApi {
    struct HdfRemoteService *(*remote_get)(int32_t service_id);
    bool (*remote_set_desc)(struct HdfRemoteService *service, const char *descriptor);
    bool (*remote_write_token)(struct HdfRemoteService *service, struct HdfSBuf *data);
    void (*remote_recycle)(struct HdfRemoteService *service);
    struct HdfSBuf *(*sbuf_obtain)(uint32_t type);
    void (*sbuf_recycle)(struct HdfSBuf *sbuf);
    bool (*sbuf_write_string)(struct HdfSBuf *sbuf, const char *value);
    bool (*sbuf_write_uint16)(struct HdfSBuf *sbuf, uint16_t value);
    bool (*sbuf_write_uint32)(struct HdfSBuf *sbuf, uint32_t value);
    int (*sbuf_write_remote)(struct HdfSBuf *sbuf, struct HdfRemoteService *service);
    void (*sleep_us)(uint32_t usec);
};

static inline int dijun_hdf_devmgr_add_service_once(
    const struct DijunHdfDevmgrApi *api,
    struct HdfRemoteService *devsvc,
    const char *svc_name,
    uint16_t dev_class,
    struct HdfRemoteService *svc_holder)
{
    if (!api || !devsvc || !svc_name || !svc_name[0] || !svc_holder) {
        return -1;
    }
    if (!devsvc->dispatcher || !devsvc->dispatcher->Dispatch) {
        return -2;
    }
    if (!api->remote_set_desc(devsvc, DIJUN_ISERVICE_MANAGER_DESC)) {
        return -3;
    }

    struct HdfSBuf *data = api->sbuf_obtain(DIJUN_SBUF_IPC);
    struct HdfSBuf *reply = api->sbuf_obtain(DIJUN_SBUF_IPC);
    if (!data || !reply) {
        if (data) api->sbuf_recycle(data);
        if (reply) api->sbuf_recycle(reply);
        return -4;
    }

    int rc = -5;
    if (api->remote_write_token(devsvc, data) &&
        api->sbuf_write_string(data, svc_name) &&
        api->sbuf_write_uint16(data, dev_class) &&
        api->sbuf_write_uint32(data, 0u) &&
        api->sbuf_write_remote(data, svc_holder) == 0 &&
        api->sbuf_write_string(data, "")) {
        rc = devsvc->dispatcher->Dispatch(devsvc, DIJUN_DEVSVC_MANAGER_ADD_SERVICE, data, reply);
    }

    api->sbuf_recycle(data);
    api->sbuf_recycle(reply);
    return rc;
}

static inline int dijun_hdf_devmgr_register_service(
    const struct DijunHdfDevmgrApi *api,
    const char *svc_name,
    uint16_t dev_class,
    struct HdfRemoteService *svc_holder,
    int max_get_attempts,
    int max_dispatch_attempts,
    uint32_t retry_us,
    const volatile sig_atomic_t *stop_flag)
{
    if (!api || !api->remote_get || !api->remote_set_desc || !api->remote_write_token ||
        !api->remote_recycle || !api->sbuf_obtain || !api->sbuf_recycle ||
        !api->sbuf_write_string || !api->sbuf_write_uint16 || !api->sbuf_write_uint32 ||
        !api->sbuf_write_remote || !svc_name || !svc_name[0] || !svc_holder) {
        return -1;
    }
    if (max_get_attempts < 1) max_get_attempts = 1;
    if (max_dispatch_attempts < 1) max_dispatch_attempts = 1;

    int last_rc = -1;
    for (int d = 0; d < max_dispatch_attempts; ++d) {
        if (stop_flag && *stop_flag) {
            return -1;
        }
        struct HdfRemoteService *devsvc = NULL;
        for (int g = 0; g < max_get_attempts; ++g) {
            if (stop_flag && *stop_flag) {
                return -1;
            }
            devsvc = api->remote_get(DIJUN_DEVSVC_MANAGER_SA_ID);
            if (devsvc != NULL) {
                break;
            }
            if (g + 1 < max_get_attempts && api->sleep_us && retry_us > 0u) {
                api->sleep_us(retry_us);
            }
        }
        if (!devsvc) {
            return -10;
        }

        last_rc = dijun_hdf_devmgr_add_service_once(api, devsvc, svc_name, dev_class, svc_holder);
        /* Note: devsvc is an IPCObjectProxy wrapper returned by HdfRemoteServiceGet(5100);
         * NEVER pass our local non-HdfRemoteServiceStub svc_holder to remote_recycle! */
        api->remote_recycle(devsvc);
        if (last_rc == 0) {
            return 0;
        }
        if (d + 1 < max_dispatch_attempts && api->sleep_us && retry_us > 0u) {
            api->sleep_us(retry_us);
        }
    }
    return last_rc;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_HDF_DEVMGR_REG_H */
