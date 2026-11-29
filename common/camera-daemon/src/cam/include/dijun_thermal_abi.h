/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_THERMAL_ABI_H
#define DIJUN_THERMAL_ABI_H

/* ============================================================================
 * Minimal Read-Only AIDL C-ABI Handler for `android.hardware.thermal.IThermal/default`
 *
 * Verified against OS4.0.5.0 `vendor.img:/lib64/android.hardware.thermal-V2-ndk.so`:
 *   - Descriptor: "android.hardware.thermal.IThermal"
 *   - Instance:   "android.hardware.thermal.IThermal/default"
 *   - Version:    2
 *   - Hash:       "2f49c78011338b42b43d5d0e250d9b520850cc1f"
 *   - Transactions: 1..11, 16777215 (version), 16777214 (hash)
 *   - Temperature parcel layout: { int32 type, string name, float value, int32 throttlingStatus }
 *
 * Strictly read-only virtual responses (static room temperature 31..32 C, NONE throttling).
 * Never opens, reads, or writes any thermal/cooling sysfs nodes.
 * Zero STL, exceptions, RTTI, abort, assert, or exit.
 * ============================================================================ */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct AIBinder AIBinder;
typedef struct AParcel AParcel;
typedef struct AStatus AStatus;
typedef int32_t binder_status_t;
typedef uint32_t transaction_code_t;

enum {
    DIJUN_THERMAL_TX_GET_COOLING_DEVICES              = 1u,
    DIJUN_THERMAL_TX_GET_COOLING_DEVICES_WITH_TYPE    = 2u,
    DIJUN_THERMAL_TX_GET_TEMPERATURES                 = 3u,
    DIJUN_THERMAL_TX_GET_TEMPERATURES_WITH_TYPE       = 4u,
    DIJUN_THERMAL_TX_GET_THRESHOLDS                   = 5u,
    DIJUN_THERMAL_TX_GET_THRESHOLDS_WITH_TYPE         = 6u,
    DIJUN_THERMAL_TX_REG_THERM_CB                     = 7u,
    DIJUN_THERMAL_TX_REG_THERM_CB_WITH_TYPE           = 8u,
    DIJUN_THERMAL_TX_UNREG_THERM_CB                   = 9u,
    DIJUN_THERMAL_TX_REG_COOL_CB_WITH_TYPE            = 10u,
    DIJUN_THERMAL_TX_UNREG_COOL_CB                    = 11u,
    DIJUN_THERMAL_TX_GET_INTERFACE_HASH               = 0x00fffffeu, /* 16777214 */
    DIJUN_THERMAL_TX_GET_INTERFACE_VERSION            = 0x00ffffffu  /* 16777215 */
};

#define DIJUN_ITHERMAL_DESCRIPTOR "android.hardware.thermal.IThermal"
#define DIJUN_ITHERMAL_INSTANCE   "android.hardware.thermal.IThermal/default"
#define DIJUN_ITHERMAL_VERSION    2
#define DIJUN_ITHERMAL_HASH       "2f49c78011338b42b43d5d0e250d9b520850cc1f"

struct DijunThermalTemp {
    int32_t type;
    const char *name;
    float value_c;
    int32_t throttling_status;
};

typedef binder_status_t (*DijunWriteElemFn)(AParcel *parcel, const void *arrayData, size_t index);

struct DijunThermalBinderApi {
    AStatus *(*status_new_ok)(void);
    AStatus *(*status_from_status)(binder_status_t status);
    void (*status_delete)(AStatus *status);
    binder_status_t (*parcel_write_status)(AParcel *parcel, const AStatus *status);
    int32_t (*parcel_get_pos)(const AParcel *parcel);
    binder_status_t (*parcel_set_pos)(const AParcel *parcel, int32_t pos);
    binder_status_t (*parcel_write_i32)(AParcel *parcel, int32_t val);
    binder_status_t (*parcel_write_f32)(AParcel *parcel, float val);
    binder_status_t (*parcel_write_str)(AParcel *parcel, const char *str, int32_t len);
    binder_status_t (*parcel_write_arr)(
        AParcel *parcel, const void *arrayData, int32_t length, DijunWriteElemFn elemWriter);
    binder_status_t (*parcel_read_i32)(const AParcel *parcel, int32_t *val);
    binder_status_t (*parcel_read_binder)(const AParcel *parcel, AIBinder **binder);
    void (*binder_dec_strong)(AIBinder *binder);
};

static const struct DijunThermalTemp kDijunSafeTemps[4] = {
    { 0, "soc-cpu",     32.0f, 0 },
    { 1, "soc-gpu",     31.5f, 0 },
    { 2, "battery",     30.0f, 0 },
    { 3, "skin-common", 31.0f, 0 },
};

static const struct DijunThermalBinderApi *g_dijun_therm_api = NULL;

static inline binder_status_t dijun_write_temp_elem(
    AParcel *parcel, const void *arrayData, size_t index)
{
    const struct DijunThermalBinderApi *api = __atomic_load_n(&g_dijun_therm_api, __ATOMIC_ACQUIRE);
    const struct DijunThermalTemp *arr = (const struct DijunThermalTemp *)arrayData;
    if (!api || !parcel || !arr) return -22;

    const struct DijunThermalTemp *t = &arr[index];
    int32_t start_pos = api->parcel_get_pos(parcel);
    binder_status_t st = api->parcel_write_i32(parcel, 0);
    if (st != 0) return st;
    st = api->parcel_write_i32(parcel, t->type);
    if (st != 0) return st;
    st = api->parcel_write_str(parcel, t->name, (int32_t)strlen(t->name));
    if (st != 0) return st;
    st = api->parcel_write_f32(parcel, t->value_c);
    if (st != 0) return st;
    st = api->parcel_write_i32(parcel, t->throttling_status);
    if (st != 0) return st;

    int32_t end_pos = api->parcel_get_pos(parcel);
    st = api->parcel_set_pos(parcel, start_pos);
    if (st != 0) return st;
    st = api->parcel_write_i32(parcel, end_pos - start_pos);
    if (st != 0) return st;
    return api->parcel_set_pos(parcel, end_pos);
}

static inline binder_status_t dijun_write_empty_elem(
    AParcel *parcel, const void *arrayData, size_t index)
{
    (void)parcel;
    (void)arrayData;
    (void)index;
    return 0;
}

static inline binder_status_t dijun_write_ok_status(
    const struct DijunThermalBinderApi *api, AParcel *out)
{
    AStatus *ok = api->status_new_ok();
    if (!ok) return -12;
    binder_status_t st = api->parcel_write_status(out, ok);
    api->status_delete(ok);
    return st;
}

static inline binder_status_t dijun_thermal_handle_transact(
    const struct DijunThermalBinderApi *api,
    transaction_code_t code,
    const AParcel *in,
    AParcel *out)
{
    if (!api || !out || !api->status_new_ok || !api->status_delete ||
        !api->parcel_write_status || !api->parcel_write_i32 || !api->parcel_write_f32 ||
        !api->parcel_write_str || !api->parcel_write_arr || !api->parcel_get_pos ||
        !api->parcel_set_pos) {
        return -22;
    }
    __atomic_store_n(&g_dijun_therm_api, api, __ATOMIC_RELEASE);

    switch (code) {
    case DIJUN_THERMAL_TX_GET_COOLING_DEVICES: {
        binder_status_t st = dijun_write_ok_status(api, out);
        if (st != 0) return st;
        return api->parcel_write_arr(out, NULL, 0, dijun_write_empty_elem);
    }
    case DIJUN_THERMAL_TX_GET_COOLING_DEVICES_WITH_TYPE: {
        int32_t ctype = 0;
        if (in && api->parcel_read_i32) (void)api->parcel_read_i32(in, &ctype);
        binder_status_t st = dijun_write_ok_status(api, out);
        if (st != 0) return st;
        return api->parcel_write_arr(out, NULL, 0, dijun_write_empty_elem);
    }
    case DIJUN_THERMAL_TX_GET_TEMPERATURES: {
        binder_status_t st = dijun_write_ok_status(api, out);
        if (st != 0) return st;
        return api->parcel_write_arr(out, kDijunSafeTemps, 4, dijun_write_temp_elem);
    }
    case DIJUN_THERMAL_TX_GET_TEMPERATURES_WITH_TYPE: {
        int32_t ttype = -1;
        if (in && api->parcel_read_i32) (void)api->parcel_read_i32(in, &ttype);
        binder_status_t st = dijun_write_ok_status(api, out);
        if (st != 0) return st;
        const struct DijunThermalTemp *match = NULL;
        for (size_t i = 0; i < 4; ++i) {
            if (kDijunSafeTemps[i].type == ttype) {
                match = &kDijunSafeTemps[i];
                break;
            }
        }
        return api->parcel_write_arr(
            out, match, match ? 1 : 0, dijun_write_temp_elem);
    }
    case DIJUN_THERMAL_TX_GET_THRESHOLDS: {
        binder_status_t st = dijun_write_ok_status(api, out);
        if (st != 0) return st;
        return api->parcel_write_arr(out, NULL, 0, dijun_write_empty_elem);
    }
    case DIJUN_THERMAL_TX_GET_THRESHOLDS_WITH_TYPE: {
        int32_t ttype = -1;
        if (in && api->parcel_read_i32) (void)api->parcel_read_i32(in, &ttype);
        binder_status_t st = dijun_write_ok_status(api, out);
        if (st != 0) return st;
        return api->parcel_write_arr(out, NULL, 0, dijun_write_empty_elem);
    }
    case DIJUN_THERMAL_TX_REG_THERM_CB:
    case DIJUN_THERMAL_TX_UNREG_THERM_CB: {
        if (in && api->parcel_read_binder) {
            AIBinder *cb = NULL;
            if (api->parcel_read_binder(in, &cb) == 0 && cb && api->binder_dec_strong) {
                api->binder_dec_strong(cb);
            }
        }
        return dijun_write_ok_status(api, out);
    }
    case DIJUN_THERMAL_TX_REG_THERM_CB_WITH_TYPE:
    case DIJUN_THERMAL_TX_REG_COOL_CB_WITH_TYPE: {
        if (in && api->parcel_read_binder) {
            AIBinder *cb = NULL;
            if (api->parcel_read_binder(in, &cb) == 0 && cb && api->binder_dec_strong) {
                api->binder_dec_strong(cb);
            }
        }
        int32_t typ = 0;
        if (in && api->parcel_read_i32) (void)api->parcel_read_i32(in, &typ);
        return dijun_write_ok_status(api, out);
    }
    case DIJUN_THERMAL_TX_UNREG_COOL_CB: {
        if (in && api->parcel_read_binder) {
            AIBinder *cb = NULL;
            if (api->parcel_read_binder(in, &cb) == 0 && cb && api->binder_dec_strong) {
                api->binder_dec_strong(cb);
            }
        }
        return dijun_write_ok_status(api, out);
    }
    case DIJUN_THERMAL_TX_GET_INTERFACE_VERSION: {
        binder_status_t st = dijun_write_ok_status(api, out);
        if (st != 0) return st;
        return api->parcel_write_i32(out, DIJUN_ITHERMAL_VERSION);
    }
    case DIJUN_THERMAL_TX_GET_INTERFACE_HASH: {
        binder_status_t st = dijun_write_ok_status(api, out);
        if (st != 0) return st;
        return api->parcel_write_str(out, DIJUN_ITHERMAL_HASH, 40);
    }
    default:
        return -38; /* STATUS_UNKNOWN_TRANSACTION */
    }
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_THERMAL_ABI_H */
