/* SPDX-License-Identifier: Apache-2.0
 * dijun_consumerir_spi.c - Upgraded pure OHOS musl libconsumerir.so loaded by
 * stock .115 libconsumer_ir_service_1.0.z.so (consumerir_open + __cfi_check).
 *
 * BUG-IR-3G/3H single-owner hardware contract:
 *   1. Routes transmit requests first over /dev/unix/socket/dijun/ir.v1 to the
 *      resident consumerir_host owner so /dev/ir_spi idata->nusers stays == 1;
 *   2. Falls back to dijun_ir_transmit_serialized ONLY when ir.v1 is absent in
 *      standalone offline tests, which itself enforces mandatory flock Fail-Closed.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_ir_core.h"
#include "dijun_ir_v1_proto.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>

struct dijun_consumerir_dev {
    int (*transmit)(void *dev, int carrier_freq, const int *pattern, int pattern_len);
    int (*get_num_carrier_freqs)(void *dev);
    int (*get_carrier_freqs)(void *dev, size_t count, struct dijun_ir_freq_range *list);
    int (*close_dev)(void *dev);
};

static int ir_spi_transmit(void *dev, int carrier_freq, const int *pattern, int pattern_len)
{
    (void)dev;
    int urc = dijun_ir_v1_client_transmit_chan(NULL, carrier_freq,
                                               (const int32_t *)pattern, pattern_len,
                                               DIJUN_IR_CHAN_NATIVE_HMOS, NULL);
    if (urc != -ENOENT && urc != -ECONNREFUSED) {
        return urc;
    }
    return dijun_ir_transmit_serialized(carrier_freq, (const int32_t *)pattern, pattern_len,
                                        DIJUN_IR_CHAN_NATIVE_HMOS, NULL);
}

static int ir_spi_get_num_freqs(void *dev)
{
    (void)dev;
    return dijun_ir_get_num_carrier_freqs();
}

static int ir_spi_get_freqs(void *dev, size_t count, struct dijun_ir_freq_range *list)
{
    (void)dev;
    return dijun_ir_get_carrier_freqs(count, list);
}

static int ir_spi_close(void *dev)
{
    free(dev);
    return 0;
}

__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}

__attribute__((visibility("default")))
int consumerir_open(struct dijun_consumerir_dev **out_dev)
{
    if (out_dev == NULL) {
        return -EINVAL;
    }
    struct dijun_consumerir_dev *d =
        (struct dijun_consumerir_dev *)calloc(1U, sizeof(*d));
    if (d == NULL) {
        return -ENOMEM;
    }
    d->transmit = ir_spi_transmit;
    d->get_num_carrier_freqs = ir_spi_get_num_freqs;
    d->get_carrier_freqs = ir_spi_get_freqs;
    d->close_dev = ir_spi_close;
    *out_dev = d;
    return 0;
}
