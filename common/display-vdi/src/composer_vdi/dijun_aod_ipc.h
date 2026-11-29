/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Wave 4.9B Track 1: Unified local AF_UNIX SOCK_DGRAM control protocol for
 * Xiaomi o2s 1Hz GRAM Hardware AOD & <2ms LTPO touch boost convergence.
 *
 * All backlight / mi_disp doze_brightness / DRM DOZE -> DOZE_SUSPEND transitions
 * are owned exclusively by composer_vdi. External guards (dijun_smart_aod_daemon
 * and dijun_touch_gesture_guard) never write panel0-backlight or doze_brightness
 * directly; they notify composer_vdi over this non-blocking datagram socket.
 */
#ifndef DIJUN_AOD_IPC_H
#define DIJUN_AOD_IPC_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_AOD_IPC_MAGIC      0x44414F44u /* 'DAOD' */
#define DIJUN_AOD_IPC_VERSION    1u

#define DIJUN_AOD_IPC_SOCK_DISPLAY "/data/vendor/display/aod_ipc.sock"
#define DIJUN_AOD_IPC_SOCK_VENDOR  "/data/vendor/dijun/aod_ipc.sock"
#define DIJUN_AOD_IPC_ENV_KEY      "DIJUN_AOD_IPC_SOCK"

enum dijun_aod_ipc_cmd {
	DIJUN_AOD_CMD_NOP          = 0u,
	DIJUN_AOD_CMD_MINUTE_TICK  = 1u, /* Refresh clock/battery + Lissajous shift -> DOZE -> DOZE_SUSPEND */
	DIJUN_AOD_CMD_ALS_PROX     = 2u, /* Update ambient_lux (LBM=2 / HBM=1) & proximity pocket state */
	DIJUN_AOD_CMD_POCKET       = 3u, /* Explicit pocket occlusion (prox_near=1 -> OFF, 0 -> resume AOD) */
	DIJUN_AOD_CMD_TAP_WAKE     = 4u, /* Single-tap KEY_GOTO=354 wake into 1Hz GRAM AOD window */
	DIJUN_AOD_CMD_DWELL_EXPIRE = 5u, /* Scheduled AOD dwell expired -> DPMS OFF + BRI=0 + doze=0 */
	DIJUN_AOD_CMD_FORCE_OFF    = 6u, /* Hard force_aod_off=1 override -> DPMS OFF + BRI=0 */
	DIJUN_AOD_CMD_TOUCH_BOOST  = 7u  /* Screen-ON touch boost -> immediate 120Hz LTPO ramp */
};

struct dijun_aod_ipc_msg {
	uint32_t magic;        /* DIJUN_AOD_IPC_MAGIC */
	uint16_t version;      /* DIJUN_AOD_IPC_VERSION */
	uint16_t cmd;          /* enum dijun_aod_ipc_cmd */
	uint32_t ambient_lux;  /* ALS ambient lux (0..100000) */
	uint8_t  prox_near;    /* 1 = pocket/face occluded, 0 = clear */
	uint8_t  force_off;    /* 1 = force_aod_off active */
	uint8_t  battery_pct;  /* 0..100, or 0xFF if unspecified */
	uint8_t  charging;     /* 1 = charging, 0 = discharging, 0xFF = unspecified */
	uint32_t dwell_ms;     /* Optional target dwell window in ms (0 = keep current) */
	uint32_t shift_step;   /* Monotonic burn-in step hint */
	uint64_t timestamp_ns; /* Sender CLOCK_MONOTONIC timestamp */
};

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_AOD_IPC_H */
