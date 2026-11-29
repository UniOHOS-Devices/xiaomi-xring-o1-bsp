#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# ============================================================================
# dijun_vpu_watchdog.sh - Pure POSIX/Toybox VPU V2 Bridge Listener & Keepalive
#
# W44-VPU-V2-IMPL:
#   Verifies BOTH live `dijun_vpu_bridge` PID AND active `/proc/net/unix`
#   listener entry for `/dev/unix/socket/dijun/vpu.v1`, relaunching inside
#   Sidecar mount namespace with `MEMTAG_OPTIONS=off` if stale or dead.
#
#   Strict Toybox POSIX shell compliance (no bashisms, no recursive remove).
# ============================================================================

set -u

export PATH="/system/bin:/vendor/bin:/bin:/usr/bin:${PATH:-}"

SOCK_PATH="/dev/unix/socket/dijun/vpu.v1"
DIAG_LOG="/data/vendor/vpu_bridge_diag.log"
SIDECAR_HELPER="/data/local/tmp/w42_sidecar_bind"
SIDECAR_SECON="u:r:dijun_sidecar_bridge:s0"
MODE="once"
INTERVAL=10
DRY_RUN="${FORCE_DRY_RUN:-0}"

show_usage() {
    echo "Usage: $0 [--once|--daemon] [--interval=SEC] [--socket=PATH] [--dry-run] [--help]"
}

for arg in "$@"; do
    case "$arg" in
        --help|-h) show_usage; exit 0 ;;
        --once) MODE="once" ;;
        --daemon) MODE="daemon" ;;
        --dry-run) DRY_RUN=1 ;;
        --interval=*) INTERVAL="${arg#--interval=}" ;;
        --socket=*) SOCK_PATH="${arg#--socket=}" ;;
        *)
            show_usage >&2
            exit 2
            ;;
    esac
done

ensure_screen_off() {
    if [ "$DRY_RUN" = "1" ]; then
        echo "[w44-vpu-wd] DRY_RUN: trap ensure BRI=0"
        return 0
    fi
    for b in /sys/class/backlight/*/brightness; do
        if [ -w "$b" ]; then
            echo 0 > "$b" 2>/dev/null || true
        fi
    done
}
trap ensure_screen_off EXIT INT TERM

log_line() {
    echo "[w44-vpu-wd] $*"
}

is_vpu_v1_listening() {
    if [ "$DRY_RUN" = "1" ]; then
        return 0
    fi
    if [ ! -S "$SOCK_PATH" ]; then
        return 1
    fi
    if ! pidof dijun_vpu_bridge >/dev/null 2>&1; then
        return 1
    fi
    if grep -qE " 00010000 .* ${SOCK_PATH}$" /proc/net/unix 2>/dev/null; then
        return 0
    fi
    if grep -qF "$SOCK_PATH" /proc/net/unix 2>/dev/null; then
        return 0
    fi
    return 1
}

find_sidecar_init_pid() {
    pidof dijun_sidecar_init 2>/dev/null | while read -r p _rest; do
        echo "$p"
        break
    done
}

start_vpu_bridge_in_sidecar() {
    if [ "$DRY_RUN" = "1" ]; then
        log_line "DRY_RUN: observe 3s for dijun_sidecar_init natural respawn before launching flock-protected /vendor/bin/dijun_vpu_bridge --watchdog --socket ${SOCK_PATH} with MEMTAG_OPTIONS=off inside sidecar ns"
        return 0
    fi

    SCP="$(find_sidecar_init_pid)"
    if [ -z "$SCP" ]; then
        log_line "WARN: dijun_sidecar_init not running; cannot enter sidecar mount namespace"
        return 1
    fi

    if is_vpu_v1_listening; then
        return 0
    fi

    # R2-Bug #2 FIX: When dijun_sidecar_init is alive and vpu.v1 just went offline,
    # observe 3s first so dijun_sidecar_init can naturally respawn without contention.
    log_line "OBSERVE: dijun_sidecar_init pid=${SCP} alive; waiting up to 3s for natural respawn on ${SOCK_PATH}"
    w=0
    while [ "$w" -lt 3 ]; do
        sleep 1
        if is_vpu_v1_listening; then
            chmod 0666 "$SOCK_PATH" 2>/dev/null || true
            chcon u:object_r:dijun_sidecar_socket:s0 "$SOCK_PATH" 2>/dev/null || true
            log_line "OK: dijun_sidecar_init naturally respawned ${SOCK_PATH} (pids=$(pidof dijun_vpu_bridge 2>/dev/null))"
            return 0
        fi
        w=$((w + 1))
    done

    if [ -x "$SIDECAR_HELPER" ]; then
        MEMTAG_OPTIONS=off "$SIDECAR_HELPER" spawn "$SCP" "$SIDECAR_SECON" \
            /vendor/bin/dijun_vpu_bridge --watchdog --socket "$SOCK_PATH" --diag-log "$DIAG_LOG" || return 1
    elif command -v nsenter >/dev/null 2>&1; then
        MEMTAG_OPTIONS=off nsenter -t "$SCP" -m -- \
            /vendor/bin/dijun_vpu_bridge --watchdog --socket "$SOCK_PATH" --diag-log "$DIAG_LOG" \
            </dev/null >/dev/null 2>&1 &
    else
        log_line "ERROR: neither ${SIDECAR_HELPER} nor nsenter available to enter sidecar ns pid=${SCP}"
        return 1
    fi

    i=0
    while [ "$i" -lt 25 ]; do
        if is_vpu_v1_listening; then
            chmod 0666 "$SOCK_PATH" 2>/dev/null || true
            chcon u:object_r:dijun_sidecar_socket:s0 "$SOCK_PATH" 2>/dev/null || true
            log_line "PASS: dijun_vpu_bridge listening on ${SOCK_PATH} pids=$(pidof dijun_vpu_bridge 2>/dev/null)"
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    log_line "FAIL: dijun_vpu_bridge did not open active listener on ${SOCK_PATH} within 25s"
    return 1
}

check_once() {
    if [ "$DRY_RUN" = "1" ]; then
        log_line "DRY_RUN: check ${SOCK_PATH} active listener in /proc/net/unix + pidof dijun_vpu_bridge"
        start_vpu_bridge_in_sidecar
        return $?
    fi
    if is_vpu_v1_listening; then
        log_line "OK: ${SOCK_PATH} active listener present (pids=$(pidof dijun_vpu_bridge 2>/dev/null))"
        return 0
    fi
    log_line "RECOVERY: ${SOCK_PATH} dead or missing; restarting dijun_vpu_bridge --watchdog"
    start_vpu_bridge_in_sidecar
}

if [ "$MODE" = "once" ]; then
    check_once
    exit $?
fi

log_line "daemon_start interval=${INTERVAL}s sock=${SOCK_PATH} dry_run=${DRY_RUN}"
while true; do
    check_once || true
    if [ "$DRY_RUN" = "1" ]; then
        exit 0
    fi
    sleep "$INTERVAL"
done
