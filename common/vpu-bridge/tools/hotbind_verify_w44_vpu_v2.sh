#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# ============================================================================
# hotbind_verify_w44_vpu_v2.sh - On-Device Hotbind & VPU V2 Verification Script
#
# W44-VPU-V2-HOTFIX (VPU-V2-FULL-THROTTLE):
#   1. Reversible MS_BIND hotbinds across unique OHOS mount namespaces (pid1,
#      system/av_codec_service, foundation, chipset/codec_host) and Sidecar ns:
#        - /vendor/lib64/libOMX_Core.z.so
#        - /vendor/lib64/passthrough/indirect/libOMX_Core.z.so
#        - /vendor/lib64/libdijun_vpu_codec_vdi.z.so
#        - /vendor/bin/vpu_codec_probe
#        - /vendor/bin/dijun_vpu_bridge (in sidecar ns via pivoted /data/vendor)
#   2. NEVER sends SIGSTOP to dijun_sidecar_init (protects RIL/camera/audio):
#      hotbinds /vendor/bin/dijun_vpu_bridge in sidecar ns FIRST, then terminates
#      old dijun_vpu_bridge so dijun_sidecar_init naturally respawns the hotfix
#      binary (inheriting MEMTAG_OPTIONS=off and writing /data/vendor/vpu_bridge_diag.log)
#      hosting primary /dev/unix/socket/dijun/vpu.v1 (protected by vpu.v1.lock flock).
#   3. Verifies on primary /dev/unix/socket/dijun/vpu.v1:
#        (a) Active /proc/net/unix listener + live PID + diag log worker_ready
#        (b) vpu_codec_probe --mode=probe shows hw_vdec=1 + hw_venc=1 + zc=1 +
#            repack=1 + dpb=34 + non-truncated 8-hex enc_asic (43421500/43421102)
#        (c) disconnected_fallback (7/7 -> 0x80001000, 0 gray), surface_alloc_preset,
#            zerocopy_dec, venc_4k60, av1_dec, dec_8k, cb1_rpu, and all
#   4. Runs dedicated --watchdog self-healing & flock contention test on isolated
#      socket /dev/unix/socket/dijun/vpu.v1.wdtest and cleans up .wdtest + .lock.
#   5. OLED burn-in protection: restores BRI=0 on exit (trap).
#
# Strict Toybox POSIX shell compliance (no bashisms, no awk/tr/sed -i, no recursive rm).
# Supports --help, --dry-run, --rollback, and FORCE_DRY_RUN=1.
# ============================================================================

set -u

export PATH="/system/bin:/vendor/bin:/bin:/usr/bin:${PATH:-}"
export LD_LIBRARY_PATH="/system/lib64/platformsdk:/system/lib64/chipset-pub-sdk:/system/lib64:/system/lib64/ndk:/vendor/lib64"

STAGE_DIR="/data/local/tmp/w44_vpu_v2_stage"
SIDECAR_HOST_STAGE="/data/dijun-sidecar/data_vendor/.w44_dijun_vpu_bridge"
SIDECAR_NS_STAGE="/data/vendor/.w44_dijun_vpu_bridge"
SIDECAR_HELPER="/data/local/tmp/w42_sidecar_bind"
SIDECAR_SECON="u:r:dijun_sidecar_bridge:s0"
SOCK_PATH="/dev/unix/socket/dijun/vpu.v1"
SOCK_LOCK_PATH="${SOCK_PATH}.lock"
DIAG_LOG_IN_SC="/data/vendor/vpu_bridge_diag.log"
DIAG_LOG_HOST="/data/dijun-sidecar/data_vendor/vpu_bridge_diag.log"
WDTEST_SOCK="/dev/unix/socket/dijun/vpu.v1.wdtest"
WDTEST_LOCK="${WDTEST_SOCK}.lock"
WDTEST_LOG_IN_SC="/data/vendor/vpu_bridge_wdtest.log"
WDTEST_LOG_HOST="/data/dijun-sidecar/data_vendor/vpu_bridge_wdtest.log"
DRY_RUN="${FORCE_DRY_RUN:-0}"
DO_ROLLBACK=0

show_usage() {
    echo "Usage: $0 [--stage-dir=PATH] [--dry-run] [--rollback] [--help]"
}

for arg in "$@"; do
    case "$arg" in
        --help|-h) show_usage; exit 0 ;;
        --dry-run) DRY_RUN=1 ;;
        --rollback) DO_ROLLBACK=1 ;;
        --stage-dir=*) STAGE_DIR="${arg#--stage-dir=}" ;;
        *)
            show_usage >&2
            exit 2
            ;;
    esac
done

ensure_screen_off() {
    if [ "$DRY_RUN" = "1" ]; then
        echo "[w44-vpu-v2] DRY_RUN: trap ensure BRI=0"
        return 0
    fi
    for b in /sys/class/backlight/*/brightness; do
        if [ -w "$b" ]; then
            echo 0 > "$b" 2>/dev/null || true
        fi
    done
}
trap ensure_screen_off EXIT INT TERM

log_step() {
    echo "[w44-vpu-v2] $*"
}

run_or_dry() {
    if [ "$DRY_RUN" = "1" ]; then
        echo "[w44-vpu-v2] DRY_RUN: $*"
        return 0
    fi
    "$@"
}

find_first_pid() {
    name="$1"
    if [ "$DRY_RUN" = "1" ]; then
        case "$name" in
            dijun_sidecar_init) echo "8279" ;;
            codec_host) echo "11681" ;;
            av_codec_service) echo "1330" ;;
            foundation) echo "1596" ;;
            *) echo "" ;;
        esac
        return 0
    fi
    pidof "$name" 2>/dev/null | while read -r p _rest; do
        echo "$p"
        break
    done
}

collect_unique_ohos_ns_pids() {
    if [ "$DRY_RUN" = "1" ]; then
        echo "1 1330 11681"
        return 0
    fi
    _seen=""
    _out=""
    P_AVC="$(find_first_pid av_codec_service)"
    P_FND="$(find_first_pid foundation)"
    P_CH="$(find_first_pid codec_host)"
    P_VH="$(find_first_pid vibrator_host)"
    for _p in 1 $P_AVC $P_FND $P_CH $P_VH; do
        [ -n "$_p" ] || continue
        _ns="$(readlink "/proc/${_p}/ns/mnt" 2>/dev/null || true)"
        [ -n "$_ns" ] || continue
        case " $_seen " in
            *" $_ns "*) continue ;;
        esac
        _seen="${_seen} ${_ns}"
        _out="${_out} ${_p}"
    done
    echo "$_out"
}

ns_bind_file() {
    ns_pid="$1"
    src="$2"
    dst="$3"
    if [ "$DRY_RUN" = "1" ]; then
        log_step "DRY_RUN: nsenter -t ${ns_pid} -m -- mount --bind ${src} ${dst}"
        return 0
    fi
    nsenter -t "$ns_pid" -m -- umount -l "$dst" 2>/dev/null || true
    nsenter -t "$ns_pid" -m -- mount --bind "$src" "$dst"
}

ns_umount_file() {
    ns_pid="$1"
    dst="$2"
    if [ "$DRY_RUN" = "1" ]; then
        log_step "DRY_RUN: nsenter -t ${ns_pid} -m -- umount -l ${dst}"
        return 0
    fi
    nsenter -t "$ns_pid" -m -- umount -l "$dst" 2>/dev/null || true
}

parse_wdtest_pids() {
    WD_SUP_PID=""
    WD_WRK_PID=""
    [ -f "$WDTEST_LOG_HOST" ] || return 0
    while IFS= read -r _ln; do
        case "$_ln" in
            *"watchdog_start:"*)
                _tmp="${_ln#*pid=}"
                WD_SUP_PID="${_tmp%%]*}"
                ;;
            *"watchdog_spawned: worker_pid="*)
                _tmp="${_ln#*worker_pid=}"
                WD_WRK_PID="${_tmp%% *}"
                ;;
        esac
    done < "$WDTEST_LOG_HOST"
}

cleanup_wdtest_instance() {
    if [ "$DRY_RUN" = "1" ]; then
        log_step "DRY_RUN: cleanup isolated watchdog ${WDTEST_SOCK} + ${WDTEST_LOCK}"
        return 0
    fi
    parse_wdtest_pids
    if [ -n "$WD_SUP_PID" ]; then
        kill -TERM "$WD_SUP_PID" 2>/dev/null || true
        _w=0
        while [ "$_w" -lt 10 ]; do
            kill -0 "$WD_SUP_PID" 2>/dev/null || break
            sleep 1
            _w=$((_w + 1))
        done
        kill -KILL "$WD_SUP_PID" 2>/dev/null || true
    fi
    if [ -n "$WD_WRK_PID" ]; then
        kill -KILL "$WD_WRK_PID" 2>/dev/null || true
    fi
    rm -f "$WDTEST_SOCK" "$WDTEST_LOCK" "$WDTEST_LOG_HOST" 2>/dev/null || true
}

restart_non_critical_codec_services() {
    if [ "$DRY_RUN" = "1" ]; then
        log_step "DRY_RUN: restart non-critical codec_host & av_codec_service"
        return 0
    fi
    if command -v param >/dev/null 2>&1; then
        param set ohos.ctl.stop codec_host 2>/dev/null || true
        param set ohos.ctl.stop av_codec_service 2>/dev/null || true
        sleep 1
        param set ohos.ctl.start codec_host 2>/dev/null || true
        param set ohos.ctl.start av_codec_service 2>/dev/null || true
        sleep 2
        log_step "restarted via ohos.ctl: codec_host=$(find_first_pid codec_host) av_codec_service=$(find_first_pid av_codec_service)"
        return 0
    fi
    for svc in codec_host av_codec_service; do
        OLD_P="$(pidof "$svc" 2>/dev/null || true)"
        if [ -n "$OLD_P" ]; then
            kill -TERM $OLD_P 2>/dev/null || true
            log_step "restarted non-critical ${svc} old_pids=${OLD_P}"
        fi
    done
    sleep 2
}

do_rollback() {
    log_step "rolling back W44 VPU V2 hotbinds..."
    cleanup_wdtest_instance

    SCP="$(find_first_pid dijun_sidecar_init)"
    if [ -n "$SCP" ]; then
        if [ "$DRY_RUN" = "1" ]; then
            log_step "DRY_RUN: unbind /vendor/bin/dijun_vpu_bridge in sidecar pid=${SCP} BEFORE restarting bridge"
        elif [ -x "$SIDECAR_HELPER" ]; then
            "$SIDECAR_HELPER" unbind "$SCP" /vendor/bin/dijun_vpu_bridge || true
        else
            ns_umount_file "$SCP" "/vendor/bin/dijun_vpu_bridge"
        fi
    fi

    if [ "$DRY_RUN" = "1" ]; then
        log_step "DRY_RUN: terminate hotfix dijun_vpu_bridge so dijun_sidecar_init naturally respawns stock binary"
    else
        for old_p in $(pidof dijun_vpu_bridge 2>/dev/null); do
            kill -TERM "$old_p" 2>/dev/null || true
        done
        sleep 1
        for old_p in $(pidof dijun_vpu_bridge 2>/dev/null); do
            kill -KILL "$old_p" 2>/dev/null || true
        done
        rm -f "$SOCK_LOCK_PATH" "$SIDECAR_HOST_STAGE" "$DIAG_LOG_HOST" 2>/dev/null || true
    fi

    for NS_PID in $(collect_unique_ohos_ns_pids); do
        [ -n "$NS_PID" ] || continue
        ns_umount_file "$NS_PID" "/vendor/lib64/passthrough/indirect/libOMX_Core.z.so"
        ns_umount_file "$NS_PID" "/vendor/lib64/libOMX_Core.z.so"
        ns_umount_file "$NS_PID" "/vendor/lib64/libdijun_vpu_codec_vdi.z.so"
        ns_umount_file "$NS_PID" "/vendor/bin/vpu_codec_probe"
    done

    restart_non_critical_codec_services
    log_step "rollback complete (stock EROFS restored)"
    return 0
}

if [ "$DO_ROLLBACK" = "1" ]; then
    do_rollback
    exit $?
fi

log_step "=== W44-VPU-V2-HOTFIX Hotbind & Full-Throttle Verification (dry_run=${DRY_RUN}) ==="

for fn in libOMX_Core.z.so libdijun_vpu_codec_vdi.z.so vpu_codec_probe dijun_vpu_bridge; do
    if [ "$DRY_RUN" = "0" ] && [ ! -f "${STAGE_DIR}/${fn}" ]; then
        log_step "FAIL: missing ${STAGE_DIR}/${fn}"
        exit 1
    fi
done
run_or_dry chmod 0644 "${STAGE_DIR}/libOMX_Core.z.so" "${STAGE_DIR}/libdijun_vpu_codec_vdi.z.so"
run_or_dry chmod 0755 "${STAGE_DIR}/vpu_codec_probe" "${STAGE_DIR}/dijun_vpu_bridge"
run_or_dry chcon u:object_r:vendor_lib_file:s0 "${STAGE_DIR}/libOMX_Core.z.so" "${STAGE_DIR}/libdijun_vpu_codec_vdi.z.so"
run_or_dry chcon u:object_r:dijun_vpu_probe_exec:s0 "${STAGE_DIR}/vpu_codec_probe"
run_or_dry chcon u:object_r:dijun_sidecar_exec:s0 "${STAGE_DIR}/dijun_vpu_bridge"

OHOS_NS_PIDS="$(collect_unique_ohos_ns_pids)"
log_step "OHOS unique mount namespace representative PIDs: ${OHOS_NS_PIDS}"
for NS_PID in $OHOS_NS_PIDS; do
    [ -n "$NS_PID" ] || continue
    ns_bind_file "$NS_PID" "${STAGE_DIR}/libOMX_Core.z.so" "/vendor/lib64/libOMX_Core.z.so" || exit 1
    ns_bind_file "$NS_PID" "${STAGE_DIR}/libOMX_Core.z.so" "/vendor/lib64/passthrough/indirect/libOMX_Core.z.so" || exit 1
    if [ "$DRY_RUN" = "1" ] || [ -f "/vendor/lib64/libdijun_vpu_codec_vdi.z.so" ]; then
        ns_bind_file "$NS_PID" "${STAGE_DIR}/libdijun_vpu_codec_vdi.z.so" "/vendor/lib64/libdijun_vpu_codec_vdi.z.so" || exit 1
    fi
    if [ "$DRY_RUN" = "1" ] || [ -f "/vendor/bin/vpu_codec_probe" ]; then
        ns_bind_file "$NS_PID" "${STAGE_DIR}/vpu_codec_probe" "/vendor/bin/vpu_codec_probe" || exit 1
    fi
done
log_step "PASS: OHOS dual-path libOMX_Core.z.so + VDI + probe hotbound"

SCP="$(find_first_pid dijun_sidecar_init)"
if [ -z "$SCP" ]; then
    log_step "FAIL: dijun_sidecar_init PID not found"
    exit 1
fi

if [ "$DRY_RUN" = "1" ]; then
    log_step "DRY_RUN: stage ${SIDECAR_HOST_STAGE}, bind ${SIDECAR_NS_STAGE} -> /vendor/bin/dijun_vpu_bridge in sidecar pid=${SCP} FIRST (ZERO SIGSTOP on dijun_sidecar_init), kill -TERM old dijun_vpu_bridge and wait 3s for natural respawn; if stock dijun_sidecar_init restart budget was exhausted, auto-launch single-instance hotbound /vendor/bin/dijun_vpu_bridge with MEMTAG_OPTIONS=off on ${SOCK_PATH}"
else
    cleanup_wdtest_instance

    if [ -x "$SIDECAR_HELPER" ]; then
        "$SIDECAR_HELPER" unbind "$SCP" /vendor/bin/dijun_vpu_bridge >/dev/null 2>&1 || true
    else
        ns_umount_file "$SCP" "/vendor/bin/dijun_vpu_bridge"
    fi

    rm -f "$SIDECAR_HOST_STAGE" "$DIAG_LOG_HOST" 2>/dev/null || true
    cp "${STAGE_DIR}/dijun_vpu_bridge" "$SIDECAR_HOST_STAGE" || exit 1
    chmod 0755 "$SIDECAR_HOST_STAGE"
    chcon u:object_r:dijun_sidecar_exec:s0 "$SIDECAR_HOST_STAGE" 2>/dev/null || true

    if [ -x "$SIDECAR_HELPER" ]; then
        "$SIDECAR_HELPER" bind "$SCP" "$SIDECAR_NS_STAGE" /vendor/bin/dijun_vpu_bridge || exit 1
    else
        ns_bind_file "$SCP" "$SIDECAR_NS_STAGE" "/vendor/bin/dijun_vpu_bridge" || exit 1
    fi

    OLD_BRIDGE_PIDS="$(pidof dijun_vpu_bridge 2>/dev/null || true)"
    for old_p in $OLD_BRIDGE_PIDS; do
        kill -TERM "$old_p" 2>/dev/null || true
    done
    sleep 1
    for old_p in $OLD_BRIDGE_PIDS; do
        if kill -0 "$old_p" 2>/dev/null; then
            kill -KILL "$old_p" 2>/dev/null || true
        fi
    done

    # R2-Bug #2 FIX: Observe 3s for dijun_sidecar_init natural respawn (ZERO SIGSTOP!).
    VPU_UP=0
    i=0
    while [ "$i" -lt 3 ]; do
        if [ -S "$SOCK_PATH" ] && pidof dijun_vpu_bridge >/dev/null 2>&1 && \
           grep -qF "$SOCK_PATH" /proc/net/unix 2>/dev/null && \
           grep -qF "worker_ready: build=dijun-vpu-bridge-w44-v2-20261127 rev=r7" "$DIAG_LOG_HOST" 2>/dev/null; then
            VPU_UP=1
            break
        fi
        sleep 1
        i=$((i + 1))
    done

    if [ "$VPU_UP" != "1" ]; then
        log_step "NOTE: dijun_sidecar_init did not respawn R7 within 3s (budget exhausted or idle); spawning single-instance hotbound dijun_vpu_bridge with MEMTAG_OPTIONS=off in sidecar ns (ZERO SIGSTOP)"
        if [ -x "$SIDECAR_HELPER" ]; then
            MEMTAG_OPTIONS=off "$SIDECAR_HELPER" spawn "$SCP" "$SIDECAR_SECON" \
                /vendor/bin/dijun_vpu_bridge --socket "$SOCK_PATH" --diag-log "$DIAG_LOG_IN_SC" || exit 1
        else
            MEMTAG_OPTIONS=off nsenter -t "$SCP" -m -- \
                /vendor/bin/dijun_vpu_bridge --socket "$SOCK_PATH" --diag-log "$DIAG_LOG_IN_SC" \
                </dev/null >/dev/null 2>&1 &
        fi
        j=0
        while [ "$j" -lt 15 ]; do
            if [ -S "$SOCK_PATH" ] && pidof dijun_vpu_bridge >/dev/null 2>&1 && \
               grep -qF "$SOCK_PATH" /proc/net/unix 2>/dev/null && \
               grep -qF "worker_ready: build=dijun-vpu-bridge-w44-v2-20261127 rev=r7" "$DIAG_LOG_HOST" 2>/dev/null; then
                VPU_UP=1
                break
            fi
            sleep 1
            j=$((j + 1))
        done
    fi

    if [ "$VPU_UP" != "1" ]; then
        log_step "FAIL: dijun_vpu_bridge failed to open active listener on ${SOCK_PATH}"
        cat "$DIAG_LOG_HOST" 2>/dev/null || true
        exit 1
    fi
    chmod 0666 "$SOCK_PATH" 2>/dev/null || true
    chcon u:object_r:dijun_sidecar_socket:s0 "$SOCK_PATH" 2>/dev/null || true
    log_step "PASS: vpu.v1 active listener confirmed pids=$(pidof dijun_vpu_bridge 2>/dev/null)"
fi

if [ "$DRY_RUN" = "1" ]; then
    log_step "DRY_RUN: verify /proc/net/unix active listener for ${SOCK_PATH} + ${DIAG_LOG_HOST} hw_venc=1"
fi

restart_non_critical_codec_services

PROBE_BIN="${STAGE_DIR}/vpu_codec_probe"
if [ "$DRY_RUN" = "1" ]; then
    run_or_dry "$PROBE_BIN" --mode=probe --socket="$SOCK_PATH" --omx-so=/vendor/lib64/libOMX_Core.z.so || exit 1
else
    PROBE_TMP="${STAGE_DIR}/.w44_probe_check.out"
    rm -f "$PROBE_TMP" 2>/dev/null || true
    "$PROBE_BIN" --mode=probe --socket="$SOCK_PATH" --omx-so=/vendor/lib64/libOMX_Core.z.so >"$PROBE_TMP" 2>&1 || {
        cat "$PROBE_TMP" 2>/dev/null || true
        rm -f "$PROBE_TMP" 2>/dev/null || true
        exit 1
    }
    cat "$PROBE_TMP"
    if ! grep -qF "hw_vdec=1 hw_venc=1 zc=1 repack=1 dpb=34" "$PROBE_TMP" || \
       ! grep -qE "e=4342(1500|1102)" "$PROBE_TMP"; then
        log_step "FAIL: probe output missing hw_venc=1 or non-truncated 8-hex enc_asic (43421500/43421102)"
        log_step "=== smoke diagnostics from ${DIAG_LOG_HOST} ==="
        cat "$DIAG_LOG_HOST" 2>/dev/null || true
        rm -f "$PROBE_TMP" 2>/dev/null || true
        exit 1
    fi
    rm -f "$PROBE_TMP" 2>/dev/null || true
fi

run_or_dry "$PROBE_BIN" --mode=disconnected_fallback --socket="$SOCK_PATH" --omx-so=/vendor/lib64/libOMX_Core.z.so || exit 1
run_or_dry "$PROBE_BIN" --mode=surface_alloc_preset --socket="$SOCK_PATH" --omx-so=/vendor/lib64/passthrough/indirect/libOMX_Core.z.so || exit 1
run_or_dry "$PROBE_BIN" --mode=zerocopy_dec --socket="$SOCK_PATH" --omx-so=/vendor/lib64/libOMX_Core.z.so || exit 1
run_or_dry "$PROBE_BIN" --mode=venc_4k60 --socket="$SOCK_PATH" --omx-so=/vendor/lib64/libOMX_Core.z.so || exit 1
run_or_dry "$PROBE_BIN" --mode=av1_dec --socket="$SOCK_PATH" --omx-so=/vendor/lib64/libOMX_Core.z.so || exit 1
run_or_dry "$PROBE_BIN" --mode=dec_8k --socket="$SOCK_PATH" --omx-so=/vendor/lib64/libOMX_Core.z.so || exit 1
run_or_dry "$PROBE_BIN" --mode=cb1_rpu --socket="$SOCK_PATH" --omx-so=/vendor/lib64/libOMX_Core.z.so || exit 1
run_or_dry "$PROBE_BIN" --mode=all --socket="$SOCK_PATH" --omx-so=/vendor/lib64/libOMX_Core.z.so || exit 1

if [ "$DRY_RUN" = "1" ]; then
    log_step "DRY_RUN: run isolated --watchdog self-healing + flock contention test on ${WDTEST_SOCK} and cleanup ${WDTEST_SOCK} + ${WDTEST_LOCK}"
else
    log_step "running isolated --watchdog self-healing & flock test on ${WDTEST_SOCK}..."
    cleanup_wdtest_instance
    if [ -x "$SIDECAR_HELPER" ]; then
        MEMTAG_OPTIONS=off "$SIDECAR_HELPER" spawn "$SCP" "$SIDECAR_SECON" \
            /vendor/bin/dijun_vpu_bridge --watchdog --socket "$WDTEST_SOCK" --diag-log "$WDTEST_LOG_IN_SC" || exit 1
    else
        MEMTAG_OPTIONS=off nsenter -t "$SCP" -m -- \
            /vendor/bin/dijun_vpu_bridge --watchdog --socket "$WDTEST_SOCK" --diag-log "$WDTEST_LOG_IN_SC" \
            </dev/null >/dev/null 2>&1 &
    fi

    WD_OK=0
    k=0
    while [ "$k" -lt 20 ]; do
        if [ -S "$WDTEST_SOCK" ] && grep -qF "worker_ready:" "$WDTEST_LOG_HOST" 2>/dev/null; then
            WD_OK=1
            break
        fi
        sleep 1
        k=$((k + 1))
    done
    if [ "$WD_OK" != "1" ]; then
        log_step "FAIL: isolated --watchdog did not come ready on ${WDTEST_SOCK}"
        cat "$WDTEST_LOG_HOST" 2>/dev/null || true
        cleanup_wdtest_instance
        exit 1
    fi
    chmod 0666 "$WDTEST_SOCK" 2>/dev/null || true
    chcon u:object_r:dijun_sidecar_socket:s0 "$WDTEST_SOCK" 2>/dev/null || true
    "$PROBE_BIN" --mode=probe --socket="$WDTEST_SOCK" --omx-so=/vendor/lib64/libOMX_Core.z.so || {
        cleanup_wdtest_instance
        exit 1
    }

    parse_wdtest_pids
    FIRST_WRK_PID="$WD_WRK_PID"
    if [ -z "$WD_SUP_PID" ] || [ -z "$FIRST_WRK_PID" ]; then
        log_step "FAIL: could not parse watchdog/worker PIDs from ${WDTEST_LOG_HOST}"
        cleanup_wdtest_instance
        exit 1
    fi

    if [ -x "$SIDECAR_HELPER" ]; then
        MEMTAG_OPTIONS=off "$SIDECAR_HELPER" spawn "$SCP" "$SIDECAR_SECON" \
            /vendor/bin/dijun_vpu_bridge --watchdog --socket "$WDTEST_SOCK" --diag-log "$WDTEST_LOG_IN_SC" || true
    else
        MEMTAG_OPTIONS=off nsenter -t "$SCP" -m -- \
            /vendor/bin/dijun_vpu_bridge --watchdog --socket "$WDTEST_SOCK" --diag-log "$WDTEST_LOG_IN_SC" \
            </dev/null >/dev/null 2>&1 || true
    fi
    sleep 1
    if [ ! -S "$WDTEST_SOCK" ] || ! grep -qF "instance_locked:" "$WDTEST_LOG_HOST" 2>/dev/null; then
        log_step "FAIL: duplicate --watchdog did not hit flock guard cleanly"
        cat "$WDTEST_LOG_HOST" 2>/dev/null || true
        cleanup_wdtest_instance
        exit 1
    fi

    kill -SEGV "$FIRST_WRK_PID" 2>/dev/null || true
    RECOVERED=0
    m=0
    while [ "$m" -lt 20 ]; do
        parse_wdtest_pids
        if [ -S "$WDTEST_SOCK" ] && [ -n "$WD_WRK_PID" ] && [ "$WD_WRK_PID" != "$FIRST_WRK_PID" ] && \
           grep -qF "CRASH sig=11" "$WDTEST_LOG_HOST" 2>/dev/null; then
            RECOVERED=1
            break
        fi
        sleep 1
        m=$((m + 1))
    done
    if [ "$RECOVERED" != "1" ] || [ ! -S "$SOCK_PATH" ]; then
        log_step "FAIL: isolated --watchdog failed SIGSEGV self-healing or disturbed ${SOCK_PATH}"
        cat "$WDTEST_LOG_HOST" 2>/dev/null || true
        cleanup_wdtest_instance
        exit 1
    fi
    chmod 0666 "$WDTEST_SOCK" 2>/dev/null || true
    chcon u:object_r:dijun_sidecar_socket:s0 "$WDTEST_SOCK" 2>/dev/null || true
    "$PROBE_BIN" --mode=probe --socket="$WDTEST_SOCK" --omx-so=/vendor/lib64/libOMX_Core.z.so || {
        cleanup_wdtest_instance
        exit 1
    }
    log_step "PASS: isolated --watchdog self-healed worker ${FIRST_WRK_PID} -> ${WD_WRK_PID} while ${SOCK_PATH} stayed online"
    cleanup_wdtest_instance
fi

log_step "ALL_W44_VPU_V2_HOTBIND_CHECKS_PASS (dry_run=${DRY_RUN})"
exit 0
