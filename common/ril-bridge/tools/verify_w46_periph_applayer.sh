#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# W46-LIVE-FINDINGS-FIX Reversible Staged App-Layer Hotbind & Verification Script
#
# Fixes w46-conn-live Findings #3, #4 & #5:
#   - Finding #3:
#       * libdijun_ril_vendor.z.so binds into OHOS chipset sandbox (power_host NS)
#       * dijun_ril_bridge binds into pivoted Sidecar NS via
#         /data/dijun-sidecar/data_vendor/ + /data/local/tmp/w42_sidecar_bind
#       * Step-2 failure automatically rolls back Step-1 chipset NS bind
#   - Finding #4:
#       * Corrected OHOS service name: riladapter_host (no underscore) via
#         param set ohos.ctl.stop/start riladapter_host + Sidecar respawn
#   - Finding #5:
#       * Aligned all 8 --status paths to live device layout:
#         /proc/<scp>/root/vendor/bin/dijun_{ril,euicc,uwb}_bridge,
#         /vendor/bin/dijun_{pogo_bridge,pc_desktop_sessiond}, /dev/nxp-nci,
#         /vendor/lib64/hw/vendorGnssAdapter.so,
#         /data/dijun-sidecar/data_vendor/{gnss/baro_alt_m.txt,sensor_bridge_diag.log}
#
# Pure Toybox POSIX / MIRBSD KSH R59 /bin/sh
# (ZERO awk/sed/tr/perl/recursive-rm/grep-alt/hidumper/adb/hdc/fastboot/user-home)
# KEEP_STOCK_SCENEBOARD=1: NEVER replaces, stubs, or mutates stock SceneBoard.hap.

set -u

SCRIPT_NAME="verify_w46_periph_applayer.sh"
MODE="dry-run"
STATION="all"
STAGE_DIR="/data/local/tmp/w46_conn_periph_stage"
SYS_ROOT="/"
KEEP_SCREEN=0

TARGET_VENDOR_LIB="/vendor/lib64/libdijun_ril_vendor.z.so"
SIDECAR_RIL_BRIDGE="/vendor/bin/dijun_ril_bridge"
SIDECAR_SHARED_HOST_DIR="/data/dijun-sidecar/data_vendor"
SIDECAR_STAGE_NAME=".w46_dijun_ril_bridge"
SIDECAR_BIND_TOOL="/data/local/tmp/w42_sidecar_bind"
OHOS_RIL_SERVICE="riladapter_host"
BACKUP_DIR="/data/local/tmp/w46_conn_periph_backup"

usage() {
    cat <<'EOF'
Usage: verify_w46_periph_applayer.sh [OPTIONS]

Reversible MS_BIND hotbind & staged app-layer verification for W46 connectivity/peripherals.
Default mode is --dry-run. FORCE_DRY_RUN=1 overrides all mutating modes.

Modes:
  --help, -h             Show this help message and exit 0
  --dry-run              Preview planned MS_BIND & staged checks without mutating device (default)
  --apply                Reversibly bind-mount W46 RIL artifacts (chipset NS + Sidecar NS) & restart riladapter_host + dijun_ril_bridge
  --status               Inspect current bind-mount state and 8-station peripheral readiness
  --rollback, --unmount  Unmount bind-mounted W46 RIL artifacts and restore stock baseline

Options:
  --station <name>       Target station: all|ril|esim|nfc|gnss|als|uwb|pogo|dp_input
  --stage-dir <path>     Directory holding staged W46 binaries (default: /data/local/tmp/w46_conn_periph_stage)
  --sys-root <dir>       Synthetic root prefix for offline status tests (default: /)
  --keep-screen          Skip BRI=0 OLED shield write on exit (not recommended on live OLED)
EOF
}

is_effective_dry_run() {
    if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
        return 0
    fi
    if [ "$MODE" = "dry-run" ]; then
        return 0
    fi
    return 1
}

restore_screen_off() {
    if [ "$KEEP_SCREEN" -eq 1 ]; then
        printf '[OLED-SHIELD] keep-screen requested; skipping BRI=0\n'
        return 0
    fi
    if is_effective_dry_run; then
        printf '[OLED-SHIELD] [DRY-RUN] BRI=0 -> /sys/class/backlight/panel0-backlight/brightness\n'
        return 0
    fi
    if [ "$SYS_ROOT" != "/" ]; then
        return 0
    fi
    for bl in /sys/class/backlight/panel0-backlight/brightness /sys/class/mi_display/disp-DSI-0/doze_brightness /sys/class/leds/lcd-backlight/brightness; do
        if [ -w "$bl" ]; then
            printf '0\n' > "$bl" 2>/dev/null || true
            printf '[OLED-SHIELD] BRI=0 applied on %s\n' "$bl"
        fi
    done
    return 0
}

on_exit() {
    rc=$?
    restore_screen_off
    exit "$rc"
}

trap on_exit EXIT INT TERM

# Parse arguments (pure POSIX case)
while [ $# -gt 0 ]; do
    case "$1" in
        --help|-h)
            usage
            exit 0
            ;;
        --dry-run)
            MODE="dry-run"
            ;;
        --apply)
            MODE="apply"
            ;;
        --status)
            MODE="status"
            ;;
        --rollback|--unmount)
            MODE="rollback"
            ;;
        --keep-screen)
            KEEP_SCREEN=1
            ;;
        --station)
            shift
            if [ $# -eq 0 ]; then
                printf 'ERR: --station requires an argument\n' >&2
                exit 2
            fi
            STATION="$1"
            ;;
        --station=*)
            STATION="${1#--station=}"
            ;;
        --stage-dir)
            shift
            if [ $# -eq 0 ]; then
                printf 'ERR: --stage-dir requires an argument\n' >&2
                exit 2
            fi
            STAGE_DIR="$1"
            ;;
        --stage-dir=*)
            STAGE_DIR="${1#--stage-dir=}"
            ;;
        --sys-root)
            shift
            if [ $# -eq 0 ]; then
                printf 'ERR: --sys-root requires an argument\n' >&2
                exit 2
            fi
            SYS_ROOT="$1"
            ;;
        --sys-root=*)
            SYS_ROOT="${1#--sys-root=}"
            ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

case "$STATION" in
    all|ril|esim|nfc|gnss|als|uwb|pogo|dp_input)
        ;;
    *)
        printf 'ERR: invalid station: %s\n' "$STATION" >&2
        exit 2
        ;;
esac

if [ "$SYS_ROOT" != "/" ]; then
    SYS_ROOT="${SYS_ROOT%/}"
fi

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    printf '[GUARD] FORCE_DRY_RUN=1 active (requested mode=%s -> forced dry-run)\n' "$MODE"
    MODE="dry-run"
fi

rpath() {
    if [ "$SYS_ROOT" = "/" ]; then
        RP_OUT="$1"
    else
        RP_OUT="${SYS_ROOT}$1"
    fi
}

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

CR="$(printf '\r')"

# Pure POSIX /proc/[0-9]*/comm scanner (zero pidof/awk/sed/tr)
find_pid_by_comm() {
    _want_comm="$1"
    FOUND_PID=""
    rpath "/proc"
    _pdir="$RP_OUT"
    [ -d "$_pdir" ] || return 1
    for _d in "$_pdir"/[0-9]*; do
        [ -d "$_d" ] || continue
        _p="${_d##*/}"
        is_uint "$_p" || continue
        if [ -r "${_d}/comm" ]; then
            _c=""
            IFS= read -r _c < "${_d}/comm" 2>/dev/null || true
            _c="${_c%$CR}"
            if [ "$_c" = "$_want_comm" ]; then
                FOUND_PID="$_p"
                return 0
            fi
        fi
    done
    return 1
}

is_mounted_in_pid_ns() {
    _ns_pid="$1"
    _mp_target="$2"
    rpath "/proc/${_ns_pid}/mountinfo"
    _mi="$RP_OUT"
    if [ -r "$_mi" ]; then
        if grep -qF " $_mp_target " "$_mi" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

check_node_or_sock() {
    label="$1"
    raw_path="$2"
    rpath "$raw_path"
    path="$RP_OUT"
    if [ -S "$path" ]; then
        printf '  [OK] %s socket present: %s\n' "$label" "$raw_path"
    elif [ -c "$path" ]; then
        printf '  [OK] %s chardev present: %s\n' "$label" "$raw_path"
    elif [ -f "$path" ]; then
        printf '  [OK] %s file present: %s\n' "$label" "$raw_path"
    else
        printf '  [INFO] %s absent in current environment: %s\n' "$label" "$raw_path"
    fi
}

station_should_run() {
    want="$1"
    if [ "$STATION" = "all" ] || [ "$STATION" = "$want" ]; then
        return 0
    fi
    return 1
}

wait_pid_gone() {
    _comm="$1"
    _tries=0
    while [ "$_tries" -lt 20 ]; do
        if ! find_pid_by_comm "$_comm"; then
            return 0
        fi
        sleep 1
        _tries=$((_tries + 1))
    done
    return 1
}

restart_ril_stack() {
    _scp="$1"
    printf '[STATION:ril] Stopping %s & dijun_ril_bridge...\n' "$OHOS_RIL_SERVICE"
    param set ohos.ctl.stop "$OHOS_RIL_SERVICE" >/dev/null 2>&1 || true
    if find_pid_by_comm "dijun_ril_bridge"; then
        kill -TERM "$FOUND_PID" 2>/dev/null || true
        wait_pid_gone "dijun_ril_bridge" || true
    fi
    printf '[STATION:ril] Respawning %s inside Sidecar NS (pid=%s)...\n' "$SIDECAR_RIL_BRIDGE" "$_scp"
    "$SIDECAR_BIND_TOOL" spawn "$_scp" u:r:dijun_ril_bridge:s0 "$SIDECAR_RIL_BRIDGE" || return 1
    printf '[STATION:ril] Starting %s...\n' "$OHOS_RIL_SERVICE"
    param set ohos.ctl.start "$OHOS_RIL_SERVICE" || return 1
    return 0
}

do_ril_apply() {
    src_so="$STAGE_DIR/libdijun_ril_vendor.z.so"
    src_br="$STAGE_DIR/dijun_ril_bridge"
    sc_host_stage="$SIDECAR_SHARED_HOST_DIR/$SIDECAR_STAGE_NAME"
    sc_inner_stage="/data/vendor/$SIDECAR_STAGE_NAME"

    printf '[STATION:ril] Applying reversible MS_BIND (chipset NS + Sidecar NS) for W46 CBS + Dual-SIM RIL...\n'
    if is_effective_dry_run; then
        printf '[DRY-RUN] resolve power_host (chipset NS) & dijun_sidecar_init (Sidecar NS)\n'
        printf '[DRY-RUN] chmod 0644 %s && chcon u:object_r:vendor_lib_file:s0 %s\n' "$src_so" "$src_so"
        printf '[DRY-RUN] nsenter -t <power_host_pid> -m -- mount -o bind %s %s\n' "$src_so" "$TARGET_VENDOR_LIB"
        printf '[DRY-RUN] cp %s %s && chmod 0755 && chown 0:2000 && chcon u:object_r:dijun_ril_bridge_exec:s0\n' "$src_br" "$sc_host_stage"
        printf '[DRY-RUN] %s bind <sidecar_pid> %s %s (auto-rollbacks chipset NS bind on failure)\n' "$SIDECAR_BIND_TOOL" "$sc_inner_stage" "$SIDECAR_RIL_BRIDGE"
        printf '[DRY-RUN] param set ohos.ctl.stop %s && kill -TERM dijun_ril_bridge\n' "$OHOS_RIL_SERVICE"
        printf '[DRY-RUN] %s spawn <sidecar_pid> u:r:dijun_ril_bridge:s0 %s\n' "$SIDECAR_BIND_TOOL" "$SIDECAR_RIL_BRIDGE"
        printf '[DRY-RUN] param set ohos.ctl.start %s\n' "$OHOS_RIL_SERVICE"
        return 0
    fi

    if [ ! -f "$src_so" ] || [ ! -f "$src_br" ]; then
        printf 'ERR: staged RIL binaries missing under %s\n' "$STAGE_DIR" >&2
        return 1
    fi
    if [ ! -x "$SIDECAR_BIND_TOOL" ]; then
        printf 'ERR: missing Sidecar bind helper: %s\n' "$SIDECAR_BIND_TOOL" >&2
        return 1
    fi
    if ! find_pid_by_comm "power_host"; then
        printf 'ERR: cannot resolve power_host PID for chipset NS\n' >&2
        return 1
    fi
    chipset_pid="$FOUND_PID"
    if ! find_pid_by_comm "dijun_sidecar_init"; then
        printf 'ERR: cannot resolve dijun_sidecar_init PID for Sidecar NS\n' >&2
        return 1
    fi
    scp_pid="$FOUND_PID"

    mkdir -p "$BACKUP_DIR" || return 1
    chmod 0644 "$src_so" || return 1
    chown 0:0 "$src_so" 2>/dev/null || true
    chcon u:object_r:vendor_lib_file:s0 "$src_so" 2>/dev/null || true

    step1_mounted_now=0
    if ! is_mounted_in_pid_ns "$chipset_pid" "$TARGET_VENDOR_LIB"; then
        nsenter -t "$chipset_pid" -m -- mount -o bind "$src_so" "$TARGET_VENDOR_LIB" || return 1
        step1_mounted_now=1
    fi

    # Step 2: stage into shared Sidecar data_vendor and bind via w42_sidecar_bind; rollback Step 1 on any error
    if ! cp "$src_br" "$sc_host_stage" || \
       ! chmod 0755 "$sc_host_stage" || \
       ! (chown 0:2000 "$sc_host_stage" 2>/dev/null || true) || \
       ! (chcon u:object_r:dijun_ril_bridge_exec:s0 "$sc_host_stage" 2>/dev/null || true) || \
       ! "$SIDECAR_BIND_TOOL" bind "$scp_pid" "$sc_inner_stage" "$SIDECAR_RIL_BRIDGE"; then
        printf 'ERR: Step 2 Sidecar bind failed; auto-rolling back Step 1 chipset NS bind...\n' >&2
        rm -f "$sc_host_stage" 2>/dev/null || true
        if [ "$step1_mounted_now" -eq 1 ]; then
            nsenter -t "$chipset_pid" -m -- umount "$TARGET_VENDOR_LIB" 2>/dev/null || true
        fi
        return 1
    fi

    restart_ril_stack "$scp_pid" || return 1
    printf '[STATION:ril] MS_BIND applied cleanly (chipset_pid=%s sidecar_pid=%s).\n' "$chipset_pid" "$scp_pid"
    return 0
}

do_ril_rollback() {
    sc_host_stage="$SIDECAR_SHARED_HOST_DIR/$SIDECAR_STAGE_NAME"
    printf '[STATION:ril] Rolling back W46 RIL MS_BIND mounts (Sidecar NS + chipset NS)...\n'
    if is_effective_dry_run; then
        printf '[DRY-RUN] param set ohos.ctl.stop %s && kill -TERM dijun_ril_bridge\n' "$OHOS_RIL_SERVICE"
        printf '[DRY-RUN] %s unbind <sidecar_pid> %s && rm -f %s\n' "$SIDECAR_BIND_TOOL" "$SIDECAR_RIL_BRIDGE" "$sc_host_stage"
        printf '[DRY-RUN] nsenter -t <power_host_pid> -m -- umount %s\n' "$TARGET_VENDOR_LIB"
        printf '[DRY-RUN] %s spawn <sidecar_pid> u:r:dijun_ril_bridge:s0 %s\n' "$SIDECAR_BIND_TOOL" "$SIDECAR_RIL_BRIDGE"
        printf '[DRY-RUN] param set ohos.ctl.start %s\n' "$OHOS_RIL_SERVICE"
        return 0
    fi

    chipset_pid=""
    scp_pid=""
    if find_pid_by_comm "power_host"; then chipset_pid="$FOUND_PID"; fi
    if find_pid_by_comm "dijun_sidecar_init"; then scp_pid="$FOUND_PID"; fi

    param set ohos.ctl.stop "$OHOS_RIL_SERVICE" >/dev/null 2>&1 || true
    if find_pid_by_comm "dijun_ril_bridge"; then
        kill -TERM "$FOUND_PID" 2>/dev/null || true
        wait_pid_gone "dijun_ril_bridge" || true
    fi

    if [ -n "$scp_pid" ] && [ -x "$SIDECAR_BIND_TOOL" ]; then
        "$SIDECAR_BIND_TOOL" unbind "$scp_pid" "$SIDECAR_RIL_BRIDGE" 2>/dev/null || true
    fi
    rm -f "$sc_host_stage" 2>/dev/null || true

    if [ -n "$chipset_pid" ] && is_mounted_in_pid_ns "$chipset_pid" "$TARGET_VENDOR_LIB"; then
        nsenter -t "$chipset_pid" -m -- umount "$TARGET_VENDOR_LIB" || true
    fi

    if [ -n "$scp_pid" ] && [ -x "$SIDECAR_BIND_TOOL" ]; then
        "$SIDECAR_BIND_TOOL" spawn "$scp_pid" u:r:dijun_ril_bridge:s0 "$SIDECAR_RIL_BRIDGE" || true
    fi
    param set ohos.ctl.start "$OHOS_RIL_SERVICE" >/dev/null 2>&1 || true
    printf '[STATION:ril] Rollback complete.\n'
    return 0
}

SIDECAR_PID=""
CHIPSET_PID=""
if find_pid_by_comm "dijun_sidecar_init"; then
    SIDECAR_PID="$FOUND_PID"
fi
if find_pid_by_comm "power_host"; then
    CHIPSET_PID="$FOUND_PID"
fi

sidecar_bin_path() {
    _rel="$1"
    if [ -n "$SIDECAR_PID" ]; then
        printf '/proc/%s/root%s' "$SIDECAR_PID" "$_rel"
    else
        printf '/proc/<scp>/root%s' "$_rel"
    fi
}

station_check_ril() {
    printf '[STATION:ril] T800 CBS (SetCBConfig/GetCBConfig/HNOTI_SMS_CB_REPORT) + Dual-SIM slot0/1 sim_io + VoNR (svc=%s)\n' "$OHOS_RIL_SERVICE"
    check_node_or_sock "ril.v1" "/dev/unix/socket/dijun/ril.v1"
    check_node_or_sock "audio.v1" "/dev/unix/socket/dijun/audio.v1"
    check_node_or_sock "wwanD0AT" "/dev/wwanD0AT"
    check_node_or_sock "vendor_lib" "$TARGET_VENDOR_LIB"
    check_node_or_sock "ril_bridge" "$(sidecar_bin_path "$SIDECAR_RIL_BRIDGE")"
    if [ -n "$CHIPSET_PID" ] && is_mounted_in_pid_ns "$CHIPSET_PID" "$TARGET_VENDOR_LIB"; then
        printf '  [MOUNT] %s (chipset pid=%s) = BIND_MOUNTED\n' "$TARGET_VENDOR_LIB" "$CHIPSET_PID"
    else
        printf '  [MOUNT] %s (chipset pid=%s) = BASELINE\n' "$TARGET_VENDOR_LIB" "${CHIPSET_PID:-NA}"
    fi
    if [ -n "$SIDECAR_PID" ] && is_mounted_in_pid_ns "$SIDECAR_PID" "$SIDECAR_RIL_BRIDGE"; then
        printf '  [MOUNT] %s (sidecar pid=%s) = BIND_MOUNTED\n' "$SIDECAR_RIL_BRIDGE" "$SIDECAR_PID"
    else
        printf '  [MOUNT] %s (sidecar pid=%s) = BASELINE\n' "$SIDECAR_RIL_BRIDGE" "${SIDECAR_PID:-NA}"
    fi
}

station_check_esim() {
    printf '[STATION:esim] eSIM / DijunEuiccLpa + ISDR AID A0000005591010FFFFFFFF8900000100 + ES9+\n'
    check_node_or_sock "euicc.v1" "/dev/unix/socket/dijun/euicc.v1"
    check_node_or_sock "euicc_bridge" "$(sidecar_bin_path "/vendor/bin/dijun_euicc_bridge")"
    check_node_or_sock "sidecar_diag" "/data/dijun-sidecar/data_vendor/sidecar_diag.log"
}

station_check_nfc() {
    printf '[STATION:nfc] NFC SN220X HCE AID routing + eSE1 GPISD/ATR (u:object_r:vendor_lib_file:s0)\n'
    check_node_or_sock "nfc.v1" "/dev/unix/socket/dijun/nfc.v1"
    check_node_or_sock "ese.v1" "/dev/unix/socket/dijun/ese.v1"
    check_node_or_sock "nxp-nci" "/dev/nxp-nci"
    check_node_or_sock "se_ca_lib" "/vendor/lib64/libsecure_element_ca.z.so"
}

station_check_gnss() {
    printf '[STATION:gnss] GNSS L1+L5 dual-frequency fix + baro_alt_m.txt altitude fusion\n'
    check_node_or_sock "gnss.v1" "/dev/unix/socket/dijun/gnss.v1"
    check_node_or_sock "gps2scp" "/dev/gps2scp"
    check_node_or_sock "gnss_adapter" "/vendor/lib64/hw/vendorGnssAdapter.so"
    check_node_or_sock "baro_alt" "/data/dijun-sidecar/data_vendor/gnss/baro_alt_m.txt"
}

station_check_als() {
    printf '[STATION:als] ALS OLED low-lux floor + rear torch HBM suppression (mLevel != 255)\n'
    check_node_or_sock "sensor_diag" "/data/dijun-sidecar/data_vendor/sensor_bridge_diag.log"
    check_node_or_sock "app_router" "/dev/app_router_hal"
    check_node_or_sock "backlight" "/sys/class/backlight/panel0-backlight/brightness"
}

station_check_uwb() {
    printf '[STATION:uwb] UWB NXP sr200 UCI session & firmware manifest readiness\n'
    check_node_or_sock "sr200" "/dev/sr200"
    check_node_or_sock "uwb.v1" "/dev/unix/socket/dijun/uwb.v1"
    check_node_or_sock "uwb_bridge" "$(sidecar_bin_path "/vendor/bin/dijun_uwb_bridge")"
    check_node_or_sock "uwb_fw_so" "$(sidecar_bin_path "/odm/firmware/uwb/libsr200t_fw.so")"
    check_node_or_sock "uwb_fw_erofs" "/data/dijun-ext/uwb_fw.erofs"
}

station_check_pogo() {
    printf '[STATION:pogo] NanoSic Pogo keyboard/touchpad bridge (/dev/nanodev0 + /vendor/bin/dijun_pogo_bridge)\n'
    check_node_or_sock "nanodev0" "/dev/nanodev0"
    check_node_or_sock "pogo_bridge" "/vendor/bin/dijun_pogo_bridge"
}

station_check_dp_input() {
    printf '[STATION:dp_input] DP-1 4K60 external display + physical USB/BT keyboard/mouse focus (KEEP_STOCK_SCENEBOARD=1)\n'
    check_node_or_sock "dp1_status" "/sys/class/drm/card0-DP-1/status"
    check_node_or_sock "pc_sessiond" "/vendor/bin/dijun_pc_desktop_sessiond"
    check_node_or_sock "input_dir" "/dev/input/event0"
    printf '  [INVARIANT] KEEP_STOCK_SCENEBOARD=1 (stock SceneBoard.hap untouched)\n'
}

printf '=== %s mode=%s station=%s stage=%s ===\n' "$SCRIPT_NAME" "$MODE" "$STATION" "$STAGE_DIR"

case "$MODE" in
    apply)
        if station_should_run "ril"; then
            do_ril_apply || exit 1
        fi
        ;;
    rollback)
        if station_should_run "ril"; then
            do_ril_rollback || exit 1
        fi
        exit 0
        ;;
    dry-run)
        if station_should_run "ril"; then
            do_ril_apply
        fi
        ;;
    status)
        ;;
esac

if station_should_run "ril"; then station_check_ril; fi
if station_should_run "esim"; then station_check_esim; fi
if station_should_run "nfc"; then station_check_nfc; fi
if station_should_run "gnss"; then station_check_gnss; fi
if station_should_run "als"; then station_check_als; fi
if station_should_run "uwb"; then station_check_uwb; fi
if station_should_run "pogo"; then station_check_pogo; fi
if station_should_run "dp_input"; then station_check_dp_input; fi

printf '=== %s DONE (mode=%s station=%s) ===\n' "$SCRIPT_NAME" "$MODE" "$STATION"
exit 0
