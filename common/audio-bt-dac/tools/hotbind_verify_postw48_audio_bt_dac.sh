#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# hotbind_verify_postw48_audio_bt_dac.sh - Pure Toybox POSIX /bin/sh reversible MS_BIND
# hotbind & verification script for Post-Wave 4.8 Track E:
#   1. Dual CS35L43 Full-Power Acoustics (18dB/409 + CAL_R gating + 200% vocal + landscape L/R + SpatialDap)
#   2. Wireless Lossless BT Grand Slam (LHDC V5 + L2HC + LDAC + LC3 + AAC + SBC) + Settings_6g
#   3. Type-C Zero-Pop 15ms Mute-Ramp & External USB DAC Bit-Perfect Hardware Passthrough
# Strict constraints:
#   - Pure Toybox POSIX /bin/sh (ZERO awk/sed/tr/perl/[[/grep \|/grep -o/stat -c/rm_rf/hidumper)
#   - Default mode is --dry-run; FORCE_DRY_RUN=1 overrides --apply/--rollback
#   - EXIT/INT/TERM OLED screen-off shield trap (BRI=0)
#   - Reversible MS_BIND mounts only; KEEP_STOCK_SCENEBOARD=1

set -u

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PKG_DIR="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$PKG_DIR/out"
CFG_DIR="$PKG_DIR/configs"

BRIDGE_SRC="$OUT_DIR/dijun_sidecar_bridge"
BRIDGE_DST="/vendor/bin/dijun_sidecar_bridge"
VDI_SRC="$OUT_DIR/libaudio_primary_impl.z.so"
VDI_DST="/vendor/lib64/libaudio_primary_impl.z.so"
SHIM_SRC="$OUT_DIR/libdijun_btaudio_offload_shim.z.so"
SHIM_DST="/vendor/lib64/libdijun_btaudio_offload_shim.z.so"
ROUTER_SRC="$OUT_DIR/dijun_typec_audio_router"
ROUTER_DST="/vendor/bin/dijun_typec_audio_router"
CTL_SRC="$OUT_DIR/dijun_audio_ctl"
CTL_DST="/vendor/bin/dijun_audio_ctl"
LHDC_PROBE_SRC="$OUT_DIR/dijun_lhdcv5_probe"
LHDC_PROBE_DST="/vendor/bin/dijun_lhdcv5_probe"
LC3_PROBE_SRC="$OUT_DIR/dijun_btaudio_lc3_probe"
LC3_PROBE_DST="/vendor/bin/dijun_btaudio_lc3_probe"
PROF_SRC="$CFG_DIR/audio_profile.conf.default"
PROF_DST="/data/vendor/dijun/audio_profile.conf"

MODE="dry-run"
EXIT_TRAP_ARMED=1
DRY_RUN_EFFECTIVE=1

log_info() {
    printf '[postw48-audio-bt-dac] %s\n' "$*"
}

log_err() {
    printf '[postw48-audio-bt-dac][ERR] %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
Usage: hotbind_verify_postw48_audio_bt_dac.sh [MODE]

Modes (default: --dry-run):
  --help        Print this usage message and exit 0
  --dry-run     Print planned reversible MS_BIND actions and check artifacts (default)
  --apply       Bind-mount Post-W48 Audio/BT/DAC binaries (requires uid=0; overridden by FORCE_DRY_RUN=1)
  --status      Inspect active mount table, Sidecar audio.v1 socket, and built artifacts
  --rollback    Unmount all reversible Post-W48 Audio/BT/DAC MS_BIND mounts (alias: --unmount)
  --unmount     Alias for --rollback

Environment:
  FORCE_DRY_RUN=1   Highest-priority safety interlock: forces dry-run even on --apply/--rollback
  DIJUN_BRI_NODE    Optional OLED backlight sysfs override (default: /sys/class/backlight/panel0-backlight/brightness)
EOF
}

enforce_screen_off_bri0() {
    if [ "$DRY_RUN_EFFECTIVE" -eq 1 ]; then
        log_info "trap: BRI=0 screen-off shield (dry-run no-op)"
        return 0
    fi
    bri_node="${DIJUN_BRI_NODE:-/sys/class/backlight/panel0-backlight/brightness}"
    if [ -w "$bri_node" ]; then
        printf '0\n' > "$bri_node" 2>/dev/null || true
        log_info "trap: BRI=0 written to $bri_node"
    else
        log_info "trap: BRI=0 node not writable ($bri_node)"
    fi
    return 0
}

on_exit_trap() {
    trap_rc=$?
    if [ "$EXIT_TRAP_ARMED" -eq 1 ]; then
        EXIT_TRAP_ARMED=0
        enforce_screen_off_bri0
    fi
    exit "$trap_rc"
}

trap 'on_exit_trap' EXIT
trap 'EXIT_TRAP_ARMED=1; exit 130' INT
trap 'EXIT_TRAP_ARMED=1; exit 143' TERM

is_mounted_path() {
    target_path="$1"
    if [ ! -r /proc/mounts ]; then
        return 1
    fi
    while IFS=' ' read -r m_dev m_mnt m_rest; do
        if [ "$m_mnt" = "$target_path" ]; then
            return 0
        fi
    done < /proc/mounts
    return 1
}

check_artifact_file() {
    art_path="$1"
    art_label="$2"
    if [ -f "$art_path" ]; then
        log_info "artifact OK: $art_label ($art_path)"
        return 0
    fi
    log_info "artifact MISSING: $art_label ($art_path)"
    return 1
}

bind_one() {
    src_p="$1"
    dst_p="$2"
    req_exist="$3"
    if [ ! -f "$src_p" ]; then
        log_err "missing source artifact: $src_p"
        return 1
    fi
    if [ "$req_exist" = "1" ] && [ ! -f "$dst_p" ]; then
        log_info "skip optional bind (target absent): $dst_p"
        return 0
    fi
    if is_mounted_path "$dst_p"; then
        log_info "already bound: $dst_p"
        return 0
    fi
    mount --bind "$src_p" "$dst_p" || return 1
    log_info "bound $src_p -> $dst_p"
    return 0
}

unbind_one() {
    dst_p="$1"
    if is_mounted_path "$dst_p"; then
        umount "$dst_p" || return 1
        log_info "unmounted $dst_p"
    fi
    return 0
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --help|-h)           MODE="help" ;;
            --dry-run)           MODE="dry-run" ;;
            --apply)             MODE="apply" ;;
            --status)            MODE="status" ;;
            --rollback|--unmount) MODE="rollback" ;;
            *)
                log_err "unknown argument: $1"
                usage >&2
                exit 2
                ;;
        esac
        shift
    done
}

do_status() {
    log_info "mode=status force_dry_run=${FORCE_DRY_RUN:-0}"
    log_info "invariants: KEEP_STOCK_SCENEBOARD=1 zero_new_daemon=1 zero_new_selinux_domain=1"
    check_artifact_file "$BRIDGE_SRC" "dijun_sidecar_bridge" || true
    check_artifact_file "$VDI_SRC" "libaudio_primary_impl.z.so" || true
    check_artifact_file "$SHIM_SRC" "libdijun_btaudio_offload_shim.z.so" || true
    check_artifact_file "$ROUTER_SRC" "dijun_typec_audio_router" || true
    check_artifact_file "$CTL_SRC" "dijun_audio_ctl" || true
    check_artifact_file "$LHDC_PROBE_SRC" "dijun_lhdcv5_probe" || true
    check_artifact_file "$LC3_PROBE_SRC" "dijun_btaudio_lc3_probe" || true
    for m in "$BRIDGE_DST" "$VDI_DST" "$SHIM_DST" "$ROUTER_DST" "$CTL_DST" "$LHDC_PROBE_DST" "$LC3_PROBE_DST"; do
        if is_mounted_path "$m"; then
            log_info "mount_state: $m=BOUND"
        else
            log_info "mount_state: $m=UNBOUND"
        fi
    done
    if [ -S "/dev/unix/socket/dijun/audio.v1" ]; then
        log_info "socket_state: /dev/unix/socket/dijun/audio.v1=PRESENT"
    else
        log_info "socket_state: /dev/unix/socket/dijun/audio.v1=ABSENT"
    fi
    return 0
}

do_dry_run() {
    req_mode="$1"
    log_info "mode=dry-run requested=$req_mode force_dry_run=${FORCE_DRY_RUN:-0}"
    log_info "invariants: KEEP_STOCK_SCENEBOARD=1 zero_new_daemon=1 zero_new_selinux_domain=1"
    check_artifact_file "$BRIDGE_SRC" "dijun_sidecar_bridge" || true
    check_artifact_file "$VDI_SRC" "libaudio_primary_impl.z.so" || true
    check_artifact_file "$SHIM_SRC" "libdijun_btaudio_offload_shim.z.so" || true
    check_artifact_file "$ROUTER_SRC" "dijun_typec_audio_router" || true
    check_artifact_file "$CTL_SRC" "dijun_audio_ctl" || true
    check_artifact_file "$LHDC_PROBE_SRC" "dijun_lhdcv5_probe" || true
    check_artifact_file "$LC3_PROBE_SRC" "dijun_btaudio_lc3_probe" || true
    log_info "plan[1]: mount --bind $BRIDGE_SRC $BRIDGE_DST"
    log_info "plan[2]: mount --bind $VDI_SRC $VDI_DST"
    log_info "plan[3]: mount --bind $SHIM_SRC $SHIM_DST"
    log_info "plan[4]: mount --bind $ROUTER_SRC $ROUTER_DST"
    log_info "plan[5]: mount --bind $CTL_SRC $CTL_DST (optional)"
    log_info "plan[6]: mount --bind $LHDC_PROBE_SRC $LHDC_PROBE_DST (optional)"
    log_info "plan[7]: mount --bind $LC3_PROBE_SRC $LC3_PROBE_DST (optional)"
    log_info "plan[8]: seed $PROF_DST from $PROF_SRC if absent (inode-preserving)"
    log_info "plan[9]: verify via dijun_audio_ctl --get-profile --usb-dac --bt-grandslam"
    log_info "plan[10]: rollback via --rollback (umount all 7 targets)"
    return 0
}

do_apply() {
    if [ "$(id -u)" -ne 0 ]; then
        log_err "--apply requires uid=0 on target device"
        return 1
    fi
    bind_one "$BRIDGE_SRC" "$BRIDGE_DST" 0 || return 1
    bind_one "$VDI_SRC" "$VDI_DST" 0 || return 1
    bind_one "$SHIM_SRC" "$SHIM_DST" 1 || return 1
    bind_one "$ROUTER_SRC" "$ROUTER_DST" 1 || return 1
    bind_one "$CTL_SRC" "$CTL_DST" 1 || return 1
    bind_one "$LHDC_PROBE_SRC" "$LHDC_PROBE_DST" 1 || return 1
    bind_one "$LC3_PROBE_SRC" "$LC3_PROBE_DST" 1 || return 1
    if [ -f "$PROF_SRC" ] && [ ! -f "$PROF_DST" ] && [ -d "/data/vendor/dijun" ]; then
        cp "$PROF_SRC" "$PROF_DST" || return 1
        chmod 0644 "$PROF_DST" || true
        log_info "seeded default profile: $PROF_DST"
    fi
    log_info "apply complete (reversible via --rollback)"
    return 0
}

do_rollback() {
    if [ "$(id -u)" -ne 0 ]; then
        log_err "--rollback requires uid=0 on target device"
        return 1
    fi
    unbind_one "$LC3_PROBE_DST" || return 1
    unbind_one "$LHDC_PROBE_DST" || return 1
    unbind_one "$CTL_DST" || return 1
    unbind_one "$ROUTER_DST" || return 1
    unbind_one "$SHIM_DST" || return 1
    unbind_one "$VDI_DST" || return 1
    unbind_one "$BRIDGE_DST" || return 1
    log_info "rollback complete"
    return 0
}

main() {
    parse_args "$@"
    if [ "$MODE" = "help" ]; then
        DRY_RUN_EFFECTIVE=1
        usage
        return 0
    fi
    if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
        DRY_RUN_EFFECTIVE=1
        if [ "$MODE" = "status" ]; then
            do_status
            return $?
        fi
        do_dry_run "$MODE"
        return $?
    fi
    case "$MODE" in
        dry-run)  DRY_RUN_EFFECTIVE=1; do_dry_run "dry-run" ;;
        status)   DRY_RUN_EFFECTIVE=1; do_status ;;
        apply)    DRY_RUN_EFFECTIVE=0; do_apply ;;
        rollback) DRY_RUN_EFFECTIVE=0; do_rollback ;;
    esac
}

main "$@"
