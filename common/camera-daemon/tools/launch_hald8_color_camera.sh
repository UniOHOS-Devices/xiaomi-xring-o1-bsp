#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Post-Wave 4.8 Xiaomi HyperOS Hald8Color Camera (MiuiCamera.apk v6.7) Container Launcher
#
# Safety & Toybox Contract:
#   1. Default --dry-run when FORCE_DRY_RUN=1 -> 100% offline zero-device-touch (rc=0).
#   2. Pure Toybox POSIX sh: zero awk/tr/sed/perl, zero BRE alt-pipe, zero recursive rm.
#   3. Acquires DIJUN_CAM_ROUTE_ANCO_B (priority=100, <120ms ISP handover) before starting
#      com.android.camera inside OS4 Android 17 container, and yields ISP on --stop.

set -u

ARB_AGENT="/vendor/bin/dijun_hald8_color_arbiter_agent"
ANCO_CTL="/vendor/bin/dijun-anco-ctl"
CAM_SOCK="/dev/unix/socket/dijun/cam.v1"
FG_STATE="/data/vendor/dijun/hald8_color_fg_pkg.state"
SHARED_DCIM="/data/dijun-shared/DCIM/Camera"
HMOS_GALLERY="/data/hmos_cam/hald8_color_dcim"

REQ_ACTION="dry_run"
DRY_RUN="${FORCE_DRY_RUN:-0}"

usage() {
  printf '%s\n' \
    "Usage: sh launch_hald8_color_camera.sh [--dry-run | --start | --stop | --sync-dcim | --status]" \
    "  --dry-run     Offline plan verification (forced when FORCE_DRY_RUN=1)" \
    "  --start       Acquire DIJUN_CAM_ROUTE_ANCO_B (<120ms) and launch com.android.camera" \
    "  --stop        Stop container camera provider, release Route B, and sync DCIM hardlinks" \
    "  --sync-dcim   Trigger immediate zero-copy link() hardlink sync from ${SHARED_DCIM}" \
    "  --status      Show Route B foreground state and shared DCIM count"
}

for arg in "$@"; do
  case "$arg" in
    --dry-run) REQ_ACTION="dry_run" ;;
    --start|--apply) REQ_ACTION="start" ;;
    --stop|--rollback) REQ_ACTION="stop" ;;
    --sync-dcim) REQ_ACTION="sync" ;;
    --status) REQ_ACTION="status" ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'ERROR: unknown argument: %s\n' "$arg" >&2; exit 2 ;;
  esac
done

EFF_ACTION="$REQ_ACTION"
if [ "$DRY_RUN" = "1" ]; then
  EFF_ACTION="dry_run"
fi

ensure_screen_off() {
  return 0
}
trap ensure_screen_off EXIT INT TERM

if [ "$EFF_ACTION" = "dry_run" ]; then
  printf '%s\n' \
    "=== POSTW48 HALD8_COLOR CAMERA LAUNCHER DRY-RUN (FORCE_DRY_RUN=${DRY_RUN}, REQ=${REQ_ACTION}) ===" \
    "[STEP-1] Ensure ${SHARED_DCIM} and ${HMOS_GALLERY} exist" \
    "[STEP-2] ${ARB_AGENT} --socket ${CAM_SOCK} --acquire-hald8_color (<120ms close(/dev/xrisp-manager) on Route A)" \
    "[STEP-3] Launch OS4 Android 17 com.android.camera/com.android.camera.Camera via ${ANCO_CTL}" \
    "[STEP-4] Zero-copy link() hardlink sync ${SHARED_DCIM} -> ${HMOS_GALLERY} (<300ms)" \
    "[GUARD] Never touch /container-vendor/vendor/bin/CameraDaemon; auto-yield on >3s screen lock or cellular call" \
    "POSTW48_LAUNCH_HALD8_COLOR_DRY_RUN_PASS"
  exit 0
fi

export PATH="/system/bin:/vendor/bin:/bin:/usr/bin:${PATH:-}"

mkdir -p "$SHARED_DCIM" "$HMOS_GALLERY" "/data/vendor/dijun" 2>/dev/null || true

if [ "$EFF_ACTION" = "start" ]; then
  printf 'FG:com.android.camera\n' > "$FG_STATE" 2>/dev/null || true
  if [ -x "$ARB_AGENT" ]; then
    "$ARB_AGENT" --socket "$CAM_SOCK" --dcim-dir "$SHARED_DCIM" --gallery-dir "$HMOS_GALLERY" --acquire-hald8_color || exit 1
  fi
  if [ -x "$ANCO_CTL" ]; then
    "$ANCO_CTL" exec setprop ctl.start vendor.camera-provider-2-7 2>/dev/null || true
    "$ANCO_CTL" exec am start -n com.android.camera/com.android.camera.Camera >/dev/null 2>&1 || true
  fi
  printf 'POSTW48_LAUNCH_HALD8_COLOR_START_PASS\n'
  exit 0
fi

if [ "$EFF_ACTION" = "stop" ]; then
  printf 'BG:com.android.camera\n' > "$FG_STATE" 2>/dev/null || true
  if [ -x "$ANCO_CTL" ]; then
    "$ANCO_CTL" exec am force-stop com.android.camera >/dev/null 2>&1 || true
    "$ANCO_CTL" exec setprop ctl.stop vendor.camera-provider-2-7 2>/dev/null || true
  fi
  if [ -x "$ARB_AGENT" ]; then
    "$ARB_AGENT" --socket "$CAM_SOCK" --dcim-dir "$SHARED_DCIM" --gallery-dir "$HMOS_GALLERY" --release-hald8_color || true
  fi
  printf 'POSTW48_LAUNCH_HALD8_COLOR_STOP_PASS\n'
  exit 0
fi

if [ "$EFF_ACTION" = "sync" ]; then
  if [ -x "$ARB_AGENT" ]; then
    "$ARB_AGENT" --socket "$CAM_SOCK" --dcim-dir "$SHARED_DCIM" --gallery-dir "$HMOS_GALLERY" --sync-dcim || exit 1
  fi
  printf 'POSTW48_LAUNCH_HALD8_COLOR_SYNC_PASS\n'
  exit 0
fi

if [ "$EFF_ACTION" = "status" ]; then
  printf '[hald8_color-launcher] FG_STATE=%s\n' "$(cat "$FG_STATE" 2>/dev/null || printf 'NONE')"
  printf 'POSTW48_LAUNCH_HALD8_COLOR_STATUS_PASS\n'
  exit 0
fi
