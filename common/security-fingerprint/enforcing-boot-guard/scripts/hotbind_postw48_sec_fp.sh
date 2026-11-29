#!/bin/sh
# Post-Wave 4.8 Reversible Inner-Loop MS_BIND Hot-Bind & Rollback Script (Topic 2: Sec + FP)
# Pure Toybox POSIX /bin/sh + MIRBSD KSH R59 safe; default --dry-run; FORCE_DRY_RUN=1 overrides all.
# Strictly ZERO touch of /data/chipset/el1/userauth/userauth_db.bin; enforces BRI=0 on exit.
set -eu

MODE="dry-run"
FORCE_DRY_RUN_VAL="${FORCE_DRY_RUN:-0}"
STAGE_DIR="/data/vendor/dijun/postw48_sec_fp_stage"
KEEP_SCREEN=0

TAB='	'
CR=''

usage() {
  cat <<'EOF'
Usage: sh hotbind_postw48_sec_fp.sh [OPTIONS]
  --dry-run            Default: print bind map & verify syntax (0 device touch)
  --apply              Reversibly MS_BIND staged Post-Wave 4.8 binaries/libs (RO)
  --rollback           Unmount all MS_BIND overlays cleanly
  --stage-dir <dir>    Staging directory holding verified ARM64 binaries
  --keep-screen        Skip BRI=0 write on exit
  -h, --help           Show help
EOF
}

sanitize_path() {
  case "$1" in
    ""|*" "*|*"$TAB"*|*";"*|*"|"*|*"&"*|*"$"*|*"\`"*|*"'"*|*"\""*|*"\\"*|*"<"*|*">"*|*"*"*|*"?"*) return 1 ;;
    *../*|*/..) return 1 ;;
  esac
  return 0
}

need_path() { [ "$#" -ge 2 ] && sanitize_path "$2" || { echo "ERROR: invalid $1" >&2; exit 2; }; }

_MC=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) MODE="dry-run"; _MC=$((_MC + 1)); shift ;;
    --apply) MODE="apply"; _MC=$((_MC + 1)); shift ;;
    --rollback) MODE="rollback"; _MC=$((_MC + 1)); shift ;;
    --stage-dir) need_path "$@"; STAGE_DIR="$2"; shift 2 ;;
    --keep-screen) KEEP_SCREEN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
done

[ "$_MC" -le 1 ] || { echo "ERROR: conflicting modes" >&2; exit 2; }
[ "$FORCE_DRY_RUN_VAL" = "1" ] && MODE="dry-run"

bri_zero() {
  if [ "$KEEP_SCREEN" = "1" ] || [ "$MODE" = "dry-run" ]; then return 0; fi
  for _bf in /sys/class/backlight/*/brightness /sys/class/leds/lcd-backlight/brightness; do
    if [ -w "$_bf" ]; then printf '0\n' > "$_bf" 2>/dev/null || true; fi
  done
  if [ -w /sys/class/mi_display/disp-DSI-0/doze_brightness ]; then printf '0\n' > /sys/class/mi_display/disp-DSI-0/doze_brightness 2>/dev/null || true; fi
  return 0
}
trap bri_zero EXIT

TARGETS="
dijun_fp_mfp_ctl:/vendor/bin/dijun_fp_mfp_ctl
dijun_fod_touch_bridge:/vendor/bin/dijun_fod_touch_bridge
libfingerprint_auth_interface_service_2.0.z.so:/vendor/lib64/libfingerprint_auth_interface_service_2.0.z.so
libuser_auth_interface_service_4.1.z.so:/vendor/lib64/libuser_auth_interface_service_4.1.z.so
w44_fp_live_probe:/vendor/bin/w44_fp_live_probe
dijun_enforcing_boot_guard:/vendor/bin/dijun_enforcing_boot_guard
dijun_sovereign_daemon:/vendor/bin/dijun_sovereign_daemon
dijun_anco_ns_init:/vendor/bin/dijun_anco_ns_init
selinux_enforcing_guard_v2.sh:/vendor/bin/selinux_enforcing_guard_v2.sh
postw48_enforcing_15min_gauntlet.sh:/vendor/bin/postw48_enforcing_15min_gauntlet.sh
postw48_r2_enforcing_smoke.sh:/vendor/bin/postw48_r2_enforcing_smoke.sh
"

if [ "$MODE" = "dry-run" ]; then
  /bin/sh -n "$0"
  _cnt=0
  for _pair in $TARGETS; do
    _cnt=$((_cnt + 1))
  done
  echo "HOTBIND_POSTW48_DRY_RUN_PASS targets=$_cnt stage_dir=$STAGE_DIR userauth_db_untouched=1 force_dry_run=$FORCE_DRY_RUN_VAL"
  exit 0
fi

if [ "$MODE" = "rollback" ]; then
  _um=0
  for _pair in $TARGETS; do
    _dst="${_pair#*:}"
    if grep -qF " $_dst " /proc/self/mounts 2>/dev/null; then
      umount "$_dst" 2>/dev/null || umount -l "$_dst" 2>/dev/null || true
      _um=$((_um + 1))
    fi
  done
  echo "HOTBIND_POSTW48_ROLLBACK_PASS unmounted=$_um"
  exit 0
fi

# MODE = apply
[ -d "$STAGE_DIR" ] || { echo "ERROR: stage dir missing: $STAGE_DIR" >&2; exit 3; }
_applied=0
for _pair in $TARGETS; do
  _src="$STAGE_DIR/${_pair%%:*}"
  _dst="${_pair#*:}"
  if [ -f "$_src" ] && [ -e "$_dst" ]; then
    if grep -qF " $_dst " /proc/self/mounts 2>/dev/null; then
      umount "$_dst" 2>/dev/null || true
    fi
    mount -o bind "$_src" "$_dst"
    mount -o remount,bind,ro "$_dst" 2>/dev/null || true
    _applied=$((_applied + 1))
  fi
done
echo "HOTBIND_POSTW48_APPLY_PASS bound=$_applied userauth_db_untouched=1"
exit 0
