#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Post-Wave 4.8 Default Cold-Boot SELinux Enforcing Switch & Recovery One-Click Reset Helper
# Target: /vendor/bin/enforcing_coldboot_switch.sh (u:object_r:dijun_hw_diag_exec:s0)
# Pure Toybox POSIX /bin/sh + MIRBSD KSH R59 safe; FORCE_DRY_RUN=1 overrides all modes.
set -eu

MODE="dry-run"
FORCE_DRY_RUN_VAL="${FORCE_DRY_RUN:-0}"
SYS_ROOT="/"
POLICY_FILE="/system/etc/selinux/targeted/policy/policy.31"
EXPECTED_SHA=""
GAUNTLET_JSON="/data/vendor/dijun/postw48_enforcing_gauntlet/gauntlet_report.json"

TAB='	'
CR=''

usage() {
  cat <<'EOF'
Usage: sh enforcing_coldboot_switch.sh [OPTIONS]
  --dry-run             Default: syntax & contract check only
  --status              Show cold-boot enforcing_boot.conf & Recovery reset flag state
  --enable              Enable default cold-boot Enforcing=1 (requires verified gauntlet report)
  --disable             Write /data/vendor/dijun/disable_enforcing (reverts cold-boot to Permissive)
  --recovery-reset      Recovery one-click reset: writes disable_enforcing & removes BOOT_ENFORCING_OK
  --sys-root <dir>      Root prefix for offline testing (default /)
  --policy-file <path>  policy.31 path to check before --enable
  --expect-sha <hex>    Expected policy.31 SHA-256
  --gauntlet-json <p>   Verified 15-min gauntlet report JSON required before --enable
  -h, --help            Show help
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
    --status) MODE="status"; _MC=$((_MC + 1)); shift ;;
    --enable) MODE="enable"; _MC=$((_MC + 1)); shift ;;
    --disable) MODE="disable"; _MC=$((_MC + 1)); shift ;;
    --recovery-reset) MODE="recovery-reset"; _MC=$((_MC + 1)); shift ;;
    --sys-root) need_path "$@"; SYS_ROOT="$2"; shift 2 ;;
    --policy-file) need_path "$@"; POLICY_FILE="$2"; shift 2 ;;
    --expect-sha) need_path "$@"; EXPECTED_SHA="$2"; shift 2 ;;
    --gauntlet-json) need_path "$@"; GAUNTLET_JSON="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
done

[ "$_MC" -le 1 ] || { echo "ERROR: conflicting modes" >&2; exit 2; }
if [ "$FORCE_DRY_RUN_VAL" = "1" ]; then MODE="dry-run"; fi
if [ "$SYS_ROOT" != "/" ]; then SYS_ROOT="${SYS_ROOT%/}"; fi

rpath() { if [ "$SYS_ROOT" = "/" ]; then RPATH_VAL="$1"; else RPATH_VAL="${SYS_ROOT}$1"; fi; }

rpath "/data/vendor/dijun"; DIJUN_DIR="$RPATH_VAL"
CONF_FILE="$DIJUN_DIR/enforcing_boot.conf"
DISABLE_FLAG="$DIJUN_DIR/disable_enforcing"
OK_MARKER="$DIJUN_DIR/BOOT_ENFORCING_OK"
AVC_LOG="$DIJUN_DIR/last_enforcing_avc.log"

if [ "$MODE" = "dry-run" ]; then
  /bin/sh -n "$0"
  echo "COLDBOOT_SWITCH_DRY_RUN_PASS conf=$CONF_FILE disable_flag=$DISABLE_FLAG ok_marker=$OK_MARKER force_dry_run=$FORCE_DRY_RUN_VAL"
  exit 0
fi

if [ "$MODE" = "status" ]; then
  _dis=0; if [ -f "$DISABLE_FLAG" ]; then _dis=1; fi
  _ok=0; if [ -f "$OK_MARKER" ]; then _ok=1; fi
  _avc=0; if [ -s "$AVC_LOG" ]; then _avc=1; fi
  _cfg=0; if [ -r "$CONF_FILE" ]; then _cfg=1; fi
  echo "COLDBOOT_SWITCH_STATUS conf_present=$_cfg disable_flag=$_dis boot_ok_marker=$_ok avc_rescue_log=$_avc"
  exit 0
fi

if [ "$MODE" = "disable" ] || [ "$MODE" = "recovery-reset" ]; then
  mkdir -p "$DIJUN_DIR"
  printf 'permissive_fallback=1\nreason=%s\n' "$MODE" > "${DISABLE_FLAG}.tmp"
  mv "${DISABLE_FLAG}.tmp" "$DISABLE_FLAG"
  [ "$MODE" = "recovery-reset" ] && rm -f "$OK_MARKER" 2>/dev/null || true
  echo "COLDBOOT_SWITCH_DISABLED mode=$MODE disable_flag=$DISABLE_FLAG"
  exit 0
fi

# MODE = enable: verify policy SHA + 15-min gauntlet PASS before enabling default cold-boot Enforcing=1
if [ -n "$EXPECTED_SHA" ]; then
  [ -r "$POLICY_FILE" ] || { echo "ERROR: policy unreadable: $POLICY_FILE" >&2; exit 11; }
  _got="$(sha256sum "$POLICY_FILE" | cut -d' ' -f1)"
  [ "$_got" = "$EXPECTED_SHA" ] || { echo "ERROR: policy SHA mismatch" >&2; exit 12; }
fi

[ -r "$GAUNTLET_JSON" ] || { echo "ERROR: missing gauntlet report: $GAUNTLET_JSON" >&2; exit 13; }
grep -qF '"all_gates_pass":1' "$GAUNTLET_JSON" 2>/dev/null || { echo "ERROR: gauntlet report did not pass all gates" >&2; exit 14; }
grep -qF '"new_denied":0' "$GAUNTLET_JSON" 2>/dev/null || { echo "ERROR: gauntlet report has non-zero new AVC" >&2; exit 15; }

mkdir -p "$DIJUN_DIR"
rm -f "$DISABLE_FLAG" 2>/dev/null || true
cat > "${CONF_FILE}.tmp" <<'EOF'
enforcing_default=1
boot_guard_timeout_sec=90
boot_guard_stable_ticks=2
boot_guard_crash_loop_limit=3
ok_marker=/data/vendor/dijun/BOOT_ENFORCING_OK
avc_rescue_log=/data/vendor/dijun/last_enforcing_avc.log
recovery_disable_flag=/data/vendor/dijun/disable_enforcing
EOF
mv "${CONF_FILE}.tmp" "$CONF_FILE"
echo "COLDBOOT_SWITCH_ENABLED conf=$CONF_FILE disable_flag_removed=1"
exit 0
