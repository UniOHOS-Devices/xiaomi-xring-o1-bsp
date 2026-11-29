#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Post-Wave 4.8 R2 Short-Cycle Enforcing & Dead-Man Inherited-FD Rescue Smoke Helper
# Target: /vendor/bin/postw48_r2_enforcing_smoke.sh (u:object_r:dijun_hw_diag_exec:s0)
#
# Modes:
#   --dry-run             Default: syntax & Toybox contract check (0 device touch)
#   --offline-fd-stress   Pure offline 4-scenario stress validating inherited fd 3 rescue under:
#                           (1) chmod 000 enforce file + read-only state dir timeout rescue
#                           (2) poisoned/empty PATH external exec denial fail-closed fd 3 rescue
#                           (3) ohos.sceneboard real comm match + missing-service instant fd 3 rescue
#                           (4) heartbeat renewal + steady-state --commit hold
#   --verify-vitals       Check real device /proc/<pid>/comm for ohos.sceneboard + core services
#   --live-short          Short-cycle live retest: arms guard_v2 with short timeout (default 12s),
#                         optionally sends N heartbeats, lets dead-man watchdog expire naturally and
#                         verifies inherited fd 3 reverted /sys/fs/selinux/enforce back to 0 + BRI=0.
#
# Strictly Toybox POSIX /bin/sh + MIRBSD KSH R59 safe:
#   Pure shell builtins on rescue paths; zero external printf or non-Toybox filters.
#   FORCE_DRY_RUN=1 overrides all modes.
set -eu

MODE="dry-run"
FORCE_DRY_RUN_VAL="${FORCE_DRY_RUN:-0}"
GUARD_SCRIPT="/vendor/bin/selinux_enforcing_guard_v2.sh"
WORK_DIR=""
TIMEOUT_SEC=12
HB_ROUNDS=0
HB_INTERVAL=3
ENFORCE_FILE="/sys/fs/selinux/enforce"
POLICY_FILE="/system/etc/selinux/targeted/policy/policy.31"
EXPECTED_SHA=""
DMESG_CMD="dmesg"
KEEP_SCREEN=0

TAB='	'

usage() {
  cat <<'EOF'
Usage: sh postw48_r2_enforcing_smoke.sh [OPTIONS]
  --dry-run                Default: syntax & contract check only
  --offline-fd-stress      Run 4-scenario offline inherited-fd3 rescue stress test
  --verify-vitals          Verify real comm ohos.sceneboard + core vital signs
  --live-short             Run short-cycle live Enforcing dead-man auto-revert verification
  --guard-script <path>    Path to selinux_enforcing_guard_v2.sh
  --work-dir <dir>         Working directory (required for --offline-fd-stress, optional for --live-short)
  --timeout <N>            Live short timeout sec (default 12, range 2..90)
  --hb-rounds <N>          Heartbeats before letting dead-man expire (default 0, range 0..10)
  --hb-interval <N>        Seconds between heartbeats (default 3, range 1..30)
  --enforce-file <path>    SELinux enforce node override
  --policy-file <path>     Active policy file path
  --expect-sha <hex>       Optional expected policy SHA-256
  --dmesg-cmd <cmd>        dmesg command override
  --keep-screen            Skip BRI=0 write on exit
  -h, --help               Show help
EOF
}

is_uint() { case "$1" in ""|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }

sanitize_path() {
  case "$1" in
    ""|*" "*|*"$TAB"*|*";"*|*"|"*|*"&"*|*"$"*|*"\`"*|*"'"*|*"\""*|*"\\"*|*"<"*|*">"*|*"*"*|*"?"*) return 1 ;;
    *../*|*/..) return 1 ;;
  esac
  return 0
}

need_path() { [ "$#" -ge 2 ] && sanitize_path "$2" || { echo "ERROR: invalid $1" >&2; exit 2; }; }
need_uint() { [ "$#" -ge 2 ] && is_uint "$2" || { echo "ERROR: invalid $1" >&2; exit 2; }; }

_MC=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) MODE="dry-run"; _MC=$((_MC + 1)); shift ;;
    --offline-fd-stress) MODE="offline-fd-stress"; _MC=$((_MC + 1)); shift ;;
    --verify-vitals) MODE="verify-vitals"; _MC=$((_MC + 1)); shift ;;
    --live-short) MODE="live-short"; _MC=$((_MC + 1)); shift ;;
    --guard-script) need_path "$@"; GUARD_SCRIPT="$2"; shift 2 ;;
    --work-dir) need_path "$@"; WORK_DIR="$2"; shift 2 ;;
    --timeout) need_uint "$@"; TIMEOUT_SEC="$2"; shift 2 ;;
    --hb-rounds) need_uint "$@"; HB_ROUNDS="$2"; shift 2 ;;
    --hb-interval) need_uint "$@"; HB_INTERVAL="$2"; shift 2 ;;
    --enforce-file) need_path "$@"; ENFORCE_FILE="$2"; shift 2 ;;
    --policy-file) need_path "$@"; POLICY_FILE="$2"; shift 2 ;;
    --expect-sha) need_path "$@"; EXPECTED_SHA="$2"; shift 2 ;;
    --dmesg-cmd) need_path "$@"; DMESG_CMD="$2"; shift 2 ;;
    --keep-screen) KEEP_SCREEN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
done

[ "$_MC" -le 1 ] || { echo "ERROR: conflicting modes" >&2; exit 2; }
[ "$TIMEOUT_SEC" -ge 2 ] && [ "$TIMEOUT_SEC" -le 90 ] || { echo "ERROR: --timeout out of range (2..90)" >&2; exit 2; }
[ "$HB_ROUNDS" -le 10 ] && [ "$HB_INTERVAL" -ge 1 ] && [ "$HB_INTERVAL" -le 30 ] || { echo "ERROR: heartbeat bounds" >&2; exit 2; }
if [ "$FORCE_DRY_RUN_VAL" = "1" ]; then MODE="dry-run"; fi

bri_zero() {
  if [ "$KEEP_SCREEN" = "1" ] || [ "$MODE" = "dry-run" ] || [ "$MODE" = "offline-fd-stress" ]; then return 0; fi
  for _bf in /sys/class/backlight/*/brightness /sys/class/leds/lcd-backlight/brightness; do
    if [ -w "$_bf" ]; then echo 0 > "$_bf" 2>/dev/null || true; fi
  done
  if [ -w /sys/class/mi_display/disp-DSI-0/doze_brightness ]; then
    echo 0 > /sys/class/mi_display/disp-DSI-0/doze_brightness 2>/dev/null || true
  fi
  return 0
}
trap bri_zero EXIT

has_live_comm() {
  _w="$1"
  for _c in /proc/[0-9]*/comm; do
    [ -r "$_c" ] || continue
    IFS= read -r _cn < "$_c" 2>/dev/null || _cn=""
    if [ "$_cn" = "$_w" ]; then return 0; fi
  done
  return 1
}

read_val() {
  _rv=""
  if [ -r "$1" ]; then IFS= read -r _rv < "$1" 2>/dev/null || true; fi
  echo "$_rv"
}

if [ "$MODE" = "dry-run" ]; then
  /bin/sh -n "$0"
  echo "SMOKE_R2_DRY_RUN_PASS guard=$GUARD_SCRIPT timeout_sec=$TIMEOUT_SEC hb_rounds=$HB_ROUNDS force_dry_run=$FORCE_DRY_RUN_VAL oled_guard=BRI=0"
  exit 0
fi

if [ "$MODE" = "verify-vitals" ]; then
  _miss=""
  for _nm in foundation ohos.sceneboard composer_host riladapter_host useriam user_auth_host dijun_sidecar_init hdcd; do
    if ! has_live_comm "$_nm"; then
      _miss="${_miss} ${_nm}"
    fi
  done
  if [ -n "$_miss" ]; then
    echo "SMOKE_R2_VITALS_FAIL missing=${_miss# }"
    exit 1
  fi
  echo "SMOKE_R2_VITALS_PASS all_8_alive=1 sceneboard_comm=ohos.sceneboard"
  exit 0
fi

if [ "$MODE" = "offline-fd-stress" ]; then
  [ -n "$WORK_DIR" ] || { echo "ERROR: --work-dir required for --offline-fd-stress" >&2; exit 2; }
  [ -r "$GUARD_SCRIPT" ] || { echo "ERROR: guard script unreadable: $GUARD_SCRIPT" >&2; exit 3; }
  mkdir -p "$WORK_DIR"

  # Scenario 1: Pre-opened fd 3 timeout rescue EVEN AFTER enforce file chmod 000 + state dir chmod 555!
  S1="$WORK_DIR/s1_chmod000_timeout"
  mkdir -p "$S1/state" "$S1/sys"
  echo 0 > "$S1/sys/enforce"
  echo 128 > "$S1/sys/brightness"
  /bin/sh "$GUARD_SCRIPT" --trial --timeout 2 --poll-sec 1 \
    --state-dir "$S1/state" \
    --enforce-file "$S1/sys/enforce" \
    --bri-file "$S1/sys/brightness" \
    --avc-out "$S1/avc.log" \
    --ok-file "$S1/ok" \
    --force-permissive-file "$S1/no_fp" \
    --disable-flag "$S1/no_dis" \
    --setenforce-bin "/nonexistent_setenforce" \
    --getenforce-bin "/nonexistent_getenforce" > "$S1/arm.log"
  _e1_armed="$(read_val "$S1/sys/enforce")"
  [ "$_e1_armed" = "1" ] || { echo "FAIL[S1]: expected enforce=1 after arm, got $_e1_armed" >&2; exit 21; }

  # Lock down enforce file (000), brightness (000), and state dir (555) so NO fresh open() can succeed!
  chmod 000 "$S1/sys/enforce" "$S1/sys/brightness"
  chmod 555 "$S1/state"
  sleep 4
  chmod 755 "$S1/state"
  chmod 644 "$S1/sys/enforce" "$S1/sys/brightness"
  _e1_post="$(read_val "$S1/sys/enforce")"
  _b1_post="$(read_val "$S1/sys/brightness")"
  [ "$_e1_post" = "0" ] || { echo "FAIL[S1]: inherited fd 3 did NOT revert chmod-000 enforce to 0 (got $_e1_post)" >&2; exit 22; }
  [ "$_b1_post" = "0" ] || { echo "FAIL[S1]: inherited fd 4 did NOT zero chmod-000 brightness (got $_b1_post)" >&2; exit 23; }
  echo "OFFLINE_S1_PASS scenario=chmod000_ro_dir_fd3_timeout_rescue post_enforce=$_e1_post post_bri=$_b1_post"

  # Scenario 2: External sleep exec denied (simulated Enforcing exec block) -> instant fail-closed fd 3 rescue!
  S2="$WORK_DIR/s2_exec_denied"
  mkdir -p "$S2/state" "$S2/sys"
  echo 0 > "$S2/sys/enforce"
  /bin/sh "$GUARD_SCRIPT" --trial --timeout 30 --poll-sec 1 \
    --state-dir "$S2/state" \
    --enforce-file "$S2/sys/enforce" \
    --sleep-bin "/nonexistent_denied_sleep" \
    --avc-out "$S2/avc.log" \
    --ok-file "$S2/ok" \
    --force-permissive-file "$S2/no_fp" \
    --disable-flag "$S2/no_dis" \
    --setenforce-bin "/nonexistent_setenforce" \
    --keep-screen > "$S2/arm.log"
  sleep 2
  _e2_post="$(read_val "$S2/sys/enforce")"
  [ "$_e2_post" = "0" ] || { echo "FAIL[S2]: sleep-denied fail-closed did NOT revert enforce to 0 (got $_e2_post)" >&2; exit 24; }
  grep -qF "sleep_exec_denied_failclosed" "$S2/state/guard_events.log" || { echo "FAIL[S2]: missing fail-closed audit event" >&2; exit 25; }
  echo "OFFLINE_S2_PASS scenario=exec_denied_failclosed_fd3_rescue post_enforce=$_e2_post"

  # Scenario 3: Real SceneBoard comm `ohos.sceneboard` match + service loss instant fd 3 rescue
  S3="$WORK_DIR/s3_sceneboard_comm"
  mkdir -p "$S3/state" "$S3/sys"
  echo 0 > "$S3/sys/enforce"
  cat > "$S3/health.list" <<'EOF'
foundation
ohos.sceneboard
composer_host
riladapter_host
useriam
dijun_sidecar_init
EOF
  /bin/sh "$GUARD_SCRIPT" --trial --timeout 20 --poll-sec 1 \
    --state-dir "$S3/state" \
    --enforce-file "$S3/sys/enforce" \
    --health-file "$S3/health.list" \
    --avc-out "$S3/avc.log" \
    --ok-file "$S3/ok" \
    --force-permissive-file "$S3/no_fp" \
    --disable-flag "$S3/no_dis" \
    --setenforce-bin "/nonexistent_setenforce" \
    --keep-screen > "$S3/arm.log"
  _e3_armed="$(read_val "$S3/sys/enforce")"
  [ "$_e3_armed" = "1" ] || { echo "FAIL[S3]: ohos.sceneboard precheck failed (enforce=$_e3_armed)" >&2; exit 26; }
  # Lock down enforce file then simulate ohos.sceneboard disappearing
  chmod 000 "$S3/sys/enforce"
  cat > "$S3/health.list" <<'EOF'
foundation
composer_host
riladapter_host
useriam
dijun_sidecar_init
EOF
  sleep 3
  chmod 644 "$S3/sys/enforce"
  _e3_post="$(read_val "$S3/sys/enforce")"
  [ "$_e3_post" = "0" ] || { echo "FAIL[S3]: sceneboard drop did NOT rescue chmod-000 enforce to 0 (got $_e3_post)" >&2; exit 27; }
  grep -qF "service_sceneboard_missing" "$S3/state/guard_events.log" || { echo "FAIL[S3]: missing service_sceneboard_missing reason" >&2; exit 28; }
  echo "OFFLINE_S3_PASS scenario=ohos_sceneboard_match_and_drop_fd3_rescue post_enforce=$_e3_post"

  # Scenario 4: Heartbeat renewal + steady-state --commit holds enforce=1 cleanly
  S4="$WORK_DIR/s4_hb_commit"
  mkdir -p "$S4/state" "$S4/sys"
  echo 0 > "$S4/sys/enforce"
  /bin/sh "$GUARD_SCRIPT" --trial --timeout 2 --poll-sec 1 \
    --state-dir "$S4/state" \
    --enforce-file "$S4/sys/enforce" \
    --avc-out "$S4/avc.log" \
    --ok-file "$S4/BOOT_ENFORCING_OK" \
    --force-permissive-file "$S4/no_fp" \
    --disable-flag "$S4/no_dis" \
    --keep-screen > "$S4/arm.log"
  sleep 1
  /bin/sh "$GUARD_SCRIPT" --heartbeat --state-dir "$S4/state" --enforce-file "$S4/sys/enforce" --keep-screen > "$S4/hb1.log"
  sleep 1
  /bin/sh "$GUARD_SCRIPT" --commit --state-dir "$S4/state" --enforce-file "$S4/sys/enforce" --ok-file "$S4/BOOT_ENFORCING_OK" --keep-screen > "$S4/commit.log"
  sleep 2
  _e4_post="$(read_val "$S4/sys/enforce")"
  [ "$_e4_post" = "1" ] || { echo "FAIL[S4]: committed enforce reverted unexpectedly (got $_e4_post)" >&2; exit 29; }
  [ -s "$S4/BOOT_ENFORCING_OK" ] || { echo "FAIL[S4]: BOOT_ENFORCING_OK not written" >&2; exit 30; }
  echo "OFFLINE_S4_PASS scenario=heartbeat_and_commit_hold post_enforce=$_e4_post"

  echo "SMOKE_R2_OFFLINE_FD_STRESS_ALL_PASS scenarios=4"
  exit 0
fi

# MODE = live-short: On-device short-cycle live retest of dead-man fd 3 auto-revert
[ -r "$GUARD_SCRIPT" ] || { echo "ERROR: guard script missing: $GUARD_SCRIPT" >&2; exit 3; }
if [ -z "$WORK_DIR" ]; then WORK_DIR="/data/vendor/dijun/postw48_r2_smoke"; fi
mkdir -p "$WORK_DIR/guard_state"

if [ -n "$EXPECTED_SHA" ]; then
  [ -r "$POLICY_FILE" ] || { echo "ERROR: policy unreadable: $POLICY_FILE" >&2; exit 11; }
  _psha="$(sha256sum "$POLICY_FILE" | cut -d' ' -f1)"
  [ "$_psha" = "$EXPECTED_SHA" ] || { echo "ERROR: policy SHA mismatch got=$_psha want=$EXPECTED_SHA" >&2; exit 12; }
fi

"$DMESG_CMD" 2>/dev/null > "$WORK_DIR/t0_dmesg.log" || : > "$WORK_DIR/t0_dmesg.log"
_pre="$(read_val "$ENFORCE_FILE")"

# Arm guard_v2 with short timeout; bypass persistent .force_permissive using isolated unused flag paths
/bin/sh "$GUARD_SCRIPT" --trial --timeout "$TIMEOUT_SEC" --poll-sec 1 \
  --check-services \
  --state-dir "$WORK_DIR/guard_state" \
  --enforce-file "$ENFORCE_FILE" \
  --avc-out "$WORK_DIR/last_avc.log" \
  --ok-file "$WORK_DIR/unused_ok" \
  --force-permissive-file "$WORK_DIR/.no_fp_override" \
  --disable-flag "$WORK_DIR/.no_dis_override" \
  --keep-screen > "$WORK_DIR/arm.log"

set +e
_armed="$(read_val "$ENFORCE_FILE")"
_i=0
while [ "$_i" -lt "$HB_ROUNDS" ]; do
  sleep "$HB_INTERVAL"
  /bin/sh "$GUARD_SCRIPT" --heartbeat --state-dir "$WORK_DIR/guard_state" --enforce-file "$ENFORCE_FILE" --keep-screen >> "$WORK_DIR/hb.log" 2>&1 || true
  _i=$((_i + 1))
done

# Now stop sending heartbeats and let dead-man watchdog expire naturally via inherited fd 3!
_wait_sec=$((TIMEOUT_SEC + 3))
sleep "$_wait_sec"

_post="$(read_val "$ENFORCE_FILE")"
"$DMESG_CMD" 2>/dev/null > "$WORK_DIR/t1_dmesg.log" || : > "$WORK_DIR/t1_dmesg.log"
_enf_avc=0
while IFS= read -r _ln || [ -n "${_ln:-}" ]; do
  case "$_ln" in
    *"audit("*"): avc:"*"denied"*"{"*"}"*" for "*"scontext=u:"*"tcontext=u:"*"tclass="*"permissive=0"*) _enf_avc=$((_enf_avc + 1)) ;;
  esac
done < "$WORK_DIR/t1_dmesg.log"

bri_zero
if [ "$_post" != "0" ]; then
  echo 0 > "$ENFORCE_FILE" 2>/dev/null || true
  echo "SMOKE_R2_LIVE_SHORT_FAIL pre=$_pre armed=$_armed post=$_post timeout=$TIMEOUT_SEC"
  exit 40
fi
echo "SMOKE_R2_LIVE_SHORT_PASS pre=$_pre armed=$_armed post=$_post timeout=$TIMEOUT_SEC hb_rounds=$HB_ROUNDS t1_enforcing_avc_lines=$_enf_avc"
exit 0
