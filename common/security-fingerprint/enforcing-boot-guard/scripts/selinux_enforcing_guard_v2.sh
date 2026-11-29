#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Post-Wave 4.8 R2 SELinux Enforcing 90s Self-Rescue Dead-Man Watchdog v2 (selinux_enforcing_guard_v2.sh)
# Target: /vendor/bin/selinux_enforcing_guard_v2.sh & /vendor/bin/selinux_enforcing_guard.sh
# Context: u:object_r:dijun_hw_diag_exec:s0
#
# Wave 4.1 §10.4 + Post-Wave 4.8 R2 P0-B Self-Rescue Contract:
#   1. Strictly ZERO external printf calls (MIRBSD KSH R59 / Toybox /system/bin/printf is external
#      and denied under Enforcing=1 from u:r:kernel:s0). All rescue paths use shell builtins only.
#   2. Pre-opens persistent write-only fd 3 (exec 3>"$ENFORCE_FILE") BEFORE switching to Enforcing=1
#      and NEVER writes "1" through fd 3 (preserving kernel sel_write_enforce() *ppos == 0 invariant).
#      The detached watchdog child inherits fd 3 (and optional backlight fd 4) and reverts via builtin
#      `echo 0 >&3` with zero open() / zero external binaries.
#   3. Switches to `set +e` immediately after entering Enforcing=1; fails closed via fd 3 if sleep
#      exec is denied in a restricted domain.
#   4. Matches real 15-char SceneBoard comm `ohos.sceneboard` (plus legacy aliases).
#   5. Pure Toybox POSIX /bin/sh + MIRBSD KSH R59 safe (zero non-Toybox filters or recursive delete).
#      Default mode is --dry-run; FORCE_DRY_RUN=1 overrides all modes.
set -eu

MODE="dry-run"
FORCE_DRY_RUN_VAL="${FORCE_DRY_RUN:-0}"
TIMEOUT_SEC=90
POLL_SEC=1
STATE_DIR="/data/vendor/dijun/enforcing_guard"
ENFORCE_FILE="/sys/fs/selinux/enforce"
SETENFORCE_BIN="setenforce"
GETENFORCE_BIN="getenforce"
POLICY_FILE="/system/etc/selinux/targeted/policy/policy.31"
EXPECTED_POLICY_SHA=""
FORCE_PERM_FILE="/data/local/tmp/.force_permissive"
DISABLE_ENF_FILE="/data/vendor/dijun/disable_enforcing"
LAST_AVC_LOG="/data/vendor/dijun/last_enforcing_avc.log"
OK_MARKER_FILE="/data/vendor/dijun/BOOT_ENFORCING_OK"
BRI_FILE=""
HEALTH_FILE=""
DMESG_CMD="dmesg"
SLEEP_BIN="sleep"
DATA_ROOT=""
CHECK_SERVICES=0
KEEP_SCREEN=0

# Pure builtin literal tab character (zero external commands)
TAB='	'

usage() {
  cat <<'EOF'
Usage: sh selinux_enforcing_guard_v2.sh [OPTIONS]
  --dry-run                  Default: offline syntax/guard check (0 device touch)
  --trial                    Pre-open rescue fd 3 + arm 90s watchdog + enter Enforcing=1
  --heartbeat                Renew active dead-man timer (reset idle to 0)
  --cancel                   Cancel trial, stop watchdog, revert Permissive (0)
  --revert                   Revert Permissive (0) and stop watchdog (--rollback-now)
  --commit                   Commit steady-state Enforcing (--ack-alive, writes BOOT_ENFORCING_OK)
  --status                   Print enforce state, watchdog liveness, hb_seq
  --patrol                   Check enforce, policy SHA-256, AVC count, /data DBs
  --timeout <N>              Dead-man timeout sec (default 90, range 1..900)
  --poll-sec <N>             Poll step sec (default 1, range 1..60)
  --state-dir <dir>          State/evidence dir (--evidence-dir)
  --enforce-file <path>      SELinux enforce node
  --setenforce-bin <cmd>     setenforce fallback binary
  --getenforce-bin <cmd>     getenforce fallback binary
  --sleep-bin <cmd>          sleep command override (for offline testing)
  --policy-file <path>       Active policy.31 path
  --expect-sha <hex>         Expected policy.31 SHA-256
  --force-permissive-file <p> Emergency fallback trigger file
  --disable-flag <path>      Recovery reset flag (/data/vendor/dijun/disable_enforcing)
  --avc-out <path>           AVC rescue log output (/data/vendor/dijun/last_enforcing_avc.log)
  --ok-file <path>           BOOT_ENFORCING_OK marker path
  --bri-file <path>          Backlight brightness file override
  --health-file <path>       Mock process list for 5+1 service check
  --check-services           Enable 5 core vital signs + sidecar check during --trial
  --dmesg-cmd <cmd>          dmesg command override
  --data-root <dir>          Data root prefix override
  --keep-screen              Skip BRI=0 write on exit
  -h, --help                 Show help
EOF
}

is_uint() {
  case "$1" in ""|*[!0-9]*) return 1 ;; *) return 0 ;; esac
}

sanitize_path() {
  case "$1" in
    ""|*" "*|*"$TAB"*|*";"*|*"|"*|*"&"*|*"$"*|*"\`"*|*"'"*|*"\""*|*"\\"*|*"<"*|*">"*|*"*"*|*"?"*) return 1 ;;
    *../*|*/..) return 1 ;;
  esac
  return 0
}

need_path() {
  [ "$#" -ge 2 ] && sanitize_path "$2" || { echo "ERROR: invalid $1" >&2; exit 2; }
}

need_uint() {
  [ "$#" -ge 2 ] && is_uint "$2" || { echo "ERROR: invalid $1" >&2; exit 2; }
}

_MC=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) MODE="dry-run"; _MC=$((_MC + 1)); shift ;;
    --trial|--arm|--enter-enforcing) MODE="trial"; _MC=$((_MC + 1)); shift ;;
    --heartbeat) MODE="heartbeat"; _MC=$((_MC + 1)); shift ;;
    --cancel) MODE="cancel"; _MC=$((_MC + 1)); shift ;;
    --revert|--rollback-now) MODE="revert"; _MC=$((_MC + 1)); shift ;;
    --commit|--ack-alive) MODE="commit"; _MC=$((_MC + 1)); shift ;;
    --status) MODE="status"; _MC=$((_MC + 1)); shift ;;
    --patrol) MODE="patrol"; _MC=$((_MC + 1)); shift ;;
    --check-services) CHECK_SERVICES=1; shift ;;
    --keep-screen) KEEP_SCREEN=1; shift ;;
    --timeout|--timeout-sec) need_uint "$@"; TIMEOUT_SEC="$2"; shift 2 ;;
    --poll-sec) need_uint "$@"; POLL_SEC="$2"; shift 2 ;;
    --state-dir|--evidence-dir) need_path "$@"; STATE_DIR="$2"; shift 2 ;;
    --enforce-file) need_path "$@"; ENFORCE_FILE="$2"; shift 2 ;;
    --setenforce-bin) need_path "$@"; SETENFORCE_BIN="$2"; shift 2 ;;
    --getenforce-bin) need_path "$@"; GETENFORCE_BIN="$2"; shift 2 ;;
    --sleep-bin) need_path "$@"; SLEEP_BIN="$2"; shift 2 ;;
    --policy-file) need_path "$@"; POLICY_FILE="$2"; shift 2 ;;
    --expect-sha) need_path "$@"; EXPECTED_POLICY_SHA="$2"; shift 2 ;;
    --force-permissive-file) need_path "$@"; FORCE_PERM_FILE="$2"; shift 2 ;;
    --disable-flag) need_path "$@"; DISABLE_ENF_FILE="$2"; shift 2 ;;
    --avc-out) need_path "$@"; LAST_AVC_LOG="$2"; shift 2 ;;
    --ok-file) need_path "$@"; OK_MARKER_FILE="$2"; shift 2 ;;
    --bri-file) need_path "$@"; BRI_FILE="$2"; shift 2 ;;
    --health-file) need_path "$@"; HEALTH_FILE="$2"; CHECK_SERVICES=1; shift 2 ;;
    --dmesg-cmd) need_path "$@"; DMESG_CMD="$2"; shift 2 ;;
    --data-root) need_path "$@"; DATA_ROOT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
done

[ "$_MC" -le 1 ] || { echo "ERROR: conflicting modes" >&2; exit 2; }
[ "$TIMEOUT_SEC" -ge 1 ] && [ "$TIMEOUT_SEC" -le 900 ] || { echo "ERROR: --timeout bounds" >&2; exit 2; }
[ "$POLL_SEC" -ge 1 ] && [ "$POLL_SEC" -le 60 ] || { echo "ERROR: --poll-sec bounds" >&2; exit 2; }
if [ "$FORCE_DRY_RUN_VAL" = "1" ]; then MODE="dry-run"; fi

PID_FILE="$STATE_DIR/watchdog.pid"
ACTIVE_FILE="$STATE_DIR/trial.active"
HB_FILE="$STATE_DIR/heartbeat.seq"
CANCEL_FILE="$STATE_DIR/guard.cancel"
COMMIT_FILE="$STATE_DIR/guard.committed"
LOG_FILE="$STATE_DIR/guard_events.log"
STATE_FILE="$STATE_DIR/guard_state.json"

ARMED_BY_THIS_PROC=0
TRIAL_HANDED_OFF=0
WD_PID_ARMED=""
RESCUE_FD_OPEN=0
BRI_FD_OPEN=0
RL_VAL=""
ENF_VAL="unknown"

# Pure builtin single-line reader (no external binary, no subshell)
read_line_var() {
  RL_VAL=""
  if [ -r "$1" ]; then
    IFS= read -r RL_VAL < "$1" 2>/dev/null || true
  fi
  return 0
}

# Pure builtin enforce state reader (avoids external binaries on hot/rescue paths)
read_enf_var() {
  ENF_VAL="unknown"
  if [ -r "$ENFORCE_FILE" ]; then
    read_line_var "$ENFORCE_FILE"
    if [ -n "$RL_VAL" ]; then
      ENF_VAL="$RL_VAL"
      return 0
    fi
  fi
  if command -v "$GETENFORCE_BIN" >/dev/null 2>&1; then
    _gv="$("$GETENFORCE_BIN" 2>/dev/null || true)"
    if [ -n "$_gv" ]; then
      ENF_VAL="$_gv"
      return 0
    fi
  fi
  return 0
}

# Enter Enforcing=1 via an independent open() so pre-opened rescue fd 3 keeps *ppos == 0
run_setenf_one() {
  if [ -w "$ENFORCE_FILE" ]; then
    echo 1 > "$ENFORCE_FILE" 2>/dev/null && return 0
  fi
  if command -v "$SETENFORCE_BIN" >/dev/null 2>&1; then
    "$SETENFORCE_BIN" 1 2>/dev/null
    return $?
  fi
  return 1
}

# Revert to Permissive=0: MUST try pre-opened inherited fd 3 first using pure builtin echo!
# Zero open(), zero external binaries, zero PATH dependency.
run_rescue_zero() {
  if [ "$RESCUE_FD_OPEN" = "1" ]; then
    echo 0 >&3 2>/dev/null && return 0
  fi
  if [ -w "$ENFORCE_FILE" ]; then
    echo 0 > "$ENFORCE_FILE" 2>/dev/null && return 0
  fi
  if command -v "$SETENFORCE_BIN" >/dev/null 2>&1; then
    "$SETENFORCE_BIN" 0 2>/dev/null
    return $?
  fi
  return 1
}

bri_zero() {
  if [ "$KEEP_SCREEN" = "1" ] || [ "$MODE" = "dry-run" ]; then return 0; fi
  if [ "$BRI_FD_OPEN" = "1" ]; then
    echo 0 >&4 2>/dev/null || true
  fi
  if [ -n "$BRI_FILE" ]; then
    if [ -w "$BRI_FILE" ]; then echo 0 > "$BRI_FILE" 2>/dev/null || true; fi
    return 0
  fi
  for _bf in /sys/class/backlight/*/brightness /sys/class/leds/lcd-backlight/brightness; do
    if [ -w "$_bf" ]; then echo 0 > "$_bf" 2>/dev/null || true; fi
  done
  if [ -w /sys/class/mi_display/disp-DSI-0/doze_brightness ]; then
    echo 0 > /sys/class/mi_display/disp-DSI-0/doze_brightness 2>/dev/null || true
  fi
  return 0
}

log_evt() {
  if [ ! -d "$STATE_DIR" ]; then
    mkdir -p "$STATE_DIR" 2>/dev/null || true
  fi
  echo "$1" >> "$LOG_FILE" 2>/dev/null || true
}

dump_avc_rescue() {
  _ad="${LAST_AVC_LOG%/*}"
  if [ -n "$_ad" ] && [ "$_ad" != "$LAST_AVC_LOG" ]; then
    mkdir -p "$_ad" 2>/dev/null || true
  fi
  _tmp_avc="$STATE_DIR/.rescue_dmesg.tmp"
  if command -v "$DMESG_CMD" >/dev/null 2>&1; then
    "$DMESG_CMD" 2>/dev/null > "$_tmp_avc" || : > "$_tmp_avc" 2>/dev/null || return 0
  else
    : > "$_tmp_avc" 2>/dev/null || return 0
  fi
  _out_tmp="${LAST_AVC_LOG}.tmp"
  echo "# Post-Wave 4.8 R2 Enforcing Guard AVC Rescue Dump reason=${1:-revert}" > "$_out_tmp" 2>/dev/null || return 0
  while IFS= read -r _ln || [ -n "${_ln:-}" ]; do
    case "$_ln" in
      *"audit("*"): avc:"*"denied"*"{"*"}"*"scontext=u:"*"tcontext=u:"*"tclass="*)
        echo "$_ln" >> "$_out_tmp" 2>/dev/null || true ;;
    esac
  done < "$_tmp_avc"
  mv "$_out_tmp" "$LAST_AVC_LOG" 2>/dev/null || true
  rm -f "$_tmp_avc" 2>/dev/null || true
  return 0
}

write_state() {
  if [ ! -d "$STATE_DIR" ]; then
    mkdir -p "$STATE_DIR" 2>/dev/null || true
  fi
  echo "{\"schema\":\"dijun.postw48r2.selinux_enforcing_guard.v2\",\"action\":\"$1\",\"timeout_sec\":$TIMEOUT_SEC,\"poll_sec\":$POLL_SEC,\"pre_enforce\":\"$2\",\"post_enforce\":\"$3\",\"rollback_triggered\":$4,\"heartbeat_count\":$5,\"committed\":$6,\"reason\":\"$7\",\"rescue_fd_preopened\":$RESCUE_FD_OPEN,\"oled_bri_zero_guard\":true}" > "$STATE_FILE" 2>/dev/null || true
}

stop_wd() {
  if [ -r "$PID_FILE" ]; then
    read_line_var "$PID_FILE"
    _ow="$RL_VAL"
    if is_uint "${_ow:-}"; then kill -TERM "$_ow" 2>/dev/null || true; fi
    rm -f "$PID_FILE" 2>/dev/null || true
  fi
  return 0
}

close_rescue_fds() {
  if [ "$RESCUE_FD_OPEN" = "1" ]; then
    exec 3>&- 2>/dev/null || true
    RESCUE_FD_OPEN=0
  fi
  if [ "$BRI_FD_OPEN" = "1" ]; then
    exec 4>&- 2>/dev/null || true
    BRI_FD_OPEN=0
  fi
  return 0
}

main_cleanup() {
  [ "$MODE" = "dry-run" ] && return 0
  set +e
  if [ "$ARMED_BY_THIS_PROC" = "1" ] && [ "$TRIAL_HANDED_OFF" = "0" ]; then
    run_rescue_zero || true
    is_uint "${WD_PID_ARMED:-}" && kill -TERM "$WD_PID_ARMED" 2>/dev/null || true
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    : > "$CANCEL_FILE" 2>/dev/null || true
    dump_avc_rescue "main_trap_${1:-EXIT}" || true
    rm -f "$PID_FILE" "$ACTIVE_FILE" 2>/dev/null || true
    read_enf_var
    _pf="$ENF_VAL"
    log_evt "MAIN_TRAP_FAILSAFE_REVERT sig=${1:-EXIT} post=$_pf"
    write_state "failsafe_trap_revert" "1" "$_pf" "1" "0" "0" "main_trap_${1:-EXIT}"
  fi
  bri_zero
  close_rescue_fds
  return 0
}

on_int() { main_cleanup "INT"; trap - EXIT INT TERM; exit 130; }
on_term() { main_cleanup "TERM"; trap - EXIT INT TERM; exit 143; }
on_exit() { main_cleanup "EXIT"; }
trap on_exit EXIT
trap on_int INT
trap on_term TERM

# Pure builtin /proc/<pid>/comm matcher (zero subshells on device)
has_proc() {
  _want="$1"
  if [ -n "$HEALTH_FILE" ]; then
    [ -r "$HEALTH_FILE" ] || return 1
    while IFS= read -r _hl || [ -n "${_hl:-}" ]; do
      case "$_hl" in
        *"$_want"*) return 0 ;;
      esac
    done < "$HEALTH_FILE"
    return 1
  fi
  for _cf in /proc/[0-9]*/comm; do
    [ -r "$_cf" ] || continue
    IFS= read -r _cn < "$_cf" 2>/dev/null || _cn=""
    if [ "$_cn" = "$_want" ]; then return 0; fi
  done
  return 1
}

# 5 core vital signs + Sidecar init; matches real 15-char comm `ohos.sceneboard`
check_svcs() {
  has_proc "foundation" || { echo "foundation_missing"; return 1; }
  has_proc "ohos.sceneboard" || has_proc "sceneboard" || has_proc "com.ohos.sceneboard" || has_proc "com.ohos.sceneb" || { echo "sceneboard_missing"; return 1; }
  has_proc "composer_host" || { echo "composer_host_missing"; return 1; }
  has_proc "riladapter_host" || has_proc "dijun_ril_bridge" || has_proc "telephony" || { echo "ril_missing"; return 1; }
  has_proc "useriam" || has_proc "user_auth_host" || { echo "userauth_sa931_missing"; return 1; }
  has_proc "dijun_sidecar_init" || { echo "sidecar_init_missing"; return 1; }
  echo "ok"
}

count_avc() {
  _c=0
  command -v "$DMESG_CMD" >/dev/null 2>&1 || { echo 0; return 0; }
  _td="$STATE_DIR/.patrol_dmesg.tmp"
  "$DMESG_CMD" 2>/dev/null > "$_td" || true
  while IFS= read -r _ln || [ -n "${_ln:-}" ]; do
    case "$_ln" in
      *"audit("*"): avc:"*"denied"*"{"*"}"*" for "*"scontext=u:"*"tcontext=u:"*"tclass="*"permissive=0"*) _c=$((_c + 1)) ;;
    esac
  done < "$_td"
  rm -f "$_td" 2>/dev/null || true
  echo "$_c"
}

if [ "$MODE" = "dry-run" ]; then
  /bin/sh -n "$0"
  echo "GUARD_V2_DRY_RUN_PASS rev=postw48-r2 timeout_sec=$TIMEOUT_SEC poll_sec=$POLL_SEC state_dir=$STATE_DIR enforce_file=$ENFORCE_FILE policy_file=$POLICY_FILE disable_flag=$DISABLE_ENF_FILE avc_out=$LAST_AVC_LOG rescue_fd_contract=fd3_builtin_echo sceneboard_comm=ohos.sceneboard force_dry_run=$FORCE_DRY_RUN_VAL oled_guard=BRI=0"
  exit 0
fi

if [ "$MODE" = "status" ]; then
  read_enf_var; _cur="$ENF_VAL"
  _act=0; if [ -f "$ACTIVE_FILE" ]; then _act=1; fi
  _com=0; if [ -f "$COMMIT_FILE" ]; then _com=1; fi
  _fp=0; if [ -f "$FORCE_PERM_FILE" ] || [ -f "$DISABLE_ENF_FILE" ]; then _fp=1; fi
  _hb="0"
  if [ -r "$HB_FILE" ]; then
    read_line_var "$HB_FILE"
    if is_uint "${RL_VAL:-}"; then _hb="$RL_VAL"; fi
  fi
  _wp=""; _wa=0
  if [ -r "$PID_FILE" ]; then
    read_line_var "$PID_FILE"
    _wp="$RL_VAL"
    if is_uint "${_wp:-}" && kill -0 "$_wp" 2>/dev/null; then _wa=1; fi
  fi
  echo "GUARD_V2_STATUS enforce=$_cur trial_active=$_act wd_alive=$_wa wd_pid=${_wp:-none} hb_seq=$_hb committed=$_com force_permissive=$_fp"
  exit 0
fi

if [ "$MODE" = "patrol" ]; then
  mkdir -p "$STATE_DIR"
  read_enf_var; _cur="$ENF_VAL"
  _pok=0; _psha="missing"
  if [ -r "$POLICY_FILE" ]; then
    _psha="$(sha256sum "$POLICY_FILE" | cut -d' ' -f1)"
    if [ -z "$EXPECTED_POLICY_SHA" ] || [ "$_psha" = "$EXPECTED_POLICY_SHA" ]; then _pok=1; fi
  fi
  _avc="$(count_avc)"
  _bms=0; [ -s "${DATA_ROOT}/data/service/el1/public/bms/bundle_manager_service/bmsdb.db" ] && _bms=1
  _sms=0; [ -s "${DATA_ROOT}/data/app/el2/100/database/com.ohos.telephonydataability/rdb/sms_mms.db" ] && _sms=1
  echo "{\"schema\":\"dijun.postw48r2.selinux_patrol.v2\",\"enforce\":\"$_cur\",\"policy_file\":\"$POLICY_FILE\",\"policy_sha256\":\"$_psha\",\"policy_sha_match\":$_pok,\"enforcing_avc_denials\":$_avc,\"bmsdb_intact\":$_bms,\"sms_mms_db_intact\":$_sms}" > "$STATE_DIR/patrol_report.json"
  log_evt "PATROL enforce=$_cur pol_ok=$_pok avc_enforcing=$_avc bms_ok=$_bms sms_ok=$_sms"
  echo "GUARD_V2_PATROL_PASS enforce=$_cur pol_ok=$_pok avc_enforcing=$_avc bms_ok=$_bms sms_ok=$_sms"
  exit 0
fi

if [ "$MODE" = "heartbeat" ]; then
  mkdir -p "$STATE_DIR"
  [ -f "$ACTIVE_FILE" ] || { echo "ERROR: no active trial" >&2; exit 15; }
  _ch="0"
  if [ -r "$HB_FILE" ]; then
    read_line_var "$HB_FILE"
    is_uint "${RL_VAL:-}" && _ch="$RL_VAL"
  fi
  _nh=$((_ch + 1))
  echo "$_nh" > "$HB_FILE.tmp" && mv "$HB_FILE.tmp" "$HB_FILE"
  read_enf_var; _ce="$ENF_VAL"
  log_evt "HEARTBEAT_SENT seq=$_nh enforce=$_ce"
  echo "GUARD_V2_HEARTBEAT_OK seq=$_nh enforce=$_ce state_dir=$STATE_DIR"
  exit 0
fi

if [ "$MODE" = "commit" ]; then
  mkdir -p "$STATE_DIR"
  echo "COMMITTED" > "$COMMIT_FILE"
  _okd="${OK_MARKER_FILE%/*}"
  if [ -n "$_okd" ] && [ "$_okd" != "$OK_MARKER_FILE" ]; then mkdir -p "$_okd" 2>/dev/null || true; fi
  echo '{"status":"BOOT_ENFORCING_OK","source":"selinux_enforcing_guard_v2_r2"}' > "${OK_MARKER_FILE}.tmp" 2>/dev/null && mv "${OK_MARKER_FILE}.tmp" "$OK_MARKER_FILE" 2>/dev/null || true
  rm -f "$ACTIVE_FILE" 2>/dev/null || true
  stop_wd
  read_enf_var; _cur="$ENF_VAL"
  _hc="0"
  if [ -r "$HB_FILE" ]; then
    read_line_var "$HB_FILE"
    is_uint "${RL_VAL:-}" && _hc="$RL_VAL"
  fi
  log_evt "TRIAL_COMMITTED enforce=$_cur hb_seq=$_hc"
  write_state "committed" "$_cur" "$_cur" "0" "$_hc" "1" "steady_state_committed"
  echo "GUARD_V2_COMMITTED enforce=$_cur hb_seq=$_hc"
  exit 0
fi

if [ "$MODE" = "cancel" ] || [ "$MODE" = "revert" ]; then
  mkdir -p "$STATE_DIR"
  : > "$CANCEL_FILE"
  rm -f "$COMMIT_FILE" "$ACTIVE_FILE" 2>/dev/null || true
  stop_wd
  read_enf_var; _pre="$ENF_VAL"
  run_rescue_zero || true
  dump_avc_rescue "$MODE" || true
  bri_zero
  read_enf_var; _post="$ENF_VAL"
  _hc="0"
  if [ -r "$HB_FILE" ]; then
    read_line_var "$HB_FILE"
    is_uint "${RL_VAL:-}" && _hc="$RL_VAL"
  fi
  if [ "$MODE" = "cancel" ]; then
    log_evt "TRIAL_CANCELLED_REVERT pre=$_pre post=$_post"
    write_state "cancelled_reverted" "$_pre" "$_post" "1" "$_hc" "0" "manual_cancel"
    echo "GUARD_V2_CANCELLED pre=$_pre post=$_post"
  else
    log_evt "MANUAL_REVERT pre=$_pre post=$_post"
    write_state "reverted" "$_pre" "$_post" "1" "$_hc" "0" "manual_revert"
    echo "GUARD_V2_REVERTED pre=$_pre post=$_post"
  fi
  exit 0
fi

# MODE = trial:
# 1) Pre-flight checks under Permissive=0
# 2) Pre-open persistent fd 3 (exec 3>"$ENFORCE_FILE") BEFORE setenforce 1 (keep *ppos == 0!)
# 3) Spawn detached watchdog child inheriting fd 3 (and optional backlight fd 4)
# 4) Enter Enforcing=1 via independent open(), then IMMEDIATELY `set +e` and hand off!
mkdir -p "$STATE_DIR"
bri_zero
[ ! -f "$FORCE_PERM_FILE" ] && [ ! -f "$DISABLE_ENF_FILE" ] || { log_evt "TRIAL_ABORT reason=recovery_or_force_permissive"; echo "ERROR: permissive override flag present" >&2; exit 10; }
if [ -n "$EXPECTED_POLICY_SHA" ]; then
  [ -r "$POLICY_FILE" ] || { echo "ERROR: policy unreadable" >&2; exit 11; }
  [ "$(sha256sum "$POLICY_FILE" | cut -d' ' -f1)" = "$EXPECTED_POLICY_SHA" ] || { echo "ERROR: policy SHA mismatch" >&2; exit 12; }
fi
if [ "$CHECK_SERVICES" = "1" ]; then
  _cp="$(check_svcs || true)"
  [ "$_cp" = "ok" ] || { log_evt "TRIAL_ABORT reason=precheck_${_cp}"; echo "ERROR: precheck $_cp" >&2; exit 13; }
fi

: > "$CANCEL_FILE"; stop_wd
rm -f "$CANCEL_FILE" "$COMMIT_FILE" "$PID_FILE" "$ACTIVE_FILE" "$HB_FILE" 2>/dev/null || true
echo 0 > "$HB_FILE"
echo "ACTIVE" > "$ACTIVE_FILE"
read_enf_var; _pre_enf="$ENF_VAL"

# Pre-open persistent write-only fd 3 BEFORE entering Enforcing=1.
# Never write "1" to fd 3 so Linux sel_write_enforce() sees *ppos == 0 when rescuing with `echo 0 >&3`.
if [ ! -e "$ENFORCE_FILE" ] || [ ! -w "$ENFORCE_FILE" ]; then
  echo "ERROR: enforce node missing or unwritable before trial: $ENFORCE_FILE" >&2
  rm -f "$ACTIVE_FILE" 2>/dev/null || true
  exit 14
fi
exec 3>"$ENFORCE_FILE"
RESCUE_FD_OPEN=1

# Optional pre-opened backlight fd 4 for zero-open BRI=0 rescue
if [ "$KEEP_SCREEN" != "1" ]; then
  _bri_pre=""
  if [ -n "$BRI_FILE" ] && [ -w "$BRI_FILE" ]; then
    _bri_pre="$BRI_FILE"
  else
    for _bf in /sys/class/backlight/*/brightness /sys/class/leds/lcd-backlight/brightness; do
      if [ -w "$_bf" ]; then _bri_pre="$_bf"; break; fi
    done
  fi
  if [ -n "$_bri_pre" ]; then
    if exec 4>"$_bri_pre" 2>/dev/null; then
      BRI_FD_OPEN=1
    fi
  fi
fi

# Spawn detached watchdog inheriting pre-opened fd 3 (and fd 4 if open).
# Note: stdin/stdout/stderr go to /dev/null; fd 3 & fd 4 stay open across fork!
(
  set +e
  _wd_done=0; _hb_cnt=0; _last_hb="0"; _idle=0

  wd_rev() {
    [ "$_wd_done" = "1" ] && return 0
    _wd_done=1
    # STEP 1 (HIGHEST PRIORITY): Pure builtin write of "0" via pre-opened inherited fd 3!
    run_rescue_zero || true
    # STEP 2 (BEST-EFFORT): Screen off + AVC capture + state/log recording after Permissive restored
    bri_zero
    dump_avc_rescue "$1" || true
    read_enf_var; _pw="$ENF_VAL"
    log_evt "DEADMAN_REVERT reason=$1 idle=${_idle}s hb_count=$_hb_cnt post=$_pw rescue_fd=$RESCUE_FD_OPEN"
    write_state "$2" "$_pre_enf" "$_pw" "1" "$_hb_cnt" "0" "$1"
    rm -f "$PID_FILE" "$ACTIVE_FILE" 2>/dev/null || true
    close_rescue_fds
  }

  wd_sig() {
    if [ ! -f "$CANCEL_FILE" ] && [ ! -f "$COMMIT_FILE" ]; then
      wd_rev "watchdog_signal" "auto_rollback_signal"
    else
      _wd_done=1
      rm -f "$PID_FILE" "$ACTIVE_FILE" 2>/dev/null || true
      close_rescue_fds
    fi
    exit 0
  }

  wd_ex() {
    if [ "$_wd_done" = "0" ] && [ ! -f "$CANCEL_FILE" ] && [ ! -f "$COMMIT_FILE" ]; then
      wd_rev "watchdog_unexpected_exit" "auto_rollback_exit"
    fi
    rm -f "$PID_FILE" 2>/dev/null || true
    close_rescue_fds
  }

  trap '' HUP
  trap wd_sig INT TERM
  trap wd_ex EXIT

  wd_hb() {
    if [ -r "$HB_FILE" ]; then
      read_line_var "$HB_FILE"
      _nh="$RL_VAL"
      if [ -n "$_nh" ] && [ "$_nh" != "$_last_hb" ]; then
        _last_hb="$_nh"; _hb_cnt=$((_hb_cnt + 1)); _idle=0
        read_enf_var; _ce="$ENF_VAL"
        log_evt "WATCHDOG_HEARTBEAT_ACK seq=$_nh count=$_hb_cnt enforce=$_ce"
        write_state "trial_active" "$_pre_enf" "$_ce" "0" "$_hb_cnt" "0" "heartbeat_renewed"
      fi
    fi
  }

  while [ "$_idle" -lt "$TIMEOUT_SEC" ]; do
    if [ -f "$CANCEL_FILE" ]; then
      _wd_done=1; rm -f "$PID_FILE" "$ACTIVE_FILE" 2>/dev/null || true; close_rescue_fds; exit 0
    fi
    if [ -f "$COMMIT_FILE" ]; then
      _wd_done=1
      read_enf_var; _ce="$ENF_VAL"
      log_evt "WATCHDOG_COMMITTED_HOLD enforce=$_ce hb_count=$_hb_cnt"
      write_state "committed" "$_pre_enf" "$_ce" "0" "$_hb_cnt" "1" "steady_state_committed"
      rm -f "$PID_FILE" "$ACTIVE_FILE" 2>/dev/null || true
      close_rescue_fds
      exit 0
    fi
    if [ -f "$FORCE_PERM_FILE" ] || [ -f "$DISABLE_ENF_FILE" ]; then
      wd_rev "recovery_or_force_permissive_file" "auto_rollback_force_permissive"
      exit 0
    fi
    if [ "$CHECK_SERVICES" = "1" ]; then
      _sv="$(check_svcs || true)"
      if [ "$_sv" != "ok" ]; then
        wd_rev "service_${_sv}" "auto_rollback_service"
        exit 0
      fi
    fi
    wd_hb
    if ! "$SLEEP_BIN" "$POLL_SEC" 2>/dev/null; then
      # Fail-Closed: if external sleep is denied/missing under Enforcing=1, rescue immediately via fd 3!
      wd_rev "sleep_exec_denied_failclosed" "auto_rollback_sleep_denied"
      exit 0
    fi
    _idle=$((_idle + POLL_SEC))
    wd_hb
  done

  if [ ! -f "$CANCEL_FILE" ] && [ ! -f "$COMMIT_FILE" ]; then
    wd_rev "deadman_timeout" "auto_rollback_timeout"
  fi
  close_rescue_fds
  exit 0
) </dev/null >/dev/null 2>&1 &

WD_PID_ARMED="$!"
ARMED_BY_THIS_PROC=1
echo "$WD_PID_ARMED" > "$PID_FILE" 2>/dev/null || true

# Enter Enforcing=1 using independent open (keeps fd 3 untouched at *ppos == 0)
if ! run_setenf_one; then
  echo "ERROR: setenforce 1 failed" >&2
  exit 14
fi

# Wave 4.1 §10.4 MANDATORY: Disable errexit immediately after Enforcing=1 and mark handoff complete!
# Even if post-switch state/log writes are denied in a restricted caller domain, the armed watchdog
# keeps holding inherited fd 3 and will cleanly revert to Permissive=0 on timeout.
set +e
TRIAL_HANDED_OFF=1
read_enf_var; _now_enf="$ENF_VAL"
write_state "trial_armed" "$_pre_enf" "$_now_enf" "0" "0" "0" "watchdog_armed"
log_evt "TRIAL_ARMED pre=$_pre_enf now=$_now_enf timeout_sec=$TIMEOUT_SEC poll_sec=$POLL_SEC wd_pid=$WD_PID_ARMED rescue_fd=3"
close_rescue_fds
echo "GUARD_V2_TRIAL_ARMED rev=postw48-r2 pre=$_pre_enf now=$_now_enf timeout_sec=$TIMEOUT_SEC wd_pid=$WD_PID_ARMED rescue_fd=3 state_dir=$STATE_DIR"
exit 0
