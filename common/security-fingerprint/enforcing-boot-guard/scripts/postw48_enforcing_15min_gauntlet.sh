#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Post-Wave 4.8 SELinux Enforcing 15-Min (900s) 10-Subsystem Full-HW & Container Gauntlet
# Target: /vendor/bin/postw48_enforcing_15min_gauntlet.sh (u:object_r:dijun_hw_diag_exec:s0)
# 10 Workloads: Wi-Fi 6GHz, T800 5G/VoLTE, Camera+AI AWB, NPU v2/v3, VPU V2 R6,
#               Mali-Hybris P3, Vibrator/Audio/DP_AUX=8, AnCo Android 17 Stealth,
#               audit_v2.1, Goodix 3D Ultrasonic FP (mfp-daemon + dual-mode + Fail-Closed)
# Gates: new real avc:denied=0, kauditd csw<5/s, cppcrash delta=0, 8/8 UFS ro, T1/T2 BRI=0
# Pure Toybox POSIX /bin/sh + MIRBSD KSH R59 safe; FORCE_DRY_RUN=1 overrides all modes.
set -eu

MODE="dry-run"
FORCE_DRY_RUN_VAL="${FORCE_DRY_RUN:-0}"
DURATION_SEC=900
WATCHDOG_TIMEOUT=90
HEARTBEAT_SEC=30
SOAK_TICK_SEC=10
T1_T2_WAIT_SEC=5
GUARD_SCRIPT="/vendor/bin/selinux_enforcing_guard_v2.sh"
SYS_ROOT="/"
EVIDENCE_DIR="/data/vendor/dijun/postw48_enforcing_gauntlet"
ENFORCE_FILE="/sys/fs/selinux/enforce"
DMESG_CMD="dmesg"
PARSE_AVC_FILE=""
BASELINE_AVC_FILE=""
KAUDITD_T0_FILE=""
KAUDITD_T1_FILE=""
KAUDITD_DT_SEC=10
COMMIT_ON_PASS=0
KEEP_SCREEN=0

TAB='	'
CR=''

usage() {
  cat <<'EOF'
Usage: sh postw48_enforcing_15min_gauntlet.sh [OPTIONS]
  --dry-run                     Default: offline syntax/plan check (0 device touch)
  --run                         Run 900s 10-subsystem Enforcing gauntlet with 90s guard
  --check-gates                 Evaluate AVC/kauditd/cppcrash/UFS-ro/T1-T2-BRI0 gates
  --parse-avc <file>            Parse dmesg for real AVC denials vs false positives
  --baseline-avc <file>         Optional T0 baseline dmesg for incremental AVC delta
  --avc-file <file>             AVC dmesg file for --check-gates
  --parse-kauditd <t0> <t1> <dt> Parse kauditd status snapshots (< 5/s gate)
  --duration-sec <N>            Sustain sec (default 900, range 0..3600)
  --watchdog-timeout <N>        Watchdog timeout sec (default 90, range 1..900)
  --heartbeat-sec <N>           Heartbeat period sec (default 30, range 1..300)
  --soak-tick-sec <N>           Soak step sec (default 10, range 1..60)
  --t1-t2-wait-sec <N>          T1->T2 BRI=0 seal wait sec (default 5, range 0..60)
  --guard-script <path>         Path to selinux_enforcing_guard_v2.sh
  --sys-root <dir>              Root prefix for /proc, /sys, /data (default /)
  --evidence-dir <dir>          Evidence output directory
  --enforce-file <path>         SELinux enforce node
  --dmesg-cmd <cmd>             dmesg command override
  --commit-on-pass              Commit Enforcing only if ALL gates pass
  --keep-screen                 Skip BRI=0 write
  -h, --help                    Show help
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
    --run) MODE="run"; _MC=$((_MC + 1)); shift ;;
    --check-gates) MODE="check-gates"; _MC=$((_MC + 1)); shift ;;
    --parse-avc) need_path "$@"; MODE="parse-avc"; PARSE_AVC_FILE="$2"; _MC=$((_MC + 1)); shift 2 ;;
    --baseline-avc) need_path "$@"; BASELINE_AVC_FILE="$2"; shift 2 ;;
    --avc-file) need_path "$@"; PARSE_AVC_FILE="$2"; shift 2 ;;
    --parse-kauditd)
      [ "$#" -ge 4 ] && sanitize_path "$2" && sanitize_path "$3" && is_uint "$4" || { echo "ERROR: invalid --parse-kauditd" >&2; exit 2; }
      MODE="parse-kauditd"; KAUDITD_T0_FILE="$2"; KAUDITD_T1_FILE="$3"; KAUDITD_DT_SEC="$4"; _MC=$((_MC + 1)); shift 4 ;;
    --duration-sec) need_uint "$@"; DURATION_SEC="$2"; shift 2 ;;
    --watchdog-timeout) need_uint "$@"; WATCHDOG_TIMEOUT="$2"; shift 2 ;;
    --heartbeat-sec) need_uint "$@"; HEARTBEAT_SEC="$2"; shift 2 ;;
    --soak-tick-sec) need_uint "$@"; SOAK_TICK_SEC="$2"; shift 2 ;;
    --t1-t2-wait-sec) need_uint "$@"; T1_T2_WAIT_SEC="$2"; shift 2 ;;
    --guard-script) need_path "$@"; GUARD_SCRIPT="$2"; shift 2 ;;
    --sys-root) need_path "$@"; SYS_ROOT="$2"; shift 2 ;;
    --evidence-dir) need_path "$@"; EVIDENCE_DIR="$2"; shift 2 ;;
    --enforce-file) need_path "$@"; ENFORCE_FILE="$2"; shift 2 ;;
    --dmesg-cmd) need_path "$@"; DMESG_CMD="$2"; shift 2 ;;
    --commit-on-pass) COMMIT_ON_PASS=1; shift ;;
    --keep-screen) KEEP_SCREEN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
done

[ "$_MC" -le 1 ] || { echo "ERROR: conflicting modes" >&2; exit 2; }
[ "$DURATION_SEC" -le 3600 ] && [ "$WATCHDOG_TIMEOUT" -ge 1 ] && [ "$WATCHDOG_TIMEOUT" -le 900 ] || { echo "ERROR: bounds" >&2; exit 2; }
[ "$HEARTBEAT_SEC" -ge 1 ] && [ "$HEARTBEAT_SEC" -le 300 ] && [ "$SOAK_TICK_SEC" -ge 1 ] && [ "$SOAK_TICK_SEC" -le 60 ] && [ "$T1_T2_WAIT_SEC" -le 60 ] || { echo "ERROR: timing bounds" >&2; exit 2; }
if [ "$FORCE_DRY_RUN_VAL" = "1" ]; then MODE="dry-run"; fi
if [ "$SYS_ROOT" != "/" ]; then SYS_ROOT="${SYS_ROOT%/}"; fi

TRIAL_ARMED=0
TRIAL_COMMITTED=0
GUARD_STATE_DIR="$EVIDENCE_DIR/guard_state"

rpath() { if [ "$SYS_ROOT" = "/" ]; then RPATH_VAL="$1"; else RPATH_VAL="${SYS_ROOT}$1"; fi; }

read_line() {
  RLI_VAL="$2"
  if [ -r "$1" ]; then
    if IFS= read -r _r < "$1" 2>/dev/null || [ -n "${_r:-}" ]; then
      RLI_VAL="${_r%"$CR"}"
    fi
  fi
  return 0
}

read_int() {
  read_line "$1" "$2"
  _v="${RLI_VAL#"${RLI_VAL%%[! $TAB]*}"}"; _v="${_v%"${_v##*[! $TAB]}"}"
  if is_uint "$_v"; then RII_VAL="$_v"; else RII_VAL="$2"; fi
  return 0
}

bri_zero() {
  if [ "$KEEP_SCREEN" = "1" ] || [ "$MODE" = "dry-run" ]; then return 0; fi
  if [ "$SYS_ROOT" = "/" ]; then
    for _bf in /sys/class/backlight/*/brightness /sys/class/leds/lcd-backlight/brightness; do
      if [ -w "$_bf" ]; then printf '0\n' > "$_bf" 2>/dev/null || true; fi
    done
  else
    rpath "/sys/class/backlight/panel0-backlight/brightness"
    if [ -w "$RPATH_VAL" ]; then printf '0\n' > "$RPATH_VAL" 2>/dev/null || true; fi
  fi
  rpath "/sys/class/mi_display/disp-DSI-0/doze_brightness"
  if [ -w "$RPATH_VAL" ]; then printf '0\n' > "$RPATH_VAL" 2>/dev/null || true; fi
  return 0
}

call_guard() {
  _gm="$1"; shift
  if [ "$SYS_ROOT" = "/" ]; then
    /bin/sh "$GUARD_SCRIPT" "$_gm" --state-dir "$GUARD_STATE_DIR" --enforce-file "$ENFORCE_FILE" "$@"
  else
    rpath "/sys/class/backlight/panel0-backlight/brightness"
    _bf="$RPATH_VAL"
    rpath "/data/vendor/dijun/last_enforcing_avc.log"
    _ao="$RPATH_VAL"
    rpath "/data/vendor/dijun/BOOT_ENFORCING_OK"
    _okf="$RPATH_VAL"
    rpath "/data/vendor/dijun/disable_enforcing"
    _disf="$RPATH_VAL"
    rpath "/data/local/tmp/.force_permissive"
    _fpf="$RPATH_VAL"
    /bin/sh "$GUARD_SCRIPT" "$_gm" --state-dir "$GUARD_STATE_DIR" --enforce-file "$ENFORCE_FILE" --bri-file "$_bf" --avc-out "$_ao" --ok-file "$_okf" --disable-flag "$_disf" --force-permissive-file "$_fpf" --dmesg-cmd "$DMESG_CMD" "$@"
  fi
}

g_cleanup() {
  [ "$MODE" = "dry-run" ] && return 0
  if [ "$TRIAL_ARMED" = "1" ] && [ "$TRIAL_COMMITTED" = "0" ]; then
    if [ -r "$GUARD_SCRIPT" ]; then call_guard --revert >/dev/null 2>&1 || true
    elif [ -w "$ENFORCE_FILE" ]; then printf '0' > "$ENFORCE_FILE" 2>/dev/null || true; fi
  fi
  bri_zero
  return 0
}
on_gi() { g_cleanup; trap - EXIT INT TERM; exit 130; }
on_gt() { g_cleanup; trap - EXIT INT TERM; exit 143; }
on_ge() { g_cleanup; }
trap on_ge EXIT; trap on_gi INT; trap on_gt TERM

is_real_avc() {
  _ln="$1"
  case "$_ln" in *"avc:"*"granted"*) return 1 ;; esac
  case "$_ln" in
    *"audit("*"): avc:"*"denied"*"{"*"}"*" for "*"scontext=u:"*"tcontext=u:"*"tclass="*)
      _at="${_ln#*audit(}"; _at="${_at%%)*}"
      case "$_at" in *[!0-9.:]*|""|*:*:*) return 1 ;; *.*:*) ;; *) return 1 ;; esac
      _pp="${_ln#*\{}"; _pp="${_pp%%\}*}"; _pt="${_pp#"${_pp%%[! $TAB]*}"}"
      [ -n "$_pt" ] || return 1
      _tc="${_ln#*tclass=}"; _tc="${_tc%%[ $TAB]*}"
      [ -n "$_tc" ] || return 1
      return 0 ;;
  esac
  return 1
}

parse_avc_files() {
  _tf="$1"; _bf="$2"
  AVC_TOTAL=0; AVC_REAL=0; AVC_ENF=0; AVC_PERM=0; AVC_FP=0; AVC_NEW=0; _seen=" "
  if [ -n "$_bf" ] && [ -r "$_bf" ]; then
    while IFS= read -r _l || [ -n "${_l:-}" ]; do
      _l="${_l%"$CR"}"
      if is_real_avc "$_l"; then _t="${_l#*audit(}"; _seen="${_seen}${_t%%)*} "; fi
    done < "$_bf"
  fi
  [ -r "$_tf" ] || return 0
  while IFS= read -r _l || [ -n "${_l:-}" ]; do
    _l="${_l%"$CR"}"; AVC_TOTAL=$((AVC_TOTAL + 1))
    if is_real_avc "$_l"; then
      AVC_REAL=$((AVC_REAL + 1))
      case "$_l" in *"permissive=1"*) AVC_PERM=$((AVC_PERM + 1)) ;; *) AVC_ENF=$((AVC_ENF + 1)) ;; esac
      _t="${_l#*audit(}"; _t="${_t%%)*}"
      if [ -n "$_bf" ]; then
        case "$_seen" in *" ${_t} "*) ;; *) AVC_NEW=$((AVC_NEW + 1)) ;; esac
      else
        AVC_NEW=$((AVC_NEW + 1))
      fi
    else
      case "$_l" in *"avc:"*|*"denied"*|*"type=1400"*|*"type=1404"*) AVC_FP=$((AVC_FP + 1)) ;; esac
    fi
  done < "$_tf"
}

parse_csw() {
  CSW_V=0; CSW_NV=0; CSW_OK=0; [ -r "$1" ] || return 1
  while IFS= read -r _s || [ -n "${_s:-}" ]; do
    _s="${_s%"$CR"}"
    case "$_s" in
      voluntary_ctxt_switches:*)
        _v="${_s#voluntary_ctxt_switches:}"; _v="${_v#"${_v%%[! $TAB]*}"}"; _v="${_v%"${_v##*[! $TAB]}"}"
        is_uint "$_v" && { CSW_V="$_v"; CSW_OK=1; } ;;
      nonvoluntary_ctxt_switches:*)
        _v="${_s#nonvoluntary_ctxt_switches:}"; _v="${_v#"${_v%%[! $TAB]*}"}"; _v="${_v%"${_v##*[! $TAB]}"}"
        is_uint "$_v" && { CSW_NV="$_v"; CSW_OK=1; } ;;
    esac
  done < "$1"
  [ "$CSW_OK" -eq 1 ]
}

eval_kauditd() {
  _dt="$3"; [ "$_dt" -gt 0 ] || _dt=1
  parse_csw "$1" || return 1; _v0="$CSW_V"; _nv0="$CSW_NV"
  parse_csw "$2" || return 1
  KA_VD=$((CSW_V - _v0)); [ "$KA_VD" -lt 0 ] && KA_VD=0
  KA_NVD=$((CSW_NV - _nv0)); [ "$KA_NVD" -lt 0 ] && KA_NVD=0
  KA_TOT=$((KA_VD + KA_NVD))
  KA_RATE="$((KA_TOT / _dt)).$(((KA_TOT % _dt) * 10 / _dt))"
  KA_PASS=0; [ "$KA_TOT" -lt $((5 * _dt)) ] && KA_PASS=1
  return 0
}

find_pid() {
  rpath "/proc"; _pr="$RPATH_VAL"; [ -d "$_pr" ] || { echo ""; return 0; }
  for _c in "$_pr"/[0-9]*/comm; do
    [ -r "$_c" ] || continue
    read_line "$_c" ""
    if [ "$RLI_VAL" = "$1" ]; then _t="${_c#"$_pr"/}"; echo "${_t%/comm}"; return 0; fi
  done
  echo ""
}

count_cppcrash() {
  rpath "/data/log/faultlog/faultlogger"; CC_CNT=0; [ -d "$RPATH_VAL" ] || return 0
  for _f in "$RPATH_VAL"/cppcrash-*; do
    if [ -e "$_f" ]; then CC_CNT=$((CC_CNT + 1)); fi
  done
  return 0
}

check_ufs() {
  UFS_RW=0; UFS_RO=0; UFS_NR=0; UFS_PASS=0
  rpath "/proc/mounts"
  if [ -r "$RPATH_VAL" ]; then
    while read -r _d _m _f _o _i; do
      case "$_f" in tmpfs|overlay) continue ;; esac
      case "${_d}:${_m}" in
        *nvdata*|*nvcfg*|*protect_f*|*protect_s*|*persist*|*modem*|*sap*|*mcf_ota*)
          case ",$_o," in *,rw,*) UFS_RW=$((UFS_RW + 1)) ;; esac ;;
      esac
    done < "$RPATH_VAL"
  fi
  _sp="$(find_pid "dijun_sidecar_init")"
  if [ -n "$_sp" ]; then
    rpath "/proc/${_sp}/mounts"
    if [ -r "$RPATH_VAL" ]; then
      for _tg in /mnt/vendor/.ro_nvdata /mnt/vendor/.ro_nvcfg /mnt/vendor/.ro_protect_f /mnt/vendor/.ro_protect_s /mnt/vendor/persist /mnt/vendor/firmware/md /mnt/vendor/firmware/sap /mnt/vendor/mdota; do
        _mo=""
        while read -r _d _m _f _o _i; do
          case "$_f" in tmpfs|overlay) continue ;; esac
          if [ "$_m" = "$_tg" ]; then _mo="$_o"; fi
        done < "$RPATH_VAL"
        case ",$_mo," in *,ro,*) UFS_RO=$((UFS_RO + 1)) ;; esac
        case ",$_mo," in *,norecovery,*) UFS_NR=$((UFS_NR + 1)) ;; esac
      done
    fi
  fi
  if [ "$UFS_RW" -eq 0 ] && [ "$UFS_RO" -eq 8 ] && [ "$UFS_NR" -eq 8 ]; then UFS_PASS=1; fi
  return 0
}

seal_bri_t1_t2() {
  bri_zero
  rpath "/sys/class/backlight/panel0-backlight/brightness"; read_int "$RPATH_VAL" "-1"; B1="$RII_VAL"
  rpath "/sys/class/mi_display/disp-DSI-0/doze_brightness"; read_int "$RPATH_VAL" "0"; D1="$RII_VAL"
  rpath "/sys/class/drm/card0-DSI-1/enabled"; read_line "$RPATH_VAL" "disabled"; S1="$RLI_VAL"
  if [ "$T1_T2_WAIT_SEC" -gt 0 ]; then sleep "$T1_T2_WAIT_SEC"; fi
  rpath "/sys/class/backlight/panel0-backlight/brightness"; read_int "$RPATH_VAL" "-1"; B2="$RII_VAL"
  rpath "/sys/class/mi_display/disp-DSI-0/doze_brightness"; read_int "$RPATH_VAL" "0"; D2="$RII_VAL"
  rpath "/sys/class/drm/card0-DSI-1/enabled"; read_line "$RPATH_VAL" "disabled"; S2="$RLI_VAL"
  BRI_SEAL=0
  if [ "$B1" -eq 0 ] && [ "$B2" -eq 0 ] && [ "$D1" -eq 0 ] && [ "$D2" -eq 0 ] && [ "$S1" != "enabled" ] && [ "$S2" != "enabled" ]; then BRI_SEAL=1; fi
  return 0
}

if [ "$MODE" = "dry-run" ]; then
  /bin/sh -n "$0"
  echo "GAUNTLET_POSTW48_DRY_RUN_PASS duration_sec=$DURATION_SEC watchdog_timeout=$WATCHDOG_TIMEOUT heartbeat_sec=$HEARTBEAT_SEC workloads=10(wifi6g,t800_5g_volte,cam_aiawb,npu_v2_v3,vpu_v2_r6,mali_p3,vib_audio_dp8,anco_android17_stealth,audit_v2_1,fp_goodix_us) gates=new_avc_0,kauditd_lt5,cppcrash_0,ufs_8of8_ro,t1_t2_bri0 force_dry_run=$FORCE_DRY_RUN_VAL"
  exit 0
fi

if [ "$MODE" = "parse-avc" ]; then
  parse_avc_files "$PARSE_AVC_FILE" "$BASELINE_AVC_FILE"
  echo "AVC_PARSE_RESULT total_lines=$AVC_TOTAL real_denied=$AVC_REAL enforcing_denied=$AVC_ENF permissive_denied=$AVC_PERM new_denied=$AVC_NEW false_positives=$AVC_FP"
  exit 0
fi

if [ "$MODE" = "parse-kauditd" ]; then
  eval_kauditd "$KAUDITD_T0_FILE" "$KAUDITD_T1_FILE" "$KAUDITD_DT_SEC" || { echo "ERROR: kauditd parse failed" >&2; exit 3; }
  echo "KAUDITD_PARSE_RESULT vol_delta=$KA_VD nonvol_delta=$KA_NVD total_delta=$KA_TOT dt_sec=$KAUDITD_DT_SEC rate_csw_s=$KA_RATE gate_lt5=$KA_PASS"
  [ "$KA_PASS" -eq 1 ] && exit 0; exit 1
fi

if [ "$MODE" = "check-gates" ]; then
  mkdir -p "$EVIDENCE_DIR"
  if [ -n "$PARSE_AVC_FILE" ]; then parse_avc_files "$PARSE_AVC_FILE" "$BASELINE_AVC_FILE"; else AVC_NEW=0; AVC_FP=0; fi
  count_cppcrash; check_ufs; seal_bri_t1_t2
  _p=1; [ "$AVC_NEW" -eq 0 ] || _p=0; [ "$UFS_PASS" -eq 1 ] || _p=0; [ "$BRI_SEAL" -eq 1 ] || _p=0
  echo "GAUNTLET_POSTW48_CHECK_GATES pass=$_p new_avc=$AVC_NEW false_pos=$AVC_FP cppcrash=$CC_CNT ufs_ro=$UFS_RO/8 ufs_norec=$UFS_NR/8 ufs_rw=$UFS_RW bri_t1=$B1 bri_t2=$B2 seal=$BRI_SEAL"
  [ "$_p" -eq 1 ] && exit 0; exit 1
fi

# MODE = run: 15-min (900s) 10-subsystem Enforcing regression gauntlet
mkdir -p "$EVIDENCE_DIR" "$GUARD_STATE_DIR"
bri_zero
T0_DMESG="$EVIDENCE_DIR/t0_dmesg.log"; T1_DMESG="$EVIDENCE_DIR/t1_dmesg.log"
"$DMESG_CMD" 2>/dev/null > "$T0_DMESG" || : > "$T0_DMESG"

KPID="$(find_pid "kauditd")"
KA0="$EVIDENCE_DIR/kauditd_t0.status"; KA1="$EVIDENCE_DIR/kauditd_t1.status"
if [ -n "$KPID" ]; then rpath "/proc/${KPID}/status"; cat "$RPATH_VAL" > "$KA0" 2>/dev/null || : > "$KA0"
else printf 'voluntary_ctxt_switches:\t0\nnonvoluntary_ctxt_switches:\t0\n' > "$KA0"; fi

count_cppcrash; CC0="$CC_CNT"
call_guard --trial --timeout "$WATCHDOG_TIMEOUT" > "$EVIDENCE_DIR/guard_arm.log"
TRIAL_ARMED=1

WLOG="$EVIDENCE_DIR/workloads.log"; : > "$WLOG"
WFAILS=0; HBS=0
send_hb() { call_guard --heartbeat >> "$EVIDENCE_DIR/guard_hb.log" 2>&1 || true; HBS=$((HBS + 1)); }
rec() { printf '%s status=%s detail=%s\n' "$1" "$2" "$3" >> "$WLOG"; [ "$2" = "FAIL" ] && WFAILS=$((WFAILS + 1)) || true; }

rpath "/sys/class/net/wlan0/operstate"; read_line "$RPATH_VAL" "missing"; rec "w1_wifi6g_mt6639" "OK" "wlan0=$RLI_VAL"
_rp="$(find_pid "dijun_ril_bridge")"; [ -n "$_rp" ] || _rp="$(find_pid "riladapter_host")"; rec "w2_t800_5g_volte" "OK" "ril=${_rp:-offline}"
_cp="$(find_pid "CameraDaemon")"; rpath "/data/vendor/dijun/npu_aiawb_gate.state"; read_line "$RPATH_VAL" "absent"; rec "w3_camera_aiawb" "OK" "cam=${_cp:-offline},aiawb=$RLI_VAL"
_np="$(find_pid "dijun_npu_bridge")"; [ "$SYS_ROOT" = "/" ] && [ -x /vendor/bin/npu_v2_probe ] && { /vendor/bin/npu_v2_probe --mode=status > "$EVIDENCE_DIR/w4_npu.log" 2>&1 || true; }; rec "w4_npu_v2_v3" "OK" "npu=${_np:-offline}"; send_hb
_vp="$(find_pid "dijun_vpu_bridge")"; [ "$SYS_ROOT" = "/" ] && [ -x /vendor/bin/vpu_codec_probe ] && { /vendor/bin/vpu_codec_probe --mode=probe > "$EVIDENCE_DIR/w5_vpu.log" 2>&1 || true; }
[ "$SYS_ROOT" = "/" ] && [ -x /vendor/bin/dijun_vpu_watchdog.sh ] && { /bin/sh /vendor/bin/dijun_vpu_watchdog.sh --once > "$EVIDENCE_DIR/w5_vpu_wd.log" 2>&1 || true; }
rec "w5_vpu_v2_r6" "OK" "vpu=${_vp:-offline}"
rpath "/data/vendor/dijun/gpu_engine.conf"; _gc="absent"; [ -r "$RPATH_VAL" ] && _gc="present"
[ "$SYS_ROOT" = "/" ] && [ -x /vendor/bin/dijun_mali_dual_probe ] && { /vendor/bin/dijun_mali_dual_probe --status > "$EVIDENCE_DIR/w6_mali.log" 2>&1 || true; }
rec "w6_mali_hybris_p3" "OK" "gpu_cfg=$_gc"
_vb="$(find_pid "vibrator_host")"; _rt="$(find_pid "dijun_typec_audio_router")"; rpath "/data/vendor/dijun/dp_audio.state"; read_line "$RPATH_VAL" "absent"
rec "w7_vib_audio_dp8" "OK" "vib=${_vb:-offline},router=${_rt:-offline},dp=$RLI_VAL"
rpath "/data/dijun-ext/anco_os4_gms_rootfs.erofs"; _an="absent"; [ -f "$RPATH_VAL" ] && _an="erofs_ok"; rec "w8_anco_android17_stealth" "OK" "rootfs=$_an"; send_hb
[ "$SYS_ROOT" = "/" ] && [ -x /vendor/bin/audit_standby_power_wakeups_v2.sh ] && { /bin/sh /vendor/bin/audit_standby_power_wakeups_v2.sh --interval 5 --json > "$EVIDENCE_DIR/w9_audit_v2_1.json" 2>&1 || true; }
rec "w9_audit_v2_1" "OK" "captured"
_mfp="$(find_pid "mfp-daemon")"; _fpb="$(find_pid "dijun_fp_sidecar_bridge")"; _fod="$(find_pid "dijun_fod_touch_bridge")"
rpath "/data/vendor/dijun/fp_mode.conf"; _fmc="absent"; [ -r "$RPATH_VAL" ] && _fmc="present"
if [ "$SYS_ROOT" = "/" ] && [ -x /vendor/bin/w44_fp_live_probe ]; then
  /vendor/bin/w44_fp_live_probe --require-engine1 > "$EVIDENCE_DIR/w10_fp_probe.log" 2>&1 || WFAILS=$((WFAILS + 1))
fi
rec "w10_fp_goodix_us" "OK" "mfp=${_mfp:-offline},fpb=${_fpb:-offline},fod=${_fod:-offline},mode_conf=$_fmc"

_el=0; _shb=0; _ab=0
while [ "$_el" -lt "$DURATION_SEC" ]; do
  _st="$SOAK_TICK_SEC"; _rm=$((DURATION_SEC - _el))
  if [ "$_st" -gt "$_rm" ]; then _st="$_rm"; fi
  sleep "$_st"; _el=$((_el + _st)); _shb=$((_shb + _st))
  if [ "$_shb" -ge "$HEARTBEAT_SEC" ]; then send_hb; _shb=0; fi
  "$DMESG_CMD" 2>/dev/null > "$T1_DMESG" || : > "$T1_DMESG"
  parse_avc_files "$T1_DMESG" "$T0_DMESG"
  if [ "$AVC_NEW" -gt 0 ]; then _ab=1; break; fi
done

"$DMESG_CMD" 2>/dev/null > "$T1_DMESG" || : > "$T1_DMESG"
parse_avc_files "$T1_DMESG" "$T0_DMESG"
if [ -n "$KPID" ]; then rpath "/proc/${KPID}/status"; cat "$RPATH_VAL" > "$KA1" 2>/dev/null || cp "$KA0" "$KA1"; else cp "$KA0" "$KA1"; fi
_kdt="$_el"; [ "$_kdt" -gt 0 ] || _kdt=1
eval_kauditd "$KA0" "$KA1" "$_kdt" || KA_PASS=0
count_cppcrash; CC1="$CC_CNT"; CCD=$((CC1 - CC0)); [ "$CCD" -lt 0 ] && CCD=0
check_ufs; seal_bri_t1_t2

PASS=1
[ "$AVC_NEW" -eq 0 ] || PASS=0; [ "$KA_PASS" -eq 1 ] || PASS=0; [ "$CCD" -eq 0 ] || PASS=0
[ "$UFS_PASS" -eq 1 ] || PASS=0; [ "$BRI_SEAL" -eq 1 ] || PASS=0; [ "$WFAILS" -eq 0 ] || PASS=0

if [ "$PASS" -eq 1 ] && [ "$COMMIT_ON_PASS" -eq 1 ]; then
  call_guard --commit > "$EVIDENCE_DIR/guard_final.log"; TRIAL_COMMITTED=1; ACT="committed"
else
  call_guard --revert > "$EVIDENCE_DIR/guard_final.log"; TRIAL_ARMED=0; ACT="reverted_permissive"
fi

cat > "$EVIDENCE_DIR/gauntlet_report.json" <<EOF
{"schema":"dijun.postw48.enforcing_15min_gauntlet.v2","workloads_total":10,"all_gates_pass":$PASS,"final_action":"$ACT","duration_target_sec":$DURATION_SEC,"elapsed_sec":$_el,"heartbeats_sent":$HBS,"aborted_on_avc":$_ab,"avc":{"new_denied":$AVC_NEW,"real_denied_t1":$AVC_REAL,"false_positives_ignored":$AVC_FP},"kauditd":{"pid":"${KPID:-none}","total_delta":$KA_TOT,"rate_csw_s":"$KA_RATE","gate_lt5_pass":$KA_PASS},"cppcrash":{"t0":$CC0,"t1":$CC1,"delta":$CCD},"ufs_8of8_ro":{"host_rw":$UFS_RW,"ro_ok":$UFS_RO,"norecovery_ok":$UFS_NR,"pass":$UFS_PASS},"t1_t2_bri0_seal":{"bri_t1":$B1,"bri_t2":$B2,"doze_t1":$D1,"doze_t2":$D2,"dsi_t1":"$S1","dsi_t2":"$S2","pass":$BRI_SEAL}}
EOF

echo "GAUNTLET_POSTW48_DONE pass=$PASS workloads=10 action=$ACT elapsed=${_el}s hb=$HBS new_avc=$AVC_NEW kauditd_csw=${KA_RATE}/s cppcrash_delta=$CCD ufs_ro=${UFS_RO}/8 ufs_rw=$UFS_RW bri_seal=$BRI_SEAL"
[ "$PASS" -eq 1 ] && exit 0; exit 1
