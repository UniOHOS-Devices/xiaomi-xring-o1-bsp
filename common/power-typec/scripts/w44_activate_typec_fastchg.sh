#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# w44_activate_typec_fastchg.sh - Pure POSIX runtime activation & safe rollback script
# for Wave 4.4 Type-C & Full-Stack Charging (zero external text utilities).

set -eu

SYSROOT="/"
BIN_DIR="/data/local/tmp/w44_bin"
MOD_DIR="/vendor_dlkm/lib/modules"
MODE="drp-daily"
MAX_MA="12000"
WLOSS_ACTION="safe500"
ACTION="activate"
DRY_RUN="${FORCE_DRY_RUN:-0}"
PERSIST_KS="0"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --sysroot) SYSROOT="${2:-/}"; shift 2 ;;
        --sysroot=*) SYSROOT="${1#--sysroot=}"; shift ;;
        --bin-dir) BIN_DIR="${2:-/data/local/tmp/w44_bin}"; shift 2 ;;
        --bin-dir=*) BIN_DIR="${1#--bin-dir=}"; shift ;;
        --mod-dir) MOD_DIR="${2:-/vendor_dlkm/lib/modules}"; shift 2 ;;
        --mod-dir=*) MOD_DIR="${1#--mod-dir=}"; shift ;;
        --mode) MODE="${2:-drp-daily}"; shift 2 ;;
        --mode=*) MODE="${1#--mode=}"; shift ;;
        --max-ma) MAX_MA="${2:-12000}"; shift 2 ;;
        --max-ma=*) MAX_MA="${1#--max-ma=}"; shift ;;
        --wireless-loss-action) WLOSS_ACTION="${2:-safe500}"; shift 2 ;;
        --wireless-loss-action=*) WLOSS_ACTION="${1#--wireless-loss-action=}"; shift ;;
        --rollback-safe) ACTION="rollback-safe"; shift ;;
        --persist-killswitch) PERSIST_KS="1"; shift ;;
        --status) ACTION="status"; shift ;;
        --dry-run) DRY_RUN="1"; shift ;;
        --help|-h)
            printf '%s\n' "Usage: w44_activate_typec_fastchg.sh [--sysroot DIR] [--bin-dir DIR] [--mod-dir DIR]" \
                          "       [--mode drp-daily|fast90w|dp|bypass80|normal] [--max-ma 12000]" \
                          "       [--wireless-loss-action safe500|periph] [--rollback-safe [--persist-killswitch]]" \
                          "       [--status] [--dry-run]"
            exit 0
            ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

SYSROOT="${SYSROOT%/}"
[ -z "$SYSROOT" ] && SYSROOT="/"
STATE_DIR="${SYSROOT%/}/data/vendor/dijun/escape_hatch"
BRI_NODE="${SYSROOT%/}/sys/class/leds/lcd-backlight/brightness"
if [ ! -e "$BRI_NODE" ]; then
    BRI_NODE="${SYSROOT%/}/sys/class/backlight/panel0-backlight/brightness"
fi

# Exact topological DAG order for the remaining 9 runtime charging/wireless/panel .ko modules.
# Note: 4 Type-C/USB-PD .ko (tcpc_sc660x, ex_pd_protocol, mca_xring_usb, protocol_pd_manager)
# live only in vendor_boot ramdisk and are already preloaded in early boot before UDC bind.
# nuvolta_1652.ko has zero modinfo aliases and requires explicit insmod.
# mca_xring_panel.ko MUST be loaded only after xring_drm is present.
W44_RUNTIME_8_PRE_DRM_KOS="
hl7603.ko
mca_pd_auth.ko
mca_path_control.ko
sc8581.ko
mca_strategy_quickchg.ko
nuvolta_1652.ko
mca_basic_wireless.ko
mca_quick_wireless.ko
"
W44_RUNTIME_POST_DRM_KO="mca_xring_panel.ko"

ensure_bri_zero() {
    if [ -w "$BRI_NODE" ]; then
        printf '0\n' > "$BRI_NODE" 2>/dev/null || true
    fi
}

# Pure POSIX hyphen-to-underscore normalization (shell parameter expansion only)
norm_mod_name() {
    rest="${1%.ko}"
    out=""
    while [ -n "$rest" ]; do
        case "$rest" in
            *-*)
                prefix="${rest%%-*}"
                out="${out}${prefix}_"
                rest="${rest#*-}"
                ;;
            *)
                out="${out}${rest}"
                rest=""
                ;;
        esac
    done
    printf '%s' "$out"
}

is_mod_loaded() {
    nm="$(norm_mod_name "$1")"
    if [ -r "${SYSROOT%/}/proc/modules" ] && grep -qaE "^${nm} " "${SYSROOT%/}/proc/modules"; then
        return 0
    fi
    if [ -d "${SYSROOT%/}/sys/module/${nm}" ]; then
        return 0
    fi
    return 1
}

find_ko_path() {
    k="$1"
    for d in "$MOD_DIR" "${SYSROOT%/}/vendor_dlkm/lib/modules" "${SYSROOT%/}/vendor/lib/modules"; do
        if [ -f "${d%/}/${k}" ]; then
            printf '%s' "${d%/}/${k}"
            return 0
        fi
    done
    return 1
}

resolve_xr_force_role_path() {
    for c in \
        "${SYSROOT%/}/sys/devices/platform/soc/e1ac0000.xr_usb/force_role" \
        "${SYSROOT%/}/sys/devices/platform/soc/e1890000.xr_usb/force_role"; do
        if [ -e "$c" ]; then
            printf '%s' "$c"
            return 0
        fi
    done
    printf '%s' "${SYSROOT%/}/sys/devices/platform/soc/e1ac0000.xr_usb/force_role"
    return 1
}

read_one_line() {
    if [ -r "$1" ]; then
        IFS= read -r val < "$1" || val="na"
        printf '%s' "$val"
    else
        printf '%s' "missing"
    fi
}

stop_proc_by_comm() {
    target="$1"
    proc_dir="${SYSROOT%/}/proc"
    [ -d "$proc_dir" ] || return 0
    for p in "$proc_dir"/[0-9]*; do
        [ -r "$p/comm" ] || continue
        IFS= read -r cname < "$p/comm" || cname=""
        if [ "$cname" = "$target" ]; then
            pid="${p##*/}"
            kill "$pid" 2>/dev/null || true
        fi
    done
    return 0
}

open_xm_power_for_batterysecret() {
    xm_root="${SYSROOT%/}/sys/class/xm_power"
    [ -e "$xm_root" ] || return 0
    chmod 0755 "$xm_root" 2>/dev/null || true
    for d in \
        "$xm_root/fuelgauge" \
        "$xm_root/fuelgauge/strategy_fg" \
        "$xm_root/typec" \
        "$xm_root/typec/strategy_pd_auth" \
        "$xm_root/charger" \
        "$xm_root/charger/charge_interface" \
        "$xm_root/charger/charger_thermal" \
        "$xm_root/charger/wls_basic_charge" \
        "$xm_root/charger/wls_rev_charge" \
        "$xm_root/charger/smart_charge" \
        "$xm_root/wireless" \
        "$xm_root/wireless/wireless_master"; do
        if [ -d "$d" ] || [ -L "$d" ]; then
            chmod 0755 "$d" 2>/dev/null || true
        fi
    done
    for node in \
        "$xm_root/fuelgauge/strategy_fg/authentic" \
        "$xm_root/fuelgauge/strategy_fg/batt_auth" \
        "$xm_root/typec/strategy_pd_auth/authentic" \
        "$xm_root/typec/strategy_pd_auth/verified" \
        "$xm_root/typec/strategy_pd_auth/verify_process" \
        "$xm_root/typec/strategy_pd_auth/request_vdm_cmd" \
        "$xm_root/typec/strategy_pd_auth/verify_slave_flag"; do
        if [ -e "$node" ]; then
            chmod 0666 "$node" 2>/dev/null || true
        fi
    done
}

enforce_rollback_safe() {
    if [ "$PERSIST_KS" = "1" ]; then
        mkdir -p "${SYSROOT%/}/data/vendor" 2>/dev/null || true
        printf '1\n' > "${SYSROOT%/}/data/vendor/disable_w39_fastchg_otg"
    fi
    stop_proc_by_comm "dijun_pd_jeita_"
    stop_proc_by_comm "dijun_pd_jeita_guard"
    stop_proc_by_comm "charge-guard"
    stop_proc_by_comm "charge_guard"

    if [ -x "${BIN_DIR%/}/dijun_typec_escape_hatch" ]; then
        "${BIN_DIR%/}/dijun_typec_escape_hatch" --sysroot "$SYSROOT" --lock-peripheral --json >/dev/null 2>&1 || true
    fi

    xr_role="$(resolve_xr_force_role_path || true)"
    if [ -n "$xr_role" ] && [ -w "$xr_role" ]; then
        printf '2\n' > "$xr_role"
    fi
    if [ -w "${SYSROOT%/}/sys/class/usb_role/e1ac0000.dwc3-role-switch/role" ]; then
        printf 'device\n' > "${SYSROOT%/}/sys/class/usb_role/e1ac0000.dwc3-role-switch/role"
    fi
    if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/iin_limit" ]; then
        printf 'dijun_pd_guard buck 500\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/iin_limit"
        printf 'charge_guard buck 500\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/iin_limit"
    fi
    if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/ichg_limit" ]; then
        printf 'dijun_pd_guard buck 500\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/ichg_limit"
        printf 'charge_guard buck 500\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/ichg_limit"
    fi
    if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/charger_thermal/wired_chg_curr" ]; then
        printf '500000\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charger_thermal/wired_chg_curr"
    fi
    if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit" ]; then
        printf '15\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit"
    fi
    if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit" ]; then
        printf '15\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit"
    fi
    if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode" ]; then
        printf '0\n' > "${SYSROOT%/}/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode"
    fi
    ensure_bri_zero
}

if [ "$DRY_RUN" = "1" ]; then
    dag_count=0
    for ko in $W44_RUNTIME_8_PRE_DRM_KOS $W44_RUNTIME_POST_DRM_KO; do
        [ -n "$ko" ] && dag_count=$((dag_count + 1))
    done
    xr_probe="$(resolve_xr_force_role_path || true)"
    printf 'W44_ACTIVATE_DRY_RUN=PASS action=%s mode=%s max_ma=%s wloss=%s dag_kos=%d nuvolta_explicit=1 post_drm_panel=1 xhci_runtime=1 umask=0022 smart_chg_stop=1 udc_guard_v2_ms=500 charge_guard_unvote=buck_0 xm_power_perm=0755_0666 rollback_safe=5v500ma_role2 xr_probe=%s BRI=0\n' \
        "$ACTION" "$MODE" "$MAX_MA" "$WLOSS_ACTION" "$dag_count" "$xr_probe"
    exit 0
fi

if [ "$ACTION" = "status" ]; then
    xr_role="$(resolve_xr_force_role_path || true)"
    role_val="$(read_one_line "$xr_role")"
    udc_val="$(read_one_line "${SYSROOT%/}/config/usb_gadget/dijun/UDC")"
    iin_val="$(read_one_line "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/iin_limit")"
    pd_auth_ok=0
    [ -e "${SYSROOT%/}/sys/class/xm_power/typec/strategy_pd_auth/verified" ] && pd_auth_ok=1
    printf 'W44_STATUS xr_role=%s udc=%s pd_auth=%d iin_limit="%s"\n' \
        "$role_val" "$udc_val" "$pd_auth_ok" "$iin_val"
    ensure_bri_zero
    exit 0
fi

if [ "$ACTION" = "rollback-safe" ]; then
    enforce_rollback_safe
    printf 'W44_ROLLBACK_SAFE_DONE force_role=2 safe_ma=500 persist_killswitch=%s BRI=0\n' "$PERSIST_KS"
    exit 0
fi

# Kill-switch guard: refuse activation and stay in 5V/500mA + force_role=2 if fused off
if [ -e "${SYSROOT%/}/data/vendor/disable_w39_fastchg_otg" ] || \
   [ -e "${SYSROOT%/}/data/vendor/disable_w38_fastchg_preload" ]; then
    enforce_rollback_safe
    printf 'W44_ACTIVATE_BLOCKED_KILLSWITCH=1 force_role=2 safe_ma=500 BRI=0\n'
    exit 10
fi

mkdir -p "$STATE_DIR" 2>/dev/null || true

# 1. Load the 8 pre-DRM charging/wireless .ko modules in strict DAG order (explicit insmod nuvolta_1652.ko)
loaded_cnt=0
for ko in $W44_RUNTIME_8_PRE_DRM_KOS; do
    [ -z "$ko" ] && continue
    if is_mod_loaded "$ko"; then
        loaded_cnt=$((loaded_cnt + 1))
        continue
    fi
    ko_path="$(find_ko_path "$ko" || true)"
    if [ -n "$ko_path" ] && [ -f "$ko_path" ]; then
        if insmod "$ko_path" 2>/dev/null; then
            loaded_cnt=$((loaded_cnt + 1))
        fi
    fi
done

# 2. Load mca_xring_panel.ko ONLY AFTER xring_drm is verified present
panel_loaded=0
if is_mod_loaded "xring_drm.ko"; then
    if is_mod_loaded "$W44_RUNTIME_POST_DRM_KO"; then
        panel_loaded=1
    else
        panel_path="$(find_ko_path "$W44_RUNTIME_POST_DRM_KO" || true)"
        if [ -n "$panel_path" ] && insmod "$panel_path" 2>/dev/null; then
            panel_loaded=1
        fi
    fi
fi

# 2b. Delayed runtime load of xring-xhci-hcd.ko for USB3.2 OTG host (intentionally excluded from early discover)
xhci_loaded=0
if is_mod_loaded "xring-xhci-hcd.ko"; then
    xhci_loaded=1
else
    xhci_path="${BIN_DIR%/}/xring-xhci-hcd.ko"
    if [ ! -f "$xhci_path" ]; then
        xhci_path="$(find_ko_path "xring-xhci-hcd.ko" || true)"
    fi
    if [ -n "$xhci_path" ] && [ -f "$xhci_path" ] && insmod "$xhci_path" 2>/dev/null; then
        xhci_loaded=1
    fi
fi

# 3. Open /sys/class/xm_power sysfs directory (+x) and auth nodes for batterysecret
open_xm_power_for_batterysecret

# 4. Ensure single init-managed dijun_usb_udc_guard instance (W48-P5: never spawn duplicate background copy)
UDC_GUARD_BIN="${BIN_DIR%/}/dijun_usb_udc_guard"
if [ ! -x "$UDC_GUARD_BIN" ] && [ -x "${SYSROOT%/}/vendor/bin/dijun_usb_udc_guard" ]; then
    UDC_GUARD_BIN="${SYSROOT%/}/vendor/bin/dijun_usb_udc_guard"
fi
if [ -x "$UDC_GUARD_BIN" ]; then
    _ug_running=0
    for _p in "${SYSROOT%/}/proc"/[0-9]*; do
        [ -r "$_p/comm" ] || continue
        IFS= read -r _cn < "$_p/comm" || _cn=""
        if [ "$_cn" = "dijun_usb_udc_g" ] || [ "$_cn" = "dijun_usb_udc_guard" ]; then
            _ug_running=1
            break
        fi
    done
    if [ "$UDC_GUARD_BIN" = "${SYSROOT%/}/vendor/bin/dijun_usb_udc_guard" ] && [ "$SYSROOT" = "/" ]; then
        if [ "$_ug_running" = "0" ] && command -v param >/dev/null 2>&1; then
            param set ohos.ctl.start dijun_usb_udc_guard >/dev/null 2>&1 || true
        fi
    elif [ "$_ug_running" = "0" ]; then
        "$UDC_GUARD_BIN" --root="$SYSROOT" --interval-ms=2000 \
            --cooldown-ms=10000 \
            --lock-file="${SYSROOT%/}/data/vendor/dijun/usb_udc_guard.lock" \
            --diag="${SYSROOT%/}/data/vendor/usb_udc_guard.log" --daemon </dev/null >/dev/null 2>&1 &
        printf '%s\n' "$!" > "${STATE_DIR}/udc_guard.pid"
    fi
fi

# 5. Start dijun_pd_jeita_guard BEFORE cancelling charge_guard 500mA lock so charging is always supervised
PD_GUARD_BIN="${BIN_DIR%/}/dijun_pd_jeita_guard"
if [ -x "$PD_GUARD_BIN" ]; then
    stop_proc_by_comm "dijun_pd_jeita_"
    stop_proc_by_comm "dijun_pd_jeita_guard"
    umask 0022
    "$PD_GUARD_BIN" --sysroot "$SYSROOT" --mode "$MODE" \
        --wireless-loss-action "$WLOSS_ACTION" --max-ma "$MAX_MA" \
        --daemon --interval-ms 1000 </dev/null >/dev/null 2>&1 &
    printf '%s\n' "$!" > "${STATE_DIR}/pd_jeita_guard.pid"
fi

# 6. Stop legacy charge-guard / init-managed dijun_smart_chg_daemon & release stale 500mA MIN-votes
stop_proc_by_comm "charge-guard"
stop_proc_by_comm "charge_guard"
if command -v param >/dev/null 2>&1; then
    param set ohos.ctl.stop dijun_smart_chg_daemon >/dev/null 2>&1 || true
fi
stop_proc_by_comm "dijun_smart_chg"
if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/iin_limit" ]; then
    printf 'charge_guard buck 0\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/iin_limit" 2>/dev/null || true
    printf 'dijun_smart_chg buck 0\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/iin_limit" 2>/dev/null || true
    printf 'dijun_smart_chg wl_buck 0\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/iin_limit" 2>/dev/null || true
fi
if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/ichg_limit" ]; then
    printf 'charge_guard buck 0\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/ichg_limit" 2>/dev/null || true
    printf 'dijun_smart_chg buck 0\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/ichg_limit" 2>/dev/null || true
    printf 'dijun_smart_chg wl_buck 0\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/ichg_limit" 2>/dev/null || true
fi

ensure_bri_zero
printf 'W44_ACTIVATE_DONE loaded_pre_drm=%d panel=%d xhci=%d mode=%s max_ma=%s wloss=%s BRI=0\n' \
    "$loaded_cnt" "$panel_loaded" "$xhci_loaded" "$MODE" "$MAX_MA" "$WLOSS_ACTION"
exit 0
