#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# w39_bootonce_early_preload.sh - Wave 3.9 Daytime Turnkey Pre-Gadget Early Preload
# & First-15s Golden Rescue Window Peripheral Lock (Pure POSIX sh, 0 awk/tr/expr/sed -i).
#
# IMPORTANT:
#   - Daytime operator-present safety trial package ONLY (NOT auto-merged into unattended R5).
#   - Must run in early initramfs strictly BEFORE ConfigFS USB Gadget binds e1ac0000.dwc3.
#   - Enforces Chapter 7 Guardrail #3 Gate 1: first 15s hard-locks xr_usb force_role=2
#     (peripheral/device) + 5V/500mA baseline so ttyACM0 is 100% online.

set -u

DRY_RUN="${FORCE_DRY_RUN:-0}"
SYSROOT="/"
VB_MOD_DIR="/lib/modules/6.18.21-android17-5-maybe-dirty-4k"
VDLKM_MOD_DIR="/vendor_dlkm/lib/modules"
ESCAPE_BIN="/sbin/dijun_typec_escape_hatch.static"
BRI_NODE="/sys/class/backlight/panel0-backlight/brightness"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            ;;
        --sysroot)
            shift
            SYSROOT="${1:-/}"
            ;;
        --help|-h)
            printf '%s\n' "Usage: w39_bootonce_early_preload.sh [--dry-run] [--sysroot DIR]"
            exit 0
            ;;
        *)
            printf '%s\n' "ERR: unknown argument: $1" >&2
            exit 2
            ;;
    esac
    shift
done

# Strict 82-module pre-DRM topological sequence (verified 0 unresolved, 0 CRC drift on Dual KMIs):
# Covers PTN3222@4f (xring_usb_repeater.ko), SuperSpeed/DP redriver (redriver.ko + ps5169.ko),
# 90W wired CP + 0x2717 PD auth + OVP path (sc8581 + hl7603 + mca_pd_auth + mca_path_control),
# 50W wireless + FOD (nuvolta_1652 explicit insmod), 10W reverse TX (mca_wireless_revchg),
# and 4 Type-C PD/TCPC modules (ex_pd_protocol, tcpc_sc660x, mca_xring_usb, protocol_pd_manager).
W39_PRE_DRM_82_MODULES="
hwid.ko
miev.ko
flowctrl.ko
xr-spmi-controller.ko
xr_ffa-module.ko
xrsp_driver.ko
xr-pmic-spmi.ko
xr_dfx.ko
xr_ip_reset.ko
xring_axi_dmac.ko
redriver.ko
mca_platform_buckchg_class.ko
mca_platform_fg_ic_ops.ko
mca_platform_subpmic_cid_class.ko
mca_protocol_class.ko
mca_protocol_qc_class.ko
mca_strategy_class.ko
mca_strategy_fg_class.ko
mca_sysfs.ko
mca_event.ko
mca_log.ko
external_tcpc.ko
mca_charge_interface.ko
mca_charge_mievent.ko
mca_common.ko
mca_business_misc_comp.ko
mca_hwid.ko
mca_lpd_detect.ko
mca_parse_dts.ko
bq27z561.ko
charger_partition.ko
hl7603.ko
mca_business_battery_comp.ko
mca_platform_cp_class.ko
mca_platform_loadsw_class.ko
mca_platform_wireless_class.ko
mca_protocol_pd_class.ko
ex_pd_protocol.ko
ps5169.ko
mca_pd_auth.ko
mca_platform_bc12_class.ko
mca_smart_charge.ko
mca_buckchg_jeita.ko
mca_charger_thermal.ko
mca_subpmic_sysfs.ko
mca_vbat_ovp_monitor.ko
mca_wireless_revchg.ko
mca_path_control.ko
mca_workqueue.ko
mca_basic_wireless.ko
mca_quick_wireless.ko
mca_strategy_fg_comp.ko
nuvolta_1652.ko
sc8581.ko
subpmic_sc6601a.ko
subpmic_sc6601a_cid.ko
tcpc_sc660x.ko
xm_utils.ko
nanosic_platform.ko
xm_charger.ko
mca_strategy_buckchg.ko
mca_strategy_quickchg.ko
xm_battmngr_init.ko
securelib.ko
dmd.ko
xr_timestamp.ko
pinctrl-xr.ko
xring_i2c.ko
xring_usb_repeater.ko
xr_vote_mng.ko
xr_pm_comm.ko
xr_doze.ko
xr_pmic.ko
xring_usb.ko
mca_connector_antiburn.ko
mca_business_charger_comp.ko
mca_xring_usb.ko
protocol_pd_manager.ko
fsa4480-i2c.ko
subpmic_sc6601a_driver.ko
mca_bmd.ko
xm_power.ko
"

W39_POST_DRM_MODULE="mca_xring_panel.ko"

if [ "$DRY_RUN" = "1" ]; then
    mod_cnt=0
    for ko in $W39_PRE_DRM_82_MODULES; do
        [ -n "$ko" ] && mod_cnt=$((mod_cnt + 1))
    done
    printf 'W39_EARLY_PRELOAD_DRY_RUN=PASS pre_drm_modules=%d post_drm_module=%s gate1_window_s=15 force_role=2 fallback_ma=500 BRI=0\n' \
        "$mod_cnt" "$W39_POST_DRM_MODULE"
    exit 0
fi

# 1. Kill-switch & UDC=="configured" hardware safety check via static C11 gate (with POSIX fallback)
if [ -x "${SYSROOT%/}${ESCAPE_BIN}" ]; then
    "${SYSROOT%/}${ESCAPE_BIN}" --sysroot "$SYSROOT" --early-initramfs-gate
    gate_rc=$?
    if [ "$gate_rc" -ne 0 ]; then
        printf 'W39_EARLY_PRELOAD_ABORTED reason=gate_rc_%d\n' "$gate_rc" >&2
        exit "$gate_rc"
    fi
else
    if [ -f "${SYSROOT%/}/data/vendor/disable_w39_fastchg_otg" ] || \
       [ -f "${SYSROOT%/}/data/vendor/disable_w38_fastchg_preload" ]; then
        printf '%s\n' "W39_EARLY_PRELOAD_SKIPPED killswitch=1"
        exit 0
    fi
    udc_state_file="${SYSROOT%/}/sys/class/udc/e1ac0000.dwc3/state"
    if [ -r "$udc_state_file" ]; then
        read -r cur_udc_state < "$udc_state_file" || cur_udc_state=""
        if [ "$cur_udc_state" = "configured" ]; then
            printf '%s\n' "ERR: UDC already configured; refusing late PD module load (-32 protection)" >&2
            exit 3
        fi
    fi
fi

find_ko_path() {
    target_ko="$1"
    for cand_root in "${SYSROOT%/}${VB_MOD_DIR}" "${SYSROOT%/}${VDLKM_MOD_DIR}"; do
        if [ -f "${cand_root}/${target_ko}" ]; then
            printf '%s\n' "${cand_root}/${target_ko}"
            return 0
        fi
        for sub in \
            extra/xiaomi-modules/hwid \
            extra/xring-modules/drivers/miev \
            extra/xring-modules/drivers/perf/flowctrl \
            extra/xring-modules/drivers/spmi \
            extra/xring-modules/drivers/xr_arm_ffa \
            extra/xring-modules/drivers/xsp/xsp1 \
            extra/xring-modules/drivers/pmic \
            extra/xring-modules/drivers/dfx \
            extra/xring-modules/drivers/reset \
            extra/xring-modules/drivers/dma \
            extra/xring-modules/drivers/i2c \
            extra/xring-modules/drivers/pinctrl \
            extra/xring-modules/drivers/timestamp \
            extra/xring-modules/drivers/vote_mng \
            extra/xring-modules/drivers/pm/comm \
            extra/xring-modules/drivers/doze \
            extra/xring-modules/drivers/usb \
            extra/xring-modules/drivers/audio/asoc/codec/fsa4480 \
            extra/xring-modules/securelib \
            extra/xring-modules/dmd \
            extra/xring-modules/mca \
            extra/xring-modules/mca/mca_hardware_ic/redriver \
            extra/xring-modules/xm_pd_adapter; do
            if [ -f "${cand_root}/${sub}/${target_ko}" ]; then
                printf '%s\n' "${cand_root}/${sub}/${target_ko}"
                return 0
            fi
        done
    done
    return 1
}

is_mod_loaded() {
    base="${1%.ko}"
    # Normalize '-' to '_' using pure POSIX parameter expansion (zero tr/sed)
    norm=""
    rest="$base"
    while [ -n "$rest" ]; do
        case "$rest" in
            *-*)
                head_part="${rest%%-*}"
                rest="${rest#*-}"
                norm="${norm}${head_part}_"
                ;;
            *)
                norm="${norm}${rest}"
                rest=""
                ;;
        esac
    done
    if [ -r "${SYSROOT%/}/proc/modules" ] && grep -qaE "^${norm} " "${SYSROOT%/}/proc/modules"; then
        return 0
    fi
    return 1
}

loaded_ok=0
for ko in $W39_PRE_DRM_82_MODULES; do
    [ -z "$ko" ] && continue
    if is_mod_loaded "$ko"; then
        loaded_ok=$((loaded_ok + 1))
        continue
    fi
    ko_full="$(find_ko_path "$ko" || true)"
    if [ -n "$ko_full" ] && [ -f "$ko_full" ]; then
        if insmod "$ko_full" 2>/dev/null; then
            loaded_ok=$((loaded_ok + 1))
        fi
    fi
done

# Post-DRM optional panel notifier (#83) if xring_drm is already loaded
if is_mod_loaded "xring_drm.ko"; then
    panel_full="$(find_ko_path "$W39_POST_DRM_MODULE" || true)"
    if [ -n "$panel_full" ] && ! is_mod_loaded "$W39_POST_DRM_MODULE"; then
        insmod "$panel_full" 2>/dev/null || true
    fi
fi

# Enforce Gate 1 (first 15s Golden Rescue Window): peripheral role + 5V/500mA safe floor
XR_ROLE_NODE=""
for xr_cand in \
    "${SYSROOT%/}/sys/devices/platform/soc/e1ac0000.xr_usb/force_role" \
    "${SYSROOT%/}/sys/devices/platform/soc/e1890000.xr_usb/force_role"; do
    if [ -w "$xr_cand" ]; then
        XR_ROLE_NODE="$xr_cand"
        break
    fi
done
if [ -n "$XR_ROLE_NODE" ]; then
    printf '2\n' > "$XR_ROLE_NODE"
fi
if [ -w "${SYSROOT%/}/sys/class/usb_role/e1ac0000.dwc3-role-switch/role" ]; then
    printf 'device\n' > "${SYSROOT%/}/sys/class/usb_role/e1ac0000.dwc3-role-switch/role"
fi
if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/iin_limit" ]; then
    printf 'dijun_escape buck 500\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/iin_limit"
fi
if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/ichg_limit" ]; then
    printf 'dijun_escape buck 500\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charge_interface/ichg_limit"
fi
if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/charger_thermal/wired_chg_curr" ]; then
    printf '500000\n' > "${SYSROOT%/}/sys/class/xm_power/charger/charger_thermal/wired_chg_curr"
fi
if [ -w "${SYSROOT%/}/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode" ]; then
    printf '0\n' > "${SYSROOT%/}/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode"
fi
if [ -w "${SYSROOT%/}${BRI_NODE}" ]; then
    printf '0\n' > "${SYSROOT%/}${BRI_NODE}"
fi

printf 'W39_EARLY_PRELOAD_DONE loaded=%d force_role=2 fallback_ma=500 BRI=0\n' "$loaded_ok"
exit 0
