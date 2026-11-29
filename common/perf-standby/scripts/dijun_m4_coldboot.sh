#!/bin/sh
# Wave 3.4 Final Cold-Boot Orchestrator (/vendor/bin/dijun_m4_coldboot.sh)
#   - Wave 3.4 deltas over Wave 3.3:
#       * Pre-load rpmsg_ns.ko -> virtio_rpmsg_bus.ko immediately BEFORE step1=kmods_start
#         (load_m4_all_safe.sh loads hpc_rpmsg.ko & xr_isp.ko) for cold ISP/camera probe.
#       * Step 6d-mid upgraded to Wave 3.4 A1 HUKS stale CE/DE key pruning covering
#         el1/el2/el4/*/huks_service/{maindata,bakdata} with marker .huks_stale_pruned_w34
#         (-ot sidecar_kek.seed only; preserves Huawei ID & Wi-Fi credentials).
#       * Pre-create & chmod 0666 sec_bridge_diag.log (/data/vendor/sec_bridge_diag.log,
#         /data/dijun-sidecar/data_vendor/sec_bridge/sec_bridge_diag.log, and
#         /data/vendor/sec_bridge/sec_bridge_diag.log) alongside all 7 Wave 3.3 diag logs.
# Strict POSIX / HMOS .115 toybox /bin/sh compatible:
#   - ZERO awk / tr / expr / sed -i / grep \| / grep -c || echo 0 / rm_recursive_forbidden.
#   - ZERO runtime bind-mounts or /data/dijun-sidecar/bin staging (all Wave 3.3 assets native in EROFS).
#   - Wave 3.3 deltas over Wave 3.2:
#       * Pre-create & chmod 0666 bounded diagnostic logs (userauth_diag.log, audio_vdi_diag.log,
#         vibrator_vdi_diag.log, sensor_vdi_diag.log, sensor_bridge_diag.log,
#         sensor_calib_runner.log, xring_cam_host.log) and ensure /data/vendor/gnss is 0777
#         (since /data/vendor is 0771 root:root).
#       * Step 5 cam.v1 guard: verify active listener (/proc/net/unix or live daemon PID) instead of
#         relying only on `-S /dev/unix/socket/dijun/cam.v1`, preventing stale socket inode from
#         skipping xring_cam_arbiter_stub fallback.
#       * Step 6a: after CS40L26 calibration (Step 2) and vibrator_host + sensor_host steady state,
#         restart sensors (SA 3601/3602) so vibrator devicesManageMap_ and 22-sensor catalog refresh.
#       * Step 6b: replace broken wifi_caps_v134 --regdom US with `/vendor/bin/dijun_wlan_ctl on --regdom US`
#         before starting wifi_manager_service (restores ch6g=60).
#       * Step 6d: after stopping huks_service and before starting it, run one-shot (-ot sidecar_kek.seed)
#         stale HUKS regular key file pruning with marker `.huks_stale_pruned_w33` (never touches
#         directories, sidecar_kek.seed, or keys with mtime >= seed).
#   - Preserves M4-r8b thermal/cpufreq/cooling_device/touch/xr_gpufreq, 4-module Type-C blacklist
#     guard, 5V/500mA charge-guard, RO+noload UFS mounts, MT6639 regdom US, M5 camera,
#     M6 T800 WWAN & wwanD0AT async perms watcher, M7 VPU /dev nodes & sec_bridge state dir,
#     M9 GNSS/NFC/IR & UserAuth EL1 dir, and race-free BT / Wi-Fi / HUKS+Auth+Location+Codec ordering.
set -u
export PATH=/system/bin:/vendor/bin:/bin:/sbin

LOG=/data/vendor/dijun_m4_coldboot.log
log_msg() {
    _up="0"
    if [ -r /proc/uptime ]; then
        IFS=' ' read -r _up _ < /proc/uptime 2>/dev/null || _up="0"
    fi
    printf '%s %s\n' "${_up:-0}" "$*" >> "$LOG" 2>/dev/null || true
    printf 'dijun-m4-coldboot: %s\n' "$*" > /dev/kmsg 2>/dev/null || true
}

precreate_wave34_diag_logs() {
    mkdir -p /data/vendor /data/vendor/bluetooth /data/vendor/gnss /data/vendor/display /data/vendor/thermal /data/vendor/nfc /data/dijun-sidecar/data_vendor/sec_bridge /data/vendor/sec_bridge 2>/dev/null || true
    chmod 0775 /data/vendor/display 2>/dev/null || true
    chmod 0770 /data/vendor/bluetooth 2>/dev/null || true
    chmod 0750 /data/vendor/thermal 2>/dev/null || true
    chmod 0777 /data/vendor/gnss 2>/dev/null || true
    for _df in \
        /data/vendor/userauth_diag.log \
        /data/vendor/audio_vdi_diag.log \
        /data/vendor/vibrator_vdi_diag.log \
        /data/vendor/sensor_vdi_diag.log \
        /data/vendor/sensor_bridge_diag.log \
        /data/vendor/sensor_calib_runner.log \
        /data/vendor/xring_cam_host.log \
        /data/vendor/sec_bridge_diag.log \
        /data/dijun-sidecar/data_vendor/sec_bridge/sec_bridge_diag.log \
        /data/vendor/sec_bridge/sec_bridge_diag.log \
        /data/vendor/display/buffer_vdi_s2_diag.log \
        /data/vendor/display/dijun-vdi.log \
        /data/vendor/bluetooth/bt_bridge_diag.log \
        /data/vendor/bluetooth/bt_vendor_dijun.log \
        /data/vendor/nfc_bridge_diag.log \
        /data/vendor/nfc_hdi_diag.log \
        /data/vendor/nfc_vendor_diag.log \
        /data/vendor/ese_bridge_diag.log \
        /data/vendor/fingerprint_vdi_diag.log \
        /data/vendor/torch_diag.log \
        /data/vendor/dijun_torch.lock; do
        [ -f "$_df" ] || : > "$_df" 2>/dev/null || true
        chmod 0666 "$_df" 2>/dev/null || true
    done
    chcon u:object_r:dijun_sec_state_file:s0 \
        /data/dijun-sidecar/data_vendor/sec_bridge/sec_bridge_diag.log \
        /data/vendor/sec_bridge/sec_bridge_diag.log 2>/dev/null || true
}

is_cam_v1_live() {
    [ -S /dev/unix/socket/dijun/cam.v1 ] || return 1
    if head -n 1 /proc/net/unix >/dev/null 2>&1; then
        grep -qa "/dev/unix/socket/dijun/cam.v1" /proc/net/unix 2>/dev/null && return 0
        return 1
    fi
    if [ -n "$(pidof xring_cam_host 2>/dev/null || true)" ]; then
        return 0
    fi
    if [ -n "$(pidof xring_cam_arbiter_stub 2>/dev/null || true)" ]; then
        return 0
    fi
    return 1
}

find_blk_part() {
    _name="$1"
    for _cand in \
        "/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/${_name}" \
        "/dev/block/by-name/${_name}"; do
        if [ -e "$_cand" ]; then
            printf '%s' "$_cand"
            return 0
        fi
    done
    return 1
}

mount_ro_noload() {
    _part="$1"
    _mnt="$2"
    _sentinel="${3:-}"
    if [ -n "$_sentinel" ] && [ -e "$_sentinel" ]; then
        return 0
    fi
    if grep -qa " $_mnt " /proc/mounts >/dev/null 2>&1; then
        return 0
    fi
    _blk="$(find_blk_part "$_part" 2>/dev/null || true)"
    if [ -z "$_blk" ]; then
        log_msg "mount_skip=${_part}_missing"
        return 1
    fi
    mount -o ro,noload "$_blk" "$_mnt" >> "$LOG" 2>&1 || \
        mount -o ro,noload -t ext4 "$_blk" "$_mnt" >> "$LOG" 2>&1 || return 1
    return 0
}

if mount -o remount,rw / 2>/dev/null; then
    chcon u:object_r:rootfs:s0 / 2>/dev/null || true
    if ! mount -o remount,ro / 2>/dev/null; then
        log_msg "WARN_ROOT_REMOUNT_RO_FAIL"
    fi
fi

mkdir -p /data/vendor /data/local/tmp/nvdata_ro /data/local/tmp/persist_ro /dev/unix/socket /dev/unix/socket/dijun /data/dijun-sidecar /data/dijun-sidecar/data_vendor /data/dijun-sidecar/data_vendor/sec_bridge /data/vendor/dijun-sidecar/sec /data/vendor/sec_bridge /data/vendor/gnss /data/hmos_cam /data/hmos_cam/mnt /data/hmos_cam/captures /data/hmos_modem
chmod 0755 /data/local/tmp/nvdata_ro /data/local/tmp/persist_ro /dev/unix /dev/unix/socket /dev/unix/socket/dijun /data/dijun-sidecar /data/hmos_cam /data/hmos_cam/mnt /data/hmos_modem
chmod 0775 /data/dijun-sidecar/data_vendor /data/hmos_cam/captures 2>/dev/null || true
chmod 0700 /data/dijun-sidecar/data_vendor/sec_bridge /data/vendor/sec_bridge 2>/dev/null || true
chmod 0777 /data/vendor/gnss 2>/dev/null || true
chown root:root /data/dijun-sidecar/data_vendor/sec_bridge /data/vendor/sec_bridge 2>/dev/null || true
chown root:system /dev/unix/socket/dijun /data/hmos_cam/captures 2>/dev/null || true
chown -R 1022:1021 /data/vendor/gnss 2>/dev/null || chown location_host:gps /data/vendor/gnss 2>/dev/null || true
chmod 0777 /data/vendor/gnss 2>/dev/null || true
chcon u:object_r:dijun_sidecar_socket:s0 /dev/unix/socket/dijun 2>/dev/null || true
chcon u:object_r:dijun_sec_state_file:s0 /data/dijun-sidecar/data_vendor/sec_bridge /data/vendor/sec_bridge 2>/dev/null || true
for _rp in \
    /data/hmos_cam \
    /data/hmos_cam/mnt \
    /data/hmos_cam/captures \
    /data/hmos_cam/camera_os4050_assets.erofs \
    /data/hmos_modem \
    /data/hmos_modem/hmos_modem_m6.erofs \
    /data/dijun-sidecar \
    /data/dijun-sidecar/data_vendor \
    /data/dijun-sidecar/data_vendor/sec_bridge \
    /data/vendor/gnss; do
    if [ -e "$_rp" ] && command -v restorecon >/dev/null 2>&1; then
        restorecon "$_rp" 2>/dev/null || true
    fi
done
precreate_wave34_diag_logs
: > "$LOG"
rm -f /data/vendor/dijun_selinux_5s.log
log_msg "boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"

# Ensure /mnt/data runtime tree exists if pre-init/post-fs races or tmpfs remounted
if [ -d /mnt ]; then
    mkdir -p /mnt/data /mnt/data/ANCO_APP_DATA /mnt/data/external /mnt/data/dvr /mnt/data/external_fuse /mnt/data/voldata 2>/dev/null || true
    chmod 0751 /mnt/data/dvr /mnt/data/external_fuse /mnt/data/voldata 2>/dev/null || true
    chmod 0755 /mnt/data /mnt/data/ANCO_APP_DATA /mnt/data/external 2>/dev/null || true
    if command -v restorecon >/dev/null 2>&1; then
        restorecon /mnt/data /mnt/data/ANCO_APP_DATA 2>/dev/null || true
    fi
fi

# Ensure BT/Nearlink directory mode sysparam is populated early for bluetooth_service
param set vendor.setup_mpxx_dir_mode success >> "$LOG" 2>&1 || true

# Self-heal SELinux status_page desync (enforce==0 while status->enforcing!=0)
_se_cur="$(cat /sys/fs/selinux/enforce 2>/dev/null || echo -1)"
set -- $(od -tx4 -N 16 /sys/fs/selinux/status 2>/dev/null | head -n 1)
if [ "$_se_cur" = "0" ] && [ -n "${4:-}" ] && [ "$4" != "00000000" ]; then
    log_msg "selinux_status_desync_detected enforce=0 status_word2=$4 -> resync"
    printf 1 > /sys/fs/selinux/enforce 2>/dev/null || true
    usleep 20000 2>/dev/null || sleep 1
    printf 0 > /sys/fs/selinux/enforce 2>/dev/null || true
    set -- $(od -tx4 -N 16 /sys/fs/selinux/status 2>/dev/null | head -n 1)
    log_msg "selinux_status_resynced status_word2=${4:-unknown}"
fi

# Guard against donor ThermalDfx unsigned width underflow bloat (>10 MiB) and prune prior crash dumps
param set persist.thermal.log.width 64 2>/dev/null || true
param set persist.thermal.log.enable false 2>/dev/null || true
for _tf in /data/vendor/log/thermal/thermal-log/thermal.* /data/log/thermal/thermal-log/thermal.*; do
    [ -f "$_tf" ] || continue
    _tsz="$(stat -c %s "$_tf" 2>/dev/null || echo 0)"
    if [ "${_tsz:-0}" -gt 10485760 ] 2>/dev/null; then
        rm -f "$_tf" 2>/dev/null || true
        log_msg "purged_oversize_thermal_log=${_tf}:${_tsz}"
    fi
done
for _cf in /data/log/faultlog/faultlogger/cppcrash-* /data/log/faultlog/temp/cppcrash-*; do
    [ -f "$_cf" ] && rm -f "$_cf" 2>/dev/null || true
done

# Wave 3.4 P0-HW-1: Load OS4 external rpmsg transport in strict dependency order
# Insert immediately BEFORE `log_msg "step1=kmods_start"` (line 176 of dijun_m4_coldboot.wave3_3.sh),
# so rpmsg_ns.ko -> virtio_rpmsg_bus.ko are live BEFORE load_m4_all_safe.sh loads hpc_rpmsg.ko (142) and xr_isp.ko (148).
# Verified offline against vendor_dlkm-o1asic-os4050-m4.erofs + kernel_opt2_kabi (module_layout=0x60801db3, 100% CRC match).
for _rpmsg_mod in rpmsg_ns virtio_rpmsg_bus; do
    if [ -d "/sys/module/${_rpmsg_mod}" ]; then
        log_msg "rpmsg_kmod=${_rpmsg_mod} status=already_live"
        continue
    fi
    _rpmsg_ko="/vendor_dlkm/lib/modules/${_rpmsg_mod}.ko"
    if [ ! -f "$_rpmsg_ko" ]; then
        log_msg "rpmsg_kmod=${_rpmsg_mod} status=missing path=${_rpmsg_ko}"
        continue
    fi
    insmod "$_rpmsg_ko" >> "$LOG" 2>&1
    _rpmsg_rc=$?
    log_msg "rpmsg_kmod=${_rpmsg_mod} rc=${_rpmsg_rc} path=${_rpmsg_ko}"
done

log_msg "step1=kmods_start"
if [ -x /vendor/bin/load_m4_all_safe.sh ]; then
    /vendor/bin/load_m4_all_safe.sh --mod-dir /vendor_dlkm/lib/modules --subsystem all >> "$LOG" 2>&1
    log_msg "step1=kmods_rc=$?"
fi

is_blacklisted_kmod() {
    case "$1" in
        tcpc_sc660x|tcpc_sc660x.ko|\
        ex_pd_protocol|ex_pd_protocol.ko|\
        protocol_pd_manager|protocol_pd_manager.ko|\
        mca_xring_usb|mca_xring_usb.ko)
            return 0
            ;;
    esac
    return 1
}

ensure_kmod_safe() {
    _mn="$1"
    _ko="$2"
    _params="$3"
    if is_blacklisted_kmod "$_mn" || is_blacklisted_kmod "$_ko"; then
        log_msg "KMOD_BLACKLIST_BLOCKED=${_mn}"
        return 1
    fi
    if [ -d "/sys/module/${_mn}" ]; then
        return 0
    fi
    _kpath=""
    for _dir in /vendor_dlkm/lib/modules /vendor/lib/modules /lib/modules; do
        if [ -f "${_dir}/${_ko}" ]; then
            _kpath="${_dir}/${_ko}"
            break
        fi
    done
    [ -n "$_kpath" ] || return 0
    if [ -n "$_params" ]; then
        insmod "$_kpath" $_params >> "$LOG" 2>&1
        _rc=$?
    else
        insmod "$_kpath" >> "$LOG" 2>&1
        _rc=$?
    fi
    log_msg "ensure_kmod=${_mn} rc=${_rc}"
    return 0
}

# Ensure M5 Camera/ISP, M6 T800 Modem, and M7 VPU kmods (skip already live; strict 4-blacklist guard)
ensure_kmod_safe "hwid" "hwid.ko" "hwid_value=0x90000 project=0x1"
ensure_kmod_safe "xrisp_wl28681c" "xrisp_wl28681c.ko" ""
ensure_kmod_safe "xrisp_wl28661d" "xrisp_wl28661d.ko" ""
ensure_kmod_safe "xring_ocm" "xring-ocm.ko" ""
ensure_kmod_safe "hpc_mem" "hpc_mem.ko" ""
ensure_kmod_safe "tui" "tui.ko" ""
ensure_kmod_safe "hpc_mbox" "hpc_mbox.ko" ""
ensure_kmod_safe "xring_hpc" "xring-hpc.ko" ""
ensure_kmod_safe "hpc_cdev" "hpc_cdev.ko" ""
ensure_kmod_safe "hpc_rpmsg" "hpc_rpmsg.ko" ""
ensure_kmod_safe "fbe" "fbe.ko" ""
ensure_kmod_safe "hpc_mitee_crypto" "hpc_mitee_crypto.ko" ""
ensure_kmod_safe "hpc_xrp_task" "hpc_xrp_task.ko" ""
ensure_kmod_safe "hpc_xrp_hw_boot" "hpc_xrp_hw_boot.ko" ""
ensure_kmod_safe "atf_shmem" "atf_shmem.ko" ""
ensure_kmod_safe "npu_freq_qos" "npu_freq_qos.ko" ""
ensure_kmod_safe "npu_freq_drv" "npu_freq_drv.ko" ""
ensure_kmod_safe "vi5301" "vi5301.ko" ""
ensure_kmod_safe "xr_isp" "xr_isp.ko" ""
ensure_kmod_safe "cameralog" "cameralog.ko" ""
ensure_kmod_safe "pcie_xring" "pcie_xring.ko" ""
ensure_kmod_safe "gpio_sap_ctrl" "gpio_sap_ctrl.ko" ""
ensure_kmod_safe "shub_conn_ipc_if" "shub_conn_ipc_if.ko" ""
ensure_kmod_safe "wwan_gpio_pwrctl" "wwan_gpio_pwrctl.ko" ""
ensure_kmod_safe "mtk_pcie_wwan" "mtk_pcie_wwan.ko" "brom_dl_flag=1 flashless_hs_flow=1 mtk_memlog_resize=4"
ensure_kmod_safe "xring_vpu_memmap" "xring_vpu_memmap.ko" ""
ensure_kmod_safe "xring_vdec" "xring_vdec.ko" ""
ensure_kmod_safe "xring_venc" "xring_venc.ko" ""
ensure_kmod_safe "uwb_sr200" "uwb-sr200.ko" ""

# MANDATORY GUARD: Verify none of the 4 blacklisted Type-C modules ever loaded
for _blk in tcpc_sc660x ex_pd_protocol protocol_pd_manager mca_xring_usb; do
    if [ -d "/sys/module/${_blk}" ]; then
        log_msg "FATAL_BLACKLIST_PRESENT=${_blk}"
    fi
done

log_msg "step1b=charge_guard_wait"
_cw=0
while [ $_cw -lt 15 ]; do
    if [ -d /sys/class/power_supply/battery ] && \
       [ -e /sys/class/xm_power/charger/charge_interface/iin_limit ]; then
        break
    fi
    usleep 200000 2>/dev/null || sleep 1
    _cw=$((_cw + 1))
done
if [ -x /vendor/bin/charge-guard ]; then
    /vendor/bin/charge-guard --apply --iin-ma 500 --ichg-ma 500 --also-thermal-sic --auto-suspend-overtemp --json >> "$LOG" 2>&1 || true
fi

# M4-r8: Silence persistent D-level hilog storm
param set persist.sys.hilog.debug.on false 2>/dev/null || true
param set hilog.loggable.global I 2>/dev/null || true
hilog -b I >> "$LOG" 2>&1 || true

# M4-r8b Step 1c: Raise shell-thermal trip points (40C / 45C; fallback mode=disabled), load cpufreq_xres.ko, switch governor -> xres, restore scaling_max_freq
log_msg "step1c=thermal_cpufreq_touch"
for _tz in /sys/class/thermal/thermal_zone*; do
    [ -d "$_tz" ] || continue
    _tz_type="$(cat "${_tz}/type" 2>/dev/null || true)"
    if [ "$_tz_type" = "shell-thermal" ]; then
        _t0_pre="$(cat "${_tz}/trip_point_0_temp" 2>/dev/null || echo NA)"
        _t1_pre="$(cat "${_tz}/trip_point_1_temp" 2>/dev/null || echo NA)"
        _md_pre="$(cat "${_tz}/mode" 2>/dev/null || echo NA)"
        _tw_ok=1
        if [ -w "${_tz}/trip_point_0_temp" ]; then
            printf '40000' > "${_tz}/trip_point_0_temp" 2>/dev/null || _tw_ok=0
        else
            _tw_ok=0
        fi
        if [ -w "${_tz}/trip_point_1_temp" ]; then
            printf '45000' > "${_tz}/trip_point_1_temp" 2>/dev/null || _tw_ok=0
        else
            _tw_ok=0
        fi
        if [ "$_tw_ok" -eq 0 ] && [ -e "${_tz}/mode" ]; then
            printf 'disabled' > "${_tz}/mode" 2>/dev/null || true
        fi
        _t0_post="$(cat "${_tz}/trip_point_0_temp" 2>/dev/null || echo NA)"
        _t1_post="$(cat "${_tz}/trip_point_1_temp" 2>/dev/null || echo NA)"
        _md_post="$(cat "${_tz}/mode" 2>/dev/null || echo NA)"
        log_msg "shell_thermal=${_tz} ok=${_tw_ok} pre=${_t0_pre}/${_t1_pre}/${_md_pre} post=${_t0_post}/${_t1_post}/${_md_post}"
    fi
done

_xres_ko="/vendor_dlkm/lib/modules/cpufreq_xres.ko"
if [ ! -d /sys/module/cpufreq_xres ] && ! grep -qa "^cpufreq_xres " /proc/modules 2>/dev/null; then
    if [ -f "$_xres_ko" ]; then
        insmod "$_xres_ko" >> "$LOG" 2>&1
        log_msg "insmod_cpufreq_xres_rc=$?"
    else
        log_msg "insmod_cpufreq_xres_missing=${_xres_ko}"
    fi
else
    log_msg "cpufreq_xres_already_loaded=1"
fi

for _pol in policy0 policy2 policy4 policy8; do
    _pdir="/sys/devices/system/cpu/cpufreq/${_pol}"
    [ -d "$_pdir" ] || continue
    _gov_pre="$(cat "${_pdir}/scaling_governor" 2>/dev/null || echo NA)"
    if [ -e "${_pdir}/scaling_governor" ] && [ -r "${_pdir}/scaling_available_governors" ]; then
        if grep -qa "xres" "${_pdir}/scaling_available_governors" 2>/dev/null; then
            printf 'xres' > "${_pdir}/scaling_governor" 2>/dev/null || true
        fi
    fi
    _gov_post="$(cat "${_pdir}/scaling_governor" 2>/dev/null || echo NA)"
    log_msg "cpufreq_gov=${_pol} ${_gov_pre}->${_gov_post}"
done

for _cidx in 0 1 2 3; do
    _cd="/sys/class/thermal/cooling_device${_cidx}/cur_state"
    if [ -e "$_cd" ]; then
        _cd_pre="$(cat "$_cd" 2>/dev/null || echo NA)"
        printf '0' > "$_cd" 2>/dev/null || true
        _cd_post="$(cat "$_cd" 2>/dev/null || echo NA)"
        log_msg "cooling_device${_cidx}=${_cd_pre}->${_cd_post}"
    fi
done

for _pol in policy0 policy2 policy4 policy8; do
    _pdir="/sys/devices/system/cpu/cpufreq/${_pol}"
    [ -d "$_pdir" ] || continue
    _cmax="$(cat "${_pdir}/cpuinfo_max_freq" 2>/dev/null || true)"
    _smax_pre="$(cat "${_pdir}/scaling_max_freq" 2>/dev/null || echo NA)"
    if [ -n "$_cmax" ] && [ -e "${_pdir}/scaling_max_freq" ]; then
        printf '%s' "$_cmax" > "${_pdir}/scaling_max_freq" 2>/dev/null || true
    fi
    _smax_post="$(cat "${_pdir}/scaling_max_freq" 2>/dev/null || echo NA)"
    log_msg "cpufreq_max=${_pol} cpuinfo_max=${_cmax:-NA} scaling_max_pre=${_smax_pre} scaling_max_post=${_smax_post}"
done

if [ -x /vendor/bin/dijun-touch-ctl ]; then
    /vendor/bin/dijun-touch-ctl rate 240 >> "$LOG" 2>&1 || true
    /vendor/bin/dijun-touch-ctl status >> "$LOG" 2>&1 || true
    log_msg "touch_ctl_rate240_applied=1"
else
    log_msg "touch_ctl_missing=1"
fi

# Wave 2 M7: Safe xr_gpufreq dynamic policy tuning (only when sysfs exists; never touch gpufreq_cdev)
if [ -r /sys/class/devfreq/gpufreq/governor ] && \
   [ "$(cat /sys/class/devfreq/gpufreq/governor 2>/dev/null || true)" = "dynamic" ] && \
   [ -w /sys/class/devfreq/gpufreq/dynamic/policy ]; then
    printf '0:75:556800000:8,70:441600000:85:806400000:92' > /sys/class/devfreq/gpufreq/dynamic/policy 2>/dev/null || true
    log_msg "m7_xr_gpufreq_dynamic_policy=$(cat /sys/class/devfreq/gpufreq/dynamic/policy 2>/dev/null || echo NA)"
fi

# Mount nvdata & persist strictly read-only with noload
mount_ro_noload nvdata /data/local/tmp/nvdata_ro /data/local/tmp/nvdata_ro/APCFG/APRDEB/WIFI || true
mount_ro_noload persist /data/local/tmp/persist_ro /data/local/tmp/persist_ro/haptics || true

# Step 2: CS40L26A Vibrator calibration & cs40l26_input (0:3080 0660)
log_msg "step2=vibrator_calib"
_vw=0
while [ $_vw -lt 25 ]; do
    _found_vib=0
    for _nm in /sys/class/input/input*/name /sys/devices/platform/soc/*xring-smartpa*/0-0043/input/input*/name /sys/bus/i2c/devices/0-0043/input/input*/name; do
        [ -r "$_nm" ] || continue
        if [ "$(cat "$_nm" 2>/dev/null || true)" = "cs40l26_input" ]; then
            _found_vib=1
            break
        fi
    done
    [ "$_found_vib" -eq 1 ] && break
    usleep 200000 2>/dev/null || sleep 1
    _vw=$((_vw + 1))
done
_vib_persist="/mnt/vendor/persist/haptics"
if [ -d /data/local/tmp/persist_ro/haptics ]; then
    _vib_persist="/data/local/tmp/persist_ro/haptics"
fi
if [ -x /vendor/bin/apply_cs40l26_calibration.sh ]; then
    PERSIST_DIR="$_vib_persist" /vendor/bin/apply_cs40l26_calibration.sh >> "$LOG" 2>&1 || true
fi

# Step 3: Device permissions for U10 IR/Sensor, U9 FP/TEE, M7 VPU, U6/U7 Audio/WWAN, U4b read-safe & writable sysfs
[ -e /dev/ir_spi ] && chown consumerir_host:consumerir_host /dev/ir_spi && chmod 0660 /dev/ir_spi
if [ -e /dev/nxp-nci ]; then
    chown nfc_host:nfc_host /dev/nxp-nci 2>/dev/null || true
    chmod 0660 /dev/nxp-nci 2>/dev/null || true
    chcon u:object_r:dev_dijun_nfc:s0 /dev/nxp-nci 2>/dev/null || true
fi
if [ -d /sys/kernel/xrisp/xrisp_flash ]; then
    for _xf in /sys/kernel/xrisp/xrisp_flash/xrisp_flash_power /sys/kernel/xrisp/xrisp_flash/xrisp_flash_torch_en /sys/kernel/xrisp/xrisp_flash/xrisp_flash_torch_curr; do
        if [ -e "$_xf" ]; then
            chown system:camera_host "$_xf" 2>/dev/null || true
            chmod 0664 "$_xf" 2>/dev/null || true
        fi
    done
fi
for _fp in /dev/xiaomi-fp /dev/mifp_id; do
    [ -e "$_fp" ] && chmod 0660 "$_fp" && chcon u:object_r:dijun_xiaomi_fp_dev:s0 "$_fp" 2>/dev/null || true
done
for _vpu in /dev/xring_vdec /dev/xring_venc /dev/xring_vpu_memmap /dev/memalloc; do
    if [ -e "$_vpu" ]; then
        chown root:vcodec "$_vpu" 2>/dev/null || true
        chmod 0660 "$_vpu" 2>/dev/null || true
        chcon u:object_r:dev_dijun_vpu:s0 "$_vpu" 2>/dev/null || true
        log_msg "m7_vpu_dev=${_vpu}:ready"
    fi
done
if [ -e /dev/xr_dmabuf_helper ]; then
    chmod 0666 /dev/xr_dmabuf_helper 2>/dev/null || true
    chcon u:object_r:dev_xr_dmabuf:s0 /dev/xr_dmabuf_helper 2>/dev/null || true
    log_msg "m7_vpu_dev=/dev/xr_dmabuf_helper:ready(dev_xr_dmabuf)"
fi
for _pw in \
    /sys/class/xm_power/charger/charge_interface/charge_enable \
    /sys/class/xm_power/charger/charge_interface/ichg_limit \
    /sys/class/xm_power/charger/charge_interface/iin_limit \
    /sys/class/xm_power/charger/charger_thermal/wired_chg_curr \
    /sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit \
    /sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit \
    /sys/class/xm_power/charger/smart_charge/smart_chg; do
    if [ -e "$_pw" ]; then
        chown root:power_host "$_pw" 2>/dev/null || true
        chmod 0664 "$_pw" 2>/dev/null || true
    fi
done
chmod 0644 /sys/class/xm_power/fg_master/* /sys/class/subpmic-battery/* 2>/dev/null || true

# Step 4: MT6639 Wireless bringup (wait /dev/wmtWifi+/dev/ttyXR0 -> UART launcher -> /dev/stpbt+3s settle -> nvram push -> regdom US -> wlan0 up)
log_msg "step4=u5_wireless"
_ww_wait=0
while [ $_ww_wait -lt 25 ] && { [ ! -e /dev/wmtWifi ] || [ ! -e /dev/ttyXR0 ]; }; do
    usleep 200000 2>/dev/null || sleep 1
    _ww_wait=$((_ww_wait + 1))
done

param set ohos.ctl.start dijun_uart_launcher 2>/dev/null || true
_sbt=0
while [ $_sbt -lt 25 ] && [ ! -e /dev/stpbt ]; do
    usleep 200000 2>/dev/null || sleep 1
    _sbt=$((_sbt + 1))
done
usleep 3000000 2>/dev/null || sleep 3

mount_ro_noload nvdata /data/local/tmp/nvdata_ro /data/local/tmp/nvdata_ro/APCFG/APRDEB/WIFI || true
if [ -x /vendor/bin/wmt_nvram_push ] && [ -e /dev/wmtWifi ]; then
    /vendor/bin/wmt_nvram_push /data/local/tmp/nvdata_ro/APCFG/APRDEB/WIFI /dev/wmtWifi >> "$LOG" 2>&1 || true
fi

param set persist.wifi.country_code.dynamic_update US >> "$LOG" 2>&1 || true
if command -v wifi_caps_v134 >/dev/null 2>&1; then
    wifi_caps_v134 --regdom US >> "$LOG" 2>&1 || true
elif [ -x /vendor/bin/wifi_caps_v134 ]; then
    /vendor/bin/wifi_caps_v134 --regdom US >> "$LOG" 2>&1 || true
else
    log_msg "wifi_caps_v134_absent_using_dijun_wlan_ctl=US"
fi

if [ -x /vendor/bin/dijun_wlan_ctl ] && [ -e /dev/wmtWifi ]; then
    _wr=0
    while [ $_wr -lt 3 ]; do
        /vendor/bin/dijun_wlan_ctl on --regdom US >> "$LOG" 2>&1 || true
        if [ -d /sys/class/net/wlan0 ]; then
            break
        fi
        sleep 1
        _wr=$((_wr + 1))
    done
    if [ -d /sys/class/net/wlan0 ]; then
        ifconfig wlan0 up >> "$LOG" 2>&1 || ip link set wlan0 up >> "$LOG" 2>&1 || true
    fi
    /vendor/bin/dijun_wlan_ctl status >> "$LOG" 2>&1 || true
fi

# Step 5: Start BT/GNSS bridges, pre-stop bluetooth_service/wifi_manager_service/face_auth_host/camera_host BEFORE Sidecar/host restarts
log_msg "step5=start_sidecar_and_bridges"
param set ohos.ctl.stop bluetooth_service 2>/dev/null || true
param set ohos.ctl.stop wifi_manager_service 2>/dev/null || true
param set ohos.ctl.stop face_auth_host 2>/dev/null || true
param set ohos.ctl.stop camera_host 2>/dev/null || true
param set vendor.setup_mpxx_dir_mode success >> "$LOG" 2>&1 || true
param set ohos.ctl.start dijun_bt_bridge 2>/dev/null || true
param set ohos.ctl.start dijun_gnss_bridge 2>/dev/null || true

_btw=0
while [ $_btw -lt 20 ] && [ ! -S /dev/unix/socket/dijun.bt.h4 ]; do
    usleep 200000 2>/dev/null || sleep 1
    _btw=$((_btw + 1))
done

apply_wwan_perms() {
    if [ -e /dev/wwan_pwrctl ]; then
        chown root:radio /dev/wwan_pwrctl 2>/dev/null || true
        chmod 0660 /dev/wwan_pwrctl 2>/dev/null || true
        chcon u:object_r:dijun_wwan_dev:s0 /dev/wwan_pwrctl 2>/dev/null || true
    fi
    for _wd in /dev/wwanD0*; do
        [ -e "$_wd" ] || continue
        chown radio:system "$_wd" 2>/dev/null || true
        chmod 0666 "$_wd" 2>/dev/null || true
        chcon u:object_r:dijun_wwan_dev:s0 "$_wd" 2>/dev/null || true
    done
}

apply_wwan_perms

_wn=0
while [ $_wn -lt 20 ]; do
    _found_wwan=0
    for _ww in /dev/wwan*; do
        if [ -e "$_ww" ]; then
            _found_wwan=1
            break
        fi
    done
    [ "$_found_wwan" -eq 1 ] && break
    usleep 200000 2>/dev/null || sleep 1
    _wn=$((_wn + 1))
done

param set ohos.ctl.start dijun_sidecar_init 2>/dev/null || true

_j=0
while [ $_j -lt 60 ]; do
    if [ -S /dev/unix/socket/dijun/audio.v1 ] && \
       [ -S /dev/unix/socket/dijun/sensor.v1 ] && \
       [ -S /dev/unix/socket/dijun/keymint.v1 ] && \
       [ -S /dev/unix/socket/dijun/gatekeeper.v1 ] && \
       [ -S /dev/unix/socket/dijun/fp.v1 ] && \
       [ -S /dev/unix/socket/dijun/ril.v1 ] && \
       [ -S /dev/unix/socket/dijun/vpu.v1 ]; then
        break
    fi
    usleep 200000 2>/dev/null || sleep 0.2 2>/dev/null || true
    _j=$((_j + 1))
done

# Wave 2/3 M6: Wait briefly for T800 PCIe late /dev/wwanD0AT enumeration after mtk_thinmd power-up
if [ -e /dev/wwan_pwrctl ]; then
    _wt=0
    while [ $_wt -lt 25 ] && [ ! -e /dev/wwanD0AT ]; do
        usleep 200000 2>/dev/null || sleep 1
        _wt=$((_wt + 1))
    done
    apply_wwan_perms
    if [ ! -e /dev/wwanD0AT ]; then
        log_msg "wwanD0AT_late_wait=spawn_bg_watcher"
        (
            _bw=0
            while [ $_bw -lt 30 ] && [ ! -e /dev/wwanD0AT ]; do
                usleep 500000 2>/dev/null || sleep 1
                _bw=$((_bw + 1))
            done
            apply_wwan_perms
        ) &
    else
        log_msg "wwanD0AT_ready=1"
    fi
fi

# Strict read-only guard for Sidecar /mnt/vendor/persist
mount_ro_noload persist /data/local/tmp/persist_ro /data/local/tmp/persist_ro/haptics || true
_sc_pid="$(pidof dijun_sidecar_bridge 2>/dev/null || pidof dijun_sidecar_init 2>/dev/null || true)"
_sc_pid="${_sc_pid%% *}"
if [ -n "$_sc_pid" ] && [ -d "/proc/${_sc_pid}/root/mnt/vendor/persist" ]; then
    _sc_persist="/proc/${_sc_pid}/root/mnt/vendor/persist"
    _sc_p_empty="$(ls "$_sc_persist" 2>/dev/null || true)"
    _host_p_nonempty="$(ls /data/local/tmp/persist_ro 2>/dev/null || true)"
    if [ -z "$_sc_p_empty" ] && [ -n "$_host_p_nonempty" ] && \
       grep -qa " /data/local/tmp/persist_ro " /proc/mounts >/dev/null 2>&1 && \
       grep -qa " /data/local/tmp/persist_ro .*[ ,]ro[ ,]" /proc/mounts >/dev/null 2>&1 && \
       ! grep -qa " /mnt/vendor/persist " "/proc/${_sc_pid}/mounts" 2>/dev/null; then
        if mount --bind /data/local/tmp/persist_ro "$_sc_persist" >> "$LOG" 2>&1; then
            mount -o remount,ro,bind "$_sc_persist" >> "$LOG" 2>&1 || true
            log_msg "sidecar_persist_bind=ok pid=${_sc_pid}"
        else
            log_msg "sidecar_persist_bind=skip_err pid=${_sc_pid}"
        fi
    else
        log_msg "sidecar_persist_bind=noop pid=${_sc_pid}"
    fi
fi

# Wave 3.3: Ensure container camera daemon has a LIVE listener on cam.v1 (guard against stale socket inode)
_cw_arb=0
while [ $_cw_arb -lt 15 ]; do
    if is_cam_v1_live; then
        break
    fi
    usleep 200000 2>/dev/null || sleep 0.2 2>/dev/null || true
    _cw_arb=$((_cw_arb + 1))
done
if is_cam_v1_live; then
    log_msg "cam_v1_ready_via_container=1 skip_arbiter_stub=1 cam_host_pid=$(pidof xring_cam_host 2>/dev/null || echo none)"
else
    log_msg "cam_v1_missing_or_stale_after_wait=1 starting_arbiter_fallback=1"
    if [ -S /dev/unix/socket/dijun/cam.v1 ] && [ -z "$(pidof xring_cam_host 2>/dev/null || true)" ]; then
        rm -f /dev/unix/socket/dijun/cam.v1 2>/dev/null || true
    fi
    param set ohos.ctl.start xring_cam_arbiter_stub 2>/dev/null || true
    _ca=0
    while [ $_ca -lt 15 ]; do
        if is_cam_v1_live; then
            break
        fi
        usleep 200000 2>/dev/null || sleep 0.2 2>/dev/null || true
        _ca=$((_ca + 1))
    done
    if is_cam_v1_live; then
        log_msg "cam_v1_arbiter_fallback_live=1"
    else
        log_msg "cam_v1_arbiter_fallback_not_live=1"
    fi
fi

# Wave 2 M5: Keep unused HiSilicon USB-only camera_host stopped so CameraDaemon owns hdf_devmgr cleanly
param set ohos.ctl.stop camera_host 2>/dev/null || true
chmod 0755 /dev/unix /dev/unix/socket /dev/unix/socket/dijun 2>/dev/null || true
chmod 0666 /dev/unix/socket/dijun/*.v1 /dev/unix/socket/dijun.bt.h4 /dev/unix/socket/dijun.gnss 2>/dev/null || true
chcon -R u:object_r:dijun_sidecar_socket:s0 /dev/unix/socket/dijun 2>/dev/null || true
chcon u:object_r:dijun_sidecar_socket:s0 /dev/unix/socket/dijun.bt.h4 2>/dev/null || true
chcon u:object_r:dijun_gnss_socket:s0 /dev/unix/socket/dijun.gnss 2>/dev/null || true

# Wave 2/3.3 M9+GNSS: Align GNSS runtime data directory ownership and ensure writable 0777 for host & Sidecar GNSS runner
mkdir -p /data/vendor/gnss 2>/dev/null || true
if [ -d /data/vendor/gnss ]; then
    chown -R 1022:1021 /data/vendor/gnss 2>/dev/null || chown location_host:gps /data/vendor/gnss 2>/dev/null || true
    chmod 0777 /data/vendor/gnss 2>/dev/null || true
fi

# M4-r8: Prepare persistent UserAuth Stage B storage (uid/gid 1112 = user_auth_host)
mkdir -p /data/chipset/el1/userauth 2>/dev/null || true
chown 1112:1112 /data/chipset/el1/userauth 2>/dev/null || true
chmod 0700 /data/chipset/el1/userauth 2>/dev/null || true
chcon -R u:object_r:dijun_userauth_data_file:s0 /data/chipset/el1/userauth 2>/dev/null || true

# Wave 3.3: Pre-create bounded VDI/Sidecar diag logs (0666) & /data/vendor/gnss (0777) before Step 6
# (/data/vendor is 0771 root:root, so non-root HDF hosts cannot O_CREAT directly inside /data/vendor)
precreate_wave34_diag_logs

# Step 6: Ordered HMOS host + system service restarts (race-free BT, Wi-Fi, Auth/HUKS, Location, Codec)
log_msg "step6=restart_hmos_hosts"
param set ohos.ctl.stop camera_host 2>/dev/null || true

# 6a. Power / Battery / Vibrator / Audio / Sensor / Location / RIL hosts
for _svc in power_host battery_extra_host vibrator_host audio_host sensor_host location_host riladapter_host; do
    param set ohos.ctl.stop "$_svc" 2>/dev/null || true
done
usleep 300000 2>/dev/null || sleep 1
for _svc in power_host battery_extra_host vibrator_host audio_host sensor_host location_host riladapter_host; do
    if [ "$_svc" = "riladapter_host" ]; then
        apply_wwan_perms
    fi
    param set ohos.ctl.start "$_svc" 2>/dev/null || true
done
# Step 6a-post (Issues #9 & #14/#15): after apply_cs40l26_calibration.sh (Step 2) and vibrator_host + sensor_host
# reach steady state, restart sensors (SA 3601 SensorService & SA 3602 MiscdeviceService) so both rebuild HDI
# connections cleanly (vibrator devicesManageMap_ + new 22-sensor SubHAL catalog).
_vsh=0
while [ $_vsh -lt 25 ]; do
    if [ -n "$(pidof vibrator_host 2>/dev/null || true)" ] && \
       [ -n "$(pidof sensor_host 2>/dev/null || true)" ]; then
        break
    fi
    usleep 100000 2>/dev/null || sleep 1
    _vsh=$((_vsh + 1))
done
sleep 1
param set ohos.ctl.stop sensors 2>/dev/null || true
usleep 300000 2>/dev/null || sleep 1
param set ohos.ctl.start sensors 2>/dev/null || true
log_msg "step6a_sensors_restart=ok vibrator_pid=$(pidof vibrator_host 2>/dev/null || echo none) sensor_pid=$(pidof sensor_host 2>/dev/null || echo none)"

# 6c. Wave 3.7 P1-BT SAMGR-safe Bluetooth ordered bringup:
#     NEVER stop fusion_host underneath a starting ondemand bluetooth_service.
#     1) Verify /dev/stpbt and live /dev/unix/socket/dijun.bt.h4 listener first;
#     2) Restart fusion_host FIRST and wait for fusion_host PID + 800ms settle so
#        bluetooth_hci_service is registered with hdf_devmgr;
#     3) Only then recycle any pre-existing bluetooth_service PID cleanly and start
#        bluetooth_service if SAMGR has not already spawned a fresh PID.
_bt_br_w=0
while [ $_bt_br_w -lt 25 ]; do
    if [ -e /dev/stpbt ] && [ -S /dev/unix/socket/dijun.bt.h4 ] && \
       grep -qa "/dev/unix/socket/dijun.bt.h4" /proc/net/unix 2>/dev/null; then
        break
    fi
    usleep 200000 2>/dev/null || sleep 1
    _bt_br_w=$((_bt_br_w + 1))
done
param set ohos.ctl.stop fusion_host 2>/dev/null || true
_fh_stop=0
while [ $_fh_stop -lt 15 ] && [ -n "$(pidof fusion_host 2>/dev/null || true)" ]; do
    usleep 100000 2>/dev/null || sleep 1
    _fh_stop=$((_fh_stop + 1))
done
param set ohos.ctl.start fusion_host 2>/dev/null || true
_fh=0
_fpid=""
while [ $_fh -lt 35 ]; do
    _fpid="$(pidof fusion_host 2>/dev/null || true)"
    _fpid="${_fpid%% *}"
    if [ -n "$_fpid" ] && [ -S /dev/unix/socket/dijun.bt.h4 ]; then
        break
    fi
    usleep 200000 2>/dev/null || sleep 1
    _fh=$((_fh + 1))
done
usleep 800000 2>/dev/null || sleep 1
_pre_bt_pid="$(pidof bluetooth_service 2>/dev/null || true)"
_pre_bt_pid="${_pre_bt_pid%% *}"
_btw2=0
if [ -n "$_pre_bt_pid" ]; then
    param set ohos.ctl.stop bluetooth_service 2>/dev/null || true
    while [ $_btw2 -lt 30 ]; do
        _cur_bt_pid="$(pidof bluetooth_service 2>/dev/null || true)"
        _cur_bt_pid="${_cur_bt_pid%% *}"
        if [ -z "$_cur_bt_pid" ] || [ "$_cur_bt_pid" != "$_pre_bt_pid" ]; then
            break
        fi
        usleep 100000 2>/dev/null || sleep 1
        _btw2=$((_btw2 + 1))
    done
fi
_post_bt_pid=""
_bt_sw="$(param get persist.bluetooth.switch_enable 2>/dev/null || true)"
case "$_bt_sw" in
    1|2)
        param set persist.bluetooth.switch_enable 0 2>/dev/null || true
        usleep 300000 2>/dev/null || sleep 1
        param set persist.bluetooth.switch_enable "$_bt_sw" 2>/dev/null || true
        _btw3=0
        while [ $_btw3 -lt 25 ]; do
            _post_bt_pid="$(pidof bluetooth_service 2>/dev/null || true)"
            _post_bt_pid="${_post_bt_pid%% *}"
            if [ -n "$_post_bt_pid" ]; then
                break
            fi
            usleep 100000 2>/dev/null || sleep 1
            _btw3=$((_btw3 + 1))
        done
        ;;
    *)
        _post_bt_pid="$(pidof bluetooth_service 2>/dev/null || true)"
        _post_bt_pid="${_post_bt_pid%% *}"
        ;;
esac
log_msg "step6_bt_ordered=ok mode=w47_samgr_ondemand bt_sw=${_bt_sw:-0} bridge_wait=${_bt_br_w} fusion_pid=${_fpid:-none} pre_bt_pid=${_pre_bt_pid:-none} post_bt_pid=${_post_bt_pid:-none} bt_stop_wait=${_btw2}"

# 6d. Auth / HUKS / Location / Codec / Camera hosts
for _svc in pin_auth_host fingerprint_auth_host user_auth_host huks_service useriam locationhub codec_host camera_service; do
    param set ohos.ctl.stop "$_svc" 2>/dev/null || true
done
usleep 300000 2>/dev/null || sleep 1
_hk_stop=0
while [ $_hk_stop -lt 15 ] && [ -n "$(pidof huks_service 2>/dev/null || true)" ]; do
    usleep 100000 2>/dev/null || sleep 1
    _hk_stop=$((_hk_stop + 1))
done
# Step 6d-mid (Wave 3.4 A1: HUKS stale CE/DE key cleanup)
# Run AFTER `param set ohos.ctl.stop huks_service` and BEFORE `param set ohos.ctl.start huks_service`.
# Covers el1/*/huks_service/(maindata|bakdata), el2/*/huks_service/(maindata|bakdata),
# and el4/*/huks_service/(maindata|bakdata) (including el2/100 and el4/100 missed in Wave 3.3).
# Strictly POSIX sh (explicit globs only, regular files only, zero recursive removal).
# Removes ONLY regular key files strictly older than sidecar_kek.seed (-ot);
# NEVER touches directories, sidecar_kek.seed itself, or keys created at/after seed mtime.
_huks_seed=""
for _cand in /data/dijun-sidecar/data_vendor/sec_bridge/sidecar_kek.seed /data/vendor/sec_bridge/sidecar_kek.seed; do
    if [ -f "$_cand" ]; then
        _huks_seed="$_cand"
        break
    fi
done
_huks_mark="/data/dijun-sidecar/data_vendor/sec_bridge/.huks_stale_pruned_w34"
if [ -n "$_huks_seed" ] && [ ! -f "$_huks_mark" ]; then
    _pruned=0
    _list_tmp="/data/local/tmp/.huks_prune_w34_list.$$"
    for _hdir in \
        /data/service/el1/*/huks_service/maindata \
        /data/service/el1/*/huks_service/bakdata \
        /data/service/el2/*/huks_service/maindata \
        /data/service/el2/*/huks_service/bakdata \
        /data/service/el4/*/huks_service/maindata \
        /data/service/el4/*/huks_service/bakdata; do
        if [ -d "$_hdir" ]; then
            find "$_hdir" -type f > "$_list_tmp" 2>/dev/null || true
            while IFS= read -r _kf; do
                if [ -n "$_kf" ] && [ -f "$_kf" ] && [ ! -d "$_kf" ] && [ "$_kf" -ot "$_huks_seed" ]; then
                    rm -f "$_kf" 2>/dev/null && _pruned=$((_pruned + 1)) || true
                fi
            done < "$_list_tmp"
            rm -f "$_list_tmp" 2>/dev/null || true
        fi
    done
    : > "$_huks_mark" 2>/dev/null || true
    log_msg "step6d_huks_stale_pruned_w34=$_pruned seed=$_huks_seed"
fi
# Step 6d-pre (HW-W38-NFC-ESE-MITEE): bring up MiTEE KeyMint V3 & Gatekeeper HALs under /dijun_sidecar_tee
# single-point /dev/rpmb0 eBPF before starting huks_service & useriam.
if [ -x /vendor/bin/sc_hw_ctl ]; then
    /vendor/bin/sc_hw_ctl start-hals >> "$LOG" 2>&1 || true
    log_msg "step6d_mitee_hals_rc=$?"
fi
# Step 6d-quarantine (W41R5P2-RC38): idempotently quarantine orphan devauth HUKS blobs (+0+A+R3DUfw-8-I) before huks_service decrypts.
# Strictly never touches /data/chipset/el1/userauth/userauth_db.bin.
if [ -x /vendor/bin/quarantine_w41r5p2_devauth_de_orphan.sh ]; then
    /system/bin/sh /vendor/bin/quarantine_w41r5p2_devauth_de_orphan.sh >> /data/vendor/dijun_m4_coldboot.log 2>&1 || true
    log_msg "step6d_devauth_de_orphan_quarantine_rc=$?"
fi
for _svc in huks_service pin_auth_host fingerprint_auth_host user_auth_host useriam locationhub codec_host camera_service; do
    param set ohos.ctl.start "$_svc" 2>/dev/null || true
done
# face_auth_host remains disabled via face_auth_host.cfg unless explicitly enabled with non-TEE stub
if [ -f /chip_prod/etc/init/hdf_devhost/face_auth_host.cfg ] && \
   grep -qaE '"disabled"[[:space:]]*:[[:space:]]*(1|true)' /chip_prod/etc/init/hdf_devhost/face_auth_host.cfg 2>/dev/null; then
    log_msg "face_auth_host=safely_disabled"
else
    param set ohos.ctl.start face_auth_host 2>/dev/null || true
fi

_hw=0
while [ $_hw -lt 10 ]; do
    _hks_ready="$(param get bootevent.huksService.ready 2>/dev/null || true)"
    if [ "$_hks_ready" = "true" ]; then
        break
    fi
    usleep 200000 2>/dev/null || sleep 0.2 2>/dev/null || true
    _hw=$((_hw + 1))
done
log_msg "bootevent_huksService_ready=$(param get bootevent.huksService.ready 2>/dev/null || echo unknown)"

# 6b (W38R2-WIFI-6GHZ): Ordered Wi-Fi 6GHz bringup AFTER Step 6d HUKS SA 3510 + MiTEE KeyMint ready:
#     1) Heal /data/service/el1/public/wifi/wpa_supplicant/wpa_supplicant.conf (sae_pwe=2, pmf=1, country=US);
#     2) Lock country_code params to US;
#     3) Restart wifi_host + wpa_host -> wait wlan0 -> dijun_wlan_ctl on --regdom US -> start wifi_manager_service.
param set ohos.ctl.stop wpa_host 2>/dev/null || true
param set ohos.ctl.stop wifi_host 2>/dev/null || true
usleep 300000 2>/dev/null || sleep 1
_wpa_rt_conf="/data/service/el1/public/wifi/wpa_supplicant/wpa_supplicant.conf"
_wpa_rt_dir="/data/service/el1/public/wifi/wpa_supplicant"
if [ -d /data/service/el1/public/wifi ]; then
    mkdir -p "$_wpa_rt_dir" 2>/dev/null || true
    _wpa_tmp="${_wpa_rt_conf}.w38r2.$$"
    {
        printf 'country=US\n'
        printf 'ctrl_interface=udp\n'
        printf 'update_config=1\n'
        printf 'pmf=1\n'
        printf 'sae_pwe=2\n'
        printf 'p2p_disabled=0\n'
        printf 'device_type=10-0050F204-5\n'
        printf 'dot11RSNAConfigPMKLifetime=43200\n'
        printf 'bss_max_count=512\n'
        if [ -r "$_wpa_rt_conf" ]; then
            _in_blk=0
            while IFS= read -r _wl || [ -n "$_wl" ]; do
                if [ "$_in_blk" = "1" ]; then
                    printf '%s\n' "$_wl"
                    case "$_wl" in
                        "}"*) _in_blk=0 ;;
                    esac
                else
                    case "$_wl" in
                        network=*|cred=*|blob-base64-*)
                            _in_blk=1
                            printf '%s\n' "$_wl"
                            ;;
                        country=*|ctrl_interface=*|update_config=*|pmf=*|sae_pwe=*|p2p_disabled=*|device_type=*|dot11RSNAConfigPMKLifetime=*|bss_max_count=*|\#*|"")
                            ;;
                        *)
                            printf '%s\n' "$_wl"
                            ;;
                    esac
                fi
            done < "$_wpa_rt_conf"
        fi
    } > "$_wpa_tmp" 2>/dev/null && {
        chmod 0660 "$_wpa_tmp" 2>/dev/null || true
        chown wifi:wifi "$_wpa_tmp" 2>/dev/null || chown 1010:1010 "$_wpa_tmp" 2>/dev/null || true
        mv "$_wpa_tmp" "$_wpa_rt_conf" 2>/dev/null || rm -f "$_wpa_tmp" 2>/dev/null || true
    }
    log_msg "step6_wpa_conf_sae_pwe2=ok"
fi
param set persist.wifi.country_code.dynamic_update US 2>/dev/null || true
param set persist.global.wifi.country_code US 2>/dev/null || true
param set persist.sys.wifi.country_code US 2>/dev/null || true
param set ohos.ctl.start wifi_host 2>/dev/null || true
param set ohos.ctl.start wpa_host 2>/dev/null || true
_wh=0
while [ $_wh -lt 25 ]; do
    _wpid="$(pidof wifi_host 2>/dev/null || true)"
    if [ -n "$_wpid" ] && [ -d /sys/class/net/wlan0 ]; then
        break
    fi
    usleep 200000 2>/dev/null || sleep 1
    _wh=$((_wh + 1))
done
if [ -d /sys/class/net/wlan0 ]; then
    ifconfig wlan0 up >> "$LOG" 2>&1 || ip link set wlan0 up >> "$LOG" 2>&1 || true
fi
if [ -x /vendor/bin/dijun_wlan_ctl ] && [ -d /sys/class/net/wlan0 ]; then
    /vendor/bin/dijun_wlan_ctl on --regdom US >> "$LOG" 2>&1 || true
    log_msg "step6_wifi_host_reapply_regdom=US"
fi
usleep 400000 2>/dev/null || sleep 1
param set ohos.ctl.start wifi_manager_service 2>/dev/null || true
log_msg "step6_wifi_ordered=ok mode=w38r4_after_huks"
# Wave 3.8 R4 (W38R4-WIFI-6GHZ-MT6639): MT6639 Triband identity, CAM active mode & 6GHz 320MHz EHT TCP/netdev tuning
param set ohos.boot.odm.conn.schiptype mt6639 2>/dev/null || true
param set persist.wifi.6ghz.cam_mode 1 2>/dev/null || true
for _net_kv in \
    "core/rmem_max:16777216" \
    "core/wmem_max:16777216" \
    "core/rmem_default:1048576" \
    "core/wmem_default:1048576" \
    "core/optmem_max:262144" \
    "core/netdev_max_backlog:8192" \
    "ipv4/tcp_window_scaling:1" \
    "ipv4/tcp_timestamps:1" \
    "ipv4/tcp_sack:1"; do
    _nk="${_net_kv%%:*}"
    _nv="${_net_kv#*:}"
    [ -w "/proc/sys/net/${_nk}" ] && printf '%s\n' "$_nv" > "/proc/sys/net/${_nk}" 2>/dev/null || true
done
[ -w /proc/sys/net/ipv4/tcp_rmem ] && printf '4096 262144 16777216\n' > /proc/sys/net/ipv4/tcp_rmem 2>/dev/null || true
[ -w /proc/sys/net/ipv4/tcp_wmem ] && printf '4096 262144 16777216\n' > /proc/sys/net/ipv4/tcp_wmem 2>/dev/null || true
if command -v iw >/dev/null 2>&1 && [ -d /sys/class/net/wlan0 ]; then
    iw dev wlan0 set power_save off >> "$LOG" 2>&1 || true
fi
log_msg "step6_wifi_6ghz_mt6639_tuning=ok rmem_max=$(cat /proc/sys/net/core/rmem_max 2>/dev/null || echo NA)"

if [ -x /vendor/bin/dijun_wlan_ctl ] && [ -d /sys/class/net/wlan0 ]; then
    /vendor/bin/dijun_wlan_ctl status >> "$LOG" 2>&1 || true
fi

# Wave 4.2 (#01/#11): Clear stale misc BCB safely, stop legacy conflicting dijun_xring_thermd,
# restore full hardware cpuinfo_max_freq across policy0/2/4/8 so dijun-sched-tune never latches
# standby caps as thermal_throttled=1 (active thermal management is owned solely by dijun_xring_perf_daemon v2.0.2-w42).
if [ -x /vendor/bin/clear_misc_bcb_safely.sh ]; then
    _bcb_rc=0
    /system/bin/sh /vendor/bin/clear_misc_bcb_safely.sh --apply >> "$LOG" 2>&1 || _bcb_rc=$?
    log_msg "wave42_misc_bcb_guard=checked rc=$_bcb_rc"
fi
if [ -x /vendor/bin/dijun_xring_thermd ]; then
    param set ohos.ctl.start dijun_xring_thermd 2>/dev/null || true
fi
log_msg "wave47_thermd_dtpc=enabled_init_managed"
for _cpol in 0 2 4 8; do
    _pdir="/sys/devices/system/cpu/cpufreq/policy${_cpol}"
    if [ -r "${_pdir}/cpuinfo_max_freq" ] && [ -w "${_pdir}/scaling_max_freq" ]; then
        _hwmax="$(cat "${_pdir}/cpuinfo_max_freq" 2>/dev/null || echo "")"
        if [ -n "$_hwmax" ]; then
            printf '%s\n' "$_hwmax" > "${_pdir}/scaling_max_freq" 2>/dev/null || true
        fi
    fi
done
if [ -x /vendor/bin/dijun-sched-tune ]; then
    /vendor/bin/dijun-sched-tune --apply >> "$LOG" 2>&1 || true
    log_msg "wave42_sched_tune_rc=$?"
fi
# Wave 4.2-P1 (#16/#09/#04/#05/RC9): Invoke independent Torch & Wi-Fi 6GHz / Auth / FOD / USB UDC Guard hooks
# Invoked via /system/bin/sh (subshell) after xr_isp.ko load and step6_wifi_ordered; strictly ZERO rmmod.
if [ -x /vendor/bin/fix_dijun_torch_coldboot.sh ]; then
    /system/bin/sh /vendor/bin/fix_dijun_torch_coldboot.sh >> "$LOG" 2>&1 || true
    log_msg "wave42_torch_coldboot_hook_rc=$?"
fi
# Wave 4.3 Addon #5 (BUG-05): Start dijun_usb_udc_guard in its dedicated SELinux domain before hook
if [ -x /vendor/bin/dijun_usb_udc_guard ]; then
    param set ohos.ctl.start dijun_usb_udc_guard 2>/dev/null || true
    _ug_w=0
    _ug_pid=""
    while [ "$_ug_w" -lt 10 ]; do
        _ug_pid="$(pidof dijun_usb_udc_guard 2>/dev/null || true)"
        if [ -n "$_ug_pid" ]; then
            _ug_pid="${_ug_pid%% *}"
            mkdir -p /dev/unix/socket/dijun 2>/dev/null || true
            printf '%s\n' "$_ug_pid" > /dev/unix/socket/dijun/usb_udc_guard.pid 2>/dev/null || true
            break
        fi
        usleep 200000 2>/dev/null || sleep 1
        _ug_w=$((_ug_w + 1))
    done
    log_msg "wave43_usb_udc_guard_svc=started pid=${_ug_pid:-pending}"
fi
if [ -x /vendor/bin/dijun_w42_wifi6g_auth_fp_coldboot_hook.sh ]; then
    _w42_hook_rc=0
    /system/bin/sh /vendor/bin/dijun_w42_wifi6g_auth_fp_coldboot_hook.sh >> "$LOG" 2>&1 || _w42_hook_rc=$?
    log_msg "wave42_wifi6g_auth_fp_coldboot_hook_rc=$_w42_hook_rc"
fi
# Wave 4.3 P0-1/P1-5: Invoke W43 ultrasonic FP fail-closed coldboot hook (idempotent, preserves userauth_db.bin)
if [ -x /vendor/etc/init/dijun_w43_fp_security_coldboot_hook.sh ]; then
    _w43_fp_rc=0
    /system/bin/sh /vendor/etc/init/dijun_w43_fp_security_coldboot_hook.sh >> "$LOG" 2>&1 || _w43_fp_rc=$?
    log_msg "wave43_fp_security_coldboot_hook_rc=$_w43_fp_rc"
fi

# Step 7: Wave 3.7 + HW-W38 Outer-Loop Hardware & Sovereign Subsystem Bringup
mkdir -p /data/vendor/dijun /data/dijun-sidecar/data_vendor/dijun /data/dijun-ext 2>/dev/null || true
chmod 0775 /data/vendor/dijun /data/dijun-sidecar/data_vendor/dijun 2>/dev/null || true
chmod 0755 /data/dijun-ext 2>/dev/null || true

# Bug-Hunt #13 (P1-PANVK-FALLBACK-TIER1-ZERO-BYTE-GLGETSTRING-SIGSEGV):
# Purge stale 0-byte placeholder .so files in /data/vendor/dijun/mali_hybris/fallback
if [ -d /data/vendor/dijun/mali_hybris/fallback ]; then
    _bh13_purged=0
    for _bh13_fb in /data/vendor/dijun/mali_hybris/fallback/*.so; do
        if [ -f "$_bh13_fb" ] && [ ! -L "$_bh13_fb" ] && [ ! -s "$_bh13_fb" ]; then
            rm -f "$_bh13_fb" 2>/dev/null || true
            _bh13_purged=$((_bh13_purged + 1))
        fi
    done
    if [ "$_bh13_purged" -gt 0 ]; then
        log_msg "bh13_purged_zero_byte_fallback_so=$_bh13_purged"
    fi
fi

# 7a. Seed default /data/vendor/dijun runtime configs without overwriting user edits
if [ -f /vendor/etc/dijun/operator_config.json ]; then
    cp /vendor/etc/dijun/operator_config.json /data/vendor/dijun/operator_config.json 2>/dev/null || true
    cp /vendor/etc/dijun/operator_config.json /data/dijun-sidecar/data_vendor/dijun/operator_config.json 2>/dev/null || true
    chmod 0644 /data/vendor/dijun/operator_config.json /data/dijun-sidecar/data_vendor/dijun/operator_config.json 2>/dev/null || true
fi
for _scfg in dpu_overlay.conf typec_audio_routing.conf privacy_ad_rules.conf; do
    if [ -f "/vendor/etc/dijun/${_scfg}" ] && [ ! -f "/data/vendor/dijun/${_scfg}" ]; then
        cp "/vendor/etc/dijun/${_scfg}" "/data/vendor/dijun/${_scfg}" 2>/dev/null || true
        chmod 0644 "/data/vendor/dijun/${_scfg}" 2>/dev/null || true
    fi
done
if [ -f /vendor/etc/dijun/su_allowlist.conf.example ] && [ ! -f /data/vendor/dijun/su_allowlist.conf ]; then
    cp /vendor/etc/dijun/su_allowlist.conf.example /data/vendor/dijun/su_allowlist.conf 2>/dev/null || true
    chmod 0600 /data/vendor/dijun/su_allowlist.conf 2>/dev/null || true
fi
[ -f /data/vendor/dijun/sar_state ] || printf '0\n' > /data/vendor/dijun/sar_state 2>/dev/null || true
[ -f /data/dijun-sidecar/data_vendor/dijun/sar_state ] || printf '0\n' > /data/dijun-sidecar/data_vendor/dijun/sar_state 2>/dev/null || true
chmod 0664 /data/vendor/dijun/sar_state /data/dijun-sidecar/data_vendor/dijun/sar_state 2>/dev/null || true

# 7b. W37-IMS-R3 dual-SIM & VoLTE/VoNR sysparams
param set persist.dijun.ril.ims_enable 1 2>/dev/null || true
param set persist.dijun.ril.sw0 1 2>/dev/null || true
param set persist.dijun.ril.sw1 1 2>/dev/null || true
param set persist.radio.modem.cap FFFFFFFF 2>/dev/null || true

# 7c. Wave 4.1 R5 Kernel 6.18.32-hmos-opt2, ZRAM zstd (8 GiB), MGLRU (0x0003), EROFS & F2FS Async GC
mkdir -p /data/vendor/dijun 2>/dev/null || true
if [ ! -f /data/vendor/dijun/perf_daemon.log ]; then
    : > /data/vendor/dijun/perf_daemon.log 2>/dev/null || true
    chmod 0664 /data/vendor/dijun/perf_daemon.log 2>/dev/null || true
fi
if [ -x /vendor/bin/dijun_zram_kmod_guard.sh ]; then
    /system/bin/sh /vendor/bin/dijun_zram_kmod_guard.sh >> "$LOG" 2>&1 || true
elif [ -d /sys/block/zram0 ] || [ -b /dev/block/zram0 ]; then
    log_msg "zram_guard=skip_xr_zram_builtin_zram0_ready"
else
    ensure_kmod_safe "zsmalloc" "zsmalloc.ko" ""
    ensure_kmod_safe "zram" "zram.ko" ""
    if [ ! -d /sys/block/zram0 ] && [ ! -b /dev/block/zram0 ]; then
        ensure_kmod_safe "xr_zram" "xr_zram.ko" ""
    fi
fi
if [ -x /vendor/bin/dijun_zram_lz4p_setup.sh ]; then
    /system/bin/sh /vendor/bin/dijun_zram_lz4p_setup.sh --apply-zram >> "$LOG" 2>&1 || true
    log_msg "zram_v2_lz4p_zstd_setup=applied"
fi
if [ -x /vendor/bin/dijun_perf_storage_tune.sh ]; then
    _pst_rc=0
    DIJUN_TUNER_BIN=/dev/null /system/bin/sh /vendor/bin/dijun_perf_storage_tune.sh >> "$LOG" 2>&1 || _pst_rc=$?
    log_msg "w41r5_perf_storage_tune_rc=$_pst_rc"
fi
if [ -x /vendor/bin/dijun_kernel_tuner ]; then
    # Bug-Hunt #13 (P1-COLDBOOT-ZRAM-OVERWRITE-BY-KERNEL-TUNER):
    # Pass --no-zram explicitly (setup_zram defaults to true in dijun_kernel_tuner!)
    # so dijun_zram_lz4p_setup.sh [lz4p] + recomp=zstd is NEVER overwritten back to [lz4].
    /vendor/bin/dijun_kernel_tuner --apply-all --no-zram --snapshot /data/local/tmp/dijun_kernel_tuner.snapshot --json >> "$LOG" 2>&1 || true
    log_msg "w41r5_kernel_tuner=applied_no_zram_preserve_lz4p_mglru_0x0003"
fi

# 7d. HW-W38 Perf / Pogo / Smart-Charge (80% bypass) / Type-C Audio / Sovereign Privacy Guard
for _w38_svc in dijun_xring_perf_daemon dijun_smart_chg_daemon dijun_typec_audio_router dijun_smart_aod_daemon dijun_touch_gesture_guard; do
    param set ohos.ctl.start "$_w38_svc" 2>/dev/null || true
done
# Wave 3.8 R4: Idempotent privacy_ad_rules.conf v1 (<4000 B) -> v2 (4903 B) upgrade before dijun_sovereign_daemon
if [ -f /vendor/etc/dijun/privacy_ad_rules.conf ]; then
    _pad_need_upg=0
    if [ ! -f /data/vendor/dijun/privacy_ad_rules.conf ]; then
        _pad_need_upg=1
    else
        set -- $(wc -c < /data/vendor/dijun/privacy_ad_rules.conf 2>/dev/null || echo 0)
        _pad_sz="${1:-0}"
        case "$_pad_sz" in
            ''|*[!0-9]*) _pad_sz=0 ;;
        esac
        if [ "$_pad_sz" -lt 4000 ]; then
            _pad_need_upg=1
        fi
    fi
    if [ "$_pad_need_upg" -eq 1 ]; then
        cat /vendor/etc/dijun/privacy_ad_rules.conf > /data/vendor/dijun/privacy_ad_rules.conf 2>/dev/null || \
            cp /vendor/etc/dijun/privacy_ad_rules.conf /data/vendor/dijun/privacy_ad_rules.conf 2>/dev/null || true
        chown 0:0 /data/vendor/dijun/privacy_ad_rules.conf 2>/dev/null || true
        chmod 0644 /data/vendor/dijun/privacy_ad_rules.conf 2>/dev/null || true
        log_msg "wave38_r4_privacy_ad_rules_upgraded=v2"
    fi
fi
if [ -x /vendor/bin/dijun_sovereign_daemon ] && [ -f /data/vendor/dijun/privacy_ad_rules.conf ]; then
    /vendor/bin/dijun_sovereign_daemon --apply-once --rules /data/vendor/dijun/privacy_ad_rules.conf --allowlist /data/vendor/dijun/su_allowlist.conf >> "$LOG" 2>&1 || true
    param set ohos.ctl.start dijun_sovereign_daemon 2>/dev/null || true
    log_msg "wave38_sovereign_guard=started"
fi

# 7e. Check optional external Mali G925 OpenCL driver EROFS (/data/dijun-ext/mali_drv.erofs, mounted natively by dijun_sidecar_init via LOOP_CTL_GET_FREE)
if [ -f /data/dijun-ext/mali_drv.erofs ]; then
    [ -S /dev/unix/socket/dijun/mali_cl.sock ] && chmod 0666 /dev/unix/socket/dijun/mali_cl.sock 2>/dev/null || true
    log_msg "wave38_mali_drv_ext=present sock=$([ -S /dev/unix/socket/dijun/mali_cl.sock ] && echo ready || echo pending)"
else
    log_msg "wave38_mali_drv_ext=skip_absent"
fi

# 7f. Wave 3.8-4.1 Outer-Loop: Seed W38/W40/W41 configs (never overwrite user edits) & 4-cluster cpuset fallback
if [ -f /vendor/etc/dijun/backtap_action.conf ] && [ ! -f /data/vendor/backtap_action.conf ]; then
    cp /vendor/etc/dijun/backtap_action.conf /data/vendor/backtap_action.conf 2>/dev/null || true
    chmod 0644 /data/vendor/backtap_action.conf 2>/dev/null || true
fi
# Wave 4.9B WP-2: Idempotently seed or upgrade /data/vendor/gnss/nlp_config.json to zero-container TLS :443 native NLP
if [ -f /vendor/etc/dijun/nlp_config.json ]; then
    if [ ! -f /data/vendor/gnss/nlp_config.json ] ||        ! grep -qaE '"allow_container_assist":[[:space:]]*false' /data/vendor/gnss/nlp_config.json 2>/dev/null ||        ! grep -qa "https://" /data/vendor/gnss/nlp_config.json 2>/dev/null; then
        mkdir -p /data/vendor/gnss /data/dijun-sidecar/data_vendor/gnss 2>/dev/null || true
        cat /vendor/etc/dijun/nlp_config.json > /data/vendor/gnss/nlp_config.json 2>/dev/null ||             cp /vendor/etc/dijun/nlp_config.json /data/vendor/gnss/nlp_config.json 2>/dev/null || true
        chmod 0644 /data/vendor/gnss/nlp_config.json 2>/dev/null || true
        chown 1022:1021 /data/vendor/gnss/nlp_config.json 2>/dev/null || true
        cat /vendor/etc/dijun/nlp_config.json > /data/dijun-sidecar/data_vendor/gnss/nlp_config.json 2>/dev/null || true
        chmod 0644 /data/dijun-sidecar/data_vendor/gnss/nlp_config.json 2>/dev/null || true
        log_msg "w49b_gnss_nlp_config_synced=ok_zero_container_tls443"
    fi
fi
for _w40f in otacerts.zip sovereign_ota_pub.der anco_stealth_proc_binds.json smartedge_status_default.json; do
    if [ -f "/vendor/etc/dijun/${_w40f}" ] && [ ! -f "/data/vendor/dijun/${_w40f}" ]; then
        cp "/vendor/etc/dijun/${_w40f}" "/data/vendor/dijun/${_w40f}" 2>/dev/null || true
        chmod 0644 "/data/vendor/dijun/${_w40f}" 2>/dev/null || true
    fi
done
if [ -f /vendor/etc/dijun/agent_uid_allowlist.conf.example ] && [ ! -f /data/vendor/dijun/agent_uid_allowlist.conf ]; then
    cp /vendor/etc/dijun/agent_uid_allowlist.conf.example /data/vendor/dijun/agent_uid_allowlist.conf 2>/dev/null || true
    chmod 0600 /data/vendor/dijun/agent_uid_allowlist.conf 2>/dev/null || true
fi
if [ -f /vendor/etc/dijun/dual_store_catalog.json ] || [ -f /vendor/etc/dijun/dual_store_catalog_v2.1.json ]; then
    _store_src="/vendor/etc/dijun/dual_store_catalog.json"
    [ -f /vendor/etc/dijun/dual_store_catalog_v2.1.json ] && _store_src="/vendor/etc/dijun/dual_store_catalog_v2.1.json"
    mkdir -p /data/service/el1/public/dijun_store_helper/catalog /data/vendor/dijun_store 2>/dev/null || true
    if [ ! -f /data/service/el1/public/dijun_store_helper/catalog/dual_store_catalog.json ]; then
        cp "$_store_src" /data/service/el1/public/dijun_store_helper/catalog/dual_store_catalog.json 2>/dev/null || true
        chmod 0644 /data/service/el1/public/dijun_store_helper/catalog/dual_store_catalog.json 2>/dev/null || true
    fi
    if [ ! -f /data/vendor/dijun_store/dual_store_catalog_v2.1.json ]; then
        cp "$_store_src" /data/vendor/dijun_store/dual_store_catalog_v2.1.json 2>/dev/null || true
        chmod 0644 /data/vendor/dijun_store/dual_store_catalog_v2.1.json 2>/dev/null || true
    fi
fi

# Ensure 4-cluster XRING O1 cpuset hierarchy (policy0/2/4/8: 0-1, 2-3, 4-7, 8-9)
if [ -d /dev/cpuset ]; then
    for _cs in low-background background system-background key-background foreground foreground-app system-default graphic-normal boost graphic graphic-high self-render top-app; do
        [ -d "/dev/cpuset/${_cs}" ] || mkdir -p "/dev/cpuset/${_cs}" 2>/dev/null || true
        [ -w "/dev/cpuset/${_cs}/mems" ] && printf '0' > "/dev/cpuset/${_cs}/mems" 2>/dev/null || true
        [ -w "/dev/cpuset/${_cs}/cpuset.mems" ] && printf '0' > "/dev/cpuset/${_cs}/cpuset.mems" 2>/dev/null || true
    done
    [ -w /dev/cpuset/background/cpus ] && printf '0-3' > /dev/cpuset/background/cpus 2>/dev/null || true
    [ -w /dev/cpuset/system-background/cpus ] && printf '0-5' > /dev/cpuset/system-background/cpus 2>/dev/null || true
    [ -w /dev/cpuset/foreground/cpus ] && printf '0-7' > /dev/cpuset/foreground/cpus 2>/dev/null || true
    [ -w /dev/cpuset/boost/cpus ] && printf '2-9' > /dev/cpuset/boost/cpus 2>/dev/null || true
    [ -w /dev/cpuset/graphic-high/cpus ] && printf '0-9' > /dev/cpuset/graphic-high/cpus 2>/dev/null || true
    [ -w /dev/cpuset/top-app/cpus ] && printf '0-9' > /dev/cpuset/top-app/cpus 2>/dev/null || true
    log_msg "wave38_cpuset_4cluster=ready"
fi

# 7g. Wave 4.1 R5 Tri-OS Shared VFS + External /data/dijun-ext RO Loop Mounts (0 B super) + BINFMT_MISC Route B2
mkdir -p /data/dijun-shared /data/dijun-shared/Download /data/dijun-shared/Documents /data/dijun-shared/Pictures 2>/dev/null || true
chown 1000:1023 /data/dijun-shared /data/dijun-shared/Download /data/dijun-shared/Documents /data/dijun-shared/Pictures 2>/dev/null || true
chmod 0775 /data/dijun-shared 2>/dev/null || true
chmod 2775 /data/dijun-shared/Download /data/dijun-shared/Documents /data/dijun-shared/Pictures 2>/dev/null || true

if [ -x /vendor/bin/dijun_vfs_share_mounter ]; then
    for _ext_pair in \
        "/data/dijun-ext/hyper_fusion.erofs:/mnt/hyper_fusion:wave41_hyper_fusion_ext" \
        "/data/dijun-ext/anco_engine_r5.erofs:/mnt/anco_ext:w41r5_anco_engine_ext"; do
        _ext_img="${_ext_pair%%:*}"
        _ext_rest="${_ext_pair#*:}"
        _ext_mnt="${_ext_rest%%:*}"
        _ext_tag="${_ext_rest#*:}"
        if [ -f "$_ext_img" ]; then
            mkdir -p "$_ext_mnt" 2>/dev/null || true
            if ! grep -qa " ${_ext_mnt} " /proc/mounts 2>/dev/null; then
                /vendor/bin/dijun_vfs_share_mounter --mount-erofs "$_ext_img" --erofs-target "$_ext_mnt" >> "$LOG" 2>&1 || true
            fi
            log_msg "${_ext_tag}=mounted_or_ready"
        else
            log_msg "${_ext_tag}=skip_absent"
        fi
    done
else
    log_msg "w41r5_ext_erofs_mount=skip_no_mounter"
fi
if [ -x /vendor/bin/dijun_binfmt_register ]; then
    if [ ! -e /proc/sys/fs/binfmt_misc/dijun_x86_64 ]; then
        /vendor/bin/dijun_binfmt_register >> "$LOG" 2>&1 || true
        log_msg "wave41_binfmt_register_rc=$?"
    else
        log_msg "wave41_binfmt_register=already_registered"
    fi
fi

# 7h. Wave 4.0-4.1 Ordered Sovereign Services & Idempotent On-Demand Companion HAP Seeding (zero /data wipe)
# Suspended Pool 5 enforcement: dijun_perks_daemon & DijunHyperPerks.hap decommissioned (zero extra perks daemon)
for _w40_svc in dijun_agentd dijun_ring0_audio_arbiter dijun_dp_workstation_daemon; do
    param set ohos.ctl.start "$_w40_svc" 2>/dev/null || true
done
if [ -d /vendor/etc/dijun-apps ] && [ -d /data/service/el1/public/dijun_hap_installd/inbox ]; then
    for _pair in         "com.dijun.euicclpa:DijunEuiccLpa.hap"         "com.dijun.agent:DijunAgent.hap"         "com.dijun.sideloadstore:DijunSideloadStore.hap"         "com.dijun.linux.viewport:DijunLinuxViewport.hap" \
        "com.dijun.torchpanel:DijunTorchPanel.hap"; do
        _pkg="${_pair%%:*}"
        _hap="${_pair#*:}"
        if [ -f "/vendor/etc/dijun-apps/${_hap}" ] &&            [ ! -d "/data/app/el1/bundle/public/${_pkg}" ] &&            [ ! -f "/data/service/el1/public/dijun_hap_installd/inbox/${_hap}" ]; then
            cp "/vendor/etc/dijun-apps/${_hap}" "/data/service/el1/public/dijun_hap_installd/inbox/${_hap}" 2>/dev/null || true
            chmod 0644 "/data/service/el1/public/dijun_hap_installd/inbox/${_hap}" 2>/dev/null || true
            log_msg "wave41_companion_hap_seeded=${_pkg}"
        fi
    done
fi

# 7i. Wave 4.3 Outer-Loop Additions: MT6639 CAM set-ps 0, AOD default enable=0 seed, VPU watchdog verify
if [ -x /vendor/bin/dijun_mt6639_ctl ] && [ -d /sys/class/net/wlan0 ]; then
    _w43_ps_rc=0
    /vendor/bin/dijun_mt6639_ctl set-ps 0 >> "$LOG" 2>&1 || _w43_ps_rc=$?
    log_msg "wave43_mt6639_set_ps0_rc=$_w43_ps_rc"
fi
if [ -f /vendor/etc/dijun/aod_default.conf ] && [ ! -f /data/vendor/dijun/aod.conf ]; then
    cp /vendor/etc/dijun/aod_default.conf /data/vendor/dijun/aod.conf 2>/dev/null || true
    chmod 0644 /data/vendor/dijun/aod.conf 2>/dev/null || true
    log_msg "wave43_aod_default_off_seeded=ok"
fi
if [ -x /vendor/bin/dijun_vpu_watchdog.sh ]; then
    _w43_vpu_wd_rc=0
    /system/bin/sh /vendor/bin/dijun_vpu_watchdog.sh --once >> "$LOG" 2>&1 || _w43_vpu_wd_rc=$?
    log_msg "wave43_vpu_watchdog_once_rc=$_w43_vpu_wd_rc"
fi

# 7j. Wave 4.5 Outer-Loop Additions: idempotent config seeds, W44 Type-C/FastChg stack, W44 FP mfp-daemon
mkdir -p /data/vendor/dijun 2>/dev/null || true
chmod 0755 /data/vendor/dijun 2>/dev/null || true
if [ -f /vendor/etc/dijun/haptics_profile.conf.default ] && [ ! -f /data/vendor/dijun/haptics_profile.conf ]; then
    cp /vendor/etc/dijun/haptics_profile.conf.default /data/vendor/dijun/haptics_profile.conf 2>/dev/null || true
    chmod 0644 /data/vendor/dijun/haptics_profile.conf 2>/dev/null || true
fi
if [ -f /vendor/etc/dijun/dp_audio_policy.conf.default ] && [ ! -f /data/vendor/dijun/dp_audio_policy.conf ]; then
    cp /vendor/etc/dijun/dp_audio_policy.conf.default /data/vendor/dijun/dp_audio_policy.conf 2>/dev/null || true
    chmod 0644 /data/vendor/dijun/dp_audio_policy.conf 2>/dev/null || true
fi
if [ -f /vendor/etc/dijun/dpu_afbc_default.conf ] && [ ! -f /data/vendor/dijun/dpu_afbc.conf ]; then
    cp /vendor/etc/dijun/dpu_afbc_default.conf /data/vendor/dijun/dpu_afbc.conf 2>/dev/null || true
    chmod 0644 /data/vendor/dijun/dpu_afbc.conf 2>/dev/null || true
fi
if [ -f /vendor/etc/dijun/dp_extended_default.conf ] && [ ! -f /data/vendor/dijun/dp_extended.conf ]; then
    cp /vendor/etc/dijun/dp_extended_default.conf /data/vendor/dijun/dp_extended.conf 2>/dev/null || true
    chmod 0644 /data/vendor/dijun/dp_extended.conf 2>/dev/null || true
fi
if [ -f /vendor/etc/dijun/gpu_engine.conf ] && [ ! -f /data/vendor/dijun/gpu_engine.conf ]; then
    cp /vendor/etc/dijun/gpu_engine.conf /data/vendor/dijun/gpu_engine.conf 2>/dev/null || true
    chmod 0644 /data/vendor/dijun/gpu_engine.conf 2>/dev/null || true
fi
if [ -f /vendor/etc/dijun/ltpo_modes.conf.default ] && [ ! -f /data/vendor/dijun/ltpo_modes.conf ]; then
    cp /vendor/etc/dijun/ltpo_modes.conf.default /data/vendor/dijun/ltpo_modes.conf 2>/dev/null || true
    chmod 0644 /data/vendor/dijun/ltpo_modes.conf 2>/dev/null || true
fi
if [ -x /vendor/bin/w44_activate_typec_fastchg.sh ] && [ ! -e /data/vendor/disable_w39_fastchg_otg ]; then
    _w45_tc_rc=0
    /system/bin/sh /vendor/bin/w44_activate_typec_fastchg.sh --bin-dir /vendor/bin --mod-dir /vendor_dlkm/lib/modules --mode drp-daily --wireless-loss-action safe500 >> "$LOG" 2>&1 || _w45_tc_rc=$?
    log_msg "wave45_typec_fastchg_activate_rc=$_w45_tc_rc"
fi
if [ -x /vendor/bin/dijun_fp_mfp_ctl ] && [ ! -e /data/vendor/disable_w44_mfp_daemon ]; then
    _w45_mfp_rc=0
    /vendor/bin/dijun_fp_mfp_ctl start >> "$LOG" 2>&1 || _w45_mfp_rc=$?
    log_msg "wave45_fp_mfp_ctl_start_rc=$_w45_mfp_rc"
fi

# 7k. Architecture v2.1 12-Topic Convergence: Companion KMods, Runtime Tune, Default Seeds & RES-1 Verify
for _v21_ko in dijun_hmos_vip_bridge dijun_rekernel_hmos dijun_pps_smartfv_unlock; do
    ensure_kmod_safe "$_v21_ko" "${_v21_ko}.ko" ""
done
if [ -x /vendor/bin/dijun_opt4_runtime_tune.sh ]; then
    _opt4_rc=0
    /system/bin/sh /vendor/bin/dijun_opt4_runtime_tune.sh --apply --apply-all >> "$LOG" 2>&1 || _opt4_rc=$?
    log_msg "v21_opt4_runtime_tune_rc=$_opt4_rc"
fi
if [ -x /vendor/bin/dijun_opt4_v331_tune_ae.sh ]; then
    _opt4_ae_rc=0
    /system/bin/sh /vendor/bin/dijun_opt4_v331_tune_ae.sh --apply --apply-boot >> "$LOG" 2>&1 || _opt4_ae_rc=$?
    log_msg "v21_opt4_v331_tune_ae_rc=$_opt4_ae_rc"
elif [ -x /vendor/bin/dijun_opt4_v331_tune_ae.sh ]; then
    _opt4_ae_rc=0
    /system/bin/sh /vendor/bin/dijun_opt4_v331_tune_ae.sh --apply --apply-boot >> "$LOG" 2>&1 || _opt4_ae_rc=$?
    log_msg "v21_opt4_v331_tune_ae_rc=$_opt4_ae_rc"
elif [ -x /vendor/bin/dijun_opt4_v33_tune_ae.sh ]; then
    _opt4_ae_rc=0
    /system/bin/sh /vendor/bin/dijun_opt4_v33_tune_ae.sh --apply --apply-boot >> "$LOG" 2>&1 || _opt4_ae_rc=$?
    log_msg "v21_opt4_v33_tune_ae_rc=$_opt4_ae_rc"
fi
for _v21_seed in \
    "audio_profile.conf.default:audio_profile.conf" \
    "smart_aod.conf.default:smart_aod.conf" \
    "nlp_privacy.conf.default:nlp_privacy.conf" \
    "nfc_access_cards.conf.default:nfc_access_cards.conf" \
    "fp_mode.conf.default:fp_mode.conf" \
    "enforcing_boot.conf.default:enforcing_boot.conf" \
    "aod_gesture.conf.default:aod_gesture.conf" \
    "touch_profile.conf.default:touch_profile.conf" \
    "oom_flash_swap.conf.default:oom_flash_swap.conf" \
    "brightness_user_offset.conf.default:brightness_user_offset.conf" \
    "privacy_state.conf.default:privacy_state.conf" \
    "fuse_passthrough.conf.default:fuse_passthrough.conf" \
    "touch_boost_profile.conf.default:touch_boost_profile.conf" \
    "hald8_color_lut.conf.default:hald8_color_lut.conf" \
    "npu_aiawb_gate.state.default:npu_aiawb_gate.state"; do
    _s_src="/vendor/etc/dijun/${_v21_seed%%:*}"
    _s_dst="/data/vendor/dijun/${_v21_seed#*:}"
    if [ -f "$_s_src" ] && [ ! -f "$_s_dst" ]; then
        cp "$_s_src" "$_s_dst" 2>/dev/null || true
        chmod 0644 "$_s_dst" 2>/dev/null || true
    fi
done
if [ -x /vendor/bin/dijun_rtc0_alarm_s2idle_setup.sh ]; then
    /system/bin/sh /vendor/bin/dijun_rtc0_alarm_s2idle_setup.sh --apply >> "$LOG" 2>&1 || true
fi

# Wave 4.9B Track 1/3/6 runtime config seed & pre-W49B upgrade (preserving inode on existing files)
for _w49b_seed in \
    "ltpo_modes.conf.default:ltpo_modes.conf:min_vrr_hz=1" \
    "fp_mode.conf.default:fp_mode.conf:sensor_center_x_px=" \
    "haptics_profile.conf.default:haptics_profile.conf:vbst_ceiling_pct="; do
    _w_src_rel="${_w49b_seed%%:*}"
    _w_rest="${_w49b_seed#*:}"
    _w_dst_rel="${_w_rest%%:*}"
    _w_key="${_w_rest#*:}"
    _w_src="/vendor/etc/dijun/${_w_src_rel}"
    _w_dst="/data/vendor/dijun/${_w_dst_rel}"
    if [ -f "$_w_src" ]; then
        if [ ! -f "$_w_dst" ] || ! grep -qa "$_w_key" "$_w_dst" 2>/dev/null; then
            cat "$_w_src" > "$_w_dst" 2>/dev/null || cp "$_w_src" "$_w_dst" 2>/dev/null || true
            chmod 0644 "$_w_dst" 2>/dev/null || true
        fi
    fi
done

# Wave 4.9B Track 5 (BUG-SAP-01..04, BUG-WIFI-01..07, BUG-LOC-01..06, BUG-RIL-01..05):
# Must run BEFORE Step 7z Enforcing=1 barrier so sqlite3 executes while Permissive=0
# (avoiding system.cil:462 sqlite3_exec neverallow).
t5_seed_one_settings_db() {
    _t5_db="$1"
    _t5_sql_bin="$2"
    [ -f "$_t5_db" ] || return 0
    [ -x "$_t5_sql_bin" ] || return 0

    _t5_has_tbl=$("$_t5_sql_bin" "$_t5_db" \
        "SELECT name FROM sqlite_master WHERE type='table' AND name='USER_SETTINGSDATA_SECURE_100';" 2>/dev/null || true)
    case "$_t5_has_tbl" in
        *USER_SETTINGSDATA_SECURE_100*) ;;
        *) return 0 ;;
    esac

    _t5_cols=$("$_t5_sql_bin" "$_t5_db" "PRAGMA table_info(USER_SETTINGSDATA_SECURE_100);" 2>/dev/null || true)
    _t5_kcol="KEYWORD"
    case "$_t5_cols" in
        *"|KEYWORD|"*) _t5_kcol="KEYWORD" ;;
        *"|KEY|"*)     _t5_kcol="KEY" ;;
    esac

    _t5_wl='{"startScan":["com.huawei.hmos.location","com.ohos.locationdialog","com.ohos.sceneboard"]}'
    "$_t5_sql_bin" "$_t5_db" "BEGIN IMMEDIATE;
UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='$_t5_wl' WHERE $_t5_kcol='location_kit_api_control_white_list';
INSERT INTO USER_SETTINGSDATA_SECURE_100 ($_t5_kcol, VALUE)
  SELECT 'location_kit_api_control_white_list', '$_t5_wl'
  WHERE NOT EXISTS (SELECT 1 FROM USER_SETTINGSDATA_SECURE_100 WHERE $_t5_kcol='location_kit_api_control_white_list');
UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='1' WHERE $_t5_kcol='location_switch_enable';
INSERT INTO USER_SETTINGSDATA_SECURE_100 ($_t5_kcol, VALUE)
  SELECT 'location_switch_enable', '1'
  WHERE NOT EXISTS (SELECT 1 FROM USER_SETTINGSDATA_SECURE_100 WHERE $_t5_kcol='location_switch_enable');
COMMIT;" >/dev/null 2>&1 || true
}

dijun_w49b_t5_coldboot_apply() {
    _t5_root="${DIJUN_T5_SYSROOT:-}"
    _t5_sql="${DIJUN_SQLITE3_BIN:-${_t5_root}/system/bin/sqlite3}"
    _t5_ctl="${DIJUN_MT6639_CTL_BIN:-${_t5_root}/vendor/bin/dijun_mt6639_ctl}"
    _t5_param="${DIJUN_PARAM_BIN:-param}"

    # 1. WP-1 (BUG-SAP-01..04 + BUG-WIFI-01..07): Wi-Fi / hostapd directories,
    #    persistent ap0 (IFTYPE_AP), and full-blood 6GHz 320MHz (Sta6gBw=6, regdom=US)
    for _t5_wd in \
        "${_t5_root}/data/service/el1/public/wifi" \
        "${_t5_root}/data/service/el1/public/wifi/hostapd" \
        "${_t5_root}/data/service/el1/public/wifi/wpa_supplicant" \
        "${_t5_root}/data/service/el1/public/wifi/sockets" \
        "${_t5_root}/data/service/el1/public/wifi/sockets/wpa" \
        "${_t5_root}/data/service/el1/public/wifi/sockets/hostapd"
    do
        mkdir -p "$_t5_wd" 2>/dev/null || true
        chmod 0770 "$_t5_wd" 2>/dev/null || true
        chown 1010:1010 "$_t5_wd" 2>/dev/null || true
    done
    if [ -z "$_t5_root" ] && command -v restorecon >/dev/null 2>&1; then
        restorecon -R /data/service/el1/public/wifi 2>/dev/null || true
    fi

    if [ -x "$_t5_ctl" ]; then
        "$_t5_ctl" --ifname wlan0 ensure-ap ap0 >/dev/null 2>&1 || true
        "$_t5_ctl" --ifname wlan0 apply-6g-320 ap0 >/dev/null 2>&1 || true
        # BUG-WIFI-07: Optional explicit CN regdom override for legacy 2.4GHz Ch12/13 IoT onboarding
        if [ -f "${_t5_root}/data/vendor/dijun/wifi_regdom.conf" ]; then
            if grep -qaE "^CN$|^regdom=CN$" "${_t5_root}/data/vendor/dijun/wifi_regdom.conf" 2>/dev/null; then
                "$_t5_ctl" --ifname wlan0 set-reg CN >/dev/null 2>&1 || true
            fi
        fi
    fi

    # 2. WP-2 (BUG-LOC-01..06): Zero-Container Native Location & RDB WhiteList Seed
    for _t5_gd in \
        "${_t5_root}/data/vendor/gnss" \
        "${_t5_root}/data/dijun-sidecar/data_vendor/gnss"
    do
        mkdir -p "$_t5_gd" 2>/dev/null || true
        chmod 0775 "$_t5_gd" 2>/dev/null || true
    done

    if command -v "$_t5_param" >/dev/null 2>&1; then
        "$_t5_param" set persist.location.switch_mode 2 2>/dev/null || true
        "$_t5_param" set persist.location.nlp_enable_state 1 2>/dev/null || true
        "$_t5_param" set persist.location.locationhub_state 1 2>/dev/null || true
    fi

    _t5_db_base="${_t5_root}/data/service/el1/public/database/settingsdata"
    if [ -d "$_t5_db_base" ] && [ -x "$_t5_sql" ]; then
        for _t5_f in \
            "$_t5_db_base"/*.db \
            "$_t5_db_base"/*/*.db \
            "$_t5_db_base"/*/*/*.db
        do
            [ -f "$_t5_f" ] || continue
            t5_seed_one_settings_db "$_t5_f" "$_t5_sql"
        done
    fi

    # 3. WP-3 (BUG-RIL-01..05): Cellular pure-IPv6 SLAAC + 464XLAT / Hotspot NDP proxy sysctls
    for _t5_if in wwan0 wwan1; do
        _t5_ic="${_t5_root}/proc/sys/net/ipv6/conf/${_t5_if}"
        if [ -d "$_t5_ic" ]; then
            echo 0 > "${_t5_ic}/disable_ipv6" 2>/dev/null || true
            echo 2 > "${_t5_ic}/accept_ra" 2>/dev/null || true
            echo 1 > "${_t5_ic}/proxy_ndp" 2>/dev/null || true
        fi
    done
    if [ -f "${_t5_root}/proc/sys/net/ipv4/ip_forward" ]; then
        echo 1 > "${_t5_root}/proc/sys/net/ipv4/ip_forward" 2>/dev/null || true
    fi
    if [ -f "${_t5_root}/proc/sys/net/ipv6/conf/all/forwarding" ]; then
        echo 1 > "${_t5_root}/proc/sys/net/ipv6/conf/all/forwarding" 2>/dev/null || true
    fi
    return 0
}
dijun_w49b_t5_coldboot_apply
log_msg "w49b_t5_wifi320_loc_ril_coldboot=applied"

# BUG-ENF-08: Relabel /data/vendor/dijun tree to u:object_r:dijun_sidecar_data_file:s0 on zero-wipe /data
if command -v restorecon >/dev/null 2>&1; then
    restorecon -R /data/vendor/dijun 2>/dev/null || true
fi

# Step 7z (BUG-ENF-01 & BUG-ENF-07): Sole coldboot completion barrier for hmos-probe r54_late_enforce_run.
# selinux_enforcing_guard_v2.sh is strictly NOT invoked during coldboot; r54_late_enforce_run is sole Enforcing=1 writer.
param set dijun.m4.coldboot.done 1 2>/dev/null || true
log_msg "coldboot_done=1 step7z_coldboot_ready=true"
param set bootevent.dijun.coldboot.ready true 2>/dev/null || true
exit 0
