#!/system/bin/sh
# SPDX-License-Identifier: MIT
# hotbind_verify_bh15_bootanim.sh - Reversible inner-loop MS_BIND verification
# for Bug-Hunt #15 (P1-BOOTANIM-ASPECT-RATIO-DISTORTION: 9:20 1440x3200 bootanim).
#
# Strict POSIX / Toybox compatible: zero bashisms, zero awk/tr/expr/sed,
# uses grep -qaE only, enforces BRI=0 panel blanking after verification.

set -eu

STAGE_TMPFS="/mnt/dijun_bh15_bootanim_hotbind"
TARGET_DIR="/sys_prod/etc/bootanimation"
RAM_COMPAT_DIR="/dijun-compat-v1/bootanim"
DELTA_STAGED_DIR="/data/local/tmp/bh15_bootanim_stage"

EXP_CFG_SHA="be461fd4e187c1aeb3eb9044ec65d51e8b3c77f1c573490de2811dd6493b7026"
EXP_ZIP_SHA="ec763e916aa804679d95bfcb15d1f6269374b0a35497f2a6d0121f4bac3ab548"
EXP_REAL_SHA="376a9d952e65176fdbfcb2fd5395e36e003545c7eedaea53e3e5b87e70ec223e"
EXP_VK_SHA="cf4e8a47f5ae743977e9673e37f707c9fff12655315fa8dc0f507a578b15105d"

enforce_bri_zero() {
    for bl in /sys/class/backlight/*/brightness; do
        if [ -w "$bl" ]; then
            echo 0 > "$bl" 2>/dev/null || true
        fi
    done
}

sha256_first_tok() {
    set -- $(sha256sum "$1")
    printf '%s\n' "$1"
}

is_mounted_target() {
    grep -qaE " ${TARGET_DIR} tmpfs " /proc/mounts 2>/dev/null
}

pick_asset_src() {
    rel="$1"
    for cand in "${DELTA_STAGED_DIR}/${rel}" "${RAM_COMPAT_DIR}/${rel}" "${TARGET_DIR}/${rel}"; do
        if [ -f "$cand" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

verify_four_assets() {
    base="$1"
    s_cfg=$(sha256_first_tok "${base}/bootanimation_custom_config.json")
    s_zip=$(sha256_first_tok "${base}/cust_bootpic.zip")
    s_real=$(sha256_first_tok "${base}/bootanimation-real")
    s_vk=$(sha256_first_tok "${base}/libdijun_bootanim_vk.z.so")
    [ "$s_cfg" = "$EXP_CFG_SHA" ] || { echo "FAIL cfg sha=$s_cfg" >&2; return 1; }
    [ "$s_zip" = "$EXP_ZIP_SHA" ] || { echo "FAIL zip sha=$s_zip" >&2; return 1; }
    [ "$s_real" = "$EXP_REAL_SHA" ] || { echo "FAIL real sha=$s_real" >&2; return 1; }
    [ "$s_vk" = "$EXP_VK_SHA" ] || { echo "FAIL vk sha=$s_vk" >&2; return 1; }
    return 0
}

do_rollback() {
    if is_mounted_target; then
        umount "$TARGET_DIR" 2>/dev/null || umount -l "$TARGET_DIR"
    fi
    if grep -qaE " ${STAGE_TMPFS} tmpfs " /proc/mounts 2>/dev/null; then
        umount "$STAGE_TMPFS" 2>/dev/null || umount -l "$STAGE_TMPFS"
    fi
    enforce_bri_zero
    echo "BH15_HOTBIND_ROLLBACK=OK bri=0"
}

do_apply() {
    if verify_four_assets "$TARGET_DIR" 2>/dev/null; then
        enforce_bri_zero
        echo "BH15_HOTBIND_APPLY=ALREADY_VERIFIED_9X20 bri=0"
        return 0
    fi
    c_cfg=$(pick_asset_src "bootanimation_custom_config.json")
    c_zip=$(pick_asset_src "cust_bootpic.zip")
    c_real=$(pick_asset_src "bootanimation-real")
    c_vk=$(pick_asset_src "libdijun_bootanim_vk.z.so")

    mkdir -p "$STAGE_TMPFS"
    chmod 0755 "$STAGE_TMPFS"
    if ! grep -qaE " ${STAGE_TMPFS} tmpfs " /proc/mounts 2>/dev/null; then
        mount -t tmpfs -o nosuid,nodev,size=16M,mode=0755 tmpfs "$STAGE_TMPFS"
    fi
    mkdir -p "${STAGE_TMPFS}/dir"
    chmod 0755 "${STAGE_TMPFS}/dir"

    cp "$c_cfg" "${STAGE_TMPFS}/dir/bootanimation_custom_config.json"
    chmod 0644 "${STAGE_TMPFS}/dir/bootanimation_custom_config.json"
    cp "$c_zip" "${STAGE_TMPFS}/dir/cust_bootpic.zip"
    chmod 0644 "${STAGE_TMPFS}/dir/cust_bootpic.zip"
    cp "$c_real" "${STAGE_TMPFS}/dir/bootanimation-real"
    chmod 0755 "${STAGE_TMPFS}/dir/bootanimation-real"
    cp "$c_vk" "${STAGE_TMPFS}/dir/libdijun_bootanim_vk.z.so"
    chmod 0755 "${STAGE_TMPFS}/dir/libdijun_bootanim_vk.z.so"

    verify_four_assets "${STAGE_TMPFS}/dir"
    mount -o bind "${STAGE_TMPFS}/dir" "$TARGET_DIR"
    verify_four_assets "$TARGET_DIR"
    enforce_bri_zero
    echo "BH15_HOTBIND_APPLY=OK target=${TARGET_DIR} aspect=9:20 bri=0"
}

do_selftest() {
    wd="$1"
    DELTA_STAGED_DIR="$wd"
    RAM_COMPAT_DIR="$wd"
    TARGET_DIR="$wd"
    verify_four_assets "$wd"
    echo "BH15_HOTBIND_SELFTEST=PASS aspect=9:20"
}

MODE="${1:---status}"
case "$MODE" in
    --apply)
        do_apply
        ;;
    --rollback)
        do_rollback
        ;;
    --status)
        if verify_four_assets "$TARGET_DIR" 2>/dev/null; then
            echo "BH15_STATUS=VERIFIED_9X20"
        else
            echo "BH15_STATUS=STALE_UNPATCHED"
            exit 1
        fi
        ;;
    --self-test)
        do_selftest "$2"
        ;;
    *)
        echo "Usage: $0 [--apply|--rollback|--status|--self-test <dir>]" >&2
        exit 2
        ;;
esac
