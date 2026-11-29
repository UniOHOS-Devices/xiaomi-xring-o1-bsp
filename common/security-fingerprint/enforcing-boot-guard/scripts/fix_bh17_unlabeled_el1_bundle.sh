#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -u
export PATH="/system/bin:/vendor/bin:/bin:/usr/bin"
printf '0\n' > /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || true
printf '0\n' > /sys/class/mi_display/disp-DSI-0/doze_brightness 2>/dev/null || true

echo "=== BUG-HUNT #17 FAST BATCHED XATTR REPAIR (UNLABELED ONLY IN /data/app/el1/bundle) ==="
echo "DATE=$(date '+%Y-%m-%d %H:%M:%S') UPTIME=$(cat /proc/uptime)"
ls -ldZ /data/app/el1 /data/app/el1/bundle /data/app/el1/bundle/0 /data/app/el1/bundle/100 /data/app/el1/bundle/public /data/app/el1/bundle/public/com.ohos.sceneboard 2>&1
ls -ldZ /data/app/el1/bundle/public/com.huawei.hmos.arkwebcore/libs/arm64 2>&1 || true

# Fast: list all directories up to depth 4 in one ls -ldZ batch via xargs, filter unlabeled, chcon in batches!
find /data/app/el1/bundle -maxdepth 4 -type d 2>/dev/null | xargs ls -ldZ 2>/dev/null | grep 'u:object_r:unlabeled:s0' > /data/local/tmp/_fv21_unl_dirs.txt
UNL_DIR_CNT=$(wc -l < /data/local/tmp/_fv21_unl_dirs.txt 2>/dev/null || echo 0)
echo "REMAINING_UNLABELED_DIRS_BEFORE=$UNL_DIR_CNT"

# Extract path (always starts with /data/app/el1/bundle) using sed (never awk/tr/sed -i)
sed -n 's|.*\(/data/app/el1/bundle.*\)|\1|p' /data/local/tmp/_fv21_unl_dirs.txt > /data/local/tmp/_fv21_unl_paths.txt
if [ -s /data/local/tmp/_fv21_unl_paths.txt ]; then
    grep -v '/com.huawei.hmos.arkwebcore/libs/arm64' /data/local/tmp/_fv21_unl_paths.txt | xargs chcon u:object_r:data_app_el1_file:s0 2>/dev/null || true
    grep '/com.huawei.hmos.arkwebcore/libs/arm64' /data/local/tmp/_fv21_unl_paths.txt | xargs chcon u:object_r:data_app_el1_arkweb_libs_arm64_file:s0 2>/dev/null || true
fi

# Also check any unlabeled regular files directly inside com.ohos.sceneboard and top-level public bundles (depth 3)
find /data/app/el1/bundle/public/com.ohos.sceneboard -maxdepth 3 2>/dev/null | xargs ls -ldZ 2>/dev/null | grep 'u:object_r:unlabeled:s0' | sed -n 's|.*\(/data/app/el1/bundle.*\)|\1|p' > /data/local/tmp/_fv21_scb_unl.txt
SCB_UNL_CNT=$(wc -l < /data/local/tmp/_fv21_scb_unl.txt 2>/dev/null || echo 0)
echo "SCENEBOARD_REMAINING_UNLABELED_BEFORE=$SCB_UNL_CNT"
if [ -s /data/local/tmp/_fv21_scb_unl.txt ]; then
    xargs chcon u:object_r:data_app_el1_file:s0 < /data/local/tmp/_fv21_scb_unl.txt 2>/dev/null || true
fi

# Verify post-repair counts
AFTER_DIR_CNT=$(find /data/app/el1/bundle -maxdepth 4 -type d 2>/dev/null | xargs ls -ldZ 2>/dev/null | grep -c 'u:object_r:unlabeled:s0' || true)
AFTER_PUB_CNT=$(ls -laZ /data/app/el1/bundle/public 2>/dev/null | grep -c 'u:object_r:unlabeled:s0' || true)
AFTER_SCB_CNT=$(find /data/app/el1/bundle/public/com.ohos.sceneboard -maxdepth 3 2>/dev/null | xargs ls -ldZ 2>/dev/null | grep -c 'u:object_r:unlabeled:s0' || true)
echo "POST_UNLABELED_DIRS_DEPTH4=$AFTER_DIR_CNT"
echo "POST_PUBLIC_UNLABELED_COUNT=$AFTER_PUB_CNT"
echo "POST_SCENEBOARD_UNLABELED_COUNT=$AFTER_SCB_CNT"
echo "POST_BUNDLE_Z:"
ls -ldZ /data/app/el1 /data/app/el1/bundle /data/app/el1/bundle/0 /data/app/el1/bundle/100 /data/app/el1/bundle/public /data/app/el1/bundle/public/com.ohos.sceneboard 2>&1
ls -ldZ /data/app/el1/bundle/public/com.huawei.hmos.arkwebcore/libs/arm64 2>&1 || true
echo "POST_USERAUTH_SHA=$(sha256sum /data/chipset/el1/userauth/userauth_db.bin 2>/dev/null | cut -d' ' -f1 || echo NA)"
echo "POST_OLED BRI=$(cat /sys/class/backlight/panel0-backlight/brightness) ACTUAL=$(cat /sys/class/backlight/panel0-backlight/actual_brightness) DSI=$(cat /sys/class/drm/card0-DSI-1/enabled)"
rm -f /data/local/tmp/_fv21_unl_dirs.txt /data/local/tmp/_fv21_unl_paths.txt /data/local/tmp/_fv21_scb_unl.txt
sync
echo "=== BH17_XATTR_REPAIR_DONE ==="
