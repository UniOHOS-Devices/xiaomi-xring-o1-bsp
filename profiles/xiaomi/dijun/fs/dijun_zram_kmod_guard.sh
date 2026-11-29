#!/bin/sh
# SPDX-License-Identifier: MIT
# dijun Topic 11 v2.0 Coldboot ZRAM Module Conflict Guard (Skip xr_zram.ko)
#
# Prevents -EEXIST and node contention when Linux 6.18.65-hmos-opt4 has built-in
# CONFIG_ZRAM=y + CONFIG_CRYPTO_LZ4P=y:
#   - Uses atomic POSIX mkdir lock to serialize concurrent coldboot callers
#   - If /sys/block/zram0 OR /dev/block/zram0 is already present, skips loading
#     stock vendor_dlkm xr_zram.ko (0 insmod calls, 0 EEXIST errors)
#   - Only falls back to loading modules (zsmalloc.ko -> zram.ko -> xr_zram.ko)
#     when no built-in zram0 exists
# Strictly POSIX /bin/sh & Toybox compliant, supports --dry-run and FORCE_DRY_RUN=1.

set -eu

SYSFS_ROOT="${DIJUN_SYSFS_ROOT:-/sys}"
DEV_ROOT="${DIJUN_DEV_ROOT:-/dev}"
MOD_DIR="${DIJUN_MOD_DIR:-/vendor/lib/modules}"
INSMOD_BIN="${DIJUN_INSMOD_BIN:-insmod}"
LOCK_DIR="${DIJUN_ZRAM_GUARD_LOCK:-/dev/.dijun_zram_guard.lock}"
DRY_RUN=0

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
fi

usage() {
    cat <<'EOF'
Usage:
  dijun_zram_kmod_guard.sh [--dry-run]
  dijun_zram_kmod_guard.sh --self-test-race <mock_dir>
EOF
}

zram0_is_ready() {
    [ -d "$SYSFS_ROOT/block/zram0" ] || [ -b "$DEV_ROOT/block/zram0" ] || [ -f "$DEV_ROOT/block/zram0" ]
}

acquire_lock() {
    tries=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        tries=$((tries + 1))
        if [ "$tries" -ge 200 ]; then
            echo "ERROR: zram guard lock timeout: $LOCK_DIR" >&2
            return 1
        fi
        # Short POSIX-compatible yield without non-standard fractional sleep dependency
        :
    done
    return 0
}

release_lock() {
    rmdir "$LOCK_DIR" 2>/dev/null || true
}

guard_run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        if zram0_is_ready; then
            printf 'DRY_ZRAM_KMOD_GUARD_SKIP reason=builtin_zram0_ready skipped=xr_zram.ko eexist=0\n'
        else
            printf 'DRY_ZRAM_KMOD_GUARD_FALLBACK order=zsmalloc.ko,zram.ko,xr_zram.ko mod_dir=%s\n' "$MOD_DIR"
        fi
        return 0
    fi

    acquire_lock
    rc=0
    if zram0_is_ready; then
        printf 'ZRAM_KMOD_GUARD_SKIP reason=builtin_zram0_ready skipped=xr_zram.ko eexist=0\n'
        release_lock
        return 0
    fi

    # Built-in zram0 absent: load zsmalloc -> mainline zram.ko first
    if [ -f "$MOD_DIR/zsmalloc.ko" ]; then
        "$INSMOD_BIN" "$MOD_DIR/zsmalloc.ko" 2>/dev/null || true
    fi
    if ! zram0_is_ready && [ -f "$MOD_DIR/zram.ko" ]; then
        "$INSMOD_BIN" "$MOD_DIR/zram.ko" || rc=$?
    fi
    # Only fall back to xr_zram.ko if mainline zram.ko did not bring up zram0
    if ! zram0_is_ready && [ -f "$MOD_DIR/xr_zram.ko" ]; then
        "$INSMOD_BIN" "$MOD_DIR/xr_zram.ko" || rc=$?
    fi

    if zram0_is_ready; then
        printf 'ZRAM_KMOD_GUARD_LOADED_FALLBACK eexist=0\n'
        rc=0
    else
        printf 'ZRAM_KMOD_GUARD_NO_BACKEND rc=%s\n' "$rc"
    fi
    release_lock
    return "$rc"
}

run_selftest_race() {
    mdir="$1"
    mkdir -p "$mdir/case_builtin/sys/block/zram0" "$mdir/case_builtin/dev/block" "$mdir/case_builtin/mods" \
             "$mdir/case_fallback/sys/block" "$mdir/case_fallback/dev/block" "$mdir/case_fallback/mods" \
             "$mdir/bin"

    : > "$mdir/case_builtin/dev/block/zram0"
    : > "$mdir/case_builtin/mods/xr_zram.ko"
    : > "$mdir/case_fallback/mods/xr_zram.ko"

    # Mock insmod fails with EEXIST if called more than once or when zram0 exists
    mock_insmod="$mdir/bin/mock_insmod"
    cat > "$mock_insmod" <<'MOCK'
#!/bin/sh
set -eu
ko="$1"
if [ -d "$DIJUN_SYSFS_ROOT/block/zram0" ] || [ -e "$DIJUN_DEV_ROOT/block/zram0" ]; then
    printf 'EEXIST %s\n' "$ko" >> "$DIJUN_MOCK_INSMOD_LOG"
    exit 17
fi
printf 'LOADED %s\n' "$ko" >> "$DIJUN_MOCK_INSMOD_LOG"
mkdir -p "$DIJUN_SYSFS_ROOT/block/zram0"
: > "$DIJUN_DEV_ROOT/block/zram0"
exit 0
MOCK
    chmod 0755 "$mock_insmod"

    # Scenario 1: Built-in /dev/block/zram0 ready -> 8 concurrent callers, 0 insmod calls, 0 EEXIST
    log1="$mdir/case_builtin/insmod.log"
    : > "$log1"
    pids=""
    for i in 1 2 3 4 5 6 7 8; do
        (
            DIJUN_SYSFS_ROOT="$mdir/case_builtin/sys" \
            DIJUN_DEV_ROOT="$mdir/case_builtin/dev" \
            DIJUN_MOD_DIR="$mdir/case_builtin/mods" \
            DIJUN_INSMOD_BIN="$mock_insmod" \
            DIJUN_ZRAM_GUARD_LOCK="$mdir/case_builtin/guard.lock" \
            DIJUN_MOCK_INSMOD_LOG="$log1" \
            FORCE_DRY_RUN=0 \
            sh "$0" >/dev/null
        ) &
        pids="$pids $!"
    done
    for p in $pids; do
        wait "$p"
    done
    if [ -s "$log1" ]; then
        echo "ERROR: xr_zram.ko was loaded despite built-in zram0 ready" >&2
        cat "$log1" >&2
        return 1
    fi

    # Scenario 2: Built-in absent -> 8 concurrent callers, exactly 1 load, 0 EEXIST, 0 race
    log2="$mdir/case_fallback/insmod.log"
    : > "$log2"
    pids=""
    for i in 1 2 3 4 5 6 7 8; do
        (
            DIJUN_SYSFS_ROOT="$mdir/case_fallback/sys" \
            DIJUN_DEV_ROOT="$mdir/case_fallback/dev" \
            DIJUN_MOD_DIR="$mdir/case_fallback/mods" \
            DIJUN_INSMOD_BIN="$mock_insmod" \
            DIJUN_ZRAM_GUARD_LOCK="$mdir/case_fallback/guard.lock" \
            DIJUN_MOCK_INSMOD_LOG="$log2" \
            FORCE_DRY_RUN=0 \
            sh "$0" >/dev/null
        ) &
        pids="$pids $!"
    done
    for p in $pids; do
        wait "$p"
    done
    loaded_cnt=$(grep -c "^LOADED " "$log2" || true)
    eexist_cnt=$(grep -c "^EEXIST " "$log2" || true)
    if [ "$loaded_cnt" -ne 1 ] || [ "$eexist_cnt" -ne 0 ]; then
        echo "ERROR: fallback concurrency failed loaded=$loaded_cnt eexist=$eexist_cnt" >&2
        cat "$log2" >&2
        return 1
    fi

    # Clean up safely using explicit unlink and rmdir
    rm -f "$mdir/case_builtin/dev/block/zram0" "$mdir/case_builtin/mods/xr_zram.ko" "$log1" \
          "$mdir/case_fallback/dev/block/zram0" "$mdir/case_fallback/mods/xr_zram.ko" "$log2" \
          "$mock_insmod"
    rmdir "$mdir/case_builtin/sys/block/zram0" "$mdir/case_builtin/sys/block" "$mdir/case_builtin/sys" \
          "$mdir/case_builtin/dev/block" "$mdir/case_builtin/dev" "$mdir/case_builtin/mods" \
          "$mdir/case_builtin" \
          "$mdir/case_fallback/sys/block/zram0" "$mdir/case_fallback/sys/block" "$mdir/case_fallback/sys" \
          "$mdir/case_fallback/dev/block" "$mdir/case_fallback/dev" "$mdir/case_fallback/mods" \
          "$mdir/case_fallback" "$mdir/bin" "$mdir" 2>/dev/null || true

    printf 'ZRAM_KMOD_GUARD_RACE_SIM_PASS builtin_insmod=0 fallback_loaded=1 eexist=0 race=0\n'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --self-test-race)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            run_selftest_race "$2"
            exit 0
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

guard_run
