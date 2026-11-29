#!/bin/sh
# SPDX-License-Identifier: MIT
# dijun Topic 11 v2.0 External Container (/data/dijun-ext/*.erofs) Mount &
# FUSE_PASSTHROUGH Cooperative Wiring Controller
#
# - Mounts /data/dijun-ext/*.erofs via Linux 6.18.65 CONFIG_EROFS_FS_BACKED_BY_FILE=y
#   (zero loop device, zero double PageCache on zero-compression /data F2FS v2)
# - Publishes/verifies /data/virt_service/ipc_run/fuse_passthrough.conf matching
#   anco_fuse_passthrough.patch ABI (CONFIG_FUSE_PASSTHROUGH=y, max_stack_depth=2)
# - Strictly POSIX /bin/sh & Toybox compliant, supports --dry-run and FORCE_DRY_RUN=1.

set -eu

SYSROOT="${DIJUN_SYSROOT:-/}"
MOUNT_BIN="${DIJUN_MOUNT_BIN:-mount}"
LOSETUP_BIN="${DIJUN_LOSETUP_BIN:-losetup}"
DRY_RUN=0

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
fi

usage() {
    cat <<'EOF'
Usage:
  dijun_ext_erofs_mount.sh [--dry-run] --mount <img_path> <mnt_point>
  dijun_ext_erofs_mount.sh [--dry-run] --probe-fuse-passthrough [--write-conf]
  dijun_ext_erofs_mount.sh --self-test <mock_dir>
EOF
}

join_root() {
    rel="$1"
    if [ "$SYSROOT" = "/" ]; then
        printf '%s\n' "$rel"
    else
        printf '%s%s\n' "${SYSROOT%/}" "$rel"
    fi
}

validate_ext_image_path() {
    img="$1"
    case "$img" in
        *..*)
            echo "ERROR: path traversal rejected: $img" >&2
            return 1
            ;;
        *.erofs)
            return 0
            ;;
        *)
            echo "ERROR: container image must end with .erofs: $img" >&2
            return 1
            ;;
    esac
}

mount_backed_by_file() {
    img="$1"
    mnt="$2"
    validate_ext_image_path "$img"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'DRY_MOUNT_EROFS_BACKED_BY_FILE img=%s mnt=%s opts=ro,nodev loop_used=0\n' "$img" "$mnt"
        return 0
    fi

    if [ ! -f "$img" ]; then
        echo "ERROR: container image missing: $img" >&2
        return 1
    fi
    mkdir -p "$mnt"

    # Primary path: Linux 6.18 CONFIG_EROFS_FS_BACKED_BY_FILE=y direct file mount (0 loop)
    if "$MOUNT_BIN" -t erofs -o ro,nodev "$img" "$mnt" 2>/dev/null; then
        printf 'EROFS_MOUNT_OK mode=backed_by_file loop_used=0 img=%s mnt=%s\n' "$img" "$mnt"
        return 0
    fi

    # Fallback path only if running on legacy kernel without BACKED_BY_FILE
    if command -v "$LOSETUP_BIN" >/dev/null 2>&1; then
        ldev=$("$LOSETUP_BIN" -f --show -r "$img")
        if "$MOUNT_BIN" -t erofs -o ro,nodev "$ldev" "$mnt"; then
            printf 'EROFS_MOUNT_OK mode=loop_fallback loop_used=1 dev=%s img=%s mnt=%s\n' "$ldev" "$img" "$mnt"
            return 0
        fi
        "$LOSETUP_BIN" -d "$ldev" 2>/dev/null || true
    fi
    echo "ERROR: failed to mount EROFS container: $img" >&2
    return 1
}

probe_fuse_passthrough() {
    write_conf="$1"
    p_dev=$(join_root "/dev/fuse")
    p_fs=$(join_root "/proc/filesystems")
    p_param=$(join_root "/sys/module/fuse/parameters/passthrough")
    p_stack=$(join_root "/sys/fs/fuse/max_stack_depth")
    p_conf=$(join_root "/data/virt_service/ipc_run/fuse_passthrough.conf")

    dev_ok=0
    fs_ok=0
    pt_ok=0
    depth=0

    [ -e "$p_dev" ] && dev_ok=1
    if [ -r "$p_fs" ] && grep -qaE '(^|[[:space:]])fuse$' "$p_fs"; then
        fs_ok=1
    fi
    if [ -r "$p_param" ]; then
        pv=$(head -n 1 "$p_param" 2>/dev/null || true)
        case "$pv" in
            Y*|y*|1*) pt_ok=1 ;;
        esac
    elif [ "$dev_ok" -eq 1 ] && [ "$fs_ok" -eq 1 ]; then
        # Linux 6.18 built-in CONFIG_FUSE_PASSTHROUGH=y without module sysfs param
        pt_ok=1
    fi
    if [ -r "$p_stack" ]; then
        depth=$(head -n 1 "$p_stack" 2>/dev/null || echo 0)
        case "$depth" in
            ''|*[!0-9]*) depth=0 ;;
        esac
        if [ "$depth" -gt 2 ]; then
            depth=2
        fi
    elif [ "$pt_ok" -eq 1 ]; then
        depth=2
    fi

    avail=0
    enable_str="false"
    if [ "$dev_ok" -eq 1 ] && [ "$fs_ok" -eq 1 ] && [ "$pt_ok" -eq 1 ] && [ "$depth" -gt 0 ]; then
        avail=1
        enable_str="true"
    fi

    if [ "$write_conf" -eq 1 ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            printf 'DRY_WRITE_FUSE_CONF path=%s enable=%s available=%s max_stack_depth=%s\n' \
                "$p_conf" "$enable_str" "$avail" "$depth"
        else
            mkdir -p "$(dirname "$p_conf")"
            tmp_c="${p_conf}.tmp.$$"
            cat > "$tmp_c" <<EOF
persist.sys.fuse.passthrough.enable=$enable_str
fuse_passthrough_available=$avail
fuse_max_stack_depth=$depth
fallback_mode=ms_bind_or_std_fuse
EOF
            chmod 0644 "$tmp_c"
            mv "$tmp_c" "$p_conf"
        fi
    fi

    printf 'FUSE_PASSTHROUGH_PROBE dev=%s fs=%s param=%s max_stack_depth=%s available=%s\n' \
        "$dev_ok" "$fs_ok" "$pt_ok" "$depth" "$avail"
}

run_selftest() {
    mdir="$1"
    mkdir -p "$mdir/dev" "$mdir/proc" "$mdir/sys/fs/fuse" \
             "$mdir/data/dijun-ext" "$mdir/mnt/cont" "$mdir/bin"
    : > "$mdir/dev/fuse"
    printf 'nodev\tfuse\n\terofs\n\tf2fs\n' > "$mdir/proc/filesystems"
    printf '2\n' > "$mdir/sys/fs/fuse/max_stack_depth"
    : > "$mdir/data/dijun-ext/anco_os4_gms_rootfs.erofs"

    mock_mnt="$mdir/bin/mock_mount"
    mock_log="$mdir/mock_mount.log"
    cat > "$mock_mnt" <<'MOCK'
#!/bin/sh
printf '%s\n' "$*" > "$DIJUN_MOCK_MOUNT_LOG"
exit 0
MOCK
    chmod 0755 "$mock_mnt"

    SYSROOT="$mdir"
    MOUNT_BIN="$mock_mnt"
    DIJUN_MOCK_MOUNT_LOG="$mock_log"
    export DIJUN_MOCK_MOUNT_LOG
    DRY_RUN=0

    out_m=$(mount_backed_by_file "$mdir/data/dijun-ext/anco_os4_gms_rootfs.erofs" "$mdir/mnt/cont")
    case "$out_m" in
        *"mode=backed_by_file loop_used=0"*) ;;
        *) echo "ERROR: expected backed_by_file mount, got: $out_m" >&2; return 1 ;;
    esac
    got_m=$(cat "$mock_log")
    case "$got_m" in
        "-t erofs -o ro,nodev"*) ;;
        *) echo "ERROR: unexpected mount args: $got_m" >&2; return 1 ;;
    esac

    out_f=$(probe_fuse_passthrough 1)
    case "$out_f" in
        *"available=1"*) ;;
        *) echo "ERROR: expected fuse passthrough available=1, got: $out_f" >&2; return 1 ;;
    esac
    conf_p="$mdir/data/virt_service/ipc_run/fuse_passthrough.conf"
    grep -q "^persist.sys.fuse.passthrough.enable=true$" "$conf_p"
    grep -q "^fuse_max_stack_depth=2$" "$conf_p"

    # Negative check: path traversal rejected
    if validate_ext_image_path "/data/dijun-ext/../evil.erofs" >/dev/null 2>&1; then
        echo "ERROR: path traversal was not rejected" >&2
        return 1
    fi

    # Safe cleanup using explicit unlink and rmdir
    rm -f "$mdir/dev/fuse" "$mdir/proc/filesystems" "$mdir/sys/fs/fuse/max_stack_depth" \
          "$mdir/data/dijun-ext/anco_os4_gms_rootfs.erofs" "$mock_mnt" "$mock_log" "$conf_p"
    rmdir "$mdir/data/virt_service/ipc_run" "$mdir/data/virt_service" "$mdir/data/dijun-ext" "$mdir/data" \
          "$mdir/sys/fs/fuse" "$mdir/sys/fs" "$mdir/sys" "$mdir/proc" "$mdir/dev" \
          "$mdir/mnt/cont" "$mdir/mnt" "$mdir/bin" "$mdir" 2>/dev/null || true

    printf 'EXT_EROFS_FUSE_PT_SELFTEST_PASS\n'
}

ACTION=""
IMG_ARG=""
MNT_ARG=""
WRITE_CONF=0
ST_DIR=""

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --mount)
            [ $# -ge 3 ] || { usage >&2; exit 2; }
            ACTION="mount"
            IMG_ARG="$2"
            MNT_ARG="$3"
            shift 3
            ;;
        --probe-fuse-passthrough)
            ACTION="probe"
            shift
            ;;
        --write-conf)
            WRITE_CONF=1
            shift
            ;;
        --self-test)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            ACTION="selftest"
            ST_DIR="$2"
            shift 2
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

case "$ACTION" in
    mount)
        mount_backed_by_file "$IMG_ARG" "$MNT_ARG"
        ;;
    probe)
        probe_fuse_passthrough "$WRITE_CONF"
        ;;
    selftest)
        run_selftest "$ST_DIR"
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
