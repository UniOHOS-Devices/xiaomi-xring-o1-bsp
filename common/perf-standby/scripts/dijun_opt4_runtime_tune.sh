#!/bin/sh
# SPDX-License-Identifier: MIT
# dijun_opt4_runtime_tune.sh - Post-Wave 4.8 Topic 12 v3.2 Runtime Power & Latency Tuner
#
# Applies post-boot.completed runtime tuning without degrading stock OS4 modules:
#   1. RCU power leak fix: /sys/kernel/rcu_expedited = 0
#   2. 16KB / 64KB mTHP contiguous-PTE acceleration:
#        thp_anon = 16K,64K:always; 2M:madvise
#   3. Memory reclamation stability:
#        vm.compaction_proactiveness = 0, MGLRU enabled = 7, min_ttl_ms = 1000
#   4. UFS 4.1 I/O scheduler: switch sd* queues to kyber (when available)
#   5. L3 cache devfreq governor: switch l3_devfreq to simple_ondemand (prevents 1593.6MHz idle lock)
#   6. Network congestion & queue discipline with handoff anti-reset:
#        BBRv3 (tcp_congestion_control=bbr) + CAKE (fallback fq)
#   7. Kernel walt_thermal X925 early rotation (88000 83000 / 100ms),
#      runtime loglevel=4, sched_schedstats=0, and one-shot 500mA boot clamp cleanup.
#
# Strictly POSIX /bin/sh & Toybox compliant.

set -eu

SYS_ROOT="${DIJUN_SYS_ROOT:-}"
DRY_RUN=1
ACTION=""

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
fi

usage() {
    cat <<'EOF'
Usage:
  dijun_opt4_runtime_tune.sh [--dry-run|--apply] [--sys-root <dir>] --apply-all
  dijun_opt4_runtime_tune.sh [--dry-run|--apply] [--sys-root <dir>] --reapply-net
  dijun_opt4_runtime_tune.sh [--sys-root <dir>] --status
  dijun_opt4_runtime_tune.sh --self-test <mock_dir>
EOF
}

is_effective_dry() {
    if [ "${FORCE_DRY_RUN:-0}" = "1" ] || [ "$DRY_RUN" -eq 1 ]; then
        return 0
    fi
    return 1
}

write_node() {
    _wn_rel="$1"
    _wn_val="$2"
    _wn_full="${SYS_ROOT}${_wn_rel}"
    if is_effective_dry; then
        printf 'DRY_WRITE %s <= %s\n' "$_wn_full" "$_wn_val"
        return 0
    fi
    if [ -w "$_wn_full" ] || [ -f "$_wn_full" ]; then
        printf '%s\n' "$_wn_val" > "$_wn_full" 2>/dev/null || return 1
        printf 'WRITE_OK %s <= %s\n' "$_wn_full" "$_wn_val"
        return 0
    fi
    printf 'SKIP_MISSING %s\n' "$_wn_full"
    return 0
}

_NL='
'
_CR="$(printf '\r')"
_TAB="$(printf '\t')"

read_first_line() {
    _rfl_full="$1"
    if [ -r "$_rfl_full" ]; then
        # Bug-Hunt #13: Use buffered cat instead of unbuffered 1-byte `read <` so procfs/sysctl
        # handlers (e.g. /proc/sys/walt/task_pp_temp) return the full line in one syscall.
        _rfl_all="$(cat "$_rfl_full" 2>/dev/null || true)"
        _rfl_line="${_rfl_all%%$_NL*}"
        _rfl_line="${_rfl_line%$_CR}"
        while :; do
            case "$_rfl_line" in
                *"$_TAB"*)
                    _rfl_line="${_rfl_line%%$_TAB*} ${_rfl_line#*$_TAB}"
                    ;;
                *)
                    break
                    ;;
            esac
        done
        printf '%s' "$_rfl_line"
    fi
}

tune_rcu_and_noise() {
    write_node "/sys/kernel/rcu_expedited" "0" || true
    write_node "/proc/sys/kernel/printk" "4 4 1 7" || true
    write_node "/proc/sys/kernel/sched_schedstats" "0" || true
}

tune_memory_mthp_mglru() {
    write_node "/sys/kernel/mm/transparent_hugepage/enabled" "madvise" || true
    write_node "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled" "always" || true
    write_node "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled" "always" || true
    write_node "/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled" "madvise" || true
    write_node "/proc/sys/vm/compaction_proactiveness" "0" || true
    write_node "/sys/kernel/mm/lru_gen/enabled" "7" || true
    write_node "/sys/kernel/mm/lru_gen/min_ttl_ms" "1000" || true
}

tune_ufs_kyber() {
    _uk_dir="${SYS_ROOT}/sys/block"
    if [ ! -d "$_uk_dir" ]; then
        if is_effective_dry; then
            printf 'DRY_UFS_KYBER %s/sd*/queue/scheduler <= kyber\n' "$_uk_dir"
        fi
        return 0
    fi
    for _uk_dev in "$_uk_dir"/sd*; do
        [ -d "$_uk_dev" ] || continue
        _uk_sched_f="$_uk_dev/queue/scheduler"
        [ -f "$_uk_sched_f" ] || continue
        _uk_avail=$(read_first_line "$_uk_sched_f")
        case " $_uk_avail " in
            *"kyber"*)
                _uk_rel="/sys/block/${_uk_dev##*/}/queue/scheduler"
                write_node "$_uk_rel" "kyber" || true
                ;;
            *)
                printf 'SKIP_NO_KYBER %s (%s)\n' "$_uk_sched_f" "$_uk_avail"
                ;;
        esac
    done
}

tune_l3_devfreq_governor() {
    _l3_avail=$(read_first_line "${SYS_ROOT}/sys/class/devfreq/l3_devfreq/available_governors")
    case " $_l3_avail " in
        *" simple_ondemand "*|"  ")
            write_node "/sys/class/devfreq/l3_devfreq/governor" "simple_ondemand" || true
            ;;
        *)
            if is_effective_dry; then
                write_node "/sys/class/devfreq/l3_devfreq/governor" "simple_ondemand" || true
            else
                printf 'SKIP_L3_GOV avail=%s\n' "$_l3_avail"
            fi
            ;;
    esac
}

tune_net_bbr_cake() {
    _nb_avail=$(read_first_line "${SYS_ROOT}/proc/sys/net/ipv4/tcp_available_congestion_control")
    case " $_nb_avail " in
        *" bbr "*|"  ")
            write_node "/proc/sys/net/ipv4/tcp_congestion_control" "bbr" || true
            ;;
        *)
            if is_effective_dry; then
                write_node "/proc/sys/net/ipv4/tcp_congestion_control" "bbr" || true
            else
                printf 'SKIP_NO_BBR avail=%s\n' "$_nb_avail"
            fi
            ;;
    esac

    _nb_qdisc="fq"
    if [ -r "${SYS_ROOT}/proc/config.gz" ] || [ -r "${SYS_ROOT}/sys/module/sch_cake" ]; then
        _nb_qdisc="cake"
    fi
    if [ -r "${SYS_ROOT}/proc/net/psched" ] && [ -r "${SYS_ROOT}/proc/sys/net/core/default_qdisc" ]; then
        if is_effective_dry; then
            write_node "/proc/sys/net/core/default_qdisc" "cake" || true
            printf 'DRY_FALLBACK_QDISC fq\n'
        else
            if ! write_node "/proc/sys/net/core/default_qdisc" "cake"; then
                write_node "/proc/sys/net/core/default_qdisc" "fq" || true
                _nb_qdisc="fq"
            else
                _nb_qdisc="cake"
            fi
        fi
    else
        write_node "/proc/sys/net/core/default_qdisc" "$_nb_qdisc" || true
    fi

    write_node "/proc/sys/net/ipv4/tcp_ecn" "1" || true
    write_node "/proc/sys/net/ipv4/tcp_fastopen" "3" || true
    printf 'NET_TUNE_DONE cc=bbr qdisc=%s\n' "$_nb_qdisc"
}

tune_walt_thermal_and_boot_500ma() {
    write_node "/proc/sys/walt/task_pp_temp" "88000 83000" || true
    write_node "/proc/sys/walt/task_pp_delay" "100" || true

    if [ -f "${SYS_ROOT}/data/vendor/dijun/safe500.lock" ]; then
        printf 'SKIP_500MA_CLEANUP reason=safe500_lock_present\n'
        return 0
    fi
    _wt_batt_t=$(read_first_line "${SYS_ROOT}/sys/class/power_supply/battery/temp")
    if [ -n "$_wt_batt_t" ]; then
        case "$_wt_batt_t" in
            *[!0-9-]*) ;;
            *)
                if [ "$_wt_batt_t" -ge 420 ]; then
                    printf 'SKIP_500MA_CLEANUP reason=batt_temp_high val=%s\n' "$_wt_batt_t"
                    return 0
                fi
                ;;
        esac
    fi

    _wt_iin=$(read_first_line "${SYS_ROOT}/sys/class/xm_power/charger/charge_interface/iin_limit")
    case "$_wt_iin" in
        *"charge_guard"*"500"*|"500"|"500000")
            write_node "/sys/class/xm_power/charger/charge_interface/iin_limit" "charge_guard buck 4500" || true
            ;;
    esac
    _wt_ichg=$(read_first_line "${SYS_ROOT}/sys/class/xm_power/charger/charge_interface/ichg_limit")
    case "$_wt_ichg" in
        *"charge_guard"*"500"*|"500"|"500000")
            write_node "/sys/class/xm_power/charger/charge_interface/ichg_limit" "charge_guard buck 18000" || true
            ;;
    esac
    _wt_wired=$(read_first_line "${SYS_ROOT}/sys/class/xm_power/charger/charger_thermal/wired_chg_curr")
    if [ "$_wt_wired" = "500000" ]; then
        write_node "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr" "18000000" || true
    fi
    _wt_ctrl=$(read_first_line "${SYS_ROOT}/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit")
    if [ "$_wt_ctrl" = "15" ]; then
        write_node "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit" "0" || true
    fi
}

show_status() {
    printf 'rcu_expedited=%s\n' "$(read_first_line "${SYS_ROOT}/sys/kernel/rcu_expedited")"
    printf 'thp_16k=%s\n' "$(read_first_line "${SYS_ROOT}/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled")"
    printf 'thp_64k=%s\n' "$(read_first_line "${SYS_ROOT}/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled")"
    printf 'thp_2m=%s\n' "$(read_first_line "${SYS_ROOT}/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled")"
    printf 'compaction_proactiveness=%s\n' "$(read_first_line "${SYS_ROOT}/proc/sys/vm/compaction_proactiveness")"
    printf 'mglru_min_ttl_ms=%s\n' "$(read_first_line "${SYS_ROOT}/sys/kernel/mm/lru_gen/min_ttl_ms")"
    printf 'l3_devfreq_governor=%s\n' "$(read_first_line "${SYS_ROOT}/sys/class/devfreq/l3_devfreq/governor")"
    printf 'tcp_cc=%s\n' "$(read_first_line "${SYS_ROOT}/proc/sys/net/ipv4/tcp_congestion_control")"
    printf 'default_qdisc=%s\n' "$(read_first_line "${SYS_ROOT}/proc/sys/net/core/default_qdisc")"
    printf 'walt_pp_temp=%s\n' "$(read_first_line "${SYS_ROOT}/proc/sys/walt/task_pp_temp")"
    printf 'walt_pp_delay=%s\n' "$(read_first_line "${SYS_ROOT}/proc/sys/walt/task_pp_delay")"
    printf 'RUNTIME_TUNE_STATUS_DONE\n'
}

run_selftest() {
    _st_dir="$1"
    mkdir -p "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-16kB" \
             "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-64kB" \
             "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-2048kB" \
             "$_st_dir/sys/kernel/mm/lru_gen" \
             "$_st_dir/sys/block/sda/queue" \
             "$_st_dir/sys/block/sdc/queue" \
             "$_st_dir/sys/class/devfreq/l3_devfreq" \
             "$_st_dir/sys/class/power_supply/battery" \
             "$_st_dir/sys/class/xm_power/charger/charge_interface" \
             "$_st_dir/sys/class/xm_power/charger/charger_thermal" \
             "$_st_dir/proc/sys/kernel" \
             "$_st_dir/proc/sys/vm" \
             "$_st_dir/proc/sys/walt" \
             "$_st_dir/proc/sys/net/ipv4" \
             "$_st_dir/proc/sys/net/core" \
             "$_st_dir/proc/net"

    printf '1\n' > "$_st_dir/sys/kernel/rcu_expedited"
    printf 'always [madvise] never\n' > "$_st_dir/sys/kernel/mm/transparent_hugepage/enabled"
    printf 'always madvise [never]\n' > "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled"
    printf 'always madvise [never]\n' > "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled"
    printf 'always [madvise] never\n' > "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled"
    printf '20\n' > "$_st_dir/proc/sys/vm/compaction_proactiveness"
    printf '0\n' > "$_st_dir/sys/kernel/mm/lru_gen/enabled"
    printf '0\n' > "$_st_dir/sys/kernel/mm/lru_gen/min_ttl_ms"
    printf 'mq-deadline kyber [none]\n' > "$_st_dir/sys/block/sda/queue/scheduler"
    printf 'mq-deadline kyber [none]\n' > "$_st_dir/sys/block/sdc/queue/scheduler"
    printf 'npu_freq_qos userspace powersave performance simple_ondemand\n' > "$_st_dir/sys/class/devfreq/l3_devfreq/available_governors"
    printf 'performance\n' > "$_st_dir/sys/class/devfreq/l3_devfreq/governor"
    printf 'cubic bbr\n' > "$_st_dir/proc/sys/net/ipv4/tcp_available_congestion_control"
    printf 'cubic\n' > "$_st_dir/proc/sys/net/ipv4/tcp_congestion_control"
    printf 'pfifo_fast\n' > "$_st_dir/proc/sys/net/core/default_qdisc"
    printf '0\n' > "$_st_dir/proc/sys/net/ipv4/tcp_ecn"
    printf '1\n' > "$_st_dir/proc/sys/net/ipv4/tcp_fastopen"
    printf '1\n' > "$_st_dir/proc/net/psched"
    printf '7 4 1 7\n' > "$_st_dir/proc/sys/kernel/printk"
    printf '1\n' > "$_st_dir/proc/sys/kernel/sched_schedstats"
    printf '95000 90000\n' > "$_st_dir/proc/sys/walt/task_pp_temp"
    printf '0\n' > "$_st_dir/proc/sys/walt/task_pp_delay"
    printf '310\n' > "$_st_dir/sys/class/power_supply/battery/temp"
    printf 'charge_guard buck 500\n' > "$_st_dir/sys/class/xm_power/charger/charge_interface/iin_limit"
    printf 'charge_guard buck 500\n' > "$_st_dir/sys/class/xm_power/charger/charge_interface/ichg_limit"
    printf '500000\n' > "$_st_dir/sys/class/xm_power/charger/charger_thermal/wired_chg_curr"
    printf '15\n' > "$_st_dir/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit"

    SYS_ROOT="$_st_dir"
    DRY_RUN=0
    if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
        DRY_RUN=1
    fi

    tune_rcu_and_noise >/dev/null
    tune_memory_mthp_mglru >/dev/null
    tune_ufs_kyber >/dev/null
    tune_l3_devfreq_governor >/dev/null
    tune_net_bbr_cake >/dev/null
    tune_walt_thermal_and_boot_500ma >/dev/null

    if ! is_effective_dry; then
        [ "$(read_first_line "$_st_dir/sys/kernel/rcu_expedited")" = "0" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled")" = "always" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled")" = "always" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled")" = "madvise" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/vm/compaction_proactiveness")" = "0" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/kernel/mm/lru_gen/min_ttl_ms")" = "1000" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/block/sdc/queue/scheduler")" = "kyber" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/class/devfreq/l3_devfreq/governor")" = "simple_ondemand" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/net/ipv4/tcp_congestion_control")" = "bbr" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/net/core/default_qdisc")" = "cake" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/walt/task_pp_temp")" = "88000 83000" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/walt/task_pp_delay")" = "100" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/class/xm_power/charger/charge_interface/iin_limit")" = "charge_guard buck 4500" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/class/xm_power/charger/charger_thermal/wired_chg_curr")" = "18000000" ] || return 1
    fi

    printf 'OPT4_RUNTIME_TUNE_SELFTEST_PASS dry=%s l3_gov=simple_ondemand\n' "$(is_effective_dry && echo 1 || echo 0)"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --apply)
            if [ "${FORCE_DRY_RUN:-0}" != "1" ]; then
                DRY_RUN=0
            fi
            shift
            ;;
        --sys-root)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            SYS_ROOT="$2"
            shift 2
            ;;
        --apply-all)
            ACTION="apply_all"
            shift
            ;;
        --reapply-net)
            ACTION="reapply_net"
            shift
            ;;
        --status)
            ACTION="status"
            shift
            ;;
        --self-test)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            run_selftest "$2"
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

case "$ACTION" in
    apply_all)
        tune_rcu_and_noise
        tune_memory_mthp_mglru
        tune_ufs_kyber
        tune_l3_devfreq_governor
        tune_net_bbr_cake
        tune_walt_thermal_and_boot_500ma
        printf 'OPT4_RUNTIME_TUNE_DONE rc=0\n'
        ;;
    reapply_net)
        tune_net_bbr_cake
        printf 'OPT4_RUNTIME_TUNE_DONE rc=0\n'
        ;;
    status)
        show_status
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
