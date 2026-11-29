/* SPDX-License-Identifier: MIT */
/*
 * Strictly Read-Only BatteryInterface 2.0 implementation for Xiaomi 15S Pro (dijun).
 * Zero /sys writes; SetChargingLimit and SetBatteryConfig remain memory-only safe no-ops.
 */

#include "battery_interface_impl.h"

#include <errno.h>
#ifndef DIJUN_HOST_TEST
#include <linux/netlink.h>
#endif
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/eventfd.h>
#ifndef DIJUN_HOST_TEST
#include <sys/socket.h>
#endif
#include <unistd.h>

#include "hilog_compat.h"

namespace OHOS {
namespace HDI {
namespace Battery {
namespace V2_0 {

namespace {
constexpr const char* kLogTag = "DijunBatteryRo";
constexpr const char* kBuildId = DIJUN_BATT_BUILD_TAG;
#ifdef DIJUN_HOST_TEST
constexpr int kRapidTimeoutMs = 20;
constexpr int kPollTimeoutMs = 40;
#else
constexpr int kRapidTimeoutMs = 200;
constexpr int kPollTimeoutMs = 1000;
#endif

int OpenOptionalUeventSocket()
{
#ifdef DIJUN_HOST_TEST
    return -1;
#else
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (fd < 0)
        return -1;
    int rcvbuf = 256 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct sockaddr_nl addr{};
    addr.nl_family = AF_NETLINK;
    addr.nl_groups = 1U;
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
#endif
}

#ifndef DIJUN_HOST_TEST
bool IsPowerSupplyUevent(const char* buf, ssize_t len)
{
    if (buf == nullptr || len <= 0)
        return false;
    ssize_t off = 0;
    while (off < len) {
        const char* line = buf + off;
        size_t slen = strnlen(line, static_cast<size_t>(len - off));
        if (slen > 0) {
            if (strstr(line, "SUBSYSTEM=power_supply") != nullptr ||
                strstr(line, "SUBSYSTEM=subpmic-battery") != nullptr ||
                strstr(line, "SUBSYSTEM=typec") != nullptr ||
                strstr(line, "POWER_SUPPLY_") != nullptr) {
                return true;
            }
        }
        off += static_cast<ssize_t>(slen) + 1;
    }
    return false;
}
#endif

int32_t AbsDiffI32(int32_t a, int32_t b)
{
    int64_t d = static_cast<int64_t>(a) - static_cast<int64_t>(b);
    return static_cast<int32_t>(d < 0 ? -d : d);
}
} // namespace

BatteryInterfaceImpl::BatteryInterfaceImpl()
    : worker_thread_{},
      wake_efd_(-1),
      uevent_fd_(-1),
      worker_running_(false),
      stop_requested_(false),
      force_initial_push_(false),
      has_last_snap_(false)
{
    pthread_mutex_init(&mtx_, nullptr);
    memset(&last_snap_, 0, sizeof(last_snap_));
}

BatteryInterfaceImpl::~BatteryInterfaceImpl()
{
    StopMonitor();
    pthread_mutex_destroy(&mtx_);
}

int32_t BatteryInterfaceImpl::Init()
{
    DIJUN_LOGI(kLogTag, "%{public}s initialized (100%% read-only)", kBuildId);
    return HDF_SUCCESS;
}

void BatteryInterfaceImpl::WakeMonitorLocked()
{
    if (wake_efd_ >= 0) {
        uint64_t one = 1;
        ssize_t unused = write(wake_efd_, &one, sizeof(one));
        (void)unused;
    }
}

int32_t BatteryInterfaceImpl::StartMonitorLocked()
{
    if (worker_running_)
        return HDF_SUCCESS;

    if (wake_efd_ < 0) {
        wake_efd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wake_efd_ < 0)
            return HDF_FAILURE;
    }
    if (uevent_fd_ < 0) {
        uevent_fd_ = OpenOptionalUeventSocket();
    }

    stop_requested_ = false;
    int rc = pthread_create(&worker_thread_, nullptr, &BatteryInterfaceImpl::MonitorThreadEntry, this);
    if (rc != 0) {
        if (uevent_fd_ >= 0) {
            close(uevent_fd_);
            uevent_fd_ = -1;
        }
        close(wake_efd_);
        wake_efd_ = -1;
        return HDF_FAILURE;
    }
    worker_running_ = true;
    return HDF_SUCCESS;
}

void BatteryInterfaceImpl::StopMonitor()
{
    bool need_join = false;
    pthread_t tid{};

    pthread_mutex_lock(&mtx_);
    if (worker_running_) {
        stop_requested_ = true;
        WakeMonitorLocked();
        tid = worker_thread_;
        need_join = true;
    }
    callback_ = nullptr;
    pthread_mutex_unlock(&mtx_);

    if (need_join) {
        pthread_join(tid, nullptr);
    }

    pthread_mutex_lock(&mtx_);
    worker_running_ = false;
    if (uevent_fd_ >= 0) {
        close(uevent_fd_);
        uevent_fd_ = -1;
    }
    if (wake_efd_ >= 0) {
        close(wake_efd_);
        wake_efd_ = -1;
    }
    pthread_mutex_unlock(&mtx_);
}

void* BatteryInterfaceImpl::MonitorThreadEntry(void* arg)
{
    auto* self = static_cast<BatteryInterfaceImpl*>(arg);
    if (self != nullptr) {
        self->MonitorLoop();
    }
    return nullptr;
}

bool BatteryInterfaceImpl::SnapshotChanged(const DijunBatteryRoSnapshot& a, const DijunBatteryRoSnapshot& b)
{
    if (a.capacity != b.capacity ||
        a.raw_capacity != b.raw_capacity ||
        a.charge_limit_pct != b.charge_limit_pct ||
        a.bypass_active != b.bypass_active ||
        a.wireless_revchg_active != b.wireless_revchg_active ||
        a.health_state != b.health_state ||
        a.plugged_type != b.plugged_type ||
        a.charge_state != b.charge_state ||
        a.charge_type != b.charge_type ||
        a.icon_type != b.icon_type ||
        a.display_power_mw != b.display_power_mw ||
        a.is_turbo != b.is_turbo ||
        a.temperature_tenth_c != b.temperature_tenth_c ||
        a.present != b.present) {
        return true;
    }
    if ((a.plugged_max_volt_uv == 0) != (b.plugged_max_volt_uv == 0) ||
        (a.plugged_max_curr_ua == 0) != (b.plugged_max_curr_ua == 0)) {
        return true;
    }
    if (AbsDiffI32(a.voltage_uv, b.voltage_uv) >= 25000 ||
        AbsDiffI32(a.current_now_ua, b.current_now_ua) >= 150000 ||
        AbsDiffI32(a.current_avg_ua, b.current_avg_ua) >= 150000) {
        return true;
    }
    return false;
}

void BatteryInterfaceImpl::FillBatteryInfo(const DijunBatteryRoSnapshot& snap, BatteryInfo& outInfo)
{
    outInfo.capacity = snap.capacity;
    outInfo.voltage = snap.voltage_uv;
    outInfo.temperature = snap.temperature_tenth_c;
    outInfo.healthState = snap.health_state;
    outInfo.pluggedType = snap.plugged_type;
    outInfo.pluggedMaxCurrent = snap.plugged_max_curr_ua;
    outInfo.pluggedMaxVoltage = snap.plugged_max_volt_uv;
    outInfo.chargeState = snap.charge_state;
    outInfo.chargeCounter = snap.charge_counter_uah;
    outInfo.totalEnergy = snap.total_energy_uah;
    outInfo.curAverage = snap.current_avg_ua;
    outInfo.curNow = snap.current_now_ua;
    outInfo.remainEnergy = snap.remain_energy_uah;
    outInfo.present = snap.present;
    outInfo.technology = snap.technology[0] ? snap.technology : "Li-poly";
    outInfo.uevent.clear();
}

void BatteryInterfaceImpl::EmitFastChargeUiEvents(const sptr<IBatteryCallback>& cb,
                                                  const DijunBatteryRoSnapshot& cur,
                                                  bool sendTurbo)
{
    if (cb == nullptr)
        return;
    BatteryInfo ev{};
    FillBatteryInfo(cur, ev);
    ev.uevent = "UI_ICON_TYPE=" + std::to_string(cur.icon_type) + "$sendcommonevent";
    cb->Update(ev);
    ev.uevent = "UI_MAX_POWER=" + std::to_string(cur.display_power_mw) + "$sendcommonevent";
    cb->Update(ev);
    if (sendTurbo && cur.is_turbo != 0) {
        ev.uevent = "BMS_EVT=TURBO_CHARGE$sendcommonevent";
        cb->Update(ev);
    }
}

void BatteryInterfaceImpl::MonitorLoop()
{
    int rapid_ticks_left = 0;

    for (;;) {
        pthread_mutex_lock(&mtx_);
        if (stop_requested_) {
            pthread_mutex_unlock(&mtx_);
            break;
        }
        sptr<IBatteryCallback> cb = callback_;
        bool push_initial = force_initial_push_;
        force_initial_push_ = false;
        int efd = wake_efd_;
        int nlfd = uevent_fd_;
        bool had_prev = has_last_snap_;
        DijunBatteryRoSnapshot prev = last_snap_;
        pthread_mutex_unlock(&mtx_);

        DijunBatteryRoSnapshot cur{};
        dijun_battery_ro_sample(&cur);

        bool plug_edge = had_prev && (prev.plugged_type != cur.plugged_type);
        if (plug_edge && cur.plugged_type != 0) {
            rapid_ticks_left = 20; /* 4s rapid window for PD_PPS / super-charge handshake */
        }

        bool should_notify = push_initial || !had_prev || SnapshotChanged(prev, cur);
        if (should_notify && cb != nullptr) {
            BatteryInfo info{};
            FillBatteryInfo(cur, info);
            cb->Update(info);

            bool ui_changed = (push_initial && cur.plugged_type != 0) ||
                              (!had_prev && cur.plugged_type != 0) ||
                              (had_prev && (prev.plugged_type != cur.plugged_type ||
                                            prev.charge_type != cur.charge_type ||
                                            prev.icon_type != cur.icon_type ||
                                            prev.display_power_mw != cur.display_power_mw));
            if (ui_changed) {
                bool send_turbo = (cur.is_turbo != 0) && (!had_prev || prev.is_turbo == 0 || push_initial);
                EmitFastChargeUiEvents(cb, cur, send_turbo);
            }
        }

        pthread_mutex_lock(&mtx_);
        last_snap_ = cur;
        has_last_snap_ = true;
        pthread_mutex_unlock(&mtx_);

        int timeout_ms = (rapid_ticks_left > 0) ? kRapidTimeoutMs : kPollTimeoutMs;
        if (rapid_ticks_left > 0)
            rapid_ticks_left--;

        if (efd >= 0) {
            struct pollfd pfds[2]{};
            nfds_t nfds = 0;
            pfds[nfds].fd = efd;
            pfds[nfds].events = POLLIN;
            nfds++;
            if (nlfd >= 0) {
                pfds[nfds].fd = nlfd;
                pfds[nfds].events = POLLIN;
                nfds++;
            }
            int pr = poll(pfds, nfds, timeout_ms);
            if (pr > 0) {
                if ((pfds[0].revents & POLLIN) != 0) {
                    uint64_t val = 0;
                    while (read(efd, &val, sizeof(val)) > 0) {
                    }
                }
#ifndef DIJUN_HOST_TEST
                if (nlfd >= 0 && nfds > 1 && (pfds[1].revents & POLLIN) != 0) {
                    char nlbuf[2048];
                    bool saw_batt_uevent = false;
                    for (;;) {
                        ssize_t n = recv(nlfd, nlbuf, sizeof(nlbuf) - 1, MSG_DONTWAIT);
                        if (n <= 0)
                            break;
                        nlbuf[n] = '\0';
                        if (IsPowerSupplyUevent(nlbuf, n))
                            saw_batt_uevent = true;
                    }
                    if (saw_batt_uevent)
                        rapid_ticks_left = 20;
                }
#endif
            }
        } else {
            usleep(static_cast<useconds_t>(timeout_ms) * 1000u);
        }
    }
}

int32_t BatteryInterfaceImpl::Register(const sptr<IBatteryCallback>& event)
{
    if (event == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    pthread_mutex_lock(&mtx_);
    callback_ = event;
    force_initial_push_ = true;
    int32_t rc = StartMonitorLocked();
    if (rc == HDF_SUCCESS) {
        WakeMonitorLocked();
    }
    pthread_mutex_unlock(&mtx_);
    return rc;
}

int32_t BatteryInterfaceImpl::UnRegister()
{
    StopMonitor();
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::ChangePath(const std::string& path)
{
    DIJUN_LOGI(kLogTag, "%{public}s ChangePath path=%{public}s", kBuildId, path.c_str());
    dijun_battery_ro_set_battery_dir(path.c_str());
    pthread_mutex_lock(&mtx_);
    has_last_snap_ = false;
    WakeMonitorLocked();
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetCapacity(int32_t& capacity)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    capacity = snap.capacity;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetVoltage(int32_t& voltage)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    voltage = snap.voltage_uv;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetTemperature(int32_t& temperature)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    temperature = snap.temperature_tenth_c;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetHealthState(BatteryHealthState& healthState)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    healthState = static_cast<BatteryHealthState>(snap.health_state);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetPluggedType(BatteryPluggedType& pluggedType)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    pluggedType = static_cast<BatteryPluggedType>(snap.plugged_type);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetChargeState(BatteryChargeState& chargeState)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    chargeState = static_cast<BatteryChargeState>(snap.charge_state);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetPresent(bool& present)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    present = (snap.present != 0);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetTechnology(std::string& technology)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    technology = snap.technology[0] ? snap.technology : "Li-poly";
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetTotalEnergy(int32_t& totalEnergy)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    totalEnergy = snap.total_energy_uah;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetCurrentAverage(int32_t& curAverage)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    curAverage = snap.current_avg_ua;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetCurrentNow(int32_t& curNow)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    curNow = snap.current_now_ua;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetRemainEnergy(int32_t& remainEnergy)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    remainEnergy = snap.remain_energy_uah;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetBatteryInfo(BatteryInfo& info)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    FillBatteryInfo(snap, info);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::SetChargingLimit(const std::vector<ChargingLimit>& chargingLimit)
{
    if (chargingLimit.size() > 32) {
        return HDF_ERR_INVALID_PARAM;
    }
    /* Strict read-only mode: record advisory limits in memory only; never touch /sys charger nodes */
    pthread_mutex_lock(&mtx_);
    advisory_limits_ = chargingLimit;
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetChargeType(ChargeType& type)
{
    DijunBatteryRoSnapshot snap{};
    dijun_battery_ro_sample(&snap);
    type = static_cast<ChargeType>(snap.charge_type);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::SetBatteryConfig(const std::string& sceneName, const std::string& value)
{
    if (sceneName.empty() || sceneName.size() > 128 || value.size() > 512) {
        return HDF_ERR_INVALID_PARAM;
    }
#ifdef DIJUN_HOST_TEST
    if (sceneName == "__dijun_test_sysroot") {
        dijun_battery_ro_set_sysroot(value.c_str());
        pthread_mutex_lock(&mtx_);
        has_last_snap_ = false;
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return HDF_SUCCESS;
    }
#endif
    /* Memory-only configuration mirror; zero kernel sysfs writes */
    pthread_mutex_lock(&mtx_);
    bool updated = false;
    for (auto& kv : config_kv_) {
        if (kv.first == sceneName) {
            kv.second = value;
            updated = true;
            break;
        }
    }
    if (!updated && config_kv_.size() < 32) {
        config_kv_.push_back(std::make_pair(sceneName, value));
    }
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetBatteryConfig(const std::string& sceneName, std::string& value)
{
    if (sceneName.empty()) {
        return HDF_ERR_INVALID_PARAM;
    }
    const char* sc = sceneName.c_str();
    if (strcasecmp(sc, "build_tag") == 0) {
        value = kBuildId;
        return HDF_SUCCESS;
    }
    if (strcasecmp(sc, "mode") == 0) {
        value = "read_only";
        return HDF_SUCCESS;
    }
    if (strcasecmp(sc, "charger_type") == 0 ||
        strcasecmp(sc, "icon_type") == 0 ||
        strcasecmp(sc, "max_power") == 0 ||
        strcasecmp(sc, "display_max_power") == 0 ||
        strcasecmp(sc, "inner_max_power") == 0 ||
        strcasecmp(sc, "soc_decimal") == 0 ||
        strcasecmp(sc, "turbo_status") == 0 ||
        strcasecmp(sc, "raw_capacity") == 0 ||
        strcasecmp(sc, "charge_limit_pct") == 0 ||
        strcasecmp(sc, "ui_normalized") == 0 ||
        strcasecmp(sc, "bypass_active") == 0 ||
        strcasecmp(sc, "wireless_revchg_state") == 0 ||
        strcasecmp(sc, "battery_health_pct") == 0 ||
        strcasecmp(sc, "charge_full_mah") == 0 ||
        strcasecmp(sc, "charge_design_mah") == 0 ||
        strcasecmp(sc, "charged_mah") == 0) {
        DijunBatteryRoSnapshot snap{};
        dijun_battery_ro_sample(&snap);
        if (strcasecmp(sc, "charger_type") == 0) {
            value = std::to_string(snap.charge_type);
        } else if (strcasecmp(sc, "icon_type") == 0) {
            value = std::to_string(snap.icon_type);
        } else if (strcasecmp(sc, "soc_decimal") == 0) {
            value = std::to_string(snap.soc_decimal);
        } else if (strcasecmp(sc, "turbo_status") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.is_turbo));
        } else if (strcasecmp(sc, "raw_capacity") == 0) {
            value = std::to_string(snap.raw_capacity);
        } else if (strcasecmp(sc, "charge_limit_pct") == 0) {
            value = std::to_string(snap.charge_limit_pct);
        } else if (strcasecmp(sc, "ui_normalized") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.ui_normalized));
        } else if (strcasecmp(sc, "bypass_active") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.bypass_active));
        } else if (strcasecmp(sc, "wireless_revchg_state") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.wireless_revchg_active));
        } else if (strcasecmp(sc, "battery_health_pct") == 0) {
            value = std::to_string(snap.battery_health_pct);
        } else if (strcasecmp(sc, "charge_full_mah") == 0) {
            value = std::to_string(snap.charge_full_mah);
        } else if (strcasecmp(sc, "charge_design_mah") == 0) {
            value = std::to_string(snap.charge_design_mah);
        } else if (strcasecmp(sc, "charged_mah") == 0) {
            value = std::to_string(snap.charged_mah);
        } else {
            value = std::to_string(snap.display_power_mw);
        }
        return HDF_SUCCESS;
    }
    pthread_mutex_lock(&mtx_);
    value.clear();
    for (const auto& kv : config_kv_) {
        if (kv.first == sceneName) {
            value = kv.second;
            break;
        }
    }
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::IsBatteryConfigSupported(const std::string& sceneName, bool& value)
{
    if (sceneName.empty()) {
        value = false;
        return HDF_ERR_INVALID_PARAM;
    }
    const char* sc = sceneName.c_str();
    value = (strcasecmp(sc, "build_tag") == 0 ||
             strcasecmp(sc, "mode") == 0 ||
             strcasecmp(sc, "charger_type") == 0 ||
             strcasecmp(sc, "icon_type") == 0 ||
             strcasecmp(sc, "max_power") == 0 ||
             strcasecmp(sc, "display_max_power") == 0 ||
             strcasecmp(sc, "inner_max_power") == 0 ||
             strcasecmp(sc, "soc_decimal") == 0 ||
             strcasecmp(sc, "turbo_status") == 0 ||
             strcasecmp(sc, "raw_capacity") == 0 ||
             strcasecmp(sc, "charge_limit_pct") == 0 ||
             strcasecmp(sc, "ui_normalized") == 0 ||
             strcasecmp(sc, "bypass_active") == 0 ||
             strcasecmp(sc, "wireless_revchg_state") == 0 ||
             strcasecmp(sc, "battery_health_pct") == 0 ||
             strcasecmp(sc, "charge_full_mah") == 0 ||
             strcasecmp(sc, "charge_design_mah") == 0 ||
             strcasecmp(sc, "charged_mah") == 0);
    return HDF_SUCCESS;
}

extern "C" IBatteryInterface* BatteryInterfaceImplGetInstance(void)
{
    auto* impl = new BatteryInterfaceImpl();
    if (impl != nullptr) {
        impl->Init();
    }
    return impl;
}

} // namespace V2_0
} // namespace Battery
} // namespace HDI
} // namespace OHOS
