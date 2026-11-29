/* SPDX-License-Identifier: MIT */
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <mutex>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "battery/v2_0/ibattery_interface.h"

using namespace OHOS;
using namespace OHOS::HDI::Battery::V2_0;

static int g_pass = 0;
static int g_fail = 0;

static void check_true(bool cond, const char* msg)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "FAIL: %s\n", msg);
    }
}

static void check_eq_i64(int64_t a, int64_t b, const char* msg)
{
    if (a == b) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "FAIL: %s (got=%lld expected=%lld)\n", msg, (long long)a, (long long)b);
    }
}

static int count_dir_entries(const char* path)
{
    DIR* d = opendir(path);
    if (!d) return -1;
    int cnt = 0;
    struct dirent* de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.')
            cnt++;
    }
    closedir(d);
    return cnt;
}

static void mkdir_p_mock(const std::string& dir)
{
    std::string cur;
    for (size_t i = 0; i < dir.size(); i++) {
        cur.push_back(dir[i]);
        if (dir[i] == '/' && cur.size() > 1) {
            (void)mkdir(cur.c_str(), 0755);
        }
    }
    (void)mkdir(dir.c_str(), 0755);
}

static void write_node(const std::string& root, const std::string& rel, const std::string& val, mode_t mode = 0644)
{
    std::string full = root + "/" + rel;
    size_t slash = full.find_last_of('/');
    if (slash != std::string::npos) {
        mkdir_p_mock(full.substr(0, slash));
    }
    (void)chmod(full.c_str(), 0644);
    int fd = open(full.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    std::string out = val + "\n";
    assert(write(fd, out.data(), out.size()) == static_cast<ssize_t>(out.size()));
    close(fd);
    (void)chmod(full.c_str(), mode);
}

static std::string read_node(const std::string& root, const std::string& rel)
{
    std::string full = root + "/" + rel;
    int fd = open(full.c_str(), O_RDONLY);
    assert(fd >= 0);
    char buf[256] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    assert(n >= 0);
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
        buf[--n] = '\0';
    return std::string(buf);
}

static int unlink_cb(const char* fpath, const struct stat* sb, int typeflag, struct FTW* ftwbuf)
{
    (void)sb;
    (void)typeflag;
    (void)ftwbuf;
    return remove(fpath);
}

class MockBatteryCallback : public IBatteryCallback {
public:
    int32_t Update(const BatteryInfo& event) override
    {
        std::lock_guard<std::mutex> lk(mtx_);
        events_.push_back(event);
        cv_.notify_all();
        return HDF_SUCCESS;
    }

    bool WaitForCount(size_t target, int timeout_ms)
    {
        std::unique_lock<std::mutex> lk(mtx_);
        return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] {
            return events_.size() >= target;
        });
    }

    size_t Count()
    {
        std::lock_guard<std::mutex> lk(mtx_);
        return events_.size();
    }

    BatteryInfo SnapshotLast()
    {
        std::lock_guard<std::mutex> lk(mtx_);
        return events_.back();
    }

    std::vector<std::string> TakeUevents()
    {
        std::lock_guard<std::mutex> lk(mtx_);
        std::vector<std::string> out;
        for (const auto& e : events_) {
            out.push_back(e.uevent);
        }
        return out;
    }

    bool WaitForUeventPrefix(const std::string& prefix, int timeout_ms)
    {
        std::unique_lock<std::mutex> lk(mtx_);
        return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] {
            for (const auto& e : events_) {
                if (e.uevent.rfind(prefix, 0) == 0)
                    return true;
            }
            return false;
        });
    }

private:
    std::mutex mtx_;
    std::condition_variable cv_;
    std::vector<BatteryInfo> events_;
};

int main(int argc, char** argv)
{
    assert(argc >= 2);
    const char* so_path = argv[1];

    int fd_before = count_dir_entries("/proc/self/fd");
    int tasks_before = count_dir_entries("/proc/self/task");

    char tmpl[] = "/tmp/dijun_batt_ro_XXXXXX";
    char* mroot_c = mkdtemp(tmpl);
    assert(mroot_c != nullptr);
    std::string mock_root(mroot_c);

    /* Case 1: Reproduce exact Wave 3.5 raw anomalies cleanly (all nodes chmod 0444 read-only!) */
    write_node(mock_root, "sys/class/power_supply/battery/capacity", "100", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/voltage_now", "4454000", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/temp", "285", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/health", "Good", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/status", "Charging", 0444); /* bug in wave 3.5 */
    write_node(mock_root, "sys/class/power_supply/battery/present", "1", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/technology", "Li-poly", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/charge_counter", "5506000", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/charge_full_design", "6100000", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/current_now", "-177000", 0444); /* uA */
    write_node(mock_root, "sys/class/power_supply/battery/current_avg", "-175", 0444);    /* mA unit mismatch! */
    write_node(mock_root, "sys/class/power_supply/usb/online", "1", 0444);
    write_node(mock_root, "sys/class/power_supply/usb/type", "USB", 0444);
    write_node(mock_root, "sys/class/power_supply/usb/current_max", "0", 0444);          /* 0 -> fallback 500000 */
    write_node(mock_root, "sys/class/power_supply/usb/voltage_max", "4980", 0444);       /* mV -> 4980000 uV */
    write_node(mock_root, "sys/class/xm_power/charger/sentinel", "UNMODIFIED", 0444);

    void* handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    assert(handle != nullptr);
    using GetInstFn = IBatteryInterface* (*)(void);
    auto get_inst = reinterpret_cast<GetInstFn>(dlsym(handle, "BatteryInterfaceImplGetInstance"));
    assert(get_inst != nullptr);

    {
        sptr<IBatteryInterface> batt(get_inst());
        assert(batt != nullptr);
        check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Set mock sysroot");

        std::string cfg_val;
        check_eq_i64(batt->GetBatteryConfig("build_tag", cfg_val), HDF_SUCCESS, "GetBatteryConfig(build_tag)");
        check_true(cfg_val == "vdi-build: dijun-battery-hdi-2.0-w44-ro", "Identity tag matches");
        check_eq_i64(batt->GetBatteryConfig("mode", cfg_val), HDF_SUCCESS, "GetBatteryConfig(mode)");
        check_true(cfg_val == "read_only", "Mode is read_only");
        bool sup = false;
        check_eq_i64(batt->IsBatteryConfigSupported("display_max_power", sup), HDF_SUCCESS, "IsBatteryConfigSupported(display_max_power)");
        check_true(sup, "display_max_power supported");
        check_eq_i64(batt->IsBatteryConfigSupported("charger_type", sup), HDF_SUCCESS, "IsBatteryConfigSupported(charger_type)");
        check_true(sup, "charger_type supported");

        BatteryInfo info{};
        check_eq_i64(batt->GetBatteryInfo(info), HDF_SUCCESS, "GetBatteryInfo(Case 1)");
        check_eq_i64(info.capacity, 100, "capacity == 100");
        check_eq_i64(info.voltage, 4454000, "voltage == 4454000 uV");
        check_eq_i64(info.temperature, 285, "temperature == 285 (28.5C)");
        check_eq_i64(info.healthState, BATTERY_HEALTH_GOOD, "health == GOOD");
        check_eq_i64(info.pluggedType, PLUGGED_TYPE_USB, "pluggedType == USB");
        check_eq_i64(info.pluggedMaxCurrent, 500000, "pluggedMaxCurrent fixed from 0 -> 500000 uA (5V/500mA)");
        check_eq_i64(info.pluggedMaxVoltage, 4980000, "pluggedMaxVoltage fixed from 4980 mV -> 4980000 uV");
        check_eq_i64(info.chargeState, CHARGE_STATE_FULL, "chargeState promoted to FULL at 100% + low curNow");
        check_eq_i64(info.curNow, -177000, "curNow == -177000 uA");
        check_eq_i64(info.curAverage, -175000, "curAverage normalized from -175 mA -> -175000 uA");
        check_eq_i64(info.totalEnergy, 6100000, "totalEnergy == 6100000 uAh");
        check_eq_i64(info.chargeCounter, 5506000, "chargeCounter == 5506000 uAh");
        check_eq_i64(info.remainEnergy, 5506000, "remainEnergy == 5506000 uAh");
        check_true(info.present == 1, "present == 1");
        check_true(info.technology == "Li-poly", "technology == Li-poly");

        /* Strict read-only: SetChargingLimit & SetBatteryConfig must succeed without writing any sysfs */
        std::vector<ChargingLimit> lims = { { TYPE_CURRENT, "usb", 1200 }, { TYPE_VOLTAGE, "usb", 9000 } };
        check_eq_i64(batt->SetChargingLimit(lims), HDF_SUCCESS, "SetChargingLimit safe memory no-op");
        check_eq_i64(batt->SetBatteryConfig("soc_control", "1 75 80"), HDF_SUCCESS, "SetBatteryConfig safe memory no-op");
        check_eq_i64(batt->GetBatteryConfig("soc_control", cfg_val), HDF_SUCCESS, "GetBatteryConfig readback memory");
        check_true(cfg_val == "1 75 80", "In-memory config mirror intact");
        check_true(read_node(mock_root, "sys/class/xm_power/charger/sentinel") == "UNMODIFIED", "Zero writes to charger");

        /* Case 2: Individual getter methods & active USB charging */
        write_node(mock_root, "sys/class/power_supply/battery/capacity", "68", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/current_now", "485000", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/current_avg", "0", 0444); /* triggers curNow fallback */
        int32_t cap = 0, cavg = 0, cnow = 0, tot = 0, rem = 0, volt = 0, temp = 0;
        BatteryChargeState cstate = CHARGE_STATE_NONE;
        ChargeType ctype = CHARGE_TYPE_NONE;
        check_eq_i64(batt->GetCapacity(cap), HDF_SUCCESS, "GetCapacity");
        check_eq_i64(cap, 68, "cap == 68");
        check_eq_i64(batt->GetCurrentNow(cnow), HDF_SUCCESS, "GetCurrentNow");
        check_eq_i64(cnow, 485000, "cnow == 485000");
        check_eq_i64(batt->GetCurrentAverage(cavg), HDF_SUCCESS, "GetCurrentAverage");
        check_eq_i64(cavg, 485000, "curAverage falls back to curNow when 0");
        check_eq_i64(batt->GetChargeState(cstate), HDF_SUCCESS, "GetChargeState");
        check_eq_i64(cstate, CHARGE_STATE_ENABLE, "68% active USB chargeState == ENABLE");
        check_eq_i64(batt->GetTotalEnergy(tot), HDF_SUCCESS, "GetTotalEnergy");
        check_eq_i64(rem = 0, 0, "init");
        check_eq_i64(batt->GetRemainEnergy(rem), HDF_SUCCESS, "GetRemainEnergy");
        check_eq_i64(tot, 6100000, "total == 6100000");
        check_eq_i64(rem, 5506000, "remain == 5506000");
        check_eq_i64(batt->GetVoltage(volt), HDF_SUCCESS, "GetVoltage");
        check_eq_i64(volt, 4454000, "volt == 4454000");
        check_eq_i64(batt->GetTemperature(temp), HDF_SUCCESS, "GetTemperature");
        check_eq_i64(temp, 285, "temp == 285");
        check_eq_i64(batt->GetChargeType(ctype), HDF_SUCCESS, "GetChargeType");
        check_eq_i64(ctype, CHARGE_TYPE_WIRED_NORMAL, "SDP normal wired charge type");

        /* Case 3: Multi-path fallback to BMS when battery/ files missing, plus unplugged state */
        unlink((mock_root + "/sys/class/power_supply/battery/capacity").c_str());
        unlink((mock_root + "/sys/class/power_supply/battery/current_now").c_str());
        write_node(mock_root, "sys/class/power_supply/bms/capacity", "42", 0444);
        write_node(mock_root, "sys/class/power_supply/bms/current_now", "-310000", 0444);
        write_node(mock_root, "sys/class/power_supply/usb/online", "0", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/status", "Discharging", 0444);
        check_eq_i64(batt->GetBatteryInfo(info), HDF_SUCCESS, "GetBatteryInfo(BMS fallback)");
        check_eq_i64(info.capacity, 42, "BMS capacity fallback == 42");
        check_eq_i64(info.pluggedType, PLUGGED_TYPE_NONE, "unplugged when usb/online=0");
        check_eq_i64(info.pluggedMaxCurrent, 0, "unplugged pluggedMaxCurrent == 0");
        check_eq_i64(info.pluggedMaxVoltage, 0, "unplugged pluggedMaxVoltage == 0");
        check_eq_i64(info.chargeState, CHARGE_STATE_DISABLE, "Discharging state == DISABLE");
        check_true(info.uevent.empty(), "Normal GetBatteryInfo uevent is empty");

        /* Case 3b: Sticky status=Full + sticky subpmic-battery=PD_PPS while usb/online=0 MUST force DISABLE & NONE */
        write_node(mock_root, "sys/class/power_supply/battery/capacity", "100", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/status", "Full", 0444);
        write_node(mock_root, "sys/class/subpmic-battery/real_type", "PD_PPS", 0444);
        write_node(mock_root, "sys/class/subpmic-battery/power_max", "90", 0444);
        write_node(mock_root, "sys/class/subpmic-battery/quick_charge_type", "4", 0444);
        write_node(mock_root, "sys/class/subpmic-battery/authentic", "1", 0444);
        write_node(mock_root, "sys/class/subpmic-battery/pd_verifed", "1", 0444);
        check_eq_i64(batt->GetBatteryInfo(info), HDF_SUCCESS, "GetBatteryInfo(sticky unplug)");
        check_eq_i64(info.pluggedType, PLUGGED_TYPE_NONE, "sticky real_type ignored when usb/online=0");
        check_eq_i64(info.chargeState, CHARGE_STATE_DISABLE, "sticky Full forced to CHARGE_STATE_DISABLE on unplug");
        check_eq_i64(batt->GetChargeType(ctype), HDF_SUCCESS, "GetChargeType(sticky unplug)");
        check_eq_i64(ctype, CHARGE_TYPE_NONE, "unplugged chargeType == NONE");
        check_eq_i64(batt->GetBatteryConfig("display_max_power", cfg_val), HDF_SUCCESS, "GetBatteryConfig(display_max_power unplug)");
        check_true(cfg_val == "0", "unplugged display_max_power == 0");

        /* Case 4: Callback registration, empty normal uevent + secondary fast-charge $sendcommonevent, and clean unplug clear */
        sptr<MockBatteryCallback> cb(new MockBatteryCallback());
        check_eq_i64(batt->Register(cb), HDF_SUCCESS, "Register callback");
        check_true(cb->WaitForCount(1, 500), "Initial callback received");
        check_true(cb->SnapshotLast().uevent.empty(), "Initial unplug update has empty uevent");

        size_t before_cap = cb->Count();
        write_node(mock_root, "sys/class/power_supply/battery/capacity", "95", 0444);
        write_node(mock_root, "sys/class/power_supply/bms/capacity", "95", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/status", "Discharging", 0444);
        check_true(cb->WaitForCount(before_cap + 1, 500), "Callback triggered on capacity change");
        check_eq_i64(cb->SnapshotLast().capacity, 95, "Callback payload capacity == 95");
        check_true(cb->SnapshotLast().uevent.empty(), "Normal capacity update has empty uevent");

        /* Case 5: 90W PD_PPS plug-in triggers empty standard update + UI_ICON_TYPE=3 + UI_MAX_POWER=90000 + TURBO */
        write_node(mock_root, "sys/class/power_supply/usb/online", "1", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/status", "Charging", 0444);
        check_true(cb->WaitForUeventPrefix("UI_MAX_POWER=90000$sendcommonevent", 800), "90W UI_MAX_POWER event emitted");
        check_true(cb->WaitForUeventPrefix("UI_ICON_TYPE=3$sendcommonevent", 800), "90W UI_ICON_TYPE=3 event emitted");
        check_true(cb->WaitForUeventPrefix("BMS_EVT=TURBO_CHARGE$sendcommonevent", 800), "90W TURBO_CHARGE event emitted");
        BatteryPluggedType ptype = PLUGGED_TYPE_NONE;
        check_eq_i64(batt->GetPluggedType(ptype), HDF_SUCCESS, "GetPluggedType(90W PD_PPS)");
        check_eq_i64(ptype, PLUGGED_TYPE_AC, "90W PD_PPS pluggedType == AC");
        check_eq_i64(batt->GetChargeType(ctype), HDF_SUCCESS, "GetChargeType(90W PD_PPS)");
        check_eq_i64(ctype, CHARGE_TYPE_WIRED_SUPER_QUICK, "90W PD_PPS chargeType == WIRED_SUPER_QUICK");
        check_eq_i64(batt->GetBatteryConfig("display_max_power", cfg_val), HDF_SUCCESS, "display_max_power(90W)");
        check_true(cfg_val == "90000", "display_max_power == 90000");

        /* Case 6: Unplug resets charging UI icon & wattage back to 0 even if status briefly sticks to Full */
        size_t before_unplug = cb->Count();
        write_node(mock_root, "sys/class/power_supply/usb/online", "0", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/capacity", "100", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/status", "Full", 0444);
        check_true(cb->WaitForCount(before_unplug + 3, 800), "Unplug delivers standard + reset UI events");
        auto uevs = cb->TakeUevents();
        bool saw_empty_unplug = false, saw_icon0 = false, saw_pwr0 = false;
        for (size_t i = before_unplug; i < uevs.size(); ++i) {
            if (uevs[i].empty()) saw_empty_unplug = true;
            if (uevs[i] == "UI_ICON_TYPE=0$sendcommonevent") saw_icon0 = true;
            if (uevs[i] == "UI_MAX_POWER=0$sendcommonevent") saw_pwr0 = true;
        }
        check_true(saw_empty_unplug && saw_icon0 && saw_pwr0, "Unplug emitted standard + UI_ICON_TYPE=0 + UI_MAX_POWER=0");

        check_eq_i64(batt->UnRegister(), HDF_SUCCESS, "UnRegister cleanly");
        size_t frozen_cnt = cb->Count();
        write_node(mock_root, "sys/class/power_supply/bms/capacity", "44", 0444);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        check_eq_i64(cb->Count(), static_cast<int64_t>(frozen_cnt), "Zero callbacks after UnRegister");
    }

#if defined(__has_feature)
#  if __has_feature(thread_sanitizer)
#    define DIJUN_UNDER_TSAN 1
#  endif
#endif
#if !defined(DIJUN_UNDER_TSAN) && defined(__SANITIZE_THREAD__)
#  define DIJUN_UNDER_TSAN 1
#endif

    int fd_after = count_dir_entries("/proc/self/fd");
    int tasks_after = count_dir_entries("/proc/self/task");
    check_eq_i64(fd_after, fd_before, "Zero FD leak");
#ifdef DIJUN_UNDER_TSAN
    /* ThreadSanitizer keeps 1 internal background runtime thread after first pthread_create */
    check_true(tasks_after <= tasks_before + 1, "Zero background thread leak under TSan");
#else
    check_eq_i64(tasks_after, tasks_before, "Zero background thread leak");
#endif

    dlclose(handle);
    (void)nftw(mock_root.c_str(), unlink_cb, 16, FTW_DEPTH | FTW_PHYS);
    printf("BATTERY_RO_TEST_SUMMARY pass=%d fail=%d fd=%d->%d tasks=%d->%d\n",
           g_pass, g_fail, fd_before, fd_after, tasks_before, tasks_after);
    return (g_fail == 0) ? 0 : 1;
}
