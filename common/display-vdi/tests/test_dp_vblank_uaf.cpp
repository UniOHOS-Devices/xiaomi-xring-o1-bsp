/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Regression test for DisplayComposerService::OnVBlank+40 single-slot vBlankCb_ UAF
 * AND DP-1 (devId=1) auto power-on on first Commit(1).
 */
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <mutex>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" void dijun_vdi_notify_hpd_event_for_test(void);
extern "C" void dijun_vdi_set_vblank_ref_hooks_for_test(void (*inc)(void *), void (*dec)(void *));

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool cond, const char *what)
{
	g_checks++;
	if (cond) {
		std::printf("PASS %s\n", what);
		return;
	}
	g_failures++;
	std::printf("FAIL %s\n", what);
}

int CountOpenFds(void)
{
	DIR *dir = opendir("/proc/self/fd");
	if (dir == nullptr)
		return -1;
	int count = 0;
	int dirFd = dirfd(dir);
	struct dirent *de = nullptr;
	while ((de = readdir(dir)) != nullptr) {
		if (de->d_name[0] == '.')
			continue;
		int fd = std::atoi(de->d_name);
		if (fd == dirFd)
			continue;
		count++;
	}
	closedir(dir);
	return count;
}

BufferHandle MakeHandle(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt)
{
	BufferHandle bh;
	std::memset(&bh, 0, sizeof(bh));
	bh.fd = fd;
	bh.width = w;
	bh.height = h;
	bh.stride = stride;
	bh.size = stride * h;
	bh.format = fmt;
	return bh;
}

struct SimulatedServiceCallback {
	uint32_t magic;
	uint32_t expectedDevId;
	std::atomic<int> strongRefs;
	std::atomic<uint64_t> callCount;
};

std::atomic<int> g_liveCallbacks{0};
std::mutex g_hpMtx;
std::vector<std::pair<uint32_t, bool>> g_hpEvents;

void MockIncStrong(void *p)
{
	auto *cb = static_cast<SimulatedServiceCallback *>(p);
	if (cb != nullptr)
		cb->strongRefs.fetch_add(1, std::memory_order_relaxed);
}

void MockDecStrong(void *p)
{
	auto *cb = static_cast<SimulatedServiceCallback *>(p);
	if (cb != nullptr && cb->strongRefs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
		cb->magic = 0xDEADDEADu;
		g_liveCallbacks.fetch_sub(1, std::memory_order_relaxed);
		delete cb;
	}
}

SimulatedServiceCallback *CreateSimCb(uint32_t devId)
{
	auto *cb = new SimulatedServiceCallback{0x56424C4Bu, devId, 1, 0};
	g_liveCallbacks.fetch_add(1, std::memory_order_relaxed);
	return cb;
}

std::atomic<uint64_t> g_vblankBadMagic{0};

void ServiceOnVBlank(unsigned int seq, uint64_t ns, void *data)
{
	(void)seq;
	(void)ns;
	auto *cb = static_cast<SimulatedServiceCallback *>(data);
	if (cb == nullptr || cb->magic != 0x56424C4Bu) {
		g_vblankBadMagic.fetch_add(1, std::memory_order_relaxed);
		return;
	}
	cb->callCount.fetch_add(1, std::memory_order_relaxed);
}

void OnHotplug(uint32_t devId, bool connected, void *data)
{
	(void)data;
	std::lock_guard<std::mutex> lk(g_hpMtx);
	g_hpEvents.push_back({devId, connected});
}

class SimulatedComposerService {
public:
	int32_t RegSingleSlot(uint32_t devId, SimulatedServiceCallback *cb)
	{
		if (cb != nullptr)
			MockIncStrong(cb);
		int32_t rc = RegDisplayVBlankCallback(devId, ServiceOnVBlank, cb);
		if (rc == 0) {
			if (cb != nullptr)
				MockIncStrong(cb);
			if (singleSlot_ != nullptr)
				MockDecStrong(singleSlot_);
			singleSlot_ = cb;
		}
		if (cb != nullptr)
			MockDecStrong(cb);
		return rc;
	}

	void ClearSlot(void)
	{
		if (singleSlot_ != nullptr) {
			MockDecStrong(singleSlot_);
			singleSlot_ = nullptr;
		}
	}

private:
	SimulatedServiceCallback *singleSlot_ = nullptr;
};

} // namespace

int main()
{
	mock_reset();
	mock_enable_w38_dpu_dp();
	dijun_vdi_set_vblank_ref_hooks_for_test(MockIncStrong, MockDecStrong);

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "RegHotPlugCallback initial ok");
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "DSI-1 power ON ok");

	/* Plug DP-1 (powered_on starts 0!) */
	mock_emit_dp_uevent(1);
	for (int i = 0; i < 60; i++) {
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
		std::lock_guard<std::mutex> lk(g_hpMtx);
		if (g_hpEvents.size() >= 2u)
			break;
	}

	DisplayCapability cap1{};
	check(GetDisplayCapability(1, cap1) == 0 && cap1.name == "dijun-xring-dp",
	      "DP-1 capability ready before explicit SetDisplayPowerStatus");

	/* 1. Simulate DisplayComposerService single-slot overwrite on dev=0 then dev=1 */
	SimulatedComposerService svc;
	SimulatedServiceCallback *cb0 = CreateSimCb(0);
	SimulatedServiceCallback *cb1 = CreateSimCb(1);
	check(svc.RegSingleSlot(0, cb0) == 0, "RegSingleSlot(0, cb0) ok");
	check(svc.RegSingleSlot(1, cb1) == 0, "RegSingleSlot(1, cb1) overwrote singleSlot_ without freeing cb0");
	/* Drop caller local refs while singleSlot_ holds only cb1; cb0 must still be retained by VDI */
	MockDecStrong(cb0);
	MockDecStrong(cb1);
	check(g_liveCallbacks.load() == 2, "Both cb0 and cb1 remain alive despite singleSlot_ holding only cb1");

	check(SetDisplayVsyncEnabled(0, true) == 0, "SetDisplayVsyncEnabled(0, true) ok");
	check(SetDisplayVsyncEnabled(1, true) == 0, "SetDisplayVsyncEnabled(1, true) ok");
	const int fdBaseline = CountOpenFds();

	/* 2. Test DP-1 auto power-on on first Commit(1) when !explicitPowerOff */
	V1_0::DispPowerStatus dpPower = V1_0::POWER_STATUS_OFF;
	check(GetDisplayPowerStatus(1, dpPower) == 0 && dpPower == V1_0::POWER_STATUS_OFF,
	      "DP-1 initially reports POWER_STATUS_OFF");
	{
		int cfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		BufferHandle cbh = MakeHandle(cfd, 3840, 2160, 3840 * 4, 12);
		check(SetDisplayClientBuffer(1, cbh, -1) == 0, "SetDisplayClientBuffer(1) ok");
		(void)close(cfd);
		int32_t dpFence = -1;
		check(Commit(1, dpFence) == 0 && dpFence >= 0,
		      "First Commit(1) auto-powers DP-1 ON and returns fence");
		if (dpFence >= 0)
			(void)dijun_sys_close(dpFence);
		check(GetDisplayPowerStatus(1, dpPower) == 0 && dpPower == V1_0::POWER_STATUS_ON,
		      "DP-1 is now POWER_STATUS_ON after first Commit(1)");
		check(g_mock.last_dp_commit.crtc_ext_seen == 1,
		      "DP-1 Commit emits crtc_ext_state");
		{
			struct dijun_xring_crtc_ext_state dpExt;
			std::memset(&dpExt, 0, sizeof(dpExt));
			std::memcpy(&dpExt, g_mock.last_dp_commit.crtc_ext_bytes, sizeof(dpExt));
			check(dpExt.mixer_type == DPU_CRTC_SECONDARY &&
			      dpExt.lm_width == 3840u && dpExt.lm_height == 2160u,
			      "DP-1 crtc_ext uses DPU_CRTC_SECONDARY (2) and 3840x2160 lm size");
		}
		check(g_mock.last_dsi_commit.crtc_ext_seen == 1,
		      "DSI-1 Commit emits crtc_ext_state");
		if (g_mock.last_dsi_commit.crtc_ext_seen == 1) {
			struct dijun_xring_crtc_ext_state dsiExt;
			std::memset(&dsiExt, 0, sizeof(dsiExt));
			std::memcpy(&dsiExt, g_mock.last_dsi_commit.crtc_ext_bytes, sizeof(dsiExt));
			check(dsiExt.mixer_type == DPU_CRTC_NONE,
			      "DSI-1 crtc_ext preserves DPU_CRTC_NONE (0)");
		}
	}

	/* 3. Verify explicit SetDisplayPowerStatus(1, OFF) suppresses auto power-on */
	check(SetDisplayPowerStatus(1, V1_0::POWER_STATUS_OFF) == 0, "Explicit DP-1 power OFF ok");
	{
		int cfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		BufferHandle cbh = MakeHandle(cfd, 3840, 2160, 3840 * 4, 12);
		check(SetDisplayClientBuffer(1, cbh, -1) == 0, "SetDisplayClientBuffer(1) while explicit OFF ok");
		(void)close(cfd);
		int32_t dpFence = 123;
		check(Commit(1, dpFence) == 0 && dpFence == -1,
		      "Commit(1) skipped while explicitPowerOff=true");
		check(GetDisplayPowerStatus(1, dpPower) == 0 && dpPower == V1_0::POWER_STATUS_OFF,
		      "DP-1 remains POWER_STATUS_OFF when explicitPowerOff=true");
	}
	check(SetDisplayPowerStatus(1, V1_0::POWER_STATUS_ON) == 0, "DP-1 explicit power ON restored ok");

	/* 4. Fire 120 concurrent VBlanks on dev=0 & dev=1 while replacing cb1 under load */
	for (int iter = 0; iter < 120; iter++) {
		mock_emit_vblank(static_cast<uint64_t>(iter + 1),
				 static_cast<int64_t>((iter + 1) * 8333333LL), 0ULL);
		mock_emit_vblank(static_cast<uint64_t>(iter + 1001),
				 static_cast<int64_t>((iter + 1) * 16666666LL), (1ULL << 63));
		if ((iter % 30) == 15) {
			auto *cb1New = CreateSimCb(1);
			check(svc.RegSingleSlot(1, cb1New) == 0, "Concurrent RegSingleSlot(1) replacement ok");
			MockDecStrong(cb1New);
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	std::this_thread::sleep_for(std::chrono::milliseconds(40));
	check(g_vblankBadMagic.load() == 0u, "Zero UAF / bad magic during 240 dual-display VBlank callbacks");

	/* 5. Unplug DP-1 and verify cb1 is cleanly released via PendingVBlankRelease */
	svc.ClearSlot();
	mock_emit_dp_uevent(0);
	for (int i = 0; i < 60; i++) {
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
		if (g_liveCallbacks.load() == 1)
			break;
	}
	check(g_liveCallbacks.load() == 1, "DP-1 unplug released cb1 while keeping cb0 alive");

	/* 5b. Simulate OS4 kernel without plane rch_id property: external planes cap to primary */
	{
		size_t prevHp = 0;
		{
			std::lock_guard<std::mutex> lk(g_hpMtx);
			prevHp = g_hpEvents.size();
		}
		g_mock.mock_omit_plane_rch_id = 1;
		mock_emit_dp_uevent(1);
		for (int i = 0; i < 60; i++) {
			std::this_thread::sleep_for(std::chrono::milliseconds(10));
			std::lock_guard<std::mutex> lk(g_hpMtx);
			if (g_hpEvents.size() > prevHp)
				break;
		}
		DisplayCapability capNoRch{};
		check(GetDisplayCapability(1, capNoRch) == 0 &&
		      capNoRch.name == "dijun-xring-dp",
		      "OS4 DP-1 capability ready without rch_id property");
		check(std::strstr(mock_logs(), "dp-os4-lite-rch:") != nullptr,
		      "OS4 DP-1 caps external planes to primary with diagnostic log");
		{
			int cfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			BufferHandle cbh = MakeHandle(cfd, 3840, 2160, 3840 * 4, 12);
			check(SetDisplayClientBuffer(1, cbh, -1) == 0,
			      "OS4 SetDisplayClientBuffer(1) ok");
			(void)close(cfd);
			int32_t f = -1;
			check(Commit(1, f) == 0 && f >= 0,
			      "OS4 DP-1 Commit(1) succeeds without rch_id property");
			if (f >= 0)
				(void)dijun_sys_close(f);
			check(g_mock.last_dp_commit.plane_count == 1u,
			      "OS4 DP-1 Commit uses capped single primary plane");
		}
		{
			size_t curHp = 0;
			{
				std::lock_guard<std::mutex> lk(g_hpMtx);
				curHp = g_hpEvents.size();
			}
			mock_emit_dp_uevent(0);
			for (int i = 0; i < 60; i++) {
				std::this_thread::sleep_for(std::chrono::milliseconds(10));
				std::lock_guard<std::mutex> lk(g_hpMtx);
				if (g_hpEvents.size() > curHp)
					break;
			}
		}
		g_mock.mock_omit_plane_rch_id = 0;
	}

	/* 6. Reconnect clears cb0 cleanly with zero leak */
	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "Reconnect RegHotPlugCallback clears cb0 ok");
	check(g_liveCallbacks.load() == 0, "All retained VBlank callbacks released after reconnect (zero leak)");
	check(g_mock.close_calls == 0, "card0 never closed during runtime");

	dijun_vdi_set_vblank_ref_hooks_for_test(nullptr, nullptr);
	const int fdEnd = CountOpenFds();
	check(fdEnd == fdBaseline, "Zero FD leak across DP VBlank UAF test");
	std::printf("DP_VBLANK_UAF_TEST_SUMMARY checks=%d failures=%d fd=%d->%d live_cb=%d\n",
		    g_checks, g_failures, fdBaseline, fdEnd, g_liveCallbacks.load());
	return (g_failures == 0) ? 0 : 1;
}
