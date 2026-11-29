/* SPDX-License-Identifier: Apache-2.0 */
/*
 * 目标构建用的 composer 契约补齐头（dijun W38 侧 shim）。
 *
 * 补齐回调 typedef、V1_4 接口声明（SetDisplayColorGamut / GetPanelPowerStatus /
 * GetDisplayConnectionType / GetDisplayClientTargetProperty / GetSupportLayerType）
 * 与 HDR 元数据扩展入口 SetHdrMetaData，其余标准契约符号由 #include_next "composer_exports.h" 提供。
 */
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace OHOS::HDI::Display::Composer {
using HotPlugCallback = void (*)(uint32_t devId, bool connected, void *data);
using VBlankCallback = void (*)(unsigned int sequence, uint64_t ns, void *data);
using RefreshCallback = void (*)(uint32_t devId, void *data);
using ModeCallback = void (*)(uint32_t modeId, uint64_t vblankPeriod, void *data);
using SeamlessChangeCallback = void (*)(uint32_t devId, void *data);
using VBlankIdleCallback = void (*)(uint32_t devId, uint64_t ns, void *data);
using HwcEventCallback =
	void (*)(uint32_t devId, uint32_t eventId, const std::vector<int32_t> &eventData,
		void *data);
}

#include_next "composer_exports.h"

namespace OHOS::HDI::Display::Composer {
namespace V1_4 {
enum PanelPowerStatus : int32_t {
	PANEL_POWER_STATUS_ON = 0,
	PANEL_POWER_STATUS_OFF = 1,
	PANEL_POWER_STATUS_BUTT,
};

enum DisplayConnectionType : int32_t {
	DISPLAY_CONNECTION_TYPE_INTERNAL = 0,
	DISPLAY_CONNECTION_TYPE_EXTERNAL = 1,
};
}
extern "C" int32_t SetDisplayColorGamut(uint32_t devId, ColorGamut gamut);
extern "C" int32_t GetPanelPowerStatus(uint32_t devId, V1_4::PanelPowerStatus &status);
extern "C" int32_t GetDisplayConnectionType(uint32_t devId, V1_4::DisplayConnectionType &outType);
extern "C" int32_t GetDisplayClientTargetProperty(uint32_t devId, int32_t &pixelFormat, int32_t &dataspace);
extern "C" int32_t GetSupportLayerType(uint32_t devId, std::vector<V1_0::LayerType> &types);
extern "C" int32_t SetHdrMetaData(uint32_t devId, const std::vector<V1_0::HDRMetaData> &metaData);
}
