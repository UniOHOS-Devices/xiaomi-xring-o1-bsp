/* SPDX-License-Identifier: Apache-2.0 */
/*
 * 目标构建 shim：上游 display_composer_type.h 依赖的 HDI 基础头在本机快照里缺失。
 * 最小实现不使用 hilog/parcelable，只需要一个空的 display_common.h。
 */
#pragma once
