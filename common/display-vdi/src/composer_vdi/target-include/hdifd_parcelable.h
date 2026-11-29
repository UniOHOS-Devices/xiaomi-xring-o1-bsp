/* SPDX-License-Identifier: Apache-2.0 */
/*
 * 目标构建 shim：上游 composer 类型头只需要 HdifdParcelable 的声明。
 * 最小实现既不构造也不读 HdifdParcelable。
 */
#pragma once

namespace OHOS {
namespace HDI {
namespace Display {
class HdifdParcelable;
template <typename T> using sptr = T *;
} // namespace Display
} // namespace HDI
} // namespace OHOS
