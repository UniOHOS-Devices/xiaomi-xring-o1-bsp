[English](README.md) | **简体中文**

# UniOHOS-Devices/xiaomi-xring-o1-bsp

**小米玄戒 `XRING O1` 芯片平台硬件适配层（BSP）仓库**

> **开发阶段、合规脱敏说明与共建邀请**
>
> 当前项目仍处于**早期积极完善阶段**，相关文档、接口与仓库结构后续可能会发生重大变更，暂不具备生产稳定性，使用前请充分知悉相关风险。
>
> 同时，出于开源许可证、第三方商标与合规性考虑，公开仓库中的部分代码、配置与路径已作**脱敏、参数化或裁剪处理**，不包含任何闭源固件或不适合公开托管的内容；开发者在自有设备上构建或适配时，需结合自身环境阅读相关代码并自行修订、配置或补充后方可正常使用。十分欢迎各位开发者通过 Issue、Discussions 与 Pull Request 积极加入 UniOHOS，一起完善各模块与更多机型支持。

> **法律与商标非官方免责声明**
>
> **UniOHOS** 是面向鸿蒙生态移植开发与多硬件平台适配的独立非营利开源技术社区。
> 1. **非官方声明**：本社区与华为技术有限公司（Huawei）、开放原子开源基金会（OpenAtom Foundation）、小米科技有限责任公司（Xiaomi）、高通（Qualcomm）、联发科（MediaTek）、Arm Limited 或任何终端制造商**均无隶属、合作、授权或官方背书关系**。文档中提及的 `OpenHarmony`、`HarmonyOS`、`鸿蒙`、`Xiaomi`、`HyperOS`、`XRING`、`玄戒`、`Snapdragon`、`Dimensity` 等名称均为各自权利人的商标，此处仅依据商标法「指示性合理使用（Nominative Fair Use）」原则客观描述兼容硬件与接口规格。
> 2. **零专有二进制托管原则**：`UniOHOS` 与 `UniOHOS-Devices` 旗下所有 Git 源码仓库仅存放原创开源代码、构建配方与文档；**绝不存储、托管或再分发任何提取自商业零售设备的专有系统镜像、闭源动态库、闭源内核模块、可信应用、闭源固件或商业应用包**。

---

## 目录架构

### 1. `common/` — 玄戒 `XRING O1` 跨机型共享硬件适配模块（11 大子系统）

| 模块目录 | 核心职责 |
| :--- | :--- |
| [`common/display-vdi/`](common/display-vdi/) | 55 符号自研 DPU 送显与图形缓冲 VDI（`RCH_V_0..3`、AFBC `0x31`、`3200 nits` HDR、LTPO `1-120Hz`、Smart AOD `1Hz`、`DP-1 4K60` 与息屏 `BRI=0` 护屏）。 |
| [`common/gpu-hdr-opencl/`](common/gpu-hdr-opencl/) | `Arm Immortalis-G925` 纯 `Apache-2.0` OpenCL 3.0 探测与运行态桥接（`opencl-runtime/`；通用 `TPIDR_EL0` `Hybris` 跳板位于 [`UniOHOS/core/hybris-bridge`](https://github.com/UniOHOS/core/tree/main/hybris-bridge)；可选 `GPL-2.0-or-later` 动态 HDR 插件位于 [`UniOHOS/plugin`](https://github.com/UniOHOS/plugin/tree/main/plugins/cb1-hdr)）。 |
| [`common/vpu-bridge/`](common/vpu-bridge/) | `VC8000D/E` 零拷贝 `DMA-BUF` 8K 硬解 / 4K60 硬编桥接、Media DRM HDI v1.1 与小米 MITEE DRM 后端。 |
| [`common/npu-bridge/`](common/npu-bridge/) | 玄戒 6 核 NPU 跨命名空间推理桥接、客户端库与空闲唤醒锁自动释放守卫。 |
| [`common/ril-bridge/`](common/ril-bridge/) | 开源鸿蒙 `HRil` 适配层与 MTK T800 基带 5G NR / VoLTE / 短信 / 双卡快速回网桥接。 |
| [`common/camera-daemon/`](common/camera-daemon/) | 多摄 ISP 守护进程（`SAT/ISZ/DPS`）、100% 技术中性化的 **`hald8_color` 经典胶片 3D LUT** 色彩管线（零第三方光学商标、零内置 LUT 二进制）与 `<60 ms` 双栈切换仲裁。 |
| [`common/power-typec/`](common/power-typec/) | 玄戒 O1 专属 `pd_jeita_guard`、90W `PD_PPS` / 50W 无线 / 80% 旁路直供停充（`usb-udc-guard` 位于 [`UniOHOS/core/early-bringup`](https://github.com/UniOHOS/core/tree/main/early-bringup)）。 |
| [`common/peripherals/`](common/peripherals/) | 360 度双光感、零容器原生 `QEPO`/HTTPS 定位、MT6639 Wi-Fi 6GHz `320MHz`、CS40L26A 触觉、双红外、SN110U NFC/eSE、SR200 UWB。 |
| [`common/audio-bt-dac/`](common/audio-bt-dac/) | 双 CS35L43 扬声器 DSP、LHDC V5/LDAC/LC3 蓝牙卸载、USB DAC 以及收拢至此的玄戒 Sidecar 音频服务端（`sidecar-audio-bridge/`）。 |
| [`common/security-fingerprint/`](common/security-fingerprint/) | 超声波指纹硬件 `Fail-Closed` VDI 与双段式自动 `SELinux Enforcing=1` 守卫（`neverallow == 0`、免格机 `el1/bundle` 扩展属性自愈；通用 `hap-signer` 位于 [`UniOHOS/core`](https://github.com/UniOHOS/core)）。 |
| [`common/perf-standby/`](common/perf-standby/) | 事件驱动 `perf_daemon`（低功耗深睡与 `l3_devfreq` 探测）与硅片压测套件（`fs-tools` 位于 [`UniOHOS/builder`](https://github.com/UniOHOS/builder)；GPL 自定义 `.ko` 与内核模块调优脚本位于 [`xiaomi-xring-o1-kernel`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-kernel)）。 |
| [`common/recovery-platform/`](common/recovery-platform/) | 玄戒 O1 恢复模式硬件适配层（`1440x3200@120Hz` DRM、`CS40L26A` 触觉、USB 救援与 `Fastbootd`、Stage-1 路由），对接 [`UniOHOS/recovery`](https://github.com/UniOHOS/recovery)。 |

### 2. `profiles/` — 同芯片多机型板级差异配置（无需切 Git 分支）

所有搭载小米玄戒 `XRING O1` 芯片的设备（手机、平板等）均在 `main` 分支直接共享 `common/`，仅在二级目录 `profiles/<厂商>/<代号>/` 下存放极少量板级参数差异（屏幕参数、扬声器数量、有无蜂窝基带、相机传感器列表）以及该机型的完整硬件驱动状态表：

- [`profiles/xiaomi/dijun/`](profiles/xiaomi/dijun/)：**Xiaomi 15S Pro（`dijun`）** — [设备树硬件与驱动状态表](profiles/xiaomi/dijun/HARDWARE.zh-CN.md) | 官方登记档案见 [`UniOHOS/devices/devices/xiaomi/dijun/`](https://github.com/UniOHOS/devices/tree/main/devices/xiaomi/dijun)。

### 3. 构建脚本标准化环境变量

构建脚本统一支持以下可移植环境变量（已彻底移除个人开发机写死路径）：
- `UNIOHOS_LLVM_ROOT`（Clang/LLVM 工具链根目录）
- `UNIOHOS_MUSL_INC` / `UNIOHOS_SYSROOT`（OpenHarmony/Musl 头文件与运行库路径）
- `UNIOHOS_WORK_DIR`（位于 Git 仓库外的本地私有构建输出目录）

---

## 配套内核与本地合规自检

- **配套 `GPL-2.0-only` 内核仓**：[`UniOHOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-kernel)
- **可选 `GPL-2.0-or-later` 动态 HDR 插件**：[`UniOHOS/plugin`](https://github.com/UniOHOS/plugin/tree/main/plugins/cb1-hdr)（`plugins/cb1-hdr`，目标设备部署为 `/vendor/lib64/libdijun_cb1_dyn_hdr.so`）
- **宿主机校验与合规门禁**：`make check`（自动执行合规门禁、脚本语法检查与宿主机 C 单测）

采用 [Apache License, Version 2.0](LICENSE) 开源发布（部分外设驱动与脚本采用兼容的 `MIT` 协议，详见 [`NOTICE`](NOTICE)、[`LICENSE-MIT`](LICENSE-MIT) 与 [`CREDITS.zh-CN.md`](CREDITS.zh-CN.md)）。
