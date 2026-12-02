**English** | [简体中文](README.zh-CN.md)

# UniOHOS-Devices/xiaomi-xring-o1-bsp

**Hardware Adaptation Layer (BSP) for Xiaomi `XRING O1` Silicon**

> **Early Development & Compliance Sanitization Notice**
>
> UniOHOS is currently under **active early development**. Documentation, interfaces, and repository layouts may undergo major breaking changes and are **not yet considered stable**; please understand the risks before testing or relying on any component.
>
> For open-source license, trademark, and compliance reasons, parts of the code, configurations, and paths in these public repositories have been **sanitized, parameterized, or omitted**, and no proprietary firmware or non-public workarounds are included. Developers building on their own hardware will need to review the source and locally configure, revise, or supplement relevant sections to use them properly. Developers and device porters are warmly welcome to join via Issues, Discussions, and Pull Requests to improve the ecosystem together.

> **Legal & Trademark Notice**
>
> **UniOHOS** is an independent, non-profit open-source community dedicated to OpenHarmony ecosystem porting and multi-platform hardware adaptation.
> 1. **Non-Affiliation**: UniOHOS is **NOT** affiliated with, endorsed by, sponsored by, or authorized by Huawei Technologies Co., Ltd., the OpenAtom Foundation, Xiaomi Corporation, Qualcomm Incorporated, MediaTek Inc., Arm Limited, or any device manufacturer. Product and technology names such as `OpenHarmony`, `HarmonyOS`, `Xiaomi`, `HyperOS`, `XRING`, `Snapdragon`, `Dimensity`, and `Arm` are trademarks of their respective owners and are referenced strictly under **Nominative Fair Use** to describe hardware compatibility and interface specifications.
> 2. **Zero Proprietary Binary Hosting**: UniOHOS and UniOHOS-Devices Git repositories host **ONLY** original open-source source code, build recipes, and documentation. **Zero bytes** of proprietary system images, closed-source shared libraries, closed-source kernel modules, trusted applications, proprietary firmware, or commercial packages are stored, hosted, or redistributed.

---

## Repository Layout

### 1. `common/` — Shared `XRING O1` Hardware Adaptation Modules

| Directory | Function |
| :--- | :--- |
| [`common/display-vdi/`](common/display-vdi/) | 55-symbol `composer_vdi` + `buffer_vdi` (`RCH_V_0..3`, AFBC `0x31`, `3200 nits` HDR, LTPO `1-120Hz`, Smart AOD `1Hz`, `DP-1 4K60`, recommended `BRI=0` burn-in guard). |
| [`common/gpu-hdr-opencl/`](common/gpu-hdr-opencl/) | `Arm Immortalis-G925` OpenCL 3.0 probe & runtime bridge (`opencl-runtime/`, `Apache-2.0`; generic `TPIDR_EL0` `Hybris` bridge lives in [`UniOHOS/core/hybris-bridge`](https://github.com/UniOHOS/core/tree/main/hybris-bridge); optional `GPL-2.0-or-later` CB1 dynamic HDR plugin lives in [`UniOHOS/plugin`](https://github.com/UniOHOS/plugin/tree/main/plugins/cb1-hdr)). |
| [`common/vpu-bridge/`](common/vpu-bridge/) | `VC8000D/E` hardware video codec OMX/HDI frontend (`AVC`/`HEVC`/`VP9`/`AV1` 8K decode & 4K60 encode via zero-copy `DMA-BUF`), Media DRM HDI v1.1, and Xiaomi MITEE DRM backend. |
| [`common/npu-bridge/`](common/npu-bridge/) | 6-core XRING NPU host-to-Sidecar RPC bridge, client library, and idle wake-lock release guard. |
| [`common/ril-bridge/`](common/ril-bridge/) | OpenHarmony `HRil` adapter + MTK T800 5G NR, VoLTE, SMS/MMS, CBS, and Dual-SIM fast-recovery bridge. |
| [`common/camera-daemon/`](common/camera-daemon/) | Multi-camera ISP daemon (`SAT/ISZ/DPS`), 100% neutral **`hald8_color` Classic Film 3D LUT** pipeline (zero third-party optical trademarks, zero embedded LUT blobs), and `<60 ms` Route-B preemption. |
| [`common/power-typec/`](common/power-typec/) | XRING O1 `pd_jeita_guard`, 90W `PD_PPS` / 50W wireless / 80% thermal bypass (`smart_chg`) (`usb-udc-guard` lives exclusively in [`UniOHOS/core/early-bringup`](https://github.com/UniOHOS/core/tree/main/early-bringup)). |
| [`common/peripherals/`](common/peripherals/) | 360-deg dual ALS, 3-tier offline `QEPO`/HTTPS NLP, Wi-Fi 6GHz `320MHz` MT6639, CS40L26A haptics, dual IR, SN110U NFC/eSE, SR200 UWB (`<=50 ms` timeout). |
| [`common/audio-bt-dac/`](common/audio-bt-dac/) | Dual-CS35L43 speaker DSP, LHDC V5/LDAC/LC3 BT offload, USB DAC, and XRING O1 `sidecar-audio-bridge/` (`xr_audio_backend.c` & related helpers). |
| [`common/security-fingerprint/`](common/security-fingerprint/) | Goodix ultrasonic fingerprint `Fail-Closed` VDI and two-stage `enforcing-boot-guard` (`neverallow == 0`, zero-wipe `el1/bundle` xattr repair; generic `hap-signer` lives exclusively in [`UniOHOS/core`](https://github.com/UniOHOS/core)). |
| [`common/perf-standby/`](common/perf-standby/) | Event-driven `perf_daemon` (`0.728%` 6-daemon standby CPU, `l3_devfreq` hot-probe) and 5-domain silicon `bench-suite` (`fs-tools` lives in [`UniOHOS/builder`](https://github.com/UniOHOS/builder); GPL `kmod/` and kernel module hotload/tuning scripts live in [`xiaomi-xring-o1-kernel`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-kernel)). |
| [`common/recovery-platform/`](common/recovery-platform/) | XRING O1 hardware adaptation (`1440x3200@120Hz` DRM, `CS40L26A` haptics, USB FunctionFS rescue/Fastbootd, Stage-1 router) for [`UniOHOS/recovery`](https://github.com/UniOHOS/recovery). |

### 2. `profiles/` — Multi-Device Board Overlays on Shared `XRING O1`

All Xiaomi devices powered by `XRING O1` (phones and tablets alike) share `common/` on `main` with **zero Git branching**. Only small board differences (panel geometry, speaker mixer count, modem toggle, camera sensor list) and per-device hardware status tables live in two-level `profiles/<vendor>/<codename>/` directories:

- [`profiles/xiaomi/dijun/`](profiles/xiaomi/dijun/): **Xiaomi 15S Pro (`dijun`)** — [Hardware & Driver Matrix](profiles/xiaomi/dijun/HARDWARE.md) | Official manifest registered at [`UniOHOS/devices/devices/xiaomi/dijun/`](https://github.com/UniOHOS/devices/tree/main/devices/xiaomi/dijun).

### 3. Standard Toolchain Environment Variables

Build scripts honor standard portable environment variables instead of machine-specific paths:
- `UNIOHOS_LLVM_ROOT` (Clang/LLVM toolchain root)
- `UNIOHOS_MUSL_INC` / `UNIOHOS_SYSROOT` (OpenHarmony/Musl sysroot headers & libraries)
- `UNIOHOS_WORK_DIR` (Local private build workspace outside Git)

---

## Related Kernel Repository & Hygiene Check

- **Kernel & DeviceTree (`GPL-2.0-only`)**: [`UniOHOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-kernel)
- **Optional Dynamic HDR Plugin (`GPL-2.0-or-later`)**: [`UniOHOS/plugin`](https://github.com/UniOHOS/plugin/tree/main/plugins/cb1-hdr) (`plugins/cb1-hdr`, deployed as `/vendor/lib64/libdijun_cb1_dyn_hdr.so`)
- **Host Verification & Hygiene Gate**: `make check` (runs `scripts/check_hygiene.py`, script syntax verification, and host C unit tests)

Licensed under the [Apache License, Version 2.0](LICENSE) (selected auxiliary modules/scripts carry `MIT` headers; see [`NOTICE`](NOTICE), [`LICENSE-MIT`](LICENSE-MIT), and [`CREDITS.md`](CREDITS.md)).
