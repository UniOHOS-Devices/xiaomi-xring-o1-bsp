[English](CREDITS.md) | **简体中文**

# 致谢与上游开源归属

本仓库基于独立开源实现构建，谨向以下上游开源项目致谢：

- **OpenHarmony 开源鸿蒙项目**（`Apache-2.0`）：HDI/VDI 硬件抽象标准接口规范、`init`、`samgr` 与系统服务框架契约。
- **LLVM Project（`libc++`）**（`Apache-2.0 WITH LLVM-exception`）：`hybris-bridge` 中引用的标准 C++ 头文件配置参考。
- **LVGL**（`MIT`）：`recovery-updater` 中引用的轻量级界面配置定义。
- **LZ4 压缩格式规范**（`BSD-2-Clause`）：轻量级块压缩格式参考。
- **Mesa 3D（`PanVK` / `Turnip` / `Zink` / `Gallium`）**（`MIT`）：开源 Vulkan/OpenGL 驱动栈，提供新芯片 Stage 2 图形启动与双引擎回退能力。
- **libhybris**（`Apache-2.0`）：跨 C 库运行态硬件驱动桥接架构参考。
- **Linux Kernel 与 AOSP**（`GPL-2.0-only WITH Linux-syscall-note` / `Apache-2.0`）：标准 DRM/KMS、`DMA-BUF`、`sync_file`、ConfigFS 与 `FUSE_PASSTHROUGH` UAPI 接口定义。

所有第三方产品名称与商标均归各自权利人所有，本仓库不含任何专有闭源二进制文件。
