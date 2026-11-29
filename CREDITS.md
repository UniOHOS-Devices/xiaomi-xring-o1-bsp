**English** | [简体中文](CREDITS.zh-CN.md)

# Credits & Upstream Open-Source Attribution

UniOHOS is built as an independent open-source project standing on the shoulders of the open-source systems community:

- **OpenHarmony Project** (`Apache-2.0`): HDI/VDI interface contracts, `init`, `samgr`, and ArkTS system extension APIs.
- **LLVM Project (`libc++`)** (`Apache-2.0 WITH LLVM-exception`): Standard C++ header compatibility site configuration referenced in `hybris-bridge` (copyright LLVM Project contributors).
- **LVGL** (`MIT`): Embedded UI configuration definitions referenced in `recovery-updater`.
- **LZ4 Format Specification** (`BSD-2-Clause`): Lightweight block compression format reference.
- **Mesa 3D (`PanVK` / `Turnip` / `Zink` / `Gallium`)** (`MIT`): Open-source Vulkan and OpenGL implementations serving as Stage 2 bring-up and fallback GPU engines.
- **libhybris** (`Apache-2.0`): Foundational architectural inspiration for bridging Bionic-linked hardware libraries across C library boundaries.
- **Linux Kernel & AOSP** (`GPL-2.0-only WITH Linux-syscall-note` / `Apache-2.0`): Standard DRM/KMS, `DMA-BUF`, `sync_file`, ConfigFS, and `FUSE_PASSTHROUGH` UAPI contracts.

All third-party product names and trademarks belong to their respective owners. Zero proprietary binaries are included in this repository.
