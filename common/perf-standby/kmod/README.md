**English** | [简体中文](README.zh-CN.md)

# Custom Kernel Modules Live in `UniOHOS-Devices/xiaomi-xring-o1-kernel`

To preserve strict physical separation between `Apache-2.0` userland and `GPL-2.0-only` Linux kernel code, the three custom out-of-tree `.ko` C sources (`dijun_hmos_vip_bridge.c`, `dijun_rekernel_hmos.c`, `dijun_pps_smartfv_unlock.c`) reside exclusively in:

- **[`UniOHOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-kernel)** (branch `main`, directory `kmod/`, license `GPL-2.0-only`).
