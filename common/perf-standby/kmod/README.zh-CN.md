[English](README.md) | **简体中文**

# 自定义内核模块源码位于 `UniOHOS-Devices/xiaomi-xring-o1-kernel`

为严格隔离 `Apache-2.0` 用户态与 `GPL-2.0-only` 内核源码，3 枚自定义树外 `.ko` 模块 C 源码（`dijun_hmos_vip_bridge.c`、`dijun_rekernel_hmos.c`、`dijun_pps_smartfv_unlock.c`）独立维护在：

- **[`UniOHOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-kernel)**（`main` 分支 `kmod/` 目录，`GPL-2.0-only`）。
