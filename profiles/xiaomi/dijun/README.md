**English** | [简体中文](README.zh-CN.md)

# Board Profile: Xiaomi 15S Pro (`dijun`)

Board-specific overlay profile consuming shared `XRING O1` hardware adapters in [`../../../common/`](../../../common/).

- **DeviceTree Hardware & Driver Matrix**: [`HARDWARE.md`](HARDWARE.md)
- **Canonical Device Manifest**: [`UniOHOS/devices/devices/xiaomi/dijun/`](https://github.com/UniOHOS/devices/tree/main/devices/xiaomi/dijun)
- **Board Parameters**: [`board.conf`](board.conf)
- **Board Storage & Mount Scripts**: [`fs/`](fs/) (`fstab.dijun.f2fs_v2`, external EROFS / F2FS / ZRAM mount scripts)
- **Board `AnCo` Container Properties**: [`anco/`](anco/) (`build.prop`, `default.prop`, `prop.default`)

To add a sibling `XRING O1` device, create `profiles/<vendor>/<codename>/` alongside this directory instead of branching this repository.
