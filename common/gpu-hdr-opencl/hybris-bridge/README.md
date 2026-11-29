**English** | [简体中文](README.zh-CN.md)

# Generic `TPIDR_EL0` Hybris Bridge Lives in `UniOHOS/core`

To guarantee zero cross-repository duplication, the ARM64 static `bti c` `TPIDR_EL0` dual-TLS bridge and Mesa `PanVK`/`Turnip` fallback router reside solely in [`UniOHOS/core/hybris-bridge`](https://github.com/UniOHOS/core/tree/main/hybris-bridge).
