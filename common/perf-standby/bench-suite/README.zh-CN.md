[English](README.md) | **简体中文**

# 玄戒 `XRING O1` 性能与多子系统回归测试套件（`bench-suite`）

面向 `XRING O1` OpenHarmony / HarmonyOS 移植的开源性能基准、调度延迟核验与多子系统回归验证工具包。

## 模块组成

1. `src/dijun_full_verify_and_bench.c`（含 `dijun_bench_{common,cpu,sched,mm,storage,gfx,selftest}.c`）：
   - 原生 AArch64 OpenHarmony musl PIE 可执行程序（仅依赖 `libc.so`，启用 `BTI+PAC` 与 `FULL RELRO`）。
   - 支持 `--cpu-cache`、`--sched-vip`、`--mm-zram`、`--storage-io`、`--gfx-media`、`--all`、`--json` 与 `--self-test`。
2. `scripts/run_dijun_12topics_bughunt.sh`：
   - 兼容 POSIX `/bin/sh` 与 Toybox 的多子系统自动化校验脚本（支持 `--dry-run` 与 `--self-test`），内置可选退出息屏保护。
3. `tests/test_bench_suite.c`：
   - 宿主机 C11 单元测试套件（在仓库根目录执行 `make host-tests` 即可编译运行）。
