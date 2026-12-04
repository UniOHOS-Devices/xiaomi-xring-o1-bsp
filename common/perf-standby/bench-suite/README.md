**English** | [简体中文](README.zh-CN.md)

# XRING O1 Silicon Performance & Regression Suite (`bench-suite`)

Open-source performance verification, scheduler latency auditing, and multi-subsystem regression suite for `XRING O1` OpenHarmony / HarmonyOS ports.

## Components

1. `src/dijun_full_verify_and_bench.c` (`dijun_bench_{common,cpu,sched,mm,storage,gfx,selftest}.c`):
   - Native AArch64 OpenHarmony musl PIE (`DT_NEEDED=[libc.so]`, `BTI+PAC`, `FULL RELRO`, `TEXTREL=0`, `RWX=0`).
   - Supports `--cpu-cache`, `--sched-vip`, `--mm-zram`, `--storage-io`, `--gfx-media`, `--all`, `--json`, and `--self-test`.
2. `scripts/run_dijun_12topics_bughunt.sh`:
   - POSIX `/bin/sh` + Toybox multi-subsystem verification script (`--full`, `--dry-run`, `--self-test <dir>`), with optional OLED screen-off protection on exit.
3. `tests/test_bench_suite.c`:
   - Host unit test suite (`make host-tests` from repository root; verified under Normal, `ASan+UBSan+LSan`, and `TSan`).
