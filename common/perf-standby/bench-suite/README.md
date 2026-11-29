# bench-suite

Clean-room silicon performance verification, scheduler latency auditing, and 12-topic automated bug-hunt toolkit for Xiaomi 15S Pro (`dijun` / XRING O1 / HarmonyOS NEXT 7.0).

## Components

1. `src/dijun_full_verify_and_bench.c` (+ `dijun_bench_{common,cpu,sched,mm,storage,gfx,selftest}.c`, `ohos_crt_start.c`):
   - Native AArch64 OHOS musl PIE (`DT_NEEDED=[libc.so]`, `BTI+PAC`, `FULL RELRO`, `TEXTREL=0`, `RWX=0`, `R1 == R2`).
   - Supports `--cpu-cache`, `--sched-vip`, `--mm-zram`, `--storage-io`, `--gfx-media`, `--all`, `--json`, and `--self-test`.
2. `scripts/run_dijun_12topics_bughunt.sh`:
   - Pure POSIX `/bin/sh` + Toybox / MIRBSD KSH R59 12-topic verification and Stage 5 chaos bug-hunt runner (`--full`, `--chaos-round <N>`, `--dry-run`, `--self-test <dir>`).
   - Unconditional `EXIT/INT/TERM` OLED safety guard (`BRI=0 / ACTUAL=0 / AOD=OFF`) and ACM `hidumper` prohibition.
3. `tests/test_bench_suite.c`:
   - Host 3-mode sanitizer test suite (`Normal` / `ASan+UBSan+LSan` / `TSan`, `fail=0, fd_delta=0, race=0`).
4. `tools/build_and_verify_bench_suite.py`:
   - Deterministic `R1 == R2` offline builder and full ELF / sanitizer / POSIX / hygiene gate runner.
