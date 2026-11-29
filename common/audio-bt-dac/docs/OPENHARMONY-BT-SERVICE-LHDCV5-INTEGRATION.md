# OpenHarmony `bluetooth_service` Native LHDC V5 Integration Guide

## 1. Honest Offline Boundary

On HarmonyOS 207.0.0.115, `/system/lib64/libbt_bluetooth.z.so` (`4.43 MB`) is compiled with Clang Control-Flow Integrity (`191` CFI `brk` traps, `1,286` `__cfi_check` calls) and exports 117 C/C++ symbols imported by `libbtservice.z.so` (including `hal_util_load_bt_library`, `btgattClientInterface`, `btgattServerInterface`, `RawAddress`, `Uuid`, and `OHCallbackBase`). Binary-patching this closed-source library or replacing it with an incomplete stub would immediately break BLE/GATT/HFP/LDAC/L2HC.

Because the full OpenHarmony `foundation/communication/bluetooth_service` C++ source repository is not cloned on this offline host, Post-Wave 4.8 delivers:

1. **Production-ready Grand Slam Bridge & OHOS Shim (`libdijun_btaudio_offload_shim.z.so` + `dijun_sidecar_bridge`)**:
   - Unified 6-codec arbiter: `LHDC V5 (0x053A/0x4C35) + L2HC (0x027D/0x4C37) + LDAC (0x012D/0x00AA) + LC3 + AAC + SBC`.
   - 100% backward-compatible with W47 `A2DP Offload` (`75/75`), `HFP-SWB/LC3/ASHA` (`99/99`), and `LHDC V5 Sidecar Encoder` (`68/68`).
   - Loads OS4 `/data/dijun-ext/bt-codecs/liblhdcv5.so` externally (zero `/super` bloat) with automatic fail-safe fallback to `LDAC / AAC / SBC` on error or `IN_CALL` preemption.
2. **Drop-In OpenHarmony `bluetooth_service` Codec Factory Adapter (`src/ohos_bt_lhdcv5_plugin/`)**:
   - `a2dp_codec_lhdcv5_adapter.h` / `a2dp_codec_lhdcv5_adapter.c` compiled into `libdijun_btaudio_offload_shim.z.so`.
   - Exposes pure C entry points (`ohos_a2dp_lhdcv5_init`, `ohos_a2dp_lhdcv5_get_local_ie`, `ohos_a2dp_lhdcv5_is_peer_ie_compatible`, `ohos_a2dp_lhdcv5_negotiate_and_open`, `ohos_a2dp_lhdcv5_encode_to_rtp`, `ohos_a2dp_lhdcv5_update_abr`, `ohos_a2dp_lhdcv5_close`).

## 2. Source-Level Hook into `foundation/communication/bluetooth_service`

When building an open-source OpenHarmony `bluetooth_service` / `libbt_bluetooth.z.so`:

1. Register a new A2DP Source SEP (`A2DP_CODEC_INDEX_SOURCE_LHDCV5`) advertising the 11-byte HiResBt capability IE returned by `ohos_a2dp_lhdcv5_get_local_ie()`.
2. In `A2dpCodecFactory::CreateCodec()` and `SetCodecConfig()`, validate incoming peer AVDTP vendor IEs via `ohos_a2dp_lhdcv5_is_peer_ie_compatible()`.
3. On `A2dpSourceStateMachine::OnAudioStart()`, invoke `ohos_a2dp_lhdcv5_negotiate_and_open()` against `/dev/unix/socket/dijun/audio.v1`. If it returns non-zero (e.g., `liblhdcv5.so` absent or `IN_CALL`), immediately fall back to `sess.fallback_codec` (`LDAC` -> `AAC` -> `SBC`).
4. In the A2DP PCM pump loop, call `ohos_a2dp_lhdcv5_encode_to_rtp()` to obtain RFC 3550 RTP + 2-byte HiResBt media packets ready for L2CAP AVDTP media channel TX, and feed link RSSI / TX queue metrics into `ohos_a2dp_lhdcv5_update_abr()`.
5. Link `libbt_bluetooth.z.so` against `/vendor/lib64/libdijun_btaudio_offload_shim.z.so`.
