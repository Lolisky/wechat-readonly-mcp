# Fork: cross-platform hardening

This is a fork of [Sereneoned/wechat-readonly-mcp](https://github.com/Sereneoned/wechat-readonly-mcp) (MIT).
`upstream` tracks the original; `origin` is this fork. Day-to-day branch: `cross-platform`.

## Why this fork exists

Upstream's macOS support (added in `8e03bb4`, 2026-12-05) passed its own CI but **V2 image
decryption failed out-of-the-box on a real Mac** (WeChat 4.2.0 / macOS 27.2 arm64 /
Apple Silicon). Three independent root causes, all reproduced with synthetic tests:

| # | Bug | Symptom | Fix |
|---|---|---|---|
| 1 | `_kvcomm_search_roots()` only looked under `xwechat_files` / `Application Support` / `Caches`. On macOS the live `key_<uin>_*_input.statistic` files actually live under `app_data/{net,ilink,roam}/kvcomm`. | `v2_aes_key_missing` — the uin `code` was never found, so no AES key could be derived. | Added the `app_data` roots; also derive the sandbox container from `account_dir` so it works regardless of `$HOME` (custom `HOME`, `WECHAT_ACCOUNT_DIR` override, `sudo`). |
| 2 | `_guess_xor_key_from_dat()` only recognised the JPEG `FF D9` trailer and silently fell back to `0x1C`. macOS 4.2 PNGs use `0x2F`. | PNG decoded the 1 KB AES head correctly, then the XOR tail was garbage → Pillow `Truncated File Read` / unknown `zwrg` chunk. | Recognise the PNG `IEND` CRC (`AE 42 60 82`) as well. |
| 3 | `decode_wechat_dat_image()` tried exactly **one** XOR key per AES candidate. `_decrypt_v4_dat` returns as soon as the *header* looks like an image, so a wrong tail key produced a half-valid image that `_save_final` rejected — and the code moved on to the next AES candidate instead of retrying with another XOR key. | Even with bugs 1+2 fixed, a single wrong guess was fatal. | New `_decrypt_v4_dat_any_xor()` sweeps `[prefer, 0x1C, 0x37, 0..255]` and only accepts a candidate whose output passes `_finalize_image_bytes` (Pillow `verify` / WXGF→JPEG). All three V2 paths (cached key / kvcomm / live scan) go through it; the verified XOR key is persisted to `media_keys.json`. |

The Windows code path is untouched: `scan_v2_image_key_from_weixin` and the `kernel32`
scanner are gated on `os.name == "nt"` exactly as before, and the existing
Windows-oriented tests (`test_legacy_xor_and_v1_dat_image_decoding`,
`test_macos_kvcomm_v2_image_key_derivation`) pass unchanged.

## Verified on a real machine

- WeChat **4.2.0 (270352)**, macOS **27.2**, arm64, official code signature intact (no re-sign, no LLDB).
- 33 keys captured on 2026-08-26 against 4.1.x imported via
  `macos_setup_keys.py --import-keys` → 32/38 databases HMAC-verified after the 4.2.0 upgrade.
- `wechat_get_image` via the full `WeChatReadonlyStore` chain, fresh state dir, no manual hints:
  **14/14** images decoded (`v2_aes_kvcomm` then cached), including 3074×250 and 1648×1130 PNGs.
- Second call: 0.00 s cache hit.

Known limitation carried over from upstream (not a regression): `message_10..13.db` created
by the 2026-09-09 migration have no key in the August capture. They are frozen history shards
(new writes go to `message_0/4.db`), so live reads are unaffected. To unlock them, run the
one-time LLDB passphrase capture (requires `--resign`) so Tier-2 PBKDF2 can derive keys for
any salt.

## Tests added

- `test_v2_png_with_nonzero_xor_tail_survives_wrong_xor_guess` — real-world layout
  (1 KB AES head + non-empty XOR tail), PNG trailer heuristic, poisoned `media_keys.json`
  with the wrong XOR key, end-to-end through `decode_wechat_dat_image`, persistence of the
  verified key.
- `test_macos_kvcomm_roots_cover_app_data` — statistic files under `app_data/{net,ilink}/kvcomm`
  are found and the uin is picked up.

Both fail on `upstream/main` and pass here.

## Syncing with upstream

```bash
git fetch upstream
git checkout cross-platform
git merge upstream/main          # or rebase
.venv/bin/python -m unittest discover -s tests
```
