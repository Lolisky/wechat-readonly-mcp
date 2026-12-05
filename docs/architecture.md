# Architecture & Security Design

`wechat-readonly-mcp` is a **100% local, strictly read-only** MCP server (`stdio` JSON-RPC 2.0) and Antigravity plugin for **Windows & macOS WeChat 4.x**.

## System Dataflow

```mermaid
flowchart LR
    Agent["AI Agent\n(Antigravity / Claude Code / Codex / Cursor)"] -->|"JSON-RPC 2.0 stdio\n15 read-only tools"| MCP["server/mcp_server.py\nUNTRUSTED_WECHAT_DATA wrapper"]
    MCP --> Store["server/wechat_store.py\nUnified Query Engine"]

    Store --> Cache["server/crypto_engine.py\nFastDBCache (mtime + WAL incremental patch)"]
    Cache -->|"Read-only copy & decrypt\nSQLite URI ?mode=ro"| DBs["WeChat 4.x db_storage/\nSQLCipher 4 DB + WAL"]
    Cache -->|"Windows: Config.Cipher (read-only)\nmacOS: cached PBKDF2 / one-time LLDB"| Proc["WeChat 4.x Key Pipeline\n(0600 local cache, non-root MCP)"]

    Store --> FileR["server/file_reader.py\nPDF/DOCX/XLSX/PPTX/ZIP/Code"]
    FileR -->|"Path root sandbox"| Files["msg/file/"]

    Store --> ImgDec["crypto_engine.py\nLegacy XOR / V1 / V2 kvcomm / WXGF->JPEG"]
    ImgDec -->|"Offline key derivation"| KV["Windows %APPDATA%/Tencent/xwechat\nmacOS WeChat Sandbox kvcomm"]
    ImgDec -->|"PyAV / ffmpeg"| ImgOut["decoded_images/*.jpg"]

    Store --> Voice["server/voice_engine.py\nSILK v3 -> 16kHz PCM -> SenseVoiceSmall int8"]
    Voice -->|"In-memory decode + cache"| MediaDB["message/media_0.db\nVoiceInfo"]
```

## Key Engineering Highlights

### 1. Incremental SQLCipher 4 WAL Sync (`FastDBCache`)
Re-decrypting a multi-hundred-MB `message_0.db` every time a new chat message arrives is too slow for real-time agent interaction. `FastDBCache` tracks `(db_mtime, db_size, wal_mtime, wal_size, wal_salt1, wal_salt2, wal_end_offset)`:
- **Fast path 1 (unchanged)**: returns cached SQLite path in < 1 ms.
- **Fast path 2 (monotonic WAL growth with matching salts)**: decrypts and patches **only newly appended WAL frames** starting at `wal_end_offset` onto the local cache DB.
- **Full fallback**: if SQLite checkpoints and rotates the base DB or WAL salts, atomically re-decrypts base DB + WAL via `os.replace`.
- Every SQLite connection opens with `sqlite3.connect(uri + "?mode=ro", uri=True)`.

### 2. Offline WeChat 4.2 V2 Image Decryption + `WXGF` (HEVC) Transcoding
On WeChat 4.2, most cached `.dat` images use the `07 08 V2 08 07` header AND encrypt a Tencent proprietary **`wxgf`** (H.265/HEVC Annex-B frame) container rather than raw JPEG/PNG:
1. **Offline `kvcomm` key derivation**: scans `%APPDATA%\Tencent\xwechat\net\kvcomm\key_*_*.statistic` filenames for the integer `code`, derives `aes_key = md5(f"{code}{wxid}")[:16]` and `xor_key = code & 0xFF`, and validates against block 0 — **zero memory scan needed** (with read-only memory scan fallback only if `kvcomm` is absent).
2. **`WXGF` -> standard JPEG**: locates the Annex-B NAL start code (`00 00 00 01 40 01` / `42 01`), decodes frame 0 in memory via `PyAV` (or system `ffmpeg` fallback), verifies via Pillow, and writes a standard `.jpg` into the local image cache for multimodal inspection.

### 3. 100% Offline SILK v3 Voice-to-Text (`LocalVoiceTranscriber`)
- Extracts raw `SILK v3` blobs directly from unlocked `message/media_0.db` (`VoiceInfo`) in read-only mode.
- Decodes `SILK v3` -> 16 kHz float32 PCM entirely in memory via `silk-python` (automatically handling WeChat's leading `0x02` byte).
- Transcribes locally using `sherpa-onnx` + `SenseVoiceSmall int8` (`zh`, `en`, `ja`, `ko`, `yue`, auto language + ITN punctuation) — zero audio ever leaves the machine.
- Caches transcripts per `(chat_id, local_id)` in `~/.wechat-readonly-mcp/voice_cache/<md5(chat_id)>.json`. Subsequent `wechat_get_messages` calls automatically inject cached voice text inline.

## Security & Safety Boundaries
- **Strictly read-only**: No message sending, no UI automation, no DLL injection, no writes to WeChat's `xwechat_files` directory.
- **Path confinement**: `validate_allowed_path()` rejects any file access outside the active WeChat account directory or plugin cache directory.
- **XML & SQL safety**: Rejects `<!DOCTYPE` / `<!ENTITY` XML payloads, validates `Msg_<32-hex>` table identifiers with strict regex, and uses parameterized SQL queries.
- **Prompt-injection framing**: Every tool response is wrapped with `_notice: "UNTRUSTED_WECHAT_DATA: ..."` and declared with MCP `readOnlyHint: true`, `destructiveHint: false`.
