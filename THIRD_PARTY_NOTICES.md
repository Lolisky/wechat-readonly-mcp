# Third-Party Notices & Acknowledgements

This project builds on community research into WeChat 4.x local storage formats and open-source speech/media tooling. All implementations in `server/` are written as a standalone, strictly read-only local MCP server.

## Technical References & Upstream Inspirations
- **wcdb-key-tool** (MIT License, CloudDreamAI / TANGandXUE): Reference for Windows WeChat 4.1+/4.2+ `com.Tencent.WCDB.Config.Cipher` read-only structure layout, macOS WeChat 4.x LLDB `CCKeyDerivationPBKDF` passphrase capture + PBKDF2-HMAC-SHA512 derivation, and SQLCipher 4 verification.
- **wechat-local-agent-mcp** (MIT License): Reference for local-first read-only MCP safety framing and WeChat 4.x table structures.
- **wechat-cli-plus** (Apache License 2.0): Reference for WeChat 4.x `kvcomm` offline V2 image key derivation and `WXGF` container parsing.

## Runtime Libraries & Optional Models
- **PyCryptodome** (BSD / Public Domain) — SQLCipher 4 AES-CBC and `.dat` AES-ECB decryption.
- **python-zstandard** (BSD-3-Clause) — Zstandard decompression for `WCDB_CT_message_content = 4` rows.
- **PyMuPDF / pypdf / python-docx / openpyxl / python-pptx** — Local Office & PDF document text extraction.
- **PyAV / Pillow** — In-memory `WXGF` (HEVC Annex-B) frame decoding to standard JPEG and image validation.
- **silk-python** — In-memory WeChat `SILK v3` audio decoding to 16 kHz PCM.
- **sherpa-onnx** (Apache-2.0, k2-fsa) & **SenseVoiceSmall** (FunAudioLLM, Apache-2.0) — Optional 100% offline multilingual voice transcription (`zh` / `en` / `ja` / `ko` / `yue`).
