"""Synthetic unit tests for WeChat Readonly MCP (zero real user data)."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent / "server"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from Crypto.Cipher import AES  # noqa: E402
import crypto_engine as ce  # noqa: E402
import file_reader as fr  # noqa: E402
import mcp_server as ms  # noqa: E402
import voice_engine as ve  # noqa: E402
import wechat_store as ws  # noqa: E402


def _make_encrypted_sqlcipher4_page1(enc_key: bytes, salt: bytes, plain_body: bytes) -> bytes:
    """Build a valid SQLCipher 4 encrypted page 1 with HMAC-SHA512."""
    assert len(enc_key) == ce.KEY_SZ
    assert len(salt) == ce.SALT_SZ
    iv = b"\x11" * 16
    body_len = ce.PAGE_SZ - ce.SALT_SZ - ce.RESERVE_SZ
    plain_padded = plain_body.ljust(body_len, b"\x00")[:body_len]
    encrypted_body = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(plain_padded)
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=ce.KEY_SZ)
    hmac_data = encrypted_body + iv
    hm = hmac.new(mac_key, hmac_data, hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return salt + encrypted_body + iv + hm.digest()


class CryptoEngineTests(unittest.TestCase):
    def test_sqlcipher4_verify_and_decrypt_page1(self) -> None:
        key = bytes(range(32))
        salt = b"0123456789abcdef"
        marker = b"synthetic-sqlite-header-payload"
        page1 = _make_encrypted_sqlcipher4_page1(key, salt, marker)
        self.assertEqual(len(page1), ce.PAGE_SZ)
        self.assertTrue(ce.verify_enc_key(key, page1))
        self.assertFalse(ce.verify_enc_key(bytes(reversed(key)), page1))

        decrypted = ce.decrypt_page(key, page1, 1)
        self.assertEqual(len(decrypted), ce.PAGE_SZ)
        self.assertTrue(decrypted.startswith(ce.SQLITE_HDR + marker))

    def test_legacy_xor_and_v1_dat_image_decoding(self) -> None:
        # Minimal valid 1x1 PNG generated via Pillow if available, else valid header + test skip
        try:
            from PIL import Image

            buf = io.BytesIO()
            Image.new("RGB", (2, 2), (10, 200, 100)).save(buf, format="PNG")
            png_bytes = buf.getvalue()
        except ImportError:
            self.skipTest("Pillow not installed")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache_dir = root / "cache"
            media_keys = root / "media_keys.json"

            # Legacy XOR .dat
            xor_k = 0x5A
            dat_xor = root / "legacy.dat"
            dat_xor.write_bytes(bytes(b ^ xor_k for b in png_bytes))
            res_xor = ce.decode_wechat_dat_image(dat_xor, cache_dir, media_keys)
            self.assertTrue(res_xor["ok"])
            self.assertEqual(res_xor["format"], ".png")
            self.assertTrue(Path(res_xor["path"]).is_file())

            # V1 AES+XOR .dat
            pad_len = 16 - (len(png_bytes) % 16)
            padded = png_bytes + bytes([pad_len]) * pad_len
            enc_aes = AES.new(ce.V1_AES_KEY, AES.MODE_ECB).encrypt(padded)
            hdr = ce.V1_MAGIC + struct.pack("<II", len(png_bytes), 0) + b"\x00"
            dat_v1 = root / "v1_img.dat"
            dat_v1.write_bytes(hdr + enc_aes)
            res_v1 = ce.decode_wechat_dat_image(dat_v1, cache_dir, media_keys)
            self.assertTrue(res_v1["ok"])
            self.assertEqual(res_v1["format"], ".png")
            self.assertEqual(res_v1["width"], 2)
            self.assertEqual(res_v1["height"], 2)
            self.assertEqual(res_v1["resolution_tier"], "standard")

            # Missing WXGF decoder should return explicit diagnostic mode/hint
            fake_wxgf = root / "bad_hd.dat"
            fake_wxgf.write_bytes(ce.WXGF_MAGIC + b"\x00\x00\x00\x00not_hevc")
            res_wxgf = ce.decode_wechat_dat_image(fake_wxgf, cache_dir, media_keys)
            self.assertFalse(res_wxgf["ok"])
            self.assertEqual(res_wxgf["mode"], "wxgf_decoder_missing")
            self.assertIn("PyAV", res_wxgf["hint"])

    def test_hd_image_variant_priority_and_chat_grouping(self) -> None:
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow not installed")

        def _make_png(w: int, h: int) -> bytes:
            b = io.BytesIO()
            Image.new("RGB", (w, h), (40, 120, 220)).save(b, format="PNG")
            return b.getvalue()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            acct = root / "wxid_demo_abcd"
            chat_id = "wxid_friend"
            chash = hashlib.md5(chat_id.encode("utf-8")).hexdigest()
            img_dir = acct / "msg" / "attach" / chash / "2026-11" / "Img"
            img_dir.mkdir(parents=True)
            (acct / "db_storage").mkdir(parents=True)

            # Group 1: has _t (120x80), plain (640x480), and _h (1920x1080) -> MUST pick _h!
            (img_dir / "img1_t.dat").write_bytes(_make_png(120, 80))
            (img_dir / "img1.dat").write_bytes(_make_png(640, 480))
            (img_dir / "img1_h.dat").write_bytes(_make_png(1920, 1080))
            # Group 2: has ONLY _h (2000x1200) and _t (100x60) -> MUST pick _h!
            (img_dir / "img2_t.dat").write_bytes(_make_png(100, 60))
            (img_dir / "img2_h.dat").write_bytes(_make_png(2000, 1200))
            # Group 3: has ONLY _t (160x90) -> falls back to _t with thumbnail note!
            (img_dir / "img3_t.dat").write_bytes(_make_png(160, 90))

            # Explicit staggered mtimes: img3 newest, img2 middle, img1 oldest
            os.utime(img_dir / "img1_h.dat", (1700000100, 1700000100))
            os.utime(img_dir / "img1.dat", (1700000100, 1700000100))
            os.utime(img_dir / "img1_t.dat", (1700000100, 1700000100))
            os.utime(img_dir / "img2_h.dat", (1700000200, 1700000200))
            os.utime(img_dir / "img2_t.dat", (1700000200, 1700000200))
            os.utime(img_dir / "img3_t.dat", (1700000300, 1700000300))

            store = ws.WeChatReadonlyStore(data_dir=root / "state", account_dir=str(acct))
            # 1) Passing _t.dat path directly auto-upgrades to _h.dat!
            res_single = store.get_image(dat_path=str(img_dir / "img1_t.dat"))
            self.assertEqual(res_single["count"], 1)
            img_info = res_single["images"][0]
            self.assertTrue(img_info["ok"])
            self.assertEqual(img_info["resolution_tier"], "original_hd")
            self.assertEqual((img_info["width"], img_info["height"]), (1920, 1080))
            self.assertEqual(img_info["available_tiers"], ["original_hd", "standard", "thumbnail"])

            # 2) Querying by chat groups duplicates & includes _h.dat and _t-only fallback in mtime order
            res_chat = store.get_image(chat=chat_id, limit=5)
            self.assertEqual(res_chat["count"], 3)
            imgs = res_chat["images"]
            self.assertEqual((imgs[0]["resolution_tier"], imgs[0]["width"]), ("thumbnail", 160))
            self.assertIn("thumbnail", imgs[0]["note"])
            self.assertEqual((imgs[1]["resolution_tier"], imgs[1]["width"]), ("original_hd", 2000))
            self.assertEqual((imgs[2]["resolution_tier"], imgs[2]["width"]), ("original_hd", 1920))


class FileReaderTests(unittest.TestCase):
    def test_text_html_zip_and_path_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            allowed = root / "wechat_acct"
            outside = root / "outside"
            allowed.mkdir()
            outside.mkdir()

            # Allowed UTF-8 text file
            txt = allowed / "notes.md"
            txt.write_text("# Hello\n测试中文内容", encoding="utf-8")
            checked = fr.validate_allowed_path(txt, [allowed])
            out = fr.read_local_file(checked)
            self.assertTrue(out["ok"])
            self.assertIn("测试中文内容", out["text"])

            # Path traversal outside allowed roots MUST fail
            secret = outside / "secret.txt"
            secret.write_text("nope", encoding="utf-8")
            with self.assertRaises(ValueError):
                fr.validate_allowed_path(secret, [allowed])

            # HTML script stripping
            html_file = allowed / "page.html"
            html_file.write_text("<html><script>bad()</script><body><p>Clean Text</p></body></html>", encoding="utf-8")
            html_out = fr.read_local_file(html_file)
            self.assertEqual(html_out["text"], "Clean Text")

            # ZIP listing and member extraction
            zp = allowed / "bundle.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zf.writestr("sub/readme.txt", "Inside zip content")
            zip_list = fr.read_local_file(zp)
            self.assertIn("sub/readme.txt", zip_list["text"])
            zip_member = fr.read_local_file(zp, zip_member="sub/readme.txt")
            self.assertEqual(zip_member["text"], "Inside zip content")


class VoiceAndStoreTests(unittest.TestCase):
    def test_voice_cache_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tr = ve.LocalVoiceTranscriber(Path(td))
            self.assertEqual(tr.cached_entry_count(), 0)
            tr._save_chat_cache("wxid_demo", {"101": {"text": "你好测试", "duration_sec": 2.5}})
            tr._mem_cache.clear()
            entry = tr.get_cached_entry("wxid_demo", 101)
            self.assertIsNotNone(entry)
            self.assertEqual(entry["text"], "你好测试")
            self.assertEqual(tr.cached_entry_count(), 1)

    def test_store_helpers_and_xxe_guard(self) -> None:
        self.assertEqual(ws._split_type(1), (1, 0))
        self.assertEqual(ws._split_type((6 << 32) | 49), (49, 6))
        self.assertIsNone(ws._parse_xml("<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><a/>"))
        start_ts, end_ts = ws.parse_period_or_range(period="2026-11-25")
        self.assertIsNotNone(start_ts)
        self.assertIsNotNone(end_ts)
        self.assertGreater(end_ts, start_ts)


class MCPProtocolTests(unittest.TestCase):
    def test_initialize_and_15_readonly_tools(self) -> None:
        srv = ms.WeChatMCPServer()
        init_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "wechat-readonly")
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], "1.1.1")

        tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = tools_resp["result"]["tools"]
        self.assertEqual(len(tools), 15)
        names = {t["name"] for t in tools}
        self.assertIn("wechat_get_image", names)
        self.assertIn("wechat_get_voice", names)
        self.assertIn("wechat_read_file", names)
        for t in tools:
            self.assertTrue(t["annotations"]["readOnlyHint"])
            self.assertFalse(t["annotations"]["destructiveHint"])

    def test_stdio_framing_lsp_and_newline(self) -> None:
        payload = {"jsonrpc": "2.0", "id": 9, "method": "ping"}
        buf = io.BytesIO()
        ms._write_stdio_message(buf, payload, "lsp")
        buf.seek(0)
        msg, framing = ms._read_stdio_message(buf)
        self.assertEqual(framing, "lsp")
        self.assertEqual(msg, payload)

        buf2 = io.BytesIO()
        ms._write_stdio_message(buf2, payload, "newline")
        buf2.seek(0)
        msg2, framing2 = ms._read_stdio_message(buf2)
        self.assertEqual(framing2, "newline")
        self.assertEqual(msg2, payload)


if __name__ == "__main__":
    unittest.main()
