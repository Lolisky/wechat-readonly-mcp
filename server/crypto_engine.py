"""Read-only SQLCipher 4 DB cache, Config.Cipher key scanner, and .dat image decoder for WeChat 4.x."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac as hmac_mod
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
RESERVE_SZ = 80  # IV(16) + HMAC-SHA512(64)
SQLITE_HDR = b"SQLite format 3\x00"
WAL_HEADER_SZ = 32
WAL_FRAME_HEADER_SZ = 24

# Windows 4.1+/4.2+ Config.Cipher scanner constants
WINDOWS_CONFIG_CIPHER_NAME = b"com.Tencent.WCDB.Config.Cipher"
WINDOWS_CONFIG_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b"
    "450048844c2448488944254048584c24"
)
WINDOWS_MAX_USER_ADDRESS = 0x0000_8000_0000_0000
WINDOWS_CONFIG_BLOB_MAX = 1024
WINDOWS_CONFIG_LITERAL_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")

V1_MAGIC = b"\x07\x08V1\x08\x07"
V2_MAGIC = b"\x07\x08V2\x08\x07"
V1_AES_KEY = b"cfcd208495d565ef"
WXGF_MAGIC = b"wxgf"
IMAGE_MAGICS = (
    (b"\xff\xd8\xff\xe0", ".jpg"),
    (b"\xff\xd8\xff\xe1", ".jpg"),
    (b"\xff\xd8\xff\xdb", ".jpg"),
    (b"\xff\xd8\xff\xee", ".jpg"),
    (b"\xff\xd8\xff\xfe", ".jpg"),
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"GIF87a", ".gif"),
    (b"GIF89a", ".gif"),
    (b"RIFF", ".webp"),
    (WXGF_MAGIC, ".wxgf"),
)


def default_state_dir() -> Path:
    return Path.home() / ".wechat-readonly-mcp"


def discover_wechat_account_dir(configured_dir: str = "") -> Path | None:
    """Auto-discover the active WeChat 4.x account folder under Documents/xwechat_files."""
    if configured_dir:
        p = Path(configured_dir).expanduser()
        if p.is_dir():
            return p

    docs = Path.home() / "Documents"
    candidates_root = [docs / "xwechat_files"]
    # Also check Windows shell MyDocuments if redirected (e.g., OneDrive)
    if os.name == "nt":
        try:
            buf = ctypes.create_unicode_buffer(260)
            ctypes.windll.shell32.SHGetFolderPathW(None, 5, None, 0, buf)
            if buf.value:
                sh_docs = Path(buf.value) / "xwechat_files"
                if sh_docs not in candidates_root:
                    candidates_root.append(sh_docs)
        except Exception:
            pass

    best: tuple[float, Path] | None = None
    for root in candidates_root:
        if not root.is_dir():
            continue
        for child in root.iterdir():
            if not child.is_dir():
                continue
            if child.name.lower() in {"all_users", "backup", "applet"}:
                continue
            db_storage = child / "db_storage"
            if db_storage.is_dir():
                try:
                    mtime = (db_storage / "session" / "session.db").stat().st_mtime
                except OSError:
                    mtime = db_storage.stat().st_mtime
                if best is None or mtime > best[0]:
                    best = (mtime, child)
    return best[1] if best else None


def verify_enc_key(enc_key: bytes, db_page1: bytes) -> bool:
    """Verify SQLCipher 4 (HMAC-SHA512) or 3.9+ (HMAC-SHA1) page 1 MAC."""
    salt = db_page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    # SQLCipher 4 (HMAC-SHA512, WeChat 4.x)
    try:
        mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
        hmac_data = db_page1[SALT_SZ: PAGE_SZ - RESERVE_SZ + 16]
        stored_hmac = db_page1[PAGE_SZ - 64: PAGE_SZ]
        hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha512)
        hm.update(struct.pack("<I", 1))
        if hm.digest() == stored_hmac:
            return True
    except Exception:
        pass
    # Fallback HMAC-SHA1
    try:
        mac_key = hashlib.pbkdf2_hmac("sha1", enc_key, mac_salt, 64000, dklen=KEY_SZ)
        hmac_data = db_page1[SALT_SZ: PAGE_SZ - 32]
        stored_hmac = db_page1[PAGE_SZ - 32: PAGE_SZ - 12]
        hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha1)
        hm.update(struct.pack("<I", 1))
        return hm.digest()[:20] == stored_hmac
    except Exception:
        return False


def decrypt_page(enc_key: bytes, page_data: bytes, pgno: int) -> bytes:
    iv = page_data[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + 16]
    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    if pgno == 1:
        decrypted = cipher.decrypt(page_data[SALT_SZ: PAGE_SZ - RESERVE_SZ])
        return SQLITE_HDR + decrypted + b"\x00" * RESERVE_SZ
    decrypted = cipher.decrypt(page_data[: PAGE_SZ - RESERVE_SZ])
    return decrypted + b"\x00" * RESERVE_SZ


def full_decrypt(db_path: str, out_path: str, enc_key: bytes) -> int:
    """Decrypt entire SQLCipher 4 database in buffered chunks to an atomic target file."""
    file_size = os.path.getsize(db_path)
    total_pages = file_size // PAGE_SZ
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    tmp_out = out_path + f".tmp.{os.getpid()}"
    chunk_pages = 256  # 1 MiB read/write buffer
    zero_res = b"\x00" * RESERVE_SZ
    try:
        with open(db_path, "rb") as fin, open(tmp_out, "wb") as fout:
            pgno = 1
            while pgno <= total_pages:
                n_pages = min(chunk_pages, total_pages - pgno + 1)
                raw = fin.read(n_pages * PAGE_SZ)
                if not raw:
                    break
                out_parts = []
                actual = len(raw) // PAGE_SZ
                for i in range(actual):
                    off = i * PAGE_SZ
                    page = raw[off: off + PAGE_SZ]
                    iv = page[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + 16]
                    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
                    if pgno == 1:
                        dec = cipher.decrypt(page[SALT_SZ: PAGE_SZ - RESERVE_SZ])
                        out_parts.append(SQLITE_HDR + dec + zero_res)
                    else:
                        dec = cipher.decrypt(page[: PAGE_SZ - RESERVE_SZ])
                        out_parts.append(dec + zero_res)
                    pgno += 1
                fout.write(b"".join(out_parts))
        os.replace(tmp_out, out_path)
    except Exception:
        try:
            os.remove(tmp_out)
        except OSError:
            pass
        raise
    return total_pages


def read_wal_salts(wal_path: str) -> tuple[int, int, int]:
    """Return (salt1, salt2, wal_size) for a SQLite WAL file."""
    if not os.path.exists(wal_path):
        return (0, 0, 0)
    try:
        sz = os.path.getsize(wal_path)
        if sz < WAL_HEADER_SZ:
            return (0, 0, sz)
        with open(wal_path, "rb") as f:
            hdr = f.read(WAL_HEADER_SZ)
        if len(hdr) < WAL_HEADER_SZ:
            return (0, 0, sz)
        s1, s2 = struct.unpack(">II", hdr[16:24])
        return (s1, s2, sz)
    except OSError:
        return (0, 0, 0)


def decrypt_wal(wal_path: str, out_path: str, enc_key: bytes, start_offset: int = WAL_HEADER_SZ) -> tuple[int, int]:
    """Patch decrypted WAL frames onto out_path. Returns (patched_frames, end_offset)."""
    if not os.path.exists(wal_path):
        return (0, 0)
    wal_size = os.path.getsize(wal_path)
    if wal_size <= WAL_HEADER_SZ:
        return (0, WAL_HEADER_SZ)
    patched = 0
    end_off = start_offset
    with open(wal_path, "rb") as wf, open(out_path, "r+b") as df:
        wal_hdr = wf.read(WAL_HEADER_SZ)
        if len(wal_hdr) < WAL_HEADER_SZ:
            return (0, 0)
        wal_salt1, wal_salt2 = struct.unpack(">II", wal_hdr[16:24])
        frame_size = WAL_FRAME_HEADER_SZ + PAGE_SZ
        pos = max(WAL_HEADER_SZ, start_offset)
        wf.seek(pos)
        while pos + frame_size <= wal_size:
            fh = wf.read(WAL_FRAME_HEADER_SZ)
            if len(fh) < WAL_FRAME_HEADER_SZ:
                break
            pgno = struct.unpack(">I", fh[0:4])[0]
            frame_salt1, frame_salt2 = struct.unpack(">II", fh[8:16])
            ep = wf.read(PAGE_SZ)
            if len(ep) < PAGE_SZ:
                break
            pos += frame_size
            end_off = pos
            if pgno == 0 or pgno > 2_000_000:
                continue
            if frame_salt1 != wal_salt1 or frame_salt2 != wal_salt2:
                continue
            dec = decrypt_page(enc_key, ep, pgno)
            df.seek((pgno - 1) * PAGE_SZ)
            df.write(dec)
            patched += 1
    return (patched, end_off)


def normalize_key_lookup(all_keys: dict[str, Any], rel_key: str) -> dict[str, Any] | None:
    """Match key entry regardless of slash direction."""
    variants = (
        rel_key,
        rel_key.replace("/", "\\"),
        rel_key.replace("\\", "/"),
    )
    for v in variants:
        if v in all_keys:
            return all_keys[v]
    return None


class FastDBCache:
    """Thread-safe mtime + incremental-WAL decrypted SQLite cache."""

    def __init__(self, all_keys: dict[str, Any], db_dir: str, cache_dir: Path) -> None:
        self._all_keys = all_keys
        self._db_dir = db_dir
        self._cache_dir = cache_dir
        self._meta_file = cache_dir / "_mtimes.json"
        self._lock = threading.RLock()
        self._meta: dict[str, dict[str, Any]] = {}
        cache_dir.mkdir(parents=True, exist_ok=True)
        self._load_meta()

    def update_keys(self, all_keys: dict[str, Any]) -> None:
        with self._lock:
            self._all_keys = all_keys

    def _cache_path(self, rel_key: str) -> str:
        norm = rel_key.replace("\\", "/")
        h = hashlib.md5(norm.encode("utf-8")).hexdigest()[:12]
        stem = Path(norm).stem
        return str(self._cache_dir / f"{stem}_{h}.db")

    def _load_meta(self) -> None:
        if not self._meta_file.exists():
            return
        try:
            self._meta = json.loads(self._meta_file.read_text(encoding="utf-8"))
        except Exception:
            self._meta = {}

    def _save_meta(self) -> None:
        try:
            tmp = str(self._meta_file) + ".tmp"
            Path(tmp).write_text(json.dumps(self._meta, indent=2), encoding="utf-8")
            os.replace(tmp, self._meta_file)
        except OSError:
            pass

    def get(self, rel_key: str) -> str | None:
        with self._lock:
            key_info = normalize_key_lookup(self._all_keys, rel_key)
            if not key_info:
                return None
            norm_key = rel_key.replace("\\", "/")
            db_path = os.path.join(self._db_dir, *norm_key.split("/"))
            wal_path = db_path + "-wal"
            if not os.path.exists(db_path):
                return None

            try:
                db_st = os.stat(db_path)
                db_mt, db_sz = db_st.st_mtime, db_st.st_size
                wal_mt = os.path.getmtime(wal_path) if os.path.exists(wal_path) else 0.0
            except OSError:
                return None

            wal_s1, wal_s2, wal_sz = read_wal_salts(wal_path)
            out_path = self._cache_path(norm_key)
            prev = self._meta.get(norm_key)

            # Fast path 1: completely unchanged
            if (
                prev
                and os.path.exists(out_path)
                and prev.get("db_mt") == db_mt
                and prev.get("db_sz") == db_sz
                and prev.get("wal_mt") == wal_mt
                and prev.get("wal_sz") == wal_sz
            ):
                return out_path

            enc_key = bytes.fromhex(key_info["enc_key"])

            # Fast path 2: base DB unchanged, WAL grew monotonically with same salt -> incremental patch!
            if (
                prev
                and os.path.exists(out_path)
                and prev.get("db_mt") == db_mt
                and prev.get("db_sz") == db_sz
                and wal_s1 != 0
                and prev.get("wal_s1") == wal_s1
                and prev.get("wal_s2") == wal_s2
                and wal_sz >= int(prev.get("wal_end", WAL_HEADER_SZ))
            ):
                _, end_off = decrypt_wal(
                    wal_path,
                    out_path,
                    enc_key,
                    start_offset=int(prev.get("wal_end", WAL_HEADER_SZ)),
                )
                self._meta[norm_key] = {
                    "db_mt": db_mt,
                    "db_sz": db_sz,
                    "wal_mt": wal_mt,
                    "wal_sz": wal_sz,
                    "wal_s1": wal_s1,
                    "wal_s2": wal_s2,
                    "wal_end": end_off,
                    "path": out_path,
                }
                self._save_meta()
                return out_path

            # Full decrypt base DB + apply WAL
            full_decrypt(db_path, out_path, enc_key)
            end_off = WAL_HEADER_SZ
            if os.path.exists(wal_path) and wal_sz > WAL_HEADER_SZ:
                _, end_off = decrypt_wal(wal_path, out_path, enc_key, start_offset=WAL_HEADER_SZ)
            self._meta[norm_key] = {
                "db_mt": db_mt,
                "db_sz": db_sz,
                "wal_mt": wal_mt,
                "wal_sz": wal_sz,
                "wal_s1": wal_s1,
                "wal_s2": wal_s2,
                "wal_end": end_off,
                "path": out_path,
            }
            self._save_meta()
            return out_path


# ============================================================
# Windows Read-Only Config.Cipher DB Key Scanner (WeChat 4.1+/4.2+)
# ============================================================

if os.name == "nt":
    _kernel32 = ctypes.windll.kernel32

    class _MBI(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", wt.DWORD),
            ("_pad1", wt.DWORD),
            ("RegionSize", ctypes.c_uint64),
            ("State", wt.DWORD),
            ("Protect", wt.DWORD),
            ("Type", wt.DWORD),
            ("_pad2", wt.DWORD),
        ]


def _get_weixin_pids() -> list[tuple[int, int]]:
    r = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq Weixin.exe", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    pids: list[tuple[int, int]] = []
    for line in r.stdout.strip().splitlines():
        if not line.strip():
            continue
        parts = line.strip('"').split('","')
        if len(parts) >= 5:
            pid = int(parts[1])
            mem = int(parts[4].replace(",", "").replace(" K", "").strip() or "0")
            pids.append((pid, mem))
    pids.sort(key=lambda x: x[1], reverse=True)
    return pids


def _read_proc_mem(h: int, addr: int, sz: int) -> bytes | None:
    buf = ctypes.create_string_buffer(sz)
    n = ctypes.c_size_t(0)
    if _kernel32.ReadProcessMemory(h, ctypes.c_uint64(addr), buf, sz, ctypes.byref(n)):
        return buf.raw[: n.value]
    return None


def _enum_proc_regions(h: int) -> list[tuple[int, int]]:
    regs: list[tuple[int, int]] = []
    addr = 0
    mbi = _MBI()
    readable = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
    while addr < 0x7FFFFFFFFFFF:
        if _kernel32.VirtualQueryEx(h, ctypes.c_uint64(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == 0x1000 and mbi.Protect in readable and 0 < mbi.RegionSize < 500 * 1024 * 1024:
            regs.append((mbi.BaseAddress, mbi.RegionSize))
        nxt = mbi.BaseAddress + mbi.RegionSize
        if nxt <= addr:
            break
        addr = nxt
    return regs


def _xor_repeat(data: bytes, mask: bytes) -> bytes:
    mlen = len(mask)
    return bytes(b ^ mask[i % mlen] for i, b in enumerate(data))


def _u64(data: bytes, off: int) -> int:
    if off < 0 or off + 8 > len(data):
        return 0
    return struct.unpack_from("<Q", data, off)[0]


def _probable_key(data: bytes) -> bool:
    return len(data) == KEY_SZ and len(set(data)) >= 15 and data not in {b"\x00" * KEY_SZ, b"\xff" * KEY_SZ}


def extract_all_db_keys(db_dir: str, output_path: Path) -> dict[str, Any]:
    """Read-only Config.Cipher scan on Weixin.exe to extract and HMAC-verify all DB keys."""
    if os.name != "nt":
        raise RuntimeError("Windows Config.Cipher scanner requires Windows")

    db_files: list[tuple[str, str, int, str, bytes]] = []
    salt_to_dbs: dict[str, list[str]] = {}
    for root, _, files in os.walk(db_dir):
        for name in files:
            if not name.endswith(".db") or name.endswith("-wal") or name.endswith("-shm"):
                continue
            fp = os.path.join(root, name)
            sz = os.path.getsize(fp)
            if sz < PAGE_SZ:
                continue
            with open(fp, "rb") as f:
                page1 = f.read(PAGE_SZ)
            rel = os.path.relpath(fp, db_dir)
            salt_hex = page1[:SALT_SZ].hex()
            db_files.append((rel, fp, sz, salt_hex, page1))
            salt_to_dbs.setdefault(salt_hex, []).append(rel)

    pids = _get_weixin_pids()
    if not pids:
        raise RuntimeError("Weixin.exe is not running; open WeChat first to refresh keys")

    key_map: dict[str, str] = {}
    remaining = set(salt_to_dbs.keys())
    t0 = time.time()

    for pid, _ in pids:
        if not remaining:
            break
        h = _kernel32.OpenProcess(0x0410, False, pid)
        if not h:
            continue
        try:
            regs = _enum_proc_regions(h)
            needle_addrs: set[int] = set()
            for base, size in regs:
                data = _read_proc_mem(h, base, size)
                if not data:
                    continue
                pos = data.find(WINDOWS_CONFIG_CIPHER_NAME)
                while pos >= 0:
                    needle_addrs.add(base + pos)
                    pos = data.find(WINDOWS_CONFIG_CIPHER_NAME, pos + 1)

            if not needle_addrs:
                continue

            patterns = [
                struct.pack("<Q", a) + struct.pack("<Q", len(WINDOWS_CONFIG_CIPHER_NAME))
                for a in needle_addrs
            ]
            seen_cands: set[tuple[str, str | None]] = set()
            for base, size in regs:
                if not remaining:
                    break
                data = _read_proc_mem(h, base, size)
                if not data:
                    continue
                for pat in patterns:
                    pos = data.find(pat)
                    while pos >= 0:
                        node = _read_proc_mem(h, base + pos - 0x10, 0x50)
                        if node and len(node) >= 0x40:
                            if _u64(node, 0x10) in needle_addrs and _u64(node, 0x18) == len(WINDOWS_CONFIG_CIPHER_NAME):
                                cfg_ptr = _u64(node, 0x28)
                                if 0x10000 <= cfg_ptr < WINDOWS_MAX_USER_ADDRESS:
                                    obj = _read_proc_mem(h, cfg_ptr + 0x88, 0x28)
                                    if obj and len(obj) >= 0x18:
                                        dptr = _u64(obj, 0x8)
                                        dlen = _u64(obj, 0x10)
                                        if 0 < dlen <= WINDOWS_CONFIG_BLOB_MAX and 0x10000 <= dptr < WINDOWS_MAX_USER_ADDRESS:
                                            blob = _read_proc_mem(h, dptr, int(dlen))
                                            if blob and len(blob) == dlen:
                                                decoded = _xor_repeat(blob, WINDOWS_CONFIG_XOR_MASK)
                                                for m in WINDOWS_CONFIG_LITERAL_RE.finditer(decoded):
                                                    run = m.group(1).decode("ascii").lower()
                                                    if len(run) < 64:
                                                        continue
                                                    khex = run[:64]
                                                    esalt = run[64:96] if len(run) >= 96 else None
                                                    cand = (khex, esalt)
                                                    if cand in seen_cands:
                                                        continue
                                                    seen_cands.add(cand)
                                                    kbytes = bytes.fromhex(khex)
                                                    if not _probable_key(kbytes):
                                                        continue
                                                    targets = [esalt] if esalt in remaining else list(remaining)
                                                    for sh in targets:
                                                        for _rel, _fp, _sz, s, p1 in db_files:
                                                            if s == sh and verify_enc_key(kbytes, p1):
                                                                key_map[sh] = khex
                                                                remaining.discard(sh)
                                                                break
                        pos = data.find(pat, pos + 1)
        finally:
            _kernel32.CloseHandle(h)

    result: dict[str, Any] = {}
    for rel, _fp, sz, salt_hex, _p1 in db_files:
        if salt_hex in key_map:
            result[rel] = {
                "enc_key": key_map[salt_hex],
                "salt": salt_hex,
                "size_mb": round(sz / 1024 / 1024, 1),
            }

    if not result:
        raise RuntimeError("No database keys could be extracted from Weixin.exe")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(output_path) + ".tmp"
    Path(tmp).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, output_path)
    return {
        "matched": len(result),
        "total": len(db_files),
        "elapsed_sec": round(time.time() - t0, 2),
        "keys": result,
    }


# ============================================================
# WeChat .dat Image Decoder (Legacy XOR, V1 AES+XOR, V2 AES+XOR)
# ============================================================

def _detect_image_ext(data: bytes) -> str | None:
    for magic, ext in IMAGE_MAGICS:
        if data.startswith(magic):
            if ext == ".webp" and (len(data) < 12 or data[8:12] != b"WEBP"):
                continue
            return ext
    return None


def _unpad_pkcs7(data: bytes) -> bytes:
    if not data:
        return data
    pad = data[-1]
    if 1 <= pad <= 16 and data[-pad:] == bytes([pad]) * pad:
        return data[:-pad]
    return data


def _decode_wxgf_to_jpeg(data: bytes) -> bytes | None:
    """Decode WeChat WXGF (HEVC Annex-B container) into standard JPEG bytes."""
    import io

    idx = data.find(b"\x00\x00\x00\x01\x40\x01")
    if idx < 0:
        idx = data.find(b"\x00\x00\x00\x01\x42\x01")
    if idx < 0:
        idx = data.find(b"\x00\x00\x00\x01")
    if idx < 0:
        return None
    hevc = data[idx:]
    try:
        import av

        container = av.open(io.BytesIO(hevc), format="hevc")
        try:
            for frame in container.decode(video=0):
                img = frame.to_image()
                if img.mode not in ("RGB", "L"):
                    img = img.convert("RGB")
                buf = io.BytesIO()
                img.save(buf, format="JPEG", quality=95)
                return buf.getvalue()
        finally:
            container.close()
    except Exception:
        pass
    # Fallback to system ffmpeg if available
    ffmpeg_bin = shutil.which("ffmpeg")
    if ffmpeg_bin:
        try:
            proc = subprocess.run(
                [ffmpeg_bin, "-hide_banner", "-loglevel", "error", "-f", "hevc", "-i", "pipe:0", "-frames:v", "1", "-f", "image2pipe", "-vcodec", "mjpeg", "pipe:1"],
                input=hevc,
                capture_output=True,
                timeout=15,
            )
            if proc.returncode == 0 and proc.stdout.startswith(b"\xff\xd8\xff"):
                return proc.stdout
        except Exception:
            pass
    return None


def _finalize_image_bytes(img: bytes, ext: str) -> tuple[bytes, str] | None:
    """Convert WXGF -> JPEG and validate standard image integrity via Pillow when available."""
    import io

    if ext == ".wxgf":
        jpg = _decode_wxgf_to_jpeg(img)
        if not jpg:
            return None
        img, ext = jpg, ".jpg"
    try:
        from PIL import Image

        with Image.open(io.BytesIO(img)) as im:
            im.verify()
    except ImportError:
        pass
    except Exception:
        return None
    return img, ext


def _decrypt_v4_dat(raw: bytes, aes_key: bytes, xor_key: int) -> tuple[bytes, str] | None:
    if len(raw) < 15:
        return None
    aes_size, xor_size = struct.unpack("<II", raw[6:14])
    # Header is 15 bytes (6 magic + 4 aes_size + 4 xor_size + 1 byte)
    aes_padded = ((aes_size // 16) + 1) * 16 if aes_size > 0 else 0
    off = 15
    if off + aes_padded > len(raw):
        return None

    out = bytearray()
    if aes_padded > 0:
        dec = AES.new(aes_key, AES.MODE_ECB).decrypt(raw[off: off + aes_padded])
        out.extend(_unpad_pkcs7(dec))
        off += aes_padded

    mid_end = len(raw) - xor_size
    if mid_end > off:
        out.extend(raw[off:mid_end])
        off = mid_end

    if xor_size > 0 and off < len(raw):
        tail = raw[off:]
        out.extend(bytes(b ^ xor_key for b in tail))

    img = bytes(out)
    ext = _detect_image_ext(img)
    if ext:
        return img, ext
    return None


def _guess_xor_key_from_dat(raw: bytes) -> int:
    if len(raw) >= 2:
        k1 = raw[-2] ^ 0xFF
        k2 = raw[-1] ^ 0xD9
        if k1 == k2:
            return k1
    return 0x1C


def derive_v2_image_keys_from_kvcomm(self_wxid: str, sample_dat_bytes: bytes) -> tuple[str, int] | None:
    """Offline read-only V2 image key derivation from WeChat 4.x kvcomm statistic filenames."""
    if not self_wxid or not sample_dat_bytes.startswith(V2_MAGIC) or len(sample_dat_bytes) < 31:
        return None
    appdata = os.environ.get("APPDATA", "")
    roots = [
        Path(appdata) / "Tencent" / "xwechat" if appdata else None,
        Path.home() / "AppData" / "Roaming" / "Tencent" / "xwechat",
    ]
    codes: list[int] = []
    seen_codes: set[int] = set()
    for root in roots:
        if not root or not root.is_dir():
            continue
        for p in root.rglob("key_*_*.statistic"):
            m = re.match(r"key_(\d+)_", p.name)
            if m:
                c = int(m.group(1))
                if c > 0 and c not in seen_codes:
                    seen_codes.add(c)
                    codes.append(c)
    if not codes:
        return None

    wxid_clean = re.sub(r"_[0-9a-fA-F]{4,}$", "", self_wxid)
    wxid_cands = list(dict.fromkeys([wxid_clean, self_wxid]))
    blk0 = sample_dat_bytes[15:31]
    for code in codes:
        xk = code & 0xFF
        for w in wxid_cands:
            k_str = hashlib.md5(f"{code}{w}".encode("utf-8")).hexdigest()[:16]
            k16 = k_str.encode("ascii")
            dec0 = AES.new(k16, AES.MODE_ECB).decrypt(blk0)
            if _detect_image_ext(dec0):
                res = _decrypt_v4_dat(sample_dat_bytes, k16, xk)
                if res and _finalize_image_bytes(res[0], res[1]):
                    return k_str, xk
    return None


def scan_v2_image_key_from_weixin(sample_dat_bytes: bytes) -> tuple[str, int] | None:
    """Best-effort read-only scan of Weixin.exe for 16-byte V2 image AES key."""
    if os.name != "nt" or not sample_dat_bytes.startswith(V2_MAGIC) or len(sample_dat_bytes) < 31:
        return None
    blk0 = sample_dat_bytes[15:31]
    xor_k = _guess_xor_key_from_dat(sample_dat_bytes)
    pat = re.compile(rb"(?<![0-9a-zA-Z])[0-9a-f]{16,32}(?![0-9a-zA-Z])")
    seen: set[bytes] = set()
    for pid, _ in _get_weixin_pids()[:2]:
        h = _kernel32.OpenProcess(0x0410, False, pid)
        if not h:
            continue
        try:
            for base, size in _enum_proc_regions(h):
                if size > 150 * 1024 * 1024:
                    continue
                data = _read_proc_mem(h, base, size)
                if not data:
                    continue
                for m in pat.finditer(data):
                    k16 = m.group(0)[:16]
                    if k16 in seen:
                        continue
                    seen.add(k16)
                    dec = AES.new(k16, AES.MODE_ECB).decrypt(blk0)
                    if _detect_image_ext(dec):
                        res = _decrypt_v4_dat(sample_dat_bytes, k16, xor_k)
                        if res and _finalize_image_bytes(res[0], res[1]):
                            return k16.decode("ascii"), xor_k
        finally:
            _kernel32.CloseHandle(h)
    return None


def _image_resolution_tier(dat_path: Path) -> str:
    stem = dat_path.stem.lower()
    if stem.endswith("_h"):
        return "original_hd"
    if stem.endswith("_t"):
        return "thumbnail"
    return "standard"


def _probe_image_dimensions(path: Path) -> tuple[int, int] | None:
    try:
        from PIL import Image

        with Image.open(path) as im:
            return int(im.width), int(im.height)
    except Exception:
        return None


def _attach_decoded_image_meta(res: dict[str, Any], dat_path: Path, out_path: Path) -> dict[str, Any]:
    tier = _image_resolution_tier(dat_path)
    res["resolution_tier"] = tier
    try:
        res["size_bytes"] = out_path.stat().st_size
    except OSError:
        pass
    dims = _probe_image_dimensions(out_path)
    if dims:
        res["width"], res["height"] = dims
    if tier == "thumbnail":
        res["note"] = (
            "Decoded from WeChat local thumbnail (_t.dat). WeChat PC only downloads standard/HD "
            "images after you click to preview or click 'View Original' in WeChat."
        )
    return res


def decode_wechat_dat_image(
    dat_path: Path,
    cache_dir: Path,
    media_keys_path: Path,
    self_wxid: str = "",
) -> dict[str, Any]:
    """Decode a WeChat .dat image (Legacy XOR, V1, V2, including WXGF/HEVC) into a cached readable image."""
    raw = dat_path.read_bytes()
    h = hashlib.md5(str(dat_path).encode("utf-8")).hexdigest()[:16]
    img_cache_dir = cache_dir / "decoded_images"
    img_cache_dir.mkdir(parents=True, exist_ok=True)
    tier = _image_resolution_tier(dat_path)

    # Check if already decoded
    for ext in (".jpg", ".png", ".gif", ".webp"):
        cached = img_cache_dir / f"{h}{ext}"
        if cached.exists() and cached.stat().st_size > 0:
            return _attach_decoded_image_meta(
                {"ok": True, "path": str(cached), "format": ext, "cached": True},
                dat_path,
                cached,
            )

    wxgf_failed = False

    def _save_final(img_bytes: bytes, raw_ext: str, mode: str) -> dict[str, Any] | None:
        nonlocal wxgf_failed
        fin = _finalize_image_bytes(img_bytes, raw_ext)
        if not fin:
            if raw_ext == ".wxgf":
                wxgf_failed = True
            return None
        final_bytes, final_ext = fin
        out = img_cache_dir / f"{h}{final_ext}"
        out.write_bytes(final_bytes)
        res: dict[str, Any] = {"ok": True, "path": str(out), "format": final_ext, "mode": mode}
        if raw_ext == ".wxgf":
            res["original_container"] = "wxgf"
        return _attach_decoded_image_meta(res, dat_path, out)

    # Already a plaintext image (or plaintext WXGF)?
    plain_ext = _detect_image_ext(raw)
    if plain_ext:
        saved = _save_final(raw, plain_ext, "plaintext")
        if saved:
            return saved

    # V1 format (fixed key)
    if raw.startswith(V1_MAGIC):
        xk = _guess_xor_key_from_dat(raw)
        for try_xk in (xk, 0x37, 0x1C):
            res = _decrypt_v4_dat(raw, V1_AES_KEY, try_xk)
            if res:
                saved = _save_final(res[0], res[1], "v1_aes")
                if saved:
                    return saved

    # V2 format (per-account AES key + XOR)
    if raw.startswith(V2_MAGIC):
        saved_key = ""
        saved_xor = _guess_xor_key_from_dat(raw)
        if media_keys_path.exists():
            try:
                mk = json.loads(media_keys_path.read_text(encoding="utf-8"))
                saved_key = mk.get("v2_aes_key", "")
                saved_xor = int(mk.get("v2_xor_key", saved_xor))
            except Exception:
                pass
        if saved_key:
            res = _decrypt_v4_dat(raw, saved_key.encode("ascii"), saved_xor)
            if res:
                saved = _save_final(res[0], res[1], "v2_aes")
                if saved:
                    return saved
        # Step 1: Offline kvcomm derivation (fast, zero memory scan)
        derived = derive_v2_image_keys_from_kvcomm(self_wxid, raw)
        if derived:
            aes_k, xk = derived
            media_keys_path.parent.mkdir(parents=True, exist_ok=True)
            media_keys_path.write_text(
                json.dumps({"v2_aes_key": aes_k, "v2_xor_key": xk, "source": "kvcomm"}, indent=2),
                encoding="utf-8",
            )
            res = _decrypt_v4_dat(raw, aes_k.encode("ascii"), xk)
            if res:
                saved = _save_final(res[0], res[1], "v2_aes_kvcomm")
                if saved:
                    return saved
        # Step 2: Fallback live scan from Weixin.exe
        scanned = scan_v2_image_key_from_weixin(raw)
        if scanned:
            aes_k, xk = scanned
            media_keys_path.parent.mkdir(parents=True, exist_ok=True)
            media_keys_path.write_text(
                json.dumps({"v2_aes_key": aes_k, "v2_xor_key": xk, "source": "memory"}, indent=2),
                encoding="utf-8",
            )
            res = _decrypt_v4_dat(raw, aes_k.encode("ascii"), xk)
            if res:
                saved = _save_final(res[0], res[1], "v2_aes_live")
                if saved:
                    return saved
        if wxgf_failed:
            return {
                "ok": False,
                "mode": "wxgf_decoder_missing",
                "original_container": "wxgf",
                "resolution_tier": tier,
                "source_dat": str(dat_path),
                "hint": (
                    "WeChat 4.x HD images use Tencent's WXGF (HEVC) container. "
                    "Install PyAV (`pip install av pillow`) or ensure `ffmpeg` is on PATH to decode HD images."
                ),
            }
        return {
            "ok": False,
            "mode": "v2_aes_key_missing",
            "resolution_tier": tier,
            "source_dat": str(dat_path),
            "hint": "Could not derive WeChat 4.2 V2 image AES key from kvcomm or Weixin.exe memory.",
        }

    # Legacy single-byte XOR format
    if len(raw) >= 4:
        for magic, ext in IMAGE_MAGICS:
            k = raw[0] ^ magic[0]
            if all((raw[i] ^ k) == magic[i] for i in range(len(magic))):
                img = bytes(b ^ k for b in raw)
                saved = _save_final(img, ext, "legacy_xor")
                if saved:
                    return saved

    if wxgf_failed:
        return {
            "ok": False,
            "mode": "wxgf_decoder_missing",
            "original_container": "wxgf",
            "resolution_tier": tier,
            "source_dat": str(dat_path),
            "hint": (
                "WeChat 4.x HD images use Tencent's WXGF (HEVC) container. "
                "Install PyAV (`pip install av pillow`) or ensure `ffmpeg` is on PATH to decode HD images."
            ),
        }

    return {"ok": False, "mode": "unknown", "resolution_tier": tier, "source_dat": str(dat_path)}
