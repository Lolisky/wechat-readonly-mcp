"""Unified read-only query repository for WeChat 4.x local databases and files."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
import xml.etree.ElementTree as ET
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import zstandard as zstd

from crypto_engine import (
    FastDBCache,
    decode_wechat_dat_image,
    default_state_dir,
    discover_wechat_account_dir,
    extract_all_db_keys,
    load_macos_passphrase,
    strip_key_metadata,
)
from file_reader import read_local_file, validate_allowed_path
from voice_engine import LocalVoiceTranscriber

_ZSTD = zstd.ZstdDecompressor()
_XML_UNSAFE_RE = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE)
_SAFE_MSG_TBL_RE = re.compile(r"^Msg_[0-9a-f]{32}$")

MSG_TYPE_LABELS = {
    1: "text",
    3: "image",
    34: "voice",
    42: "contact_card",
    43: "video",
    47: "emoji",
    48: "location",
    49: "appmsg",
    50: "call",
    10000: "system",
    10002: "revoke",
}

MSG_TYPE_FILTERS = {
    "text": (1,),
    "image": (3,),
    "voice": (34,),
    "video": (43,),
    "emoji": (47,),
    "location": (48,),
    "link": (49, 5),
    "file": (49, 6),
    "forward": (49, 19),
    "quote": (49, 57),
    "appmsg": (49,),
    "call": (50,),
    "system": (10000,),
}


def _ro_connect(db_path: str) -> sqlite3.Connection:
    """Open decrypted cache SQLite strictly in read-only URI mode."""
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=15.0)


def _decompress(content: Any, ct: Any) -> str:
    if content is None:
        return ""
    if ct == 4 and isinstance(content, bytes):
        try:
            return _ZSTD.decompress(content).decode("utf-8", errors="replace")
        except Exception:
            return "(zstd_decompress_failed)"
    if isinstance(content, bytes):
        return content.decode("utf-8", errors="replace")
    return str(content)


def _parse_xml(text: str) -> ET.Element | None:
    if not text or len(text) > 200_000 or _XML_UNSAFE_RE.search(text):
        return None
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        return None


def _split_type(t: Any) -> tuple[int, int]:
    try:
        v = int(t)
    except (TypeError, ValueError):
        return 0, 0
    if v > 0xFFFFFFFF:
        return v & 0xFFFFFFFF, v >> 32
    return v, 0


def _collapse(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def parse_period_or_range(
    period: str = "",
    start_time: str = "",
    end_time: str = "",
) -> tuple[int | None, int | None]:
    now = datetime.now()
    p = (period or "").strip().lower()
    if p:
        if p in {"today", "今天"}:
            s = now.replace(hour=0, minute=0, second=0, microsecond=0)
            return int(s.timestamp()), int(now.timestamp())
        if p in {"yesterday", "昨天"}:
            y = (now - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
            e = y.replace(hour=23, minute=59, second=59)
            return int(y.timestamp()), int(e.timestamp())
        if p in {"this_week", "本周"}:
            s = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
            return int(s.timestamp()), int(now.timestamp())
        if p in {"last_week", "上周"}:
            this_mon = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
            last_mon = this_mon - timedelta(days=7)
            return int(last_mon.timestamp()), int((this_mon - timedelta(seconds=1)).timestamp())
        m = re.fullmatch(r"(\d+)\s*([hdw])", p)
        if m:
            val, unit = int(m.group(1)), m.group(2)
            delta = timedelta(hours=val) if unit == "h" else (timedelta(days=val) if unit == "d" else timedelta(weeks=val))
            return int((now - delta).timestamp()), int(now.timestamp())
        # Single YYYY-MM-DD day
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", p):
            dt = datetime.strptime(p, "%Y-%m-%d")
            return int(dt.timestamp()), int(dt.replace(hour=23, minute=59, second=59).timestamp())

    def _parse_one(val: str, is_end: bool) -> int | None:
        v = (val or "").strip()
        if not v:
            return None
        for fmt, date_only in (
            ("%Y-%m-%d %H:%M:%S", False),
            ("%Y-%m-%d %H:%M", False),
            ("%Y-%m-%d", True),
        ):
            try:
                dt = datetime.strptime(v, fmt)
                if date_only and is_end:
                    dt = dt.replace(hour=23, minute=59, second=59)
                return int(dt.timestamp())
            except ValueError:
                continue
        raise ValueError(f"Invalid time format: {v}. Expected YYYY-MM-DD[ HH:MM[:SS]]")

    return _parse_one(start_time, False), _parse_one(end_time, True)


class WeChatReadonlyStore:
    """Read-only WeChat 4.x data access engine with file/media resolution."""

    def __init__(self, data_dir: Path | None = None, account_dir: str = "") -> None:
        self.state_dir = data_dir or default_state_dir()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.keys_path = self.state_dir / "all_keys.json"
        self.media_keys_path = self.state_dir / "media_keys.json"
        self.cache_dir = self.state_dir / "db_cache"

        # Reuse keys from ~/.wechat-readonly-mcp if plugin data dir doesn't have them yet
        fallback_keys = default_state_dir() / "all_keys.json"
        if not self.keys_path.exists() and fallback_keys.exists():
            self.keys_path.write_bytes(fallback_keys.read_bytes())

        acct = discover_wechat_account_dir(account_dir or os.environ.get("WECHAT_ACCOUNT_DIR", ""))
        if not acct:
            raise RuntimeError("Could not locate WeChat 4.x xwechat_files account directory")
        self.account_dir = acct
        self.db_dir = str(acct / "db_storage")
        self.msg_dir = acct / "msg"
        self.file_dir = self.msg_dir / "file"
        self.attach_dir = self.msg_dir / "attach"
        self.video_dir = self.msg_dir / "video"

        self.all_keys = self._load_keys()
        self.cache = FastDBCache(self.all_keys, self.db_dir, self.cache_dir)
        self.voice_engine = LocalVoiceTranscriber(self.state_dir)
        self._contacts_cache: tuple[float, dict[str, str], list[dict[str, str]]] | None = None
        self._self_username = self._infer_self_username()

    def _load_keys(self) -> dict[str, Any]:
        if self.keys_path.exists():
            try:
                loaded = strip_key_metadata(json.loads(self.keys_path.read_text(encoding="utf-8")))
                if loaded:
                    return loaded
            except Exception:
                pass
        # Auto-extract on first startup (Windows live scan, or macOS cached/PBKDF2 derivation)
        try:
            res = extract_all_db_keys(self.db_dir, self.keys_path)
            return strip_key_metadata(res["keys"])
        except Exception:
            return {}

    def refresh_keys(self) -> dict[str, Any]:
        res = extract_all_db_keys(self.db_dir, self.keys_path)
        self.all_keys = strip_key_metadata(res["keys"])
        self.cache.update_keys(self.all_keys)
        self._contacts_cache = None
        return {
            "ok": True,
            "matched_dbs": res["matched"],
            "total_dbs": res["total"],
            "elapsed_sec": res["elapsed_sec"],
            "source": res.get("source", ""),
        }

    def _infer_self_username(self) -> str:
        name = self.account_dir.name
        m = re.fullmatch(r"(.+)_([0-9a-fA-F]{4,})", name)
        return m.group(1) if m else name

    def allowed_file_roots(self) -> list[Path]:
        return [self.account_dir, self.cache_dir]

    def _msg_db_keys(self) -> list[str]:
        found = []
        for k in self.all_keys:
            norm = k.replace("\\", "/")
            if re.fullmatch(r"message/message_\d+\.db", norm):
                found.append(norm)
        # Put highest-numbered (most recent) shards first for faster recent lookup
        found.sort(reverse=True)
        return found

    # ---- Contacts ----

    def _load_contacts(self) -> tuple[dict[str, str], list[dict[str, str]]]:
        contact_src = Path(self.db_dir) / "contact" / "contact.db"
        mtime = contact_src.stat().st_mtime if contact_src.exists() else 0.0
        if self._contacts_cache and self._contacts_cache[0] == mtime:
            return self._contacts_cache[1], self._contacts_cache[2]

        p = self.cache.get("contact/contact.db")
        if not p:
            return {}, []
        names: dict[str, str] = {}
        full: list[dict[str, str]] = []
        with closing(_ro_connect(p)) as conn:
            for uname, nick, remark, alias in conn.execute(
                "SELECT username, nick_name, remark, alias FROM contact"
            ).fetchall():
                display = remark or nick or uname
                names[uname] = display
                full.append({
                    "chat_id": uname,
                    "display_name": display,
                    "nick_name": nick or "",
                    "remark": remark or "",
                    "alias": alias or "",
                    "is_group": "@chatroom" in uname,
                })
        self._contacts_cache = (mtime, names, full)
        return names, full

    def _display_sender(self, username: str, names: dict[str, str]) -> str:
        if not username:
            return ""
        if username == self._self_username:
            return "我"
        return names.get(username, username)

    def resolve_chat(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        names, full = self._load_contacts()
        q = (query or "").strip()
        if not q:
            return []
        if q in names:
            for item in full:
                if item["chat_id"] == q:
                    return [item]
            return [{"chat_id": q, "display_name": names[q], "is_group": "@chatroom" in q}]
        ql = q.lower()
        exact, partial = [], []
        for item in full:
            fields = (item["display_name"], item["remark"], item["nick_name"], item["alias"], item["chat_id"])
            if any(f.lower() == ql for f in fields if f):
                exact.append(item)
            elif any(ql in f.lower() for f in fields if f):
                partial.append(item)
        results = exact + partial
        if not results and (q.startswith("wxid_") or "@chatroom" in q or q.startswith("gh_")):
            results = [{"chat_id": q, "display_name": q, "is_group": "@chatroom" in q}]
        return results[:limit]

    def _resolve_single_chat_id(self, chat: str) -> tuple[str, str]:
        names, _ = self._load_contacts()
        c = (chat or "").strip()
        if c in names or c.startswith("wxid_") or "@chatroom" in c or c.startswith("gh_"):
            return c, names.get(c, c)
        matches = self.resolve_chat(c, limit=5)
        if not matches:
            raise ValueError(f"Chat not found: {chat}. Call wechat_list_sessions or wechat_resolve_chat to find the exact chat_id.")
        return matches[0]["chat_id"], matches[0]["display_name"]

    # ---- Hardlink / File / Media Resolution ----

    def _load_dir2id(self, conn: sqlite3.Connection) -> dict[int, str]:
        try:
            return {rowid: uname for rowid, uname in conn.execute("SELECT rowid, username FROM dir2id").fetchall()}
        except sqlite3.Error:
            return {}

    @staticmethod
    def _dat_base_stem_and_tier(name: str) -> tuple[str, int, str] | None:
        if not name.lower().endswith(".dat"):
            return None
        stem = name[:-4]
        lower = stem.lower()
        if lower.endswith("_h"):
            return stem[:-2], 3, "original_hd"
        if lower.endswith("_t"):
            return stem[:-2], 1, "thumbnail"
        return stem, 2, "standard"

    @classmethod
    def _upgrade_to_best_dat_variant(cls, dat_path: Path) -> tuple[Path, list[str]]:
        """Given any WeChat .dat variant (_t / plain / _h), prefer the highest-res sibling on disk."""
        info = cls._dat_base_stem_and_tier(dat_path.name)
        if not info:
            return dat_path, []
        base, _, _ = info
        parent = dat_path.parent
        candidates = (
            (parent / f"{base}_h.dat", "original_hd"),
            (parent / f"{base}.dat", "standard"),
            (parent / f"{base}_t.dat", "thumbnail"),
        )
        best: Path | None = None
        available: list[str] = []
        for cand, label in candidates:
            try:
                if cand.is_file() and cand.stat().st_size > 0:
                    available.append(label)
                    if best is None:
                        best = cand
            except OSError:
                continue
        return (best or dat_path), available

    def _lookup_hardlink_image(self, md5_hex: str) -> Path | None:
        if not md5_hex:
            return None
        p = self.cache.get("hardlink/hardlink.db")
        if not p:
            return None
        with closing(_ro_connect(p)) as conn:
            rows = conn.execute(
                "SELECT file_name, dir1, dir2, file_size FROM image_hardlink_info_v4 WHERE LOWER(md5)=LOWER(?) ORDER BY file_size DESC, type ASC",
                (md5_hex,),
            ).fetchall()
            if not rows:
                return None
            d2i = self._load_dir2id(conn)
            best_score: tuple[int, int] | None = None
            best_path: Path | None = None
            for fname, dir1, dir2, _fsz in rows:
                d1 = d2i.get(dir1, "")
                d2 = d2i.get(dir2, "")
                if not (d1 and d2):
                    continue
                # WeChat 4.x attach path: msg/attach/<md5(chat)>/<YYYY-MM>/Img/<fname>
                for sub in ("Img", ""):
                    cand = self.attach_dir / d1 / d2 / sub / fname if sub else self.attach_dir / d1 / d2 / fname
                    if not cand.is_file():
                        continue
                    upgraded, _ = self._upgrade_to_best_dat_variant(cand)
                    info = self._dat_base_stem_and_tier(upgraded.name)
                    rank = info[1] if info else 2
                    try:
                        sz = upgraded.stat().st_size
                    except OSError:
                        sz = 0
                    score = (rank, sz)
                    if best_score is None or score > best_score:
                        best_score = score
                        best_path = upgraded
                    break
            return best_path

    def _resolve_received_file(self, filename: str, create_time: int = 0) -> Path | None:
        if not filename or not self.file_dir.is_dir():
            return None
        # Check exact month first
        months_to_check: list[Path] = []
        if create_time > 0:
            m_dir = self.file_dir / datetime.fromtimestamp(create_time).strftime("%Y-%m")
            if m_dir.is_dir():
                months_to_check.append(m_dir)
        # Then check all month dirs newest first
        for d in sorted(self.file_dir.iterdir(), reverse=True):
            if d.is_dir() and d not in months_to_check:
                months_to_check.append(d)

        fn_lower = filename.lower()
        for m_dir in months_to_check:
            exact = m_dir / filename
            if exact.is_file():
                return exact
            try:
                for entry in m_dir.iterdir():
                    if entry.is_file() and (entry.name.lower() == fn_lower or fn_lower in entry.name.lower()):
                        return entry
            except OSError:
                continue
        return None

    # ---- Rich Message Parsing ----

    def _parse_recordinfo(self, appmsg: ET.Element) -> list[dict[str, str]]:
        """Parse merged forwarded chat histories (type=19 <recorditem>)."""
        rec_raw = appmsg.findtext("recorditem") or ""
        if not rec_raw:
            return []
        rec_root = _parse_xml(rec_raw)
        if rec_root is None:
            return []
        items: list[dict[str, str]] = []
        for di in rec_root.findall(".//datalist/dataitem")[:50]:
            items.append({
                "sender": _collapse(di.findtext("sourcename") or ""),
                "time": _collapse(di.findtext("sourcetime") or ""),
                "type": di.attrib.get("datatype", ""),
                "text": _collapse(di.findtext("datadesc") or di.findtext("datatitle") or ""),
            })
        return items

    def _parse_single_message(
        self,
        local_id: int,
        local_type: int,
        create_time: int,
        real_sender_id: int,
        raw_content: Any,
        ct: Any,
        chat_id: str,
        chat_name: str,
        is_group: bool,
        names: dict[str, str],
        id_to_user: dict[int, str],
        include_media: bool = True,
    ) -> dict[str, Any]:
        content = _decompress(raw_content, ct)
        sender_from_body = ""
        body = content
        if is_group and ":\n" in content:
            sender_from_body, body = content.split(":\n", 1)

        sender_uid = id_to_user.get(real_sender_id, "")
        if is_group:
            if sender_uid and sender_uid != chat_id:
                sender_name = self._display_sender(sender_uid, names)
            elif sender_from_body:
                sender_uid = sender_from_body
                sender_name = self._display_sender(sender_from_body, names)
            else:
                sender_name = ""
        else:
            sender_name = self._display_sender(sender_uid, names) if sender_uid else ""

        base_type, sub_type = _split_type(local_type)
        msg_type = MSG_TYPE_LABELS.get(base_type, f"type_{base_type}")
        record: dict[str, Any] = {
            "local_id": local_id,
            "time": datetime.fromtimestamp(create_time).strftime("%Y-%m-%d %H:%M:%S"),
            "timestamp": create_time,
            "sender": sender_name,
            "type": msg_type,
            "text": "",
        }

        if base_type == 1:
            record["text"] = body
        elif base_type == 3:
            # Image
            root = _parse_xml(body)
            md5_hex = ""
            if root is not None:
                img_el = root.find(".//img")
                if img_el is not None:
                    md5_hex = img_el.attrib.get("md5", "")
            record["text"] = "[图片]"
            if md5_hex:
                record["image_md5"] = md5_hex
                if include_media:
                    dat_p = self._lookup_hardlink_image(md5_hex)
                    if dat_p:
                        record["media_dat_path"] = str(dat_p)
        elif base_type == 49:
            root = _parse_xml(body)
            appmsg = root.find(".//appmsg") if root is not None else None
            if appmsg is not None:
                title = _collapse(appmsg.findtext("title") or "")
                desc = _collapse(appmsg.findtext("des") or "")
                url = (appmsg.findtext("url") or "").strip()
                try:
                    app_type = int((appmsg.findtext("type") or "").strip() or sub_type)
                except ValueError:
                    app_type = sub_type

                if app_type == 57:
                    record["type"] = "quote"
                    ref = appmsg.find(".//refermsg")
                    ref_name = _collapse(ref.findtext("displayname") or "") if ref is not None else ""
                    ref_body = _collapse(ref.findtext("content") or "") if ref is not None else ""
                    if len(ref_body) > 300:
                        ref_body = ref_body[:300] + "..."
                    record["text"] = title
                    if ref_body:
                        record["quoted"] = {"sender": ref_name, "text": ref_body}
                elif app_type == 6:
                    record["type"] = "file"
                    record["text"] = f"[文件] {title}"
                    record["file_name"] = title
                    if include_media and title:
                        fp = self._resolve_received_file(title, create_time)
                        if fp:
                            record["file_path"] = str(fp)
                            record["file_exists"] = True
                        else:
                            record["file_exists"] = False
                elif app_type == 19:
                    record["type"] = "merged_forward"
                    record["text"] = f"[合并转发] {title}"
                    items = self._parse_recordinfo(appmsg)
                    if items:
                        record["forwarded_messages"] = items
                    elif desc:
                        record["description"] = desc
                elif app_type == 5:
                    record["type"] = "link"
                    record["text"] = f"[链接] {title}"
                    if desc:
                        record["description"] = desc
                    if url:
                        record["url"] = url
                elif app_type in (33, 36, 44):
                    record["type"] = "miniprogram"
                    record["text"] = f"[小程序] {title}"
                    if desc:
                        record["description"] = desc
                else:
                    record["type"] = f"appmsg_{app_type}"
                    record["text"] = title or desc or f"[应用消息 type={app_type}]"
                    if url:
                        record["url"] = url
            else:
                record["text"] = body[:500]
        elif base_type == 34:
            cached_v = self.voice_engine.get_cached_entry(chat_id, local_id)
            if cached_v:
                dur = cached_v.get("duration_sec", 0.0)
                vtxt = cached_v.get("text", "")
                record["voice_text"] = vtxt
                record["voice_duration_sec"] = dur
                record["text"] = f"[语音 {dur}s] {vtxt}" if vtxt else f"[语音 {dur}s]"
            else:
                record["text"] = "[语音消息]"
        elif base_type == 43:
            record["text"] = "[视频消息]"
        elif base_type == 47:
            record["text"] = "[表情]"
        elif base_type == 48:
            root = _parse_xml(body)
            loc = root.find(".//location") if root is not None else None
            if loc is not None:
                record["text"] = f"[位置] {loc.attrib.get('poiname', '')} {loc.attrib.get('label', '')}".strip()
            else:
                record["text"] = "[位置]"
        elif base_type == 50:
            root = _parse_xml(body)
            raw_voip = _collapse(root.findtext(".//msg") or "") if root is not None else ""
            record["text"] = f"[通话] {raw_voip}" if raw_voip else "[通话]"
        elif base_type == 10000:
            clean = re.sub(r"<[^>]+>", "", body).strip()
            record["text"] = f"[系统] {clean}" if clean else "[系统消息]"
        elif base_type == 10002:
            clean = re.sub(r"<[^>]+>", "", body).strip()
            record["text"] = f"[撤回/系统] {clean[:200]}"
        else:
            record["text"] = body[:500] if body else f"[{msg_type}]"

        return record

    # ---- Public Query Methods ----

    def list_sessions(
        self,
        *,
        limit: int = 30,
        query: str = "",
        unread_only: bool = False,
        groups_only: bool = False,
    ) -> dict[str, Any]:
        p = self.cache.get("session/session.db")
        if not p:
            raise RuntimeError("Cannot access session.db — try calling wechat_status(refresh_keys=true)")
        names, _ = self._load_contacts()
        ql = (query or "").strip().lower()
        fetch_n = max(limit * 4, 200) if (ql or unread_only or groups_only) else limit
        with closing(_ro_connect(p)) as conn:
            rows = conn.execute(
                """
                SELECT username, unread_count, summary, last_timestamp,
                       last_msg_type, last_msg_sender, last_sender_display_name
                FROM SessionTable
                WHERE last_timestamp > 0
                ORDER BY last_timestamp DESC
                LIMIT ?
                """,
                (fetch_n,),
            ).fetchall()

        out: list[dict[str, Any]] = []
        for uname, unread, summary, ts, mtype, sender, sender_dn in rows:
            is_group = "@chatroom" in uname
            if unread_only and not (unread and unread > 0):
                continue
            if groups_only and not is_group:
                continue
            display = names.get(uname, uname)
            if ql and ql not in display.lower() and ql not in uname.lower():
                continue
            if isinstance(summary, bytes):
                summary = _decompress(summary, 4)
            s_text = str(summary or "")
            if ":\n" in s_text:
                s_text = s_text.split(":\n", 1)[1]
            bt, _ = _split_type(mtype)
            out.append({
                "chat_id": uname,
                "name": display,
                "is_group": is_group,
                "unread": unread or 0,
                "last_time": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
                "last_timestamp": ts,
                "last_type": MSG_TYPE_LABELS.get(bt, f"type_{bt}"),
                "last_sender": names.get(sender, sender_dn or sender) if (is_group and sender) else "",
                "last_message": s_text[:200],
            })
            if len(out) >= limit:
                break
        return {"count": len(out), "sessions": out}

    def _find_tables_for_chat(self, chat_id: str) -> list[tuple[str, str]]:
        tbl = f"Msg_{hashlib.md5(chat_id.encode('utf-8')).hexdigest()}"
        if not _SAFE_MSG_TBL_RE.fullmatch(tbl):
            return []
        hits: list[tuple[int, str, str]] = []
        for rel in self._msg_db_keys():
            p = self.cache.get(rel)
            if not p:
                continue
            try:
                with closing(_ro_connect(p)) as conn:
                    exists = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
                    ).fetchone()
                    if exists:
                        mx = conn.execute(f"SELECT MAX(create_time) FROM [{tbl}]").fetchone()[0] or 0
                        hits.append((mx, p, tbl))
            except sqlite3.Error:
                continue
        hits.sort(key=lambda x: x[0], reverse=True)
        return [(p, tbl) for _, p, tbl in hits]

    def get_messages(
        self,
        chat: str,
        *,
        limit: int = 50,
        offset: int = 0,
        period: str = "",
        start_time: str = "",
        end_time: str = "",
        msg_type: str = "",
        include_media: bool = True,
        transcribe_voice: bool = False,
    ) -> dict[str, Any]:
        limit = max(1, min(limit, 300))
        offset = max(0, offset)
        chat_id, chat_name = self._resolve_single_chat_id(chat)
        is_group = "@chatroom" in chat_id
        names, _ = self._load_contacts()
        start_ts, end_ts = parse_period_or_range(period, start_time, end_time)
        type_filter = MSG_TYPE_FILTERS.get((msg_type or "").strip().lower())

        tables = self._find_tables_for_chat(chat_id)
        if not tables:
            return {"chat_id": chat_id, "name": chat_name, "count": 0, "messages": []}

        clauses: list[str] = []
        params: list[Any] = []
        if start_ts is not None:
            clauses.append("create_time >= ?")
            params.append(start_ts)
        if end_ts is not None:
            clauses.append("create_time <= ?")
            params.append(end_ts)
        if type_filter:
            clauses.append("(local_type & 0xFFFFFFFF) = ?")
            params.append(type_filter[0])
            if len(type_filter) > 1:
                clauses.append("((local_type >> 32) & 0xFFFFFFFF) = ?")
                params.append(type_filter[1])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        need = limit + offset + 1
        collected: list[tuple[int, int, dict[str, Any]]] = []
        total_est = 0
        for db_path, tbl in tables:
            with closing(_ro_connect(db_path)) as conn:
                total_est += conn.execute(f"SELECT COUNT(*) FROM [{tbl}] {where_sql}", params).fetchone()[0]
                id_to_user = {r[0]: r[1] for r in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
                rows = conn.execute(
                    f"""
                    SELECT local_id, local_type, create_time, real_sender_id,
                           message_content, WCDB_CT_message_content
                    FROM [{tbl}]
                    {where_sql}
                    ORDER BY create_time DESC, local_id DESC
                    LIMIT ?
                    """,
                    (*params, need),
                ).fetchall()
                for row in rows:
                    rec = self._parse_single_message(
                        row[0], row[1], row[2], row[3], row[4], row[5],
                        chat_id, chat_name, is_group, names, id_to_user,
                        include_media=include_media,
                    )
                    collected.append((row[2], row[0], rec))

        collected.sort(key=lambda x: (x[0], x[1]), reverse=True)
        has_more = len(collected) > offset + limit or total_est > offset + limit
        page = collected[offset: offset + limit]
        page.sort(key=lambda x: (x[0], x[1]))  # chronological order within page
        messages_out = [x[2] for x in page]
        if transcribe_voice:
            uncached_lids = [
                m["local_id"]
                for m in messages_out
                if m.get("type") == "voice" and "voice_text" not in m
            ]
            if uncached_lids:
                vt_map = self._transcribe_voice_ids(chat_id, uncached_lids)
                for m in messages_out:
                    if m.get("type") == "voice" and m["local_id"] in vt_map:
                        info = vt_map[m["local_id"]]
                        vtxt = info.get("text", "")
                        dur = info.get("duration_sec", 0.0)
                        m["voice_text"] = vtxt
                        m["voice_duration_sec"] = dur
                        m["text"] = f"[语音 {dur}s] {vtxt}" if vtxt else f"[语音 {dur}s]"
        return {
            "chat_id": chat_id,
            "name": chat_name,
            "is_group": is_group,
            "total_matched": total_est,
            "returned": len(messages_out),
            "offset": offset,
            "has_more": has_more,
            "next_offset": (offset + limit) if has_more else None,
            "messages": messages_out,
        }

    def get_context(self, chat: str, local_id: int, before: int = 10, after: int = 10) -> dict[str, Any]:
        chat_id, chat_name = self._resolve_single_chat_id(chat)
        is_group = "@chatroom" in chat_id
        names, _ = self._load_contacts()
        tables = self._find_tables_for_chat(chat_id)
        for db_path, tbl in tables:
            with closing(_ro_connect(db_path)) as conn:
                anchor = conn.execute(
                    f"SELECT create_time FROM [{tbl}] WHERE local_id=?", (local_id,)
                ).fetchone()
                if not anchor:
                    continue
                id_to_user = {r[0]: r[1] for r in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
                prev_rows = conn.execute(
                    f"""
                    SELECT local_id, local_type, create_time, real_sender_id, message_content, WCDB_CT_message_content
                    FROM [{tbl}] WHERE local_id < ? ORDER BY local_id DESC LIMIT ?
                    """,
                    (local_id, max(0, min(before, 50))),
                ).fetchall()
                next_rows = conn.execute(
                    f"""
                    SELECT local_id, local_type, create_time, real_sender_id, message_content, WCDB_CT_message_content
                    FROM [{tbl}] WHERE local_id >= ? ORDER BY local_id ASC LIMIT ?
                    """,
                    (local_id, max(1, min(after + 1, 51))),
                ).fetchall()
                all_rows = list(reversed(prev_rows)) + list(next_rows)
                msgs = [
                    self._parse_single_message(
                        r[0], r[1], r[2], r[3], r[4], r[5],
                        chat_id, chat_name, is_group, names, id_to_user, include_media=True,
                    )
                    for r in all_rows
                ]
                return {"chat_id": chat_id, "name": chat_name, "anchor_local_id": local_id, "messages": msgs}
        raise ValueError(f"Message local_id={local_id} not found in chat {chat_name}")

    def search_messages(
        self,
        keyword: str,
        *,
        chat: str = "",
        period: str = "",
        start_time: str = "",
        end_time: str = "",
        msg_type: str = "",
        limit: int = 30,
    ) -> dict[str, Any]:
        kw = (keyword or "").strip()
        if not kw:
            raise ValueError("keyword must not be empty")
        limit = max(1, min(limit, 150))
        names, _ = self._load_contacts()
        start_ts, end_ts = parse_period_or_range(period, start_time, end_time)
        type_filter = MSG_TYPE_FILTERS.get((msg_type or "").strip().lower())
        kw_lower = kw.lower()

        def _search_db_table(
            conn: sqlite3.Connection,
            tbl: str,
            cid: str,
            cname: str,
            id_to_user: dict[int, str],
            out: list[tuple[int, dict[str, Any]]],
            per_chat_cap: int,
        ) -> None:
            clauses: list[str] = []
            params: list[Any] = []
            if start_ts is not None:
                clauses.append("create_time >= ?")
                params.append(start_ts)
            if end_ts is not None:
                clauses.append("create_time <= ?")
                params.append(end_ts)
            if type_filter:
                clauses.append("(local_type & 0xFFFFFFFF) = ?")
                params.append(type_filter[0])
                if len(type_filter) > 1:
                    clauses.append("((local_type >> 32) & 0xFFFFFFFF) = ?")
                    params.append(type_filter[1])
            # Match either uncompressed SQL LIKE OR zstd-compressed rows (WCDB_CT_message_content=4)
            clauses.append("(message_content LIKE ? OR WCDB_CT_message_content = 4)")
            params.append(f"%{kw}%")
            where_sql = f"WHERE {' AND '.join(clauses)}"
            is_group = "@chatroom" in cid
            found_here = 0
            # Cap scan per table to keep global search fast even with zstd rows
            rows = conn.execute(
                f"""
                SELECT local_id, local_type, create_time, real_sender_id,
                       message_content, WCDB_CT_message_content
                FROM [{tbl}]
                {where_sql}
                ORDER BY create_time DESC
                LIMIT ?
                """,
                (*params, 800 if not chat else 3000),
            ).fetchall()
            for r in rows:
                decompressed = _decompress(r[4], r[5])
                if kw_lower not in decompressed.lower():
                    continue
                rec = self._parse_single_message(
                    r[0], r[1], r[2], r[3], decompressed, 0,
                    cid, cname, is_group, names, id_to_user, include_media=True,
                )
                rec["chat_id"] = cid
                rec["chat_name"] = cname
                out.append((r[2], rec))
                found_here += 1
                if found_here >= per_chat_cap:
                    break

        hits: list[tuple[int, dict[str, Any]]] = []
        if chat:
            cid, cname = self._resolve_single_chat_id(chat)
            for db_path, tbl in self._find_tables_for_chat(cid):
                with closing(_ro_connect(db_path)) as conn:
                    id_to_user = {r[0]: r[1] for r in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
                    _search_db_table(conn, tbl, cid, cname, id_to_user, hits, limit)
        else:
            for rel in self._msg_db_keys():
                db_path = self.cache.get(rel)
                if not db_path:
                    continue
                with closing(_ro_connect(db_path)) as conn:
                    id_to_user = {r[0]: r[1] for r in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
                    tbl_to_user = {
                        f"Msg_{hashlib.md5(u.encode('utf-8')).hexdigest()}": u
                        for u in id_to_user.values()
                        if u
                    }
                    tables = [
                        r[0]
                        for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                        ).fetchall()
                        if _SAFE_MSG_TBL_RE.fullmatch(r[0])
                    ]
                    for tbl in tables:
                        cid = tbl_to_user.get(tbl, tbl)
                        cname = names.get(cid, cid)
                        _search_db_table(conn, tbl, cid, cname, id_to_user, hits, min(15, limit))

        hits.sort(key=lambda x: x[0], reverse=True)
        top = [x[1] for x in hits[:limit]]
        return {"keyword": kw, "count": len(top), "total_found": len(hits), "matches": top}

    def get_group_members(self, chat: str) -> dict[str, Any]:
        cid, cname = self._resolve_single_chat_id(chat)
        p = self.cache.get("contact/contact.db")
        if not p:
            raise RuntimeError("Cannot access contact.db")
        names, _ = self._load_contacts()
        with closing(_ro_connect(p)) as conn:
            row = conn.execute("SELECT id FROM contact WHERE username=?", (cid,)).fetchone()
            if not row:
                return {"chat_id": cid, "name": cname, "owner": "", "members": []}
            room_id = row[0]
            orow = conn.execute("SELECT owner FROM chat_room WHERE id=?", (room_id,)).fetchone()
            owner_uid = orow[0] if orow and orow[0] else ""
            mids = [r[0] for r in conn.execute("SELECT member_id FROM chatroom_member WHERE room_id=?", (room_id,)).fetchall()]
            if not mids:
                return {"chat_id": cid, "name": cname, "owner": names.get(owner_uid, owner_uid), "members": []}
            ph = ",".join("?" * len(mids))
            members = []
            for uname, nick, remark in conn.execute(
                f"SELECT username, nick_name, remark FROM contact WHERE id IN ({ph})", mids
            ).fetchall():
                members.append({
                    "username": uname,
                    "display_name": remark or nick or uname,
                    "nick_name": nick or "",
                    "remark": remark or "",
                    "is_owner": uname == owner_uid,
                })
            members.sort(key=lambda m: (0 if m["is_owner"] else 1, m["display_name"]))
            return {
                "chat_id": cid,
                "name": cname,
                "owner": names.get(owner_uid, owner_uid),
                "member_count": len(members),
                "members": members,
            }

    # ---- Files & Images ----

    def list_files(
        self,
        *,
        query: str = "",
        extension: str = "",
        month: str = "",
        limit: int = 50,
    ) -> dict[str, Any]:
        """List received files directly from WeChat's msg/file directory (newest first)."""
        if not self.file_dir.is_dir():
            return {"count": 0, "files": []}
        ql = (query or "").strip().lower()
        ext_f = (extension or "").strip().lower()
        if ext_f and not ext_f.startswith("."):
            ext_f = "." + ext_f
        items: list[tuple[float, dict[str, Any]]] = []
        for root, _, files in os.walk(self.file_dir):
            rel_dir = os.path.relpath(root, self.file_dir)
            if month and month not in rel_dir:
                continue
            for fn in files:
                if ql and ql not in fn.lower():
                    continue
                ext = os.path.splitext(fn)[1].lower()
                if ext_f and ext != ext_f:
                    continue
                fp = Path(root) / fn
                try:
                    st = fp.stat()
                except OSError:
                    continue
                items.append((
                    st.st_mtime,
                    {
                        "name": fn,
                        "extension": ext,
                        "size_bytes": st.st_size,
                        "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                        "month": rel_dir if rel_dir != "." else "",
                        "path": str(fp),
                    },
                ))
        items.sort(key=lambda x: x[0], reverse=True)
        chosen = [x[1] for x in items[: max(1, min(limit, 200))]]
        return {"total_matched": len(items), "returned": len(chosen), "files": chosen}

    def read_file_content(
        self,
        path_or_name: str,
        *,
        offset_chars: int = 0,
        max_chars: int = 40_000,
        zip_member: str = "",
    ) -> dict[str, Any]:
        p = Path(path_or_name)
        if not p.is_absolute() or not p.exists():
            resolved = self._resolve_received_file(path_or_name)
            if not resolved:
                raise ValueError(f"File not found: {path_or_name}. Call wechat_list_files to browse received files.")
            p = resolved
        checked = validate_allowed_path(p, self.allowed_file_roots())
        return read_local_file(
            checked,
            offset_chars=offset_chars,
            max_chars=max_chars,
            zip_member=zip_member,
        )

    def get_image(
        self,
        *,
        md5: str = "",
        dat_path: str = "",
        chat: str = "",
        limit: int = 5,
    ) -> dict[str, Any]:
        """Resolve and decode WeChat .dat images, always preferring highest-resolution (_h.dat > .dat > _t.dat)."""
        targets: list[tuple[Path, list[str]]] = []
        if dat_path:
            checked = validate_allowed_path(Path(dat_path), self.allowed_file_roots())
            best, tiers = self._upgrade_to_best_dat_variant(checked)
            targets.append((validate_allowed_path(best, self.allowed_file_roots()), tiers))
        elif md5:
            p = self._lookup_hardlink_image(md5)
            if not p:
                raise ValueError(f"Image MD5 not found on disk: {md5}")
            best, tiers = self._upgrade_to_best_dat_variant(p)
            targets.append((best, tiers))
        elif chat:
            cid, cname = self._resolve_single_chat_id(chat)
            # Find recent unique images in msg/attach/<md5(chat_id)>, preferring _h.dat > .dat > _t.dat
            h = hashlib.md5(cid.encode("utf-8")).hexdigest()
            cdir = self.attach_dir / h
            if not cdir.is_dir():
                return {"chat_id": cid, "name": cname, "count": 0, "images": []}
            # Group variants by (parent_dir, base_stem)
            groups: dict[tuple[str, str], dict[str, Any]] = {}
            for root, _, files in os.walk(cdir):
                for fn in files:
                    info = self._dat_base_stem_and_tier(fn)
                    if not info:
                        continue
                    base, rank, label = info
                    fp = Path(root) / fn
                    try:
                        st = fp.stat()
                    except OSError:
                        continue
                    if st.st_size <= 0:
                        continue
                    key = (root, base)
                    grp = groups.get(key)
                    if grp is None:
                        groups[key] = {
                            "best_rank": rank,
                            "best_size": st.st_size,
                            "best_path": fp,
                            "mtime": st.st_mtime,
                            "tiers": {rank: label},
                        }
                    else:
                        grp["mtime"] = max(grp["mtime"], st.st_mtime)
                        grp["tiers"][rank] = label
                        if (rank, st.st_size) > (grp["best_rank"], grp["best_size"]):
                            grp["best_rank"] = rank
                            grp["best_size"] = st.st_size
                            grp["best_path"] = fp
            ordered = sorted(groups.values(), key=lambda g: g["mtime"], reverse=True)
            for grp in ordered[: max(1, min(limit, 8))]:
                tiers_sorted = [grp["tiers"][r] for r in sorted(grp["tiers"], reverse=True)]
                targets.append((grp["best_path"], tiers_sorted))
        else:
            raise ValueError("Provide at least one of: md5, dat_path, or chat")

        results = []
        for t, tiers in targets:
            dec = decode_wechat_dat_image(
                t,
                self.cache_dir,
                self.media_keys_path,
                self_wxid=self._self_username,
                account_dir=self.account_dir,
            )
            dec["source_dat"] = str(t)
            dec["modified"] = datetime.fromtimestamp(t.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
            if tiers:
                dec["available_tiers"] = tiers
            results.append(dec)
        return {"count": len(results), "images": results}

    # ---- Voice Extraction & Offline Transcription ----

    def _transcribe_voice_ids(self, chat_id: str, local_ids: list[int]) -> dict[int, dict[str, Any]]:
        if not local_ids:
            return {}
        mdb = self.cache.get("message/media_0.db")
        if not mdb:
            return {}
        with closing(_ro_connect(mdb)) as conn:
            row = conn.execute("SELECT rowid FROM Name2Id WHERE user_name=?", (chat_id,)).fetchone()
            if not row:
                return {}
            cid_num = row[0]
            ph = ",".join("?" * len(local_ids))
            rows = conn.execute(
                f"SELECT local_id, svr_id, create_time, voice_data FROM VoiceInfo WHERE chat_name_id=? AND local_id IN ({ph})",
                (cid_num, *local_ids),
            ).fetchall()
        items = [(int(r[0]), int(r[1] or 0), int(r[2] or 0), bytes(r[3])) for r in rows if r[3]]
        return self.voice_engine.transcribe_items(chat_id, items)

    def get_voice_transcripts(
        self,
        chat: str,
        *,
        local_ids: list[int] | None = None,
        period: str = "",
        start_time: str = "",
        end_time: str = "",
        limit: int = 30,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Extract SILK voice blobs from media_0.db and transcribe offline via SenseVoiceSmall (cached)."""
        limit = max(1, min(limit, 200))
        offset = max(0, offset)
        chat_id, chat_name = self._resolve_single_chat_id(chat)
        mdb = self.cache.get("message/media_0.db")
        if not mdb:
            raise RuntimeError("Cannot access message/media_0.db — call wechat_status(refresh_keys=true)")

        start_ts, end_ts = parse_period_or_range(period, start_time, end_time)
        with closing(_ro_connect(mdb)) as conn:
            row = conn.execute("SELECT rowid FROM Name2Id WHERE user_name=?", (chat_id,)).fetchone()
            if not row:
                return {"chat_id": chat_id, "name": chat_name, "total_matched": 0, "returned": 0, "voices": []}
            cid_num = row[0]
            clauses = ["chat_name_id = ?"]
            params: list[Any] = [cid_num]
            if local_ids:
                ph = ",".join("?" * len(local_ids))
                clauses.append(f"local_id IN ({ph})")
                params.extend(int(x) for x in local_ids)
            if start_ts is not None:
                clauses.append("create_time >= ?")
                params.append(start_ts)
            if end_ts is not None:
                clauses.append("create_time <= ?")
                params.append(end_ts)
            where_sql = " AND ".join(clauses)
            total = conn.execute(f"SELECT COUNT(*) FROM VoiceInfo WHERE {where_sql}", params).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT local_id, svr_id, create_time, voice_data
                FROM VoiceInfo
                WHERE {where_sql}
                ORDER BY create_time DESC, local_id DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()

        # Resolve sender names from message_*.db for the selected local_ids
        sender_map: dict[int, str] = {}
        target_lids = [int(r[0]) for r in rows]
        if target_lids:
            names, _ = self._load_contacts()
            ph = ",".join("?" * len(target_lids))
            for db_path, tbl in self._find_tables_for_chat(chat_id):
                with closing(_ro_connect(db_path)) as mconn:
                    id_to_user = {r[0]: r[1] for r in mconn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
                    for lid, sid in mconn.execute(
                        f"SELECT local_id, real_sender_id FROM [{tbl}] WHERE local_id IN ({ph})",
                        target_lids,
                    ).fetchall():
                        u = id_to_user.get(sid, "")
                        if u:
                            sender_map[int(lid)] = self._display_sender(u, names)

        items = [(int(r[0]), int(r[1] or 0), int(r[2] or 0), bytes(r[3])) for r in rows if r[3]]
        tx_map = self.voice_engine.transcribe_items(chat_id, items)

        # Return chronologically within the page
        rows_chrono = list(reversed(rows))
        out = []
        for lid, svr_id, ct, _blob in rows_chrono:
            lid_i = int(lid)
            info = tx_map.get(lid_i, {})
            out.append({
                "local_id": lid_i,
                "time": datetime.fromtimestamp(int(ct)).strftime("%Y-%m-%d %H:%M:%S") if ct else "",
                "timestamp": int(ct or 0),
                "sender": sender_map.get(lid_i, ""),
                "duration_sec": info.get("duration_sec", 0.0),
                "text": info.get("text", ""),
                "cached": info.get("cached", False),
                **({"error": info["error"]} if "error" in info else {}),
            })
        has_more = offset + len(out) < total
        return {
            "chat_id": chat_id,
            "name": chat_name,
            "total_matched": total,
            "returned": len(out),
            "offset": offset,
            "has_more": has_more,
            "next_offset": (offset + limit) if has_more else None,
            "voices": out,
        }

    # ---- Favorites, Official Accounts (Biz), Moments (SNS), Stats ----

    def get_favorites(self, *, query: str = "", limit: int = 20) -> dict[str, Any]:
        p = self.cache.get("favorite/favorite.db")
        if not p:
            raise RuntimeError("Cannot access favorite.db")
        names, _ = self._load_contacts()
        ql = (query or "").strip()
        with closing(_ro_connect(p)) as conn:
            if ql:
                rows = conn.execute(
                    "SELECT local_id, type, update_time, content, fromusr, realchatname FROM fav_db_item WHERE content LIKE ? ORDER BY update_time DESC LIMIT ?",
                    (f"%{ql}%", limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT local_id, type, update_time, content, fromusr, realchatname FROM fav_db_item ORDER BY update_time DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        items = []
        for lid, ftype, ts, content, fromusr, realchat in rows:
            root = _parse_xml(content or "")
            summary = ""
            url = ""
            if root is not None:
                title = _collapse(root.findtext(".//pagetitle") or root.findtext(".//datatitle") or "")
                desc = _collapse(root.findtext(".//desc") or root.findtext(".//pagedesc") or "")
                url = (root.findtext(".//link") or root.findtext(".//url") or "").strip()
                summary = f"{title} — {desc}".strip(" —") if (title or desc) else "[收藏]"
            items.append({
                "id": lid,
                "type": ftype,
                "time": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "",
                "summary": summary[:600],
                "url": url,
                "from": names.get(fromusr, fromusr or ""),
                "source_chat": names.get(realchat, realchat or ""),
            })
        return {"count": len(items), "favorites": items}

    def get_biz_messages(self, *, query: str = "", limit: int = 20) -> dict[str, Any]:
        p = self.cache.get("message/biz_message_0.db")
        if not p:
            raise RuntimeError("Cannot access biz_message_0.db")
        names, _ = self._load_contacts()
        ql = (query or "").strip().lower()
        entries: list[tuple[int, dict[str, Any]]] = []
        with closing(_ro_connect(p)) as conn:
            id_to_user = {r[0]: r[1] for r in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
            tbl_to_user = {f"Msg_{hashlib.md5(u.encode()).hexdigest()}": u for u in id_to_user.values() if u}
            tables = [
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'").fetchall()
                if _SAFE_MSG_TBL_RE.fullmatch(r[0])
            ]
            for tbl in tables:
                uid = tbl_to_user.get(tbl, tbl)
                acct_name = names.get(uid, uid)
                rows = conn.execute(
                    f"SELECT local_id, create_time, message_content, WCDB_CT_message_content FROM [{tbl}] ORDER BY create_time DESC LIMIT 30"
                ).fetchall()
                for lid, ts, raw_c, ct in rows:
                    txt = _decompress(raw_c, ct)
                    if ql and ql not in txt.lower() and ql not in acct_name.lower():
                        continue
                    root = _parse_xml(txt)
                    articles = []
                    if root is not None:
                        for item in root.findall(".//mmreader/category/item")[:5]:
                            t = _collapse(item.findtext("title") or "")
                            u = (item.findtext("url") or "").strip()
                            d = _collapse(item.findtext("digest") or "")
                            if t:
                                articles.append({"title": t, "digest": d[:200], "url": u})
                    if not articles:
                        t_fallback = _collapse(root.findtext(".//title") or "") if root is not None else txt[:200]
                        articles = [{"title": t_fallback, "digest": "", "url": ""}]
                    entries.append((
                        ts,
                        {
                            "account_id": uid,
                            "account_name": acct_name,
                            "time": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
                            "articles": articles,
                        },
                    ))
        entries.sort(key=lambda x: x[0], reverse=True)
        top = [x[1] for x in entries[:limit]]
        return {"count": len(top), "items": top}

    def get_moments(self, *, author: str = "", query: str = "", limit: int = 20) -> dict[str, Any]:
        p = self.cache.get("sns/sns.db")
        if not p:
            raise RuntimeError("Cannot access sns.db")
        names, _ = self._load_contacts()
        al = (author or "").strip().lower()
        ql = (query or "").strip().lower()
        out = []
        with closing(_ro_connect(p)) as conn:
            rows = conn.execute(
                "SELECT tid, user_name, content FROM SnsTimeLine ORDER BY tid DESC LIMIT ?",
                (max(limit * 6, 150),),
            ).fetchall()
        for tid, uname, content in rows:
            disp = names.get(uname, uname or "")
            if al and al not in disp.lower() and al not in (uname or "").lower():
                continue
            root = _parse_xml(content or "")
            desc = ""
            ct_str = ""
            link_title = ""
            link_url = ""
            if root is not None:
                desc = _collapse(root.findtext(".//contentDesc") or "")
                ts_raw = root.findtext(".//createTime") or ""
                if ts_raw.isdigit():
                    ct_str = datetime.fromtimestamp(int(ts_raw)).strftime("%Y-%m-%d %H:%M:%S")
                link_title = _collapse(root.findtext(".//ContentObject/title") or "")
                link_url = (root.findtext(".//ContentObject/contentUrl") or "").strip()
            combined = f"{desc} {link_title}".strip()
            if ql and ql not in combined.lower():
                continue
            out.append({
                "tid": str(tid),
                "author_id": uname,
                "author": disp,
                "time": ct_str,
                "text": desc[:800],
                "link_title": link_title,
                "link_url": link_url,
            })
            if len(out) >= limit:
                break
        return {"count": len(out), "moments": out}

    def get_stats(self, chat: str, *, period: str = "", start_time: str = "", end_time: str = "") -> dict[str, Any]:
        cid, cname = self._resolve_single_chat_id(chat)
        names, _ = self._load_contacts()
        start_ts, end_ts = parse_period_or_range(period, start_time, end_time)
        tables = self._find_tables_for_chat(cid)
        clauses, params = [], []
        if start_ts is not None:
            clauses.append("create_time >= ?")
            params.append(start_ts)
        if end_ts is not None:
            clauses.append("create_time <= ?")
            params.append(end_ts)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        total = 0
        types: dict[str, int] = {}
        senders: dict[str, int] = {}
        for db_path, tbl in tables:
            with closing(_ro_connect(db_path)) as conn:
                id_to_user = {r[0]: r[1] for r in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
                for bt, cnt in conn.execute(
                    f"SELECT (local_type & 0xFFFFFFFF), COUNT(*) FROM [{tbl}] {where_sql} GROUP BY (local_type & 0xFFFFFFFF)",
                    params,
                ).fetchall():
                    lbl = MSG_TYPE_LABELS.get(bt, f"type_{bt}")
                    types[lbl] = types.get(lbl, 0) + cnt
                    total += cnt
                for sid, cnt in conn.execute(
                    f"SELECT real_sender_id, COUNT(*) FROM [{tbl}] {where_sql} GROUP BY real_sender_id ORDER BY COUNT(*) DESC LIMIT 20",
                    params,
                ).fetchall():
                    u = id_to_user.get(sid, str(sid))
                    senders[u] = senders.get(u, 0) + cnt
        top_senders = [
            {"sender": self._display_sender(u, names), "count": c}
            for u, c in sorted(senders.items(), key=lambda x: -x[1])[:12]
        ]
        return {
            "chat_id": cid,
            "name": cname,
            "total_messages": total,
            "type_breakdown": dict(sorted(types.items(), key=lambda x: -x[1])),
            "top_senders": top_senders,
        }

    def status(self, refresh_keys: bool = False) -> dict[str, Any]:
        refresh_info = None
        if refresh_keys:
            refresh_info = self.refresh_keys()
        file_count = sum(len(fs) for _, _, fs in os.walk(self.file_dir)) if self.file_dir.is_dir() else 0
        asr_info = self.voice_engine.is_ready()
        voice_db_ok = any(k.replace("\\", "/") == "message/media_0.db" for k in self.all_keys)
        status_out: dict[str, Any] = {
            "ok": bool(self.all_keys),
            "read_only": True,
            "platform": sys.platform,
            "account_dir": str(self.account_dir),
            "databases_unlocked": len(self.all_keys),
            "message_shards": len(self._msg_db_keys()),
            "received_files_on_disk": file_count,
            "v2_image_key_cached": self.media_keys_path.exists(),
            "voice_db_unlocked": voice_db_ok,
            "asr_ready": asr_info["ready"],
            "asr_model_dir": asr_info["model_dir"],
            "cached_voice_transcripts": self.voice_engine.cached_entry_count(),
            "refresh_result": refresh_info,
        }
        if sys.platform == "darwin":
            status_out["macos_passphrase_cached"] = load_macos_passphrase(self.state_dir) is not None
        if not self.all_keys:
            if sys.platform == "darwin":
                status_out["hint"] = (
                    "macOS WeChat 4.x keys not initialized yet. Run once in Terminal: "
                    "`sudo python3 scripts/macos_setup_keys.py` (or `--check` first)."
                )
            else:
                status_out["hint"] = (
                    "Keep WeChat 4.x logged in and call `wechat_status(refresh_keys=true)` to unlock local DBs."
                )
        return status_out
