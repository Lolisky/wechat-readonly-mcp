"""Full-format local file & attachment reader for WeChat Readonly MCP."""

from __future__ import annotations

import csv
import html
import io
import os
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_ZIP_MEMBER_BYTES = 8 * 1024 * 1024

TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".rst", ".log", ".ini", ".cfg", ".conf", ".env",
    ".json", ".jsonl", ".yaml", ".yml", ".toml", ".xml", ".svg",
    ".csv", ".tsv",
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
    ".java", ".kt", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cc", ".cs",
    ".rb", ".php", ".swift", ".scala", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".sql", ".graphql", ".proto", ".css", ".scss", ".less", ".vue", ".svelte",
    ".r", ".m", ".tex", ".bib", ".dockerfile", ".makefile",
}

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"}
AUDIO_EXTENSIONS = {".mp3", ".wav", ".m4a", ".aac", ".ogg", ".flac", ".amr", ".silk"}
VIDEO_EXTENSIONS = {".mp4", ".mov", ".avi", ".mkv", ".webm"}


class _HTMLStripper(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip = False
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style", "noscript"}:
            self._skip = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript"}:
            self._skip = False

    def handle_data(self, data: str) -> None:
        if not self._skip:
            cleaned = " ".join(data.split())
            if cleaned:
                self.parts.append(cleaned)


def _decode_bytes_text(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk", "utf-16", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _extract_pdf(path: Path) -> tuple[str, dict[str, Any]]:
    try:
        import fitz  # PyMuPDF

        doc = fitz.open(str(path))
        pages: list[str] = []
        total_pages = len(doc)
        for idx, page in enumerate(doc):
            txt = page.get_text("text").strip()
            if txt:
                pages.append(f"--- Page {idx + 1}/{total_pages} ---\n{txt}")
        doc.close()
        return "\n\n".join(pages), {"pages": total_pages, "extractor": "pymupdf"}
    except Exception:
        from pypdf import PdfReader

        reader = PdfReader(str(path))
        pages = []
        total_pages = len(reader.pages)
        for idx, page in enumerate(reader.pages):
            txt = (page.extract_text() or "").strip()
            if txt:
                pages.append(f"--- Page {idx + 1}/{total_pages} ---\n{txt}")
        return "\n\n".join(pages), {"pages": total_pages, "extractor": "pypdf"}


def _extract_docx(path: Path) -> tuple[str, dict[str, Any]]:
    try:
        import docx

        doc = docx.Document(str(path))
        parts: list[str] = []
        for p in doc.paragraphs:
            t = p.text.strip()
            if t:
                parts.append(t)
        for t_idx, table in enumerate(doc.tables):
            rows_text = []
            for row in table.rows:
                cells = [" ".join(c.text.split()) for c in row.cells]
                if any(cells):
                    rows_text.append(" | ".join(cells))
            if rows_text:
                parts.append(f"\n[Table {t_idx + 1}]\n" + "\n".join(rows_text))
        return "\n".join(parts), {"paragraphs": len(doc.paragraphs), "tables": len(doc.tables), "extractor": "python-docx"}
    except Exception:
        return _extract_ooxml_zip(path, ("word/",)), {"extractor": "zip-xml-fallback"}


def _extract_xlsx(path: Path) -> tuple[str, dict[str, Any]]:
    try:
        import openpyxl

        wb = openpyxl.load_workbook(str(path), read_only=True, data_only=True)
        parts: list[str] = []
        sheet_names = list(wb.sheetnames)
        for name in sheet_names:
            ws = wb[name]
            rows_out: list[str] = []
            row_count = 0
            for row in ws.iter_rows(values_only=True):
                row_count += 1
                vals = ["" if v is None else str(v) for v in row]
                if any(v.strip() for v in vals):
                    rows_out.append("\t".join(vals))
                if row_count >= 5000:
                    rows_out.append("... (truncated at 5000 rows)")
                    break
            if rows_out:
                parts.append(f"=== Sheet: {name} ===\n" + "\n".join(rows_out))
        wb.close()
        return "\n\n".join(parts), {"sheets": sheet_names, "extractor": "openpyxl"}
    except Exception:
        return _extract_ooxml_zip(path, ("xl/sharedStrings.xml", "xl/worksheets/")), {"extractor": "zip-xml-fallback"}


def _extract_pptx(path: Path) -> tuple[str, dict[str, Any]]:
    try:
        from pptx import Presentation

        prs = Presentation(str(path))
        slides_out: list[str] = []
        for idx, slide in enumerate(prs.slides, 1):
            lines: list[str] = []
            for shape in slide.shapes:
                if getattr(shape, "has_text_frame", False):
                    t = shape.text_frame.text.strip()
                    if t:
                        lines.append(t)
                if getattr(shape, "has_table", False):
                    for row in shape.table.rows:
                        cells = [" ".join(c.text.split()) for c in row.cells]
                        if any(cells):
                            lines.append(" | ".join(cells))
            if slide.has_notes_slide and slide.notes_slide.notes_text_frame:
                notes = slide.notes_slide.notes_text_frame.text.strip()
                if notes:
                    lines.append(f"[Notes] {notes}")
            if lines:
                slides_out.append(f"--- Slide {idx} ---\n" + "\n".join(lines))
        return "\n\n".join(slides_out), {"slides": len(prs.slides), "extractor": "python-pptx"}
    except Exception:
        return _extract_ooxml_zip(path, ("ppt/slides/", "ppt/notesSlides/")), {"extractor": "zip-xml-fallback"}


def _extract_ooxml_zip(path: Path, prefixes: tuple[str, ...]) -> str:
    chunks: list[str] = []
    with zipfile.ZipFile(path, "r") as zf:
        for name in sorted(zf.namelist()):
            if not name.startswith(prefixes) or not name.endswith(".xml"):
                continue
            info = zf.getinfo(name)
            if info.file_size > MAX_ZIP_MEMBER_BYTES:
                continue
            root = ElementTree.fromstring(zf.read(info))
            chunks.extend(t.strip() for t in root.itertext() if t and t.strip())
    return "\n".join(chunks)


def _extract_html(path: Path) -> tuple[str, dict[str, Any]]:
    raw = _decode_bytes_text(path.read_bytes())
    parser = _HTMLStripper()
    parser.feed(html.unescape(raw))
    return "\n".join(parser.parts), {"extractor": "html-parser"}


def _inspect_or_read_zip(path: Path, zip_member: str = "") -> tuple[str, dict[str, Any]]:
    with zipfile.ZipFile(path, "r") as zf:
        infos = zf.infolist()
        if not zip_member:
            entries = []
            for info in infos[:500]:
                # Fix CP437 mojibake for Chinese filenames in Windows ZIPs
                fname = info.filename
                if not (info.flag_bits & 0x800):
                    try:
                        fname = fname.encode("cp437").decode("gb18030")
                    except Exception:
                        pass
                entries.append(f"{fname} ({info.file_size} bytes)")
            header = f"ZIP archive with {len(infos)} entries"
            if len(infos) > 500:
                header += " (showing first 500)"
            header += ". Pass zip_member='<entry_name>' to read a specific file inside."
            return header + "\n" + "\n".join(entries), {"entry_count": len(infos), "extractor": "zip-list"}

        # Find requested member (match either raw or decoded name)
        target_info = None
        for info in infos:
            fname = info.filename
            decoded_name = fname
            if not (info.flag_bits & 0x800):
                try:
                    decoded_name = fname.encode("cp437").decode("gb18030")
                except Exception:
                    pass
            if zip_member in (fname, decoded_name) or decoded_name.endswith("/" + zip_member):
                target_info = info
                break
        if target_info is None:
            raise ValueError(f"ZIP member not found: {zip_member}")
        if target_info.file_size > MAX_ZIP_MEMBER_BYTES:
            raise ValueError(f"ZIP member exceeds {MAX_ZIP_MEMBER_BYTES} byte limit")
        raw = zf.read(target_info)
        ext = Path(zip_member).suffix.lower()
        if ext in TEXT_EXTENSIONS or ext in {".html", ".htm"} or not ext:
            return _decode_bytes_text(raw), {"zip_member": zip_member, "size": target_info.file_size, "extractor": "zip-member-text"}
        # For docx/pdf/xlsx/pptx inside a zip, write to temp buffer and extract
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tf:
            tf.write(raw)
            tmp_path = Path(tf.name)
        try:
            res = read_local_file(tmp_path, max_chars=200_000)
            return res.get("text", ""), {"zip_member": zip_member, "inner_meta": res.get("meta", {})}
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def validate_allowed_path(path: Path, allowed_roots: list[Path]) -> Path:
    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"Not a regular file: {resolved}")
    if not any(resolved.is_relative_to(r.resolve(strict=False)) for r in allowed_roots):
        raise ValueError(f"Path is outside allowed WeChat directories: {resolved}")
    if resolved.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)} MiB safety limit")
    return resolved


def read_local_file(
    path: Path,
    *,
    offset_chars: int = 0,
    max_chars: int = 40_000,
    zip_member: str = "",
) -> dict[str, Any]:
    """Read and extract text/metadata from any supported local WeChat file."""
    stat = path.stat()
    ext = path.suffix.lower()
    meta: dict[str, Any] = {
        "path": str(path),
        "name": path.name,
        "extension": ext,
        "size_bytes": stat.st_size,
    }

    if ext == ".pdf":
        text, extra = _extract_pdf(path)
        meta.update(extra)
    elif ext == ".docx":
        text, extra = _extract_docx(path)
        meta.update(extra)
    elif ext == ".xlsx":
        text, extra = _extract_xlsx(path)
        meta.update(extra)
    elif ext == ".pptx":
        text, extra = _extract_pptx(path)
        meta.update(extra)
    elif ext in {".html", ".htm"}:
        text, extra = _extract_html(path)
        meta.update(extra)
    elif ext == ".zip":
        text, extra = _inspect_or_read_zip(path, zip_member=zip_member)
        meta.update(extra)
    elif ext in TEXT_EXTENSIONS:
        raw = path.read_bytes()
        text = _decode_bytes_text(raw)
        meta["extractor"] = "plaintext"
    elif ext in IMAGE_EXTENSIONS:
        try:
            from PIL import Image

            with Image.open(path) as img:
                meta["width"], meta["height"] = img.size
                meta["format"] = img.format
        except Exception:
            pass
        return {
            "ok": True,
            "kind": "image",
            "meta": meta,
            "hint": "This is a local image file. Call read_file on meta.path directly to inspect it visually.",
        }
    elif ext in AUDIO_EXTENSIONS or ext in VIDEO_EXTENSIONS:
        return {
            "ok": True,
            "kind": "audio" if ext in AUDIO_EXTENSIONS else "video",
            "meta": meta,
            "hint": "Media file located on disk. Pass meta.path to read_file (supports audio/video) if inspection is needed.",
        }
    elif ext in {".doc", ".xls", ".ppt"}:
        # Legacy OLE2 office formats — try extracting readable strings or hint conversion
        return {
            "ok": False,
            "kind": "legacy_office",
            "meta": meta,
            "error": f"Legacy binary Office format ({ext}) is not directly parsed; convert via Word/Excel/LibreOffice if needed.",
        }
    else:
        # Best-effort check if file is UTF-8/GBK text despite unknown extension
        sample = path.read_bytes()[:4096]
        if b"\x00" not in sample:
            text = _decode_bytes_text(path.read_bytes())
            meta["extractor"] = "plaintext-fallback"
        else:
            return {
                "ok": False,
                "kind": "binary",
                "meta": meta,
                "error": f"Unsupported binary file type: {ext or '(no extension)'}",
            }

    total_chars = len(text)
    start = max(0, offset_chars)
    end = min(total_chars, start + max(100, min(max_chars, 200_000)))
    return {
        "ok": True,
        "kind": "text",
        "meta": meta,
        "total_chars": total_chars,
        "offset_chars": start,
        "returned_chars": end - start,
        "has_more": end < total_chars,
        "next_offset": end if end < total_chars else None,
        "text": text[start:end],
    }
