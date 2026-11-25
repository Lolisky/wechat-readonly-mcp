"""Strictly read-only local SILK v3 decoder and offline SenseVoiceSmall ASR engine."""

from __future__ import annotations

import hashlib
import io
import json
import os
import threading
from pathlib import Path
from typing import Any

from crypto_engine import default_state_dir


class LocalVoiceTranscriber:
    """Thread-safe offline SILK -> PCM -> SenseVoiceSmall (sherpa-onnx) transcriber with per-chat cache."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.cache_dir = state_dir / "voice_cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._recognizer: Any = None
        self._mem_cache: dict[str, dict[str, Any]] = {}

    def _find_model_dir(self) -> Path | None:
        roots = [self.state_dir / "asr_models", default_state_dir() / "asr_models"]
        seen: set[Path] = set()
        for root in roots:
            if not root.is_dir() or root in seen:
                continue
            seen.add(root)
            for child in sorted(root.iterdir(), reverse=True):
                if child.is_dir() and (child / "tokens.txt").is_file():
                    if (child / "model.int8.onnx").is_file() or (child / "model.onnx").is_file():
                        return child
        return None

    def is_ready(self) -> dict[str, Any]:
        model_dir = self._find_model_dir()
        has_pysilk = False
        has_sherpa = False
        try:
            import pysilk  # noqa: F401
            has_pysilk = True
        except Exception:
            pass
        try:
            import sherpa_onnx  # noqa: F401
            has_sherpa = True
        except Exception:
            pass
        return {
            "ready": bool(model_dir and has_pysilk and has_sherpa),
            "has_pysilk": has_pysilk,
            "has_sherpa_onnx": has_sherpa,
            "model_dir": str(model_dir) if model_dir else "",
        }

    def _ensure_recognizer(self) -> Any:
        with self._lock:
            if self._recognizer is not None:
                return self._recognizer
            model_dir = self._find_model_dir()
            if not model_dir:
                raise RuntimeError(
                    "Local ASR model not found under ~/.wechat-readonly-mcp/asr_models/. "
                    "Install sherpa-onnx-sense-voice-zh-en-ja-ko-yue-int8 first."
                )
            import sherpa_onnx

            model_file = model_dir / "model.int8.onnx"
            if not model_file.is_file():
                model_file = model_dir / "model.onnx"
            threads = max(2, min((os.cpu_count() or 4) // 2, 6))
            self._recognizer = sherpa_onnx.OfflineRecognizer.from_sense_voice(
                model=str(model_file),
                tokens=str(model_dir / "tokens.txt"),
                num_threads=threads,
                use_itn=True,
                language="auto",
            )
            return self._recognizer

    def _chat_cache_path(self, chat_id: str) -> Path:
        h = hashlib.md5(chat_id.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{h}.json"

    def load_chat_cache(self, chat_id: str) -> dict[str, dict[str, Any]]:
        with self._lock:
            if chat_id in self._mem_cache:
                return self._mem_cache[chat_id]
            p = self._chat_cache_path(chat_id)
            if p.is_file():
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        self._mem_cache[chat_id] = data
                        return data
                except Exception:
                    pass
            self._mem_cache[chat_id] = {}
            return self._mem_cache[chat_id]

    def _save_chat_cache(self, chat_id: str, data: dict[str, dict[str, Any]]) -> None:
        p = self._chat_cache_path(chat_id)
        tmp = str(p) + f".tmp.{os.getpid()}"
        Path(tmp).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, p)

    def get_cached_entry(self, chat_id: str, local_id: int) -> dict[str, Any] | None:
        cache = self.load_chat_cache(chat_id)
        return cache.get(str(local_id))

    def cached_entry_count(self) -> int:
        total = 0
        for p in self.cache_dir.glob("*.json"):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    total += len(data)
            except Exception:
                pass
        return total

    @staticmethod
    def decode_silk_to_samples(blob: bytes, sample_rate: int = 16000) -> tuple[Any, float]:
        import numpy as np
        import pysilk

        if not blob:
            return np.zeros(0, dtype=np.float32), 0.0
        pcm_buf = io.BytesIO()
        try:
            pysilk.decode(io.BytesIO(blob), pcm_buf, sample_rate)
        except Exception:
            # Retry stripping leading 0x02 WeChat byte if needed
            if blob.startswith(b"\x02#!SILK_V3"):
                pcm_buf = io.BytesIO()
                pysilk.decode(io.BytesIO(blob[1:]), pcm_buf, sample_rate)
            else:
                raise
        pcm_bytes = pcm_buf.getvalue()
        samples = np.frombuffer(pcm_bytes, dtype=np.int16).astype(np.float32) / 32768.0
        duration = round(len(samples) / float(sample_rate), 2)
        return samples, duration

    def transcribe_items(
        self,
        chat_id: str,
        items: list[tuple[int, int, int, bytes]],
    ) -> dict[int, dict[str, Any]]:
        """
        Transcribe a list of (local_id, svr_id, create_time, silk_blob) tuples.
        Returns {local_id: {"text": str, "duration_sec": float, "cached": bool, ...}}.
        """
        cache = self.load_chat_cache(chat_id)
        results: dict[int, dict[str, Any]] = {}
        to_decode: list[tuple[int, int, int, bytes]] = []

        for lid, svr_id, ct, blob in items:
            hit = cache.get(str(lid))
            if hit and isinstance(hit.get("text"), str):
                results[lid] = {
                    "text": hit["text"],
                    "duration_sec": hit.get("duration_sec", 0.0),
                    "cached": True,
                }
            else:
                to_decode.append((lid, svr_id, ct, blob))

        if not to_decode:
            return results

        rec = self._ensure_recognizer()
        dirty = False
        with self._lock:
            for lid, svr_id, ct, blob in to_decode:
                try:
                    samples, dur = self.decode_silk_to_samples(blob, 16000)
                    if len(samples) == 0:
                        text = ""
                    else:
                        stream = rec.create_stream()
                        stream.accept_waveform(16000, samples)
                        rec.decode_stream(stream)
                        text = (stream.result.text or "").strip()
                    entry = {
                        "text": text,
                        "duration_sec": dur,
                        "create_time": ct,
                        "svr_id": str(svr_id),
                    }
                    cache[str(lid)] = entry
                    results[lid] = {"text": text, "duration_sec": dur, "cached": False}
                    dirty = True
                except Exception as exc:
                    results[lid] = {"text": "", "duration_sec": 0.0, "cached": False, "error": str(exc)}
            if dirty:
                self._save_chat_cache(chat_id, cache)
        return results
