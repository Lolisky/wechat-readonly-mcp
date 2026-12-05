#!/usr/bin/env python3
"""One-click installer for WeChat Readonly MCP & Antigravity plugin."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

PLUGIN_DIR_NAME = "wechat-readonly"
SENSEVOICE_URL = (
    "https://github.com/k2-fsa/sherpa-onnx/releases/download/asr-models/"
    "sherpa-onnx-sense-voice-zh-en-ja-ko-yue-int8-2024-07-17.tar.bz2"
)
SENSEVOICE_DIR_NAME = "sherpa-onnx-sense-voice-zh-en-ja-ko-yue-int8-2024-07-17"


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def default_target_dir() -> Path:
    return Path.home() / ".gemini" / "config" / "plugins" / PLUGIN_DIR_NAME


def default_asr_dir() -> Path:
    return Path.home() / ".wechat-readonly-mcp" / "asr_models"


def _ignore_pycache(_dir: str, names: list[str]) -> set[str]:
    return {n for n in names if n == "__pycache__" or n.endswith(".pyc") or n.endswith(".pyo")}


def install_dependencies(python_exe: str, dry_run: bool = False) -> None:
    req = repo_root() / "requirements.txt"
    cmd = [python_exe, "-m", "pip", "install", "-r", str(req)]
    print(f"Installing dependencies: {' '.join(cmd)}")
    if dry_run:
        return
    subprocess.run(cmd, check=True)


def download_asr_model(asr_root: Path, dry_run: bool = False) -> None:
    target_model = asr_root / SENSEVOICE_DIR_NAME
    if (target_model / "model.int8.onnx").is_file() and (target_model / "tokens.txt").is_file():
        print(f"SenseVoiceSmall int8 model already exists at: {target_model}")
        return
    print(f"Downloading SenseVoiceSmall int8 (~160 MB) to: {asr_root}")
    if dry_run:
        print(f"[dry-run] Would fetch {SENSEVOICE_URL}")
        return
    asr_root.mkdir(parents=True, exist_ok=True)
    archive = asr_root / "sense-voice-int8.tar.bz2"
    try:
        urllib.request.urlretrieve(SENSEVOICE_URL, archive)
        with tarfile.open(archive, "r:bz2") as tf:
            tf.extractall(asr_root)
        print(f"Extracted ASR model to: {target_model}")
    finally:
        if archive.exists():
            archive.unlink()


def install(
    target: Path,
    python_exe: str,
    *,
    with_deps: bool = False,
    with_asr: bool = False,
    dry_run: bool = False,
) -> None:
    src = repo_root()
    print(f"Source repository : {src}")
    print(f"Target plugin dir : {target}")
    print(f"Python executable : {python_exe}")

    if with_deps:
        install_dependencies(python_exe, dry_run=dry_run)

    if with_asr:
        download_asr_model(default_asr_dir(), dry_run=dry_run)

    if dry_run:
        print("[dry-run] Would copy plugin.json, assets/, rules/, skills/, server/, README.md, LICENSE")
        print("[dry-run] Would write mcp_config.json with current Python path")
        return

    target.mkdir(parents=True, exist_ok=True)
    for fname in ("plugin.json", "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md"):
        fp = src / fname
        if fp.is_file():
            shutil.copy2(fp, target / fname)

    for dname in ("assets", "rules", "skills", "server", "scripts"):
        sdir = src / dname
        if sdir.is_dir():
            shutil.copytree(sdir, target / dname, ignore=_ignore_pycache, dirs_exist_ok=True)

    mcp_cfg = {
        "mcpServers": {
            "reader": {
                "command": python_exe,
                "args": [
                    "-u",
                    "${PLUGIN_ROOT}/server/mcp_server.py",
                    "--data-dir",
                    "${PLUGIN_DATA}",
                ],
            }
        }
    }
    (target / "mcp_config.json").write_text(
        json.dumps(mcp_cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    print("\nInstalled Antigravity plugin successfully!")
    print("Next steps:")
    if sys.platform == "darwin":
        print("  1. Grant Full Disk Access to Terminal / your MCP host if macOS restricts WeChat's sandbox folder.")
        print("  2. Run the one-time macOS key helper:")
        print(f"       {python_exe} {target / 'scripts' / 'macos_setup_keys.py'} --check")
        print(f"       sudo {python_exe} {target / 'scripts' / 'macos_setup_keys.py'}")
        print("  3. Restart Antigravity (or toggle 'WeChat Readonly' in Plugins Manager).")
        print("  4. Ask your agent directly: '看看微信最近有哪些未读消息或收到的文档'")
    else:
        print("  1. Keep WeChat 4.x logged in on Windows.")
        print("  2. Restart Antigravity (or toggle 'WeChat Readonly' in Plugins Manager).")
        print("  3. Ask your agent directly: '看看微信最近有哪些未读消息或收到的文档'")
    print("\nFor Claude Code / Codex / Cursor generic MCP config:")
    print(
        json.dumps(
            {
                "mcpServers": {
                    "wechat-readonly": {
                        "command": python_exe,
                        "args": ["-u", str(target / "server" / "mcp_server.py")],
                    }
                }
            },
            ensure_ascii=False,
            indent=2,
        )
    )


def uninstall(target: Path, dry_run: bool = False) -> None:
    if not target.exists():
        print(f"Nothing to uninstall; directory does not exist: {target}")
        return
    if dry_run:
        print(f"[dry-run] Would remove {target}")
        return
    shutil.rmtree(target)
    print(f"Uninstalled plugin directory: {target}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Install WeChat Readonly MCP plugin for Antigravity")
    parser.add_argument(
        "--target",
        default="",
        help="Override plugin destination (default: ~/.gemini/config/plugins/wechat-readonly)",
    )
    parser.add_argument(
        "--python",
        default=sys.executable,
        help="Python executable written into mcp_config.json (default: current Python)",
    )
    parser.add_argument(
        "--install-deps",
        action="store_true",
        help="Run `pip install -r requirements.txt` before copying plugin files",
    )
    parser.add_argument(
        "--download-asr",
        action="store_true",
        help="Download offline SenseVoiceSmall int8 model (~160 MB) for local voice transcription",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print actions without modifying disk")
    parser.add_argument("--uninstall", action="store_true", help="Remove installed plugin directory")
    args = parser.parse_args()

    target = Path(args.target).expanduser().resolve() if args.target.strip() else default_target_dir()
    if args.uninstall:
        uninstall(target, dry_run=args.dry_run)
    else:
        install(
            target,
            python_exe=args.python,
            with_deps=args.install_deps,
            with_asr=args.download_asr,
            dry_run=args.dry_run,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
