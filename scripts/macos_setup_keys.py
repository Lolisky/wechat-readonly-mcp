#!/usr/bin/env python3
"""macOS one-time key setup & offline PBKDF2 derivation helper for WeChat Readonly MCP (WeChat 4.x).

This helper keeps the MCP server itself 100% non-root and non-interactive:
1. Run `python3 scripts/macos_setup_keys.py --check` to inspect WeChat 4.x sandbox & prerequisites.
2. If Hardened Runtime is active (WeChat 4.x default):
       sudo python3 scripts/macos_setup_keys.py --resign
   Then quit & reopen WeChat.
3. Run once to capture passphrase via LLDB (`CCKeyDerivationPBKDF`) or scan 4.0.x memory and derive all DB keys:
       sudo python3 scripts/macos_setup_keys.py
   Secrets are written strictly with `0600` permissions (and owned by your normal user, never left root-only).
   Raw keys and passphrases are NEVER printed to stdout or stderr.
4. Thereafter, the MCP server unlocks new message shards automatically via PBKDF2 without `sudo` or LLDB.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = REPO_ROOT / "server"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import crypto_engine as ce  # noqa: E402


def _default_output_dirs() -> list[Path]:
    home = ce._effective_user_home()
    dirs = [home / ".wechat-readonly-mcp"]
    plugin_data = home / ".gemini" / "config" / "plugins" / "wechat-readonly"
    if plugin_data.is_dir():
        dirs.append(plugin_data)
    return dirs


def _sync_keys_to_additional_dirs(primary_keys: Path, extra_dirs: list[Path]) -> None:
    if not primary_keys.is_file():
        return
    raw = primary_keys.read_bytes()
    for d in extra_dirs:
        target = d / "all_keys.json"
        if target.resolve() == primary_keys.resolve():
            continue
        d.mkdir(parents=True, exist_ok=True)
        ce._fix_posix_ownership_and_mode(d, 0o700)
        target.write_bytes(raw)
        ce._fix_posix_ownership_and_mode(target, 0o600)


def _cmd_check(app_path: str) -> int:
    info = ce.check_macos_environment(app_path=app_path)
    print("=== WeChat Readonly MCP — macOS Environment Check ===")
    print(f"Platform / Arch       : {info['platform']} ({info['arch']})")
    print(f"WeChat.app present    : {'YES' if info['wechat_app_exists'] else 'NO'} ({app_path})")
    print(f"WeChat running        : {'YES' if info['wechat_running'] else 'NO'} (PIDs: {info['wechat_pids']})")
    print(f"WeChat 4.x account    : {info['account_dir'] or 'NOT FOUND (ensure WeChat 4.x is logged in & Terminal has Full Disk Access)'}")
    print(f"LLDB available        : {'YES' if info['lldb_available'] else 'NO (install via: xcode-select --install)'}")
    if info["codesign_note"]:
        print(f"Code signature        : {info['codesign_note']}")
    print(f"Cached passphrase     : {'YES (non-root PBKDF2 ready)' if info['passphrase_cached'] else 'NO'}")
    keys_file = ce._effective_user_home() / ".wechat-readonly-mcp" / "all_keys.json"
    print(f"Cached all_keys.json  : {'YES' if keys_file.is_file() else 'NO'} ({keys_file})")
    return 0


def _cmd_resign(app_path: str) -> int:
    if sys.platform != "darwin":
        print("ERROR: --resign can only be executed on macOS.", file=sys.stderr)
        return 1
    if not Path(app_path).exists():
        print(f"ERROR: WeChat app not found at {app_path}", file=sys.stderr)
        return 1
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("ERROR: Please run with sudo: `sudo python3 scripts/macos_setup_keys.py --resign`", file=sys.stderr)
        return 1
    cmd = ["codesign", "--force", "--deep", "--sign", "-", app_path]
    print(f"Running: {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    print("\nAd-hoc re-sign complete! Please fully Quit (Cmd+Q) and reopen WeChat, then run:")
    print("  sudo python3 scripts/macos_setup_keys.py")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="macOS key setup & offline PBKDF2 derivation helper for WeChat Readonly MCP"
    )
    parser.add_argument("--check", action="store_true", help="Inspect macOS WeChat 4.x prerequisites without making changes")
    parser.add_argument("--resign", action="store_true", help="Ad-hoc re-sign /Applications/WeChat.app (requires sudo)")
    parser.add_argument("--app-path", default=ce.MACOS_DEFAULT_APP_PATH, help="Path to WeChat.app (default: /Applications/WeChat.app)")
    parser.add_argument("--account-dir", default="", help="Override WeChat 4.x account folder (<wxid> or db_storage)")
    parser.add_argument("--timeout", type=int, default=180, help="LLDB breakpoint capture timeout in seconds (default: 180)")
    parser.add_argument("--import-keys", default="", help="Import an existing all_keys.json (e.g. from wcdb-key-tool) and verify against local DBs")
    parser.add_argument("--import-passphrase-file", default="", help="Import a JSON file containing {\"passphrase\": \"<64hex>\"} and derive keys offline")
    args = parser.parse_args()

    if args.check:
        return _cmd_check(args.app_path)
    if args.resign:
        return _cmd_resign(args.app_path)

    acct = ce.discover_wechat_account_dir(args.account_dir or os.environ.get("WECHAT_ACCOUNT_DIR", ""))
    if not acct:
        print(
            "ERROR: Could not locate macOS WeChat 4.x xwechat_files account directory.\n"
            "  1. Make sure WeChat 4.x is installed and logged in.\n"
            "  2. Grant your Terminal app Full Disk Access if macOS blocks ~/Library/Containers/com.tencent.xinWeChat.\n"
            "  3. Or pass --account-dir explicitly.",
            file=sys.stderr,
        )
        return 1

    db_dir = str(acct / "db_storage")
    state_dir = ce._effective_user_home() / ".wechat-readonly-mcp"
    keys_path = state_dir / "all_keys.json"

    # Optional offline import of an existing all_keys.json
    if args.import_keys:
        src = Path(args.import_keys).expanduser().resolve()
        if not src.is_file():
            print(f"ERROR: File not found: {src}", file=sys.stderr)
            return 1
        raw_keys = ce.strip_key_metadata(json.loads(src.read_text(encoding="utf-8")))
        db_files, _ = ce.collect_db_files(db_dir)
        verified_map: dict[str, str] = {}
        for rel, _fp, _sz, salt_hex, page1 in db_files:
            info = ce.normalize_key_lookup(raw_keys, rel)
            if info and ce.verify_enc_key(bytes.fromhex(info["enc_key"]), page1):
                verified_map[salt_hex] = info["enc_key"]
        result = ce._write_keys_file(db_files, verified_map, keys_path)
        _sync_keys_to_additional_dirs(keys_path, _default_output_dirs())
        print(f"Imported & verified {len(result)}/{len(db_files)} databases into {keys_path} (mode 0600).")
        return 0

    passphrase_hex = ""
    if args.import_passphrase_file:
        pf = Path(args.import_passphrase_file).expanduser().resolve()
        if not pf.is_file():
            print(f"ERROR: Passphrase file not found: {pf}", file=sys.stderr)
            return 1
        data = json.loads(pf.read_text(encoding="utf-8"))
        passphrase_hex = str(data.get("passphrase") or "").strip().lower()

    if sys.platform != "darwin" and not passphrase_hex:
        print("ERROR: Live macOS extraction requires macOS (or pass --import-passphrase-file / --import-keys).", file=sys.stderr)
        return 1

    if not passphrase_hex and ce.load_macos_passphrase(state_dir) is None:
        print("============================================================")
        print("  WeChat Readonly MCP — macOS Key Setup")
        print("============================================================")
        print("If your WeChat is 4.1.10+ and LLDB capture starts:")
        print("  1. Keep this Terminal window open.")
        print("  2. In WeChat Settings -> Sign Out (account logout, keep WeChat open).")
        print("  3. Sign back in via QR code / phone confirmation.")
        print(f"  4. Waiting up to {args.timeout}s for CCKeyDerivationPBKDF hit...")
        print("  (Raw passphrase/keys are NEVER printed and are stored chmod 0600.)\n")

    try:
        res = ce.extract_macos_db_keys(
            db_dir,
            keys_path,
            allow_interactive_lldb=True,
            timeout=args.timeout,
            passphrase_hex=passphrase_hex,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    _sync_keys_to_additional_dirs(keys_path, _default_output_dirs())
    print(
        f"\nSUCCESS: Unlocked {res['matched']}/{res['total']} databases "
        f"(source={res['source']}, elapsed={res['elapsed_sec']}s)."
    )
    print(f"Saved securely (0600) to: {keys_path}")
    print("You can now run WeChat Readonly MCP normally WITHOUT sudo!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
