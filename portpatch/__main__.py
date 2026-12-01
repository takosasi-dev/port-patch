"""起動。オプションの解釈、OS の確認(FR-1)、設定の読み込み、sudo -v、curses の開始。
--dump のときは画面を出さず、両タブの解析結果をテキストで出す。
"""

from __future__ import annotations

import argparse
import os
import sys
import tomllib
from pathlib import Path

from . import __version__, actions, ports, updates
from .runner import Runner

DEFAULTS = {"ignore_unused": ["dhcpv6-client"], "dnf_timeout_sec": 60}


def check_os(text: str | None) -> str | None:
    """対象の OS なら None、対象外なら出す文言。"""
    kv = {}
    for line in (text or "").splitlines():
        k, sep, v = line.partition("=")
        if sep:
            kv[k.strip()] = v.strip().strip("\"'")
    os_id, ver = kv.get("ID", "不明"), kv.get("VERSION_ID", "")
    if os_id in ("almalinux", "rhel", "rocky") and ver.startswith("9"):
        return None
    return f"PortPatch は AlmaLinux 9(RHEL 9 系)専用です。この OS では動きません: {os_id} {ver}".rstrip()


def load_config(path: Path | None = None) -> tuple[dict, bool]:
    """設定ファイル(§9.5)。無ければ既定値。読めない・形が違えば既定値と False。"""
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    path = path or base / "portpatch" / "config.toml"
    if not path.exists():
        return dict(DEFAULTS), True
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return dict(DEFAULTS), False
    names, sec = data.get("ignore_unused", []), data.get("dnf_timeout_sec", 60)
    ok = (set(data) <= set(DEFAULTS) and isinstance(names, list)
          and all(isinstance(s, str) for s in names) and type(sec) is int and sec > 0)
    return ({**DEFAULTS, **data} if ok else dict(DEFAULTS)), ok


def dump(runner: Runner, cfg: dict) -> list:
    u = updates.load(runner)
    p = ports.load(runner, cfg["ignore_unused"])
    out = ["[更新]"] + updates.summary_lines(u)
    out += ["  ".join(updates.cells(x)) for x in u.updates]
    out += [actions.services_line(u)] + ["読めなかった行: " + s for s in u.unread]
    out += ["", "[ポート]"] + ports.summary_lines(p) + [f"待ち受け {len(p.listens)} 行"]
    out += ["  ".join(ports.cells(x)) for x in p.listens + p.unused]
    return out + ["読めなかった行: " + s for s in p.unread]


def main(argv: list[str] | None = None) -> int:
    for s in (sys.stdout, sys.stderr):  # Windows の既定のコードページだと日本語の print で落ちるため
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="replace")

    ap = argparse.ArgumentParser(
        prog="portpatch",
        description="溜まっている更新と、待ち受けポートと firewalld の食い違いを見る(AlmaLinux 9)。")
    ap.add_argument("--no-sudo", action="store_true", help="sudo -v をせず、読むだけモードで起動する")
    ap.add_argument("--fixtures", metavar="DIR", help="コマンドを実行せず、DIR/<キー>.txt を出力として読む")
    ap.add_argument("--dump", action="store_true", help="画面を出さず、解析結果をテキストで出す")
    ap.add_argument("--version", action="version", version=f"portpatch {__version__}")
    a = ap.parse_args(argv)

    fixtures = Path(a.fixtures) if a.fixtures else None
    if fixtures and not fixtures.is_dir():
        print(f"fixture のフォルダがありません: {fixtures}", file=sys.stderr)
        return 2
    probe = Runner(fixtures)
    bad = check_os(probe.read_file("os_release"))
    if bad:
        print(bad, file=sys.stderr)
        return 2

    cfg, cfg_ok = load_config()
    notices = [] if cfg_ok else ["設定ファイルを読めませんでした(既定値で動いています)"]
    use_sudo = not a.no_sudo and not fixtures and probe.sudo_validate()  # FR-12
    runner = Runner(fixtures, use_sudo, cfg["dnf_timeout_sec"])
    log = actions.ActionLog()
    if log.unfinished_upgrade():
        notices.append(actions.MSG_UNFINISHED)
    if not log.start("fixtures" if fixtures else "sudo" if use_sudo else "readonly"):
        notices.append("記録を書けませんでした")

    if a.dump:
        print("\n".join(notices + dump(runner, cfg)))
        return 0
    try:
        from . import tui
    except ImportError:  # Windows の素の Python には curses が無い
        print("curses が使えません。--dump を使ってください", file=sys.stderr)
        return 2
    return tui.run(runner, cfg, log, notices)


if __name__ == "__main__":
    sys.exit(main())
