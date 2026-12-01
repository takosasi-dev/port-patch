"""コマンドの実行はここだけで行う。下の COMMANDS(仕様書 §9.3 の許可リスト)に無いものは組み立てられない。
タイムアウト、sudo -n、fixture モード(ファイルを出力として読む)を受け持つ。
argv の配列で渡し、シェルは通さない。
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

# キー: (argv のひな形, 種類, タイムアウト秒)
COMMANDS = {
    "check_update": (("dnf", "-C", "check-update"), "read", 60),
    "updateinfo_list": (("dnf", "-C", "updateinfo", "list", "--updates"), "read", 60),
    "updateinfo_info": (("dnf", "-C", "updateinfo", "info", "--updates"), "read", 60),
    "needs_reboot": (("dnf", "needs-restarting", "-r"), "read", 60),
    "needs_services": (("dnf", "needs-restarting", "-s"), "read", 60),
    "uname": (("uname", "-r"), "read", 5),
    "kernels": (("rpm", "-q", "kernel"), "read", 10),
    # 今の版。後ろにパッケージ名(名前.アーキ)を並べる。出力の形はこちらで決める
    "installed": (("rpm", "-q", "--qf", "%{{NAME}}.%{{ARCH}} %{{EPOCHNUM}}:%{{VERSION}}-%{{RELEASE}}\\n"), "read", 10),
    "ss": (("ss", "-H", "-tulpn"), "read", 10),
    "fw_state": (("firewall-cmd", "--state"), "read", 10),
    "fw_zones": (("firewall-cmd", "--get-active-zones"), "read", 10),
    "fw_zone": (("firewall-cmd", "--zone={zone}", "--list-all"), "read", 10),
    "fw_perm": (("firewall-cmd", "--permanent", "--zone={zone}", "--list-all"), "read", 10),
    "fw_service": (("firewall-cmd", "--info-service={service}"), "read", 10),
    "op1": (("dnf", "makecache"), "change", 300),
    "op2": (("dnf", "upgrade", "--security"), "change", None),
    "op3": (("dnf", "upgrade"), "change", None),
    "op4": (("systemctl", "restart", "{unit}"), "change", 60),
    "op5_service": (("firewall-cmd", "--zone={zone}", "--remove-service={service}"), "change", 10),
    "op5_service_permanent": (
        ("firewall-cmd", "--permanent", "--zone={zone}", "--remove-service={service}"), "change", 10),
    "op5_port": (("firewall-cmd", "--zone={zone}", "--remove-port={port}/{proto}"), "change", 10),
    "op5_port_permanent": (
        ("firewall-cmd", "--permanent", "--zone={zone}", "--remove-port={port}/{proto}"), "change", 10),
    "op6": (("firewall-cmd", "--zone={zone}", "--add-port={port}/{proto}"), "change", 10),
    "op6_permanent": (
        ("firewall-cmd", "--permanent", "--zone={zone}", "--add-port={port}/{proto}"), "change", 10),
    "sudo_check": (("sudo", "-n", "-v"), "check", 5),
    "sudo_validate": (("sudo", "-v"), "check", None),
}
_DNF_READS = {"check_update", "updateinfo_list", "updateinfo_info", "needs_reboot", "needs_services"}

# 引数に入れてよい形。先頭に - を許さない(オプションに化けさせない)
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@:-]*\Z")
_PKG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*\Z")
_CHECK = {
    "zone": _NAME,
    "service": _NAME,
    "unit": _NAME,
    "port": re.compile(r"\d{1,5}(-\d{1,5})?\Z"),
    "proto": re.compile(r"(tcp|udp|sctp|dccp)\Z"),
}


def build(key: str, sudo: bool = False, pkgs=(), **params) -> list[str]:
    """許可リストから argv を作る。リストに無いキー・形の合わない引数は例外。"""
    template = COMMANDS[key][0]
    for k, v in params.items():
        if not _CHECK[k].match(str(v)):
            raise ValueError(f"引数の形が違います: {k}={v!r}")
    if "port" in params:
        lo, _, hi = str(params["port"]).partition("-")
        if not 1 <= int(lo) <= int(hi or lo) <= 65535:
            raise ValueError(f"ポート番号は 1〜65535: {params['port']!r}")
    if pkgs and key != "installed" or not all(_PKG.match(p) for p in pkgs):
        raise ValueError("パッケージ名の形が違います")
    return (["sudo", "-n"] if sudo else []) + [t.format(**params) for t in template] + list(pkgs)


@dataclass
class Result:
    argv: list
    code: int | None  # None = 終了コードが取れなかった(note を見る)
    out: str = ""
    err: str = ""
    ms: int = 0
    note: str = ""  # timeout / missing(コマンドが無い) / sudo(認証切れ) / nofixture

    @property
    def text(self) -> str:
        return self.out + self.err


class Runner:
    def __init__(self, fixtures: Path | None = None, use_sudo: bool = False, dnf_timeout: int = 60):
        self.fixtures = fixtures
        self.use_sudo = use_sudo and not fixtures
        self.dnf_timeout = dnf_timeout

    def read(self, key: str, sudo: bool = False, pkgs=(), **params) -> Result:
        """読むコマンド。sudo=True でも、読むだけモードでは sudo を付けない。"""
        if COMMANDS[key][1] != "read":
            raise ValueError(f"読むコマンドではありません: {key}")
        argv = build(key, sudo and self.use_sudo, pkgs, **params)
        if self.fixtures:
            return self._fixture(argv, "_".join([key, *map(str, params.values())]))
        timeout = self.dnf_timeout if key in _DNF_READS else COMMANDS[key][2]
        return self._exec(argv, timeout, dict(os.environ, LC_ALL="C"))

    def change(self, key: str, passthrough: bool = False, **params) -> Result:
        """サーバを変えるコマンド。確認画面で承認された後にだけ呼ぶこと(INV-2)。"""
        if COMMANDS[key][1] != "change":
            raise ValueError(f"変更のコマンドではありません: {key}")
        if not self.use_sudo:
            raise PermissionError("読むだけモード・fixture モードでは実行しません")
        argv = build(key, True, **params)
        if not passthrough:
            return self._exec(argv, COMMANDS[key][2])
        # dnf upgrade: 出力も問い合わせも端末に直接つなぐ(D-5)
        t = time.monotonic()
        old = signal.signal(signal.SIGINT, lambda *_: None)  # Ctrl-C は dnf に任せ、こちらは待つ
        try:
            code = subprocess.Popen(argv).wait()
        except FileNotFoundError:
            return Result(argv, None, note="missing")
        finally:
            signal.signal(signal.SIGINT, old)
        return Result(argv, code, ms=int((time.monotonic() - t) * 1000))

    def sudo_ok(self) -> bool:
        """sudo の認証がまだ有効か(sudo -n -v)。"""
        return self._exec(build("sudo_check"), COMMANDS["sudo_check"][2]).code == 0

    def sudo_validate(self) -> bool:
        """sudo -v。パスワードは sudo が端末から直接読む(INV-7)。"""
        try:
            return subprocess.run(build("sudo_validate")).returncode == 0
        except (KeyboardInterrupt, FileNotFoundError):
            return False

    def read_file(self, key: str, pid: int | None = None) -> str | None:
        """os_release か unit_of(/proc/<PID>/cgroup)。読めなければ None。"""
        if key == "os_release":
            path, name = Path("/etc/os-release"), "os_release"
        elif key == "unit_of":
            path, name = Path(f"/proc/{int(pid)}/cgroup"), f"unit_of_{int(pid)}"
        else:
            raise ValueError(f"読むファイルではありません: {key}")
        if self.fixtures:
            path = self.fixtures / f"{name}.txt"
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def _fixture(self, argv: list, name: str) -> Result:
        try:
            out = (self.fixtures / f"{name}.txt").read_text(encoding="utf-8")
        except OSError:
            return Result(argv, None, note="nofixture")
        try:
            code = int((self.fixtures / f"{name}.exit").read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            code = 0
        return Result(argv, code, out)

    @staticmethod
    def _exec(argv: list, timeout, env=None) -> Result:
        t = time.monotonic()
        try:
            p = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                               stdin=subprocess.DEVNULL, timeout=timeout, env=env)
            r = Result(argv, p.returncode, p.stdout, p.stderr)
        except subprocess.TimeoutExpired:
            r = Result(argv, None, note="timeout")
        except FileNotFoundError:
            r = Result(argv, None, note="missing")
        r.ms = int((time.monotonic() - t) * 1000)
        if argv[:2] == ["sudo", "-n"] and r.code == 1 and r.err.startswith("sudo:"):
            r.note = "sudo"
        return r
