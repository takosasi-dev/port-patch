"""変更操作(OP1〜OP6)の組み立て、禁止の判定(仕様書 §7)、実行、記録(§9.6)。
ここが返す Plan を画面が確認画面に出し、承認された後にだけ execute を呼ぶ(INV-2)。
記録に書くのは argv・終了コード・所要時間だけ(INV-8)。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import runner as rn
from .ports import P2, Listen, Perm, is_loopback

MSG_SSH = "SSH を閉じると、このサーバに入れなくなります。PortPatch からは閉じられません"
MSG_UNSURE = "待ち受けを読み切れていないので、SSH のポートでないと確かめられません。PortPatch からは閉じません"
MSG_TMUX = "tmux の外です。SSH が切れると更新が途中で止まることがあります。続けるなら yes と入力してください"
MSG_SUDO = "sudo の認証が切れました。パスワードを入れ直してください"
MSG_READONLY = "読むだけモードなので操作できません"
MSG_FIXTURE = "fixture モードなので実行しません"
MSG_OWNER = "firewalld で開けても、外から届くには貸主側の設定も要ります"
MSG_UNFINISHED = "前回の更新が途中で終わった可能性があります: sudo dnf history"

# INV-5: 再起動してはならない unit
_NO_RESTART = {"sshd.service", "dbus.service", "dbus-broker.service",
               "NetworkManager.service", "firewalld.service", "polkit.service"}


def restartable(unit: str) -> bool:
    return unit not in _NO_RESTART and not unit.startswith("systemd-")


def services_line(v) -> str:
    """更新タブの下部(FR-4)。再起動できない unit には注意を添える(INV-5)。"""
    if v.services is None:
        return f"再起動が要るサービス: {v.services_note}"
    held = [u for u in v.services if not restartable(u)]
    note = f"({', '.join(held)} は手で再起動するか、サーバの再起動のときに)" if held else ""
    return "再起動が要るサービス: " + (", ".join(v.services) or "なし") + note


@dataclass
class Plan:
    op: str  # OP1〜OP6
    title: str
    steps: list  # [(runner のキー, 引数)]
    effect: str
    undo: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    passthrough: bool = False  # 端末に直接出す(dnf upgrade)
    need_yes: bool = False  # y ではなく yes の入力を求める(D-10)

    def argvs(self) -> list:
        return [rn.build(k, True, **p) for k, p in self.steps]


def close_block(perm: Perm, view) -> str | None:
    """INV-3: この許可を閉じてはならない理由。閉じてよければ None。"""
    outside = [li for li in view.listens if not is_loopback(li.addr) and perm.covers(li.port, li.proto)]
    if (perm.kind == "service" and perm.name == "ssh") or perm.covers(22, "tcp") \
            or any(li.proc == "sshd" or li.unit == "sshd.service" for li in outside):
        return MSG_SSH
    # 仕様書に明記は無いが INV-3 を守るための用心: sshd がどのポートか確かめられないときは閉じない
    # shortcut: ソケット起動の sshd(プロセスが systemd)は見分けない。AlmaLinux 9 の既定では使われない
    if not view.ss_ok or any(li.proc is None for li in outside):
        return MSG_UNSURE
    return None


def _perm_args(p: Perm) -> tuple[str, dict]:
    if p.kind == "service":
        return "service", {"zone": p.zone, "service": p.name}
    port, _, proto = p.name.partition("/")
    return "port", {"zone": p.zone, "port": port, "proto": proto}


def plan_close(row, view):
    """OP5。row は一覧の 1 行(待ち受けか、使っていない許可)。できないときは理由の文を返す。"""
    perms = [row] if isinstance(row, Perm) else row.perms if row.verdict == P2 else []
    if not perms:
        return "閉じる許可がありません"
    for p in perms:
        block = close_block(p, view)
        if block:
            return block
    steps, undo, what = [], [], []
    for p in perms:
        kind, args = _perm_args(p)
        steps += [(f"op5_{kind}", args), (f"op5_{kind}_permanent", args)]
        target = f"--zone={p.zone} --add-{kind}={p.name}"
        undo += [f"sudo firewall-cmd {flag}{target}"
                 for flag, on in (("", p.runtime), ("--permanent ", p.permanent)) if on]
        ports = " ".join(f"{lo}/{pr}" if lo == hi else f"{lo}-{hi}/{pr}" for lo, hi, pr in p.ports)
        what.append(f"ゾーン {p.zone} の" + (f"サービス {p.name}({ports})" if kind == "service" else f"ポート {p.name}"))
    notes = ["待ち受けているポートを閉じます。このサービスに外から届かなくなります"] if isinstance(row, Listen) else []
    try:
        plan = Plan("OP5", "firewalld の許可を閉じる", steps, "、".join(what) + " の許可を外します", undo, notes)
        plan.argvs()
    except ValueError as e:
        return str(e)
    return plan


def plan_open(view, zone: str, port: str, proto: str):
    """OP6。入力は 1〜65535 の整数と tcp / udp だけを受け付ける。"""
    if zone not in [z.name for z in view.zones]:
        return "動いているゾーンから選んでください"
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        return "ポート番号は 1〜65535 の整数で入れてください"
    if proto not in ("tcp", "udp"):
        return "プロトコルは tcp か udp です"
    z = next(z for z in view.zones if z.name == zone)
    if any(p.runtime and p.permanent and p.covers(int(port), proto) for p in z.perms):
        return "すでに許可されています"
    args = {"zone": zone, "port": str(int(port)), "proto": proto}
    name = f"{int(port)}/{proto}"
    return Plan("OP6", "firewalld のポートを開ける", [("op6", args), ("op6_permanent", args)],
                f"ゾーン {zone} でポート {name} を許可します(ランタイムと永続の両方)",
                [f"sudo firewall-cmd --zone={zone} --remove-port={name}",
                 f"sudo firewall-cmd --permanent --zone={zone} --remove-port={name}"],
                [MSG_OWNER])


def plan_makecache() -> Plan:
    return Plan("OP1", "dnf のキャッシュを更新する", [("op1", {})],
                "リポジトリの情報を取り直します(ネットワークに出ます)。パッケージは変わりません")


def plan_upgrade(security_only: bool, in_tmux: bool) -> Plan:
    return Plan("OP2" if security_only else "OP3",
                "更新を適用する(セキュリティだけ)" if security_only else "更新を適用する(全部)",
                [("op2" if security_only else "op3", {})],
                "パッケージを更新します。dnf が一覧を出して、もう一度 Is this ok と聞いてきます",
                ["sudo dnf history undo last(戻せない更新もあります)"],
                [] if in_tmux else [MSG_TMUX], passthrough=True, need_yes=not in_tmux)


def plan_restart(unit: str, view):
    """OP4。再起動が要る一覧にあって、INV-5 に当たらない unit だけ。"""
    if unit not in (view.services or []) or not restartable(unit):
        return "この unit は PortPatch からは再起動しません"
    return Plan("OP4", "サービスを再起動する", [("op4", {"unit": unit})],
                f"{unit} を再起動します。動いている間の接続は切れます")


def execute(plan: Plan, runner, log) -> tuple[list, bool]:
    """承認済みの Plan を実行する。返すのは (結果の列, 記録を全部書けたか)。"""
    results, logged = [], True
    for key, params in plan.steps:
        argv = rn.build(key, True, **params)
        if plan.passthrough:  # 途中で SSH が切れても分かるように、先に終了コードなしの行を書く
            logged &= log.action(plan.op, argv, None, None)
        r = runner.change(key, plan.passthrough, **params)
        logged &= log.action(plan.op, argv, r.code, r.ms)
        results.append(r)
    return results, logged


def partial_note(plan: Plan, results: list) -> str:
    """OP5・OP6 で、ランタイムと永続の片方だけ変わったときの文。"""
    if plan.op not in ("OP5", "OP6"):
        return ""
    for rt, pm in zip(results[::2], results[1::2]):
        if rt.code == 0 and pm.code != 0:
            return "ランタイムだけ変わりました。サーバを再起動すると元に戻ります"
        if rt.code != 0 and pm.code == 0:
            return "永続の設定だけ変わりました。サーバを再起動すると有効になります"
    return ""


class ActionLog:
    MAX = 1024 * 1024

    def __init__(self, path: Path | None = None):
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
        self.path = path or base / "portpatch" / "actions.jsonl"

    def _write(self, rec: dict) -> bool:
        rec = {"ts": datetime.now().astimezone().isoformat(timespec="seconds"), **rec}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and self.path.stat().st_size > self.MAX:
                os.replace(self.path, self.path.with_name(self.path.name + ".1"))
            with open(self.path, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            return True
        except OSError:
            return False

    def start(self, mode: str) -> bool:
        return self._write({"event": "start", "mode": mode})

    def action(self, op: str, argv: list, code, ms) -> bool:
        return self._write({"event": "action", "action": op, "argv": argv,
                            "exit_code": code, "duration_ms": ms})

    def unfinished_upgrade(self) -> bool:
        """最後の操作が OP2・OP3 で、終了コードが無いままか。"""
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return False
        for line in reversed(lines):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("event") == "action":
                return rec.get("action") in ("OP2", "OP3") and rec.get("exit_code") is None
        return False
