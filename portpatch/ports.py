"""ss と firewall-cmd の出力の解析と、待ち受けと防壁の突き合わせ(仕様書 §9.4 の P1〜P7)。
出力の形は一般的な ss / firewalld のもの(仕様書 §8 の実物は未採取)。合わない行は「読めなかった行」に数える。
コマンドは実行しない(runner に頼む)。
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

P1 = "この機械の中だけ"
P2 = "外から届く可能性あり"
P3 = "防壁で閉じている"
P4 = "開けているのに使っていない"
P6 = "防壁が動いていない"
_FW_TEXT = {"running": "動作中", "not running": "停止", "missing": "なし", "unknown": "不明"}
_USERS = re.compile(r'\("([^"]*)",pid=(\d+)')
_KEYVAL = re.compile(r"\s+([a-z][a-z -]*):\s*(.*)\Z")


@dataclass(frozen=True)
class Perm:
    """ゾーンの許可 1 件(サービス 1 つ、またはポート 1 件)。"""
    zone: str
    kind: str  # service / port
    name: str  # サービス名、または 8080/tcp・8000-8010/tcp
    ports: tuple | None  # ((下端, 上端, proto), ...)。None = サービスの中身を読めなかった
    runtime: bool = True
    permanent: bool = True

    def covers(self, port: int, proto: str) -> bool:
        return any(lo <= port <= hi and p == proto for lo, hi, p in self.ports or ())

    @property
    def mark(self) -> str:  # P5
        return "" if self.runtime and self.permanent else "*"


@dataclass
class Zone:
    name: str
    interfaces: list
    target: str = "default"
    perms: list = field(default_factory=list)
    rich: bool = False


@dataclass
class Listen:
    proto: str
    addr: str
    port: int
    proc: str | None = None
    pid: int | None = None
    who: str = "-"  # 画面に出す「プロセス(PID)」
    unit: str = "-"
    verdict: str = ""
    reasons: list = field(default_factory=list)
    perms: list = field(default_factory=list)  # この待ち受けに当たった許可


@dataclass
class View:
    fw: str = "unknown"  # running / not running / missing / unknown
    zones: list = field(default_factory=list)
    listens: list = field(default_factory=list)
    unused: list = field(default_factory=list)
    unread: list = field(default_factory=list)
    ss_ok: bool = False  # 待ち受けを 1 行残らず読めたか
    ss_note: str = ""


def is_loopback(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False  # * など。外向きとして扱う
    return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


def parse_ss(text: str) -> tuple[list, list]:
    """`ss -H -tulpn` の行: proto 状態 recv-q send-q 待ち受け 相手 [users:((...))]"""
    listens, unread = [], []
    for line in text.splitlines():
        t = line.split()
        if not t:
            continue
        addr, sep, port = t[4].rpartition(":") if len(t) >= 6 else ("", "", "")
        if t[0] not in ("tcp", "udp") or not sep or not port.isdigit():
            unread.append(line)
            continue
        li = Listen(t[0], addr.strip("[]").split("%")[0], int(port))
        users = _USERS.findall(" ".join(t[6:]))
        if users:
            li.proc, li.pid = users[0][0], int(users[0][1])
            li.who = f"{li.proc}({li.pid})" + (f"+{len(users) - 1}" if len(users) > 1 else "")
        listens.append(li)
    return listens, unread


def parse_active_zones(text: str) -> tuple[dict, list]:
    """行頭から始まる行がゾーン名、字下げの `interfaces:` がその NIC。"""
    zones, unread, cur = {}, [], None
    for line in text.splitlines():
        s = line.split()
        if not s:
            continue
        if not line[0].isspace() and (len(s) == 1 or s[1:] == ["(default)"]):
            cur = zones.setdefault(s[0], [])
        elif line[0].isspace() and cur is not None and s[0] in ("interfaces:", "sources:"):
            if s[0] == "interfaces:":
                cur += s[1:]
        else:
            unread.append(line)
    return zones, unread


def parse_list_all(text: str) -> tuple[dict, bool, list]:
    """`--list-all` と `--info-service` の `  key: value` を読む。返すのは (値, リッチルールの有無, 読めなかった行)。"""
    vals, rich, unread, in_rich = {}, False, [], False
    for line in text.splitlines()[1:]:  # 1 行目は名前
        if not line.strip():
            continue
        if in_rich:
            rich = True
            continue
        m = _KEYVAL.match(line)
        if not m:
            unread.append(line)
            continue
        vals[m.group(1)] = m.group(2).strip()
        if m.group(1) == "rich rules":
            in_rich, rich = True, bool(m.group(2).strip())
    return vals, rich, unread


def parse_port(spec: str):
    """8080/tcp・8000-8010/tcp → (下端, 上端, proto)。読めなければ None。"""
    m = re.fullmatch(r"(\d+)(?:-(\d+))?/([a-z]+)", spec)
    return (int(m.group(1)), int(m.group(2) or m.group(1)), m.group(3)) if m else None


def judge(listens: list, zones: list, fw_running: bool, ignore_unused=()) -> list:
    """待ち受けに判定(P1・P2・P3・P6)を付け、P4(開けているのに使っていない許可)を返す。"""
    for li in listens:
        li.reasons, li.perms = [], []
        if is_loopback(li.addr):
            li.verdict = P1
            continue
        if not fw_running:
            li.verdict = P6
            continue
        for z in zones:  # D-7: 動いている全ゾーンの和
            hits = [p for p in z.perms if p.runtime and p.covers(li.port, li.proto)]
            li.perms += hits
            li.reasons += [f"ゾーン {z.name} の{'サービス' if p.kind == 'service' else 'ポート'} {p.name}"
                           for p in hits]
            if z.target == "ACCEPT":
                li.reasons.append(f"ゾーン {z.name} のターゲットが ACCEPT")
        li.verdict = P2 if li.reasons else P3
    if not fw_running:
        return []
    used = {p for li in listens if li.verdict == P2 for p in li.perms}
    return [p for z in zones for p in z.perms
            if p.ports is not None and p not in used
            and not (p.kind == "service" and p.name in ignore_unused)]


def _unit_of(runner, pid: int) -> str:
    if pid == 1:
        return "ソケット起動"
    m = re.findall(r"([^/\n]+\.(?:service|socket))", runner.read_file("unit_of", pid) or "")
    return m[-1] if m else "-"


def _fw(runner, key, **params):
    """firewall-cmd を読む。一般ユーザーで読めなければ sudo -n で読み直す(Q-2。読むだけモードでは付かない)。"""
    r = runner.read(key, **params)
    if r.code != 0 and r.note != "missing" and runner.use_sudo:
        r = runner.read(key, sudo=True, **params)
    return r


def _service_ports(runner, name, cache, unread, seen=()):
    """サービスをポートに展開する。includes も辿る。読めなければ None。"""
    if name not in cache:
        r = _fw(runner, "fw_service", service=name)
        if r.code != 0:
            unread.append(f"サービス {name} の中身を読めませんでした")
            cache[name] = None
        else:
            vals, _, bad = parse_list_all(r.out)
            unread += bad
            ports = [parse_port(s) for s in vals.get("ports", "").split()]
            unread += [f"サービス {name}: 読めないポート" for p in ports if p is None]
            ports = [p for p in ports if p]
            for inc in vals.get("includes", "").split():
                if inc not in seen:
                    ports += _service_ports(runner, inc, cache, unread, (*seen, name)) or []
            cache[name] = tuple(ports)
    return cache[name]


def _load_zone(runner, name, ifaces, cache, unread):
    rt = _fw(runner, "fw_zone", zone=name)
    if rt.code != 0:
        return None
    vals, rich, bad = parse_list_all(rt.out)
    unread += bad
    pm = _fw(runner, "fw_perm", zone=name)
    if pm.code == 0:
        pvals, _, bad = parse_list_all(pm.out)
        unread += bad
    else:
        unread.append(f"ゾーン {name} の永続の設定を読めませんでした(* の印は出ません)")
        pvals = vals
    z = Zone(name, ifaces, vals.get("target", "default"), rich=rich)
    for kind, key in (("service", "services"), ("port", "ports")):
        now, later = vals.get(key, "").split(), pvals.get(key, "").split()
        for item in dict.fromkeys(now + later):
            if kind == "service":
                ports = _service_ports(runner, item, cache, unread)
            else:
                p = parse_port(item)
                if p is None:
                    unread.append(f"ゾーン {name}: 読めないポート {item}")
                ports = (p,) if p else None
            z.perms.append(Perm(name, kind, item, ports, item in now, item in later))
    return z


def load(runner, ignore_unused=("dhcpv6-client",)) -> View:
    v = View()
    r = runner.read("ss", sudo=True)
    expired = r.note == "sudo"
    if expired:  # プロセス名は出なくなるが、待ち受けの行は sudo なしでも読める
        r = runner.read("ss")
    r_ss_ok = r.code == 0
    if r_ss_ok:
        v.listens, bad = parse_ss(r.out)
        v.unread += bad
        v.ss_ok = not bad
    else:
        v.ss_note = "待ち受けを読めませんでした(ss)。「開けているのに使っていない」は出しません"
    unknown = "不明(sudo が切れました)" if expired else "不明(権限不足)"
    for li in v.listens:
        if li.pid is None:
            li.who = li.unit = unknown
        else:
            li.unit = _unit_of(runner, li.pid)

    r = _fw(runner, "fw_state")
    if r.note == "missing":
        v.fw = "missing"
    else:
        state = r.text.strip()
        v.fw = state if state in ("running", "not running") else "unknown"
    if v.fw == "running":
        r = _fw(runner, "fw_zones")
        names, bad = parse_active_zones(r.out) if r.code == 0 else ({}, [])
        v.unread += bad
        cache = {}
        zones = [_load_zone(runner, n, i, cache, v.unread) for n, i in names.items()]
        if r.code != 0 or None in zones:
            v.fw = "unknown"  # ゾーンを読めない。P6 と同じ扱いにする
        else:
            v.zones = zones
    unused = judge(v.listens, v.zones, v.fw == "running", ignore_unused)
    v.unused = unused if r_ss_ok else []  # 待ち受けを読めていないのに「使っていない」とは言えない
    return v


def summary_lines(v: View) -> list:
    """ポートタブの上部(FR-7)。"""
    lines = []
    if v.fw == "missing":
        lines.append("firewalld がありません")
    elif v.fw != "running":
        lines.append("警告: 防壁(firewalld)が動いていないか、状態を読めません")
    head = f"firewalld: {_FW_TEXT[v.fw]}"
    for z in v.zones:
        svc = " ".join(p.name + p.mark for p in z.perms if p.kind == "service") or "-"
        prt = " ".join(p.name + p.mark for p in z.perms if p.kind == "port") or "-"
        lines.append(f"{head}  ゾーン {z.name}({' '.join(z.interfaces) or '-'}): {svc} / {prt}")
        if z.target == "ACCEPT":
            lines.append(f"ゾーン {z.name} はターゲットが ACCEPT(全部のポートを許可)")
    if not v.zones:
        lines.append(head)
    if any(z.rich for z in v.zones):
        lines.append("リッチルールは判定に入れていません")
    if v.ss_note:
        lines.append(v.ss_note)
    if v.unread:
        lines.append(f"読めなかった行 {len(v.unread)} 件(--dump で中身が出ます)")
    return lines


HEAD = ["prot", "アドレス", "ポート", "プロセス(PID)", "unit", "判定"]


def cells(x) -> list:
    """一覧の 1 行。待ち受け(Listen)か、使っていない許可(Perm)。"""
    if isinstance(x, Listen):
        mark = "*" if any(p.mark for p in x.perms) else ""
        return [x.proto, x.addr, str(x.port), x.who, x.unit, x.verdict + mark]
    lo, hi, proto = x.ports[0] if x.ports else (0, 0, "-")
    port = (str(lo) if lo == hi else f"{lo}-{hi}") + ("+" if len(x.ports) > 1 else "")
    return [proto, "-", port if x.ports else "-", x.name if x.kind == "service" else "-", "-", P4 + x.mark]


def _perm_text(p: Perm) -> str:
    kind = "サービス" if p.kind == "service" else "ポート"
    ports = " ".join(f"{lo}/{pr}" if lo == hi else f"{lo}-{hi}/{pr}" for lo, hi, pr in p.ports or ())
    when = "" if not p.mark else "  ランタイムだけ(再起動で消える)" if p.runtime else "  永続だけ(再起動で有効になる)"
    return f"ゾーン {p.zone} の{kind} {p.name}" + (f"({ports})" if p.kind == "service" else "") + when


def detail_lines(x) -> list:
    if isinstance(x, Perm):
        return [P4, "", _perm_text(x), "", "この許可に当たる待ち受けがありません"]
    lines = [f"{x.proto} {x.addr} ポート {x.port}", f"プロセス: {x.who}  unit: {x.unit}",
             f"判定: {x.verdict}", ""]
    lines += [_perm_text(p) for p in x.perms]
    lines += [r for r in x.reasons if "ACCEPT" in r]
    return lines
