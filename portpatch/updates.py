"""dnf の出力の解析(更新一覧、updateinfo、再起動の要否)と、更新タブに出す文の組み立て。
出力の形は一般的な dnf 4 のもの(仕様書 §8 の実物は未採取)。合わない行は「読めなかった行」に数える。
コマンドは実行しない(runner に頼む)。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SEVERITIES = ("Critical", "Important", "Moderate", "Low")
SECURITY = "セキュリティ"
_KINDS = {"bugfix": "バグ修正", "enhancement": "機能追加"}
_KIND_ORDER = (SECURITY, "バグ修正", "機能追加", "なし")
MSG_RESTART = "再起動が必要です。借り物のサーバなので、貸主に一言入れてから次を実行してください: sudo reboot"
MSG_DNF_BUSY = "ほかの dnf が動いています(dnf-makecache.timer など)。少し待ってから読み直してください"
_META = "Last metadata expiration check:"
_AGE = re.compile(_META + r" (?:(\d+) days?, )?(\d+):(\d\d):(\d\d) ago")
_NVRA = re.compile(r"(.+)-([^-]+)-([^-]+)\.([^.]+)\Z")


@dataclass
class Update:
    name: str
    arch: str
    new: str
    repo: str
    kind: str = "なし"
    severity: str = "-"
    advisories: list = field(default_factory=list)  # [(ID, 種別, 重要度)]
    current: str = "-"  # rpm -q で取る。取れなければ - のまま


@dataclass
class View:
    updates: list = field(default_factory=list)
    cache_min: int | None = None
    restart: str = "不明"  # 要る / 要らない / 不明
    running: str = "不明"
    latest: str = "不明"
    services: list | None = None  # None = 読めなかった
    services_note: str = "不明"
    unread: list = field(default_factory=list)
    error: list = field(default_factory=list)
    info: dict = field(default_factory=dict)  # アドバイザリの ID → 概要

    @property
    def stale(self) -> bool:
        return self.cache_min is not None and self.cache_min > 24 * 60


def parse_cache_age(text: str) -> int | None:
    """U1: キャッシュの古さ(分)。行が無ければ None。"""
    m = _AGE.search(text)
    if not m:
        return None
    d, h, mi, _ = (int(x or 0) for x in m.groups())
    return d * 1440 + h * 60 + mi


def age_text(minutes: int | None) -> str:
    if minutes is None:
        return "不明"
    if minutes < 60:
        return f"{minutes} 分前"
    if minutes < 48 * 60:
        return f"{minutes // 60} 時間前"
    return f"{minutes // 1440} 日前"


def parse_check_update(text: str) -> tuple[list, list]:
    """`名前.アーキ  版  リポジトリ` の行を読む。名前が長くて 2 行に折れた形も読む。"""
    ups, unread, pending, pending_line = [], [], [], ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Obsoleting Packages"):
            break  # 置き換えの一覧は更新の件数に入れない
        if not s or s.startswith((_META, "Security:")):
            continue
        tok = s.split()
        if pending:
            if line[:1].isspace():
                tok = pending + tok
            else:
                unread.append(pending_line)
            pending = []
        if len(tok) == 3 and "." in tok[0]:
            name, _, arch = tok[0].rpartition(".")
            ups.append(Update(name, arch, tok[1], tok[2]))
        elif len(tok) < 3 and "." in tok[0] and not line[:1].isspace():
            pending, pending_line = tok, line
        else:
            unread.append(line)
    if pending:
        unread.append(pending_line)
    return ups, unread


def parse_updateinfo_list(text: str) -> tuple[list, list]:
    """`ID  種別  名前-版-リリース.アーキ` の行を読む。返すのは (ID, 種別, 重要度, 名前, アーキ)。"""
    advs, unread = [], []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(_META):
            continue
        tok = s.split()
        kind = None
        if len(tok) == 3:
            if tok[1].endswith("/Sec."):
                kind, sev = SECURITY, tok[1][:-5]
                sev = sev if sev in SEVERITIES else "-"
            elif tok[1] in _KINDS:
                kind, sev = _KINDS[tok[1]], "-"
        m = _NVRA.match(tok[2]) if kind else None
        if m:
            advs.append((tok[0], kind, sev, m.group(1), m.group(4)))
        else:
            unread.append(line)
    return advs, unread


def parse_updateinfo_info(text: str) -> dict:
    """==== で挟まれた見出しと、その下の Update ID を対にする。"""
    info, title, prev = {}, "", ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Update ID:"):
            info[s.split(":", 1)[1].strip()] = title
        elif prev.startswith("====") and s and not s.startswith("===="):
            title = s
        prev = s
    return info


def _rank(kind: str, sev: str) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else 4 + _KIND_ORDER.index(kind)


def apply_advisories(ups: list, advs: list) -> None:
    """U2: 同じパッケージに複数あれば、重要度の一番高いものを出す。"""
    by_pkg = {(u.name, u.arch): u for u in ups}
    for adv_id, kind, sev, name, arch in advs:
        u = by_pkg.get((name, arch))
        if u is None:
            continue
        u.advisories.append((adv_id, kind, sev))
        if _rank(kind, sev) < _rank(u.kind, u.severity):
            u.kind, u.severity = kind, sev
    # FR-3: 重要度の高い順、同じなら名前順
    ups.sort(key=lambda u: (min(_rank(u.kind, u.severity), 4), u.name))


def _version_key(s: str) -> list:
    # shortcut: 数字と英字の塊で比べるだけ(rpm の比較規則の全部ではない)。カーネルの版が合わなくなったら直す
    return [(0, int(x)) if x.isdigit() else (1, x) for x in re.findall(r"\d+|[A-Za-z]+", s)]


def parse_installed(text: str) -> tuple[dict, list]:
    """`名前.アーキ エポック:版-リリース` の行を読む。同じ名前が複数あれば(カーネルなど)一番新しい版。"""
    cur, unread = {}, []
    for line in text.splitlines():
        tok = line.split()
        if len(tok) == 2 and "." in tok[0] and ":" in tok[1]:
            ver = tok[1].removeprefix("0:")
            if tok[0] not in cur or _version_key(ver) > _version_key(cur[tok[0]]):
                cur[tok[0]] = ver
        elif tok and not line.rstrip().endswith("is not installed"):
            unread.append(line)
    return cur, unread


def latest_kernel(text: str) -> str:
    vers = [l.strip().removeprefix("kernel-") for l in text.splitlines() if l.startswith("kernel-")]
    return max(vers, key=_version_key) if vers else "不明"


def _explain(r) -> list:
    low = r.text.lower()
    if r.note == "timeout":
        return ["dnf が時間内に終わりませんでした"]
    if r.note == "missing":
        return ["dnf がありません"]
    if r.note == "nofixture":
        return ["fixture がありません: check_update.txt"]
    if "waiting for process" in low or "lock" in low:
        return [MSG_DNF_BUSY]
    if "no cache" in low:
        return ["キャッシュがありません。m で作ってください"]
    return ["dnf が失敗しました"] + (r.err or r.out).strip().splitlines()[-3:]


def load(runner) -> View:
    v = View()
    r = runner.read("check_update")
    v.cache_min = parse_cache_age(r.text)
    if r.code == 100:
        v.updates, v.unread = parse_check_update(r.out)
        r = runner.read("installed", pkgs=[f"{u.name}.{u.arch}" for u in v.updates])
        if r.note:  # 入っていないパッケージがあると終了コードは 0 以外になるので、コードでは見ない
            v.unread.append("入っている版を読めませんでした(rpm)")
        else:
            cur, bad = parse_installed(r.out)
            v.unread += bad
            for u in v.updates:
                u.current = cur.get(f"{u.name}.{u.arch}", "-")
        li = runner.read("updateinfo_list")
        if li.code == 0:
            advs, bad = parse_updateinfo_list(li.out)
            v.unread += bad
            apply_advisories(v.updates, advs)
            v.info = parse_updateinfo_info(runner.read("updateinfo_info").out)
        else:
            v.unread.append("updateinfo を読めませんでした(種別と重要度は出ません)")
    elif r.code != 0:
        v.error = _explain(r)

    # U3: 終了コードだけで決める
    v.restart = {1: "要る", 0: "要らない"}.get(runner.read("needs_reboot").code, "不明")
    r = runner.read("needs_services", sudo=True)
    if r.code == 0:
        v.services = []
        for line in r.out.splitlines():
            s = line.strip()
            if re.fullmatch(r"\S+\.service", s):
                v.services.append(s)
            elif s and not s.startswith(_META):
                v.unread.append(line)
    elif r.note == "sudo":
        v.services_note = "不明(sudo が切れました)"
    r = runner.read("uname")
    if r.code == 0 and r.out.strip():
        v.running = r.out.strip()
    v.latest = latest_kernel(runner.read("kernels").out)
    return v


def summary_lines(v: View) -> list:
    """更新タブの上部(FR-2)。"""
    if v.error:
        lines = list(v.error)
    else:
        sec = [u for u in v.updates if u.kind == SECURITY]
        if v.updates:
            by = " / ".join(f"{k} {n}" for k in SEVERITIES + ("-",)
                            if (n := sum(u.severity == k for u in sec)))
            s = f"更新 {len(v.updates)} 件(セキュリティ {len(sec)}{': ' + by if by else ''})"
        else:
            s = "更新はありません"
        lines = [f"{s}  キャッシュ {age_text(v.cache_min)}" + ("(古い。m で更新を)" if v.stale else "")]
    lines.append(f"再起動: {v.restart}(カーネル {v.running} で動作中 / 入っている最新 {v.latest})")
    if v.restart == "要る":
        lines.append(MSG_RESTART)
    if v.unread:
        lines.append(f"読めなかった行 {len(v.unread)} 件(--dump で中身が出ます)")
    return lines


HEAD = ["パッケージ", "今の版", "新しい版", "リポジトリ", "種別", "重要度"]


def cells(u: Update) -> list:
    return [u.name, u.current, u.new, u.repo, u.kind, u.severity]


def detail_lines(u: Update, v: View) -> list:
    lines = [f"パッケージ: {u.name}.{u.arch}", f"今の版: {u.current}  新しい版: {u.new}",
             f"リポジトリ: {u.repo}", f"種別: {u.kind}  重要度: {u.severity}", ""]
    if not u.advisories:
        return lines + ["アドバイザリはありません"]
    return lines + [f"{i} {k} {s}: {v.info.get(i, '(概要なし)')}" for i, k, s in u.advisories]
