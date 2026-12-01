"""画面とキー。中身の計算はしない(updates / ports / actions の結果を並べるだけ)。
読む処理は裏のスレッド 1 本で行い、画面は 150ms ごとに描き直す。
幅が曖昧な文字(罫線や三点リーダー)は使わない。
"""

from __future__ import annotations

import curses
import os
import queue
import shlex
import socket
import threading

from . import __version__, actions, ports, updates
from .textwidth import cut, pad, wrap

MIN_H, MIN_W = 24, 80
TOO_SMALL = "端末を 80x24 以上に広げてください"
KEYS = ["1/2:タブ j/k:移動 Ent:詳細 s:絞込 m:キャッシュ u:適用 R:再起動 r:読直し q:終了",
        "1/2:タブ  j/k:移動  Enter:詳細  c:閉じる  o:開ける  r:読み直し  q:終了"]
ENTER = (10, 13, curses.KEY_ENTER)
BACK = (27, ord("h"), ord("q"))


class App:
    def __init__(self, scr, runner, cfg, log, notices):
        self.scr, self.runner, self.cfg, self.log = scr, runner, cfg, log
        self.notices = list(notices)
        self.readonly = not runner.use_sudo and not runner.fixtures
        self.host = socket.gethostname()
        self.tab, self.sel, self.sec_only = 0, [0, 0], False
        self.views, self.pending, self.status = [None, None], [0, 0], ""
        self.q: queue.Queue = queue.Queue()
        threading.Thread(target=self._worker, daemon=True).start()
        self.reload(0)
        self.reload(1)

    # ---- 読む(裏のスレッド) ----
    def reload(self, tab: int) -> None:
        self.pending[tab] += 1
        self.q.put(tab)

    def _worker(self) -> None:
        while True:
            tab = self.q.get()
            try:
                self.views[tab] = (updates.load(self.runner) if tab == 0
                                   else ports.load(self.runner, self.cfg["ignore_unused"]))
            except Exception as e:  # 読む処理が落ちても画面は残す
                self.status = f"読み込みに失敗しました: {e!r}"
            self.pending[tab] -= 1

    def rows(self) -> list:
        v = self.views[self.tab]
        if v is None:
            return []
        if self.tab == 0:
            return [u for u in v.updates if not self.sec_only or u.kind == updates.SECURITY]
        return v.listens + v.unused

    # ---- 描く ----
    def put(self, y: int, s: str, attr: int = 0) -> None:
        h, w = self.scr.getmaxyx()
        if 0 <= y < h:
            try:
                self.scr.addstr(y, 0, cut(s, w - 1), attr)
            except curses.error:
                pass

    def small(self) -> bool:
        h, w = self.scr.getmaxyx()
        if h >= MIN_H and w >= MIN_W:
            return False
        self.put(0, TOO_SMALL)
        return True

    def draw(self) -> None:
        scr = self.scr
        scr.erase()
        h, w = scr.getmaxyx()
        if self.small():
            scr.refresh()
            return
        v = self.views[self.tab]
        head = [f"PortPatch {__version__}  [1]更新  [2]ポート  {self.host}"
                + ("  読むだけモード" if self.readonly else "")] + self.notices
        stale_at, foot = -1, []
        e = w - MIN_W
        if self.tab == 0:
            widths, names, cells = [w - 61, 7, 19, 10, 13, 9], updates.HEAD, updates.cells
            if v:
                stale_at = len(head) if v.stale else -1
                head += updates.summary_lines(v)
                foot = [actions.services_line(v)]
        else:
            widths = [5, 13 + e // 2, 6, 13 + e // 4, 13 + e // 4, 27]
            names, cells = ports.HEAD, ports.cells
            if v:
                head += ports.summary_lines(v)
                foot = ["* はランタイムと永続で違う項目"]
        y = 0
        for i, line in enumerate(head):
            for part in wrap(line, w - 1):
                self.put(y, part, self.yellow if i == stale_at else 0)
                y += 1
        self.put(y, "  " + self.fmt(names, widths), curses.A_BOLD)
        y += 1
        rows = self.rows()
        room = max(1, h - 2 - len(foot) - y)
        sel = self.sel[self.tab] = max(0, min(self.sel[self.tab], len(rows) - 1))
        top = max(0, sel - room + 1)
        for i, x in enumerate(rows[top:top + room]):
            self.put(y + i, ("> " if top + i == sel else "  ") + self.fmt(cells(x), widths),
                     curses.A_BOLD if top + i == sel else 0)
        for i, line in enumerate(foot):
            self.put(h - 2 - len(foot) + i, line)
        self.put(h - 2, "読んでいます..." if self.pending[self.tab] else self.status)
        self.put(h - 1, pad(KEYS[self.tab], w - 1), curses.A_REVERSE)
        scr.refresh()

    @staticmethod
    def fmt(cells: list, widths: list) -> str:
        # 最後の列は詰めない(行の右端で切る)
        return "".join(pad(cut(c, n - 1), n) for c, n in zip(cells[:-1], widths)) + cells[-1]

    def page(self, lines: list, prompt: str, until=None, typed: str | None = None) -> int:
        """全画面の小画面。until があればそのキーが来るまで、無ければどのキーでも戻る。"""
        while True:
            self.scr.erase()
            h, w = self.scr.getmaxyx()
            if not self.small():
                flat = [part for line in lines for part in wrap(line, w - 1)]
                for i, line in enumerate(flat[:h - 2]):
                    self.put(i, line)
                self.put(h - 1, pad(prompt + (typed or ""), w - 1), curses.A_REVERSE)
            self.scr.refresh()
            k = self.scr.getch()
            if k in (-1, curses.KEY_RESIZE):
                continue
            if until is None or k in until:
                return k

    def ask(self, lines: list, prompt: str) -> str | None:
        """1 行の入力。Enter で確定、Esc で取り消し。"""
        buf = ""
        while True:
            k = self.page(lines, prompt, typed=buf)
            if k in ENTER:
                return buf
            if k == 27:
                return None
            if k in (curses.KEY_BACKSPACE, 127, 8):
                buf = buf[:-1]
            elif 32 <= k < 127:
                buf += chr(k)

    def choose(self, title: str, options: list, notes=()) -> int | None:
        i = 0
        while True:
            lines = [title, ""] + [("> " if j == i else "  ") + o for j, o in enumerate(options)]
            k = self.page(lines + [""] + list(notes), "j/k:移動  Enter:決定  Esc:取り消し")
            if k in ENTER:
                return i
            if k in BACK:
                return None
            if k in (ord("j"), curses.KEY_DOWN):
                i = min(i + 1, len(options) - 1)
            elif k in (ord("k"), curses.KEY_UP):
                i = max(i - 1, 0)

    def confirm(self, plan) -> bool:
        """FR-8: 実行するコマンドの全文、何が変わるか、元に戻すコマンド。"""
        lines = [f"確認: {plan.title}", "", "実行するコマンド:"]
        lines += ["  " + shlex.join(a) for a in plan.argvs()]
        lines += ["", "変わること:", "  " + plan.effect]
        if plan.undo:
            lines += ["", "元に戻すコマンド:"] + ["  " + u for u in plan.undo]
        lines += [""] + plan.notes
        if plan.need_yes:
            return self.ask(lines, "yes と入力して Enter で実行 / Esc で取り消し: ") == "yes"
        return self.page(lines, "y:実行  ほかのキー:取り消し") == ord("y")

    # ---- 操作 ----
    def outside(self, fn):
        """curses を一時終了して、端末をそのまま使う。"""
        curses.endwin()
        try:
            return fn()
        finally:
            self.scr.clear()
            self.scr.refresh()

    def do(self, plan) -> None:
        if isinstance(plan, str):
            self.status = plan
            return
        if not self.confirm(plan):
            self.status = "取り消しました"
            return
        if self.runner.fixtures:
            self.status = actions.MSG_FIXTURE
            return
        if not self.runner.sudo_ok():  # FR-13
            def again():
                print(actions.MSG_SUDO)
                return self.runner.sudo_validate()
            if not self.outside(again):
                self.status = "取り消しました(sudo の認証ができませんでした)"
                return
        if plan.passthrough:
            def run():
                print(shlex.join(plan.argvs()[0]), flush=True)
                out = actions.execute(plan, self.runner, self.log)
                try:
                    input("Enter で画面に戻ります ")
                except (EOFError, KeyboardInterrupt):
                    pass
                return out
            results, logged = self.outside(run)
        else:
            self.scr.erase()
            self.put(0, "実行しています...")
            self.scr.refresh()
            results, logged = actions.execute(plan, self.runner, self.log)
        lines = [f"結果: {plan.title}", ""]
        for r in results:
            code = r.code if r.code is not None else f"なし({r.note or '不明'})"
            lines += [shlex.join(r.argv), f"  終了コード {code}  所要時間 {r.ms} ms"]
            lines += ["  " + s for s in r.text.strip().splitlines()[-20:]]
        note = actions.partial_note(plan, results)
        lines += ["", note] if note else []
        self.page(lines, "どれかのキーで一覧に戻る")
        ok = all(r.code == 0 for r in results)
        self.status = ("終わりました" if ok else "失敗か中断がありました") + ("" if logged else "  記録を書けませんでした")
        self.reload(0)
        self.reload(1)

    def op(self, c: str) -> None:
        v = self.views[self.tab]
        if v is None:
            self.status = "まだ読み込み中です"
            return
        rows = self.rows()
        if c == "m":
            plan = actions.plan_makecache()
        elif c == "u":
            i = self.choose("更新の適用", ["セキュリティだけ(dnf upgrade --security)", "全部(dnf upgrade)"])
            if i is None:
                return
            plan = actions.plan_upgrade(i == 0, "TMUX" in os.environ)
        elif c == "R":
            ok = [u for u in v.services or [] if actions.restartable(u)]
            held = [u for u in v.services or [] if not actions.restartable(u)]
            notes = [f"{', '.join(held)} は PortPatch からは再起動しません。手で再起動するか、サーバの再起動のときに"] if held else []
            if not ok:
                self.page(["再起動できるサービスがありません", ""] + notes, "どれかのキーで戻る")
                return
            i = self.choose("再起動するサービス", ok, notes)
            if i is None:
                return
            plan = actions.plan_restart(ok[i], v)
        elif c == "c":
            plan = actions.plan_close(rows[self.sel[1]], v) if rows else "閉じる許可がありません"
        else:  # o
            zones = [z.name for z in v.zones]
            if not zones:
                self.status = "動いているゾーンがありません"
                return
            port = self.ask(["ポートを開ける", "", "開けるポート番号(1〜65535)を入れて Enter"], "ポート番号: ")
            if port is None:
                return
            i = self.choose("プロトコル", ["tcp", "udp"])
            if i is None:
                return
            z = self.choose("ゾーン", zones)
            if z is None:
                return
            plan = actions.plan_open(v, zones[z], port.strip(), ["tcp", "udp"][i])
        self.do(plan)

    def detail(self) -> None:
        rows = self.rows()
        if not rows:
            return
        x = rows[self.sel[self.tab]]
        lines = updates.detail_lines(x, self.views[0]) if self.tab == 0 else ports.detail_lines(x)
        self.page(["詳細", ""] + lines, "Esc/h:一覧へ戻る", until=BACK)

    def key(self, k: int) -> bool:
        c = chr(k) if 0 < k < 256 else ""
        if c == "q":
            return False
        if c in ("1", "2"):
            self.tab = int(c) - 1
        elif c == "\t":
            self.tab ^= 1
        elif c == "j" or k == curses.KEY_DOWN:
            self.sel[self.tab] += 1
        elif c == "k" or k == curses.KEY_UP:
            self.sel[self.tab] = max(0, self.sel[self.tab] - 1)
        elif k in ENTER:
            self.detail()
        elif c == "r":
            self.status = ""
            self.reload(self.tab)
        elif c == "s" and self.tab == 0:
            self.sec_only = not self.sec_only
            self.status = "セキュリティ修正だけを出しています" if self.sec_only else ""
        elif c and c in ("muR", "co")[self.tab]:
            if self.readonly:
                self.status = actions.MSG_READONLY
            else:
                self.op(c)
        return True

    def loop(self) -> int:
        try:
            curses.curs_set(0)
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_YELLOW, -1)
            self.yellow = curses.color_pair(1)
        except curses.error:  # 色が無い端末。文字の「古い」は常に出している
            self.yellow = 0
        self.scr.timeout(150)
        while True:
            self.draw()
            k = self.scr.getch()
            if k not in (-1, curses.KEY_RESIZE) and not self.key(k):
                return 0


def run(runner, cfg, log, notices) -> int:
    os.environ.setdefault("ESCDELAY", "25")  # Esc の待ちを短くする
    return curses.wrapper(lambda scr: App(scr, runner, cfg, log, notices).loop())
