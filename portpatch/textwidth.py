"""全角の幅の計算と、桁に合わせた切り詰め・折り返し。
幅が曖昧な文字(罫線など)は 1 桁として数える。画面には使わない前提。
"""

from __future__ import annotations

import unicodedata


def _w(c: str) -> int:
    if unicodedata.combining(c):
        return 0
    return 2 if unicodedata.east_asian_width(c) in "WF" else 1


def width(s: str) -> int:
    return sum(_w(c) for c in s)


def cut(s: str, cols: int) -> str:
    """cols 桁に収まる所まで。"""
    n = 0
    for i, c in enumerate(s):
        n += _w(c)
        if n > cols:
            return s[:i]
    return s


def pad(s: str, cols: int) -> str:
    """cols 桁ちょうどにする(長ければ切り、短ければ空白で埋める)。"""
    t = cut(s, cols)
    return t + " " * (cols - width(t))


def wrap(s: str, cols: int) -> list[str]:
    """cols 桁ごとに折り返す。コマンドの全文など、切ってはいけない行に使う。"""
    out = []
    while width(s) > cols > 1:
        head = cut(s, cols)
        out.append(head)
        s = s[len(head):]
    return out + [s]
