"""Linux だけ: 80x24 の疑似端末の中で TUI を fixture モードで動かし、ひととおりキーを送って落ちずに終わるかを見る。

    python tests/smoke_tui.py
"""

import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

ROOT = Path(__file__).parent.parent
# 更新タブ: 詳細、絞り込み、m(取り消し)、u(yes を求められて Esc)、R(Esc)
# ポートタブ: P1 の行で c、sshd の行で c、cockpit の行で c → y(fixture なので実行しない)、
#             使っていない許可で c → y、o で 18999/tcp → y、読み直し、終了
KEYS = ["j", "\r", "h", "s", "s", "m", "n", "u", "\r", "\x1b", "R", "\x1b",
        "2", "c", "j", "j", "c", "\r", "h", "j", "j", "j", "c", "y", "j", "j", "c", "y",
        "o", "1", "8", "9", "9", "9", "\r", "\r", "\r", "y", "r", "\t", "q"]


def main() -> int:
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    env = dict(os.environ, TERM="xterm", XDG_STATE_HOME=tempfile.mkdtemp(), XDG_CONFIG_HOME=tempfile.mkdtemp())
    env.pop("TMUX", None)
    p = subprocess.Popen([sys.executable, "-m", "portpatch", "--fixtures", "tests/fixtures/synthetic"],
                         cwd=ROOT, env=env, stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    os.close(slave)
    seen = b""

    def drain(sec: float) -> None:
        nonlocal seen
        end = time.time() + sec
        while time.time() < end:
            if select.select([master], [], [], 0.05)[0]:
                try:
                    seen += os.read(master, 65536)
                except OSError:
                    return

    drain(1.5)
    for k in KEYS:
        os.write(master, k.encode())
        drain(0.3)
    try:
        code = p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        code = "終わらなかった"
    drain(0.2)
    text = seen.decode("utf-8", "replace")
    ok = code == 0 and "Traceback" not in text and "PortPatch" in text
    print(f"終了コード {code} / 出力 {len(seen)} バイト / {'OK' if ok else 'NG'}")
    if not ok:
        print(text[-3000:])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
