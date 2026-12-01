"""全部のテストを回す。失敗があれば終了コード 1。標準ライブラリだけ。

    python tests/run_all.py
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))

if __name__ == "__main__":
    # 記録と設定を、本物の ~/.local/state と ~/.config に触らせない
    tmp = tempfile.mkdtemp(prefix="portpatch-test-")
    os.environ["XDG_STATE_HOME"] = os.environ["XDG_CONFIG_HOME"] = tmp
    suite = unittest.defaultTestLoader.discover(str(HERE), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
