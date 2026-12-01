"""更新タブの解析と判定(U1〜U3)のテスト。fixture は合成(実機の出力ではない)。"""

import shutil
import tempfile
import unittest
from pathlib import Path

from portpatch import updates
from portpatch.runner import Runner

FIX = Path(__file__).parent / "fixtures" / "synthetic"


def fixture_copy(**override) -> Path:
    """fixture を一時フォルダに写し、一部のファイルを書き換える。None なら消す。"""
    d = Path(tempfile.mkdtemp(prefix="portpatch-fix-")) / "f"
    shutil.copytree(FIX, d)
    for name, text in override.items():
        path = d / name.replace("__", ".")
        if text is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(text, encoding="utf-8", newline="")
    return d


class Parse(unittest.TestCase):
    def test_fixture_counts(self):
        v = updates.load(Runner(FIX))
        self.assertEqual(len(v.updates), 6)  # 手で数えた値。1 件は 2 行に折れている
        self.assertEqual(sum(u.kind == updates.SECURITY for u in v.updates), 3)
        self.assertEqual(v.unread, [])
        self.assertEqual(updates.summary_lines(v)[0],
                         "更新 6 件(セキュリティ 3: Important 2 / Moderate 1)  キャッシュ 2 時間前")

    def test_order_severity_then_name(self):
        names = [u.name for u in updates.load(Runner(FIX)).updates]
        self.assertEqual(names[:3], ["kernel", "kernel-core", "openssl-libs"])
        self.assertEqual(names[3:], sorted(names[3:]))

    def test_unreadable_lines_are_counted(self):
        ups, unread = updates.parse_check_update("bash.x86_64 5.1 baseos\nwhat is this line here\n")
        self.assertEqual((len(ups), unread), (1, ["what is this line here"]))
        _, unread = updates.parse_updateinfo_list("ALSA-1 Strange/Kind foo-1-1.x86_64\n")
        self.assertEqual(len(unread), 1)

    def test_obsoleting_section_is_not_counted(self):
        ups, unread = updates.parse_check_update(
            "a.noarch 1-1 repo\nObsoleting Packages\nb.noarch 2-1 repo\n    c.noarch 1-1 @System\n")
        self.assertEqual(([u.name for u in ups], unread), (["a"], []))

    def test_detail_has_advisory_summary(self):
        v = updates.load(Runner(FIX))
        kernel = next(u for u in v.updates if u.name == "kernel")
        self.assertIn("ALSA-2026:1001 セキュリティ Important: Important: kernel security update",
                      updates.detail_lines(kernel, v))


class Installed(unittest.TestCase):
    def test_current_versions(self):
        cur = {u.name: u.current for u in updates.load(Runner(FIX)).updates}
        self.assertEqual(cur["bash"], "5.1.8-6.el9_1")  # エポック 0 は出さない
        self.assertEqual(cur["openssl-libs"], "1:3.2.2-6.el9_5")
        self.assertEqual(cur["kernel"], "5.14.0-570.12.1.el9_6")  # 複数あれば一番新しい版
        self.assertEqual(cur["python3-some-very-long-package-name-for-wrapping"], "-")  # 入っていない

    def test_unreadable_and_missing(self):
        self.assertEqual(updates.parse_installed("a.noarch 0:1-1\nwhat is this\n"), ({"a.noarch": "1-1"}, ["what is this"]))
        v = updates.load(Runner(fixture_copy(installed__txt=None)))
        self.assertEqual({u.current for u in v.updates}, {"-"})
        self.assertEqual(v.unread, ["入っている版を読めませんでした(rpm)"])


class U1(unittest.TestCase):
    def test_age(self):
        age = updates.parse_cache_age
        self.assertEqual(age("Last metadata expiration check: 0:59:10 ago on x"), 59)
        self.assertEqual(age("Last metadata expiration check: 1 day, 2:00:00 ago on x"), 1560)
        self.assertEqual(age("Last metadata expiration check: 3 days, 0:00:01 ago on x"), 4320)
        self.assertIsNone(age("nothing"))

    def test_text_and_stale(self):
        t = updates.age_text
        self.assertEqual([t(None), t(59), t(60), t(47 * 60 + 59), t(48 * 60)],
                         ["不明", "59 分前", "1 時間前", "47 時間前", "2 日前"])
        self.assertFalse(updates.View(cache_min=24 * 60).stale)
        v = updates.View(cache_min=24 * 60 + 1)
        self.assertTrue(v.stale)
        self.assertIn("古い", updates.summary_lines(v)[0])


class U2(unittest.TestCase):
    def test_highest_severity_wins(self):
        v = updates.load(Runner(FIX))
        core = next(u for u in v.updates if u.name == "kernel-core")
        self.assertEqual((core.kind, core.severity, len(core.advisories)), (updates.SECURITY, "Important", 2))

    def test_not_in_updateinfo(self):
        v = updates.load(Runner(FIX))
        long = next(u for u in v.updates if u.name.startswith("python3-some"))
        self.assertEqual((long.kind, long.severity), ("なし", "-"))


class U3(unittest.TestCase):
    def test_exit_code_decides(self):
        for code, want in (("1", "要る"), ("0", "要らない"), ("3", "不明")):
            v = updates.load(Runner(fixture_copy(needs_reboot__exit=code)))
            self.assertEqual(v.restart, want)
        self.assertEqual(updates.load(Runner(fixture_copy(needs_reboot__txt=None))).restart, "不明")


class Edge(unittest.TestCase):
    def test_no_updates(self):
        v = updates.load(Runner(fixture_copy(check_update__txt="", check_update__exit="0")))
        self.assertTrue(updates.summary_lines(v)[0].startswith("更新はありません"))
        self.assertEqual(v.restart, "要る")  # 再起動の要否とサービスは出す
        self.assertEqual(len(v.services), 4)

    def test_dnf_failures(self):
        for text, want in (("Error: something\nline2\nline3\nline4\n", "dnf が失敗しました"),
                           ("Waiting for process with pid 123 to finish.\n", updates.MSG_DNF_BUSY),
                           ("Error: Cache-only enabled but no cache for 'baseos'\n", "キャッシュがありません。m で作ってください")):
            v = updates.load(Runner(fixture_copy(check_update__txt=text, check_update__exit="1")))
            self.assertEqual(v.error[0], want)
            self.assertEqual(v.updates, [])

    def test_services_unknown(self):
        v = updates.load(Runner(fixture_copy(needs_services__exit="1")))
        self.assertIsNone(v.services)

    def test_latest_kernel(self):
        self.assertEqual(updates.latest_kernel("kernel-5.14.0-99.el9.x86_64\nkernel-5.14.0-570.1.1.el9.x86_64\n"),
                         "5.14.0-570.1.1.el9.x86_64")
