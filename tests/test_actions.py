"""変更操作の組み立て・禁止の判定(INV-1〜INV-8)・記録・起動まわりのテスト。"""

import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from portpatch import __main__ as cli
from portpatch import actions, ports, runner, textwidth, updates
from portpatch.runner import Runner
from test_updates import FIX, fixture_copy

SRC = Path(__file__).parent.parent / "portpatch"


def row(view, port):
    return next(li for li in view.listens if li.port == port)


class Allowlist(unittest.TestCase):
    def test_unknown_command_cannot_be_built(self):
        with self.assertRaises(KeyError):
            runner.build("reboot_now")

    def test_arguments_are_checked(self):
        for bad in ({"zone": "--panic-on"}, {"zone": "a b"}, {"zone": "public", "service": "x;y"}):
            with self.assertRaises((ValueError, KeyError)):
                runner.build("op5_service", **{"zone": "public", "service": "ssh", **bad})
        for port in ("0", "65536", "9-8", "80a"):
            with self.assertRaises(ValueError):
                runner.build("op6", zone="public", port=port, proto="tcp")
        self.assertEqual(runner.build("op6_permanent", True, zone="public", port="18999", proto="tcp"),
                         ["sudo", "-n", "firewall-cmd", "--permanent", "--zone=public", "--add-port=18999/tcp"])

    def test_package_names_are_checked(self):
        argv = runner.build("installed", pkgs=["bash.x86_64", "libstdc++.x86_64"])
        self.assertEqual(argv[:3] + argv[-2:], ["rpm", "-q", "--qf", "bash.x86_64", "libstdc++.x86_64"])
        self.assertEqual(argv[3], "%{NAME}.%{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n")
        for bad in (["-e"], ["--erase"], ["a b"], ["a;b"]):
            with self.assertRaises(ValueError):
                runner.build("installed", pkgs=bad)
        with self.assertRaises(ValueError):
            runner.build("op3", pkgs=["bash"])  # ほかのコマンドの後ろには足せない

    def test_no_shell_and_subprocess_only_in_runner(self):  # AC-12
        for path in SRC.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            for bad in ("shell=True", "os.system", "os.popen", "sh -c"):
                self.assertNotIn(bad, text, path.name)
            if path.name != "runner.py":
                self.assertNotIn("subprocess", text, path.name)

    def test_no_reboot_command_in_source(self):  # AC-11
        for path in SRC.glob("*.py"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if re.search("reboot|shutdown|poweroff", line):
                    self.assertTrue("needs_reboot" in line or updates.MSG_RESTART in line, f"{path.name}: {line}")

    def test_changes_refused_without_sudo_and_in_fixtures(self):
        for r in (Runner(FIX), Runner(None, use_sudo=False)):
            with self.assertRaises(PermissionError):
                r.change("op1")
        with self.assertRaises(ValueError):
            Runner(FIX).read("op1")


class Close(unittest.TestCase):
    def setUp(self):
        self.v = ports.load(Runner(FIX))

    def test_ssh_is_never_closable(self):  # INV-3 / AC-7
        self.assertEqual(actions.plan_close(row(self.v, 22), self.v), actions.MSG_SSH)
        ssh = next(p for p in self.v.zones[0].perms if p.name == "ssh")
        self.assertEqual(actions.plan_close(ssh, self.v), actions.MSG_SSH)
        other = ports.Perm("public", "port", "20-30/tcp", ((20, 30, "tcp"),))
        self.assertEqual(actions.plan_close(other, self.v), actions.MSG_SSH)

    def test_sshd_on_other_port(self):
        v = ports.load(Runner(fixture_copy(ss__txt='tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("sshd",pid=812,fd=3))\n')))
        self.assertEqual(actions.plan_close(row(v, 8080), v), actions.MSG_SSH)

    def test_refuse_when_listeners_are_not_fully_known(self):
        text = (FIX / "ss.txt").read_text(encoding="utf-8")
        v = ports.load(Runner(fixture_copy(ss__txt=text + "unreadable\n")))
        self.assertEqual(actions.plan_close(v.unused[0], v), actions.MSG_UNSURE)
        v = ports.load(Runner(fixture_copy(ss__txt="tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n")))
        self.assertEqual(actions.plan_close(row(v, 8080), v), actions.MSG_UNSURE)

    def test_nothing_to_close(self):
        for port in (323, 3000):  # P1 と P3
            self.assertEqual(actions.plan_close(row(self.v, port), self.v), "閉じる許可がありません")

    def test_unused_port(self):  # AC-5 の組み立て
        plan = actions.plan_close(self.v.unused[0], self.v)
        self.assertEqual(plan.argvs(), [
            ["sudo", "-n", "firewall-cmd", "--zone=public", "--remove-port=8080/tcp"],
            ["sudo", "-n", "firewall-cmd", "--permanent", "--zone=public", "--remove-port=8080/tcp"]])
        self.assertEqual(plan.undo, ["sudo firewall-cmd --zone=public --add-port=8080/tcp"])  # ランタイムだけだった

    def test_listening_service_shows_its_ports(self):
        plan = actions.plan_close(row(self.v, 9090), self.v)
        self.assertIn("サービス cockpit(9090/tcp)", plan.effect)
        self.assertIn("--remove-service=cockpit", plan.argvs()[0])
        self.assertTrue(plan.notes)


class OpenRestartUpgrade(unittest.TestCase):
    def setUp(self):
        self.v = ports.load(Runner(FIX))

    def test_open(self):  # AC-6 の組み立て
        plan = actions.plan_open(self.v, "public", "18999", "tcp")
        self.assertEqual(plan.notes, [actions.MSG_OWNER])
        self.assertEqual([a[-1] for a in plan.argvs()], ["--add-port=18999/tcp"] * 2)
        for args in (("public", "0", "tcp"), ("public", "65536", "tcp"), ("public", "80; x", "tcp"),
                     ("public", "80", "sctp"), ("nozone", "80", "tcp")):
            self.assertIsInstance(actions.plan_open(self.v, *args), str)
        self.assertEqual(actions.plan_open(self.v, "public", "22", "tcp"), "すでに許可されています")
        self.assertEqual(actions.plan_open(self.v, "public", "8005", "udp"), "すでに許可されています")
        self.assertIsInstance(actions.plan_open(self.v, "public", "8080", "tcp"), actions.Plan)  # 永続に無い

    def test_restart_denylist(self):  # INV-5 / AC-8
        for unit in ("sshd.service", "dbus.service", "dbus-broker.service", "systemd-logind.service",
                     "NetworkManager.service", "firewalld.service", "polkit.service"):
            self.assertFalse(actions.restartable(unit), unit)
        u = updates.load(Runner(FIX))
        self.assertEqual([s for s in u.services if actions.restartable(s)], ["chronyd.service", "rsyslog.service"])
        self.assertIsInstance(actions.plan_restart("sshd.service", u), str)
        self.assertIsInstance(actions.plan_restart("crond.service", u), str)  # 一覧に無い
        self.assertEqual(actions.plan_restart("chronyd.service", u).argvs(),
                         [["sudo", "-n", "systemctl", "restart", "chronyd.service"]])
        self.assertIn("手で再起動するか、サーバの再起動のときに", actions.services_line(u))

    def test_upgrade_outside_tmux_needs_yes(self):  # D-10
        out, inside = actions.plan_upgrade(True, False), actions.plan_upgrade(False, True)
        self.assertEqual((out.need_yes, out.notes, out.argvs()),
                         (True, [actions.MSG_TMUX], [["sudo", "-n", "dnf", "upgrade", "--security"]]))
        self.assertEqual((inside.need_yes, inside.op, inside.argvs()), (False, "OP3", [["sudo", "-n", "dnf", "upgrade"]]))
        self.assertNotIn("-y", out.argvs()[0] + inside.argvs()[0])


class FakeRunner:
    def __init__(self, codes):
        self.codes = list(codes)

    def change(self, key, passthrough=False, **params):
        return runner.Result(runner.build(key, True, **params), self.codes.pop(0), "SECRET OUTPUT", ms=5)


class Log(unittest.TestCase):
    def setUp(self):
        self.log = actions.ActionLog(Path(tempfile.mkdtemp()) / "sub" / "actions.jsonl")

    def records(self):
        return [json.loads(s) for s in self.log.path.read_text(encoding="utf-8").splitlines()]

    def test_format_and_no_output(self):  # AC-13 / INV-8
        v = ports.load(Runner(FIX))
        self.log.start("sudo")
        results, logged = actions.execute(actions.plan_close(v.unused[0], v), FakeRunner([0, 1]), self.log)
        self.assertTrue(logged)
        recs = self.records()
        self.assertEqual([r["event"] for r in recs], ["start", "action", "action"])  # OP5 は 2 行
        self.assertEqual(set(recs[1]), {"ts", "event", "action", "argv", "exit_code", "duration_ms"})
        self.assertEqual((recs[1]["action"], recs[1]["exit_code"], recs[2]["exit_code"]), ("OP5", 0, 1))
        self.assertRegex(recs[0]["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d$")
        self.assertNotIn("SECRET", self.log.path.read_text(encoding="utf-8"))
        self.assertIn("ランタイムだけ変わりました", actions.partial_note(actions.plan_close(v.unused[0], v), results))

    def test_rotation(self):
        self.log.MAX = 300
        for _ in range(8):
            self.log.start("readonly")
        old = self.log.path.with_name("actions.jsonl.1")
        self.assertTrue(old.exists())
        self.assertLess(self.log.path.stat().st_size, 300 + 120)
        for line in (self.log.path.read_text(encoding="utf-8") + old.read_text(encoding="utf-8")).splitlines():
            json.loads(line)

    def test_unfinished_upgrade(self):
        self.assertFalse(self.log.unfinished_upgrade())
        actions.execute(actions.plan_upgrade(True, True), FakeRunner([1]), self.log)
        self.assertEqual([r["exit_code"] for r in self.records()], [None, 1])  # 前と後の 2 行
        self.assertFalse(self.log.unfinished_upgrade())
        self.log.action("OP3", ["sudo", "-n", "dnf", "upgrade"], None, None)
        self.log.start("sudo")  # 次の起動の行が後ろに付いても見つける
        self.assertTrue(self.log.unfinished_upgrade())

    def test_unwritable_log_does_not_raise(self):
        blocker = Path(tempfile.mkdtemp()) / "file"
        blocker.write_text("x", encoding="utf-8")
        self.assertFalse(actions.ActionLog(blocker / "actions.jsonl").start("sudo"))


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_dump(self):  # AC-1(合成 fixture で)
        code, out, _ = self.run_cli("--fixtures", str(FIX), "--dump")
        self.assertEqual(code, 0)
        for want in ("更新 6 件(セキュリティ 3: Important 2 / Moderate 1)", "再起動: 要る", "待ち受け 7 行",
                     "ゾーン public(eth0): cockpit dhcpv6-client ssh / 8080/tcp* 8000-8010/udp",
                     "tcp  -  8080  -  -  開けているのに使っていない*"):
            self.assertIn(want, out)

    def test_other_os_exits_2(self):  # AC-15
        d = fixture_copy(os_release__txt='NAME="Arch Linux"\nID=arch\nBUILD_ID=rolling\n')
        code, out, err = self.run_cli("--fixtures", str(d), "--dump")
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err.strip(), "PortPatch は AlmaLinux 9(RHEL 9 系)専用です。この OS では動きません: arch")
        self.assertIsNone(cli.check_os('ID="rocky"\nVERSION_ID="9.5"\n'))
        self.assertIsNotNone(cli.check_os('ID="almalinux"\nVERSION_ID="8.10"\n'))
        self.assertIsNotNone(cli.check_os(None))

    def test_config(self):
        d = Path(tempfile.mkdtemp())
        self.assertEqual(cli.load_config(d / "none.toml"), (cli.DEFAULTS, True))
        for text, ok in (('ignore_unused = ["cockpit"]\ndnf_timeout_sec = 90\n', True), ("unknown_key = 1\n", False),
                         ("dnf_timeout_sec = 'x'\n", False), ("not toml [[[", False)):
            (d / "c.toml").write_text(text, encoding="utf-8")
            cfg, got = cli.load_config(d / "c.toml")
            self.assertEqual(got, ok, text)
            self.assertEqual(cfg["dnf_timeout_sec"], 90 if ok else 60)

    def test_key_help_fits_80_columns(self):
        text = (SRC / "tui.py").read_text(encoding="utf-8")  # Windows には curses が無いので文字として読む
        keys = re.findall(r'"(1/2:タブ[^"]*)"', text)
        self.assertEqual(len(keys), 2)
        for k in keys:
            self.assertLessEqual(textwidth.width(k), 79, k)

    def test_textwidth(self):
        self.assertEqual((textwidth.width("abc更新"), textwidth.cut("更新abc", 5), textwidth.pad("更", 4)),
                         (7, "更新a", "更  "))
        self.assertEqual(textwidth.wrap("あいうえお", 4), ["あい", "うえ", "お"])
        self.assertEqual(textwidth.wrap("abc", 80), ["abc"])
