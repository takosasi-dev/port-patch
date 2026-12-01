"""ポートタブの解析と判定(P1〜P7)のテスト。fixture は合成(実機の出力ではない)。"""

import unittest

from portpatch import ports
from portpatch.ports import P1, P2, P3, P4, P6, Listen, Perm, Zone
from portpatch.runner import Result, Runner
from test_updates import FIX, fixture_copy


def port_perm(spec, zone="public", **kw):
    return Perm(zone, "port", spec, (ports.parse_port(spec),), **kw)


class Parse(unittest.TestCase):
    def test_ss(self):
        text = (FIX / "ss.txt").read_text(encoding="utf-8")
        listens, unread = ports.parse_ss(text + "garbage line\nudp UNCONN 0 0 192.0.2.5%eth0:68 0.0.0.0:*\n")
        self.assertEqual(len(listens), 8)
        self.assertEqual(unread, ["garbage line"])
        self.assertEqual((listens[3].addr, listens[3].port, listens[3].who), ("::", 22, "sshd(812)"))
        self.assertEqual((listens[7].addr, listens[7].port, listens[7].proc), ("192.0.2.5", 68, None))

    def test_active_zones(self):
        zones, unread = ports.parse_active_zones("public\n  interfaces: eth0 eth1\ninternal (default)\n  sources: 192.0.2.0/24\n")
        self.assertEqual((zones, unread), ({"public": ["eth0", "eth1"], "internal": []}, []))

    def test_list_all_unreadable(self):
        vals, rich, unread = ports.parse_list_all("public\n  services: ssh\nnot a key line\n")
        self.assertEqual((vals, rich, unread), ({"services": "ssh"}, False, ["not a key line"]))


class Fixture(unittest.TestCase):
    def setUp(self):
        self.v = ports.load(Runner(FIX))

    def test_counts_match_hand_count(self):
        v = self.v
        self.assertEqual((v.fw, len(v.listens), [z.name for z in v.zones], v.unread, v.ss_ok),
                         ("running", 7, ["public"], [], True))
        self.assertEqual([li.verdict for li in v.listens], [P1, P1, P2, P2, P1, P2, P3])

    def test_ipv4_and_ipv6_are_two_rows(self):
        ssh = [li for li in self.v.listens if li.port == 22]
        self.assertEqual([li.addr for li in ssh], ["0.0.0.0", "::"])

    def test_socket_activation(self):
        cockpit = next(li for li in self.v.listens if li.port == 9090)
        self.assertEqual((cockpit.who, cockpit.unit, cockpit.verdict), ("systemd(1)", "ソケット起動", P2))
        self.assertEqual(cockpit.reasons, ["ゾーン public のサービス cockpit"])

    def test_units(self):
        self.assertEqual([li.unit for li in self.v.listens if li.port in (22, 3000)],
                         ["sshd.service", "sshd.service", "-"])

    def test_p4_and_ignore_unused(self):
        self.assertEqual([p.name for p in self.v.unused], ["8080/tcp", "8000-8010/udp"])
        self.assertEqual([p.name for p in ports.load(Runner(FIX), ignore_unused=()).unused],
                         ["dhcpv6-client", "8080/tcp", "8000-8010/udp"])
        self.assertEqual(ports.cells(self.v.unused[1])[:3], ["udp", "-", "8000-8010"])  # 範囲は 1 行

    def test_p5_mark(self):
        p8080, prange = self.v.unused
        self.assertEqual((p8080.runtime, p8080.permanent, p8080.mark, prange.mark), (True, False, "*", ""))
        self.assertIn("8080/tcp*", ports.summary_lines(self.v)[0])
        self.assertIn("ランタイムだけ(再起動で消える)", ports.detail_lines(p8080)[2])
        self.assertEqual(ports.cells(p8080)[-1], P4 + "*")


class Judge(unittest.TestCase):
    def test_p1_loopback(self):
        ls = [Listen("tcp", a, 80) for a in ("127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1")]
        ports.judge(ls, [Zone("public", [], perms=[port_perm("80/tcp")])], True)
        self.assertEqual({li.verdict for li in ls}, {P1})

    def test_p2_p3_and_protocol(self):
        ls = [Listen("tcp", "0.0.0.0", 80), Listen("udp", "0.0.0.0", 80), Listen("tcp", "*", 81)]
        unused = ports.judge(ls, [Zone("public", [], perms=[port_perm("80/tcp")])], True)
        self.assertEqual(([li.verdict for li in ls], unused), ([P2, P3, P3], []))

    def test_range(self):
        ls = [Listen("tcp", "0.0.0.0", p) for p in (7999, 8000, 8010, 8011)]
        ports.judge(ls, [Zone("public", [], perms=[port_perm("8000-8010/tcp")])], True)
        self.assertEqual([li.verdict for li in ls], [P3, P2, P2, P3])

    def test_union_of_zones(self):
        li = Listen("tcp", "0.0.0.0", 443)
        zones = [Zone("public", []), Zone("internal", [], perms=[port_perm("443/tcp", "internal")])]
        ports.judge([li], zones, True)
        self.assertEqual((li.verdict, li.reasons), (P2, ["ゾーン internal のポート 443/tcp"]))

    def test_target_accept(self):
        li = Listen("tcp", "0.0.0.0", 5000)
        ports.judge([li], [Zone("trusted", [], target="ACCEPT")], True)
        self.assertEqual((li.verdict, li.perms), (P2, []))

    def test_permanent_only_is_not_open_now(self):
        li = Listen("tcp", "0.0.0.0", 80)
        perm = port_perm("80/tcp", runtime=False)
        self.assertEqual((ports.judge([li], [Zone("public", [], perms=[perm])], True), li.verdict), ([perm], P3))

    def test_service_needs_no_listener_on_any_port(self):
        svc = Perm("public", "service", "multi", ((80, 80, "tcp"), (443, 443, "tcp")))
        li = Listen("tcp", "0.0.0.0", 443)
        self.assertEqual(ports.judge([li], [Zone("public", [], perms=[svc])], True), [])
        self.assertEqual(ports.judge([Listen("tcp", "127.0.0.1", 443)], [Zone("public", [], perms=[svc])], True), [svc])

    def test_p6_firewall_down(self):
        ls = [Listen("tcp", "0.0.0.0", 22), Listen("tcp", "127.0.0.1", 80)]
        self.assertEqual((ports.judge(ls, [], False), [li.verdict for li in ls]), ([], [P6, P1]))


class Picky(Runner):
    """fixture を読むが、決めた (キー, sudo の有無) の読みだけ失敗させる。sudo ありのモードのふりをする。"""

    def __init__(self, fail):
        super().__init__(FIX)
        self.use_sudo, self.fail = True, fail

    def read(self, key, sudo=False, **params):
        if (key, sudo) in self.fail:
            err = "sudo: a password is required" if sudo else "Authorization failed."
            return Result(["x"], 1, err=err, note="sudo" if sudo else "")
        return super().read(key, sudo, **params)


class SudoFallback(unittest.TestCase):
    def test_firewalld_reads_retry_with_sudo_one_by_one(self):
        # --state は一般ユーザーで読めるが、ほかは拒否されるサーバ
        v = ports.load(Picky({(k, False) for k in ("fw_zones", "fw_zone", "fw_perm", "fw_service")}))
        self.assertEqual((v.fw, [z.name for z in v.zones], v.unread), ("running", ["public"], []))
        self.assertEqual([li.verdict for li in v.listens], [P1, P1, P2, P2, P1, P2, P3])

    def test_expired_sudo_still_lists_listeners(self):
        v = ports.load(Picky({("ss", True)}))
        self.assertEqual((len(v.listens), v.ss_ok), (7, True))
        self.assertEqual([p.name for p in v.unused], ["8080/tcp", "8000-8010/udp"])

    def test_unreadable_ss_never_reports_unused(self):
        v = ports.load(Picky({("ss", True), ("ss", False)}))
        self.assertEqual((v.listens, v.unused, v.ss_ok, v.fw), ([], [], False, "running"))
        self.assertIn("待ち受けを読めませんでした", ports.summary_lines(v)[1])


class Load(unittest.TestCase):
    def test_p6_states(self):
        for text, code, fw in (("not running\n", "252", "not running"), ("Authorization failed.\n", "1", "unknown")):
            v = ports.load(Runner(fixture_copy(fw_state__txt=text, fw_state__exit=code)))
            self.assertEqual((v.fw, v.listens[2].verdict, v.unused), (fw, P6, []))
            self.assertTrue(ports.summary_lines(v)[0].startswith("警告"))

    def test_p7_rich_rules(self):
        text = (FIX / "fw_zone_public.txt").read_text(encoding="utf-8")
        text += '\trule family="ipv6" source address="2001:db8::/32" accept\n'
        v = ports.load(Runner(fixture_copy(fw_zone_public__txt=text)))
        self.assertTrue(v.zones[0].rich)
        self.assertEqual(v.unread, [])
        self.assertIn("リッチルールは判定に入れていません", ports.summary_lines(v))

    def test_no_process_info(self):
        text = "tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*\n"
        li = ports.load(Runner(fixture_copy(ss__txt=text))).listens[0]
        self.assertEqual((li.who, li.unit, li.verdict), ("不明(権限不足)", "不明(権限不足)", P2))

    def test_unreadable_service_is_not_called_unused(self):
        v = ports.load(Runner(fixture_copy(fw_service_cockpit__txt=None)))
        self.assertNotIn("cockpit", [p.name for p in v.unused])
        self.assertEqual(v.unread, ["サービス cockpit の中身を読めませんでした"])

    def test_zone_unreadable_falls_back_to_p6(self):
        v = ports.load(Runner(fixture_copy(fw_zone_public__txt=None)))
        self.assertEqual((v.fw, v.zones, v.listens[2].verdict), ("unknown", [], P6))
