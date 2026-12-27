"""TPROXY 单元测试：nft 规则、配置生成、mark 绕行、互斥。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore.client import core, tproxy  # noqa: E402
from tests.unit.test_tun import NODE  # noqa: E402

PHYS = {"dev": "enp1s0", "gateway4": "198.51.100.1",
        "gateway6": "fe80::1", "own_addrs": ["198.51.100.72/32",
                                              "2001:db8::2/128"],
        "lan_cidrs": ["198.51.100.0/23"], "has_global_ipv6": True}


def ctx(ipv6="on", ipv6_exit="proxy"):
    return tproxy.build_context(
        ipv6, PHYS, ["203.0.113.10/32"], ["198.51.100.7/32"],
        ipv6_exit, "proxy")


class TestTproxyRules(unittest.TestCase):
    def test_bypass_includes_hard_requirements(self):
        c = ctx()
        for item in ("203.0.113.10/32", "198.51.100.7/32",
                     "198.51.100.72/32", "198.51.100.1/32",
                     "169.254.169.254/32"):
            self.assertIn(item, c["hard_bypass4"])
        self.assertIn("fe80::1/128", c["hard_bypass6"])

    def test_nft_ruleset_isolated_and_ordered(self):
        rules = tproxy.nft_ruleset(ctx())
        self.assertIn("table inet xcore_tproxy", rules)
        self.assertIn("delete table inet xcore_tproxy", rules)
        self.assertNotIn("flush ruleset", rules)
        # bypass mark 与 SSH 端口在捕获之前
        self.assertLess(rules.index("meta mark 0x20232 return"),
                        rules.index("tproxy ip to 127.0.0.1:12345"))
        self.assertIn("tcp sport { 22, 2222, 18090 } return", rules)
        self.assertIn("ip daddr @hard4 return", rules)
        # DNS 捕获在私网 return 之前
        self.assertLess(rules.index("udp dport 53 tproxy"),
                        rules.index("ip daddr @priv4 return"))
        self.assertIn("tproxy ip6 to [::1]:12345", rules)
        self.assertIn("type route hook output priority mangle", rules)
        self.assertIn("type filter hook prerouting priority mangle",
                      rules)

    def test_nft_ipv6_off_returns_v6(self):
        rules = tproxy.nft_ruleset(ctx(ipv6="off"))
        self.assertIn("meta nfproto ipv6 return", rules)
        self.assertNotIn("[::1]:12345", rules)

    def test_config_inbound_and_outbound_marks(self):
        config = core.build_config(NODE, tproxy=ctx())
        ins = [i for i in config["inbounds"]
               if i["protocol"] == "tunnel"]
        self.assertEqual({i["listen"] for i in ins},
                         {"127.0.0.1", "::1"})
        for i in ins:
            self.assertEqual(i["settings"]["allowedNetwork"], "tcp,udp")
            self.assertTrue(i["settings"]["followRedirect"])
            self.assertEqual(
                i["streamSettings"]["sockopt"]["tproxy"], "tproxy")
        for out in config["outbounds"]:
            if out["tag"] == "block":
                continue
            self.assertEqual(
                out["streamSettings"]["sockopt"]["mark"],
                tproxy.BYPASS_MARK, out["tag"])
        rules = config["routing"]["rules"]
        self.assertEqual(rules[0]["inboundTag"], ["dns-in"])
        self.assertEqual(rules[1]["port"], "53")
        self.assertIn("203.0.113.10/32", rules[2]["ip"])
        self.assertEqual(rules[-1]["outboundTag"], "proxy")

    def test_config_ipv6_block_rule(self):
        config = core.build_config(NODE, tproxy=ctx(ipv6_exit="block"))
        block = [r for r in config["routing"]["rules"]
                 if r.get("ip") == ["::/0"]]
        self.assertEqual(len(block), 1)

    def test_no_tproxy_config_unchanged(self):
        config = core.build_config(NODE)
        self.assertNotIn("tunnel",
                         [i["protocol"] for i in config["inbounds"]])
        for out in config["outbounds"]:
            self.assertNotIn("mark", str(out.get("streamSettings")))

    def test_unit_root_and_reconcile_lines(self):
        unit = core.unit_content(tun_enabled=True)
        self.assertIn("User=root", unit)
        self.assertIn("client tun reconcile", unit)
        self.assertIn("client tproxy reconcile", unit)


if __name__ == "__main__":
    unittest.main()
