"""TUN 单元测试：配置生成规则序、绕行、IPv6、单元用户。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore.client import core, tun  # noqa: E402

NODE = {"id": "n-test", "name": "rn",
        "outbound": {"protocol": "vless",
                     "settings": {"address": "203.0.113.10", "port": 20000,
                                  "id": "11111111-2222-3333-4444-"
                                        "555555555555",
                                  "encryption": "none"},
                     "streamSettings": {"method": "raw",
                                        "security": "reality",
                                        "realitySettings": {
                                            "serverName": "example.com",
                                            "publicKey": "x" * 43,
                                            "shortId": "abcd"}}}}


def ctx(ipv6="on", ipv6_exit="block", dns_mode="capture"):
    phys = {"dev": "enp1s0", "gateway4": "198.51.100.1",
            "gateway6": "fe80::1", "own_addrs": ["198.51.100.72/32"],
            "lan_cidrs": ["198.51.100.0/23"], "has_global_ipv6": True}
    return tun.build_context(ipv6, phys, ["203.0.113.10/32"],
                             ["198.51.100.7/32"], dns_mode, ipv6_exit,
                             "proxy")


class TestTunConfig(unittest.TestCase):
    def test_bypass_includes_hard_requirements(self):
        c = ctx()
        for item in ("203.0.113.10/32", "198.51.100.7/32",
                     "198.51.100.72/32", "198.51.100.0/23",
                     "198.51.100.1/32", "169.254.169.254/32"):
            self.assertIn(item, c["bypass_ips"])

    def test_config_rules_order_and_tun_inbound(self):
        config = core.build_config(NODE, tun=ctx())
        tun_in = [i for i in config["inbounds"]
                  if i["protocol"] == "tun"][0]
        self.assertEqual(tun_in["settings"]["autoSystemRoutingTable"],
                         ["0.0.0.0/0", "::/0"])
        self.assertEqual(tun_in["settings"]["autoOutboundsInterface"],
                         "auto")
        self.assertNotIn("autoSystemDnsToGateway", tun_in["settings"])
        rules = config["routing"]["rules"]
        self.assertEqual(rules[0]["inboundTag"], ["dns-in"])
        self.assertEqual(rules[1]["port"], "53")
        self.assertEqual(rules[1]["outboundTag"], "dns-out")
        self.assertEqual(rules[2]["sourcePort"], "22,2222")
        self.assertEqual(rules[2]["outboundTag"], "direct")
        self.assertIn("203.0.113.10/32", rules[3]["ip"])
        # IPv6 无出口时阻断防泄漏，在私网直连之后、终局之前
        block = [r for r in rules if r.get("ip") == ["::/0"]]
        self.assertEqual(len(block), 1)
        self.assertEqual(block[0]["outboundTag"], "block")
        self.assertEqual(rules[-1]["outboundTag"], "proxy")

    def test_ipv6_off_single_stack(self):
        c = ctx(ipv6="off")
        self.assertEqual(c["routing_table"], ["0.0.0.0/0"])
        self.assertEqual(len(c["gateway"]), 1)
        config = core.build_config(NODE, tun=c)
        self.assertNotIn(["::/0"],
                         [r.get("ip") for r in
                          config["routing"]["rules"]])

    def test_dns_gateway_mode_flag(self):
        config = core.build_config(NODE, tun=ctx(dns_mode="gateway"))
        tun_in = [i for i in config["inbounds"]
                  if i["protocol"] == "tun"][0]
        self.assertTrue(tun_in["settings"]["autoSystemDnsToGateway"])

    def test_no_tun_config_unchanged_shape(self):
        config = core.build_config(NODE)
        self.assertNotIn("tun",
                         [i["protocol"] for i in config["inbounds"]])
        self.assertEqual(config["routing"]["rules"][0]["port"], "53")

    def test_unit_user_switching(self):
        self.assertIn("User=root", core.unit_content(tun_enabled=True))
        normal = core.unit_content(tun_enabled=False)
        self.assertIn("ExecStartPre=+", normal)
        self.assertIn("client tun reconcile", normal)


if __name__ == "__main__":
    unittest.main()
