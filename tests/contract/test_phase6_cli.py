"""TUN 契约测试（隔离模式：只生成/校验配置，不接管网络）。"""
import json
from pathlib import Path

from tests.contract.test_cli import CliCase
from tests.contract.test_phase4_cli import LINK, SS_LINK


class TestTunContract(CliCase):
    def setUp(self):
        super().setUp()
        r, data = self.run_json("client", "node", "add", "--link", LINK)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.node = data["data"]["node"]
        r, _ = self.run_json("client", "node", "switch", self.node["id"])
        self.assertEqual(r.returncode, 0, r.stderr)

    def config(self):
        path = Path(self.env["XCORE_CLIENT_ROOT"]) / "config.json"
        return json.loads(path.read_text())

    def test_negative_contract(self):
        for args, code in [
                (("client", "tun"), 2),
                (("client", "tun", "bogus"), 2),
                (("client", "tun", "enable"), 2),  # 无 --yes 无 TTY
                (("--yes", "client", "tun", "enable",
                  "--ipv6", "bogus"), 2),
                (("--yes", "client", "tun", "enable",
                  "--confirm-minutes", "0"), 2),
                (("client", "tun", "confirm"), 3),  # 未启用
                (("client", "tun", "status", "extra"), 2)]:
            r, data = self.run_json(*args)
            self.assertEqual(r.returncode, code, f"{args}: {r.stdout}")
            self.assertFalse(data["ok"])

    def test_enable_confirm_disable_lifecycle(self):
        r, data = self.run_json("client", "tun", "status")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(data["data"]["enabled"])

        r, data = self.run_json("--yes", "client", "tun", "enable",
                                "--ipv6", "on")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = data["data"]
        self.assertTrue(d["enabled"] and d["pending_confirm"])
        self.assertEqual(d["ipv6"], "on")
        self.assertIn("203.0.113.10/32", d["bypass_ips"])
        self.assertIn("169.254.169.254/32", d["bypass_ips"])
        config = self.config()
        tun_in = [i for i in config["inbounds"]
                  if i["protocol"] == "tun"]
        self.assertEqual(len(tun_in), 1)
        self.assertEqual(
            tun_in[0]["settings"]["autoSystemRoutingTable"],
            ["0.0.0.0/0", "::/0"])
        rules = config["routing"]["rules"]
        self.assertEqual(rules[2]["sourcePort"], "22,2222")

        # 重复启用硬报错
        r, _ = self.run_json("--yes", "client", "tun", "enable")
        self.assertEqual(r.returncode, 3)

        # TUN 开启状态下 switch 保持 TUN 且绕行更新
        r, data = self.run_json("client", "node", "add",
                                "--link", SS_LINK)
        ss = data["data"]["node"]
        r, _ = self.run_json("client", "node", "switch", ss["id"])
        self.assertEqual(r.returncode, 0, r.stderr)
        config = self.config()
        self.assertIn("tun", [i["protocol"]
                              for i in config["inbounds"]])

        r, data = self.run_json("client", "tun", "confirm")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(data["data"]["pending_confirm"])
        r, data = self.run_json("client", "tun", "status")
        self.assertTrue(data["data"]["enabled"])
        self.assertFalse(data["data"]["pending_confirm"])

        # 全局 status 同源带 tun
        r, data = self.run_json("status")
        self.assertTrue(data["data"]["client"]["tun"]["enabled"])

        r, data = self.run_json("client", "tun", "disable")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(data["data"]["enabled"])
        config = self.config()
        self.assertNotIn("tun", [i["protocol"]
                                 for i in config["inbounds"]])
        r, data = self.run_json("client", "tun", "status")
        self.assertFalse(data["data"]["enabled"])

    def test_ipv6_off_leak_warning_and_persist_flag(self):
        r, data = self.run_json("--yes", "client", "tun", "enable",
                                "--ipv6", "off", "--persist")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(data["data"]["persist"])
        self.assertTrue(any("泄漏" in w
                            for w in data["data"]["warnings"]))
        config = self.config()
        tun_in = [i for i in config["inbounds"]
                  if i["protocol"] == "tun"][0]
        self.assertEqual(
            tun_in["settings"]["autoSystemRoutingTable"], ["0.0.0.0/0"])
        r, data = self.run_json("client", "tun", "status")
        self.assertTrue(data["data"]["ipv6_leak_risk"])
        r, _ = self.run_json("client", "tun", "disable")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_reconcile_noop_when_disabled(self):
        r, data = self.run_json("client", "tun", "reconcile")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(data["data"]["action"], "none")
