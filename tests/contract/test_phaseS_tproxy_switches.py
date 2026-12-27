"""契约：TPROXY 生命周期/互斥 + 统一开关表逐项可调用。

隔离模式只生成/校验配置不接管网络；开关表与 docs/integration.md
§统一开关表一一对应，status/show 类只读命令须返回结构化 JSON
（服务未运行类允许退出 1 + 机读 code，不允许 2 用法错误/假成功）。
"""
import json
from pathlib import Path

from tests.contract.test_cli import CliCase
from tests.contract.test_phase4_cli import LINK


class TestTproxyContract(CliCase):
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
                (("client", "tproxy"), 2),
                (("client", "tproxy", "bogus"), 2),
                (("client", "tproxy", "enable"), 2),  # 无 --yes
                (("client", "tproxy", "start"), 2),   # 别名同契约
                (("--yes", "client", "tproxy", "enable",
                  "--ipv6", "bogus"), 2),
                (("--yes", "client", "tproxy", "enable",
                  "--port", "80"), 3),
                (("--yes", "client", "tproxy", "enable",
                  "--confirm-minutes", "0"), 2),
                (("client", "tproxy", "confirm"), 3),
                (("client", "tproxy", "status", "extra"), 2)]:
            r, data = self.run_json(*args)
            self.assertEqual(r.returncode, code, f"{args}: {r.stdout}")
            self.assertFalse(data["ok"])

    def test_enable_confirm_disable_lifecycle(self):
        r, data = self.run_json("client", "tproxy", "status")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(data["data"]["enabled"])
        self.assertFalse(data["data"]["tun_enabled"])

        r, data = self.run_json("--yes", "client", "tproxy", "enable",
                                "--ipv6", "on")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = data["data"]
        self.assertTrue(d["enabled"] and d["pending_confirm"])
        self.assertEqual(d["port"], 12345)
        self.assertIn("203.0.113.10/32", d["bypass_ips"])
        config = self.config()
        ins = [i for i in config["inbounds"]
               if i["protocol"] == "tunnel"]
        self.assertEqual(len(ins), 2)  # 127.0.0.1 + ::1

        # 重复启用与 TUN 互斥均硬报错退出 3
        r, data = self.run_json("--yes", "client", "tproxy", "enable")
        self.assertEqual(r.returncode, 3)
        r, data = self.run_json("--yes", "client", "tun", "enable")
        self.assertEqual(r.returncode, 3)
        self.assertEqual(data["error"]["code"],
                         "TRANSPARENT_PROXY_CONFLICT")

        r, data = self.run_json("client", "tproxy", "confirm")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(data["data"]["pending_confirm"])

        # 节点切换在 TPROXY 开启下走同一管线
        r, data = self.run_json("client", "node", "switch",
                                self.node["id"])
        self.assertEqual(r.returncode, 0, r.stderr)

        r, data = self.run_json("client", "tproxy", "disable")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(data["data"]["enabled"])
        self.assertNotIn("tunnel", [i["protocol"] for i in
                                    self.config()["inbounds"]])

        # 关后 TUN 可启用（互斥解除），再关
        r, _ = self.run_json("--yes", "client", "tun", "enable")
        self.assertEqual(r.returncode, 0)
        r, data = self.run_json("--yes", "client", "tproxy", "enable")
        self.assertEqual(r.returncode, 3)
        self.assertEqual(data["error"]["code"],
                         "TRANSPARENT_PROXY_CONFLICT")
        r, _ = self.run_json("client", "tun", "disable")
        self.assertEqual(r.returncode, 0)

    def test_reconcile_noop_when_disabled(self):
        r, data = self.run_json("client", "tproxy", "reconcile")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(data["data"]["enabled"])


# 统一开关表只读入口：(参数, 允许退出码集合)
SWITCH_STATUS_COMMANDS = [
    (("status",), {0}),
    (("kernel", "status"), {0}),
    (("server", "service", "status"), {0, 1}),
    (("server", "fallback", "status"), {0, 1}),
    (("server", "landing", "status"), {0, 1}),
    (("server", "share", "service", "status"), {0, 1}),
    (("server", "nginx", "list"), {0}),
    (("server", "nginx", "check"), {0, 1, 3}),
    (("server", "outbound", "list"), {0}),
    (("server", "routing", "show"), {0}),
    (("server", "dns", "show"), {0}),
    (("server", "cert", "list"), {0}),
    (("client", "service", "status"), {0, 1}),
    (("client", "inbound", "show"), {0}),
    (("client", "routing", "show"), {0}),
    (("client", "dns", "show"), {0}),
    (("client", "webui", "status"), {0, 1}),
    (("client", "tun", "status"), {0}),
    (("client", "tproxy", "status"), {0}),
]


class TestSwitchTableContract(CliCase):
    def test_every_switch_status_callable_json(self):
        for args, allowed in SWITCH_STATUS_COMMANDS:
            r, data = self.run_json(*args)
            self.assertIn(r.returncode, allowed,
                          f"{args}: rc={r.returncode} {r.stdout}")
            self.assertIn("ok", data)
            if r.returncode == 0:
                self.assertTrue(data["ok"], args)
                self.assertIsInstance(data["data"], dict)
            else:
                self.assertFalse(data["ok"], args)
                self.assertIn("code", data["error"])

    def test_switch_aliases_recognized(self):
        # 别名须被识别（缺 --yes/参数时退出 2 用法类，而非未知命令
        # 语义差异由 code 区分：UNKNOWN_COMMAND 不应出现）
        for args in [("client", "tun", "start"),
                     ("client", "tproxy", "start"),
                     ("client", "webui", "enable", "--port", "80"),
                     ("server", "landing", "enable",
                      "--template", "no-such-template"),
                     ("server", "fallback", "start"),
                     ("server", "share", "service", "enable")]:
            r, data = self.run_json(*args)
            self.assertNotEqual(
                (data.get("error") or {}).get("code"),
                "UNKNOWN_COMMAND", f"{args}: {r.stdout}")
