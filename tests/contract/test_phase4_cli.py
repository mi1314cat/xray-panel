"""客户端契约测试：命令树、退出码、last-good、订阅、设置。"""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.contract.test_cli import CliCase, REAL_KERNEL

UUID = "11111111-2222-3333-4444-555555555555"
LINK = (f"vless://{UUID}@203.0.113.10:20000?type=tcp&security=reality"
        "&sni=www.example.com&fp=chrome&pbk=PUBKEYxxxxxxxxxxxxxxxxxxxxxxxx"
        "xxxxxxxxxxxxx&sid=abcd1234&flow=xtls-rprx-vision#reality-node")
SS_LINK = ("ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206QUFBQUFBQUFBQUFB"
           "QUFBQUFBQUFBQT09@203.0.113.10:20001#ss-node")


class TestClientContract(CliCase):
    def add_link(self, link=LINK):
        r, data = self.run_json("client", "node", "add", "--link", link)
        self.assertEqual(r.returncode, 0, r.stderr)
        return data["data"]["node"]

    def test_install_client_and_status(self):
        r, data = self.run_json("install", "--role", "client",
                                "--non-interactive")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(data["data"]["role"], "client")
        r, data = self.run_json("status")
        self.assertTrue(data["data"]["client"]["installed"])
        self.assertIsNone(data["data"]["client"]["current_node_id"])

    def test_node_lifecycle_switch_delete_guard(self):
        node = self.add_link()
        dup_r, dup = self.run_json("client", "node", "add", "--link", LINK)
        self.assertTrue(dup["data"]["duplicate"])
        r, data = self.run_json("client", "node", "list")
        self.assertEqual(len(data["data"]["nodes"]), 1)
        r, data = self.run_json("client", "node", "show", node["id"])
        self.assertNotIn(UUID, json.dumps(data))  # 脱敏
        r, data = self.run_json("client", "node", "switch", node["id"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(data["data"]["current_node_id"], node["id"])
        # 当前节点不可删
        r, data = self.run_json("--yes", "client", "node", "del",
                                node["id"])
        self.assertEqual(r.returncode, 3)
        # 无 --yes 无 TTY 退出 2
        r, _ = self.run_json("client", "node", "del", node["id"])
        self.assertEqual(r.returncode, 2)
        # 切换到 SS 后可删旧节点
        ss = self.add_link(SS_LINK)
        r, _ = self.run_json("client", "node", "switch", ss["id"])
        self.assertEqual(r.returncode, 0, r.stderr)
        r, data = self.run_json("--yes", "client", "node", "del",
                                node["id"])
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_negative_contract(self):
        for args, code in [
                (("client",), 2),
                (("client", "bogus"), 2),
                (("client", "node"), 2),
                (("client", "node", "bogus"), 2),
                (("client", "node", "add"), 2),
                (("client", "node", "add", "--link", "tuic://x@h:443"), 3),
                (("client", "node", "add", "--password", "x"), 2),
                (("client", "node", "show", "n-nope"), 4),
                (("client", "node", "switch", "n-nope"), 4),
                (("client", "subscription", "add"), 2),
                (("client", "subscription", "update", "s-nope"), 4),
                (("client", "inbound", "bogus"), 2),
                (("client", "routing", "set", "--mode", "bogus"), 3),
                (("client", "dns", "set", "--query-strategy", "bogus"), 3),
                (("client", "service", "bogus"), 2),
                (("config", "check", "--role", "bogus"), 2)]:
            r, data = self.run_json(*args)
            self.assertEqual(r.returncode, code, f"{args}: {r.stdout}")
            self.assertFalse(data["ok"])

    def test_settings_inbound_routing_dns(self):
        self.run_json("install", "--role", "client")
        r, data = self.run_json("client", "inbound", "show")
        self.assertEqual(data["data"]["inbound"]["listen"], "127.0.0.1")
        r, data = self.run_json("client", "inbound", "set",
                                "--socks-port", "11080", "--no-http")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIsNone(data["data"]["inbound"]["http_port"])
        # 局域网监听无 --yes 退出 2
        r, _ = self.run_json("client", "inbound", "set", "--lan")
        self.assertEqual(r.returncode, 2)
        r, data = self.run_json("--yes", "client", "inbound", "set",
                                "--lan")
        self.assertEqual(data["data"]["inbound"]["listen"], "0.0.0.0")
        r, data = self.run_json("client", "routing", "set",
                                "--mode", "direct")
        self.assertEqual(data["data"]["routing"]["mode"], "direct")
        r, data = self.run_json("client", "dns", "set",
                                "--servers", "9.9.9.9",
                                "--query-strategy", "UseIPv4")
        self.assertEqual(data["data"]["dns"]["servers"], ["9.9.9.9"])
        r, data = self.run_json("config", "check", "--role", "client")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_subscription_file_sync_and_delete(self):
        root = Path(self.td.name)
        sub_file = root / "sub.txt"
        sub_file.write_text(LINK + "\n" + SS_LINK + "\n")
        r, data = self.run_json("client", "subscription", "add",
                                "--file", str(sub_file), "--name", "mysub")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(data["data"]["total"], 2)
        sub_id = data["data"]["subscription"]["id"]
        # 更新：只剩 SS，reality 节点被移除
        sub_file.write_text(SS_LINK + "\n")
        r, data = self.run_json("client", "subscription", "update", sub_id)
        self.assertEqual(data["data"]["total"], 1)
        self.assertEqual(len(data["data"]["removed"]), 1)
        r, data = self.run_json("client", "node", "list")
        self.assertEqual(len(data["data"]["nodes"]), 1)
        r, data = self.run_json("--yes", "client", "subscription", "del",
                                sub_id)
        self.assertEqual(r.returncode, 0, r.stderr)
        r, data = self.run_json("client", "node", "list")
        self.assertEqual(len(data["data"]["nodes"]), 0)

    def test_subscription_converter_rejected(self):
        root = Path(self.td.name)
        url_file = root / "url.txt"
        url_file.write_text("https://subconverter.example.com/sub?x=1\n")
        r, data = self.run_json("client", "subscription", "add",
                                "--url-file", str(url_file))
        self.assertEqual(r.returncode, 3)

    def test_backup_restore_client(self):
        node = self.add_link()
        self.run_json("client", "node", "switch", node["id"])
        r, data = self.run_json("config", "backup", "--role", "client")
        backup_id = data["data"]["backup_id"]
        ss = self.add_link(SS_LINK)
        self.run_json("client", "node", "switch", ss["id"])
        r, data = self.run_json("--yes", "config", "restore",
                                "--role", "client", "--from", backup_id)
        self.assertEqual(r.returncode, 0, r.stderr)
        r, data = self.run_json("client", "node", "list")
        self.assertEqual(data["data"]["current_node_id"], node["id"])
        self.assertEqual(len(data["data"]["nodes"]), 1)


class TestClientRealKernel(unittest.TestCase):
    """真实内核：本地 SS 服务端 + 客户端节点真连探针 + last-good 恢复。"""

    def setUp(self):
        if not Path(REAL_KERNEL).exists():
            self.skipTest("无真实内核")
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.env = dict(os.environ)
        self.env.update({
            "XCORE_HOME": str(root / "home"),
            "XCORE_SERVER_ROOT": str(root / "server"),
            "XCORE_CLIENT_ROOT": str(root / "client"),
            "XCORE_KERNEL_BIN": REAL_KERNEL,
            "XCORE_SERVICE_MODE": "none",
            "XCORE_PUBLIC_HOST": "127.0.0.1",
        })
        for k in list(self.env):
            if "proxy" in k.lower():
                del self.env[k]
        self.root = root
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            p.terminate()
        self.td.cleanup()

    def run_json(self, *args):
        xcore = Path(__file__).resolve().parents[2] / "bin" / "xcore"
        r = subprocess.run([str(xcore), "--json", *args],
                           stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=60, env=self.env)
        return r, json.loads(r.stdout)

    def test_real_connection_and_last_good(self):
        import http.server
        import threading
        # 本地目标站
        handler = type("H", (http.server.BaseHTTPRequestHandler,), {
            "do_GET": lambda s: (s.send_response(200), s.end_headers(),
                                 s.wfile.write(b"hello-xcore")),
            "log_message": lambda s, *a: None})
        target = http.server.HTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=target.serve_forever, daemon=True).start()
        target_port = target.server_address[1]
        # 服务端建 SS 节点（真实内核校验产物）
        r, data = self.run_json(
            "server", "node", "add", "--preset", "shadowsocks-2022",
            "--name", "local-ss", "--port", "31001")
        self.assertEqual(r.returncode, 0, r.stderr)
        node_id = data["data"]["node"]["id"] if "node" in data["data"] \
            else data["data"]["id"]
        # Freedom 默认安全策略阻断私网目标：加窄范围
        # allow 出站 + 路由规则，只放行回环目标站
        outbound_file = self.root / "local-direct.json"
        outbound_file.write_text(json.dumps({
            "tag": "local-direct", "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow",
                                       "network": "tcp",
                                       "ip": ["127.0.0.0/8"]}]}}))
        r, data = self.run_json("server", "outbound", "add",
                                "--file", str(outbound_file))
        self.assertEqual(r.returncode, 0, r.stderr)
        rules_file = self.root / "rules.json"
        rules_file.write_text(json.dumps([{
            "type": "field", "ip": ["127.0.0.0/8"],
            "outboundTag": "local-direct"}]))
        r, data = self.run_json("server", "routing", "set",
                                "--rules-file", str(rules_file))
        self.assertEqual(r.returncode, 0, r.stderr)
        # 起服务端内核（conf.d）
        server_conf = Path(self.env["XCORE_SERVER_ROOT"]) / "conf.d"
        proc = subprocess.Popen(
            [REAL_KERNEL, "run", "-confdir", str(server_conf)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=self.env)
        self.procs.append(proc)
        # 客户端导入服务端 link 产物（回环地址）
        link_file = (Path(self.env["XCORE_SERVER_ROOT"]) / "out"
                     / f"{node_id}.link")
        r, data = self.run_json("client", "node", "add",
                                "--link-file", str(link_file))
        self.assertEqual(r.returncode, 0, r.stderr)
        client_id = data["data"]["nodes"][0]["id"]
        # 真连测速：经 SS 节点到达本地目标站
        r, data = self.run_json(
            "client", "node", "test", client_id,
            "--test-url", f"http://127.0.0.1:{target_port}/")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue(data["data"]["results"][0]["ok"])
        # 切换成功
        r, data = self.run_json("client", "node", "switch", client_id)
        self.assertEqual(r.returncode, 0, r.stderr)
        # 坏节点（端口无服务）switch --verify 在 none 模式跳过探针，
        # 改用配置校验失败验证 last-good：手工篡改节点出站为非法协议
        bad_link = SS_LINK.replace("203.0.113.10", "127.0.0.1") \
            .replace("20001", "31999")
        r, data = self.run_json("client", "node", "add", "--link", bad_link)
        bad_id = data["data"]["node"]["id"]
        node_file = (Path(self.env["XCORE_CLIENT_ROOT"]) / "nodes"
                     / f"{bad_id}.json")
        node = json.loads(node_file.read_text())
        node["outbound"]["protocol"] = "bogus-protocol"
        node_file.write_text(json.dumps(node))
        r, data = self.run_json("client", "node", "switch", bad_id)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(data["error"]["detail"].get("rolled_back"))
        r, data = self.run_json("client", "node", "list")
        self.assertEqual(data["data"]["current_node_id"], client_id)
        target.shutdown()


if __name__ == "__main__":
    unittest.main()
