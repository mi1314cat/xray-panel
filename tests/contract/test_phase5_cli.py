"""CLI 契约：client webui 命令、资产缺失不假成功、凭据不回显。"""
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XCORE = REPO / "bin" / "xcore"

FAKE_PANEL = '''
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
env = {}
p = Path(os.environ["XCORE_CLIENT_ROOT"]) / "config" / "panel.env"
for line in p.read_text().splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        env[k] = v
class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        body = b"login"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
ThreadingHTTPServer((env.get("PANEL_HOST", "127.0.0.1"),
                     int(env.get("PANEL_PORT", "18090"))), H).serve_forever()
'''


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestWebuiCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "x-core"
        self.port = free_port()
        self.env = {**os.environ, "XCORE_HOME": str(self.home),
                    "XCORE_SERVICE_MODE": "none",
                    "XCORE_CLIENT_ROOT": str(self.home / "client")}

    def tearDown(self):
        self.run_cli("client", "webui", "stop")
        self.tmp.cleanup()

    def run_cli(self, *args, stdin=subprocess.DEVNULL):
        return subprocess.run([str(XCORE), *args], capture_output=True,
                              text=True, env=self.env, stdin=stdin,
                              timeout=60)

    def test_asset_missing_not_fake_success(self):
        for args in (("client", "webui", "status"),
                     ("client", "webui", "start")):
            r = self.run_cli("--json", *args)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"]["code"],
                             "WEBUI_ASSET_MISSING")

    def test_unknown_and_missing_exit2(self):
        self.assertEqual(
            self.run_cli("client", "webui", "bogus").returncode, 2)
        self.assertEqual(self.run_cli("client", "webui").returncode, 2)

    def test_non_loopback_requires_yes(self):
        r = self.run_cli("client", "webui", "start", "--host", "0.0.0.0")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_start_status_stop_and_credentials(self):
        asset = self.home / "private" / "web-ui" / "panel.py"
        asset.parent.mkdir(parents=True)
        asset.write_text(FAKE_PANEL, encoding="utf-8")
        r = self.run_cli("--json", "client", "webui", "start",
                         "--port", str(self.port))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)["data"]
        self.assertTrue(data["health"]["ok"])
        self.assertTrue(data["created_credentials"])
        panel_env = self.home / "client" / "config" / "panel.env"
        self.assertEqual(stat.S_IMODE(panel_env.stat().st_mode), 0o600)
        values = dict(line.split("=", 1) for line in
                      panel_env.read_text().splitlines() if "=" in line)
        self.assertTrue(values["PANEL_PASSWORD"])
        self.assertTrue(values["PANEL_TOKEN"])
        # 凭据绝不出现在 CLI 输出
        self.assertNotIn(values["PANEL_PASSWORD"], r.stdout + r.stderr)
        self.assertNotIn(values["PANEL_TOKEN"], r.stdout + r.stderr)

        r = self.run_cli("--json", "client", "webui", "status")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        st = json.loads(r.stdout)["data"]
        self.assertTrue(st["deployed"] and st["active"])
        self.assertTrue(st["loopback_only"])
        self.assertNotIn(values["PANEL_PASSWORD"], r.stdout)

        # 全局 status 同源带 webui 且不含凭据
        r = self.run_cli("--json", "status")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        client = json.loads(r.stdout)["data"]["client"]
        self.assertTrue(client["webui"]["active"])
        self.assertNotIn(values["PANEL_PASSWORD"], r.stdout)

        # 重启保留凭据
        r = self.run_cli("--json", "client", "webui", "restart")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(json.loads(r.stdout)["data"]
                         ["created_credentials"])
        values2 = dict(line.split("=", 1) for line in
                       panel_env.read_text().splitlines() if "=" in line)
        self.assertEqual(values["PANEL_PASSWORD"],
                         values2["PANEL_PASSWORD"])

        r = self.run_cli("--json", "client", "webui", "stop")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self.run_cli("--json", "client", "webui", "status")
        self.assertEqual(r.returncode, 1)  # 未运行不假成功


if __name__ == "__main__":
    unittest.main()
