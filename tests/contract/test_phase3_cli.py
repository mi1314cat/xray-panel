"""CLI 契约：fallback/landing 命令退出码与假成功负面清单。"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XCORE = REPO / "bin" / "xcore"
CERT = KEY = None


def setUpModule():
    global CERT, KEY
    td = tempfile.mkdtemp(prefix="xcore-test-cert3cli-")
    CERT, KEY = str(Path(td) / "cert.pem"), str(Path(td) / "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", KEY, "-out", CERT, "-days", "1", "-nodes",
                    "-subj", "/CN=a.example.com"],
                   capture_output=True, timeout=60, check=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Phase3CliCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        kernel = root / "xray"
        kernel.write_text("#!/bin/sh\nexit 0\n")
        kernel.chmod(0o755)
        self.env = dict(os.environ)
        self.env.update({
            "XCORE_HOME": str(root / "home"),
            "XCORE_SERVER_ROOT": str(root / "server"),
            "XCORE_CLIENT_ROOT": str(root / "client"),
            "XCORE_KERNEL_BIN": str(kernel),
            "XCORE_SERVICE_MODE": "none",
            "XCORE_PUBLIC_HOST": "203.0.113.10",
        })
        # landing 端口预置为空闲端口，避免与本机 18080 冲突
        self.landing_port = free_port()
        landing_dir = root / "server" / "landing"
        landing_dir.mkdir(parents=True)
        (landing_dir / "state.json").write_text(json.dumps(
            {"port": self.landing_port, "template": "default"}))

    def tearDown(self):
        self.run_cli("--yes", "server", "landing", "stop", "--force")
        self.td.cleanup()

    def run_cli(self, *args):
        return subprocess.run([str(XCORE), *args], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=30,
                              env=self.env)

    def run_json(self, *args):
        r = self.run_cli("--json", *args)
        return r, json.loads(r.stdout)


class TestPhase3Contract(Phase3CliCase):
    def test_unknown_subcommands_exit2(self):
        for args in (("server", "fallback", "bogus"),
                     ("server", "landing", "bogus"),
                     ("server", "fallback"),
                     ("server", "landing")):
            r, data = self.run_json(*args)
            self.assertEqual(r.returncode, 2, args)
            self.assertFalse(data["ok"])

    def test_fallback_status_no_nodes_ok(self):
        r, data = self.run_json("server", "fallback", "status")
        self.assertEqual(r.returncode, 0)
        self.assertFalse(data["data"]["enabled"])

    def test_landing_status_down_exit1(self):
        r, data = self.run_json("server", "landing", "status")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(data["error"]["code"], "LANDING_UNHEALTHY")

    def test_enable_missing_and_nonexistent(self):
        r, _ = self.run_json("server", "fallback", "enable")
        self.assertEqual(r.returncode, 2)
        r, data = self.run_json("server", "fallback", "enable",
                                "--node", "n-nope")
        self.assertEqual(r.returncode, 4)

    def test_set_port_needs_yes_and_port(self):
        r, _ = self.run_json("server", "landing", "set-port",
                             "--port", str(free_port()))
        self.assertEqual(r.returncode, 2)  # 无 TTY 无 --yes
        r, _ = self.run_json("--yes", "server", "landing", "set-port")
        self.assertEqual(r.returncode, 2)
        r, data = self.run_json("--yes", "server", "landing", "set-port",
                                "--port", "80")
        self.assertEqual(r.returncode, 3)

    def test_preset_fallback_node_lifecycle(self):
        port = free_port()
        r, data = self.run_json(
            "server", "node", "add", "--preset", "vless-tls-fallback-8443",
            "--domain", "a.example.com", "--cert-file", CERT,
            "--key-file", KEY, "--port", str(port))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        node = data["data"]["node"]
        self.assertEqual(node["entry"], "tls-fallback")
        self.assertEqual(node["advanced"]["fallbacks"]["dest"],
                         f"127.0.0.1:{self.landing_port}")
        # 三件套状态绿
        r, data = self.run_json("server", "fallback", "status")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue(data["data"]["ok"])
        # landing 有引用拒绝停（非零，不假成功）
        r, data = self.run_json("server", "landing", "stop")
        self.assertEqual(r.returncode, 3)
        self.assertEqual(data["error"]["code"], "LANDING_REFERENCED")
        # disable 后可停
        r, _ = self.run_json("server", "fallback", "disable",
                             "--node", node["id"])
        self.assertEqual(r.returncode, 0)
        r, _ = self.run_json("server", "landing", "stop")
        self.assertEqual(r.returncode, 0)

    def test_fallbacks_encryption_mutex_exit3(self):
        r, data = self.run_json(
            "server", "node", "add", "--protocol", "vless",
            "--transport", "raw", "--security", "tls",
            "--domain", "a.example.com", "--cert-file", CERT,
            "--key-file", KEY, "--fallbacks", "--vless-encryption")
        self.assertEqual(r.returncode, 3)
        self.assertEqual(data["error"]["code"],
                         "FALLBACK_ENCRYPTION_MUTEX")

    def test_status_includes_landing_fallback(self):
        r, data = self.run_json("status")
        self.assertEqual(r.returncode, 0)
        self.assertIn("landing", data["data"]["server"])
        self.assertIn("fallback", data["data"]["server"])


if __name__ == "__main__":
    unittest.main()
