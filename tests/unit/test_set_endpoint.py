#!/usr/bin/env python3
"""server node set-endpoint（Argo attach 契约）+ capabilities 测试。"""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XCORE = REPO / "bin" / "xcore"


def fake_kernel(directory):
    p = Path(directory) / "xray"
    p.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = version ]; then echo 'Xray 26.12.22 (Xray) test'; exit 0; fi\n"
        "if [ \"$1\" = x25519 ]; then\n"
        "  echo 'PrivateKey: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n"
        "  echo 'Password (PublicKey): bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'\n"
        "  exit 0; fi\n"
        "if [ \"$1\" = vlessenc ]; then\n"
        "  echo 'ML-KEM-768'\n"
        "  echo '\"decryption\": \"mlkem768x25519plus.native.600s.fake-dec\"'\n"
        "  echo '\"encryption\": \"mlkem768x25519plus.native.0rtt.fake-enc\"'\n"
        "  exit 0; fi\n"
        "exit 0\n")
    p.chmod(0o755)
    return p


class TestSetEndpoint(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.env = dict(os.environ)
        self.env.update({
            "XCORE_HOME": str(root / "home"),
            "XCORE_SERVER_ROOT": str(root / "server"),
            "XCORE_CLIENT_ROOT": str(root / "client"),
            "XCORE_KERNEL_BIN": str(fake_kernel(root)),
            "XCORE_SERVICE_MODE": "none",
            "XCORE_PUBLIC_HOST": "198.51.100.10",
        })

    def tearDown(self):
        self.td.cleanup()

    def run_json(self, *args):
        r = subprocess.run([str(XCORE), "--json", *args],
                           stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=60, env=self.env)
        return r, json.loads(r.stdout)

    def test_capabilities_declares_set_endpoint(self):
        r, data = self.run_json("capabilities")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        cmds = data["data"]["commands"]
        self.assertTrue(cmds["server.node.set-endpoint"]["supported"])

    def test_set_endpoint_xhttp_tls_node(self):
        cert = Path(self.td.name) / "cert.pem"
        key = Path(self.td.name) / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-keyout", str(key), "-out", str(cert), "-days", "1",
                        "-nodes", "-subj", "/CN=origin.example.com"],
                       capture_output=True, timeout=60, check=True)
        r, data = self.run_json(
            "server", "node", "add", "--preset", "vless-xhttp-tls",
            "--name", "ws1", "--domain", "origin.example.com",
            "--cert-file", str(cert), "--key-file", str(key),
            "--port", "22011")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        node_id = data["data"]["node"]["id"]
        r, data = self.run_json(
            "server", "node", "set-endpoint", "--name", node_id,
            "--server", "tunnel.example.com", "--sni", "tunnel.example.com",
            "--port", "443")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(data["data"]["endpoint"]["server"],
                         "tunnel.example.com")
        node = data["data"]["node"]
        self.assertEqual(node["port"], 22011)  # 服务端监听不变
        self.assertEqual(node["meta"]["public_host"], "tunnel.example.com")
        self.assertEqual(node["meta"]["external_port"], 443)
        self.assertTrue(node["meta"]["cdn"])
        # argo attach 按节点名调用：改动必须落盘，不能返回新值却存旧值
        r, data = self.run_json(
            "server", "node", "set-endpoint", "--name", "ws1",
            "--server", "tunnel2.example.com", "--sni", "tunnel2.example.com",
            "--port", "443")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r, data = self.run_json("server", "node", "show", "ws1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        shown = data["data"].get("node", data["data"])
        self.assertEqual(shown["meta"]["public_host"], "tunnel2.example.com")
        self.assertEqual(shown["meta"]["external_port"], 443)
        self.assertTrue(shown["meta"]["cdn"])

    def test_set_endpoint_refuses_shadowsocks_and_missing(self):
        r, data = self.run_json("server", "node", "add", "--preset",
                                "shadowsocks-2022", "--name", "ss1",
                                "--port", "22012")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        node_id = data["data"]["node"]["id"]
        r, data = self.run_json(
            "server", "node", "set-endpoint", "--name", node_id,
            "--server", "tunnel.example.com")
        self.assertEqual(r.returncode, 3)
        self.assertEqual(data["error"]["code"], "UNSUPPORTED")
        r, _ = self.run_json("server", "node", "set-endpoint",
                             "--name", "nope", "--server",
                             "tunnel.example.com")
        self.assertEqual(r.returncode, 4)
        r, _ = self.run_json("server", "node", "set-endpoint",
                             "--name", node_id, "--server", "198.51.100.10")
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
