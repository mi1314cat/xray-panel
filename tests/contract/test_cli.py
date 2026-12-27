import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XCORE = REPO / "bin" / "xcore"
REAL_KERNEL = os.environ.get("XCORE_TEST_KERNEL", "/tmp/xray-kernel/xray")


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


class CliCase(unittest.TestCase):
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
            "XCORE_PUBLIC_HOST": "203.0.113.10",
        })

    def tearDown(self):
        self.td.cleanup()

    def run_cli(self, *args, env=None):
        return subprocess.run([str(XCORE), *args], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=30,
                              env=env or self.env)

    def run_json(self, *args, env=None):
        r = self.run_cli("--json", *args, env=env)
        return r, json.loads(r.stdout)


class TestContract(CliCase):
    def test_no_tty_no_args_exit2_no_block(self):
        r = self.run_cli()
        self.assertEqual(r.returncode, 2)

    def test_unknown_command_exit2(self):
        r, data = self.run_json("frobnicate")
        self.assertEqual(r.returncode, 2)
        self.assertFalse(data["ok"])

    def test_version_and_status_json(self):
        r, data = self.run_json("version")
        self.assertEqual(r.returncode, 0)
        self.assertIn("xcore_version", data["data"])
        r, data = self.run_json("status")
        self.assertEqual(r.returncode, 0)
        self.assertIn("server", data["data"])

    def test_preset_list(self):
        r, data = self.run_json("server", "preset", "list")
        self.assertEqual(r.returncode, 0)
        names = [p["name"] for p in data["data"]["presets"]]
        self.assertIn("vless-reality-vision", names)

    def test_node_add_missing_params_exit2(self):
        r, _ = self.run_json("server", "node", "add")
        self.assertEqual(r.returncode, 2)

    def test_node_add_mutex_exit3(self):
        r, data = self.run_json(
            "server", "node", "add", "--preset", "vless-reality-vision",
            "--reality-target", "example.com", "--server-names", "example.com",
            "--fallbacks", "--vless-encryption")
        self.assertEqual(r.returncode, 3)
        self.assertEqual(data["error"]["code"], "FALLBACK_ENCRYPTION_MUTEX")

    def test_secret_in_argv_rejected(self):
        r, _ = self.run_json("server", "node", "add", "--preset",
                             "shadowsocks-2022", "--password", "x")
        self.assertEqual(r.returncode, 2)

    def test_reality_node_lifecycle(self):
        r, data = self.run_json(
            "server", "node", "add", "--preset", "vless-reality-vision",
            "--name", "reality-test", "--reality-target", "example.com",
            "--server-names", "example.com")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        node = data["data"]["node"]
        self.assertGreaterEqual(node["port"], 20000)
        self.assertNotIn("aaaa", json.dumps(node["credentials"]))
        nid = node["id"]

        r, data = self.run_json("server", "node", "list")
        self.assertEqual(len(data["data"]["nodes"]), 1)

        r, data = self.run_json("server", "node", "rename", nid,
                                "--name", "renamed")
        self.assertEqual(r.returncode, 0)

        r, data = self.run_json("server", "node", "mod", nid,
                                "--port", "21001")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(data["data"]["node"]["port"], 21001)

        r, _ = self.run_json("config", "check", "--role", "server")
        self.assertEqual(r.returncode, 0)

        r, data = self.run_json("config", "backup", "--role", "server")
        backup_id = data["data"]["backup_id"]

        r, _ = self.run_json("server", "node", "del", nid)  # 无 --yes 无 TTY
        self.assertEqual(r.returncode, 2)
        r = self.run_cli("--json", "--yes", "server", "node", "del", nid)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        r, _ = self.run_json("server", "node", "show", nid)
        self.assertEqual(r.returncode, 4)

        r = self.run_cli("--json", "--yes", "config", "restore",
                         "--role", "server", "--from", backup_id)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r, data = self.run_json("server", "node", "list")
        self.assertEqual(len(data["data"]["nodes"]), 1)

    def test_ss_node_and_port_conflict(self):
        r, data = self.run_json("server", "node", "add", "--preset",
                                "shadowsocks-2022", "--port", "22001")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r, data = self.run_json("server", "node", "add", "--preset",
                                "shadowsocks-2022", "--port", "22001")
        self.assertEqual(r.returncode, 3)
        self.assertEqual(data["error"]["code"], "PORT_IN_USE")
        r, _ = self.run_json("server", "node", "add", "--preset",
                             "shadowsocks-2022", "--port", "443")
        self.assertEqual(r.returncode, 3)

    def test_tls_node_requires_cert(self):
        r, _ = self.run_json("server", "node", "add", "--preset",
                             "trojan-tls", "--domain", "a.example.com")
        self.assertEqual(r.returncode, 2)


@unittest.skipUnless(Path(REAL_KERNEL).exists(), "无真实内核，跳过")
class TestRealKernel(CliCase):
    def setUp(self):
        super().setUp()
        self.env["XCORE_KERNEL_BIN"] = REAL_KERNEL

    def test_reality_and_ss_with_real_kernel(self):
        r, data = self.run_json(
            "server", "node", "add", "--preset", "vless-reality-vision",
            "--reality-target", "www.microsoft.com",
            "--server-names", "www.microsoft.com")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r, data = self.run_json("server", "node", "add", "--preset",
                                "shadowsocks-2022")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # TLS 节点用临时自签证书文件占位（内核只校验可加载）
        cert = Path(self.td.name) / "cert.pem"
        key = Path(self.td.name) / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-keyout", str(key), "-out", str(cert), "-days", "1",
                        "-nodes", "-subj", "/CN=a.example.com"],
                       capture_output=True, timeout=60, check=True)
        r, data = self.run_json(
            "server", "node", "add", "--preset", "vless-xhttp-tls",
            "--domain", "a.example.com", "--cert-file", str(cert),
            "--key-file", str(key))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r, data = self.run_json(
            "server", "node", "add", "--preset", "trojan-tls",
            "--domain", "a.example.com", "--cert-file", str(cert),
            "--key-file", str(key))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r, _ = self.run_json("config", "check", "--role", "server")
        self.assertEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
