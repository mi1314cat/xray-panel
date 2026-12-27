"""任务 V：一键全协议选择（all-public/tier/exposure/dry-run/listen 覆盖）。"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore.errors import XCoreError  # noqa: E402
from xcore.server import batch, nodes  # noqa: E402
from test_batch import fake_kernel  # noqa: E402


class SelectionCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.old_env = dict(os.environ)
        os.environ.update({
            "XCORE_HOME": str(root / "home"),
            "XCORE_SERVER_ROOT": str(root / "server"),
            "XCORE_CLIENT_ROOT": str(root / "client"),
            "XCORE_KERNEL_BIN": str(fake_kernel(root)),
            "XCORE_SERVICE_MODE": "none",
        })

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.old_env)
        self.td.cleanup()


REALITY = {"reality_target": "example.com", "server_names": "example.com"}


class TestSelection(SelectionCase):
    def test_dry_run_preview_no_nodes_created(self):
        data, code = batch.batch_add(
            {"presets": "vless-reality-vision,shadowsocks-2022",
             "dry_run": True, **REALITY})
        self.assertEqual(code, 0)
        self.assertTrue(data["dry_run"])
        self.assertEqual(data["total"], 2)
        ports = [p["port"] for p in data["planned"]]
        self.assertEqual(len(set(ports)), 2)
        self.assertEqual(nodes.list_nodes(), [])

    def test_all_public_dry_run(self):
        # 公网推荐集含 TLS 档，dry-run 预校验需要证书参数存在；
        # 用临时自签文件占位（只校验文件存在，不解析内容）
        root = Path(self.td.name)
        cert = root / "c.pem"
        key = root / "k.pem"
        cert.write_text("x")
        key.write_text("x")
        data, code = batch.batch_add(
            {"all_public": True, "dry_run": True, "domain": "example.com",
             "cert_file": str(cert), "key_file": str(key), **REALITY})
        self.assertEqual(code, 0)
        names = [p["preset"] for p in data["planned"]]
        self.assertIn("vless-reality-vision-pq", names)
        self.assertNotIn("socks-noauth", names)
        self.assertTrue(all(p["listen"] == "0.0.0.0"
                            for p in data["planned"]))

    def test_loopback_defaults_create(self):
        data, code = batch.batch_add(
            {"presets": "socks-noauth,http-noauth"})
        self.assertEqual(code, 0)
        self.assertEqual(data["succeeded"], 2)
        self.assertTrue(all(c["listen"] == "127.0.0.1"
                            for c in data["created"]))

    def test_loopback_needs_cert(self):
        with self.assertRaises(XCoreError):
            batch.batch_add({"exposure": "loopback", "yes": True,
                             "dry_run": True})

    def test_listen_override_noauth_public(self):
        with self.assertRaises(XCoreError) as ctx:
            batch.batch_add({"presets": "socks-noauth",
                             "listen": "0.0.0.0"})
        self.assertEqual(ctx.exception.code, "NEED_YES")
        data, code = batch.batch_add({"presets": "socks-noauth",
                                      "listen": "0.0.0.0", "yes": True})
        self.assertEqual(code, 0)
        self.assertEqual(data["created"][0]["listen"], "0.0.0.0")

    def test_missing_selection(self):
        with self.assertRaises(XCoreError) as ctx:
            batch.batch_add({})
        self.assertEqual(ctx.exception.code, "MISSING_PARAM")

    def test_fallback_pair_rejected(self):
        with self.assertRaises(XCoreError):
            batch.batch_add(
                {"presets": "vless-tls-fallback-8443,"
                            "trojan-tls-fallback-8443", "dry_run": True})


if __name__ == "__main__":
    unittest.main()
