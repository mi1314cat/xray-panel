"""batch 模块契约测试：直接调 batch_add（CLI 接线由协调者做）。

语义：预校验失败整批不落盘并抛错（2/3）；逐个 add 中途失败保留已成功、
返回 (data, 5)；全成返回 (data, 0)。用 fake kernel（version/x25519/run）。
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import state  # noqa: E402
from xcore.errors import UsageError, ValidationError, XCoreError  # noqa: E402
from xcore.server import batch, nodes  # noqa: E402


def fake_kernel(directory):
    p = Path(directory) / "xray"
    p.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = version ]; then echo 'Xray 26.12.22 (Xray) test';"
        " exit 0; fi\n"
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


class BatchCase(unittest.TestCase):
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


class TestBatch(BatchCase):
    def test_all_success_exit0_unique_ports_and_names(self):
        data, code = batch.batch_add({
            "presets": "vless-reality-vision,shadowsocks-2022,socks-noauth",
            "reality_target": "example.com",
            "server_names": "example.com",
            "name_prefix": "batch1",
        })
        self.assertEqual(code, 0)
        self.assertEqual(data["succeeded"], 3)
        self.assertEqual(data["failed"], [])
        ports = [c["port"] for c in data["created"]]
        self.assertEqual(len(set(ports)), 3)
        names = [c["name"] for c in data["created"]]
        self.assertEqual(names, ["batch1-vless-reality-vision",
                                 "batch1-shadowsocks-2022",
                                 "batch1-socks-noauth"])
        self.assertEqual(len(state.list_nodes()), 3)

    def test_prevalidation_failure_creates_nothing(self):
        # trojan-tls 缺 domain/cert：预校验失败，整批不落盘
        with self.assertRaises(XCoreError) as cm:
            batch.batch_add({"presets": ["shadowsocks-2022", "trojan-tls"]})
        self.assertEqual(cm.exception.exit_code, 2)
        self.assertEqual(state.list_nodes(), [])
        failures = cm.exception.detail["failures"]
        self.assertEqual([f["preset"] for f in failures], ["trojan-tls"])

    def test_unknown_preset_prevalidation(self):
        with self.assertRaises(UsageError):
            batch.batch_add({"presets": "no-such-preset"})
        self.assertEqual(state.list_nodes(), [])

    def test_missing_presets_usage(self):
        with self.assertRaises(UsageError) as cm:
            batch.batch_add({})
        self.assertEqual(cm.exception.code, "MISSING_PARAM")

    def test_partial_success_exit5_keeps_created(self):
        real_add = nodes.add_node
        calls = {"n": 0}

        def flaky(args):
            calls["n"] += 1
            if calls["n"] == 2:
                raise ValidationError("模拟中途失败", code="PORT_IN_USE")
            return real_add(args)

        with mock.patch.object(nodes, "add_node", flaky):
            data, code = batch.batch_add({
                "presets": ["shadowsocks-2022", "socks-noauth",
                            "http-noauth"]})
        self.assertEqual(code, 5)
        self.assertEqual(data["succeeded"], 2)
        self.assertEqual(len(data["failed"]), 1)
        self.assertEqual(data["failed"][0]["preset"], "socks-noauth")
        self.assertEqual(data["failed"][0]["code"], "PORT_IN_USE")
        # 已成功节点保留且可查
        self.assertEqual(len(state.list_nodes()), 2)

    def test_duplicate_preset_names_suffixed(self):
        data, code = batch.batch_add(
            {"presets": "shadowsocks-2022,shadowsocks-2022"})
        self.assertEqual(code, 0)
        names = [c["name"] for c in data["created"]]
        self.assertEqual(len(set(names)), 2)
        ports = [c["port"] for c in data["created"]]
        self.assertEqual(len(set(ports)), 2)


if __name__ == "__main__":
    unittest.main()
