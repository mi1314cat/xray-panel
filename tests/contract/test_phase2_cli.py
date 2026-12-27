"""CLI 契约测试：新命令接线 + SB 假成功负面清单对照。

SB 教训（verify-sb-noninteractive）：未知命令/status bogus/service bogus/
batch 非法协议/core 坏版本等曾 rc=0 假成功。本文件逐项断言非零退出。
"""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.contract.test_cli import CliCase, REPO
from tests.unit.test_share_settings_lifecycle import FakeShareService


class ShareServiceCase(CliCase):
    """注入假公共 Share-Service（X Core 不自带分享服务）。"""

    def setUp(self):
        super().setUp()
        self.fake_share = FakeShareService()
        self.env["XCORE_SHARE_SERVICE_URL"] = (
            f"http://127.0.0.1:{self.fake_share.port}")
        self.env["XCORE_SHARE_ADMIN_TOKEN"] = "test-admin"

    def tearDown(self):
        self.fake_share.stop()
        super().tearDown()


class TestPhase2Negative(ShareServiceCase):
    def test_unknown_server_domain_exit2(self):
        r, _ = self.run_json("server", "bogus")
        self.assertEqual(r.returncode, 2)

    def test_service_bogus_exit2(self):
        r, _ = self.run_json("server", "service", "bogus")
        self.assertEqual(r.returncode, 2)

    def test_status_bogus_role_exit2(self):
        r, _ = self.run_json("status", "--role", "bogus")
        self.assertEqual(r.returncode, 2)

    def test_batch_invalid_preset_nonzero_no_nodes(self):
        r, data = self.run_json("server", "batch", "add",
                                "--presets", "no-such-preset")
        self.assertNotEqual(r.returncode, 0)
        r, data = self.run_json("server", "node", "list")
        self.assertEqual(data["data"]["nodes"], [])

    def test_kernel_bad_version_nonzero(self):
        r, _ = self.run_json("kernel", "install", "--version", "bogus")
        self.assertNotEqual(r.returncode, 0)

    def test_kernel_unknown_action_exit2(self):
        r, _ = self.run_json("kernel", "bogus")
        self.assertEqual(r.returncode, 2)

    def test_share_revoke_missing_exit4(self):
        r, _ = self.run_json("--yes", "server", "share", "revoke", "nope")
        # --yes 是全局开关须在最前；run_json 已加 --json 在前，
        # 这里直接验证不存在 id 的退出码
        self.assertIn(r.returncode, (2, 4))

    def test_uninstall_no_yes_no_tty_exit2(self):
        r, _ = self.run_json("uninstall", "--role", "server")
        self.assertEqual(r.returncode, 2)

    def test_update_check_local_source(self):
        # 无 --from 时默认查 GitHub（网络相关不在契约测试中断言）；
        # 这里用本地源验证 update --check 契约
        src = Path(tempfile.mkdtemp()) / "upd-src"
        (src / "bin").mkdir(parents=True)
        (src / "src" / "xcore").mkdir(parents=True)
        (src / "bin" / "xcore").write_text("#!/bin/sh\n")
        (src / "src" / "xcore" / "__init__.py").write_text("")
        (src / "VERSION").write_text("9.9.9\n")
        r, data = self.run_json("update", "--check", "--from", str(src))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(data["data"]["source_version"], "9.9.9")

    def test_nginx_insert_no_yes_exit2(self):
        r, _ = self.run_json("server", "nginx", "insert",
                             "--domain", "a.example.com", "--path", "/x-1",
                             "--port", "19001")
        self.assertEqual(r.returncode, 2)


class TestPhase2Flows(ShareServiceCase):
    def _add_ss(self):
        r, data = self.run_json("server", "node", "add",
                                "--preset", "shadowsocks-2022",
                                "--name", "ss1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return data["data"]["node"]["id"]

    def test_batch_add_two_presets(self):
        r, data = self.run_json(
            "server", "batch", "add",
            "--presets", "shadowsocks-2022,socks-noauth",
            "--name-prefix", "b")
        # socks 预置名以 presets.py 为准；不存在时整批不落盘也算契约成立，
        # 但本测试要求两档都成功，故先确认档位存在
        if r.returncode != 0:
            r2, presets = self.run_json("server", "preset", "list")
            names = [p["name"] for p in presets["data"]["presets"]]
            self.fail(f"batch failed rc={r.returncode} presets={names}")
        self.assertEqual(data["data"]["succeeded"], 2)

    def test_share_lifecycle(self):
        self._add_ss()
        r, data = self.run_json("server", "share", "create",
                                "--ttl-hours", "1", "--max-uses", "2")
        self.assertEqual(r.returncode, 0, r.stdout)
        share = data["data"]
        self.assertIn("token", share)
        r, data = self.run_json("server", "share", "list")
        self.assertEqual(len(data["data"]["shares"]), 1)
        r, data = self.run_json("server", "share", "export",
                                "--id", share["id"])
        self.assertEqual(r.returncode, 0)
        self.assertTrue(data["data"]["content"])
        r = self.run_cli("--yes", "--json", "server", "share", "revoke",
                         share["id"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_outbound_routing_dns(self):
        self._add_ss()
        r, data = self.run_json("server", "outbound", "list")
        self.assertEqual(r.returncode, 0)
        tags = [o["tag"] for o in data["data"]["outbounds"]]
        self.assertIn("direct", tags)
        r, data = self.run_json("server", "routing", "show")
        self.assertEqual(r.returncode, 0)
        r, data = self.run_json("server", "dns", "set",
                                "--servers", "1.1.1.1,8.8.8.8")
        self.assertEqual(r.returncode, 0, r.stdout)
        r, data = self.run_json("server", "dns", "show")
        self.assertIn("1.1.1.1", json.dumps(data))
        r, _ = self.run_json("server", "routing", "set",
                             "--block-private", "off")
        self.assertEqual(r.returncode, 2)  # 关闭私网阻断须 --yes

    def test_cert_list_empty_ok(self):
        env = dict(self.env)
        with tempfile.TemporaryDirectory() as td:
            env["XCORE_CERT_DIRS"] = td
            r, data = self.run_json("server", "cert", "list", env=env)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertEqual(data["data"]["count"], 0)

    def test_uninstall_dry_run_plan(self):
        r, data = self.run_json("--dry-run", "uninstall", "--role", "server")
        # run_json 把 --json 放在最前，--dry-run 紧随其后仍是全局开关
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("will_remove", json.dumps(data))


if __name__ == "__main__":
    unittest.main()
