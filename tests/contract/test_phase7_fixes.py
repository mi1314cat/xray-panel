"""阶段7演练发现修复回归：kernel rollback ETXTBSY、订阅归属不转移。"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from tests.contract.test_cli import CliCase  # noqa: E402
from tests.contract.test_phase4_cli import LINK, SS_LINK  # noqa: E402
from xcore import cli, kernel  # noqa: E402


class TestKernelRollbackRunningBinary(unittest.TestCase):
    def test_rollback_replaces_running_binary(self):
        with tempfile.TemporaryDirectory() as td:
            kdir = Path(td) / "kernel"
            kdir.mkdir()
            target = kdir / "xray"
            # 运行中进程占用的“二进制”：直接 copy2 覆盖会 ETXTBSY
            target.write_text("#!/bin/sh\n"
                              "if [ \"$1\" = version ]; then "
                              "echo 'Xray 26.12.22'; exit 0; fi\nsleep 30\n")
            target.chmod(0o755)
            prev = kdir / "xray.prev"
            prev.write_text("#!/bin/sh\necho 'Xray 26.11.9'\n")
            prev.chmod(0o755)
            proc = subprocess.Popen([str(target)])
            try:
                with mock.patch.dict(os.environ,
                                     {"XCORE_KERNEL_BIN": str(target)}):
                    result = kernel.rollback()
                self.assertEqual(result["version"], "v26.11.9")
                self.assertIn("26.11.9", target.read_text())
                self.assertFalse((kdir / "xray.rollback-new").exists())
            finally:
                proc.terminate()
                proc.wait(timeout=5)


class TestKernelRestartServices(unittest.TestCase):
    """纯客户端/纯服务端：只重启活跃单元，不碰不存在的另一侧。"""

    def _run(self, server_active, client_active):
        with mock.patch.object(cli.paths, "service_mode",
                               return_value="systemd"), \
                mock.patch.object(cli.service, "is_active",
                                  return_value=server_active), \
                mock.patch.object(cli.service, "restart") as s_restart, \
                mock.patch.object(cli.client_core, "is_active",
                                  return_value=client_active), \
                mock.patch.object(cli.client_core,
                                  "service_action") as c_action:
            restarted = cli._restart_kernel_services()
        return restarted, s_restart, c_action

    def test_client_only(self):
        restarted, s_restart, c_action = self._run(False, True)
        self.assertEqual(restarted, ["xcore-client.service"])
        s_restart.assert_not_called()
        c_action.assert_called_once_with("restart")

    def test_server_only(self):
        restarted, s_restart, c_action = self._run(True, False)
        self.assertEqual(restarted, ["xcore-server.service"])
        s_restart.assert_called_once_with()
        c_action.assert_not_called()

    def test_none_active(self):
        restarted, s_restart, c_action = self._run(False, False)
        self.assertEqual(restarted, [])
        s_restart.assert_not_called()
        c_action.assert_not_called()


class TestSubscriptionOwnership(CliCase):
    def test_dedup_existing_node_not_stolen_or_deleted(self):
        # 先手动添加节点，再用含同一节点的订阅导入：归属不得转移，
        # 删订阅不得误删手动节点（阶段7 RN/CC 演练发现）。
        r, data = self.run_json("client", "node", "add", "--link", LINK)
        self.assertEqual(r.returncode, 0, r.stderr)
        manual_id = data["data"]["node"]["id"]
        sub_file = Path(self.td.name) / "sub.txt"
        sub_file.write_text(LINK + "\n" + SS_LINK + "\n")
        r, data = self.run_json("client", "subscription", "add",
                                "--file", str(sub_file), "--name", "s7")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(data["data"]["total"], 2)
        self.assertEqual(data["data"]["kept"], 1)
        sub_id = data["data"]["subscription"]["id"]
        r, data = self.run_json("--yes", "client", "subscription", "del",
                                sub_id)
        self.assertEqual(r.returncode, 0, r.stderr)
        r, data = self.run_json("client", "node", "list")
        ids = [n["id"] for n in data["data"]["nodes"]]
        self.assertEqual(ids, [manual_id])


if __name__ == "__main__":
    unittest.main()
