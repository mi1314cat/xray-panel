"""发布验收修复回归：订阅坏条目/重名、内核自动回退、卸载残留、状态降级。"""
import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from tests.contract.test_cli import CliCase  # noqa: E402
from xcore import cli, lifecycle  # noqa: E402
from xcore.errors import XCoreError  # noqa: E402


def ss_link(password, port, name):
    raw = f"2022-blake3-aes-128-gcm:{password}".encode()
    return (f"ss://{base64.b64encode(raw).decode()}@203.0.113.10:{port}"
            f"#{name}")


class TestSubscriptionSafety(CliCase):
    def test_duplicate_bad_and_current_unaffected(self):
        good = ss_link("AAAAAAAAAAAAAAAAAAAAAA==", 21001, "current")
        r, data = self.run_json("client", "node", "add", "--link", good)
        self.assertEqual(r.returncode, 0, r.stderr)
        current_id = data["data"]["node"]["id"]
        self.run_json("client", "node", "switch", current_id)
        sub = Path(self.td.name) / "sub.txt"
        sub.write_text("\n".join([
            ss_link("AAAAAAAAAAAAAAAAAAAAAA==", 21002, "dup-name"),
            ss_link("AAAAAAAAAAAAAAAAAAAAAA==", 21003, "dup-name"),
            ss_link("AAAAAAAAAAAAAAAAAAAAAA==", 21002, "dup-name"),
            "garbage-line",
            "tuic://x@203.0.113.10:443#bad",
            "vless://11111111-2222-3333-4444-555555555555@"
            "203.0.113.10:21004?type=tcp&security=none#plain-public",
        ]) + "\n")
        r, data = self.run_json("client", "subscription", "add",
                                "--file", str(sub), "--name", "acc")
        self.assertEqual(r.returncode, 5, r.stdout + r.stderr)
        self.assertTrue(data["data"]["partial"])
        self.assertEqual(len(data["data"]["duplicate_names"]), 1)
        self.assertTrue(data["data"]["config_errors"] or
                        data["data"]["parse_errors"])
        r, data = self.run_json("client", "node", "list")
        names = [n["name"] for n in data["data"]["nodes"]]
        self.assertIn("dup-name", names)
        self.assertIn("dup-name (2)", names)
        self.assertEqual(data["data"]["current_node_id"], current_id)
        r, data = self.run_json("client", "subscription", "list")
        self.assertEqual(len(data["data"]["subscriptions"]), 1)

    def test_all_bad_update_preserves_nodes_and_current(self):
        sub = Path(self.td.name) / "sub.txt"
        sub.write_text(ss_link("AAAAAAAAAAAAAAAAAAAAAA==", 21011, "keep")
                       + "\n")
        r, data = self.run_json("client", "subscription", "add",
                                "--file", str(sub), "--name", "keep-sub")
        self.assertEqual(r.returncode, 0, r.stderr)
        sub_id = data["data"]["subscription"]["id"]
        r, data = self.run_json("client", "node", "list")
        node_id = data["data"]["nodes"][0]["id"]
        self.run_json("client", "node", "switch", node_id)
        sub.write_text("garbage\ntuic://x@203.0.113.10:443#bad\n")
        r, data = self.run_json("client", "subscription", "update", sub_id)
        self.assertNotEqual(r.returncode, 0)
        r, data = self.run_json("client", "node", "list")
        self.assertEqual([n["id"] for n in data["data"]["nodes"]],
                         [node_id])
        self.assertEqual(data["data"]["current_node_id"], node_id)
        r, data = self.run_json("client", "subscription", "list")
        self.assertTrue(data["data"]["subscriptions"][0]["last_error"])


class TestKernelAutoRollback(unittest.TestCase):
    def test_health_failure_rolls_back_with_detail(self):
        with tempfile.TemporaryDirectory() as td:
            kdir = Path(td) / "kernel"
            kdir.mkdir()
            (kdir / "xray").write_text("old")
            (kdir / "xray.prev").write_text("old")
            env = {"XCORE_KERNEL_BIN": str(kdir / "xray"),
                   "XCORE_SERVICE_MODE": "none",
                   "XCORE_HOME": td,
                   "XCORE_SERVER_ROOT": str(Path(td) / "server"),
                   "XCORE_CLIENT_ROOT": str(Path(td) / "client")}
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(cli.kernel, "current_version",
                                      return_value="v26.12.22"), \
                    mock.patch.object(cli.kernel, "install",
                                      return_value={"version": "v99.1.1"}), \
                    mock.patch.object(cli.state, "list_nodes",
                                      return_value=[{"id": "n1"}]), \
                    mock.patch.object(
                        cli.pipeline, "config_check",
                        side_effect=XCoreError("bad config",
                                               code="CONFIG_TEST_FAILED")), \
                    mock.patch.object(cli.kernel, "rollback",
                                      return_value={"version": "v26.12.22"}) as rb, \
                    mock.patch.object(cli.kernel, "record_event") as event:
                with self.assertRaises(XCoreError) as ctx:
                    cli.kernel_cmd(["update", "--version", "v99.1.1"])
            self.assertEqual(ctx.exception.code,
                             "KERNEL_UPDATE_ROLLED_BACK")
            self.assertTrue(ctx.exception.detail["rolled_back"])
            self.assertEqual(ctx.exception.detail["previous_version"],
                             "v26.12.22")
            rb.assert_called_once()
            event.assert_called()


class TestUninstallResiduePlan(unittest.TestCase):
    def test_purge_client_lists_program_private_sudoers(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            for item in ("bin", "src/xcore", "landing", "docs", "private",
                         "client", "server"):
                (home / item).mkdir(parents=True, exist_ok=True)
            (home / "VERSION").write_text("0.6.1")
            (home / "README.md").write_text("x")
            (home / "install.sh").write_text("x")
            sudoers = Path(td) / "xcore-webui"
            sudoers.write_text("x")
            env = {"XCORE_HOME": str(home),
                   "XCORE_SERVER_ROOT": str(home / "server"),
                   "XCORE_CLIENT_ROOT": str(home / "client"),
                   "XCORE_SYSTEMD_DIR": str(Path(td) / "systemd"),
                   "XCORE_BIN_LINK": str(Path(td) / "xcore-link"),
                   "XCORE_SUDOERS_FILE": str(sudoers),
                   "XCORE_SERVICE_MODE": "none"}
            with mock.patch.dict(os.environ, env):
                plan = lifecycle.uninstall_plan("client", "purge")
            paths = {x["path"] for x in plan["will_remove"]}
            self.assertIn(str(home / "README.md"), paths)
            self.assertIn(str(home / "docs"), paths)
            self.assertIn(str(home / "private"), paths)
            self.assertIn(str(sudoers), paths)
            self.assertTrue(any("xcore" in w and "保留" in w
                                for w in plan["warnings"]))


class TestStatusDegradation(unittest.TestCase):
    def test_unreadable_version_does_not_crash(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / "VERSION").write_text("0.6.1")
            with mock.patch.dict(os.environ, {"XCORE_HOME": str(home)}), \
                    mock.patch.object(Path, "read_text",
                                      side_effect=PermissionError("no")):
                self.assertEqual(cli.xcore_version(), "unknown")
                self.assertIsNone(lifecycle.local_version())


if __name__ == "__main__":
    unittest.main()
