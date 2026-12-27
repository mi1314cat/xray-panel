"""快速测速与并发 test_nodes（Web UI 优化）。"""
import unittest
from unittest import mock

from xcore.client import nodes as client_nodes


def _node(i):
    return {"id": f"n-{i}", "name": f"node{i}", "outbound": {},
            "test": {"ok": True, "exit_ip": "203.0.113.1"}}


class TestFastProbe(unittest.TestCase):
    def test_fast_skips_exit_and_keeps_cached_exit(self):
        seen = {}

        def fake(node, test_url=None, timeout=10, exit_ip=True):
            seen.update(timeout=timeout, exit_ip=exit_ip)
            return {"ok": True, "elapsed_ms": 123,
                    "tested_at": "2026-12-27T00:00:00Z"}

        with mock.patch.object(client_nodes.probe, "test_node", fake), \
                mock.patch.object(client_nodes.core, "get_node",
                                  return_value=_node(1)), \
                mock.patch.object(client_nodes.core, "save_node") as save:
            result = client_nodes.test_nodes(node_id="n-1", fast=True)
        self.assertEqual(seen, {"timeout": 5, "exit_ip": False})
        self.assertEqual(result["results"][0]["elapsed_ms"], 123)
        saved = save.call_args[0][0]
        self.assertEqual(saved["test"]["exit_ip"], "203.0.113.1")

    def test_all_concurrent_preserves_order(self):
        targets = [_node(i) for i in range(6)]

        def fake(node, test_url=None, timeout=10, exit_ip=True):
            return {"ok": True, "elapsed_ms": int(node["id"].split("-")[1]),
                    "tested_at": "t"}

        with mock.patch.object(client_nodes.probe, "test_node", fake), \
                mock.patch.object(client_nodes.core, "list_nodes",
                                  return_value=targets), \
                mock.patch.object(client_nodes.core, "save_node"):
            result = client_nodes.test_nodes(test_all=True, fast=True)
        self.assertEqual([r["id"] for r in result["results"]],
                         [n["id"] for n in targets])
        self.assertEqual(result["ok"], 6)


if __name__ == "__main__":
    unittest.main()
