import base64
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import lifecycle, paths  # noqa: E402
from xcore.errors import (NotFoundError, RuntimeFailure, UsageError,  # noqa: E402
                          ValidationError)
from xcore.server import settings, share  # noqa: E402


class IsolatedEnv(unittest.TestCase):
    """每用例独立临时 home/server_root，none 服务模式。"""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        root = Path(self._td.name)
        self.home = root / "x-core"
        self.server_root = self.home / "server"
        self.client_root = self.home / "client"
        self.systemd_dir = root / "systemd"
        self.systemd_dir.mkdir(parents=True)
        env = {
            "XCORE_HOME": str(self.home),
            "XCORE_SERVER_ROOT": str(self.server_root),
            "XCORE_CLIENT_ROOT": str(self.client_root),
            "XCORE_KERNEL_BIN": str(self.home / "kernel" / "xray"),
            "XCORE_SERVICE_MODE": "none",
            "XCORE_SYSTEMD_DIR": str(self.systemd_dir),
            "XCORE_BIN_LINK": str(root / "bin-link" / "xcore"),
        }
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("XCORE_UPDATE_SOURCE", None)
        os.environ.pop("XCORE_SHARE_PORT", None)
        os.environ.pop("XCORE_SHARE_ADDR", None)
        self.root = root

    def make_node(self, node_id, link=None):
        nodes = self.server_root / "nodes"
        out = self.server_root / "out"
        nodes.mkdir(parents=True, exist_ok=True)
        out.mkdir(parents=True, exist_ok=True)
        (nodes / f"{node_id}.json").write_text(
            json.dumps({"id": node_id, "name": node_id}), encoding="utf-8")
        (out / f"{node_id}.link").write_text(
            (link or f"vless://uuid-{node_id}@example.com:20001#{node_id}")
            + "\n", encoding="utf-8")

    def remove_node(self, node_id):
        (self.server_root / "nodes" / f"{node_id}.json").unlink()
        (self.server_root / "out" / f"{node_id}.link").unlink()


class FakeShareService:
    """公共 Share-Service 的最小假实现（管理 API 子集），供适配器测试。"""

    def __init__(self):
        import secrets as _secrets
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        self.records = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, payload):
                body = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _auth_ok(self):
                return self.headers.get("Authorization") == "Bearer test-admin"

            def do_GET(self):
                if self.path == "/api/v1/health":
                    return self._json(200, {"status": "ok", "version": "fake",
                                            "api_version": 1,
                                            "port": outer.port,
                                            "scheme": "http", "tls": False,
                                            "public_base": "",
                                            "admin_configured": True,
                                            "providers": {}})
                if not self._auth_ok():
                    return self._json(401, {"error": "unauthorized", "code": "UNAUTHORIZED"})
                if self.path.startswith("/api/v1/shares?"):
                    recs = [r for r in outer.records.values()
                            if r["provider"] == "xray"]
                    return self._json(200, {"provider": "xray",
                                            "count": len(recs),
                                            "shares": recs})
                return self._json(404, {"error": "not found"})

            def do_POST(self):
                if not self._auth_ok():
                    return self._json(401, {"error": "unauthorized", "code": "UNAUTHORIZED"})
                length = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(length) or b"{}")
                token = _secrets.token_hex(16)
                ttl = data.get("ttl", 0)
                rec = {"token": token, "provider": data["provider"],
                       "type": data["type"], "content": data["content"],
                       "meta": data.get("meta", {}),
                       "created_at": 1,
                       "expires_at": (1000000000 + ttl) if ttl else 0,
                       "max_uses": data.get("max_uses", 0),
                       "used_count": 0,
                       "remaining_uses": (data.get("max_uses") or None),
                       "enabled": True, "state": "active",
                       "content_type": data.get("content_type"),
                       "content_bytes": len(data["content"]),
                       "content_sha256": "0" * 64,
                       "url_path": f"/share/{token}", "url": "",
                       "last_used_at": 0}
                outer.records[token] = rec
                return self._json(201, rec)

            def do_PUT(self):
                if not self._auth_ok():
                    return self._json(401, {"error": "unauthorized", "code": "UNAUTHORIZED"})
                token = self.path.split("/")[4].split("?")[0]
                length = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(length) or b"{}")
                rec = outer.records.get(token)
                if rec is None:
                    return self._json(404, {"error": "not found"})
                rec["content"] = data.get("content", rec["content"])
                rec["meta"] = data.get("meta", rec["meta"])
                return self._json(200, rec)

            def do_DELETE(self):
                if not self._auth_ok():
                    return self._json(401, {"error": "unauthorized", "code": "UNAUTHORIZED"})
                token = self.path.split("/")[4].split("?")[0]
                if outer.records.pop(token, None) is None:
                    return self._json(404, {"error": "not found"})
                return self._json(200, {"deleted": True})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class TestShare(IsolatedEnv):
    """分享走公共 Share-Service 适配器，X Core 不自带分享服务。"""

    def setUp(self):
        super().setUp()
        self.make_node("n-1")
        self.make_node("n-2")
        self.fake = FakeShareService()
        self.addCleanup(self.fake.stop)
        patcher = mock.patch.dict(os.environ, {
            "XCORE_SHARE_SERVICE_URL": f"http://127.0.0.1:{self.fake.port}",
            "XCORE_SHARE_ADMIN_TOKEN": "test-admin",
        })
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_create_via_public_service(self):
        result = share.create_share(name="demo", ttl_hours=1, max_uses=2)
        self.assertTrue(result["token"])
        self.assertEqual(result["subscription_path"],
                         f"/share/{result['token']}")
        self.assertEqual(sorted(result["resolved_node_ids"]), ["n-1", "n-2"])
        rec = self.fake.records[result["token"]]
        self.assertEqual(rec["provider"], "xray")
        decoded = base64.b64decode(rec["content"]).decode()
        self.assertIn("vless://uuid-n-1@", decoded)
        listed = share.list_shares()
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["node_ids"], ["n-1", "n-2"])

    def test_create_validation(self):
        with self.assertRaises(NotFoundError):
            share.create_share(node_ids=["n-nope"])
        with self.assertRaises(ValidationError):
            share.create_share(node_ids=[])
        with self.assertRaises(ValidationError):
            share.create_share(ttl_hours=0)
        with self.assertRaises(ValidationError):
            share.create_share(max_uses=0)

    def test_revoke_deletes_from_public_service(self):
        created = share.create_share()
        result = share.revoke_share(created["id"])
        self.assertTrue(result["deleted"])
        self.assertEqual(share.list_shares(), [])
        with self.assertRaises(NotFoundError):
            share.revoke_share(created["id"])

    def test_export_local_no_external_url(self):
        plain = share.export_share(fmt="plain")
        self.assertEqual(plain["count"], 2)
        b64 = share.export_share(fmt="base64", node_ids=["n-1"])
        self.assertIn("vless://uuid-n-1@",
                      base64.b64decode(b64["content"]).decode())
        self.assertNotIn("http://", plain["content"])
        with self.assertRaises(UsageError):
            share.export_share(fmt="clash")

    def test_prune_missing_nodes_updates_public_service(self):
        keep = share.create_share(node_ids=["n-1", "n-2"])
        doomed = share.create_share(node_ids=["n-2"])
        self.remove_node("n-2")
        result = share.prune_missing_nodes()
        self.assertEqual(result["pruned"][keep["id"]], ["n-2"])
        self.assertIn(doomed["id"], result["revoked"])
        by_id = {s["id"]: s for s in share.list_shares()}
        self.assertEqual(by_id[keep["id"]]["node_ids"], ["n-1"])
        self.assertNotIn(doomed["id"], by_id)

    def test_no_own_service_start_stop_hard_error(self):
        with self.assertRaises(ValidationError):
            share.start()
        with self.assertRaises(ValidationError):
            share.stop()
        status = share.status()
        self.assertTrue(status["active"])
        self.assertEqual(status["service"], "proxy-share-service")

    def test_unreachable_public_service_explicit_error(self):
        with mock.patch.dict(os.environ, {
                "XCORE_SHARE_SERVICE_URL": "http://127.0.0.1:1"}):
            with self.assertRaises(RuntimeFailure):
                share.create_share()
            self.assertFalse(share.status()["active"])


class TestSettings(IsolatedEnv):
    def test_defaults_no_file_written(self):
        s = settings.get_settings()
        self.assertTrue(s["default_block_private"])
        self.assertEqual([o["tag"] for o in s["outbounds"]],
                         ["direct", "block"])
        self.assertFalse(settings.settings_path().exists())
        fragment = settings.base_fragment()
        self.assertEqual(fragment["routing"]["rules"],
                         [settings.private_block_rule()])
        self.assertNotIn("dns", fragment)

    def test_outbound_add_redacted_and_0600(self):
        result = settings.outbound_add(
            tag="proxy1", protocol="socks",
            settings={"address": "203.0.113.5", "port": 1080,
                      "user": "u", "pass": "s3cret-value"})
        self.assertNotIn("s3cret-value", json.dumps(result))
        listed = settings.outbound_list()
        self.assertNotIn("s3cret-value", json.dumps(listed))
        # 配置生成层能拿到完整值
        full = settings.get_settings()
        socks = next(o for o in full["outbounds"] if o["tag"] == "proxy1")
        self.assertEqual(socks["settings"]["pass"], "s3cret-value")
        mode = stat.S_IMODE(os.stat(settings.settings_path()).st_mode)
        self.assertEqual(mode, 0o600)

    def test_outbound_validation_no_write_on_failure(self):
        settings.outbound_add(tag="a", protocol="freedom", settings={})
        before = settings.settings_path().read_bytes()
        with self.assertRaises(ValidationError):  # tag 重复
            settings.outbound_add(tag="a", protocol="freedom")
        with self.assertRaises(ValidationError):  # 协议白名单
            settings.outbound_add(tag="b", protocol="wireguard")
        with self.assertRaises(ValidationError):  # socks 缺 settings
            settings.outbound_add(tag="c", protocol="socks", settings={})
        with self.assertRaises(ValidationError):  # 远端端口范围
            settings.outbound_add(tag="d", protocol="http",
                                  settings={"address": "x", "port": 70000})
        with self.assertRaises(UsageError):  # 缺 tag/protocol
            settings.outbound_add(protocol="freedom")
        self.assertEqual(settings.settings_path().read_bytes(), before)

    def test_outbound_del_guards(self):
        settings.outbound_add(tag="proxy1", protocol="socks",
                              settings={"address": "203.0.113.5",
                                        "port": 1080})
        settings.routing_set(rules=[{"type": "field",
                                     "domain": ["example.com"],
                                     "outboundTag": "proxy1"}])
        with self.assertRaises(ValidationError):  # 被路由引用
            settings.outbound_del("proxy1")
        with self.assertRaises(NotFoundError):
            settings.outbound_del("nope")
        with self.assertRaises(ValidationError):  # 私网阻断开时不能删 block
            settings.outbound_del("block")
        settings.routing_set(rules=[])
        self.assertEqual(settings.outbound_del("proxy1")["deleted"],
                         "proxy1")

    def test_routing_validation(self):
        with self.assertRaises(ValidationError):
            settings.routing_set(domain_strategy="Bogus")
        with self.assertRaises(ValidationError):  # type 非 field
            settings.routing_set(rules=[{"type": "other",
                                         "outboundTag": "direct"}])
        with self.assertRaises(ValidationError):  # 缺 outboundTag
            settings.routing_set(rules=[{"type": "field",
                                         "domain": ["a.com"]}])
        with self.assertRaises(ValidationError):  # outboundTag 不存在
            settings.routing_set(rules=[{"type": "field",
                                         "outboundTag": "ghost"}])
        self.assertFalse(settings.settings_path().exists())  # 失败不写
        result = settings.routing_set(
            domain_strategy="IPIfNonMatch",
            rules=[{"type": "field", "ip": ["192.168.1.10/32"],
                    "outboundTag": "direct"}])
        self.assertEqual(result["routing"]["domainStrategy"], "IPIfNonMatch")
        # 用户 allow 规则在私网阻断规则之前（窄范围放行可生效）
        rules = settings.base_fragment()["routing"]["rules"]
        self.assertEqual(rules[0]["outboundTag"], "direct")
        self.assertEqual(rules[-1], settings.private_block_rule())

    def test_dns_validation(self):
        result = settings.dns_set(servers=[
            "1.1.1.1", {"address": "8.8.8.8", "port": 53,
                        "domains": ["example.com"]}])
        self.assertEqual(len(result["dns"]["servers"]), 2)
        self.assertIn("dns", settings.base_fragment())
        before = settings.settings_path().read_bytes()
        for bad in ([""], [{"port": 53}], [{"address": "x", "port": 0}],
                    [123], "not-a-list"):
            with self.assertRaises(ValidationError):
                settings.dns_set(servers=bad)
        with self.assertRaises(ValidationError):
            settings.dns_set(queryStrategy="Bogus")
        self.assertEqual(settings.settings_path().read_bytes(), before)
        self.assertEqual(settings.dns_show()["servers"][0], "1.1.1.1")

    def test_block_private_switch(self):
        with self.assertRaises(UsageError):  # 关闭须显式确认
            settings.set_default_block_private(False)
        self.assertTrue(settings.get_default_block_private())
        result = settings.set_default_block_private(False, confirm=True)
        self.assertFalse(result["default_block_private"])
        self.assertTrue(any("警告" in w for w in result["warnings"]))
        rules = settings.base_fragment()["routing"]["rules"]
        self.assertNotIn(settings.private_block_rule(), rules)
        # 关闭后可删 block；再开启时因缺 block 被拦截
        settings.outbound_del("block")
        with self.assertRaises(ValidationError):
            settings.set_default_block_private(True)


class LifecycleBase(IsolatedEnv):
    def make_install(self, version="0.1.0"):
        (self.home / "bin").mkdir(parents=True, exist_ok=True)
        (self.home / "src" / "xcore").mkdir(parents=True, exist_ok=True)
        (self.home / "landing").mkdir(parents=True, exist_ok=True)
        (self.home / "VERSION").write_text(version + "\n", encoding="utf-8")
        (self.home / "bin" / "xcore").write_text("#!/bin/sh\n",
                                                 encoding="utf-8")
        os.chmod(self.home / "bin" / "xcore", 0o755)
        (self.home / "src" / "xcore" / "__init__.py").write_text(
            f'VERSION = "{version}"\n', encoding="utf-8")
        (self.home / "install.sh").write_text("#!/bin/sh\n",
                                              encoding="utf-8")

    def make_source(self, version="0.2.0", bad_syntax=False):
        src = self.root / f"source-{version}"
        (src / "bin").mkdir(parents=True)
        (src / "src" / "xcore").mkdir(parents=True)
        (src / "VERSION").write_text(version + "\n", encoding="utf-8")
        (src / "bin" / "xcore").write_text("#!/bin/sh\n# new\n",
                                           encoding="utf-8")
        body = "def broken(:\n" if bad_syntax else f'VERSION = "{version}"\n'
        (src / "src" / "xcore" / "__init__.py").write_text(
            body, encoding="utf-8")
        return src


class TestUpdate(LifecycleBase):
    def test_check_without_source_uses_github_remote(self):
        self.make_install()
        with mock.patch.object(lifecycle, "_fetch",
                               return_value=b"9.9.9\n") as fetch:
            result = lifecycle.update_check()
        self.assertTrue(result["update_available"])
        self.assertIn("mi1314cat/xray-panel", fetch.call_args[0][0])
        with mock.patch.object(lifecycle, "_fetch",
                               side_effect=OSError("offline")):
            with self.assertRaises(Exception):
                lifecycle.update_check()
        with self.assertRaises(ValidationError):
            lifecycle.update_check(str(self.root / "missing"))

    def test_check_versions(self):
        self.make_install("0.1.0")
        newer = self.make_source("0.2.0")
        result = lifecycle.update_check(str(newer))
        self.assertTrue(result["update_available"])
        self.assertEqual(result["current_version"], "0.1.0")
        same = self.make_source("0.1.0")
        self.assertFalse(lifecycle.update_check(str(same))
                         ["update_available"])
        with mock.patch.dict(os.environ,
                             {"XCORE_UPDATE_SOURCE": str(newer)}):
            self.assertTrue(lifecycle.update_check()["update_available"])

    def test_apply_requires_yes_and_same_version_noop(self):
        self.make_install()
        src = self.make_source("0.2.0")
        with self.assertRaises(UsageError):
            lifecycle.update_apply(str(src))
        same = self.make_source("0.1.0")
        # 同 VERSION 但程序文件不一致 = 旧缓存/混装, 必须修复重装
        result = lifecycle.update_apply(str(same), yes=True)
        self.assertTrue(result["updated"])
        self.assertTrue(result["repair"])
        # 修复后再跑: 文件一致, 真空操作
        result = lifecycle.update_apply(str(same), yes=True)
        self.assertFalse(result["updated"])

    def test_apply_success_backup_and_kernel_untouched(self):
        self.make_install("0.1.0")
        kernel = self.home / "kernel"
        kernel.mkdir(parents=True)
        (kernel / "xray").write_text("fake-kernel", encoding="utf-8")
        self.make_node("n-1")
        src = self.make_source("0.2.0")
        result = lifecycle.update_apply(str(src), yes=True)
        self.assertTrue(result["updated"])
        self.assertEqual((self.home / "VERSION").read_text().strip(),
                         "0.2.0")
        self.assertIn("0.2.0", (self.home / "src" / "xcore"
                                / "__init__.py").read_text())
        backup = Path(result["backup"])
        self.assertTrue(backup.name.startswith("program-"))
        self.assertEqual((backup / "VERSION").read_text().strip(), "0.1.0")
        self.assertEqual((kernel / "xray").read_text(), "fake-kernel")
        self.assertTrue((self.server_root / "nodes" / "n-1.json").exists())
        self.assertTrue(os.access(self.home / "bin" / "xcore", os.X_OK))

    def test_apply_bad_syntax_rolls_back(self):
        self.make_install("0.1.0")
        src = self.make_source("0.2.0", bad_syntax=True)
        with self.assertRaises(ValidationError) as cm:
            lifecycle.update_apply(str(src), yes=True)
        self.assertTrue(cm.exception.detail["rolled_back"])
        self.assertEqual((self.home / "VERSION").read_text().strip(),
                         "0.1.0")
        self.assertIn("0.1.0", (self.home / "src" / "xcore"
                                / "__init__.py").read_text())
        self.assertTrue(Path(cm.exception.detail["backup"]).exists())


class TestUninstall(LifecycleBase):
    def setUp(self):
        super().setUp()
        self.make_install()
        # 内核 + 数据 + 单元 + 软链 + home 外哨兵
        kernel = self.home / "kernel"
        kernel.mkdir(parents=True)
        (kernel / "xray").write_text("fake", encoding="utf-8")
        (kernel / "kernel.lock.json").write_text("{}", encoding="utf-8")
        self.make_node("n-1")
        for sub in ("conf.d", "backups", "share", "certs"):
            (self.server_root / sub).mkdir(parents=True, exist_ok=True)
        (self.server_root / "settings.json").write_text("{}",
                                                        encoding="utf-8")
        (self.client_root / "nodes").mkdir(parents=True)
        (self.client_root / "nodes" / "c-1.json").write_text("{}",
                                                             encoding="utf-8")
        for unit in lifecycle.ALL_UNITS:
            (self.systemd_dir / unit).write_text("[Unit]\n",
                                                 encoding="utf-8")
        self.link = Path(os.environ["XCORE_BIN_LINK"])
        self.link.parent.mkdir(parents=True)
        self.link.symlink_to(self.home / "bin" / "xcore")
        self.sentinel = self.root / "outside.txt"
        self.sentinel.write_text("keep me", encoding="utf-8")
        # 面板/其他服务单元不应被碰
        (self.systemd_dir / "nginx.service").write_text("[Unit]\n",
                                                        encoding="utf-8")

    def test_plan_and_yes_required(self):
        plan = lifecycle.uninstall_plan("server", "keep-data")
        removed_paths = [t["path"] for t in plan["will_remove"]]
        self.assertIn(str(self.home / "bin"), removed_paths)
        self.assertTrue(any("SSH" in x for x in plan["never_touch"]))
        self.assertTrue((self.home / "bin").exists())  # plan 不删
        dry = lifecycle.uninstall("server", "keep-data", dry_run=True)
        self.assertEqual(dry["removed"], [])
        with self.assertRaises(UsageError):
            lifecycle.uninstall("server", "keep-data")
        with self.assertRaises(UsageError):
            lifecycle.uninstall("server", "bogus", yes=True)
        self.assertTrue((self.home / "bin").exists())

    def test_keep_data(self):
        result = lifecycle.uninstall("server", "keep-data", yes=True)
        for gone in ("bin", "src", "landing", "VERSION", "install.sh",
                     "kernel"):
            self.assertFalse((self.home / gone).exists(), gone)
        self.assertFalse(self.link.exists() or self.link.is_symlink())
        for unit in lifecycle.ALL_UNITS:
            self.assertFalse((self.systemd_dir / unit).exists(), unit)
        # 数据全保留
        self.assertTrue((self.server_root / "nodes" / "n-1.json").exists())
        self.assertTrue((self.server_root / "out" / "n-1.link").exists())
        self.assertTrue((self.server_root / "settings.json").exists())
        self.assertTrue((self.server_root / "share").exists())
        self.assertTrue((self.server_root / "certs").exists())
        self.assertTrue((self.server_root / "backups").exists())
        self.assertTrue((self.client_root / "nodes" / "c-1.json").exists())
        # home 外与他人单元不动
        self.assertEqual(self.sentinel.read_text(), "keep me")
        self.assertTrue((self.systemd_dir / "nginx.service").exists())
        self.assertTrue(result["removed"])

    def test_purge(self):
        (self.home / "backups" / "program-x").mkdir(parents=True)
        lifecycle.uninstall("server", "purge", yes=True)
        self.assertFalse(self.server_root.exists())
        self.assertFalse((self.home / "backups").exists())
        self.assertFalse((self.home / "bin").exists())
        # 另一角色数据与 home 外文件保留
        self.assertTrue((self.client_root / "nodes" / "c-1.json").exists())
        self.assertEqual(self.sentinel.read_text(), "keep me")
        self.assertTrue((self.systemd_dir / "nginx.service").exists())

    def test_kernel_only_keeps_program_and_config(self):
        lifecycle.uninstall("server", "kernel-only", yes=True)
        self.assertFalse((self.home / "kernel").exists())
        self.assertFalse((self.systemd_dir
                          / "xcore-server.service").exists())
        self.assertFalse((self.systemd_dir
                          / "xcore-client.service").exists())
        # 程序、配置、分享/landing 单元、软链保留
        self.assertTrue((self.home / "bin" / "xcore").exists())
        self.assertTrue((self.home / "VERSION").exists())
        self.assertTrue((self.server_root / "nodes" / "n-1.json").exists())
        self.assertTrue((self.systemd_dir
                         / "xcore-share.service").exists())
        self.assertTrue(self.link.is_symlink())

    def test_foreign_bin_link_not_deleted(self):
        self.link.unlink()
        other = self.root / "other-xcore"
        other.write_text("not ours", encoding="utf-8")
        self.link.symlink_to(other)
        result = lifecycle.uninstall("server", "keep-data", yes=True)
        self.assertTrue(self.link.is_symlink())
        self.assertEqual(other.read_text(), "not ours")
        self.assertTrue(any("不属于本安装" in w
                            for w in result["warnings"]))

    def test_foreign_unit_not_deleted(self):
        # 隔离安装卸载：同名单元引用的是现网 home，不是本 home，
        # 绝不能删（无 XCORE_SYSTEMD_DIR 显式隔离时按内容归属判定）
        (self.systemd_dir / "xcore-server.service").write_text(
            "[Service]\nExecStart=/opt/x-core/kernel/xray run\n",
            encoding="utf-8")
        env = {k: v for k, v in os.environ.items()
               if k != "XCORE_SYSTEMD_DIR"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(lifecycle, "_systemd_dir",
                                  return_value=self.systemd_dir):
            plan = lifecycle.uninstall_plan("server", "keep-data")
            removed = [t["path"] for t in plan["will_remove"]]
            self.assertNotIn(
                str(self.systemd_dir / "xcore-server.service"), removed)
            self.assertTrue(any("疑属其他安装" in w
                                for w in plan["warnings"]))
            lifecycle.uninstall("server", "keep-data", yes=True)
        self.assertTrue((self.systemd_dir
                         / "xcore-server.service").exists())

    def test_symlink_escape_aborts_everything(self):
        import shutil
        shutil.rmtree(self.home / "bin")
        outside_dir = self.root / "outside-bin"
        outside_dir.mkdir()
        (outside_dir / "precious").write_text("keep", encoding="utf-8")
        (self.home / "bin").symlink_to(outside_dir)
        with self.assertRaises(ValidationError):
            lifecycle.uninstall("server", "keep-data", yes=True)
        # 整体中止：什么都没删
        self.assertEqual((outside_dir / "precious").read_text(), "keep")
        self.assertTrue((self.home / "src").exists())
        self.assertTrue((self.systemd_dir
                         / "xcore-server.service").exists())


if __name__ == "__main__":
    unittest.main()
