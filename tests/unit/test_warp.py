"""WARP 接入（0.6.9）：检测/ensure/state/合并顺序/fallback/清理/CLI/菜单。

用假 warp-core 脚本实现 CLI/JSON 契约（capabilities/status/register/gen），
片段形态仿真实 warp-core xray 输出（balancer/observatory/dns/IPv6 护栏）。
"""
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import cli, gen_server, menu, state  # noqa: E402
from xcore.errors import RuntimeFailure, ValidationError  # noqa: E402
from xcore.server import settings, warp  # noqa: E402

FAKE_WARP = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
home = Path(os.environ["WARP_CORE_HOME"])
marker = home / "state" / "registered"
args = [a for a in sys.argv[1:] if a != "--json"]
def emit(data, ok=True, code=0, message=""):
    print(json.dumps({"ok": ok, "version": "0.3.2", "data": data,
                      "message": message}))
    return code
def opt(name, default=None):
    return args[args.index(name) + 1] if name in args else default
if args[:1] == ["capabilities"]:
    raise SystemExit(emit({"version": "0.3.2", "kernels": ["xray"]}))
if args[:1] == ["status"]:
    raise SystemExit(emit({"registered": marker.exists()}))
if args[:1] == ["register"]:
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("1")
    raise SystemExit(emit({"registered": True}))
if args[:2] == ["gen", "outbound"]:
    if not marker.exists():
        raise SystemExit(emit({}, ok=False, code=3, message="未注册"))
    frag = {"protocol": "wireguard", "tag": "warp",
            "settings": {"secretKey": "FAKE", "address": ["172.16.0.2/32"],
                         "peers": [{"publicKey": "FAKE",
                                    "endpoint": "engage.cloudflareclient.com:2408",
                                    "allowedIPs": ["0.0.0.0/0"]}],
                         "reserved": [1, 2, 3], "noKernelTun": True}}
    raise SystemExit(emit({"fragment": frag, "notes": [], "requires": []}))
if args[:2] == ["gen", "dns"]:
    frag = {"dns": {"servers": [
                {"address": "localhost",
                 "domains": ["engage.cloudflareclient.com"],
                 "skipFallback": True},
                {"address": "https://1.1.1.1/dns-query", "tag": "warp-dns"}],
            "queryStrategy": "UseIPv4"},
            "routing": {"rules": [{"type": "field",
                                   "inboundTag": ["warp-dns"],
                                   "outboundTag": "warp"}]}}
    raise SystemExit(emit({"fragment": frag, "notes": ["dns"],
                           "requires": ["warp outbound"]}))
if args[:2] == ["gen", "route"]:
    inbound = opt("--inbound-tag"); egress = opt("--egress")
    fail = opt("--fail-mode", "open"); landing = opt("--landing-tag", "landing")
    domains = [d for d in (opt("--domains", "") or "").split(",") if d]
    landing_first = "--landing-first" in args
    landing_failover = "--no-landing-failover" not in args
    warp_involved = egress == "warp" or bool(domains)
    rules, balancers, outbounds, subjects = [], [], [], []
    if warp_involved or (landing_first and landing_failover):
        outbounds.append({"protocol": "blackhole", "tag": "wc-block-v6"})
    if landing_first and landing_failover:
        balancers.append({"tag": landing + "-fallback",
                          "selector": [landing], "fallbackTag": "warp",
                          "strategy": {"type": "leastPing"}})
        subjects.append(landing)
    if warp_involved and fail == "open":
        outbounds.append({"protocol": "freedom", "tag": "wc-direct-v4",
                          "streamSettings": {"sockopt":
                                             {"domainStrategy": "UseIPv4"}}})
        balancers.append({"tag": "warp-fallback", "selector": ["warp"],
                          "fallbackTag": "wc-direct-v4",
                          "strategy": {"type": "leastPing"}})
        subjects.append("warp")
    def rule(**kw):
        r = {"type": "field"}; r.update(kw); return r
    if landing_first:
        if landing_failover:
            rules.append(rule(inboundTag=[inbound], ip=["::/0"],
                              outboundTag="wc-block-v6"))
        r = rule(inboundTag=[inbound])
        r["balancerTag" if landing_failover else "outboundTag"] = \
            landing + "-fallback" if landing_failover else landing
        rules.append(r)
    if domains:
        rules.append(rule(domain=["domain:" + d for d in domains],
                          ip=["::/0"], outboundTag="wc-block-v6"))
        r = rule(domain=["domain:" + d for d in domains])
        r["balancerTag" if fail == "open" else "outboundTag"] = \
            "warp-fallback" if fail == "open" else "warp"
        rules.append(r)
    if egress == "warp":
        rules.append(rule(inboundTag=[inbound], ip=["::/0"],
                          outboundTag="wc-block-v6"))
    node_rule = rule(inboundTag=[inbound])
    if egress == "warp" and fail == "open":
        node_rule["balancerTag"] = "warp-fallback"
    elif egress == "landing" and landing_failover:
        node_rule["balancerTag"] = landing + "-fallback"
    else:
        node_rule["outboundTag"] = {"warp": "warp", "direct": "direct",
                                    "landing": landing}[egress]
    rules.append(node_rule)
    if warp_involved:
        dns_rule = rule(inboundTag=["warp-dns"])
        dns_rule["balancerTag" if fail == "open" else "outboundTag"] = \
            "warp-fallback" if fail == "open" else "warp"
        rules.insert(0, dns_rule)
    routing = {"rules": rules}
    if balancers:
        routing["balancers"] = balancers
    frag = {"routing": routing}
    if warp_involved:
        frag["dns"] = {"servers": [
            {"address": "localhost",
             "domains": ["engage.cloudflareclient.com"],
             "skipFallback": True},
            {"address": "https://1.1.1.1/dns-query", "tag": "warp-dns"}],
            "queryStrategy": "UseIPv4"}
    if outbounds:
        frag["outbounds"] = outbounds
    if subjects:
        frag["observatory"] = {"subjectSelector": subjects,
                               "pingConfig": {"destination": "https://x",
                                              "interval": "10s"}}
    raise SystemExit(emit({"fragment": frag, "notes": ["order"],
                           "requires": ["balancers"]}))
raise SystemExit(emit({}, ok=False, code=2, message="unknown"))
'''

INSTALLER = """#!/bin/bash
set -e
mkdir -p "$WARP_CORE_HOME/bin"
cp "$FAKE_WARP_SRC" "$WARP_CORE_HOME/bin/warp-core"
chmod +x "$WARP_CORE_HOME/bin/warp-core"
"""


class WarpCase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        root = Path(self._td.name)
        self.home = root / "x-core"
        self.server_root = self.home / "server"
        self.warp_home = self.home / "warp-core-home"
        self.fake_src = root / "fake-warp-core"
        self.fake_src.write_text(FAKE_WARP, encoding="utf-8")
        self.fake_src.chmod(0o755)
        self.installer = root / "install.sh"
        self.installer.write_text(INSTALLER, encoding="utf-8")
        env = {
            "XCORE_HOME": str(self.home),
            "XCORE_SERVER_ROOT": str(self.server_root),
            "XCORE_CLIENT_ROOT": str(self.home / "client"),
            "XCORE_KERNEL_BIN": str(self.home / "kernel" / "xray"),
            "XCORE_SERVICE_MODE": "none",
            "XCORE_WARP_CORE_HOME": str(self.warp_home),
            "XCORE_WARP_CORE_BIN": str(root / "no-warp-core"),
            "XCORE_WARP_INSTALLER": str(self.installer),
            "FAKE_WARP_SRC": str(self.fake_src),
        }
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        for key in ("XCORE_WARP_AUTO_INSTALL", "XCORE_WARP_INSTALL_URL"):
            os.environ.pop(key, None)
        self.root = root
        (self.server_root / "nodes").mkdir(parents=True)
        for nid in ("n1", "n2", "n3"):
            state.atomic_write_json(
                self.server_root / "nodes" / f"{nid}.json",
                {"id": nid, "name": nid})
        applied = mock.patch(
            "xcore.pipeline.apply_nodes",
            return_value={"backup_id": "b1", "health": {"ok": True}})
        self.apply_nodes = applied.start()
        self.addCleanup(applied.stop)

    def install_fake(self, registered=True):
        bindir = self.warp_home / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        target = bindir / "warp-core"
        target.write_text(FAKE_WARP, encoding="utf-8")
        target.chmod(0o755)
        os.environ["XCORE_WARP_CORE_BIN"] = str(target)
        if registered:
            marker = self.warp_home / "state" / "registered"
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.write_text("1")
        return target

    def base_with_landing(self):
        settings._save({
            "outbounds": [
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "block", "protocol": "blackhole", "settings": {}},
                {"tag": "landing", "protocol": "socks",
                 "settings": {"address": "127.0.0.1", "port": 1080}},
            ],
            "routing": {"domainStrategy": "AsIs", "rules": [
                {"type": "field", "inboundTag": ["in-n2"],
                 "outboundTag": "landing"},
                {"type": "field", "domain": ["domain:user.example"],
                 "outboundTag": "direct"},
            ]},
            "dns": {"servers": ["8.8.8.8"]},
            "default_block_private": True,
        })


class TestDetectEnsure(WarpCase):
    def test_detect_missing_and_status_warns(self):
        info = warp.detect()
        self.assertFalse(info["installed"])
        st = warp.status()
        self.assertFalse(st["installed"])
        self.assertTrue(any("未安装" in w for w in st["warnings"]))
        self.assertTrue(st["fail_open"])
        self.assertTrue(st["landing_failover"])
        self.assertTrue(st["auto_install"])

    def test_ensure_auto_install_off_errors_no_fake_success(self):
        os.environ["XCORE_WARP_AUTO_INSTALL"] = "0"
        with self.assertRaises(RuntimeFailure) as ctx:
            warp.ensure()
        self.assertEqual(ctx.exception.code, "WARP_NOT_INSTALLED")
        with self.assertRaises(RuntimeFailure):
            warp.mark_node("n1", True)
        self.assertEqual(warp.load_state()["marked_nodes"], [])

    def test_ensure_installs_and_registers_independent_home(self):
        out = warp.ensure()
        self.assertTrue(out["installed_now"])
        self.assertTrue(out["registered_now"])
        self.assertTrue(out["installed"] and out["registered"])
        self.assertEqual(out["version"], "0.3.2")
        self.assertTrue((self.warp_home / "bin" / "warp-core").exists())
        # 再次 ensure 不重装（安装器换成不存在也不该被调用）
        os.environ["XCORE_WARP_INSTALLER"] = str(self.root / "gone.sh")
        out2 = warp.ensure()
        self.assertFalse(out2["installed_now"])
        self.assertFalse(out2["registered_now"])

    def test_ensure_installed_unregistered_only_registers(self):
        self.install_fake(registered=False)
        out = warp.ensure()
        self.assertFalse(out["installed_now"])
        self.assertTrue(out["registered_now"])


class TestState(WarpCase):
    def test_defaults_and_migration(self):
        self.assertEqual(warp.load_state(), warp.default_state())
        warp.state_path().parent.mkdir(parents=True, exist_ok=True)
        warp.state_path().write_text(json.dumps({
            "marked": {"n1": True, "n2": False},
            "domain_list": "Example.COM, example.com",
            "fail_mode": "closed",
        }), encoding="utf-8")
        data = warp.load_state()
        self.assertEqual(data["marked_nodes"], ["n1"])
        self.assertEqual(data["domains"], ["example.com"])
        self.assertFalse(data["fail_open"])
        self.assertTrue(data["landing_failover"])
        self.assertTrue(data["auto_install"])

    def test_corrupt_state_rejected(self):
        warp.state_path().parent.mkdir(parents=True, exist_ok=True)
        warp.state_path().write_text("{bad", encoding="utf-8")
        with self.assertRaises(RuntimeFailure):
            warp.load_state()

    def test_legacy_node_warp_field_merges(self):
        node = {"id": "n1", "name": "n1", "warp": True}
        self.assertEqual(warp.load_state([node])["marked_nodes"], ["n1"])

    def test_state_file_mode_600(self):
        warp.save_state(warp.default_state())
        mode = stat.S_IMODE(warp.state_path().stat().st_mode)
        self.assertEqual(mode, 0o600)


class TestMerge(WarpCase):
    def test_no_warp_no_call_config_unchanged(self):
        self.base_with_landing()
        cfg = gen_server.base_config(state.list_nodes())
        self.assertNotIn("warp", [o["tag"] for o in cfg["outbounds"]])
        self.assertEqual(cfg["outbounds"][0]["tag"], "direct")

    def test_inbound_sniffing_enabled(self):
        node = {"id": "n1", "protocol": "vless", "transport": "tcp",
                "security": "none", "port": 20001, "listen": "127.0.0.1",
                "credentials": {"uuid": "u"}, "transport_params": {},
                "security_params": {}, "meta": {}, "advanced": {}}
        inbound = gen_server.inbound_fragment(node)["inbounds"][0]
        self.assertTrue(inbound["sniffing"]["enabled"])
        self.assertEqual(inbound["sniffing"]["destOverride"],
                         ["http", "tls", "quic"])

    def test_priority_fallback_dns_dedupe(self):
        self.install_fake()
        self.base_with_landing()
        data = warp.default_state()
        data["marked_nodes"] = ["n1"]
        data["domains"] = ["example.com"]
        warp.save_state(data)
        cfg = gen_server.base_config(state.list_nodes())
        rules = cfg["routing"]["rules"]
        def idx(pred):
            return next(i for i, r in enumerate(rules) if pred(r))
        dns_i = idx(lambda r: r.get("inboundTag") == ["warp-dns"])
        landing_i = idx(lambda r: r.get("balancerTag") == "landing-fallback"
                        and r.get("inboundTag") == ["in-n2"])
        domain_i = idx(lambda r: r.get("domain") == ["domain:example.com"]
                       and r.get("balancerTag") == "warp-fallback")
        mark_i = idx(lambda r: r.get("inboundTag") == ["in-n1"]
                     and r.get("balancerTag") == "warp-fallback")
        user_i = idx(lambda r: r.get("domain") == ["domain:user.example"])
        private_i = idx(lambda r: r.get("outboundTag") == "block"
                        and "10.0.0.0/8" in (r.get("ip") or [])
                        and not r.get("inboundTag") and not r.get("domain"))
        self.assertLess(dns_i, landing_i)
        self.assertLess(landing_i, domain_i)
        self.assertLess(domain_i, mark_i)
        self.assertLess(mark_i, user_i)
        self.assertLess(user_i, private_i)
        # 域名规则去重（多节点片段只留一份）
        self.assertEqual(
            sum(1 for r in rules
                if r.get("domain") == ["domain:example.com"]
                and r.get("balancerTag") == "warp-fallback"), 1)
        # fallback 组件保留
        balancers = {b["tag"]: b for b in cfg["routing"]["balancers"]}
        self.assertEqual(balancers["warp-fallback"]["fallbackTag"],
                         "wc-direct-v4")
        self.assertEqual(balancers["landing-fallback"]["fallbackTag"],
                         "warp")
        self.assertEqual(set(cfg["observatory"]["subjectSelector"]),
                         {"warp", "landing"})
        tags = [o["tag"] for o in cfg["outbounds"]]
        self.assertEqual(tags[0], "direct")
        for tag in ("warp", "wc-direct-v4", "wc-block-v6", "landing"):
            self.assertIn(tag, tags)
        self.assertEqual(cfg["dns"]["queryStrategy"], "UseIPv4")
        self.assertIn("8.8.8.8", cfg["dns"]["servers"])
        self.assertTrue(any(isinstance(s, dict)
                            and s.get("tag") == "warp-dns"
                            for s in cfg["dns"]["servers"]))
        # 被替代的落地直达规则已摘除，私网护栏在 warp 规则之前
        self.assertFalse(any(r.get("inboundTag") == ["in-n2"]
                             and r.get("outboundTag") == "landing"
                             for r in rules))
        guard_i = idx(lambda r: r.get("outboundTag") == "block"
                      and "in-n1" in (r.get("inboundTag") or []))
        self.assertLess(guard_i, mark_i)
        # 无悬空目标
        outbound_tags = set(tags)
        for r in rules:
            if r.get("outboundTag"):
                self.assertIn(r["outboundTag"], outbound_tags)
            if r.get("balancerTag"):
                self.assertIn(r["balancerTag"], balancers)

    def test_fail_closed_no_balancer(self):
        self.install_fake()
        data = warp.default_state()
        data["marked_nodes"] = ["n1"]
        data["fail_open"] = False
        warp.save_state(data)
        cfg = gen_server.base_config(state.list_nodes())
        rules = cfg["routing"]["rules"]
        self.assertTrue(any(r.get("inboundTag") == ["in-n1"]
                            and r.get("outboundTag") == "warp"
                            for r in rules))
        self.assertNotIn("balancers", cfg["routing"])

    def test_domain_only_no_direct_node_rule(self):
        self.install_fake()
        data = warp.default_state()
        data["domains"] = ["example.com"]
        warp.save_state(data)
        cfg = gen_server.base_config(state.list_nodes())
        rules = cfg["routing"]["rules"]
        self.assertTrue(any(r.get("domain") == ["domain:example.com"]
                            for r in rules))
        self.assertFalse(any(r.get("outboundTag") == "direct"
                             and r.get("inboundTag") for r in rules))

    def test_enabled_but_not_installed_errors(self):
        data = warp.default_state()
        data["marked_nodes"] = ["n1"]
        warp.save_state(data)
        with self.assertRaises(RuntimeFailure) as ctx:
            gen_server.base_config(state.list_nodes())
        self.assertEqual(ctx.exception.code, "WARP_NOT_INSTALLED")


class TestOperations(WarpCase):
    def test_mark_domain_switch_cleanup_uninstall_check(self):
        self.install_fake()
        out = warp.mark_node("n1", True)
        self.assertTrue(out["marked"])
        warp.domain_add("Example.com")
        self.assertEqual(warp.domain_list()["domains"], ["example.com"])
        check = warp.uninstall_check()
        self.assertFalse(check["can_uninstall"])
        warp.set_switch("fail_open", False)
        self.assertFalse(warp.load_state()["fail_open"])
        warp.set_switch("auto_install", False)
        self.assertFalse(warp.status()["auto_install"])
        cleaned = warp.cleanup_references()
        self.assertEqual(cleaned["removed_marked_nodes"], ["n1"])
        self.assertEqual(cleaned["removed_domains"], ["example.com"])
        self.assertTrue(warp.uninstall_check()["can_uninstall"])
        # 清理后配置回直连（无 warp 出站/规则）
        cfg = gen_server.base_config(state.list_nodes())
        self.assertNotIn("warp", [o["tag"] for o in cfg["outbounds"]])

    def test_domain_remove_missing_and_bad_domain(self):
        self.install_fake()
        with self.assertRaises(ValidationError):
            warp.domain_remove("example.com")
        with self.assertRaises(ValidationError):
            warp.domain_add("not a domain")

    def test_prune_missing_nodes(self):
        data = warp.default_state()
        data["marked_nodes"] = ["n1", "gone"]
        warp.save_state(data)
        out = warp.prune_missing_nodes()
        self.assertEqual(out["pruned_marked_nodes"], ["gone"])
        self.assertEqual(warp.load_state()["marked_nodes"], ["n1"])


class TestCliMenu(WarpCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_status_unknown_and_uninstall_check_codes(self):
        code, out, _ = self.run_cli(["--json", "server", "warp", "status"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertFalse(payload["data"]["warp"]["installed"])
        code, _, _ = self.run_cli(["--json", "server", "warp", "bogus"])
        self.assertEqual(code, 2)
        code, _, _ = self.run_cli(["--json", "server", "warp", "mark"])
        self.assertEqual(code, 2)
        self.install_fake()
        warp.mark_node("n1", True)
        code, out, _ = self.run_cli(
            ["--json", "server", "warp", "uninstall-check"])
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["data"]["can_uninstall"])
        code, _, _ = self.run_cli(
            ["--json", "--yes", "server", "warp", "cleanup"])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli(
            ["--json", "server", "warp", "uninstall-check"])
        self.assertEqual(code, 0)

    def test_cli_mark_domain_switches(self):
        self.install_fake()
        for argv in (["server", "warp", "mark", "n1", "on"],
                     ["server", "warp", "domain", "add", "example.com"],
                     ["server", "warp", "domain", "list"],
                     ["server", "warp", "fail-open", "off"],
                     ["server", "warp", "landing-failover", "off"],
                     ["server", "warp", "auto-install", "off"],
                     ["server", "warp", "domain", "remove", "example.com"],
                     ["server", "warp", "mark", "n1", "off"]):
            code, out, err = self.run_cli(["--json"] + argv)
            self.assertEqual(code, 0, argv + [out, err])

    def test_menu_warp_submenu_status_and_back(self):
        answers = iter(["1", "0"])
        out = io.StringIO()
        with mock.patch.object(menu, "_ask",
                               side_effect=lambda _p: next(answers)):
            with redirect_stdout(out):
                menu._server_warp_menu()
        text = out.getvalue()
        self.assertIn("WARP", text)
        self.assertIn("未安装", text)
        self.assertIn("server warp status", text)


if __name__ == "__main__":
    unittest.main()
