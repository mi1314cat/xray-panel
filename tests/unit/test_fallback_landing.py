"""fallback + landing 测试（设计 §5.4）。

none 模式 landing 为 pidfile 真子进程；管线用 fake kernel（exit 0），
真实内核端到端（未认证探针/错凭据/正确凭据）在 XCORE_TEST_KERNEL
存在时运行。
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import gen_server, paths, state  # noqa: E402
from xcore.errors import RuntimeFailure, ValidationError  # noqa: E402
from xcore.server import fallback, landing, nodes  # noqa: E402

REAL_KERNEL = os.environ.get("XCORE_TEST_KERNEL", "/tmp/xray-kernel/xray")
CERT = KEY = None


def setUpModule():
    global CERT, KEY
    td = tempfile.mkdtemp(prefix="xcore-test-cert3-")
    CERT, KEY = str(Path(td) / "cert.pem"), str(Path(td) / "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", KEY, "-out", CERT, "-days", "1", "-nodes",
                    "-subj", "/CN=a.example.com"],
                   capture_output=True, timeout=60, check=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fake_kernel(directory):
    p = Path(directory) / "xray"
    p.write_text("#!/bin/sh\n"
                 "if [ \"$1\" = version ]; then echo 'Xray 26.12.22 test'; fi\n"
                 # VLESS 默认开 ENC，建节点需 vlessenc 配对输出
                 "if [ \"$1\" = vlessenc ]; then echo 'ML-KEM-768'; "
                 "echo '\"decryption\": \"mlkem768x25519plus.native.600s.fake-dec\"'; "
                 "echo '\"encryption\": \"mlkem768x25519plus.native.0rtt.fake-enc\"'; fi\n"
                 "exit 0\n")
    p.chmod(0o755)
    return p


class FallbackCase(unittest.TestCase):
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
            "XCORE_PUBLIC_HOST": "203.0.113.10",
        })
        paths.ensure_server_dirs()
        self.landing_port = free_port()
        landing.write_state(port=self.landing_port)

    def tearDown(self):
        try:
            landing.stop(force=True)
        except Exception:  # noqa: BLE001
            pass
        os.environ.clear()
        os.environ.update(self.old_env)
        self.td.cleanup()

    def add_tls_node(self, **kw):
        args = {"protocol": "vless", "transport": "raw", "security": "tls",
                "domain": "a.example.com", "cert_file": CERT,
                "key_file": KEY, "port": free_port()}
        args.update(kw)
        return nodes.add_node(args)


class TestLanding(FallbackCase):
    def test_start_status_stop_and_template(self):
        result = landing.start(template="blog")
        self.assertTrue(result["active"])
        st = landing.status()
        self.assertTrue(st["health"]["marker_ok"])
        self.assertEqual(st["template"], "blog")
        # 重复 start 幂等
        self.assertTrue(landing.start()["active"])
        landing.stop()
        self.assertFalse(landing.status()["health"]["listening"])

    def test_custom_page_and_traversal(self):
        landing.pages_dir().mkdir(parents=True, exist_ok=True)
        (landing.pages_dir() / "index.html").write_text(
            "<h1>my real site</h1>", encoding="utf-8")
        (paths.server_root() / "secret.html").write_text(
            "SECRET", encoding="utf-8")
        landing.start()
        import http.client
        for path, expect in (("/", "my real site"),
                             ("/../secret.html", None),
                             ("/%2e%2e/secret.html", None),
                             ("/nope.html", None)):
            conn = http.client.HTTPConnection(
                "127.0.0.1", self.landing_port, timeout=3)
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read().decode()
            conn.close()
            self.assertEqual(resp.status, 200, path)
            self.assertNotIn("SECRET", body)
            if expect:
                self.assertIn(expect, body)

    def test_garbage_request_no_attribute_error(self):
        # 回归：错凭据回落流是非 HTTP 字节，解析失败时 handler 无
        # command/path，log_message 曾抛 AttributeError。
        landing.start()
        log_path = paths.server_root() / "landing.log"
        before = log_path.read_bytes() if log_path.exists() else b""
        with socket.create_connection(
                ("127.0.0.1", self.landing_port), timeout=3) as s:
            s.sendall(b"\x00\x01\x02not-http-at-all\r\n\r\n")
            s.settimeout(3)
            try:
                s.recv(4096)
            except OSError:
                pass
        deadline = time.time() + 5
        after = before
        while time.time() < deadline:
            after = log_path.read_bytes() if log_path.exists() else b""
            if len(after) > len(before):
                break
            time.sleep(0.1)
        self.assertGreater(len(after), len(before),
                           "坏请求应产生 landing 日志行")
        self.assertNotIn(b"AttributeError", after)
        self.assertNotIn(b"Traceback", after)
        # 服务仍健康
        self.assertTrue(landing.status()["health"]["marker_ok"])

    def test_port_occupied_by_other_refuses_no_avoid(self):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"other service")

            def log_message(self, *a):
                pass
        srv = HTTPServer(("127.0.0.1", self.landing_port), H)
        import threading
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(RuntimeFailure) as cm:
                landing.start()
            self.assertEqual(cm.exception.code, "LANDING_PORT_IN_USE")
            # 不自动换端口：状态端口不变
            self.assertEqual(landing.port(), self.landing_port)
        finally:
            srv.shutdown()


class TestFallbackNodes(FallbackCase):
    def test_add_tls_fallback_node_fragment_and_trio(self):
        port = free_port()
        result = self.add_tls_node(entry="tls-fallback", port=port,
                                   flow="xtls-rprx-vision")
        node = state.get_node(result["node"]["id"])
        self.assertEqual(node["entry"], "tls-fallback")
        self.assertEqual(node["advanced"]["fallbacks"],
                         {"dest": f"127.0.0.1:{self.landing_port}",
                          "xver": 0})
        frag = gen_server.inbound_fragment(node)["inbounds"][0]
        self.assertEqual(
            frag["streamSettings"]["tlsSettings"]["alpn"], ["http/1.1"])
        self.assertEqual(frag["settings"]["fallbacks"],
                         [{"dest": f"127.0.0.1:{self.landing_port}",
                           "xver": 0}])
        # landing 被自动拉起，三件套绿（none 模式探针 skipped）
        health = fallback.status()
        self.assertTrue(health["enabled"] and health["ok"])
        self.assertTrue(all(health["trio"].values()))

    def test_enable_disable_and_refcount(self):
        # ENC 默认开与 fallbacks 互斥，回落节点须显式关 ENC
        result = self.add_tls_node(vless_encryption=False)
        node_id = result["node"]["id"]
        out = fallback.enable(node_id)
        self.assertEqual(out["dest"], f"127.0.0.1:{self.landing_port}")
        self.assertTrue(fallback.enable(node_id)["already_enabled"])
        # 有引用时 landing 拒绝关停
        with self.assertRaises(ValidationError) as cm:
            landing.stop()
        self.assertEqual(cm.exception.code, "LANDING_REFERENCED")
        fallback.disable(node_id)
        self.assertTrue(fallback.disable(node_id)["already_disabled"])
        self.assertFalse(fallback.health()["enabled"])
        landing.stop()  # 无引用可关

    def test_enable_wrong_combo_hard_error(self):
        # VMess 节点
        r = nodes.add_node({"protocol": "vmess", "transport": "raw",
                            "security": "tls", "domain": "a.example.com",
                            "cert_file": CERT, "key_file": KEY,
                            "port": free_port()})
        with self.assertRaises(ValidationError) as cm:
            fallback.enable(r["node"]["id"])
        self.assertEqual(cm.exception.code, "FALLBACK_COMBO")
        with self.assertRaises(Exception) as cm2:
            fallback.enable("n-nonexistent")
        self.assertEqual(getattr(cm2.exception, "exit_code", None), 4)

    def test_delete_fallback_node_keeps_landing(self):
        result = self.add_tls_node(entry="tls-fallback")
        nodes.delete_node(result["node"]["id"])
        self.assertTrue(landing.status()["health"]["marker_ok"])
        self.assertFalse(fallback.health()["enabled"])

    def test_status_unhealthy_when_landing_down(self):
        self.add_tls_node(entry="tls-fallback")
        landing.stop(force=True)
        with self.assertRaises(RuntimeFailure) as cm:
            fallback.status()
        self.assertEqual(cm.exception.code, "FALLBACK_UNHEALTHY")
        self.assertFalse(cm.exception.detail["trio"]
                         ["landing_listening_marker"])

    def test_dest_tamper_detected(self):
        result = self.add_tls_node(entry="tls-fallback")
        node = state.get_node(result["node"]["id"])
        node["advanced"]["fallbacks"]["dest"] = "127.0.0.1:19999"
        state.atomic_write_json(state.node_path(node["id"]), node)
        health = fallback.health()
        self.assertFalse(health["trio"]["dest_consistent"])
        self.assertFalse(health["ok"])


class TestSetPort(FallbackCase):
    def test_set_port_syncs_all_nodes(self):
        r1 = self.add_tls_node(entry="tls-fallback")
        r2 = nodes.add_node({"protocol": "trojan", "transport": "raw",
                             "security": "tls", "domain": "a.example.com",
                             "cert_file": CERT, "key_file": KEY,
                             "port": free_port(), "fallbacks": True})
        new_port = free_port()
        out = fallback.set_landing_port(new_port)
        self.assertEqual(out["port"], new_port)
        self.assertEqual(set(out["nodes_synced"]),
                         {r1["node"]["id"], r2["node"]["id"]})
        for nid in (r1["node"]["id"], r2["node"]["id"]):
            node = state.get_node(nid)
            self.assertEqual(node["advanced"]["fallbacks"]["dest"],
                             f"127.0.0.1:{new_port}")
            frag = json.loads((paths.server_root() / "conf.d"
                               / f"{nid}.json").read_text())
            self.assertEqual(
                frag["inbounds"][0]["settings"]["fallbacks"][0]["dest"],
                f"127.0.0.1:{new_port}")
        self.assertEqual(landing.port(), new_port)
        self.assertTrue(landing.probe_page(new_port)["marker_ok"])
        self.assertFalse(landing.probe_page(self.landing_port)["listening"])
        self.assertTrue(fallback.status()["ok"])
        # 同端口幂等
        self.assertTrue(fallback.set_landing_port(new_port)["already"])

    def test_set_port_rejects_bad(self):
        self.add_tls_node(entry="tls-fallback")
        for bad, code in ((80, "PORT_TOO_LOW"), (8443, "PORT_RESERVED"),
                          ("abc", None)):
            with self.assertRaises(Exception) as cm:
                fallback.set_landing_port(bad)
            if code:
                self.assertEqual(cm.exception.code, code)
        self.assertEqual(landing.port(), self.landing_port)
        self.assertTrue(fallback.status()["ok"])


@unittest.skipUnless(Path(REAL_KERNEL).exists(), "无真实内核，跳过回落端到端")
class TestRealKernelFallback(FallbackCase):
    """真 Xray + 真 landing：未认证探针、错凭据、正确凭据三重。"""

    def test_three_way(self):
        result = self.add_tls_node(entry="tls-fallback",
                                   flow="xtls-rprx-vision")
        node = state.get_node(result["node"]["id"])
        server_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": gen_server.inbound_fragment(node)["inbounds"],
            # Freedom 默认安全策略阻断 VLESS 入站访问私网，测试
            # 目标在回环上，必须显式 allow 并收窄到 127.0.0.0/8。
            "outbounds": [{"protocol": "freedom", "tag": "direct",
                           "settings": {"firewall": [{
                               "action": "allow", "network": "tcp",
                               "ip": ["127.0.0.0/8"]}]}}],
        }
        cfg_path = Path(self.td.name) / "server.json"
        cfg_path.write_text(json.dumps(server_cfg), encoding="utf-8")
        check = subprocess.run([REAL_KERNEL, "run", "-test", "-config",
                                str(cfg_path)], capture_output=True,
                               text=True, timeout=30)
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        server = subprocess.Popen(
            [REAL_KERNEL, "run", "-config", str(cfg_path)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        clients = []
        try:
            for _ in range(40):
                try:
                    with socket.create_connection(
                            ("127.0.0.1", node["port"]), timeout=1):
                        break
                except OSError:
                    time.sleep(0.25)
            # 1) 未认证探针命中 landing
            probe = fallback.probe_node(node)
            self.assertTrue(probe["hit_landing"], probe)
            # 证书指纹 pin（新内核无 allowInsecure）
            fp = subprocess.run(
                ["openssl", "x509", "-in", CERT, "-noout",
                 "-fingerprint", "-sha256"], capture_output=True,
                text=True, check=True).stdout
            pin = fp.split("=", 1)[1].replace(":", "").strip().lower()

            def run_client(uuid_value):
                socks_port = free_port()
                cfg = {
                    "log": {"loglevel": "warning"},
                    "inbounds": [{"tag": "socks", "listen": "127.0.0.1",
                                  "port": socks_port, "protocol": "socks",
                                  "settings": {"auth": "noauth",
                                               "udp": False}}],
                    "outbounds": [{
                        "tag": "proxy", "protocol": "vless",
                        "settings": {"address": "127.0.0.1",
                                     "port": node["port"],
                                     "id": uuid_value,
                                     "encryption": "none",
                                     "flow": "xtls-rprx-vision"},
                        "streamSettings": {
                            "method": "raw", "security": "tls",
                            "tlsSettings": {
                                "serverName": "a.example.com",
                                "pinnedPeerCertSha256": pin}}}],
                }
                p = Path(self.td.name) / f"client-{socks_port}.json"
                p.write_text(json.dumps(cfg), encoding="utf-8")
                proc = subprocess.Popen(
                    [REAL_KERNEL, "run", "-config", str(p)],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True)
                clients.append(proc)
                time.sleep(1.0)
                return socks_port

            # 清代理环境：宿主 http_proxy/all_proxy 会让 curl 绕过
            # SOCKS 或产生假阳性，端到端断言必须只走被测链路。
            clean_env = {k: v for k, v in os.environ.items()
                         if "proxy" not in k.lower()}

            def curl_via(socks_port, target_port=None):
                r = subprocess.run(
                    # 注意不能加 --noproxy '*'，那会连显式 SOCKS
                    # 一起绕过、直连目标造成假阳性。
                    ["curl", "-s", "--max-time", "10",
                     "--socks5-hostname", f"127.0.0.1:{socks_port}",
                     f"http://127.0.0.1:"
                     f"{target_port or self.landing_port}/"],
                    capture_output=True, text=True, timeout=20,
                    env=clean_env)
                return r.stdout

            # 独立目标站：区分“代理成功到达目标”与“回落到 landing”
            class Target(BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"real-target")

                def log_message(self, *a):
                    pass
            target_srv = HTTPServer(("127.0.0.1", 0), Target)
            target_port = target_srv.server_address[1]
            import threading
            threading.Thread(target=target_srv.serve_forever,
                             daemon=True).start()
            self.addCleanup(target_srv.shutdown)

            # 2) 正确凭据真连：经节点 freedom 到达独立目标站
            good = run_client(node["credentials"]["uuid"])
            self.assertIn("real-target", curl_via(good, target_port))
            # 3) 错凭据：请求不被代理到目标站，解密流被 fallback
            # 转发到 landing。landing 收到 VLESS 字节只会空响应/
            # 拒绝，curl 拿不到目标站内容；转发证据 = landing
            # 日志增长（不能以响应体断言，旧断言是代理环境假阳性）。
            log_path = paths.server_root() / "landing.log"
            before = log_path.read_bytes() if log_path.exists() else b""
            bad = run_client("00000000-0000-4000-8000-000000000001")
            body = curl_via(bad, target_port)
            self.assertNotIn("real-target", body)
            deadline = time.time() + 5
            after = before
            while time.time() < deadline:
                after = (log_path.read_bytes()
                         if log_path.exists() else b"")
                if len(after) > len(before):
                    break
                time.sleep(0.1)
            self.assertGreater(
                len(after), len(before),
                "错凭据流应被 fallback 转发到 landing（日志增长）")
            self.assertNotIn(b"AttributeError", after)
            self.assertNotIn(b"Traceback", after)
        finally:
            for proc in clients + [server]:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    unittest.main()
