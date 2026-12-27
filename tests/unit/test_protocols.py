"""协议/预置/生成测试。真实内核组合矩阵在 XCORE_TEST_KERNEL
指向的内核存在时运行（默认 /tmp/xray-kernel/xray），缺失 skip。"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import gen_client, gen_server, kernel, presets, validate  # noqa: E402
from xcore.errors import RuntimeFailure, UsageError, ValidationError, XCoreError  # noqa: E402
from xcore.server import nodes  # noqa: E402

REAL_KERNEL = os.environ.get("XCORE_TEST_KERNEL", "/tmp/xray-kernel/xray")
CERT = KEY = None


def setUpModule():
    global CERT, KEY
    td = tempfile.mkdtemp(prefix="xcore-test-cert-")
    CERT, KEY = str(Path(td) / "cert.pem"), str(Path(td) / "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", KEY, "-out", CERT, "-days", "1", "-nodes",
                    "-subj", "/CN=a.example.com"],
                   capture_output=True, timeout=60, check=True)


def common():
    return {"domain": "a.example.com", "cert_file": CERT, "key_file": KEY,
            "reality_target": "example.com",
            "server_names": ["example.com"], "public_host": "203.0.113.10"}


def combo(protocol, transport, security, **kw):
    p = {"protocol": protocol, "transport": transport,
         "security": security, **common()}
    p.update(kw)
    return p


class TestPresets(unittest.TestCase):
    def test_30_presets_complete(self):
        # 旧 30 档 + 新增 2 档 8443 真回落
        ps = presets.list_presets()
        self.assertEqual(len(ps), 33)
        self.assertEqual(Counter(p["protocol"] for p in ps), {
            "vless": 14, "trojan": 6, "vmess": 5, "shadowsocks": 3,
            "hysteria": 1, "socks": 2, "http": 2})
        names = [p["name"] for p in ps]
        self.assertEqual(len(set(names)), 33)
        fb = [p for p in ps if p.get("fallbacks")]
        self.assertEqual({p["name"] for p in fb},
                         {"vless-tls-fallback-8443",
                          "trojan-tls-fallback-8443"})
        for p in fb:
            self.assertEqual(p["entry"], "tls-fallback")
            self.assertEqual(p["port"], 8443)
        for p in ps:
            self.assertIn(p["tier"], ("core", "cdn", "compat", "special"))
            self.assertTrue(p["title"] and p["scene"] and p["source"])
            self.assertIn("supported", p)
            if not p["supported"]:
                self.assertTrue(p.get("unsupported_reason"))
            # 每档展开后必须过组合校验（supported 档）
            if p["supported"]:
                params = nodes.resolve_params(
                    {"preset": p["name"], **common()})
                validate.validate_combo(params)

    def test_unsupported_preset_hard_error(self):
        fake = dict(presets.PRESETS[0], name="fake-unsupported",
                    supported=False, unsupported_reason="测试原因")
        presets.PRESETS.append(fake)
        presets._BY_NAME[fake["name"]] = fake
        try:
            with self.assertRaises(ValidationError) as cm:
                nodes.resolve_params({"preset": "fake-unsupported"})
            self.assertEqual(cm.exception.code, "PRESET_UNSUPPORTED")
            self.assertIn("测试原因", cm.exception.message)
        finally:
            presets.PRESETS.remove(fake)
            del presets._BY_NAME[fake["name"]]


class TestValidateMatrix(unittest.TestCase):
    def ok(self, p):
        validate.validate_combo(p)
        return p

    def bad(self, p, code=None):
        with self.assertRaises(XCoreError) as cm:
            validate.validate_combo(p)
        if code:
            self.assertEqual(cm.exception.code, code)
        return cm.exception

    def test_aliases(self):
        p = self.ok(combo("hysteria2", "hysteria", "tls"))
        self.assertEqual(p["protocol"], "hysteria")
        p = self.ok(combo("vless", "ws", "tls"))
        self.assertEqual(p["transport"], "websocket")
        p = self.ok(combo("vless", "tcp", "tls", flow="xtls-rprx-vision"))
        self.assertEqual(p["transport"], "raw")

    def test_singbox_only_rejected(self):
        for proto in ("tuic", "anytls", "naive"):
            self.bad(combo(proto, "raw", "tls"), "UNSUPPORTED_PROTOCOL")

    def test_reality_whitelist(self):
        for tr in ("websocket", "httpupgrade"):
            self.bad(combo("vless", tr, "reality"), "REALITY_TRANSPORT")
        for tr in ("raw", "xhttp", "grpc"):
            self.ok(combo("vless", tr, "reality"))

    def test_vision_rules(self):
        self.ok(combo("vless", "raw", "reality", flow="xtls-rprx-vision"))
        self.ok(combo("vless", "raw", "none", flow="xtls-rprx-vision",
                      vless_encryption=True))
        for tr in ("websocket", "grpc", "xhttp", "httpupgrade"):
            self.bad(combo("vless", tr, "tls", flow="xtls-rprx-vision"),
                     "VISION_TRANSPORT")
        self.bad(combo("vless", "raw", "none", flow="xtls-rprx-vision"),
                 "VISION_TRANSPORT")
        self.bad(combo("trojan", "raw", "tls", flow="xtls-rprx-vision"),
                 "TROJAN_FLOW")
        self.bad(combo("vmess", "raw", "tls", flow="xtls-rprx-vision"),
                 "VISION_TRANSPORT")

    def test_fallbacks_mutex_priority(self):
        self.bad(combo("vless", "raw", "tls", fallbacks=True,
                       vless_encryption=True), "FALLBACK_ENCRYPTION_MUTEX")
        self.bad(combo("vless", "raw", "reality", fallbacks=True),
                 "FALLBACK_REALITY_MUTEX")
        self.bad(combo("vmess", "raw", "tls", fallbacks=True),
                 "FALLBACK_COMBO")
        self.bad(combo("vless", "xhttp", "tls", fallbacks=True),
                 "FALLBACK_COMBO")
        # 合法组合放行；xver 非 0 拒绝
        self.ok(combo("vless", "raw", "tls", fallbacks=True))
        self.ok(combo("trojan", "raw", "tls", fallbacks=True))
        self.bad(combo("vless", "raw", "tls", fallbacks=True, xver=1),
                 "FALLBACK_XVER")

    def test_plaintext_rules(self):
        self.bad(combo("vless", "websocket", "none"), "PLAINTEXT_PUBLIC")
        self.bad(combo("trojan", "raw", "none"), "PLAINTEXT_PUBLIC")
        self.ok(combo("vless", "websocket", "none", listen="127.0.0.1"))
        self.ok(combo("vless", "raw", "none", vless_encryption=True))
        self.ok(combo("shadowsocks", "raw", "none"))
        self.ok(combo("vmess", "websocket", "none"))  # VMess 自带 AEAD

    def test_enhancement_scope(self):
        self.bad(combo("trojan", "raw", "tls", vless_encryption=True),
                 "ENCRYPTION_PROTOCOL")
        self.bad(combo("vless", "raw", "tls", mldsa65=True),
                 "MLDSA65_SECURITY")
        self.bad(combo("vless", "raw", "reality", ech=True), "ECH_SECURITY")
        self.ok(combo("vless", "xhttp", "tls", ech=True,
                      vless_encryption=True))
        self.ok(combo("vless", "raw", "reality", mldsa65=True,
                      vless_encryption=True, flow="xtls-rprx-vision"))

    def test_cdn_rules(self):
        self.ok(combo("vless", "xhttp", "tls", cdn=True))
        self.bad(combo("vless", "raw", "tls", cdn=True), "CDN_TRANSPORT")
        self.bad(combo("vless", "grpc", "reality", cdn=True), "CDN_REALITY")

    def test_nginx_entry(self):
        p = self.ok(combo("vless", "websocket", "none", entry="nginx"))
        self.assertEqual(p["listen"], "127.0.0.1")
        for tr in ("xhttp", "grpc", "httpupgrade"):
            self.ok(combo("trojan", tr, "none", entry="nginx"))
        self.bad(combo("vless", "raw", "none", entry="nginx"),
                 "NGINX_TRANSPORT")
        self.bad(combo("vless", "xhttp", "tls", entry="nginx"),
                 "NGINX_SECURITY")
        self.bad(combo("vless", "xhttp", "none", entry="nginx",
                       listen="0.0.0.0"), "NGINX_LISTEN")
        self.bad(combo("shadowsocks", "raw", "none", entry="nginx"),
                 "NGINX_PROTOCOL")
        self.bad(combo("vless", "xhttp", "none", entry="nginx", path="/"),
                 "NGINX_PATH")
        with self.assertRaises(UsageError):
            validate.validate_combo(
                {"protocol": "vless", "transport": "xhttp",
                 "security": "none", "entry": "nginx"})
        p = self.ok(combo("vless", "raw", "tls", entry="tls-fallback"))
        self.assertTrue(p["fallbacks"])
        self.bad(combo("vless", "xhttp", "tls", entry="tls-fallback"),
                 "FALLBACK_COMBO")

    def test_socks_http_auth(self):
        p = self.ok(combo("socks", "raw", "none", auth=False))
        self.assertEqual(p["listen"], "127.0.0.1")
        # 无认证公网不再硬拒绝：无 --yes 要求确认，有 --yes 放行
        self.bad(combo("socks", "raw", "none", auth=False,
                       listen="0.0.0.0"), "NEED_YES")
        self.bad(combo("http", "raw", "tls", auth=False, listen="0.0.0.0"),
                 "NEED_YES")
        p = self.ok(combo("socks", "raw", "none", auth=False,
                          listen="0.0.0.0", yes=True))
        self.assertEqual(p["listen"], "0.0.0.0")
        self.assertTrue(p["listen_public"])
        p = self.ok(combo("socks", "raw", "tls", listen="0.0.0.0"))
        self.assertTrue(p["auth"])  # 默认生成认证
        self.bad(combo("socks", "raw", "reality"), "PROTOCOL_SECURITY")
        self.bad(combo("http", "websocket", "none"), "PROTOCOL_TRANSPORT")

    def test_hysteria_rules(self):
        self.ok(combo("hysteria", "hysteria", "tls"))
        self.bad(combo("hysteria", "raw", "tls"), "PROTOCOL_TRANSPORT")
        self.bad(combo("hysteria", "hysteria", "none"), "PROTOCOL_SECURITY")
        self.bad(combo("vless", "hysteria", "tls"), "PROTOCOL_TRANSPORT")

    def test_ss_methods_and_password(self):
        for m in ("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
                  "2022-blake3-chacha20-poly1305", "aes-128-gcm",
                  "aes-256-gcm", "chacha20-poly1305"):
            self.ok(combo("shadowsocks", "raw", "none", method=m))
        self.bad(combo("shadowsocks", "raw", "none", method="aes-128-cfb"),
                 "SS_METHOD")
        good = base64.b64encode(b"0" * 16).decode()
        self.ok(combo("shadowsocks", "raw", "none",
                      method="2022-blake3-aes-128-gcm", password=good))
        self.bad(combo("shadowsocks", "raw", "none",
                       method="2022-blake3-aes-256-gcm", password=good),
                 "SS_PASSWORD")
        self.bad(combo("shadowsocks", "websocket", "tls"),
                 "PROTOCOL_TRANSPORT")
        self.ok(combo("shadowsocks", "raw", "reality"))
        self.ok(combo("shadowsocks", "raw", "tls"))

    def test_transport_params(self):
        self.bad(combo("vless", "websocket", "tls", path="ws"), "BAD_PATH")
        self.bad(combo("vless", "xhttp", "tls", xhttp_mode="bogus"),
                 "BAD_XHTTP_MODE")
        self.bad(combo("vless", "grpc", "tls", service_name="a/b"),
                 "BAD_SERVICE_NAME")
        p = self.ok(combo("vless", "grpc", "tls"))
        self.assertEqual(p["service_name"], "GunService")
        self.bad(combo("vmess", "raw", "tls", alter_id=64),
                 "VMESS_ALTER_ID")

    def test_udp_port_check(self):
        with tempfile.TemporaryDirectory() as td:
            old = os.environ.get("XCORE_SERVER_ROOT")
            os.environ["XCORE_SERVER_ROOT"] = td
            try:
                self.assertEqual(
                    validate.validate_port(23456, udp=True), 23456)
                with self.assertRaises(ValidationError):
                    validate.validate_port(443, udp=True)
            finally:
                if old is None:
                    del os.environ["XCORE_SERVER_ROOT"]
                else:
                    os.environ["XCORE_SERVER_ROOT"] = old


def make_node(params, port=24500):
    validate.validate_combo(params)
    params["port"] = port
    return nodes._build_node(params)


class TestGenerate(unittest.TestCase):
    """生成字段（不依赖真实内核：避开需要 keygen 的组合）。"""

    def test_vmess_fields_and_link(self):
        node = make_node(combo("vmess", "websocket", "tls", path="/ws1",
                               host="a.example.com"))
        frag = gen_server.inbound_fragment(node)["inbounds"][0]
        self.assertEqual(frag["settings"]["clients"][0]["alterId"], 0)
        self.assertEqual(frag["streamSettings"]["wsSettings"]["path"], "/ws1")
        self.assertEqual(
            frag["streamSettings"]["wsSettings"]["host"], "a.example.com")
        out = gen_client.outbound(node, "203.0.113.10")
        self.assertEqual(out["settings"]["security"], "auto")
        link = gen_client.share_link(node, "203.0.113.10")
        payload = json.loads(base64.b64decode(link[len("vmess://"):]))
        self.assertEqual(payload["net"], "ws")
        self.assertEqual(payload["path"], "/ws1")
        self.assertEqual(payload["tls"], "tls")
        self.assertEqual(payload["aid"], "0")

    def test_grpc_alpn_and_service_name(self):
        node = make_node(combo("trojan", "grpc", "tls",
                               service_name="MyService"))
        frag = gen_server.inbound_fragment(node)["inbounds"][0]
        self.assertEqual(
            frag["streamSettings"]["grpcSettings"]["serviceName"],
            "MyService")
        self.assertEqual(frag["streamSettings"]["tlsSettings"]["alpn"],
                         ["h2"])
        self.assertNotIn("flow", json.dumps(frag["settings"]))
        link = gen_client.share_link(node, "203.0.113.10")
        self.assertIn("serviceName=MyService", link)
        self.assertIn("type=grpc", link)

    def test_ss_legacy_and_outer_security(self):
        node = make_node(combo("shadowsocks", "raw", "tls",
                               method="aes-256-gcm"))
        frag = gen_server.inbound_fragment(node)["inbounds"][0]
        self.assertEqual(frag["settings"]["network"], "tcp")  # 外层下无 UDP
        self.assertGreaterEqual(len(node["credentials"]["password"]), 16)
        node2 = make_node(combo("shadowsocks", "raw", "none"))
        frag2 = gen_server.inbound_fragment(node2)["inbounds"][0]
        self.assertEqual(frag2["settings"]["network"], "tcp,udp")
        self.assertEqual(len(base64.b64decode(
            node2["credentials"]["password"])), 16)

    def test_socks_http_credentials(self):
        node = make_node(combo("socks", "raw", "none", auth=False))
        frag = gen_server.inbound_fragment(node)["inbounds"][0]
        self.assertEqual(frag["settings"]["auth"], "noauth")
        self.assertTrue(gen_client.share_link(node, "127.0.0.1")
                        .startswith("socks://127.0.0.1"))
        node = make_node(combo("http", "raw", "tls"))
        frag = gen_server.inbound_fragment(node)["inbounds"][0]
        self.assertIn("accounts", frag["settings"])
        self.assertNotIn("auth", frag["settings"])  # HTTP 无 auth 字段
        out = gen_client.outbound(node, "203.0.113.10")
        self.assertEqual(out["settings"]["user"],
                         node["credentials"]["username"])
        self.assertTrue(gen_client.share_link(node, "203.0.113.10")
                        .startswith("https://"))

    def test_nginx_client_product_points_to_nginx(self):
        node = make_node(combo("vless", "xhttp", "none", entry="nginx",
                               path="/xh-secret"))
        self.assertEqual(node["listen"], "127.0.0.1")
        self.assertEqual(node["security"], "none")
        out = gen_client.outbound(node, "203.0.113.10")
        self.assertEqual(out["settings"]["address"], "a.example.com")
        self.assertEqual(out["settings"]["port"], 443)
        self.assertEqual(out["streamSettings"]["security"], "tls")
        link = gen_client.share_link(node)
        self.assertIn("@a.example.com:443?", link)
        self.assertIn("security=tls", link)
        self.assertIn("path=%2Fxh-secret", link)

    def test_hysteria_fields(self):
        node = make_node(combo("hysteria", "hysteria", "tls"))
        frag = gen_server.inbound_fragment(node)["inbounds"][0]
        self.assertEqual(frag["protocol"], "hysteria")
        self.assertEqual(frag["settings"]["version"], 2)
        self.assertIn("auth", frag["settings"]["clients"][0])
        self.assertEqual(
            frag["streamSettings"]["hysteriaSettings"]["auth"],
            frag["settings"]["clients"][0]["auth"])
        self.assertEqual(frag["streamSettings"]["tlsSettings"]["alpn"],
                         ["h3"])
        out = gen_client.outbound(node, "203.0.113.10")
        self.assertEqual(out["settings"]["version"], 2)
        self.assertIn("auth",
                      out["streamSettings"]["hysteriaSettings"])
        self.assertTrue(gen_client.share_link(node, "203.0.113.10")
                        .startswith("hysteria2://"))


class TestKeygenHelpers(unittest.TestCase):
    def _fake(self, script):
        td = tempfile.mkdtemp()
        p = Path(td) / "xray"
        p.write_text(script)
        p.chmod(0o755)
        old = os.environ.get("XCORE_KERNEL_BIN")
        os.environ["XCORE_KERNEL_BIN"] = str(p)
        self.addCleanup(lambda: os.environ.__setitem__(
            "XCORE_KERNEL_BIN", old) if old else
            os.environ.pop("XCORE_KERNEL_BIN", None))
        return p

    def test_parse_outputs(self):
        self._fake(
            "#!/bin/sh\n"
            "if [ \"$1\" = vlessenc ]; then\n"
            " echo 'Authentication: X25519'\n"
            " echo '\"decryption\": \"x-dec\"'\n"
            " echo '\"encryption\": \"x-enc\"'\n"
            " echo 'Authentication: ML-KEM-768, Post-Quantum'\n"
            " echo '\"decryption\": \"mlkem-dec\"'\n"
            " echo '\"encryption\": \"mlkem-enc\"'\n"
            " exit 0; fi\n"
            "if [ \"$1\" = mldsa65 ]; then echo 'Seed: seedv';"
            " echo 'Verify: verifyv'; exit 0; fi\n"
            "if [ \"$1\" = tls ]; then echo 'ECH config list: ';"
            " echo 'cfglist'; echo 'ECH server keys: ';"
            " echo 'srvkeys'; exit 0; fi\n"
            "exit 0\n")
        self.assertEqual(kernel.vlessenc_pair(), ("mlkem-dec", "mlkem-enc"))
        self.assertEqual(kernel.mldsa65_pair(), ("seedv", "verifyv"))
        self.assertEqual(kernel.ech_pair("a.example.com"),
                         ("cfglist", "srvkeys"))

    def test_unparseable_and_missing_kernel(self):
        self._fake("#!/bin/sh\nexit 0\n")  # 旧 fake kernel 形态
        for fn in (kernel.vlessenc_pair, kernel.mldsa65_pair,
                   kernel.ech_pair):
            with self.assertRaises(RuntimeFailure) as cm:
                fn()
            self.assertEqual(cm.exception.code, "KEYGEN_FAILED")
        os.environ["XCORE_KERNEL_BIN"] = "/nonexistent/xray"
        with self.assertRaises(RuntimeFailure) as cm:
            kernel.vlessenc_pair()
        self.assertEqual(cm.exception.code, "KERNEL_MISSING")


@unittest.skipUnless(Path(REAL_KERNEL).exists(), "无真实内核，跳过组合矩阵")
class TestRealKernelMatrix(unittest.TestCase):
    """每支持组合：服务端入站 + 客户端产物双双 xray run -test。"""

    @classmethod
    def setUpClass(cls):
        cls.old = os.environ.get("XCORE_KERNEL_BIN")
        os.environ["XCORE_KERNEL_BIN"] = REAL_KERNEL
        cls.port = 24600
        cls.checked = 0

    @classmethod
    def tearDownClass(cls):
        if cls.old is None:
            os.environ.pop("XCORE_KERNEL_BIN", None)
        else:
            os.environ["XCORE_KERNEL_BIN"] = cls.old

    def check_node(self, node, label):
        server_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": gen_server.inbound_fragment(node)["inbounds"],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        }
        for kind, cfg in (("server", server_cfg),
                          ("client", gen_client.client_config(
                              node, "203.0.113.10"))):
            with tempfile.NamedTemporaryFile(
                    "w", suffix=".json", delete=False) as f:
                json.dump(cfg, f)
                path = f.name
            try:
                r = subprocess.run([REAL_KERNEL, "run", "-test",
                                    "-config", path],
                                   capture_output=True, text=True,
                                   timeout=30)
            finally:
                os.unlink(path)
            self.assertEqual(
                r.returncode, 0,
                f"{label} {kind} 内核校验失败: {r.stdout}{r.stderr}")
            type(self).checked += 1

    def build(self, params, label):
        type(self).port += 1
        node = make_node(params, port=self.port)
        self.check_node(node, label)
        return node

    def test_all_30_presets(self):
        for p in presets.PRESETS:
            if not p["supported"]:
                continue
            params = nodes.resolve_params({"preset": p["name"], **common()})
            with self.subTest(preset=p["name"]):
                self.build(params, p["name"])

    def test_explicit_combos(self):
        cases = [
            # VMess 全传输
            combo("vmess", "httpupgrade", "tls"),
            combo("vmess", "grpc", "tls"),
            combo("vmess", "websocket", "none", listen="127.0.0.1"),
            # VLESS 各传输 × 安全层
            combo("vless", "websocket", "tls"),
            combo("vless", "httpupgrade", "tls"),
            combo("vless", "grpc", "tls"),
            combo("vless", "xhttp", "tls", vless_encryption=True),
            combo("vless", "websocket", "none", listen="127.0.0.1"),
            combo("vless", "raw", "none", vless_encryption=True,
                  flow="xtls-rprx-vision"),
            # Trojan 补齐
            combo("trojan", "httpupgrade", "tls"),
            combo("trojan", "grpc", "reality"),
            combo("trojan", "xhttp", "reality"),
            # SS 方法全集
            combo("shadowsocks", "raw", "none",
                  method="2022-blake3-aes-256-gcm"),
            combo("shadowsocks", "raw", "none",
                  method="2022-blake3-chacha20-poly1305"),
            combo("shadowsocks", "raw", "none", method="aes-128-gcm"),
            combo("shadowsocks", "raw", "none", method="aes-256-gcm"),
            combo("shadowsocks", "raw", "none",
                  method="chacha20-poly1305"),
            # SOCKS/HTTP 公网带认证
            combo("socks", "raw", "none", listen="0.0.0.0"),
            combo("http", "raw", "none", listen="0.0.0.0"),
            # entry=nginx 四传输
            combo("vless", "websocket", "none", entry="nginx"),
            combo("vless", "xhttp", "none", entry="nginx"),
            combo("vless", "grpc", "none", entry="nginx"),
            combo("vless", "httpupgrade", "none", entry="nginx"),
            combo("vmess", "xhttp", "none", entry="nginx"),
            combo("trojan", "websocket", "none", entry="nginx"),
        ]
        for i, params in enumerate(cases):
            label = (f"{params['protocol']}/{params['transport']}/"
                     f"{params['security']}#{i}")
            with self.subTest(combo=label):
                self.build(params, label)


if __name__ == "__main__":
    unittest.main()
