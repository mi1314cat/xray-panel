"""客户端链接解析往返：gen_client.share_link 生成 -> links.parse_link 还原，
覆盖服务端产物全部协议；出站须与 gen_client.outbound 等价。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import gen_client  # noqa: E402
from xcore.client import links  # noqa: E402
from xcore.errors import ValidationError  # noqa: E402


def server_node(protocol, transport, security, cred, tp=None, sp=None,
                adv=None, entry="direct", meta=None):
    return {"id": "n-test", "name": "测试节点", "protocol": protocol,
            "transport": transport, "security": security,
            "listen": "0.0.0.0", "port": 20001, "entry": entry,
            "credentials": cred, "transport_params": tp or {},
            "security_params": sp or {}, "advanced": adv or {},
            "meta": meta or {}}


REALITY_SP = {"reality": {"target": "www.example.com:443",
                          "server_names": ["www.example.com"],
                          "short_ids": ["abcd1234"],
                          "public_key": "PUBKEYxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                          "private_key": "PRIV"}}
TLS_SP = {"sni": "example.com"}
UUID = "11111111-2222-3333-4444-555555555555"

CASES = [
    server_node("vless", "raw", "reality", {"uuid": UUID},
                sp=REALITY_SP, adv={"flow": "xtls-rprx-vision"}),
    server_node("vless", "raw", "tls", {"uuid": UUID}, sp=TLS_SP,
                adv={"flow": "xtls-rprx-vision"}),
    server_node("vless", "xhttp", "tls", {"uuid": UUID},
                tp={"path": "/xh-path", "xhttp_mode": "packet-up",
                    "host": "cdn.example.com"}, sp=TLS_SP),
    server_node("vless", "websocket", "tls", {"uuid": UUID},
                tp={"path": "/ws"}, sp=TLS_SP),
    server_node("vless", "grpc", "tls", {"uuid": UUID},
                tp={"service_name": "GunService"}, sp=TLS_SP),
    server_node("vless", "httpupgrade", "tls", {"uuid": UUID},
                tp={"path": "/hu"}, sp=TLS_SP),
    server_node("vless", "raw", "none", {"uuid": UUID},
                adv={"encryption": "mlkem768x25519plus.native.0rtt.abc"}),
    server_node("trojan", "raw", "tls", {"password": "p@ss/w:rd"},
                sp=TLS_SP),
    server_node("trojan", "xhttp", "reality", {"password": "secret"},
                tp={"path": "/tj"}, sp=REALITY_SP),
    server_node("vmess", "websocket", "tls", {"uuid": UUID},
                tp={"path": "/vm", "host": "example.com"}, sp=TLS_SP),
    server_node("vmess", "grpc", "tls", {"uuid": UUID},
                tp={"service_name": "GunService"}, sp=TLS_SP),
    server_node("shadowsocks", "raw", "none",
                {"method": "2022-blake3-aes-128-gcm",
                 "password": "AAAAAAAAAAAAAAAAAAAAAA=="}),
    server_node("hysteria", "hysteria", "tls", {"password": "hy-pass"},
                sp=TLS_SP),
    server_node("socks", "raw", "none",
                {"username": "user", "password": "pass"}),
    server_node("http", "raw", "tls",
                {"username": "user", "password": "pass"}, sp=TLS_SP),
]


class TestLinkRoundtrip(unittest.TestCase):
    def test_all_protocols_roundtrip(self):
        for node in CASES:
            with self.subTest(protocol=node["protocol"],
                              transport=node["transport"],
                              security=node["security"]):
                link = gen_client.share_link(node, "203.0.113.10")
                outbound, name = links.parse_link(link)
                expected = gen_client.outbound(node, "203.0.113.10")
                self.assertEqual(outbound["protocol"],
                                 expected["protocol"])
                self.assertEqual(outbound["settings"],
                                 expected["settings"])
                self.assertEqual(
                    outbound["streamSettings"]["method"],
                    expected["streamSettings"]["method"])
                self.assertEqual(
                    outbound["streamSettings"]["security"],
                    expected["streamSettings"]["security"])
                self.assertEqual(name, "测试节点")

    def test_ss_tls_link_carries_security(self):
        node = server_node("shadowsocks", "raw", "tls",
                           {"method": "2022-blake3-aes-256-gcm",
                            "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
                           sp=TLS_SP)
        outbound, _ = links.parse_link(
            gen_client.share_link(node, "203.0.113.10"))
        self.assertEqual(outbound["streamSettings"]["security"], "tls")
        self.assertEqual(
            outbound["streamSettings"]["tlsSettings"]["serverName"],
            "example.com")

    def test_nginx_entry_link_points_to_domain_443(self):
        node = server_node("vless", "xhttp", "none", {"uuid": UUID},
                           tp={"path": "/rand-xh"}, entry="nginx",
                           meta={"domain": "example.com"})
        link = gen_client.share_link(node, "203.0.113.10")
        outbound, _ = links.parse_link(link)
        self.assertEqual(outbound["settings"]["address"], "example.com")
        self.assertEqual(outbound["settings"]["port"], 443)
        self.assertEqual(outbound["streamSettings"]["security"], "tls")

    def test_direct_link_host_prefers_detected_ip_over_cert_domain(self):
        # 批量时域名为 TLS 档必填、跳过 --public-host：Reality 直连
        # 产物地址须用探测公网 IP，不能用未必解析到本机的证书域名
        from unittest import mock
        node = server_node("vless", "raw", "reality", {"uuid": UUID},
                           sp=REALITY_SP, adv={"flow": "xtls-rprx-vision"},
                           meta={"domain": "cert-only.example.com"})
        with mock.patch.object(gen_client, "detect_public_host",
                               return_value="203.0.113.10"):
            outbound, _ = links.parse_link(gen_client.share_link(node))
        self.assertEqual(outbound["settings"]["address"], "203.0.113.10")

    def test_tls_direct_link_uses_ip_and_keeps_sni_domain(self):
        # 直连 TLS：server 用公网 IP+节点端口（域名经 CF 代理时非标
        # 端口不转发），SNI 保留证书域名正常验签
        from unittest import mock
        node = server_node("vless", "xhttp", "tls", {"uuid": UUID},
                           tp={"path": "/xh"}, sp=TLS_SP,
                           meta={"domain": "example.com"})
        with mock.patch.object(gen_client, "detect_public_host",
                               return_value="203.0.113.10"):
            outbound, _ = links.parse_link(gen_client.share_link(node))
        self.assertEqual(outbound["settings"]["address"], "203.0.113.10")
        self.assertEqual(outbound["settings"]["port"], 20001)
        self.assertEqual(
            outbound["streamSettings"]["tlsSettings"]["serverName"],
            "example.com")

    def test_tls_direct_ignores_domain_public_host(self):
        # 直连模式 public_host 填域名（含已失效域名）不作连接地址
        from unittest import mock
        node = server_node(
            "trojan", "raw", "tls", {"password": "secret"}, sp=TLS_SP,
            meta={"domain": "example.com",
                  "public_host": "dead-tunnel.example.com",
                  "external_port": 443})
        with mock.patch.object(gen_client, "detect_public_host",
                               return_value="203.0.113.10"):
            outbound = gen_client.outbound(node, "dead-tunnel.example.com")
        self.assertEqual(outbound["settings"]["address"], "203.0.113.10")
        self.assertEqual(outbound["settings"]["port"], 20001)

    def test_cdn_mode_uses_domain_443(self):
        # CDN/Argo 模式才用域名+external_port，SNI 为边缘域名
        node = server_node(
            "vless", "xhttp", "tls", {"uuid": UUID},
            tp={"path": "/xh", "host": "tunnel.example.com"},
            sp={"sni": "tunnel.example.com"},
            meta={"domain": "origin.example.com",
                  "public_host": "tunnel.example.com",
                  "cdn": True, "external_port": 443})
        outbound, _ = links.parse_link(gen_client.share_link(node))
        self.assertEqual(outbound["settings"]["address"],
                         "tunnel.example.com")
        self.assertEqual(outbound["settings"]["port"], 443)
        self.assertEqual(
            outbound["streamSettings"]["tlsSettings"]["serverName"],
            "tunnel.example.com")

    def test_explicit_public_host_wins(self):
        node = server_node("vless", "raw", "reality", {"uuid": UUID},
                           sp=REALITY_SP, adv={"flow": "xtls-rprx-vision"},
                           meta={"domain": "cert-only.example.com"})
        outbound, _ = links.parse_link(
            gen_client.share_link(node, "198.51.100.7"))
        self.assertEqual(outbound["settings"]["address"], "198.51.100.7")

    def test_reject_singbox_protocols(self):
        for scheme in ("tuic", "anytls", "naive"):
            with self.assertRaises(ValidationError):
                links.parse_link(f"{scheme}://pass@host:443#x")

    def test_reject_allow_insecure_and_ss_plugin(self):
        with self.assertRaises(ValidationError):
            links.parse_link(
                f"vless://{UUID}@host:443?security=tls&allowInsecure=1#x")
        with self.assertRaises(ValidationError):
            links.parse_link(
                "ss://YWVzLTI1Ni1nY206cGFzcw@host:8388"
                "?plugin=obfs-local#x")

    def test_parse_subscription_text_base64_and_lines(self):
        import base64
        link = gen_client.share_link(CASES[0], "203.0.113.10")
        text = base64.b64encode((link + "\n").encode()).decode()
        parsed, errors = links.parse_links_text(text)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(errors, [])
        parsed, errors = links.parse_links_text(link + "\nnot-a-link\n")
        self.assertEqual(len(parsed), 1)
        self.assertEqual(len(errors), 1)


if __name__ == "__main__":
    unittest.main()


class TestMlkemEncryptionRoundtrip(unittest.TestCase):
    def test_full_length_encryption_segment_preserved(self):
        # 真实 ML-KEM 段长 1579 字符且含 -_，链接生成/解析不得截断或改写
        seg = ("Ab3-_xY9" * 198)[:1579]
        enc = f"mlkem768x25519plus.native.0rtt.{seg}"
        node = server_node("vless", "raw", "reality", {"uuid": UUID},
                           sp=REALITY_SP,
                           adv={"flow": "xtls-rprx-vision",
                                "encryption": enc})
        link = gen_client.share_link(node, "203.0.113.10")
        outbound, _ = links.parse_link(link)
        self.assertEqual(outbound["settings"]["encryption"], enc)
        self.assertEqual(len(outbound["settings"]["encryption"]), 1610)
