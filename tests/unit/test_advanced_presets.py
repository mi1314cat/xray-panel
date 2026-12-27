"""任务 V：exposure/默认监听不写死、一键选择、高级参数生成。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import gen_client, gen_server, presets, validate  # noqa: E402
from xcore.errors import XCoreError  # noqa: E402


def node(**kw):
    base = {"id": "n-test", "name": "t", "protocol": "vless",
            "transport": "xhttp", "security": "tls", "port": 20000,
            "listen": "0.0.0.0", "entry": "direct",
            "credentials": {"uuid": "11111111-2222-3333-4444-555555555555"},
            "transport_params": {"path": "/abc", "host": "",
                                 "xhttp_mode": "stream-up"},
            "security_params": {"sni": "example.com",
                                 "cert_file": "/tmp/c.pem",
                                 "key_file": "/tmp/k.pem"},
            "advanced": {"flow": "", "params": {}},
            "meta": {"domain": "example.com",
                     "public_host": "203.0.113.10",
                     "cert_file": "/tmp/c.pem", "key_file": "/tmp/k.pem"}}
    base.update(kw)
    return base


class TestExposureSelection(unittest.TestCase):
    def test_every_preset_has_exposure_and_default_listen(self):
        for p in presets.list_presets():
            self.assertIn(p["exposure"], presets.EXPOSURES, p["name"])
            self.assertIn(p["default_listen"], ("0.0.0.0", "127.0.0.1"))

    def test_loopback_and_tunnel_defaults(self):
        for name in ("socks-noauth", "http-noauth", "socks-tls",
                     "http-tls"):
            p = presets.get_preset(name)
            self.assertEqual(p["exposure"], "loopback")
            self.assertEqual(p["default_listen"], "127.0.0.1")
        p = presets.get_preset("vless-ws-tls-ech")
        self.assertEqual(p["exposure"], "tunnel")
        self.assertEqual(p["default_listen"], "127.0.0.1")

    def test_all_public_is_recommended_set(self):
        selected, warnings = presets.select_presets(all_public=True)
        names = [p["name"] for p in selected]
        self.assertIn("vless-reality-vision-pq", names)
        self.assertIn("vless-xhttp-reality-stream-up", names)
        self.assertNotIn("socks-noauth", names)
        self.assertNotIn("vless-ws-tls-ech", names)
        self.assertTrue(all(p["recommended"] for p in selected))

    def test_tier_exposure_union_dedup(self):
        selected, _ = presets.select_presets(
            tiers=["compat"], exposures=["loopback"])
        names = [p["name"] for p in selected]
        self.assertEqual(len(names), len(set(names)))
        self.assertIn("socks-noauth", names)
        self.assertIn("vless-ws-tls", names)

    def test_fallback_mutual_exclusion(self):
        with self.assertRaises(ValueError):
            presets.select_presets(names=[
                "vless-tls-fallback-8443", "trojan-tls-fallback-8443"])

    def test_unknown_selection(self):
        with self.assertRaises(ValueError):
            presets.select_presets(tiers=["nope"])
        with self.assertRaises(ValueError):
            presets.select_presets(exposures=["nope"])


class TestAdvancedParams(unittest.TestCase):
    def test_xhttp_extra_and_download_settings(self):
        n = node()
        n["advanced"]["params"] = {
            "xhttp_padding": "100-1000",
            "xhttp_xmux_max_concurrency": "1",
            "xhttp_download_address": "198.51.100.20",
            "xhttp_download_port": 443,
            "xhttp_download_sni": "cdn.example.com",
            "fingerprint": "firefox"}
        out = gen_client.outbound(n)
        extra = out["streamSettings"]["xhttpSettings"]["extra"]
        self.assertEqual(extra["xPaddingBytes"], "100-1000")
        self.assertEqual(extra["xmux"]["maxConcurrency"], 1)
        # xmux 任一项填值须补全官方默认
        self.assertEqual(extra["xmux"]["hMaxRequestTimes"], "600-900")
        dl = extra["downloadSettings"]
        self.assertEqual(dl["network"], "xhttp")
        self.assertEqual(dl["address"], "198.51.100.20")
        self.assertEqual(dl["xhttpSettings"]["path"], "/abc")
        self.assertEqual(dl["tlsSettings"]["serverName"],
                         "cdn.example.com")
        self.assertEqual(out["streamSettings"]["tlsSettings"]
                         ["fingerprint"], "firefox")

    def test_xhttp_server_extra_excludes_client_fields(self):
        n = node()
        n["advanced"]["params"] = {
            "xhttp_padding": "100-1000", "xhttp_no_sse_header": True,
            "xhttp_sc_max_buffered_posts": 30,
            "xhttp_xmux_max_concurrency": "1"}
        frag = gen_server.inbound_fragment(n)["inbounds"][0]
        extra = frag["streamSettings"]["xhttpSettings"]["extra"]
        self.assertTrue(extra["noSSEHeader"])
        self.assertNotIn("xmux", extra)

    def test_hysteria_finalmask_swap(self):
        n = node(protocol="hysteria", transport="hysteria",
                 credentials={"password": "secret"})
        n["advanced"]["params"] = {"hy_congestion": "brutal",
                                   "hy_up_mbps": 50, "hy_down_mbps": 200,
                                   "hy_udp_idle_timeout": 120}
        frag = gen_server.inbound_fragment(n)["inbounds"][0]
        qp = frag["streamSettings"]["finalmask"]["quicParams"]
        self.assertEqual(qp["congestion"], "brutal")
        self.assertEqual(qp["brutalUp"], "200 mbps")  # 服务端发送=客户端下载
        self.assertEqual(frag["streamSettings"]["hysteriaSettings"]
                         ["udpIdleTimeout"], 120)
        out = gen_client.outbound(n)
        qp = out["streamSettings"]["finalmask"]["quicParams"]
        self.assertEqual(qp["brutalUp"], "50 mbps")

    def test_validate_advanced_combos(self):
        base = {"protocol": "vless", "transport": "raw",
                "security": "reality", "reality_target": "example.com",
                "server_names": ["example.com"]}
        with self.assertRaises(XCoreError):
            validate.validate_combo({**base, "xhttp_padding": "1-2"})
        with self.assertRaises(XCoreError):
            validate.validate_combo({**base, "fingerprint": "netscape"})
        p = validate.validate_combo({**base, "spider_x": "/",
                                     "fingerprint": "safari"})
        self.assertEqual(p["spider_x"], "/")

    def test_noauth_public_needs_yes_not_hard_reject(self):
        base = {"protocol": "socks", "transport": "raw",
                "security": "none", "auth": False, "listen": "0.0.0.0"}
        with self.assertRaises(XCoreError) as ctx:
            validate.validate_combo(dict(base))
        self.assertEqual(ctx.exception.code, "NEED_YES")
        p = validate.validate_combo({**base, "yes": True})
        self.assertTrue(p["listen_public"])


if __name__ == "__main__":
    unittest.main()
