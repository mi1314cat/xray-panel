import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from xcore import kernel  # noqa: E402
from xcore.server import nodes as server_nodes  # noqa: E402
from xcore.client import dialer  # noqa: E402


def node(proto="vless", transport="websocket", security="tls",
         address="example.com", mode=None, use_browser="absent"):
    ss = {"method": transport, "security": security,
          "tlsSettings": {"serverName": address,
                          "echConfigList": "example.com+https://doh",
                          "fingerprint": "chrome"}}
    if transport == "websocket":
        ss["wsSettings"] = {"path": "/ws", "host": "cdn.example.net"}
    if transport == "xhttp":
        ss["xhttpSettings"] = {"path": "/xh", "mode": mode or "auto"}
    n = {"id": "n1", "name": "t",
         "outbound": {"protocol": proto,
                      "settings": {"address": address, "port": 443,
                                   "flow": "xtls-rprx-vision"},
                      "streamSettings": ss}}
    if use_browser != "absent":
        n["use_browser"] = use_browser
    return n


class DialerEligibleTest(unittest.TestCase):
    def test_ws_xhttp_vless_eligible(self):
        self.assertTrue(dialer.eligible(node())[0])
        self.assertTrue(dialer.eligible(node(transport="xhttp"))[0])

    def test_ineligible(self):
        for n in (node(proto="trojan"), node(transport="raw"),
                  node(security="reality"), node(address="1.2.3.4"),
                  node(transport="xhttp", mode="stream-up"),
                  node(transport="xhttp", mode="stream-one")):
            self.assertFalse(dialer.eligible(n)[0], n)

    def test_want_global_and_node_flag(self):
        on = {"enabled": True}
        self.assertTrue(dialer.want(node(), on))
        self.assertFalse(dialer.want(node(), {"enabled": False}))
        self.assertFalse(dialer.want(node(use_browser=False), on))
        self.assertFalse(dialer.want(node(transport="raw"), on))

    def test_adapt_outbound(self):
        proxy = copy.deepcopy(node()["outbound"])
        dialer.adapt_outbound(proxy)
        self.assertNotIn("flow", proxy["settings"])
        tls = proxy["streamSettings"]["tlsSettings"]
        self.assertNotIn("echConfigList", tls)
        self.assertNotIn("fingerprint", tls)
        ws = proxy["streamSettings"]["wsSettings"]
        self.assertEqual(ws["host"], "example.com")
        self.assertIn("ed=2048", ws["path"])
        self.assertTrue(proxy["mux"]["enabled"])


if __name__ == "__main__":
    unittest.main()


def _ech_config_list(public_name):
    import base64
    name = public_name.encode()
    contents = (bytes([7]) + (0x0020).to_bytes(2, "big")
                + (32).to_bytes(2, "big") + b"\x01" * 32
                + (4).to_bytes(2, "big") + b"\x00\x01\x00\x01"
                + bytes([0, len(name)]) + name + (0).to_bytes(2, "big"))
    config = (0xFE0D).to_bytes(2, "big") + len(contents).to_bytes(2, "big") + contents
    return base64.b64encode(len(config).to_bytes(2, "big") + config).decode()


class EchPublicNameTest(unittest.TestCase):
    def test_parse_public_name(self):
        self.assertEqual(
            kernel.ech_public_name(_ech_config_list("cloudflare-ech.com")),
            "cloudflare-ech.com")
        self.assertEqual(
            kernel.ech_public_name(_ech_config_list("node.example.com")),
            "node.example.com")
        self.assertIsNone(kernel.ech_public_name("cfglist"))
        self.assertIsNone(kernel.ech_public_name(""))
        self.assertEqual(kernel.DEFAULT_ECH_PUBLIC_NAME, "cloudflare-ech.com")

    def test_host_map_warning_text(self):
        self.assertIn("SNI 明文", dialer.HOST_MAP_WARNING)
        self.assertIn("ECH 不生效", dialer.HOST_MAP_WARNING)


class EchMigrationTest(unittest.TestCase):
    def test_old_public_name_equals_domain_regenerates(self):
        old = {"security_params": {
            "ech_config_list": _ech_config_list("node.example.com")}}
        orig = kernel.ech_pair
        kernel.ech_pair = lambda server_name=None: (
            _ech_config_list("cloudflare-ech.com"), "newkeys")
        try:
            cred, public = server_nodes._ensure_extras(
                {"ech_server_keys": "oldkeys"},
                {"ech": True, "domain": "node.example.com"}, old)
        finally:
            kernel.ech_pair = orig
        self.assertEqual(cred["ech_server_keys"], "newkeys")
        self.assertEqual(public["ech_public_name"], "cloudflare-ech.com")

    def test_good_public_name_kept(self):
        old = {"security_params": {
            "ech_config_list": _ech_config_list("cloudflare-ech.com")}}
        cred, public = server_nodes._ensure_extras(
            {"ech_server_keys": "oldkeys"},
            {"ech": True, "domain": "node.example.com"}, old)
        self.assertEqual(cred["ech_server_keys"], "oldkeys")
        self.assertEqual(public["ech_public_name"], "cloudflare-ech.com")
