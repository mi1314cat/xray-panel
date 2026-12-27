import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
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
