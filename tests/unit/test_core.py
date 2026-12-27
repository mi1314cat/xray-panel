import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import gen_client, gen_server, presets, validate  # noqa: E402
from xcore.errors import UsageError, ValidationError  # noqa: E402


class TestValidate(unittest.TestCase):
    def base(self, **kw):
        p = {"protocol": "vless", "transport": "raw", "security": "reality",
             "reality_target": "example.com:443", "server_names": ["example.com"],
             "flow": "xtls-rprx-vision"}
        p.update(kw)
        return p

    def test_reality_ws_rejected(self):
        with self.assertRaises(ValidationError) as cm:
            validate.validate_combo(self.base(transport="websocket"))
        self.assertEqual(cm.exception.exit_code, 3)

    def test_vision_xhttp_rejected(self):
        with self.assertRaises(ValidationError):
            validate.validate_combo(self.base(transport="xhttp"))

    def test_fallback_encryption_mutex(self):
        with self.assertRaises(ValidationError) as cm:
            validate.validate_combo(self.base(fallbacks=True,
                                              vless_encryption=True))
        self.assertEqual(cm.exception.code, "FALLBACK_ENCRYPTION_MUTEX")

    def test_plaintext_vless_rejected(self):
        with self.assertRaises(ValidationError):
            validate.validate_combo(self.base(security="none", flow=""))

    def test_missing_reality_target_usage(self):
        with self.assertRaises(UsageError) as cm:
            validate.validate_combo(self.base(reality_target=None))
        self.assertEqual(cm.exception.exit_code, 2)

    def test_unimplemented_combo(self):
        with self.assertRaises(ValidationError) as cm:
            validate.validate_combo({"protocol": "vmess", "transport": "raw",
                                     "security": "reality",
                                     "reality_target": "example.com",
                                     "server_names": ["example.com"]})
        self.assertEqual(cm.exception.code, "PROTOCOL_SECURITY")

    def test_port_too_low(self):
        with tempfile.TemporaryDirectory() as td:
            os.environ["XCORE_SERVER_ROOT"] = td
            with self.assertRaises(ValidationError):
                validate.validate_port(443)


class TestGenerate(unittest.TestCase):
    def node(self):
        return {
            "id": "n-test-1", "name": "t", "protocol": "vless",
            "transport": "raw", "security": "reality", "listen": "0.0.0.0",
            "port": 20001, "credentials": {"uuid": "11111111-1111-4111-8111-111111111111"},
            "transport_params": {},
            "security_params": {"reality": {
                "target": "example.com:443", "server_names": ["example.com"],
                "private_key": "priv", "public_key": "pub",
                "short_ids": ["abcd1234"]}},
            "advanced": {"flow": "xtls-rprx-vision"}, "meta": {},
        }

    def test_server_fragment_new_style(self):
        frag = gen_server.inbound_fragment(self.node())
        inbound = frag["inbounds"][0]
        self.assertEqual(inbound["streamSettings"]["method"], "raw")
        self.assertEqual(inbound["settings"]["decryption"], "none")
        self.assertIn("users", inbound["settings"])
        self.assertEqual(
            inbound["streamSettings"]["realitySettings"]["target"],
            "example.com:443")

    def test_client_outbound_no_target(self):
        out = gen_client.outbound(self.node(), "203.0.113.10")
        self.assertNotIn("target", out["streamSettings"]["realitySettings"])
        link = gen_client.share_link(self.node(), "203.0.113.10")
        self.assertTrue(link.startswith("vless://"))
        self.assertIn("pbk=pub", link)

    def test_presets_have_scene(self):
        for p in presets.list_presets():
            self.assertTrue(p["scene"])
            self.assertTrue(p["source"])


if __name__ == "__main__":
    unittest.main()
