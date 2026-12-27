"""VLESS ENC 默认全开（回落档唯一例外）+ --no-vless-encryption 可关。"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import presets, validate  # noqa: E402
from xcore.cli_common import _normalize_node_opts, parse_opts  # noqa: E402
from xcore.cli_common import NODE_FLAG_OPTS, NODE_VALUE_OPTS  # noqa: E402
from xcore.errors import UsageError  # noqa: E402
from xcore.server import nodes  # noqa: E402


class TestEncPresetDefaults(unittest.TestCase):
    def test_all_vless_presets_enc_on_except_fallback(self):
        for p in presets.list_presets():
            if p["protocol"] != "vless":
                self.assertFalse(p.get("vless_encryption"), p["name"])
            elif p["name"] == "vless-tls-fallback-8443":
                self.assertFalse(p.get("vless_encryption"))
                self.assertIn("ENC", p["risk"])
            else:
                self.assertTrue(p.get("vless_encryption"), p["name"])

    def test_all_presets_validate_with_enc_defaults(self):
        with tempfile.TemporaryDirectory() as td:
            cert = Path(td) / "c.pem"
            key = Path(td) / "k.pem"
            cert.write_text("x")
            key.write_text("x")
            for p in presets.list_presets():
                params = nodes.resolve_params({
                    "preset": p["name"], "domain": "example.com",
                    "cert_file": str(cert), "key_file": str(key),
                    "reality_target": "example.com",
                    "server_names": "example.com", "yes": True})
                validate.validate_combo(params)  # 不抛即组合合法

    def test_explicit_vless_defaults_enc_on(self):
        params = nodes.resolve_params({
            "protocol": "vless", "transport": "websocket",
            "security": "tls"})
        self.assertTrue(params["vless_encryption"])

    def test_explicit_fallback_keeps_enc_off(self):
        params = nodes.resolve_params({
            "protocol": "vless", "transport": "raw", "security": "tls",
            "fallbacks": True})
        self.assertFalse(params.get("vless_encryption"))

    def test_no_enc_flag_turns_off(self):
        opts, _ = parse_opts(["--preset", "vless-reality-vision",
                              "--no-vless-encryption"],
                             NODE_VALUE_OPTS, NODE_FLAG_OPTS)
        opts = _normalize_node_opts(opts)
        self.assertIs(opts["vless_encryption"], False)
        params = nodes.resolve_params(opts)
        self.assertIs(params["vless_encryption"], False)

    def test_enc_flags_conflict(self):
        opts, _ = parse_opts(["--vless-encryption",
                              "--no-vless-encryption"],
                             NODE_VALUE_OPTS, NODE_FLAG_OPTS)
        with self.assertRaises(UsageError):
            _normalize_node_opts(opts)


if __name__ == "__main__":
    unittest.main()
