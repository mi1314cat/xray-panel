"""Share adapter: admin/public base split, state, ttl, error mapping."""
import os, sys, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from xcore.errors import ValidationError, RuntimeFailure  # noqa: E402
from xcore.server import share  # noqa: E402

CLEAN = {k: "" for k in ("XCORE_SHARE_ADMIN_URL", "XCORE_SHARE_SERVICE_URL",
                         "XCORE_SHARE_PUBLIC_BASE", "SHARE_PUBLIC_BASE")}

class AdapterTests(unittest.TestCase):
    def env(self, **kw):
        d = dict(CLEAN); d.update(kw)
        d["XCORE_SHARE_ENV_FILE"] = "/nonexistent/env"
        d["XCORE_SHARE_PORT_FILE"] = "/nonexistent/port"
        return mock.patch.dict(os.environ, d)

    def test_admin_non_loopback_hard_error(self):
        with self.env(XCORE_SHARE_SERVICE_URL="https://share.example.com"):
            with self.assertRaises(ValidationError) as cm:
                share.admin_base()
            self.assertEqual(cm.exception.code, "SHARE_ADMIN_URL_NOT_LOOPBACK")

    def test_public_base_discovery_and_url(self):
        with self.env(XCORE_SHARE_PUBLIC_BASE="https://share.example.com/"):
            self.assertEqual(share.public_base(), "https://share.example.com")
            rec = {"token": "a" * 32, "provider": "xray", "state": "expired",
                   "enabled": True, "max_uses": 3, "used_count": 3,
                   "url_path": "/share/" + "a" * 32, "url": "", "meta": {}}
            out = share._public(rec)
            self.assertEqual(out["state"], "expired")
            self.assertEqual(out["status"], "expired")
            self.assertEqual(out["remaining_uses"], 0)
            self.assertTrue(out["url"].startswith("https://share.example.com/share/"))
            self.assertFalse(out["url_is_loopback"])

    def test_public_base_invalid(self):
        with self.env(XCORE_SHARE_PUBLIC_BASE="http://share.example.com"):
            with self.assertRaises(ValidationError):
                share.public_base()

    def test_state_four_states_and_remaining(self):
        with self.env():
            for state in ("active", "disabled", "expired", "used_up"):
                out = share._public({"token": "b" * 32, "state": state,
                                     "max_uses": 0, "used_count": 0,
                                     "meta": {}})
                self.assertEqual(out["state"], state)
                self.assertIsNone(out["remaining_uses"])
                self.assertTrue(out["url_is_loopback"])

    def test_tiny_ttl_rejected_not_permanent(self):
        with self.env():
            with self.assertRaises(ValidationError):
                share.create_share(node_ids=["n-1"], ttl_hours=0.0001)

if __name__ == "__main__":
    unittest.main()
