"""TLS 证书/SNI 匹配校验：不匹配自动选对证书，选不到明确报错。

回归：节点 SNI 与证书域名不一致（如 SNI=site-b 但证书 site-a、
或 SNI 为已失效域名但证书为另一域名）时曾静默生成不可用节点。
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import validate  # noqa: E402
from xcore.errors import ValidationError  # noqa: E402


def make_cert(directory, domain):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    cert, key = directory / "fullchain.pem", directory / "privkey.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", str(key), "-out", str(cert), "-days", "2", "-nodes",
         "-subj", f"/CN={domain}",
         "-addext", f"subjectAltName=DNS:{domain}"],
        capture_output=True, timeout=60, check=True)
    return str(cert), str(key)


@unittest.skipUnless(
    subprocess.run(["openssl", "version"], capture_output=True).returncode == 0,
    "需要 openssl")
class TestValidateTlsCert(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.site_a = make_cert(root / "site-a.example.com",
                                "site-a.example.com")
        self.site_b = make_cert(root / "site-b.example.com",
                                 "site-b.example.com")
        # 自动选证搜索范围限定在临时目录，不碰真实证书目录
        env = mock.patch.dict(os.environ,
                              {"XCORE_CERT_DIRS": str(root)})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(self.td.cleanup)

    def params(self, **kw):
        p = {"protocol": "vless", "transport": "xhttp", "security": "tls",
             "domain": "site-a.example.com", "sni": "site-a.example.com",
             "cert_file": self.site_a[0], "key_file": self.site_a[1],
             "cdn": False}
        p.update(kw)
        return p

    def test_matching_cert_passes(self):
        p = validate.validate_tls_cert(self.params())
        self.assertNotIn("cert_auto_selected", p)

    def test_mismatch_auto_selects_matching_cert(self):
        # SNI=site-b 但给了 site-a 证书 -> 自动换 site-b 证书
        p = validate.validate_tls_cert(self.params(
            domain="site-b.example.com", sni="site-b.example.com"))
        self.assertEqual(p["cert_file"], self.site_b[0])
        self.assertEqual(p["key_file"], self.site_b[1])
        self.assertEqual(p["cert_auto_selected"]["for_domain"],
                         "site-b.example.com")

    def test_mismatch_without_candidate_errors(self):
        # SNI 是已死域名、无对应证书 -> 明确报错，不静默生成
        with self.assertRaises(ValidationError) as ctx:
            validate.validate_tls_cert(self.params(
                domain="site-b.example.com",
                sni="dead.example.com",
                cert_file=self.site_b[0], key_file=self.site_b[1]))
        self.assertIn("dead.example.com", str(ctx.exception))
        self.assertEqual(ctx.exception.code, "CERT_DOMAIN_MISMATCH")

    def test_cdn_edge_sni_checks_origin_domain_cert(self):
        # CDN 模式 SNI=边缘域名、domain=源站域名：源站证书与
        # domain 匹配即通过（客户端验边缘证书）
        p = validate.validate_tls_cert(self.params(
            sni="tunnel.example.com", cdn=True))
        self.assertNotIn("cert_auto_selected", p)

    def test_non_tls_skips(self):
        p = validate.validate_tls_cert(
            {"security": "reality", "sni": "www.microsoft.com"})
        self.assertEqual(p["security"], "reality")


if __name__ == "__main__":
    unittest.main()
