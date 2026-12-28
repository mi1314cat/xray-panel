"""阶段2B：cert.py + nginx_insert.py 单元测试。

nginx -t 用注入 fake（XCORE_NGINX_TEST_CMD / test_cmd 参数）；
证书用 openssl 自签临时证书（过期证书用 openssl ca -startdate/-enddate 造）。
"""
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from xcore import cert, nginx_insert  # noqa: E402
from xcore.errors import (NotFoundError, RuntimeFailure, UsageError,  # noqa: E402
                          ValidationError)

DOMAIN = "example.com"

SITE = """\
# RN 形态：444 默认块 + 80 跳转 + 域名 TLS 块（Memos location /）同文件
server {
    listen 80 default_server;
    server_name _;
    return 444;
}
server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    http2 on;
    server_name example.com;
    ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8023;
        proxy_set_header Host $host;
    }
}
"""


def _sh(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


class EnvIsolated(unittest.TestCase):
    KEYS = ("XCORE_SERVER_ROOT", "XCORE_CERT_DIRS", "XCORE_ACME_SH",
            "XCORE_CERTBOT", "XCORE_LETSENCRYPT_LIVE", "XCORE_OPENSSL",
            "XCORE_NGINX_TEST_CMD", "XCORE_NGINX_RELOAD_CMD",
            "XCORE_NGINX_CONF_ROOTS", "HOME", "PATH")

    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in self.KEYS}
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        os.environ["XCORE_SERVER_ROOT"] = str(self.root / "server")
        os.environ["HOME"] = str(self.root / "home")
        (self.root / "home").mkdir()
        for k in self.KEYS:
            if k not in ("XCORE_SERVER_ROOT", "HOME", "PATH"):
                os.environ.pop(k, None)

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.td.cleanup()


# ------------------------------------------------------------------ nginx
class TestNginxInsert(EnvIsolated):
    def setUp(self):
        super().setUp()
        self.site_dir = self.root / "sites"
        self.site_dir.mkdir()
        # 无 .conf 后缀：验证不依赖后缀猜测（弱点②的目录扫描面）
        self.site = self.site_dir / "example-site"
        self.site.write_text(SITE)
        self.fake = self.root / "fake-nginx-t.sh"
        # fake nginx -t：站点含 FAILME 标记则失败（测后置回滚）
        self.fake.write_text(
            "#!/bin/sh\n"
            f"if grep -q FAILME {self.site}; then echo 'fake emerg' >&2; exit 1; fi\n"
            "echo 'syntax is ok'\nexit 0\n")
        self.fake.chmod(0o755)
        self.reload_log = self.root / "reload.log"
        self.fake_reload = self.root / "fake-reload.sh"
        self.fake_reload.write_text(
            f"#!/bin/sh\necho reload >> {self.reload_log}\nexit 0\n")
        self.fake_reload.chmod(0o755)
        os.environ["XCORE_NGINX_TEST_CMD"] = str(self.fake)
        os.environ["XCORE_NGINX_RELOAD_CMD"] = str(self.fake_reload)
        self.kw = dict(conf_roots=[str(self.site_dir)])

    def read(self):
        return self.site.read_text()

    def test_insert_picks_tls_block_not_444_or_redirect(self):
        res = nginx_insert.insert(DOMAIN, "/x-abc123", 19001,
                                  transport="xhttp", **self.kw)
        self.assertTrue(res["changed"])
        self.assertTrue(res["reloaded"])
        text = self.read()
        # 标记新形态，tag=域名|路径
        self.assertIn(f"# >>> x-core BEGIN {DOMAIN}|/x-abc123 >>>", text)
        self.assertIn(f"# <<< x-core END {DOMAIN}|/x-abc123 <<<", text)
        # xhttp 用 grpc_pass
        self.assertIn("grpc_pass grpc://127.0.0.1:19001;", text)
        # 插入点在 TLS 块内（ssl_certificate 之后、Memos location 之后）
        self.assertGreater(text.index("x-core BEGIN"),
                           text.index("ssl_certificate"))
        self.assertGreater(text.index("x-core BEGIN"),
                           text.index("127.0.0.1:8023"))
        # Memos location 原样保留；444/301 块未动
        self.assertIn("proxy_pass http://127.0.0.1:8023;", text)
        self.assertIn("return 444;", text)
        # 备份存在
        self.assertTrue(Path(str(self.site) + ".x-core-bak").exists())
        self.assertIn("reload", self.reload_log.read_text())

    def test_insert_websocket_proxy_pass_upgrade(self):
        nginx_insert.insert(DOMAIN, "/ws-path", 19002,
                            transport="websocket", **self.kw)
        text = self.read()
        self.assertIn("proxy_pass http://127.0.0.1:19002;", text)
        self.assertIn("proxy_set_header Upgrade $http_upgrade;", text)
        self.assertIn("proxy_buffering off;", text)
        self.assertIn("proxy_request_buffering off;", text)
        self.assertIn("proxy_read_timeout 300s;", text)

    def test_idempotent_unchanged_zero_write(self):
        nginx_insert.insert(DOMAIN, "/x-abc123", 19001, **self.kw)
        before = self.site.read_bytes()
        mtime = self.site.stat().st_mtime_ns
        bak_mtime = Path(str(self.site) + ".x-core-bak").stat().st_mtime_ns
        res = nginx_insert.insert(DOMAIN, "/x-abc123", 19001, **self.kw)
        self.assertTrue(res["unchanged"])
        self.assertFalse(res["changed"])
        self.assertEqual(self.site.read_bytes(), before)
        self.assertEqual(self.site.stat().st_mtime_ns, mtime)
        self.assertEqual(
            Path(str(self.site) + ".x-core-bak").stat().st_mtime_ns, bak_mtime)
        # 只 reload 了一次（第一次）
        self.assertEqual(self.reload_log.read_text().count("reload"), 1)

    def test_update_same_tag_replaces_port(self):
        nginx_insert.insert(DOMAIN, "/x-abc123", 19001, **self.kw)
        res = nginx_insert.insert(DOMAIN, "/x-abc123", 19099, **self.kw)
        self.assertTrue(res["changed"])
        text = self.read()
        self.assertIn("grpc_pass grpc://127.0.0.1:19099;", text)
        self.assertNotIn("19001", text)
        self.assertEqual(text.count("x-core BEGIN"), 1)

    def test_location_conflict_with_memos_root(self):
        with self.assertRaises(ValidationError) as cm:
            nginx_insert.insert(DOMAIN, "/", 19001, **self.kw)
        self.assertEqual(cm.exception.code, "NGINX_LOCATION_CONFLICT")
        self.assertEqual(cm.exception.exit_code, 3)
        self.assertEqual(self.read(), SITE)  # 未改动

    def test_remove_and_remove_absent_zero_write(self):
        nginx_insert.insert(DOMAIN, "/x-abc123", 19001, **self.kw)
        nginx_insert.insert(DOMAIN, "/x-def456", 19002, **self.kw)
        res = nginx_insert.remove(DOMAIN, "/x-abc123", **self.kw)
        self.assertTrue(res["changed"])
        self.assertNotIn("/x-abc123", self.read())
        self.assertIn("/x-def456", self.read())  # 不连坐
        before = self.site.read_bytes()
        res2 = nginx_insert.remove(DOMAIN, "/x-abc123", **self.kw)
        self.assertFalse(res2["found"])
        self.assertTrue(res2["unchanged"])
        self.assertEqual(self.site.read_bytes(), before)
        # path=None 摘全部
        res3 = nginx_insert.remove(DOMAIN, **self.kw)
        self.assertTrue(res3["changed"])
        self.assertNotIn("x-core BEGIN", self.read())
        self.assertIn("proxy_pass http://127.0.0.1:8023;", self.read())

    def test_list_and_orphan_check(self):
        # 起一个真监听端口测 port_listening
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        live_port = srv.getsockname()[1]
        if live_port < 1024:
            self.skipTest("临时端口 <1024")
        try:
            nginx_insert.insert(DOMAIN, "/live", live_port, **self.kw)
            nginx_insert.insert(DOMAIN, "/dead", 19999, **self.kw)
            listing = nginx_insert.list_inserts(**self.kw)
            self.assertEqual(listing["count"], 2)
            by_path = {i["path"]: i for i in listing["inserts"]}
            self.assertEqual(by_path["/live"]["upstream_port"], live_port)
            self.assertEqual(by_path["/dead"]["tag"], f"{DOMAIN}|/dead")

            report = nginx_insert.check(
                live_tags=[f"{DOMAIN}|/live"], **self.kw)
            self.assertFalse(report["ok"])
            self.assertEqual(len(report["orphans"]), 1)
            self.assertEqual(report["orphans"][0]["path"], "/dead")
            self.assertEqual(report["orphans"][0]["status"],
                             "orphan_and_port_dead")
            live_item = [i for i in report["inserts"]
                         if i["path"] == "/live"][0]
            self.assertTrue(live_item["port_listening"])
            self.assertEqual(live_item["status"], "ok")
            # 只报告未删
            self.assertIn("/dead", self.read())
            # prune 显式才删
            report2 = nginx_insert.check(
                live_tags=[f"{DOMAIN}|/live"], prune=True, **self.kw)
            self.assertEqual(len(report2["pruned"]), 1)
            self.assertNotIn("/dead", self.read())
            self.assertIn("/live", self.read())
        finally:
            srv.close()

    def test_check_without_live_set_no_orphan_claim(self):
        nginx_insert.insert(DOMAIN, "/dead", 19999, **self.kw)
        report = nginx_insert.check(**self.kw)
        self.assertIsNone(report["inserts"][0]["orphan"])
        self.assertEqual(report["inserts"][0]["status"], "port_not_listening")
        with self.assertRaises(UsageError):
            nginx_insert.check(prune=True, **self.kw)

    def test_validation_unavailable_refuses_by_default(self):
        with self.assertRaises(RuntimeFailure) as cm:
            nginx_insert.insert(DOMAIN, "/x-1", 19001,
                                test_cmd="/nonexistent/nginx-t", **self.kw)
        self.assertEqual(cm.exception.code, "NGINX_VALIDATION_UNAVAILABLE")
        self.assertEqual(cm.exception.exit_code, 1)
        self.assertEqual(self.read(), SITE)
        # 显式 require_check=False 才放行并告警
        res = nginx_insert.insert(DOMAIN, "/x-1", 19001,
                                  test_cmd="/nonexistent/nginx-t",
                                  require_check=False, **self.kw)
        self.assertTrue(res["changed"])
        self.assertTrue(any("未经校验" in w for w in res["warnings"]))

    def test_precheck_failure_no_write(self):
        bad = self.root / "bad-t.sh"
        bad.write_text("#!/bin/sh\necho emerg >&2\nexit 1\n")
        bad.chmod(0o755)
        with self.assertRaises(ValidationError) as cm:
            nginx_insert.insert(DOMAIN, "/x-1", 19001,
                                test_cmd=str(bad), **self.kw)
        self.assertEqual(cm.exception.code, "NGINX_PRECHECK_FAILED")
        self.assertEqual(self.read(), SITE)

    def test_postcheck_failure_rolls_back(self):
        with self.assertRaises(RuntimeFailure) as cm:
            nginx_insert.insert(DOMAIN, "/FAILME", 19001, **self.kw)
        self.assertEqual(cm.exception.code,
                         "NGINX_POSTCHECK_FAILED_ROLLED_BACK")
        self.assertEqual(self.read(), SITE)  # 已回滚
        self.assertEqual(cm.exception.detail["rollback_recheck"]["status"], "ok")

    def test_unknown_domain_lists_blocks(self):
        with self.assertRaises(NotFoundError) as cm:
            nginx_insert.insert("other.example.com", "/x-1", 19001, **self.kw)
        self.assertEqual(cm.exception.exit_code, 4)
        names = [n for b in cm.exception.detail["blocks"]
                 for n in b["server_names"]]
        self.assertIn(DOMAIN, names)  # 全部块的 server_name 都扫到了

    def test_find_site_scans_all_blocks_in_file(self):
        # 域名块不是文件第一个 server_name（旧 find_site 弱点场景）
        other = self.site_dir / "aaa-first"
        other.write_text(
            "server {\n listen 443 ssl;\n server_name first.example.com;\n"
            " location / { return 200; }\n}\n"
            "server {\n listen 443 ssl;\n server_name second.example.com;\n"
            " location / { return 200; }\n}\n")
        res = nginx_insert.insert("second.example.com", "/tun", 19003,
                                  **self.kw)
        self.assertTrue(res["changed"])
        text = other.read_text()
        self.assertGreater(text.index("second.example.com|/tun"),
                           text.index("server_name second.example.com"))

    def test_legacy_marker_recognized_and_migrated(self):
        legacy = SITE.replace(
            "    location / {",
            f"    # >>> xray-core BEGIN {DOMAIN}|/old >>>\n"
            "    location /old {\n"
            "        grpc_pass grpc://127.0.0.1:19050;\n"
            "    }\n"
            f"    # <<< xray-core END {DOMAIN}|/old <<<\n"
            "    location / {")
        self.site.write_text(legacy)
        listing = nginx_insert.list_inserts(**self.kw)
        self.assertEqual(listing["count"], 1)
        self.assertEqual(listing["inserts"][0]["mark"], "xray-core")
        nginx_insert.insert(DOMAIN, "/old", 19051, **self.kw)
        text = self.read()
        self.assertNotIn("xray-core BEGIN", text)
        self.assertIn(f"x-core BEGIN {DOMAIN}|/old", text)
        self.assertIn("19051", text)
        self.assertNotIn("19050", text)

    def test_bad_params_exit_codes(self):
        with self.assertRaises(UsageError) as cm:
            nginx_insert.insert(DOMAIN, "/x", 19001, transport="raw", **self.kw)
        self.assertEqual(cm.exception.exit_code, 2)
        with self.assertRaises(ValidationError):
            nginx_insert.insert(DOMAIN, "/x", 443, **self.kw)

    def test_explicit_file_insert(self):
        res = nginx_insert.insert(DOMAIN, "/x-file", 19007,
                                  file=str(self.site))
        self.assertTrue(res["changed"])
        self.assertEqual(res["discovery"], "explicit-file")
        self.assertIn("/x-file", self.read())

    def test_dry_run(self):
        res = nginx_insert.insert(DOMAIN, "/x-dry", 19001, dry_run=True,
                                  **self.kw)
        self.assertTrue(res["would_change"])
        self.assertIn("/x-dry", res["diff"])
        self.assertEqual(self.read(), SITE)


class TestNginxPureHelpers(unittest.TestCase):
    def test_parse_nginx_T(self):
        text = ("# configuration file /etc/nginx/nginx.conf:\nhttp {}\n"
                "# configuration file /etc/nginx/conf.d/site-no-suffix:\n"
                "server {}\n# configuration file /etc/nginx/mime.types:\n")
        self.assertEqual(
            nginx_insert.parse_nginx_T(text),
            ["/etc/nginx/nginx.conf", "/etc/nginx/conf.d/site-no-suffix",
             "/etc/nginx/mime.types"])

    def test_mount_mapping(self):
        mounts = [{"Type": "bind", "Source": "/opt/panel/nginx/conf.d",
                   "Destination": "/etc/nginx/conf.d", "RW": True},
                  {"Type": "volume", "Source": "/var/lib/docker/volumes/certs/_data",
                   "Destination": "/etc/nginx/ssl", "RW": True}]
        write, persistence, mtype = nginx_insert.map_container_path(
            "/etc/nginx/conf.d/site1", mounts)
        self.assertEqual(write, "/opt/panel/nginx/conf.d/site1")
        self.assertEqual(persistence, "bind-mount")
        write, persistence, _ = nginx_insert.map_container_path(
            "/usr/local/nginx/conf/other", mounts)
        self.assertIsNone(write)
        self.assertEqual(persistence, "container-only")

    def test_select_container_multi(self):
        cands = [{"name": "nginx-a", "image": "nginx"},
                 {"name": "nginx-b", "image": "nginx"}]
        listening = {"nginx-a": ({80, 443}, "docker port"),
                     "nginx-b": (set(), "docker port")}
        name, _ = nginx_insert.select_container(
            cands, listening_fn=lambda n: listening[n])
        self.assertEqual(name, "nginx-a")
        # 两个都监听 / 都无法确认 -> 报错不猜
        both = {"nginx-a": ({80, 443}, "x"), "nginx-b": ({80, 443}, "x")}
        with self.assertRaises(ValidationError):
            nginx_insert.select_container(cands, listening_fn=lambda n: both[n])
        unknown = {"nginx-a": (None, "x"), "nginx-b": (None, "x")}
        with self.assertRaises(ValidationError):
            nginx_insert.select_container(
                cands, listening_fn=lambda n: unknown[n])


# ------------------------------------------------------------------ cert
def make_self_signed(dirpath, domain, days=60, san=True):
    dirpath = Path(dirpath)
    dirpath.mkdir(parents=True, exist_ok=True)
    cert_f, key_f = dirpath / "fullchain.pem", dirpath / "privkey.pem"
    argv = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_f), "-out", str(cert_f), "-days", str(days),
            "-subj", f"/CN={domain}"]
    if san:
        argv += ["-addext", f"subjectAltName=DNS:{domain},DNS:*.{domain}"]
    r = _sh(argv)
    assert r.returncode == 0, r.stderr
    return cert_f, key_f


def make_expired(dirpath, domain):
    """openssl ca -startdate/-enddate 造过期证书。"""
    dirpath = Path(dirpath)
    ca = dirpath / "ca"
    (ca / "newcerts").mkdir(parents=True)
    (ca / "index.txt").touch()
    (ca / "serial").write_text("1000\n")
    ca_cert, ca_key = make_self_signed(dirpath / "ca-root", "ca.example.com")
    cnf = dirpath / "ca.cnf"
    cnf.write_text(
        "[ca]\ndefault_ca=CA_default\n[CA_default]\n"
        f"dir={ca}\ndatabase=$dir/index.txt\nnew_certs_dir=$dir/newcerts\n"
        f"serial=$dir/serial\nprivate_key={ca_key}\ncertificate={ca_cert}\n"
        "default_md=sha256\npolicy=policy_any\n[policy_any]\n"
        "commonName=supplied\n[ext]\n"
        f"subjectAltName=DNS:{domain}\n")
    key_f = dirpath / "privkey.pem"
    csr = dirpath / "req.csr"
    r = _sh(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key_f), "-out", str(csr),
             "-subj", f"/CN={domain}"])
    assert r.returncode == 0, r.stderr
    cert_f = dirpath / "fullchain.pem"
    r = _sh(["openssl", "ca", "-batch", "-config", str(cnf), "-in", str(csr),
             "-out", str(cert_f), "-startdate", "20200101000000Z",
             "-enddate", "20210101000000Z", "-extfile", str(cnf),
             "-extensions", "ext"])
    assert r.returncode == 0, r.stderr
    return cert_f, key_f


@unittest.skipUnless(subprocess.run(["openssl", "version"],
                                    capture_output=True).returncode == 0,
                     "需要 openssl")
class TestCert(EnvIsolated):
    def setUp(self):
        super().setUp()
        self.cert_root = self.root / "certs"
        make_self_signed(self.cert_root / "example.com", "example.com")
        os.environ["XCORE_CERT_DIRS"] = str(self.cert_root)

    def test_list_certs(self):
        res = cert.list_certs()
        self.assertEqual(res["count"], 1)
        c = res["certs"][0]
        self.assertEqual(c["domain"], "example.com")
        self.assertIn("*.example.com", c["san"])
        self.assertTrue(c["key_file"].endswith("privkey.pem"))
        self.assertGreater(c["days_left"], 0)
        self.assertFalse(c["expired"])
        self.assertIsNotNone(c["issuer"])
        self.assertIsNotNone(c["not_after"])

    def test_list_certs_skips_unreadable_search_dir(self):
        # 非 root 用户：默认搜索根含他人 0700 目录时整表不能崩，
        # 无权限目录跳过并在 skipped_dirs 如实报告。
        locked = self.root / "locked"
        locked.mkdir()
        os.environ["XCORE_CERT_DIRS"] = f"{self.cert_root}:{locked}"
        real_access = os.access
        with unittest.mock.patch.object(
                cert.os, "access",
                side_effect=lambda p, m: False if str(p) == str(locked)
                else real_access(p, m)):
            res = cert.list_certs()
        self.assertEqual(res["count"], 1)
        self.assertEqual(res["skipped_dirs"], [str(locked)])

    def test_check_ok_and_wildcard(self):
        res = cert.check_cert(domain="example.com")
        self.assertTrue(res["ok"])
        self.assertTrue(res["key_paired"])
        res2 = cert.check_cert(domain="a.example.com",
                               cert_file=res["cert_file"],
                               key_file=res["key_file"])
        self.assertTrue(res2["ok"])

    def test_check_domain_mismatch(self):
        with self.assertRaises(ValidationError) as cm:
            cert.check_cert(domain="other.example.org",
                            cert_file=str(self.cert_root / "example.com"
                                          / "fullchain.pem"))
        self.assertEqual(cm.exception.code, "CERT_DOMAIN_MISMATCH")
        self.assertEqual(cm.exception.exit_code, 3)

    def test_check_not_found(self):
        with self.assertRaises(NotFoundError) as cm:
            # 注意 missing.example.com 会被 *.example.com 通配覆盖，故用 .org
            cert.check_cert(domain="missing.example.org")
        self.assertEqual(cm.exception.exit_code, 4)

    def test_check_expired(self):
        expired_dir = self.root / "expired"
        cert_f, key_f = make_expired(expired_dir, "expired.example.com")
        with self.assertRaises(ValidationError) as cm:
            cert.check_cert(domain="expired.example.com",
                            cert_file=str(cert_f), key_file=str(key_f))
        self.assertEqual(cm.exception.code, "CERT_EXPIRED")
        self.assertLess(cm.exception.detail["days_left"], 0)

    def test_check_key_mismatch(self):
        _c, other_key = make_self_signed(self.root / "other", "other.example.com")
        with self.assertRaises(ValidationError) as cm:
            cert.check_cert(
                domain="example.com",
                cert_file=str(self.cert_root / "example.com" / "fullchain.pem"),
                key_file=str(other_key))
        self.assertEqual(cm.exception.code, "CERT_KEY_MISMATCH")

    def test_self_signed_generate_and_reuse(self):
        res = cert.self_signed_cert("self.example.com", days=365)
        self.assertTrue(res["self_signed"])
        self.assertFalse(res["existing"])
        self.assertGreater(res["days_left"], 300)
        import stat as _stat
        mode = _stat.S_IMODE(os.stat(res["key_file"]).st_mode)
        self.assertEqual(mode, 0o600)
        checked = cert.check_cert(domain="self.example.com",
                                  cert_file=res["cert_file"],
                                  key_file=res["key_file"])
        self.assertTrue(checked["ok"])
        self.assertEqual(checked["cn"], "self.example.com")
        again = cert.self_signed_cert("self.example.com")
        self.assertTrue(again["existing"])  # 不覆盖已有可用证书
        forced = cert.self_signed_cert("self.example.com", force=True)
        self.assertFalse(forced["existing"])

    def test_no_acme_issue_or_renew_api(self):
        # 设计：证书只有查找已有与自签，无申请/续期
        self.assertFalse(hasattr(cert, "issue_cert"))
        self.assertFalse(hasattr(cert, "renew_certs"))
