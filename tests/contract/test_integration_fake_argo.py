"""外部项目接入契约测试：模拟 ARGO 类项目以子进程（无 TTY）调用 xcore CLI。

流程（与 docs/integration.md 一致）：
  cert check 按域名找已有证书 -> server node add 建 vless+websocket+tls+ech
  回环节点（--listen 127.0.0.1，产物经 --public-host/--external-port 指向
  隧道公网端点）-> node show/list 取接入信息并断言字段 -> 读 out/ 产物
  （.link / .outbound.json）-> config check / status -> node del 清理。

内核：优先真实内核（XCORE_TEST_KERNEL，默认 /tmp/xray-kernel/xray），
此时管线会真跑 `xray run -test` 校验入站与客户端产物、ECH 密钥由
`xray tls ech` 真生成；无真实内核时用假内核（补 `tls ech` 应答，
其余命令恒成功），只验 CLI 契约形状。证书用 openssl 临时自签
（与 test_cli.py 的 TLS 节点建法一致），仅供测试，产物不含
allowInsecure，生产须用与 SNI 匹配的可信证书（见 integration.md）。

另有 TestCurrentGaps 锁定当前缺口行为（无 upsert、node add 不自动
找证书、entry=nginx 与 ECH 互斥、密钥禁 argv、无 --no-ech）；
这些能力补齐后应同步更新本文件与 docs/integration.md。
"""
import json
import os
import shutil
import socket
import stat
import subprocess
import tempfile
import unittest
import urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XCORE = REPO / "bin" / "xcore"
REAL_KERNEL = os.environ.get("XCORE_TEST_KERNEL", "/tmp/xray-kernel/xray")
DOMAIN = "argo.example.com"
NODE_NAME = "argo-fake-ws-ech"
WS_PATH = "/fake-argo-ws"


def fake_kernel(directory):
    """假内核：version/x25519/tls ech 应答固定值，其余（含 run -test）恒 0。"""
    p = Path(directory) / "xray"
    p.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = version ]; then echo 'Xray 26.12.22 (Xray) test'; exit 0; fi\n"
        "if [ \"$1\" = x25519 ]; then\n"
        "  echo 'PrivateKey: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n"
        "  echo 'Password (PublicKey): bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'\n"
        "  exit 0; fi\n"
        "if [ \"$1\" = tls ] && [ \"$2\" = ech ]; then\n"
        "  echo 'ECH config list: '\n"
        "  echo 'ZmFrZS1lY2gtY29uZmlnLWxpc3Q='\n"
        "  echo 'ECH server keys: '\n"
        "  echo 'ZmFrZS1lY2gtc2VydmVyLWtleXM='\n"
        "  exit 0; fi\n"
        "if [ \"$1\" = vlessenc ]; then\n"
        "  echo 'ML-KEM-768'\n"
        "  echo '\"decryption\": \"mlkem768x25519plus.native.600s.fake-dec\"'\n"
        "  echo '\"encryption\": \"mlkem768x25519plus.native.0rtt.fake-enc\"'\n"
        "  exit 0; fi\n"
        "exit 0\n")
    p.chmod(0o755)
    return p


def free_loopback_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(shutil.which("openssl"), "无 openssl，无法生成测试证书")
class FakeArgoCase(unittest.TestCase):
    """隔离数据根 + 无 TTY 子进程，模拟外部项目调用方式。"""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.cert_dir = root / "certs"
        self.cert_dir.mkdir()
        self.cert = self.cert_dir / "cert.pem"
        self.key = self.cert_dir / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048",
             "-keyout", str(self.key), "-out", str(self.cert), "-days", "2",
             "-nodes", "-subj", f"/CN={DOMAIN}",
             "-addext", f"subjectAltName=DNS:{DOMAIN}"],
            capture_output=True, timeout=60, check=True)
        kernel = REAL_KERNEL if Path(REAL_KERNEL).exists() \
            else str(fake_kernel(root))
        self.env = dict(os.environ)
        self.env.update({
            "XCORE_HOME": str(root / "home"),
            "XCORE_SERVER_ROOT": str(root / "server"),
            "XCORE_CLIENT_ROOT": str(root / "client"),
            "XCORE_KERNEL_BIN": kernel,
            "XCORE_SERVICE_MODE": "none",
            # cert list/check 的已有证书搜索目录（外部项目部署时指向
            # 面板/LE 证书所在目录；node add 本身不自动找证书）
            "XCORE_CERT_DIRS": str(self.cert_dir),
        })
        self.env.pop("XCORE_PUBLIC_HOST", None)

    def tearDown(self):
        self.td.cleanup()

    def run_cli(self, *args):
        # stdin 关闭 = 无 TTY：外部项目子进程的真实形态，禁止阻塞等输入
        return subprocess.run([str(XCORE), *args], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60,
                              env=self.env)

    def run_json(self, *args):
        r = self.run_cli("--json", *args)
        return r, json.loads(r.stdout)

    def add_argo_node(self, name=NODE_NAME, port=None):
        """按 integration.md 示例建 vless+ech+ws 回环节点，返回 (r, data)。"""
        # 第一步：按域名找已有证书，拿到 cert_file/key_file 路径
        r, data = self.run_json("server", "cert", "check",
                                "--domain", DOMAIN)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        cert_file, key_file = data["data"]["cert_file"], data["data"]["key_file"]
        # 第二步：显式组合建节点（无 vless-ws-tls-ech 预置档）
        return self.run_json(
            "server", "node", "add",
            "--protocol", "vless", "--transport", "websocket",
            "--security", "tls", "--ech",
            "--name", name,
            "--listen", "127.0.0.1",
            "--port", str(port or free_loopback_port()),
            "--domain", DOMAIN,
            "--public-host", DOMAIN, "--external-port", "443",
            "--sni", DOMAIN, "--host", DOMAIN, "--path", WS_PATH,
            "--cert-file", cert_file, "--key-file", key_file)

    def delete_node(self, node_id):
        r = self.run_cli("--json", "--yes", "server", "node", "del", node_id)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return json.loads(r.stdout)


class TestFakeArgoIntegration(FakeArgoCase):
    def test_vless_ech_ws_loopback_lifecycle(self):
        # ---- 建节点 ----
        r, data = self.add_argo_node()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(data["ok"])
        self.assertEqual(data["command"], "server node add")
        d = data["data"]
        node = d["node"]
        node_id = node["id"]
        self.assertTrue(node_id.startswith("n-"))
        self.assertEqual(node["name"], NODE_NAME)
        self.assertEqual(
            (node["protocol"], node["transport"], node["security"]),
            ("vless", "websocket", "tls"))
        self.assertEqual(node["entry"], "direct")
        self.assertEqual(node["listen"], "127.0.0.1")  # 回环，供隧道转发
        self.assertGreaterEqual(node["port"], 1024)
        self.assertEqual(node["transport_params"],
                         {"path": WS_PATH, "host": DOMAIN})
        self.assertTrue(node["advanced"]["ech"])
        ech_list = node["security_params"]["ech_config_list"]
        self.assertTrue(ech_list)  # 公开值，客户端产物同源带出
        self.assertEqual(node["security_params"]["sni"], DOMAIN)
        self.assertEqual(node["meta"]["public_host"], DOMAIN)
        self.assertEqual(node["meta"]["external_port"], 443)
        # 凭据在 JSON 输出中脱敏：完整 UUID/ECH 私钥只在产物/状态文件里
        self.assertTrue(node["credentials"]["uuid"].startswith("***"))
        self.assertTrue(node["credentials"]["ech_server_keys"].startswith("***"))
        # resolved_params 回显实际生效参数（含自动分配的 path/port）
        rp = d["resolved_params"]
        self.assertEqual((rp["protocol"], rp["transport"], rp["security"],
                          rp["listen"], rp["path"], rp["port"], rp["ech"]),
                         ("vless", "websocket", "tls", "127.0.0.1",
                          WS_PATH, node["port"], True))
        self.assertIn("health", d)
        self.assertIn("backup_id", d)
        self.assertEqual(d["warnings"], [])
        products = d["products"]
        for key in ("share_link_file", "outbound_file", "client_config_file"):
            self.assertTrue(Path(products[key]).is_file(), products[key])
            mode = stat.S_IMODE(Path(products[key]).stat().st_mode)
            self.assertEqual(mode, 0o600, products[key])

        # ---- node show 取接入信息 ----
        r, data = self.run_json("server", "node", "show", node_id)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        shown = data["data"]["node"]
        self.assertEqual(shown["id"], node_id)
        self.assertEqual(shown["listen"], "127.0.0.1")
        self.assertEqual(shown["port"], node["port"])
        self.assertEqual(shown["security_params"]["ech_config_list"], ech_list)
        # show 的 products 是产物路径 dict（与 list 中同名字段语义不同）
        self.assertEqual(shown["products"], products)

        # ---- node list 按名查找（外部项目幂等模式：先查后建）----
        r, data = self.run_json("server", "node", "list")
        self.assertEqual(r.returncode, 0)
        mine = [n for n in data["data"]["nodes"] if n["name"] == NODE_NAME]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["id"], node_id)
        self.assertEqual(mine[0]["products"],
                         ["share", "xray-outbound", "xray-client"])

        # ---- 产物：分享链接指向隧道公网端点，带 ws/tls/ech 参数 ----
        link = Path(products["share_link_file"]).read_text(
            encoding="utf-8").strip()
        u = urllib.parse.urlparse(link)
        q = urllib.parse.parse_qs(u.query)
        self.assertEqual(u.scheme, "vless")
        self.assertEqual(u.hostname, DOMAIN)   # public-host，非回环地址
        self.assertEqual(u.port, 443)          # external-port，非入站端口
        self.assertEqual(q["type"], ["ws"])
        self.assertEqual(q["security"], ["tls"])
        self.assertEqual(q["path"], [WS_PATH])
        self.assertEqual(q["host"], [DOMAIN])
        self.assertEqual(q["sni"], [DOMAIN])
        self.assertEqual(q["ech"], [ech_list])

        # ---- 产物：出站 JSON 同源（地址/端口/ws/tls/ech 一致）----
        outbound = json.loads(Path(products["outbound_file"]).read_text(
            encoding="utf-8"))
        self.assertEqual(outbound["protocol"], "vless")
        self.assertEqual(outbound["settings"]["address"], DOMAIN)
        self.assertEqual(outbound["settings"]["port"], 443)
        ss = outbound["streamSettings"]
        self.assertEqual((ss["method"], ss["security"]),
                         ("websocket", "tls"))
        self.assertEqual(ss["wsSettings"], {"path": WS_PATH, "host": DOMAIN})
        self.assertEqual(ss["tlsSettings"]["serverName"], DOMAIN)
        self.assertEqual(ss["tlsSettings"]["echConfigList"], ech_list)
        # 自签证书注意：产物无 allowInsecure，标准客户端会校验证书链
        self.assertNotIn("allowInsecure", ss["tlsSettings"])

        # ---- 健康检查 ----
        r, data = self.run_json("config", "check", "--role", "server")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(data["data"]["ok"])
        self.assertEqual(data["data"]["nodes"], 1)
        r, data = self.run_json("status")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(data["data"]["server"]["nodes"], 1)

        # ---- 删节点：无 --yes 且无 TTY 必须拒绝（退出 2）----
        r, data = self.run_json("server", "node", "del", node_id)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(data["error"]["code"], "NEED_YES")
        out = self.delete_node(node_id)
        self.assertEqual(out["data"]["deleted"], node_id)
        r, data = self.run_json("server", "node", "show", node_id)
        self.assertEqual(r.returncode, 4)
        self.assertEqual(data["error"]["code"], "NODE_NOT_FOUND")
        for key in ("share_link_file", "outbound_file", "client_config_file"):
            self.assertFalse(Path(products[key]).exists(), products[key])
        r, data = self.run_json("server", "node", "list")
        self.assertEqual(data["data"]["nodes"], [])


class TestCurrentGaps(FakeArgoCase):
    """当前缺口行为锁定：补齐能力时同步改这里与 docs/integration.md。"""

    def test_node_add_does_not_auto_find_cert(self):
        # 证书就在 XCORE_CERT_DIRS 里、cert check 能找到，但 node add
        # 仍要求显式 --cert-file/--key-file（缺失退出 2）
        r, data = self.run_json(
            "server", "node", "add", "--protocol", "vless",
            "--transport", "websocket", "--security", "tls", "--ech",
            "--listen", "127.0.0.1", "--domain", DOMAIN)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(data["error"]["code"], "MISSING_PARAM")

    def test_entry_nginx_cannot_carry_ech(self):
        # entry=nginx 强制 security=none（TLS 由 Nginx 终结），
        # 与 ECH（只适用于 tls）互斥：回环 ECH 节点必须用 entry=direct
        r, data = self.run_json(
            "server", "node", "add", "--protocol", "vless",
            "--transport", "websocket", "--security", "none", "--ech",
            "--entry", "nginx", "--domain", DOMAIN)
        self.assertEqual(r.returncode, 3)
        self.assertEqual(data["error"]["code"], "ECH_SECURITY")

    def test_no_upsert_duplicate_name_creates_second_node(self):
        # 无按名 upsert、name 不唯一：外部项目必须先 list 按名查、
        # 保存返回的 id，重复 add 会建出第二个节点（凭据/端口都不同）
        r, d1 = self.add_argo_node()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r, d2 = self.add_argo_node()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        id1, id2 = d1["data"]["node"]["id"], d2["data"]["node"]["id"]
        self.assertNotEqual(id1, id2)
        r, data = self.run_json("server", "node", "list")
        mine = [n for n in data["data"]["nodes"] if n["name"] == NODE_NAME]
        self.assertEqual(len(mine), 2)
        self.delete_node(id1)
        self.delete_node(id2)

    def test_secret_in_argv_rejected_and_no_no_ech(self):
        # 密钥只能由程序生成：--uuid 经 argv 直接退出 2
        r, data = self.run_json(
            "server", "node", "add", "--preset", "vless-ws-tls",
            "--uuid", "00000000-0000-0000-0000-000000000000")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(data["error"]["code"], "SECRET_IN_ARGV")
        # 增强开关只有正向 flag：已开 ECH 的节点无法用 mod 关掉
        r, d = self.add_argo_node()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        node_id = d["data"]["node"]["id"]
        r, data = self.run_json("server", "node", "mod", node_id, "--no-ech")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(data["error"]["code"], "UNKNOWN_OPTION")
        self.delete_node(node_id)


if __name__ == "__main__":
    unittest.main()
