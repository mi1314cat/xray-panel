"""节点真实连通测试：临时 Xray + SOCKS5 真连（不以 ping 代替，设计 §2.2）。

test_node 起临时内核进程（随机本地 SOCKS 入口 + 节点出站），经 SOCKS5
发 HTTP 请求测延时与出口 IP；via_socks 对已运行客户端入口做同样探针
（switch 健康检查协议级）。全部标准库实现，清代理环境影响（直连 socket）。
"""
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from .. import kernel, paths, state
from ..errors import RuntimeFailure

DEFAULT_TEST_URL = "http://www.gstatic.com/generate_204"
DEFAULT_EXIT_URL = "http://api.ipify.org"


def _socks5_connect(socks_port, host, port, timeout=10):
    sock = socket.create_connection(("127.0.0.1", socks_port),
                                    timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(b"\x05\x01\x00")
    resp = sock.recv(2)
    if resp != b"\x05\x00":
        sock.close()
        raise OSError(f"SOCKS5 握手失败: {resp!r}")
    host_b = host.encode()
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b
                 + int(port).to_bytes(2, "big"))
    head = sock.recv(4)
    if len(head) < 4 or head[1] != 0:
        sock.close()
        raise OSError(f"SOCKS5 连接 {host}:{port} 失败，rep="
                      f"{head[1] if len(head) > 1 else '?'}")
    atyp = head[3]
    if atyp == 1:
        sock.recv(4)
    elif atyp == 3:
        ln = sock.recv(1)[0]
        sock.recv(ln)
    elif atyp == 4:
        sock.recv(16)
    sock.recv(2)
    return sock


def http_via_socks(socks_port, url, timeout=10):
    parts = urlsplit(url)
    if parts.scheme != "http":
        raise RuntimeFailure(f"探针只支持 http 目标: {url}",
                             code="BAD_TEST_URL")
    host = parts.hostname
    port = parts.port or 80
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    start = time.monotonic()
    sock = _socks5_connect(socks_port, host, port, timeout)
    try:
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                     "Connection: close\r\n\r\n".encode())
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
            if sum(len(c) for c in chunks) > 262144:
                break
    finally:
        sock.close()
    elapsed_ms = int((time.monotonic() - start) * 1000)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    status = None
    first = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    bits = first.split()
    if len(bits) >= 2 and bits[1].isdigit():
        status = int(bits[1])
    return {"status": status, "elapsed_ms": elapsed_ms,
            "body": body.decode("utf-8", "replace").strip()[:200]}


def via_socks(socks_port, test_url=None, exit_url=None, timeout=10):
    result = {"ok": False, "test_url": test_url or DEFAULT_TEST_URL}
    try:
        r = http_via_socks(socks_port, result["test_url"], timeout)
        result.update({"status": r["status"],
                       "elapsed_ms": r["elapsed_ms"]})
        result["ok"] = r["status"] in (200, 204)
        if not result["ok"]:
            result["error"] = f"探针 HTTP 状态 {r['status']}"
    except Exception as e:  # noqa: BLE001 - 探针失败如实报告
        result["error"] = str(e)
        return result
    if exit_url is not False:
        try:
            r = http_via_socks(socks_port, exit_url or DEFAULT_EXIT_URL,
                               timeout)
            if r["status"] == 200 and r["body"]:
                result["exit_ip"] = r["body"].split()[0]
        except Exception as e:  # noqa: BLE001
            result["exit_ip_error"] = str(e)
    return result


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_node(node, test_url=None, timeout=10, exit_ip=True):
    """临时内核真连单个节点；返回结果并由调用方缓存进节点 test 字段。

    exit_ip=False 为快速测速：只发一次 generate_204 探针，不再串行
    请求出口 IP（面板测速用，延时语义与 Clash delay 一致）。
    """
    port = _free_port()
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1",
                      "port": port, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [dict(node["outbound"], tag="proxy"),
                      {"protocol": "freedom", "tag": "direct"}],
    }
    with tempfile.TemporaryDirectory(prefix="xcore-probe-") as td:
        cfg = Path(td) / "config.json"
        state.atomic_write_json(cfg, config)
        env = {k: v for k, v in os.environ.items()
               if "proxy" not in k.lower()}
        proc = subprocess.Popen(
            [str(paths.kernel_bin()), "run", "-config", str(cfg)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    err = proc.stderr.read().decode("utf-8", "replace")
                    return {"ok": False, "tested_at": state.now_iso(),
                            "error": f"临时内核启动失败: {err[-500:]}"}
                try:
                    with socket.create_connection(("127.0.0.1", port),
                                                  timeout=0.3):
                        break
                except OSError:
                    time.sleep(0.1)
            result = via_socks(port, test_url=test_url, timeout=timeout,
                               exit_url=None if exit_ip else False)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    result["tested_at"] = state.now_iso()
    result["node_id"] = node["id"]
    return result
