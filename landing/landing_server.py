#!/usr/bin/env python3
"""X Core landing 独立静态服务（设计 §5.4，阶段 3）。

静态核心与模板（templates/{default,blog,game}.html）。
- 只听 127.0.0.1:<XCORE_LANDING_PORT>（默认 18080），被占直接
  启动失败，绝不自动换端口（避免自动回避导致 fallback_dest
  脱节的假成功）。
- 页面来源：XCORE_LANDING_DIR 下的自定义静态文件（index.html
  优先）> 内置模板 XCORE_LANDING_TEMPLATE（default/blog/game）。
  定位为可替换真站，不写死假博客。
- 安全底线：单层文件名 + 后缀白名单、拒绝 .. / 绝对
  路径 / 反斜杠 / 隐藏文件、单文件 ≤512KiB、无目录列表、
  未匹配返回默认页（不 404 露空壳）、纯静态不执行页面内容。
- GET /healthz 返回标记 JSON；所有响应带 X-XCore-Landing 头，
  供回落健康三件套探针识别（自定义页面无标记时靠响应头）。
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

MARKER = "xcore-landing"
TEMPLATES = ("default", "blog", "game")
ALLOWED_SUFFIX = {".html", ".htm", ".css", ".js", ".png", ".jpg",
                  ".jpeg", ".gif", ".svg", ".ico", ".txt", ".webp"}
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
    ".gif": "image/gif", ".svg": "image/svg+xml", ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8", ".webp": "image/webp",
}
MAX_FILE = 512 * 1024
TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"


def landing_port():
    raw = os.environ.get("XCORE_LANDING_PORT", "18080")
    try:
        port = int(raw)
    except ValueError:
        raise ValueError(f"XCORE_LANDING_PORT 不是数字: {raw}")
    if port != 0 and not 1024 <= port <= 65535:
        raise ValueError(f"landing 端口必须在 1024-65535，收到 {port}")
    return port


def template_name():
    name = os.environ.get("XCORE_LANDING_TEMPLATE", "default")
    return name if name in TEMPLATES else "default"


def custom_dir():
    raw = os.environ.get("XCORE_LANDING_DIR")
    return Path(raw) if raw else None


def template_bytes(name=None):
    name = name or template_name()
    path = TEMPLATE_DIR / f"{name}.html"
    if path.is_file():
        data = path.read_bytes()
        if MARKER.encode() not in data:
            data = data.replace(b"</body>",
                                f"<!-- {MARKER} --></body>".encode(), 1) \
                if b"</body>" in data else data + f"\n<!-- {MARKER} -->\n".encode()
        return data
    return (f"<!DOCTYPE html><html><head><title>Welcome</title></head>"
            f"<body><h1>Welcome</h1><!-- {MARKER} --></body></html>"
            ).encode()


def _safe_custom_file(rel):
    """自定义目录内单层白名单文件；任何穿越形态返回 None。"""
    base = custom_dir()
    if base is None or not base.is_dir():
        return None
    name = unquote(rel).strip("/")
    if not name:
        name = "index.html"
    if ("/" in name or "\\" in name or name.startswith(".")
            or ".." in name):
        return None
    if Path(name).suffix.lower() not in ALLOWED_SUFFIX:
        return None
    path = base / name
    if path.is_file() and path.stat().st_size <= MAX_FILE:
        return path
    return None


class LandingHandler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def _send(self, code, data, content_type="text/html; charset=utf-8"):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-XCore-Landing", "1")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _handle(self):
        path = urlsplit(self.path).path
        if path == "/healthz":
            self._send(200, json.dumps(
                {"ok": True, "marker": MARKER,
                 "template": template_name(),
                 "custom": bool(_safe_custom_file("/"))}),
                "application/json")
            return
        custom = _safe_custom_file(path)
        if custom is not None:
            self._send(200, custom.read_bytes(),
                       CONTENT_TYPES.get(custom.suffix.lower(),
                                         "application/octet-stream"))
            return
        # 未匹配（含根路径无自定义页）：返回所选模板真站页，不 404
        self._send(200, template_bytes())

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle

    def log_message(self, fmt, *args):
        # 坏请求（错凭据回落流等非 HTTP 字节）解析失败时
        # command/path 属性可能不存在，日志函数绝不能再抛异常。
        command = getattr(self, "command", None) or "-"
        raw_path = getattr(self, "path", None) or "-"
        try:
            path = urlsplit(raw_path).path or "-"
        except ValueError:
            path = "-"
        sys.stderr.write(f"xcore-landing {command} {path}\n")


def make_server(port=None):
    port = landing_port() if port is None else port
    if port != 0 and not 1024 <= port <= 65535:
        raise ValueError(f"landing 端口必须在 1024-65535，收到 {port}")
    # SO_REUSEADDR 默认开（ThreadingHTTPServer allow_reuse_address=1）；
    # 端口被真占用时 bind 仍失败并报错，不回避。
    return ThreadingHTTPServer(("127.0.0.1", port), LandingHandler)


def main():
    try:
        port = landing_port()
        server = make_server(port)
    except (ValueError, OSError) as e:
        print(f"xcore-landing: 监听 127.0.0.1:{os.environ.get('XCORE_LANDING_PORT', '18080')} "
              f"失败: {e}（端口被占不自动回避，请先查占用者）",
              file=sys.stderr)
        return 1
    print(f"xcore-landing listening on 127.0.0.1:{port} "
          f"template={template_name()}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
