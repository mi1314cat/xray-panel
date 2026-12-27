"""Nginx 配置文本层：标记常量、基础校验、server 块/标记段解析、片段生成。

自原单文件 nginx_insert.py 按原有分节逐字拆出（阶段7拆分评审），
语义不变；对外接口仍经 nginx_insert 包 __init__ 汇出。
"""
import re

from ..errors import UsageError, ValidationError

MARK = "x-core"
LEGACY_MARK = "xray-core"
BAK_SUFFIX = f".{MARK}-bak"
BAK_KEEP = 3
TRANSPORTS = ("xhttp", "websocket", "httpupgrade", "grpc")

_RE_MARK = re.compile(
    r"#\s*(>>>|<<<)\s+(x-core|xray-core)\s+(BEGIN|END)\s+(\S+?)\s*(?:>>>|<<<)\s*$")
_RE_LOCATION = re.compile(r"^\s*location\s+(?:([=^~]+|~\*?)\s+)?(\S+?)\s*\{")
_RE_SERVER_NAME = re.compile(r"(?<![A-Za-z0-9_-])server_name[ \t]+([^;]+);")
_RE_LISTEN = re.compile(r"(?<![A-Za-z0-9_-])listen[ \t]+([^;]+);")
_RE_UPSTREAM = re.compile(
    r"(?:grpc_pass|proxy_pass)\s+(grpcs?|https?)\s*://([^/;\s]+)")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9_](?:[a-zA-Z0-9_-]*[a-zA-Z0-9_])?\.)+[a-zA-Z]{2,}$")

_HOST_CONF_ROOTS = ("/etc/nginx/conf.d", "/etc/nginx/sites-enabled",
                    "/usr/local/nginx/conf", "/usr/local/openresty/nginx/conf",
                    "/etc/nginx")
_CONTAINER_CONF_DIRS = ("/etc/nginx/conf.d", "/etc/nginx/sites-enabled",
                        "/usr/local/nginx/conf", "/usr/local/openresty/nginx/conf",
                        "/etc/nginx")


# ------------------------------------------------------------------ 基础校验
def tag_for(domain, path):
    return f"{domain}|{norm_path(path)}"


def norm_path(path):
    p = (path or "/").strip() or "/"
    return p if p.startswith("/") else "/" + p


def _validate_domain(domain):
    if not domain or not _DOMAIN_RE.match(domain.strip()):
        raise UsageError(f"域名不合法: {domain!r}", code="BAD_DOMAIN")
    return domain.strip().lower()


def _validate_path(path):
    p = norm_path(path)
    if any(c in p for c in " \t;{}#\"'") or "|" in p:
        raise UsageError(f"location 路径不合法: {path!r}", code="BAD_PATH")
    return p


def _validate_port(port):
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise UsageError(f"upstream_port 不是整数: {port!r}", code="BAD_PORT")
    if port < 1024 or port > 65535:
        raise ValidationError(
            f"upstream_port={port} 不在允许范围 1024-65535"
            "（契约端口硬约束 ≥1024，80/443 等既有占用不归 X Core 分配）",
            code="PORT_OUT_OF_RANGE", detail={"upstream_port": port})
    return port


# ------------------------------------------------------------------ 文本解析
def strip_comment(line):
    """去掉行尾注释（引号内 # 不算），避免注释里的花括号扰乱块配对。"""
    out, quote = [], None
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            continue
        if ch == "#":
            break
        out.append(ch)
    return "".join(out)


def iter_server_blocks(lines):
    """枚举 server{} 块（深度 0/1，兼容裸块与 http{} 内块）。

    返回 [{start,end,names,tls,listens}]（行号 0 基，含花括号行）。
    names 收集块内**全部** server_name 指令的全部名字（修弱点①的块内面）。
    """
    blocks = []
    depth = 0
    i, n = 0, len(lines)
    while i < n:
        code = strip_comment(lines[i])
        if depth <= 1 and re.match(r"^\s*server\s*\{", code):
            start = i
            d = code.count("{") - code.count("}")
            j = i + 1
            while j < n and d > 0:
                c = strip_comment(lines[j])
                d += c.count("{") - c.count("}")
                j += 1
            end = j - 1 if d <= 0 else n - 1
            body = "\n".join(strip_comment(l) for l in lines[start:end + 1])
            names = []
            for m in _RE_SERVER_NAME.finditer(body):
                names += m.group(1).split()
            listens = [m.group(1).strip() for m in _RE_LISTEN.finditer(body)]
            tls = bool(re.search(r"(?<![A-Za-z0-9_-])listen[ \t][^;]*\b(443|ssl)\b", body)
                       or re.search(r"(?<![A-Za-z0-9_-])ssl_certificate[ \t]", body)
                       or re.search(r"(?<![A-Za-z0-9_-])http2[ \t]+on[ \t]*;", body))
            blocks.append({"start": start, "end": end, "names": names,
                           "tls": tls, "listens": listens})
            i = end + 1
            continue
        depth += code.count("{") - code.count("}")
        if depth < 0:
            depth = 0
        i += 1
    return blocks


def _names_match(names, domain):
    hit = None
    for tok in names:
        tok_l = tok.lower()
        if tok_l == domain:
            return "exact"
        if tok_l in ("_", "*"):
            # catch-all 默认块（如 444 default_server）永不作候选：
            # 域名无精确块时宁可拒绝列清单，也不能把 location 插进 444 块。
            # 站点真的只有 catch-all 块时走 explicit file + 单块沿用路径。
            continue
        elif tok_l.startswith("*.") and (domain == tok_l[2:]
                                         or domain.endswith(tok_l[1:])):
            hit = hit or "loose"
        elif tok_l.startswith(".") and domain.endswith(tok_l):
            hit = hit or "loose"
        elif tok_l.startswith("~"):
            hit = hit or "loose"
    return hit


def find_marked_spans(lines):
    """全部完整标记段 [{start,end,tag,mark}]；残缺 BEGIN 单独返回。

    残缺段（只有 BEGIN 无 END）不认领、不触碰（旧语义：宁可留着让人
    看见也不误删用户配置），由调用方报告。
    """
    spans, incomplete = [], []
    i, n = 0, len(lines)
    while i < n:
        m = _RE_MARK.search(lines[i])
        if not m or m.group(3) != "BEGIN":
            i += 1
            continue
        mark, tag = m.group(2), m.group(4)
        end = None
        for j in range(i + 1, n):
            m2 = _RE_MARK.search(lines[j])
            if m2 and m2.group(3) == "END" and m2.group(4) == tag \
                    and m2.group(2) == mark:
                end = j
                break
            if m2 and m2.group(3) == "BEGIN" and m2.group(4) == tag:
                break  # 同 tag 又一个 BEGIN：前一段残缺
        if end is None:
            incomplete.append({"start": i, "tag": tag, "mark": mark})
            i += 1
            continue
        spans.append({"start": i, "end": end, "tag": tag, "mark": mark})
        i = end + 1
    return spans, incomplete


def _span_upstream(lines, span):
    for ln in lines[span["start"]:span["end"] + 1]:
        m = _RE_UPSTREAM.search(strip_comment(ln))
        if m:
            scheme, authority = m.group(1), m.group(2)
            host, _, port = authority.rpartition(":")
            return {"scheme": scheme, "host": host or authority,
                    "port": int(port) if port.isdigit() else None}
    return {"scheme": None, "host": None, "port": None}


def _span_location_path(lines, span):
    for ln in lines[span["start"]:span["end"] + 1]:
        m = _RE_LOCATION.match(strip_comment(ln))
        if m:
            return m.group(2)
    return None


def _tag_equivalent(tag, domain, path):
    """tag 是否指同一段：新 tag 恒 域名|路径；旧 tag 路径 / 时只有域名。"""
    if tag == tag_for(domain, path):
        return True
    if path == "/" and tag == domain:
        return True
    return False


def location_paths(lines):
    out = []
    for ln in lines:
        m = _RE_LOCATION.match(strip_comment(ln))
        if m:
            out.append(m.group(2))
    return out


def detect_indent(lines, upto):
    for ln in lines[:upto]:
        if not ln.strip() or ln.strip().startswith("#"):
            continue
        if ln.startswith("\t"):
            return "\t"
        if ln.startswith(" "):
            return " " * (len(ln) - len(ln.lstrip(" ")))
    return "    "


# ------------------------------------------------------------------ 片段生成
def render_block(domain, path, upstream_port, transport="xhttp", indent="    ",
                 upstream_host="127.0.0.1", origin_tls=False, origin_sni=None,
                 cors=False):
    """生成带标记的 location 段（行列表）。

    xhttp/grpc 用 grpc_pass（proxy_pass 缓冲长连接 POST 会断 stream
    模式，旧版 实测矩阵）；ws/httpupgrade 用 proxy_pass + Upgrade +
    双向关缓冲 + 300s 超时。origin_tls=True 表示上游 Xray 自带 TLS
    （双层 TLS，scheme 用 grpcs/https + SNI）。
    """
    path = _validate_path(path)
    tag = tag_for(domain, path)
    ind, inner = indent, indent + "    "
    authority = f"{upstream_host}:{upstream_port}"
    sni = origin_sni or "$host"
    L = [f"{ind}# >>> {MARK} BEGIN {tag} >>>",
         f"{ind}location {path} {{"]
    if transport in ("xhttp", "grpc"):
        scheme = "grpcs" if origin_tls else "grpc"
        L.append(f"{inner}grpc_pass {scheme}://{authority};")
        if origin_tls:
            L.append(f"{inner}grpc_ssl_server_name on;")
            L.append(f"{inner}grpc_ssl_name {sni};")
        for hdr, val in (("Host", "$host"), ("X-Real-IP", "$remote_addr"),
                         ("X-Forwarded-For", "$proxy_add_x_forwarded_for"),
                         ("X-Forwarded-Proto", "$scheme")):
            L.append(f"{inner}grpc_set_header {hdr} {val};")
        L.append(f"{inner}grpc_read_timeout 300s;")
        L.append(f"{inner}grpc_send_timeout 300s;")
    else:  # websocket / httpupgrade
        scheme = "https" if origin_tls else "http"
        L.append(f"{inner}proxy_pass {scheme}://{authority};")
        if origin_tls:
            L.append(f"{inner}proxy_ssl_server_name on;")
            L.append(f"{inner}proxy_ssl_name {sni};")
        L.append(f"{inner}proxy_http_version 1.1;")
        L.append(f"{inner}proxy_set_header Host $host;")
        L.append(f"{inner}proxy_set_header Upgrade $http_upgrade;")
        L.append(f'{inner}proxy_set_header Connection "upgrade";')
        L.append(f"{inner}proxy_set_header X-Real-IP $remote_addr;")
        L.append(f"{inner}proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")
        L.append(f"{inner}proxy_set_header X-Forwarded-Proto $scheme;")
        L.append(f"{inner}proxy_buffering off;")
        L.append(f"{inner}proxy_request_buffering off;")
        L.append(f"{inner}proxy_read_timeout 300s;")
        L.append(f"{inner}proxy_send_timeout 300s;")
    if cors:
        L += [f"{inner}if ($request_method = OPTIONS) {{",
              f'{inner}    add_header Access-Control-Allow-Origin "*" always;',
              f'{inner}    add_header Access-Control-Allow-Methods "GET, POST, OPTIONS" always;',
              f'{inner}    add_header Access-Control-Allow-Headers "*" always;',
              f"{inner}    add_header Access-Control-Max-Age 86400 always;",
              f"{inner}    return 204;",
              f"{inner}}}"]
    L.append(f"{ind}}}")
    L.append(f"{ind}# <<< {MARK} END {tag} <<<")
    return L
