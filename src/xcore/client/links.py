"""分享链接解析：覆盖服务端产物全部协议（gen_client.share_link 的逆操作）。

支持 vless/trojan/vmess/ss/hysteria2(hy2)/socks/http(s)。
解析结果为与 gen_client.outbound 同构的 Xray 出站 dict（tag=proxy，
扁平 settings），保证服务端产物→客户端导入参数天然匹配。
sing-box 专有协议（tuic/anytls/naive 等）明确拒绝，不假装支持。
历史版本 客户端链接解析语义（Client/ 节点导入）提取改造，注明来源。
"""
import base64
import json
import urllib.parse

from ..errors import ValidationError

_TYPE_MAP = {"tcp": "raw", "raw": "raw", "ws": "websocket",
             "websocket": "websocket", "grpc": "grpc",
             "httpupgrade": "httpupgrade", "xhttp": "xhttp",
             "splithttp": "xhttp", "mkcp": "mkcp", "kcp": "mkcp",
             "hysteria": "hysteria"}
_UNSUPPORTED = {"tuic", "anytls", "naive", "hysteria2-udp"}


def _b64decode(text):
    text = text.strip()
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _fail(msg):
    raise ValidationError(msg, code="BAD_LINK")


def _stream(transport, security, q, host):
    ss = {"method": transport, "security": security}
    path = q.get("path") or "/"
    if transport == "xhttp":
        xh = {"path": path, "mode": q.get("mode") or "auto"}
        if q.get("host"):
            xh["host"] = q["host"]
        ss["xhttpSettings"] = xh
    elif transport == "websocket":
        ws = {"path": path}
        if q.get("host"):
            ws["host"] = q["host"]
        ss["wsSettings"] = ws
    elif transport == "grpc":
        ss["grpcSettings"] = {
            "serviceName": q.get("serviceName") or q.get("service_name")
            or "GunService"}
    elif transport == "httpupgrade":
        hu = {"path": path}
        if q.get("host"):
            hu["host"] = q["host"]
        ss["httpupgradeSettings"] = hu
    elif transport == "mkcp":
        ss["kcpSettings"] = {}
    if security == "tls":
        tls = {"serverName": q.get("sni") or host, "fingerprint":
               q.get("fp") or "chrome"}
        if q.get("alpn"):
            tls["alpn"] = [a for a in q["alpn"].split(",") if a]
        elif transport == "grpc":
            tls["alpn"] = ["h2"]
        elif transport == "hysteria":
            tls["alpn"] = ["h3"]
        if q.get("ech"):
            tls["echConfigList"] = q["ech"]
        if q.get("allowInsecure") in ("1", "true"):
            # 新内核已移除 allowInsecure，静默接受会假成功，明确拒绝
            _fail("链接含 allowInsecure：当前 Xray 内核已移除该字段，"
                  "自签证书节点无法跳过校验，请改用正规证书或 REALITY")
        ss["tlsSettings"] = tls
    elif security == "reality":
        if not q.get("pbk"):
            _fail("REALITY 链接缺少 pbk（publicKey）")
        rs = {"serverName": q.get("sni") or host,
              "fingerprint": q.get("fp") or "chrome",
              "publicKey": q["pbk"], "shortId": q.get("sid") or ""}
        if q.get("pqv"):
            rs["mldsa65Verify"] = q["pqv"]
        ss["realitySettings"] = rs
    elif security != "none":
        _fail(f"不支持的安全层: {security}")
    return ss


def _transport_security(q, default_security="none"):
    transport = _TYPE_MAP.get((q.get("type") or "tcp").lower())
    if not transport:
        _fail(f"不支持的传输类型: {q.get('type')}")
    security = (q.get("security") or default_security).lower()
    return transport, security


def _host_port(parts, default_port=None):
    host = parts.hostname
    if not host:
        _fail("链接缺少主机地址")
    try:
        port = parts.port or default_port
    except ValueError:
        _fail("链接端口非法")
    if not port or not (1 <= int(port) <= 65535):
        _fail("链接缺少合法端口")
    return host, int(port)


def _name(parts, fallback):
    frag = urllib.parse.unquote(parts.fragment or "").strip()
    return frag or fallback


def _parse_vless_trojan(scheme, parts, q):
    host, port = _host_port(parts)
    transport, security = _transport_security(q)
    cred = urllib.parse.unquote(parts.username or "")
    if not cred:
        _fail(f"{scheme} 链接缺少凭据")
    out = {"tag": "proxy", "protocol": scheme, "settings": {},
           "streamSettings": _stream(transport, security, q, host)}
    if scheme == "vless":
        settings = {"address": host, "port": port, "id": cred,
                    "encryption": q.get("encryption") or "none"}
        if q.get("flow"):
            settings["flow"] = q["flow"]
        out["settings"] = settings
    else:
        out["settings"] = {"address": host, "port": port, "password": cred}
    return out, _name(parts, f"{scheme}-{host}:{port}")


def _parse_vmess(parts):
    body = parts.netloc + parts.path
    try:
        payload = json.loads(_b64decode(body).decode("utf-8"))
    except Exception:
        _fail("vmess 链接 base64/JSON 解析失败")
    host = payload.get("add")
    port = payload.get("port")
    uuid = payload.get("id")
    if not host or not port or not uuid:
        _fail("vmess 链接缺少 add/port/id")
    net = (payload.get("net") or "tcp").lower()
    transport = _TYPE_MAP.get(net)
    if not transport:
        _fail(f"vmess 不支持的传输: {net}")
    security = "tls" if (payload.get("tls") or "").lower() == "tls" else "none"
    q = {"path": payload.get("path") or "/",
         "host": payload.get("host") or "",
         "sni": payload.get("sni") or "",
         "fp": payload.get("fp") or "",
         "alpn": payload.get("alpn") or ""}
    if transport == "grpc":
        q["serviceName"] = payload.get("path") or "GunService"
    out = {"tag": "proxy", "protocol": "vmess",
           "settings": {"address": host, "port": int(port), "id": uuid,
                        "alterId": int(payload.get("aid") or 0),
                        "security": payload.get("scy") or "auto"},
           "streamSettings": _stream(transport, security, q, host)}
    return out, payload.get("ps") or f"vmess-{host}:{port}"


def _parse_ss(parts, q):
    # 形态: ss://base64(method:password)@host:port#name
    #   或  ss://base64(method:password@host:port)#name（旧形态）
    #   或  ss://method:password@host:port（明文，SIP002 亦允许）
    userinfo = parts.username or ""
    host = parts.hostname
    port = parts.port
    method = password = None
    if host and userinfo:
        raw_user = urllib.parse.unquote(userinfo)
        if ":" in raw_user and parts.password:
            method = raw_user
            password = urllib.parse.unquote(parts.password)
        else:
            try:
                decoded = _b64decode(raw_user).decode("utf-8")
            except Exception:
                _fail("ss 链接 userinfo base64 解析失败")
            if ":" not in decoded:
                _fail("ss 链接缺少 method:password")
            method, password = decoded.split(":", 1)
    else:
        body = parts.netloc + parts.path
        try:
            decoded = _b64decode(body).decode("utf-8")
        except Exception:
            _fail("ss 链接 base64 解析失败")
        if "@" not in decoded:
            _fail("ss 链接缺少主机地址")
        cred, hostport = decoded.rsplit("@", 1)
        if ":" not in cred or ":" not in hostport:
            _fail("ss 链接格式非法")
        method, password = cred.split(":", 1)
        host, _, port_s = hostport.rpartition(":")
        host = host.strip("[]")
        port = int(port_s) if port_s.isdigit() else None
    if not host or not port or not method or password is None:
        _fail("ss 链接缺少 method/password/host/port")
    if q.get("plugin"):
        _fail("ss 链接含 plugin（obfs/v2ray-plugin）：Xray 内核不支持 "
              "SIP003 插件，请改用服务端 outbound JSON 产物")
    security = (q.get("security") or "none").lower()
    transport = _TYPE_MAP.get((q.get("type") or "tcp").lower(), "raw")
    out = {"tag": "proxy", "protocol": "shadowsocks",
           "settings": {"address": host, "port": int(port),
                        "method": method, "password": password},
           "streamSettings": _stream(transport, security, q, host)}
    return out, _name(parts, f"ss-{host}:{port}")


def _parse_hysteria(parts, q):
    host, port = _host_port(parts)
    password = urllib.parse.unquote(parts.username or "")
    if not password:
        _fail("hysteria2 链接缺少 auth 密码")
    if q.get("insecure") in ("1", "true"):
        _fail("hysteria2 链接含 insecure=1：当前内核无跳过校验字段，"
              "请改用正规证书")
    qq = dict(q)
    qq.setdefault("alpn", "h3")
    stream = _stream("hysteria", "tls", qq, host)
    stream["hysteriaSettings"] = {"version": 2, "auth": password}
    out = {"tag": "proxy", "protocol": "hysteria",
           "settings": {"address": host, "port": port, "version": 2},
           "streamSettings": stream}
    return out, _name(parts, f"hysteria2-{host}:{port}")


def _parse_socks_http(scheme, parts, q):
    default_port = 443 if scheme == "https" else None
    host, port = _host_port(parts, default_port)
    protocol = "socks" if scheme == "socks" else "http"
    security = "tls" if scheme == "https" or \
        (q.get("security") or "").lower() == "tls" else "none"
    settings = {"address": host, "port": port}
    username = urllib.parse.unquote(parts.username or "")
    if username:
        # socks 产物 userinfo 为 base64(user:pass)；http 为明文 user:pass
        if scheme == "socks" and not parts.password:
            try:
                decoded = _b64decode(username).decode("utf-8")
                if ":" in decoded:
                    username, password = decoded.split(":", 1)
                    settings["user"] = username
                    settings["pass"] = password
                else:
                    settings["user"] = username
            except Exception:
                settings["user"] = username
        else:
            settings["user"] = username
            if parts.password:
                settings["pass"] = urllib.parse.unquote(parts.password)
    out = {"tag": "proxy", "protocol": protocol, "settings": settings,
           "streamSettings": _stream("raw", security, q, host)}
    return out, _name(parts, f"{protocol}-{host}:{port}")


def parse_link(link):
    """解析单条分享链接 -> (outbound, name)。失败抛 ValidationError(3)。"""
    link = (link or "").strip()
    if not link:
        _fail("链接为空")
    if "://" not in link:
        _fail("链接缺少 scheme（vless://、ss:// 等）")
    scheme = link.split("://", 1)[0].lower()
    if scheme in _UNSUPPORTED:
        _fail(f"{scheme} 是 sing-box 等其他核心的协议，Xray 内核不支持，"
              "不导入")
    parts = urllib.parse.urlsplit(link)
    q = {k: v[0] for k, v in
         urllib.parse.parse_qs(parts.query, keep_blank_values=True).items()}
    if scheme in ("vless", "trojan"):
        return _parse_vless_trojan(scheme, parts, q)
    if scheme == "vmess":
        return _parse_vmess(parts)
    if scheme == "ss":
        return _parse_ss(parts, q)
    if scheme in ("hysteria2", "hy2"):
        return _parse_hysteria(parts, q)
    if scheme in ("socks", "http", "https"):
        return _parse_socks_http(scheme, parts, q)
    _fail(f"不支持的链接 scheme: {scheme}")


def parse_links_text(text):
    """解析订阅/文件文本：每行一条链接，或整体 base64。返回
    (parsed, errors)：parsed=[(outbound,name,link)], errors=[{line,error}]。
    """
    text = (text or "").strip()
    if not text:
        return [], [{"line": "", "error": "内容为空"}]
    if "://" not in text:
        # 整体 base64 订阅
        try:
            decoded = _b64decode("".join(text.split())).decode("utf-8")
            if "://" in decoded:
                text = decoded
        except Exception:
            return [], [{"line": text[:80],
                         "error": "既不是链接列表也不是 base64 订阅"}]
    parsed, errors = [], []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            outbound, name = parse_link(line)
            parsed.append((outbound, name, line))
        except ValidationError as e:
            errors.append({"line": line[:80], "error": e.message})
    return parsed, errors
