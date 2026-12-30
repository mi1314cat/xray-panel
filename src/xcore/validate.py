"""参数校验与协议组合互斥规则（设计 §4.3 全量）。全部硬报错，禁止静默丢弃。

validate_combo(p) 就地归一化 p（protocol/transport 别名、listen/auth/entry
默认值、布尔参数），互斥/不支持 -> ValidationError(3)，缺必填 ->
UsageError(2)。组合合法性以真实内核 v26.12.22 `xray run -test` 实测为准，
但 -test 放行而真连失败的组合（Vision 非裸 TCP、REALITY+WS 等）在此拦截。
"""
import base64
import ipaddress
import os
import re
import subprocess

from . import state
from .errors import UsageError, ValidationError

PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks", "hysteria",
             "socks", "http"}
# sing-box 专有协议不进模型（设计 §4.2），给出明确原因而非"未知协议"
SINGBOX_ONLY = {"tuic", "anytls", "naive", "shadowtls", "wireguard"}
TRANSPORTS = {"raw", "websocket", "grpc", "httpupgrade", "xhttp", "hysteria"}
SECURITIES = {"none", "tls", "reality"}
REALITY_TRANSPORTS = {"raw", "xhttp", "grpc"}
HTTP_TRANSPORTS = {"websocket", "xhttp", "httpupgrade", "grpc"}  # CDN/Nginx 类
SS2022_METHODS = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}
SS_LEGACY_METHODS = {"aes-128-gcm", "aes-256-gcm", "chacha20-poly1305",
                     "chacha20-ietf-poly1305"}
SS_METHODS = set(SS2022_METHODS) | SS_LEGACY_METHODS
FLOWS = {"xtls-rprx-vision", "xtls-rprx-vision-udp443"}
XHTTP_MODES = {"auto", "stream-up", "packet-up", "stream-one"}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")

# 各协议允许的传输（entry=direct 口径；entry=nginx 另有约束，见下）
_PROTOCOL_TRANSPORTS = {
    "vless": {"raw", "websocket", "grpc", "httpupgrade", "xhttp"},
    "vmess": {"raw", "websocket", "grpc", "httpupgrade", "xhttp"},
    "trojan": {"raw", "websocket", "grpc", "httpupgrade", "xhttp"},
    "shadowsocks": {"raw"},
    "hysteria": {"hysteria"},
    "socks": {"raw"},
    "http": {"raw"},
}
# 各协议允许的安全层（none 的公网限制另行校验，见 PLAINTEXT_PUBLIC）
_PROTOCOL_SECURITIES = {
    "vless": {"none", "tls", "reality"},
    "vmess": {"none", "tls"},
    "trojan": {"none", "tls", "reality"},
    "shadowsocks": {"none", "tls", "reality"},
    "hysteria": {"tls"},
    "socks": {"none", "tls"},
    "http": {"none", "tls"},
}

# 已实现组合集合（供文档/测试对照；校验逻辑本身按规则判定）
SUPPORTED = {
    (proto, tr, sec)
    for proto in PROTOCOLS
    for tr in _PROTOCOL_TRANSPORTS[proto]
    for sec in _PROTOCOL_SECURITIES[proto]
    if sec != "reality" or tr in REALITY_TRANSPORTS
}


def normalize_transport(t):
    return {"tcp": "raw", "ws": "websocket"}.get(t, t)


def normalize_protocol(p):
    return {"hysteria2": "hysteria", "ss": "shadowsocks"}.get(p, p)


def _as_bool(v, default=False):
    if v is None:
        return default
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "on")
    return bool(v)


def validate_combo(p):
    """p: 参数字典。互斥/不支持 -> ValidationError(3)；缺必填 -> UsageError(2)。"""
    protocol = normalize_protocol(p.get("protocol") or "")
    transport = normalize_transport(p.get("transport") or "")
    security = p.get("security") or ""
    p["protocol"], p["transport"], p["security"] = protocol, transport, security
    flow = p.get("flow") or ""
    entry = p.get("entry") or "direct"
    p["entry"] = entry
    encryption = _as_bool(p.get("vless_encryption"))
    p["vless_encryption"] = encryption
    p["mldsa65"] = _as_bool(p.get("mldsa65"))
    p["ech"] = _as_bool(p.get("ech"))
    p["cdn"] = _as_bool(p.get("cdn"))

    # ---- fallbacks 互斥优先（§4.3.3，已实现）----
    if entry == "tls-fallback":
        p["fallbacks"] = True
    if p.get("fallbacks"):
        if encryption:
            raise ValidationError(
                "fallbacks 与 VLESS Encryption 互斥，不能同时启用",
                code="FALLBACK_ENCRYPTION_MUTEX")
        if security == "reality":
            raise ValidationError(
                "fallbacks 与 REALITY 互斥（REALITY 的回落是 target 转发，"
                "是另一机制）", code="FALLBACK_REALITY_MUTEX")
        if protocol not in ("vless", "trojan") or transport != "raw" \
                or security != "tls":
            raise ValidationError(
                "fallbacks 仅支持 VLESS/Trojan + RAW + TLS",
                code="FALLBACK_COMBO")
        p["fallbacks"] = True
        if p.get("xver") not in (None, 0, "0"):
            raise ValidationError(
                "landing 不解析 PROXY protocol，xver 只允许 0",
                code="FALLBACK_XVER")

    # ---- 基础取值 ----
    if protocol in SINGBOX_ONLY:
        raise ValidationError(
            f"协议 {protocol} 是 sing-box 专有协议，Xray 内核不支持，"
            "不进 X Core 模型", code="UNSUPPORTED_PROTOCOL")
    if protocol not in PROTOCOLS:
        raise ValidationError(
            f"未知协议: {protocol or '(空)'}（支持: "
            f"{'/'.join(sorted(PROTOCOLS))}）", code="BAD_PROTOCOL")
    if transport not in TRANSPORTS:
        raise ValidationError(
            f"未知传输: {transport or '(空)'}（支持: "
            f"{'/'.join(sorted(TRANSPORTS))}，tcp=raw、ws=websocket 为别名）",
            code="BAD_TRANSPORT")
    if security not in SECURITIES:
        raise ValidationError(
            f"未知安全层: {security or '(空)'}（支持: none/tls/reality）",
            code="BAD_SECURITY")
    if entry not in ("direct", "nginx", "tls-fallback"):
        raise ValidationError(
            f"未知 entry: {entry}（支持: direct/nginx/tls-fallback）",
            code="BAD_ENTRY")
    if entry == "tls-fallback" and (
            protocol not in ("vless", "trojan") or transport != "raw"
            or security != "tls"):
        raise ValidationError(
            "entry=tls-fallback 仅支持 VLESS/Trojan + RAW + TLS"
            "（Xray 自己终结 TLS 才能 fallbacks；Nginx 插入档无回落语义）",
            code="FALLBACK_COMBO")

    # ---- 增强项适用范围 ----
    if encryption and protocol != "vless":
        raise ValidationError(
            "VLESS Encryption 只适用于 vless 协议",
            code="ENCRYPTION_PROTOCOL")
    if p["mldsa65"] and security != "reality":
        raise ValidationError(
            "ML-DSA-65 是 REALITY 握手签名增强，只适用于 security=reality",
            code="MLDSA65_SECURITY")
    if p["ech"] and security != "tls":
        raise ValidationError(
            "ECH 只适用于 security=tls（加密 TLS ClientHello）",
            code="ECH_SECURITY")

    # ---- 协议 × 传输 × 安全层矩阵 ----
    if transport not in _PROTOCOL_TRANSPORTS[protocol]:
        raise ValidationError(
            f"{protocol} 不支持 {transport} 传输（支持: "
            f"{'/'.join(sorted(_PROTOCOL_TRANSPORTS[protocol]))}）",
            code="PROTOCOL_TRANSPORT")
    if security not in _PROTOCOL_SECURITIES[protocol]:
        raise ValidationError(
            f"{protocol} 不支持 security={security}（支持: "
            f"{'/'.join(sorted(_PROTOCOL_SECURITIES[protocol]))}）",
            code="PROTOCOL_SECURITY")
    # §4.3.1 REALITY 传输白名单（内核源码口径，-test 不拦 ws/httpupgrade）
    if security == "reality" and transport not in REALITY_TRANSPORTS:
        raise ValidationError(
            f"REALITY 只支持 raw/xhttp/grpc 传输，不支持 {transport}",
            code="REALITY_TRANSPORT")

    # ---- flow（§4.3.2/11）----
    if flow and protocol == "trojan":
        raise ValidationError(
            "Trojan 无 flow 字段（26.x 已移除），不能设置 Vision flow",
            code="TROJAN_FLOW")
    if flow:
        if flow not in FLOWS:
            raise ValidationError(f"未知 flow: {flow}", code="BAD_FLOW")
        # Vision 只在裸 TCP 直接承载 TLS/REALITY（或 Encryption）时成立；
        # -test 放行 xhttp+vision 但真连失败，必须自校验（历史版本 实测）
        if protocol != "vless" or transport != "raw" or (
                security not in ("tls", "reality") and not encryption):
            raise ValidationError(
                "Vision flow 只能用于 VLESS + RAW + TLS/REALITY"
                "（或 RAW + VLESS Encryption）",
                code="VISION_TRANSPORT")

    # ---- 监听与 auth 默认（回环只是默认值，用户可 --listen 改）----
    # entry=nginx 是拓扑约束（Nginx 前置转发到回环入站），非默认值问题，
    # 仍强制回环；其余档位 listen 可为任意本机 IP（0.0.0.0/::/指定地址）。
    listen = p.get("listen")
    if not listen:
        listen = "127.0.0.1" if (entry == "nginx"
                                 or protocol in ("socks", "http")) \
            else "0.0.0.0"
    try:
        listen_ip = ipaddress.ip_address(listen)
    except ValueError:
        raise ValidationError(
            f"listen 必须是 IP 地址（0.0.0.0/::/127.0.0.1/指定本机地址）: "
            f"{listen}", code="BAD_LISTEN")
    p["listen"] = listen
    p["listen_public"] = not listen_ip.is_loopback
    if protocol in ("socks", "http"):
        auth = _as_bool(p.get("auth"), default=True) \
            if p.get("auth") is not None else True
        p["auth"] = auth
        if p["listen_public"] and not auth and not _as_bool(p.get("yes")):
            raise UsageError(
                f"{protocol} 无认证公网监听等于开放代理；确认风险后加 "
                "--yes 继续，或启用认证/改回环监听",
                code="NEED_YES")
    else:
        p["auth"] = _as_bool(p.get("auth")) if p.get("auth") is not None \
            else None

    # ---- entry=nginx 约束（§4.3.9；供 Nginx 插入，TLS 由 Nginx 终结）----
    if entry == "nginx":
        if protocol not in ("vless", "vmess", "trojan"):
            raise ValidationError(
                f"entry=nginx 只支持 vless/vmess/trojan，不支持 {protocol}",
                code="NGINX_PROTOCOL")
        if transport not in HTTP_TRANSPORTS:
            raise ValidationError(
                "entry=nginx 只支持 HTTP 类传输 "
                "(websocket/xhttp/httpupgrade/grpc)，"
                f"不支持 {transport}", code="NGINX_TRANSPORT")
        if security != "none":
            raise ValidationError(
                "entry=nginx 入站必须 security=none（TLS 由 Nginx 终结，"
                "回环明文转发）", code="NGINX_SECURITY")
        if listen != "127.0.0.1":
            raise ValidationError(
                "entry=nginx 入站必须回环监听 127.0.0.1",
                code="NGINX_LISTEN")
        if not p.get("domain"):
            raise UsageError(
                "entry=nginx 缺少必填参数 --domain（Nginx server 块定位）",
                code="MISSING_PARAM")
        if (p.get("path") or "") == "/":
            raise ValidationError(
                "entry=nginx 的 path 禁止默认 /（会与站点根 location 冲突），"
                "请用随机唯一前缀或留空自动分配", code="NGINX_PATH")

    # ---- CDN 约束（§4.3.8）----
    if p["cdn"]:
        if transport not in HTTP_TRANSPORTS:
            raise ValidationError(
                "CDN 档只允许 HTTP 类传输 "
                "(websocket/xhttp/httpupgrade/grpc)，"
                f"{transport} 不能走 CDN，请用直连档", code="CDN_TRANSPORT")
        if security == "reality":
            raise ValidationError(
                "REALITY 不能走 CDN（握手伪装要求直连），请用直连档",
                code="CDN_REALITY")

    # ---- 明文公网（§4.3.4）----
    if protocol in ("vless", "trojan") and security == "none" \
            and not encryption and p["listen_public"]:
        raise ValidationError(
            f"{protocol} 在 security=none 且未开 VLESS Encryption 时"
            "只能连私网，公网直连档拒绝生成（回环/nginx 档或开 "
            "Encryption 可用）", code="PLAINTEXT_PUBLIC")

    # ---- 必填参数 ----
    if security == "tls":
        for key, label in (("domain", "--domain"), ("cert_file", "--cert-file"),
                           ("key_file", "--key-file")):
            if not p.get(key):
                raise UsageError(f"TLS 节点缺少必填参数 {label}",
                                 code="MISSING_PARAM")
        for key in ("cert_file", "key_file"):
            if not os.path.isfile(p[key]):
                raise ValidationError(f"证书文件不存在: {p[key]}",
                                      code="CERT_NOT_FOUND")
    if security == "reality":
        if not p.get("reality_target"):
            raise UsageError("REALITY 节点缺少必填参数 --reality-target",
                             code="MISSING_PARAM")
        if not p.get("server_names"):
            raise UsageError("REALITY 节点缺少必填参数 --server-names",
                             code="MISSING_PARAM")
    if p.get("domain") and not DOMAIN_RE.match(p["domain"]):
        raise ValidationError(f"域名格式不正确: {p['domain']}",
                              code="BAD_DOMAIN")
    if p.get("sni") and not DOMAIN_RE.match(p["sni"]):
        raise ValidationError(f"SNI 格式不正确: {p['sni']}", code="BAD_DOMAIN")

    # ---- 传输参数 ----
    if transport in ("xhttp", "websocket", "httpupgrade"):
        path = p.get("path") or ""
        if path and not path.startswith("/"):
            raise ValidationError(f"{transport} path 必须以 / 开头",
                                  code="BAD_PATH")
    if transport == "xhttp":
        mode = p.get("xhttp_mode") or "auto"
        if mode not in XHTTP_MODES:
            raise ValidationError(f"xhttp mode 不合法: {mode}",
                                  code="BAD_XHTTP_MODE")
        p["xhttp_mode"] = mode
    if transport == "grpc":
        sn = p.get("service_name") or "GunService"
        if not SERVICE_NAME_RE.match(sn):
            raise ValidationError(f"grpc serviceName 不合法: {sn}",
                                  code="BAD_SERVICE_NAME")
        p["service_name"] = sn

    # ---- 协议专属 ----
    if protocol == "vmess":
        alter = p.get("alter_id")
        if alter not in (None, 0, "0"):
            raise ValidationError(
                "VMess 只支持 AEAD（alterId=0），旧 alterId 已弃用",
                code="VMESS_ALTER_ID")
        p["alter_id"] = 0
    if protocol == "shadowsocks":
        method = p.get("method") or "2022-blake3-aes-128-gcm"
        if method not in SS_METHODS:
            raise ValidationError(
                f"不支持的 Shadowsocks 方法: {method}（支持 2022 三方法 + "
                "旧 AEAD aes-128-gcm/aes-256-gcm/chacha20-poly1305）",
                code="SS_METHOD")
        p["method"] = method
        # 密码通常由程序生成；若参数里带了（内部/批量注入），按方法校验长度
        pw = p.get("password")
        if pw:
            if method in SS2022_METHODS:
                try:
                    raw = base64.b64decode(pw, validate=True)
                except Exception:
                    raise ValidationError(
                        f"Shadowsocks 2022 方法 {method} 的密码必须是合法 "
                        "base64", code="SS_PASSWORD")
                if len(raw) != SS2022_METHODS[method]:
                    raise ValidationError(
                        f"Shadowsocks 2022 方法 {method} 要求 "
                        f"{SS2022_METHODS[method]} 字节 base64 密码，"
                        f"当前 {len(raw)} 字节", code="SS_PASSWORD")
            elif len(pw) < 8:
                raise ValidationError(
                    "Shadowsocks 旧 AEAD 方法密码至少 8 字符",
                    code="SS_PASSWORD")
    _validate_advanced(p, protocol, transport, security)
    if p.get("external_port") is not None:
        try:
            ep = int(p["external_port"])
        except (TypeError, ValueError):
            raise UsageError(f"external_port 不是数字: {p['external_port']}",
                             code="BAD_PORT")
        if ep == 0:
            p["external_port"] = None  # 0 = 清除（detach 回直连）
        elif not 1 <= ep <= 65535:
            raise ValidationError(f"external_port 超出范围: {ep}",
                                  code="BAD_PORT")
        else:
            p["external_port"] = ep
    return p


def validate_tls_cert(p):
    """TLS 节点证书必须与 SNI 域名匹配（2026-12-30 根治）。

    直连模式客户端以 SNI 验签：证书 SAN/CN 不含 SNI 的节点生成出来
    必不可用（实测多例），禁止静默生成。
    处理顺序：① 现证书匹配则通过；② 不匹配/过期/不配对时，在已
    发现证书里自动选一张与 SNI 匹配且校验通过的（p 里换
    cert_file/key_file 并记 cert_auto_selected 供上层警告）；
    ③ 选不到则明确报错拒绝创建/修改。
    CDN/Argo 模式（cdn=true 且 SNI 是边缘域名、与源站 domain 不同）
    客户端验的是边缘证书，源站证书只须与 domain 匹配，按 domain 校验。
    本函数不并入 validate_combo（纯组合校验不读证书文件），由
    add/modify/batch 预校验显式调用。
    """
    if p.get("security") != "tls":
        return p
    from . import cert as cert_mod
    from .errors import XCoreError
    domain = (p.get("domain") or "").strip().lower()
    sni = (p.get("sni") or domain).strip().lower()
    if not sni:
        raise UsageError("TLS 节点缺少 SNI/域名，无法校验证书匹配",
                         code="MISSING_PARAM")
    p["sni"] = sni
    # 校验目标：直连看 SNI；CDN 边缘 SNI 与源站域名不同时看源站域名
    target = domain if (p.get("cdn") and domain and sni != domain) else sni
    try:
        cert_mod.check_cert(domain=target, cert_file=p.get("cert_file"),
                            key_file=p.get("key_file"))
        return p
    except XCoreError as first_error:
        found = None
        try:
            found = cert_mod.find_for_domain(target)
        except XCoreError:
            found = None
        if found and found.get("key_file") \
                and found.get("cert_file") != p.get("cert_file"):
            try:
                cert_mod.check_cert(domain=target,
                                    cert_file=found["cert_file"],
                                    key_file=found["key_file"])
            except XCoreError:
                found = None
            else:
                p["cert_auto_selected"] = {
                    "for_domain": target,
                    "from_cert_file": p.get("cert_file"),
                    "cert_file": found["cert_file"],
                    "key_file": found["key_file"],
                }
                p["cert_file"] = found["cert_file"]
                p["key_file"] = found["key_file"]
                return p
        raise ValidationError(
            f"TLS 证书与 SNI 域名不匹配，拒绝生成不可用节点："
            f"SNI={sni} 校验域名={target} 证书={p.get('cert_file')}；"
            f"{first_error.message}；已搜索已发现证书，未找到 "
            f"{target} 的可用证书，请换与 SNI 匹配的 "
            "--cert-file/--key-file 或改 --sni 为证书域名",
            code=getattr(first_error, "code", None)
            or "CERT_DOMAIN_MISMATCH",
            detail={"sni": sni, "domain": domain, "target": target,
                    "cert_file": p.get("cert_file")}) from first_error


# 高级可选参数（官方复审补齐）：默认值取官方推荐/内核默认，用户可改；
# 不适用的组合硬报错，不静默丢弃。参数名与 CLI --kebab-case 一一对应。
FINGERPRINTS = {"chrome", "firefox", "safari", "ios", "android", "edge",
                "360", "qq", "random", "randomized", "unsafe"}
TLS_VERSIONS = {"1.0", "1.1", "1.2", "1.3"}
_RANGE_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


def _range_value(p, key, lo=0, hi=10 ** 9):
    v = p.get(key)
    if v is None or v == "":
        p.pop(key, None)
        return
    s = str(v).strip()
    m = _RANGE_RE.match(s)
    if not m or int(m.group(1)) < lo or int(m.group(2) or m.group(1)) > hi \
            or (m.group(2) and int(m.group(2)) < int(m.group(1))):
        raise ValidationError(
            f"--{key.replace('_', '-')} 须为数字或范围 a-b（{lo}-{hi}）: {v}",
            code="BAD_ADVANCED_PARAM")
    p[key] = s


def _int_value(p, key, lo, hi):
    v = p.get(key)
    if v is None or v == "":
        p.pop(key, None)
        return
    try:
        iv = int(v)
    except (TypeError, ValueError):
        raise ValidationError(f"--{key.replace('_', '-')} 须为整数: {v}",
                              code="BAD_ADVANCED_PARAM")
    if not lo <= iv <= hi:
        raise ValidationError(
            f"--{key.replace('_', '-')} 超出范围 {lo}-{hi}: {iv}",
            code="BAD_ADVANCED_PARAM")
    p[key] = iv


def _validate_advanced(p, protocol, transport, security):
    def need(cond, key, what):
        if p.get(key) not in (None, "", False) and not cond:
            raise ValidationError(
                f"--{key.replace('_', '-')} 只适用于{what}",
                code="ADVANCED_PARAM_COMBO")

    # TLS/Reality 客户端指纹与 Reality spiderX
    need(security in ("tls", "reality"), "fingerprint", "TLS/REALITY")
    if p.get("fingerprint") and p["fingerprint"] not in FINGERPRINTS:
        raise ValidationError(
            f"未知 fingerprint: {p['fingerprint']}（支持 "
            f"{'/'.join(sorted(FINGERPRINTS))}）", code="BAD_FINGERPRINT")
    if security == "reality" and p.get("fingerprint") \
            and p["fingerprint"] not in ("chrome", "firefox", "safari"):
        # 官方：REALITY 指纹必须支持 MLKEM，仅 chrome/firefox/safari 保证可用
        raise ValidationError(
            "REALITY fingerprint 必须支持 MLKEM，只支持 "
            "chrome/firefox/safari", code="BAD_FINGERPRINT")
    need(security == "reality", "spider_x", "REALITY")
    if p.get("spider_x") and not str(p["spider_x"]).startswith("/"):
        raise ValidationError("--spider-x 须以 / 开头", code="BAD_ADVANCED_PARAM")
    need(security == "reality", "reality_min_client_ver", "REALITY")
    need(security == "reality", "reality_max_time_diff", "REALITY")
    _int_value(p, "reality_max_time_diff", 0, 86400000)
    # TLS 版本/ALPN/套件（服务端 tlsSettings + 客户端产物同源）
    for key in ("tls_min_version", "tls_max_version"):
        need(security == "tls", key, "TLS")
        if p.get(key) and str(p[key]) not in TLS_VERSIONS:
            raise ValidationError(f"--{key.replace('_', '-')} 只支持 "
                                  "1.0/1.1/1.2/1.3", code="BAD_TLS_VERSION")
        if p.get(key):
            p[key] = str(p[key])
    if p.get("tls_min_version") and p.get("tls_max_version") and \
            float(p["tls_min_version"]) > float(p["tls_max_version"]):
        raise ValidationError("TLS minVersion 不能大于 maxVersion",
                              code="BAD_TLS_VERSION")
    need(security == "tls", "alpn", "TLS")
    if p.get("alpn"):
        alpn = p["alpn"]
        if isinstance(alpn, str):
            alpn = [s.strip() for s in alpn.split(",") if s.strip()]
        if not alpn or any(not re.match(r"^[A-Za-z0-9._\-/]+$", a)
                           for a in alpn):
            raise ValidationError(f"alpn 不合法: {p['alpn']}",
                                  code="BAD_ADVANCED_PARAM")
        p["alpn"] = alpn
    need(security == "tls", "cipher_suites", "TLS")
    # XHTTP extra（官方：extra 存在时只有 host/path/mode/extra 生效）
    xh_keys = ("xhttp_padding", "xhttp_no_grpc_header",
               "xhttp_no_sse_header", "xhttp_sc_max_each_post_bytes",
               "xhttp_sc_min_posts_interval_ms",
               "xhttp_sc_max_buffered_posts",
               "xhttp_sc_stream_up_server_secs",
               "xhttp_session_placement", "xhttp_seq_placement",
               "xhttp_uplink_http_method", "xhttp_xmux_max_concurrency",
               "xhttp_xmux_max_connections", "xhttp_download_address",
               "xhttp_download_port", "xhttp_download_sni")
    for key in xh_keys:
        need(transport == "xhttp", key, "XHTTP 传输")
    _range_value(p, "xhttp_padding", 0, 100000)
    _range_value(p, "xhttp_sc_max_each_post_bytes", 1024, 100 * 1024 * 1024)
    _range_value(p, "xhttp_sc_min_posts_interval_ms", 0, 60000)
    _int_value(p, "xhttp_sc_max_buffered_posts", 1, 10000)
    if p.get("xhttp_sc_stream_up_server_secs") not in (None, "", "-1", -1):
        _range_value(p, "xhttp_sc_stream_up_server_secs", 1, 3600)
    elif p.get("xhttp_sc_stream_up_server_secs") not in (None, ""):
        p["xhttp_sc_stream_up_server_secs"] = -1
    for key in ("xhttp_session_placement", "xhttp_seq_placement"):
        if p.get(key) and p[key] not in ("path", "query", "header", "cookie"):
            raise ValidationError(
                f"--{key.replace('_', '-')} 只支持 path/query/header/cookie",
                code="BAD_ADVANCED_PARAM")
    if p.get("xhttp_uplink_http_method"):
        method = str(p["xhttp_uplink_http_method"]).upper()
        if not re.match(r"^[A-Z]+$", method):
            raise ValidationError("uplink HTTP 方法不合法",
                                  code="BAD_ADVANCED_PARAM")
        if method == "GET" and (p.get("xhttp_mode") or "auto") != "packet-up":
            raise ValidationError(
                "uplinkHTTPMethod=GET 仅可用于 packet-up 模式",
                code="ADVANCED_PARAM_COMBO")
        p["xhttp_uplink_http_method"] = method
    _range_value(p, "xhttp_xmux_max_concurrency", 0, 10000)
    _range_value(p, "xhttp_xmux_max_connections", 0, 10000)
    if p.get("xhttp_xmux_max_concurrency") and \
            p.get("xhttp_xmux_max_connections"):
        raise ValidationError(
            "xmux maxConcurrency 与 maxConnections 冲突，只能二选一",
            code="ADVANCED_PARAM_COMBO")
    _int_value(p, "xhttp_download_port", 1, 65535)
    if p.get("xhttp_download_port") and not p.get("xhttp_download_address"):
        raise UsageError(
            "--xhttp-download-port 须与 --xhttp-download-address 同用"
            "（上下行分离下行入口）", code="MISSING_PARAM")
    if p.get("xhttp_download_sni") and \
            not DOMAIN_RE.match(p["xhttp_download_sni"]):
        raise ValidationError("xhttp download SNI 格式不正确",
                              code="BAD_DOMAIN")
    for key in ("xhttp_no_grpc_header", "xhttp_no_sse_header"):
        if p.get(key) is not None:
            p[key] = _as_bool(p[key])
    # gRPC 高级参数（官方 GRPCObject）
    for key in ("grpc_authority", "grpc_multi_mode", "grpc_idle_timeout",
                "grpc_health_check_timeout", "grpc_permit_without_stream",
                "grpc_initial_windows_size"):
        need(transport == "grpc", key, "gRPC 传输")
    _int_value(p, "grpc_idle_timeout", 0, 86400)
    if p.get("grpc_idle_timeout") and p["grpc_idle_timeout"] < 10:
        raise ValidationError(
            "grpc idle_timeout 设则最小 10 秒（官方）",
            code="BAD_ADVANCED_PARAM")
    _int_value(p, "grpc_health_check_timeout", 0, 86400)
    _int_value(p, "grpc_initial_windows_size", 0, 2 ** 31 - 1)
    for key in ("grpc_multi_mode", "grpc_permit_without_stream"):
        if p.get(key) is not None:
            p[key] = _as_bool(p[key])
    # WebSocket 心跳 / Early Data
    need(transport == "websocket", "ws_heartbeat_period", "WebSocket 传输")
    _int_value(p, "ws_heartbeat_period", 0, 86400)
    need(transport in ("websocket", "httpupgrade"), "early_data",
         "WebSocket/HTTPUpgrade 传输")
    _int_value(p, "early_data", 0, 8192)  # 官方推荐 2560，最大 8192
    # Hysteria 拥塞/带宽（字段以官方文档为准，见复审报告）
    for key in ("hy_congestion", "hy_up_mbps", "hy_down_mbps",
                "hy_udp_idle_timeout"):
        need(protocol == "hysteria", key, "Hysteria 协议")
    if p.get("hy_congestion") and p["hy_congestion"] not in (
            "reno", "bbr", "brutal", "force-brutal"):
        raise ValidationError(
            "hy congestion 只支持 reno/bbr/brutal/force-brutal"
            "（finalmask.quicParams）", code="BAD_ADVANCED_PARAM")
    if p.get("hy_congestion") in ("brutal", "force-brutal") \
            and not p.get("hy_up_mbps"):
        raise UsageError(
            "brutal/force-brutal 拥塞须同时给 --hy-up-mbps（客户端上行带宽）",
            code="MISSING_PARAM")
    _int_value(p, "hy_up_mbps", 0, 100000)
    _int_value(p, "hy_down_mbps", 0, 100000)
    _int_value(p, "hy_udp_idle_timeout", 0, 86400)


def _udp_listening_ports():
    """实时 UDP 监听端口（hysteria 用，§4.3.12）。ss 不可用返回 None。"""
    try:
        out = subprocess.run(["ss", "-ulnH"], capture_output=True,
                             text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    ports = set()
    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 5 and ":" in parts[4]:
            tail = parts[4].rsplit(":", 1)[1]
            if tail.isdigit():
                ports.add(int(tail))
    return ports


def _own_listener(port, exclude_node=None):
    """端口监听者是否为已有节点（改节点时自己在听不算冲突）。"""
    return any(int(n.get("port") or 0) == port
               for n in state.list_nodes())


def validate_port(port, exclude_node=None, udp=False, port_range=None,
                  allow_reserved=()):
    """端口校验：≥1024、未占用；udp=True（hysteria）额外查 UDP 占用。"""
    if port is None:
        return state.allocate_port(exclude_node, port_range=port_range)
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise UsageError(f"端口不是数字: {port}", code="BAD_PORT")
    if port < 1024:
        raise ValidationError(
            f"端口 {port} 小于 1024，X Core 不分配 1024 以下端口",
            code="PORT_TOO_LOW")
    if port > 65535:
        raise ValidationError(f"端口超出范围: {port}", code="BAD_PORT")
    node_ports = {int(n["port"]) for n in state.list_nodes()
                  if n.get("port") and n.get("id") != exclude_node}
    if port in node_ports:
        raise ValidationError(f"端口已被其他节点占用: {port}",
                              code="PORT_IN_USE")
    if port in state.used_ports(exclude_node) and port not in allow_reserved:
        raise ValidationError(f"端口已被占用或保留: {port}",
                              code="PORT_IN_USE")
    if port in allow_reserved and port in state.listening_ports() \
            and not _own_listener(port, exclude_node):
        raise ValidationError(
            f"保留端口 {port} 已被其他进程监听（查 ss 占用者）",
            code="PORT_IN_USE")
    if udp:
        udp_ports = _udp_listening_ports()
        if udp_ports is not None and port in udp_ports:
            raise ValidationError(f"UDP 端口已被占用: {port}",
                                  code="PORT_IN_USE")
    return port
