"""客户端产物生成：与服务端同源（同一份期望状态），分享链接 + Xray 出站。

扁平出站 settings（v26.12.22 实测：嵌套 vnext/servers/users 已不被接受）。
连接地址按模式区分（2026-12-30 根治：域名经 Cloudflare 代理时非标
端口不转发，TLS 直连产物写域名+200xx 公网必不通）：
- 直连（默认，含 TLS/Reality/明文）：server 用公网 IP（显式 IP 优先，
  否则自动探测），端口用节点监听端口；SNI 保留真实证书域名正常验签
  （连接地址与 SNI 解耦，TLS 校验看 SNI 不看连接 IP）。直连模式下
  public_host/domain 填的域名只作 SNI/证书用途，不冒充连接地址。
- CDN/Argo（meta.cdn=true）：server 用隧道/CDN 域名、端口
  external_port（默认 443），边缘终结 TLS。
- entry=nginx：指向 Nginx 入口 domain:external_port（默认 443，tls）。
"""
import base64
import json
import urllib.parse

from . import gen_advanced

_detected = None


def detect_public_host():
    """产物地址兜底：公网 IPv4，其次公网 IPv6。客户端产物绝不能默认
    127.0.0.1（除明文回环档内核限制外）——远程客户端永远连不上。"""
    global _detected
    if _detected is not None:
        return _detected
    import ipaddress
    import subprocess
    _detected = ""
    for fam in ("-4", "-6"):
        try:
            out = subprocess.run(
                ["ip", fam, "-o", "addr", "show", "scope", "global"],
                capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    ip = parts[3].split("/")[0]
                    try:
                        if ipaddress.ip_address(ip).is_global:
                            _detected = ip
                            return _detected
                    except ValueError:
                        pass
        except Exception:  # noqa: BLE001
            pass
    return _detected


def _is_ip(value):
    import ipaddress
    try:
        ipaddress.ip_address(str(value).strip().strip("[]"))
        return True
    except ValueError:
        return False


def _endpoint(node, public_host):
    """客户端实际连接的 (host, port, security)，按模式区分（见模块头）。

    直连：公网 IP + 节点端口，SNI 在产物 tlsSettings/链接 sni 参数里
    保留证书域名正常验签。CDN/Argo：域名 + external_port(443)。
    nginx 入口：域名 + external_port(443) + tls。
    """
    meta = node.get("meta", {})
    if node.get("entry") == "nginx":
        host = meta.get("domain") or public_host or "127.0.0.1"
        return host, int(meta.get("external_port") or 443), "tls"
    if meta.get("cdn"):
        # CDN/Argo 模式：连接地址是边缘/隧道域名（public_host 优先，
        # 其次显式传入、domain），端口 external_port 默认 443。
        host = meta.get("public_host") or public_host \
            or meta.get("domain") or detect_public_host() or "127.0.0.1"
        security = node["security"]
        if security == "none":
            # 边缘终结 TLS、明文回源：客户端连边缘必须 TLS，
            # 产物写 security=none 会明文连 443 必失败（ENC 内层不变）。
            security = "tls"
        return host, int(meta.get("external_port") or 443), security
    # 直连模式：连接地址只认 IP。显式 public_host 是 IP 时用它（NAT/
    # 多 IP 指定出口），是域名时不用——域名可能经 Cloudflare 代理
    # （非标端口不转发）或已失效，写进产物公网必不通；它只作
    # SNI/证书域名（security_params.sni / meta.domain）。
    explicit = public_host or meta.get("public_host") or ""
    if explicit and _is_ip(explicit):
        host = str(explicit).strip().strip("[]")
    else:
        host = detect_public_host() or "127.0.0.1"
    # 明文 VLESS/Trojan（无 Encryption）内核只允许连私网地址，
    # 回环档产物必须指向 127.0.0.1，否则客户端配置被内核拒绝
    if node["protocol"] in ("vless", "trojan") \
            and node["security"] == "none" \
            and not node.get("advanced", {}).get("encryption"):
        host = "127.0.0.1"
    # 直连端口就是节点监听端口；external_port 是 CDN/nginx 概念，
    # 直连时忽略（旧 argo attach 残留的 443 不能污染直连产物）。
    return host, int(node["port"]), node["security"]


def _hostport(host, port):
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{host}:{port}"


def outbound(node, public_host=None):
    protocol = node["protocol"]
    cred = node["credentials"]
    host, port, security = _endpoint(node, public_host)
    out = {"tag": "proxy", "protocol": protocol, "settings": {},
           "streamSettings": {"method": node["transport"],
                              "security": security}}
    ss = out["streamSettings"]
    tp = node.get("transport_params", {})
    adv_p = gen_advanced.params_of(node)
    transport = node["transport"]
    if transport == "xhttp":
        xhttp = {"path": tp.get("path") or "/",
                 "mode": tp.get("xhttp_mode") or "auto"}
        if tp.get("host"):
            xhttp["host"] = tp["host"]
        download = None
        if adv_p.get("xhttp_download_address"):
            # 上下行分离：下行是完整独立 streamSettings，path 必须与
            # 上行一致，最终汇聚同一 XHTTP 入站（官方文档）。
            download = {
                "address": adv_p["xhttp_download_address"],
                "port": int(adv_p.get("xhttp_download_port") or port),
                "network": "xhttp",
                "security": security,
                "xhttpSettings": {"path": tp.get("path") or "/"},
            }
            if tp.get("host"):
                download["xhttpSettings"]["host"] = tp["host"]
            sp0 = node.get("security_params", {})
            if security == "tls":
                download["tlsSettings"] = {
                    "serverName": adv_p.get("xhttp_download_sni")
                    or sp0.get("sni")
                    or node.get("meta", {}).get("domain") or host,
                    "fingerprint": adv_p.get("fingerprint") or "chrome"}
                if sp0.get("ech_config_list"):
                    download["tlsSettings"]["echConfigList"] = \
                        sp0["ech_config_list"]
            elif security == "reality":
                r0 = sp0["reality"]
                download["realitySettings"] = {
                    "serverName": adv_p.get("xhttp_download_sni")
                    or r0["server_names"][0],
                    "fingerprint": adv_p.get("fingerprint") or "chrome",
                    "publicKey": r0["public_key"],
                    "shortId": r0["short_ids"][0]}
                if sp0.get("mldsa65_verify"):
                    download["realitySettings"]["mldsa65Verify"] = \
                        sp0["mldsa65_verify"]
        extra = gen_advanced.xhttp_extra(adv_p, "client", download)
        if extra:
            xhttp["extra"] = extra
        ss["xhttpSettings"] = xhttp
    elif transport == "websocket":
        ws = {"path": gen_advanced.early_data_path(
            adv_p, tp.get("path") or "/")}
        if tp.get("host"):
            ws["host"] = tp["host"]
        if adv_p.get("ws_heartbeat_period"):
            ws["heartbeatPeriod"] = int(adv_p["ws_heartbeat_period"])
        ss["wsSettings"] = ws
    elif transport == "grpc":
        ss["grpcSettings"] = gen_advanced.grpc_settings(
            adv_p, tp.get("service_name") or "GunService")
    elif transport == "httpupgrade":
        hu = {"path": gen_advanced.early_data_path(
            adv_p, tp.get("path") or "/")}
        if tp.get("host"):
            hu["host"] = tp["host"]
        ss["httpupgradeSettings"] = hu
    sp = node.get("security_params", {})
    if security == "tls":
        tls = {"serverName": sp.get("sni")
               or node.get("meta", {}).get("domain") or host,
               "fingerprint": adv_p.get("fingerprint") or "chrome"}
        if adv_p.get("alpn"):
            tls["alpn"] = adv_p["alpn"]
        elif transport == "grpc":
            tls["alpn"] = ["h2"]
        elif transport == "hysteria":
            tls["alpn"] = ["h3"]
        if sp.get("ech_config_list") and not node.get("meta", {}).get("cdn"):
            tls["echConfigList"] = sp["ech_config_list"]
        if node.get("meta", {}).get("cdn") and transport == "websocket":
            tls["alpn"] = ["http/1.1"]  # CF边缘WS只认http/1.1,自有ECH不成立
        ss["tlsSettings"] = tls
    elif security == "reality":
        r = sp["reality"]
        rs = {
            "serverName": r["server_names"][0],
            "fingerprint": adv_p.get("fingerprint") or "chrome",
            "publicKey": r["public_key"],
            "shortId": r["short_ids"][0],
        }
        if adv_p.get("spider_x"):
            rs["spiderX"] = adv_p["spider_x"]
        if sp.get("mldsa65_verify"):
            rs["mldsa65Verify"] = sp["mldsa65_verify"]
        ss["realitySettings"] = rs
    adv = node.get("advanced", {})
    if protocol == "vless":
        settings = {"address": host, "port": port, "id": cred["uuid"],
                    "encryption": adv.get("encryption") or "none"}
        if adv.get("flow"):
            settings["flow"] = adv["flow"]
        out["settings"] = settings
    elif protocol == "vmess":
        out["settings"] = {"address": host, "port": port, "id": cred["uuid"],
                           "alterId": 0, "security": "auto"}
    elif protocol == "trojan":
        out["settings"] = {"address": host, "port": port,
                           "password": cred["password"]}
    elif protocol == "shadowsocks":
        out["settings"] = {"address": host, "port": port,
                           "method": cred["method"],
                           "password": cred["password"]}
    elif protocol == "hysteria":
        # auth 属传输层 hysteriaSettings，不在 outbound settings
        # （只写 settings.auth 真连 auth failed 404，实测）
        out["settings"] = {"address": host, "port": port, "version": 2}
        hy = {"version": 2, "auth": cred["password"]}
        if adv_p.get("hy_udp_idle_timeout"):
            hy["udpIdleTimeout"] = int(adv_p["hy_udp_idle_timeout"])
        ss["hysteriaSettings"] = hy
        fm = gen_advanced.hysteria_finalmask(adv_p, "client")
        if fm:
            ss["finalmask"] = fm
    elif protocol in ("socks", "http"):
        settings = {"address": host, "port": port}
        if cred.get("username"):
            settings["user"] = cred["username"]
            settings["pass"] = cred["password"]
        out["settings"] = settings
    return out


def client_config(node, public_host=None):
    """完整客户端配置（本地 SOCKS 入口 + 产物出站），供 xray run -test 校验。"""
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": 10808,
            "protocol": "socks", "settings": {"udp": True},
        }],
        "outbounds": [outbound(node, public_host),
                      {"protocol": "freedom", "tag": "direct"}],
    }


_LINK_TYPE = {"raw": "tcp", "websocket": "ws", "grpc": "grpc",
              "httpupgrade": "httpupgrade", "xhttp": "xhttp"}


def _query(node, host, security):
    """vless/trojan 分享链接通用查询参数。"""
    q = {"type": _LINK_TYPE.get(node["transport"], node["transport"]),
         "security": security}
    sp = node.get("security_params", {})
    tp = node.get("transport_params", {})
    adv_p = gen_advanced.params_of(node)
    if security == "tls":
        q["sni"] = sp.get("sni") or node.get("meta", {}).get("domain") or host
        q["fp"] = adv_p.get("fingerprint") or "chrome"
        if adv_p.get("alpn"):
            q["alpn"] = ",".join(adv_p["alpn"])
        if sp.get("ech_config_list") and not node.get("meta", {}).get("cdn"):
            q["ech"] = sp["ech_config_list"]
        if node.get("meta", {}).get("cdn") and node["transport"] == "websocket":
            q["alpn"] = "http/1.1"
    elif security == "reality":
        r = sp["reality"]
        q.update({"sni": r["server_names"][0],
                  "fp": adv_p.get("fingerprint") or "chrome",
                  "pbk": r["public_key"], "sid": r["short_ids"][0]})
        if adv_p.get("spider_x"):
            q["spx"] = adv_p["spider_x"]
        if sp.get("mldsa65_verify"):
            q["pqv"] = sp["mldsa65_verify"]
    transport = node["transport"]
    if transport in ("websocket", "httpupgrade", "xhttp"):
        q["path"] = tp.get("path") or "/"
        if tp.get("host"):
            q["host"] = tp["host"]
    if transport == "xhttp":
        q["mode"] = tp.get("xhttp_mode") or "auto"
    if transport == "grpc":
        q["serviceName"] = tp.get("service_name") or "GunService"
        q["alpn"] = "h2"
    return q


def share_link(node, public_host=None):
    protocol = node["protocol"]
    cred = node["credentials"]
    host, port, security = _endpoint(node, public_host)
    name = urllib.parse.quote(node.get("name") or node["id"])
    hp = _hostport(host, port)
    sp = node.get("security_params", {})
    tp = node.get("transport_params", {})
    if protocol == "vless":
        q = _query(node, host, security)
        adv = node.get("advanced", {})
        if adv.get("flow"):
            q["flow"] = adv["flow"]
        if adv.get("encryption"):
            q["encryption"] = adv["encryption"]
        return (f"vless://{cred['uuid']}@{hp}?"
                f"{urllib.parse.urlencode(q)}#{name}")
    if protocol == "trojan":
        q = _query(node, host, security)
        pw = urllib.parse.quote(cred["password"], safe="")
        return f"trojan://{pw}@{hp}?{urllib.parse.urlencode(q)}#{name}"
    if protocol == "vmess":
        payload = {
            "v": "2", "ps": node.get("name") or node["id"],
            "add": host, "port": str(port), "id": cred["uuid"],
            "aid": "0", "scy": "auto",
            "net": _LINK_TYPE.get(node["transport"], node["transport"]),
            "type": "none",
            "host": tp.get("host") or "",
            "path": tp.get("path") or (
                tp.get("service_name") or "GunService"
                if node["transport"] == "grpc" else ""),
            "tls": "tls" if security == "tls" else "",
            "sni": (sp.get("sni") or node.get("meta", {}).get("domain")
                    or host) if security == "tls" else "",
            "alpn": "h2" if node["transport"] == "grpc" else "",
            "fp": "chrome" if security == "tls" else "",
        }
        body = base64.b64encode(
            json.dumps(payload, ensure_ascii=False).encode()).decode()
        return f"vmess://{body}"
    if protocol == "shadowsocks":
        userinfo = base64.urlsafe_b64encode(
            f"{cred['method']}:{cred['password']}".encode()).decode().rstrip("=")
        link = f"ss://{userinfo}@{hp}"
        if security != "none":
            # 标准 ss 链接不编码外层 TLS/REALITY；附加查询参数供支持的
            # 客户端读取，权威产物是出站 JSON（protocol-matrix 已标注）
            q = {"security": security}
            if security == "tls":
                q["sni"] = sp.get("sni") or node.get("meta", {}).get("domain") or host
            elif security == "reality":
                r = sp["reality"]
                q.update({"sni": r["server_names"][0],
                          "pbk": r["public_key"], "sid": r["short_ids"][0]})
            link += "?" + urllib.parse.urlencode(q)
        return f"{link}#{name}"
    if protocol == "hysteria":
        q = {"sni": sp.get("sni") or node.get("meta", {}).get("domain") or host, "alpn": "h3"}
        pw = urllib.parse.quote(cred["password"], safe="")
        return f"hysteria2://{pw}@{hp}?{urllib.parse.urlencode(q)}#{name}"
    if protocol == "socks":
        if cred.get("username"):
            userinfo = base64.urlsafe_b64encode(
                f"{cred['username']}:{cred['password']}".encode()
            ).decode().rstrip("=")
            link = f"socks://{userinfo}@{hp}"
        else:
            link = f"socks://{hp}"
        if security == "tls":
            link += "?" + urllib.parse.urlencode(
                {"security": "tls", "sni": sp.get("sni") or node.get("meta", {}).get("domain") or host})
        return f"{link}#{name}"
    if protocol == "http":
        scheme = "https" if security == "tls" else "http"
        if cred.get("username"):
            user = urllib.parse.quote(cred["username"], safe="")
            pw = urllib.parse.quote(cred["password"], safe="")
            return f"{scheme}://{user}:{pw}@{hp}#{name}"
        return f"{scheme}://{hp}#{name}"
    return ""
