"""客户端产物生成：与服务端同源（同一份期望状态），分享链接 + Xray 出站。

扁平出站 settings（v26.12.22 实测：嵌套 vnext/servers/users 已不被接受）。
entry=nginx 节点的客户端产物指向 Nginx 入口（domain:external_port，
默认 443，security=tls），不是回环入站端口。meta.external_port 也可用于
CDN 形态（客户端连边缘 443、源站高端口）。
"""
import base64
import json
import urllib.parse


def _endpoint(node, public_host):
    """客户端实际连接的 (host, port, security)：nginx 档走域名+TLS 入口。"""
    meta = node.get("meta", {})
    if node.get("entry") == "nginx":
        host = meta.get("domain") or public_host or "127.0.0.1"
        return host, int(meta.get("external_port") or 443), "tls"
    host = public_host or meta.get("domain") or "127.0.0.1"
    # 明文 VLESS/Trojan（无 Encryption）内核只允许连私网地址，
    # 回环档产物必须指向 127.0.0.1，否则客户端配置被内核拒绝
    if node["protocol"] in ("vless", "trojan") \
            and node["security"] == "none" \
            and not node.get("advanced", {}).get("encryption"):
        host = "127.0.0.1"
    port = int(meta.get("external_port") or node["port"])
    return host, port, node["security"]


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
    transport = node["transport"]
    if transport == "xhttp":
        ss["xhttpSettings"] = {"path": tp.get("path") or "/",
                               "mode": tp.get("xhttp_mode") or "auto"}
        if tp.get("host"):
            ss["xhttpSettings"]["host"] = tp["host"]
    elif transport == "websocket":
        ws = {"path": tp.get("path") or "/"}
        if tp.get("host"):
            ws["host"] = tp["host"]
        ss["wsSettings"] = ws
    elif transport == "grpc":
        ss["grpcSettings"] = {"serviceName": tp.get("service_name")
                              or "GunService"}
    elif transport == "httpupgrade":
        hu = {"path": tp.get("path") or "/"}
        if tp.get("host"):
            hu["host"] = tp["host"]
        ss["httpupgradeSettings"] = hu
    sp = node.get("security_params", {})
    if security == "tls":
        tls = {"serverName": sp.get("sni")
               or node.get("meta", {}).get("domain") or host,
               "fingerprint": "chrome"}
        if transport == "grpc":
            tls["alpn"] = ["h2"]
        elif transport == "hysteria":
            tls["alpn"] = ["h3"]
        if sp.get("ech_config_list"):
            tls["echConfigList"] = sp["ech_config_list"]
        ss["tlsSettings"] = tls
    elif security == "reality":
        r = sp["reality"]
        rs = {
            "serverName": r["server_names"][0],
            "fingerprint": "chrome",
            "publicKey": r["public_key"],
            "shortId": r["short_ids"][0],
        }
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
        ss["hysteriaSettings"] = {"version": 2, "auth": cred["password"]}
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
    if security == "tls":
        q["sni"] = sp.get("sni") or node.get("meta", {}).get("domain") or host
        q["fp"] = "chrome"
        if sp.get("ech_config_list"):
            q["ech"] = sp["ech_config_list"]
    elif security == "reality":
        r = sp["reality"]
        q.update({"sni": r["server_names"][0], "fp": "chrome",
                  "pbk": r["public_key"], "sid": r["short_ids"][0]})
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
                q["sni"] = sp.get("sni") or host
            elif security == "reality":
                r = sp["reality"]
                q.update({"sni": r["server_names"][0],
                          "pbk": r["public_key"], "sid": r["short_ids"][0]})
            link += "?" + urllib.parse.urlencode(q)
        return f"{link}#{name}"
    if protocol == "hysteria":
        q = {"sni": sp.get("sni") or host, "alpn": "h3"}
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
                {"security": "tls", "sni": sp.get("sni") or host})
        return f"{link}#{name}"
    if protocol == "http":
        scheme = "https" if security == "tls" else "http"
        if cred.get("username"):
            user = urllib.parse.quote(cred["username"], safe="")
            pw = urllib.parse.quote(cred["password"], safe="")
            return f"{scheme}://{user}:{pw}@{hp}#{name}"
        return f"{scheme}://{hp}#{name}"
    return ""
