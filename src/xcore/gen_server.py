"""服务端入站片段生成（设计 §4/§5）。新写法：streamSettings.method、显式 decryption。

字段形态以真实内核 v26.12.22 `xray run -test` 实测为准：
VMess 入站 settings.clients、Hysteria protocol=hysteria+version=2+
clients[].auth + hysteriaSettings.auth、REALITY mldsa65Seed、TLS echServerKeys、gRPC alpn h2、
hysteria alpn h3。秘密材料（decryption/mldsa65Seed/echServerKeys）存
credentials 以便 state.redact 脱敏。
"""
from . import gen_advanced


def base_config(nodes=None):
    # 出站/路由/DNS 来自 server/settings.py：用户规则在前、
    # Freedom 私网阻断默认规则在后（设计 §4.3.13），dns 有 servers 才输出。
    # WARP 启用（标记/域名）时再合并 warp-core 片段（规则前置，
    # 落地>域名>标记>直连）；未启用原样返回，不调用 warp-core，
    # 没装 warp-core 建节点正常。nodes 须传管线期望节点集（新节点
    # 尚未落盘时 list_nodes 读不到）。
    from . import state
    from .server import settings, warp
    config = {"log": {"loglevel": "warning"}, "inbounds": []}
    config.update(settings.base_fragment())
    if nodes is None:
        nodes = state.list_nodes()
    return warp.merge_config(config, nodes)


def _alpn(node):
    """传输决定的 ALPN：gRPC 需 h2 首位、hysteria(QUIC) 需 h3。
    回落节点固定 http/1.1：未认证探针/浏览器若协商 h2，解密流
    转发到 HTTP/1.1 的 landing 会解析失败（实测），伪装站必须能正常打开。"""
    if (node.get("advanced") or {}).get("fallbacks"):
        return ["http/1.1"]
    if node["transport"] == "grpc":
        return ["h2"]
    if node["transport"] == "hysteria":
        return ["h3"]
    return None


def _stream(node):
    transport = node["transport"]
    security = node["security"]
    ss = {"method": transport, "security": security}
    tp = node.get("transport_params", {})
    adv_p = gen_advanced.params_of(node)
    if transport == "xhttp":
        # 服务端不写 mode：默认同时接受 auto/stream-up/packet-up，
        # mode 是客户端选择（实测：服务端钉死会拒其他模式客户端）。
        # host 默认不设（官方：服务端设 host 会校验一致，没事别设）。
        xh = {"path": tp.get("path") or "/"}
        if tp.get("host"):
            xh["host"] = tp["host"]
        extra = gen_advanced.xhttp_extra(adv_p, "server")
        if extra:
            xh["extra"] = extra
        ss["xhttpSettings"] = xh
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
    elif transport == "hysteria":
        hy = {"version": 2,
              "auth": node.get("credentials", {}).get("password", "")}
        if adv_p.get("hy_udp_idle_timeout"):
            hy["udpIdleTimeout"] = int(adv_p["hy_udp_idle_timeout"])
        ss["hysteriaSettings"] = hy
        fm = gen_advanced.hysteria_finalmask(adv_p, "server")
        if fm:
            ss["finalmask"] = fm
    sp = node.get("security_params", {})
    cred = node.get("credentials", {})
    if security == "tls":
        tls = {
            "serverName": sp.get("sni") or node.get("meta", {}).get("domain", ""),
            "certificates": [{
                "certificateFile": sp["cert_file"],
                "keyFile": sp["key_file"],
            }],
        }
        tls.update(gen_advanced.tls_server_extra(adv_p))
        # 回落节点 ALPN 固定 http/1.1 优先于用户 alpn（landing 兼容）
        if (node.get("advanced") or {}).get("fallbacks"):
            alpn = ["http/1.1"]
        else:
            alpn = adv_p.get("alpn") or _alpn(node)
        if alpn:
            tls["alpn"] = alpn
        if cred.get("ech_server_keys"):
            tls["echServerKeys"] = cred["ech_server_keys"]
        ss["tlsSettings"] = tls
    elif security == "reality":
        r = sp["reality"]
        rs = {
            "show": False,
            "target": r["target"],
            "xver": 0,
            "serverNames": r["server_names"],
            "privateKey": r["private_key"],
            "shortIds": r["short_ids"],
        }
        if cred.get("mldsa65_seed"):
            rs["mldsa65Seed"] = cred["mldsa65_seed"]
        rs.update(gen_advanced.reality_server_extra(adv_p))
        ss["realitySettings"] = rs
    return ss


def inbound_fragment(node):
    protocol = node["protocol"]
    cred = node["credentials"]
    inbound = {
        "tag": f"in-{node['id']}",
        "listen": node.get("listen", "0.0.0.0"),
        "port": node["port"],
        "protocol": protocol,
        "settings": {},
        "streamSettings": _stream(node),
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
    }
    email = f"{node['id']}@xcore"
    if protocol == "vless":
        user = {"id": cred["uuid"], "email": email}
        if node.get("advanced", {}).get("flow"):
            user["flow"] = node["advanced"]["flow"]
        inbound["settings"] = {
            "users": [user],
            "decryption": cred.get("decryption") or "none",
        }
    elif protocol == "vmess":
        inbound["settings"] = {
            "clients": [{"id": cred["uuid"], "alterId": 0, "email": email}],
        }
    elif protocol == "trojan":
        # Trojan 无 flow 字段（26.x 已移除，§4.3.11）
        inbound["settings"] = {
            "users": [{"password": cred["password"], "email": email}],
        }
    # fallbacks：仅 VLESS/Trojan+RAW+TLS（校验层已互斥拦截），
    # dest 显式 127.0.0.1:<landing端口>，xver=0（landing 不解析 PROXY）
    fb = (node.get("advanced") or {}).get("fallbacks")
    if fb and protocol in ("vless", "trojan"):
        inbound["settings"]["fallbacks"] = [
            {"dest": fb["dest"], "xver": int(fb.get("xver") or 0)}]
    elif protocol == "shadowsocks":
        # 外层 TLS/REALITY 下 UDP 中继无处承载，只开 TCP，避免明文 UDP SS
        inbound["settings"] = {
            "method": cred["method"],
            "password": cred["password"],
            "network": "tcp,udp" if node["security"] == "none" else "tcp",
        }
    elif protocol == "hysteria":
        # 认证在传输层 hysteriaSettings.auth（官方文档）；入站 settings
        # 用 clients 列表。只写 settings.users/auth 时 -test 能过但
        # 真连 auth failed 404（实测）。
        inbound["settings"] = {
            "version": 2,
            "clients": [{"auth": cred["password"], "email": email}],
        }
        # _stream 已生成 hysteriaSettings（含 udpIdleTimeout/finalmask），
        # 这里只确保 version/auth，不覆盖高级参数
        inbound["streamSettings"].setdefault(
            "hysteriaSettings",
            {"version": 2, "auth": cred["password"]})
    elif protocol == "socks":
        if cred.get("username"):
            inbound["settings"] = {
                "auth": "password",
                "accounts": [{"user": cred["username"],
                              "pass": cred["password"]}],
                "udp": True,
            }
        else:
            inbound["settings"] = {"auth": "noauth", "udp": True}
    elif protocol == "http":
        # HTTP 入站无 auth 字段，accounts 存在即要求认证
        if cred.get("username"):
            inbound["settings"] = {
                "accounts": [{"user": cred["username"],
                              "pass": cred["password"]}],
            }
        else:
            inbound["settings"] = {}
    return {"inbounds": [inbound]}
