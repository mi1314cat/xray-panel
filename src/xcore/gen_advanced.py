"""高级可选参数生成（官方复审补齐）。

参数存节点 advanced.params，服务端入站与客户端出站产物同源读取；
默认值取官方推荐/内核默认，未设置时不写字段（不发明默认值）。
依据：xtls.github.io XHTTP / REALITY / TLS / gRPC / WebSocket /
Hysteria / FinalMask 文档（见复审报告）。
"""


def params_of(node):
    return (node.get("advanced") or {}).get("params") or {}


def _num(v):
    s = str(v)
    return int(s) if s.isdigit() else s


def xhttp_extra(p, side, download=None):
    """XHTTP extra 容器。官方：extra 存在时只有 host/path/mode/extra
    生效；服务端只写服务端字段，客户端只写客户端字段。"""
    extra = {}
    if p.get("xhttp_padding"):
        extra["xPaddingBytes"] = _num(p["xhttp_padding"])
    if p.get("xhttp_sc_max_each_post_bytes"):
        extra["scMaxEachPostBytes"] = _num(
            p["xhttp_sc_max_each_post_bytes"])
    if p.get("xhttp_session_placement"):
        extra["sessionPlacement"] = p["xhttp_session_placement"]
    if p.get("xhttp_seq_placement"):
        extra["seqPlacement"] = p["xhttp_seq_placement"]
    if p.get("xhttp_uplink_http_method"):
        extra["uplinkHTTPMethod"] = p["xhttp_uplink_http_method"]
    if side == "server":
        if p.get("xhttp_no_sse_header"):
            extra["noSSEHeader"] = True
        if p.get("xhttp_sc_max_buffered_posts"):
            extra["scMaxBufferedPosts"] = int(
                p["xhttp_sc_max_buffered_posts"])
        if p.get("xhttp_sc_stream_up_server_secs") not in (None, ""):
            extra["scStreamUpServerSecs"] = _num(
                p["xhttp_sc_stream_up_server_secs"])
    else:
        if p.get("xhttp_no_grpc_header"):
            extra["noGRPCHeader"] = True
        if p.get("xhttp_sc_min_posts_interval_ms"):
            extra["scMinPostsIntervalMs"] = _num(
                p["xhttp_sc_min_posts_interval_ms"])
        xmux = {}
        if p.get("xhttp_xmux_max_concurrency"):
            xmux["maxConcurrency"] = _num(
                p["xhttp_xmux_max_concurrency"])
        if p.get("xhttp_xmux_max_connections"):
            xmux["maxConnections"] = _num(
                p["xhttp_xmux_max_connections"])
        if xmux:
            # 官方：xmux 任一项填值后其余不再自动默认，须全部显式填写；
            # 这里补全官方默认全集，避免半套配置改变行为。
            xmux.setdefault("cMaxReuseTimes", 0)
            xmux.setdefault("hMaxRequestTimes", "600-900")
            xmux.setdefault("hMaxReusableSecs", "1800-3000")
            xmux.setdefault("hKeepAlivePeriod", 0)
            extra["xmux"] = xmux
        if download:
            extra["downloadSettings"] = download
    return extra


def grpc_settings(p, service_name):
    out = {"serviceName": service_name}
    if p.get("grpc_authority"):
        out["authority"] = p["grpc_authority"]
    if p.get("grpc_multi_mode"):
        out["multiMode"] = True
    for key, field in (("grpc_idle_timeout", "idle_timeout"),
                       ("grpc_health_check_timeout",
                        "health_check_timeout"),
                       ("grpc_initial_windows_size",
                        "initial_windows_size")):
        if p.get(key):
            out[field] = int(p[key])
    if p.get("grpc_permit_without_stream"):
        out["permit_without_stream"] = True
    return out


def ws_settings(p, path, host):
    out = {"path": path}
    if host:
        out["headers"] = {"Host": host}
    if p.get("ws_heartbeat_period"):
        out["heartbeatPeriod"] = int(p["ws_heartbeat_period"])
    return out


def early_data_path(p, path):
    """WS/HTTPUpgrade Early Data：path 后 ?ed=<bytes>。"""
    if p.get("early_data"):
        sep = "&" if "?" in path else "?"
        return f"{path}{sep}ed={int(p['early_data'])}"
    return path


def tls_server_extra(p):
    out = {}
    if p.get("tls_min_version"):
        out["minVersion"] = str(p["tls_min_version"])
    if p.get("tls_max_version"):
        out["maxVersion"] = str(p["tls_max_version"])
    if p.get("cipher_suites"):
        out["cipherSuites"] = p["cipher_suites"]
    return out


def reality_server_extra(p):
    out = {}
    if p.get("reality_min_client_ver"):
        out["minClientVer"] = str(p["reality_min_client_ver"])
    if p.get("reality_max_time_diff"):
        out["maxTimeDiff"] = int(p["reality_max_time_diff"])
    return out


def hysteria_finalmask(p, side):
    """拥塞控制在 finalmask.quicParams（官方 FinalMask 文档）。

    hy_up_mbps/hy_down_mbps 以客户端视角定义（上行/下行）；
    服务端生成时交换（服务端 brutalUp 是服务端发送=客户端下载）。
    """
    if not (p.get("hy_congestion") or p.get("hy_up_mbps")
            or p.get("hy_down_mbps")):
        return None
    qp = {}
    if p.get("hy_congestion"):
        qp["congestion"] = p["hy_congestion"]
    up, down = p.get("hy_up_mbps"), p.get("hy_down_mbps")
    if side == "server":
        up, down = down, up
    if up:
        qp["brutalUp"] = f"{int(up)} mbps"
    if down:
        qp["brutalDown"] = f"{int(down)} mbps"
    return {"quicParams": qp}
