"""服务端节点增删改查（设计 §2.2/§4）。菜单与 CLI 共用本层函数。

节点模型：
- credentials: 按协议凭据 + 秘密材料（decryption/mldsa65_seed/
  ech_server_keys 放这里以便 state.redact 脱敏）
- advanced: flow / vless_encryption(bool) / encryption(客户端公开值) /
  mldsa65 / ech / fallbacks
- security_params: sni/cert_file/key_file / reality{...} /
  mldsa65_verify / ech_config_list（公开值）
- transport_params: path / host / service_name / xhttp_mode
- meta: domain / public_host / cdn / external_port
- entry: direct | nginx | tls-fallback
"""
import base64
import os
import re
import secrets
import shutil
import uuid
from pathlib import Path

from .. import kernel, paths, pipeline, presets, state, validate
from ..errors import UsageError, ValidationError

# 预置展开时允许带入的参数字段
_PRESET_FIELDS = ("protocol", "transport", "security", "flow", "entry",
                  "method", "vless_encryption", "mldsa65", "ech",
                  "xhttp_mode", "auth", "fallbacks", "port")

# 高级可选参数（官方复审补齐，默认值取官方推荐，用户可改）：
# 存 advanced.params，服务端/客户端生成同源读取，modify 时保留。
ADVANCED_KEYS = (
    "fingerprint", "spider_x", "reality_min_client_ver",
    "reality_max_time_diff", "tls_min_version", "tls_max_version",
    "alpn", "cipher_suites",
    "xhttp_padding", "xhttp_no_grpc_header", "xhttp_no_sse_header",
    "xhttp_sc_max_each_post_bytes", "xhttp_sc_min_posts_interval_ms",
    "xhttp_sc_max_buffered_posts", "xhttp_sc_stream_up_server_secs",
    "xhttp_session_placement", "xhttp_seq_placement",
    "xhttp_uplink_http_method", "xhttp_xmux_max_concurrency",
    "xhttp_xmux_max_connections", "xhttp_download_address",
    "xhttp_download_port", "xhttp_download_sni",
    "grpc_authority", "grpc_multi_mode", "grpc_idle_timeout",
    "grpc_health_check_timeout", "grpc_permit_without_stream",
    "grpc_initial_windows_size", "ws_heartbeat_period", "early_data",
    "hy_congestion", "hy_up_mbps", "hy_down_mbps", "hy_udp_idle_timeout",
)


def _credentials(params):
    protocol = params["protocol"]
    if protocol == "vless":
        return {"uuid": str(uuid.uuid4())}
    if protocol == "vmess":
        return {"uuid": str(uuid.uuid4()), "alter_id": 0}
    if protocol in ("trojan", "hysteria"):
        return {"password": secrets.token_urlsafe(24)}
    if protocol == "shadowsocks":
        method = params["method"]
        if method in validate.SS2022_METHODS:
            size = validate.SS2022_METHODS[method]
            password = base64.b64encode(secrets.token_bytes(size)).decode()
        else:
            password = secrets.token_urlsafe(18)
        return {"method": method, "password": password}
    if protocol in ("socks", "http"):
        if params.get("auth"):
            return {"username": "u-" + secrets.token_hex(3),
                    "password": secrets.token_urlsafe(18)}
        return {}
    raise ValidationError(f"不支持的协议: {protocol}", code="NOT_IMPLEMENTED")


def _ensure_extras(cred, params, node):
    """按 params 的增强开关补齐/清除密钥材料，返回 (cred, public)。

    public: 应写入 security_params/advanced 的公开值
    (encryption/mldsa65_verify/ech_config_list)。已有密钥不重复生成
    （modify 时保持客户端产物稳定）；开关关闭则清除对应材料。
    """
    cred = dict(cred)
    public = {}
    old_sp = node.get("security_params", {})
    old_adv = node.get("advanced", {})
    if params.get("vless_encryption"):
        if not cred.get("decryption") or not old_adv.get("encryption"):
            dec, enc = kernel.vlessenc_pair()
            cred["decryption"] = dec
            public["encryption"] = enc
        else:
            public["encryption"] = old_adv["encryption"]
    else:
        cred.pop("decryption", None)
    if params.get("mldsa65"):
        if not cred.get("mldsa65_seed") or not old_sp.get("mldsa65_verify"):
            seed, verify = kernel.mldsa65_pair()
            cred["mldsa65_seed"] = seed
            public["mldsa65_verify"] = verify
        else:
            public["mldsa65_verify"] = old_sp["mldsa65_verify"]
    else:
        cred.pop("mldsa65_seed", None)
    if params.get("ech"):
        # public_name 必须是掩护名（官方默认 cloudflare-ech.com），不能是
        # 节点域名本身（外层 SNI 明文=真实域名，隐蔽收益为零）。旧节点
        # 若 public_name==域名，modify 时自动重新生成配对迁移（客户端
        # 产物 echConfigList 随之更新，需重新分发）。
        real_name = (params.get("sni") or params.get("domain") or "").lower()
        old_public = kernel.ech_public_name(old_sp.get("ech_config_list"))
        if not cred.get("ech_server_keys") \
                or not old_sp.get("ech_config_list") \
                or not old_public or old_public.lower() == real_name:
            config_list, server_keys = kernel.ech_pair()
            cred["ech_server_keys"] = server_keys
            public["ech_config_list"] = config_list
            public["ech_public_name"] = kernel.DEFAULT_ECH_PUBLIC_NAME
        else:
            public["ech_config_list"] = old_sp["ech_config_list"]
            public["ech_public_name"] = old_public
    else:
        cred.pop("ech_server_keys", None)
    return cred, public


def _build_node(params, existing=None):
    node = existing or {}
    node_id = node.get("id") or state.new_node_id()
    cred = node.get("credentials") or _credentials(params)
    # 协议内方法变更（SS）时密码长度可能不匹配，重新生成凭据
    if params["protocol"] == "shadowsocks" \
            and cred.get("method") != params.get("method"):
        cred = _credentials(params)
    if params["protocol"] in ("socks", "http"):
        # auth 开关变化时同步账号存在性
        if params.get("auth") and not cred.get("username"):
            cred = _credentials(params)
        elif not params.get("auth") and cred.get("username"):
            cred = {}
    cred, public = _ensure_extras(cred, params, node)

    security_params = {}
    cert_meta = {}
    if params["security"] == "tls":
        # 证书复制进数据根：面板证书私钥常为 root 0600，xcore 服务用户
        # 读不到会启动失败（实测）。副本 0600 归服务用户；源路径记
        # meta，管线每次 apply 时刷新副本，面板续期后自动跟随。
        dest_dir = paths.server_root() / "certs" / "nodes" / node_id
        dest_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(dest_dir, 0o700)
        except OSError:
            pass
        cert_copy = dest_dir / "fullchain.pem"
        key_copy = dest_dir / "privkey.pem"
        for src, dst in ((params["cert_file"], cert_copy),
                         (params["key_file"], key_copy)):
            if os.path.abspath(src) != os.path.abspath(dst):
                shutil.copyfile(src, dst)
        os.chmod(cert_copy, 0o644)
        os.chmod(key_copy, 0o600)
        security_params = {"sni": params.get("sni") or params.get("domain"),
                           "cert_file": str(cert_copy),
                           "key_file": str(key_copy)}
        cert_meta = {"cert_source_file": params["cert_file"],
                     "key_source_file": params["key_file"]}
    elif params["security"] == "reality":
        old = (node.get("security_params", {}).get("reality") or {})
        if old.get("private_key"):
            priv, pub = old["private_key"], old["public_key"]
            short_ids = old.get("short_ids") or [secrets.token_hex(4)]
        else:
            priv, pub = kernel.x25519_keypair()
            short_ids = [secrets.token_hex(4)]
        target = params["reality_target"]
        if ":" not in target:
            target = target + ":443"
        security_params = {"reality": {
            "target": target,
            "server_names": params["server_names"],
            "private_key": priv, "public_key": pub,
            "short_ids": short_ids,
        }}
    if public.get("mldsa65_verify"):
        security_params["mldsa65_verify"] = public["mldsa65_verify"]
    if public.get("ech_config_list"):
        security_params["ech_config_list"] = public["ech_config_list"]
        if public.get("ech_public_name"):
            security_params["ech_public_name"] = public["ech_public_name"]

    transport_params = {}
    if params["transport"] in ("xhttp", "websocket", "httpupgrade"):
        transport_params = {
            "path": params.get("path") or ("/" + secrets.token_hex(6)),
            "host": params.get("host") or "",
        }
        if params["transport"] == "xhttp":
            transport_params["xhttp_mode"] = params.get("xhttp_mode") or "auto"
    elif params["transport"] == "grpc":
        transport_params = {
            "service_name": params.get("service_name") or "GunService",
        }
    return {
        "id": node_id,
        "name": params.get("name") or node.get("name") or node_id,
        "created_at": node.get("created_at") or state.now_iso(),
        "preset": params.get("preset"),
        "protocol": params["protocol"],
        "transport": params["transport"],
        "security": params["security"],
        "listen": params.get("listen") or "0.0.0.0",
        "port": params["port"],
        "entry": params.get("entry") or "direct",
        "credentials": cred,
        "transport_params": transport_params,
        "security_params": security_params,
        "advanced": {"flow": params.get("flow") or "",
                     "vless_encryption": bool(params.get("vless_encryption")),
                     "encryption": public.get("encryption"),
                     "mldsa65": bool(params.get("mldsa65")),
                     "ech": bool(params.get("ech")),
                     "fallbacks": _fallbacks_value(params, node),
                     "params": {k: params[k] for k in ADVANCED_KEYS
                                if params.get(k) not in (None, "")}},
        "products": ["share", "xray-outbound", "xray-client"],
        "meta": {"domain": params.get("domain") or "",
                 "public_host": params.get("public_host") or "",
                 "cdn": bool(params.get("cdn")),
                 "external_port": params.get("external_port"),
                 **cert_meta},
    }


def _fallbacks_value(params, existing):
    """回落期望状态：{dest: 127.0.0.1:<landing端口>, xver: 0} 或 None。
    dest 以 landing 状态文件为事实源；改端口事务统一同步。"""
    if not params.get("fallbacks"):
        return None
    from . import landing
    return {"dest": landing.dest(), "xver": 0}


def resolve_params(args):
    """预置形态与显式形态二选一，混用报错（设计 §3.3）。"""
    preset_name = args.get("preset")
    explicit = [k for k in ("protocol", "transport", "security") if args.get(k)]
    if preset_name and explicit:
        raise UsageError("--preset 与 --protocol/--transport/--security 不能混用",
                         code="PARAM_CONFLICT")
    params = dict(args)
    if preset_name:
        preset = presets.get_preset(preset_name)
        if not preset:
            raise UsageError(
                f"未知预置档位: {preset_name}（见 xcore server preset list）",
                code="UNKNOWN_PRESET")
        if not preset.get("supported", True):
            raise ValidationError(
                f"预置档位 {preset_name} 当前不支持: "
                f"{preset.get('unsupported_reason', '见 protocol-matrix')}",
                code="PRESET_UNSUPPORTED")
        for k in _PRESET_FIELDS:
            if preset.get(k) is not None and params.get(k) is None:
                params[k] = preset[k]
        # 默认监听只是默认值：用户显式 --listen 优先（不写死回环）
        if not params.get("listen") and preset.get("default_listen"):
            params["listen"] = preset["default_listen"]
        params["preset"] = preset_name
    else:
        missing = [f"--{k}" for k in ("protocol", "transport", "security")
                   if not args.get(k)]
        if missing:
            raise UsageError(
                "缺少必填参数: " + ", ".join(missing) +
                "（或使用 --preset <档位>）", code="MISSING_PARAM")
    # VLESS 默认开 ENC（与预置一致，安全性优先）；回落互斥保持关，
    # 显式 --no-vless-encryption（False）不覆盖。modify 走已有状态不经此。
    if params.get("protocol") == "vless" \
            and params.get("vless_encryption") is None \
            and not params.get("fallbacks") \
            and params.get("entry") != "tls-fallback":
        params["vless_encryption"] = True
    if params.get("server_names") and isinstance(params["server_names"], str):
        params["server_names"] = [s.strip() for s in
                                  params["server_names"].split(",") if s.strip()]
    return params


def add_node(args):
    params = resolve_params(args)
    if params.get("entry") == "nginx" and not params.get("listen"):
        params["listen"] = "127.0.0.1"
    validate.validate_combo(params)
    validate.validate_tls_cert(params)  # 证书/SNI 不匹配自动选证或硬报错
    # Nginx 前置回环入站用 19000-19999 段（设计 §5.5），直连用 20000 段；
    # tls-fallback 档默认 8443（设计预留回落入口，可显式改其他端口）
    port_range = (19000, 19999) if params.get("entry") == "nginx" else None
    if params.get("entry") == "tls-fallback" and not params.get("port"):
        params["port"] = 8443
    params["port"] = validate.validate_port(
        params.get("port"), udp=params["protocol"] == "hysteria",
        port_range=port_range,
        allow_reserved=(8443,) if params.get("entry") == "tls-fallback"
        else ())
    landing_result = None
    if params.get("fallbacks"):
        # dest 不能指向死端口：先拉起 landing 并健康检查
        from . import landing
        landing_result = landing.start()
    node = _build_node(params)
    nodes = state.list_nodes() + [node]
    result = pipeline.apply_nodes(nodes, label=f"add {node['id']}")
    out = {"node": state.redact(node),
           "resolved_params": _resolved(params, node),
           "backup_id": result["backup_id"], "health": result["health"],
           "products": _product_paths(node),
           "warnings": _product_warnings(node, params)}
    if landing_result is not None:
        out["landing"] = landing_result
        from . import fallback as fallback_mod
        out["fallback_health"] = fallback_mod.health()["trio"]
    return out


def _resolved(params, node):
    keys = ("preset", "protocol", "transport", "security", "flow", "entry",
            "listen", "domain", "reality_target", "server_names", "path",
            "host", "service_name", "xhttp_mode", "method", "cdn",
            "vless_encryption", "mldsa65", "ech", "auth", "external_port",
            "fallbacks") + ADVANCED_KEYS
    out = {k: params.get(k) for k in keys if params.get(k) not in (None, "")}
    out["port"] = node["port"]
    out["name"] = node["name"]
    # path/service_name 可能由程序自动分配，回显实际值
    tp = node.get("transport_params", {})
    for k in ("path", "service_name"):
        if tp.get(k):
            out[k] = tp[k]
    return out


def _product_warnings(node, params=None):
    """产物地址不可远程使用时显式警告（实测）。"""
    warnings = []
    if params and params.get("cert_auto_selected"):
        sel = params["cert_auto_selected"]
        warnings.append(
            f"原证书与 SNI 域名 {sel['for_domain']} 不匹配，已自动改用"
            f"匹配证书 {sel['cert_file']}")
    if node["protocol"] in ("socks", "http") \
            and not node.get("credentials", {}).get("username") \
            and node.get("listen") not in ("127.0.0.1", "::1"):
        warnings.append(
            f"{node['protocol']} 无认证公网监听（{node.get('listen')}）"
            "等于开放代理，已按 --yes 确认创建，请自行评估暴露风险")
    meta = node.get("meta", {})
    if node.get("entry") == "nginx":
        return warnings
    if meta.get("cdn"):
        if not meta.get("public_host"):
            warnings.append(
                "CDN/Argo 模式未设 --public-host 隧道域名，产物地址"
                "回退 domain/探测 IP，边缘入口可能不对")
        return warnings
    # 直连模式：产物 server 用公网 IP，域名只作 SNI/证书用途
    from .. import gen_client
    public_host = meta.get("public_host") or ""
    if public_host and not gen_client._is_ip(public_host):
        warnings.append(
            f"直连模式 --public-host 域名 {public_host} 不作连接地址"
            "（域名经 CDN 代理时非标端口不转发），产物 server 已用"
            "公网 IP、SNI 保留证书域名；要走隧道域名请加 --cdn "
            "并设 --external-port 443")
    elif not public_host and not gen_client.detect_public_host():
        warnings.append(
            "未设 --public-host 且探测不到公网 IP，产物地址为 "
            "127.0.0.1 仅本机可用，可 node mod --public-host <公网IP> 指定")
    return warnings


def _product_paths(node):
    from .. import paths
    out = paths.server_root() / "out"
    return {"share_link_file": str(out / f"{node['id']}.link"),
            "outbound_file": str(out / f"{node['id']}.outbound.json"),
            "client_config_file": str(out / f"{node['id']}.client.json")}


def list_nodes():
    return [state.redact(n) for n in state.list_nodes()]


def show_node(node_id):
    node = state.get_node(node_id)
    data = state.redact(node)
    data["products"] = _product_paths(node)
    return data


def delete_node(node_id):
    existing = state.get_node(node_id)  # 不存在 -> 4
    node_id = existing["id"]  # 按名调用时解析为真 id，否则删不掉还假成功
    # 联动顺序（设计 §5.3）：先摘 Nginx 标记段，再删节点走管线，
    # 成功后吊销/清理分享引用。Nginx 摘除失败不静默，明确报错且不删节点。
    nginx_result = None
    if existing.get("entry") == "nginx":
        from .. import nginx_insert
        domain = existing.get("meta", {}).get("domain")
        path = existing.get("transport_params", {}).get("path")
        if domain and path:
            nginx_result = nginx_insert.remove(domain, path)
    nodes = [n for n in state.list_nodes() if n["id"] != node_id]
    result = pipeline.apply_nodes(nodes, label=f"del {node_id}")
    from . import share, warp
    share_result = share.prune_missing_nodes()
    out = {"deleted": node_id, "backup_id": result["backup_id"],
           "health": result["health"], "nginx": nginx_result,
           "share_prune": share_result,
           "warp_prune": warp.prune_missing_nodes()}
    if (existing.get("advanced") or {}).get("fallbacks"):
        out["landing"] = "未停（删回落节点不动 landing 服务本身）"
    return out


def rename_node(node_id, name):
    if not name:
        raise UsageError("缺少必填参数 --name", code="MISSING_PARAM")
    node_id = state.get_node(node_id)["id"]  # 按名解析真 id
    nodes = state.list_nodes()
    for n in nodes:
        if n["id"] == node_id:
            n["name"] = name
            break
    result = pipeline.apply_nodes(nodes, label=f"rename {node_id}")
    return {"id": node_id, "name": name, "backup_id": result["backup_id"],
            "health": result["health"]}


def modify_node(node_id, args):
    existing = state.get_node(node_id)
    node_id = existing["id"]  # 按名调用（argo attach）解析真 id，否则改动被丢弃假成功
    adv = existing.get("advanced", {})
    meta = existing.get("meta", {})
    # 以现有期望状态为底，叠加显式修改项；协议组合变更走同一校验
    params = {
        "protocol": args.get("protocol") or existing["protocol"],
        "transport": args.get("transport") or existing["transport"],
        "security": args.get("security") or existing["security"],
        "flow": args.get("flow", adv.get("flow", "")),
        "listen": args.get("listen") or existing.get("listen"),
        "name": args.get("name") or existing.get("name"),
        # 显式传空字符串 = 清除（detach 回直连时清 public_host/domain）
        "domain": args["domain"] if args.get("domain") is not None
        else meta.get("domain"),
        "public_host": args["public_host"]
        if args.get("public_host") is not None
        else meta.get("public_host"),
        "preset": existing.get("preset"),
        "fallbacks": args.get("fallbacks")
        if args.get("fallbacks") is not None
        else bool(adv.get("fallbacks")),
        "vless_encryption": args.get("vless_encryption")
        if args.get("vless_encryption") is not None
        else adv.get("vless_encryption", False),
        "mldsa65": args.get("mldsa65") if args.get("mldsa65") is not None
        else adv.get("mldsa65", False),
        "ech": args.get("ech") if args.get("ech") is not None
        else adv.get("ech", False),
        "cdn": args.get("cdn") if args.get("cdn") is not None
        else meta.get("cdn", False),
        "entry": args.get("entry") or existing.get("entry") or "direct",
        "external_port": args.get("external_port")
        if args.get("external_port") is not None
        else meta.get("external_port"),
        "auth": args.get("auth") if args.get("auth") is not None
        else bool(existing.get("credentials", {}).get("username")),
    }
    sp = existing.get("security_params", {})
    params["sni"] = args.get("sni") or sp.get("sni")
    params["cert_file"] = args.get("cert_file") or sp.get("cert_file")
    params["key_file"] = args.get("key_file") or sp.get("key_file")
    reality = sp.get("reality") or {}
    params["reality_target"] = args.get("reality_target") or reality.get("target")
    sn = args.get("server_names") or reality.get("server_names")
    if isinstance(sn, str):
        sn = [s.strip() for s in sn.split(",") if s.strip()]
    params["server_names"] = sn
    for k in ADVANCED_KEYS:
        params[k] = args.get(k) if args.get(k) is not None \
            else adv.get("params", {}).get(k)
    params["yes"] = args.get("yes")
    tp = existing.get("transport_params", {})
    params["path"] = args.get("path") or tp.get("path")
    # host 显式空字符串 = 清除（清掉 argo 残留 Host 头）
    params["host"] = args["host"] if args.get("host") is not None \
        else tp.get("host")
    params["service_name"] = args.get("service_name") or tp.get("service_name")
    params["xhttp_mode"] = args.get("xhttp_mode") or tp.get("xhttp_mode")
    params["method"] = args.get("method") or existing.get(
        "credentials", {}).get("method")
    validate.validate_combo(params)
    validate.validate_tls_cert(params)  # 证书/SNI 不匹配自动选证或硬报错
    if params.get("fallbacks"):
        from . import landing
        landing.start()
    new_port = args.get("port", existing["port"])
    if int(new_port) != int(existing["port"]):
        params["port"] = validate.validate_port(
            new_port, exclude_node=node_id,
            udp=params["protocol"] == "hysteria",
            allow_reserved=(8443,)
            if params.get("entry") == "tls-fallback" else ())
    else:
        params["port"] = int(existing["port"])
    # 协议变更时凭据不通用，重新生成
    keep = existing if params["protocol"] == existing["protocol"] else {
        "id": existing["id"], "created_at": existing.get("created_at"),
        "name": existing.get("name")}
    node = _build_node(params, existing=keep)
    nodes = [node if n["id"] == node_id else n for n in state.list_nodes()]
    result = pipeline.apply_nodes(nodes, label=f"mod {node_id}")
    return {"node": state.redact(node), "backup_id": result["backup_id"],
            "health": result["health"],
            "warnings": _product_warnings(node, params)}


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_TUNNEL_PROTOCOLS = {"vless", "vmess", "trojan"}
_TUNNEL_TRANSPORTS = {"websocket", "xhttp", "httpupgrade", "grpc"}


def set_endpoint(node_id, server, sni=None, port=443):
    """Argo attach 契约：把节点端点改到隧道域名。

    复用既有等价能力 node mod（--public-host/--external-port/--sni/
    --host/--cdn）走同一管线（校验→落盘→重启→健康检查→失败回滚），
    服务端监听端口不变，客户端产物指向 server:port。
    Reality/UDP/裸 TCP/nginx 入口明确 UNSUPPORTED，不假成功。
    """
    server = (server or "").strip().lower()
    sni = (sni or server).strip().lower()
    if not _DOMAIN_RE.match(server):
        raise UsageError(f"--server 必须是域名形态（无 scheme/路径/端口，非 IP）: {server}",
                         code="BAD_DOMAIN")
    if not _DOMAIN_RE.match(sni):
        raise UsageError(f"--sni 必须是域名形态: {sni}", code="BAD_DOMAIN")
    try:
        port = int(port or 443)
    except (TypeError, ValueError):
        raise UsageError(f"非法端口: {port}", code="BAD_PORT") from None
    if not (1 <= port <= 65535):
        raise UsageError(f"非法端口: {port}", code="BAD_PORT")
    existing = state.get_node(node_id)  # 不存在 -> NotFound(4)
    proto, transport = existing.get("protocol"), existing.get("transport")
    security, entry = existing.get("security"), existing.get("entry") or "direct"
    if (proto not in _TUNNEL_PROTOCOLS or transport not in _TUNNEL_TRANSPORTS
            or security == "reality" or entry == "nginx"):
        raise ValidationError(
            f"节点 {node_id}（{proto}+{transport}+{security}, entry={entry}）"
            "不能进 Argo 隧道：隧道只转发 vless/vmess/trojan 的 "
            "websocket/xhttp/httpupgrade/grpc，Reality/UDP/裸 TCP 走直连，"
            "nginx 入口请用 server nginx insert 管理域名",
            code="UNSUPPORTED",
            detail={"unsupported": True, "node": node_id, "protocol": proto,
                    "transport": transport, "security": security,
                    "entry": entry})
    meta = existing.get("meta", {})
    prev = {"server": meta.get("public_host") or meta.get("domain"),
            "port": meta.get("external_port") or existing.get("port"),
            "sni": (existing.get("security_params") or {}).get("sni")}
    result = modify_node(node_id, {
        "public_host": server, "external_port": port, "sni": sni,
        "host": sni, "cdn": True, "yes": True})
    result.update({"endpoint": {"server": server, "sni": sni, "port": port,
                                "via": "argo"},
                   "previous": prev,
                   "share_refresh_required": True})
    return result
