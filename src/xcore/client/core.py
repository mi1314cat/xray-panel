"""客户端核心：设置/状态、完整配置生成、last-good 事务管线、服务、备份。

与服务端同源原则：节点存完整 Xray 出站（服务端产物 outbound 或链接
解析结果），完整客户端配置 = 本地入口 + 当前节点出站 + 路由/DNS，
为派生物可随时重建（设计 §4.1/§5.1）。
切换事务：快照 last-good → staging 生成 → 内核校验 → 原子替换 →
重启 → 健康检查（进程/端口/可选协议探针）→ 失败恢复 last-good。
"""
import copy
import fcntl
import json
import os
import secrets
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

from .. import kernel, paths, service, state
from ..errors import NotFoundError, RuntimeFailure, ValidationError

UNIT = "xcore-client.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT

DEFAULT_SETTINGS = {
    "inbound": {"listen": "127.0.0.1", "socks_port": 10808,
                "http_port": 10809, "udp": True},
    "routing": {"mode": "rule", "domain_strategy": "IPIfNonMatch",
                "rules": []},
    "dns": {"servers": ["1.1.1.1", "8.8.8.8"],
            "query_strategy": "UseIP"},
    "dialer": {"enabled": False, "addr": "127.0.0.1:18081",
               "doh": "https://dns.alidns.com/dns-query"},
}
PRIVATE_CIDRS = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
                 "192.168.0.0/16", "169.254.0.0/16", "::1/128",
                 "fc00::/7", "fe80::/10"]


@contextmanager
def client_lock():
    root = paths.ensure_client_dirs()
    lock_file = open(root / ".lock", "w")
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(lock_file, fcntl.LOCK_UN)
        lock_file.close()


# ---------------------------------------------------------------- 状态/设置

def settings_path():
    return paths.client_root() / "settings.json"


def state_path():
    return paths.client_root() / "state.json"


def config_path():
    return paths.client_root() / "config.json"


def get_settings():
    saved = state.read_json(settings_path(), {}) or {}
    merged = copy.deepcopy(DEFAULT_SETTINGS)
    for section, values in saved.items():
        if isinstance(values, dict) and section in merged:
            merged[section].update(values)
        else:
            merged[section] = values
    return merged


def save_settings(settings):
    paths.ensure_client_dirs()
    state.atomic_write_json(settings_path(), settings)


def get_state():
    return state.read_json(state_path(), {}) or {}


def save_state(data):
    paths.ensure_client_dirs()
    state.atomic_write_json(state_path(), data)


def current_node_id():
    return get_state().get("current_node_id")


def node_path(node_id):
    return paths.client_root() / "nodes" / f"{node_id}.json"


def list_nodes():
    d = paths.client_root() / "nodes"
    if not d.exists():
        return []
    nodes = []
    for f in sorted(d.glob("*.json")):
        try:
            nodes.append(json.loads(f.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return nodes


def get_node(node_id):
    # 支持 id 精确与名称唯一匹配（菜单/WebUI 友好，歧义硬报错）
    p = node_path(node_id)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    matches = [n for n in list_nodes() if n.get("name") == node_id]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ValidationError(f"名称匹配多个节点，请用 id: {node_id}",
                              code="AMBIGUOUS_NODE")
    raise NotFoundError(f"客户端节点不存在: {node_id}",
                        code="NODE_NOT_FOUND")


def save_node(node):
    paths.ensure_client_dirs()
    state.atomic_write_json(node_path(node["id"]), node)


def redact_node(node):
    n = copy.deepcopy(node)
    out = n.get("outbound", {})
    settings = out.get("settings", {})
    for k in ("id", "password", "auth", "pass", "encryption"):
        v = settings.get(k)
        if isinstance(v, str) and len(v) > 4 and v != "none":
            settings[k] = "***" + v[-4:]
    n["current"] = node.get("id") == current_node_id()
    return n


def node_summary(node):
    out = node.get("outbound", {})
    s = out.get("settings", {})
    ss = out.get("streamSettings", {})
    return {"id": node["id"], "name": node.get("name"),
            "protocol": out.get("protocol"),
            "address": s.get("address"), "port": s.get("port"),
            "transport": ss.get("method"), "security": ss.get("security"),
            "source": node.get("source", {}).get("type"),
            "current": node["id"] == current_node_id(),
            "test": node.get("test"),
            "use_browser": node.get("use_browser"),
            "can_use_dialer": _dialer_eligible(node)}


def _dialer_eligible(node):
    from . import dialer as client_dialer
    return client_dialer.eligible(node)[0]


# ---------------------------------------------------------------- 配置生成

def build_config(node=None, settings=None, tun=None, tproxy=None):
    settings = settings or get_settings()
    inbound = settings["inbound"]
    inbounds = []
    if tun and tun.get("enabled"):
        # 原生 TUN 入站（设计 §8）：自动路由接管 + 出站绑物理网卡防回环；
        # autoSystemDnsToGateway 仅 systemd-resolved 运行时启用
        tun_settings = {
            "name": tun.get("iface") or "xcore-tun",
            "mtu": 1500,
            "gateway": tun["gateway"],
            "autoSystemRoutingTable": tun["routing_table"],
            "autoOutboundsInterface": "auto",
        }
        if tun.get("dns_mode") == "gateway":
            tun_settings["autoSystemDnsToGateway"] = True
        inbounds.append({"tag": "tun-in", "protocol": "tun",
                         "settings": tun_settings,
                         "sniffing": {"enabled": True,
                                      "destOverride": ["http", "tls",
                                                       "quic"]}})
    if tproxy and tproxy.get("enabled"):
        # TPROXY tunnel 入站（官方形态）：followRedirect + sockopt.tproxy，
        # nft 把本机/转发流量 tproxy 到回环端口；IPv6 开时加 ::1 入站
        from . import tproxy as client_tproxy
        tport = int(tproxy.get("port") or client_tproxy.TPROXY_PORT)
        for tag, listen in (("tproxy-in", "127.0.0.1"),) + (
                (("tproxy-in6", "::1"),)
                if tproxy.get("ipv6") == "on" else ()):
            inbounds.append({
                "tag": tag, "listen": listen, "port": tport,
                "protocol": "tunnel",
                "settings": {"allowedNetwork": "tcp,udp",
                             "followRedirect": True},
                "sniffing": {"enabled": True,
                             "destOverride": ["http", "tls", "quic"]},
                "streamSettings": {"sockopt": {"tproxy": "tproxy"}}})
    if inbound.get("socks_port"):
        inbounds.append({
            "tag": "socks-in", "listen": inbound["listen"],
            "port": int(inbound["socks_port"]), "protocol": "socks",
            "settings": {"udp": bool(inbound.get("udp", True))},
            "sniffing": {"enabled": True,
                         "destOverride": ["http", "tls", "quic"]}})
    if inbound.get("http_port"):
        inbounds.append({
            "tag": "http-in", "listen": inbound["listen"],
            "port": int(inbound["http_port"]), "protocol": "http",
            "settings": {},
            "sniffing": {"enabled": True,
                         "destOverride": ["http", "tls"]}})
    outbounds = []
    if node is not None:
        proxy = copy.deepcopy(node["outbound"])
        proxy["tag"] = "proxy"
        from . import dialer as client_dialer
        if client_dialer.want(node, settings.get("dialer")):
            client_dialer.adapt_outbound(proxy)
        outbounds.append(proxy)
    outbounds += [{"protocol": "freedom", "tag": "direct"},
                  {"protocol": "blackhole", "tag": "block"},
                  {"protocol": "dns", "tag": "dns-out"}]
    if tproxy and tproxy.get("enabled"):
        # 全部出站带绕行 mark，nft 见 mark return 防回环
        from . import tproxy as client_tproxy
        for out in outbounds:
            if out["tag"] == "block":
                continue
            ss = out.setdefault("streamSettings", {})
            sockopt = ss.setdefault("sockopt", {})
            sockopt["mark"] = client_tproxy.BYPASS_MARK
    routing = settings["routing"]
    mode = routing.get("mode", "rule")
    rules = []
    transparent = tun if (tun and tun.get("enabled")) else (
        tproxy if (tproxy and tproxy.get("enabled")) else None)
    if transparent is not None:
        # 透明代理规则序（TUN/TPROXY 共用）：DNS 上游（防回环）→
        # 53 劫持 → SSH/节点/局域网硬绕行 → 私网直连 → IPv6 阻断
        # （节点无 v6 出口时）→ 用户规则 → 其余全走代理。
        # 透明模式忽略 routing.mode 的 direct 终局。
        in_tags = (["tun-in"] if transparent is tun
                   else ["tproxy-in", "tproxy-in6"])
        rules.append({"type": "field", "inboundTag": ["dns-in"],
                      "outboundTag":
                      transparent.get("dns_upstream") or "proxy"})
        rules.append({"type": "field", "port": "53",
                      "outboundTag": "dns-out"})
        if transparent is tun:
            rules.append({"type": "field", "inboundTag": in_tags,
                          "sourcePort": "22,2222",
                          "outboundTag": "direct"})
        if transparent.get("bypass_ips"):
            rules.append({"type": "field", "inboundTag": in_tags,
                          "ip": transparent["bypass_ips"],
                          "outboundTag": "direct"})
        rules.append({"type": "field", "ip": PRIVATE_CIDRS,
                      "outboundTag": "direct"})
        if transparent.get("ipv6") == "on" and \
                transparent.get("ipv6_exit") == "block":
            rules.append({"type": "field", "ip": ["::/0"],
                          "outboundTag": "block"})
        rules += copy.deepcopy(routing.get("rules") or [])
        rules.append({"type": "field", "network": "tcp,udp",
                      "outboundTag": "proxy" if node is not None
                      else "direct"})
    elif mode == "direct" or node is None:
        rules.append({"type": "field", "port": "53",
                      "outboundTag": "dns-out"})
        rules.append({"type": "field", "network": "tcp,udp",
                      "outboundTag": "direct"})
    elif mode == "proxy":
        rules.append({"type": "field", "port": "53",
                      "outboundTag": "dns-out"})
        rules.append({"type": "field", "network": "tcp,udp",
                      "outboundTag": "proxy"})
    elif mode == "rule":
        # 私网/局域网/元数据直连（防回环与内网误走代理），其余走代理；
        # 用户自定义规则在前（显式优先）
        rules.append({"type": "field", "port": "53",
                      "outboundTag": "dns-out"})
        rules += copy.deepcopy(routing.get("rules") or [])
        rules.append({"type": "field", "ip": PRIVATE_CIDRS,
                      "outboundTag": "direct"})
        rules.append({"type": "field", "network": "tcp,udp",
                      "outboundTag": "proxy"})
    else:
        raise ValidationError(f"未知路由模式: {mode}", code="BAD_ROUTING_MODE")
    dns = settings["dns"]
    config = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": dns.get("servers") or ["1.1.1.1"],
                "queryStrategy": dns.get("query_strategy") or "UseIP",
                "tag": "dns-in"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": routing.get("domain_strategy")
                    or "IPIfNonMatch", "rules": rules},
    }
    return config


def validate_outbound(outbound):
    """单出站内核校验：拼最小完整配置过 xray run -test。"""
    probe = {"log": {"loglevel": "warning"},
             "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1",
                           "port": 10808, "protocol": "socks",
                           "settings": {"udp": True}}],
             "outbounds": [copy.deepcopy(outbound),
                           {"protocol": "freedom", "tag": "direct"}]}
    tmp = paths.ensure_client_dirs() / f".probe-{secrets.token_hex(3)}.json"
    try:
        state.atomic_write_json(tmp, probe)
        ok, output = kernel.run_test_file(tmp)
    finally:
        tmp.unlink(missing_ok=True)
    if not ok:
        raise ValidationError(f"节点出站配置被内核拒绝: {output}",
                              code="NODE_CONFIG_INVALID")


# ---------------------------------------------------------------- 服务

def _systemctl(*args, timeout=30):
    cmd = ["systemctl", *args]
    # Web UI 以 xcore 服务用户运行：启停经窄 sudoers 放行（见 webui.py）
    if os.geteuid() != 0 and args and args[0] in ("start", "stop",
                                                   "restart"):
        cmd = ["sudo", "-n", *cmd]
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=timeout)


def _dialer_active():
    from . import dialer as client_dialer
    node_id = current_node_id()
    node = get_node(node_id) if node_id else None
    return client_dialer.want(node)


def unit_content(tun_enabled=None, dialer_active=None):
    # TUN/TPROXY 模式需 root/CAP_NET_ADMIN；普通模式 xcore 用户。
    # ExecStartPre reconcile：boot 后非 persist 自动关闭、确认超时
    # 清理、残留自检（+ 前缀以 root 执行，锁冲突时让行不阻塞启动）。
    if tun_enabled is None:
        from . import tproxy as client_tproxy
        from . import tun as client_tun
        tun_enabled = client_tun.is_enabled() or \
            client_tproxy.is_enabled()
    user = "root" if tun_enabled else (
        "xcore" if service._user_exists("xcore") else "root")
    if dialer_active is None:
        dialer_active = _dialer_active()
    from . import dialer as client_dialer
    env_line = (f"Environment=XRAY_BROWSER_DIALER={client_dialer.addr()}\n"
                if dialer_active else "")
    return f"""[Unit]
Description=X Core Xray client
After=network-online.target
StartLimitIntervalSec=0
Wants=network-online.target

[Service]
Type=simple
User={user}
ExecStartPre=+{paths.home()}/bin/xcore --json client tun reconcile
ExecStartPre=+{paths.home()}/bin/xcore --json client tproxy reconcile
{env_line}ExecStart={paths.kernel_bin()} run -config {config_path()}
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
"""


def install_unit():
    if paths.service_mode() != "systemd":
        return {"mode": "none", "unit": UNIT, "installed": False}
    service.ensure_user_and_ownership()
    UNIT_PATH.write_text(unit_content(), encoding="utf-8")
    _systemctl("daemon-reload")
    _systemctl("enable", UNIT)
    return {"mode": "systemd", "unit": UNIT, "installed": True}


def is_active():
    if paths.service_mode() != "systemd":
        return None
    return _systemctl("is-active", UNIT).stdout.strip() == "active"


def service_status():
    if paths.service_mode() != "systemd":
        return {"mode": "none", "unit": UNIT, "active": None,
                "note": "隔离测试模式，未操作系统服务"}
    active = _systemctl("is-active", UNIT).stdout.strip()
    show = _systemctl("show", UNIT, "-p", "MainPID,ActiveEnterTimestamp")
    info = {"mode": "systemd", "unit": UNIT, "active": active == "active",
            "state": active}
    for line in show.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k] = v
    return info


def service_action(action):
    if paths.service_mode() != "systemd":
        return {"mode": "none", "action": action, "skipped": True}
    if action in ("start", "restart"):
        _systemctl("reset-failed", UNIT, timeout=30)
    out = _systemctl(action, UNIT, timeout=60)
    if out.returncode != 0:
        raise RuntimeFailure(
            f"客户端服务 {action} 失败: {(out.stderr or out.stdout).strip()}",
            code="SERVICE_FAILED")
    return {"mode": "systemd", "action": action, "active": is_active()}


def service_logs(lines=50):
    if paths.service_mode() != "systemd":
        return {"mode": "none", "logs": ""}
    out = subprocess.run(["journalctl", "-u", UNIT, "-n", str(lines),
                          "--no-pager"], capture_output=True, text=True,
                         timeout=30)
    return {"mode": "systemd", "unit": UNIT, "logs": out.stdout[-8000:]}


# ---------------------------------------------------------------- 管线

def _snapshot_last_good():
    root = paths.ensure_client_dirs()
    dest = root / "last-good"
    dest.mkdir(parents=True, exist_ok=True)
    saved = {}
    for name, src in (("config.json", config_path()),
                      ("state.json", state_path()),
                      ("settings.json", settings_path())):
        target = dest / name
        if src.exists():
            shutil.copy2(src, target)
            saved[name] = True
        else:
            target.unlink(missing_ok=True)
            saved[name] = False
    state.atomic_write_json(dest / "manifest.json",
                            {"saved_at": state.now_iso(), "files": saved})
    return dest


def _restore_last_good():
    root = paths.client_root()
    dest = root / "last-good"
    manifest = state.read_json(dest / "manifest.json", {}) or {}
    files = manifest.get("files", {})
    for name, target in (("config.json", config_path()),
                         ("state.json", state_path()),
                         ("settings.json", settings_path())):
        src = dest / name
        if files.get(name) and src.exists():
            shutil.copy2(src, target)
        elif not files.get(name):
            target.unlink(missing_ok=True)
    service.ensure_user_and_ownership()
    if paths.service_mode() == "systemd" and UNIT_PATH.exists():
        try:
            if os.geteuid() == 0:
                install_unit()
            service_action("restart")
            from . import dialer as client_dialer
            node_id = current_node_id()
            cur = get_node(node_id) if node_id else None
            client_dialer.sync_chromium(client_dialer.want(cur))
        except Exception:  # noqa: BLE001 - 回滚尽力而为，错误由调用方报告
            pass


def _health(settings, verify_node=None):
    result = {"service_mode": paths.service_mode()}
    inbound = settings["inbound"]
    if paths.service_mode() == "systemd" and UNIT_PATH.exists():
        service_action("restart")
        active, ports = False, {}
        for _ in range(20):
            active = is_active()
            ports = {}
            if inbound.get("socks_port"):
                ports["socks"] = service.port_listening(
                    inbound["socks_port"],
                    "127.0.0.1" if inbound["listen"] in ("0.0.0.0", "::")
                    else inbound["listen"])
            if inbound.get("http_port"):
                ports["http"] = service.port_listening(
                    inbound["http_port"],
                    "127.0.0.1" if inbound["listen"] in ("0.0.0.0", "::")
                    else inbound["listen"])
            if active and all(ports.values()):
                break
            time.sleep(0.5)
        result["service_active"] = active
        result["ports_listening"] = ports
        from . import tproxy as client_tproxy
        from . import tun as client_tun
        if client_tproxy.is_enabled():
            tport = int(client_tproxy.get_state().get("port")
                        or client_tproxy.TPROXY_PORT)
            result["tproxy_port_listening"] = \
                service.port_listening(tport)
            if active and not result["tproxy_port_listening"]:
                raise RuntimeFailure(
                    "TPROXY 已启用但入站端口未监听",
                    code="HEALTH_FAILED", detail=result)
        from . import dialer as client_dialer
        node_id = current_node_id()
        cur = get_node(node_id) if node_id else None
        dialer_on = client_dialer.want(cur)
        result["dialer_active"] = dialer_on
        if active:
            # 浏览器跟随 Xray 重启（CSRF token 更换）；不用时停掉省资源
            result["chromium"] = client_dialer.sync_chromium(dialer_on)
            if dialer_on:
                host, _, port = client_dialer.addr().rpartition(":")
                result["dialer_port_listening"] = service.port_listening(
                    int(port), host or "127.0.0.1")
                if not result["dialer_port_listening"]:
                    raise RuntimeFailure(
                        "Browser Dialer 通道端口未监听",
                        code="HEALTH_FAILED", detail=result)
        if client_tun.is_enabled():
            result["tun_iface"] = client_tun.tun_iface_exists()
            result["tun_routes"] = client_tun.routes_via_tun()
            if active and not result["tun_iface"]:
                raise RuntimeFailure(
                    "TUN 已启用但接口未出现", code="HEALTH_FAILED",
                    detail=result)
        if not active:
            tail = service_logs(20).get("logs", "")[-2000:]
            raise RuntimeFailure(
                "客户端服务重启后未处于 active 状态"
                + (f": {tail}" if tail else ""), code="HEALTH_FAILED")
        if ports and not all(ports.values()):
            raise RuntimeFailure(f"本地入口端口未监听: {ports}",
                                 code="HEALTH_FAILED")
        if verify_node is not None and inbound.get("socks_port"):
            from . import probe
            # 浏览器拨号冷启动（Chromium+DoH）需数秒，探针重试等待
            attempts = 4 if result.get("dialer_active") else 1
            check = {}
            for i in range(attempts):
                check = probe.via_socks(int(inbound["socks_port"]))
                if check.get("ok") or i == attempts - 1:
                    break
                time.sleep(3)
            result["probe"] = check
            if not check.get("ok"):
                raise RuntimeFailure(
                    f"协议探针失败（节点不可达）: {check.get('error')}",
                    code="PROBE_FAILED", detail={"probe": check})
    elif paths.service_mode() == "systemd":
        result["service_active"] = None
        result["note"] = "服务单元尚未安装（安装流程中），已做内核配置校验"
    else:
        result["service_active"] = None
        result["note"] = "隔离测试模式：已做内核配置校验，未操作系统服务"
        if verify_node is not None:
            result["probe"] = {"ok": None,
                               "note": "隔离模式跳过协议探针"}
    return result


def apply(node=None, settings=None, label="apply", verify=False,
          new_state=None):
    """事务落盘：last-good 快照→校验→原子替换→重启→健康→失败恢复。"""
    with client_lock():
        settings = settings or get_settings()
        from . import tproxy as client_tproxy
        from . import tun as client_tun
        tun_ctx = client_tun.get_state()
        tproxy_ctx = client_tproxy.get_state()
        if tproxy_ctx.get("enabled"):
            tproxy_ctx = client_tproxy.refresh_context(tproxy_ctx)
            client_tproxy.save_state(tproxy_ctx)
            if paths.service_mode() == "systemd" and os.geteuid() == 0 \
                    and UNIT_PATH.exists():
                install_unit()
        else:
            tproxy_ctx = None
        if tun_ctx.get("enabled"):
            # TUN 开启状态下 switch/settings 走同一管线：刷新 SSH 来源
            # 与全部节点绕行，新节点地址自动加入直连绕行（设计 §8.9）
            tun_ctx = client_tun.refresh_context(tun_ctx)
            client_tun.save_state(tun_ctx)
            if paths.service_mode() == "systemd" and os.geteuid() == 0 \
                    and UNIT_PATH.exists():
                install_unit()  # 确保单元为 root（TUN 权限）
        else:
            tun_ctx = None
        config = build_config(node, settings, tun=tun_ctx,
                              tproxy=tproxy_ctx)
        root = paths.ensure_client_dirs()
        staging = root / f".staging-{secrets.token_hex(3)}.json"
        _snapshot_last_good()
        try:
            state.atomic_write_json(staging, config)
            ok, output = kernel.run_test_file(staging)
            if not ok:
                raise RuntimeFailure(f"客户端配置校验失败: {output}",
                                     code="CONFIG_TEST_FAILED")
            os.replace(staging, config_path())
            if new_state is not None:
                save_state(new_state)
            save_settings(settings)
            service.ensure_user_and_ownership()
            if paths.service_mode() == "systemd" and os.geteuid() == 0 \
                    and UNIT_PATH.exists():
                # env 是进程级的：每次 apply 同步单元（带/不带
                # XRAY_BROWSER_DIALER），切换到不支持节点自动停浏览器
                install_unit()
            health = _health(settings,
                             verify_node=node if verify else None)
        except Exception as e:
            staging.unlink(missing_ok=True)
            _restore_last_good()
            if isinstance(e, RuntimeFailure):
                e.detail["rolled_back"] = True
                e.detail["label"] = label
                raise
            raise RuntimeFailure(f"客户端管线失败已恢复 last-good: {e}",
                                 code="PIPELINE_FAILED",
                                 detail={"rolled_back": True, "label": label})
        return {"health": health, "label": label}


def apply_current(label="apply", verify=False):
    node_id = current_node_id()
    node = get_node(node_id) if node_id else None
    return apply(node=node, label=label, verify=verify)


# ---------------------------------------------------------------- 备份

SNAPSHOT_ITEMS = ("nodes", "config.json", "state.json", "settings.json",
                  "subscriptions.json", "last-good", "tun.json",
                  "tproxy.json")  # dialer 开关在 settings.json 内


def make_backup(label="manual"):
    root = paths.ensure_client_dirs()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup_id = f"{stamp}-{secrets.token_hex(2)}"
    dest = root / "backups" / backup_id
    dest.mkdir(parents=True)
    for item in SNAPSHOT_ITEMS:
        src = root / item
        if src.is_dir():
            shutil.copytree(src, dest / item)
        elif src.exists():
            shutil.copy2(src, dest / item)
    manifest = {"id": backup_id, "label": label,
                "created_at": state.now_iso(),
                "nodes": [n["id"] for n in list_nodes()],
                "current_node_id": current_node_id()}
    state.atomic_write_json(dest / "manifest.json", manifest)
    return backup_id


def list_backups():
    base = paths.client_root() / "backups"
    if not base.exists():
        return []
    return [state.read_json(d / "manifest.json", {"id": d.name})
            for d in sorted(base.iterdir()) if d.is_dir()]


def restore_backup(backup_id):
    with client_lock():
        root = paths.client_root()
        src = root / "backups" / backup_id
        if not src.exists():
            raise NotFoundError(f"备份不存在: {backup_id}",
                                code="BACKUP_NOT_FOUND")
        # 先校验备份内配置可被内核接受，再整体恢复
        backup_config = src / "config.json"
        if backup_config.exists():
            ok, output = kernel.run_test_file(backup_config)
            if not ok:
                raise RuntimeFailure(
                    f"备份配置校验失败，未恢复: {output}",
                    code="CONFIG_TEST_FAILED")
        pre = make_backup("pre-restore")
        try:
            for item in SNAPSHOT_ITEMS:
                target, saved = root / item, src / item
                if target.is_dir():
                    shutil.rmtree(target)
                elif target.exists():
                    target.unlink()
                if saved.is_dir():
                    shutil.copytree(saved, target)
                elif saved.exists():
                    shutil.copy2(saved, target)
            service.ensure_user_and_ownership()
            health = _health(get_settings())
        except Exception:
            # 恢复失败回到恢复前备份
            pre_src = root / "backups" / pre
            for item in SNAPSHOT_ITEMS:
                target, saved = root / item, pre_src / item
                if target.is_dir():
                    shutil.rmtree(target)
                elif target.exists():
                    target.unlink()
                if saved.is_dir():
                    shutil.copytree(saved, target)
                elif saved.exists():
                    shutil.copy2(saved, target)
            service.ensure_user_and_ownership()
            if paths.service_mode() == "systemd" and UNIT_PATH.exists():
                try:
                    service_action("restart")
                except Exception:  # noqa: BLE001
                    pass
            raise
        return {"restored_from": backup_id, "pre_restore_backup": pre,
                "health": health,
                "nodes": [n["id"] for n in list_nodes()]}


def config_check():
    if not config_path().exists():
        node_id = current_node_id()
        node = get_node(node_id) if node_id else None
        config = build_config(node)
        tmp = paths.ensure_client_dirs() / f".check-{secrets.token_hex(3)}.json"
        try:
            state.atomic_write_json(tmp, config)
            ok, output = kernel.run_test_file(tmp)
        finally:
            tmp.unlink(missing_ok=True)
        if not ok:
            raise RuntimeFailure(f"客户端配置校验失败: {output}",
                                 code="CONFIG_TEST_FAILED")
        return {"ok": True, "mode": "staging", "current_node_id": node_id}
    ok, output = kernel.run_test_file(config_path())
    if not ok:
        raise RuntimeFailure(f"客户端配置校验失败: {output}",
                             code="CONFIG_TEST_FAILED")
    return {"ok": True, "mode": "file",
            "current_node_id": current_node_id()}
