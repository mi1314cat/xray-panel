"""客户端透明代理 TUN。

原生 Xray TUN 入站：autoSystemRoutingTable 接管默认路由，
autoOutboundsInterface=auto 把 Xray 出站绑物理网卡防回环。
安全模型（风险最高阶段，宁可保守）：
- 默认不接管；只能显式 enable；重启（boot 变化）默认关闭，
  --persist 显式才跨重启保留（ExecStartPre reconcile 执行）。
- enable 事务：预检 → 网络快照 → arm 自动回滚（自有确认定时器
  + net-rollback 二层兜底 + stop-services 登记）→ 生成配置 →
  内核校验 → 单元切 root → 重启 → 健康检查（服务/TUN 接口/路由/
  本地入口/经 TUN 出口 IP/DNS/IPv6 模式）→ 进入待确认窗口。
  待确认窗口内必须 `client tun confirm`（证明管理通道仍通），
  超时自动 disable 恢复原网络；健康检查失败立即回滚 disable。
- 直连绕行硬性：SSH 22/2222 回包（sourcePort）+ 当前 SSH 来源 IP、
  全部节点地址（IP 或域名解析结果）、本机公网 IP、局域网网段、
  物理网关、私网/链路本地/元数据 169.254.169.254 永不进代理。
- DNS：53 端口路由到 DNS 出站；systemd-resolved 运行时启用
  autoSystemDnsToGateway，否则靠 TUN 捕获系统解析器流量（不改
  resolv.conf），状态中如实标注 dns_mode。DNS 上游经节点
  （节点地址为域名时改直连防引导回环并警告）。
- IPv6 显式 on|off，默认跟随物理网卡全局 IPv6 并回显；on 时
  双栈接管，节点无 IPv6 出口时阻断 IPv6 防泄漏（快速失败）；
  off 时 IPv6 直连并标注泄漏风险。
- disable 恢复快照校验（路由/DNS 残留清理、resolvectl revert），
  单元切回 xcore 用户；异常退出后 reconcile 清残留。
TPROXY 见 client/tproxy.py（与 TUN 互斥）；Kill Switch 不做。
"""
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

from .. import kernel, paths, service, state
from ..errors import RuntimeFailure, UsageError, ValidationError
from . import core as client_core

TUN_IFACE = "xcore-tun"
GATEWAY4 = "198.18.0.1/15"
GATEWAY6 = "fd00::1/64"
CONFIRM_TIMER = "xcore-tun-confirm-expire"
STOP_SERVICES = Path("/etc/ssh-protection/stop-services")
DEFAULT_CONFIRM_MINUTES = 8
BYPASS_TABLE = 2022
BYPASS_PRIORITY = 100


# ---------------------------------------------------------------- 状态

def tun_path():
    return paths.client_root() / "tun.json"


def get_state():
    return state.read_json(tun_path(), {}) or {}


def save_state(data):
    paths.ensure_client_dirs()
    # 状态无密钥，0644 让 Web UI（xcore 用户）能读模式
    state.atomic_write_json(tun_path(), data, mode=0o644)


def is_enabled():
    return bool(get_state().get("enabled"))


def _boot_id():
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return None


def _run(cmd, timeout=20):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout)
        return out.returncode, out.stdout.strip(), out.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, "", str(e)


def _sudo_run(cmd, timeout=30):
    """root 直接跑；非 root 经 sudo -n（Web UI 窄 sudoers 放行 xcore 本身，
    这里主要给 net-rollback/systemctl 用）。"""
    if os.geteuid() != 0 and shutil.which("sudo"):
        cmd = ["sudo", "-n", *cmd]
    return _run(cmd, timeout=timeout)


# ---------------------------------------------------------------- 网络探测

def _ip_json(*args):
    rc, out, _ = _run(["ip", "-j", *args])
    if rc != 0 or not out:
        return []
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return []


def physical_network():
    """物理网卡/网关/本机地址/局域网网段（默认路由所在接口）。"""
    routes = _ip_json("route", "show", "default")
    phys = None
    for r in routes:
        if r.get("dev") and r["dev"] != TUN_IFACE:
            phys = {"dev": r["dev"], "gateway4": r.get("gateway"),
                    "src4": r.get("prefsrc")}
            break
    if phys is None:
        raise RuntimeFailure("未找到物理默认路由，拒绝启用 TUN",
                             code="TUN_NO_PHYSICAL_ROUTE")
    addrs = _ip_json("addr", "show", "dev", phys["dev"])
    own, lan, has_v6 = [], [], False
    for iface in addrs:
        for info in iface.get("addr_info", []):
            local, prefix = info.get("local"), info.get("prefixlen")
            if not local:
                continue
            if info.get("family") == "inet":
                own.append(f"{local}/32")
                net = ipaddress.ip_network(f"{local}/{prefix}",
                                           strict=False)
                lan.append(str(net))
                phys["src4"] = phys.get("src4") or local
            elif info.get("family") == "inet6" and \
                    info.get("scope") == "global":
                own.append(f"{local}/128")
                has_v6 = True
    routes6 = _ip_json("-6", "route", "show", "default")
    gateway6 = None
    for r in routes6:
        if r.get("dev") == phys["dev"] and r.get("gateway"):
            gateway6 = r["gateway"]
            break
    phys.update({"own_addrs": sorted(set(own)),
                 "lan_cidrs": sorted(set(lan)),
                 "has_global_ipv6": has_v6, "gateway6": gateway6})
    return phys


def ssh_peer_ips():
    """当前 SSH 连接来源 IP（环境变量 + ss 已建立连接）。"""
    peers = set()
    conn = os.environ.get("SSH_CONNECTION", "").split()
    if conn:
        peers.add(conn[0])
    rc, out, _ = _run(["ss", "-Htn", "state", "established",
                       "( sport = :22 or sport = :2222 )"])
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 5:
                peer = parts[4].rsplit(":", 1)[0].strip("[]")
                if peer:
                    peers.add(peer)
    result = []
    for peer in sorted(peers):
        try:
            ip = ipaddress.ip_address(peer)
        except ValueError:
            continue
        result.append(f"{peer}/{'32' if ip.version == 4 else '128'}")
    return result


def node_bypass_ips():
    """全部客户端节点地址 → 绕行 IP 列表（域名在启用前直连解析）。"""
    ips, unresolved = set(), []
    for node in client_core.list_nodes():
        address = (node.get("outbound", {}).get("settings", {})
                   .get("address"))
        if not address:
            continue
        try:
            ip = ipaddress.ip_address(address)
            ips.add(f"{address}/{'32' if ip.version == 4 else '128'}")
            continue
        except ValueError:
            pass
        try:
            for info in socket.getaddrinfo(address, None):
                ip = info[4][0]
                ver = ipaddress.ip_address(ip).version
                ips.add(f"{ip}/{'32' if ver == 4 else '128'}")
        except OSError:
            unresolved.append(address)
    return sorted(ips), unresolved


def resolved_active():
    if paths.service_mode() != "systemd":
        return False
    rc, out, _ = _run(["systemctl", "is-active", "systemd-resolved"])
    return rc == 0 and out == "active"


def tun_iface_exists():
    rc, _, _ = _run(["ip", "link", "show", TUN_IFACE])
    return rc == 0


def routes_via_tun():
    found = []
    for family in ([], ["-6"]):
        for r in _ip_json(*family, "route", "show", "dev", TUN_IFACE):
            if r.get("dst"):
                found.append(r["dst"])
    return sorted(set(found))


# ---------------------------------------------------------------- 快照/回滚

def _snapshot_network():
    root = paths.ensure_client_dirs() / "tun-snapshot"
    root.mkdir(parents=True, exist_ok=True)
    snap = {"saved_at": state.now_iso()}
    for name, cmd in (("route4", ["ip", "route"]),
                      ("route6", ["ip", "-6", "route"]),
                      ("rule4", ["ip", "rule"]),
                      ("rule6", ["ip", "-6", "rule"]),
                      ("addr", ["ip", "-br", "addr"])):
        rc, out, err = _run(cmd)
        (root / f"{name}.txt").write_text(out or err, encoding="utf-8")
    resolv = Path("/etc/resolv.conf")
    if resolv.exists():
        shutil.copy2(resolv, root / "resolv.conf")
        snap["resolv_conf"] = resolv.read_text(
            encoding="utf-8", errors="replace")
    state.atomic_write_json(root / "manifest.json", snap)
    return snap


def _register_stop_service(register=True):
    """把 xcore-client 登记进 net-rollback stop-services（二层兜底：
    回滚触发时先停客户端释放 TUN 再恢复路由）。"""
    if paths.service_mode() != "systemd" or os.geteuid() != 0:
        return {"registered": False, "reason": "非 systemd/root"}
    try:
        lines = []
        if STOP_SERVICES.exists():
            lines = STOP_SERVICES.read_text(
                encoding="utf-8").splitlines()
        entry = client_core.UNIT
        if register and entry not in lines:
            lines.append(entry)
        if not register:
            lines = [ln for ln in lines if ln.strip() != entry]
        STOP_SERVICES.parent.mkdir(parents=True, exist_ok=True)
        STOP_SERVICES.write_text("\n".join(lines) + "\n",
                                 encoding="utf-8")
        return {"registered": register, "path": str(STOP_SERVICES)}
    except OSError as e:
        return {"registered": False, "reason": str(e)}


def _arm_rollback(confirm_minutes, domain="tun",
                  timer=CONFIRM_TIMER):
    """自有确认定时器 + net-rollback 二层兜底（confirm+2 分钟，
    避免健康 TUN 被兜底误停；我们的 expiry 先 disable 并取消它）。"""
    armed = {"confirm_timer": False, "net_rollback": False}
    if paths.service_mode() != "systemd":
        armed["note"] = "隔离测试模式未 arm"
        return armed
    xcore_bin = str(paths.home() / "bin" / "xcore")
    _sudo_run(["systemctl", "stop", f"{timer}.timer"])
    rc, out, err = _sudo_run(
        ["systemd-run", f"--on-active={confirm_minutes}m",
         f"--unit={timer}", "--collect",
         xcore_bin, "--json", "client", domain, "disable",
         "--expired"], timeout=30)
    armed["confirm_timer"] = rc == 0
    if rc != 0:
        armed["confirm_timer_error"] = err or out
    if shutil.which("net-rollback-arm"):
        rc, out, err = _sudo_run(
            ["net-rollback-arm", str(confirm_minutes + 2)], timeout=60)
        armed["net_rollback"] = rc == 0
        armed["net_rollback_minutes"] = confirm_minutes + 2
        if rc != 0:
            armed["net_rollback_error"] = err or out
    return armed


def _cancel_rollback(timer=CONFIRM_TIMER):
    cancelled = {}
    if paths.service_mode() != "systemd":
        return {"note": "隔离测试模式"}
    rc, _, _ = _sudo_run(["systemctl", "stop", f"{timer}.timer"])
    cancelled["confirm_timer_stopped"] = rc == 0
    if shutil.which("net-rollback-cancel"):
        rc, out, err = _sudo_run(["net-rollback-cancel"], timeout=30)
        cancelled["net_rollback_cancelled"] = rc == 0
        if rc != 0:
            cancelled["net_rollback_error"] = err or out
    return cancelled


def _cleanup_residual():
    """残留清理：resolvectl revert、残留 TUN 路由（接口已消失时
    内核自动清路由，这里只做校验与 DNS 恢复）。"""
    actions = []
    if resolved_active() and shutil.which("resolvectl"):
        rc, _, _ = _sudo_run(["resolvectl", "revert", TUN_IFACE])
        actions.append({"resolvectl_revert": rc == 0})
    residual_routes = routes_via_tun() if tun_iface_exists() else []
    return {"actions": actions, "residual_tun_routes": residual_routes,
            "tun_iface_exists": tun_iface_exists()}


# ---------------------------------------------------- 系统级绕行（关键）
# SSH 等服务端回包绝不能进 TUN：TUN 对回包做 NAT 会改源 IP/端口，
# 客户端收不到合法回复（实测）。Xray 路由规则
# 救不了这一层，必须在系统策略路由层让 sport 22/2222 与本机源 IP
# 的包走物理网卡表，根本不进 TUN 接口。

def _del_rules(priority=BYPASS_PRIORITY):
    for family in ([], ["-6"]):
        for _ in range(16):
            rc, _, _ = _sudo_run(
                ["ip", *family, "rule", "del", "priority",
                 str(priority)])
            if rc != 0:
                break


def install_bypass_routes(phys, ipv6_mode):
    if paths.service_mode() != "systemd":
        return {"installed": False, "note": "隔离测试模式"}
    dev = phys["dev"]
    _del_rules()
    cmds = []
    if phys.get("gateway4"):
        cmds.append(["ip", "route", "replace", "default", "via",
                     phys["gateway4"], "dev", dev,
                     "table", str(BYPASS_TABLE)])
    for lan in phys.get("lan_cidrs", []):
        cmds.append(["ip", "route", "replace", lan, "dev", dev,
                     "table", str(BYPASS_TABLE)])
    for sport in ("22", "2222", "18090"):  # SSH + Web UI 面板回包
        cmds.append(["ip", "rule", "add", "priority",
                     str(BYPASS_PRIORITY), "sport", sport,
                     "table", str(BYPASS_TABLE)])
    if phys.get("src4"):
        cmds.append(["ip", "rule", "add", "priority",
                     str(BYPASS_PRIORITY), "from",
                     f"{phys['src4']}/32", "table", str(BYPASS_TABLE)])
    if ipv6_mode == "on" or phys.get("has_global_ipv6"):
        if phys.get("gateway6"):
            cmds.append(["ip", "-6", "route", "replace", "default",
                         "via", phys["gateway6"], "dev", dev,
                         "table", str(BYPASS_TABLE)])
        for sport in ("22", "2222", "18090"):  # SSH + Web UI 面板回包
            cmds.append(["ip", "-6", "rule", "add", "priority",
                         str(BYPASS_PRIORITY), "sport", sport,
                         "table", str(BYPASS_TABLE)])
        for own in phys.get("own_addrs", []):
            if ":" in own:
                cmds.append(["ip", "-6", "rule", "add", "priority",
                             str(BYPASS_PRIORITY), "from", own,
                             "table", str(BYPASS_TABLE)])
    failures = []
    for cmd in cmds:
        rc, out, err = _sudo_run(cmd)
        if rc != 0:
            failures.append({"cmd": " ".join(cmd), "error": err or out})
    if failures:
        remove_bypass_routes()
        raise RuntimeFailure(
            f"SSH 策略路由绕行安装失败，拒绝启用 TUN: {failures}",
            code="TUN_BYPASS_FAILED", detail={"failures": failures})
    return {"installed": True, "table": BYPASS_TABLE,
            "priority": BYPASS_PRIORITY, "rules": len(cmds)}


def remove_bypass_routes():
    if paths.service_mode() != "systemd":
        return {"removed": False, "note": "隔离测试模式"}
    _del_rules()
    for family in ([], ["-6"]):
        _sudo_run(["ip", *family, "route", "flush", "table",
                   str(BYPASS_TABLE)])
    return {"removed": True, "table": BYPASS_TABLE}


def bypass_rules_present():
    rc, out, _ = _run(["ip", "rule", "show"])
    return rc == 0 and "sport 22" in out and \
        f"lookup {BYPASS_TABLE}" in out


# ---------------------------------------------------------------- 配置上下文

def build_context(ipv6_mode, phys, node_ips, ssh_peers, dns_mode,
                  ipv6_exit, dns_upstream):
    bypass = sorted(set(
        node_ips + ssh_peers + phys["own_addrs"] + phys["lan_cidrs"]
        + ([f"{phys['gateway4']}/32"] if phys.get("gateway4") else [])
        + ([f"{phys['gateway6']}/128"] if phys.get("gateway6") else [])
        + ["169.254.169.254/32"]))
    return {
        "enabled": True, "iface": TUN_IFACE,
        "gateway": [GATEWAY4] + ([GATEWAY6] if ipv6_mode == "on"
                                 else []),
        "routing_table": ["0.0.0.0/0"] + (["::/0"]
                                           if ipv6_mode == "on" else []),
        "ipv6": ipv6_mode, "ipv6_exit": ipv6_exit,
        "dns_mode": dns_mode, "dns_upstream": dns_upstream,
        "physical_dev": phys["dev"], "bypass_ips": bypass,
        "node_ips": node_ips, "ssh_peers": ssh_peers,
    }


def refresh_context(ctx):
    """switch 等管线重生成时刷新 SSH 来源与节点绕行（systemd 模式）。"""
    if paths.service_mode() != "systemd":
        return ctx
    try:
        phys = physical_network()
        node_ips, _ = node_bypass_ips()
        peers = ssh_peer_ips()
    except Exception:  # noqa: BLE001 - 刷新失败沿用启用时上下文
        return ctx
    merged = dict(ctx)
    merged.update(build_context(
        ctx.get("ipv6", "off"), phys, node_ips,
        sorted(set(peers) | set(ctx.get("ssh_peers", []))),
        ctx.get("dns_mode", "capture"), ctx.get("ipv6_exit", "block"),
        ctx.get("dns_upstream", "proxy")))
    for key in ("enabled", "persist", "pending_confirm",
                "confirm_deadline", "enabled_at", "boot_id", "node_id"):
        if key in ctx:
            merged[key] = ctx[key]
    return merged


# ---------------------------------------------------------------- 健康检查

def _http_exit_ip(timeout=10, ipv6=False):
    """直连（不经本地入口）测出口：TUN 启用时应为节点出口。"""
    from . import probe
    host = "api6.ipify.org" if ipv6 else "api.ipify.org"
    try:
        infos = socket.getaddrinfo(
            host, 80, socket.AF_INET6 if ipv6 else socket.AF_INET,
            socket.SOCK_STREAM)
        ip = infos[0][4][0]
        family = socket.AF_INET6 if ipv6 else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, 80))
            sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\n"
                         "Connection: close\r\n\r\n".encode())
            data = sock.recv(4096).decode("utf-8", "replace")
        body = data.partition("\r\n\r\n")[2].strip()
        return body.split()[0] if body else None
    except OSError:
        return None


def _dns_resolves(name="example.com"):
    try:
        infos = socket.getaddrinfo(name, 443)
        return bool(infos)
    except OSError:
        return False


def _health(ctx, expected_exit=None):
    result = {"service_mode": paths.service_mode()}
    if paths.service_mode() != "systemd":
        result["note"] = "隔离测试模式：仅配置校验，未接管网络"
        return result
    result["service_active"] = client_core.is_active()
    result["tun_iface"] = tun_iface_exists()
    result["tun_routes"] = routes_via_tun()
    inbound = client_core.get_settings()["inbound"]
    if inbound.get("socks_port"):
        result["socks_listening"] = service.port_listening(
            inbound["socks_port"])
    result["bypass_rules"] = bypass_rules_present()
    result["dns_resolves"] = _dns_resolves()
    result["exit_ip_via_tun"] = _http_exit_ip()
    if expected_exit:
        result["expected_exit_ip"] = expected_exit
        result["exit_matches_node"] = \
            result["exit_ip_via_tun"] == expected_exit
    if ctx.get("ipv6") == "on":
        v6_exit = _http_exit_ip(ipv6=True)
        result["exit_ipv6_via_tun"] = v6_exit
        result["ipv6_behavior"] = (
            "proxy" if ctx.get("ipv6_exit") == "proxy" and v6_exit
            else "blocked-no-leak" if ctx.get("ipv6_exit") == "block"
            and not v6_exit else "unexpected")
    else:
        result["ipv6_behavior"] = "direct-leak-risk"
        result["exit_ipv6_direct"] = _http_exit_ip(ipv6=True)
    ok = (result["service_active"] and result["tun_iface"]
          and result["bypass_rules"]
          and result["tun_routes"] and result["dns_resolves"]
          and result["exit_ip_via_tun"])
    if expected_exit and not result.get("exit_matches_node"):
        ok = False
    if ctx.get("ipv6") == "on" and \
            result.get("ipv6_behavior") == "unexpected":
        ok = False
    result["ok"] = bool(ok)
    if not ok:
        raise RuntimeFailure(f"TUN 健康检查失败: {result}",
                             code="TUN_HEALTH_FAILED", detail=result)
    return result


def _probe_ipv6_exit(node):
    """经节点测 IPv6 出口（临时内核+SOCKS），决定 on 时 proxy/block。"""
    from . import probe
    result = probe.test_node(node, test_url="http://api6.ipify.org",
                             timeout=8)
    return bool(result.get("ok") and result.get("exit_ip"))


# ---------------------------------------------------------------- 操作

def enable(ipv6=None, persist=False,
           confirm_minutes=DEFAULT_CONFIRM_MINUTES):
    if ipv6 not in (None, "on", "off"):
        raise UsageError("--ipv6 只能是 on|off", code="BAD_PARAM")
    if not (1 <= int(confirm_minutes) <= 60):
        raise UsageError("--confirm-minutes 须在 1-60",
                         code="BAD_PARAM")
    confirm_minutes = int(confirm_minutes)
    current = get_state()
    if current.get("enabled"):
        raise ValidationError(
            "TUN 已启用（先 client tun disable 再重新启用）",
            code="TUN_ALREADY_ENABLED", detail=status())
    from . import tproxy as client_tproxy
    if client_tproxy.is_enabled():
        raise ValidationError(
            "TPROXY 已启用，与 TUN 互斥：先 client tproxy disable "
            "再启用 TUN（不做自动切换，避免双重接管窗口）",
            code="TRANSPARENT_PROXY_CONFLICT",
            detail={"tproxy": client_tproxy.status()})
    node_id = client_core.current_node_id()
    if not node_id:
        raise ValidationError("未选当前节点，不能启用 TUN",
                              code="TUN_NO_NODE")
    node = client_core.get_node(node_id)
    warnings = []
    if paths.service_mode() == "systemd":
        if os.geteuid() != 0:
            raise RuntimeFailure(
                "启用 TUN 需要 root（请 sudo xcore client tun enable，"
                "Web UI 经窄 sudoers 调用）", code="TUN_NEED_ROOT")
        if not Path("/dev/net/tun").exists():
            raise RuntimeFailure("/dev/net/tun 不存在，内核不支持 TUN",
                                 code="TUN_UNSUPPORTED")
        phys = physical_network()
    else:
        phys = {"dev": "eth0", "gateway4": "192.0.2.1", "gateway6": None,
                "own_addrs": ["192.0.2.2/32"],
                "lan_cidrs": ["192.0.2.0/24"],
                "has_global_ipv6": True, "src4": "192.0.2.2"}
        warnings.append("隔离测试模式：未真实接管网络")
    ipv6_mode = ipv6 or ("on" if phys["has_global_ipv6"] else "off")
    if ipv6_mode == "on" and not phys["has_global_ipv6"]:
        warnings.append("物理网卡无全局 IPv6，--ipv6 on 仅阻断防泄漏")
    if ipv6_mode == "off" and phys["has_global_ipv6"]:
        warnings.append("IPv6 未接管：IPv6 流量直连，存在泄漏风险")
    node_ips, unresolved = node_bypass_ips()
    if unresolved:
        warnings.append(f"节点域名未能解析绕行 IP: {unresolved}")
    address = node.get("outbound", {}).get("settings", {}).get("address")
    try:
        ipaddress.ip_address(address or "")
        dns_upstream = "proxy"
    except ValueError:
        dns_upstream = "direct"
        warnings.append("节点地址为域名，DNS 上游改直连防引导回环")
    dns_mode = "gateway" if resolved_active() else "capture"
    if dns_mode == "capture":
        warnings.append(
            "systemd-resolved 未运行：不启用 autoSystemDnsToGateway，"
            "靠 TUN 捕获 53 端口到 DNS 出站（不改 resolv.conf）")
    ipv6_exit = "block"
    expected_exit = (node.get("test") or {}).get("exit_ip")
    if ipv6_mode == "on" and paths.service_mode() == "systemd":
        if _probe_ipv6_exit(node):
            ipv6_exit = "proxy"
        else:
            warnings.append("节点无 IPv6 出口：IPv6 已阻断防泄漏"
                            "（应用应回落 IPv4）")
    ctx = build_context(ipv6_mode, phys, node_ips, ssh_peer_ips(),
                        dns_mode, ipv6_exit, dns_upstream)
    ctx.update({"persist": bool(persist), "pending_confirm": True,
                "confirm_deadline": time.time() + confirm_minutes * 60,
                "confirm_minutes": confirm_minutes,
                "enabled_at": state.now_iso(), "boot_id": _boot_id(),
                "node_id": node_id})
    snapshot = _snapshot_network()
    stop_reg = _register_stop_service(True)
    armed = _arm_rollback(confirm_minutes)
    if paths.service_mode() == "systemd" and not armed["confirm_timer"]:
        _register_stop_service(False)
        raise RuntimeFailure(
            f"确认定时器 arm 失败，拒绝启用 TUN: {armed}",
            code="TUN_ROLLBACK_ARM_FAILED", detail=armed)
    bypass = install_bypass_routes(phys, ipv6_mode)
    ctx["bypass_routes"] = bypass
    save_state(ctx)
    try:
        client_core.install_unit()  # 单元切 root（读 tun 状态）
        result = client_core.apply(node=node, label="tun enable",
                                   verify=True)
        health = _health(ctx, expected_exit=expected_exit)
    except Exception as e:
        # 健康失败立即回滚：disable 恢复原网络并取消回滚定时器
        try:
            disable(reason="health-failed")
        except Exception:  # noqa: BLE001
            pass
        if isinstance(e, RuntimeFailure):
            e.detail["rolled_back"] = True
            raise
        raise RuntimeFailure(f"TUN 启用失败已回滚: {e}",
                             code="TUN_ENABLE_FAILED",
                             detail={"rolled_back": True})
    return {"enabled": True, "pending_confirm": True,
            "confirm_deadline_minutes": confirm_minutes,
            "confirm_hint": "验证新 SSH 连接(22/2222)与出口后执行 "
                            "xcore client tun confirm，超时自动关闭",
            "ipv6": ipv6_mode, "ipv6_exit": ipv6_exit,
            "dns_mode": dns_mode, "persist": bool(persist),
            "physical_dev": phys["dev"], "bypass_ips": ctx["bypass_ips"],
            "snapshot_at": snapshot["saved_at"],
            "stop_service": stop_reg, "rollback_armed": armed,
            "bypass_routes": bypass,
            "health": health, "apply": result, "warnings": warnings}


def confirm():
    ctx = get_state()
    if not ctx.get("enabled"):
        raise ValidationError("TUN 未启用，无需 confirm",
                              code="TUN_NOT_ENABLED")
    if not ctx.get("pending_confirm"):
        return {"enabled": True, "pending_confirm": False,
                "note": "已确认过"}
    cancelled = _cancel_rollback()
    ctx["pending_confirm"] = False
    ctx.pop("confirm_deadline", None)
    save_state(ctx)
    return {"enabled": True, "pending_confirm": False,
            "persist": bool(ctx.get("persist")),
            "rollback_cancelled": cancelled}


def disable(reason="manual"):
    ctx = get_state()
    was_enabled = bool(ctx.get("enabled"))
    cancelled = _cancel_rollback()
    save_state({"enabled": False, "disabled_at": state.now_iso(),
                "disable_reason": reason,
                "last_ipv6": ctx.get("ipv6"),
                "last_persist": bool(ctx.get("persist"))})
    result = {"enabled": False, "was_enabled": was_enabled,
              "reason": reason, "rollback_cancelled": cancelled}
    node_id = client_core.current_node_id()
    node = client_core.get_node(node_id) if node_id else None
    client_core.install_unit()  # 单元切回 xcore 用户
    result["apply"] = client_core.apply(
        node=node, label=f"tun disable ({reason})", verify=bool(node))
    result["cleanup"] = _cleanup_residual()
    result["bypass_routes"] = remove_bypass_routes()
    result["stop_service"] = _register_stop_service(False)
    if paths.service_mode() == "systemd":
        result["ssh_listening"] = {
            str(p): service.port_listening(p) for p in (22, 2222)}
        result["exit_ip_direct"] = _http_exit_ip()
        result["bypass_rules"] = bypass_rules_present()
    result["dns_resolves"] = _dns_resolves()
    return result


def reconcile():
    """ExecStartPre 自检：boot 变化且非 persist、确认超时、残留清理。
    与正在进行的管线操作冲突时让行（锁被占直接返回）。"""
    import fcntl
    root = paths.ensure_client_dirs()
    lock_file = open(root / ".lock", "w")
    try:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {"action": "skip-locked"}
        ctx = get_state()
        if not ctx.get("enabled"):
            cleanup = _cleanup_residual() \
                if paths.service_mode() == "systemd" else {}
            return {"action": "none", "enabled": False,
                    "cleanup": cleanup}
        boot_changed = ctx.get("boot_id") not in (None, _boot_id())
        expired = ctx.get("pending_confirm") and \
            ctx.get("confirm_deadline", 0) < time.time()
        if expired or (boot_changed and not ctx.get("persist")):
            reason = "confirm-expired" if expired else "boot-non-persist"
            # 已持锁：直接改状态+配置，避免 disable() 内 apply 重入锁
            save_state({"enabled": False,
                        "disabled_at": state.now_iso(),
                        "disable_reason": reason})
            node_id = client_core.current_node_id()
            node = client_core.get_node(node_id) if node_id else None
            config = client_core.build_config(node)
            staging = root / ".reconcile-staging.json"
            state.atomic_write_json(staging, config)
            ok, output = kernel.run_test_file(staging)
            if ok:
                os.replace(staging, client_core.config_path())
            else:
                staging.unlink(missing_ok=True)
            _cancel_rollback()
            _cleanup_residual()
            remove_bypass_routes()
            _register_stop_service(False)
            return {"action": "disabled", "reason": reason,
                    "config_ok": ok}
        return {"action": "none", "enabled": True,
                "pending_confirm": bool(ctx.get("pending_confirm"))}
    finally:
        lock_file.close()


def status():
    ctx = get_state()
    result = {
        "enabled": bool(ctx.get("enabled")),
        "persist": bool(ctx.get("persist")),
        "pending_confirm": bool(ctx.get("pending_confirm")),
        "ipv6": ctx.get("ipv6"), "ipv6_exit": ctx.get("ipv6_exit"),
        "dns_mode": ctx.get("dns_mode"), "iface": TUN_IFACE,
        "physical_dev": ctx.get("physical_dev"),
        "node_id": ctx.get("node_id"),
        "enabled_at": ctx.get("enabled_at"),
        "service_mode": paths.service_mode(),
    }
    if ctx.get("pending_confirm") and ctx.get("confirm_deadline"):
        result["confirm_remaining_seconds"] = max(
            0, int(ctx["confirm_deadline"] - time.time()))
    if paths.service_mode() == "systemd":
        result["service_active"] = client_core.is_active()
        result["tun_iface_exists"] = tun_iface_exists()
        result["tun_routes"] = routes_via_tun()
        result["bypass_rules"] = bypass_rules_present()
        result["ssh_listening"] = {
            str(p): service.port_listening(p) for p in (22, 2222)}
        if ctx.get("enabled") and not result["tun_iface_exists"]:
            result["warning"] = "状态为启用但 TUN 接口不存在（服务异常？）"
        if not ctx.get("enabled") and result["tun_iface_exists"]:
            result["warning"] = "状态为关闭但 TUN 接口残留"
    if ctx.get("enabled") and ctx.get("ipv6") == "off":
        result["ipv6_leak_risk"] = True
    return result
