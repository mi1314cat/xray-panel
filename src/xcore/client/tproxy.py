"""客户端透明代理 TPROXY。

与 TUN 并列、互斥的第二种透明代理：tunnel 入站 +
streamSettings.sockopt.tproxy + nftables（inet 独立表
xcore_tproxy，只删自己的表，绝不 flush 全局、不碰 UFW 规则）+
fwmark 策略路由（local default dev lo）。
- 本机流量：output 链打 TPROXY_MARK → 策略路由回环 →
  prerouting 链 tproxy 到 127.0.0.1/::1 入站。
- Xray 全部出站带 BYPASS_MARK（sockopt.mark），output/prerouting
  见 mark 直接 return，防回环（官方 mark 2 的等价物）。
- 硬直连绕过：SSH 22/2222 源/目的端口、全部节点地址、SSH 来源、
  本机地址、物理网关、metadata、私网/LAN（DNS 53 例外捕获，
  硬绕行地址的 53 仍直连）。
- 安全模型与 TUN 同契约：默认不接管、显式 enable（--yes+root）、
  重启默认关（--persist 才保留）、确认窗口 + net-rollback 双层
  回滚、健康检查失败立即 disable 恢复、超时自动 disable。
- 与 TUN 互斥硬报错，不做自动切换（避免双重接管窗口）。
"""
import ipaddress
import os
import shutil
import socket
import struct
import time
from pathlib import Path

from .. import kernel, paths, service, state
from ..errors import RuntimeFailure, UsageError, ValidationError
from . import core as client_core
from . import tun as client_tun

NFT_TABLE = "xcore_tproxy"
TPROXY_PORT = 12345
TPROXY_MARK = 0x20231
BYPASS_MARK = 0x20232
POLICY_TABLE = 2023
POLICY_PRIORITY = 101
CONFIRM_TIMER = "xcore-tproxy-confirm-expire"
DEFAULT_CONFIRM_MINUTES = client_tun.DEFAULT_CONFIRM_MINUTES

PRIVATE4 = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
            "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
            "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
            "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
            "240.0.0.0/4", "255.255.255.255/32"]
PRIVATE6 = ["::1/128", "100::/64", "2001:db8::/32", "fc00::/7",
            "fe80::/10", "ff00::/8"]


# ---------------------------------------------------------------- 状态

def tproxy_path():
    return paths.client_root() / "tproxy.json"


def get_state():
    return state.read_json(tproxy_path(), {}) or {}


def save_state(data):
    paths.ensure_client_dirs()
    # 状态无密钥，0644 让 Web UI（xcore 用户）能读模式
    state.atomic_write_json(tproxy_path(), data, mode=0o644)


def is_enabled():
    return bool(get_state().get("enabled"))


_run = client_tun._run
_sudo_run = client_tun._sudo_run


# ---------------------------------------------------------------- 上下文

def _split_v46(cidrs):
    v4, v6 = [], []
    for c in cidrs:
        try:
            net = ipaddress.ip_network(c, strict=False)
        except ValueError:
            continue
        (v4 if net.version == 4 else v6).append(str(net))
    return sorted(set(v4)), sorted(set(v6))


def build_context(ipv6_mode, phys, node_ips, ssh_peers, ipv6_exit,
                  dns_upstream, port=TPROXY_PORT):
    hard = sorted(set(
        node_ips + ssh_peers + phys["own_addrs"]
        + ([f"{phys['gateway4']}/32"] if phys.get("gateway4") else [])
        + ([f"{phys['gateway6']}/128"] if phys.get("gateway6") else [])
        + ["169.254.169.254/32"]))
    hard4, hard6 = _split_v46(hard)
    lan4, _ = _split_v46(phys.get("lan_cidrs", []))
    return {
        "enabled": True, "port": int(port), "ipv6": ipv6_mode,
        "ipv6_exit": ipv6_exit, "dns_upstream": dns_upstream,
        "dns_mode": "capture", "physical_dev": phys["dev"],
        "bypass_ips": hard, "hard_bypass4": hard4,
        "hard_bypass6": hard6, "lan_cidrs": lan4,
        "node_ips": node_ips, "ssh_peers": ssh_peers,
        "nft_table": NFT_TABLE, "tproxy_mark": TPROXY_MARK,
        "bypass_mark": BYPASS_MARK, "policy_table": POLICY_TABLE,
    }


def refresh_context(ctx):
    """switch 等管线重生成时刷新绕行；root 时同步重装 nft 规则。"""
    if paths.service_mode() != "systemd":
        return ctx
    try:
        phys = client_tun.physical_network()
        node_ips, _ = client_tun.node_bypass_ips()
        peers = client_tun.ssh_peer_ips()
    except Exception:  # noqa: BLE001 - 刷新失败沿用启用时上下文
        return ctx
    merged = dict(ctx)
    merged.update(build_context(
        ctx.get("ipv6", "off"), phys, node_ips,
        sorted(set(peers) | set(ctx.get("ssh_peers", []))),
        ctx.get("ipv6_exit", "block"),
        ctx.get("dns_upstream", "proxy"),
        port=ctx.get("port") or TPROXY_PORT))
    for key in ("enabled", "persist", "pending_confirm",
                "confirm_deadline", "enabled_at", "boot_id", "node_id"):
        if key in ctx:
            merged[key] = ctx[key]
    if os.geteuid() == 0 and merged.get("enabled"):
        try:
            install_nft(merged)
            merged["nft_refreshed"] = True
        except Exception as e:  # noqa: BLE001 - mark 绕行仍防回环
            merged["nft_refreshed"] = False
            merged["nft_refresh_error"] = str(e)
    return merged


# ---------------------------------------------------------------- nft 规则

def _set_block(name, typ, elements):
    if not elements:
        return ""
    elems = ", ".join(elements)
    return (f"    set {name} {{\n"
            f"        type {typ}\n"
            f"        flags interval\n        auto-merge\n"
            f"        elements = {{ {elems} }}\n"
            f"    }}\n")


def nft_ruleset(ctx):
    """生成独立 inet 表规则文本（纯函数，可单测/--check 预检）。"""
    port = int(ctx.get("port") or TPROXY_PORT)
    ipv6_on = ctx.get("ipv6") == "on"
    hard4 = ctx.get("hard_bypass4") or []
    hard6 = ctx.get("hard_bypass6") or []
    priv4 = sorted(set(PRIVATE4 + (ctx.get("lan_cidrs") or [])))
    tm, bm = hex(TPROXY_MARK), hex(BYPASS_MARK)
    pre, out = [], []
    for chain in (pre, out):
        chain.append(f"        meta mark {bm} return")
        chain.append("        tcp sport { 22, 2222, 18090 } return")
        chain.append("        tcp dport { 22, 2222 } return")
        if hard4:
            chain.append("        ip daddr @hard4 return")
        if hard6:
            chain.append("        ip6 daddr @hard6 return")
    # DNS 捕获（硬绕行之后、私网 return 之前）：53 一律进 Xray dns-out
    pre.append(f"        meta nfproto ipv4 tcp dport 53 "
               f"tproxy ip to 127.0.0.1:{port} meta mark set {tm}")
    pre.append(f"        meta nfproto ipv4 udp dport 53 "
               f"tproxy ip to 127.0.0.1:{port} meta mark set {tm}")
    if ipv6_on:
        pre.append(f"        meta nfproto ipv6 tcp dport 53 "
                   f"tproxy ip6 to [::1]:{port} meta mark set {tm}")
        pre.append(f"        meta nfproto ipv6 udp dport 53 "
                   f"tproxy ip6 to [::1]:{port} meta mark set {tm}")
    out.append(f"        tcp dport 53 meta mark set {tm}")
    out.append(f"        udp dport 53 meta mark set {tm}")
    for chain in (pre, out):
        chain.append("        ip daddr @priv4 return")
        chain.append("        ip6 daddr @priv6 return")
        if not ipv6_on:
            chain.append("        meta nfproto ipv6 return")
    pre.append(f"        meta nfproto ipv4 meta l4proto {{ tcp, udp }} "
               f"tproxy ip to 127.0.0.1:{port} meta mark set {tm}")
    if ipv6_on:
        pre.append(f"        meta nfproto ipv6 meta l4proto "
                   f"{{ tcp, udp }} tproxy ip6 to [::1]:{port} "
                   f"meta mark set {tm}")
    out.append(f"        meta nfproto ipv4 meta l4proto {{ tcp, udp }} "
               f"meta mark set {tm}")
    if ipv6_on:
        out.append(f"        meta nfproto ipv6 meta l4proto "
                   f"{{ tcp, udp }} meta mark set {tm}")
    sets = (_set_block("hard4", "ipv4_addr", hard4)
            + _set_block("hard6", "ipv6_addr", hard6)
            + _set_block("priv4", "ipv4_addr", priv4)
            + _set_block("priv6", "ipv6_addr", PRIVATE6))
    return (
        f"table inet {NFT_TABLE}\n"
        f"delete table inet {NFT_TABLE}\n"
        f"table inet {NFT_TABLE} {{\n"
        f"{sets}"
        f"    chain prerouting {{\n"
        f"        type filter hook prerouting priority mangle; "
        f"policy accept;\n"
        + "\n".join(pre) + "\n    }\n"
        f"    chain output {{\n"
        f"        type route hook output priority mangle; "
        f"policy accept;\n"
        + "\n".join(out) + "\n    }\n"
        f"}}\n")


def _nft_bin():
    return shutil.which("nft") or "/usr/sbin/nft"


def install_nft(ctx):
    if paths.service_mode() != "systemd":
        return {"installed": False, "note": "隔离测试模式"}
    rules = nft_ruleset(ctx)
    target = paths.ensure_client_dirs() / "tproxy.nft"
    target.write_text(rules, encoding="utf-8")
    rc, out, err = _sudo_run([_nft_bin(), "-c", "-f", str(target)])
    if rc != 0:
        raise RuntimeFailure(
            f"nft 规则预检失败，拒绝启用 TPROXY: {err or out}",
            code="TPROXY_NFT_INVALID")
    rc, out, err = _sudo_run([_nft_bin(), "-f", str(target)])
    if rc != 0:
        raise RuntimeFailure(
            f"nft 规则安装失败: {err or out}",
            code="TPROXY_NFT_FAILED")
    # 策略路由：fwmark -> local 表（官方 ip rule/route 的隔离版）
    cmds = [["ip", "route", "replace", "local", "default", "dev", "lo",
             "table", str(POLICY_TABLE)],
            ["ip", "-6", "route", "replace", "local", "default",
             "dev", "lo", "table", str(POLICY_TABLE)]]
    for family in ([], ["-6"]):
        for _ in range(8):
            rc, _, _ = _sudo_run(
                ["ip", *family, "rule", "del", "priority",
                 str(POLICY_PRIORITY)])
            if rc != 0:
                break
        cmds.append(["ip", *family, "rule", "add", "priority",
                     str(POLICY_PRIORITY), "fwmark", hex(TPROXY_MARK),
                     "table", str(POLICY_TABLE)])
    failures = []
    for cmd in cmds:
        rc, out, err = _sudo_run(cmd)
        if rc != 0:
            failures.append({"cmd": " ".join(cmd), "error": err or out})
    if failures:
        remove_nft()
        raise RuntimeFailure(
            f"TPROXY 策略路由安装失败已清理: {failures}",
            code="TPROXY_POLICY_FAILED", detail={"failures": failures})
    return {"installed": True, "table": f"inet {NFT_TABLE}",
            "policy_table": POLICY_TABLE,
            "policy_priority": POLICY_PRIORITY,
            "tproxy_mark": hex(TPROXY_MARK),
            "bypass_mark": hex(BYPASS_MARK),
            "rules_file": str(target)}


def remove_nft():
    if paths.service_mode() != "systemd":
        return {"removed": False, "note": "隔离测试模式"}
    rc, _, _ = _sudo_run([_nft_bin(), "delete", "table", "inet",
                          NFT_TABLE])
    for family in ([], ["-6"]):
        for _ in range(8):
            r, _, _ = _sudo_run(
                ["ip", *family, "rule", "del", "priority",
                 str(POLICY_PRIORITY)])
            if r != 0:
                break
        _sudo_run(["ip", *family, "route", "flush", "table",
                   str(POLICY_TABLE)])
    return {"removed": True, "table": f"inet {NFT_TABLE}",
            "nft_delete_rc": rc}


def nft_table_present():
    rc, out, _ = _sudo_run([_nft_bin(), "list", "table", "inet",
                            NFT_TABLE])
    return rc == 0 and NFT_TABLE in out


def policy_rule_present():
    rc, out, _ = _run(["ip", "rule", "show"])
    return rc == 0 and f"fwmark {hex(TPROXY_MARK)}" in out and \
        f"lookup {POLICY_TABLE}" in out


def _port_in_use(port):
    rc, out, _ = _run(["ss", "-H", "-tuln", f"sport = :{port}"])
    return rc == 0 and bool(out.strip())


# ---------------------------------------------------------------- 健康检查

def _udp_dns_probe(server="1.1.1.1", timeout=8):
    """直发 UDP DNS 查询（应被 TPROXY 捕获进 dns-out 经节点解析）。"""
    tid = 0x2023
    query = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for label in "example.com".split("."):
        query += bytes([len(label)]) + label.encode()
    query += b"\x00" + struct.pack(">HH", 1, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (server, 53))
            data, _ = sock.recvfrom(2048)
        rid, flags, _qd, ancount = struct.unpack(">HHHH", data[:8])
        return {"ok": rid == tid and ancount > 0,
                "answers": ancount, "server": server}
    except OSError as e:
        return {"ok": False, "error": str(e), "server": server}


def _health(ctx, expected_exit=None):
    result = {"service_mode": paths.service_mode()}
    if paths.service_mode() != "systemd":
        result["note"] = "隔离测试模式：仅配置校验，未接管网络"
        return result
    port = int(ctx.get("port") or TPROXY_PORT)
    result["service_active"] = client_core.is_active()
    result["nft_table"] = nft_table_present()
    result["policy_rule"] = policy_rule_present()
    result["tproxy_port_listening"] = service.port_listening(port)
    result["dns_resolves"] = client_tun._dns_resolves()
    result["udp_dns"] = _udp_dns_probe()
    result["exit_ip_via_tproxy"] = client_tun._http_exit_ip()
    if expected_exit:
        result["expected_exit_ip"] = expected_exit
        result["exit_matches_node"] = \
            result["exit_ip_via_tproxy"] == expected_exit
    if ctx.get("ipv6") == "on":
        v6_exit = client_tun._http_exit_ip(ipv6=True)
        result["exit_ipv6_via_tproxy"] = v6_exit
        result["ipv6_behavior"] = (
            "proxy" if ctx.get("ipv6_exit") == "proxy" and v6_exit
            else "blocked-no-leak" if ctx.get("ipv6_exit") == "block"
            and not v6_exit else "unexpected")
    else:
        result["ipv6_behavior"] = "direct-leak-risk"
        result["exit_ipv6_direct"] = client_tun._http_exit_ip(ipv6=True)
    ok = (result["service_active"] and result["nft_table"]
          and result["policy_rule"] and result["tproxy_port_listening"]
          and result["dns_resolves"] and result["udp_dns"]["ok"]
          and result["exit_ip_via_tproxy"])
    if expected_exit and not result.get("exit_matches_node"):
        ok = False
    if ctx.get("ipv6") == "on" and \
            result.get("ipv6_behavior") == "unexpected":
        ok = False
    result["ok"] = bool(ok)
    if not ok:
        raise RuntimeFailure(f"TPROXY 健康检查失败: {result}",
                             code="TPROXY_HEALTH_FAILED", detail=result)
    return result


# ---------------------------------------------------------------- 操作

def enable(ipv6=None, persist=False,
           confirm_minutes=DEFAULT_CONFIRM_MINUTES, port=TPROXY_PORT):
    if ipv6 not in (None, "on", "off"):
        raise UsageError("--ipv6 只能是 on|off", code="BAD_PARAM")
    if not (1 <= int(confirm_minutes) <= 60):
        raise UsageError("--confirm-minutes 须在 1-60",
                         code="BAD_PARAM")
    confirm_minutes = int(confirm_minutes)
    port = int(port)
    if not (1024 <= port <= 65535):
        raise ValidationError(f"TPROXY 端口须在 1024-65535: {port}",
                              code="BAD_PORT")
    if is_enabled():
        raise ValidationError(
            "TPROXY 已启用（先 client tproxy disable 再重新启用）",
            code="TPROXY_ALREADY_ENABLED", detail=status())
    if client_tun.is_enabled():
        raise ValidationError(
            "TUN 已启用，与 TPROXY 互斥：先 client tun disable "
            "再启用 TPROXY（不做自动切换，避免双重接管窗口）",
            code="TRANSPARENT_PROXY_CONFLICT",
            detail={"tun": client_tun.status()})
    node_id = client_core.current_node_id()
    if not node_id:
        raise ValidationError("未选当前节点，不能启用 TPROXY",
                              code="TPROXY_NO_NODE")
    node = client_core.get_node(node_id)
    warnings = []
    if paths.service_mode() == "systemd":
        if os.geteuid() != 0:
            raise RuntimeFailure(
                "启用 TPROXY 需要 root（请 sudo xcore client tproxy "
                "enable，Web UI 经窄 sudoers 调用）",
                code="TPROXY_NEED_ROOT")
        if not Path(_nft_bin()).exists():
            raise RuntimeFailure(
                "nft 命令不存在，TPROXY 需要 nftables",
                code="TPROXY_UNSUPPORTED")
        if _port_in_use(port):
            raise ValidationError(
                f"TPROXY 端口已被占用: {port}（--port 换一个）",
                code="PORT_IN_USE")
        phys = client_tun.physical_network()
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
    node_ips, unresolved = client_tun.node_bypass_ips()
    if unresolved:
        warnings.append(f"节点域名未能解析绕行 IP: {unresolved}")
    address = node.get("outbound", {}).get("settings", {}).get("address")
    try:
        ipaddress.ip_address(address or "")
        dns_upstream = "proxy"
    except ValueError:
        dns_upstream = "direct"
        warnings.append("节点地址为域名，DNS 上游改直连防引导回环")
    ipv6_exit = "block"
    expected_exit = (node.get("test") or {}).get("exit_ip")
    if ipv6_mode == "on" and paths.service_mode() == "systemd":
        if client_tun._probe_ipv6_exit(node):
            ipv6_exit = "proxy"
        else:
            warnings.append("节点无 IPv6 出口：IPv6 已阻断防泄漏"
                            "（应用应回落 IPv4）")
    ctx = build_context(ipv6_mode, phys, node_ips,
                        client_tun.ssh_peer_ips(), ipv6_exit,
                        dns_upstream, port=port)
    ctx.update({"persist": bool(persist), "pending_confirm": True,
                "confirm_deadline": time.time() + confirm_minutes * 60,
                "confirm_minutes": confirm_minutes,
                "enabled_at": state.now_iso(),
                "boot_id": client_tun._boot_id(), "node_id": node_id})
    snapshot = client_tun._snapshot_network()
    stop_reg = client_tun._register_stop_service(True)
    armed = client_tun._arm_rollback(confirm_minutes, domain="tproxy",
                                     timer=CONFIRM_TIMER)
    if paths.service_mode() == "systemd" and not armed["confirm_timer"]:
        client_tun._register_stop_service(False)
        raise RuntimeFailure(
            f"确认定时器 arm 失败，拒绝启用 TPROXY: {armed}",
            code="TPROXY_ROLLBACK_ARM_FAILED", detail=armed)
    save_state(ctx)
    try:
        client_core.install_unit()  # 单元切 root（TPROXY 需透明套接字）
        result = client_core.apply(node=node, label="tproxy enable",
                                   verify=True)
        nft = install_nft(ctx)
        health = _health(ctx, expected_exit=expected_exit)
    except Exception as e:
        try:
            disable(reason="health-failed")
        except Exception:  # noqa: BLE001
            pass
        if isinstance(e, RuntimeFailure):
            e.detail["rolled_back"] = True
            raise
        raise RuntimeFailure(f"TPROXY 启用失败已回滚: {e}",
                             code="TPROXY_ENABLE_FAILED",
                             detail={"rolled_back": True})
    return {"enabled": True, "pending_confirm": True,
            "confirm_deadline_minutes": confirm_minutes,
            "confirm_hint": "验证新 SSH 连接(22/2222)与出口后执行 "
                            "xcore client tproxy confirm，超时自动关闭",
            "ipv6": ipv6_mode, "ipv6_exit": ipv6_exit,
            "dns_mode": "capture", "persist": bool(persist),
            "port": port, "physical_dev": phys["dev"],
            "bypass_ips": ctx["bypass_ips"],
            "snapshot_at": snapshot["saved_at"],
            "stop_service": stop_reg, "rollback_armed": armed,
            "nft": nft, "health": health, "apply": result,
            "warnings": warnings}


def confirm():
    ctx = get_state()
    if not ctx.get("enabled"):
        raise ValidationError("TPROXY 未启用，无需 confirm",
                              code="TPROXY_NOT_ENABLED")
    if not ctx.get("pending_confirm"):
        return {"enabled": True, "pending_confirm": False,
                "note": "已确认过"}
    cancelled = client_tun._cancel_rollback(CONFIRM_TIMER)
    ctx["pending_confirm"] = False
    ctx.pop("confirm_deadline", None)
    save_state(ctx)
    return {"enabled": True, "pending_confirm": False,
            "persist": bool(ctx.get("persist")),
            "rollback_cancelled": cancelled}


def disable(reason="manual"):
    ctx = get_state()
    was_enabled = bool(ctx.get("enabled"))
    cancelled = client_tun._cancel_rollback(CONFIRM_TIMER)
    # 先摘 nft/策略路由恢复直连，再改配置（顺序不可反）
    nft = remove_nft()
    save_state({"enabled": False, "disabled_at": state.now_iso(),
                "disable_reason": reason,
                "last_ipv6": ctx.get("ipv6"),
                "last_persist": bool(ctx.get("persist"))})
    result = {"enabled": False, "was_enabled": was_enabled,
              "reason": reason, "rollback_cancelled": cancelled,
              "nft": nft}
    node_id = client_core.current_node_id()
    node = client_core.get_node(node_id) if node_id else None
    client_core.install_unit()  # 单元切回 xcore 用户
    result["apply"] = client_core.apply(
        node=node, label=f"tproxy disable ({reason})",
        verify=bool(node))
    result["stop_service"] = client_tun._register_stop_service(False)
    if paths.service_mode() == "systemd":
        result["ssh_listening"] = {
            str(p): service.port_listening(p) for p in (22, 2222)}
        result["exit_ip_direct"] = client_tun._http_exit_ip()
        result["nft_table_present"] = nft_table_present()
        result["policy_rule_present"] = policy_rule_present()
    result["dns_resolves"] = client_tun._dns_resolves()
    return result


def reconcile():
    """ExecStartPre 自检：boot 非 persist/确认超时关闭；persist 且
    boot 变化时重装 nft/策略路由（重启后内核规则已清）。"""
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
            if paths.service_mode() == "systemd" and \
                    (nft_table_present() or policy_rule_present()):
                remove_nft()
                return {"action": "cleaned-residual", "enabled": False}
            return {"action": "none", "enabled": False}
        boot_changed = ctx.get("boot_id") not in (
            None, client_tun._boot_id())
        expired = ctx.get("pending_confirm") and \
            ctx.get("confirm_deadline", 0) < time.time()
        if expired or (boot_changed and not ctx.get("persist")) or \
                (boot_changed and ctx.get("pending_confirm")):
            reason = "confirm-expired" if expired else "boot-non-persist"
            remove_nft()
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
            client_tun._cancel_rollback(CONFIRM_TIMER)
            client_tun._register_stop_service(False)
            return {"action": "disabled", "reason": reason,
                    "config_ok": ok}
        if boot_changed and ctx.get("persist"):
            ctx["boot_id"] = client_tun._boot_id()
            ctx = refresh_context(ctx)
            save_state(ctx)
            nft = install_nft(ctx)
            return {"action": "reinstalled-after-boot", "enabled": True,
                    "nft": nft}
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
        "dns_mode": ctx.get("dns_mode"),
        "port": ctx.get("port") or TPROXY_PORT,
        "nft_table": f"inet {NFT_TABLE}",
        "physical_dev": ctx.get("physical_dev"),
        "node_id": ctx.get("node_id"),
        "enabled_at": ctx.get("enabled_at"),
        "tun_enabled": client_tun.is_enabled(),
        "service_mode": paths.service_mode(),
    }
    if ctx.get("pending_confirm") and ctx.get("confirm_deadline"):
        result["confirm_remaining_seconds"] = max(
            0, int(ctx["confirm_deadline"] - time.time()))
    if paths.service_mode() == "systemd":
        result["service_active"] = client_core.is_active()
        result["nft_table_present"] = nft_table_present()
        result["policy_rule_present"] = policy_rule_present()
        result["ssh_listening"] = {
            str(p): service.port_listening(p) for p in (22, 2222)}
        if ctx.get("enabled") and not result["nft_table_present"]:
            result["warning"] = "状态为启用但 nft 表不存在（规则被清？）"
        if not ctx.get("enabled") and result["nft_table_present"]:
            result["warning"] = "状态为关闭但 nft 表残留"
    if ctx.get("enabled") and ctx.get("ipv6") == "off":
        result["ipv6_leak_risk"] = True
    return result
