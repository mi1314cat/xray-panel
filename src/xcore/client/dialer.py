"""Browser Dialer：真实 Chromium 完成 TLS/HTTP（含 ECH）。

原理（官方 browser_dialer + 旧客户端实测还原）：
Xray 进程带 XRAY_BROWSER_DIALER=127.0.0.1:18081 启动后在该地址
提供内嵌页面；无头 Chromium 加载页面，JS 作为 Xray 的网络栈拨号，
TLS 由浏览器完成——真实浏览器指纹，ECH 由 Chromium 经 Secure DNS
（DoH 的 HTTPS 记录）自行获取，Xray 的 echConfigList 不参与。

判定（唯一入口，旧 compat.want_browser_dialer 还原）：
仅 VLESS + WebSocket/XHTTP + 非 REALITY；XHTTP 只支持 packet-up/auto
（stream-up/stream-one 内核未实现浏览器双向流，会永久挂住）；
地址必须是域名（SNI==Host==address）。
节点 use_browser: True=用 / False=原生 / 缺省=自动（支持就用）。
真 ECH 路径（抓包实证）：域名经 Cloudflare 代理 + 浏览器走域名解析
（Secure DNS 取 HTTPS 记录）+ 无 host-map 时，外层 SNI=cloudflare-ech.com、
真实域名只在加密内层。host-map 绕过 DNS 会使 Chromium 只发 GREASE、
真实域名 SNI 明文——仅作显式备选并警示，默认绝不带。
全局开关默认关；切换到不支持/原生节点时自动停 Chromium 省资源
（env 是进程级的：不带 env 重启 Xray + 停浏览器，缺一不可，
否则 ws/xhttp 出站被交给不存在的浏览器且 dialTask 无超时永久挂住）。
"""
import ipaddress
import json
import os
import shutil
import subprocess
from pathlib import Path

from .. import paths, service
from ..errors import RuntimeFailure, ValidationError

UNIT = "xcore-dialer.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT
DEFAULT_ADDR = "127.0.0.1:18081"
DEFAULT_DOH = "https://dns.alidns.com/dns-query"
TRANSPORTS = {"websocket", "xhttp"}
BAD_XHTTP_MODES = {"stream-up", "stream-one", "streamup", "streamone"}
BROWSERS = ("chromium", "chromium-browser", "google-chrome",
            "google-chrome-stable")
HOST_MAP_WARNING = ("host-map 模式：此模式 SNI 明文、ECH 不生效"
                    "（绕过 DNS 使 Chromium 只发 GREASE，真实域名明文可见）；"
                    "真 ECH 请去掉 host-map、走域名解析经 CDN 拓扑")


def browser_bin():
    for name in BROWSERS:
        found = shutil.which(name)
        if found:
            return found
    return None


def settings():
    from . import core
    return core.get_settings().get("dialer") or {}


def is_enabled():
    return bool(settings().get("enabled"))


def addr():
    return settings().get("addr") or DEFAULT_ADDR


def eligible(node):
    """(是否支持, 原因)。面板只对支持的节点显示「用浏览器连接」。"""
    if not node:
        return False, "无当前节点"
    out = node.get("outbound") or {}
    ss = out.get("streamSettings") or {}
    proto = (out.get("protocol") or "").lower()
    transport = (ss.get("method") or ss.get("network") or "").lower()
    security = (ss.get("security") or "none").lower()
    address = str((out.get("settings") or {}).get("address") or "")
    if proto != "vless":
        return False, f"仅 VLESS 支持浏览器拨号（当前 {proto or '?'}）"
    if transport not in TRANSPORTS:
        return False, f"仅 WebSocket/XHTTP 支持（当前 {transport or 'raw'}）"
    if security == "reality":
        return False, "REALITY 不支持浏览器拨号"
    if transport == "xhttp":
        mode = str((ss.get("xhttpSettings") or {}).get("mode") or "auto")
        if mode.lower().replace("_", "-") in BAD_XHTTP_MODES:
            return False, f"XHTTP {mode} 模式浏览器未实现（需 packet-up/auto）"
    try:
        ipaddress.ip_address(address)
        return False, "浏览器拨号要求节点地址为域名（SNI==Host==address）"
    except ValueError:
        pass
    if not address:
        return False, "节点地址为空"
    return True, "VLESS + " + transport.upper() + "，可用浏览器完成 TLS/ECH"


def want(node, dialer_settings=None):
    """当前节点实际是否走浏览器：全局开 + 支持 + 节点未强制原生。"""
    cfg = dialer_settings if dialer_settings is not None else settings()
    if not cfg.get("enabled") or not node:
        return False
    if node.get("use_browser") is False:
        return False
    return eligible(node)[0]


def adapt_outbound(proxy):
    """浏览器拨号形态：丢 flow、ECH/指纹交浏览器、Host=SNI=address、
    WS early data ?ed=2048（官方推荐，缺失内嵌页抛 TypeError）、开 mux
    （浏览器连接数有限，官方建议）。"""
    settings_out = proxy.setdefault("settings", {})
    settings_out.pop("flow", None)
    ss = proxy.setdefault("streamSettings", {})
    tls = ss.get("tlsSettings")
    if isinstance(tls, dict):
        tls.pop("echConfigList", None)
        tls.pop("fingerprint", None)
        tls["serverName"] = settings_out.get("address")
    transport = (ss.get("method") or ss.get("network") or "").lower()
    if transport == "websocket":
        ws = ss.setdefault("wsSettings", {})
        ws["host"] = settings_out.get("address")
        path = ws.get("path") or "/"
        if "ed=" not in path:
            path += ("&" if "?" in path else "?") + "ed=2048"
        ws["path"] = path
    elif transport == "xhttp":
        xh = ss.setdefault("xhttpSettings", {})
        xh["host"] = settings_out.get("address")
        if str(xh.get("mode") or "auto").lower() in BAD_XHTTP_MODES:
            xh["mode"] = "packet-up"
    proxy["mux"] = {"enabled": True, "concurrency": 8}
    return proxy


# ---------------------------------------------------------------- Chromium
def _systemctl(*args, timeout=60):
    cmd = ["systemctl", *args]
    if os.geteuid() != 0 and args and args[0] in ("start", "stop",
                                                   "restart"):
        cmd = ["sudo", "-n", *cmd]
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=timeout)


def chromium_active():
    if paths.service_mode() != "systemd":
        return None
    return _systemctl("is-active", UNIT).stdout.strip() == "active"


def chromium_procs():
    out = subprocess.run(["pgrep", "-c", "-f", "chromium.*dialer-profile"],
                         capture_output=True, text=True, timeout=10)
    try:
        return int(out.stdout.strip() or 0)
    except ValueError:
        return 0


def unit_content():
    user = "xcore" if service._user_exists("xcore") else "root"
    return f"""[Unit]
Description=X Core Browser Dialer (headless Chromium, on-demand)
After=xcore-client.service
PartOf=xcore-client.service
StartLimitIntervalSec=0

[Service]
Type=simple
User={user}
Environment=HOME={paths.client_root()}
ExecStart={paths.home()}/bin/xcore --json client dialer run-browser
Restart=on-failure
RestartSec=5
TimeoutStopSec=20
KillMode=mixed
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectHome=read-only
ReadWritePaths={paths.client_root()}
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
"""


def install_unit():
    if paths.service_mode() != "systemd" or os.geteuid() != 0:
        return False
    service.ensure_user_and_ownership()
    UNIT_PATH.write_text(unit_content(), encoding="utf-8")
    _systemctl("daemon-reload")
    return True


def sync_chromium(active):
    """按需启停：active 时 (重)启使浏览器重连新 Xray 实例的通道，
    否则停掉释放内存。Xray 每次重启换 CSRF token，旧页面连接失效，
    所以浏览器必须跟随重启（旧实现 PartOf + 重启的教训）。"""
    if paths.service_mode() != "systemd":
        return {"mode": "none", "chromium": None}
    if active:
        install_unit()
        _systemctl("reset-failed", UNIT)
        out = _systemctl("restart", UNIT)
        if out.returncode != 0:
            raise RuntimeFailure(
                f"Chromium 启动失败: {(out.stderr or out.stdout).strip()}",
                code="DIALER_BROWSER_FAILED")
    else:
        _systemctl("stop", UNIT)
    return {"chromium_active": chromium_active()}


def run_browser():
    """xcore-dialer.service 入口：预置 Secure DNS 后 exec 无头 Chromium
    加载 Xray 内嵌拨号页。ECH 依赖 Secure DNS；不做 DoH 预检/钉 IP
    （旧实现事故：secure 模式下手工钉 IP 会让 Chromium 拒绝解析）。"""
    os.environ.setdefault("HOME", str(paths.client_root()))
    browser = browser_bin()
    if not browser:
        raise RuntimeFailure("未找到 Chromium/Chrome，请先安装 chromium",
                             code="DIALER_BROWSER_MISSING")
    root = paths.ensure_client_dirs()
    profile = root / "dialer-profile"
    (profile / "Default").mkdir(parents=True, exist_ok=True)
    doh = settings().get("doh") or DEFAULT_DOH
    cfg = {"dns_over_https": {"mode": "secure", "templates": doh},
           "os_crypt": {"encrypted_key": ""}}
    (profile / "Local State").write_text(json.dumps(cfg), encoding="utf-8")
    (profile / "Default" / "Preferences").write_text(json.dumps({
        "profile": {"exit_type": "Normal", "exited_cleanly": True},
        "dns_over_https": {"mode": "secure", "templates": doh}}),
        encoding="utf-8")
    (profile / ".doh_hosts").unlink(missing_ok=True)
    for stale in profile.glob("Singleton*"):
        stale.unlink(missing_ok=True)
    args = [browser, f"--user-data-dir={profile}",
            "--headless=new", "--no-sandbox", "--disable-dev-shm-usage",
            "--no-first-run", "--no-default-browser-check",
            "--disable-background-networking", "--disable-sync",
            "--disable-features=Translate,OptimizationHints,"
            "InfiniteSessionRestore",
            "--disable-dbus", "--disable-gpu", "--window-size=800,600",
            f"http://{addr()}/"]
    host_map = settings().get("host_map") or {}
    if host_map:
        # 显式备选：直达源站绕过 CDN。代价：绕过 DNS 使 Chromium 拿不到
        # HTTPS 记录，只发 GREASE，真实域名 SNI 明文、ECH 不生效。
        # 默认路径不带 host-map，走域名解析吃真 ECH。切勿映射 DoH 域名。
        rules = ",".join(f"MAP {d} {ip}" for d, ip in host_map.items())
        args.insert(-1, f"--host-resolver-rules={rules}")
    os.execv(browser, args)


# ---------------------------------------------------------------- 开关
def status():
    from . import core
    node_id = core.current_node_id()
    node = core.get_node(node_id) if node_id else None
    ok, reason = eligible(node)
    browser = browser_bin()
    version = ""
    if browser:
        out = subprocess.run([browser, "--version"], capture_output=True,
                             text=True, timeout=15)
        version = (out.stdout or out.stderr).strip()
    host_map = settings().get("host_map") or {}
    return {"enabled": is_enabled(), "addr": addr(),
            "doh": settings().get("doh") or DEFAULT_DOH,
            "host_map": host_map,
            "ech_mode": "host-map-plaintext" if host_map else "real-ech",
            "warnings": [HOST_MAP_WARNING] if host_map else [],
            "current_node_id": node_id,
            "current_eligible": ok, "eligible_reason": reason,
            "active": want(node),
            "use_browser": (node or {}).get("use_browser"),
            "browser": browser, "browser_version": version,
            "chromium_active": chromium_active(),
            "chromium_procs": chromium_procs()}


def _set_enabled(enabled):
    from . import core
    cfg = core.get_settings()
    cfg.setdefault("dialer", {})["enabled"] = enabled
    core.save_settings(cfg)
    return cfg


def enable(doh=None, host_map=None):
    if not browser_bin():
        raise ValidationError(
            "未找到 Chromium/Chrome：Browser Dialer 需要浏览器运行时"
            "（Debian/Ubuntu: apt install chromium，约数百 MB）",
            code="DIALER_BROWSER_MISSING")
    from . import core
    previous = is_enabled()
    if doh or host_map is not None:
        # host_map={} 表示显式清除、回到真 ECH 默认路径；None=不改动
        from . import core as _core
        cfg = _core.get_settings()
        if doh:
            cfg.setdefault("dialer", {})["doh"] = doh
        if host_map is not None:
            cfg.setdefault("dialer", {})["host_map"] = host_map
        _core.save_settings(cfg)
    _set_enabled(True)
    try:
        node_id = core.current_node_id()
        node = core.get_node(node_id) if node_id else None
        result = core.apply_current(label="dialer enable",
                                    verify=want(node))
    except Exception:
        _set_enabled(previous)
        raise
    return {"enabled": True, "health": result["health"], **status()}


def disable():
    from . import core
    previous = is_enabled()
    _set_enabled(False)
    try:
        result = core.apply_current(label="dialer disable")
    except Exception:
        _set_enabled(previous)
        raise
    return {"enabled": False, "health": result["health"], **status()}


def set_node_browser(node_id, mode):
    """节点标记：on=用浏览器 / off=原生 TLS / auto=支持就用。"""
    from . import core
    node = core.get_node(node_id)
    if mode == "on":
        ok, reason = eligible(node)
        if not ok:
            raise ValidationError(f"该节点不支持浏览器连接：{reason}",
                                  code="DIALER_NOT_ELIGIBLE")
        node["use_browser"] = True
    elif mode == "off":
        node["use_browser"] = False
    elif mode == "auto":
        node.pop("use_browser", None)
    else:
        raise ValidationError("mode 只能是 on|off|auto", code="BAD_PARAM")
    core.save_node(node)
    result = {"node": core.node_summary(node)}
    if node["id"] == core.current_node_id():
        applied = core.apply_current(
            label=f"node browser {mode}",
            verify=want(node))
        result["health"] = applied["health"]
    result.update(status())
    return result
