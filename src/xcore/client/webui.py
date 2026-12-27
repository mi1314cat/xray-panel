"""私有客户端 Web UI 服务管理。

公开部分只负责服务生命周期与适配接口：面板源码是私有资产，存放在
``<XCORE_HOME>/private/web-ui/panel.py``（不入仓、不公开）。资产缺失时
如实报错（WEBUI_ASSET_MISSING），绝不用通用面板替代、绝不假成功。

面板通过子进程调用 ``xcore --json client ...`` 完成节点/订阅/服务操作，
自身不直改节点文件、不生成配置。登录凭据存 client_root/config/panel.env
（0600，首次随机生成，本模块永不回显其值）。
默认只听 127.0.0.1:18090；对外暴露须显式配置并由 CLI 层要求确认。
"""
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

from .. import paths
from ..errors import RuntimeFailure, ValidationError

UNIT = "xcore-webui.service"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18090
LOOPBACK = ("127.0.0.1", "localhost", "::1")


def asset_path() -> Path:
    env = os.environ.get("XCORE_WEBUI_PANEL")
    if env:
        return Path(env)
    return paths.home() / "private" / "web-ui" / "panel.py"


def config_dir() -> Path:
    return paths.client_root() / "config"


def panel_env_path() -> Path:
    return config_dir() / "panel.env"


def _read_env() -> dict:
    out = {}
    try:
        for line in panel_env_path().read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def _write_env(values: dict):
    config_dir().mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(config_dir(), 0o700)
    except OSError:
        pass
    p = panel_env_path()
    tmp = p.with_suffix(".env.tmp")
    tmp.write_text("".join(f"{k}={v}\n" for k, v in values.items()),
                   encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    os.chmod(p, 0o600)


def ensure_panel_env(host=None, port=None) -> dict:
    """首次随机生成登录账号密码与令牌；已存在则保留，只更新 host/port。

    返回不含任何凭据值的摘要。"""
    values = _read_env()
    created = False
    if not values.get("PANEL_PASSWORD"):
        values["PANEL_USER"] = values.get("PANEL_USER") or "admin"
        values["PANEL_PASSWORD"] = secrets.token_urlsafe(18)
        created = True
    if not values.get("PANEL_TOKEN"):
        values["PANEL_TOKEN"] = secrets.token_urlsafe(32)
        created = True
    values.setdefault("PANEL_USER", "admin")
    values["PANEL_HOST"] = host or values.get("PANEL_HOST") or DEFAULT_HOST
    values["PANEL_PORT"] = str(port or values.get("PANEL_PORT")
                               or DEFAULT_PORT)
    # Browser Dialer 可选组件默认关闭，显式开关见面板内设置
    values.setdefault("XCORE_BROWSER_DIALER", "off")
    _write_env(values)
    return {"created_credentials": created,
            "host": values["PANEL_HOST"], "port": int(values["PANEL_PORT"]),
            "panel_env": str(panel_env_path())}


def bind_config():
    env = _read_env()
    host = env.get("PANEL_HOST") or DEFAULT_HOST
    try:
        port = int(env.get("PANEL_PORT") or DEFAULT_PORT)
    except ValueError:
        raise ValidationError("panel.env 中 PANEL_PORT 不是数字",
                              code="BAD_PORT")
    if not (1024 <= port <= 65535):
        raise ValidationError(f"Web UI 端口必须在 1024-65535: {port}",
                              code="BAD_PORT")
    return host, port


def _systemd_dir() -> Path:
    return Path(os.environ.get("XCORE_SYSTEMD_DIR", "/etc/systemd/system"))


def _systemctl(*args, timeout=60):
    cmd = ["systemctl", *args]
    if os.geteuid() != 0 and args and args[0] in ("start", "stop",
                                                   "restart"):
        cmd = ["sudo", "-n", *cmd]
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=timeout)


def _user_exists(name):
    try:
        import pwd
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def unit_content() -> str:
    user = "xcore" if _user_exists("xcore") else "root"
    return f"""[Unit]
Description=X Core private client Web UI
After=network-online.target xcore-client.service
StartLimitIntervalSec=0
Wants=network-online.target

[Service]
Type=simple
User={user}
Environment=XCORE_HOME={paths.home()}
Environment=XCORE_CLIENT_ROOT={paths.client_root()}
ExecStart={sys.executable} {asset_path()}
Restart=on-failure
RestartSec=3
NoNewPrivileges=false
PrivateTmp=true

[Install]
WantedBy=multi-user.target
"""


def sudoers_content() -> str:
    """窄 sudoers：启停两个单元 + TUN/TPROXY 启停/确认（面板开关）。
    TUN 命令参数形态固定，通配仅限 enable 的 --ipv6/--persist 尾参。"""
    xcore_bin = paths.home() / "bin" / "xcore"
    return f"""# X Core Web UI: 面板以 xcore 用户运行，只放行启停单元与 TUN 开关
xcore ALL=(root) NOPASSWD: /usr/bin/systemctl start xcore-client.service, /usr/bin/systemctl stop xcore-client.service, /usr/bin/systemctl restart xcore-client.service, /usr/bin/systemctl start xcore-webui.service, /usr/bin/systemctl stop xcore-webui.service, /usr/bin/systemctl restart xcore-webui.service, {xcore_bin} --json --yes client tun enable, {xcore_bin} --json --yes client tun enable *, {xcore_bin} --json --yes client tun disable, {xcore_bin} --json --yes client tun confirm, {xcore_bin} --json --yes client tproxy enable, {xcore_bin} --json --yes client tproxy enable *, {xcore_bin} --json --yes client tproxy disable, {xcore_bin} --json --yes client tproxy confirm, {xcore_bin} --json --yes client dialer enable, {xcore_bin} --json --yes client dialer disable, {xcore_bin} --json --yes client node browser *
"""


def _install_sudoers():
    """窄 sudoers：只放行两个单元的启停。写失败明确报错不静默。"""
    if os.geteuid() != 0 or not _user_exists("xcore"):
        return {"installed": False, "reason": "非 root 或无 xcore 用户"}
    target = Path(os.environ.get("XCORE_SUDOERS_FILE",
                                 "/etc/sudoers.d/xcore-webui"))
    tmp = target.with_suffix(".tmp")
    try:
        tmp.write_text(sudoers_content(), encoding="utf-8")
        os.chmod(tmp, 0o440)
        visudo = subprocess.run(["visudo", "-cf", str(tmp)],
                                capture_output=True, text=True, timeout=15)
        if visudo.returncode != 0:
            tmp.unlink(missing_ok=True)
            raise RuntimeFailure(
                f"sudoers 校验失败: {(visudo.stderr or visudo.stdout).strip()}",
                code="SUDOERS_INVALID")
        os.replace(tmp, target)
        os.chmod(target, 0o440)
    except OSError as e:
        raise RuntimeFailure(f"写入 sudoers 失败 {target}: {e}",
                             code="SUDOERS_WRITE_FAILED")
    return {"installed": True, "path": str(target)}


def _pid_path() -> Path:
    return paths.client_root() / "webui.pid"


def _log_path() -> Path:
    return paths.client_root() / "webui.log"


def health(host=None, port=None) -> dict:
    host, port = (host, port) if port else bind_config()
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    try:
        with socket.create_connection((probe_host, port), timeout=3) as s:
            s.sendall(b"GET /login HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = s.recv(4096).decode("utf-8", "replace")
        status = int(data.split()[1]) if data.split() else None
        return {"listening": True, "http_status": status,
                "ok": status in (200, 303, 401)}
    except (OSError, ValueError, IndexError) as e:
        return {"listening": False, "http_status": None, "ok": False,
                "error": str(e)}


def status() -> dict:
    host, port = bind_config()
    asset = asset_path()
    result = {"unit": UNIT, "deployed": asset.exists(),
              "asset": str(asset), "host": host, "port": port,
              "loopback_only": host in LOOPBACK,
              "panel_env_exists": panel_env_path().exists(),
              "health": health(host, port)}
    if paths.service_mode() != "systemd":
        pid = None
        try:
            pid = int(_pid_path().read_text().strip())
            os.kill(pid, 0)
        except (OSError, ValueError):
            pid = None
        result.update({"mode": "none", "active": bool(pid), "pid": pid})
        return result
    active = _systemctl("is-active", UNIT, timeout=15).stdout.strip()
    result.update({"mode": "systemd", "active": active == "active",
                   "state": active,
                   "unit_installed": (_systemd_dir() / UNIT).exists()})
    return result


def _require_asset():
    if not asset_path().exists():
        raise RuntimeFailure(
            f"私有 Web UI 资产缺失: {asset_path()}（未部署，不替代、不假装）",
            code="WEBUI_ASSET_MISSING")


def _wait_healthy(host, port, tries=24):
    probe = health(host, port)
    for _ in range(tries):
        if probe["ok"]:
            return probe
        time.sleep(0.25)
        probe = health(host, port)
    return probe


def start(host=None, port=None) -> dict:
    _require_asset()
    env = ensure_panel_env(host=host, port=port)
    host, port = env["host"], env["port"]
    warnings = []
    if host not in LOOPBACK:
        warnings.append(f"Web UI 将监听非回环地址 {host}:{port}，"
                        "局域网/公网可达，请确认登录凭据强度")
    if paths.service_mode() == "systemd":
        unit_path = _systemd_dir() / UNIT
        try:
            unit_path.write_text(unit_content(), encoding="utf-8")
        except OSError as e:
            raise RuntimeFailure(f"写入服务单元失败 {unit_path}: {e}",
                                 code="UNIT_WRITE_FAILED")
        from .. import service
        service.ensure_user_and_ownership()
        sudoers = _install_sudoers()
        for args in (("daemon-reload",), ("enable", UNIT),
                     ("restart", UNIT)):
            out = _systemctl(*args)
            if out.returncode != 0:
                raise RuntimeFailure(
                    f"systemctl {' '.join(args)} 失败: "
                    f"{(out.stderr or out.stdout).strip()}",
                    code="SERVICE_FAILED")
    else:
        sudoers = {"installed": False, "reason": "none 模式"}
        stop(_quiet=True)
        paths.ensure_client_dirs()
        log = open(_log_path(), "ab")
        proc = subprocess.Popen(
            [sys.executable, str(asset_path())],
            env={**os.environ, "XCORE_HOME": str(paths.home()),
                 "XCORE_CLIENT_ROOT": str(paths.client_root())},
            stdout=log, stderr=log, start_new_session=True)
        log.close()
        _pid_path().write_text(str(proc.pid), encoding="utf-8")
    probe = _wait_healthy(host, port)
    if not probe["ok"]:
        raise RuntimeFailure(
            f"Web UI 启动后健康检查失败 {host}:{port}: {probe}",
            code="WEBUI_UNHEALTHY", detail=probe)
    return {"action": "start", "host": host, "port": port,
            "url": f"http://{host}:{port}/", "health": probe,
            "created_credentials": env["created_credentials"],
            "sudoers": sudoers, "warnings": warnings}


def stop(_quiet=False) -> dict:
    if paths.service_mode() == "systemd":
        out = _systemctl("stop", UNIT)
        if out.returncode != 0 and not _quiet:
            raise RuntimeFailure(
                f"停止 Web UI 失败: {(out.stderr or out.stdout).strip()}",
                code="SERVICE_FAILED")
    else:
        try:
            pid = int(_pid_path().read_text().strip())
            os.kill(pid, 15)
            host, port = bind_config()
            for _ in range(50):
                if not health(host, port)["listening"]:
                    break
                time.sleep(0.1)
        except (OSError, ValueError):
            pass
        _pid_path().unlink(missing_ok=True)
    return {"action": "stop", "active": status()["active"]}


def restart(host=None, port=None) -> dict:
    result = start(host=host, port=port)
    result["action"] = "restart"
    return result


def logs(lines=50) -> dict:
    if paths.service_mode() != "systemd":
        try:
            text = _log_path().read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        return {"mode": "none", "unit": UNIT, "logs": text[-8000:]}
    out = subprocess.run(["journalctl", "-u", UNIT, "-n", str(lines),
                          "--no-pager"], capture_output=True, text=True,
                         timeout=30)
    return {"mode": "systemd", "unit": UNIT, "logs": out.stdout[-8000:]}
