"""systemd 服务管理（设计 §6.1）。XCORE_SERVICE_MODE=none 时为隔离测试模式。"""
import os
import shutil
import socket
import subprocess
from pathlib import Path

from . import paths
from .errors import RuntimeFailure

UNIT = "xcore-server.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT


def _systemctl(*args, timeout=30):
    return subprocess.run(["systemctl", *args], capture_output=True,
                          text=True, timeout=timeout)


def unit_content():
    root = paths.server_root()
    user = "xcore" if _user_exists("xcore") else "root"
    return f"""[Unit]
Description=X Core Xray server
After=network-online.target
StartLimitIntervalSec=0
Wants=network-online.target

[Service]
Type=simple
User={user}
ExecStart={paths.kernel_bin()} run -confdir {root}/conf.d
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
"""


def _user_exists(name):
    try:
        import pwd
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def ensure_user_and_ownership():
    if paths.service_mode() != "systemd" or os.geteuid() != 0:
        return
    if not _user_exists("xcore") and shutil.which("useradd"):
        subprocess.run(["useradd", "--system", "--no-create-home",
                        "--shell", "/usr/sbin/nologin", "xcore"],
                       capture_output=True, timeout=30)
    # 统一根在 /root/catmi 下：/root 默认 0700，非 root 服务用户
    # 穿不过去。只给祖先加 o+x（711 穿透、不可列目录），
    # 数据目录本身仍 0700/xcore 所有。
    for anc in paths.home().parents:
        if str(anc) == "/root" or str(anc).startswith("/root/"):
            try:
                os.chmod(anc, os.stat(anc).st_mode | 0o001)
            except OSError:
                pass
    if _user_exists("xcore"):
        import pwd
        pw = pwd.getpwnam("xcore")
        # 程序根目录本身须可穿越，否则服务用户读不到配置
        try:
            os.chown(paths.home(), pw.pw_uid, pw.pw_gid)
            os.chmod(paths.home(), 0o755)
        except OSError:
            pass
        for base in (paths.server_root(), paths.client_root(),
                     paths.kernel_dir()):
            if base.exists():
                for p in [base, *base.rglob("*")]:
                    try:
                        os.chown(p, pw.pw_uid, pw.pw_gid)
                    except OSError:
                        pass
        # 程序文件服务用户须可读（Web UI 以 xcore 用户调 xcore CLI）；
        # private/ 私有资产不在此列，保持 0700/0600
        for name in ("VERSION", "README.md"):
            try:
                os.chmod(paths.home() / name, 0o644)
            except OSError:
                pass
        for base in (paths.home() / "src", paths.home() / "bin",
                     paths.home() / "docs", paths.home() / "landing"):
            if base.exists():
                for p in [base, *base.rglob("*")]:
                    try:
                        os.chmod(p, 0o755 if p.is_dir() else
                                 (0o755 if os.access(p, os.X_OK)
                                  else 0o644))
                    except OSError:
                        pass


def install_unit():
    if paths.service_mode() != "systemd":
        return {"mode": "none", "unit": UNIT, "installed": False}
    ensure_user_and_ownership()
    UNIT_PATH.write_text(unit_content(), encoding="utf-8")
    _systemctl("daemon-reload")
    _systemctl("enable", UNIT)
    return {"mode": "systemd", "unit": UNIT, "installed": True}


def is_active():
    if paths.service_mode() != "systemd":
        return None
    return _systemctl("is-active", UNIT).stdout.strip() == "active"


def status():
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


def _action(action):
    if paths.service_mode() != "systemd":
        return {"mode": "none", "action": action, "skipped": True}
    if action in ("start", "restart"):
        _systemctl("reset-failed", UNIT, timeout=30)
    out = _systemctl(action, UNIT, timeout=60)
    if out.returncode != 0:
        raise RuntimeFailure(
            f"服务 {action} 失败: {(out.stderr or out.stdout).strip()}",
            code="SERVICE_FAILED")
    return {"mode": "systemd", "action": action, "active": is_active()}


def start():
    return _action("start")


def stop():
    return _action("stop")


def restart():
    return _action("restart")


def logs(lines=50):
    if paths.service_mode() != "systemd":
        return {"mode": "none", "logs": ""}
    out = subprocess.run(["journalctl", "-u", UNIT, "-n", str(lines),
                          "--no-pager"], capture_output=True, text=True,
                         timeout=30)
    return {"mode": "systemd", "unit": UNIT, "logs": out.stdout[-8000:]}


def port_listening(port, host="127.0.0.1"):
    try:
        with socket.create_connection((host, int(port)), timeout=2):
            return True
    except OSError:
        return False
