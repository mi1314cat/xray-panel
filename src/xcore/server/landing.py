"""landing 服务管理（设计 §5.4/§6.1，阶段 3）。

- 状态文件 <server_root>/landing/state.json 是端口唯一事实源
  （默认 18080）；被占明确报错报占用者，不自动换端口。
- systemd 模式：xcore-landing.service（User=xcore，故障域隔离）。
- none 模式（隔离测试/无 systemd）：pidfile 托管的真实子进程，
  start/stop/health 都是真行为，不假报。
- 关停前查 fallbacks 节点引用计数，有引用拒绝（--force 显式强关）。
改端口事务在 server/fallback.py（需同步节点 dest + 探针验证）。
"""
import http.client
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from .. import paths, state
from ..errors import RuntimeFailure, UsageError, ValidationError

UNIT = "xcore-landing.service"
DEFAULT_PORT = 18080
TEMPLATES = ("default", "blog", "game")
MARKER = "xcore-landing"


def landing_dir() -> Path:
    return paths.server_root() / "landing"


def pages_dir() -> Path:
    return landing_dir() / "pages"


def state_path() -> Path:
    return landing_dir() / "state.json"


def _pid_path() -> Path:
    # pid/log 放 landing 目录外：管线快照含 landing/（状态+自定义页），
    # stale pid 进快照会误导恢复后的进程判断
    return paths.server_root() / "landing.pid"


def _log_path() -> Path:
    return paths.server_root() / "landing.log"


def read_state() -> dict:
    data = state.read_json(state_path(), {}) or {}
    return {"port": int(data.get("port") or DEFAULT_PORT),
            "template": data.get("template")
            if data.get("template") in TEMPLATES else "default"}


def write_state(port=None, template=None):
    cur = read_state()
    if port is not None:
        cur["port"] = int(port)
    if template is not None:
        if template not in TEMPLATES:
            raise ValidationError(
                f"未知 landing 模板: {template}（可用: {'/'.join(TEMPLATES)}）",
                code="BAD_TEMPLATE")
        cur["template"] = template
    landing_dir().mkdir(parents=True, exist_ok=True)
    pages_dir().mkdir(parents=True, exist_ok=True)
    state.atomic_write_json(state_path(), cur, mode=0o644)
    return cur


def port() -> int:
    return read_state()["port"]


def dest() -> str:
    """fallbacks dest 显式地址（避开纯端口 ::1 坑，设计 §4.3.3）。"""
    return f"127.0.0.1:{port()}"


def referencing_nodes():
    return [n for n in state.list_nodes()
            if (n.get("advanced") or {}).get("fallbacks")]


def _server_script() -> Path:
    for base in (paths.home(), Path(__file__).resolve().parents[3]):
        script = base / "landing" / "landing_server.py"
        if script.is_file():
            return script
    return paths.home() / "landing" / "landing_server.py"


def _env_for(port_value, template):
    env = dict(os.environ)
    env.update({
        "XCORE_LANDING_PORT": str(port_value),
        "XCORE_LANDING_TEMPLATE": template,
        "XCORE_LANDING_DIR": str(pages_dir()),
    })
    return env


def probe_page(port_value=None, timeout=3):
    """直连 landing 首页，验标记（响应头或正文）。返回 dict，不抛错。"""
    p = port() if port_value is None else int(port_value)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", p, timeout=timeout)
        conn.request("GET", "/")
        resp = conn.getresponse()
        body = resp.read(65536)
        header = resp.getheader("X-XCore-Landing")
        conn.close()
        marker = header == "1" or MARKER.encode() in body
        return {"listening": True, "http_status": resp.status,
                "marker_ok": bool(marker and resp.status == 200)}
    except OSError as e:
        return {"listening": False, "http_status": None,
                "marker_ok": False, "error": str(e)}


def port_holder(port_value):
    """占用者描述（ss 尽力而为，查不到如实说未知）。"""
    try:
        out = subprocess.run(["ss", "-tlnpH"], capture_output=True,
                             text=True, timeout=10)
        for line in out.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[3].rsplit(":", 1)[-1] == str(port_value):
                return line.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "未知进程（ss 未查到，可能是其他用户进程）"


def _check_port_free_or_ours(port_value):
    probe = probe_page(port_value)
    if probe["listening"] and not probe["marker_ok"]:
        raise RuntimeFailure(
            f"landing 端口 {port_value} 已被其他服务占用，拒绝启动"
            f"（不自动换端口）: {port_holder(port_value)}",
            code="LANDING_PORT_IN_USE",
            detail={"port": port_value, "holder": port_holder(port_value)})
    return probe


def _systemd_dir() -> Path:
    return Path(os.environ.get("XCORE_SYSTEMD_DIR", "/etc/systemd/system"))


def _systemctl(*args, timeout=30):
    return subprocess.run(["systemctl", *args], capture_output=True,
                          text=True, timeout=timeout)


def _user_exists(name):
    try:
        import pwd
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def unit_content():
    st = read_state()
    user = "xcore" if _user_exists("xcore") else "root"
    return f"""[Unit]
Description=X Core landing (Xray fallbacks target)
After=network-online.target
StartLimitIntervalSec=0
Wants=network-online.target

[Service]
Type=simple
User={user}
Environment=XCORE_LANDING_PORT={st['port']}
Environment=XCORE_LANDING_TEMPLATE={st['template']}
Environment=XCORE_LANDING_DIR={pages_dir()}
ExecStart={sys.executable} {_server_script()}
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
"""


def _wait_healthy(port_value, tries=20):
    for _ in range(tries):
        probe = probe_page(port_value)
        if probe["marker_ok"]:
            return probe
        time.sleep(0.25)
    return probe_page(port_value)


def _spawn(port_value, template):
    """起一个 landing 子进程（none 模式正式进程 / 改端口事务临时进程）。"""
    landing_dir().mkdir(parents=True, exist_ok=True)
    pages_dir().mkdir(parents=True, exist_ok=True)
    log = open(_log_path(), "ab")
    proc = subprocess.Popen(
        [sys.executable, str(_server_script())],
        env=_env_for(port_value, template),
        stdout=log, stderr=log, start_new_session=True)
    log.close()
    return proc


def _pid_alive(pid):
    # 子进程已退出未回收时是僵尸，kill 0 仍成功：先尝试回收
    try:
        done, _ = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            return False
    except (ChildProcessError, OSError):
        pass
    try:
        os.kill(pid, 0)
        return True
    except (OSError, ProcessLookupError):
        return False


def _read_pid():
    pid, _ = _read_pid_port()
    return pid


def _read_pid_port():
    try:
        parts = _pid_path().read_text(encoding="utf-8").split()
        return int(parts[0]), int(parts[1]) if len(parts) > 1 else None
    except (OSError, ValueError, IndexError):
        return None, None


def start(template=None):
    st = write_state(template=template) if template else read_state()
    landing_dir().mkdir(parents=True, exist_ok=True)
    pages_dir().mkdir(parents=True, exist_ok=True)
    probe = _check_port_free_or_ours(st["port"])
    if paths.service_mode() == "systemd":
        unit_path = _systemd_dir() / UNIT
        try:
            unit_path.write_text(unit_content(), encoding="utf-8")
        except OSError as e:
            raise RuntimeFailure(f"写入服务单元失败 {unit_path}: {e}",
                                 code="UNIT_WRITE_FAILED")
        # 自定义页/状态目录移交服务用户可读
        from .. import service
        service.ensure_user_and_ownership()
        for args in (("daemon-reload",), ("enable", UNIT),
                     ("restart", UNIT)):
            out = _systemctl(*args, timeout=60)
            if out.returncode != 0:
                raise RuntimeFailure(
                    f"systemctl {' '.join(args)} 失败: "
                    f"{(out.stderr or out.stdout).strip()}",
                    code="SERVICE_FAILED")
        health = _wait_healthy(st["port"])
        active = _systemctl("is-active", UNIT).stdout.strip() == "active"
        if not (active and health["marker_ok"]):
            raise RuntimeFailure(
                f"landing 启动后不健康: active={active} health={health}"
                f"（查 journalctl -u {UNIT}）", code="SERVICE_FAILED")
        return {"mode": "systemd", "unit": UNIT, "action": "start",
                "active": True, "port": st["port"],
                "template": st["template"], "health": health}
    # none 模式：pidfile 真子进程
    pid, pid_port = _read_pid_port()
    if pid and _pid_alive(pid) and pid_port == st["port"] \
            and probe["marker_ok"]:
        return {"mode": "none", "unit": UNIT, "action": "start",
                "active": True, "pid": pid, "port": st["port"],
                "template": st["template"], "health": probe,
                "note": "已在运行（pidfile 托管）"}
    if pid and _pid_alive(pid) and pid_port != st["port"]:
        stop(force=True)
    proc = _spawn(st["port"], st["template"])
    _pid_path().write_text(f"{proc.pid} {st['port']}", encoding="utf-8")
    health = _wait_healthy(st["port"])
    if not health["marker_ok"] or proc.poll() is not None:
        raise RuntimeFailure(
            f"landing 启动失败（端口 {st['port']}，查 {_log_path()}）: {health}",
            code="SERVICE_FAILED")
    return {"mode": "none", "unit": UNIT, "action": "start",
            "active": True, "pid": proc.pid, "port": st["port"],
            "template": st["template"], "health": health}


def stop(force=False):
    refs = referencing_nodes()
    if refs and not force:
        raise ValidationError(
            f"仍有 {len(refs)} 个回落节点引用 landing"
            f"（{', '.join(n['id'] for n in refs)}），拒绝关停；"
            "先 server fallback disable 摘除，或 --force --yes 强关"
            "（强关后回落将指向死端口，fallback status 会报红）",
            code="LANDING_REFERENCED",
            detail={"nodes": [n["id"] for n in refs]})
    if paths.service_mode() == "systemd":
        out = _systemctl("stop", UNIT, timeout=60)
        if out.returncode != 0:
            raise RuntimeFailure(
                f"systemctl stop {UNIT} 失败: "
                f"{(out.stderr or out.stdout).strip()}",
                code="SERVICE_FAILED")
        return {"mode": "systemd", "unit": UNIT, "action": "stop",
                "active": False, "port": port(),
                "forced": bool(force and refs)}
    pid = _read_pid()
    stopped = False
    if pid and _pid_alive(pid):
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        for _ in range(20):
            if not _pid_alive(pid):
                break
            time.sleep(0.25)
        if _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        stopped = True
    _pid_path().unlink(missing_ok=True)
    return {"mode": "none", "unit": UNIT, "action": "stop",
            "active": False, "stopped": stopped, "port": port(),
            "forced": bool(force and refs)}


def restart(template=None):
    # restart 不受引用计数阻拦（短暂重启后仍指向同一端口）
    if paths.service_mode() == "systemd":
        if template:
            write_state(template=template)
        return start()
    stop(force=True)
    return start(template=template)


def status():
    st = read_state()
    health = probe_page(st["port"])
    refs = [n["id"] for n in referencing_nodes()]
    if paths.service_mode() == "systemd":
        state_text = _systemctl("is-active", UNIT).stdout.strip()
        active = state_text == "active"
        return {"mode": "systemd", "unit": UNIT, "active": active,
                "state": state_text, "port": st["port"],
                "template": st["template"], "health": health,
                "referencing_nodes": refs,
                "unit_installed": (_systemd_dir() / UNIT).exists()}
    pid = _read_pid()
    active = bool(pid and _pid_alive(pid))
    return {"mode": "none", "unit": UNIT, "active": active, "pid": pid,
            "port": st["port"], "template": st["template"],
            "health": health, "referencing_nodes": refs}


def validate_new_port(new_port):
    try:
        new_port = int(new_port)
    except (TypeError, ValueError):
        raise UsageError(f"端口不是数字: {new_port}", code="BAD_PORT")
    if new_port < 1024 or new_port > 65535:
        raise ValidationError(
            f"landing 端口必须在 1024-65535，收到 {new_port}",
            code="PORT_TOO_LOW" if new_port < 1024 else "BAD_PORT")
    if new_port in (8443, 9443, 18090, 22, 2222, 80, 443):
        raise ValidationError(
            f"端口 {new_port} 是 X Core/系统保留端口，不能给 landing",
            code="PORT_RESERVED")
    for n in state.list_nodes():
        if int(n.get("port") or 0) == new_port:
            raise ValidationError(
                f"端口 {new_port} 已被节点 {n['id']} 占用",
                code="PORT_IN_USE")
    return new_port
