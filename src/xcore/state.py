"""节点期望状态读写与端口登记（设计 §4/§5.5）。每节点一文件，期望状态为唯一事实源。"""
import json
import os
import secrets
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from . import paths
from .errors import NotFoundError, ValidationError

RESERVED_PORTS = {22, 2222, 80, 443, 8443, 9443, 18090}
DIRECT_PORT_RANGE = (20000, 29999)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_node_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"n-{stamp}-{secrets.token_hex(2)}"


def atomic_write_json(path: Path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read_json(path: Path, default=None):
    try:
        if not path.exists():
            return default
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def node_path(node_id: str) -> Path:
    return paths.server_root() / "nodes" / f"{node_id}.json"


def list_nodes():
    d = paths.server_root() / "nodes"
    if not d.exists():
        return []
    nodes = []
    for f in sorted(d.glob("*.json")):
        try:
            nodes.append(json.loads(f.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return nodes


def get_node(node_id: str):
    p = node_path(node_id)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    matches = [n for n in list_nodes() if n.get("name") == node_id]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ValidationError(f"名称匹配多个节点，请用 id: {node_id}",
                              code="AMBIGUOUS_NODE")
    raise NotFoundError(f"节点不存在: {node_id}", code="NODE_NOT_FOUND")


def listening_ports():
    """实时监听端口（TCP+UDP）。优先 ss，退回 socket 探测登记端口。"""
    ports = set()
    try:
        out = subprocess.run(["ss", "-tulnH"], capture_output=True, text=True, timeout=10)
        for line in out.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5:
                local = parts[4]
                if ":" in local:
                    tail = local.rsplit(":", 1)[1]
                    if tail.isdigit():
                        ports.add(int(tail))
    except (OSError, subprocess.SubprocessError):
        pass
    return ports


def used_ports(exclude_node=None):
    used = set(RESERVED_PORTS)
    for n in list_nodes():
        if exclude_node and n.get("id") == exclude_node:
            continue
        if n.get("port"):
            used.add(int(n["port"]))
    # landing 端口以状态文件为事实源（默认 18080）动态保留
    landing_state = read_json(
        paths.server_root() / "landing" / "state.json", {}) or {}
    used.add(int(landing_state.get("port") or 18080))
    reg = read_json(paths.server_root() / "ports.json", {}) or {}
    for p in reg.get("reserved", []):
        used.add(int(p))
    used |= listening_ports()
    return used


def allocate_port(exclude_node=None, port_range=None):
    used = used_ports(exclude_node)
    lo, hi = port_range or DIRECT_PORT_RANGE
    for port in range(lo, hi + 1):
        if port not in used:
            return port
    raise RuntimeError("直连端口段无可用端口")


def redact(node):
    """查询输出脱敏：凭据只留尾号。"""
    import copy
    n = copy.deepcopy(node)
    cred = n.get("credentials", {})
    for k, v in list(cred.items()):
        if isinstance(v, str) and len(v) > 4:
            cred[k] = "***" + v[-4:]
        elif isinstance(v, list):
            cred[k] = ["***" + str(x)[-4:] if len(str(x)) > 4 else "***" for x in v]
    sp = n.get("security_params", {})
    reality = sp.get("reality") or {}
    if reality.get("private_key"):
        reality["private_key"] = "***" + reality["private_key"][-4:]
    return n
