"""Xray fallbacks 管理与 landing 改端口事务（设计 §5.4，阶段 3）。

健康三件套（status 全绿才报正常）：
1. landing 在听且页面标记正确；
2. 全部回落节点期望状态 + conf.d 片段 dest 与状态端口一致；
3. 未认证 TLS 探针经 Xray 入站实际命中 landing（端到端）。
任一不绿 status 非零退出。无回落节点时为合法禁用态（ok）。
"""
import copy
import json
import socket
import ssl

from .. import paths, pipeline, state
from ..errors import RuntimeFailure, UsageError, ValidationError
from . import landing

MARKER = b"xcore-landing"


def fallback_nodes(nodes=None):
    nodes = state.list_nodes() if nodes is None else nodes
    return [n for n in nodes if (n.get("advanced") or {}).get("fallbacks")]


def _dest_of(node):
    fb = (node.get("advanced") or {}).get("fallbacks") or {}
    return fb.get("dest")


def probe_node(node, timeout=5):
    """未认证 TLS 探针：连入站端口发 HTTP 请求，应被 fallbacks
    转发到 landing 并拿到标记页。返回 dict，不抛错。"""
    domain = node.get("meta", {}).get("domain") or \
        node.get("security_params", {}).get("sni") or "localhost"
    ctx = ssl._create_unverified_context()
    try:
        with socket.create_connection(("127.0.0.1", int(node["port"])),
                                      timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as tls:
                tls.sendall(f"GET / HTTP/1.1\r\nHost: {domain}\r\n"
                            "Connection: close\r\n\r\n".encode())
                data = b""
                while len(data) < 65536:
                    chunk = tls.recv(8192)
                    if not chunk:
                        break
                    data += chunk
        hit = MARKER in data or b"X-XCore-Landing" in data
        return {"node": node["id"], "port": node["port"],
                "hit_landing": bool(hit),
                "http_status": data.split(b" ", 2)[1].decode(errors="replace")
                if data.startswith(b"HTTP/") else None}
    except OSError as e:
        return {"node": node["id"], "port": node["port"],
                "hit_landing": False, "error": str(e)}


def _fragment_dests():
    """conf.d 已落盘片段里的 fallbacks dest（与期望状态交叉校验）。"""
    out = {}
    confd = paths.server_root() / "conf.d"
    if not confd.exists():
        return out
    for f in sorted(confd.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for inbound in data.get("inbounds", []):
            fbs = (inbound.get("settings") or {}).get("fallbacks") or []
            if fbs:
                out[inbound.get("tag", f.stem)] = [fb.get("dest")
                                                   for fb in fbs]
    return out


def health():
    """三件套检查，返回结构化结果（不抛错，status 决定退出码）。"""
    nodes = fallback_nodes()
    expected = landing.dest()
    landing_status = landing.status()
    trio = {
        "landing_listening_marker": bool(
            landing_status["health"]["marker_ok"]),
        "dest_consistent": True,
        "probe_hit": True,
    }
    details = {"expected_dest": expected, "nodes": []}
    frag = _fragment_dests()
    for node in nodes:
        dest_ok = _dest_of(node) == expected
        frag_dests = frag.get(f"in-{node['id']}")
        frag_ok = frag_dests == [expected] if frag_dests is not None \
            else None
        if not dest_ok or frag_ok is False:
            trio["dest_consistent"] = False
        # none 模式 Xray 未由管线拉起：端口没在听时探针记 skipped，
        # 不把隔离模式误报为回落故障；端口在听则真探
        listening = False
        try:
            with socket.create_connection(("127.0.0.1", int(node["port"])),
                                          timeout=2):
                listening = True
        except OSError:
            listening = False
        if listening:
            probe = probe_node(node)
            if not probe["hit_landing"]:
                trio["probe_hit"] = False
        else:
            probe = {"node": node["id"], "port": node["port"],
                     "hit_landing": None,
                     "skipped": "入站端口未监听（Xray 未运行/隔离模式）"}
            if paths.service_mode() == "systemd":
                trio["probe_hit"] = False
        details["nodes"].append({
            "id": node["id"], "port": node["port"],
            "dest": _dest_of(node), "dest_ok": dest_ok,
            "fragment_dests": frag_dests, "probe": probe})
    enabled = bool(nodes)
    ok = (trio["landing_listening_marker"] and trio["dest_consistent"]
          and trio["probe_hit"]) if enabled else True
    return {"enabled": enabled, "ok": ok, "trio": trio,
            "landing": landing_status, "details": details}


def status():
    result = health()
    if not result["ok"]:
        raise RuntimeFailure(
            "回落健康三件套未全绿（见 detail.trio/details）",
            code="FALLBACK_UNHEALTHY", detail=result)
    return result


def _check_combo(node):
    if (node["protocol"] not in ("vless", "trojan")
            or node["transport"] != "raw" or node["security"] != "tls"):
        raise ValidationError(
            f"节点 {node['id']} 是 {node['protocol']}/{node['transport']}/"
            f"{node['security']}，fallbacks 仅支持 VLESS/Trojan + RAW + TLS",
            code="FALLBACK_COMBO")
    adv = node.get("advanced") or {}
    if adv.get("vless_encryption"):
        raise ValidationError(
            "fallbacks 与 VLESS Encryption 互斥：该节点已开 ENC"
            "（VLESS 默认开），先 node mod <id> --no-vless-encryption "
            "关闭再启用回落", code="FALLBACK_ENCRYPTION_MUTEX")


def enable(node_id):
    node = state.get_node(node_id)  # 不存在 -> 4
    _check_combo(node)
    if (node.get("advanced") or {}).get("fallbacks"):
        # 已启用：仍验三件套，不假报
        result = status()
        return {"node": node_id, "already_enabled": True,
                "dest": landing.dest(), "health": result["trio"]}
    landing_result = landing.start()  # dest 不能指向死端口
    nodes = []
    for n in state.list_nodes():
        n = copy.deepcopy(n)
        if n["id"] == node_id:
            n.setdefault("advanced", {})["fallbacks"] = {
                "dest": landing.dest(), "xver": 0}
            if n.get("entry") in (None, "direct"):
                n["entry"] = "tls-fallback"
        nodes.append(n)
    applied = pipeline.apply_nodes(nodes, label=f"fallback enable {node_id}")
    result = health()
    if paths.service_mode() == "systemd" and not result["ok"]:
        # 探针不命中即回滚摘除，不留假成功
        disable(node_id)
        raise RuntimeFailure(
            "启用回落后健康三件套未全绿，已回滚摘除（见 detail）",
            code="FALLBACK_UNHEALTHY", detail=result)
    return {"node": node_id, "dest": landing.dest(),
            "landing": landing_result, "backup_id": applied["backup_id"],
            "health": result["trio"], "probe": result["details"]["nodes"]}


def disable(node_id):
    node = state.get_node(node_id)
    if not (node.get("advanced") or {}).get("fallbacks"):
        return {"node": node_id, "already_disabled": True}
    nodes = []
    for n in state.list_nodes():
        n = copy.deepcopy(n)
        if n["id"] == node_id:
            n.setdefault("advanced", {})["fallbacks"] = None
            if n.get("entry") == "tls-fallback":
                n["entry"] = "direct"
        nodes.append(n)
    applied = pipeline.apply_nodes(nodes, label=f"fallback disable {node_id}")
    return {"node": node_id, "disabled": True,
            "backup_id": applied["backup_id"],
            "note": "landing 服务本身未停（删/关回落不动 landing）"}


def set_landing_port(new_port):
    """改端口事务（设计 §5.4）：新端口起临时 landing 健康 →
    全节点 dest 同步 + 内核校验 + 重启（管线）→ 探针验证 →
    状态落盘 → 正式服务切新端口 → 停临时/旧。失败全回滚。"""
    new_port = landing.validate_new_port(new_port)
    old = landing.read_state()
    if new_port == old["port"]:
        return {"port": new_port, "already": True,
                "health": health()["trio"]}
    probe = landing._check_port_free_or_ours(new_port)
    if probe["listening"]:
        raise ValidationError(
            f"端口 {new_port} 已有 landing 在听，拒绝改端口事务",
            code="PORT_IN_USE")
    # 1) 新端口临时进程健康
    temp = landing._spawn(new_port, old["template"])
    try:
        temp_health = landing._wait_healthy(new_port)
        if not temp_health["marker_ok"] or temp.poll() is not None:
            raise RuntimeFailure(
                f"新端口 {new_port} landing 临时进程不健康: {temp_health}",
                code="SERVICE_FAILED")
        # 2) 节点 dest 同步走管线（快照/内核校验/重启/健康/失败回滚）
        nodes = []
        for n in state.list_nodes():
            n = copy.deepcopy(n)
            if (n.get("advanced") or {}).get("fallbacks"):
                n["advanced"]["fallbacks"] = {
                    "dest": f"127.0.0.1:{new_port}", "xver": 0}
            nodes.append(n)
        applied = pipeline.apply_nodes(
            nodes, label=f"landing set-port {old['port']}->{new_port}")
        # 3) 探针先验（dest 已指新端口，临时进程在服务）
        pre = health()
        # health() 的 dest 一致性按状态文件旧端口判，改端口中途
        # 只看探针命中与否
        probes_ok = all(
            (d["probe"].get("hit_landing") in (True, None))
            for d in pre["details"]["nodes"])
        if paths.service_mode() == "systemd" and not probes_ok:
            pipeline.restore_backup(applied["backup_id"])
            raise RuntimeFailure(
                "改端口后未认证探针未命中新端口 landing，已回滚节点 dest",
                code="FALLBACK_UNHEALTHY", detail=pre)
        # 4) 状态落盘 + 停临时进程 + 正式服务切新端口
        landing.write_state(port=new_port)
        if temp.poll() is None:
            temp.terminate()
            try:
                temp.wait(timeout=5)
            except Exception:  # noqa: BLE001
                temp.kill()
        try:
            landing_result = landing.start()
        except Exception:
            landing.write_state(port=old["port"])
            pipeline.restore_backup(applied["backup_id"])
            landing.start()
            raise
        # 5) 三件套终验
        result = health()
        if paths.service_mode() == "systemd" and not result["ok"]:
            landing.write_state(port=old["port"])
            pipeline.restore_backup(applied["backup_id"])
            landing.start()
            raise RuntimeFailure(
                "改端口后健康三件套未全绿，已全量回滚到旧端口",
                code="FALLBACK_UNHEALTHY", detail=result)
        return {"old_port": old["port"], "port": new_port,
                "nodes_synced": [n["id"] for n in fallback_nodes(nodes)],
                "backup_id": applied["backup_id"],
                "landing": landing_result, "health": result["trio"]}
    finally:
        if temp.poll() is None:
            temp.terminate()
            try:
                temp.wait(timeout=5)
            except Exception:  # noqa: BLE001
                temp.kill()
