"""客户端节点增删改查/切换/测速（设计 §2.2 阶段 4）。

来源：link（分享链接）/ manual（显式参数）/ subscription（订阅导入）/
outbound-file（服务端 outbound JSON 产物，SS+TLS 等链接不编码外层时用）。
凭据不走 argv：链接优先 --link-file，手动凭据 --credential-file。
"""
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import paths, state
from ..errors import NotFoundError, UsageError, ValidationError
from . import core, links, probe


def outbound_fingerprint(outbound):
    canonical = json.dumps(outbound, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _new_node(name, outbound, source):
    return {"id": state.new_node_id(), "name": name,
            "created_at": state.now_iso(), "source": source,
            "outbound": outbound,
            "fingerprint": outbound_fingerprint(outbound), "test": None}


def add_outbound(name, outbound, source, validate=True, dedupe=True):
    if validate:
        core.validate_outbound(outbound)
    fp = outbound_fingerprint(outbound)
    if dedupe:
        for existing in core.list_nodes():
            if existing.get("fingerprint") == fp:
                return existing, False
    node = _new_node(name, outbound, source)
    core.save_node(node)
    return node, True


def add_link(link, name=None):
    outbound, link_name = links.parse_link(link)
    node, created = add_outbound(name or link_name, outbound,
                                 {"type": "link"})
    return {"node": core.node_summary(node), "created": created,
            "duplicate": not created}


def add_link_file(path, name=None):
    p = Path(path)
    if not p.exists():
        raise UsageError(f"链接文件不存在: {path}", code="FILE_NOT_FOUND")
    parsed, errors = links.parse_links_text(
        p.read_text(encoding="utf-8", errors="replace"))
    if not parsed:
        raise ValidationError(
            f"文件中没有可解析链接: {errors}", code="BAD_LINK")
    added = []
    for outbound, link_name, _link in parsed:
        node, created = add_outbound(
            name if len(parsed) == 1 and name else link_name,
            outbound, {"type": "link-file"})
        added.append({**core.node_summary(node), "created": created})
    result = {"nodes": added, "count": len(added), "errors": errors}
    if errors:
        result["partial"] = True
    return result


def add_outbound_file(path, name=None):
    p = Path(path)
    if not p.exists():
        raise UsageError(f"outbound 文件不存在: {path}",
                         code="FILE_NOT_FOUND")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise UsageError(f"outbound 文件不是合法 JSON: {e}",
                         code="BAD_JSON")
    # 接受单个 outbound、完整客户端配置（取 proxy/第一个非 freedom 出站）
    outbound = None
    if isinstance(data, dict) and data.get("protocol") and \
            "outbounds" not in data:
        outbound = data
    elif isinstance(data, dict) and data.get("outbounds"):
        for ob in data["outbounds"]:
            if ob.get("tag") == "proxy" or ob.get("protocol") not in (
                    "freedom", "blackhole", "dns"):
                outbound = ob
                break
    if not outbound or not outbound.get("protocol"):
        raise ValidationError("文件中找不到可用的出站配置",
                              code="BAD_OUTBOUND_FILE")
    outbound = dict(outbound, tag="proxy")
    node, created = add_outbound(
        name or f"{outbound['protocol']}-"
                f"{outbound.get('settings', {}).get('address', '?')}",
        outbound, {"type": "outbound-file"})
    return {"node": core.node_summary(node), "created": created,
            "duplicate": not created}


def add_manual(opts):
    protocol = opts.get("protocol")
    address = opts.get("address")
    port = opts.get("port")
    missing = [f"--{k}" for k, v in
               (("protocol", protocol), ("address", address),
                ("port", port)) if not v]
    if missing:
        raise UsageError(
            "手动添加缺少必填参数: " + ", ".join(missing)
            + "（或用 --link-file/--outbound-file）", code="MISSING_PARAM")
    credential = None
    if opts.get("credential_file"):
        p = Path(opts["credential_file"])
        if not p.exists():
            raise UsageError(f"凭据文件不存在: {p}", code="FILE_NOT_FOUND")
        credential = p.read_text(encoding="utf-8").strip()
    transport = {"tcp": "raw", "ws": "websocket"}.get(
        (opts.get("transport") or "raw").lower(),
        (opts.get("transport") or "raw").lower())
    security = (opts.get("security") or "none").lower()
    q = {"path": opts.get("path") or "/", "host": opts.get("host") or "",
         "sni": opts.get("sni") or "", "fp": opts.get("fingerprint") or "",
         "mode": opts.get("xhttp_mode") or "auto",
         "serviceName": opts.get("service_name") or "GunService",
         "pbk": opts.get("public_key") or "",
         "sid": opts.get("short_id") or "",
         "pqv": opts.get("mldsa65_verify") or "",
         "ech": opts.get("ech") or ""}
    outbound = {"tag": "proxy", "protocol": protocol, "settings": {},
                "streamSettings": links._stream(transport, security, q,
                                                address)}
    port = int(port)
    if protocol == "vless":
        if not credential:
            raise UsageError("vless 手动添加须 --credential-file <uuid文件>",
                             code="MISSING_PARAM")
        settings = {"address": address, "port": port, "id": credential,
                    "encryption": "none"}
        if opts.get("encryption_file"):
            settings["encryption"] = Path(
                opts["encryption_file"]).read_text(
                    encoding="utf-8").strip()
        if opts.get("flow"):
            settings["flow"] = opts["flow"]
        outbound["settings"] = settings
    elif protocol == "vmess":
        if not credential:
            raise UsageError("vmess 手动添加须 --credential-file <uuid文件>",
                             code="MISSING_PARAM")
        outbound["settings"] = {"address": address, "port": port,
                                "id": credential, "alterId": 0,
                                "security": "auto"}
    elif protocol in ("trojan", "hysteria"):
        if not credential:
            raise UsageError(f"{protocol} 手动添加须 --credential-file",
                             code="MISSING_PARAM")
        if protocol == "trojan":
            outbound["settings"] = {"address": address, "port": port,
                                    "password": credential}
        else:  # hysteria auth 在传输层
            outbound["settings"] = {"address": address, "port": port,
                                    "version": 2}
            outbound["streamSettings"]["hysteriaSettings"] = {
                "version": 2, "auth": credential}
    elif protocol == "shadowsocks":
        if not credential or not opts.get("method"):
            raise UsageError("shadowsocks 手动添加须 --method 与 "
                             "--credential-file <密码文件>",
                             code="MISSING_PARAM")
        outbound["settings"] = {"address": address, "port": port,
                                "method": opts["method"],
                                "password": credential}
    elif protocol in ("socks", "http"):
        outbound["settings"] = {"address": address, "port": port}
        if opts.get("username"):
            outbound["settings"]["user"] = opts["username"]
            if credential:
                outbound["settings"]["pass"] = credential
    else:
        raise ValidationError(f"不支持的手动协议: {protocol}",
                              code="BAD_PROTOCOL")
    node, created = add_outbound(
        opts.get("name") or f"{protocol}-{address}:{port}",
        outbound, {"type": "manual"})
    return {"node": core.node_summary(node), "created": created,
            "duplicate": not created}


def list_nodes():
    return [core.node_summary(n) for n in core.list_nodes()]


def show_node(node_id):
    return core.redact_node(core.get_node(node_id))


def delete_node(node_id):
    node = core.get_node(node_id)
    if node["id"] == core.current_node_id():
        raise ValidationError(
            "不能删除当前节点，请先 switch 到其他节点（或先停用）",
            code="NODE_IN_USE")
    core.node_path(node["id"]).unlink(missing_ok=True)
    return {"deleted": node["id"], "name": node.get("name")}


def rename_node(node_id, name):
    if not name:
        raise UsageError("缺少必填参数 --name", code="MISSING_PARAM")
    node = core.get_node(node_id)
    node["name"] = name
    core.save_node(node)
    return {"node": core.node_summary(node)}


def switch_node(node_id, verify=True):
    node = core.get_node(node_id)
    previous = core.current_node_id()
    new_state = dict(core.get_state())
    new_state["current_node_id"] = node["id"]
    new_state["switched_at"] = state.now_iso()
    result = core.apply(node=node, label=f"switch {node['id']}",
                        verify=verify, new_state=new_state)
    return {"current_node_id": node["id"], "previous_node_id": previous,
            "node": core.node_summary(node), "health": result["health"]}


def test_nodes(node_id=None, test_all=False, test_url=None, fast=False,
               concurrency=4):
    if test_all:
        targets = core.list_nodes()
        if not targets:
            raise NotFoundError("没有可测试的节点", code="NODE_NOT_FOUND")
    elif node_id:
        targets = [core.get_node(node_id)]
    else:
        current = core.current_node_id()
        if not current:
            raise UsageError("未指定节点且无当前节点：用 client node test "
                             "<id> 或 --all", code="MISSING_PARAM")
        targets = [core.get_node(current)]
    def _one(node):
        return probe.test_node(node, test_url=test_url,
                               timeout=5 if fast else 10,
                               exit_ip=not fast)

    if len(targets) > 1:
        # 并发测速（每节点一个临时内核，4 路封顶护 1GB 机器）；
        # 结果保持目标顺序，落盘串行避免并发写同一目录竞态。
        with ThreadPoolExecutor(
                max_workers=max(1, min(concurrency, len(targets)))) as pool:
            probed = list(pool.map(_one, targets))
    else:
        probed = [_one(targets[0])]
    results = []
    for node, result in zip(targets, probed):
        cached = {k: result.get(k) for k in
                  ("ok", "elapsed_ms", "exit_ip", "error", "tested_at")}
        if fast and not cached.get("exit_ip"):
            # 快速测速不查出口，保留上次完整测速的出口 IP 不被冲掉
            cached["exit_ip"] = (node.get("test") or {}).get("exit_ip")
        node["test"] = cached
        core.save_node(node)
        results.append({"id": node["id"], "name": node.get("name"),
                        **result})
    ok_count = sum(1 for r in results if r["ok"])
    return {"results": results, "ok": ok_count,
            "failed": len(results) - ok_count}
