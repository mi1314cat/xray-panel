"""客户端订阅管理：本地拉取/解析/去重（拒绝第三方转换外链，设计 §5.2）。

订阅 URL 含令牌，不走 argv：--url-file 或 --file（本地文件）。
拉取只接受 http/https 直连订阅源；已知订阅转换服务域名明确拒绝，
避免节点凭据经第三方转换。更新做增量 diff：新增导入、消失节点
删除（当前节点消失则保留并摘除订阅归属，不中断正在用的代理）。
"""
import hashlib
import secrets
import ssl
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from .. import paths, state
from ..errors import NotFoundError, RuntimeFailure, UsageError, ValidationError
from . import core, links, nodes as client_nodes

_CONVERTER_HOSTS = ("subconverter", "sub.xeton", "api.dler.io",
                    "sub.nexconvert", "convert.")
_MAX_BYTES = 2 * 1024 * 1024


def _subs_path():
    return paths.client_root() / "subscriptions.json"


def _load():
    return state.read_json(_subs_path(), {"subscriptions": []}) or \
        {"subscriptions": []}


def _save(data):
    paths.ensure_client_dirs()
    state.atomic_write_json(_subs_path(), data)


def _public(sub):
    return {"id": sub["id"], "name": sub.get("name"),
            "source_type": sub.get("source_type"),
            "url_host": sub.get("url_host"),
            "node_count": len(sub.get("node_ids", [])),
            "created_at": sub.get("created_at"),
            "updated_at": sub.get("updated_at"),
            "last_error": sub.get("last_error")}


def list_subscriptions():
    return [_public(s) for s in _load()["subscriptions"]]


def _get(sub_id):
    for sub in _load()["subscriptions"]:
        if sub["id"] == sub_id or sub.get("name") == sub_id:
            return sub
    raise NotFoundError(f"订阅不存在: {sub_id}",
                        code="SUBSCRIPTION_NOT_FOUND")


def _fetch(sub):
    if sub["source_type"] == "file":
        p = Path(sub["file"])
        if not p.exists():
            raise RuntimeFailure(f"订阅文件不存在: {p}",
                                 code="SUBSCRIPTION_FETCH_FAILED")
        return p.read_text(encoding="utf-8", errors="replace")
    url = sub["url"]
    req = urllib.request.Request(
        url, headers={"User-Agent": "xcore-client/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=20,
                                    context=ssl.create_default_context()) as r:
            raw = r.read(_MAX_BYTES + 1)
    except Exception as e:  # noqa: BLE001
        raise RuntimeFailure(f"订阅拉取失败: {e}",
                             code="SUBSCRIPTION_FETCH_FAILED")
    if len(raw) > _MAX_BYTES:
        raise RuntimeFailure("订阅内容超过 2MiB 上限，拒绝导入",
                             code="SUBSCRIPTION_TOO_LARGE")
    return raw.decode("utf-8", errors="replace")


def _sync(sub):
    """拉取并增量同步节点。

    安全语义：先解析并用内核预校验全部新出站，再落盘；坏条目跳过并
    结构化报告（CLI 部分成功退出 5），全坏则整体失败且现有节点/当前
    节点不变。重名新节点自动加序号消歧。存在坏条目时不做增量删除，
    避免订阅源临时损坏误删旧节点。
    """
    text = _fetch(sub)
    parsed, errors = links.parse_links_text(text)
    existing = {n["id"]: n for n in core.list_nodes()}
    by_fp = {n.get("fingerprint"): n for n in existing.values()}
    valid, config_errors, seen_fp = [], [], set()
    for outbound, name, _link in parsed:
        fp = client_nodes.outbound_fingerprint(outbound)
        if fp in seen_fp:
            continue
        seen_fp.add(fp)
        if fp not in by_fp:
            try:
                core.validate_outbound(outbound)
            except Exception as e:  # noqa: BLE001
                config_errors.append({
                    "name": name,
                    "error": getattr(e, "message", str(e)),
                    "code": getattr(e, "code", "NODE_CONFIG_INVALID")})
                continue
        valid.append((outbound, name, fp))
    if not valid:
        raise ValidationError(
            f"订阅中没有可用节点（{len(errors)} 条解析错误、"
            f"{len(config_errors)} 条配置错误），现有节点未改动",
            code="SUBSCRIPTION_EMPTY",
            detail={"errors": errors[:10],
                    "config_errors": config_errors[:10]})
    used_names = {n.get("name") for n in existing.values()}
    seen_ids, parsed_ids, added, kept = [], [], 0, 0
    duplicate_names = []
    for outbound, name, fp in valid:
        node = by_fp.get(fp)
        if node is None:
            assigned = name
            if assigned in used_names:
                i = 2
                while f"{name} ({i})" in used_names:
                    i += 1
                assigned = f"{name} ({i})"
                duplicate_names.append({"original": name,
                                        "assigned": assigned})
            node, created = client_nodes.add_outbound(
                assigned, outbound,
                {"type": "subscription", "subscription_id": sub["id"]},
                validate=False)
            used_names.add(assigned)
            by_fp[fp] = node
            added += 1 if created else 0
        else:
            kept += 1
            if node.get("source", {}).get("subscription_id") != sub["id"]:
                if node["id"] not in parsed_ids:
                    parsed_ids.append(node["id"])
                continue
        if node["id"] not in seen_ids:
            seen_ids.append(node["id"])
        if node["id"] not in parsed_ids:
            parsed_ids.append(node["id"])
    removed, detached = [], []
    retained_due_errors = []
    if errors or config_errors:
        retained_due_errors = [old_id for old_id in sub.get("node_ids", [])
                               if old_id not in seen_ids
                               and old_id in existing]
        # 保留旧归属，下一次完整订阅再做增量删除
        seen_ids = list(dict.fromkeys(seen_ids + retained_due_errors))
    else:
        for old_id in sub.get("node_ids", []):
            if old_id in seen_ids or old_id not in existing:
                continue
            if old_id == core.current_node_id():
                node = existing[old_id]
                node["source"] = {"type": "detached",
                                  "note": "订阅更新后该节点消失，当前节点保留"}
                core.save_node(node)
                detached.append(old_id)
            else:
                core.node_path(old_id).unlink(missing_ok=True)
                removed.append(old_id)
    sub["node_ids"] = seen_ids
    sub["updated_at"] = state.now_iso()
    sub["last_error"] = None
    return {"added": added, "kept": kept, "removed": removed,
            "detached_current": detached, "parse_errors": errors,
            "config_errors": config_errors,
            "duplicate_names": duplicate_names,
            "retained_due_errors": retained_due_errors,
            "partial": bool(errors or config_errors),
            "total": len(parsed_ids)}


def add_subscription(url=None, url_file=None, file=None, name=None):
    sources = [bool(url), bool(url_file), bool(file)]
    if sum(sources) != 1:
        raise UsageError("订阅添加须且只须一个来源: --url-file/--file"
                         "（URL 含令牌不走 argv）", code="MISSING_PARAM")
    sub = {"id": "s-" + secrets.token_hex(3), "name": name,
           "created_at": state.now_iso(), "node_ids": []}
    if file:
        if not Path(file).exists():
            raise UsageError(f"订阅文件不存在: {file}",
                             code="FILE_NOT_FOUND")
        sub.update({"source_type": "file", "file": str(Path(file).resolve())})
    else:
        if url_file:
            p = Path(url_file)
            if not p.exists():
                raise UsageError(f"URL 文件不存在: {url_file}",
                                 code="FILE_NOT_FOUND")
            url = p.read_text(encoding="utf-8").strip().splitlines()[0].strip()
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise UsageError("订阅 URL 必须是 http/https",
                             code="BAD_SUBSCRIPTION_URL")
        host = parts.hostname.lower()
        if any(mark in host for mark in _CONVERTER_HOSTS):
            raise ValidationError(
                "拒绝第三方订阅转换外链：节点凭据不得经第三方转换，"
                "请使用订阅源直连地址", code="CONVERTER_REJECTED")
        sub.update({"source_type": "url", "url": url, "url_host": host})
    if not sub["name"]:
        sub["name"] = sub.get("url_host") or Path(file).stem
    stats = _sync(sub)
    data = _load()
    data["subscriptions"].append(sub)
    _save(data)
    return {"subscription": _public(sub), **stats}


def update_subscription(sub_id):
    data = _load()
    sub = _get(sub_id)
    try:
        stats = _sync(sub)
    except Exception as e:
        sub["last_error"] = getattr(e, "message", str(e))
        for i, s in enumerate(data["subscriptions"]):
            if s["id"] == sub["id"]:
                data["subscriptions"][i] = sub
        _save(data)
        raise
    for i, s in enumerate(data["subscriptions"]):
        if s["id"] == sub["id"]:
            data["subscriptions"][i] = sub
    _save(data)
    return {"subscription": _public(sub), **stats}


def delete_subscription(sub_id, keep_nodes=False):
    data = _load()
    sub = _get(sub_id)
    removed, detached = [], []
    if not keep_nodes:
        existing = {n["id"] for n in core.list_nodes()}
        for node_id in sub.get("node_ids", []):
            if node_id not in existing:
                continue
            if node_id == core.current_node_id():
                node = core.get_node(node_id)
                node["source"] = {"type": "detached",
                                  "note": "订阅已删除，当前节点保留"}
                core.save_node(node)
                detached.append(node_id)
            else:
                core.node_path(node_id).unlink(missing_ok=True)
                removed.append(node_id)
    data["subscriptions"] = [s for s in data["subscriptions"]
                             if s["id"] != sub["id"]]
    _save(data)
    return {"deleted": sub["id"], "name": sub.get("name"),
            "removed_nodes": removed, "detached_current": detached,
            "kept_nodes": bool(keep_nodes)}
