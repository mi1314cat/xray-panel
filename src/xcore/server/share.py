"""公共分享服务 Share-Service 适配器（设计：所有服务共用公共分享）。

X Core 不自带分享服务进程：内容生成是内核自己的事（读 out/*.link
汇总订阅），令牌/TTL/次数/存储交给公共 Share-Service
（proxy-share-service，默认 9443，provider 隔离，管理 API 需 Bearer
且只接受回环来源）。本模块只是它的客户端适配器。

发现顺序：XCORE_SHARE_SERVICE_URL > 端口文件
/run/proxy-share-service/port（公共服务端口回避后写入）> 9443。
管理令牌：XCORE_SHARE_ADMIN_TOKEN 环境变量，或
XCORE_SHARE_ADMIN_TOKEN_FILE（默认 /etc/proxy-share-service/admin.token）
文件读取；绝不走 argv、不入仓、不记日志。
公共服务不可达/未配置令牌时明确报错，绝不偷偷起自己的服务。
本地 export 仍保留：不经分享服务、本地生成订阅内容文件/文本。
"""
import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .. import paths, state
from ..errors import (NotFoundError, RuntimeFailure, UsageError,
                      ValidationError)

FORMATS = ("base64", "plain", "json")
DEFAULT_PORT = 9443
PORT_FILE = "/run/proxy-share-service/port"
ADMIN_TOKEN_FILE = "/etc/proxy-share-service/admin.token"


def provider() -> str:
    return os.environ.get("XCORE_SHARE_PROVIDER", "xray")


def service_base() -> str:
    url = os.environ.get("XCORE_SHARE_SERVICE_URL", "").strip().rstrip("/")
    if url:
        return url
    port = DEFAULT_PORT
    try:
        port = int(Path(os.environ.get(
            "XCORE_SHARE_PORT_FILE", PORT_FILE)).read_text().strip())
    except (OSError, ValueError):
        pass
    return f"http://127.0.0.1:{port}"


def _admin_token() -> str:
    token = os.environ.get("XCORE_SHARE_ADMIN_TOKEN", "").strip()
    if token:
        return token
    token_file = os.environ.get("XCORE_SHARE_ADMIN_TOKEN_FILE",
                                 ADMIN_TOKEN_FILE)
    try:
        token = Path(token_file).read_text(encoding="utf-8").strip()
    except OSError as e:
        raise RuntimeFailure(
            f"无法读取公共分享服务管理令牌文件 {token_file}: {e}；"
            "请以有权限的用户运行，或经 XCORE_SHARE_ADMIN_TOKEN / "
            "XCORE_SHARE_ADMIN_TOKEN_FILE 注入（不走 argv）",
            code="SHARE_ADMIN_TOKEN_UNAVAILABLE")
    if not token:
        raise RuntimeFailure(f"管理令牌文件为空: {token_file}",
                             code="SHARE_ADMIN_TOKEN_UNAVAILABLE")
    return token


def _request(method, path, body=None, admin=True, timeout=10):
    url = service_base() + path
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if admin:
        headers["Authorization"] = f"Bearer {_admin_token()}"
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            payload = {"error": raw[:200]}
        if e.code == 404:
            raise NotFoundError(
                f"公共分享服务返回 404: {payload.get('error', 'not found')}",
                code="SHARE_NOT_FOUND")
        raise RuntimeFailure(
            f"公共分享服务 {method} {path} 失败 HTTP {e.code}: "
            f"{payload.get('error', payload)}",
            code="SHARE_SERVICE_ERROR")
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeFailure(
            f"公共分享服务不可达（{service_base()}）: {e}；"
            "X Core 不自带分享服务，请先启动 proxy-share-service",
            code="SHARE_SERVICE_UNREACHABLE")


def status():
    """公共分享服务健康状态（公开 health 接口，无需令牌）。"""
    try:
        _, health = _request("GET", "/api/v1/health", admin=False,
                             timeout=5)
    except RuntimeFailure as e:
        return {"service": "proxy-share-service", "active": False,
                "base": service_base(), "provider": provider(),
                "error": e.message}
    return {"service": "proxy-share-service", "active": True,
            "base": service_base(), "provider": provider(),
            "version": health.get("version"),
            "port": health.get("port"),
            "providers": health.get("providers", {})}


def start(explicit_port=None):
    raise ValidationError(
        "X Core 不自带分享服务：分享由公共 Share-Service 提供"
        "（proxy-share-service），请用 systemctl 管理它；"
        "xcore server share service status 可查健康",
        code="SHARE_SERVICE_EXTERNAL")


def stop():
    raise ValidationError(
        "X Core 不自带分享服务：公共 Share-Service 为多服务共用，"
        "不在此停用；如需停用请 systemctl stop proxy-share-service",
        code="SHARE_SERVICE_EXTERNAL")


# ---------------------------------------------------------------- 内容生成

def _current_node_ids():
    return [n["id"] for n in state.list_nodes()]


def _read_links(node_ids):
    out_dir = paths.server_root() / "out"
    pairs, warnings = [], []
    for node_id in node_ids:
        p = out_dir / f"{node_id}.link"
        try:
            link = p.read_text(encoding="utf-8").strip()
        except OSError:
            warnings.append(f"节点 {node_id} 的分享链接产物缺失，已跳过")
            continue
        if not link:
            warnings.append(f"节点 {node_id} 的分享链接为空，已跳过")
            continue
        pairs.append((node_id, link))
    return pairs, warnings


def _format_links(pairs, fmt):
    links = [link for _, link in pairs]
    if fmt == "plain":
        return "\n".join(links) + ("\n" if links else "")
    if fmt == "base64":
        plain = "\n".join(links) + ("\n" if links else "")
        return base64.b64encode(plain.encode("utf-8")).decode("ascii")
    if fmt == "json":
        return json.dumps(
            {"count": len(pairs), "node_ids": [i for i, _ in pairs],
             "links": links}, ensure_ascii=False, indent=2) + "\n"
    raise UsageError(f"未知导出格式: {fmt}（可选 {'|'.join(FORMATS)}）",
                     code="BAD_FORMAT")


def export_share(id_or_token=None, fmt="base64", node_ids=None):
    """本地生成订阅内容（不经分享服务、不生成第三方转换外链）。

    id_or_token 兼容旧签名但不再按令牌查本地存储：公共服务的分享
    内容已是创建时快照，本地导出只按 node_ids（缺省全部节点）。
    """
    if fmt not in FORMATS:
        raise UsageError(f"未知导出格式: {fmt}（可选 {'|'.join(FORMATS)}）",
                         code="BAD_FORMAT")
    scope = list(node_ids) if node_ids is not None else _current_node_ids()
    pairs, warnings = _read_links(scope)
    if not pairs:
        raise ValidationError("没有可导出的节点链接（节点为空或产物缺失）",
                              code="NO_LINKS")
    return {"format": fmt, "content": _format_links(pairs, fmt),
            "node_ids": [i for i, _ in pairs], "count": len(pairs),
            "warnings": warnings}


# ---------------------------------------------------------------- CRUD 适配

def _public(rec):
    meta = rec.get("meta") or {}
    return {
        "id": rec.get("token"),
        "token": rec.get("token"),
        "provider": rec.get("provider"),
        "type": rec.get("type"),
        "name": meta.get("name"),
        "node_ids": meta.get("node_ids"),
        "format": meta.get("format"),
        "created_at": rec.get("created_at"),
        "expires_at": rec.get("expires_at") or None,
        "max_uses": rec.get("max_uses") or None,
        "uses": rec.get("used_count", 0),
        "remaining_uses": rec.get("remaining_uses"),
        "status": rec.get("status") or (
            "active" if rec.get("enabled", True) else "disabled"),
        "url_path": rec.get("url_path"),
        "url": rec.get("url") or (
            service_base() + rec["url_path"] if rec.get("url_path") else None),
        "last_used_at": rec.get("last_used_at") or None,
    }


def create_share(node_ids=None, ttl_hours=None, max_uses=None, name=None,
                 fmt="base64"):
    """生成订阅内容快照并交公共 Share-Service 保存/分发。"""
    if ttl_hours is not None and (isinstance(ttl_hours, bool)
                                  or not isinstance(ttl_hours, (int, float))
                                  or ttl_hours <= 0):
        raise ValidationError(f"ttl_hours 必须为正数: {ttl_hours!r}",
                              code="BAD_TTL")
    if max_uses is not None and (isinstance(max_uses, bool)
                                 or not isinstance(max_uses, int)
                                 or max_uses <= 0):
        raise ValidationError(f"max_uses 必须为正整数: {max_uses!r}",
                              code="BAD_MAX_USES")
    warnings = []
    if node_ids is not None:
        if not isinstance(node_ids, (list, tuple)) or not node_ids:
            raise ValidationError("node_ids 须为非空列表，或 None 表示全部节点",
                                  code="BAD_NODE_IDS")
        deduped = list(dict.fromkeys(node_ids))
        known = set(_current_node_ids())
        missing = [i for i in deduped if i not in known]
        if missing:
            raise NotFoundError(f"节点不存在: {', '.join(missing)}",
                                code="NODE_NOT_FOUND")
        node_ids = deduped
    else:
        node_ids = _current_node_ids()
        if not node_ids:
            raise ValidationError("当前没有节点，无法创建分享",
                                  code="NO_LINKS")
    pairs, link_warnings = _read_links(node_ids)
    warnings.extend(link_warnings)
    if not pairs:
        raise ValidationError("没有可分享的节点链接（产物缺失）",
                              code="NO_LINKS")
    content = _format_links(pairs, fmt)
    body = {
        "provider": provider(),
        "type": "node",
        "content": content,
        "content_encoding": "utf-8",
        "content_type": "text/plain; charset=utf-8",
        "ttl": int(ttl_hours * 3600) if ttl_hours else 0,
        "max_uses": max_uses or 0,
        "meta": {"name": name, "node_ids": [i for i, _ in pairs],
                 "format": fmt, "source": "xcore"},
    }
    _, rec = _request("POST", "/api/v1/shares", body=body)
    result = _public(rec)
    result.update({
        "resolved_node_ids": [i for i, _ in pairs],
        "warnings": warnings,
        "service_base": service_base(),
        "subscription_path": rec.get("url_path"),
        "note": "内容为创建时快照，存于公共 Share-Service；"
                "节点变更后需重新创建或更新分享" + (
                    "；当前 url 为回环地址，公网访问需为公共 Share-Service "
                    "配置公开反代/公开 base（XCORE_SHARE_SERVICE_URL）"
                    if "127.0.0.1" in service_base() or
                    "localhost" in service_base() else ""),
    })
    return result


def list_shares():
    q = urllib.parse.urlencode({"provider": provider()})
    _, payload = _request("GET", f"/api/v1/shares?{q}")
    return [_public(r) for r in payload.get("shares", [])]


def revoke_share(share_id):
    """吊销=从公共服务删除该分享（token 即 id）。"""
    q = urllib.parse.urlencode({"provider": provider()})
    token = urllib.parse.quote(str(share_id), safe="")
    _, payload = _request("DELETE", f"/api/v1/shares/{token}?{q}")
    return {"id": share_id, "revoked": True, "deleted": True,
            "provider": provider(), "service_response": payload}


def prune_missing_nodes():
    """删节点联动：更新公共服务中引用已删节点的分享内容快照；
    集合变空则删除分享。公共服务不可达时如实报告不阻断删节点。"""
    known = set(_current_node_ids())
    pruned, revoked = {}, []
    try:
        shares = list_shares()
    except Exception as e:  # noqa: BLE001 - 联动失败不阻断主流程
        return {"pruned": {}, "revoked": [], "changed": False,
                "warnings": [f"分享联动清理失败（公共服务）: {e}"]}
    for rec in shares:
        ids = rec.get("node_ids")
        if not ids:
            continue
        removed = [i for i in ids if i not in known]
        if not removed:
            continue
        remaining = [i for i in ids if i in known]
        pruned[rec["id"]] = removed
        try:
            if not remaining:
                revoke_share(rec["id"])
                revoked.append(rec["id"])
            else:
                pairs, _ = _read_links(remaining)
                fmt = rec.get("format") or "base64"
                q = urllib.parse.urlencode({"provider": provider()})
                token = urllib.parse.quote(str(rec["id"]), safe="")
                _request("PUT", f"/api/v1/shares/{token}?{q}", body={
                    "provider": provider(),
                    "content": _format_links(pairs, fmt),
                    "meta": {"name": rec.get("name"),
                             "node_ids": remaining, "format": fmt,
                             "source": "xcore"}})
        except Exception as e:  # noqa: BLE001
            pruned.setdefault("_errors", []).append(str(e))
    return {"pruned": pruned, "revoked": revoked,
            "changed": bool(pruned)}
