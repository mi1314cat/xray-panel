"""公共分享服务 Share-Service 适配器（设计：所有服务共用公共分享）。

X Core 不自带分享服务进程：内容生成是内核自己的事（读 out/*.link
汇总订阅），令牌/TTL/次数/存储交给公共 Share-Service
（proxy-share-service，默认 9443，provider 隔离，管理 API 需 Bearer
且只接受回环来源）。本模块只是它的客户端适配器。

两个 base 永不混用：
- admin_base（管理 API，恒回环）：XCORE_SHARE_ADMIN_URL >
  XCORE_SHARE_SERVICE_URL（兼容别名，host 非回环硬报错）> 端口文件
  /run/proxy-share-service/port > env 文件 SHARE_PORT > 9443。
- public_base（只拼分享链接，https 域名）：XCORE_SHARE_PUBLIC_BASE >
  SHARE_PUBLIC_BASE > /etc/proxy-share-service/env 的 SHARE_PUBLIC_BASE >
  health.public_base / 记录 url > admin_base+url_path（回环+警告）。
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
import re
import time
import urllib.request
import uuid
from pathlib import Path

from .. import paths, state
from ..errors import (NotFoundError, RuntimeFailure, UsageError,
                      ValidationError)

FORMATS = ("base64", "plain", "json")
DEFAULT_PORT = 9443
PORT_FILE = "/run/proxy-share-service/port"
ADMIN_TOKEN_FILE = "/etc/proxy-share-service/admin.token"
ENV_FILE = "/etc/proxy-share-service/env"
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")


def provider() -> str:
    p = os.environ.get("XCORE_SHARE_PROVIDER", "xray").strip()
    if not _LABEL_RE.match(p):
        raise ValidationError(
            f"XCORE_SHARE_PROVIDER 非法: {p!r}（字母数字开头，只含 ._-，≤32）",
            code="BAD_SHARE_PROVIDER")
    return p


def _env_file_values() -> dict:
    path = os.environ.get("XCORE_SHARE_ENV_FILE", ENV_FILE)
    out = {}
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def _is_loopback_host(host) -> bool:
    h = (host or "").strip().strip("[]").lower()
    return h == "localhost" or h == "::1" or h.startswith("127.") \
        or h.startswith("::ffff:127.")


def admin_base() -> str:
    """管理 API 地址：恒回环。显式配置非回环 host 硬报错——
    管理令牌绝不经公网域名发送（反代只放行 /share/ 时还会直接 404）。"""
    url = (os.environ.get("XCORE_SHARE_ADMIN_URL", "").strip()
           or os.environ.get("XCORE_SHARE_SERVICE_URL", "").strip()).rstrip("/")
    if url:
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValidationError(f"分享服务管理地址不合法: {url!r}",
                                  code="BAD_SHARE_ADMIN_URL")
        if not _is_loopback_host(u.hostname):
            raise ValidationError(
                f"分享服务管理地址必须是回环地址，收到 {url!r}；"
                "公开域名请配 XCORE_SHARE_PUBLIC_BASE（只拼链接），"
                "管理 API 恒走 127.0.0.1",
                code="SHARE_ADMIN_URL_NOT_LOOPBACK")
        return url
    port = None
    try:
        port = int(Path(os.environ.get(
            "XCORE_SHARE_PORT_FILE", PORT_FILE)).read_text().strip())
    except (OSError, ValueError):
        pass
    if not port:
        try:
            port = int(_env_file_values().get("SHARE_PORT", ""))
        except ValueError:
            port = None
    return f"http://127.0.0.1:{port or DEFAULT_PORT}"


def service_base() -> str:
    """兼容别名：恒为 admin_base（管理面），不再兼作公开链接前缀。"""
    return admin_base()


def _validate_public_base(value, source):
    v = (value or "").strip().rstrip("/")
    if not v:
        return ""
    u = urllib.parse.urlsplit(v)
    if (u.scheme not in ("http", "https") or not u.hostname
            or u.username or u.password or u.query or u.fragment
            or (u.scheme == "http" and not _is_loopback_host(u.hostname))):
        raise ValidationError(
            f"公开 base 不合法（{source}）: {v!r}；应为 https://域名",
            code="BAD_SHARE_PUBLIC_BASE")
    return v


def public_base(health=None) -> str:
    """公开链接前缀发现：显式变量 > 服务 env 文件 > health.public_base。"""
    for var in ("XCORE_SHARE_PUBLIC_BASE", "SHARE_PUBLIC_BASE"):
        v = os.environ.get(var, "").strip()
        if v:
            return _validate_public_base(v, var)
    v = _env_file_values().get("SHARE_PUBLIC_BASE", "")
    if v:
        return _validate_public_base(v, "SHARE_PUBLIC_BASE(env file)")
    if health and health.get("public_base"):
        return _validate_public_base(health["public_base"], "health.public_base")
    return ""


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


def _request(method, path, body=None, admin=True, timeout=10, headers_extra=None):
    base = admin_base()
    url = base + path
    data = None
    headers = {"Accept": "application/json"}
    if headers_extra:
        headers.update(headers_extra)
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
            if not raw:
                return resp.status, {}
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                raise RuntimeFailure(
                    f"公共分享服务返回非 JSON 响应（{method} {path}）",
                    code="SHARE_BAD_RESPONSE",
                    detail={"http_status": resp.status, "retryable": False})
            if not isinstance(payload, dict):
                raise RuntimeFailure(
                    f"公共分享服务返回结构异常（{method} {path}）",
                    code="SHARE_BAD_RESPONSE",
                    detail={"http_status": resp.status, "retryable": False})
            return resp.status, payload
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            payload = {"error": raw[:200]}
        if not isinstance(payload, dict):
            payload = {"error": str(payload)[:200]}
        svc_code = payload.get("code")
        detail = {"http_status": e.code, "service_code": svc_code,
                  "retryable": e.code >= 500}
        for k in ("field", "fields", "limit", "allowed"):
            if k in payload:
                detail[k] = payload[k]
        msg = (f"公共分享服务 {method} {path} 失败 HTTP {e.code}"
               f"{'/' + svc_code if svc_code else ''}: "
               f"{payload.get('error', payload)}")
        if e.code == 404:
            raise NotFoundError(msg, code="SHARE_NOT_FOUND", detail=detail)
        if e.code in (400, 409, 413):
            raise ValidationError(
                msg, code="SHARE_CONFLICT" if e.code == 409
                else "SHARE_VALIDATION", detail=detail)
        if e.code in (401, 403):
            raise RuntimeFailure(msg, code="SHARE_UNAUTHORIZED", detail=detail)
        raise RuntimeFailure(msg, code="SHARE_SERVICE_ERROR", detail=detail)
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeFailure(
            f"公共分享服务不可达（{base}）: {e}；"
            "X Core 不自带分享服务，请先启动 proxy-share-service",
            code="SHARE_SERVICE_UNREACHABLE",
            detail={"retryable": True})



SHARE_INSTALL_URL = ("https://raw.githubusercontent.com/mi1314cat/"
                     "Share-Service/main/install.sh")


def _health_ok() -> bool:
    try:
        _, health = _request("GET", "/api/v1/health", admin=False, timeout=4)
    except Exception:  # noqa: BLE001 - 探测失败即视为不在
        return False
    return isinstance(health, dict) and health.get("status") == "ok"


def ensure_share_service() -> bool:
    """检测公共分享服务；缺失时自动安装（产品逻辑：不要求用户单独装）。

    已健康直接返回 True（不重装、不改端口、不碰数据）。缺失时从官方
    Share-Service 仓库拉取 install.sh 执行；XCORE_SHARE_AUTO_INSTALL=0
    可关闭，XCORE_SHARE_INSTALLER 可指定本地安装器。非 root 明确报错。
    返回是否刚自动安装过。"""
    if _health_ok():
        return False
    if os.environ.get("XCORE_SHARE_AUTO_INSTALL", "1") == "0":
        raise RuntimeFailure(
            "公共分享服务不在，且 XCORE_SHARE_AUTO_INSTALL=0 已关闭自动安装；"
            "请手动安装 Share-Service 后重试",
            code="SHARE_SERVICE_UNREACHABLE", detail={"retryable": True})
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise RuntimeFailure(
            "公共分享服务不在，自动安装需要 root；请用 sudo 运行，"
            "或先手动安装 Share-Service",
            code="SHARE_SERVICE_UNREACHABLE", detail={"retryable": True})
    import subprocess
    import tempfile
    local = os.environ.get("XCORE_SHARE_INSTALLER", "").strip()
    if local:
        if not Path(local).is_file():
            raise RuntimeFailure(f"本地分享服务安装器不存在: {local}",
                                 code="SHARE_INSTALL_FAILED")
        installer = local
    else:
        fd, installer = tempfile.mkstemp(prefix="proxy-share-service-",
                                         suffix="-install.sh")
        os.close(fd)
        try:
            urllib.request.urlretrieve(SHARE_INSTALL_URL, installer)
        except Exception as e:  # noqa: BLE001
            raise RuntimeFailure(
                f"下载分享服务安装器失败 ({SHARE_INSTALL_URL}): {e}",
                code="SHARE_INSTALL_FAILED", detail={"retryable": True})
    r = subprocess.run(["bash", installer], check=False)
    if r.returncode != 0:
        raise RuntimeFailure("公共分享服务自动安装失败",
                             code="SHARE_INSTALL_FAILED",
                             detail={"retryable": True})
    if not _health_ok():
        raise RuntimeFailure("分享服务装上了但健康检查没过",
                             code="SHARE_INSTALL_FAILED",
                             detail={"retryable": True})
    return True


def status():
    """健康状态恒走回环管理面；公开面探活单独字段、失败不影响 active。"""
    try:
        base = admin_base()
    except ValidationError as e:
        return {"service": "proxy-share-service", "active": False,
                "admin_base": None, "provider": None, "error": e.message,
                "warnings": [e.message]}
    try:
        _, health = _request("GET", "/api/v1/health", admin=False, timeout=5)
    except Exception as e:  # noqa: BLE001 - status 不抛，报 inactive
        return {"service": "proxy-share-service", "active": False,
                "base": base, "admin_base": base, "provider": provider(),
                "error": getattr(e, "message", str(e)), "warnings": []}
    warnings = []
    try:
        pub = public_base(health)
    except ValidationError as e:
        pub = ""
        warnings.append(e.message)
    if not pub:
        warnings.append("未配置公开 base（SHARE_PUBLIC_BASE），"
                        "分享链接为回环地址，公网不可达")
    result = {"service": "proxy-share-service", "active": True,
              "base": base, "admin_base": base, "public_base": pub or None,
              "provider": provider(),
              "version": health.get("version"),
              "api_version": health.get("api_version"),
              "port": health.get("port"),
              "scheme": health.get("scheme"), "tls": health.get("tls"),
              "admin_configured": health.get("admin_configured"),
              "providers": health.get("providers", {}),
              "warnings": warnings}
    if health.get("api_version") not in (None, 1):
        warnings.append(f"分享服务 api_version={health.get('api_version')}，"
                        "适配器按 v1 编写，可能不兼容")
    if pub and os.environ.get("XCORE_SHARE_PUBLIC_CHECK") == "1":
        try:
            req = urllib.request.Request(pub + "/api/v1/health",
                                         headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                result["public_status"] = {"ok": resp.status == 200,
                                           "http_status": resp.status}
        except Exception as e:  # noqa: BLE001
            result["public_status"] = {"ok": False, "error": str(e)}
            warnings.append(f"公开面 health 探活失败: {e}")
    return result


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

def _public(rec, pub=None):
    meta = rec.get("meta") or {}
    if pub is None:
        try:
            pub = public_base()
        except ValidationError:
            pub = ""
    url_path = rec.get("url_path") or (
        f"/share/{rec['token']}" if rec.get("token") else None)
    if pub and url_path:
        url = pub + url_path
    elif rec.get("url"):
        url = rec["url"]
    elif url_path:
        url = admin_base() + url_path
    else:
        url = None
    max_uses = rec.get("max_uses") or None
    uses = rec.get("used_count", 0) or 0
    remaining = rec.get("remaining_uses")
    if remaining is None and max_uses:
        remaining = max(0, max_uses - uses)
    state = rec.get("state") or rec.get("status") or (
        "active" if rec.get("enabled", True) else "disabled")
    return {
        "id": rec.get("token"),
        "token": rec.get("token"),
        "provider": rec.get("provider"),
        "type": rec.get("type"),
        "name": meta.get("name"),
        "node_ids": meta.get("node_ids"),
        "format": meta.get("format"),
        "meta": meta,
        "created_at": rec.get("created_at"),
        "expires_at": rec.get("expires_at") or None,
        "max_uses": max_uses,
        "uses": uses,
        "used_count": uses,
        "remaining_uses": remaining,
        "enabled": rec.get("enabled", True),
        "state": state,
        "status": state,
        "content_type": rec.get("content_type"),
        "content_bytes": rec.get("content_bytes"),
        "content_sha256": rec.get("content_sha256"),
        "url_path": url_path,
        "url": url,
        "url_is_loopback": bool(url) and _is_loopback_host(
            urllib.parse.urlsplit(url).hostname),
        "admin_base": admin_base(),
        "public_base": pub or None,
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
    ttl_seconds = 0
    if ttl_hours:
        if ttl_hours * 3600 < 1:
            raise ValidationError(
                f"ttl_hours 太小（{ttl_hours!r} 小时 < 1 秒），拒绝截断成永久分享",
                code="BAD_TTL")
        ttl_seconds = max(1, round(ttl_hours * 3600))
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
        "ttl": ttl_seconds,
        "max_uses": max_uses or 0,
        "meta": {"name": name, "node_ids": [i for i, _ in pairs],
                 "format": fmt, "source": "xcore"},
    }
    if ensure_share_service():
        warnings.append("公共分享服务此前不在，已自动安装")
    # 幂等键 + 有限重试：超时/5xx 重试不会造重复链接（服务端重放原记录）
    idem = uuid.uuid4().hex
    try:
        _, rec = _request("POST", "/api/v1/shares", body=body,
                          headers_extra={"Idempotency-Key": idem})
    except (RuntimeFailure,) as e:
        if not (e.detail or {}).get("retryable"):
            raise
        time.sleep(0.3)
        _, rec = _request("POST", "/api/v1/shares", body=body,
                          headers_extra={"Idempotency-Key": idem})
    result = _public(rec)
    result["idempotent_replay"] = bool(rec.get("idempotent_replay"))
    if result.get("url_is_loopback"):
        warnings.append("分享 url 为回环地址：未配置公开 base"
                        "（SHARE_PUBLIC_BASE），公网不可达")
    result.update({
        "resolved_node_ids": [i for i, _ in pairs],
        "warnings": warnings,
        "service_base": admin_base(),
        "admin_base": admin_base(),
        "subscription_path": rec.get("url_path"),
        "note": "内容为创建时快照，存于公共 Share-Service；"
                "节点变更后需重新创建或更新分享" + (
                    "；当前 url 为回环地址，公网访问需为公共 Share-Service "
                    "配置 https 反代并设置 SHARE_PUBLIC_BASE"
                    "（或 XCORE_SHARE_PUBLIC_BASE）"
                    if result.get("url_is_loopback") else ""),
    })
    return result


def list_shares():
    q = urllib.parse.urlencode({"provider": provider()})
    _, payload = _request("GET", f"/api/v1/shares?{q}")
    try:
        pub = public_base()
    except ValidationError:
        pub = ""
    return [_public(r, pub) for r in payload.get("shares", [])]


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
    pruned, revoked, errors = {}, [], []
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
        try:
            if not remaining:
                revoke_share(rec["id"])
                revoked.append(rec["id"])
                pruned[rec["id"]] = removed
            else:
                pairs, _ = _read_links(remaining)
                if not pairs:
                    errors.append(
                        f"分享 {rec['id']} 剩余节点链接产物缺失，未更新")
                    continue
                fmt = rec.get("format") or "base64"
                q = urllib.parse.urlencode({"provider": provider()})
                token = urllib.parse.quote(str(rec["id"]), safe="")
                meta = dict(rec.get("meta") or {})
                meta.update({"name": rec.get("name"),
                             "node_ids": remaining, "format": fmt,
                             "source": "xcore"})
                _request("PUT", f"/api/v1/shares/{token}?{q}", body={
                    "provider": provider(),
                    "content": _format_links(pairs, fmt),
                    "meta": meta})
                pruned[rec["id"]] = removed
        except Exception as e:  # noqa: BLE001
            errors.append(str(e))
    result = {"pruned": pruned, "revoked": revoked,
              "changed": bool(pruned)}
    if errors:
        result["warnings"] = errors
        result["pruned"] = dict(pruned)
        result["pruned"]["_errors"] = errors
    return result
