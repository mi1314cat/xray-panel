"""批量/一键全协议创建节点。

选择方式（可并集去重）：
- --presets a,b,c          显式档位清单
- --all-public             公网推荐集（默认勾选集，见 presets）
- --tier core,cdn          按推荐等级
- --exposure public,cdn    按暴露面标签
语义：先对全部档位预校验（resolve_params + validate_combo，不落盘）；
任一失败整批不创建。--dry-run 只预览将建清单与预测端口，不落盘。
预校验全过后逐个 add_node（各自管线事务）；中途失败保留成功并继续，
返回 (data, 5)；全部成功 (data, 0)。回落两档同选互斥（固定 8443）。
默认监听只是默认值：--listen 可全批覆盖（无认证公网须 --yes）。
"""
from .. import presets as presets_mod
from .. import state, validate
from ..errors import UsageError, XCoreError
from . import nodes

# 公共参数：只给一次、全批共用。path/service_name/port 不共用
# （每节点自动分配）；listen 共用时覆盖各档默认监听（显式选择）。
COMMON_KEYS = ("domain", "cert_file", "key_file", "reality_target",
               "server_names", "public_host", "sni", "host", "cdn",
               "entry", "external_port", "listen", "yes",
               "vless_encryption") \
    + nodes.ADVANCED_KEYS


def _split(raw):
    if isinstance(raw, str):
        return [s.strip() for s in raw.split(",") if s.strip()]
    if isinstance(raw, (list, tuple)):
        return [str(s).strip() for s in raw if str(s).strip()]
    return []


def select(args):
    """按选择参数返回 (selected preset dicts, warnings)。"""
    names = _split(args.get("presets"))
    tiers = _split(args.get("tier"))
    exposures = _split(args.get("exposure"))
    all_public = bool(args.get("all_public"))
    if not (names or tiers or exposures or all_public):
        raise UsageError(
            "缺少选择参数：--all-public（公网推荐集）/ --presets a,b / "
            "--tier core,cdn / --exposure public,cdn 至少给一个"
            "（见 preset list）", code="MISSING_PARAM")
    try:
        return presets_mod.select_presets(
            names=names or None, all_public=all_public,
            tiers=tiers or None, exposures=exposures or None)
    except ValueError as e:
        raise UsageError(str(e), code="BAD_SELECTION")


def _node_args(args, preset_name, index, seen_names):
    out = {k: args[k] for k in COMMON_KEYS if args.get(k) is not None}
    # ENC 开关只对 VLESS 档生效，混批时不传给其他协议（校验会硬报错）
    preset = presets_mod.get_preset(preset_name)
    if preset and preset["protocol"] != "vless":
        out.pop("vless_encryption", None)
    out["preset"] = preset_name
    prefix = (args.get("name_prefix") or "").strip()
    name = f"{prefix}-{preset_name}" if prefix else preset_name
    if name in seen_names:
        name = f"{name}-{index + 1}"
    seen_names.add(name)
    out["name"] = name
    return out


def validate_batch(args):
    """预校验全部档位，返回 (batch_args, selected, warnings)。"""
    selected, warnings = select(args)
    seen_names = set()
    batch_args, failures = [], []
    for i, preset in enumerate(selected):
        node_args = _node_args(args, preset["name"], i, seen_names)
        try:
            params = nodes.resolve_params(dict(node_args))
            validate.validate_combo(params)
            # 证书/SNI 匹配预校验：整批先拦下不可用 TLS 档，不半批落地
            validate.validate_tls_cert(params)
        except XCoreError as e:
            failures.append({"preset": preset["name"], "code": e.code,
                             "message": e.message,
                             "exit_code": e.exit_code})
        batch_args.append(node_args)
    if failures:
        first = failures[0]
        err_cls = UsageError if first["exit_code"] == 2 else XCoreError
        err = err_cls(
            f"批量预校验失败（{len(failures)}/{len(selected)} 档），"
            f"整批未创建。首个失败: {first['preset']}: {first['message']}",
            code=first["code"], detail={"failures": failures,
                                        "warnings": warnings})
        err.exit_code = first["exit_code"]
        raise err
    return batch_args, selected, warnings


def _preview(batch_args, selected, warnings):
    """dry-run 预览：预测端口（避开已用+已计划），不落盘。"""
    used = set(state.used_ports())
    planned = []
    for node_args, preset in zip(batch_args, selected):
        if preset.get("port"):
            port = preset["port"]
        else:
            port = next((p for p in range(*_range(node_args))
                         if p not in used), None)
        if port:
            used.add(port)
        planned.append({
            "preset": preset["name"], "title": preset["title"],
            "tier": preset["tier"], "exposure": preset["exposure"],
            "recommended": preset["recommended"],
            "name": node_args["name"],
            "listen": node_args.get("listen")
            or preset["default_listen"],
            "port": port, "risk": preset["risk"],
            # ENC 生效值：显式关优先，否则预置默认（VLESS 开/回落关）
            "vless_encryption": bool(
                node_args["vless_encryption"]
                if node_args.get("vless_encryption") is not None
                else preset.get("vless_encryption"))})
    return {"dry_run": True, "total": len(planned), "planned": planned,
            "warnings": warnings}


def _range(node_args):
    lo, hi = state.DIRECT_PORT_RANGE
    if node_args.get("entry") == "nginx":
        lo, hi = 19000, 19999
    return lo, hi + 1


def batch_add(args):
    """批量创建。返回 (data, exit_code)：0 全成/dry-run，5 部分成功。"""
    batch_args, selected, warnings = validate_batch(args)
    if args.get("dry_run"):
        return _preview(batch_args, selected, warnings), 0
    created, failed = [], []
    for node_args in batch_args:
        try:
            result = nodes.add_node(dict(node_args))
        except XCoreError as e:
            failed.append({"preset": node_args["preset"],
                           "name": node_args["name"], "code": e.code,
                           "message": e.message})
            continue
        node = result["node"]
        created.append({"preset": node_args["preset"],
                        "name": node["name"], "node_id": node["id"],
                        "port": node["port"], "listen": node["listen"],
                        "backup_id": result["backup_id"]})
    data = {"total": len(batch_args), "succeeded": len(created),
            "created": created, "failed": failed, "warnings": warnings}
    return data, (5 if failed else 0)
