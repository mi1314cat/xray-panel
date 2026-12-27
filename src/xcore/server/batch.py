"""批量创建节点（设计 §2.2 server batch add）。

语义：先对全部档位做预校验（resolve_params + validate_combo，不落盘、
不生成密钥、不分配端口）；任一预校验失败 -> 整批不创建，抛第一个错误
（detail.failures 列全部失败项，退出码随错误类型 2/3）。预校验全过后
逐个复用 nodes.add_node（各自走管线事务、端口自动分配不冲突）；中途
失败保留已成功节点并继续其余档位，最终返回 (data, 5) 部分成功。
全部成功返回 (data, 0)。CLI 接线由协调者完成：data, code =
batch_add(args) 后 return data, code。
"""
from .. import validate
from ..errors import UsageError, XCoreError
from . import nodes

# 公共参数白名单：只给一次、全批共用。path/service_name/port 不在此列
# （每节点自动分配，避免 location/端口冲突）；listen 也不共用
# （socks/http/nginx 与直连档默认值不同）。
COMMON_KEYS = ("domain", "cert_file", "key_file", "reality_target",
               "server_names", "public_host", "sni", "host", "cdn",
               "entry", "external_port")


def _preset_names(args):
    raw = args.get("presets")
    if isinstance(raw, str):
        names = [s.strip() for s in raw.split(",") if s.strip()]
    elif isinstance(raw, (list, tuple)):
        names = [str(s).strip() for s in raw if str(s).strip()]
    else:
        names = []
    if not names:
        raise UsageError(
            "缺少必填参数 --presets <档位1,档位2,...>（见 preset list）",
            code="MISSING_PARAM")
    return names


def _node_args(args, preset_name, index, seen_names):
    """单档 add 参数：公共参数 + 自动生成的 name（重名加序号后缀）。"""
    out = {k: args[k] for k in COMMON_KEYS if args.get(k) is not None}
    out["preset"] = preset_name
    prefix = (args.get("name_prefix") or "").strip()
    name = f"{prefix}-{preset_name}" if prefix else preset_name
    if name in seen_names:
        name = f"{name}-{index + 1}"
    seen_names.add(name)
    out["name"] = name
    return out


def validate_batch(args):
    """预校验全部档位，返回每档的 add 参数列表；失败抛错且不落盘。"""
    names = _preset_names(args)
    seen_names = set()
    batch_args, failures = [], []
    for i, preset_name in enumerate(names):
        node_args = _node_args(args, preset_name, i, seen_names)
        try:
            params = nodes.resolve_params(dict(node_args))
            validate.validate_combo(params)
        except XCoreError as e:
            failures.append({"preset": preset_name, "code": e.code,
                             "message": e.message,
                             "exit_code": e.exit_code})
        batch_args.append(node_args)
    if failures:
        first = failures[0]
        err_cls = UsageError if first["exit_code"] == 2 else XCoreError
        err = err_cls(
            f"批量预校验失败（{len(failures)}/{len(names)} 档），"
            f"整批未创建。首个失败: {first['preset']}: {first['message']}",
            code=first["code"], detail={"failures": failures})
        err.exit_code = first["exit_code"]
        raise err
    return batch_args


def batch_add(args):
    """批量创建。返回 (data, exit_code)：0 全成，5 部分成功/部分失败。"""
    batch_args = validate_batch(args)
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
                        "port": node["port"],
                        "backup_id": result["backup_id"]})
    data = {"total": len(batch_args), "succeeded": len(created),
            "created": created, "failed": failed}
    return data, (5 if failed else 0)
