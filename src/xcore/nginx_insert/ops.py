"""Nginx 标记段操作：insert / remove / list_inserts / check（孤儿巡检）。

自原单文件 nginx_insert.py 按原有分节逐字拆出，语义不变：
标记幂等、内容相同零写入、孤儿只认标记段、prune 显式才删。
"""
import difflib
import socket

from ..errors import NotFoundError, UsageError, ValidationError
from .parse import (TRANSPORTS, _span_location_path, _span_upstream,
                    _tag_equivalent, _validate_domain, _validate_path,
                    _validate_port, detect_indent, iter_server_blocks,
                    location_paths, norm_path, render_block, tag_for)
from .store import (_Runner, _commit, _encode, _load_sites, _precheck,
                    _result_base, _select_block)
from .target import resolve_target

# ------------------------------------------------------------------ insert
def insert(domain, path, upstream_port, transport="xhttp", *,
           container=None, file=None, conf_roots=None,
           upstream_host="127.0.0.1", origin_tls=False, origin_sni=None,
           cors=False, require_check=True, dry_run=False,
           test_cmd=None, reload_cmd=None):
    """幂等插入/更新一条 location 标记段。返回 dict。

    顺序：选块 → 摘同 tag 旧段 → 同名 location 冲突预检 → 内容相同
    零写入 unchanged → 前置 nginx -t（默认 require）→ 备份 → 原子
    替换 → 后置 nginx -t + reload → 失败回滚并再校验。
    """
    domain = _validate_domain(domain)
    path = _validate_path(path)
    upstream_port = _validate_port(upstream_port)
    transport = (transport or "").lower()
    if transport not in TRANSPORTS:
        raise UsageError(f"未知 transport={transport!r}（可选 {'/'.join(TRANSPORTS)}）",
                         code="BAD_TRANSPORT")
    tag = tag_for(domain, path)
    target = resolve_target(container=container, file=file, conf_roots=conf_roots)
    loaded, load_warnings = _load_sites(target)
    warnings = list(target.warnings) + load_warnings
    if not loaded:
        raise NotFoundError(
            "未发现任何可读的 nginx 站点文件（discovery="
            f"{target.discovery}），无法插入",
            code="NGINX_SITE_NOT_FOUND",
            detail={"discovery": target.discovery, "warnings": warnings})

    item, block, sel_warnings = _select_block(loaded, domain, bool(file))
    warnings += sel_warnings
    site = item["site"]

    # 同 tag 段出现在别的文件：歧义，拒绝（先 remove 再 insert）
    for other in loaded:
        if other is item:
            continue
        for span in other["spans"]:
            if _tag_equivalent(span["tag"], domain, path):
                raise ValidationError(
                    f"标记段 {tag} 已存在于另一个站点文件 "
                    f"{other['site'].logical_path}，拒绝在 {site.logical_path} "
                    "再插一份；请先 remove 旧段",
                    code="NGINX_TAG_ELSEWHERE",
                    detail={"tag": tag, "existing_file": other["site"].logical_path,
                            "target_file": site.logical_path})
    for inc in item["incomplete"]:
        if _tag_equivalent(inc["tag"], domain, path):
            raise ValidationError(
                f"站点文件 {site.logical_path} 第 {inc['start'] + 1} 行有残缺标记段 "
                f"{inc['tag']}（BEGIN 无 END），拒绝触碰，请手工修复后重试",
                code="NGINX_MARKER_INCOMPLETE",
                detail={"tag": tag, "file": site.logical_path,
                        "line": inc["start"] + 1})

    lines = list(item["lines"])
    # 摘同 tag 旧段（含旧 xray-core 标记迁移），从后往前
    own_spans = [s for s in item["spans"]
                 if _tag_equivalent(s["tag"], domain, path)]
    # 幂等短路：已有段内容与将插入段完全一致时零写入。不能靠摘段后
    # 重插位置比较——多段时重插到块尾会改变段顺序，内容等价却判 changed
    # （实测）。
    if len(own_spans) == 1:
        span = own_spans[0]
        indent0 = detect_indent(lines, block["end"])
        segment0 = render_block(domain, path, upstream_port, transport,
                                indent=indent0, upstream_host=upstream_host,
                                origin_tls=origin_tls, origin_sni=origin_sni,
                                cors=cors)
        if lines[span["start"]:span["end"] + 1] == segment0:
            base = {**_result_base(target, warnings), "ok": True,
                    "action": "insert", "domain": domain, "path": path,
                    "tag": tag, "transport": transport,
                    "upstream_port": upstream_port,
                    "upstream_host": upstream_host,
                    "file": site.logical_path, "write_path": site.write_path,
                    "persistence": site.persistence,
                    "mount_type": site.mount_type,
                    "block": {"line": block["start"] + 1,
                              "server_names": block["names"],
                              "tls": block["tls"]}}
            return {**base, "changed": False, "unchanged": True,
                    "reloaded": False, "backup": None,
                    "note": "内容相同，零写入（未动备份、未 reload）"}
    removed_from_block = None
    for span in sorted(own_spans, key=lambda s: s["start"], reverse=True):
        if block["start"] <= span["start"] <= block["end"]:
            removed_from_block = (block["start"], block["end"])
        del lines[span["start"]:span["end"] + 1]
        while span["start"] < len(lines) and not lines[span["start"]].strip():
            del lines[span["start"]]
    # 摘段后重新选块（行号已变）
    item2 = dict(item, lines=lines, blocks=iter_server_blocks(lines))
    _, block, _ = _select_block([item2], domain, bool(file))

    # 同名 location 冲突预检（用户自写；我们自己的段已摘掉）
    block_lines = lines[block["start"]:block["end"] + 1]
    if path in location_paths(block_lines):
        raise ValidationError(
            f"目标 server 块（{site.logical_path} 第 {block['start'] + 1} 行）"
            f"里已有用户自写的 location {path}，再插会 duplicate location，"
            "已拒绝且未做任何改动；请换一个唯一前缀路径",
            code="NGINX_LOCATION_CONFLICT",
            detail={"domain": domain, "path": path, "file": site.logical_path})

    indent = detect_indent(lines, block["end"])
    segment = render_block(domain, path, upstream_port, transport,
                           indent=indent, upstream_host=upstream_host,
                           origin_tls=origin_tls, origin_sni=origin_sni,
                           cors=cors)
    new_lines = lines[:block["end"]] + segment + lines[block["end"]:]
    new_data = _encode(new_lines, item["newline"], item["bom"])
    base = {**_result_base(target, warnings), "ok": True, "action": "insert",
            "domain": domain, "path": path, "tag": tag,
            "transport": transport, "upstream_port": upstream_port,
            "upstream_host": upstream_host, "file": site.logical_path,
            "write_path": site.write_path, "persistence": site.persistence,
            "mount_type": site.mount_type,
            "block": {"line": block["start"] + 1,
                      "server_names": block["names"], "tls": block["tls"]}}
    if new_data == item["raw"]:
        return {**base, "changed": False, "unchanged": True, "reloaded": False,
                "backup": None,
                "note": "内容相同，零写入（未动备份、未 reload）"}
    if dry_run:
        diff = "\n".join(difflib.unified_diff(
            item["raw"].decode("utf-8", errors="replace").splitlines(),
            new_data.decode("utf-8", errors="replace").splitlines(),
            fromfile=site.logical_path, tofile=site.logical_path + " (dry-run)",
            lineterm=""))
        return {**base, "changed": False, "unchanged": False, "dry_run": True,
                "would_change": True, "diff": diff[:8000], "reloaded": False,
                "backup": None}

    runner = _Runner(target, test_cmd, reload_cmd)
    pre = _precheck(runner, require_check, warnings)
    commit = _commit(target, site, item["raw"], new_data, runner,
                     require_check, warnings)
    return {**base, "changed": True, "unchanged": False,
            "backup": commit["backup"], "reloaded": commit["reloaded"],
            "validation": {"pre": pre, "post": commit["post_validation"]},
            "reload": commit["reload"]}


# ------------------------------------------------------------------ remove
def remove(domain, path=None, *, container=None, file=None, conf_roots=None,
           require_check=True, dry_run=False, test_cmd=None, reload_cmd=None):
    """按 tag 摘除标记段。path=None 摘该域名全部段；无内容零写入。

    返回 dict（found=False 表示本就没有，不抛错 —— 删节点联动可幂等调用）。
    """
    domain = _validate_domain(domain)
    path = _validate_path(path) if path is not None else None
    target = resolve_target(container=container, file=file, conf_roots=conf_roots)
    loaded, load_warnings = _load_sites(target)
    warnings = list(target.warnings) + load_warnings
    runner = _Runner(target, test_cmd, reload_cmd)

    def _wanted(tag):
        if path is not None:
            return _tag_equivalent(tag, domain, path)
        return tag == domain or tag.startswith(domain + "|")

    removed, changed_files = [], []
    pre_done = False
    for item in loaded:
        site = item["site"]
        for inc in item["incomplete"]:
            if _wanted(inc["tag"]):
                raise ValidationError(
                    f"站点文件 {site.logical_path} 第 {inc['start'] + 1} 行有残缺"
                    f"标记段 {inc['tag']}（BEGIN 无 END），拒绝触碰，请手工修复",
                    code="NGINX_MARKER_INCOMPLETE",
                    detail={"file": site.logical_path, "tag": inc["tag"]})
        spans = [s for s in item["spans"] if _wanted(s["tag"])]
        if not spans:
            continue
        lines = list(item["lines"])
        for span in sorted(spans, key=lambda s: s["start"], reverse=True):
            del lines[span["start"]:span["end"] + 1]
            while span["start"] < len(lines) and not lines[span["start"]].strip():
                del lines[span["start"]]
            removed.append({"tag": span["tag"], "mark": span["mark"],
                            "file": site.logical_path})
        new_data = _encode(lines, item["newline"], item["bom"])
        if new_data == item["raw"]:
            continue
        if dry_run:
            changed_files.append({"file": site.logical_path, "would_change": True})
            continue
        if not pre_done:
            _precheck(runner, require_check, warnings)
            pre_done = True
        commit = _commit(target, site, item["raw"], new_data, runner,
                         require_check, warnings)
        changed_files.append({"file": site.logical_path,
                              "write_path": site.write_path,
                              "persistence": site.persistence,
                              "backup": commit["backup"],
                              "reloaded": commit["reloaded"]})
    return {**_result_base(target, warnings), "ok": True, "action": "remove",
            "domain": domain, "path": path,
            "found": bool(removed), "removed": removed,
            "changed": bool(changed_files) and not dry_run,
            "unchanged": not removed, "dry_run": dry_run,
            "files": changed_files}


# ------------------------------------------------------------------ list/check
def list_inserts(*, container=None, file=None, conf_roots=None):
    """列全部标记段（新旧标记都认）：tag/域名/路径/文件/上游端口/持久化。"""
    target = resolve_target(container=container, file=file, conf_roots=conf_roots)
    loaded, load_warnings = _load_sites(target)
    warnings = list(target.warnings) + load_warnings
    inserts, incomplete = [], []
    for item in loaded:
        site = item["site"]
        for span in item["spans"]:
            tag = span["tag"]
            if "|" in tag:
                d, p = tag.split("|", 1)
            else:
                d, p = tag, _span_location_path(item["lines"], span) or "/"
            up = _span_upstream(item["lines"], span)
            inserts.append({
                "tag": tag, "domain": d, "path": p, "mark": span["mark"],
                "file": site.logical_path, "write_path": site.write_path,
                "persistence": site.persistence, "line": span["start"] + 1,
                "location_path": _span_location_path(item["lines"], span),
                "upstream_host": up["host"], "upstream_port": up["port"],
                "upstream_scheme": up["scheme"]})
        for inc in item["incomplete"]:
            incomplete.append({"tag": inc["tag"], "mark": inc["mark"],
                               "file": site.logical_path,
                               "line": inc["start"] + 1})
    if incomplete:
        warnings.append(f"发现 {len(incomplete)} 个残缺标记段（BEGIN 无 END），"
                        "未触碰，请手工检查")
    return {**_result_base(target, warnings), "ok": True,
            "inserts": inserts, "count": len(inserts),
            "incomplete": incomplete,
            "files_scanned": [i["site"].logical_path for i in loaded]}


def _port_listening(host, port, timeout=0.5):
    if not port:
        return None
    try:
        with socket.create_connection((host or "127.0.0.1", port),
                                      timeout=timeout):
            return True
    except OSError:
        return False


def _normalize_live(live, live_tags, live_paths):
    """存活集合归一：live 可含 tag 字符串 / (domain,path) / dict。"""
    tags, paths_only = set(), set()
    for entry in (live or []):
        if isinstance(entry, str):
            tags.add(entry if "|" in entry else f"{entry}|/")
        elif isinstance(entry, (tuple, list)) and len(entry) == 2:
            tags.add(tag_for(entry[0], entry[1]))
        elif isinstance(entry, dict) and entry.get("domain"):
            tags.add(tag_for(entry["domain"], entry.get("path") or "/"))
    for t in (live_tags or []):
        tags.add(t if "|" in t else f"{t}|/")
    for p in (live_paths or []):
        paths_only.add(norm_path(p))
    return tags, paths_only


def check(live=None, live_tags=None, live_paths=None, prune=False, *,
          container=None, file=None, conf_roots=None,
          require_check=True, test_cmd=None, reload_cmd=None):
    """孤儿巡检：标记段上游端口是否在听 + 与存活节点集合比对。

    只报告；prune=True 才摘除孤儿（且必须给存活集合，否则拒绝——
    没有存活判据就删是猜）。未给存活集合时 orphan=None（未知），
    端口不在听只标 port_not_listening，不冒充孤儿结论。
    """
    tags, paths_only = _normalize_live(live, live_tags, live_paths)
    has_live = bool(tags or paths_only)
    if prune and not has_live:
        raise UsageError("prune=True 必须同时给存活集合（live/live_tags/live_paths），"
                         "无判据拒绝删除", code="PRUNE_WITHOUT_LIVE_SET")
    listing = list_inserts(container=container, file=file, conf_roots=conf_roots)
    warnings = list(listing["warnings"])
    if paths_only and not tags:
        warnings.append("只给了 live_paths（不含域名）：同路径不同域名的段会被"
                        "一并视为存活，判据较弱，建议给 live_tags")
    items, orphans = [], []
    for ins in listing["inserts"]:
        listening = _port_listening(ins["upstream_host"], ins["upstream_port"])
        if has_live:
            alive = ins["tag"] in tags or \
                (ins["path"] == "/" and ins["domain"] in
                 {t.split("|")[0] for t in tags if t.endswith("|/")}) or \
                ins["path"] in paths_only
            orphan = not alive
        else:
            orphan = None
        if orphan and listening is False:
            status = "orphan_and_port_dead"
        elif orphan:
            status = "orphan"
        elif listening is False:
            status = "port_not_listening"
        elif listening is None:
            status = "unknown_upstream"
        else:
            status = "ok"
        item = {**ins, "port_listening": listening, "orphan": orphan,
                "status": status}
        items.append(item)
        if orphan:
            orphans.append(item)
    pruned = []
    if prune and orphans:
        for orphan in orphans:
            res = remove(orphan["domain"], orphan["path"],
                         container=container, file=file, conf_roots=conf_roots,
                         require_check=require_check,
                         test_cmd=test_cmd, reload_cmd=reload_cmd)
            pruned.append({"tag": orphan["tag"], "removed": res["removed"],
                           "changed": res["changed"]})
    return {"ok": not orphans and all(i["status"] == "ok" for i in items)
            and not listing["incomplete"],
            "mode": listing["mode"], "container": listing["container"],
            "discovery": listing["discovery"], "warnings": warnings,
            "inserts": items, "orphans": orphans,
            "incomplete": listing["incomplete"], "pruned": pruned}
