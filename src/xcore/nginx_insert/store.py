"""Nginx 站点文件读写与提交：备份、原子替换、nginx -t/reload、回滚、选块。

自原单文件 nginx_insert.py 按原有分节逐字拆出，语义不变。
"""
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from ..errors import NotFoundError, RuntimeFailure, ValidationError
from .parse import (BAK_KEEP, BAK_SUFFIX, _names_match, find_marked_spans,
                    iter_server_blocks)
from .target import _dexec, _run

# ------------------------------------------------------------------ 文件读写
def _read_site(target, site):
    if site.write_path:
        return Path(site.write_path).read_bytes()
    r = _dexec(target.container, ["cat", site.logical_path])
    if r.returncode != 0:
        raise RuntimeFailure(
            f"读取容器内站点文件失败: {site.logical_path} (rc={r.returncode})",
            code="NGINX_READ_FAILED", detail={"file": site.logical_path})
    return r.stdout


def _write_site(target, site, data):
    """原子替换：宿主机临时文件+os.replace 并复制权限；容器内 tmp+mv。"""
    if site.write_path:
        path = site.write_path
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".",
                                   prefix=".x-core.")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            try:
                shutil.copymode(path, tmp)
            except OSError:
                pass
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        return
    r = _dexec(target.container,
               ["sh", "-c",
                'cat > "$1.tmp" && chmod --reference="$1" "$1.tmp" 2>/dev/null; '
                'mv "$1.tmp" "$1"', "sh", site.logical_path],
               stdin=data)
    if r.returncode != 0:
        raise RuntimeFailure(
            f"写入容器内站点文件失败: {site.logical_path} (rc={r.returncode})",
            code="NGINX_WRITE_FAILED", detail={"file": site.logical_path})


def _backup_site(target, site):
    """规范备份 <文件>.x-core-bak，上一份转历史（保留 BAK_KEEP 份）。"""
    bak_display = site.display_path + BAK_SUFFIX
    if site.write_path:
        bak = site.write_path + BAK_SUFFIX
        if os.path.exists(bak):
            ts = time.strftime("%Y%m%d-%H%M%S",
                               time.gmtime(os.path.getmtime(bak)))
            cand, n = f"{bak}.{ts}", 0
            while os.path.exists(cand) and n < 120:
                n += 1
                cand = f"{bak}.{ts}-{n}"
            shutil.copy2(bak, cand)
            hist = sorted(Path(site.write_path).parent.glob(
                Path(site.write_path).name + BAK_SUFFIX + ".*"),
                key=lambda p: p.name, reverse=True)
            for old in hist[BAK_KEEP:]:
                try:
                    old.unlink()
                except OSError:
                    pass
        shutil.copy2(site.write_path, bak)
        return bak_display
    r = _dexec(target.container,
               ["sh", "-c",
                'bak="$1' + BAK_SUFFIX + '"; '
                '[ -f "$bak" ] && cp "$bak" "$bak.$(date -u +%Y%m%d-%H%M%S)"; '
                'cp "$1" "$bak"', "sh", site.logical_path])
    if r.returncode != 0:
        raise RuntimeFailure(f"容器内备份失败: {site.logical_path}",
                             code="NGINX_BACKUP_FAILED",
                             detail={"file": site.logical_path})
    return bak_display


def cleanup_backups(target=None):
    """删除 X Core 在 Nginx 站点目录留下的 .x-core-bak* 备份（purge 用）。"""
    from .target import resolve_target
    target = target or resolve_target()
    removed = []
    for site in target.files:
        if site.write_path:
            base = Path(site.write_path)
            for cand in [Path(str(base) + BAK_SUFFIX),
                         *base.parent.glob(base.name + BAK_SUFFIX + ".*")]:
                try:
                    if cand.exists():
                        cand.unlink(); removed.append(str(cand))
                except OSError:
                    pass
        else:
            r = _dexec(target.container, ["sh", "-c",
                       'rm -f "$1' + BAK_SUFFIX + '" "$1' + BAK_SUFFIX + '".*',
                       "sh", site.logical_path])
            if r.returncode == 0:
                removed.append(site.logical_path + BAK_SUFFIX + "*")
    return {"removed_backups": removed}


# ------------------------------------------------------------------ 校验/reload
def _injected_cmd(param, env_name):
    raw = param if param is not None else os.environ.get(env_name)
    if raw is None:
        return None
    if raw is False or (isinstance(raw, str) and raw.strip().lower() in ("", "none")):
        return []  # 显式禁用
    if isinstance(raw, (list, tuple)):
        return [str(x) for x in raw]
    return shlex.split(str(raw))


class _Runner:
    """nginx -t / reload 执行器：注入命令 > 容器内 > 宿主机 nginx。"""

    def __init__(self, target, test_cmd=None, reload_cmd=None):
        self.target = target
        self.test_argv = _injected_cmd(test_cmd, "XCORE_NGINX_TEST_CMD")
        self.reload_argv = _injected_cmd(reload_cmd, "XCORE_NGINX_RELOAD_CMD")
        self.injected = self.test_argv is not None or self.reload_argv is not None

    def _argv(self, kind):
        injected = self.test_argv if kind == "test" else self.reload_argv
        if injected is not None:
            return injected or None
        if self.test_argv is not None and kind == "reload":
            # 只注入了校验命令（测试场景）：reload 无注入则跳过并如实报告
            return None
        if self.target.mode == "container":
            base = ["docker", "exec", self.target.container, "nginx"]
        else:
            nginx_bin = os.environ.get("XCORE_NGINX_BIN") or shutil.which("nginx")
            if not nginx_bin:
                return None
            base = [nginx_bin]
        return base + (["-t"] if kind == "test" else ["-s", "reload"])

    def run(self, kind):
        """返回 {status: ok|failed|unavailable|skipped, argv, output}。"""
        argv = self._argv(kind)
        if argv is None:
            status = "skipped" if self.injected else "unavailable"
            return {"status": status, "argv": None,
                    "output": "无可用校验/reload 命令" if status == "unavailable"
                    else "注入模式下未提供 reload 命令，跳过"}
        try:
            r = _run(argv, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"status": "unavailable", "argv": argv, "output": str(e)}
        output = (r.stdout + r.stderr).decode(errors="replace").strip()
        if r.returncode == 0:
            return {"status": "ok", "argv": argv, "output": output[-2000:]}
        if "executable file not found" in output or "No such file" in output \
                and "nginx" in output:
            return {"status": "unavailable", "argv": argv, "output": output[-2000:]}
        return {"status": "failed", "argv": argv, "output": output[-2000:]}


def _precheck(runner, require_check, warnings):
    res = runner.run("test")
    if res["status"] == "ok":
        return res
    if res["status"] == "failed":
        raise ValidationError(
            "前置 nginx -t 不通过：现有配置本来就是坏的，未做任何改动，"
            f"请先修好。输出: {res['output']}",
            code="NGINX_PRECHECK_FAILED", detail={"validation": res})
    # unavailable / skipped
    if require_check:
        raise RuntimeFailure(
            "nginx 校验不可用（无 nginx 二进制/容器内无 nginx/注入命令不可执行），"
            "require_check 默认开启，拒绝写入；确需强行写入请显式 require_check=False",
            code="NGINX_VALIDATION_UNAVAILABLE", detail={"validation": res})
    warnings.append("nginx 校验不可用且 require_check=False：未经校验写入，"
                    "请手工 nginx -t 确认")
    return res


def _commit(target, site, original, new_data, runner, require_check, warnings):
    """备份→原子替换→后置校验+reload；失败回滚→再校验→(尝试 reload)。"""
    backup = _backup_site(target, site)
    _write_site(target, site, new_data)
    post = runner.run("test")
    if post["status"] == "failed" or \
            (post["status"] in ("unavailable", "skipped") and require_check
             and not runner.injected):
        _write_site(target, site, original)
        recheck = runner.run("test")
        raise RuntimeFailure(
            "后置 nginx -t 不通过，已回滚到写入前文件并再校验"
            f"（再校验: {recheck['status']}）。输出: {post['output']}",
            code="NGINX_POSTCHECK_FAILED_ROLLED_BACK",
            detail={"file": site.logical_path, "backup": backup,
                    "validation": post, "rollback_recheck": recheck})
    reload_res = runner.run("reload")
    if reload_res["status"] == "failed":
        _write_site(target, site, original)
        recheck = runner.run("test")
        reload_again = runner.run("reload") if recheck["status"] == "ok" else None
        raise RuntimeFailure(
            "nginx reload 失败，已回滚到写入前文件、再校验并尝试 reload 旧配置"
            f"（再校验: {recheck['status']}，旧配置 reload: "
            f"{(reload_again or {}).get('status')}）。输出: {reload_res['output']}",
            code="NGINX_RELOAD_FAILED_ROLLED_BACK",
            detail={"file": site.logical_path, "backup": backup,
                    "reload": reload_res, "rollback_recheck": recheck,
                    "rollback_reload": reload_again})
    if reload_res["status"] in ("unavailable", "skipped"):
        warnings.append(f"已写入但未 reload（{reload_res['output']}），"
                        "配置将在下次 reload/重启后生效")
    return {"backup": backup, "post_validation": post, "reload": reload_res,
            "reloaded": reload_res["status"] == "ok"}


# ------------------------------------------------------------------ 选块
def _load_sites(target):
    """读全部站点文件内容。返回 [{site, raw, lines, blocks, spans, incomplete}]。"""
    loaded, warnings = [], []
    for site in target.files:
        try:
            raw = _read_site(target, site)
        except (OSError, RuntimeFailure) as e:
            warnings.append(f"站点文件读取失败已跳过: {site.logical_path} ({e})")
            continue
        text = raw.decode("utf-8-sig", errors="replace")
        lines = text.splitlines()
        spans, incomplete = find_marked_spans(lines)
        loaded.append({"site": site, "raw": raw, "lines": lines,
                       "blocks": iter_server_blocks(lines),
                       "spans": spans, "incomplete": incomplete,
                       "newline": "\r\n" if b"\r\n" in raw[:4000] else "\n",
                       "bom": raw.startswith(b"\xef\xbb\xbf")})
    return loaded, warnings


def _block_inventory(loaded):
    inv = []
    for item in loaded:
        for b in item["blocks"]:
            inv.append({"file": item["site"].logical_path, "line": b["start"] + 1,
                        "server_names": b["names"], "tls": b["tls"],
                        "listens": b["listens"]})
    return inv


def _select_block(loaded, domain, explicit_file):
    """选 (loaded_item, block, warnings)：精确+TLS 优先，多候选不猜。

    修弱点①：扫描全部文件全部块的全部 server_name。
    """
    exact, loose = [], []
    for item in loaded:
        for b in item["blocks"]:
            m = _names_match(b["names"], domain)
            if m == "exact":
                exact.append((item, b))
            elif m == "loose":
                loose.append((item, b))
    cands = exact or loose
    warnings = []
    if not cands:
        total_blocks = sum(len(i["blocks"]) for i in loaded)
        if explicit_file and total_blocks == 1:
            item = next(i for i in loaded if i["blocks"])
            b = item["blocks"][0]
            warnings.append(
                f"显式文件里只有一个 server 块且 server_name={b['names']} "
                f"不含 {domain}，按位置沿用，请核对")
            return item, b, warnings
        raise NotFoundError(
            f"找不到 server_name 覆盖 {domain} 的 server 块，拒绝写入"
            "（不新建 server 块、不猜）。现有块清单见 detail.blocks",
            code="NGINX_SITE_NOT_FOUND",
            detail={"domain": domain, "blocks": _block_inventory(loaded)})
    if not exact:
        warnings.append(f"无精确 server_name 匹配 {domain}，使用通配/默认块")
    tls = [(i, b) for i, b in cands if b["tls"]]
    pool = tls or cands
    if len(pool) > 1:
        # 同文件多块同名同 TLS 性也属歧义；不同文件更不能猜
        raise ValidationError(
            f"域名 {domain} 有 {len(pool)} 个候选 server 块"
            f"（{'TLS' if tls else '非 TLS'}），无法唯一选块，拒绝猜测；"
            "请用 file= 显式指定站点文件。候选见 detail.blocks",
            code="NGINX_BLOCK_AMBIGUOUS",
            detail={"domain": domain,
                    "blocks": [{"file": i["site"].logical_path,
                                "line": b["start"] + 1,
                                "server_names": b["names"], "tls": b["tls"]}
                               for i, b in pool]})
    item, block = pool[0]
    if not block["tls"]:
        warnings.append("选中的 server 块未见 listen 443/ssl（可能是 80 跳转块），"
                        "CDN/TLS 回源不会走到这段配置，请核对")
    return item, block, warnings


def _encode(lines, newline, bom):
    data = (newline.join(lines) + newline).encode("utf-8")
    return b"\xef\xbb\xbf" + data if bom else data


def _result_base(target, warnings):
    return {"mode": target.mode, "container": target.container,
            "discovery": target.discovery, "warnings": warnings}
