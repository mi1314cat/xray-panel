"""Nginx 目标解析：宿主机/ Docker 容器探测、站点文件清单、挂载映射。

自原单文件 nginx_insert.py 按原有分节逐字拆出，语义不变：
nginx -T 清单为准、多容器监听校验不猜、bind mount 持久性报告。
"""
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import NotFoundError, RuntimeFailure, ValidationError
from .parse import BAK_SUFFIX, _CONTAINER_CONF_DIRS, _HOST_CONF_ROOTS

# ------------------------------------------------------------------ 目标解析
@dataclass
class SiteFile:
    logical_path: str            # nginx 视角路径（容器内路径或宿主机路径）
    write_path: str = None       # 宿主机实际写入路径；None=只能写容器内
    persistence: str = "host"    # host | bind-mount | container-only
    mount_type: str = None

    @property
    def display_path(self):
        return self.write_path or self.logical_path


@dataclass
class Target:
    mode: str                    # host | container
    container: str = None
    files: list = field(default_factory=list)
    discovery: str = ""          # nginx -T | conf-roots-scan | explicit-file ...
    warnings: list = field(default_factory=list)


def _run(argv, timeout=30, stdin=None):
    return subprocess.run(argv, capture_output=True, timeout=timeout, input=stdin)


def _dexec(container, argv, stdin=None, timeout=30):
    cmd = ["docker", "exec"] + (["-i"] if stdin is not None else []) \
        + [container] + argv
    return _run(cmd, timeout=timeout, stdin=stdin)


def parse_nginx_T(text):
    """解析 nginx -T 输出的实际加载文件清单（修弱点②）。"""
    files = []
    for m in re.finditer(r"^# configuration file (.+?):\s*$", text, re.M):
        p = m.group(1).strip()
        if p not in files:
            files.append(p)
    return files


def _is_backup_name(name):
    return (BAK_SUFFIX in name or name.endswith((".bak", ".tmp", "~", ".swp"))
            or ".xray-core-bak" in name)


def _scan_host_roots(roots):
    seen, out = {}, []
    for root in roots:
        if os.path.isfile(root):
            cands = [root]
        elif os.path.isdir(root):
            cands = []
            for dirpath, _dirs, filenames in os.walk(root):
                for fn in filenames:
                    if not _is_backup_name(fn):
                        cands.append(os.path.join(dirpath, fn))
        else:
            continue
        for p in sorted(cands):
            real = os.path.realpath(p)
            if real not in seen:
                seen[real] = p
                out.append(p)
    return out


def _docker_candidates():
    """名或镜像含 nginx 的运行中容器 [{name,image}]；无 docker 返回 None。"""
    if not shutil.which("docker"):
        return None
    try:
        r = _run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"], timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    out = []
    for line in r.stdout.decode(errors="replace").splitlines():
        parts = line.split("\t")
        name = parts[0].strip() if parts else ""
        image = parts[1].strip() if len(parts) > 1 else ""
        if name and "nginx" in f"{name} {image}".lower():
            out.append({"name": name, "image": image})
    return out


def _host_listening_ports():
    ports = set()
    for proc in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            for line in Path(proc).read_text().splitlines()[1:]:
                f = line.split()
                if len(f) > 3 and f[3] == "0A":  # LISTEN
                    ports.add(int(f[1].rpartition(":")[2], 16))
        except OSError:
            pass
    return ports


def _container_listening(container):
    """容器是否监听 80/443：返回 (ports_set_or_None, 说明)。

    依次查 docker port 发布映射、host 网络下宿主机监听表、容器内 ss。
    全部查不到返回 (None, ...) 表示无法确认（不猜）。
    """
    ports = set()
    evidence = []
    try:
        r = _run(["docker", "port", container], timeout=10)
        if r.returncode == 0:
            for m in re.finditer(r"^(\d+)/tcp\s*->", r.stdout.decode(errors="replace"), re.M):
                ports.add(int(m.group(1)))
            if ports:
                evidence.append("docker port")
        r = _run(["docker", "inspect", "-f", "{{.HostConfig.NetworkMode}}",
                  container], timeout=10)
        network = r.stdout.decode(errors="replace").strip() if r.returncode == 0 else ""
        if network == "host":
            host_ports = _host_listening_ports()
            ports |= host_ports & {80, 443}
            evidence.append("host 网络 + 宿主机监听表")
            return ports, "; ".join(evidence)
        r = _dexec(container, ["sh", "-c",
                               "ss -tln 2>/dev/null || netstat -tln 2>/dev/null"],
                   timeout=10)
        if r.returncode == 0 and r.stdout.strip():
            for m in re.finditer(r"[:.](\d+)\s", r.stdout.decode(errors="replace")):
                p = int(m.group(1))
                if p in (80, 443):
                    ports.add(p)
            evidence.append("容器内 ss/netstat")
            return ports, "; ".join(evidence)
    except (OSError, subprocess.TimeoutExpired):
        pass
    if ports:
        return ports, "; ".join(evidence)
    return None, "docker port/inspect/容器内 ss 均无法确认监听端口"


def select_container(candidates, listening_fn=_container_listening):
    """从候选容器选唯一 nginx（修弱点③）。返回 (name, warnings)。

    单候选直接用（监听不可确认时告警）；多候选必须恰好一个监听
    80/443，否则报错列清单，绝不按排序猜。
    """
    if not candidates:
        return None, []
    if len(candidates) == 1:
        name = candidates[0]["name"]
        ports, why = listening_fn(name)
        warnings = []
        if ports is None:
            warnings.append(f"容器 {name} 的 80/443 监听无法确认（{why}）；"
                            "它是唯一 nginx 候选，按此继续，请核对")
        elif not (ports & {80, 443}):
            warnings.append(f"容器 {name} 未见监听 80/443（{why}）；"
                            "它是唯一 nginx 候选，按此继续，请核对")
        return name, warnings
    scored = []
    for c in candidates:
        ports, why = listening_fn(c["name"])
        scored.append((c["name"], ports, why))
    listening = [(n, p) for n, p, _ in scored if p and (p & {80, 443})]
    both = [(n, p) for n, p in listening if {80, 443} <= p]
    chosen_pool = both or listening
    if len(chosen_pool) == 1:
        return chosen_pool[0][0], []
    detail = [{"container": n, "listening": sorted(p) if p else None,
               "evidence": w} for n, p, w in scored]
    raise ValidationError(
        "发现多个 nginx 容器且无法唯一确认哪个在监听 80/443，拒绝猜测；"
        f"候选: {detail}。请用 container= 参数显式指定",
        code="NGINX_CONTAINER_AMBIGUOUS", detail={"candidates": detail})


def _container_mounts(container):
    try:
        r = _run(["docker", "inspect", "-f", "{{json .Mounts}}", container],
                 timeout=10)
        if r.returncode == 0:
            return json.loads(r.stdout.decode(errors="replace") or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return []


def map_container_path(container_path, mounts):
    """容器内路径 -> (宿主机写路径或 None, persistence, mount_type)。

    最长 Destination 前缀匹配；bind/volume 且可写时写宿主机源路径
    （persistence=bind-mount），否则 container-only。
    """
    best = None
    for m in mounts or []:
        dest = (m.get("Destination") or "").rstrip("/") or "/"
        if container_path == dest or container_path.startswith(dest + "/"):
            if best is None or len(dest) > len(best[0]):
                best = (dest, m)
    if best:
        dest, m = best
        source = (m.get("Source") or "").rstrip("/")
        if source and m.get("RW", True):
            rel = container_path[len(dest):]
            return source + rel, "bind-mount", m.get("Type")
    return None, "container-only", None


def _container_site_files(container):
    """容器内站点文件：nginx -T 实际加载清单优先，回退目录全文件扫描。"""
    warnings = []
    try:
        r = _dexec(container, ["nginx", "-T"], timeout=20)
        text = (r.stdout + r.stderr).decode(errors="replace")
        files = parse_nginx_T(text)
        if files:
            return files, "nginx -T (container)", warnings
        warnings.append("容器内 nginx -T 未给出配置文件清单，回退目录扫描"
                        f"（rc={r.returncode}）")
    except (OSError, subprocess.TimeoutExpired) as e:
        warnings.append(f"容器内 nginx -T 执行失败（{e}），回退目录扫描")
    dirs = " ".join(_CONTAINER_CONF_DIRS)
    r = _dexec(container, ["sh", "-c",
                           f"for d in {dirs}; do [ -d \"$d\" ] && "
                           "find \"$d\" -type f 2>/dev/null; done; exit 0"],
               timeout=20)
    files = [ln.strip() for ln in r.stdout.decode(errors="replace").splitlines()
             if ln.strip() and not _is_backup_name(os.path.basename(ln.strip()))]
    return sorted(set(files)), "container-dir-scan", warnings


def _host_site_files(conf_roots):
    if conf_roots:
        return _scan_host_roots(conf_roots), "conf-roots-scan", []
    nginx_bin = os.environ.get("XCORE_NGINX_BIN") or shutil.which("nginx")
    if nginx_bin:
        try:
            r = _run([nginx_bin, "-T"], timeout=20)
            text = (r.stdout + r.stderr).decode(errors="replace")
            files = parse_nginx_T(text)
            if files:
                return files, "nginx -T (host)", []
            warn = f"nginx -T 未给出配置文件清单（rc={r.returncode}），回退目录扫描"
        except (OSError, subprocess.TimeoutExpired) as e:
            warn = f"nginx -T 执行失败（{e}），回退目录扫描"
    else:
        warn = "宿主机未找到 nginx 二进制，无法用 nginx -T 确认加载清单，回退目录扫描"
    roots = [d for d in _HOST_CONF_ROOTS if os.path.isdir(d)]
    return _scan_host_roots(roots), "host-dir-scan", [warn]


def resolve_target(container=None, file=None, conf_roots=None):
    """解析操作目标（宿主机/容器模式、站点文件清单、持久化映射）。"""
    env_roots = os.environ.get("XCORE_NGINX_CONF_ROOTS")
    if conf_roots is None and env_roots and not file and not container:
        conf_roots = [d for d in env_roots.split(":") if d]
    if isinstance(conf_roots, str):
        conf_roots = [d for d in conf_roots.split(":") if d]

    if file and not container:
        if not os.path.isfile(file):
            raise NotFoundError(f"站点文件不存在: {file}",
                                code="NGINX_FILE_NOT_FOUND",
                                detail={"file": file})
        return Target(mode="host", files=[SiteFile(file, file, "host")],
                      discovery="explicit-file")
    if conf_roots and not container:
        files = _scan_host_roots(conf_roots)
        return Target(mode="host",
                      files=[SiteFile(f, f, "host") for f in files],
                      discovery="conf-roots-scan")

    warnings = []
    if not container:
        candidates = _docker_candidates()
        if candidates:
            container, warnings = select_container(candidates)
    if container:
        if not shutil.which("docker"):
            raise RuntimeFailure(
                f"指定了容器 {container} 但宿主机无 docker 命令，无法操作容器内 nginx",
                code="DOCKER_MISSING", detail={"container": container})
        r = _run(["docker", "inspect", "-f", "{{.State.Running}}", container],
                 timeout=10)
        if r.returncode != 0:
            raise NotFoundError(f"容器不存在或无法 inspect: {container}",
                                code="NGINX_CONTAINER_NOT_FOUND",
                                detail={"container": container})
        if r.stdout.decode(errors="replace").strip() != "true":
            raise RuntimeFailure(f"容器 {container} 未在运行，拒绝写入其配置",
                                 code="NGINX_CONTAINER_NOT_RUNNING",
                                 detail={"container": container})
        if file:
            logical_files, discovery = [file], "explicit-file (container)"
        else:
            logical_files, discovery, w = _container_site_files(container)
            warnings += w
        mounts = _container_mounts(container)
        site_files = []
        for lf in logical_files:
            write_path, persistence, mount_type = map_container_path(lf, mounts)
            site_files.append(SiteFile(lf, write_path, persistence, mount_type))
            if persistence == "container-only" and \
                    Path(lf).name not in ("mime.types", "nginx.conf"):
                warnings.append(
                    f"站点文件 {lf} 不在 bind mount 内（persistence=container-only）："
                    "写入只存在于容器文件系统，容器重建/面板重装后插入段会丢失，"
                    "需靠 list/check 巡检后重插")
        return Target(mode="container", container=container, files=site_files,
                      discovery=discovery, warnings=warnings)

    files, discovery, w = _host_site_files(conf_roots)
    return Target(mode="host",
                  files=[SiteFile(f, f, "host") for f in files],
                  discovery=discovery, warnings=w)
