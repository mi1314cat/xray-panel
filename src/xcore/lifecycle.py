"""程序更新与卸载（设计 §2.2/§6.2/§6.3）。

更新：程序更新与内核更新分离（内核走 kernel.py）。
- update_check 默认查 GitHub 仓库 mi1314cat/xray-panel 的 VERSION；
  也可 --from 本地目录或 env XCORE_UPDATE_SOURCE 指定本地源。
  远程不可达明确报错，绝不假装检查过。
- update_apply：备份当前程序文件（bin/src/VERSION）到
  home()/backups/program-<ts> → staging 校验新 VERSION 与全部 Python
  语法 → 替换 → 任一步失败回滚到备份。

卸载：三档 keep-data（默认）/ purge / kernel-only，按归属登记删除。
- 只删 X Core 创建的：xcore-*.service/timer 单元、指向本 home 的
  /usr/local/bin/xcore 软链、程序文件（bin/src/landing/VERSION/
  install.sh）、kernel 目录；purge 另删角色数据根。
- 绝不触碰：SSH 配置/端口、Nginx 既有站点、面板服务、其他程序文件。
  Nginx 标记段/防火墙登记端口的摘除属 nginx/firewall 模块，
  协调者接线时在卸载前后调用，本层不碰 Nginx。
- 删除前逐路径校验必须位于 home/角色数据根之内（防误删/符号链接逃逸），
  校验不过整体中止、不删任何文件。
- 本层要求 yes=True（或 dry_run=True 只出清单）；无 --yes 且无 TTY
  的拒绝由 CLI 层负责（退出 2）。
"""
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

from . import paths
from .errors import RuntimeFailure, UsageError, ValidationError

# 归属登记：X Core 创建的全部单元（keep-data/purge 全删；
# kernel-only 只删跑内核的 server/client 单元，分享/landing/webui 保留）
ALL_UNITS = ("xcore-server.service", "xcore-client.service",
             "xcore-share.service", "xcore-landing.service",
             "xcore-webui.service", "xcore-dialer.service", "xcore-cert.timer",
             "xcore-health.timer")
KERNEL_UNITS = ("xcore-server.service", "xcore-client.service")
PROGRAM_ITEMS = ("bin", "src", "landing", "VERSION", "install.sh", "README.md", "docs")
UPDATE_ITEMS = ("bin", "src", "landing", "VERSION", "install.sh", "README.md", "docs")
NEVER_TOUCH = ("SSH 配置与端口（22/2222）", "Nginx 既有站点与配置",
               "面板服务", "其他程序的文件与服务",
               "home 之外未登记的任何文件")
UPDATE_REPO = os.environ.get("XCORE_REPO", "mi1314cat/xray-panel")
UPDATE_REF = os.environ.get("XCORE_REF", "main")
_DATA_MARKERS = ("nodes", "conf.d", "out", "state.json", "settings.json",
                 "warp.json", "share", "certs", "backups")


def _systemd_dir() -> Path:
    return Path(os.environ.get("XCORE_SYSTEMD_DIR", "/etc/systemd/system"))


def _bin_link() -> Path:
    return Path(os.environ.get("XCORE_BIN_LINK", "/usr/local/bin/xcore"))


# ---------------------------------------------------------------- 版本

def local_version():
    for base in (paths.home(), Path(__file__).resolve().parents[2]):
        vf = base / "VERSION"
        try:
            if vf.exists():
                return vf.read_text(encoding="utf-8").strip() or None
        except OSError:
            continue
    return None


def _parse_version(text):
    if not text:
        return None
    m = re.fullmatch(r"v?(\d+(?:\.\d+)*)", text.strip())
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def _compare(a, b):
    """返回 1/0/-1（a>b / a==b / a<b）；任一不可解析返回 None。"""
    pa, pb = _parse_version(a), _parse_version(b)
    if pa is None or pb is None:
        return None
    width = max(len(pa), len(pb))
    pa += (0,) * (width - len(pa))
    pb += (0,) * (width - len(pb))
    return (pa > pb) - (pa < pb)


def _resolve_source(source):
    source = source or os.environ.get("XCORE_UPDATE_SOURCE")
    if not source:
        raise UsageError("未配置更新源", code="UPDATE_SOURCE_MISSING")
    src = Path(source).expanduser()
    if not src.is_dir():
        raise ValidationError(f"更新源不是目录: {src}",
                              code="BAD_UPDATE_SOURCE")
    missing = [item for item in ("VERSION", "bin/xcore",
                                 "src/xcore/__init__.py")
               if not (src / item).exists()]
    if missing:
        raise ValidationError(
            f"更新源结构不完整，缺少: {', '.join(missing)}（{src}）",
            code="BAD_UPDATE_SOURCE")
    version = (src / "VERSION").read_text(encoding="utf-8").strip()
    if _parse_version(version) is None:
        raise ValidationError(f"更新源 VERSION 不可解析: {version!r}",
                              code="BAD_UPDATE_SOURCE")
    return src, version


def _fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "xcore-update"})
    try:
        resp_ctx = urllib.request.urlopen(req, timeout=timeout)
    except Exception:
        # 失效代理变量 (指向已停端口) 会让 urllib 全走死代理; 直连重试一次
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}))
        resp_ctx = opener.open(req, timeout=timeout)
    with resp_ctx as resp:
        return resp.read()


def _remote_version():
    url = (f"https://raw.githubusercontent.com/{UPDATE_REPO}/"
           f"{UPDATE_REF}/VERSION")
    try:
        version = _fetch(url).decode("utf-8").strip()
    except Exception as e:
        raise RuntimeFailure(f"远程版本检查失败（{url}）: {e}",
                             code="UPDATE_REMOTE_FAILED")
    if _parse_version(version) is None:
        raise RuntimeFailure(f"远程 VERSION 不可解析: {version!r}",
                             code="UPDATE_REMOTE_FAILED")
    return version, url


def _download_source():
    """下载 GitHub 源码包到临时目录，校验结构后返回 (Path, version, tmp)。"""
    url = (f"https://codeload.github.com/{UPDATE_REPO}/tar.gz/"
           f"refs/heads/{UPDATE_REF}")
    tmp = tempfile.mkdtemp(prefix="xcore-update-")
    try:
        data = _fetch(url, timeout=120)
    except Exception as e:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeFailure(f"远程源码包下载失败（{url}）: {e}",
                             code="UPDATE_REMOTE_FAILED")
    import io
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            members = tf.getmembers()
            for m in members:  # 防路径穿越
                if m.name.startswith("/") or ".." in Path(m.name).parts:
                    raise ValidationError(f"源码包含非法路径: {m.name}",
                                          code="BAD_UPDATE_SOURCE")
            tf.extractall(tmp)
    except (tarfile.TarError, OSError) as e:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeFailure(f"远程源码包解压失败: {e}",
                             code="UPDATE_REMOTE_FAILED")
    roots = [d for d in Path(tmp).iterdir() if d.is_dir()]
    if len(roots) != 1:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeFailure("远程源码包结构异常（顶层目录不唯一）",
                             code="UPDATE_REMOTE_FAILED")
    src = roots[0]
    missing = [i for i in ("VERSION", "bin/xcore", "src/xcore/__init__.py")
               if not (src / i).exists()]
    if missing:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeFailure(f"远程源码包结构不完整，缺少: {', '.join(missing)}",
                             code="UPDATE_REMOTE_FAILED")
    version = (src / "VERSION").read_text(encoding="utf-8").strip()
    if _parse_version(version) is None:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeFailure(f"远程 VERSION 不可解析: {version!r}",
                             code="UPDATE_REMOTE_FAILED")
    return src, version, tmp


def update_check(source=None):
    if not source and not os.environ.get("XCORE_UPDATE_SOURCE"):
        source_version, src = _remote_version()
    else:
        src, source_version = _resolve_source(source)
    current = local_version()
    cmp = _compare(source_version, current)
    warnings = []
    if cmp is None:
        warnings.append(f"本地版本不可解析（{current!r}），"
                        "无法判断是否有更新")
    elif cmp < 0:
        warnings.append("更新源版本低于本地版本，apply 将是降级")
    return {
        "current_version": current,
        "source_version": source_version,
        "source": str(src),
        "update_available": (cmp > 0) if cmp is not None else None,
        "same_version": cmp == 0,
        "downgrade": cmp is not None and cmp < 0,
        "warnings": warnings,
        "note": "程序更新源为 GitHub 仓库或本地目录；内核版本独立，走 xcore kernel update",
    }


# ---------------------------------------------------------------- 更新

def _copy_item(src: Path, dst: Path):
    if src.is_dir():
        shutil.copytree(src, dst,
                        ignore=shutil.ignore_patterns("__pycache__",
                                                      "*.pyc"))
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def _check_python_syntax(root: Path):
    bad = []
    for py in sorted(root.rglob("*.py")):
        try:
            compile(py.read_bytes(), str(py), "exec")
        except SyntaxError as e:
            bad.append(f"{py.relative_to(root)}: {e}")
    if bad:
        raise ValidationError("新程序 Python 语法校验失败: "
                              + "; ".join(bad), code="UPDATE_SYNTAX")


def update_apply(source=None, yes=False):
    """更新程序文件：默认从 GitHub 仓库拉取，--from 指定本地源。
    失败回滚；内核与数据一律不动。"""
    if not yes:
        raise UsageError("程序更新须显式确认（CLI --yes / yes=True）",
                         code="CONFIRM_REQUIRED")
    if not source and not os.environ.get("XCORE_UPDATE_SOURCE"):
        src, source_version, tmp = _download_source()
        try:
            result = _apply_from(src, source_version)
            result["source"] = f"github:{UPDATE_REPO}@{UPDATE_REF}"
            return result
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    src, source_version = _resolve_source(source)
    return _apply_from(src, source_version)


def _tree_digest(base):
    import hashlib
    out = {}
    if not base.exists():
        return out
    files = [base] if base.is_file() else sorted(
        p for p in base.rglob("*") if p.is_file()
        and "__pycache__" not in p.parts)
    for p in files:
        rel = p.name if base.is_file() else str(p.relative_to(base))
        try:
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        except OSError:
            out[rel] = "unreadable"
    return out


def _program_differs(src, home):
    """同 VERSION 但程序文件不一致 = 旧缓存/半成品混装, 需要修复重装。"""
    for item in UPDATE_ITEMS:
        if (src / item).exists() and \
                _tree_digest(src / item) != _tree_digest(home / item):
            return True
    return False


def _restart_active_units(exclude=()):
    """更新后重启正在运行的 xcore 服务加载新代码; 停着的不擅自拉起。

    只换文件不重启, webui/landing/share 等 Python 常驻进程仍跑旧代码
    (与 SB 分发服务同类坑)。内核服务一并重启, 配置由管线生成不变。
    """
    restarted = []
    if paths.service_mode() != "systemd":
        return restarted
    for unit in ALL_UNITS:
        if not unit.endswith(".service") or unit in exclude:
            continue
        try:
            active = subprocess.run(
                ["systemctl", "is-active", unit],
                capture_output=True, text=True, timeout=10)
            if active.stdout.strip() != "active":
                continue
            subprocess.run(["systemctl", "restart", unit],
                           capture_output=True, text=True, timeout=30)
            restarted.append(unit)
        except (OSError, subprocess.SubprocessError):
            continue
    return restarted


def _apply_from(src, source_version):
    home = paths.home()
    if src.resolve() == home.resolve() or home.resolve() in \
            src.resolve().parents:
        raise ValidationError("更新源不能位于当前安装目录之内",
                              code="BAD_UPDATE_SOURCE")
    current = local_version()
    cmp = _compare(source_version, current)
    if cmp == 0 and not _program_differs(src, home):
        return {"updated": False, "current_version": current,
                "source_version": source_version, "source": str(src),
                "warnings": [], "note": "已是该版本且程序文件一致，未做任何改动"}
    repair = cmp == 0
    warnings = []
    if cmp is not None and cmp < 0:
        warnings.append(f"降级更新：{current} -> {source_version}")
    if not home.is_dir() or not any((home / i).exists()
                                    for i in UPDATE_ITEMS):
        raise RuntimeFailure(f"当前安装不完整，找不到程序文件: {home}",
                             code="INSTALL_INCOMPLETE")

    # 1) 备份当前程序文件
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = home / "backups" / f"program-{stamp}"
    suffix = 1
    while backup.exists():
        suffix += 1
        backup = home / "backups" / f"program-{stamp}-{suffix}"
    backup.mkdir(parents=True)
    backed_up = []
    for item in UPDATE_ITEMS:
        if (home / item).exists():
            _copy_item(home / item, backup / item)
            backed_up.append(item)

    staging = home / f".update-staging-{secrets.token_hex(3)}"
    try:
        # 2) staging 复制并校验（校验不过不触碰现行文件）
        staging.mkdir(parents=True)
        for item in UPDATE_ITEMS:
            if (src / item).exists():
                _copy_item(src / item, staging / item)
        staged_version = (staging / "VERSION").read_text(
            encoding="utf-8").strip()
        if staged_version != source_version:
            raise ValidationError(
                f"staging VERSION 与更新源不一致: {staged_version} "
                f"!= {source_version}", code="UPDATE_VERSION_MISMATCH")
        _check_python_syntax(staging / "src")
        # 3) 替换现行文件
        for item in UPDATE_ITEMS:
            if not (staging / item).exists():
                continue
            target = home / item
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            elif target.exists() or target.is_symlink():
                target.unlink()
            _copy_item(staging / item, target)
        entry = home / "bin" / "xcore"
        if entry.exists():
            os.chmod(entry, 0o755)
        # 程序文件普通/服务用户可读；数据与 private 不在此列
        try:
            os.chmod(home, 0o755)
        except OSError:
            pass
        for item in UPDATE_ITEMS:
            base = home / item
            if base.exists():
                for p in [base, *base.rglob("*")]:
                    try:
                        mode = p.stat().st_mode
                        os.chmod(p, mode | 0o444 | (0o111 if p.is_dir() else 0))
                    except OSError:
                        pass
    except Exception as e:
        # 回滚：从备份恢复（备份中没有的项删除，确保回到更新前形态）
        rollback_errors = []
        for item in UPDATE_ITEMS:
            target = home / item
            try:
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target)
                elif target.exists() or target.is_symlink():
                    target.unlink()
                if item in backed_up:
                    _copy_item(backup / item, target)
            except OSError as re_:
                rollback_errors.append(f"{item}: {re_}")
        detail = {"backup": str(backup), "rolled_back": not rollback_errors}
        if rollback_errors:
            detail["rollback_errors"] = rollback_errors
        if isinstance(e, (ValidationError, UsageError)):
            e.detail.update(detail)
            raise
        raise RuntimeFailure(f"程序更新失败，已回滚: {e}",
                             code="UPDATE_FAILED", detail=detail)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    restarted = _restart_active_units()
    return {"updated": True, "repair": repair, "from_version": current,
            "to_version": source_version, "source": str(src),
            "backup": str(backup), "warnings": warnings,
            "restarted_services": restarted,
            "note": "程序文件已更新；内核未动（独立更新）；"
                    "运行中服务已重启加载新代码"}


# ---------------------------------------------------------------- 卸载

def _within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _looks_like_install(home: Path) -> bool:
    return (home / "VERSION").exists() or \
        (home / "src" / "xcore" / "__init__.py").exists() or \
        (home / "bin" / "xcore").exists()


def _collect_targets(role, mode):
    """收集删除目标并做全部安全校验；返回 (targets, kept, warnings)。

    targets: [{"path": Path, "kind": str}]，仅含实际存在的路径。
    任一目标逃逸出 home/角色根 -> ValidationError，调用方不得删任何文件。
    """
    home = paths.home()
    role_root = paths.role_root(role)
    other_root = paths.role_root("client" if role == "server" else "server")
    warnings, targets, kept = [], [], []

    if role_root.resolve() == home.resolve():
        raise ValidationError(
            "角色数据根与程序根相同（环境变量误配），拒绝卸载以防误删",
            code="UNSAFE_PATHS")
    if mode != "kernel-only" and home.exists() \
            and not _looks_like_install(home):
        raise ValidationError(
            f"{home} 未识别为 X Core 安装目录（无 VERSION/src/bin 标记），"
            "拒绝删除程序文件", code="NOT_AN_INSTALL")

    def add(path, kind, allowed_roots):
        if not (path.exists() or path.is_symlink()):
            return
        resolved = path.resolve()
        if not any(resolved == r.resolve() or _within(path, r)
                   for r in allowed_roots):
            raise ValidationError(
                f"拒绝删除逃逸路径: {path} -> {resolved}"
                "（不在 home/角色数据根之内，可能是符号链接误配）",
                code="UNSAFE_PATH")
        targets.append({"path": path, "kind": kind})

    # systemd 单元（归属登记的固定文件名，位于 systemd 目录）。
    # 归属校验：单元内容须引用本 home/角色根才删——隔离安装
    # （XCORE_HOME=/tmp/...）卸载时同名单元属于现网安装，
    # 无条件删会把现网服务单元删掉。显式 XCORE_SYSTEMD_DIR
    # 指向隔离目录时视为本安装所有。
    def _owned(path, env_name):
        if os.environ.get(env_name):
            return True
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return False
        if str(home) in text or str(role_root) in text:
            return True
        # 迁移前生成的单元引用旧路径 /opt/x-core（现为指向本 home
        # 的兼容软链），仍属本安装
        legacy = Path(os.environ.get("XCORE_MIGRATE_FROM", "/opt/x-core"))
        try:
            return legacy.is_symlink() and \
                legacy.resolve() == home.resolve() and str(legacy) in text
        except OSError:
            return False

    units = KERNEL_UNITS if mode == "kernel-only" else ALL_UNITS
    for unit in units:
        unit_path = _systemd_dir() / unit
        if unit_path.exists() or unit_path.is_symlink():
            if _owned(unit_path, "XCORE_SYSTEMD_DIR"):
                targets.append({"path": unit_path,
                                "kind": "systemd-unit"})
                wants = (_systemd_dir() / "multi-user.target.wants"
                         / unit)
                if wants.is_symlink() and \
                        Path(os.readlink(wants)).name == unit:
                    targets.append({"path": wants,
                                    "kind": "systemd-wants-link"})
            else:
                warnings.append(
                    f"{unit_path} 未引用本安装 {home}，"
                    "疑属其他安装，未删除")
                kept.append({"path": str(unit_path),
                             "kind": "systemd-unit"})

    # 内核目录：home 内直接删；home 外须有 kernel.lock.json 证明归属
    kernel_dir = paths.kernel_dir()
    if kernel_dir.exists():
        if kernel_dir.resolve() == home.resolve():
            raise ValidationError("内核目录与程序根相同，拒绝卸载",
                                  code="UNSAFE_PATHS")
        if _within(kernel_dir, home) or \
                (kernel_dir / "kernel.lock.json").exists():
            targets.append({"path": kernel_dir, "kind": "kernel"})
        else:
            warnings.append(
                f"内核目录 {kernel_dir} 在 home 之外且无 kernel.lock.json"
                " 归属证明，未删除，请人工确认")

    if mode == "kernel-only":
        kept.append({"path": str(home), "kind": "program",
                     "note": "程序文件保留"})
        kept.append({"path": str(role_root), "kind": "data",
                     "note": "配置与节点数据保留"})
        return targets, kept, warnings

    # /usr/local/bin/xcore 软链：只删指向本 home 的
    link = _bin_link()
    if link.is_symlink():
        if _within(link, home):
            targets.append({"path": link, "kind": "bin-symlink"})
        else:
            warnings.append(f"{link} 指向 {os.readlink(link)}，"
                            "不属于本安装，未删除")
            kept.append({"path": str(link), "kind": "bin-symlink"})
    elif link.exists():
        warnings.append(f"{link} 不是软链（可能是其他程序），未删除")
        kept.append({"path": str(link), "kind": "bin-file"})

    # 旧路径兼容软链：指向本 home 才删（keep-data/purge 均删，
    # 重装 install.sh 会按需重建）；指向别处不动
    legacy = Path(os.environ.get("XCORE_MIGRATE_FROM", "/opt/x-core"))
    if legacy.is_symlink():
        try:
            if legacy.resolve() == home.resolve():
                targets.append({"path": legacy, "kind": "legacy-symlink"})
        except OSError:
            pass

    # 程序文件（逐项删，不删 home 本身，保住 home 内的角色数据）
    for item in PROGRAM_ITEMS:
        add(home / item, "program", [home])

    # Web UI 窄 sudoers 属客户端程序登记：keep-data/purge 均删除，
    # 重装后 webui start 会重建；kernel-only 保留。
    if role == "client":
        sudoers = Path(os.environ.get(
            "XCORE_SUDOERS_FILE", "/etc/sudoers.d/xcore-webui"))
        if sudoers.exists() or sudoers.is_symlink():
            if _owned(sudoers, "XCORE_SUDOERS_FILE"):
                targets.append({"path": sudoers, "kind": "sudoers"})
            else:
                warnings.append(
                    f"{sudoers} 未引用本安装 {home}，"
                    "疑属其他安装，未删除")
                kept.append({"path": str(sudoers), "kind": "sudoers"})
        private = home / "private"
        if mode == "purge":
            add(private, "private-webui", [home])
        elif private.exists():
            kept.append({"path": str(private), "kind": "private-webui",
                         "note": "私有 Web UI 资产保留，重装后可恢复"})
    elif (home / "private").exists():
        kept.append({"path": str(home / "private"),
                     "kind": "private-webui",
                     "note": "客户端私有 Web UI 资产保留"})

    # 角色数据
    if mode == "purge":
        if role_root.exists():
            if _within(role_root, home) or any(
                    (role_root / m).exists() for m in _DATA_MARKERS):
                targets.append({"path": role_root, "kind": "data"})
            else:
                raise ValidationError(
                    f"角色数据根 {role_root} 在 home 之外且无 X Core "
                    "数据标记，拒绝 purge 以防误删", code="UNSAFE_PATH")
        # 程序备份随 purge 一并删除（keep-data 时保留）
        add(home / "backups", "program-backups", [home])
    else:  # keep-data
        if role_root.exists():
            present = [m for m in _DATA_MARKERS if (role_root / m).exists()]
            kept.append({"path": str(role_root), "kind": "data",
                         "note": "保留节点数据: " + (", ".join(present)
                                                      or "（空）")})
        if (home / "backups").exists():
            kept.append({"path": str(home / "backups"),
                         "kind": "program-backups", "note": "程序备份保留"})
    if other_root.exists() and other_root.resolve() != role_root.resolve():
        kept.append({"path": str(other_root), "kind": "other-role-data",
                     "note": "另一角色数据保留（程序文件已删，"
                             "如仍需使用请重装程序）"})
        if mode != "kernel-only":
            warnings.append("程序文件为双角色共用，删除后另一角色服务"
                            "将无法运行（其数据已保留）")
    # warp-core 独立目录（程序+独立账号凭据）不随 xcore 卸载删除：
    # keep-data 时 warp.json/配置引用保留、重装即恢复；purge 时
    # xcore 侧引用随数据根删除，不留悬空。卸载 warp-core 本身前
    # 先 xcore server warp cleanup / uninstall-check。
    warp_home = home / "warp-core-home"
    if warp_home.exists():
        kept.append({"path": str(warp_home), "kind": "warp-core-home",
                     "note": "warp-core 独立目录保留（凭据不随 xcore "
                             "卸载删除）；卸载 warp-core 前先清理引用"})
        warnings.append(
            "warp-core 独立目录保留未删；如需卸载 warp-core，"
            "先 xcore --yes server warp cleanup 清引用回直连"
            "（purge 时 xcore 侧引用已随数据根删除）")
    kept.append({"path": str(home), "kind": "home",
                 "note": "安装根目录保留（内含保留数据/私有资产时不删；"
                         "为空时可人工删除）"})
    warnings.append("系统用户 xcore 保留（避免误删其他角色/文件归属；"
                    "确认无 X Core 文件后可人工 userdel xcore）")
    return targets, kept, warnings


def uninstall_plan(role="server", mode="keep-data"):
    """影响清单：会删什么、保留什么、绝不碰什么。不删任何文件。"""
    if role not in ("server", "client"):
        raise UsageError(f"role 必须是 server|client: {role!r}",
                         code="BAD_ROLE")
    if mode not in ("keep-data", "purge", "kernel-only"):
        raise UsageError(f"mode 必须是 keep-data|purge|kernel-only: {mode!r}",
                         code="BAD_MODE")
    targets, kept, warnings = _collect_targets(role, mode)
    return {
        "role": role,
        "mode": mode,
        "service_mode": paths.service_mode(),
        "will_remove": [{"path": str(t["path"]), "kind": t["kind"]}
                        for t in targets],
        "will_keep": kept,
        "never_touch": list(NEVER_TOUCH),
        "warnings": warnings,
        "followups": [
            "Nginx 标记段与防火墙登记端口由 nginx/firewall 模块摘除"
            "（本层不碰 Nginx），协调者接线时在卸载前后调用",
        ] if mode != "kernel-only" else [],
    }


def _systemctl(*args, timeout=30):
    return subprocess.run(["systemctl", *args], capture_output=True,
                          text=True, timeout=timeout)


def uninstall(role="server", mode="keep-data", yes=False, dry_run=False):
    """执行卸载。dry_run=True 只返回清单；否则须 yes=True。"""
    plan = uninstall_plan(role, mode)
    if dry_run:
        plan["dry_run"] = True
        plan["removed"] = []
        return plan
    if not yes:
        raise UsageError(
            "卸载须显式确认（CLI --yes / yes=True）；"
            "无 --yes 且无 TTY 时 CLI 层应退出 2",
            code="CONFIRM_REQUIRED")
    targets, _, warnings = _collect_targets(role, mode)
    warnings = list(plan["warnings"])
    removed = []

    # 1) 停/禁用单元（systemd 模式）；none 模式只删文件并如实报告
    unit_names = [t["path"].name for t in targets
                  if t["kind"] == "systemd-unit"]
    if paths.service_mode() == "systemd":
        for unit in unit_names:
            for action in ("stop", "disable"):
                try:
                    out = _systemctl(action, unit, timeout=60)
                    if out.returncode != 0:
                        warnings.append(
                            f"systemctl {action} {unit} 失败: "
                            f"{(out.stderr or out.stdout).strip()}")
                except (OSError, subprocess.SubprocessError) as e:
                    warnings.append(f"systemctl {action} {unit} 异常: {e}")
    elif unit_names:
        warnings.append("none 模式：未停/禁用 systemd 单元（仅删文件）；"
                        "若服务进程在运行需手动停止")

    # 2) 删文件（目标已在 _collect_targets 全部校验过）
    for t in targets:
        path = t["path"]
        try:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            elif path.exists() or path.is_symlink():
                path.unlink()
            else:
                continue
            removed.append(str(path))
        except OSError as e:
            warnings.append(f"删除失败 {path}: {e}")

    # 3) daemon-reload
    if paths.service_mode() == "systemd" and unit_names:
        try:
            out = _systemctl("daemon-reload")
            if out.returncode != 0:
                warnings.append("systemctl daemon-reload 失败: "
                                f"{(out.stderr or out.stdout).strip()}")
        except (OSError, subprocess.SubprocessError) as e:
            warnings.append(f"systemctl daemon-reload 异常: {e}")

    return {
        "role": role,
        "mode": mode,
        "service_mode": paths.service_mode(),
        "removed": removed,
        "kept": plan["will_keep"],
        "never_touch": plan["never_touch"],
        "warnings": warnings,
        "followups": plan["followups"],
        "plan": plan,
    }
