"""命令树分派、参数解析、退出码、--json 输出（设计 §2/§3）。

契约：未知命令/缺参退出 2，校验/互斥退出 3，不存在退出 4，
运行失败退出 1。无 TTY 时不进菜单、不阻塞。
"""

# 阶段7拆分：server/client 分派拆入 cli_server.py / cli_client.py，
# 共享助手拆入 cli_common.py；本文件保留顶层分派与 main，并汇出
# 拆出名称，原 xcore.cli 属性访问与 python -m xcore.cli 入口不变。
import json
import os
import sys
from pathlib import Path

from . import kernel, lifecycle, nginx_insert, paths, pipeline, service, state
from .cli_client import (CLIENT_NODE_USAGE, CLIENT_NODE_VALUE_OPTS, client_cmd,
                         client_node_cmd, client_settings_cmd,
                         client_subscription_cmd, client_tun_cmd,
                         client_webui_cmd)
from .cli_common import (NODE_FLAG_OPTS, NODE_VALUE_OPTS, SECRET_ARGV,
                         _normalize_node_opts, _read_json_file, _require_yes,
                         parse_opts)
from .cli_server import (NODE_ADD_USAGE, _apply_settings_change, cert_cmd,
                         fallback_cmd, landing_cmd, nginx_cmd, node_cmd,
                         server_cmd, settings_cmd, share_cmd)
from .client import core as client_core
from .client import subscriptions as client_subs
from .client import tproxy as client_tproxy
from .client import tun as client_tun
from .client import webui as client_webui
from .errors import UsageError, XCoreError
from .server import fallback as server_fallback
from .server import share as server_share

USAGE = """用法: xcore [--json] [--yes] [--dry-run] <命令> [参数]

命令:
  version                         X Core 与内核版本
  status                          全局状态
  install --role server|client    安装（内核+基础配置+服务单元）
  update [--check] [--from <本地源目录>]  更新 X Core 程序（默认从 GitHub 仓库拉取，与内核分离）
  uninstall --role server [--keep-data|--purge|--kernel-only]
  kernel status|install|update|rollback|uninstall
  config check --role server|client  用实际内核校验配置
  config backup|restore --role server|client [--from <备份id>]
  server node add|mod|del|list|show|rename
  server preset list|show <档位>
  server batch add --presets a,b,c [公共参数]
  server cert list|check|self-signed  （查找已有证书/自签）
  server nginx insert|remove|list|check   （显式启用，--dry-run 预览 diff）
  server share create|list|revoke|export|service
  server fallback enable|disable|status [--node <id>]
  server landing start|stop|restart|status|set-port
  server outbound list|add|del
  server routing show|set
  server dns show|set
  server service start|stop|restart|status|logs
  client node add|del|list|show|rename|switch|test
  client subscription add|list|update|del
  client service start|stop|restart|status|logs
  client inbound show|set         本地 SOCKS/HTTP 入口（默认回环）
  client routing show|set         路由模式 proxy|direct|rule
  client dns show|set
  client webui start|stop|restart|status|logs  私有 Web UI（默认 127.0.0.1:18090）
  client tun enable|disable|status|confirm  透明代理 TUN（默认不接管，启用后须 confirm）
  client tproxy enable|disable|status|confirm  透明代理 TPROXY（与 TUN 互斥，默认不接管）
无参数且有 TTY 进入交互菜单；无 TTY 打印本用法并退出 2。"""


def xcore_version():
    for base in (paths.home(), Path(__file__).resolve().parents[2]):
        vf = base / "VERSION"
        if vf.exists():
            return vf.read_text(encoding="utf-8").strip()
    return "unknown"


def _safe_exists(p):
    try:
        return p.exists()
    except OSError:
        return False


def status_data():
    try:
        server_nodes = len(state.list_nodes())
    except OSError:
        server_nodes = 0
    server = {"installed": _safe_exists(paths.server_root() / "conf.d"),
              "service": service.status(),
              "nodes": server_nodes}
    # 分享/Nginx 插入/证书为尽力汇总：查不到如实报 error，不假装正常
    try:
        server["shares"] = len(server_share.list_shares())
        server["share_service"] = server_share.status()
    except Exception as e:  # noqa: BLE001
        server["shares_error"] = str(e)
    try:
        fb = server_fallback.health()
        server["landing"] = fb["landing"]
        server["fallback"] = {"enabled": fb["enabled"], "ok": fb["ok"],
                              "trio": fb["trio"]}
    except Exception as e:  # noqa: BLE001
        server["landing_error"] = str(e)
    try:
        server["nginx_inserts"] = nginx_insert.list_inserts()["count"]
    except Exception as e:  # noqa: BLE001
        server["nginx_inserts_error"] = str(e)
    return {
        "xcore_version": xcore_version(),
        "kernel": {"version": kernel.current_version(),
                   "path": str(paths.kernel_bin()),
                   "locked": kernel.lock_info()},
        "server": server,
        "client": _client_status(),
    }


def _client_status():
    try:
        return {"installed": client_core.config_path().exists(),
                "service": client_core.service_status(),
                "nodes": len(client_core.list_nodes()),
                "current_node_id": client_core.current_node_id(),
                "subscriptions": len(client_subs.list_subscriptions()),
                "webui": client_webui.status(),
                "tun": client_tun.status(),
                "tproxy": client_tproxy.status()}
    except Exception as e:  # noqa: BLE001
        return {"installed": False, "error": str(e)}


def do_install(opts, yes):
    role = opts.get("role")
    if not role:
        raise UsageError("缺少必填参数 --role server|client", code="MISSING_PARAM")
    if role == "client":
        return do_install_client(opts)
    if role != "server":
        raise UsageError(f"未知角色: {role}", code="BAD_ROLE")
    paths.ensure_server_dirs()
    version = opts.get("kernel_version") or kernel.BASELINE_VERSION
    if kernel.current_version() == version.lstrip("v") or \
            kernel.current_version() == version:
        lock = kernel.lock_info() or {"version": version}
        kernel_action = "already-installed"
    else:
        lock = kernel.install(version)
        kernel_action = "installed"
    # 基础配置走管线（空节点集也校验+落盘）
    result = pipeline.apply_nodes(state.list_nodes(), label="install")
    unit = service.install_unit()
    if paths.service_mode() == "systemd":
        service.restart()
        if not service.is_active():
            raise XCoreError("安装后服务未处于 active 状态", code="HEALTH_FAILED")
    return {"role": role, "kernel": lock, "kernel_action": kernel_action,
            "unit": unit, "backup_id": result["backup_id"],
            "health": result["health"]}


def do_install_client(opts):
    paths.ensure_client_dirs()
    version = opts.get("kernel_version") or kernel.BASELINE_VERSION
    if kernel.current_version() in (version, version.lstrip("v")):
        lock = kernel.lock_info() or {"version": version}
        kernel_action = "already-installed"
    else:
        lock = kernel.install(version)
        kernel_action = "installed"
    node_id = client_core.current_node_id()
    node = client_core.get_node(node_id) if node_id else None
    result = client_core.apply(node=node, label="install client")
    unit = client_core.install_unit()
    if paths.service_mode() == "systemd":
        client_core.service_action("restart")
        if not client_core.is_active():
            raise XCoreError("安装后客户端服务未处于 active 状态",
                             code="HEALTH_FAILED")
    return {"role": "client", "kernel": lock,
            "kernel_action": kernel_action, "unit": unit,
            "health": result["health"],
            "inbound": client_core.get_settings()["inbound"],
            "current_node_id": node_id}


def dispatch(argv, yes, dry_run):
    if not argv or argv[0] in ("--help", "-h", "help"):
        print(USAGE)
        return {"usage": True}, 0
    cmd, rest = argv[0], argv[1:]

    if cmd == "version":
        return {"xcore_version": xcore_version(),
                "kernel_version": kernel.current_version()}, 0
    if cmd == "status":
        opts, pos = parse_opts(rest, {"--role"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        if opts.get("role") not in (None, "server", "client"):
            raise UsageError(f"未知角色: {opts['role']}", code="BAD_ROLE")
        return status_data(), 0
    if cmd == "update":
        opts, pos = parse_opts(rest, {"--from"}, {"--check"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        if opts.get("check"):
            return lifecycle.update_check(opts.get("from")), 0
        if not yes and not sys.stdin.isatty():
            raise UsageError("更新程序是危险操作，无 TTY 时必须加 --yes",
                             code="NEED_YES")
        return lifecycle.update_apply(opts.get("from"), yes=True), 0
    if cmd == "uninstall":
        return uninstall_cmd(rest, yes, dry_run), 0
    if cmd == "install":
        opts, pos = parse_opts(rest, {"--role", "--kernel-version"},
                               {"--non-interactive"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        return do_install(opts, yes), 0
    if cmd == "kernel":
        return kernel_cmd(rest, yes, dry_run), 0
    if cmd == "config":
        return config_cmd(rest, yes), 0
    if cmd == "server":
        result = server_cmd(rest, yes, dry_run)
        return result if isinstance(result, tuple) else (result, 0)
    if cmd == "client":
        result = client_cmd(rest, yes, dry_run)
        return result if isinstance(result, tuple) else (result, 0)
    raise UsageError(f"未知命令: {cmd}\n{USAGE}", code="UNKNOWN_COMMAND")


def uninstall_cmd(argv, yes, dry_run):
    opts, pos = parse_opts(argv, {"--role"},
                           {"--keep-data", "--purge", "--kernel-only"})
    if pos:
        raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
    role = opts.get("role")
    if not role:
        raise UsageError("缺少必填参数 --role server|client",
                         code="MISSING_PARAM")
    if role not in ("server", "client"):
        raise UsageError(f"未知角色: {role}", code="BAD_ROLE")
    modes = [m for m in ("keep_data", "purge", "kernel_only") if opts.get(m)]
    if len(modes) > 1:
        raise UsageError("--keep-data/--purge/--kernel-only 只能选一档",
                         code="PARAM_CONFLICT")
    mode = {"keep_data": "keep-data", "purge": "purge",
            "kernel_only": "kernel-only"}.get(modes[0], "keep-data") \
        if modes else "keep-data"
    if dry_run:
        return lifecycle.uninstall(role=role, mode=mode, dry_run=True)
    if not yes and not sys.stdin.isatty():
        raise UsageError("卸载是危险操作，无 TTY 时必须加 --yes（可先 --dry-run 预览清单）",
                         code="NEED_YES")
    # 卸载前摘除本项目 Nginx 标记段（显式 --yes 已覆盖；无插入时零写入）
    nginx_result = None
    if mode != "kernel-only" and role == "server":
        try:
            inserts = nginx_insert.list_inserts()
            if inserts.get("count"):
                removed = []
                for ins in inserts["inserts"]:
                    removed.append(nginx_insert.remove(
                        ins["domain"], ins["path"]))
                nginx_result = {"removed": removed}
        except XCoreError:
            raise
        except Exception as e:  # noqa: BLE001 - 巡检不可用不阻断卸载，但如实报告
            nginx_result = {"warning": f"Nginx 标记段巡检失败，未摘除: {e}"}
    result = lifecycle.uninstall(role=role, mode=mode, yes=True)
    result["nginx"] = nginx_result
    return result


def _restart_kernel_services():
    """内核二进制替换后，只重启当前活跃的 xray 服务（server/client）。

    纯客户端机器没有 xcore-server 单元、纯服务端没有 xcore-client；
    无条件 restart server 会在 实测报 SERVICE_FAILED 且客户端
    不重启（仍跑旧 inode）。停着的服务不擅自拉起。
    """
    restarted = []
    if paths.service_mode() != "systemd":
        return restarted
    if service.is_active():
        service.restart()
        restarted.append(service.UNIT)
    if client_core.is_active():
        client_core.service_action("restart")
        restarted.append(client_core.UNIT)
    return restarted


def kernel_cmd(argv, yes=False, dry_run=False):
    if not argv:
        raise UsageError(
            "用法: xcore kernel status|install|update|rollback|uninstall",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    if action == "status":
        return {"version": kernel.current_version(),
                "path": str(paths.kernel_bin()), "locked": kernel.lock_info()}
    if action in ("install", "update"):
        opts, _ = parse_opts(rest, {"--version"})
        version = opts.get("version") or kernel.BASELINE_VERSION
        lock = kernel.install(version)
        # 更新后对现有配置做内核校验，失败回退
        try:
            pipeline.config_check()
        except XCoreError:
            kernel.rollback()
            _restart_kernel_services()
            raise
        return {"kernel": lock,
                "restarted_services": _restart_kernel_services()}
    if action == "rollback":
        result = kernel.rollback()
        result["restarted_services"] = _restart_kernel_services()
        return result
    if action == "uninstall":
        return uninstall_cmd(["--role", "server", "--kernel-only"],
                             yes, dry_run)
    raise UsageError(f"未知 kernel 子命令: {action}", code="UNKNOWN_COMMAND")


def config_cmd(argv, yes):
    if not argv:
        raise UsageError("用法: xcore config check|backup|restore --role server",
                         code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    opts, _ = parse_opts(rest, {"--role", "--from"})
    role = opts.get("role")
    if not role:
        raise UsageError("缺少必填参数 --role server|client",
                         code="MISSING_PARAM")
    if role == "client":
        if action == "check":
            return client_core.config_check()
        if action == "backup":
            with client_core.client_lock():
                backup_id = client_core.make_backup("manual")
            return {"backup_id": backup_id,
                    "backups": client_core.list_backups()}
        if action == "restore":
            backup_id = opts.get("from")
            if not backup_id:
                raise UsageError("缺少必填参数 --from <备份id>",
                                 code="MISSING_PARAM")
            if not yes and not sys.stdin.isatty():
                raise UsageError("恢复配置是危险操作，无 TTY 时必须加 --yes",
                                 code="NEED_YES")
            return client_core.restore_backup(backup_id)
        raise UsageError(f"未知 config 子命令: {action}",
                         code="UNKNOWN_COMMAND")
    if role != "server":
        raise UsageError(f"未知角色: {role}", code="BAD_ROLE")
    if action == "check":
        return pipeline.config_check()
    if action == "backup":
        with pipeline.server_lock():
            backup_id = pipeline.make_snapshot("manual")
        return {"backup_id": backup_id, "backups": pipeline.list_backups()}
    if action == "restore":
        backup_id = opts.get("from")
        if not backup_id:
            raise UsageError("缺少必填参数 --from <备份id>", code="MISSING_PARAM")
        if not yes and not sys.stdin.isatty():
            raise UsageError("恢复配置是危险操作，无 TTY 时必须加 --yes",
                             code="NEED_YES")
        return pipeline.restore_backup(backup_id)
    raise UsageError(f"未知 config 子命令: {action}", code="UNKNOWN_COMMAND")



def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    json_mode = os.environ.get("XCORE_JSON") == "1"
    yes = os.environ.get("XCORE_YES") == "1"
    dry_run = False
    while argv and argv[0] in ("--json", "--yes", "--dry-run"):
        if argv[0] == "--json":
            json_mode = True
        elif argv[0] == "--yes":
            yes = True
        else:
            dry_run = True
        argv = argv[1:]
    command = " ".join(argv[:3])
    if not argv:
        if sys.stdin.isatty() and sys.stdout.isatty():
            from .menu import run_menu
            return run_menu()
        print(USAGE, file=sys.stderr)
        return 2
    try:
        dry_ok = (argv[0] in ("status", "version", "uninstall")
                  or argv[:2] == ["update", "--check"]
                  or argv[:3] in (["server", "nginx", "insert"],
                                  ["server", "nginx", "remove"],
                                  ["server", "nginx", "list"],
                                  ["server", "nginx", "check"]))
        if dry_run and not dry_ok:
            raise UsageError(
                "--dry-run 只支持 status/version/uninstall/update --check/"
                "server nginx insert|remove 预览", code="DRY_RUN_UNSUPPORTED")
        data, code = dispatch(argv, yes, dry_run)
    except XCoreError as e:
        if json_mode:
            print(json.dumps({"ok": False, "command": command,
                              "error": {"code": e.code, "message": e.message,
                                        "detail": e.detail}},
                             ensure_ascii=False))
        else:
            print(f"错误[{e.code}]: {e.message}", file=sys.stderr)
        return e.exit_code
    if json_mode:
        print(json.dumps({"ok": True, "command": command, "data": data,
                          "warnings": []}, ensure_ascii=False))
    elif not (isinstance(data, dict) and data.get("usage")):
        print(json.dumps(data, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
