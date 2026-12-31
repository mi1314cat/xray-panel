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
import time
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
                         server_cmd, settings_cmd, share_cmd, warp_cmd)
from .client import core as client_core
from .client import subscriptions as client_subs
from .client import tproxy as client_tproxy
from .client import tun as client_tun
from .client import dialer as client_dialer
from .client import webui as client_webui
from .errors import UsageError, XCoreError
from .server import fallback as server_fallback
from .server import landing as server_landing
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
  server node add|mod|del|list|show|rename|set-endpoint
  capabilities                    机器接口能力表（含 server.node.set-endpoint）
  server preset list|show <档位>
  server batch add --all-public|--presets a,b|--tier T|--exposure E [--dry-run] [公共参数]
  server cert list|check|self-signed  （查找已有证书/自签）
  server nginx insert|remove|list|check   （显式启用，--dry-run 预览 diff）
  server share create|list|revoke|export|service
  server fallback enable|disable|status [--node <id>]
  server landing start|stop|restart|status|set-port
  server outbound list|add|del
  server routing show|set
  server dns show|set
  server warp status|ensure|cleanup|uninstall-check
  server warp mark|domain|fail-open|landing-failover|auto-install
  server service start|stop|restart|status|logs
  client node add|del|list|show|rename|switch|test
  client subscription add|list|update|del
  client service start|stop|restart|status|logs
  client inbound show|set         本地 SOCKS/HTTP 入口（默认回环）
  client routing show|set         路由模式 proxy|direct|rule
  client dns show|set
  client dialer enable|disable|status  Browser Dialer（Chromium 完成 TLS/ECH，默认关）
  client webui start|stop|restart|status|logs  私有 Web UI（默认 127.0.0.1:18090）
  client tun enable|disable|status|confirm  透明代理 TUN（默认不接管，启用后须 confirm）
  client tproxy enable|disable|status|confirm  透明代理 TPROXY（与 TUN 互斥，默认不接管）
无参数且有 TTY 进入交互菜单；无 TTY 打印本用法并退出 2。"""


def xcore_version():
    for base in (paths.home(), Path(__file__).resolve().parents[2]):
        vf = base / "VERSION"
        try:
            if vf.exists():
                return vf.read_text(encoding="utf-8").strip() or "unknown"
        except OSError:
            continue
    return "unknown"


def _safe_exists(p):
    try:
        return p.exists()
    except OSError:
        return False


def _unit_installed(unit):
    if paths.service_mode() != "systemd":
        return None
    return _safe_exists(Path("/etc/systemd/system") / unit)


def status_data():
    # installed 以服务单元登记为准；仅有残留/空数据目录不算已安装，
    # 避免纯客户端机器误报 server、纯服务端误报 client。普通用户
    # 读不到 0700 数据目录时降级为 unknown/0，不崩溃、不假装。
    server_unit = _unit_installed(service.UNIT)
    try:
        server_nodes = len(state.list_nodes())
        server_nodes_known = True
    except OSError:
        server_nodes, server_nodes_known = 0, False
    server_installed = bool(server_unit) if server_unit is not None else _safe_exists(paths.server_root() / "conf.d")
    server = {"installed": server_installed,
              "service": service.status(),
              "nodes": server_nodes,
              "nodes_known": server_nodes_known}
    if server_installed:
        try:
            server["shares"] = len(server_share.list_shares())
            server["share_service"] = server_share.status()
        except Exception as e:  # noqa: BLE001
            server["shares_error"] = str(e)
    if True:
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
    unit = _unit_installed(client_core.UNIT)
    installed = bool(unit) if unit is not None else _safe_exists(client_core.config_path())
    base = {"installed": installed, "service": client_core.service_status()}
    try:
        return {**base,
                "nodes": len(client_core.list_nodes()),
                "current_node_id": client_core.current_node_id(),
                "subscriptions": len(client_subs.list_subscriptions()),
                "webui": client_webui.status(),
                "dialer": client_dialer.status(),
                "tun": client_tun.status(),
                "tproxy": client_tproxy.status()}
    except Exception as e:  # noqa: BLE001
        return {**base, "nodes": 0, "current_node_id": None,
                "subscriptions": 0, "error": str(e)}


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
    health = dict(result["health"])
    if paths.service_mode() == "systemd":
        service.restart()
        health["service_active"] = service.is_active()
        if not health["service_active"]:
            raise XCoreError("安装后服务未处于 active 状态", code="HEALTH_FAILED")
        # 更新重装后 landing/share 等 Python 常驻进程也要加载新代码
        health["aux_restarted"] = lifecycle._restart_active_units(
            exclude=(service.UNIT, client_core.UNIT))
    reconcile = {}
    # keep-data 重装协调：有回落引用节点则恢复 landing 单元/服务；
    # entry=nginx 节点缺插入段只警告并给命令，绝不静默改 Nginx。
    try:
        refs = server_landing.referencing_nodes()
        if refs:
            reconcile["landing"] = server_landing.start()
            reconcile["fallback"] = server_fallback.health()
    except Exception as e:  # noqa: BLE001
        reconcile["landing_error"] = str(e)
    try:
        inserts = nginx_insert.list_inserts().get("inserts", [])
        inserted = {(i.get("domain"), i.get("path")) for i in inserts}
        missing = []
        for node in state.list_nodes():
            if node.get("entry") == "nginx":
                key = ((node.get("meta") or {}).get("domain"),
                       (node.get("transport_params") or {}).get("path"))
                if key not in inserted:
                    missing.append({"id": node.get("id"),
                                    "name": node.get("name"),
                                    "domain": key[0], "path": key[1],
                                    "command": f"xcore --yes server nginx insert --node {node.get('id')}"})
        if missing:
            reconcile["nginx_missing_inserts"] = missing
            reconcile["warnings"] = ["存在 entry=nginx 节点但 Nginx 插入段缺失；请预览后显式 insert，未自动修改 Nginx"]
    except Exception as e:  # noqa: BLE001
        reconcile["nginx_check_error"] = str(e)
    return {"role": role, "kernel": lock, "kernel_action": kernel_action,
            "unit": unit, "backup_id": result["backup_id"],
            "health": health, "reconcile": reconcile}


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
    health = dict(result["health"])
    if paths.service_mode() == "systemd":
        client_core.service_action("restart")
        health["service_active"] = client_core.is_active()
        if not health["service_active"]:
            raise XCoreError("安装后客户端服务未处于 active 状态",
                             code="HEALTH_FAILED")
        # 更新重装后 webui/dialer 等 Python 常驻进程也要加载新代码
        health["aux_restarted"] = lifecycle._restart_active_units(
            exclude=(service.UNIT, client_core.UNIT))
    reconcile = {}
    try:
        ws = client_webui.status()
        if ws.get("deployed") and ws.get("panel_env_exists"):
            reconcile["webui"] = client_webui.start()
        elif ws.get("deployed"):
            reconcile["webui"] = {"deployed": True, "active": False,
                                  "note": "私有 Web UI 资产存在但未初始化；运行 xcore client webui start 初始化并启动"}
        else:
            reconcile["webui"] = {"deployed": False,
                                  "note": "私有 Web UI 资产未部署（公开仓库不含私有资产）"}
    except Exception as e:  # noqa: BLE001
        reconcile["webui_error"] = str(e)
    return {"role": "client", "kernel": lock,
            "kernel_action": kernel_action, "unit": unit,
            "health": health, "reconcile": reconcile,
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
    if cmd == "capabilities":
        if rest:
            raise UsageError(f"未知参数: {rest[0]}", code="UNKNOWN_OPTION")
        return {"project": "xray", "commands": {
            "status": {"supported": True},
            "server.node.add": {"supported": True},
            "server.node.mod": {"supported": True},
            "server.node.set-endpoint": {
                "supported": True,
                "note": "包 node mod 的 public-host/external-port/sni/host/cdn；"
                        "仅 vless/vmess/trojan + websocket/xhttp/httpupgrade/grpc，"
                        "Reality/UDP/裸 TCP/nginx 入口明确 UNSUPPORTED"},
            "server.share.create": {"supported": True},
            "server.share.list": {"supported": True},
            "server.warp": {
                "supported": True,
                "note": "warp-core 可选增强：status|ensure|mark|domain|"
                        "fail-open|landing-failover|auto-install|"
                        "uninstall-check|cleanup；没装建节点正常，"
                        "启用标记/域名时 ensure 自动装（可关）"},
        }}, 0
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
            if mode == "purge":
                bak = nginx_insert.cleanup_backups()
                nginx_result = {**(nginx_result or {}), **bak}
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
        previous_version = kernel.current_version()
        had_previous = (paths.kernel_dir() / "xray").exists()
        active_before = []
        if paths.service_mode() == "systemd":
            if service.is_active():
                active_before.append(service.UNIT)
            if client_core.is_active():
                active_before.append(client_core.UNIT)
        stage = "install"
        try:
            lock = kernel.install(version)
            stage = "config-check"
            checks = {}
            if _unit_installed(service.UNIT) or state.list_nodes():
                checks["server"] = pipeline.config_check()
            if _unit_installed(client_core.UNIT) or _safe_exists(client_core.config_path()):
                checks["client"] = client_core.config_check()
            stage = "restart-health"
            restarted = _restart_kernel_services()
            health = {"active_before": active_before,
                      "restarted_services": restarted}
            if paths.service_mode() == "systemd":
                # 重启后等待服务/端口就绪，避免启动竞态误判并误回退
                inbound = client_core.get_settings()["inbound"]
                ports = {}
                for _ in range(20):
                    server_ok = service.UNIT not in active_before or service.is_active()
                    client_ok = client_core.UNIT not in active_before or client_core.is_active()
                    ports = {k: service.port_listening(inbound[k])
                             for k in ("socks_port", "http_port")
                             if inbound.get(k)} if client_core.UNIT in active_before else {}
                    if server_ok and client_ok and all(ports.values()):
                        break
                    time.sleep(0.5)
                if service.UNIT in active_before and not service.is_active():
                    raise XCoreError("内核更新后服务端未处于 active",
                                     code="HEALTH_FAILED")
                if client_core.UNIT in active_before:
                    if not client_core.is_active():
                        raise XCoreError("内核更新后客户端未处于 active",
                                         code="HEALTH_FAILED")
                    health["client_ports"] = ports
                    if ports and not all(ports.values()):
                        raise XCoreError(f"内核更新后客户端入口未监听: {ports}",
                                         code="HEALTH_FAILED")
                if service.UNIT in active_before:
                    try:
                        fb = server_fallback.health()
                        health["fallback_ok"] = fb.get("ok")
                        if fb.get("enabled") and not fb.get("ok"):
                            raise XCoreError("内核更新后回落三件套不健康",
                                             code="HEALTH_FAILED",
                                             detail={"fallback": fb})
                    except XCoreError:
                        raise
                    except Exception as e:  # noqa: BLE001
                        health["fallback_check_error"] = str(e)
            kernel.record_event({"result": "updated",
                                 "from_version": previous_version,
                                 "to_version": version,
                                 "rolled_back": False})
            return {"kernel": lock, "previous_version": previous_version,
                    "checks": checks, "health": health,
                    "restarted_services": restarted,
                    "rolled_back": False}
        except Exception as e:
            detail = {"attempted_version": version,
                      "previous_version": previous_version,
                      "stage": stage,
                      "error": getattr(e, "message", str(e)),
                      "rolled_back": False}
            if had_previous and (paths.kernel_dir() / "xray.prev").exists():
                try:
                    rb = kernel.rollback()
                    restarted = _restart_kernel_services()
                    recovery = {"version": rb.get("version"),
                                "restarted_services": restarted,
                                "server_active": service.is_active(),
                                "client_active": client_core.is_active()}
                    detail.update({"rolled_back": True,
                                   "recovery": recovery})
                    kernel.record_event({"result": "rolled_back",
                                         "from_version": previous_version,
                                         "attempted_version": version,
                                         "stage": stage,
                                         "error": detail["error"],
                                         "rolled_back": True})
                except Exception as rb_e:  # noqa: BLE001
                    detail["rollback_error"] = getattr(rb_e, "message", str(rb_e))
                    kernel.record_event({"result": "rollback_failed",
                                         "attempted_version": version,
                                         "stage": stage,
                                         "error": detail["error"],
                                         "rolled_back": False})
            else:
                detail["note"] = "无上一版内核可回退"
                kernel.record_event({"result": "failed_no_previous",
                                     "attempted_version": version,
                                     "stage": stage,
                                     "error": detail["error"],
                                     "rolled_back": False})
            raise XCoreError(
                f"内核更新失败（阶段 {stage}）"
                + ("，已自动回退上一版并重启原活跃服务"
                   if detail["rolled_back"] else "，未能自动回退"),
                code="KERNEL_UPDATE_ROLLED_BACK" if detail["rolled_back"]
                else "KERNEL_UPDATE_FAILED", detail=detail)
    if action == "rollback":
        result = kernel.rollback()
        result["restarted_services"] = _restart_kernel_services()
        result["health"] = {"server_active": service.is_active(),
                            "client_active": client_core.is_active()}
        kernel.record_event({"result": "manual_rollback",
                             "to_version": result.get("version"),
                             "rolled_back": True})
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
            backups = client_core.list_backups()
            return {"backup_id": backup_id, "backup_count": len(backups),
                    "backups": backups[-5:]}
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
        backups = pipeline.list_backups()
        return {"backup_id": backup_id, "backup_count": len(backups),
                "backups": backups[-5:]}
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
                                  ["server", "nginx", "check"],
                                  ["server", "batch", "add"]))
        if dry_run and not dry_ok:
            raise UsageError(
                "--dry-run 只支持 status/version/uninstall/update --check/"
                "server nginx insert|remove/server batch add 预览", code="DRY_RUN_UNSUPPORTED")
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
