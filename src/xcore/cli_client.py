"""client 子命令分派：node/subscription/service/inbound/routing/dns/
webui/tun。自 cli.py 逐字拆出，语义不变；对外仍经 cli.py 汇出。
"""
import sys

from . import paths, service

from .cli_common import _read_json_file, _require_yes, parse_opts
from .client import core as client_core
from .client import dialer as client_dialer
from .client import nodes as client_nodes
from .client import subscriptions as client_subs
from .client import tproxy as client_tproxy
from .client import tun as client_tun
from .client import webui as client_webui
from .errors import UsageError, ValidationError, XCoreError

CLIENT_NODE_USAGE = """用法: xcore client node add (--link-file <文件> | --link <链接> |
        --outbound-file <服务端outbound.json> | --protocol P --address A
        --port N [--credential-file <文件>] [传输/安全参数]) [--name 名称]
链接含凭据，优先 --link-file；手动凭据只经 --credential-file。
传输参数: --transport --security --sni --path --host --service-name
  --xhttp-mode --flow --method --public-key --short-id --encryption-file"""

CLIENT_NODE_VALUE_OPTS = {
    "--link", "--link-file", "--outbound-file", "--name", "--protocol",
    "--address", "--port", "--credential-file", "--encryption-file",
    "--transport", "--security", "--sni", "--path", "--host",
    "--service-name", "--xhttp-mode", "--flow", "--method",
    "--public-key", "--short-id", "--mldsa65-verify", "--ech",
    "--fingerprint", "--username", "--test-url",
}


def client_cmd(argv, yes, dry_run=False):
    if not argv:
        raise UsageError(
            "用法: xcore client node|subscription|service|inbound|"
            "routing|dns|webui|tun|tproxy|dialer ...", code="MISSING_PARAM")
    domain, rest = argv[0], argv[1:]
    if domain == "node":
        return client_node_cmd(rest, yes)
    if domain == "subscription":
        return client_subscription_cmd(rest, yes)
    if domain == "service":
        if not rest:
            raise UsageError(
                "用法: xcore client service start|stop|restart|status|logs",
                code="MISSING_PARAM")
        action = rest[0]
        if action == "status":
            result = client_core.service_status()
            if result.get("active") is False:
                raise XCoreError("客户端服务未运行",
                                 code="SERVICE_INACTIVE", detail=result)
            return result
        if action == "logs":
            return client_core.service_logs()
        if action in ("start", "stop", "restart"):
            return client_core.service_action(action)
        raise UsageError(f"未知 service 子命令: {action}",
                         code="UNKNOWN_COMMAND")
    if domain in ("inbound", "routing", "dns"):
        return client_settings_cmd(domain, rest, yes)
    if domain == "webui":
        return client_webui_cmd(rest, yes)
    if domain == "tun":
        return client_tun_cmd(rest, yes)
    if domain == "tproxy":
        return client_tproxy_cmd(rest, yes)
    if domain == "dialer":
        return client_dialer_cmd(rest, yes)
    raise UsageError(f"未知 client 子命令: {domain}",
                     code="UNKNOWN_COMMAND")


def client_node_cmd(argv, yes):
    if not argv:
        raise UsageError(
"用法: xcore client node add|del|list|show|rename|switch|test|browser",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    if action == "add":
        if rest and rest[0] in ("--help", "-h"):
            print(CLIENT_NODE_USAGE)
            return {"usage": True}
        opts, pos = parse_opts(rest, CLIENT_NODE_VALUE_OPTS)
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        sources = [k for k in ("link", "link_file", "outbound_file",
                               "protocol") if opts.get(k)]
        if not sources:
            raise UsageError(
                "缺少节点来源: --link-file/--link/--outbound-file/"
                "--protocol 手动参数", code="MISSING_PARAM")
        if len(sources) > 1:
            raise UsageError("节点来源只能选一种", code="PARAM_CONFLICT")
        if opts.get("link_file"):
            result = client_nodes.add_link_file(opts["link_file"],
                                                opts.get("name"))
            return (result, 5) if result.get("partial") else result
        if opts.get("link"):
            return client_nodes.add_link(opts["link"], opts.get("name"))
        if opts.get("outbound_file"):
            return client_nodes.add_outbound_file(opts["outbound_file"],
                                                  opts.get("name"))
        return client_nodes.add_manual(opts)
    if action == "list":
        return {"nodes": client_nodes.list_nodes(),
                "current_node_id": client_core.current_node_id()}
    if action in ("show", "del", "rename", "switch", "test"):
        opts, pos = parse_opts(rest, CLIENT_NODE_VALUE_OPTS,
                               {"--all", "--no-verify", "--fast"})
        if action == "test":
            result = client_nodes.test_nodes(
                node_id=pos[0] if pos else None,
                test_all=bool(opts.get("all")),
                test_url=opts.get("test_url"),
                fast=bool(opts.get("fast")))
            return (result, 5) if result["failed"] and result["ok"] else \
                (result, 1) if result["failed"] else result
        if not pos:
            raise UsageError("缺少节点 id", code="MISSING_PARAM")
        node_id = pos[0]
        if action == "show":
            return {"node": client_nodes.show_node(node_id)}
        if action == "del":
            _require_yes(yes, "删除客户端节点")
            return client_nodes.delete_node(node_id)
        if action == "rename":
            return client_nodes.rename_node(node_id, opts.get("name"))
        return client_nodes.switch_node(
            node_id, verify=not opts.get("no_verify"))
    if action == "browser":
        if len(rest) != 2 or rest[1] not in ("on", "off", "auto"):
            raise UsageError(
                "用法: xcore client node browser <id> on|off|auto",
                code="MISSING_PARAM")
        return client_dialer.set_node_browser(rest[0], rest[1])
    raise UsageError(f"未知 node 子命令: {action}", code="UNKNOWN_COMMAND")


def client_subscription_cmd(argv, yes):
    if not argv:
        raise UsageError(
            "用法: xcore client subscription add|list|update|del",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    if action == "list":
        return {"subscriptions": client_subs.list_subscriptions()}
    opts, pos = parse_opts(rest, {"--url-file", "--file", "--name"},
                           {"--keep-nodes"})
    if action == "add":
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        result = client_subs.add_subscription(
            url_file=opts.get("url_file"), file=opts.get("file"),
            name=opts.get("name"))
        return (result, 5) if result.get("partial") or result.get("parse_errors") or result.get("config_errors") else result
    if action in ("update", "refresh"):
        if not pos:
            raise UsageError("缺少订阅 id", code="MISSING_PARAM")
        result = client_subs.update_subscription(pos[0])
        return (result, 5) if result.get("partial") or result.get("parse_errors") or result.get("config_errors") else result
    if action == "del":
        if not pos:
            raise UsageError("缺少订阅 id", code="MISSING_PARAM")
        _require_yes(yes, "删除订阅")
        return client_subs.delete_subscription(
            pos[0], keep_nodes=bool(opts.get("keep_nodes")))
    raise UsageError(f"未知 subscription 子命令: {action}",
                     code="UNKNOWN_COMMAND")


def client_settings_cmd(domain, argv, yes):
    if not argv:
        raise UsageError(f"用法: xcore client {domain} show|set",
                         code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    settings = client_core.get_settings()
    if action == "show":
        return {domain: settings[domain]}
    if action != "set":
        raise UsageError(f"未知 {domain} 子命令: {action}",
                         code="UNKNOWN_COMMAND")
    if domain == "inbound":
        opts, pos = parse_opts(
            rest, {"--listen", "--socks-port", "--http-port"},
            {"--lan", "--no-http", "--no-socks", "--udp", "--no-udp"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        inbound = dict(settings["inbound"])
        if opts.get("lan"):
            _require_yes(yes, "本地入口开放局域网监听（0.0.0.0）")
            inbound["listen"] = "0.0.0.0"
        if opts.get("listen"):
            if opts["listen"] not in ("127.0.0.1", "::1") and not yes \
                    and not sys.stdin.isatty():
                raise UsageError("非回环监听须 --yes 确认",
                                 code="NEED_YES")
            inbound["listen"] = opts["listen"]
        for key, opt in (("socks_port", "socks_port"),
                         ("http_port", "http_port")):
            if opts.get(opt):
                port = int(opts[opt])
                if not (1024 <= port <= 65535):
                    raise ValidationError(
                        f"入口端口须在 1024-65535: {port}",
                        code="BAD_PORT")
                inbound[key] = port
        if opts.get("no_http"):
            inbound["http_port"] = None
        if opts.get("no_socks"):
            inbound["socks_port"] = None
        if not inbound.get("socks_port") and not inbound.get("http_port"):
            raise ValidationError("SOCKS 与 HTTP 入口不能同时关闭",
                                  code="BAD_INBOUND")
        if inbound.get("socks_port") and inbound.get("http_port") and \
                inbound["socks_port"] == inbound["http_port"]:
            raise ValidationError("SOCKS 与 HTTP 入口端口不能相同",
                                  code="BAD_INBOUND")
        if opts.get("udp"):
            inbound["udp"] = True
        if opts.get("no_udp"):
            inbound["udp"] = False
        settings["inbound"] = inbound
    elif domain == "routing":
        opts, pos = parse_opts(rest, {"--mode", "--domain-strategy",
                                      "--rules-file"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        if not opts:
            raise UsageError("缺少参数 --mode/--domain-strategy/"
                             "--rules-file", code="MISSING_PARAM")
        if opts.get("mode"):
            if opts["mode"] not in ("proxy", "direct", "rule"):
                raise ValidationError(
                    f"路由模式只接受 proxy|direct|rule: {opts['mode']}",
                    code="BAD_ROUTING_MODE")
            settings["routing"]["mode"] = opts["mode"]
        if opts.get("domain_strategy"):
            settings["routing"]["domain_strategy"] = \
                opts["domain_strategy"]
        if opts.get("rules_file"):
            rules = _read_json_file(opts["rules_file"], "路由规则")
            if not isinstance(rules, list):
                raise UsageError("路由规则文件须为 JSON 数组",
                                 code="BAD_JSON")
            settings["routing"]["rules"] = rules
    else:  # dns
        opts, pos = parse_opts(rest, {"--servers", "--query-strategy"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        if not opts:
            raise UsageError("缺少参数 --servers/--query-strategy",
                             code="MISSING_PARAM")
        if opts.get("servers"):
            servers = [s.strip() for s in opts["servers"].split(",")
                       if s.strip()]
            if not servers:
                raise UsageError("--servers 不能为空", code="MISSING_PARAM")
            settings["dns"]["servers"] = servers
        if opts.get("query_strategy"):
            if opts["query_strategy"] not in (
                    "UseIP", "UseIPv4", "UseIPv6"):
                raise ValidationError(
                    "query-strategy 只接受 UseIP|UseIPv4|UseIPv6",
                    code="BAD_DNS")
            settings["dns"]["query_strategy"] = opts["query_strategy"]
    if domain == "inbound" and paths.service_mode() == "systemd":
        # 端口占用预检：避免改配置后服务 crash-loop 才回滚。
        # 当前自身入口端口不变时允许（监听者就是本客户端）。
        old_inbound = client_core.get_settings()["inbound"]
        own_ports = {old_inbound.get("socks_port"),
                     old_inbound.get("http_port")}
        for key in ("socks_port", "http_port"):
            port = settings["inbound"].get(key)
            if port and port not in own_ports and \
                    service.port_listening(port):
                raise ValidationError(
                    f"本地入口端口已被占用: {port}（未修改配置）",
                    code="PORT_IN_USE", detail={"port": port, "field": key})
    node_id = client_core.current_node_id()
    node = client_core.get_node(node_id) if node_id else None
    result = client_core.apply(node=node, settings=settings,
                               label=f"client {domain} set")
    return {domain: settings[domain], "health": result["health"]}



def client_tun_cmd(argv, yes):
    if not argv:
        raise UsageError(
            "用法: xcore client tun enable [--ipv6 on|off] [--persist] "
            "[--confirm-minutes N] | disable | status | confirm",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    action = {"start": "enable", "stop": "disable"}.get(action, action)
    if action == "status":
        if rest:
            raise UsageError(f"未知参数: {rest[0]}",
                             code="UNKNOWN_OPTION")
        result = client_tun.status()
        if result.get("warning"):
            raise XCoreError(result["warning"], code="TUN_UNHEALTHY",
                             detail=result)
        return result
    if action == "confirm":
        if rest:
            raise UsageError(f"未知参数: {rest[0]}",
                             code="UNKNOWN_OPTION")
        return client_tun.confirm()
    if action == "reconcile":
        # ExecStartPre 内部自检（boot 非 persist 关闭/确认超时/残留清理）
        return client_tun.reconcile()
    if action == "disable":
        opts, pos = parse_opts(rest, set(), {"--expired"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}",
                             code="UNKNOWN_OPTION")
        return client_tun.disable(
            reason="confirm-expired" if opts.get("expired") else "manual")
    if action == "enable":
        opts, pos = parse_opts(
            rest, {"--ipv6", "--confirm-minutes"}, {"--persist"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}",
                             code="UNKNOWN_OPTION")
        if opts.get("ipv6") not in (None, "on", "off"):
            raise UsageError("--ipv6 只能是 on|off", code="BAD_PARAM")
        confirm_minutes = client_tun.DEFAULT_CONFIRM_MINUTES
        if opts.get("confirm_minutes") is not None:
            try:
                confirm_minutes = int(opts["confirm_minutes"])
            except ValueError:
                raise UsageError("--confirm-minutes 不是数字",
                                 code="BAD_PARAM")
        _require_yes(yes, "启用 TUN 全局接管网络")
        return client_tun.enable(
            ipv6=opts.get("ipv6"), persist=bool(opts.get("persist")),
            confirm_minutes=confirm_minutes)
    raise UsageError(f"未知 tun 子命令: {action}",
                     code="UNKNOWN_COMMAND")

def client_webui_cmd(argv, yes):
    if not argv:
        raise UsageError(
            "用法: xcore client webui start|stop|restart|status|logs "
            "[--host <addr>] [--port <port>]",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    action = {"enable": "start", "disable": "stop"}.get(action, action)
    opts, pos = parse_opts(rest, {"--host", "--port"})
    if pos:
        raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
    port = None
    if opts.get("port") is not None:
        try:
            port = int(opts["port"])
        except ValueError:
            raise UsageError("--port 不是数字", code="BAD_PORT")
    host = opts.get("host")
    if action in ("start", "restart"):
        if host and host not in client_webui.LOOPBACK:
            _require_yes(yes, f"Web UI 对外监听 {host}（非回环）")
        fn = client_webui.start if action == "start" \
            else client_webui.restart
        return fn(host=host, port=port)
    if action == "stop":
        return client_webui.stop()
    if action == "status":
        result = client_webui.status()
        if not result["deployed"]:
            raise XCoreError("私有 Web UI 资产未部署",
                             code="WEBUI_ASSET_MISSING", detail=result)
        if not result["active"]:
            raise XCoreError("Web UI 未运行", code="SERVICE_INACTIVE",
                             detail=result)
        return result
    if action == "logs":
        return client_webui.logs()
    raise UsageError(f"未知 webui 子命令: {action}",
                     code="UNKNOWN_COMMAND")


def client_tproxy_cmd(argv, yes):
    if not argv:
        raise UsageError(
            "用法: xcore client tproxy enable [--ipv6 on|off] "
            "[--persist] [--port N] [--confirm-minutes N] | "
            "disable | status | confirm",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    action = {"start": "enable", "stop": "disable"}.get(action, action)
    if action == "status":
        if rest:
            raise UsageError(f"未知参数: {rest[0]}",
                             code="UNKNOWN_OPTION")
        result = client_tproxy.status()
        if result.get("warning"):
            raise XCoreError(result["warning"],
                             code="TPROXY_UNHEALTHY", detail=result)
        return result
    if action == "confirm":
        if rest:
            raise UsageError(f"未知参数: {rest[0]}",
                             code="UNKNOWN_OPTION")
        return client_tproxy.confirm()
    if action == "reconcile":
        return client_tproxy.reconcile()
    if action == "disable":
        opts, pos = parse_opts(rest, set(), {"--expired"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}",
                             code="UNKNOWN_OPTION")
        return client_tproxy.disable(
            reason="confirm-expired" if opts.get("expired") else "manual")
    if action == "enable":
        opts, pos = parse_opts(
            rest, {"--ipv6", "--confirm-minutes", "--port"},
            {"--persist"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}",
                             code="UNKNOWN_OPTION")
        if opts.get("ipv6") not in (None, "on", "off"):
            raise UsageError("--ipv6 只能是 on|off", code="BAD_PARAM")
        confirm_minutes = client_tproxy.DEFAULT_CONFIRM_MINUTES
        port = client_tproxy.TPROXY_PORT
        try:
            if opts.get("confirm_minutes") is not None:
                confirm_minutes = int(opts["confirm_minutes"])
            if opts.get("port") is not None:
                port = int(opts["port"])
        except ValueError:
            raise UsageError("--confirm-minutes/--port 不是数字",
                             code="BAD_PARAM")
        _require_yes(yes, "启用 TPROXY 全局接管网络")
        return client_tproxy.enable(
            ipv6=opts.get("ipv6"), persist=bool(opts.get("persist")),
            confirm_minutes=confirm_minutes, port=port)
    raise UsageError(f"未知 tproxy 子命令: {action}",
                     code="UNKNOWN_COMMAND")


def client_dialer_cmd(argv, yes):
    if not argv:
        raise UsageError(
            "用法: xcore client dialer enable|disable|status",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    action = {"start": "enable", "stop": "disable"}.get(action, action)
    if action == "enable":
        from .cli_common import parse_opts as _po
        opts, pos = _po(rest, {"--doh", "--host-map"}, {"--no-host-map"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        host_map = None
        if opts.get("no_host_map"):
            host_map = {}  # 清除 host-map，回到真 ECH 默认路径
        if opts.get("host_map"):
            host_map = {}
            for pair in opts["host_map"].split(","):
                domain, _, ip = pair.partition("=")
                if not domain or not ip:
                    raise UsageError("--host-map 形如 域名=IP[,域名=IP]",
                                     code="BAD_PARAM")
                host_map[domain] = ip
        return client_dialer.enable(doh=opts.get("doh"),
                                     host_map=host_map)
    if rest:
        raise UsageError(f"未知参数: {rest[0]}", code="UNKNOWN_OPTION")
    if action == "status":
        return client_dialer.status()
    if action == "disable":
        return client_dialer.disable()
    if action == "run-browser":
        return client_dialer.run_browser()
    raise UsageError(f"未知 dialer 子命令: {action}",
                     code="UNKNOWN_COMMAND")
