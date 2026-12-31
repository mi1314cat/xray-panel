"""server 子命令分派：node/preset/batch/cert/nginx/share/fallback/
landing/outbound/routing/dns/service。自 cli.py 逐字拆出，语义不变；
对外仍经 cli.py 汇出（server_cmd 等原名可从 xcore.cli 取得）。
"""
import sys

from . import cert, nginx_insert, paths, pipeline, presets, service, state
from .cli_common import (NODE_FLAG_OPTS, NODE_VALUE_OPTS, _normalize_node_opts,
                         _read_json_file, _require_yes, parse_opts)
from .errors import UsageError, XCoreError
from .server import batch as server_batch
from .server import fallback as server_fallback
from .server import landing as server_landing
from .server import nodes as server_nodes
from .server import settings as server_settings
from .server import share as server_share
from .server import warp as server_warp

NODE_ADD_USAGE = """用法: xcore server node add (--preset <档位> | --protocol P --transport T --security S) [参数]
参数: --name --port --listen --domain --public-host --sni
      --cert-file --key-file --reality-target --server-names a,b
      --path --host --service-name --xhttp-mode --flow --method
      --entry direct|nginx|tls-fallback --external-port --cdn|--no-cdn --ech
直连产物 server 用公网 IP+节点端口、SNI 保留证书域名（域名经 CDN
代理时非标端口不转发）；--cdn 才是隧道域名+--external-port(443)。
TLS 证书须与 SNI 匹配，不匹配自动选对证书或明确报错。mod 清除：
--public-host "" --host "" --external-port 0 --no-cdn。
      --mldsa65 --vless-encryption|--no-vless-encryption（VLESS 默认开
      ENC，回落档互斥关） --fallbacks --auth|--no-auth
高级可选（默认官方推荐，可改）：--fingerprint --spider-x --alpn
      --tls-min-version/--tls-max-version/--cipher-suites
      --xhttp-padding/--xhttp-xmux-max-concurrency
      --xhttp-download-address/--xhttp-download-port（上下行分离）
      --grpc-authority --ws-heartbeat-period --early-data
      --hy-congestion/--hy-up-mbps/--hy-down-mbps 等，全表见
      docs/integration.md §14。
默认监听只是默认值，--listen 可改；无认证 socks/http 改公网须全局 --yes。
密钥由程序生成，不接受命令行传入。entry=nginx 只建回环节点，
Nginx location 插入须另行显式执行 server nginx insert（可先 --dry-run 预览）。
entry=tls-fallback/--fallbacks 为 8443 真回落（默认端口 8443，
landing 自动拉起）；Nginx 插入档无回落语义。"""


def server_cmd(argv, yes, dry_run=False):
    if not argv:
        raise UsageError(
            "用法: xcore server node|preset|batch|cert|nginx|share|"
            "fallback|landing|outbound|routing|dns|warp|service ...",
            code="MISSING_PARAM")
    domain, rest = argv[0], argv[1:]
    if domain == "preset":
        if not rest:
            raise UsageError("用法: xcore server preset list|show <档位>",
                             code="MISSING_PARAM")
        if rest[0] == "list":
            return {"presets": presets.list_presets()}
        if rest[0] == "show":
            if len(rest) < 2:
                raise UsageError("缺少档位名", code="MISSING_PARAM")
            p = presets.get_preset(rest[1])
            if not p:
                from .errors import NotFoundError
                raise NotFoundError(f"预置档位不存在: {rest[1]}",
                                    code="PRESET_NOT_FOUND")
            return {"preset": p}
        raise UsageError(f"未知 preset 子命令: {rest[0]}", code="UNKNOWN_COMMAND")
    if domain == "service":
        if not rest:
            raise UsageError("用法: xcore server service start|stop|restart|status|logs",
                             code="MISSING_PARAM")
        action = rest[0]
        fn = {"start": service.start, "stop": service.stop,
              "restart": service.restart, "status": service.status,
              "logs": service.logs}.get(action)
        if not fn:
            raise UsageError(f"未知 service 子命令: {action}",
                             code="UNKNOWN_COMMAND")
        result = fn()
        if action == "status" and result.get("active") is False:
            raise XCoreError("服务端服务未运行", code="SERVICE_INACTIVE",
                             detail=result)
        return result
    if domain == "node":
        return node_cmd(rest, yes)
    if domain == "batch":
        if not rest or rest[0] != "add":
            raise UsageError(
                "用法: xcore server batch add --all-public | --presets a,b"
                " | --tier core,cdn | --exposure public,cdn [公共参数]"
                " [--dry-run 预览清单与端口]",
                code="MISSING_PARAM")
        opts, pos = parse_opts(
            rest[1:],
            NODE_VALUE_OPTS | {"--presets", "--name-prefix", "--tier",
                               "--exposure"},
            NODE_FLAG_OPTS | {"--all-public"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        opts = _normalize_node_opts(opts)
        opts["yes"] = yes
        opts["dry_run"] = dry_run
        return server_batch.batch_add(opts)
    if domain == "cert":
        return cert_cmd(rest, yes)
    if domain == "nginx":
        return nginx_cmd(rest, yes, dry_run)
    if domain == "share":
        return share_cmd(rest, yes)
    if domain == "fallback":
        return fallback_cmd(rest, yes)
    if domain == "landing":
        return landing_cmd(rest, yes)
    if domain in ("outbound", "routing", "dns"):
        return settings_cmd(domain, rest, yes)
    if domain == "warp":
        return warp_cmd(rest, yes)
    raise UsageError(f"未知 server 子命令: {domain}", code="UNKNOWN_COMMAND")


def fallback_cmd(argv, yes):
    if not argv:
        raise UsageError(
            "用法: xcore server fallback enable|disable|status [--node <id>]",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    opts, pos = parse_opts(rest, {"--node"})
    node_id = opts.get("node") or (pos[0] if pos else None)
    if action == "status":
        if pos and not opts.get("node"):
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        return server_fallback.status()
    action = {"start": "enable", "stop": "disable"}.get(action, action)
    if action in ("enable", "disable"):
        if not node_id:
            raise UsageError("缺少必填参数 --node <id>", code="MISSING_PARAM")
        fn = server_fallback.enable if action == "enable" \
            else server_fallback.disable
        return fn(node_id)
    raise UsageError(f"未知 fallback 子命令: {action}",
                     code="UNKNOWN_COMMAND")


def landing_cmd(argv, yes):
    if not argv:
        raise UsageError(
            "用法: xcore server landing start|stop|restart|status|set-port",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    action = {"enable": "start", "disable": "stop"}.get(action, action)
    opts, pos = parse_opts(rest, {"--port", "--template"}, {"--force"})
    if pos and action != "set-port":
        raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
    if action == "start":
        return server_landing.start(template=opts.get("template"))
    if action == "restart":
        return server_landing.restart(template=opts.get("template"))
    if action == "stop":
        if opts.get("force"):
            _require_yes(yes, "强关仍被回落节点引用的 landing")
        return server_landing.stop(force=bool(opts.get("force")))
    if action == "status":
        result = server_landing.status()
        if not result["health"]["marker_ok"]:
            raise XCoreError("landing 未运行或页面标记不正确",
                             code="LANDING_UNHEALTHY", detail=result)
        return result
    if action == "set-port":
        new_port = opts.get("port") or (pos[0] if pos else None)
        if not new_port:
            raise UsageError("缺少必填参数 --port <新端口>",
                             code="MISSING_PARAM")
        _require_yes(yes, "landing 改端口事务（同步全部回落节点）")
        return server_fallback.set_landing_port(new_port)
    raise UsageError(f"未知 landing 子命令: {action}",
                     code="UNKNOWN_COMMAND")


def cert_cmd(argv, yes):
    """证书只有两类：查找服务器已有证书、自签证书（无 ACME 申请）。"""
    if not argv:
        raise UsageError("用法: xcore server cert list|check|self-signed",
                         code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    opts, pos = parse_opts(rest, {"--domain", "--cert-file", "--key-file",
                                  "--days", "--force"})
    if pos:
        raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
    if action == "list":
        return cert.list_certs()
    if action == "check":
        return cert.check_cert(domain=opts.get("domain"),
                               cert_file=opts.get("cert_file"),
                               key_file=opts.get("key_file"))
    if action == "self-signed":
        if not opts.get("domain"):
            raise UsageError("缺少必填参数 --domain", code="MISSING_PARAM")
        return cert.self_signed_cert(
            opts["domain"],
            days=int(opts["days"]) if opts.get("days") else 3650,
            force=bool(opts.get("force")) or yes)
    raise UsageError(f"未知 cert 子命令: {action}"
                     "（证书只有查找已有与自签，无申请/续期）",
                     code="UNKNOWN_COMMAND")


def nginx_cmd(argv, yes, dry_run):
    if not argv:
        raise UsageError("用法: xcore server nginx insert|remove|list|check",
                         code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    opts, pos = parse_opts(
        rest, {"--node", "--domain", "--path", "--port", "--transport",
               "--container", "--file"},
        {"--prune"})
    if pos:
        raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
    common = {"container": opts.get("container"), "file": opts.get("file")}
    if action == "list":
        return nginx_insert.list_inserts(**common)
    if action == "check":
        live_tags = []
        for n in state.list_nodes():
            if n.get("entry") == "nginx":
                d = n.get("meta", {}).get("domain")
                p = n.get("transport_params", {}).get("path")
                if d and p:
                    live_tags.append(f"{d}|{p}")
        if opts.get("prune"):
            _require_yes(yes, "清理 Nginx 孤儿标记段")
        return nginx_insert.check(live_tags=live_tags,
                                  prune=bool(opts.get("prune")), **common)
    if action in ("insert", "remove"):
        domain, path, port, transport = (opts.get("domain"), opts.get("path"),
                                         opts.get("port"),
                                         opts.get("transport"))
        if opts.get("node"):
            node = state.get_node(opts["node"])  # 不存在 -> 4
            domain = domain or node.get("meta", {}).get("domain")
            path = path or node.get("transport_params", {}).get("path")
            port = port or node.get("port")
            transport = transport or node.get("transport")
        if not domain or not path:
            raise UsageError("缺少必填参数 --domain/--path（或 --node <id>）",
                             code="MISSING_PARAM")
        if action == "insert":
            if not port:
                raise UsageError("缺少必填参数 --port（或 --node <id>）",
                                 code="MISSING_PARAM")
            # 显式启用 + 预览：真实插入无 TTY 必须 --yes，--dry-run 只出 diff
            if not dry_run:
                _require_yes(yes, "向现有 Nginx 站点插入 location")
            return nginx_insert.insert(domain, path, int(port),
                                       transport or "xhttp",
                                       dry_run=dry_run, **common)
        if not dry_run:
            _require_yes(yes, "摘除 Nginx 标记段")
        return nginx_insert.remove(domain, path, dry_run=dry_run, **common)
    raise UsageError(f"未知 nginx 子命令: {action}", code="UNKNOWN_COMMAND")


def share_cmd(argv, yes):
    if not argv:
        raise UsageError(
            "用法: xcore server share create|list|revoke|export|service",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    if action == "service":
        if not rest:
            raise UsageError("用法: xcore server share service start|stop|status",
                             code="MISSING_PARAM")
        rest[0] = {"enable": "start", "disable": "stop"}.get(
            rest[0], rest[0])
        fn = {"start": server_share.start, "stop": server_share.stop,
              "status": server_share.status}.get(rest[0])
        if not fn:
            raise UsageError(f"未知 share service 子命令: {rest[0]}",
                             code="UNKNOWN_COMMAND")
        if rest[0] == "start":
            opts, pos = parse_opts(rest[1:], {"--port"})
            if pos:
                raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
            result = fn(explicit_port=opts.get("port"))
        else:
            if len(rest) > 1:
                raise UsageError(f"未知参数: {rest[1]}", code="UNKNOWN_OPTION")
            result = fn()
        if rest[0] == "status" and result.get("active") is False:
            raise XCoreError("分享服务未运行", code="SERVICE_INACTIVE",
                             detail=result)
        return result
    opts, pos = parse_opts(rest, {"--nodes", "--ttl-hours", "--max-uses",
                                  "--name", "--format", "--id"})
    if action == "create":
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        node_ids = ([state.get_node(s.strip())["id"]
                     for s in opts["nodes"].split(",") if s.strip()]
                    if opts.get("nodes") else None)
        try:
            ttl_hours = float(opts["ttl_hours"]) if opts.get("ttl_hours") else None
            max_uses = int(opts["max_uses"]) if opts.get("max_uses") else None
        except ValueError:
            raise UsageError("--ttl-hours/--max-uses 必须是数字",
                             code="BAD_NUMBER")
        return server_share.create_share(
            node_ids=node_ids, ttl_hours=ttl_hours, max_uses=max_uses,
            name=opts.get("name"), fmt=opts.get("format") or "base64")
    if action == "list":
        return {"shares": server_share.list_shares()}
    if action == "revoke":
        share_id = opts.get("id") or (pos[0] if pos else None)
        if not share_id:
            raise UsageError("缺少分享 id", code="MISSING_PARAM")
        _require_yes(yes, "吊销分享")
        return server_share.revoke_share(share_id)
    if action == "export":
        node_ids = ([s.strip() for s in opts["nodes"].split(",") if s.strip()]
                    if opts.get("nodes") else None)
        return server_share.export_share(
            id_or_token=opts.get("id") or (pos[0] if pos else None),
            fmt=opts.get("format") or "base64", node_ids=node_ids)
    raise UsageError(f"未知 share 子命令: {action}", code="UNKNOWN_COMMAND")


def _apply_settings_change(fn, label):
    """settings 写操作走管线落盘；管线失败恢复 settings.json 原文。"""
    settings_file = paths.server_root() / "settings.json"
    before = settings_file.read_bytes() if settings_file.exists() else None
    result = fn()
    try:
        applied = pipeline.apply_nodes(state.list_nodes(), label=label)
    except Exception:
        if before is None:
            settings_file.unlink(missing_ok=True)
        else:
            settings_file.write_bytes(before)
        raise
    if isinstance(result, dict):
        result = {**result, "backup_id": applied["backup_id"],
                  "health": applied["health"]}
    return result


def settings_cmd(domain, argv, yes):
    if not argv:
        raise UsageError(f"用法: xcore server {domain} ...",
                         code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    if domain == "outbound":
        if action == "list":
            return {"outbounds": server_settings.outbound_list()}
        if action == "add":
            opts, pos = parse_opts(rest, {"--tag", "--protocol",
                                          "--settings-file", "--file"})
            if pos:
                raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
            if opts.get("file"):
                outbound = _read_json_file(opts["file"], "出站")
            else:
                if not opts.get("tag") or not opts.get("protocol"):
                    raise UsageError("缺少必填参数 --tag/--protocol"
                                     "（或 --file <出站JSON>）",
                                     code="MISSING_PARAM")
                outbound = {"tag": opts["tag"], "protocol": opts["protocol"]}
                if opts.get("settings_file"):
                    outbound["settings"] = _read_json_file(
                        opts["settings_file"], "出站 settings")
            return _apply_settings_change(
                lambda: server_settings.outbound_add(outbound),
                "outbound add")
        if action == "del":
            opts, pos = parse_opts(rest, {"--tag"})
            tag = opts.get("tag") or (pos[0] if pos else None)
            if not tag:
                raise UsageError("缺少出站 tag", code="MISSING_PARAM")
            _require_yes(yes, "删除出站")
            return _apply_settings_change(
                lambda: server_settings.outbound_del(tag), "outbound del")
        raise UsageError(f"未知 outbound 子命令: {action}",
                         code="UNKNOWN_COMMAND")
    if domain == "routing":
        if action == "show":
            return server_settings.routing_show()
        if action == "set":
            opts, pos = parse_opts(rest, {"--domain-strategy", "--rules-file",
                                          "--block-private"})
            if pos:
                raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
            rules = (_read_json_file(opts["rules_file"], "路由规则")
                     if opts.get("rules_file") else None)

            def change():
                out = {}
                if opts.get("domain_strategy") or rules is not None:
                    out.update(server_settings.routing_set(
                        domain_strategy=opts.get("domain_strategy"),
                        rules=rules))
                if opts.get("block_private"):
                    val = opts["block_private"].lower()
                    if val not in ("on", "off", "true", "false"):
                        raise UsageError("--block-private 只接受 on|off",
                                         code="BAD_PARAM")
                    enabled = val in ("on", "true")
                    if not enabled:
                        _require_yes(yes, "关闭 Freedom 私网阻断")
                    out.update(server_settings.set_default_block_private(
                        enabled, confirm=not enabled))
                if not out:
                    raise UsageError(
                        "缺少参数 --domain-strategy/--rules-file/--block-private",
                        code="MISSING_PARAM")
                return out
            return _apply_settings_change(change, "routing set")
        raise UsageError(f"未知 routing 子命令: {action}",
                         code="UNKNOWN_COMMAND")
    # dns
    if action == "show":
        return server_settings.dns_show()
    if action == "set":
        opts, pos = parse_opts(rest, {"--servers", "--query-strategy"})
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        if not opts.get("servers") and not opts.get("query_strategy"):
            raise UsageError("缺少参数 --servers/--query-strategy",
                             code="MISSING_PARAM")
        servers = ([s.strip() for s in opts["servers"].split(",") if s.strip()]
                   if opts.get("servers") else None)
        fields = {}
        if opts.get("query_strategy"):
            fields["queryStrategy"] = opts["query_strategy"]
        return _apply_settings_change(
            lambda: server_settings.dns_set(servers=servers, **fields),
            "dns set")
    raise UsageError(f"未知 dns 子命令: {action}", code="UNKNOWN_COMMAND")


def node_cmd(argv, yes):
    if not argv:
        raise UsageError(
            "用法: xcore server node add|mod|del|list|show|rename|set-endpoint",
            code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    if action == "set-endpoint":
        # Argo attach 契约: --name <id> --server <域名> [--sni D] [--port 443]
        opts, pos = parse_opts(rest, {"--name", "--server", "--sni", "--port"})
        node_id = opts.get("name") or (pos[0] if pos else None)
        if not node_id:
            raise UsageError("缺少必填参数 --name <节点id>",
                             code="MISSING_PARAM")
        if not opts.get("server"):
            raise UsageError("缺少必填参数 --server <隧道域名>",
                             code="MISSING_PARAM")
        return server_nodes.set_endpoint(
            node_id, opts["server"], sni=opts.get("sni"),
            port=opts.get("port") or 443)
    if action == "add":
        if rest and rest[0] in ("--help", "-h"):
            print(NODE_ADD_USAGE)
            return {"usage": True}
        opts, pos = parse_opts(rest, NODE_VALUE_OPTS, NODE_FLAG_OPTS)
        if pos:
            raise UsageError(f"未知参数: {pos[0]}", code="UNKNOWN_OPTION")
        opts = _normalize_node_opts(opts)
        opts["yes"] = yes
        return server_nodes.add_node(opts)
    if action == "list":
        return {"nodes": server_nodes.list_nodes()}
    if action in ("show", "del", "rename", "mod"):
        opts, pos = parse_opts(rest, NODE_VALUE_OPTS, NODE_FLAG_OPTS)
        opts = _normalize_node_opts(opts)
        if not pos:
            raise UsageError(f"缺少节点 id", code="MISSING_PARAM")
        node_id = pos[0]
        if action == "show":
            return {"node": server_nodes.show_node(node_id)}
        if action == "del":
            if not yes and not sys.stdin.isatty():
                raise UsageError("删除节点是危险操作，无 TTY 时必须加 --yes",
                                 code="NEED_YES")
            return server_nodes.delete_node(node_id)
        if action == "rename":
            return server_nodes.rename_node(node_id, opts.get("name"))
        opts["yes"] = yes
        return server_nodes.modify_node(node_id, opts)
    raise UsageError(f"未知 node 子命令: {action}", code="UNKNOWN_COMMAND")


WARP_USAGE = ("用法: xcore server warp status|ensure|"
              "mark <node> on|off|domain add|remove|list [域名]|"
              "fail-open on|off|landing-failover on|off|"
              "auto-install on|off|uninstall-check|cleanup")


def _on_off(value, what):
    v = str(value or "").lower()
    if v in ("on", "enable", "enabled", "true", "1", "yes"):
        return True
    if v in ("off", "disable", "disabled", "false", "0", "no"):
        return False
    raise UsageError(f"{what} 只接受 on|off，收到: {value!r}",
                     code="BAD_PARAM")


def warp_cmd(argv, yes):
    """WARP（warp-core 可选增强）：没装时 status 如实报未安装，
    mark on/domain add 触发 ensure（自动装可关，关时明确报错）。"""
    if not argv:
        raise UsageError(WARP_USAGE, code="MISSING_PARAM")
    action, rest = argv[0], argv[1:]
    if action == "status":
        if rest:
            raise UsageError(f"未知参数: {rest[0]}", code="UNKNOWN_OPTION")
        return {"warp": server_warp.status()}
    if action == "ensure":
        if rest:
            raise UsageError(f"未知参数: {rest[0]}", code="UNKNOWN_OPTION")
        return {"warp": server_warp.ensure()}
    if action == "mark":
        if len(rest) != 2:
            raise UsageError("用法: xcore server warp mark <node> on|off",
                             code="MISSING_PARAM")
        return server_warp.mark_node(rest[0], _on_off(rest[1], "mark"))
    if action == "domain":
        if not rest:
            raise UsageError(
                "用法: xcore server warp domain add|remove|list [域名]",
                code="MISSING_PARAM")
        sub, args = rest[0], rest[1:]
        if sub == "list":
            if args:
                raise UsageError(f"未知参数: {args[0]}",
                                 code="UNKNOWN_OPTION")
            return server_warp.domain_list()
        if sub in ("add", "remove", "del"):
            if len(args) != 1:
                raise UsageError(
                    f"用法: xcore server warp domain {sub} <域名>",
                    code="MISSING_PARAM")
            fn = server_warp.domain_add if sub == "add" \
                else server_warp.domain_remove
            return fn(args[0])
        raise UsageError(f"未知 warp domain 子命令: {sub}",
                         code="UNKNOWN_COMMAND")
    if action in ("fail-open", "landing-failover", "auto-install"):
        if len(rest) != 1:
            raise UsageError(f"用法: xcore server warp {action} on|off",
                             code="MISSING_PARAM")
        return server_warp.set_switch(action.replace("-", "_"),
                                      _on_off(rest[0], action))
    if action == "uninstall-check":
        if rest:
            raise UsageError(f"未知参数: {rest[0]}", code="UNKNOWN_OPTION")
        result = server_warp.uninstall_check()
        # 有引用退出 1 供卸载脚本门禁；无引用 0
        return result, 0 if result["can_uninstall"] else 1
    if action == "cleanup":
        if rest:
            raise UsageError(f"未知参数: {rest[0]}", code="UNKNOWN_OPTION")
        _require_yes(yes, "清理全部 WARP 引用回直连")
        return server_warp.cleanup_references()
    raise UsageError(f"未知 warp 子命令: {action}\n{WARP_USAGE}",
                     code="UNKNOWN_COMMAND")
