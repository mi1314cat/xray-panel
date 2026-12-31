"""交互菜单：分类子菜单（服务端/客户端/系统）。

菜单只展示状态、收集参数、做危险操作确认，调用与 CLI 相同的核心函数
（设计 §2.3）；不实现任何业务逻辑。每项标注等价 CLI 命令，映射表见
docs/menu-cli-map.md。旧版扁平 1-16 编号已重排为分类子菜单，全部旧功能
仍可达（见映射表）。所有输入统一经 _ask，EOF 立即退出整个菜单；
无效选择只提示不崩溃；核心函数抛错只报告并回到当前子菜单。
"""
import json
import sys

from . import cert, kernel, nginx_insert, presets, service, state
from .errors import XCoreError
from .server import batch as server_batch
from .server import fallback as server_fallback
from .server import landing as server_landing
from .server import nodes as server_nodes
from .server import settings as server_settings
from .server import share as server_share
from .server import warp as server_warp
from .client import core as client_core
from .client import nodes as client_nodes
from .client import subscriptions as client_subs
from .client import dialer as client_dialer
from .client import tproxy as client_tproxy
from .client import tun as client_tun
from .client import webui as client_webui


class _MenuExit(Exception):
    """EOF：立即退出整个菜单（不是回到上一级）。"""


def _ask(prompt):
    try:
        return input(prompt).strip()
    except EOFError:
        raise _MenuExit from None


def _confirm(what):
    """危险操作菜单内确认：须输入 yes，其余视为取消。"""
    if _ask(f"确认{what}？输入 yes 继续: ") != "yes":
        print("已取消", file=sys.stderr)
        return False
    return True


def _dump(data):
    print(json.dumps(data, ensure_ascii=False, indent=2, default=str))


def _ask_int(prompt, what):
    """可选整数参数：回车返回 None，非数字报错并返回 False（取消本次）。"""
    raw = _ask(prompt)
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        print(f"{what}不是数字: {raw}", file=sys.stderr)
        return False


# ---------------------------------------------------------------- 状态头

def _print_status():
    try:
        print(f"内核: {kernel.current_version() or '未安装'}")
        print(f"服务端服务: {service.status()}")
        print(f"节点数: {len(state.list_nodes())}")
    except Exception as e:  # noqa: BLE001
        print(f"服务端状态查询失败: {e}")
    try:
        print(f"客户端: 节点 {len(client_core.list_nodes())} "
              f"当前 {client_core.current_node_id() or '未选'} "
              f"服务 {client_core.service_status()}")
    except Exception as e:  # noqa: BLE001
        print(f"客户端状态查询失败: {e}")
    try:
        fb = server_fallback.health()
        print(f"landing: 端口 {fb['landing']['port']} "
              f"健康={fb['landing']['health']['marker_ok']}；"
              f"回落: 启用={fb['enabled']} 三件套={fb['trio']}")
    except Exception as e:  # noqa: BLE001
        print(f"landing/回落状态查询失败: {e}")


# ---------------------------------------------------------------- 服务端

def _preset_lines():
    return presets.list_presets()


def _print_presets():
    for i, p in enumerate(_preset_lines(), 1):
        mark = "推荐" if p.get("recommended") else p.get("tier", "")
        enc = " ENC默认开" if p.get("vless_encryption") else (
            " ENC关(回落互斥)" if p.get("fallbacks")
            and p["protocol"] == "vless" else "")
        print(f"{i}) {p['name']}  {p['title']}  "
              f"[{mark}/{p.get('exposure', '')} 默认监听 "
              f"{p.get('default_listen', '')}{enc}] {p['scene']}")
        if p.get("risk"):
            print(f"    风险: {p['risk']}")


def _collect_requires(preset_list):
    """按所选档位的 requires 收集必要参数（与 CLI 参数同名）。"""
    needed = []
    for p in preset_list:
        for key in p.get("requires") or []:
            if key not in needed:
                needed.append(key)
    prompts = {
        "domain": "域名 --domain: ",
        "cert_file": "证书文件 --cert-file: ",
        "key_file": "私钥文件 --key-file: ",
        "reality_target": "REALITY 目标 --reality-target: ",
        "server_names": "serverNames（逗号分隔）--server-names: ",
    }
    args = {}
    for key in needed:
        value = _ask(prompts.get(key, f"{key}: "))
        if value:
            args[key] = value
    return args


def _server_node_list():
    for n in server_nodes.list_nodes():
        print(f"{n['id']}  {n['name']}  {n['protocol']}/"
              f"{n['transport']}/{n['security']}  :{n['port']}")


def _server_node_add():
    _print_presets()
    choice = _ask("选择档位编号或档位名（回车取消）: ")
    if not choice:
        return
    plist = _preset_lines()
    preset = None
    if choice.isdigit() and 1 <= int(choice) <= len(plist):
        preset = plist[int(choice) - 1]
    else:
        preset = presets.get_preset(choice)
    if not preset:
        print(f"未知档位: {choice}", file=sys.stderr)
        return
    args = {"preset": preset["name"]}
    args.update(_collect_requires([preset]))
    name = _ask("节点名 --name（回车自动）: ")
    if name:
        args["name"] = name
    port = _ask_int("端口 --port（回车自动分配，>=1024）: ", "端口")
    if port is False:
        return
    if port is not None:
        args["port"] = port
    public_host = _ask("公网地址 --public-host（回车=自动探测公网IP，域名仅作证书/SNI）: ")
    if public_host:
        args["public_host"] = public_host
    # 默认监听只是默认值，用户可改（含回环档改公网）
    listen = _ask(f"监听地址 --listen（回车用默认 "
                  f"{preset.get('default_listen', '0.0.0.0')}；"
                  "0.0.0.0=公网 127.0.0.1=回环）: ")
    if listen:
        args["listen"] = listen
    if preset.get("vless_encryption"):
        off = _ask("ENC（VLESS Encryption 后量子加密）默认开，"
                   "输入 off 关闭（回车保持开）: ")
        if off.lower() == "off":
            args["vless_encryption"] = False
    if preset.get("risk"):
        print(f"风险提示: {preset['risk']}")
    if not _confirm(f"创建服务端节点（档位 {preset['name']}）"):
        return
    args["yes"] = True
    _dump(server_nodes.add_node(args))


def _server_node_del():
    _server_node_list()
    node_id = _ask("要删除的节点 id（回车取消）: ")
    if not node_id:
        return
    if not _confirm(f"删除服务端节点 {node_id}"):
        return
    _dump(server_nodes.delete_node(node_id))


def _server_preset_list():
    _print_presets()


def _server_batch_add():
    """一键全协议勾选清单：默认勾公网推荐集，隧道/回环/兼容默认不勾。"""
    plist = _preset_lines()
    checked = {p["name"] for p in plist if p.get("recommended")}
    fallback_names = {"vless-tls-fallback-8443",
                      "trojan-tls-fallback-8443"}
    while True:
        for i, p in enumerate(plist, 1):
            box = "[x]" if p["name"] in checked else "[ ]"
            print(f"{box} {i}) {p['name']}  {p['title']}  "
                  f"[{p.get('tier', '')}/{p.get('exposure', '')} "
                  f"默认监听 {p.get('default_listen', '')}]")
            if p["name"] in checked and p.get("risk"):
                print(f"      风险: {p['risk']}")
        print(f"已勾选 {len(checked)} 档。输入编号切换勾选（可逗号多选），"
              "a=公网推荐集，n=清空，q=取消，回车确认选择")
        raw = _ask("选择: ")
        if raw == "q":
            return
        if raw == "":
            break
        if raw == "a":
            checked = {p["name"] for p in plist if p.get("recommended")}
            continue
        if raw == "n":
            checked = set()
            continue
        for tok in raw.replace(",", " ").split():
            if not tok.isdigit() or not 1 <= int(tok) <= len(plist):
                print(f"无效编号: {tok}", file=sys.stderr)
                continue
            name = plist[int(tok) - 1]["name"]
            if name in checked:
                checked.discard(name)
            else:
                if name in fallback_names:
                    other = fallback_names - {name}
                    if checked & other:
                        print("回落两档固定 8443 端口互斥，只能二选一，"
                              "已自动取消另一档", file=sys.stderr)
                        checked -= other
                checked.add(name)
                risk = plist[int(tok) - 1].get("risk")
                if risk:
                    print(f"风险提示（{name}）: {risk}")
    if not checked:
        print("未勾选任何档位，已取消", file=sys.stderr)
        return
    selected = [p for p in plist if p["name"] in checked]
    args = {"presets": ",".join(p["name"] for p in selected)}
    args.update(_collect_requires(selected))
    prefix = _ask("名称前缀 --name-prefix（回车跳过）: ")
    if prefix:
        args["name_prefix"] = prefix
    public_host = _ask("公网地址 --public-host（回车=自动探测公网IP，域名仅作证书/SNI）: ")
    if public_host:
        args["public_host"] = public_host
    listen = _ask("全批监听覆盖 --listen（回车=各档默认监听；"
                  "0.0.0.0=全公网 127.0.0.1=全回环）: ")
    if listen:
        args["listen"] = listen
    if any(p.get("vless_encryption") for p in selected):
        off = _ask("所选 VLESS 档 ENC 默认开，输入 off 全批关闭"
                   "（回车保持开）: ")
        if off.lower() == "off":
            args["vless_encryption"] = False
    # 先 dry-run 预览清单与端口，再确认
    preview, _ = server_batch.batch_add({**args, "dry_run": True,
                                         "yes": True})
    _dump(preview)
    if not _confirm(f"一键创建 {len(selected)} 个节点"):
        return
    args["yes"] = True
    data, code = server_batch.batch_add(args)
    _dump(data)
    if code:
        print(f"批量部分成功（退出码 {code}），失败项见上", file=sys.stderr)


def _server_cert_list():
    _dump(cert.list_certs())


def _server_cert_check():
    domain = _ask("域名 --domain（回车取消）: ")
    if not domain:
        return
    _dump(cert.check_cert(domain=domain))


def _server_cert_self_signed():
    domain = _ask("域名 --domain（回车取消）: ")
    if not domain:
        return
    if not _confirm(f"为 {domain} 生成自签证书"):
        return
    _dump(cert.self_signed_cert(domain))


def _server_nginx_list():
    _dump(nginx_insert.list_inserts())


def _server_nginx_check():
    # 与 CLI 相同：以现存 entry=nginx 节点为 live 集合判定孤儿标记段
    live_tags = []
    for n in state.list_nodes():
        if n.get("entry") == "nginx":
            d = n.get("meta", {}).get("domain")
            p = n.get("transport_params", {}).get("path")
            if d and p:
                live_tags.append(f"{d}|{p}")
    _dump(nginx_insert.check(live_tags=live_tags))


def _server_share_list():
    _dump({"shares": server_share.list_shares()})


def _server_share_create():
    nodes_raw = _ask("节点 id（逗号分隔，回车=全部节点）--nodes: ")
    ttl = _ask_int("有效期小时 --ttl-hours（回车不限）: ", "有效期")
    if ttl is False:
        return
    max_uses = _ask_int("最大使用次数 --max-uses（回车不限）: ", "次数")
    if max_uses is False:
        return
    name = _ask("分享名 --name（回车自动）: ") or None
    if not _confirm("创建分享到公共 Share-Service"):
        return
    node_ids = ([s.strip() for s in nodes_raw.split(",") if s.strip()]
                if nodes_raw else None)
    _dump(server_share.create_share(node_ids=node_ids, ttl_hours=ttl,
                                    max_uses=max_uses, name=name))


def _server_share_revoke():
    _server_share_list()
    share_id = _ask("要吊销的分享 id（回车取消）: ")
    if not share_id:
        return
    if not _confirm(f"吊销分享 {share_id}"):
        return
    _dump(server_share.revoke_share(share_id))


def _server_fallback_status():
    try:
        _dump(server_fallback.status())
    except XCoreError as e:
        print(f"不健康: {e.message} {e.detail.get('trio')}", file=sys.stderr)


def _server_landing_status():
    _dump(server_landing.status())


def _server_landing_start():
    _dump(server_landing.start())


def _server_landing_stop():
    if not _confirm("停止 landing（有回落节点引用时会被拒绝）"):
        return
    _dump(server_landing.stop())


def _server_service_status():
    _dump(service.status())


def _server_service_restart():
    if not _confirm("重启服务端服务"):
        return
    _dump(service.restart())


def _server_outbound_list():
    _dump({"outbounds": server_settings.outbound_list()})


def _server_routing_show():
    _dump(server_settings.routing_show())


def _server_dns_show():
    _dump(server_settings.dns_show())


def _server_warp_status():
    st = server_warp.status()
    if not st["installed"]:
        print("warp-core 未安装：WARP 标记/域名不可用，建节点正常走原出口；"
              "选「安装/注册」或启用标记/域名时自动一键安装"
              + ("" if st["auto_install"] else "（自动安装已关）"))
    elif not st["registered"]:
        print("warp-core 已安装未注册：启用标记/域名时自动注册（独立账号）")
    _dump({"warp": st})


def _server_warp_ensure():
    if not _confirm("检测并自动安装/注册 warp-core（独立账号）"):
        return
    _dump({"warp": server_warp.ensure()})


def _server_warp_mark():
    marked = set(server_warp.status()["marked_nodes"])
    for n in server_nodes.list_nodes():
        print(f"{'[WARP]' if n['id'] in marked else '[直连]'} "
              f"{n['id']}  {n['name']}  {n['protocol']}/"
              f"{n['transport']}/{n['security']}  :{n['port']}")
    node_id = _ask("节点 id（回车取消）: ")
    if not node_id:
        return
    raw = _ask("标记 on/off: ").lower()
    if raw not in ("on", "off"):
        print("只接受 on/off", file=sys.stderr)
        return
    if raw == "on" and not server_warp.status()["installed"]:
        print("warp-core 未安装：将先自动一键安装+注册（自动安装关时报错）")
    _dump(server_warp.mark_node(node_id, raw == "on"))


def _server_warp_domain_list():
    _dump(server_warp.domain_list())


def _server_warp_domain_add():
    domain = _ask("域名（回车取消）: ")
    if not domain:
        return
    if not server_warp.status()["installed"]:
        print("warp-core 未安装：将先自动一键安装+注册（自动安装关时报错）")
    _dump(server_warp.domain_add(domain))


def _server_warp_domain_remove():
    _server_warp_domain_list()
    domain = _ask("要移除的域名（回车取消）: ")
    if not domain:
        return
    _dump(server_warp.domain_remove(domain))


def _warp_switch_item(name, label):
    def handler():
        st = server_warp.status()
        key = name.replace("-", "_")
        print(f"{label} 当前: {'开' if st[key] else '关'}")
        raw = _ask("设为 on/off（回车取消）: ").lower()
        if not raw:
            return
        if raw not in ("on", "off"):
            print("只接受 on/off", file=sys.stderr)
            return
        _dump(server_warp.set_switch(key, raw == "on"))
    return handler


def _server_warp_uninstall_check():
    _dump(server_warp.uninstall_check())


def _server_warp_cleanup():
    if not _confirm("清理全部 WARP 标记/域名引用回直连"):
        return
    _dump(server_warp.cleanup_references())


def _server_warp_menu():
    """WARP 子菜单（等价 CLI 见每项标注）。"""
    items = [
        ("状态", "server warp status", _server_warp_status),
        ("安装/注册（ensure）", "server warp ensure",
         _server_warp_ensure),
        ("节点标记开关", "server warp mark", _server_warp_mark),
        ("域名名单", "server warp domain", _server_warp_domain_list),
        ("域名添加", "server warp domain", _server_warp_domain_add),
        ("域名移除", "server warp domain", _server_warp_domain_remove),
        ("fail-open 开关（WARP 坏回原 IPv4，默认开）",
         "server warp fail-open",
         _warp_switch_item("fail-open", "fail-open")),
        ("落地故障切 WARP 开关（默认开）",
         "server warp landing-failover",
         _warp_switch_item("landing-failover", "落地故障切 WARP")),
        ("自动安装开关（默认开）", "server warp auto-install",
         _warp_switch_item("auto-install", "自动安装")),
        ("卸载前引用检查", "server warp uninstall-check",
         _server_warp_uninstall_check),
        ("清理引用回直连", "server warp cleanup",
         _server_warp_cleanup),
    ]
    while True:
        st = server_warp.status()
        print("\n=== X Core · 服务端 · WARP ===")
        print(f"warp-core: {'已安装 ' + str(st['version'] or '') if st['installed'] else '未安装'}"
              f" / {'已注册' if st['registered'] else '未注册'}"
              f"；标记 {len(st['marked_nodes'])} 节点"
              f"；域名 {len(st['domains'])} 条")
        for i, (label, cli_path, _fn) in enumerate(items, 1):
            print(f"{i}) {label} (xcore {cli_path})")
        print("0) 返回")
        choice = _ask("请选择: ")
        if choice == "0":
            return
        if not (choice.isdigit() and 1 <= int(choice) <= len(items)):
            print("无效选择", file=sys.stderr)
            continue
        try:
            items[int(choice) - 1][2]()
        except _MenuExit:
            raise
        except XCoreError as e:
            print(f"操作失败[{e.code}]: {e.message}", file=sys.stderr)
        except Exception as e:  # noqa: BLE001
            print(f"操作失败: {e}", file=sys.stderr)


# ---------------------------------------------------------------- 客户端

def _client_node_list():
    for n in client_nodes.list_nodes():
        mark = "*" if n["current"] else " "
        print(f"{mark} {n['id']}  {n['name']}  {n['protocol']} "
              f"{n['address']}:{n['port']}")


def _client_node_switch():
    _client_node_list()
    node_id = _ask("节点 id（回车取消）: ")
    if not node_id:
        return
    _dump(client_nodes.switch_node(node_id))


def _client_node_test():
    for r in client_nodes.test_nodes(test_all=True)["results"]:
        print(r["id"], r["name"], "ok" if r["ok"] else
              f"失败 {r.get('error')}", r.get("elapsed_ms"),
              r.get("exit_ip"))


def _client_node_add():
    # 链接含凭据：只收集文件路径（等价 --link-file），不经菜单输入链接文本
    path = _ask("链接文件路径 --link-file（回车取消）: ")
    if not path:
        return
    name = _ask("节点名 --name（回车自动）: ") or None
    _dump(client_nodes.add_link_file(path, name))


def _client_node_del():
    _client_node_list()
    node_id = _ask("要删除的节点 id（回车取消）: ")
    if not node_id:
        return
    if not _confirm(f"删除客户端节点 {node_id}"):
        return
    _dump(client_nodes.delete_node(node_id))


def _client_subscription_list():
    _dump({"subscriptions": client_subs.list_subscriptions()})


def _client_subscription_update():
    _client_subscription_list()
    sub_id = _ask("订阅 id（回车取消）: ")
    if not sub_id:
        return
    _dump(client_subs.update_subscription(sub_id))


def _client_subscription_add():
    # 订阅 URL 含令牌：只收集文件路径（等价 --url-file/--file），
    # 不经菜单输入 URL 文本（同链接文件原则）
    path = _ask("订阅 URL 文件 --url-file（回车改用本地内容文件）: ")
    if path:
        name = _ask("订阅名 --name（回车自动）: ") or None
        _dump(client_subs.add_subscription(url_file=path, name=name))
        return
    path = _ask("订阅内容文件 --file（回车取消）: ")
    if not path:
        return
    name = _ask("订阅名 --name（回车自动）: ") or None
    _dump(client_subs.add_subscription(file=path, name=name))


def _client_subscription_delete():
    _client_subscription_list()
    sub_id = _ask("要删除的订阅 id（回车取消）: ")
    if not sub_id:
        return
    if not _confirm(f"删除订阅 {sub_id}（其节点一并删除）"):
        return
    _dump(client_subs.delete_subscription(sub_id))


def _client_service_status():
    _dump(client_core.service_status())


def _client_service_restart():
    if not _confirm("重启客户端服务"):
        return
    _dump(client_core.service_action("restart"))


def _client_inbound_show():
    _dump({"inbound": client_core.get_settings()["inbound"]})


def _client_routing_show():
    _dump({"routing": client_core.get_settings()["routing"]})


def _client_dns_show():
    _dump({"dns": client_core.get_settings()["dns"]})


def _client_webui_status():
    _dump(client_webui.status())


def _client_webui_start():
    _dump(client_webui.start())


def _client_webui_stop():
    if not _confirm("停止私有 Web UI"):
        return
    _dump(client_webui.stop())


def _client_tun_status():
    _dump(client_tun.status())


def _client_tun_enable():
    ipv6 = _ask("IPv6 on/off（回车跟随网卡）: ") or None
    persist = _ask("跨重启保留 persist? y/N: ").lower() == "y"
    if not _confirm("启用 TUN 全局接管网络"):
        return
    _dump(client_tun.enable(ipv6=ipv6, persist=persist))
    print("请验证新 SSH 连接后在客户端菜单选 TUN 确认保留，超时自动关闭")


def _client_tun_confirm():
    _dump(client_tun.confirm())


def _client_tun_disable():
    if not _confirm("关闭 TUN 并恢复网络"):
        return
    _dump(client_tun.disable())


def _client_tproxy_status():
    _dump(client_tproxy.status())


def _client_tproxy_enable():
    ipv6 = _ask("IPv6 on/off（回车跟随网卡）: ") or None
    persist = _ask("跨重启保留 persist? y/N: ").lower() == "y"
    if not _confirm("启用 TPROXY 全局接管网络（与 TUN 互斥）"):
        return
    _dump(client_tproxy.enable(ipv6=ipv6, persist=persist))
    print("请验证新 SSH 连接后在客户端菜单选 TPROXY 确认保留，超时自动关闭")


def _client_tproxy_confirm():
    _dump(client_tproxy.confirm())


def _client_tproxy_disable():
    if not _confirm("关闭 TPROXY 并恢复网络"):
        return
    _dump(client_tproxy.disable())


# ---------------------------------------------------------------- 系统

def _system_status():
    from .cli import status_data
    _dump(status_data())


def _system_version():
    from .cli import xcore_version
    _dump({"xcore_version": xcore_version(),
           "kernel_version": kernel.current_version()})


def _system_kernel_status():
    _dump({"version": kernel.current_version(),
           "locked": kernel.lock_info()})


def _system_config_check():
    role = _ask("角色 server/client（回车=server）: ") or "server"
    if role == "server":
        from . import pipeline
        _dump(pipeline.config_check())
    elif role == "client":
        _dump(client_core.config_check())
    else:
        print(f"未知角色: {role}", file=sys.stderr)


# ---------------------------------------------------------------- 菜单表
# 每项: (标签, 等价 CLI 命令路径, 处理函数)。编号按表内顺序从 1 起，
# 0 返回/退出。新增项只加一行，测试自动校验 CLI 路径存在且无死选项。

MENU = [
    ("服务端", [
        ("节点列表", "server node list", _server_node_list),
        ("新增节点（选预置档位）", "server node add", _server_node_add),
        ("删除节点", "server node del", _server_node_del),
        ("推荐预置列表", "server preset list", _server_preset_list),
        ("一键全协议（勾选）", "server batch add", _server_batch_add),
        ("证书列表", "server cert list", _server_cert_list),
        ("证书检查", "server cert check", _server_cert_check),
        ("自签证书", "server cert self-signed", _server_cert_self_signed),
        ("Nginx 插入列表", "server nginx list", _server_nginx_list),
        ("Nginx 插入检查", "server nginx check", _server_nginx_check),
        ("分享列表", "server share list", _server_share_list),
        ("创建分享", "server share create", _server_share_create),
        ("回落健康三件套", "server fallback status",
         _server_fallback_status),
        ("landing 状态", "server landing status", _server_landing_status),
        ("landing 启动", "server landing start", _server_landing_start),
        ("landing 停止", "server landing stop", _server_landing_stop),
        ("服务状态", "server service status", _server_service_status),
        ("服务重启", "server service restart", _server_service_restart),
        ("出站列表", "server outbound list", _server_outbound_list),
        ("路由查看", "server routing show", _server_routing_show),
        ("DNS 查看", "server dns show", _server_dns_show),
        ("吊销分享", "server share revoke", _server_share_revoke),
        ("WARP 子菜单（标记/域名/开关）", "server warp status",
         _server_warp_menu),
    ]),
    ("客户端", [
        ("节点列表", "client node list", _client_node_list),
        ("切换节点", "client node switch", _client_node_switch),
        ("节点测速（全部）", "client node test", _client_node_test),
        ("新增节点（链接文件）", "client node add", _client_node_add),
        ("删除节点", "client node del", _client_node_del),
        ("订阅列表", "client subscription list",
         _client_subscription_list),
        ("订阅更新", "client subscription update",
         _client_subscription_update),
        ("服务状态", "client service status", _client_service_status),
        ("服务重启", "client service restart", _client_service_restart),
        ("本地入口查看", "client inbound show", _client_inbound_show),
        ("路由查看", "client routing show", _client_routing_show),
        ("DNS 查看", "client dns show", _client_dns_show),
        ("私有 Web UI 状态", "client webui status", _client_webui_status),
        ("私有 Web UI 启动", "client webui start", _client_webui_start),
        ("私有 Web UI 停止", "client webui stop", _client_webui_stop),
        ("TUN 状态", "client tun status", _client_tun_status),
        ("TUN 启用全局接管（须再 confirm）", "client tun enable",
         _client_tun_enable),
        ("TUN 确认保留", "client tun confirm", _client_tun_confirm),
        ("TUN 关闭恢复", "client tun disable", _client_tun_disable),
        ("TPROXY 状态", "client tproxy status",
         _client_tproxy_status),
        ("TPROXY 启用全局接管（须再 confirm）", "client tproxy enable",
         _client_tproxy_enable),
        ("TPROXY 确认保留", "client tproxy confirm",
         _client_tproxy_confirm),
        ("TPROXY 关闭恢复", "client tproxy disable",
         _client_tproxy_disable),
        ("Browser Dialer 状态", "client dialer status",
         lambda: _dump(client_dialer.status())),
        ("Browser Dialer 启用（浏览器完成 TLS/ECH）",
         "client dialer enable", lambda: _dump(client_dialer.enable())),
        ("Browser Dialer 关闭", "client dialer disable",
         lambda: _dump(client_dialer.disable())),
        ("订阅新增（URL/内容文件）", "client subscription add",
         _client_subscription_add),
        ("订阅删除", "client subscription del",
         _client_subscription_delete),
    ]),
    ("系统", [
        ("全局状态", "status", _system_status),
        ("版本", "version", _system_version),
        ("内核状态", "kernel status", _system_kernel_status),
        ("配置校验", "config check", _system_config_check),
    ]),
]


def _run_submenu(title, items):
    while True:
        print(f"\n=== X Core · {title} ===")
        for i, (label, cli, _fn) in enumerate(items, 1):
            print(f"{i}) {label} (xcore {cli})")
        print("0) 返回")
        choice = _ask("请选择: ")
        if choice == "0":
            return
        if not (choice.isdigit() and 1 <= int(choice) <= len(items)):
            print("无效选择", file=sys.stderr)
            continue
        _label, _cli, fn = items[int(choice) - 1]
        try:
            fn()
        except _MenuExit:
            raise
        except XCoreError as e:
            print(f"操作失败[{e.code}]: {e.message}", file=sys.stderr)
        except Exception as e:  # noqa: BLE001 - 菜单不因单项失败崩溃
            print(f"操作失败: {e}", file=sys.stderr)


def run_menu():
    try:
        while True:
            print("\n=== X Core ===")
            _print_status()
            for i, (title, _items) in enumerate(MENU, 1):
                print(f"{i}) {title}")
            print("0) 退出")
            choice = _ask("请选择: ")
            if choice == "0":
                return 0
            if choice.isdigit() and 1 <= int(choice) <= len(MENU):
                title, items = MENU[int(choice) - 1]
                _run_submenu(title, items)
            else:
                print("无效选择", file=sys.stderr)
    except _MenuExit:
        return 0
