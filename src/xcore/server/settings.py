"""服务端出站/路由/DNS 结构化管理（设计 §2.2/§4.3.13）。

存储 server_root()/settings.json（0600）：
  {"outbounds": [{tag, protocol, settings, ...}],
   "routing": {"domainStrategy": ..., "rules": [...]},
   "dns": {"servers": [...], ...},
   "default_block_private": true}

本层职责边界：
- 只做校验 + 原子写 settings.json；校验失败不写任何文件。
- 改动生效由调用方走 pipeline.apply_nodes(...) 落盘（管线重建
  conf.d/00-base.json 时并入 base_fragment()），本层不直接改配置/重启。
- 凭据（socks/http/vless 等出站的密码/UUID）不在此层经 argv 接收：
  CLI 层须经文件/env 注入后以 dict 传入；落盘文件 0600，
  outbound_list()/各写操作返回值对凭据脱敏，get_settings() 返回
  完整值仅供配置生成使用，不得直接打印。
- Freedom 私网阻断：default_block_private 默认 True；关闭须显式
  confirm=True 且结果带警告。base_fragment() 中用户规则在前、
  私网阻断规则在后——这样显式窄范围 allow 规则（设计 §4.3.13）
  才能生效；无用户规则时私网仍被阻断。
"""
import copy
import re

from .. import paths, state
from ..errors import NotFoundError, RuntimeFailure, UsageError, ValidationError

OUTBOUND_PROTOCOLS = ("freedom", "blackhole", "dns", "socks", "http",
                      "vless", "trojan", "shadowsocks", "vmess")
# 需要 settings（目标地址/凭据）的协议；freedom/blackhole/dns 可为空
_SETTINGS_REQUIRED = ("socks", "http", "vless", "trojan", "shadowsocks",
                      "vmess")
DOMAIN_STRATEGIES = ("AsIs", "IPIfNonMatch", "IPOnDemand")
DNS_QUERY_STRATEGIES = ("UseIP", "UseIPv4", "UseIPv6")

# 私网/保留地址段（与 gen_server 现有 base 规则同源，接线时以此处为准）
PRIVATE_BLOCK_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                       "127.0.0.0/8", "169.254.0.0/16", "::1/128",
                       "fc00::/7", "fe80::/10"]

_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*$")
_OUTBOUND_KEYS = {"tag", "protocol", "settings", "streamSettings", "mux",
                  "sendThrough"}
_RULE_KEYS = {"type", "outboundTag", "domain", "ip", "port", "sourcePort",
              "network", "source", "user", "inboundTag", "protocol",
              "attrs"}
_RULE_LIST_KEYS = ("domain", "ip", "source", "user", "inboundTag",
                   "protocol")
_DNS_KEYS = {"servers", "queryStrategy", "disableCache", "disableFallback",
             "tag", "clientIp"}
_DNS_SERVER_KEYS = {"address", "port", "domains", "expectIPs",
                    "skipFallback", "clientIp", "queryStrategy"}
_SECRET_KEYS = {"password", "pass", "secret", "id", "uuid", "privateKey"}
_TOP_KEYS = {"outbounds", "routing", "dns", "default_block_private"}


def settings_path():
    return paths.server_root() / "settings.json"


def default_settings():
    return {
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {"domainStrategy": "AsIs", "rules": []},
        "dns": {"servers": []},
        "default_block_private": True,
    }


def private_block_rule():
    return {"type": "field", "ip": list(PRIVATE_BLOCK_CIDRS),
            "outboundTag": "block"}


# ---------------------------------------------------------------- 校验

def _fail(msg, code="BAD_SETTINGS"):
    raise ValidationError(msg, code=code)


def _check_port(value, what):
    # 出站目标端口是远端端口（如 443），不受本地监听 ≥1024 约束
    if isinstance(value, bool) or not isinstance(value, int) \
            or not 1 <= value <= 65535:
        _fail(f"{what} 必须是 1-65535 的整数端口: {value!r}")


def _validate_outbounds(outbounds):
    if not isinstance(outbounds, list) or not outbounds:
        _fail("outbounds 必须是非空列表")
    tags = []
    for i, ob in enumerate(outbounds):
        where = f"outbounds[{i}]"
        if not isinstance(ob, dict):
            _fail(f"{where} 必须是对象")
        unknown = set(ob) - _OUTBOUND_KEYS
        if unknown:
            _fail(f"{where} 含未知字段: {', '.join(sorted(unknown))}")
        tag = ob.get("tag")
        if not isinstance(tag, str) or not _TAG_RE.match(tag):
            _fail(f"{where}.tag 不合法（字母/数字/._-）: {tag!r}")
        if tag in tags:
            _fail(f"出站 tag 重复: {tag}", code="DUPLICATE_TAG")
        tags.append(tag)
        protocol = ob.get("protocol")
        if protocol not in OUTBOUND_PROTOCOLS:
            _fail(f"{where}.protocol 不在白名单 {OUTBOUND_PROTOCOLS}: "
                  f"{protocol!r}", code="BAD_PROTOCOL")
        settings = ob.get("settings", {})
        if not isinstance(settings, dict):
            _fail(f"{where}.settings 必须是对象")
        if protocol in _SETTINGS_REQUIRED and not settings:
            _fail(f"{where}（{protocol}）settings 不能为空："
                  "目标地址/凭据须经文件或 env 注入后传入")
        if "address" in settings and not (
                isinstance(settings["address"], str)
                and settings["address"].strip()):
            _fail(f"{where}.settings.address 必须是非空字符串")
        if "port" in settings:
            _check_port(settings["port"], f"{where}.settings.port")
        for key in ("streamSettings", "mux"):
            if key in ob and not isinstance(ob[key], dict):
                _fail(f"{where}.{key} 必须是对象")
        if "sendThrough" in ob and not isinstance(ob["sendThrough"], str):
            _fail(f"{where}.sendThrough 必须是字符串")
    return tags


def _validate_routing(routing, tags):
    if not isinstance(routing, dict):
        _fail("routing 必须是对象")
    unknown = set(routing) - {"domainStrategy", "rules"}
    if unknown:
        _fail(f"routing 含未知字段: {', '.join(sorted(unknown))}")
    strategy = routing.get("domainStrategy", "AsIs")
    if strategy not in DOMAIN_STRATEGIES:
        _fail(f"routing.domainStrategy 不在白名单 {DOMAIN_STRATEGIES}: "
              f"{strategy!r}", code="BAD_DOMAIN_STRATEGY")
    rules = routing.get("rules", [])
    if not isinstance(rules, list):
        _fail("routing.rules 必须是列表")
    for i, rule in enumerate(rules):
        where = f"routing.rules[{i}]"
        if not isinstance(rule, dict):
            _fail(f"{where} 必须是对象")
        unknown = set(rule) - _RULE_KEYS
        if unknown:
            _fail(f"{where} 含未知字段: {', '.join(sorted(unknown))}")
        if rule.get("type") != "field":
            _fail(f"{where}.type 必须是 \"field\": {rule.get('type')!r}",
                  code="BAD_RULE")
        outbound_tag = rule.get("outboundTag")
        if not outbound_tag:
            _fail(f"{where} 缺少 outboundTag", code="BAD_RULE")
        if outbound_tag not in tags:
            _fail(f"{where}.outboundTag 指向不存在的出站: {outbound_tag}"
                  f"（现有: {', '.join(tags)}）", code="BAD_RULE")
        for key in _RULE_LIST_KEYS:
            if key in rule:
                value = rule[key]
                if not isinstance(value, list) or not value or not all(
                        isinstance(v, str) and v for v in value):
                    _fail(f"{where}.{key} 必须是非空字符串列表")
        for key in ("port", "sourcePort"):
            if key in rule and not isinstance(rule[key], (str, int)):
                _fail(f"{where}.{key} 必须是字符串或整数")
            if isinstance(rule.get(key), int):
                _check_port(rule[key], f"{where}.{key}")
        if "network" in rule and rule["network"] not in (
                "tcp", "udp", "tcp,udp"):
            _fail(f"{where}.network 必须是 tcp|udp|tcp,udp: "
                  f"{rule['network']!r}")
        if "attrs" in rule and not isinstance(rule["attrs"], dict):
            _fail(f"{where}.attrs 必须是对象")


def _validate_dns(dns):
    if not isinstance(dns, dict):
        _fail("dns 必须是对象")
    unknown = set(dns) - _DNS_KEYS
    if unknown:
        _fail(f"dns 含未知字段: {', '.join(sorted(unknown))}")
    servers = dns.get("servers", [])
    if not isinstance(servers, list):
        _fail("dns.servers 必须是列表")
    for i, server in enumerate(servers):
        where = f"dns.servers[{i}]"
        if isinstance(server, str):
            if not server.strip():
                _fail(f"{where} 不能为空字符串")
        elif isinstance(server, dict):
            unknown = set(server) - _DNS_SERVER_KEYS
            if unknown:
                _fail(f"{where} 含未知字段: {', '.join(sorted(unknown))}")
            address = server.get("address")
            if not isinstance(address, str) or not address.strip():
                _fail(f"{where}.address 必须是非空字符串")
            if "port" in server:
                _check_port(server["port"], f"{where}.port")
            for key in ("domains", "expectIPs"):
                if key in server and (
                        not isinstance(server[key], list)
                        or not all(isinstance(v, str) and v
                                   for v in server[key])):
                    _fail(f"{where}.{key} 必须是字符串列表")
            if "queryStrategy" in server and server["queryStrategy"] \
                    not in DNS_QUERY_STRATEGIES:
                _fail(f"{where}.queryStrategy 不在白名单 "
                      f"{DNS_QUERY_STRATEGIES}")
        else:
            _fail(f"{where} 必须是字符串或对象")
    if "queryStrategy" in dns and dns["queryStrategy"] \
            not in DNS_QUERY_STRATEGIES:
        _fail(f"dns.queryStrategy 不在白名单 {DNS_QUERY_STRATEGIES}: "
              f"{dns['queryStrategy']!r}")
    for key in ("disableCache", "disableFallback"):
        if key in dns and not isinstance(dns[key], bool):
            _fail(f"dns.{key} 必须是布尔值")
    for key in ("tag", "clientIp"):
        if key in dns and not isinstance(dns[key], str):
            _fail(f"dns.{key} 必须是字符串")


def validate_settings(data):
    """校验并返回规范化副本（补齐缺省键）；不合法抛 ValidationError。"""
    if not isinstance(data, dict):
        _fail("settings 必须是对象")
    unknown = set(data) - _TOP_KEYS
    if unknown:
        _fail(f"settings 含未知字段: {', '.join(sorted(unknown))}")
    merged = default_settings()
    merged.update(copy.deepcopy(data))
    if not isinstance(merged["default_block_private"], bool):
        _fail("default_block_private 必须是布尔值")
    tags = _validate_outbounds(merged["outbounds"])
    if merged["default_block_private"]:
        block = next((o for o in merged["outbounds"]
                      if o.get("tag") == "block"), None)
        if block is None or block.get("protocol") != "blackhole":
            _fail("default_block_private=true 需要 tag=block 的 blackhole "
                  "出站承接私网阻断规则（先加回该出站，或显式关闭开关）",
                  code="BLOCK_OUTBOUND_MISSING")
    _validate_routing(merged["routing"], tags)
    _validate_dns(merged["dns"])
    # 规范化：routing/dns 缺省子键补齐
    merged["routing"].setdefault("domainStrategy", "AsIs")
    merged["routing"].setdefault("rules", [])
    merged["dns"].setdefault("servers", [])
    return merged


# ---------------------------------------------------------------- 读写

def get_settings():
    """完整设置（含凭据，仅供配置生成）。文件缺失返回默认值，不落盘；
    文件损坏明确报错，绝不静默回退默认（会丢用户路由）。"""
    p = settings_path()
    if not p.exists():
        return default_settings()
    try:
        data = state.read_json(p)
    except Exception as e:  # json 损坏等
        raise RuntimeFailure(f"settings.json 损坏，拒绝继续: {p}: {e}",
                             code="SETTINGS_CORRUPT")
    return validate_settings(data)


def _save(data):
    """校验通过才原子写（0600）；校验失败不写。返回规范化结果。"""
    normalized = validate_settings(data)
    paths.ensure_server_dirs()
    state.atomic_write_json(settings_path(), normalized, mode=0o600)
    return normalized


def _redact(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in _SECRET_KEYS and isinstance(v, str) and v:
                out[k] = "***" + v[-4:] if len(v) > 4 else "***"
            else:
                out[k] = _redact(v)
        return out
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    return obj


def base_fragment(settings=None):
    """供 gen_server.base_config 接线的片段：outbounds/routing[/dns]。

    路由顺序：用户规则在前，私网阻断规则（开关开时）在后，
    使显式窄范围 allow 规则可生效。dns.servers 为空时不输出 dns 块。
    """
    s = validate_settings(settings) if settings is not None \
        else get_settings()
    rules = copy.deepcopy(s["routing"]["rules"])
    if s["default_block_private"]:
        rules.append(private_block_rule())
    fragment = {
        "outbounds": copy.deepcopy(s["outbounds"]),
        "routing": {"domainStrategy": s["routing"]["domainStrategy"],
                    "rules": rules},
    }
    if s["dns"].get("servers"):
        fragment["dns"] = copy.deepcopy(s["dns"])
    return fragment


# ---------------------------------------------------------------- 出站

def outbound_list():
    return _redact(get_settings()["outbounds"])


def outbound_add(outbound=None, **fields):
    """新增出站。outbound 为完整 dict，或以 tag=/protocol=/settings= 传入。

    凭据须由 CLI 层经文件/env 注入后放入 settings，不得经 argv 传递。
    """
    if outbound is None:
        outbound = dict(fields)
    elif fields:
        outbound = {**outbound, **fields}
    if not isinstance(outbound, dict) or not outbound.get("tag") \
            or not outbound.get("protocol"):
        raise UsageError("outbound_add 需要 tag 与 protocol",
                         code="MISSING_PARAM")
    outbound.setdefault("settings", {})
    current = get_settings()
    if any(o["tag"] == outbound["tag"] for o in current["outbounds"]):
        raise ValidationError(f"出站 tag 已存在: {outbound['tag']}",
                              code="DUPLICATE_TAG")
    current["outbounds"].append(copy.deepcopy(outbound))
    saved = _save(current)
    added = next(o for o in saved["outbounds"]
                 if o["tag"] == outbound["tag"])
    return {"outbound": _redact(added), "warnings": [],
            "note": "已写 settings.json；生效需调用方走 pipeline.apply_nodes"}


def outbound_del(tag):
    current = get_settings()
    if not any(o["tag"] == tag for o in current["outbounds"]):
        raise NotFoundError(f"出站不存在: {tag}", code="OUTBOUND_NOT_FOUND")
    referencing = [i for i, r in enumerate(current["routing"]["rules"])
                   if r.get("outboundTag") == tag]
    if referencing:
        raise ValidationError(
            f"出站 {tag} 被 routing.rules{referencing} 引用，先改路由再删",
            code="OUTBOUND_IN_USE")
    current["outbounds"] = [o for o in current["outbounds"]
                             if o["tag"] != tag]
    warnings = []
    if tag == "direct":
        warnings.append("已删除 direct 出站：未命中规则的流量将走"
                        "outbounds 第一项，请确认顺序符合预期")
    saved = _save(current)  # 删 block 且私网阻断开时在此被校验拦截
    return {"deleted": tag,
            "outbounds": _redact(saved["outbounds"]),
            "warnings": warnings,
            "note": "已写 settings.json；生效需调用方走 pipeline.apply_nodes"}


# ---------------------------------------------------------------- 路由/DNS

def routing_show():
    return copy.deepcopy(get_settings()["routing"])


def routing_set(routing=None, *, domain_strategy=None, rules=None):
    """整体或部分更新路由。domain_strategy/rules 给了才改对应项。"""
    current = get_settings()
    if routing is not None:
        if domain_strategy is not None or rules is not None:
            raise UsageError("routing 整体与 domain_strategy/rules 不能混用",
                             code="PARAM_CONFLICT")
        current["routing"] = copy.deepcopy(routing)
    else:
        if domain_strategy is None and rules is None:
            raise UsageError("routing_set 需要 routing 或 "
                             "domain_strategy/rules 至少一项",
                             code="MISSING_PARAM")
        if domain_strategy is not None:
            current["routing"]["domainStrategy"] = domain_strategy
        if rules is not None:
            current["routing"]["rules"] = copy.deepcopy(rules)
    saved = _save(current)
    return {"routing": copy.deepcopy(saved["routing"]), "warnings": [],
            "note": "已写 settings.json；生效需调用方走 pipeline.apply_nodes"}


def dns_show():
    return copy.deepcopy(get_settings()["dns"])


def dns_set(dns=None, *, servers=None, **fields):
    """整体或部分更新 DNS。servers= 列表，或 queryStrategy= 等字段。"""
    current = get_settings()
    if dns is not None:
        if servers is not None or fields:
            raise UsageError("dns 整体与 servers/字段参数不能混用",
                             code="PARAM_CONFLICT")
        current["dns"] = copy.deepcopy(dns)
    else:
        if servers is None and not fields:
            raise UsageError("dns_set 需要 dns 或 servers/字段至少一项",
                             code="MISSING_PARAM")
        if servers is not None:
            current["dns"]["servers"] = copy.deepcopy(servers)
        current["dns"].update(fields)
    saved = _save(current)
    return {"dns": copy.deepcopy(saved["dns"]), "warnings": [],
            "note": "已写 settings.json；生效需调用方走 pipeline.apply_nodes"}


# ---------------------------------------------------------------- 私网开关

def get_default_block_private():
    return get_settings()["default_block_private"]


def set_default_block_private(enabled, *, confirm=False):
    """私网阻断开关。关闭是危险操作：须显式 confirm=True，结果带警告。"""
    if not isinstance(enabled, bool):
        raise UsageError("enabled 必须是布尔值", code="BAD_PARAM")
    warnings = []
    if not enabled and not confirm:
        raise UsageError(
            "关闭私网阻断会让客户端可访问服务器内网/保留地址，"
            "须显式确认（CLI --yes / confirm=True）",
            code="CONFIRM_REQUIRED")
    if not enabled:
        warnings.append("警告：已关闭默认私网阻断，客户端流量可到达"
                        "服务器内网与保留地址（127.0.0.0/8、RFC1918 等）；"
                        "如只需放行个别内网服务，建议保持开启并加窄范围"
                        "allow 路由规则")
    current = get_settings()
    current["default_block_private"] = enabled
    _save(current)
    return {"default_block_private": enabled, "warnings": warnings,
            "note": "已写 settings.json；生效需调用方走 pipeline.apply_nodes"}
