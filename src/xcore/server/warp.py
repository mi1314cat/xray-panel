"""WARP 接入层（warp-core 可选增强，0.6.9）。

只调用 warp-core CLI/JSON 契约（capabilities/status/register/gen），
不实现 WARP 注册与 WireGuard 逻辑。安装顺序契约：
1. 没装 warp-core：建节点正常走原出口，WARP 选项明确提示未安装；
2. 启用标记/域名时 ensure 自动一键安装+注册（可关）；
3. 先内核后 warp-core 不重建节点，补出站+规则重载；反之检测直接可用；
4. 卸载 warp-core 前先 cleanup 清引用回直连，不留悬空；
5. 升级/重装不覆盖 warp-core state 凭据（独立 WARP_CORE_HOME）。

每内核独立账号：默认 WARP_CORE_HOME=<xcore home>/warp-core-home，
与系统默认 warp-core 账号隔离（同账号多实例共用会抢会话）。
XCORE_WARP_CORE_HOME / XCORE_WARP_CORE_BIN 可覆盖（测试/自定义）。
状态存 <server_root>/warp.json（0600）：标记节点、域名名单、
fail_open（默认开）、landing_failover（默认开）、auto_install（默认开）。
落地链识别：现有路由规则中「入站 -> 非 direct/block 出站」的
无条件规则即该节点落地出口（或节点 egress=landing:<tag> 旧字段）；
落地 failover 在 WARP 已启用（有标记/域名）时把该规则换成
warp-core 生成的 landing balancer（落地坏切 WARP）。
"""
import copy
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from .. import paths, state
from ..errors import RuntimeFailure, UsageError, ValidationError

WARP_TAG = "warp"
INSTALL_URL = ("https://raw.githubusercontent.com/mi1314cat/"
               "warp-core/main/install.sh")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_OWNED_OUTBOUNDS = {WARP_TAG, "wc-direct-v4", "wc-block-v6"}
_PRIVATE_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                  "127.0.0.0/8", "169.254.0.0/16", "::1/128",
                  "fc00::/7", "fe80::/10"]


# ---------------------------------------------------------------- 路径/状态

def warp_home() -> Path:
    env = os.environ.get("XCORE_WARP_CORE_HOME", "").strip()
    return Path(env) if env else paths.home() / "warp-core-home"


def state_path() -> Path:
    return paths.server_root() / "warp.json"


def default_state():
    return {"version": 1, "marked_nodes": [], "domains": [],
            "fail_open": True, "landing_failover": True,
            "auto_install": True}


def normalize_domain(raw):
    d = str(raw or "").strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = d.split("/")[0].split(":")[0].lstrip("*.").rstrip(".")
    if not _DOMAIN_RE.match(d):
        raise ValidationError(
            f"域名不合法: {raw!r}（要 example.com 形式，不要 IP/通配）",
            code="BAD_DOMAIN")
    return d


def _normalize_state(data):
    """旧 state 兼容迁移：缺键补默认、旧键名/fail_mode 形式折算。"""
    if data is None:
        return default_state()
    if not isinstance(data, dict):
        raise RuntimeFailure("warp.json 损坏（不是对象），拒绝继续",
                             code="WARP_STATE_CORRUPT")
    out = default_state()
    marked = data.get("marked_nodes", data.get("marked",
                        data.get("marked_node_ids", [])))
    if isinstance(marked, dict):  # 旧形式 {node_id: true}
        marked = [k for k, v in marked.items() if v]
    if not isinstance(marked, list) or not all(
            isinstance(x, str) for x in marked):
        raise RuntimeFailure("warp.json marked_nodes 损坏，拒绝继续",
                             code="WARP_STATE_CORRUPT")
    out["marked_nodes"] = list(dict.fromkeys(marked))
    domains = data.get("domains", data.get("domain_list", []))
    if isinstance(domains, str):
        domains = [d for d in domains.split(",") if d.strip()]
    if not isinstance(domains, list):
        raise RuntimeFailure("warp.json domains 损坏，拒绝继续",
                             code="WARP_STATE_CORRUPT")
    out["domains"] = list(dict.fromkeys(
        normalize_domain(d) for d in domains))
    if "fail_open" in data:
        out["fail_open"] = bool(data["fail_open"])
    elif data.get("fail_mode") in ("open", "closed"):
        out["fail_open"] = data["fail_mode"] == "open"
    if "landing_failover" in data:
        out["landing_failover"] = bool(data["landing_failover"])
    elif "landing-failover" in data:
        out["landing_failover"] = bool(data["landing-failover"])
    if "auto_install" in data:
        out["auto_install"] = bool(data["auto_install"])
    return out


def load_state(nodes=None):
    """读 warp.json（缺失=默认）；节点旧字段 warp/egress=warp 的标记并入。"""
    p = state_path()
    if p.exists():
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise RuntimeFailure(f"warp.json 损坏，拒绝继续: {p}: {e}",
                                 code="WARP_STATE_CORRUPT")
        data = _normalize_state(raw)
    else:
        data = default_state()
    if nodes is None:
        try:
            nodes = state.list_nodes()
        except OSError:
            nodes = []
    for n in nodes or []:
        if n.get("warp") is True or n.get("egress") == "warp":
            if n.get("id") and n["id"] not in data["marked_nodes"]:
                data["marked_nodes"].append(n["id"])
    return data


def save_state(data):
    normalized = _normalize_state(data)
    paths.ensure_server_dirs()
    state.atomic_write_json(state_path(), normalized, mode=0o600)
    return normalized


def effective_auto_install(data=None):
    if os.environ.get("XCORE_WARP_AUTO_INSTALL", "1") == "0":
        return False
    data = load_state() if data is None else data
    return bool(data.get("auto_install", True))


def is_active(data=None):
    data = load_state() if data is None else data
    return bool(data.get("marked_nodes") or data.get("domains"))


# ---------------------------------------------------------------- warp-core 调用

def _binary():
    env = os.environ.get("XCORE_WARP_CORE_BIN", "").strip()
    if env:
        p = Path(env)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    # 自动安装装进独立 home 时二进制在 <home>/bin/warp-core（链接可能未建）；
    # 指定路径不存在时仍认它（ensure 刚装完的场景），但不回退 PATH，
    # 保证 XCORE_WARP_CORE_BIN 隔离语义。
    cand = warp_home() / "bin" / "warp-core"
    if cand.is_file() and os.access(cand, os.X_OK):
        return str(cand)
    if env:
        return None
    return shutil.which("warp-core")


def _env():
    env = dict(os.environ)
    env["WARP_CORE_HOME"] = str(warp_home())
    return env


def _run(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=timeout, env=_env())


def _wc_json(args, timeout=60):
    """调用 warp-core --json 契约，返回信封 data；失败明确抛错。"""
    binary = _binary()
    if not binary:
        raise RuntimeFailure(
            "warp-core 未安装：WARP 标记/域名不可用（建节点不受影响，"
            "走原出口）。启用时自动安装已关或安装失败；可手动一键安装: "
            f"curl -fsSL {INSTALL_URL} | bash 后重试，或开启自动安装"
            "（xcore server warp auto-install on）",
            code="WARP_NOT_INSTALLED", detail={"retryable": True})
    try:
        r = _run([binary, *args, "--json"], timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        raise RuntimeFailure(f"warp-core 调用失败: {e}",
                             code="WARP_CORE_FAILED",
                             detail={"retryable": True})
    try:
        env = json.loads(r.stdout)
    except (json.JSONDecodeError, TypeError):
        env = None
    if r.returncode != 0 or not isinstance(env, dict) or not env.get("ok"):
        msg = (env or {}).get("message") or (r.stderr or r.stdout).strip()
        code = "WARP_NOT_REGISTERED" if r.returncode == 3 \
            else "WARP_CORE_FAILED"
        raise RuntimeFailure(
            f"warp-core {' '.join(args)} 失败: {str(msg)[:300]}",
            code=code, detail={"retryable": True})
    return env.get("data") or {}


def detect():
    """检测安装（capabilities）与注册（status data.registered）。不抛错。"""
    binary = _binary()
    info = {"installed": False, "binary": binary, "version": None,
            "registered": False, "home": str(warp_home())}
    if not binary:
        return info
    try:
        r = _run([binary, "capabilities", "--json"], timeout=30)
        env = json.loads(r.stdout)
        if r.returncode == 0 and env.get("ok"):
            info["installed"] = True
            info["version"] = env.get("version") or \
                (env.get("data") or {}).get("version")
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError,
            TypeError, AttributeError):
        return info
    if info["installed"]:
        try:
            r = _run([binary, "status", "--json"], timeout=30)
            env = json.loads(r.stdout)
            info["registered"] = bool(
                (env.get("data") or {}).get("registered"))
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError,
                TypeError, AttributeError):
            info["registered"] = False
    return info


def _install():
    """一键安装 warp-core 到独立 home（curl raw install.sh | bash）。"""
    warp_home().mkdir(parents=True, exist_ok=True)
    local = os.environ.get("XCORE_WARP_INSTALLER", "").strip()
    if local:
        if not Path(local).is_file():
            raise RuntimeFailure(f"本地 warp-core 安装器不存在: {local}",
                                 code="WARP_INSTALL_FAILED")
        cmd = ["bash", local]
    else:
        url = os.environ.get("XCORE_WARP_INSTALL_URL", INSTALL_URL)
        cmd = ["bash", "-c",
               'set -o pipefail; curl -fsSL "$1" | bash', "bash", url]
    try:
        r = _run(cmd, timeout=300)
    except (OSError, subprocess.SubprocessError) as e:
        raise RuntimeFailure(f"warp-core 自动安装失败: {e}",
                             code="WARP_INSTALL_FAILED",
                             detail={"retryable": True})
    if r.returncode != 0:
        raise RuntimeFailure(
            "warp-core 自动安装失败: "
            f"{(r.stderr or r.stdout).strip()[-300:]}",
            code="WARP_INSTALL_FAILED", detail={"retryable": True})


def ensure():
    """确保 warp-core 已安装且已注册（独立账号）。缺失自动装（可关）。

    已装已注册直接返回不重装；已装未注册只 register；未装且自动装关
    明确报错不假成功。返回 detect 结果 + installed_now/registered_now。
    """
    data = load_state()
    info = detect()
    installed_now = registered_now = False
    if not info["installed"]:
        if not effective_auto_install(data):
            raise RuntimeFailure(
                "warp-core 未安装，且自动安装已关闭"
                "（XCORE_WARP_AUTO_INSTALL=0 或 auto-install off）；"
                "WARP 标记/域名不可用，建节点不受影响。手动安装: "
                f"curl -fsSL {INSTALL_URL} | bash",
                code="WARP_NOT_INSTALLED", detail={"retryable": True})
        _install()
        installed_now = True
        info = detect()
        if not info["installed"]:
            raise RuntimeFailure(
                "warp-core 自动安装后仍检测不到（capabilities 失败），"
                "未启用 WARP",
                code="WARP_INSTALL_FAILED", detail={"retryable": True})
    if not info["registered"]:
        _wc_json(["register"], timeout=180)
        registered_now = True
        info = detect()
        if not info["registered"]:
            raise RuntimeFailure(
                "warp-core 注册后 status 仍未注册，未启用 WARP",
                code="WARP_REGISTER_FAILED", detail={"retryable": True})
    return {**info, "installed_now": installed_now,
            "registered_now": registered_now,
            "auto_install": effective_auto_install(data)}


def status():
    data = load_state()
    info = detect()
    nodes = state.list_nodes()
    ids = {n["id"] for n in nodes}
    marked = [m for m in data["marked_nodes"] if m in ids]
    stale = [m for m in data["marked_nodes"] if m not in ids]
    warnings = []
    if not info["installed"]:
        warnings.append("warp-core 未安装：WARP 标记/域名不可用，"
                        "建节点正常走原出口；启用标记/域名时"
                        + ("将自动一键安装" if effective_auto_install(data)
                           else "自动安装已关，需手动安装"))
    elif not info["registered"]:
        warnings.append("warp-core 已安装未注册：启用标记/域名时自动注册"
                        "（独立账号）")
    if stale:
        warnings.append(f"标记引用了不存在的节点（已忽略）: {stale}")
    return {**info, "enabled": bool(marked or data["domains"]),
            "marked_nodes": marked, "stale_marked_nodes": stale,
            "domains": data["domains"], "fail_open": data["fail_open"],
            "landing_failover": data["landing_failover"],
            "auto_install": effective_auto_install(data),
            "warnings": warnings}


def uninstall_check():
    """卸载 warp-core 前检查引用：有标记/域名引用时 can_uninstall=False。"""
    st = status()
    refs = {"marked_nodes": st["marked_nodes"], "domains": st["domains"]}
    can = not (refs["marked_nodes"] or refs["domains"])
    return {"can_uninstall": can, "references": refs,
            "installed": st["installed"], "registered": st["registered"],
            "home": st["home"],
            "hint": ("无引用，可安全卸载 warp-core" if can else
                     "先 xcore --yes server warp cleanup 清理引用回直连，"
                     "再卸载 warp-core，避免悬空配置")}


# ---------------------------------------------------------------- 配置合并

def _inbound_tag(node):
    return node.get("inbound_tag") or f"in-{node['id']}"


def _landing_map(config, nodes):
    """节点 -> 落地出站 tag：旧字段 egress=landing:<tag>/landing_tag，
    或无条件入站路由规则指向非 direct/block/warp 出站。"""
    out = {}
    for n in nodes:
        egress = n.get("egress") or ""
        if isinstance(egress, str) and egress.startswith("landing:"):
            out[n["id"]] = egress.split(":", 1)[1]
        elif n.get("landing_tag"):
            out[n["id"]] = n["landing_tag"]
    rules = (config.get("routing") or {}).get("rules") or []
    inbound_to_node = {_inbound_tag(n): n["id"] for n in nodes}
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        tag = rule.get("outboundTag")
        if not tag or tag in ("direct", "block", WARP_TAG) \
                or tag in _OWNED_OUTBOUNDS:
            continue
        # 只认无条件入站规则（带 domain/ip/port 等是窄规则，不算落地出口）
        if set(rule) - {"type", "inboundTag", "outboundTag"}:
            continue
        for inbound in rule.get("inboundTag") or []:
            nid = inbound_to_node.get(inbound)
            if nid and nid not in out:
                out[nid] = tag
    return out


def _default_provider(kind, **kw):
    if kind == "outbound":
        return _wc_json(["gen", "outbound", "--kernel", "xray",
                         "--tag", WARP_TAG, "--ip-preference", "ipv4"])
    if kind == "dns":
        return _wc_json(["gen", "dns", "--kernel", "xray",
                         "--inbound-tag", kw.get("inbound_tag", "warp-dns"),
                         "--tag", WARP_TAG, "--ip-preference", "ipv4"])
    args = ["gen", "route", "--kernel", "xray",
            "--inbound-tag", kw["inbound_tag"],
            "--egress", kw["egress"],
            "--fail-mode", kw["fail_mode"],
            "--ip-preference", "ipv4",
            "--tag", WARP_TAG]
    if kw.get("landing_tag"):
        args += ["--landing-tag", kw["landing_tag"]]
    args.append("--landing-failover" if kw.get("landing_failover")
                else "--no-landing-failover")
    if kw.get("landing_first"):
        args.append("--landing-first")
    if kw.get("domains"):
        args += ["--domains", ",".join(kw["domains"])]
    return _wc_json(args)


def _fragment(data):
    if isinstance(data, dict) and "fragment" in data:
        return data["fragment"], data.get("notes") or [], \
            data.get("requires") or []
    return data, [], []


def merge_config(config, nodes, data=None, provider=None):
    cfg, _report = merge_config_with_report(config, nodes, data, provider)
    return cfg


def merge_config_with_report(config, nodes, data=None, provider=None):
    """把 warp-core 片段合并进 base 配置。无标记/域名原样返回（不调用
    warp-core，没装也能建节点）；启用时规则前置，顺序
    warp-dns > 私网护栏 > 落地 > 域名 > 标记 > 用户规则/直连兜底，
    balancer/observatory/DNS fallback 组件整段保留并去重，
    direct 恒为默认（第一）出站且不指向不存在 tag。"""
    nodes = list(nodes or [])
    data = load_state(nodes) if data is None else _normalize_state(data)
    ids = [n["id"] for n in nodes]
    marked = [m for m in data["marked_nodes"] if m in ids]
    domains = data["domains"]
    cfg = copy.deepcopy(config)
    if not marked and not domains:
        return cfg, {"active": False, "notes": [], "requires": []}
    provider = provider or _default_provider
    fail_mode = "open" if data["fail_open"] else "closed"
    landing = _landing_map(cfg, nodes)
    notes, requires = [], []

    outbound_frag, n_, r_ = _fragment(provider("outbound"))
    notes += n_; requires += r_
    route_frags = []
    # 落地节点先、标记节点次之；无标记/落地时用一个 direct 入站取域名规则
    ordered = [i for i in ids if i in landing] + \
        [i for i in ids if i in marked and i not in landing]
    if not ordered:
        ordered = ids[:1]
    for nid in ordered or [None]:
        egress = "landing" if nid in landing else \
            "warp" if nid in marked else "direct"
        frag, n_, r_ = _fragment(provider(
            "route",
            inbound_tag=(_inbound_tag(next(n for n in nodes
                                           if n["id"] == nid))
                         if nid else "in-warp-domain"),
            egress=egress, fail_mode=fail_mode,
            landing_tag=landing.get(nid),
            landing_failover=data["landing_failover"],
            landing_first=nid in landing, domains=domains))
        notes += n_; requires += r_
        route_frags.append(frag)
    dns_frag, n_, r_ = _fragment(provider(
        "dns", inbound_tag=(_inbound_tag(next(
            n for n in nodes if n["id"] == ordered[0]))
            if ordered else "warp-dns")))
    notes += n_; requires += r_

    # ---- 出站：去旧 owned、加生成、direct 恒第一（默认兜底不悬空）
    existing_obs = [o for o in cfg.get("outbounds") or []
                    if o.get("tag") not in _OWNED_OUTBOUNDS]
    for o in existing_obs:
        if str(o.get("tag", "")).startswith(WARP_TAG):
            raise ValidationError(
                f"现有出站 tag {o['tag']} 以 warp 为前缀，会被 warp "
                "balancer selector（前缀匹配）误选，请改名后再启用 WARP",
                code="WARP_TAG_CONFLICT")
    for tag in set(landing.values()):
        if not any(o.get("tag") == tag for o in existing_obs):
            raise ValidationError(
                f"落地出站 {tag} 不存在，无法生成落地 failover 规则；"
                "先 server outbound add 该落地出站",
                code="WARP_LANDING_MISSING")
        if any(o.get("tag") != tag
               and str(o.get("tag", "")).startswith(tag)
               for o in existing_obs):
            raise ValidationError(
                f"落地 tag {tag} 是其他出站 tag 的前缀，会被 balancer "
                "selector 误选，请改名",
                code="WARP_TAG_CONFLICT")
    gen_obs = []
    if isinstance(outbound_frag, dict) and outbound_frag.get("tag"):
        gen_obs.append(outbound_frag)
    for frag in route_frags:
        gen_obs += frag.get("outbounds") or []
    seen_tags, merged_obs = set(), []
    for o in existing_obs + gen_obs:
        if o.get("tag") in seen_tags:
            continue
        seen_tags.add(o["tag"])
        merged_obs.append(copy.deepcopy(o))
    if "direct" not in seen_tags:
        merged_obs.insert(0, {"tag": "direct", "protocol": "freedom",
                              "settings": {}})
    else:
        merged_obs.sort(key=lambda o: 0 if o["tag"] == "direct" else 1)
    cfg["outbounds"] = merged_obs
    outbound_tags = {o["tag"] for o in merged_obs}

    # ---- 规则：分类排序前置，去重，摘除被替代的落地直达规则与旧 owned
    by_id = {n["id"]: n for n in nodes}
    landing_inbounds = {_inbound_tag(by_id[i]) for i in landing}
    marked_inbounds = {_inbound_tag(by_id[i]) for i in marked}

    def _rank(rule):
        inbound = set(rule.get("inboundTag") or [])
        if inbound == {"warp-dns"}:
            return 0
        if inbound & landing_inbounds:
            return 2
        if rule.get("domain"):
            return 3
        if inbound & marked_inbounds:
            return 4
        return 5

    warp_rules, seen_rules = [], set()
    for frag in route_frags:
        for rule in (frag.get("routing") or {}).get("rules") or []:
            # direct 节点规则不写：未标记走默认 direct 兜底，
            # 写死会遮蔽用户规则与私网阻断
            if rule.get("outboundTag") == "direct" and \
                    set(rule) <= {"type", "inboundTag", "outboundTag"}:
                continue
            key = json.dumps(rule, sort_keys=True, ensure_ascii=False)
            if key in seen_rules:
                continue
            seen_rules.add(key)
            warp_rules.append(copy.deepcopy(rule))
    # gen dns 的 warp-dns 规则与 route 的 fail-open 版重复时保留 route 版
    for rule in (dns_frag.get("routing") or {}).get("rules") or []:
        if set(rule.get("inboundTag") or []) == {"warp-dns"} and \
                any(set(r.get("inboundTag") or []) == {"warp-dns"}
                    for r in warp_rules):
            continue
        key = json.dumps(rule, sort_keys=True, ensure_ascii=False)
        if key not in seen_rules:
            seen_rules.add(key)
            warp_rules.append(copy.deepcopy(rule))
    warp_rules.sort(key=_rank)  # 稳定排序：同类内保持片段顺序（护栏在前）

    routing = cfg.setdefault("routing", {})
    user_rules = []
    has_private_block = False
    for rule in routing.get("rules") or []:
        if not isinstance(rule, dict):
            user_rules.append(rule)
            continue
        if rule.get("outboundTag") == "block" and \
                set(_PRIVATE_CIDRS) <= set(rule.get("ip") or []):
            has_private_block = True
        inbound = set(rule.get("inboundTag") or [])
        # 被 landing balancer 替代的无条件落地直达规则摘除（settings 不动，
        # cleanup 后自动恢复直达落地）
        if inbound and inbound <= landing_inbounds and \
                rule.get("outboundTag") in set(landing.values()) and \
                set(rule) <= {"type", "inboundTag", "outboundTag"}:
            continue
        # 旧 warp owned 规则摘除（重新生成，避免重复/悬空）
        if inbound == {"warp-dns"} or \
                rule.get("outboundTag") in _OWNED_OUTBOUNDS or \
                rule.get("balancerTag") in (
                    f"{WARP_TAG}-fallback",
                    *[f"{t}-fallback" for t in landing.values()]):
            continue
        user_rules.append(rule)

    guards = []
    if has_private_block and "block" in outbound_tags:
        affected = sorted(landing_inbounds | marked_inbounds)
        if affected:
            guards.append({"type": "field", "inboundTag": affected,
                           "ip": list(_PRIVATE_CIDRS),
                           "outboundTag": "block"})
        if domains:
            guards.append({"type": "field",
                           "domain": [f"domain:{d}" for d in domains],
                           "ip": list(_PRIVATE_CIDRS),
                           "outboundTag": "block"})
    dns_rules = [r for r in warp_rules if _rank(r) == 0]
    rest_rules = [r for r in warp_rules if _rank(r) != 0]
    routing["rules"] = dns_rules + guards + rest_rules + user_rules

    # ---- balancers / observatory（fallback 组件整段保留）
    owned_balancers = {f"{WARP_TAG}-fallback"} | \
        {f"{t}-fallback" for t in landing.values()}
    balancers = [b for b in routing.get("balancers") or []
                 if b.get("tag") not in owned_balancers]
    seen_b = {b.get("tag") for b in balancers}
    for frag in route_frags:
        for b in (frag.get("routing") or {}).get("balancers") or []:
            if b.get("tag") not in seen_b:
                seen_b.add(b["tag"])
                balancers.append(copy.deepcopy(b))
    if balancers:
        routing["balancers"] = balancers
    else:
        routing.pop("balancers", None)
    subjects = []
    ping = None
    for frag in route_frags:
        obs = frag.get("observatory") or {}
        for s in obs.get("subjectSelector") or []:
            if s not in subjects:
                subjects.append(s)
        ping = ping or obs.get("pingConfig")
    if subjects:
        existing_obs_cfg = cfg.get("observatory") or {}
        merged_subjects = list(existing_obs_cfg.get("subjectSelector")
                               or [])
        for s in subjects:
            if s not in merged_subjects:
                merged_subjects.append(s)
        cfg["observatory"] = {
            **existing_obs_cfg, "subjectSelector": merged_subjects,
            "pingConfig": existing_obs_cfg.get("pingConfig") or ping}

    # ---- DNS 防泄漏：合并 route/gen dns 片段，UseIPv4 强制（ipv4-only）
    warp_servers = []
    for frag in route_frags + [dns_frag]:
        for srv in (frag.get("dns") or {}).get("servers") or []:
            if srv not in warp_servers:
                warp_servers.append(copy.deepcopy(srv))
    if warp_servers:
        dns = cfg.setdefault("dns", {})
        existing_servers = [s for s in dns.get("servers") or []
                            if not (isinstance(s, dict)
                                    and s.get("tag") == "warp-dns")]
        merged_servers = list(warp_servers)
        for srv in existing_servers:
            if srv not in merged_servers:
                merged_servers.append(srv)
        dns["servers"] = merged_servers
        dns["queryStrategy"] = "UseIPv4"

    # ---- 悬空校验：规则/balancer 目标必须存在
    balancer_tags = {b["tag"] for b in balancers}
    for rule in routing["rules"]:
        if not isinstance(rule, dict):
            continue
        for key, valid in (("outboundTag", outbound_tags),
                           ("balancerTag", balancer_tags)):
            if rule.get(key) and rule[key] not in valid:
                raise ValidationError(
                    f"路由规则 {key}={rule[key]} 指向不存在的目标，"
                    "拒绝生成悬空配置", code="WARP_DANGLING_RULE")
    for b in balancers:
        if b.get("fallbackTag") and \
                b["fallbackTag"] not in outbound_tags:
            raise ValidationError(
                f"balancer {b['tag']} fallbackTag={b['fallbackTag']} "
                "指向不存在的出站，拒绝生成悬空配置",
                code="WARP_DANGLING_RULE")
    return cfg, {"active": True, "marked_nodes": marked,
                 "domains": domains, "landing": landing,
                 "fail_mode": fail_mode,
                 "notes": list(dict.fromkeys(notes)),
                 "requires": list(dict.fromkeys(requires))}


# ---------------------------------------------------------------- 写操作（事务）

def _apply_change(mutator, label, ensure_needed=False):
    """改 warp.json 后走 pipeline 落盘；失败恢复 warp.json 原文。

    ensure_needed 时先 ensure（装+注册），失败不改任何状态。
    """
    if ensure_needed:
        ensure()
    p = state_path()
    before = p.read_bytes() if p.exists() else None
    data = load_state()
    result = mutator(data)
    saved = save_state(data)
    try:
        from .. import pipeline
        applied = pipeline.apply_nodes(state.list_nodes(), label=label)
    except Exception:
        if before is None:
            p.unlink(missing_ok=True)
        else:
            p.write_bytes(before)
        raise
    out = {"warp": status(), "backup_id": applied["backup_id"],
           "health": applied["health"]}
    if isinstance(result, dict):
        out.update(result)
    out["state"] = {k: saved[k] for k in
                    ("marked_nodes", "domains", "fail_open",
                     "landing_failover", "auto_install")}
    return out


def mark_node(node_ref, on):
    node = state.get_node(node_ref)  # 不存在 -> NotFound(4)
    nid = node["id"]

    def mutate(data):
        if on and nid not in data["marked_nodes"]:
            data["marked_nodes"].append(nid)
        if not on:
            data["marked_nodes"] = [m for m in data["marked_nodes"]
                                    if m != nid]
        return {"node": nid, "marked": bool(on)}
    return _apply_change(mutate, f"warp mark {nid} {'on' if on else 'off'}",
                         ensure_needed=bool(on))


def domain_add(domain):
    d = normalize_domain(domain)

    def mutate(data):
        if d not in data["domains"]:
            data["domains"].append(d)
        return {"domain": d, "domains": list(data["domains"])}
    return _apply_change(mutate, f"warp domain add {d}",
                         ensure_needed=True)


def domain_remove(domain):
    d = normalize_domain(domain)

    def mutate(data):
        if d not in data["domains"]:
            raise ValidationError(f"域名不在名单中: {d}",
                                  code="DOMAIN_NOT_FOUND")
        data["domains"] = [x for x in data["domains"] if x != d]
        return {"domain": d, "domains": list(data["domains"])}
    return _apply_change(mutate, f"warp domain remove {d}")


def domain_list():
    return {"domains": load_state()["domains"]}


_SWITCHES = {"fail_open": "fail-open", "landing_failover": "landing-failover",
             "auto_install": "auto-install"}


def set_switch(name, on):
    if name not in _SWITCHES:
        raise UsageError(f"未知开关: {name}", code="UNKNOWN_COMMAND")
    if name == "auto_install":
        # 只影响 ensure 行为，不改配置，不重启
        data = load_state()
        data["auto_install"] = bool(on)
        saved = save_state(data)
        return {"warp": status(), "auto_install": saved["auto_install"],
                "note": "自动安装开关已保存；XCORE_WARP_AUTO_INSTALL=0 "
                        "环境变量仍可硬关闭"}

    def mutate(data):
        data[name] = bool(on)
        return {_SWITCHES[name].replace("-", "_"): bool(on)}
    return _apply_change(mutate, f"warp {_SWITCHES[name]} "
                                 f"{'on' if on else 'off'}")


def prune_missing_nodes():
    """删节点后摘除其 WARP 标记引用（配置已由删节点管线重建）。"""
    ids = {n["id"] for n in state.list_nodes()}
    data = load_state()
    stale = [m for m in data["marked_nodes"] if m not in ids]
    if stale:
        data["marked_nodes"] = [m for m in data["marked_nodes"]
                                if m in ids]
        save_state(data)
    return {"pruned_marked_nodes": stale}


def cleanup_references():
    """清理全部 WARP 引用（标记+域名）回直连/落地直达，供卸载前调用。"""
    before = load_state()

    def mutate(data):
        data["marked_nodes"] = []
        data["domains"] = []
        return {"removed_marked_nodes": before["marked_nodes"],
                "removed_domains": before["domains"],
                "note": "WARP 引用已清理，节点回原出口；"
                        "现在可安全卸载 warp-core"}
    return _apply_change(mutate, "warp cleanup")
