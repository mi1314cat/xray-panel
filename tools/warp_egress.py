#!/usr/bin/env python3
"""WARP egress marking for Xray configs (0.6.9).

Thin compatibility wrapper over xcore.server.warp.merge_config:
calls warp-core CLI gen outbound/route/dns and merges fragments with
priority landing > domain > mark > direct, rules inserted at the front
(not appended), balancers/observatory/DNS fallback components kept,
fail-mode defaults to open. No WARP logic lives here.

Usage: warp_egress.py --inbound-tag TAG --egress warp|direct|landing:<tag>
       [--domains a.com,b.com] [--fail-mode open|closed]
       [--no-landing-failover] [--warp-core BIN] < config.json
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xcore.server import warp as _warp  # noqa: E402

KERNEL = "xray"
PRIORITY = {"landing": 0, "warp": 1, "direct": 2}


def parse_egress(v):
    if v.startswith("landing:"):
        return "landing", v.split(":", 1)[1]
    if v in ("warp", "direct"):
        return v, "landing"
    raise ValueError(f"bad egress: {v}")


def wc_fragment(kind, inbound_tag, egress, landing_tag, warp_core,
                fail_mode="open", domains=(), landing_failover=True):
    """取 warp-core 片段（data 信封）。fail_mode 默认 open。"""
    old = os.environ.get("XCORE_WARP_CORE_BIN")
    if warp_core and warp_core != "warp-core":
        os.environ["XCORE_WARP_CORE_BIN"] = warp_core
    try:
        if kind == "outbound":
            return _warp._default_provider("outbound")
        if kind == "dns":
            return _warp._default_provider("dns", inbound_tag=inbound_tag)
        return _warp._default_provider(
            "route", inbound_tag=inbound_tag, egress=egress,
            fail_mode=fail_mode, landing_tag=landing_tag,
            landing_failover=landing_failover,
            landing_first=egress == "landing", domains=list(domains))
    finally:
        if old is None:
            os.environ.pop("XCORE_WARP_CORE_BIN", None)
        else:
            os.environ["XCORE_WARP_CORE_BIN"] = old


def apply_mark(config, inbound_tag, egress_value, warp_core="warp-core",
               fail_mode="open", provider=None, domains=(),
               landing_failover=True):
    """把单入站 egress 标记合并进 Xray 配置 dict，返回新配置。

    provider 兼容旧签名 provider(kind)->fragment，也可传新签名
    provider(kind, **kw)->data。direct 且无域名时原样返回（默认兜底，
    不写死 direct 规则遮蔽用户规则/私网阻断）。
    """
    egress, landing_tag = parse_egress(egress_value)
    node_id = inbound_tag[3:] if inbound_tag.startswith("in-") \
        else inbound_tag
    node = {"id": node_id, "inbound_tag": inbound_tag}
    if egress == "landing":
        node["egress"] = egress_value
    data = _warp.default_state()
    data["fail_open"] = fail_mode == "open"
    data["landing_failover"] = bool(landing_failover)
    data["domains"] = [_warp.normalize_domain(d) for d in domains]
    if egress in ("warp", "landing"):
        # landing 时借标记激活合并，merge 内落地优先于标记
        data["marked_nodes"] = [node_id]
    if provider is not None:
        def adapted(kind, **kw):
            try:
                return provider(kind, **kw)
            except TypeError:
                try:
                    return provider(kind)
                except KeyError:
                    if kind == "dns":  # 旧 provider 无 dns 片段
                        return {}
                    raise
        use_provider = adapted
    else:
        def use_provider(kind, **kw):
            return wc_fragment(
                kind, kw.get("inbound_tag", inbound_tag),
                kw.get("egress", egress), kw.get("landing_tag", landing_tag),
                warp_core, kw.get("fail_mode", fail_mode),
                kw.get("domains", domains),
                kw.get("landing_failover", landing_failover))
    return _warp.merge_config(config, [node], data=data,
                              provider=use_provider)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inbound-tag", required=True)
    ap.add_argument("--egress", required=True)
    ap.add_argument("--warp-core", default="warp-core")
    ap.add_argument("--fail-mode", default="open",
                    choices=["open", "closed"])
    ap.add_argument("--domains", default="")
    ap.add_argument("--landing-failover", action="store_true",
                    default=True)
    ap.add_argument("--no-landing-failover", dest="landing_failover",
                    action="store_false")
    a = ap.parse_args()
    cfg = json.loads(sys.stdin.read())
    domains = [d for d in a.domains.split(",") if d.strip()]
    out = apply_mark(cfg, a.inbound_tag, a.egress, a.warp_core,
                     a.fail_mode, domains=domains,
                     landing_failover=a.landing_failover)
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
