import importlib.util
import pathlib
import unittest

p = pathlib.Path(__file__).parent.parent / "tools" / "warp_egress.py"
spec = importlib.util.spec_from_file_location("we", p)
we = importlib.util.module_from_spec(spec)
spec.loader.exec_module(we)


def provider(kind, **kw):
    if kind == "outbound":
        return {"fragment": {"protocol": "wireguard", "tag": "warp",
                             "settings": {}}, "notes": [], "requires": []}
    if kind == "dns":
        return {"fragment": {"dns": {"servers": [
                    {"address": "https://1.1.1.1/dns-query",
                     "tag": "warp-dns"}], "queryStrategy": "UseIPv4"},
                "routing": {"rules": [{"type": "field",
                                       "inboundTag": ["warp-dns"],
                                       "outboundTag": "warp"}]}},
                "notes": [], "requires": []}
    inbound = kw["inbound_tag"]
    fail_open = kw["fail_mode"] == "open"
    rules = [{"type": "field", "inboundTag": ["warp-dns"],
              "balancerTag" if fail_open else "outboundTag":
              "warp-fallback" if fail_open else "warp"}]
    for d in kw.get("domains") or []:
        rules.append({"type": "field", "domain": [f"domain:{d}"],
                      "balancerTag" if fail_open else "outboundTag":
                      "warp-fallback" if fail_open else "warp"})
    node_rule = {"type": "field", "inboundTag": [inbound]}
    if kw["egress"] == "warp" and fail_open:
        node_rule["balancerTag"] = "warp-fallback"
    elif kw["egress"] == "landing" and kw.get("landing_failover"):
        node_rule["balancerTag"] = f"{kw['landing_tag']}-fallback"
    else:
        node_rule["outboundTag"] = {"warp": "warp", "direct": "direct",
                                    "landing": kw.get("landing_tag")}[
                                        kw["egress"]]
    if kw.get("landing_first"):
        rules.insert(1, {"type": "field", "inboundTag": [inbound],
                         "balancerTag": f"{kw['landing_tag']}-fallback"})
    rules.append(node_rule)
    frag = {"routing": {"rules": rules, "balancers": [
                {"tag": "warp-fallback", "selector": ["warp"],
                 "fallbackTag": "wc-direct-v4"}]},
            "outbounds": [{"protocol": "freedom", "tag": "wc-direct-v4"}],
            "observatory": {"subjectSelector": ["warp"],
                            "pingConfig": {"interval": "10s"}},
            "dns": {"servers": [{"address": "https://1.1.1.1/dns-query",
                                 "tag": "warp-dns"}],
                    "queryStrategy": "UseIPv4"}}
    return {"fragment": frag, "notes": [], "requires": []}


BASE = {
    "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}},
                  {"tag": "block", "protocol": "blackhole", "settings": {}},
                  {"tag": "landing", "protocol": "socks",
                   "settings": {"address": "127.0.0.1", "port": 1080}}],
    "routing": {"rules": [
        {"type": "field", "domain": ["domain:user.example"],
         "outboundTag": "direct"},
        {"type": "field", "ip": ["10.0.0.0/8", "172.16.0.0/12",
                                 "192.168.0.0/16", "127.0.0.0/8",
                                 "169.254.0.0/16", "::1/128", "fc00::/7",
                                 "fe80::/10"],
         "outboundTag": "block"}]},
}


class T(unittest.TestCase):
    def test_warp_mark_rules_front_fallback_kept_fail_open_default(self):
        out = we.apply_mark(BASE, "in-n1", "warp", provider=provider)
        rules = out["routing"]["rules"]
        mark_i = next(i for i, r in enumerate(rules)
                      if r.get("inboundTag") == ["in-n1"]
                      and r.get("balancerTag"))
        user_i = next(i for i, r in enumerate(rules)
                      if r.get("domain") == ["domain:user.example"])
        self.assertLess(mark_i, user_i)  # 不追加末尾
        self.assertEqual(rules[mark_i]["balancerTag"], "warp-fallback")
        self.assertIn("balancers", out["routing"])
        self.assertIn("observatory", out)
        self.assertEqual(out["outbounds"][0]["tag"], "direct")
        self.assertIn("warp", [o["tag"] for o in out["outbounds"]])
        self.assertEqual(out["dns"]["queryStrategy"], "UseIPv4")

    def test_domain_rule_before_mark(self):
        out = we.apply_mark(BASE, "in-n1", "warp", provider=provider,
                            domains=["example.com"])
        rules = out["routing"]["rules"]
        domain_i = next(i for i, r in enumerate(rules)
                        if r.get("domain") == ["domain:example.com"])
        mark_i = next(i for i, r in enumerate(rules)
                      if r.get("inboundTag") == ["in-n1"]
                      and r.get("balancerTag"))
        self.assertLess(domain_i, mark_i)

    def test_direct_no_rule(self):
        out = we.apply_mark(BASE, "in-n1", "direct", provider=provider)
        self.assertEqual(out, BASE)

    def test_bad_egress(self):
        with self.assertRaises(ValueError):
            we.parse_egress("bogus")

    def test_landing_parse(self):
        self.assertEqual(we.parse_egress("landing:hk"), ("landing", "hk"))


if __name__ == "__main__":
    unittest.main()
