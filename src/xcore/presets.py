"""推荐预置档位：历史版本 conf/lib/preset.sh 全部 30 档迁移
+ 新增 2 档 8443 TLS 真回落 + 新增 1 档 WS+ECH 接入档。

每档带 tier(core/cdn/compat/special，旧分档表原值)、title、scene、source。
supported=False 的档位保留在列表中明示原因，node add 选用时硬报错
（server/nodes.resolve_params），禁止假支持。已用真实内核
v26.12.22 对全部 30 档做服务端入站 + 客户端产物 `xray run -test`，
30 档均可生成合法配置，故当前无 supported=False 档位；语义与旧档名
有出入处（Trojan 无 Vision、SS+TLS/Reality 仅 TCP 等）在 scene 中明示。
sing-box 专有协议（TUIC/AnyTLS/Naive 等）不进预置、不进模型。
"""

# requires 取值与 node add 参数同名：domain/cert_file/key_file/
# reality_target/server_names。extras 字段（vless_encryption/mldsa65/ech/
# xhttp_mode/auth/method）由 resolve_params 展开为显式参数并回显。
_TLS_REQ = ["domain", "cert_file", "key_file"]
_REALITY_REQ = ["reality_target", "server_names"]


def _p(name, title, scene, tier, protocol, transport, security, source,
       flow="", entry="direct", requires=None, **extras):
    p = {
        "name": name, "title": title, "scene": scene, "tier": tier,
        "protocol": protocol, "transport": transport, "security": security,
        "flow": flow, "entry": entry,
        "requires": list(requires or []),
        "source": source, "supported": True,
    }
    p.update(extras)
    return p


PRESETS = [
    # ---------------- VLESS 12 ----------------
    _p("vless-reality-vision-pq", "隐匿优先 · REALITY + Vision + 后量子",
       "core 直连，裸 TCP + Vision + ML-KEM-768 会话加密 + ML-DSA-65 "
       "握手签名，全套后量子，不依赖域名证书，抗 DPI 最强，新装首选",
       "core", "vless", "raw", "reality", "旧 preset.sh VLESS ①",
       flow="xtls-rprx-vision", requires=_REALITY_REQ,
       vless_encryption=True, mldsa65=True),
    _p("vless-reality-vision", "隐匿优先 · REALITY + Vision",
       "core 直连，抗 DPI 强，不依赖域名和证书；与 ① 的区别是无后量子增强",
       "core", "vless", "raw", "reality", "旧 preset.sh VLESS ②",
       flow="xtls-rprx-vision", requires=_REALITY_REQ),
    _p("vless-encryption-raw", "最轻 · 后量子裸 TCP",
       "裸 TCP + ML-KEM-768 会话加密，不套 TLS/REALITY，延迟最低；"
       "无握手伪装，security=none 靠 VLESS Encryption 保护公网流量",
       "special", "vless", "raw", "none", "旧 preset.sh VLESS ③",
       vless_encryption=True),
    _p("vless-xhttp-tls", "CDN 友好 · XHTTP + TLS",
       "官方主推传输，可走 CDN（cdn=true 时只允许 HTTP 类传输）；"
       "直连形态需域名证书，Nginx/CDN 插入形态见 entry=nginx",
       "cdn", "vless", "xhttp", "tls", "旧 preset.sh VLESS ④",
       requires=_TLS_REQ),
    _p("vless-xhttp-tls-ech-pq", "CDN + ECH + 后量子",
       "XHTTP + TLS + ECH（ClientHello 加密，真实 SNI 不外泄）+ "
       "ML-KEM-768；走橙云时防域名字面探测，需可信证书；ECH 密钥对"
       "由 xray tls ech 现场生成，客户端产物带 echConfigList",
       "cdn", "vless", "xhttp", "tls", "旧 preset.sh VLESS ⑤",
       requires=_TLS_REQ, vless_encryption=True, ech=True),
    _p("vless-xhttp-reality-stream-up", "REALITY + XHTTP 上下行分离",
       "mode=stream-up 上下行真正分离（REALITY 下 auto 会退化 stream-one）；"
       "不加 Vision（XTLS 只支持裸 TCP 直连），不依赖域名证书",
       "core", "vless", "xhttp", "reality", "旧 preset.sh VLESS ⑥",
       requires=_REALITY_REQ, xhttp_mode="stream-up"),
    _p("vless-ws-tls", "WS + TLS（官方已弃用）",
       "compat 兼容档：官方推荐换 XHTTP，仅服务端/CDN 明确只吃 WS 时选",
       "compat", "vless", "websocket", "tls", "旧 preset.sh VLESS ⑦",
       requires=_TLS_REQ),
    _p("vless-ws-tls-ech", "WS + TLS + ECH（外部项目接入）",
       "供 ARGO 等外部项目接入：回环入站 + 隧道转发 TLS 时用，"
       "ECH 加密 ClientHello；显式 --listen 127.0.0.1 --public-host "
       "<隧道域名> --external-port 443，见 docs/integration.md",
       "special", "vless", "websocket", "tls", "新增（接入档）",
       requires=_TLS_REQ, ech=True),
    _p("vless-grpc-tls", "gRPC + TLS（官方已弃用）",
       "compat 兼容档：gRPC 走 HTTP/2（alpn 首位 h2），迁移目标 XHTTP",
       "compat", "vless", "grpc", "tls", "旧 preset.sh VLESS ⑧",
       requires=_TLS_REQ),
    _p("vless-httpupgrade-tls", "HTTPUpgrade + TLS（官方已弃用）",
       "compat 兼容档：比 WS 更轻的 HTTP 升级，迁移目标 XHTTP",
       "compat", "vless", "httpupgrade", "tls", "旧 preset.sh VLESS ⑨",
       requires=_TLS_REQ),
    _p("vless-tls-vision", "VLESS TCP + TLS + Vision",
       "直连，有域名证书时使用；抗 DPI 弱于 REALITY",
       "core", "vless", "raw", "tls", "旧 preset.sh VLESS ⑩",
       flow="xtls-rprx-vision", requires=_TLS_REQ),
    _p("vless-xhttp-reality", "VLESS + REALITY + XHTTP",
       "REALITY 的 XHTTP 形态，mode=auto（合流）；REALITY 不能走 CDN，"
       "为直连档（旧分档表标 cdn，tier 沿旧值，scene 以实测为准）",
       "cdn", "vless", "xhttp", "reality", "旧 preset.sh VLESS ⑪",
       requires=_REALITY_REQ, xhttp_mode="auto"),
    _p("vless-grpc-reality", "VLESS + REALITY + gRPC",
       "REALITY 套 gRPC（白名单内合法）；只有明确需要 gRPC 时手选",
       "special", "vless", "grpc", "reality", "旧 preset.sh VLESS ⑫",
       requires=_REALITY_REQ),
    # ---------------- Trojan 5 ----------------
    _p("trojan-reality", "隐匿优先 · REALITY",
       "裸 TCP + REALITY，Trojan 侧最抗 DPI；旧档名含 Vision，但 "
       "Trojan 无 flow 字段（26.x 已移除），本档不生成 flow",
       "core", "trojan", "raw", "reality", "旧 preset.sh Trojan ①",
       requires=_REALITY_REQ),
    _p("trojan-xhttp-tls", "CDN 友好 · XHTTP + TLS",
       "官方主推传输，可走 CDN；需域名证书",
       "cdn", "trojan", "xhttp", "tls", "旧 preset.sh Trojan ②",
       requires=_TLS_REQ),
    _p("trojan-ws-tls", "WS + TLS（官方已弃用）",
       "compat 兼容档：官方推荐换 XHTTP",
       "compat", "trojan", "websocket", "tls", "旧 preset.sh Trojan ③",
       requires=_TLS_REQ),
    _p("trojan-grpc-tls", "gRPC + TLS（官方已弃用）",
       "compat 兼容档：gRPC 走 HTTP/2，迁移目标 XHTTP",
       "compat", "trojan", "grpc", "tls", "旧 preset.sh Trojan ④",
       requires=_TLS_REQ),
    _p("trojan-tls", "裸 TCP + TLS",
       "最常见的 Trojan 默认选择；无 Vision/flow",
       "special", "trojan", "raw", "tls", "旧 preset.sh Trojan ⑤",
       requires=_TLS_REQ),
    # ---------------- VMess 5 ----------------
    _p("vmess-xhttp-tls", "CDN 友好 · XHTTP + TLS",
       "官方主推传输，可走 CDN；VMess AEAD（alterId=0），需域名证书",
       "cdn", "vmess", "xhttp", "tls", "旧 preset.sh VMess ①",
       requires=_TLS_REQ),
    _p("vmess-ws-tls", "WS + TLS（官方已弃用）",
       "compat 兼容档：官方推荐换 XHTTP",
       "compat", "vmess", "websocket", "tls", "旧 preset.sh VMess ②",
       requires=_TLS_REQ),
    _p("vmess-grpc-tls", "gRPC + TLS（官方已弃用）",
       "compat 兼容档：gRPC 走 HTTP/2，迁移目标 XHTTP",
       "compat", "vmess", "grpc", "tls", "旧 preset.sh VMess ③",
       requires=_TLS_REQ),
    _p("vmess-httpupgrade-tls", "HTTPUpgrade + TLS（官方已弃用）",
       "compat 兼容档：比 WS 更轻的 HTTP 升级，迁移目标 XHTTP",
       "compat", "vmess", "httpupgrade", "tls", "旧 preset.sh VMess ④",
       requires=_TLS_REQ),
    _p("vmess-tls", "裸 TCP + TLS",
       "VMess 裸 TCP + TLS；VMess 自身 AEAD 加密叠加 TLS",
       "special", "vmess", "raw", "tls", "旧 preset.sh VMess ⑤",
       requires=_TLS_REQ),
    # ---------------- Shadowsocks 3 ----------------
    _p("shadowsocks-reality", "隐匿优先 · REALITY",
       "SS 2022 裸 TCP + REALITY 靠握手伪装补抗识别；外层安全下仅 "
       "TCP（UDP 中继不可用），分享链接不编码外层、请用出站 JSON 产物",
       "core", "shadowsocks", "raw", "reality", "旧 preset.sh SS ①",
       requires=_REALITY_REQ, method="2022-blake3-aes-128-gcm"),
    _p("shadowsocks-tls", "裸 TCP + TLS",
       "SS 2022 + TLS；外层安全下仅 TCP（UDP 中继不可用），分享链接"
       "不编码外层、请用出站 JSON 产物",
       "special", "shadowsocks", "raw", "tls", "旧 preset.sh SS ②",
       requires=_TLS_REQ, method="2022-blake3-aes-128-gcm"),
    _p("shadowsocks-2022", "Shadowsocks 2022",
       "直连，协议简单，适合兼容场景；无外层伪装，TCP+UDP 中继可用；"
       "旧 AEAD 方法可用显式 --method 选择（兼容档）",
       "special", "shadowsocks", "raw", "none", "旧 preset.sh SS ③",
       method="2022-blake3-aes-128-gcm"),
    # ---------------- Hysteria2 1 ----------------
    _p("hysteria2-tls", "标准 (UDP + TLS)",
       "Xray hysteria 协议（version=2）+ hysteria 传输，UDP + TLS "
       "(alpn h3)；需域名证书，端口查 UDP 占用",
       "core", "hysteria", "hysteria", "tls", "旧 preset.sh Hysteria2 ①",
       requires=_TLS_REQ),
    # ---------------- SOCKS 2 / HTTP 2 ----------------
    _p("socks-noauth", "SOCKS5 · 无认证",
       "仅回环监听（默认 127.0.0.1）；无认证公网监听校验层拒绝",
       "special", "socks", "raw", "none", "旧 preset.sh SOCKS ①",
       auth=False),
    _p("socks-tls", "SOCKS5 + TLS",
       "默认回环 + 自动生成账号密码认证；公网监听需显式 --listen "
       "0.0.0.0（CLI 层应加 --yes 警告），需域名证书",
       "special", "socks", "raw", "tls", "旧 preset.sh SOCKS ②",
       requires=_TLS_REQ, auth=True),
    _p("http-noauth", "HTTP 代理 · 无认证",
       "仅回环监听（默认 127.0.0.1）；无认证公网监听校验层拒绝",
       "special", "http", "raw", "none", "旧 preset.sh HTTP ①",
       auth=False),
    # ---------------- TLS 真回落 2（新增） ----------------
    _p("vless-tls-fallback-8443", "TLS 真回落 · VLESS 8443",
       "Xray 在 8443 终结 TLS + Vision，认证失败 fallbacks 到本机 "
       "landing 真站（127.0.0.1:18080）；与 VLESS Encryption 互斥；"
       "Nginx 插入档无此语义，两者分开标注。需域名证书，landing "
       "自动拉起",
       "core", "vless", "raw", "tls", "新增（真回落）",
       flow="xtls-rprx-vision", entry="tls-fallback", port=8443,
       requires=_TLS_REQ, fallbacks=True),
    _p("trojan-tls-fallback-8443", "TLS 真回落 · Trojan 8443",
       "Xray 在 8443 终结 TLS，错密码/未认证流量 fallbacks 到本机 "
       "landing 真站；需域名证书，landing 自动拉起",
       "core", "trojan", "raw", "tls", "新增（真回落）",
       entry="tls-fallback", port=8443,
       requires=_TLS_REQ, fallbacks=True),
    _p("http-tls", "HTTP 代理 + TLS",
       "默认回环 + 自动生成账号密码认证；公网监听需显式 --listen "
       "0.0.0.0（CLI 层应加 --yes 警告），需域名证书",
       "special", "http", "raw", "tls", "旧 preset.sh HTTP ②",
       requires=_TLS_REQ, auth=True),
]

_BY_NAME = {p["name"]: p for p in PRESETS}


def list_presets():
    return PRESETS


def get_preset(name):
    return _BY_NAME.get(name)
