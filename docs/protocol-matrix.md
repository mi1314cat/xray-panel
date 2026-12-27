# 协议支持矩阵（与实测一致）

内核基线 v26.12.22。六列：内核 / 服务端 / 客户端产物 / 交互 / 非交互 / 实测。
实测口径：真实内核 `xray run -test` 对服务端入站与客户端产物逐组合校验
（`tests/unit/test_protocols.py::TestRealKernelMatrix`，33 预置 + 显式
组合逐组合 × 2 份配置）；客户端链接解析覆盖全部产物协议
（往返测试）。真连实测：客户端真连
已验 Reality/SS/8443 回落/XHTTP·WS 经 Nginx/ML-DSA-65/ECH/hysteria
（出口均为服务端 IP）；fallback 在 服务端上完成三重验证（未认证探针命中
landing / 错凭据回落 / 真凭据连通）。TUN 为客户端透明代理层，不改变
协议组合，不单列协议行（实测见 TUN 交付记录）。
交互列：菜单与 CLI 同一核心函数，菜单已全量对齐 CLI 主要功能
（分类子菜单，映射见 `docs/menu-cli-map.md`）；预置档可在菜单内
选档创建（服务端 → 2），显式组合创建走 CLI。

## 预置 33 档（旧 30 档 + 2 档回落 + 1 档 WS+ECH 接入）

VLESS 13 档默认开 ENC（VLESS Encryption，ML-KEM-768），唯一例外
vless-tls-fallback-8443（与 fallbacks 互斥）；`--no-vless-encryption`
可关。客户端产物/分享链接带 `encryption` 参数。

| 档位 | tier | 内核 | 服务端 | 客户端产物 | 交互 | 非交互 | 实测 |
|---|---|---|---|---|---|---|---|
| vless-reality-vision-pq（① REALITY+Vision+ML-KEM+ML-DSA-65） | core | ✓ | ✓ | ✓ link/outbound | 菜单:服务端1/2/4 | ✓ preset | -test 双份 + ML-DSA-65 真连 |
| vless-reality-vision（②） | core | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 + 服务端真连 |
| vless-encryption-raw（③ 裸 TCP+ML-KEM） | special | ✓ | ✓ | ✓ encryption 参数 | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vless-xhttp-tls（④） | cdn | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 + XHTTP 经 Nginx 真连 |
| vless-xhttp-tls-ech-pq（⑤ XHTTP+TLS+ECH+ML-KEM） | cdn | ✓ | ✓ echServerKeys | ✓ echConfigList/ech 参数 | 菜单:服务端1/2/4 | ✓ | -test 双份 + ECH 真连 |
| vless-xhttp-reality-stream-up（⑥） | core | ✓ | ✓ | ✓ mode=stream-up | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vless-ws-tls（⑦ 官方弃用） | compat | ✓ | ✓ | ✓ type=ws | 菜单:服务端1/2/4 | ✓ | -test 双份 + WS 经 Nginx 真连 |
| vless-grpc-tls（⑧ 官方弃用） | compat | ✓ | ✓ alpn h2 | ✓ serviceName | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vless-httpupgrade-tls（⑨ 官方弃用） | compat | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vless-tls-vision（⑩） | core | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vless-xhttp-reality（⑪ mode=auto） | cdn* | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vless-grpc-reality（⑫） | special | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| trojan-reality（① 无 flow，旧档名 Vision 不适用） | core | ✓ | ✓ | ✓ pbk/sid | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| trojan-xhttp-tls（②） | cdn | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| trojan-ws-tls（③ 官方弃用） | compat | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| trojan-grpc-tls（④ 官方弃用） | compat | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| trojan-tls（⑤） | special | ✓（官方标 deprecated） | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vmess-xhttp-tls（①） | cdn | ✓ | ✓ clients/alterId=0 | ✓ vmess:// base64 | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vmess-ws-tls（② 官方弃用） | compat | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vmess-grpc-tls（③ 官方弃用） | compat | ✓ | ✓ | ✓ path=serviceName | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vmess-httpupgrade-tls（④ 官方弃用） | compat | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vmess-tls（⑤ 裸 TCP+TLS） | special | ✓ | ✓ | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| shadowsocks-reality（① SS2022+REALITY，仅 TCP） | core | ✓ | ✓ network=tcp | △ link 不编码外层，用 outbound JSON | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| shadowsocks-tls（② SS2022+TLS，仅 TCP） | special | ✓ | ✓ network=tcp | △ 同上 | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| shadowsocks-2022（③ 无外层，TCP+UDP） | special | ✓ | ✓ | ✓ ss:// | 菜单:服务端1/2/4 | ✓ | -test 双份 + 服务端真连 |
| hysteria2-tls（① hysteria v2 UDP+TLS alpn h3） | core | ✓ | ✓ version=2/clients[].auth+hysteriaSettings.auth | ✓ hysteria2:// | 菜单:服务端1/2/4 | ✓ | -test 双份 + 真连 |
| socks-noauth（① 默认回环，--listen 可改公网须 --yes） | special | ✓ | ✓ auth=noauth | ✓ socks:// | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| socks-tls（② 默认回环+认证） | special | ✓ | ✓ accounts | ✓ | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| http-noauth（① 默认回环，--listen 可改公网须 --yes） | special | ✓ | ✓ | ✓ http:// | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| http-tls（② 默认回环+认证） | special | ✓ | ✓ accounts | ✓ https:// | 菜单:服务端1/2/4 | ✓ | -test 双份 |
| vless-tls-fallback-8443（新增） | core | ✓ fallbacks | ✓ dest=127.0.0.1:18080 | ✓ | 菜单:服务端1/2/12-15 | ✓ preset/--fallbacks | -test 双份 + 本地与服务端三重（探针/错凭据/真连） |
| trojan-tls-fallback-8443（新增） | core | ✓ fallbacks | ✓ dest 同上 | ✓ | 菜单:服务端1/2/12-15 | ✓ | -test 双份 |

\* vless-xhttp-reality 的 tier 沿旧分档表标 cdn，但 REALITY 不能走 CDN，
实际为直连档，scene 已明示。33 档全部 supported=true（真实内核逐档
-test 通过）；supported=false 机制已实现（列表明示原因、node add 硬报错
PRESET_UNSUPPORTED），当前无此类档位。

## 显式组合（--protocol/--transport/--security）

| 组合 | 内核 | 服务端 | 客户端产物 | 交互 | 非交互 | 实测 |
|---|---|---|---|---|---|---|
| VLESS raw/websocket/grpc/httpupgrade/xhttp × tls | ✓ | ✓ | ✓ type/security/path/host/serviceName/mode/sni/fp | 菜单列表；创建走 CLI | ✓ | -test 双份 |
| VLESS raw/xhttp/grpc × reality（+ML-DSA-65 可选） | ✓ | ✓ mldsa65Seed | ✓ pbk/sid/pqv | 菜单列表；创建走 CLI | ✓ | -test 双份 |
| VLESS none + Encryption（任意传输；raw 可加 Vision） | ✓ | ✓ decryption | ✓ encryption | 菜单列表；创建走 CLI | ✓ | -test 双份 |
| VLESS/Trojan none 回环（私网用途） | ✓ | ✓ | ✓ 地址强制 127.0.0.1 | 菜单列表；创建走 CLI | ✓ | -test 双份 |
| VMess xhttp/websocket/grpc/httpupgrade/raw × tls；none（AEAD） | ✓ | ✓ | ✓ vmess:// | 菜单列表；创建走 CLI | ✓ | -test 双份 |
| Trojan raw/xhttp/websocket/grpc/httpupgrade × tls；raw/xhttp/grpc × reality | ✓ | ✓ 无 flow | ✓ | 菜单列表；创建走 CLI | ✓ | -test 双份 |
| SS 2022 三方法 + 旧 AEAD（aes-128/256-gcm、chacha20-poly1305）× none/tls/reality | ✓ | ✓ 密码长度校验 | ✓/△ 外层见上 | 菜单列表；创建走 CLI | ✓ | -test 双份 |
| SOCKS/HTTP raw × none/tls（默认回环+认证；无认证公网拒绝） | ✓ | ✓ | ✓ | 菜单列表；创建走 CLI | ✓ | -test 双份 |
| Hysteria（version=2）hysteria 传输 × tls（UDP 端口占用检查） | ✓ | ✓ | ✓ | 菜单列表；创建走 CLI | ✓ | -test 双份 |
| entry=nginx：vless/vmess/trojan × HTTP 类传输 × none + 回环 | ✓ | ✓ | ✓ 指向 domain:443 TLS | 菜单列表；插入走 CLI | ✓（插入由 nginx 模块） | -test 双份（无回落语义，不宣传为回落） + XHTTP·WS 经 Nginx 真连 |
| entry=tls-fallback / --fallbacks：VLESS·Trojan+RAW+TLS，默认 8443 | ✓ | ✓ landing 自动拉起 | ✓ 普通 TLS 产物 | 菜单:服务端12-15 | ✓ fallback enable/disable/status | 本地与服务端三重（探针/错凭据/真连） |
| cdn=true：仅 HTTP 类传输，reality/raw 拒绝 | ✓ | ✓ | ✓ external_port 可指边缘 443 | 菜单列表；创建走 CLI | ✓ | 校验单测 |
| 批量 batch_add（预校验整批/部分成功退出 5） | — | ✓ 复用单节点 add | ✓ | 菜单:服务端5 | ✓ batch add | contract 单测 |

## 不支持 / 硬报错（校验层，退出 3）

| 组合 | 原因 |
|---|---|
| REALITY + websocket/httpupgrade | 内核白名单只允许 raw/xhttp/grpc（-test 不拦、真连必失败） |
| Vision flow 非 VLESS+RAW+TLS/REALITY/Encryption | XTLS 只支持直接承载（-test 放行 xhttp+vision、真连失败） |
| Trojan + flow | Trojan 无 flow 字段（26.x 已移除） |
| fallbacks + VLESS Encryption / + REALITY / 非 VLESS·Trojan+RAW+TLS / xver≠0 | 互斥/组合限制硬报错 |
| VLESS/Trojan none 公网直连（无 Encryption） | 内核只允许连私网；回环/nginx/Encryption 可用 |
| SOCKS/HTTP 无认证公网监听 | 开放代理风险，拒绝生成 |
| TUIC/AnyTLS/Naive/ShadowTLS/WireGuard | sing-box 专有协议，Xray 内核不支持，不进模型 |
| VMess + reality、SOCKS/HTTP + reality、SS 非 raw 传输、hysteria 非 tls | 协议×传输×安全层矩阵外 |
| ECH 非 tls / ML-DSA-65 非 reality / Encryption 非 vless | 增强项适用范围 |

## 暴露面标签与一键选择（0.6.3）

每档带 `exposure`（public/cdn/tunnel/loopback/compat）、
`default_listen`、`recommended`、`risk`，`preset list` 同源输出。
公网推荐集（`batch add --all-public` / 菜单默认勾选）：
vless-reality-vision-pq、vless-xhttp-tls-ech-pq、
vless-xhttp-reality-stream-up、trojan-reality、vmess-xhttp-tls、
shadowsocks-reality、hysteria2-tls。隧道/回环/兼容档默认不勾，
勾选时显示风险；回落两档固定 8443 互斥。默认监听可 `--listen` 改，
无认证公网须 `--yes`。高级参数（XHTTP extra/downloadSettings/xmux、
fingerprint/spiderX、TLS 版本/ALPN/套件、gRPC/WS、Hysteria 拥塞）
见 `docs/integration.md`。
