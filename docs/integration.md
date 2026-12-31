# 外部项目接入指南（Integration）

面向把 X Core 当作「节点后端」调用的外部项目（如后续独立的 ARGO 隧道
项目）：外部项目负责隧道/DNS/公网入口，X Core 负责服务端入站的
建/查/改/删、配置生成管线（内核校验→原子替换→重启→健康检查→失败
回滚）与客户端产物（分享链接/出站 JSON）。

本文所有命令与字段以代码为准（证书为「查找已有 + 自签」，无 ACME 申请，
`src/xcore/cli_server.py` / `cli_common.py` / `validate.py` /
`presets.py` / `gen_server.py` / `gen_client.py` / `server/nodes.py`），
并由契约测试 `tests/contract/test_integration_fake_argo.py` 以子进程
无 TTY 方式实测覆盖（建 vless+ech+ws 回环节点→show→产物断言→
config check→删）。当前缺失能力在 §10 明确标注「待补」，不要按本文
之外的想象调用。通用契约见 `docs/agent-guide.md`，协议矩阵见
`docs/protocol-matrix.md`。

## 1. 调用约定

- 统一入口 `xcore`，全局开关必须在命令最前：
  `xcore --json [--yes] [--dry-run] <命令> [参数]`。
  外部程序应始终带 `--json`，并关闭 stdin（或不依赖 TTY）；
  无 TTY 时行为与有 TTY 一致，危险操作缺 `--yes` 直接退出 2，
  不会阻塞等输入，也不会假成功。
- `--json` 时 stdout 只有一个 JSON 对象，诊断走 stderr：

  ```json
  {"ok": true,  "command": "server node add", "data": {...}, "warnings": []}
  {"ok": false, "command": "server node add",
   "error": {"code": "PORT_IN_USE", "message": "...", "detail": {...}}}
  ```

  注意：顶层 `warnings` 当前恒为 `[]`；节点创建/修改的警告在
  `data.warnings` 里（如未设 `--public-host` 时产物指向 127.0.0.1）。
  `command` 是命令路径前三段拼接，不要用它做逻辑判断，用退出码 +
  `error.code`。
- 退出码：

  | 码 | 含义 | 外部项目处理 |
  |---|---|---|
  | 0 | 成功且已实际生效（管线健康检查通过） | 继续 |
  | 1 | 运行失败（服务未运行、健康检查失败已回滚、内核校验失败） | 报警/重试前先查 `status` |
  | 2 | 用法错误（未知命令/参数、缺必填、密钥经 argv、危险操作缺 `--yes`） | 调用方 bug，修参数 |
  | 3 | 校验/冲突（组合互斥、端口占用或 <1024、证书文件不存在） | 换参数/端口 |
  | 4 | 目标不存在（节点/预置 id 不存在） | 按已删除处理 |
  | 5 | 部分成功（批量类命令） | 逐项看 `data`，不能只看 `ok` |

- 写操作（add/mod/del/rename 等）内部走同一配置管线并以文件锁
  串行化；失败自动回滚到操作前快照，错误 `detail` 带
  `backup_id`/`rolled_back`（管线类失败时）。外部项目不要直接改
  `$XCORE_SERVER_ROOT` 下的 `nodes/`、`conf.d/` 状态文件；
  `out/` 产物只读消费（§6）。
- `--dry-run` 只支持 `status`/`version`/`uninstall`/`update --check`/
  `server nginx insert|remove` 预览，`node add` 不支持（退出 2，
  `DRY_RUN_UNSUPPORTED`）——待补（§10）。

## 2. 建节点：显式参数全表

`xcore --json server node add (--preset <档位> | --protocol P --transport T --security S) [参数]`

预置形态与显式三元组二选一，混用退出 2（`PARAM_CONFLICT`）；
预置可再叠加增强 flag（如 `--preset vless-ws-tls --ech`，实测可用）
与 `--listen/--port/--path/--public-host` 等参数。档位列表：
`xcore --json server preset list`，单档详情 `server preset show <档位>`。

显式参数（`cli_common.NODE_VALUE_OPTS` / `NODE_FLAG_OPTS` 全量）：

| 参数 | 取值/默认 | 说明 |
|---|---|---|
| `--protocol` | vless/vmess/trojan/shadowsocks/hysteria/socks/http（别名 ss、hysteria2） | sing-box 专有协议（tuic/anytls/naive 等）硬报错退出 3 |
| `--transport` | raw/websocket/grpc/httpupgrade/xhttp/hysteria（别名 tcp=raw、ws=websocket） | 协议×传输矩阵见 validate.py，不合法组合退出 3 |
| `--security` | none/tls/reality | 同上 |
| `--name` | 默认 = 节点 id | 显示名，**不唯一**（§9） |
| `--port` | 默认自动分配 | ≥1024 且未被占用/保留；自动分配：entry=direct 用 20000–29999（回环监听也一样），entry=nginx 用 19000–19999，tls-fallback 默认 8443。保留端口 22/2222/80/443/8443/9443/18090/18080(landing) 不可分配 |
| `--listen` | 0.0.0.0 或 127.0.0.1 | 默认：entry=nginx 或 socks/http 为 127.0.0.1，其余 0.0.0.0；其他地址退出 3 |
| `--domain` | 域名 | security=tls 必填；entry=nginx 必填；SNI/证书域名（直连产物 server 用公网 IP，域名只作 SNI 验签） |
| `--public-host` | IP/域名 | 直连模式只认 IP（域名不作连接地址，防 CDN 代理域名+非标端口不通）；`--cdn` 隧道场景填隧道公网域名 |
| `--external-port` | 1–65535 | 产物指向的公网端口（如隧道 443），与入站 `--port` 独立 |
| `--sni` | 域名，默认 `--domain` | TLS serverName；ECH 密钥也按 sni（或 domain）生成 |
| `--cert-file` / `--key-file` | 文件路径 | security=tls **必填**，只传路径；证书须与 SNI 匹配，不匹配自动选对已发现证书或退出 3（`CERT_DOMAIN_MISMATCH`）。见 §7 |
| `--reality-target` / `--server-names a,b` | security=reality 必填 | target 无端口时自动补 :443 |
| `--path` | 以 `/` 开头，默认随机 `/`+12 位十六进制 | websocket/xhttp/httpupgrade 用 |
| `--host` | 默认 `--domain` | ws/xhttp/httpupgrade 的 Host |
| `--service-name` | 默认 `GunService` | grpc 用 |
| `--xhttp-mode` | auto/stream-up/packet-up/stream-one，默认 auto | xhttp 客户端模式 |
| `--flow` | xtls-rprx-vision[-udp443] | 仅 VLESS+RAW+TLS/REALITY（或 Encryption），否则退出 3 |
| `--method` | SS 方法，默认 2022-blake3-aes-128-gcm | shadowsocks 用 |
| `--entry` | direct（默认）/nginx/tls-fallback | 见 §4 拓扑对比 |
| `--ech` | flag | ECH，仅 security=tls，否则退出 3（`ECH_SECURITY`）；密钥对由内核 `xray tls ech` 现场生成 |
| `--vless-encryption` / `--no-vless-encryption` | flag | 仅 vless；**默认开**（含全部 VLESS 预置与显式形态），回落档与 fallbacks 互斥保持关；`--no-` 显式关，两 flag 同用退出 2 |
| `--mldsa65` | flag | 仅 security=reality |
| `--cdn` | flag | 仅标记 + 校验（只允许 HTTP 类传输、禁 reality），不改变生成结果 |
| `--fallbacks` | flag | 真回落，仅 VLESS/Trojan+RAW+TLS；landing 自动拉起 |
| `--auth` / `--no-auth` | flag | socks/http 认证开关（默认开）；无认证公网监听退出 3 |

组合互斥全部硬报错（退出 3 + 机读 `error.code`），不静默丢弃参数；
完整规则见 `validate.py` 与 `docs/protocol-matrix.md`。

创建成功 `data` 字段：`node`（脱敏后的节点对象，§5）、
`resolved_params`（实际生效参数回显，含自动分配的 port/path；
注意不含 public_host/sni，看 `node.meta`/`node.security_params`）、
`backup_id`、`health`（§8）、`products`（产物路径，§6）、
`warnings`。

## 3. 示例：vless + ECH + WS 回环节点（供隧道转发）

有专用预置档 `vless-ws-tls-ech`（新增），也可用显式组合建，实测可建：

```bash
# 1) 先按域名找已有证书，拿到 cert_file/key_file（node add 不自动找，见 §7）
xcore --json server cert check --domain argo.example.com
#    -> data.cert_file / data.key_file（搜索目录见 §7，可用
#       XCORE_CERT_DIRS 指向面板/LE 证书目录；无已有证书时可用
#       server cert self-signed --domain argo.example.com 自签，
#       但注意 §7 的客户端信任问题）

# 2) 建回环节点：入站只听 127.0.0.1:19101，产物指向隧道公网端点
xcore --json server node add \
  --protocol vless --transport websocket --security tls --ech \
  --name argo-ws-ech \
  --listen 127.0.0.1 --port 19101 \
  --domain argo.example.com \
  --public-host argo.example.com --external-port 443 \
  --sni argo.example.com --host argo.example.com \
  --path /argo-ws-<随机后缀> \
  --cert-file <上一步 cert_file> --key-file <上一步 key_file>

# 3) 保存返回的 data.node.id；之后用 show 查接入信息（§5）
xcore --json server node show <id>
```

等价的预置写法：`--preset vless-ws-tls-ech` 再加同样的
listen/port/domain/public-host/external-port/cert 参数。

要点：

- `--port` 建议外部项目显式固定（隧道回源配置要写死它），选
  19000–19999 段与 Nginx 回环入站同段便于运维识别；显式端口被占
  时退出 3（`PORT_IN_USE`），调用方换端口重试，不要假设自动回避。
- `--path` 建议随机唯一后缀，避免与同域名其他 location/路径冲突；
  不给则程序随机生成，从 `resolved_params.path` 读回实际值。
- 产物链接/出站指向 `--public-host:--external-port`（443），
  入站监听是 `127.0.0.1:--port`，两者独立——这正是隧道拓扑需要的
  解耦。未设 `--public-host` 时产物用 `--domain`，再没有则
  127.0.0.1 并在 `data.warnings` 明示。

## 4. 拓扑：三种 entry 与隧道转发

```
客户端 ──TLS+ECH/WS──> 隧道公网入口 (public-host:443)
                          │  隧道转发（外部项目负责）
                          ▼
                    127.0.0.1:19101  Xray 入站 (entry=direct, security=tls, ech)
                          │
                          ▼  freedom 出站（默认阻断私网）
                        互联网
```

- **entry=direct + `--listen 127.0.0.1` + security=tls + `--ech`**
  （本文示例）：TLS/ECH 在 Xray 入站终结。**前提是隧道把 TLS 原样
  转发到回环入站**（TCP 转发或 https 回源）；若隧道在边缘终结 TLS、
  以明文 HTTP 回源，则 ECH/TLS 在 Xray 层不成立——那种形态应改建
  `--security none` 的 ws 回环节点（不带 `--ech`，明文 vless 回环
  监听是允许的），TLS/ECH 由隧道边缘负责。隧道到底是哪种模式，
  由外部项目按其隧道实现验证，X Core 不感知隧道。
- **entry=nginx**：入站强制 `security=none` + 回环 + HTTP 类传输，
  TLS 由现有 Nginx 终结，location 须另行显式
  `server nginx insert --node <id>`（先 `--dry-run` 预览）。
  此形态与 `--ech` 互斥（ECH 只适用于 tls，退出 3），不要混用。
- **entry=tls-fallback / `--fallbacks`**：Xray 在 8443 终结 TLS，
  未认证流量回落 landing 真站；仅 VLESS/Trojan+RAW+TLS，与
  WS/ECH 场景无关，外部项目一般不用。

## 5. 查 / 改 / 删节点

```bash
xcore --json server node list            # data.nodes[]（脱敏）
xcore --json server node show <id>       # data.node（脱敏 + 产物路径）
xcore --json server node mod <id> --port 19102   # 改参数，走同一管线
xcore --json server node rename <id> --name <新名>
xcore --json --yes server node del <id>  # 无 TTY 必须 --yes
```

节点对象字段（list/show/add 同构，凭据脱敏为 `***`+尾 4 位）：

| 字段 | 说明 |
|---|---|
| `id` | `n-YYYYMMDD-<4位十六进制>`，不可变主键，外部项目应保存它 |
| `name` / `created_at` / `preset` | 显示名 / 创建时间 / 来源档位（显式建为 null） |
| `protocol` / `transport` / `security` / `entry` | 组合三元组 + 入口形态 |
| `listen` / `port` | 入站实际监听（隧道回源目标） |
| `credentials` | 脱敏凭据（uuid/password/ech_server_keys 等只留尾号） |
| `transport_params` | `path`/`host`（ws/xhttp/httpupgrade）、`service_name`（grpc）、`xhttp_mode` |
| `security_params` | `sni`、`cert_file`/`key_file`（数据根内副本路径）、`ech_config_list`（公开值）、`reality{...}`（私钥脱敏）、`mldsa65_verify` |
| `advanced` | `flow`/`vless_encryption`/`encryption`/`mldsa65`/`ech`/`fallbacks` |
| `meta` | `domain`/`public_host`/`cdn`/`external_port`/`cert_source_file`/`key_source_file` |
| `products` | **语义随命令不同**：list/add 的 `node.products` 是产物类型列表 `["share","xray-outbound","xray-client"]`；show 的 `node.products` 被替换为产物路径 dict；add 的路径在 `data.products`。不要混用 |

- `mod` 以现有期望状态为底叠加修改项，组合变更走同一校验；
  结果含 `node`/`backup_id`/`health`/`warnings`（无 `products`/
  `resolved_params`，产物路径按 §6 规则拼或再 `show`）。
  当前限制：增强开关除 ENC 外只有正向 flag，**关不掉**已开的
  ech/cdn/mldsa65（`--no-ech` 等不存在，退出 2）；
  ENC 可用 `--no-vless-encryption` 关（add/mod/batch 均可）；
  `public_host`/`domain`/`path` 等也无法清空（空值视为不改）。
  需要关开关时删节点重建——待补（§10）。
- `del` 联动顺序：entry=nginx 节点先摘 Nginx 标记段 → 管线删节点
  → 清理分享引用与产物文件；任一步失败回滚且不删。删不存在的 id
  退出 4（`NODE_NOT_FOUND`）。外部项目删除后应同步删自己的隧道
  回源配置，并以 `show` 退出 4 或 `list` 无此 id 为确认。
- `rename` 只改显示名（id 不变），产物链接的 `#名称` 同步更新，
  外部项目若缓存了链接需重读产物。

## 6. 产物：分享链接 / 出站 JSON / 监听信息

每节点三件产物在 `$XCORE_SERVER_ROOT/out/`（默认
`/root/catmi/xray/server/out/`（旧 `/opt/x-core` 软链兼容），权限 0600），路径从 add 的
`data.products` 或 show 的 `node.products` 取，不要自己拼猜：

| 文件 | 内容 |
|---|---|
| `<id>.link` | 分享链接一行。vless+ech+ws 形态：`vless://<uuid>@<public-host>:443?type=ws&security=tls&sni=...&fp=chrome&ech=<ech_config_list>&path=...&host=...#<name>` |
| `<id>.outbound.json` | Xray 客户端出站对象（扁平 settings）：`settings{address,port,id,encryption}` + `streamSettings{method:websocket, security:tls, wsSettings{path,host}, tlsSettings{serverName,fingerprint,echConfigList}}` |
| `<id>.client.json` | 完整客户端配置（本地 SOCKS 入口 + 上述出站），管线已用内核 `run -test` 校验 |

- 产物含**完整凭据**（UUID 等），按密钥文件对待：不进日志、
  不经 argv 传递、传输走受控通道。JSON 查询输出里凭据是脱敏的，
  完整值只能从产物文件读。
- 产物在每次管线 apply（任意节点增删改）时按期望状态同源重建；
  外部项目应在每次写操作后重读，不要长期缓存旧链接。
- 监听信息（隧道回源目标）从 `node.listen`/`node.port` +
  `transport_params.path` 取；公网端点从 `meta.public_host`/
  `meta.external_port` 取，或直接解析 `.link`。
- 分享/订阅服务不在本文范围：单节点接入用上面的产物文件；
  需要订阅分发时走公共 Share-Service（另行接入）。

## 7. 证书来源

- **node add 不自动找证书**：security=tls 必须显式传
  `--domain/--cert-file/--key-file`，缺任一退出 2。先用证书命令
  找已有证书再把路径传进来（§3 第一步）：
  - `xcore --json server cert list`：发现并解析全部证书
    （`data.certs[]` 含 cert_file/key_file/domain/san/days_left/
    expired），搜索目录默认
    `$XCORE_SERVER_ROOT/certs`、`/etc/letsencrypt/live`、
    `/etc/nginx/ssl`、`/root/catmi/xray/server/certs`（及旧 `/opt/x-core/server/certs`）；
    `XCORE_CERT_DIRS`（冒号分隔）可整体覆盖，面板证书在别处时
    用它指向。
  - `xcore --json server cert check --domain <域名>`：按域名找
    已有证书并校验（未过期、SAN 覆盖、私钥配对），成功返回
    cert_file/key_file 与剩余天数；找不到退出 4
    （`CERT_NOT_FOUND`），过期/不匹配退出 3。也可以
    `cert check --cert-file <f> [--key-file <f>]` 校验指定文件。
- **自签**：`xcore --json server cert self-signed --domain <域名>
  [--days N] [--force]` 生成自签证书（CN/SAN 如实为该域名）并登记到
  `$XCORE_SERVER_ROOT/certs/<域名>/fullchain.pem|privkey.pem`，
  返回 cert_file/key_file 可直接传给 node add；已有可用证书时不覆盖
  并返回 `existing:true`（`--force` 才重新生成）。X Core **不做
  ACME 申请/续期**：可信证书由面板等外部流程签发后放进搜索目录，
  再用上面的 list/check 查找。
- **自签的客户端信任问题**：产物不带证书 pin/信任材料，分享链接
  也不编码（新内核已移除 `allowInsecure`，无跳过校验的路径）。
  TLS 在 Xray 终结时，标准客户端会按 SNI 校验证书链——自签证书
  会被拒绝，除非客户端显式 pin/信任该证书。生产环境请用与 SNI
  匹配的可信证书（外部签发后查找已有）；自签适合测试或客户端
  可控 pin 的场景。
- **副本机制**：建节点时证书/私钥被复制到
  `$XCORE_SERVER_ROOT/certs/nodes/<id>/fullchain.pem|privkey.pem`
  （私钥 0600），源路径记在 `meta.cert_source_file/key_source_file`；
  每次管线 apply 时从源刷新副本（面板续期后跟随）。注意外部流程
  续期源证书本身不触发刷新，副本要等下一次节点写操作才更新——
  外部项目续期后可做一次无害 `mod`（如改回原名）触发刷新，
  或等 §10 待补项。

## 8. 健康检查

| 命令 | 语义 |
|---|---|
| 写操作结果 `data.health` | systemd 模式：`service_active` + `ports_listening{<id>:bool}`，任一不绿管线回滚并退出 1；隔离模式（`XCORE_SERVICE_MODE=none`）：只有内核配置校验，`service_active:null` + note |
| `xcore --json config check --role server` | 用真实内核校验全部服务端配置，成功 `data={ok:true,nodes:N,mode:"confdir"}`，失败退出 1（`CONFIG_TEST_FAILED`） |
| `xcore --json server service status` | 服务未运行退出 1（`SERVICE_INACTIVE`，detail 带状态）；隔离模式 `active:null` 退出 0 |
| `xcore --json status` | 全局状态汇总（版本/内核/服务端节点数/分享/landing/nginx 插入/客户端），**恒退出 0**（用法错误除外），不能单独用它判健康，要看 `data.server.service.active` 等字段 |

外部项目建议的探活组合：`config check`（配置合法）+
`server service status` 退出码（进程在跑）+ 自行 TCP 连接
`127.0.0.1:<port>` 或经隧道发一次 WS 升级请求（入站真监听、
隧道真通）——最后一项 X Core 不代做。

## 9. 密钥注入、幂等与命名约定

密钥：

- 服务端密钥（UUID、密码、REALITY/ECH/VLESS-Encryption 密钥对）
  **一律由程序生成，不接受外部注入**；`--uuid/--password/
  --private-key/--secret/--token` 出现在 argv 直接退出 2
  （`SECRET_IN_ARGV`）。外部项目不能指定 UUID、不能导入已有
  ECH 密钥对，也不能单独轮换 ECH（`mod` 保持已有密钥材料以
  稳定产物；要换凭据就删节点重建并重新分发产物）。
- 唯一经文件注入的是 TLS 证书/私钥**路径**（`--cert-file/
  --key-file`），内容不经 argv。客户端侧含凭据输入
  （`--link-file`/`--outbound-file` 等）见 agent-guide 密钥注入表。

幂等（当前无 upsert，必须调用方自己做）：

- `node add` **不按名去重**：同名重复 add 会建出第二个节点
  （新 id、新凭据；自动端口时端口也不同），`name` 无唯一约束，
  也没有 owner/tag 字段区分归属——待补（§10）。
- 推荐模式：外部项目用固定命名约定（如 `argo-<用途>`）+
  自己保存 `id` 与固定 `--port`；创建前先 `node list` 按名查，
  已存在则 `show` 核对关键字段（listen/port/path/ech/public_host）
  后复用，不一致则 `mod` 修正或删后重建；查不到才 add。
  契约测试锁定了「重复 add 建第二个节点」的当前行为。
- 删除同理：先 `show` 确认 id 存在再 `del --yes`，退出 4 视为
  已删，不要重试报错。

## 10. 缺口清单（待补，当前不要假设存在）

| # | 缺口 | 当前绕法 |
|---|---|---|
| 1 | ~~无 ech-ws 预置档~~ 已补 `vless-ws-tls-ech` | 直接用预置档（§3） |
| 2 | node add 不按 domain 自动找已有证书 | 先 `cert check --domain` 取路径再传（§7） |
| 3 | 产物不带证书 pin/信任材料（自签客户端信任） | 生产用可信证书；客户端显式 pin/信任 |
| 4 | 无按名 upsert / name 唯一 / owner-tag 字段 | 调用方先查后建 + 命名约定 + 保存 id（§9） |
| 5 | 增强开关无关闭 flag（--no-ech 等），字段无法清空 | 删节点重建 |
| 6 | 密钥/ECH 密钥对不可注入、不可单独轮换 | 删节点重建并重新分发产物 |
| 7 | 外部续期源证书后不自动刷新节点证书副本 | 续期后触发一次节点写操作（§7） |
| 8 | `node add` 无 `--dry-run` 预览 | 先用校验类命令（cert check / preset show）预检 |
| 9 | show/list 不含监听健康与产物内容，只有路径 | `config check` + `service status` + 自行探端口、读产物文件（§8） |
| 10 | `status` 恒退出 0 | 判健康用 `server service status` 退出码 + 字段检查 |
| 11 | `resolved_params` 不含 public_host/sni；`products` 字段语义随命令不同 | 按 §2/§5 表格取字段 |

## 11. 环境变量（外部项目常用）

`XCORE_HOME`（程序根，默认 `/root/catmi/xray`，旧 `/opt/x-core` 自动迁移+软链兼容）、`XCORE_SERVER_ROOT`、
`XCORE_CLIENT_ROOT`、`XCORE_KERNEL_BIN`、`XCORE_CERT_DIRS`
（证书搜索目录覆盖）、`XCORE_PUBLIC_HOST`（产物公网地址兜底，
优先级低于 `--public-host`）、`XCORE_JSON=1`/`XCORE_YES=1`
（等价全局开关，仍建议显式传参）、`XCORE_SERVICE_MODE=none`
（隔离测试，跳过 systemd）。全表见 agent-guide。

## 12. 统一开关表（全部功能开关的统一接口）

约定：每个功能开关都有「开 / 关 / 查」三件套，全部支持
`xcore --json [--yes] <命令>`，退出码见 §1；查类命令返回结构化
`data`（服务未运行类退出 1 + `error.code` + `error.detail`，
不假成功）。`enable/disable` 与 `start/stop` 互为别名（下表只列
主名，别名等价）。危险开关（全局接管、对外监听、插入 Nginx、
强关 landing、关闭私网阻断）无 TTY 必须 `--yes`，否则退出 2。
契约测试 `tests/contract/test_phaseS_tproxy_switches.py` 逐项
覆盖下表查类命令可调用。

| 功能 | 开 | 关 | 查 | 关键参数 / data 字段 | 互斥与备注 |
|---|---|---|---|---|---|
| 全局状态 | — | — | `status` | `xcore_version/kernel/server/client`（含 tun/tproxy/webui/fallback/landing/share） | 恒退出 0，判健康看子项 |
| 内核 | `kernel install/update` | `kernel uninstall`（须 --yes） | `kernel status` | `version/locked` | update 自动重启在跑服务，失败回滚 |
| 服务端服务 | `server service start/restart` | `server service stop` | `server service status/logs` | `active/state/MainPID` | 未运行 status 退出 1 |
| 客户端服务 | `client service start/restart` | `client service stop` | `client service status/logs` | 同上 | 同上 |
| 回落 fallback | `server fallback enable --node <id>` | `server fallback disable --node <id>` | `server fallback status` | `enabled/ok/trio` 三件套 | 仅 VLESS/Trojan+RAW+TLS；与 Encryption 互斥 |
| landing 页 | `server landing start [--template T]` | `server landing stop [--force --yes]` | `server landing status` | `health.marker_ok/port` | 被回落节点引用时 stop 须 --force；`set-port` 事务同步 dest |
| 公共分享服务 | `server share create [--nodes a,b] [--ttl-hours N] [--max-uses N] [--format base64\|plain\|json]` | `server share revoke <id> --yes` | `server share list` / `server share service status` | `id/url/url_path/state/remaining_uses/expires_at/admin_base/public_base`；status `active/admin_base/public_base/provider/api_version` | 内容快照存公共 Share-Service（provider=xray）；管理恒回环、公开链接走 SHARE_PUBLIC_BASE；`service start/stop` 明确报错（外部共用服务不在此启停） |
| Nginx 插入 | `server nginx insert --node <id> --yes`（`--dry-run` 预览） | `server nginx remove --node <id> --yes` | `server nginx list/check [--prune --yes]` | 标记段 diff/孤儿清单 | 显式启用，禁止静默插入；不抢 443 |
| 证书 | `server cert self-signed --domain D` | —（删文件） | `server cert list/check --domain D` | `cert_file/key_file/expires` | 只有查找已有 + 自签，无 ACME 申请 |
| 服务端出站 | `server outbound add --tag T --protocol P --file F` | `server outbound del --tag T --yes` | `server outbound list` | `outbounds[]` | 走配置管线，失败回滚 |
| 服务端路由 | `server routing set [--rules-file F] [--block-private on\|off]` | `--block-private off` 须 --yes | `server routing show` | 规则/私网阻断状态 | 默认阻断私网 |
| 服务端 DNS | `server dns set --servers a,b` | — | `server dns show` | `servers/queryStrategy` | |
| WARP 出口 | `server warp mark <node> on` / `domain add D` / `fail-open on` / `landing-failover on` / `auto-install on` | 对应 `off`/`domain remove D`；`--yes server warp cleanup` 清全部引用 | `server warp status` / `domain list` / `uninstall-check` | `installed/registered/marked_nodes/domains/fail_open/landing_failover/auto_install` | warp-core 可选增强，默认三开+IPv4-only；没装建节点正常，启用时 ensure 自动装（可关）；优先级落地>域名>标记>直连；卸载 warp-core 前 cleanup |
| 客户端入口 | `client inbound set [--socks-port N] [--http-port N] [--lan --yes]` | `--no-socks/--no-http`（不可全关） | `client inbound show` | `listen/socks_port/http_port/udp` | 默认回环；LAN 须 --yes |
| 客户端路由 | `client routing set --mode proxy\|direct\|rule` | `--mode direct` | `client routing show` | `mode/domain_strategy/rules` | 透明代理开启时终局强制 proxy |
| 客户端 DNS | `client dns set --servers a,b` | — | `client dns show` | `servers/query_strategy` | 透明代理时 53 捕获进 dns-out |
| 私有 Web UI | `client webui start [--host H] [--port N]` | `client webui stop` | `client webui status/logs` | `deployed/active/host/port` | 默认 127.0.0.1:18090；非回环须 --yes |
| TUN 透明代理 | `sudo client tun enable [--ipv6 on\|off] [--persist] [--confirm-minutes N] --yes` | `client tun disable` | `client tun status` / `client tun confirm` | `enabled/pending_confirm/ipv6/ipv6_exit/dns_mode` | 与 TPROXY 互斥；确认窗口超时自动关 |
| TPROXY 透明代理 | `sudo client tproxy enable [--ipv6 on\|off] [--persist] [--port N] [--confirm-minutes N] --yes` | `client tproxy disable` | `client tproxy status` / `client tproxy confirm` | `enabled/pending_confirm/ipv6/ipv6_exit/port/nft_table/nft_table_present/policy_rule_present` | 与 TUN 互斥（退出 3 `TRANSPARENT_PROXY_CONFLICT`，不自动切换）；nft 独立表 `inet xcore_tproxy`；确认窗口同 TUN |
| 订阅 | `client subscription add --url-file F` | `client subscription del <id> --yes` | `client subscription list/update <id>` | 订阅与节点增减 | URL 含令牌只经文件 |
| 配置备份 | `config backup --role server\|client` | `config restore --role R --from <id>` | `config check --role R` | `backup_id/ok` | restore 前内核校验 |

透明代理二选一：TUN（原生接口接管路由）与 TPROXY（nftables +
策略路由，不建接口）功能等价、契约一致；同时只能开一个，
开启一方时另一方开着硬报错退出 3，须先关再开。

## 13. 一键全协议选择与暴露面（0.6.3）

```bash
# 公网推荐集（默认勾选集）先预览清单与预测端口，再真建
xcore --json --dry-run server batch add --all-public \
  --domain example.com --cert-file <证书> --key-file <私钥> \
  --reality-target www.microsoft.com --server-names www.microsoft.com \
  --public-host <公网地址>
xcore --json server batch add --all-public <同上公共参数>
# 其他选择方式（可并集去重；显式名单允许重复建同档多节点）
xcore --json server batch add --presets a,b,c
xcore --json server batch add --tier core,cdn
xcore --json server batch add --exposure public,cdn
```

- 每档 `preset list` 输出 `exposure`（public/cdn/tunnel/loopback/
  compat）、`default_listen`、`recommended`、`risk`。
- 公网推荐集：vless-reality-vision-pq、vless-xhttp-tls-ech-pq、
  vless-xhttp-reality-stream-up、trojan-reality、vmess-xhttp-tls、
  shadowsocks-reality、hysteria2-tls。隧道/回环/兼容默认不勾；
  菜单勾选清单同源，勾选显示风险，回落两档固定 8443 互斥。
- 默认监听只是默认值：单节点 `--listen`、批量 `--listen` 全批覆盖、
  菜单可选。无认证 socks/http 改公网 = 开放代理，须 `--yes`
  确认（警告确认而非硬拒绝）；创建结果 `warnings` 明示。
  例外（拓扑/内核约束）：`entry=nginx` 必须回环；明文
  VLESS/Trojan 无 Encryption 公网拒绝（内核只连私网）。
- 预校验整批：任一档参数缺失/组合非法整批不创建，`detail.failures`
  逐项列明；中途失败保留成功退出 5。`--dry-run` 返回
  `planned[]`（preset/tier/exposure/listen/预测 port/risk）不落盘。

## 14. 高级可选参数（官方复审补齐）

默认值取官方推荐/内核默认，未设置不写字段；用户可改，服务端入站与
客户端产物（outbound JSON 为权威，分享链接只编码标准参数）同源。
不适用组合硬报错，不静默丢弃。

| 参数 | 适用 | 说明 |
|---|---|---|
| `--fingerprint` | TLS/REALITY | uTLS 指纹，默认 chrome |
| `--spider-x` | REALITY | 客户端 spiderX |
| `--reality-min-client-ver` / `--reality-max-time-diff` | REALITY | 服务端限制 |
| `--tls-min-version` / `--tls-max-version` / `--cipher-suites` / `--alpn a,b` | TLS | 回落节点 ALPN 固定 http/1.1 优先 |
| `--xhttp-padding` | XHTTP | extra.xPaddingBytes，官方默认 100-1000 |
| `--xhttp-no-grpc-header` / `--xhttp-no-sse-header` | XHTTP | 客户端/服务端 extra |
| `--xhttp-sc-max-each-post-bytes` / `--xhttp-sc-min-posts-interval-ms` / `--xhttp-sc-max-buffered-posts` / `--xhttp-sc-stream-up-server-secs` | XHTTP | packet-up/stream-up extra |
| `--xhttp-session-placement` / `--xhttp-seq-placement` / `--xhttp-uplink-http-method` | XHTTP | 外观混淆 extra；GET 仅 packet-up |
| `--xhttp-xmux-max-concurrency` / `--xhttp-xmux-max-connections` | XHTTP | 二选一；生成时补全 xmux 官方默认全集 |
| `--xhttp-download-address` / `--xhttp-download-port` / `--xhttp-download-sni` | XHTTP | 上下行分离 downloadSettings；下行 path 与上行一致，须汇聚同一入站 |
| `--grpc-authority` / `--grpc-multi-mode` / `--grpc-idle-timeout` / `--grpc-health-check-timeout` / `--grpc-permit-without-stream` / `--grpc-initial-windows-size` | gRPC | 官方 GRPCObject |
| `--ws-heartbeat-period` / `--early-data` | WS / WS+HTTPUpgrade | heartbeatPeriod / ?ed= |
| `--hy-congestion reno\|bbr\|brutal\|force-brutal` / `--hy-up-mbps` / `--hy-down-mbps` / `--hy-udp-idle-timeout` | Hysteria | finalmask.quicParams；up/down 以客户端视角，服务端生成交换；brutal 须带宽 |

## Browser Dialer（客户端）

`xcore --json client dialer enable|disable|status`，默认关；逐节点
`xcore client node browser <id> on|off|auto`。仅 VLESS+WS/XHTTP
（packet-up/auto）非 REALITY、域名地址节点适用，Chromium 完成 TLS/ECH；
切到不支持节点自动停浏览器。状态 JSON 含 enabled/active/chromium_active/ech_mode/warnings。
默认无 host-map 走域名解析经 CDN 吃真 ECH（外层 SNI=cloudflare-ech.com）；
`--host-map` 为显式备选，此模式 SNI 明文、ECH 不生效并警示，`--no-host-map` 清除。
服务端 ECH public_name=cloudflare-ech.com（官方默认），旧节点 modify 自动迁移。
