# Agent / 外部程序接口

统一入口 `xcore`，全局开关在最前：`--json --yes --dry-run`。
`--json` 时 stdout 只有一行 JSON 数据，诊断信息走 stderr。
未知命令、未知子命令、缺参、危险操作无 `--yes` 且无 TTY，一律非零退出，禁止假成功。
交互菜单与 CLI 共用同一核心函数，映射见 `docs/menu-cli-map.md`；
Agent 应始终走 CLI，不要驱动菜单。

## 退出码

| 码 | 含义 | 典型情形 |
|---|---|---|
| 0 | 成功 | — |
| 1 | 运行失败 | 服务未运行、健康检查失败、回落三件套不绿、测速全失败 |
| 2 | 用法错误 | 未知命令/参数、缺必填参数、密钥经 argv、危险操作无 `--yes` 且无 TTY |
| 3 | 校验冲突 | 协议组合不支持/互斥、端口占用或 <1024、当前节点不可删 |
| 4 | 不存在 | 节点/预置/订阅 id 不存在 |
| 5 | 部分成功 | 批量创建/测速/订阅解析部分失败（结果逐项列明） |

## JSON 结构

成功（`command` 为命令路径前三段，`data` 结构随命令而定）：

```json
{"ok": true, "command": "server node list",
 "data": {"nodes": [{"id": "n-...", "name": "...", "port": 20001}]},
 "warnings": []}
```

失败（`error.code` 为机读错误码，`detail` 带可机读上下文，如回落
三件套、批量失败清单；凭据在任何输出中脱敏）：

```json
{"ok": false, "command": "server node del",
 "error": {"code": "NODE_NOT_FOUND", "message": "节点不存在: n-x",
           "detail": {}}}
```

部分成功退出 5 时仍为 `ok:true` 结构，`data` 内逐项列明成功/失败，
调用方必须检查退出码，不能只看 `ok`。

## 服务端节点与预置

- `xcore --json server preset list`（33 档全量，带 tier/exposure/default_listen/recommended/risk/scene/supported）
- `xcore --json server node add --preset vless-reality-vision-pq --reality-target www.microsoft.com --server-names www.microsoft.com`
- `xcore --json server node add --protocol vmess --transport websocket --security tls --domain <域名> --cert-file <f> --key-file <f>`
- `xcore --json server batch add --presets shadowsocks-2022,socks-noauth --name-prefix b`
  （预校验全过才创建；中途失败保留已成功并退出 5，结果逐项列明）
- 一键全协议：`--all-public`（公网推荐集）/ `--tier core,cdn` /
  `--exposure public,cdn` / `--presets a,b` 可并集；`--dry-run`
  预览 `planned[]` 清单与预测端口。默认监听可 `--listen` 改，
  无认证公网须 `--yes`。高级参数表见 `docs/integration.md` §14。
- `xcore --json server node list|show <id>` / `--yes server node del <id>`
  （删 nginx 档节点自动摘标记段、清理分享引用）

协议组合以 `docs/protocol-matrix.md` 六列为准；不支持组合硬报错并说明原因，
sing-box 协议（tuic/anytls/naive 等）不进模型。

## Nginx 插入（显式启用，禁止自动静默插入）

entry=nginx 节点只建回环入站（19000 段），location 插入必须另行显式执行：

- 预览：`xcore --json --dry-run server nginx insert --node <id>`（输出 diff，不写文件）
- 插入：`xcore --json --yes server nginx insert --node <id>`
  （标记幂等、前置/后置 nginx -t、备份、失败回滚；Docker 容器自动探测，
  bind mount 写宿主机源路径并报告 persistence）
- `xcore --json server nginx list|check`（check 报孤儿；`--prune` 须 `--yes`）
- `xcore --json --yes server nginx remove --node <id>`

## 证书

- `xcore --json server cert list`（Nginx/LE 证书在宿主机挂载源时经
  `XCORE_CERT_DIRS` 指定）
- `xcore --json server cert check --domain <域名>`
- `xcore --json server cert self-signed --domain <域名> [--days 3650] [--force]`
  （证书只有两类：查找服务器已有证书、自签；无 ACME 申请/续期，
  已有证书由面板/Nginx 等外部流程维护）

## 分享/订阅（内容本地生成，存入公共 Share-Service）

- `xcore --json server share create [--nodes id1,id2] [--ttl-hours 24] [--max-uses 5] [--format base64|plain|json]`
  （内容快照交公共 Share-Service，provider=xray；管理令牌经
  XCORE_SHARE_ADMIN_TOKEN 或令牌文件注入，不走 argv）
- `xcore --json server share list` / `--yes server share revoke <id>`
- `xcore --json server share export --id <id> [--format base64|plain|json]`
- `xcore --json server share service status`（公共 Share-Service 健康；X Core 不自带分享服务，start/stop 明确报错）

## 回落 / landing

- `xcore --json server node add --preset vless-tls-fallback-8443 --domain <d> --cert-file <c> --key-file <k>`
  （默认 8443，landing 自动拉起；或显式组合加 `--fallbacks` / `--entry tls-fallback`）
- `xcore --json server fallback enable|disable --node <id>`（仅 VLESS/Trojan+RAW+TLS；
  与 Encryption/Reality 互斥硬报错退出 3）
- `xcore --json server fallback status`（健康三件套：landing 标记 / dest 一致 /
  未认证探针命中；任一不绿退出 1，无回落节点为合法禁用态退出 0）
- `xcore --json server landing start [--template default|blog|game]|stop [--force]|restart|status`
  （固定 127.0.0.1:18080，被占报错不回避；有节点引用时 stop 拒绝退出 3，
  强关须 `--force` 且全局 `--yes`）
- `xcore --json --yes server landing set-port --port <新端口>`
  （事务：临时进程健康→全节点 dest 同步+内核校验+重启→探针→正式服务切换，
  失败全回滚）
- 自定义真站页面放 `$XCORE_SERVER_ROOT/landing/pages/index.html`。

## 出站 / 路由 / DNS

- `xcore --json server outbound list|add --tag t --protocol freedom|del <tag>`
  （带凭据出站用 `--file <出站JSON>`，凭据不经 argv）
- `xcore --json server routing show|set --domain-strategy IPIfNonMatch --rules-file <f>`
- `xcore --json server dns show|set --servers 1.1.1.1,8.8.8.8`
- Freedom 私网阻断默认开；关闭须 `routing set --block-private off` 且 `--yes`。
- 以上改动全部走配置管线（快照→内核校验→原子替换→重启→健康检查→失败回滚）。

## WARP（warp-core 可选增强，0.6.9）

- `xcore --json server warp status|ensure|uninstall-check`（uninstall-check 有引用退出 1）
- `xcore --json server warp mark <node> on|off` / `domain add|remove|list [域名]`
- `xcore --json server warp fail-open|landing-failover|auto-install on|off`（三者默认开）
- `xcore --json --yes server warp cleanup`（清标记/域名引用回直连，卸载 warp-core 前调用）
- 优先级落地 > 域名 > 标记 > 直连；落地链为现有无条件入站路由规则指向的非 direct 出站；IPv4-only，DNS 防泄漏合并 warp-core gen dns。
- 独立账号 `WARP_CORE_HOME=<xcore home>/warp-core-home`（`XCORE_WARP_CORE_HOME`/`XCORE_WARP_CORE_BIN` 可覆盖）；状态 `server/warp.json`。
- 安装顺序五条：①没装建节点正常、WARP 提示未安装不假成功；②启用标记/域名 ensure 自动一键安装+注册（`XCORE_WARP_AUTO_INSTALL=0` 可关）；③先内核后 WARP 不重建节点、先 WARP 后内核直接可用；④卸载 WARP 前 cleanup 清引用不留悬空，xcore 卸载不删 warp-core-home；⑤升级不覆盖凭据。

## 生命周期

- `xcore --json install --role server|client --non-interactive`
- `xcore --json kernel status|install|update|rollback|uninstall`
- `xcore --json update --check`（默认查 GitHub 仓库 mi1314cat/xray-panel）/ `--yes update`（拉取应用，失败回滚）；`--from <本地目录>` 可用本地源
  （程序与内核分离；默认源为 GitHub 仓库，远程不可达明确报错）
- `xcore --json --dry-run uninstall --role server`（影响清单预览）
- `xcore --json --yes uninstall --role server [--keep-data|--purge|--kernel-only]`
  （只删归属登记文件；绝不碰 SSH/Nginx 既有站点/面板服务）

## 客户端

- `xcore --json install --role client --non-interactive`
- `xcore --json client node add --link-file <链接文件>`（链接含凭据优先文件；
  `--link` 允许但会进 shell 历史；`--outbound-file <服务端 outbound.json>`
  适用于 SS+TLS 等链接不编码外层的产物；手动参数 `--protocol/--address/
  --port/--credential-file`，凭据不走 argv）
- `xcore --json client node list|show <id>|rename <id> --name x` /
  `--yes client node del <id>`（当前节点不可删，退出 3）
- `xcore --json client node switch <id>`（last-good 事务：快照→内核校验→
  原子替换→重启→进程/端口/协议探针健康检查；探针失败自动恢复上一节点
  并退出 1，`--no-verify` 跳过协议探针）
- `xcore --json client node test [<id>|--all]`（临时内核 SOCKS5 真连，
  返回延时与出口 IP；全失败退出 1、部分失败退出 5）
- `xcore --json client subscription add --url-file <f>|--file <f>` /
  `list|update <id>|--yes del <id> [--keep-nodes]`
  （本地拉取解析去重；拒绝第三方转换外链；更新增量 diff，当前节点
  消失时保留并摘除归属）
- `xcore --json client service start|stop|restart|status|logs`
- `xcore --json client inbound show|set [--socks-port N] [--http-port N]
  [--no-http] [--lan --yes]`（默认 127.0.0.1:10808 SOCKS + 10809 HTTP；
  局域网监听须显式 `--lan` 且全局 `--yes`）
- `xcore --json client routing show|set --mode proxy|direct|rule`
  （rule：私网直连+自定义规则优先，其余走代理）
- `xcore --json client dns show|set --servers 1.1.1.1,9.9.9.9`
- `xcore --json config check|backup --role client` /
  `--yes config restore --role client --from <备份id>`

## 私有 Web UI

- `xcore --json client webui start [--host <addr>] [--port <port>]`
- `xcore --json client webui stop|restart|status|logs`
- 默认只听 `127.0.0.1:18090`；`--host` 非回环时无 TTY 必须加全局
  `--yes`，结果中带对外暴露警告。
- 面板本体是私有资产（`<XCORE_HOME>/private/web-ui/panel.py`，可用
  `XCORE_WEBUI_PANEL` 覆盖），不入仓；资产缺失时 `start/status`
  退出 1（`WEBUI_ASSET_MISSING`），不用通用面板替代、不假成功；
  未运行时 `status` 退出 1（`SERVICE_INACTIVE`）。
- 登录凭据存 `<client_root>/config/panel.env`（0600，目录 0700），
  首次随机生成；CLI 输出永不回显凭据值，凭据禁止走 argv。
- 面板后端动作全部经子进程调用 `xcore --json client ...`，适配接口
  见 `docs/webui-adapter.md`。

## 透明代理（TUN / TPROXY 二选一，互斥）

- TUN：`sudo xcore --json --yes client tun enable [--ipv6 on|off]
  [--persist] [--confirm-minutes N]` / `client tun status|confirm|disable`
- TPROXY：`sudo xcore --json --yes client tproxy enable [--ipv6 on|off]
  [--persist] [--port N] [--confirm-minutes N]` /
  `client tproxy status|confirm|disable`（nftables 独立表
  `inet xcore_tproxy` + fwmark 策略路由 + tunnel 入站
  sockopt.tproxy；不 flush 全局、不碰 UFW；出站带绕行 mark 防回环）
- 两者契约一致：默认不接管；enable 后待确认窗口，必须验证新 SSH
  连接后 `confirm`，超时自动 disable 恢复；IPv6 默认跟随网卡，
  节点无 IPv6 出口时 on=阻断防泄漏，off=直连并标注泄漏风险；
  非 persist 时重启自动关闭；同时只能开一个，冲突退出 3
  （`TRANSPARENT_PROXY_CONFLICT`），不自动切换。SSH 22/2222、
  节点地址、本机/LAN/网关/metadata 硬直连绕行，53 捕获进 dns-out。
- 全部功能开关统一接口见 `docs/integration.md` §12 开关表
  （enable/disable 与 start/stop 互为别名）。Kill Switch 未实现不占位。

## 密钥注入（禁止经 argv）

服务端密钥（UUID/密码/REALITY 密钥对等）一律由程序生成，不接受
传入；`--uuid/--password/--private-key/--secret/--token` 出现在
argv 直接退出 2（`SECRET_IN_ARGV`）。客户端侧含凭据的输入只经文件
注入，文件应为 0600，Agent 写临时文件后用完即删：

| 入口 | 注入方式 |
|---|---|
| `client node add --link-file <文件>` | 分享链接文本文件（可多行；`--link` 允许但会进 shell 历史，不推荐） |
| `client node add --outbound-file <文件>` | 服务端产物 outbound JSON（SS+TLS 等链接不编码外层时） |
| `client node add --protocol ... --credential-file <文件>` | 手动添加的 UUID/密码/auth 文件 |
| `client node add --encryption-file <文件>` | VLESS Encryption 参数文件 |
| `client subscription add --url-file <文件>` | 订阅 URL 文件（URL 含令牌）；或 `--file <文件>` 本地订阅内容 |
| `server outbound add --file <文件>` / `--settings-file <文件>` | 带凭据出站 JSON |
| `server routing set --rules-file <文件>` / `client routing set --rules-file <文件>` | 路由规则 JSON |
| `server node add --cert-file/--key-file <文件>` | TLS 证书/私钥路径（只传路径，内容不经 argv） |

查询输出凭据脱敏；服务端分享链接在 `$XCORE_SERVER_ROOT/out/<id>.link`
（0600）。分享令牌是公开链接凭据：`share list` 每次都返回 token/url，
Share-Service 服务端以 0600 记录文件明文保存（不是只存 sha256），
不要把 list 输出当公开信息。菜单同样不收密钥文本：客户端新增节点
只收链接文件路径。

分享 base 分工：管理 API 恒走回环（`XCORE_SHARE_ADMIN_URL` /
`XCORE_SHARE_SERVICE_URL` 兼容别名，非回环 host 硬报错）；公开链接
前缀走 `XCORE_SHARE_PUBLIC_BASE` > `SHARE_PUBLIC_BASE` >
`/etc/proxy-share-service/env` 的 `SHARE_PUBLIC_BASE` > health，
未配置时 url 为回环地址并带 warning。挂 https 域名只改公开 base，
绝不把管理地址改成域名。

## 环境变量

路径与部署：`XCORE_HOME`（默认 `/root/catmi/xray`，旧 `/opt/x-core` 自动迁移+软链兼容）/ `XCORE_SERVER_ROOT` /
`XCORE_CLIENT_ROOT` / `XCORE_KERNEL_BIN` / `XCORE_PUBLIC_HOST` /
`XCORE_CERT_DIRS` / `XCORE_SHARE_ADMIN_URL` / `XCORE_SHARE_SERVICE_URL` /
`XCORE_SHARE_PUBLIC_BASE` / `XCORE_SHARE_PROVIDER` /
`XCORE_SHARE_ADMIN_TOKEN(_FILE)` / `XCORE_SHARE_PORT_FILE` /
`XCORE_LANDING_PORT` / `XCORE_LANDING_TEMPLATE` / `XCORE_LANDING_DIR` /
`XCORE_WEBUI_PANEL` / `XCORE_UPDATE_SOURCE`。
行为开关：`XCORE_JSON=1` / `XCORE_YES=1`（等价全局开关，Agent 仍应
显式传参）/ `XCORE_SERVICE_MODE=none`（隔离测试，跳过 systemd 操作）/
`xcore --json client dialer enable [--doh <url>] [--host-map 域名=IP|--no-host-map] | disable | status`：
Browser Dialer，默认关。启用后仅 VLESS+WS/XHTTP（XHTTP 限 packet-up/auto）非 REALITY
且地址为域名的节点走真实 Chromium 完成 TLS/ECH（Secure DNS/DoH 取 ECH）；
`xcore client node browser <id> on|off|auto` 逐节点标记。切换到不支持/原生节点
自动停 Chromium 省资源。需预装 chromium。
真 ECH 默认路径（抓包实证）：域名经 Cloudflare 代理、浏览器走域名解析、无 host-map，
外层 SNI=cloudflare-ech.com、真实域名只在加密内层。`--host-map` 直达源站是显式备选，
此模式 SNI 明文、ECH 不生效（绕过 DNS 只发 GREASE），status/enable 以
`ech_mode=host-map-plaintext` + warnings 警示；`--no-host-map` 清除回到真 ECH。
服务端自有 ECH 的 public_name 用官方默认 cloudflare-ech.com，绝不设为节点域名本身
（外层 SNI 明文=真实域名）；旧节点 modify 时自动重新生成配对迁移，客户端产物
`echConfigList` 随之更新、需重新分发，`security_params.ech_public_name` 可查。
`XCORE_BROWSER_DIALER`（默认 off）。
工具路径覆盖（测试/特殊部署）：`XCORE_OPENSSL` / `XCORE_ACME_SH` /
`XCORE_CERTBOT` / `XCORE_NGINX_BIN` / `XCORE_NGINX_CONF_ROOTS` /
`XCORE_NGINX_TEST_CMD` / `XCORE_NGINX_RELOAD_CMD` /
`XCORE_LETSENCRYPT_LIVE` / `XCORE_SYSTEMD_DIR` / `XCORE_SUDOERS_FILE` /
`XCORE_BIN_LINK`。
