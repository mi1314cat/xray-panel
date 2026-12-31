# X Core

独立的 Xray Core 管理项目（当前版本 0.6.9，见 `VERSION`）：统一入口
`xcore`，交互菜单与非交互 CLI 共用同一套 Python 核心函数，服务端与
客户端同一程序、按子命令分角色。内核只用 XTLS 官方构建（基线
v26.12.22，SHA256 校验 + 版本锁定）。

## 功能概览

- **服务端**：30 档推荐预置全量迁移 + 2 档 TLS 真回落 + 1 档 WS+ECH 接入（共 33 档，
  逐档真实内核校验）与显式协议组合；批量创建（预校验整批、部分成功
  退出 5）；证书查找已有/检查/自签；Nginx 标记插入（显式启用 +
  `--dry-run` 预览 diff，幂等、备份、失败回滚）；分享/订阅（内容本地生成，存入公共 Share-Service，
  provider=xray，X Core 不自带分享服务）；出站/路由/DNS；8443 fallbacks 真回落 + 独立
  landing 服务（固定 127.0.0.1:18080，健康三件套、改端口事务）。
- **客户端**：节点导入（链接文件/订阅/outbound 文件/手动参数）、切换
  last-good 事务恢复、真连测速、本地 SOCKS/HTTP 入口（默认回环）、
  路由/DNS、私有 Web UI 服务管理（默认 127.0.0.1:18090）、透明代理
  TUN / TPROXY 双开关（默认不接管、二选一互斥，启用后须 confirm，
  超时自动恢复）。
- **系统**：install/update/uninstall（程序与内核分离、卸载三档只删
  归属登记文件）、内核 install/update/rollback、配置校验/备份/恢复。

协议与实测状态见 `docs/protocol-matrix.md`；Agent/外部程序接口见
`docs/agent-guide.md`；菜单与 CLI 映射见 `docs/menu-cli-map.md`；
设计契约见 ``；外部项目接入见 `docs/integration.md`；私有 Web UI 适配接口见
`docs/webui-adapter.md`。

## 架构

- Python 3 标准库核心（`src/xcore/`），Bash 只做薄入口（`bin/xcore`）。
- 菜单（`src/xcore/menu.py`）只展示状态、收集参数、做危险操作确认，
  调用与 CLI 完全相同的核心函数；不维护第二套生成逻辑。
- 每节点期望状态 JSON 为事实源；配置变更统一走管线：快照 → 真实内核
  `xray run -test` 校验 → 原子替换 → 重启 → 健康检查 → 失败回滚。
- 正式非交互 CLI 契约：全局开关 `--json --yes --dry-run` 在最前，
  退出码 0 成功 / 1 运行失败 / 2 用法错误 / 3 校验冲突 / 4 不存在 /
  5 部分成功；未知命令、缺参、危险操作无 `--yes` 且无 TTY 一律非零
  退出，禁止假成功。

## 安装

一键拉取安装（从本仓库 `mi1314cat/xray-panel` 拉取，校验结构与
版本后部署到 `/root/catmi/xray`（旧 `/opt/x-core` 自动迁移并留软链））：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/mi1314cat/xray-panel/main/install.sh)
```

一条命令，进去再选装服务端还是客户端。已 clone 本仓库时也可本地
运行 `./install.sh`，同样进去选。

其他项目/脚本非交互调用时显式传角色：
`install.sh --role server|client --non-interactive`。

程序更新默认从本仓库拉取（`xcore --json update --check` 查版本，
`xcore --json --yes update` 应用，失败回滚；`--from <本地目录>`
可用本地源）。内核更新独立走 `xcore kernel update`。

`install` 负责内核安装（官方构建 + 哈希校验）、基础配置落盘与服务
单元；服务端/客户端可装在同一台或不同机器上，角色由子命令区分。

## 使用

无参数且有 TTY 进入交互菜单（分类子菜单：服务端 / 客户端 / 系统，
每项标注等价 CLI 命令）；无 TTY 打印用法并退出 2，不阻塞。

```bash
xcore                                   # 交互菜单
xcore --json status                     # 全局状态（JSON）
xcore --json server preset list         # 33 档预置
xcore --json server node add --preset vless-reality-vision \
    --reality-target www.microsoft.com --server-names www.microsoft.com
xcore --json --dry-run server batch add --all-public \
    --domain example.com --cert-file <证书> --key-file <私钥> \
    --reality-target www.microsoft.com --server-names www.microsoft.com
    # 一键全协议：先预览将建清单与端口；去掉 --dry-run 真建。
    # 也可 --presets a,b / --tier core,cdn / --exposure public,cdn 选择。
    # 菜单「服务端 → 一键全协议（勾选）」为勾选清单，默认勾公网推荐集。
xcore --json --dry-run server nginx insert --node <id>   # 先预览 diff
xcore --json --yes server nginx insert --node <id>       # 显式插入
xcore --json server fallback status     # 回落健康三件套
xcore --json client node add --link-file <链接文件>
xcore --json client node switch <id>    # last-good 事务
xcore --json client node test --all     # 真连测速
xcore --json client webui status
sudo xcore --json --yes client tun enable   # 启用后须验证 SSH 再 confirm
xcore --json client tun confirm
```

完整命令树见 `xcore --help`；参数与密钥注入方式见
`docs/agent-guide.md`。

## 目录结构

```
x-core/
├── README.md / VERSION / install.sh
├── bin/xcore                  # Bash 薄入口（定位安装根，exec Python 核心）
├── src/xcore/
│   ├── cli.py                 # 命令树分派、参数解析、退出码、--json 输出
│   ├── menu.py                # 交互菜单（分类子菜单，复用核心函数）
│   ├── presets.py             # 33 档推荐预置
│   ├── kernel.py              # 内核下载/校验/锁定/回滚
│   ├── pipeline.py            # 配置管线（快照→校验→原子替换→健康→回滚）
│   ├── cert.py / nginx_insert.py / service.py / lifecycle.py / state.py
│   ├── server/                # nodes/batch/fallback/landing/share/settings
│   └── client/                # nodes/subscriptions/core/webui/tun/links/probe
├── landing/                   # landing 真站页面服务（18080）
├── docs/                      # agent-guide / protocol-matrix /
│                              # menu-cli-map / webui-adapter
├── tests/                     # unit + contract（隔离环境，假内核/真内核）
├── legacy/                    # 第一代脚本资产（非运行时）
└── private/                   # 私有资产（Web UI），不入仓、不公开
```

运行时数据根可由环境变量覆盖：`XCORE_HOME` / `XCORE_SERVER_ROOT` /
`XCORE_CLIENT_ROOT` / `XCORE_KERNEL_BIN` 等，清单见
`docs/agent-guide.md`。

## 安全边界

- **密钥不走 argv**：`--uuid/--password/--private-key/--secret/--token`
  等参数被拒绝；服务端密钥由程序生成，客户端凭据只经文件注入
  （`--link-file` / `--credential-file` / `--url-file` 等），查询输出
  凭据脱敏，分享链接落盘 0600。
- **私有 Web UI 不入仓**：面板本体在 `private/`（gitignore），只在本机
  复制部署；默认只听 127.0.0.1:18090，非回环监听须显式确认，登录
  凭据存 0600 文件且 CLI 永不回显。
- **TUN 默认关 + confirm**：默认不接管网络；`tun enable` 后进入待
  确认窗口，必须验证新 SSH 连接后 `tun confirm`，超时自动 disable
  恢复；非 persist 时重启自动关闭。
- **Nginx 显式插入**：entry=nginx 节点只建回环入站，location 插入
  必须另行显式执行（可先 `--dry-run` 预览 diff），禁止自动静默插入；
  Nginx 插入档无回落语义，不宣传为回落，真回落走 8443 fallbacks。
- **端口 ≥1024**：端口分配层统一强制（回落入口 8443、分享（公共服务）、
  landing 18080、Web UI 18090、回环入站 19000 段、直连 20000 段）；
  既有外部占用（Nginx 80/443 等）不分配、不抢占。
- 互斥/不支持的协议组合硬报错（退出 3），不静默丢弃参数；
  sing-box 专有协议（TUIC/AnyTLS/Naive 等）不进模型。

## 状态与遗留

功能开关统一接口（TUN/TPROXY/Web UI/回落/landing/分享/Nginx
插入/路由/DNS 等的 enable/disable/status 命令、JSON 字段与互斥
关系）见 `docs/integration.md` §12 统一开关表；外部项目接入
（如创建 vless+ech+ws 回环节点供隧道类项目转发）见
`docs/integration.md` 全文。

已知遗留（未实现不占位、不宣称支持）：Kill Switch、Caddy/
socket 分流、Browser Dialer 默认启用、部分旧客户端独有功能
（节点分组、局域网分享等，Web UI 中如实返回不支持）。

## 仓库与许可证

本仓库为 X Core 的正式发布仓库：`mi1314cat/xray-panel`。
一键安装与程序更新均指向本仓库。`private/` 私有资产不入仓、
不公开、不随公开分发；仓库内不含密钥、真实证书私钥或服务器信息。

许可证：本仓库未附开源许可证，保留全部权利（All rights
reserved）。如需使用、修改或分发，请先取得作者许可。

## 暴露面与默认监听

每档预置带 `exposure` 标签（public/cdn/tunnel/loopback/compat）与
`default_listen`，只是**默认值不是写死**：`--listen` 可显式改
（菜单里也可改）。无认证 socks/http 默认回环，改公网等于开放代理，
须 `--yes` 确认风险（不再硬拒绝）；隧道/回环档改公网同样先看风险
提示。两个例外是拓扑/内核约束而非默认值：`entry=nginx` 入站必须
回环（TLS 由 Nginx 终结）；明文 VLESS/Trojan 无 Encryption 时内核
只允许连私网，公网档拒绝生成。

VLESS 档默认开 ENC（VLESS Encryption，ML-KEM-768 后量子会话加密，
安全性优先），唯一例外是 `vless-tls-fallback-8443`（与 fallbacks
互斥，为回落隐蔽保持关）。默认可关：建节点/批量加
`--no-vless-encryption`，菜单建节点时也可选择关闭；分享链接与
出站产物带 `encryption` 参数，客户端需支持 ENC 的新内核。

高级可选参数（默认值取官方推荐，用户可改）见
`docs/integration.md`：XHTTP extra/上下行分离 downloadSettings/xmux/
padding、REALITY fingerprint/spiderX、TLS alpn/minVersion/cipherSuites、
gRPC/WS 参数、Hysteria 拥塞（finalmask.quicParams）。

## WARP 出口标记（可选增强，0.6.9）

接入独立项目 warp-core：标记节点/指定域名走 WARP IPv4 出口，未标记走
原服务器 IP；已有落地链优先于 WARP，落地故障自动切 WARP（默认开）；
WARP 故障自动回原 IPv4（fail-open 默认开，可关为 closed）。只影响出站，
不碰入站/SSH/系统路由。菜单「服务端 → WARP 子菜单」或 CLI：

```bash
xcore --json server warp status
xcore --json server warp mark <node> on|off
xcore --json server warp domain add|remove|list [域名]
xcore --json server warp fail-open on|off
xcore --json server warp landing-failover on|off
xcore --json server warp auto-install on|off
xcore --json server warp ensure|uninstall-check
xcore --json --yes server warp cleanup   # 清引用回直连（卸载 warp-core 前）
```

安装顺序：①没装 warp-core 建节点正常、WARP 选项提示未安装；
②启用标记/域名时自动一键安装+注册（独立账号，装到
`<xcore home>/warp-core-home`；`XCORE_WARP_AUTO_INSTALL=0` 可关）；
③先内核后 WARP 不重建节点、先 WARP 后内核直接可用；
④卸载 WARP 前先 cleanup 清引用，不留悬空；
⑤升级/重装不覆盖凭据。状态存 `server/warp.json`，改动走配置管线事务。
