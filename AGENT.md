# AGENT.md — X Core 接入指南（给 AI Agent / 其他项目）

Xray Core 管理项目：服务端建节点 + 客户端管理，统一入口 `xcore`，菜单与非交互 CLI 共用同一核心。详细文档：[docs/agent-guide.md](docs/agent-guide.md)、[docs/integration.md](docs/integration.md)、[docs/protocol-matrix.md](docs/protocol-matrix.md)。

## 安装

一条一键命令，进去选服务端/客户端：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/mi1314cat/xray-panel/main/install.sh || curl --noproxy '*' -fsSL https://raw.githubusercontent.com/mi1314cat/xray-panel/main/install.sh)  # 失效代理变量时自动直连兜底
```

非交互（其他项目调用）：`install.sh --role server|client --non-interactive`。默认程序根 `/root/catmi/xray`（旧 `/opt/x-core` 自动迁移+软链兼容，unit 留 `/etc/systemd/system`，命令软链 `/usr/local/bin/xcore`，`XCORE_HOME` 可覆盖；`/root`+`/root/catmi` 只加 711 穿透供 xcore 服务用户）。

## 非交互调用约定

- 命令后添参数即可跑，无 TTY 不阻塞、不模拟点菜单；缺参明确报错。
- `--json` 机器可读输出，stdout 只放数据；密钥不走 argv（环境变量/文件注入）。
- 退出码：0 成功、1 运行失败、2 用法/缺参、3 校验/冲突、4 不存在、5 批量部分成功。零假成功：看退出码，不要只看输出文本。
- 写操作走事务：快照 → 内核校验（`xray run -test`）→ 原子替换 → 重启验活 → 失败自动回滚。
- 一键全协议可勾选并标注暴露风险，默认只开公网推荐集；监听等默认值可改、不写死。

## 分享联合

不自带分享服务，调用公共 Share-Service（provider=`xray`）：内容本地生成后提交，管理 API 只走回环，公开链接自动用已绑定的域名 HTTPS、未绑定用原地址。服务不可达时明确报错，绝不偷偷起自己的。

## 安全边界

- 证书只做「查找服务器已有证书 + 自签」，不做 ACME 申请。
- 透明代理（TUN/TPROXY）默认不接管网络，显式开启、带确认窗口与自动回滚；两者互斥。
- 私有客户端 Web UI 不入公开仓；仓库不含密钥、真实证书私钥、服务器信息。
- 改网络/防火墙/路由前先武装回滚并保证 SSH 直连旁路；不要动无关服务。

## WARP 接入（warp-core 可选增强，0.6.9）

只调用 warp-core CLI/JSON 契约，不实现注册/WireGuard。独立账号：
`WARP_CORE_HOME=<xcore home>/warp-core-home`（`XCORE_WARP_CORE_HOME` 可覆盖）。
命令：`xcore --json server warp status|ensure|mark <node> on|off|domain add|remove|list [域名]|fail-open on|off|landing-failover on|off|auto-install on|off|uninstall-check|cleanup`（cleanup 须 `--yes`；uninstall-check 有引用退出 1）。
默认：fail-open 开（WARP 坏回原 IPv4）、落地故障切 WARP 开、自动安装开、IPv4-only。优先级落地 > 域名 > 标记 > 直连；落地链 = 现有无条件入站路由规则指向的非 direct 出站。状态存 `server/warp.json`。

安装顺序五条：
1. 没装 warp-core：建节点正常走原出口，WARP 选项明确提示未安装，不假成功、不阻断。
2. 启用标记/域名时 ensure 检测缺失自动一键安装+注册；`XCORE_WARP_AUTO_INSTALL=0` 或 `auto-install off` 可关，关时明确报错。
3. 先内核后 warp-core：已有节点不重建，启用时补出站+规则重载；先 warp-core 后内核：检测到直接可用。
4. 卸载 warp-core 前先 `server warp cleanup` 清引用回直连（或 uninstall-check 门禁），不留悬空；xcore 卸载不删 warp-core-home，purge 删 xcore 侧引用。
5. 升级/重装不覆盖 warp-core state 凭据。
