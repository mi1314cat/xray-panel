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
