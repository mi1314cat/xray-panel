# 私有客户端 Web UI 适配接口

面板源码是私有资产，不入仓、不公开。本文件只描述公开的服务管理命令与
面板调用的适配接口；面板本体存放在 `<XCORE_HOME>/private/web-ui/panel.py`
（可用 `XCORE_WEBUI_PANEL` 覆盖路径），原件备份在
`private/web-ui/original/panel.py` 并记录校验和。

## 命令

```
xcore client webui start [--host <addr>] [--port <port>]
xcore client webui stop|restart|status|logs
```

- 默认只听 `127.0.0.1:18090`；`--host` 非回环时无 TTY 必须加 `--yes`，
  结果中带对外暴露警告。
- 资产缺失时 `start/status` 退出 1（`WEBUI_ASSET_MISSING`），
  不用通用面板替代、不假成功；未运行 `status` 退出 1。
- systemd 模式生成 `xcore-webui.service`（User=xcore）；
  面板以 xcore 用户运行，启停客户端/自身单元经窄 sudoers 放行
  （`/etc/sudoers.d/xcore-webui`，只含两个单元的 start/stop/restart）。
- 登录凭据存 `<client_root>/config/panel.env`（0600，目录 0700），
  首次随机生成账号密码与令牌；CLI 输出永不回显凭据值。
  凭据禁止走 argv（面板拒绝 `--token/--password` 参数）。

## 面板调用层（适配后）

面板保留原件前端、选节点体验、登录锁定（8 次失败锁 60 秒）与
HttpOnly Cookie 会话；后端动作全部经子进程调用
`xcore --json client ...`，不直读节点目录、不直改节点文件、不生成配置：

| 面板动作 | xcore 调用 |
|---|---|
| 状态/节点列表 | `status` + `client node list` + `client inbound show` |
| 切换节点 | `client node switch <id>`（last-good 事务） |
| 测速/检查/探测 | `client node test <id>` |
| 删除节点 | `--yes client node del <id>` |
| 导入链接 | 临时 0600 文件 + `client node add --link-file` |
| 导入订阅 | 临时 0600 文件 + `client subscription add --url-file` |
| 服务启停 | `client service start|stop|restart` |
| 面板重启 | 后台 `client webui restart` |
| 内核版本/更新 | `kernel status` / `--yes kernel update` |
| 入口端口 | `client inbound set --socks-port/--http-port` |
| 面板端口 | 写 panel.env 后重启自身 |

Browser Dialer 已移植：仅支持的节点（VLESS+WS/XHTTP 非 REALITY、域名地址）
卡片显示「原生连接 / 用浏览器连接」分段，浏览器负责 TLS 与 ECH；
切换到不支持节点或原生自动关 Chromium。核心开关
`xcore client dialer enable|disable|status`，默认关，需预装 chromium。
支持节点默认推荐浏览器连接走真 ECH（无 host-map）；host-map 模式面板显示
「SNI 明文、ECH 不生效」警告。
显式开启还需通过内存资源检查，且新客户端尚无 Chromium 拨号运行时，
启用时如实报错。旧客户端独有功能（节点分组、局域网分享、本机接管
清理、多出站、ECH 工具、简易出站等）新核心未提供，面板动作如实
返回不支持，不假成功。
