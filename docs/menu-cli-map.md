# 菜单 ↔ CLI 映射表

交互菜单（`xcore` 无参数且有 TTY 时进入）与非交互 CLI 共用同一套核心
函数：菜单只展示状态、收集参数、做危险操作确认，不实现业务逻辑。
每项菜单在界面上标注等价 CLI 命令；下表为定版映射，契约测试
`tests/contract/test_phase7_menu.py` 校验每项标注的 CLI 路径真实存在于
`cli.py` 的 USAGE 中，且每项都有独立处理函数（无死选项）。

菜单共 55 项（服务端 23 / 客户端 28 / 系统 4；WARP 为服务端内子菜单）。结构：顶层分类（1 服务端 / 2 客户端 / 3 系统 / 0 退出），子菜单内
0 返回上一级。旧版扁平 1-16 编号已重排为分类子菜单，全部旧功能仍可达
（旧 1-3 → 服务端 1/4/16，旧 4-6 → 服务端 12/14/15，旧 7-9 → 客户端
1/2/3，旧 10-12 → 客户端 13/14/15，旧 13-16 → 客户端 16/17/18/19）。
所有输入 EOF 立即退出整个菜单；无效选择只提示不崩溃；删除、重启、
创建分享、TUN 启用/关闭等危险操作在菜单内须输入 `yes` 确认。
密钥不经菜单输入：客户端新增节点只收链接文件路径（`--link-file`）。

核心函数列为 `src/xcore/` 下模块路径（省略 `xcore.` 前缀）。

## 服务端

| 菜单路径 | 等价 CLI 命令 | 核心函数（与 CLI 相同） |
|---|---|---|
| 服务端 → 1) 节点列表 | `xcore server node list` | `server.nodes.list_nodes` |
| 服务端 → 2) 新增节点（选预置档位） | `xcore server node add` | `server.nodes.add_node` |
| 服务端 → 3) 删除节点 | `xcore server node del` | `server.nodes.delete_node` |
| 服务端 → 4) 推荐预置列表 | `xcore server preset list` | `presets.list_presets` |
| 服务端 → 5) 一键全协议（勾选） | `xcore server batch add`（--all-public/--presets/--tier/--exposure，--dry-run 预览） | `server.batch.batch_add` |
| 服务端 → 6) 证书列表 | `xcore server cert list` | `cert.list_certs` |
| 服务端 → 7) 证书检查 | `xcore server cert check` | `cert.check_cert` |
| 服务端 → 9) 自签证书 | `xcore server cert self-signed` | `cert.self_signed` |
| 服务端 → 9) Nginx 插入列表 | `xcore server nginx list` | `nginx_insert.list_inserts` |
| 服务端 → 10) Nginx 插入检查 | `xcore server nginx check` | `nginx_insert.check` |
| 服务端 → 11) 分享列表 | `xcore server share list` | `server.share.list_shares` |
| 服务端 → 12) 创建分享 | `xcore server share create` | `server.share.create_share` |
| 服务端 → 13) 回落健康三件套 | `xcore server fallback status` | `server.fallback.status` |
| 服务端 → 14) landing 状态 | `xcore server landing status` | `server.landing.status` |
| 服务端 → 15) landing 启动 | `xcore server landing start` | `server.landing.start` |
| 服务端 → 16) landing 停止 | `xcore server landing stop` | `server.landing.stop` |
| 服务端 → 17) 服务状态 | `xcore server service status` | `service.status` |
| 服务端 → 18) 服务重启 | `xcore server service restart` | `service.restart` |
| 服务端 → 19) 出站列表 | `xcore server outbound list` | `server.settings.outbound_list` |
| 服务端 → 20) 路由查看 | `xcore server routing show` | `server.settings.routing_show` |
| 服务端 → 21) DNS 查看 | `xcore server dns show` | `server.settings.dns_show` |
| 服务端 → 23) WARP 子菜单（状态/ensure/标记/域名/开关/清理） | `xcore server warp status` 等子命令 | `server.warp.*` |

## 客户端

| 菜单路径 | 等价 CLI 命令 | 核心函数（与 CLI 相同） |
|---|---|---|
| 客户端 → 1) 节点列表 | `xcore client node list` | `client.nodes.list_nodes` |
| 客户端 → 2) 切换节点 | `xcore client node switch` | `client.nodes.switch_node` |
| 客户端 → 3) 节点测速（全部） | `xcore client node test` | `client.nodes.test_nodes` |
| 客户端 → 4) 新增节点（链接文件） | `xcore client node add` | `client.nodes.add_link_file` |
| 客户端 → 5) 删除节点 | `xcore client node del` | `client.nodes.delete_node` |
| 客户端 → 6) 订阅列表 | `xcore client subscription list` | `client.subscriptions.list_subscriptions` |
| 客户端 → 7) 订阅更新 | `xcore client subscription update` | `client.subscriptions.update_subscription` |
| 客户端 → 8) 服务状态 | `xcore client service status` | `client.core.service_status` |
| 客户端 → 9) 服务重启 | `xcore client service restart` | `client.core.service_action` |
| 客户端 → 10) 本地入口查看 | `xcore client inbound show` | `client.core.get_settings` |
| 客户端 → 11) 路由查看 | `xcore client routing show` | `client.core.get_settings` |
| 客户端 → 12) DNS 查看 | `xcore client dns show` | `client.core.get_settings` |
| 客户端 → 13) 私有 Web UI 状态 | `xcore client webui status` | `client.webui.status` |
| 客户端 → 14) 私有 Web UI 启动 | `xcore client webui start` | `client.webui.start` |
| 客户端 → 15) 私有 Web UI 停止 | `xcore client webui stop` | `client.webui.stop` |
| 客户端 → 16) TUN 状态 | `xcore client tun status` | `client.tun.status` |
| 客户端 → 17) TUN 启用全局接管（须再 confirm） | `xcore client tun enable` | `client.tun.enable` |
| 客户端 → 18) TUN 确认保留 | `xcore client tun confirm` | `client.tun.confirm` |
| 客户端 → 19) TUN 关闭恢复 | `xcore client tun disable` | `client.tun.disable` |
| 客户端 → 20) TPROXY 状态 | `xcore client tproxy status` | `client.tproxy.status` |
| 客户端 → 21) TPROXY 启用全局接管（须再 confirm） | `xcore client tproxy enable` | `client.tproxy.enable` |
| 客户端 → 22) TPROXY 确认保留 | `xcore client tproxy confirm` | `client.tproxy.confirm` |
| 客户端 → 23) TPROXY 关闭恢复 | `xcore client tproxy disable` | `client.tproxy.disable` |

## 系统

| 菜单路径 | 等价 CLI 命令 | 核心函数（与 CLI 相同） |
|---|---|---|
| 系统 → 1) 全局状态 | `xcore status` | `cli.status_data` |
| 系统 → 2) 版本 | `xcore version` | `cli.xcore_version + kernel.current_version` |
| 系统 → 3) 内核状态 | `xcore kernel status` | `kernel.current_version + kernel.lock_info` |
| 系统 → 4) 配置校验 | `xcore config check` | `pipeline.config_check / client.core.config_check` |

## 菜单未覆盖（只走 CLI）

以下为参数密集或低频的写操作，菜单不收集，须用 CLI（见
`docs/agent-guide.md`）：节点 mod/rename/show、显式协议组合 add、
nginx insert/remove（显式插入须预览 diff）、
share revoke/export/service、fallback enable/disable、
landing restart/set-port、出站/路由/DNS 的 set 类写操作、订阅
add/del、客户端 inbound/routing/dns set、webui restart/logs、
install/update/uninstall、kernel install/update/rollback、
config backup/restore。未覆盖不等于未实现；菜单不占位假装支持。
