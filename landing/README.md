# landing 独立服务

Xray fallbacks 的回落目标站，独立进程（`xcore-landing.service`），
固定只听 `127.0.0.1:18080`（状态文件
`<server_root>/landing/state.json` 为端口唯一事实源）。

静态核心与三套模板（default/blog/game）。关键修正：端口被占明确报错，禁止自动回避换端口（那会导致已建节点 `fallback_dest` 脱节假成功）；
改端口走 `xcore server landing set-port` 事务同步全部节点。

自定义真站：把静态文件放进 `<server_root>/landing/pages/`
（`index.html` 为首页，单层文件 + 后缀白名单），或用
`xcore server landing start --template blog|game|default` 选模板。
管理命令见 `xcore server landing --help` / `server fallback`。
