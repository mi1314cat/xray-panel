# private/ 私有资产区

本目录除本 README 外全部被 .gitignore 排除，不入仓、不公开、不外传。
私有客户端 Web UI 原件存放在 `web-ui/original/panel.py`（原件原样复制），校验和在同目录 `SHA256SUMS`。
适配版后续放在 `web-ui/panel.py`，只改调用层。
适配版：`web-ui/panel.py`，保留原件前端/登录/会话，
后端改走 `xcore --json client ...`；公开接口说明见 `docs/webui-adapter.md`。
