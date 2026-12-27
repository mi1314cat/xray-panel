"""Nginx 标记插入（设计契约 §5.6、design-nginx-fallback §1/§2/§7）。

资产来源：历史版本 ``conf/lib/nginx_apply.py`` 的标记幂等、选块（精确
server_name + TLS 优先）、同名 location 冲突预检、前置/后置 nginx -t、
备份+原子替换+回滚、孤儿只认标记段等语义提取改造。差异：
- 新标记 ``# >>> x-core BEGIN <域名>|<路径> >>>``（tag 恒含路径，
  路径为 / 时 tag 为 ``域名|/``）；旧 ``xray-core`` 标记仍可识别/摘除/
  巡检，insert 同 tag 时迁移为新标记。
- 修审计三弱点：① find_site 扫描全部文件内全部 server 块的全部
  server_name（旧版只看文件第一个）；② 站点文件清单以 ``nginx -T``
  实际加载为准（解析 ``# configuration file`` 行，不限 *.conf），
  仅在 -T 不可用时回退目录扫描且在结果中告警；③ 多个 nginx 容器时
  校验各自是否监听 80/443（docker port / inspect 网络模式 / 容器内
  ss），无法唯一确认则报错不猜。
- ``--require-check`` 改为默认：校验不可用拒绝写入（require_check=False
  显式放行并告警）。内容相同零写入直接返回 unchanged（不跑校验、
  不动备份、不 reload —— 无改动即无副作用）。
- Docker 容器模式查 bind mount：站点文件在挂载卷内则写宿主机源路径
  并在容器内校验/reload，结果报告 persistence=bind-mount；否则写容器
  文件系统并报告 container-only + 容器重建丢失警告。
- WS 的 Connection 头写字面量 "upgrade"（旧版用 $connection_upgrade
  变量，依赖站点 http 级 map，现有配置未必有）；不默认生成旧版
  Browser Dialer 的 CORS OPTIONS 段（cors=True 时才生成）。

校验命令可注入：参数 test_cmd/reload_cmd 或环境变量
XCORE_NGINX_TEST_CMD / XCORE_NGINX_RELOAD_CMD（字符串按 shell 分词，
或 argv 列表；以无参方式执行，退出码 0 为通过）。注入后校验/reload
在宿主机执行注入命令，文件读写仍按模式走。测试用 fake 即走此路。

退出码语义用异常类型表达：UsageError=2、ValidationError=3、
NotFoundError=4、RuntimeFailure=1（xcore.errors）。
"""

# 阶段7拆分：实现按原分节拆入 parse/target/store/ops 四个子模块，
# 本包汇出全部原有名称（含下划线内部名），原 import 路径与属性访问不变。
from .ops import (_normalize_live, _port_listening, check, insert,
                  list_inserts, remove)
from .parse import (BAK_KEEP, BAK_SUFFIX, LEGACY_MARK, MARK, TRANSPORTS,
                    _CONTAINER_CONF_DIRS, _DOMAIN_RE, _HOST_CONF_ROOTS,
                    _RE_LISTEN, _RE_LOCATION, _RE_MARK, _RE_SERVER_NAME,
                    _RE_UPSTREAM, _names_match, _span_location_path,
                    _span_upstream, _tag_equivalent, _validate_domain,
                    _validate_path, _validate_port, detect_indent,
                    find_marked_spans, iter_server_blocks, location_paths,
                    norm_path, render_block, strip_comment, tag_for)
from .store import (_Runner, _backup_site, _block_inventory, _commit,
                    cleanup_backups,
                    _encode, _injected_cmd, _load_sites, _precheck,
                    _read_site, _result_base, _select_block, _write_site)
from .target import (SiteFile, Target, _container_listening,
                     _container_mounts, _container_site_files, _dexec,
                     _docker_candidates, _host_listening_ports,
                     _host_site_files, _is_backup_name, _run,
                     _scan_host_roots, map_container_path, parse_nginx_T,
                     resolve_target, select_container)

__all__ = ["MARK", "LEGACY_MARK", "BAK_SUFFIX", "BAK_KEEP", "TRANSPORTS",
           "tag_for", "norm_path", "strip_comment", "iter_server_blocks",
           "find_marked_spans", "location_paths", "detect_indent",
           "render_block", "SiteFile", "Target", "parse_nginx_T",
           "select_container", "map_container_path", "resolve_target",
           "insert", "remove", "list_inserts", "check", "cleanup_backups"]
