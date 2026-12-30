"""CLI 共享层：参数解析、密钥 argv 禁令、节点选项、--yes 门、JSON 文件读。

自 cli.py 逐字拆出（阶段7拆分评审），供 cli.py / cli_server.py /
cli_client.py 共用，避免 server/client 分派模块反向 import cli 造成环。
"""
import json
import sys
from pathlib import Path

from .errors import UsageError

# 密钥类参数禁止经 argv（设计 §3.1）
SECRET_ARGV = {"--uuid", "--password", "--private-key", "--secret", "--token"}


def parse_opts(argv, value_opts, flag_opts=()):
    opts, pos = {}, []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in SECRET_ARGV:
            raise UsageError(f"密钥参数 {arg} 禁止经命令行传递，由程序生成或经文件注入",
                             code="SECRET_IN_ARGV")
        if arg in value_opts:
            if i + 1 >= len(argv):
                raise UsageError(f"参数 {arg} 缺少取值", code="MISSING_VALUE")
            opts[arg[2:].replace("-", "_")] = argv[i + 1]
            i += 2
        elif arg in flag_opts:
            opts[arg[2:].replace("-", "_")] = True
            i += 1
        elif arg.startswith("--"):
            raise UsageError(f"未知参数: {arg}", code="UNKNOWN_OPTION")
        else:
            pos.append(arg)
            i += 1
    return opts, pos


NODE_VALUE_OPTS = {
    "--preset", "--protocol", "--transport", "--security", "--name",
    "--port", "--listen", "--domain", "--public-host", "--sni",
    "--cert-file", "--key-file", "--reality-target", "--server-names",
    "--path", "--host", "--service-name", "--xhttp-mode", "--flow",
    "--method", "--entry", "--external-port",
    # 高级可选参数（官方复审补齐，默认取官方推荐，用户可改）
    "--fingerprint", "--spider-x", "--reality-min-client-ver",
    "--reality-max-time-diff", "--tls-min-version", "--tls-max-version",
    "--alpn", "--cipher-suites",
    "--xhttp-padding", "--xhttp-sc-max-each-post-bytes",
    "--xhttp-sc-min-posts-interval-ms", "--xhttp-sc-max-buffered-posts",
    "--xhttp-sc-stream-up-server-secs", "--xhttp-session-placement",
    "--xhttp-seq-placement", "--xhttp-uplink-http-method",
    "--xhttp-xmux-max-concurrency", "--xhttp-xmux-max-connections",
    "--xhttp-download-address", "--xhttp-download-port",
    "--xhttp-download-sni",
    "--grpc-authority", "--grpc-idle-timeout",
    "--grpc-health-check-timeout", "--grpc-initial-windows-size",
    "--ws-heartbeat-period", "--early-data",
    "--hy-congestion", "--hy-up-mbps", "--hy-down-mbps",
    "--hy-udp-idle-timeout",
}
NODE_FLAG_OPTS = {"--fallbacks", "--vless-encryption",
                  "--no-vless-encryption", "--cdn", "--no-cdn", "--ech",
                  "--mldsa65", "--auth", "--no-auth",
                  "--xhttp-no-grpc-header", "--xhttp-no-sse-header",
                  "--grpc-multi-mode", "--grpc-permit-without-stream"}


def _normalize_node_opts(opts):
    if opts.pop("no_auth", None):
        opts["auth"] = False
    # VLESS 默认开 ENC；--no-vless-encryption 显式关，与开互斥
    if opts.pop("no_vless_encryption", None):
        if opts.get("vless_encryption"):
            raise UsageError(
                "--vless-encryption 与 --no-vless-encryption 不能同用",
                code="PARAM_CONFLICT")
        opts["vless_encryption"] = False
    # --no-cdn：detach 回直连（产物改公网 IP+节点端口），与 --cdn 互斥
    if opts.pop("no_cdn", None):
        if opts.get("cdn"):
            raise UsageError("--cdn 与 --no-cdn 不能同用",
                             code="PARAM_CONFLICT")
        opts["cdn"] = False
    if opts.get("external_port") is not None:
        try:
            opts["external_port"] = int(opts["external_port"])
        except ValueError:
            raise UsageError("--external-port 不是数字", code="BAD_PORT")
    return opts


def _require_yes(yes, what):
    if not yes and not sys.stdin.isatty():
        raise UsageError(f"{what}是危险操作，无 TTY 时必须加 --yes"
                         "（可先 --dry-run 预览）", code="NEED_YES")


def _read_json_file(path, label):
    p = Path(path)
    if not p.exists():
        raise UsageError(f"{label}文件不存在: {path}", code="FILE_NOT_FOUND")
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise UsageError(f"{label}文件不是合法 JSON: {e}", code="BAD_JSON")
