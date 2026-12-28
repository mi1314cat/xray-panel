#!/usr/bin/env bash
# X Core 一键安装入口。
#
# 从 GitHub 一键拉取安装（一条命令，进去再选服务端 / 客户端）：
#   bash <(curl -fsSL https://raw.githubusercontent.com/mi1314cat/xray-panel/main/install.sh)
#
# 本地目录安装（已 clone 本仓库时）：
#   ./install.sh
# 非交互调用（其他项目 / 脚本）：--role server|client [--non-interactive]
#
# 逻辑：脚本旁存在完整程序文件（bin/ src/ VERSION）时用本地源；
# 否则从 GitHub 仓库 mi1314cat/xray-panel 下载源码包，校验结构
# 与 VERSION 后部署到 XCORE_HOME（默认 /root/catmi/xray，/root/catmi
# 统一根；旧 /opt/x-core 自动迁移并留软链兼容），再调
# xcore install。下载/校验失败明确报错退出，绝不静默继续。
# 可用环境变量覆盖来源：XCORE_REPO（owner/repo）、XCORE_REF（分支/标签）。
set -euo pipefail

# 失效代理变量自愈: 历史遗留 http_proxy 指向已停端口时 curl 全走死代理,
# 一键第一步就挂。显式设置也要验活: TCP 连不上摘除回落直连, 连得上保留。
proxy_alive() { # $1=代理URL; 解析不出 host:port 返回 0 (不乱摘)
  local v="$1" hostport host port
  hostport="${v#*://}"; hostport="${hostport%%/*}"; hostport="${hostport##*@}"
  if [[ "$hostport" == \[*\]:* ]]; then
    host="${hostport%%]*}"; host="${host#[}"; port="${hostport##*:}"
  elif [[ "$hostport" == *:* ]]; then
    host="${hostport%:*}"; port="${hostport##*:}"
  else
    host="$hostport"; port=""
    case "$v" in socks*) port=1080 ;; https://*) port=443 ;; *) port=80 ;; esac
  fi
  [[ -n "$host" && "$port" =~ ^[0-9]+$ ]] || return 0
  timeout 2 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null
}
proxy_sanitize() {
  local var val
  for var in https_proxy http_proxy all_proxy HTTPS_PROXY HTTP_PROXY ALL_PROXY; do
    val="${!var:-}"
    [[ -n "$val" ]] || continue
    if ! proxy_alive "$val"; then
      echo "警告: 代理变量 $var=$val 连不上 (失效端口?), 已摘除, 改走直连" >&2
      unset "$var"
    fi
  done
}
proxy_sanitize

REPO="${XCORE_REPO:-mi1314cat/xray-panel}"
REF="${XCORE_REF:-main}"
# 统一根 /root/catmi/xray。XCORE_HOME 显式覆盖保留；仅默认根（或显式
# XCORE_MIGRATE_FROM）才做旧路径迁移，隔离安装（XCORE_HOME=/tmp/...）
# 绝不搬动/劫持现网 /opt/x-core。
XCORE_DEFAULT_HOME="/root/catmi/xray"
XCORE_OLD_HOME="${XCORE_MIGRATE_FROM:-/opt/x-core}"
if [[ -n "${XCORE_HOME:-}" ]]; then
  XCORE_HOME_EXPLICIT=1
else
  XCORE_HOME="$XCORE_DEFAULT_HOME"; XCORE_HOME_EXPLICIT=0
fi
ROLE=""
NON_INTERACTIVE=0
FORCE_REMOTE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --role) ROLE="${2:-}"; shift 2 ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --from-github) FORCE_REMOTE=1; shift ;;
    --ref) REF="${2:-}"; shift 2 ;;
    -h|--help)
      echo "用法: install.sh [--role server|client] [--non-interactive] [--from-github] [--ref <分支/标签>]"
      echo "不带 --role 时交互选择服务端/客户端；非交互调用请显式传 --role。"
      exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done
if [[ -n "$ROLE" && "$ROLE" != "server" && "$ROLE" != "client" ]]; then
  echo "非法的 --role 值: $ROLE（应为 server 或 client）" >&2
  exit 2
fi
if [[ -z "$ROLE" ]]; then
  # 一条一键命令、进去再选角色；无终端或显式非交互时不提问，明确报错。
  if [[ "$NON_INTERACTIVE" == 1 ]]; then
    echo "非交互模式必须指定 --role server|client" >&2
    exit 2
  fi
  if [[ -t 0 ]]; then
    INPUT_SRC=/dev/stdin
  elif (exec 3</dev/tty) 2>/dev/null; then
    INPUT_SRC=/dev/tty
  else
    echo "无可用终端选择角色；非交互调用请传 --role server|client" >&2
    exit 2
  fi
  echo "X Core 一键安装" >&2
  echo "  1. 服务端" >&2
  echo "  2. 客户端" >&2
  echo "  0. 退出" >&2
  printf '请输入选项 [0-2]: ' >&2
  read -r CHOICE < "$INPUT_SRC" || CHOICE=""
  case "$CHOICE" in
    1|server) ROLE=server ;;
    2|client) ROLE=client ;;
    0) exit 0 ;;
    *) echo "无效选项: ${CHOICE:-（空）}" >&2; exit 2 ;;
  esac
fi

# ---- 旧路径迁移 + 兼容软链 + 非 root 服务用户穿透 ----
# 服务以 xcore 用户跑，/root 默认 0700 会挡死 ExecStart/配置读取；
# 只给祖先目录加 o+x（711 穿透，不可列目录），数据目录本身仍 0700。
ensure_traverse() {
  local d="$1"
  while [[ "$d" == /root || "$d" == /root/* ]]; do
    chmod o+x "$d" 2>/dev/null || true
    [[ "$d" == /root ]] && break
    d="$(dirname "$d")"
  done
}
migrate_legacy_home() {
  [[ "$XCORE_HOME_EXPLICIT" == 0 || -n "${XCORE_MIGRATE_FROM:-}" ]] || return 0
  local old="$XCORE_OLD_HOME" new="$XCORE_HOME"
  [[ "$old" != "$new" ]] || return 0
  if [[ -L "$old" ]]; then
    [[ "$(readlink -f "$old" 2>/dev/null)" == "$(readlink -f "$new" 2>/dev/null)" ]] \
      && return 0
    echo "警告: 旧路径 $old 是指向别处的软链，未动它" >&2; return 0
  fi
  if [[ -d "$old" ]]; then
    if [[ -e "$new" && -n "$(ls -A "$new" 2>/dev/null)" ]]; then
      echo "警告: 旧 $old 与新 $new 同时存在且新目录非空，不自动合并；" >&2
      echo "      本次装到 $new，旧数据请人工核对后处理" >&2
      return 0
    fi
    mkdir -p "$(dirname "$new")"
    rmdir "$new" 2>/dev/null || true
    echo "迁移旧安装: $old -> $new（旧路径留软链兼容）" >&2
    mv "$old" "$new" || { echo "迁移失败: $old -> $new，中止" >&2; exit 1; }
    ln -s "$new" "$old" || echo "警告: 旧路径软链创建失败: $old" >&2
  elif [[ -d "$new" && ! -e "$old" && -w "$(dirname "$old")" ]]; then
    # 已迁移过但兼容软链被删：补回，PCC/旧脚本仍可按旧路径调用
    ln -s "$new" "$old" 2>/dev/null || true
  fi
}
migrate_legacy_home
ensure_traverse "$(dirname "$XCORE_HOME")"

# 定位本地源：脚本真实路径旁有完整程序文件才算本地安装
SRC=""
if [[ "$FORCE_REMOTE" == 0 && -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  CANDIDATE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -f "$CANDIDATE/bin/xcore" && -f "$CANDIDATE/src/xcore/__init__.py" \
        && -f "$CANDIDATE/VERSION" ]]; then
    SRC="$CANDIDATE"
  fi
fi

TMPDIR_WORK=""
cleanup() { [[ -n "$TMPDIR_WORK" ]] && rm -rf "$TMPDIR_WORK"; }
trap cleanup EXIT

if [[ -z "$SRC" ]]; then
  command -v curl >/dev/null 2>&1 || { echo "需要 curl 下载源码包" >&2; exit 1; }
  command -v tar  >/dev/null 2>&1 || { echo "需要 tar 解压源码包" >&2; exit 1; }
  TMPDIR_WORK="$(mktemp -d)"
  URL="https://codeload.github.com/${REPO}/tar.gz/refs/heads/${REF}"
  echo "从 GitHub 拉取 X Core: ${REPO}@${REF}" >&2
  if ! curl -fsSL --retry 3 -o "$TMPDIR_WORK/src.tar.gz" "$URL" \
     && ! curl --noproxy '*' -fsSL --retry 2 -o "$TMPDIR_WORK/src.tar.gz" "$URL"; then
    echo "下载失败: $URL（检查网络与仓库/分支是否存在）" >&2
    exit 1
  fi
  mkdir -p "$TMPDIR_WORK/extract"
  if ! tar -xzf "$TMPDIR_WORK/src.tar.gz" -C "$TMPDIR_WORK/extract"; then
    echo "源码包解压失败" >&2
    exit 1
  fi
  SRC="$(find "$TMPDIR_WORK/extract" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  if [[ -z "$SRC" || ! -f "$SRC/bin/xcore" \
        || ! -f "$SRC/src/xcore/__init__.py" || ! -f "$SRC/VERSION" ]]; then
    echo "源码包结构不完整（缺 bin/xcore、src/xcore/__init__.py 或 VERSION），中止" >&2
    exit 1
  fi
fi

VERSION="$(tr -d '[:space:]' < "$SRC/VERSION")"
if ! [[ "$VERSION" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
  echo "VERSION 不可解析: ${VERSION:-（空）}，中止" >&2
  exit 1
fi
echo "X Core 版本: $VERSION（来源: $SRC）" >&2

if [[ "$SRC" != "$XCORE_HOME" ]]; then
  mkdir -p "$XCORE_HOME"
  # 先清程序目录再覆盖: 只 cp -a 叠加会让已删除/改名的旧文件永久残留,
  # 新旧混装 (旧缓存装旧文件的同类坑)。只清程序项, 不碰 server/client
  # 数据目录与 private。
  for item in bin src landing docs; do
    [[ -d "$XCORE_HOME/$item" && ! -L "$XCORE_HOME/$item" ]] && rm -rf "$XCORE_HOME/$item"
  done
  cp -a "$SRC/bin" "$SRC/src" "$SRC/VERSION" "$SRC/README.md" "$XCORE_HOME/"
  # 落盘校验: 复制没真替换就明确报错, 不静默装半成品
  cmp -s "$SRC/bin/xcore" "$XCORE_HOME/bin/xcore" \
    && cmp -s "$SRC/VERSION" "$XCORE_HOME/VERSION" \
    || { echo "程序文件复制校验失败（$XCORE_HOME 与来源不一致），中止" >&2; exit 1; }
  [[ -f "$SRC/install.sh" ]] && cp -a "$SRC/install.sh" "$XCORE_HOME/"
  [[ -d "$SRC/landing" ]] && cp -a "$SRC/landing" "$XCORE_HOME/"
  [[ -d "$SRC/docs" ]] && cp -a "$SRC/docs" "$XCORE_HOME/"
  # private/ 私有资产只在本机复制，不入仓、不随公开分发
  if [[ -d "$SRC/private/web-ui" ]]; then
    mkdir -p "$XCORE_HOME/private"
    cp -a "$SRC/private/web-ui" "$XCORE_HOME/private/"
  fi
fi
chmod +x "$XCORE_HOME/bin/xcore" "$XCORE_HOME/install.sh" 2>/dev/null || true
chmod a+x "$XCORE_HOME" 2>/dev/null || true
ensure_traverse "$(dirname "$XCORE_HOME")"
for item in bin src landing docs VERSION README.md install.sh; do
  [[ -e "$XCORE_HOME/$item" ]] && chmod -R a+rX "$XCORE_HOME/$item" 2>/dev/null || true
done
[[ -d "$XCORE_HOME/private" ]] && chmod -R go-rwx "$XCORE_HOME/private" 2>/dev/null || true
if [[ -w /usr/local/bin ]]; then
  # 命令软链留 /usr/local/bin；隔离安装不抢现网已指向别处的软链
  if [[ ! -e /usr/local/bin/xcore && ! -L /usr/local/bin/xcore ]] \
     || [[ "$(readlink -f /usr/local/bin/xcore 2>/dev/null)" == "$XCORE_HOME/bin/xcore" ]] \
     || [[ "$XCORE_HOME_EXPLICIT" == 0 ]]; then
    ln -sf "$XCORE_HOME/bin/xcore" /usr/local/bin/xcore
  else
    echo "提示: /usr/local/bin/xcore 已指向其他安装，隔离安装未改动它" >&2
  fi
fi
export XCORE_HOME
if [[ "$NON_INTERACTIVE" == 1 ]]; then
  exec "$XCORE_HOME/bin/xcore" install --role "$ROLE" --non-interactive
else
  exec "$XCORE_HOME/bin/xcore" install --role "$ROLE"
fi
