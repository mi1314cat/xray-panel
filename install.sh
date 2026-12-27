#!/usr/bin/env bash
# X Core 一键安装入口。
#
# 从 GitHub 一键拉取安装（服务端 / 客户端）：
#   bash <(curl -fsSL https://raw.githubusercontent.com/mi1314cat/xray-panel/main/install.sh) --role server
#   bash <(curl -fsSL https://raw.githubusercontent.com/mi1314cat/xray-panel/main/install.sh) --role client
#
# 本地目录安装（已 clone 本仓库时）：
#   ./install.sh --role server
#   ./install.sh --role client --non-interactive
#
# 逻辑：脚本旁存在完整程序文件（bin/ src/ VERSION）时用本地源；
# 否则从 GitHub 仓库 mi1314cat/xray-panel 下载源码包，校验结构
# 与 VERSION 后部署到 XCORE_HOME（默认 /opt/x-core），再调
# xcore install。下载/校验失败明确报错退出，绝不静默继续。
# 可用环境变量覆盖来源：XCORE_REPO（owner/repo）、XCORE_REF（分支/标签）。
set -euo pipefail

REPO="${XCORE_REPO:-mi1314cat/xray-panel}"
REF="${XCORE_REF:-main}"
XCORE_HOME="${XCORE_HOME:-/opt/x-core}"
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
      echo "用法: install.sh --role server|client [--non-interactive] [--from-github] [--ref <分支/标签>]"
      exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done
if [[ "$ROLE" != "server" && "$ROLE" != "client" ]]; then
  echo "缺少或非法的必填参数 --role server|client" >&2
  exit 2
fi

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
  if ! curl -fsSL --retry 3 -o "$TMPDIR_WORK/src.tar.gz" "$URL"; then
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
  cp -a "$SRC/bin" "$SRC/src" "$SRC/VERSION" "$SRC/README.md" "$XCORE_HOME/"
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
for item in bin src landing docs VERSION README.md install.sh; do
  [[ -e "$XCORE_HOME/$item" ]] && chmod -R a+rX "$XCORE_HOME/$item" 2>/dev/null || true
done
[[ -d "$XCORE_HOME/private" ]] && chmod -R go-rwx "$XCORE_HOME/private" 2>/dev/null || true
if [[ -w /usr/local/bin ]]; then
  ln -sf "$XCORE_HOME/bin/xcore" /usr/local/bin/xcore
fi
export XCORE_HOME
if [[ "$NON_INTERACTIVE" == 1 ]]; then
  exec "$XCORE_HOME/bin/xcore" install --role "$ROLE" --non-interactive
else
  exec "$XCORE_HOME/bin/xcore" install --role "$ROLE"
fi
