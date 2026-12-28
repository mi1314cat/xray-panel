"""路径解析：全部可环境变量覆盖（设计 §1.2/§3.2）。"""
import os
from pathlib import Path


DEFAULT_HOME = Path("/root/catmi/xray")
LEGACY_HOME = Path("/opt/x-core")


def home() -> Path:
    env = os.environ.get("XCORE_HOME")
    if env:
        return Path(env)
    # 未迁移的旧机直跑（无 env）仍找到旧安装；新根存在优先新根
    if DEFAULT_HOME.exists() or not LEGACY_HOME.exists():
        return DEFAULT_HOME
    return LEGACY_HOME


def server_root() -> Path:
    return Path(os.environ.get("XCORE_SERVER_ROOT", str(home() / "server")))


def client_root() -> Path:
    return Path(os.environ.get("XCORE_CLIENT_ROOT", str(home() / "client")))


def kernel_bin() -> Path:
    return Path(os.environ.get("XCORE_KERNEL_BIN", str(home() / "kernel" / "xray")))


def kernel_dir() -> Path:
    return kernel_bin().parent


def role_root(role: str) -> Path:
    return server_root() if role == "server" else client_root()


def ensure_server_dirs() -> Path:
    root = server_root()
    for sub in ("nodes", "conf.d", "out", "backups", "certs"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    return root


def ensure_client_dirs() -> Path:
    root = client_root()
    for sub in ("nodes", "backups"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    return root


def service_mode() -> str:
    """systemd | none。测试环境用 XCORE_SERVICE_MODE=none 跳过服务操作。"""
    return os.environ.get("XCORE_SERVICE_MODE", "systemd")
