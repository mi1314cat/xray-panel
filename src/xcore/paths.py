"""路径解析：全部可环境变量覆盖（设计 §1.2/§3.2）。"""
import os
from pathlib import Path


def home() -> Path:
    return Path(os.environ.get("XCORE_HOME", "/opt/x-core"))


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
