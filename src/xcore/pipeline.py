"""配置生成管线（设计 §5.1）：锁→快照→staging→内核校验→原子替换→重启→健康检查→失败回滚。"""
import fcntl
import json
import os
import secrets
import shutil
import time
from contextlib import contextmanager
from pathlib import Path

from . import gen_client, gen_server, kernel, paths, service, state
from .errors import NotFoundError, RuntimeFailure

SNAPSHOT_DIRS = ("nodes", "conf.d", "out", "share", "certs", "landing")
SNAPSHOT_FILES = ("state.json", "ports.json", "settings.json", "warp.json")


@contextmanager
def server_lock():
    root = paths.ensure_server_dirs()
    lock_file = open(root / ".lock", "w")
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(lock_file, fcntl.LOCK_UN)
        lock_file.close()


def make_snapshot(label="auto"):
    root = paths.ensure_server_dirs()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup_id = f"{stamp}-{secrets.token_hex(2)}"
    dest = root / "backups" / backup_id
    dest.mkdir(parents=True)
    for d in SNAPSHOT_DIRS:
        src = root / d
        if src.exists():
            shutil.copytree(src, dest / d)
    for f in SNAPSHOT_FILES:
        src = root / f
        if src.exists():
            shutil.copy2(src, dest / f)
    manifest = {"id": backup_id, "label": label, "created_at": state.now_iso(),
                "nodes": [n["id"] for n in state.list_nodes()]}
    state.atomic_write_json(dest / "manifest.json", manifest, mode=0o600)
    return backup_id


def list_backups():
    base = paths.server_root() / "backups"
    if not base.exists():
        return []
    out = []
    for d in sorted(base.iterdir()):
        if d.is_dir():
            m = state.read_json(d / "manifest.json", {"id": d.name})
            out.append(m)
    return out


def _restore_snapshot(backup_id):
    root = paths.server_root()
    src = root / "backups" / backup_id
    if not src.exists():
        raise NotFoundError(f"备份不存在: {backup_id}", code="BACKUP_NOT_FOUND")
    for d in SNAPSHOT_DIRS:
        target = root / d
        if target.exists():
            shutil.rmtree(target)
        if (src / d).exists():
            shutil.copytree(src / d, target)
        else:
            target.mkdir(parents=True, exist_ok=True)
    for f in SNAPSHOT_FILES:
        if (src / f).exists():
            shutil.copy2(src / f, root / f)
        elif (root / f).exists():
            (root / f).unlink()
    # 快照文件 root 0600，恢复后移交服务用户（实测）
    service.ensure_user_and_ownership()


def _public_host(node):
    # 传显式 public_host，交 gen_client._endpoint 按模式决定：
    # 直连只认 IP（域名不冒充连接地址、探测公网 IP，SNI 保留证书
    # 域名）；CDN/Argo 用域名+external_port(443)。
    return (node.get("meta", {}).get("public_host")
            or os.environ.get("XCORE_PUBLIC_HOST"))


def _refresh_cert_copies(nodes):
    """TLS 节点证书副本从源文件刷新（面板续期后跟随）；源缺失保留旧副本。"""
    for node in nodes:
        meta = node.get("meta", {})
        sp = node.get("security_params", {})
        for src_key, dst_key in (("cert_source_file", "cert_file"),
                                 ("key_source_file", "key_file")):
            src, dst = meta.get(src_key), sp.get(dst_key)
            if src and dst and Path(src).is_file() and \
                    os.path.abspath(src) != os.path.abspath(dst):
                try:
                    shutil.copyfile(src, dst)
                    os.chmod(dst, 0o600 if dst_key == "key_file" else 0o644)
                except OSError:
                    pass


def _build_staging(nodes):
    _refresh_cert_copies(nodes)
    root = paths.server_root()
    staging = root / f".staging-{secrets.token_hex(3)}"
    (staging / "conf.d").mkdir(parents=True)
    (staging / "out").mkdir(parents=True)
    state.atomic_write_json(staging / "conf.d" / "00-base.json",
                            gen_server.base_config(nodes))
    for node in nodes:
        state.atomic_write_json(staging / "conf.d" / f"{node['id']}.json",
                                gen_server.inbound_fragment(node))
        host = _public_host(node)
        link = gen_client.share_link(node, host)
        link_path = staging / "out" / f"{node['id']}.link"
        link_path.write_text(link + "\n", encoding="utf-8")
        os.chmod(link_path, 0o600)
        state.atomic_write_json(staging / "out" / f"{node['id']}.outbound.json",
                                gen_client.outbound(node, host))
        state.atomic_write_json(staging / "out" / f"{node['id']}.client.json",
                                gen_client.client_config(node, host))
    return staging


def _validate_staging(staging, nodes):
    ok, output = kernel.run_test(staging / "conf.d")
    if not ok:
        raise RuntimeFailure(f"Xray 配置校验失败: {output}",
                             code="CONFIG_TEST_FAILED")
    for node in nodes:
        ok, output = kernel.run_test_file(
            staging / "out" / f"{node['id']}.client.json")
        if not ok:
            raise RuntimeFailure(
                f"客户端产物校验失败({node['id']}): {output}",
                code="PRODUCT_TEST_FAILED")


def _commit(staging, nodes):
    root = paths.server_root()
    keep_ids = {n["id"] for n in nodes}
    # 期望状态
    for node in nodes:
        state.atomic_write_json(root / "nodes" / f"{node['id']}.json", node)
    for f in (root / "nodes").glob("*.json"):
        if f.stem not in keep_ids:
            f.unlink()
    # conf.d 与 out：以 staging 为准原子逐文件替换并清 stale
    for sub in ("conf.d", "out"):
        src_dir, dst_dir = staging / sub, root / sub
        dst_dir.mkdir(parents=True, exist_ok=True)
        src_names = {p.name for p in src_dir.iterdir()}
        for p in src_dir.iterdir():
            os.replace(p, dst_dir / p.name)
        for p in dst_dir.iterdir():
            if p.name not in src_names:
                p.unlink()


def _health(nodes):
    result = {"service_mode": paths.service_mode()}
    if paths.service_mode() == "systemd" and service.UNIT_PATH.exists():
        service.restart()
        active = False
        ports = {}
        for _ in range(10):
            active = service.is_active()
            listening = state.listening_ports()
            ports = {}
            for n in nodes:
                if n.get("protocol") == "hysteria" or \
                        n.get("transport") == "hysteria":
                    # UDP 入站不能用 TCP connect 探活（实测）
                    ports[n["id"]] = int(n["port"]) in listening
                else:
                    ports[n["id"]] = service.port_listening(n["port"])
            if active and all(ports.values()):
                break
            time.sleep(0.5)
        result["service_active"] = active
        if not active:
            tail = ""
            try:
                tail = service.logs(20).get("logs", "")[-2000:]
            except Exception:  # noqa: BLE001
                pass
            raise RuntimeFailure(
                "服务重启后未处于 active 状态" + (f": {tail}" if tail else ""),
                code="HEALTH_FAILED")
        result["ports_listening"] = ports
        if nodes and not all(ports.values()):
            raise RuntimeFailure(f"节点端口未监听: {ports}", code="HEALTH_FAILED")
    elif paths.service_mode() == "systemd":
        result["service_active"] = None
        result["note"] = "服务单元尚未安装（安装流程中），已做内核配置校验"
    else:
        result["service_active"] = None
        result["note"] = "隔离测试模式：已做内核配置校验，未操作系统服务"
    return result


def apply_nodes(nodes, label):
    """把期望节点集合整体落盘（事务）。返回 {backup_id, health}。"""
    with server_lock():
        backup_id = make_snapshot(label)
        staging = _build_staging(nodes)
        try:
            _validate_staging(staging, nodes)
            _commit(staging, nodes)
            service.ensure_user_and_ownership()
            health = _health(nodes)
        except Exception as e:
            _restore_snapshot(backup_id)
            if paths.service_mode() == "systemd":
                try:
                    service.restart()
                except Exception:
                    pass
            if isinstance(e, RuntimeFailure):
                e.detail.setdefault("backup_id", backup_id)
                e.detail["rolled_back"] = True
                raise
            raise RuntimeFailure(f"管线失败已回滚: {e}",
                                 code="PIPELINE_FAILED",
                                 detail={"backup_id": backup_id,
                                         "rolled_back": True})
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return {"backup_id": backup_id, "health": health}


def restore_backup(backup_id):
    with server_lock():
        src = paths.server_root() / "backups" / backup_id
        if not src.exists():
            raise NotFoundError(f"备份不存在: {backup_id}",
                                code="BACKUP_NOT_FOUND")
        nodes = []
        nodes_dir = src / "nodes"
        if nodes_dir.exists():
            for f in sorted(nodes_dir.glob("*.json")):
                nodes.append(json.loads(f.read_text(encoding="utf-8")))
        # 先在 staging 校验备份内容，再整体恢复
        staging = _build_staging(nodes)
        try:
            _validate_staging(staging, nodes)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        pre = make_snapshot("pre-restore")
        _restore_snapshot(backup_id)
        # 快照文件为 root 0600，恢复后须移交服务用户否则 xray 读不到
        # 配置启动失败（实测）
        service.ensure_user_and_ownership()
        try:
            health = _health(nodes)
        except Exception:
            _restore_snapshot(pre)
            if paths.service_mode() == "systemd":
                try:
                    service.restart()
                except Exception:
                    pass
            raise
        return {"restored_from": backup_id, "pre_restore_backup": pre,
                "health": health, "nodes": [n["id"] for n in nodes]}


def config_check():
    root = paths.ensure_server_dirs()
    confd = root / "conf.d"
    if not (confd / "00-base.json").exists():
        # 未初始化时用 staging 校验当前期望状态
        nodes = state.list_nodes()
        staging = _build_staging(nodes)
        try:
            _validate_staging(staging, nodes)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return {"ok": True, "nodes": len(nodes), "mode": "staging"}
    ok, output = kernel.run_test(confd)
    if not ok:
        raise RuntimeFailure(f"Xray 配置校验失败: {output}",
                             code="CONFIG_TEST_FAILED")
    return {"ok": True, "nodes": len(state.list_nodes()), "mode": "confdir"}
