"""内核生命周期：只用 XTLS 官方构建 + SHA256 校验 + 版本锁定（设计 §6.2）。"""
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import urllib.request
import zipfile
from pathlib import Path

from . import paths, state
from .errors import RuntimeFailure, ValidationError

BASELINE_VERSION = "v26.12.22"
RELEASE_URL = "https://github.com/XTLS/Xray-core/releases/download/{v}/{asset}"
ASSETS = {
    ("linux", "x86_64"): "Xray-linux-64.zip",
    ("linux", "amd64"): "Xray-linux-64.zip",
    ("linux", "aarch64"): "Xray-linux-arm64-v8a.zip",
    ("linux", "arm64"): "Xray-linux-arm64-v8a.zip",
}


def asset_name():
    key = (platform.system().lower(), platform.machine().lower())
    asset = ASSETS.get(key)
    if not asset:
        raise ValidationError(f"不支持的平台: {key[0]}/{key[1]}", code="UNSUPPORTED_PLATFORM")
    return asset


def current_version():
    b = paths.kernel_bin()
    if not b.exists():
        return None
    try:
        out = subprocess.run([str(b), "version"], capture_output=True,
                             text=True, timeout=15)
        m = re.search(r"Xray\s+(\d+\.\d+\.\d+)", out.stdout)
        return "v" + m.group(1) if m else None
    except (OSError, subprocess.SubprocessError):
        return None


def lock_info():
    return state.read_json(paths.kernel_dir() / "kernel.lock.json", None)


def record_event(event):
    lock = lock_info() or {}
    lock["last_update_event"] = {"at": state.now_iso(), **event}
    try:
        state.atomic_write_json(paths.kernel_dir() / "kernel.lock.json",
                                lock, mode=0o644)
    except OSError:
        pass
    return lock


def _download(url, dest: Path):
    req = urllib.request.Request(url, headers={"User-Agent": "x-core"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f)


def install(version=BASELINE_VERSION):
    if not re.fullmatch(r"v\d+\.\d+\.\d+", version or ""):
        raise ValidationError(f"内核版本格式不正确: {version}", code="BAD_VERSION")
    asset = asset_name()
    kdir = paths.kernel_dir()
    kdir.mkdir(parents=True, exist_ok=True)
    tmp = kdir / ".download"
    tmp.mkdir(exist_ok=True)
    zip_path = tmp / asset
    dgst_path = tmp / (asset + ".dgst")
    try:
        _download(RELEASE_URL.format(v=version, asset=asset), zip_path)
        _download(RELEASE_URL.format(v=version, asset=asset + ".dgst"), dgst_path)
    except Exception as e:  # noqa: BLE001 - 统一转运行失败
        raise RuntimeFailure(f"内核下载失败: {e}", code="KERNEL_DOWNLOAD")
    expected = None
    for line in dgst_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("SHA2-256="):
            expected = line.split("=", 1)[1].strip().lower()
    actual = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    if not expected or actual != expected:
        raise RuntimeFailure(
            f"内核 SHA256 校验失败: 期望 {expected} 实际 {actual}",
            code="KERNEL_HASH_MISMATCH")
    # 保留上一版 geo 数据与 lock，自动回退时整套恢复
    for dat in ("geoip.dat", "geosite.dat"):
        if (kdir / dat).exists():
            shutil.copy2(kdir / dat, kdir / (dat + ".prev"))
    if (kdir / "kernel.lock.json").exists():
        shutil.copy2(kdir / "kernel.lock.json",
                     kdir / "kernel.lock.prev.json")
    with zipfile.ZipFile(zip_path) as z:
        names = [n for n in z.namelist() if Path(n).name == "xray"]
        if not names:
            raise RuntimeFailure("内核压缩包内未找到 xray 二进制", code="KERNEL_PACKAGE")
        data = z.read(names[0])
        for dat in ("geoip.dat", "geosite.dat"):
            match = [n for n in z.namelist() if Path(n).name == dat]
            if match:
                (kdir / dat).write_bytes(z.read(match[0]))
    target = paths.kernel_bin()
    prev = kdir / "xray.prev"
    if target.exists():
        shutil.copy2(target, prev)
    staging = kdir / "xray.new"
    staging.write_bytes(data)
    os.chmod(staging, 0o755)
    # 新二进制先自检版本，再原子替换
    out = subprocess.run([str(staging), "version"], capture_output=True,
                         text=True, timeout=15)
    if out.returncode != 0:
        staging.unlink(missing_ok=True)
        raise RuntimeFailure(f"新内核自检失败: {out.stderr.strip()}",
                             code="KERNEL_SELFTEST")
    os.replace(staging, target)
    lock = {"version": version, "asset": asset, "sha256": actual,
            "source": RELEASE_URL.format(v=version, asset=asset),
            "installed_at": state.now_iso()}
    state.atomic_write_json(kdir / "kernel.lock.json", lock, mode=0o644)
    shutil.rmtree(tmp, ignore_errors=True)
    return lock


def rollback():
    kdir = paths.kernel_dir()
    prev = kdir / "xray.prev"
    if not prev.exists():
        raise RuntimeFailure("没有可回退的上一版内核", code="NO_PREV_KERNEL")
    target = paths.kernel_bin()
    cur_backup = kdir / "xray.rollback-cur"
    staging = kdir / "xray.rollback-new"
    try:
        if target.exists():
            shutil.copy2(target, cur_backup)
        # 不能直接 copy2 覆盖运行中二进制（ETXTBSY，实测）：
        # 先复制到 staging 再 os.replace 原子替换，运行中进程不受影响，
        # 服务重启后使用回退版本（与 install 同法）。
        shutil.copy2(prev, staging)
        os.chmod(staging, 0o755)
        os.replace(staging, target)
    except OSError as e:
        staging.unlink(missing_ok=True)
        raise RuntimeFailure(f"内核回退失败: {e}",
                             code="KERNEL_ROLLBACK_FAILED")
    for dat in ("geoip.dat", "geosite.dat"):
        prev_dat = kdir / (dat + ".prev")
        if prev_dat.exists():
            shutil.copy2(prev_dat, kdir / dat)
    ver = current_version()
    prev_lock = state.read_json(kdir / "kernel.lock.prev.json", None)
    lock = prev_lock or lock_info() or {}
    lock.update({"version": ver, "rolled_back_at": state.now_iso()})
    state.atomic_write_json(kdir / "kernel.lock.json", lock, mode=0o644)
    return {"version": ver, "rolled_back_at": lock["rolled_back_at"]}


def run_test(confdir: Path):
    """xray run -test -confdir，返回 (ok, output)。内核缺失 -> 运行失败。"""
    b = paths.kernel_bin()
    if not b.exists():
        raise RuntimeFailure(
            "Xray 内核未安装，请先执行 xcore install --role server",
            code="KERNEL_MISSING")
    out = subprocess.run([str(b), "run", "-test", "-confdir", str(confdir)],
                         capture_output=True, text=True, timeout=60)
    return out.returncode == 0, (out.stdout + out.stderr).strip()


def run_test_file(config_path: Path):
    b = paths.kernel_bin()
    if not b.exists():
        raise RuntimeFailure("Xray 内核未安装", code="KERNEL_MISSING")
    out = subprocess.run([str(b), "run", "-test", "-config", str(config_path)],
                         capture_output=True, text=True, timeout=60)
    return out.returncode == 0, (out.stdout + out.stderr).strip()


def x25519_keypair():
    b = paths.kernel_bin()
    if not b.exists():
        raise RuntimeFailure(
            "生成 REALITY 密钥需要内核，请先执行 xcore install --role server",
            code="KERNEL_MISSING")
    out = subprocess.run([str(b), "x25519"], capture_output=True,
                         text=True, timeout=15)
    priv = pub = None
    for line in out.stdout.splitlines():
        if line.startswith("PrivateKey:"):
            priv = line.split(":", 1)[1].strip()
        elif "PublicKey" in line and ":" in line:
            pub = line.split(":", 1)[1].strip()
    if not priv or not pub:
        raise RuntimeFailure(f"xray x25519 输出无法解析: {out.stdout.strip()}",
                             code="KEYGEN_FAILED")
    return priv, pub


def _keygen(args, what):
    """跑内核密钥生成子命令；内核缺失/失败明确报错，不返回假值。"""
    b = paths.kernel_bin()
    if not b.exists():
        raise RuntimeFailure(
            f"生成{what}需要内核，请先执行 xcore install --role server",
            code="KERNEL_MISSING")
    out = subprocess.run([str(b), *args], capture_output=True,
                         text=True, timeout=15)
    if out.returncode != 0 or not out.stdout.strip():
        raise RuntimeFailure(
            f"xray {' '.join(args)} 执行失败: "
            f"{(out.stdout + out.stderr).strip()[:300]}",
            code="KEYGEN_FAILED")
    return out.stdout


def vlessenc_pair():
    """`xray vlessenc` 生成 VLESS Encryption 配对，取 ML-KEM-768 后量子档。

    返回 (decryption, encryption)：decryption 入服务端 settings，
    encryption 入客户端产物/分享链接。两值不得相同、禁止固定兜底。
    """
    text = _keygen(["vlessenc"], "VLESS Encryption 密钥")
    # 输出含 X25519 与 ML-KEM-768 两档，取 ML-KEM 段（后量子）；
    # 段标记缺失时退回最后一对，避免格式微调导致全灭
    section = text.split("ML-KEM-768", 1)[-1] if "ML-KEM-768" in text else text
    dec = enc = None
    for line in section.splitlines():
        line = line.strip().rstrip(",")
        for key in ("decryption", "encryption"):
            if line.startswith(f'"{key}"'):
                try:
                    val = json.loads("{" + line + "}")[key]
                except (ValueError, KeyError):
                    val = None
                if key == "decryption" and dec is None:
                    dec = val
                elif key == "encryption" and enc is None:
                    enc = val
    if not dec or not enc or dec == enc:
        raise RuntimeFailure(
            f"xray vlessenc 输出无法解析: {text.strip()[:300]}",
            code="KEYGEN_FAILED")
    return dec, enc


def mldsa65_pair():
    """`xray mldsa65` 生成 REALITY ML-DSA-65 签名对，返回 (seed, verify)。

    seed 入服务端 realitySettings.mldsa65Seed（秘密），verify 入客户端
    realitySettings.mldsa65Verify / 分享链接 pqv 参数。
    """
    text = _keygen(["mldsa65"], "ML-DSA-65 密钥")
    seed = verify = None
    for line in text.splitlines():
        if line.startswith("Seed:"):
            seed = line.split(":", 1)[1].strip()
        elif line.startswith("Verify:"):
            verify = line.split(":", 1)[1].strip()
    if not seed or not verify:
        raise RuntimeFailure(
            f"xray mldsa65 输出无法解析: {text.strip()[:300]}",
            code="KEYGEN_FAILED")
    return seed, verify


# ECH public_name（外层 SNI）策略：用 Xray 官方 `xray tls ech` 的默认值
# cloudflare-ech.com（与 Cloudflare 真 ECH 的外层 SNI 相同，混入大流量池）。
# 绝不能设为节点域名本身——外层 SNI 明文等于真实域名，ECH 隐蔽收益为零
# （2026-12-27 抓包实证）。RFC 9849: public_name 是 client-facing server
# 的掩护名，客户端放进外层 ClientHello SNI。
DEFAULT_ECH_PUBLIC_NAME = "cloudflare-ech.com"


def ech_public_name(config_list):
    """解析 base64 ECHConfigList 的首个 public_name；解析失败返回 None。

    结构（RFC 9849）：ECHConfigList = uint16 长度 + ECHConfig[]；
    ECHConfig = version u16 + length u16 + contents{config_id u8, kem u16,
    public_key u16len+bytes, cipher_suites u16len+bytes,
    maximum_name_length u8, public_name u8len+bytes, extensions}。
    """
    import base64
    try:
        raw = base64.b64decode(str(config_list or ""), validate=True)
        if len(raw) < 4:
            return None
        total = int.from_bytes(raw[0:2], "big")
        body = raw[2:2 + total]
        if len(body) < 4:
            return None
        length = int.from_bytes(body[2:4], "big")
        c = body[4:4 + length]
        pos = 1 + 2  # config_id + kem_id
        pk_len = int.from_bytes(c[pos:pos + 2], "big"); pos += 2 + pk_len
        cs_len = int.from_bytes(c[pos:pos + 2], "big"); pos += 2 + cs_len
        pos += 1  # maximum_name_length
        name_len = c[pos]; pos += 1
        return c[pos:pos + name_len].decode("ascii")
    except Exception:
        return None


def ech_pair(server_name=None):
    """`xray tls ech` 生成 ECH 配对，返回 (ech_config_list, ech_server_keys)。

    ech_config_list 入客户端 tlsSettings.echConfigList / 分享链接 ech 参数；
    ech_server_keys 入服务端 tlsSettings.echServerKeys（秘密）。内核不在
    加载期校验该值，故必须保证来自本函数、不得手填。
    server_name 是 ECH public_name（外层 SNI 掩护名），默认官方
    cloudflare-ech.com；调用方不得传节点域名本身。
    """
    args = ["tls", "ech", "--serverName",
            server_name or DEFAULT_ECH_PUBLIC_NAME]
    text = _keygen(args, "ECH 密钥")
    lines = [ln.strip() for ln in text.splitlines()]
    config_list = server_keys = None
    for i, line in enumerate(lines):
        if line.startswith("ECH config list") and i + 1 < len(lines):
            config_list = lines[i + 1] or None
        elif line.startswith("ECH server keys") and i + 1 < len(lines):
            server_keys = lines[i + 1] or None
    if not config_list or not server_keys:
        raise RuntimeFailure(
            f"xray tls ech 输出无法解析: {text.strip()[:300]}",
            code="KEYGEN_FAILED")
    return config_list, server_keys
