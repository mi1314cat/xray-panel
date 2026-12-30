"""证书查找 / 校验 / 自签（设计：只有找已有证书与自签两类）。

资产来源：历史版本 ``conf/lib/cert.sh`` 的校验语义（openssl pubkey 配对、
SAN 域名判定、checkend 过期判定、acme.sh/certbot 双布局配对）提取改造；
旧脚本的目录清单（/root/catmi 等）不迁移，改走 paths.server_root() 与
XCORE_CERT_DIRS 覆盖。

原则（契约 §0.9/§3.3）：失败明确报错，禁止静默降级、禁止假成功；
无 openssl 时如实报错；不做 ACME/灰云申请，服务器已有证书由面板/
Nginx 等外部流程维护，本模块只查找校验并登记副本。
本模块不读、不输出私钥内容；私钥只经文件复制（0600）与 openssl pubkey
比对（比对的是公钥部分）。
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from . import paths
from .errors import NotFoundError, RuntimeFailure, UsageError, ValidationError


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(\*\.)?([a-zA-Z0-9_](?:[a-zA-Z0-9_-]*[a-zA-Z0-9_])?\.)+"
    r"[a-zA-Z]{2,}$"
)

# 同目录内的证书/私钥配对候选（旧 cert.sh 的双布局：certbot 的
# fullchain+privkey、acme.sh 的 <domain>.cer+<domain>.key、通用 cert+key）。
_CERT_NAMES_PREFERRED = ("fullchain.pem", "fullchain.cer", "cert.pem", "cert.cer")
_KEY_NAMES = ("privkey.pem", "key.pem", "privkey.key", "key.key")
_CHAIN_ONLY = {"chain.pem", "chain.cer"}


# ------------------------------------------------------------------ 基础工具
def _openssl_bin():
    env = os.environ.get("XCORE_OPENSSL")
    if env:
        if os.path.isfile(env) and os.access(env, os.X_OK):
            return env
        raise RuntimeFailure(
            f"XCORE_OPENSSL 指向的 openssl 不可用: {env}，无法校验证书",
            code="OPENSSL_MISSING")
    found = shutil.which("openssl")
    if not found:
        raise RuntimeFailure(
            "未找到 openssl，无法解析/校验证书（拒绝假装校验通过）；"
            "请先安装 openssl 后重试",
            code="OPENSSL_MISSING")
    return found


def _run(argv, timeout=60):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def validate_domain(domain):
    if not domain or not isinstance(domain, str) or not _DOMAIN_RE.match(domain.strip()):
        raise UsageError(f"域名不合法: {domain!r}", code="BAD_DOMAIN")
    return domain.strip().lower()


def _parse_openssl_date(value):
    # notAfter=Jan  1 00:00:00 2021 GMT（日可能双空格填充）
    value = " ".join(value.strip().split())
    dt = datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
    return dt.replace(tzinfo=timezone.utc)


def _cn_of(dn):
    m = re.search(r"(?:^|[,/])\s*CN\s*=\s*([^,/]+)", dn or "")
    return m.group(1).strip() if m else None


def parse_cert(cert_file):
    """用 openssl 解析一张证书。解析失败抛 ValidationError（不静默跳过）。"""
    openssl = _openssl_bin()
    cert_file = str(cert_file)
    r = _run([openssl, "x509", "-in", cert_file, "-noout",
              "-subject", "-issuer", "-startdate", "-enddate",
              "-ext", "subjectAltName"])
    if r.returncode != 0:
        raise ValidationError(
            f"证书文件无法解析（不是有效的 PEM 证书？）: {cert_file}",
            code="CERT_PARSE_FAILED",
            detail={"cert_file": cert_file,
                    "openssl_output": (r.stderr or r.stdout or "").strip()[-2000:]})
    fields = {}
    san = []
    for line in r.stdout.splitlines():
        if "=" in line and not line.startswith((" ", "\t")):
            k, _, v = line.partition("=")
            if k.strip() in ("subject", "issuer", "notBefore", "notAfter"):
                fields[k.strip()] = v.strip()
        for m in re.finditer(r"DNS:([^,\s]+)", line):
            san.append(m.group(1).strip().lower())
    try:
        not_before = _parse_openssl_date(fields["notBefore"])
        not_after = _parse_openssl_date(fields["notAfter"])
    except (KeyError, ValueError) as e:
        raise ValidationError(f"证书有效期无法解析: {cert_file} ({e})",
                              code="CERT_PARSE_FAILED",
                              detail={"cert_file": cert_file})
    now = datetime.now(timezone.utc)
    cn = _cn_of(fields.get("subject", ""))
    domain = san[0] if san else cn
    return {
        "domain": domain.lower() if domain else None,
        "cn": cn.lower() if cn else None,
        "san": san,
        "issuer": fields.get("issuer"),
        "subject": fields.get("subject"),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": (not_after - now).days,
        "expired": now >= not_after,
        "not_yet_valid": now < not_before,
    }


def _fingerprint(cert_file):
    """证书指纹（DER 的 SHA256），用于续期前后是否更新的判定。"""
    openssl = _openssl_bin()
    r = subprocess.run([openssl, "x509", "-in", str(cert_file), "-outform", "DER"],
                       capture_output=True, timeout=30)
    if r.returncode != 0:
        return None
    return hashlib.sha256(r.stdout).hexdigest()


def domain_matches(domain, san, cn=None):
    """域名是否被 SAN（无 SAN 时 CN）覆盖，含单层通配符 *.example.com。"""
    domain = domain.lower()
    names = [n.lower() for n in (san or [])] or ([cn.lower()] if cn else [])
    for name in names:
        if name == domain:
            return True
        if name.startswith("*."):
            suffix = name[1:]  # .example.com
            if domain.endswith(suffix) and domain.count(".") == name.count("."):
                return True
    return False


# ------------------------------------------------------------------ 发现
def cert_search_dirs():
    """搜索目录：XCORE_CERT_DIRS（冒号分隔）优先且为完整覆盖，否则默认清单。"""
    env = os.environ.get("XCORE_CERT_DIRS")
    if env:
        raw = [d for d in env.split(":") if d]
    else:
        raw = [str(paths.server_root() / "certs"),
               "/etc/letsencrypt/live",
               "/etc/nginx/ssl",
               "/root/catmi/xray/server/certs",
               "/opt/x-core/server/certs"]
    seen, out = set(), []
    for d in raw:
        key = os.path.realpath(d)
        if key not in seen:
            seen.add(key)
            out.append(d)
    return out


def _is_file_quiet(p):
    try:
        return p.is_file()
    except OSError:
        return False


def _pair_key(cert_path):
    """同目录配对私钥：privkey.pem/key.pem 优先，其次同名 .key。"""
    d = cert_path.parent
    for name in _KEY_NAMES:
        cand = d / name
        if _is_file_quiet(cand):
            return str(cand)
    for cand in (d / (cert_path.stem + ".key"),
                 d / (d.name + ".key")):
        if _is_file_quiet(cand):
            return str(cand)
    # 面板形态：<domain>_cert.pem + <domain>_key.pem（面板实测）
    stem = cert_path.stem
    for suffix in ("_cert", "-cert", "_fullchain", "-fullchain"):
        if stem.endswith(suffix):
            base = stem[: -len(suffix)]
            for cand in (d / f"{base}_key.pem", d / f"{base}-key.pem",
                         d / f"{base}.key"):
                if _is_file_quiet(cand):
                    return str(cand)
    return None


def _is_cert_candidate(p):
    name = p.name.lower()
    if name in _CHAIN_ONLY or "privkey" in name or name.endswith(".key"):
        return False
    if name.endswith((".pem", ".cer", ".crt")):
        # key.pem / *-key.pem 不是证书
        if name in ("key.pem",) or name.endswith("-key.pem") or name.endswith("_key.pem"):
            return False
        return True
    return False


def _discover_in(root):
    """在一个搜索根下递归（限深 3）找证书文件。

    同目录同时有 fullchain 与 cert 时只取 fullchain（一张证书不报两遍，
    旧 cert.sh 按指纹去重的同类处理）；按 realpath 去重符号链接。
    """
    root = Path(root)
    try:
        if not root.is_dir():
            return []
    except OSError:
        # 无权限的搜索根（如他人 0700 的 /opt/x-core/server/certs、
        # /etc/letsencrypt/live）跳过，不让整表崩掉；list_certs
        # 经 skipped_dirs 如实报告。
        return []
    by_dir = {}
    for dirpath, dirnames, filenames in os.walk(root):
        depth = len(Path(dirpath).relative_to(root).parts) if dirpath != str(root) else 0
        if depth >= 3:
            dirnames[:] = []
        for fn in filenames:
            p = Path(dirpath) / fn
            if _is_cert_candidate(p):
                by_dir.setdefault(str(p.parent), []).append(p)
    out, seen_real = [], set()
    for d in sorted(by_dir):
        cands = by_dir[d]
        preferred = [p for p in cands if p.name in _CERT_NAMES_PREFERRED]
        chosen = preferred[:1] if preferred else sorted(cands)
        # 有 fullchain 时丢弃同目录 cert.pem；无优选名时保留全部 *.crt/*.cer
        if preferred and preferred[0].name.startswith("fullchain"):
            chosen = preferred[:1]
        elif preferred:
            chosen = preferred[:1] + [p for p in sorted(cands) if p not in preferred]
        for p in chosen:
            real = os.path.realpath(p)
            if real in seen_real:
                continue
            seen_real.add(real)
            out.append(p)
    return out


def list_certs():
    """发现并解析全部证书。返回 dict（供 CLI --json 直接透传）。"""
    _openssl_bin()  # 无 openssl 明确报错，不返回假清单
    dirs = cert_search_dirs()
    certs, seen_real, skipped_dirs = [], set(), []
    for root in dirs:
        # 存在但无权限读的搜索根跳过并如实报告，不崩整表
        # （非 root 用户跑 cert list/check 的常见形态）。
        try:
            is_dir = Path(root).is_dir()
        except OSError:
            skipped_dirs.append(root)
            continue
        if is_dir and not os.access(root, os.R_OK | os.X_OK):
            skipped_dirs.append(root)
            continue
        for p in _discover_in(root):
            real = os.path.realpath(p)
            if real in seen_real:
                continue
            seen_real.add(real)
            entry = {"cert_file": str(p), "key_file": _pair_key(p),
                     "source_dir": root}
            try:
                entry.update(parse_cert(p))
                entry["error"] = None
            except ValidationError as e:
                entry.update({"domain": None, "san": [], "issuer": None,
                              "not_after": None, "days_left": None,
                              "expired": None, "error": e.message})
            certs.append(entry)
    certs.sort(key=lambda c: (c.get("domain") or "", c["cert_file"]))
    return {"certs": certs, "count": len(certs), "searched_dirs": dirs,
            "skipped_dirs": skipped_dirs}


def _find_for_domain(domain):
    """按域名找已发现证书：登记目录优先、未过期优先、剩余天数多者优先。"""
    registered = str(paths.server_root() / "certs" / domain)
    matches = []
    for c in list_certs()["certs"]:
        if c.get("error"):
            continue
        if (domain_matches(domain, c.get("san"), c.get("cn"))
                or Path(c["cert_file"]).parent.name == domain):
            matches.append(c)
    if not matches:
        return None
    matches.sort(key=lambda c: (
        0 if str(Path(c["cert_file"]).parent) == registered else 1,
        1 if c.get("expired") else 0,
        -(c.get("days_left") or 0)))
    return matches[0]


def find_for_domain(domain):
    """公开版 _find_for_domain：按域名找已发现证书（无则 None）。

    调用方（如 TLS 节点证书/SNI 匹配校验的自动选证）拿到候选后
    仍须 check_cert 复核 SAN/配对/有效期，不能只凭目录名信任。
    """
    return _find_for_domain(domain)


# ------------------------------------------------------------------ 校验
def check_cert(domain=None, cert_file=None, key_file=None):
    """校验一张证书：文件存在、未过期、与私钥配对、域名匹配 SAN。

    任一项失败抛对应异常（detail 带剩余天数/SAN 等可机读信息），
    不静默降级。成功返回 dict，含 days_left 与 <30 天到期警告。
    """
    if domain:
        domain = validate_domain(domain)
    if not cert_file and not domain:
        raise UsageError("check_cert 需要 domain 或 cert_file 至少其一",
                         code="MISSING_ARGUMENT")
    if not cert_file:
        found = _find_for_domain(domain)
        if not found:
            raise NotFoundError(
                f"未发现域名 {domain} 的证书（搜索目录: "
                f"{', '.join(cert_search_dirs())}）",
                code="CERT_NOT_FOUND", detail={"domain": domain})
        cert_file = found["cert_file"]
        key_file = key_file or found.get("key_file")
    cert_path = Path(cert_file)
    if not cert_path.is_file():
        raise NotFoundError(f"证书文件不存在: {cert_file}",
                            code="CERT_NOT_FOUND",
                            detail={"cert_file": str(cert_file)})
    if not key_file:
        key_file = _pair_key(cert_path)
    if not key_file:
        raise ValidationError(
            f"证书 {cert_file} 同目录未找到配对私钥"
            "（privkey.pem/key.pem/<同名>.key），无法校验配对",
            code="KEY_NOT_FOUND", detail={"cert_file": str(cert_file)})
    if not Path(key_file).is_file():
        raise NotFoundError(f"私钥文件不存在: {key_file}",
                            code="KEY_NOT_FOUND",
                            detail={"key_file": str(key_file)})

    info = parse_cert(cert_path)
    base_detail = {"cert_file": str(cert_file), "key_file": str(key_file),
                   "domain": info["domain"], "san": info["san"],
                   "not_after": info["not_after"],
                   "days_left": info["days_left"], "issuer": info["issuer"]}
    if info["expired"]:
        raise ValidationError(
            f"证书已过期（not_after={info['not_after']}，"
            f"days_left={info['days_left']}）: {cert_file}",
            code="CERT_EXPIRED", detail=base_detail)
    if info["not_yet_valid"]:
        raise ValidationError(
            f"证书尚未生效（not_before={info['not_before']}）: {cert_file}",
            code="CERT_NOT_YET_VALID", detail=base_detail)
    if domain and not domain_matches(domain, info["san"], info["cn"]):
        raise ValidationError(
            f"域名 {domain} 不在证书 SAN/CN 内"
            f"（SAN={info['san'] or '无'}, CN={info['cn']}）: {cert_file}",
            code="CERT_DOMAIN_MISMATCH", detail={**base_detail, "want_domain": domain})

    # 配对校验：证书公钥 vs 私钥导出的公钥（旧 cert.sh 同法，不读私钥明文输出）
    openssl = _openssl_bin()
    cert_pub = _run([openssl, "x509", "-in", str(cert_file), "-noout", "-pubkey"])
    key_pub = _run([openssl, "pkey", "-in", str(key_file), "-pubout"])
    if key_pub.returncode != 0:
        raise ValidationError(
            f"私钥文件无法解析（损坏或带口令？）: {key_file}",
            code="KEY_INVALID", detail=base_detail)
    if cert_pub.returncode != 0 or \
            "".join(cert_pub.stdout.split()) != "".join(key_pub.stdout.split()):
        raise ValidationError(
            f"证书与私钥不配对（公钥不一致）: {cert_file} / {key_file}",
            code="CERT_KEY_MISMATCH", detail=base_detail)

    warnings = []
    if info["days_left"] < 30:
        warnings.append(f"证书将在 {info['days_left']} 天后到期，建议尽快续期")
    return {"ok": True, "domain": domain or info["domain"],
            "cert_file": str(cert_file), "key_file": str(key_file),
            "san": info["san"], "cn": info["cn"], "issuer": info["issuer"],
            "not_before": info["not_before"], "not_after": info["not_after"],
            "days_left": info["days_left"], "expired": False,
            "key_paired": True, "warnings": warnings}


# ------------------------------------------------------------------ 登记
def _registered_dir(domain):
    return paths.server_root() / "certs" / domain


def _register(domain, cert_src, key_src, method_used, tool):
    """把证书登记到 server_root()/certs/<domain>/（复制，私钥 0600，目录 0700）。

    写 meta.json 记录来源（无任何密钥内容），记录来源。
    """
    dest_dir = _registered_dir(domain)
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(dest_dir.parent, 0o700)
        os.chmod(dest_dir, 0o700)
    except OSError:
        pass
    dest_cert = dest_dir / "fullchain.pem"
    dest_key = dest_dir / "privkey.pem"
    for src, dst, mode in ((cert_src, dest_cert, 0o644), (key_src, dest_key, 0o600)):
        if os.path.realpath(src) != os.path.realpath(dst):
            tmp = dst.with_suffix(dst.suffix + f".tmp{os.getpid()}")
            shutil.copyfile(src, tmp)
            os.chmod(tmp, mode)
            os.replace(tmp, dst)
        else:
            os.chmod(dst, mode)
    meta = {"domain": domain, "method": method_used, "tool": tool,
            "source_cert": str(cert_src), "source_key": str(key_src),
            "registered_at": datetime.now(timezone.utc).isoformat()}
    meta_path = dest_dir / "meta.json"
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n",
                         encoding="utf-8")
    os.chmod(meta_path, 0o600)
    return str(dest_cert), str(dest_key)


def _read_meta(domain):
    meta_path = _registered_dir(domain) / "meta.json"
    try:
        return json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------ 自签
def self_signed_cert(domain, days=3650, force=False):
    """生成自签证书并登记到 server_root()/certs/<domain>/。

    CN/SAN 如实为目标域名，不冒充大站；私钥 0600。产物标注 self_signed，
    客户端需 pin 证书或显式信任（allowInsecure 已被新内核移除，
    不提供跳过校验的假路径）。已存在且未过期时拒绝覆盖（force 除外）。
    """
    domain = validate_domain(domain)
    if isinstance(days, bool) or not isinstance(days, int) or days <= 0:
        raise UsageError(f"days 必须为正整数: {days!r}", code="BAD_DAYS")
    openssl = _openssl_bin()
    dest_dir = _registered_dir(domain)
    dest_cert = dest_dir / "fullchain.pem"
    dest_key = dest_dir / "privkey.pem"
    if dest_cert.is_file() and dest_key.is_file() and not force:
        try:
            checked = check_cert(domain=domain, cert_file=str(dest_cert),
                                 key_file=str(dest_key))
            return {"ok": True, "domain": domain, "self_signed": True,
                    "existing": True, "cert_file": str(dest_cert),
                    "key_file": str(dest_key),
                    "not_after": checked["not_after"],
                    "days_left": checked["days_left"],
                    "warnings": ["已有可用证书，未覆盖（--force 可重新生成）"]}
        except Exception:
            pass
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(dest_dir.parent, 0o700)
        os.chmod(dest_dir, 0o700)
    except OSError:
        pass
    tmp_cert = dest_dir / f".fullchain.pem.tmp{os.getpid()}"
    tmp_key = dest_dir / f".privkey.pem.tmp{os.getpid()}"
    r = _run([openssl, "req", "-x509", "-newkey", "ec",
              "-pkeyopt", "ec_paramgen_curve:prime256v1",
              "-keyout", str(tmp_key), "-out", str(tmp_cert),
              "-days", str(days), "-nodes",
              "-subj", f"/CN={domain}",
              "-addext", f"subjectAltName=DNS:{domain}"], timeout=60)
    if r.returncode != 0 or not tmp_cert.is_file() or not tmp_key.is_file():
        for tmp in (tmp_cert, tmp_key):
            tmp.unlink(missing_ok=True)
        raise RuntimeFailure(
            f"自签证书生成失败（{domain}）: "
            f"{(r.stdout + r.stderr).strip()[-1000:]}",
            code="SELF_SIGNED_FAILED")
    os.chmod(tmp_key, 0o600)
    os.chmod(tmp_cert, 0o644)
    os.replace(tmp_key, dest_key)
    os.replace(tmp_cert, dest_cert)
    cert_file, key_file = _register(domain, dest_cert, dest_key,
                                    "self-signed", "openssl")
    checked = check_cert(domain=domain, cert_file=cert_file,
                         key_file=key_file)
    return {"ok": True, "domain": domain, "self_signed": True,
            "existing": False, "cert_file": cert_file,
            "key_file": key_file, "not_after": checked["not_after"],
            "days_left": checked["days_left"],
            "client_trust": "客户端须 pin 本证书或显式信任自签 CA；"
                            "新内核已移除 allowInsecure，不提供跳过校验",
            "warnings": ["自签证书：浏览器/客户端默认不信任，"
                         "适合 Reality 替代或 pin 场景"]}
