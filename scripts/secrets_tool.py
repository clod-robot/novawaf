#!/usr/bin/env python3
"""NovaWAF 本机密钥封装：机器指纹派生密钥，AES-256-GCM 加密配置字段。"""
import argparse
import base64
import hashlib
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile

VERSION = "v1"
SALT = b"novawaf/secrets/v1"
ITERATIONS = 100_000
DEFAULT_FILE = "/etc/novawaf/novawaf.secrets.enc"
MACHINE_ID_FILE = "/etc/machine-id"
KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def derive_key(machine_id_file=MACHINE_ID_FILE):
    machine_id = Path(machine_id_file).read_text(encoding="ascii").strip()
    if not machine_id:
        raise ValueError(f"机器指纹为空: {machine_id_file}")
    return hashlib.pbkdf2_hmac(
        "sha256", machine_id.encode("ascii"), SALT, ITERATIONS, dklen=32
    )


def parse_env(path):
    values = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^export\s+", "", line)
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key] = value
    return values


def _b64e(data):
    return base64.b64encode(data).decode("ascii")


def _b64d(value):
    return base64.b64decode(value.encode("ascii"), validate=True)


def encrypt_values(values, machine_id_file=MACHINE_ID_FILE):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = derive_key(machine_id_file)
    encrypted = {}
    for name, plaintext in values.items():
        if not KEY_RE.fullmatch(name):
            raise ValueError(f"非法字段名: {name!r}")
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(
            nonce, plaintext.encode("utf-8"), name.encode("ascii")
        )
        encrypted[name] = f"{VERSION}:{_b64e(nonce)}:{_b64e(ciphertext)}"
    return encrypted


def decrypt_values(path, machine_id_file=MACHINE_ID_FILE):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = derive_key(machine_id_file)
    values = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, payload = line.split("=", 1)
        version, nonce, ciphertext = payload.split(":", 2)
        if version != VERSION or not KEY_RE.fullmatch(name):
            raise ValueError("密文格式或版本不受支持")
        values[name] = AESGCM(key).decrypt(
            _b64d(nonce), _b64d(ciphertext), name.encode("ascii")
        ).decode("utf-8")
    return values


def write_encrypted(path, encrypted):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write("# NovaWAF secrets; PBKDF2-HMAC-SHA256/100000; AES-256-GCM\n")
            for name in sorted(encrypted):
                out.write(f"{name}={encrypted[name]}\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def get_secret(name, default="", path=None):
    """供同目录脚本调用：兼容显式环境变量，否则从本机密文读取。"""
    if name in os.environ:
        return os.environ[name]
    secret_file = path or os.environ.get("NOVA_SECRETS_FILE", DEFAULT_FILE)
    if not Path(secret_file).is_file():
        return default
    return decrypt_values(secret_file).get(name, default)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="将 env 文件中的指定字段写入加密文件")
    enc.add_argument("input")
    enc.add_argument("output")
    enc.add_argument("--keys", required=True, help="逗号分隔的敏感字段名")
    enc.add_argument("--machine-id-file", default=MACHINE_ID_FILE)

    dec = sub.add_parser("decrypt", help="解密并输出字段（仅用于受控启动脚本）")
    dec.add_argument("input")
    dec.add_argument("--export", action="store_true", help="输出 shell export 语句")
    dec.add_argument("--machine-id-file", default=MACHINE_ID_FILE)

    listing = sub.add_parser("list", help="只列出字段名，不输出密钥")
    listing.add_argument("input")

    args = parser.parse_args(argv)
    if args.command == "encrypt":
        names = [name.strip() for name in args.keys.split(",") if name.strip()]
        if not names or len(names) != len(set(names)):
            parser.error("--keys 不能为空或包含重复字段")
        plain = parse_env(args.input)
        missing = [name for name in names if name not in plain]
        if missing:
            parser.error("输入文件缺少字段: " + ",".join(missing))
        write_encrypted(args.output, encrypt_values(
            {name: plain[name] for name in names}, args.machine_id_file
        ))
        print(f"已加密 {len(names)} 个字段: {args.output}")
    elif args.command == "decrypt":
        values = decrypt_values(args.input, args.machine_id_file)
        for name, value in values.items():
            print(f"export {name}={shlex.quote(value)}" if args.export else f"{name}={value}")
    else:
        values = parse_env(args.input)
        for name in values:
            if not KEY_RE.fullmatch(name):
                parser.error(f"非法字段名: {name!r}")
            print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
