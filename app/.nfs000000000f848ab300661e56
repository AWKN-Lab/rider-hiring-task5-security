"""AES-256-GCM 加解密原语（cryptography 库，密钥 32 字节）。

密文格式：base64( 12字节nonce || ciphertext || 16字节tag )
"""
from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import SETTINGS

_NONCE_LEN = 12


def aes_encrypt(key: bytes, plaintext: str) -> str:
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(nonce + ct).decode("ascii")


def aes_decrypt(key: bytes, blob: str) -> str:
    raw = base64.b64decode(blob)
    nonce, ct = raw[:_NONCE_LEN], raw[_NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")


def master_wrap(key_material: bytes) -> str:
    """用主密钥包裹数据密钥后入库 keyring 表。"""
    return aes_encrypt(SETTINGS.master_key, key_material.hex())


def master_unwrap(stored: str) -> bytes:
    return bytes.fromhex(aes_decrypt(SETTINGS.master_key, stored))
