"""Mesh LAN 的共享密码学原语（客户端与服务端共用，只依赖 cryptography）。

算法选择见 docs/reference/mesh-lan-design.md 3.3 节：
- 身份与会话：X25519 + HKDF-SHA256 + AES-256-GCM（cryptography 自带，不引入新依赖；
  XChaCha20-Poly1305 不在 cryptography 里，所以不用它）。
- 所有密钥派生都带固定域分隔串 "norain-mesh/v1"，避免同一个秘密在不同用途下复用密钥。
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16
DOMAIN = b"norain-mesh/v1"


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """认证失败抛 cryptography.exceptions.InvalidTag。"""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def derive_key(secret: bytes, purpose: str, *, length: int = KEY_LEN) -> bytes:
    """从一个秘密派生出某个用途的密钥。purpose 用 "signaling"/"punch"/"handshake"/"session"。"""
    return hkdf_sha256(secret, DOMAIN, f"{DOMAIN.decode()}/{purpose}".encode(), length)


def room_key(key_material: bytes, room_id: str) -> bytes:
    """把房间密钥来源（文件/环境变量里的文本材料）绑到房间 id 上派生出 32 字节房间密钥。

    客户端和服务端用同一个函数：服务端 [[mesh.rooms]] key_ref 与客户端 [mesh] room_key_ref
    指向同一份材料即可。
    """
    return hkdf_sha256(key_material, DOMAIN, f"{DOMAIN.decode()}/room-key:{room_id}".encode(), KEY_LEN)


def x25519_keypair() -> tuple[bytes, bytes]:
    """返回 (32 字节私钥, 32 字节公钥)，都是 raw 表示。"""
    private = X25519PrivateKey.generate()
    return private.private_bytes_raw(), private.public_key().public_bytes_raw()


def x25519_public(private_raw: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(private_raw).public_key().public_bytes_raw()


def x25519_shared(private_raw: bytes, peer_public_raw: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(private_raw).exchange(
        X25519PublicKey.from_public_bytes(peer_public_raw))
