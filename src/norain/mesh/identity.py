"""Mesh 身份与数据密钥：X25519 静态密钥 + 主密钥（Windows DPAPI / Linux 0600 文件）。

文件（都在 <state>/mesh/）：
  key.dpapi (Windows) / key (Linux, 0600) : 32 字节随机主密钥
  identity.bin                            : 静态私钥/公钥 + 创建时间，用主密钥 AES-256-GCM 加密

DPAPI 用当前用户作用域（文档 10 节：计划任务要以登录用户运行；SYSTEM 账户解不开）。
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

from norain_core import mesh_crypto as mcr
from norain_core import mesh_protocol as mp

KEY_FILE_WINDOWS = "key.dpapi"
KEY_FILE_OTHER = "key"
IDENTITY_FILE = "identity.bin"
IDENTITY_MAGIC = b"NRI1"
IDENTITY_HEADER = struct.Struct(">4sBBH12s")      # magic, ver, reserved, flags, nonce -> 20 bytes
IDENTITY_VER = 1
MASTER_KEY_LEN = 32


class KeyStoreError(RuntimeError):
    pass


@dataclass(frozen=True)
class Identity:
    private_key: bytes
    public_key: bytes
    node_id: str
    created_at: int


# ---- Windows DPAPI（ctypes，不引入额外依赖）-------------------------------------

def _dpapi(data: bytes, protect: bool) -> bytes:
    if sys.platform != "win32":
        raise OSError("DPAPI is only available on Windows")
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    if not hasattr(ctypes, "WinDLL"):  # pragma: no cover
        raise OSError("DPAPI unavailable")
    crypt32.CryptProtectData.argtypes = [ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR,
                                         ctypes.POINTER(DATA_BLOB), ctypes.c_void_p,
                                         ctypes.c_void_p, wintypes.DWORD,
                                         ctypes.POINTER(DATA_BLOB)]
    crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR),
                                           ctypes.POINTER(DATA_BLOB), ctypes.c_void_p,
                                           ctypes.c_void_p, wintypes.DWORD,
                                           ctypes.POINTER(DATA_BLOB)]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    buffer = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    func = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    flags = 0x01 if protect else 0x00           # CRYPTPROTECT_UI_FORBIDDEN
    ok = func(ctypes.byref(blob_in), None, None, None, None, flags, ctypes.byref(blob_out))
    if not ok:
        raise OSError(f"DPAPI {'protect' if protect else 'unprotect'} failed "
                      f"(WinError {ctypes.GetLastError()})")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def wrap_key(data: bytes) -> bytes:
    """把主密钥包起来。Windows 用 DPAPI；其它平台原样返回（由调用方以 0600 文件保存）。"""
    if sys.platform == "win32":
        return _dpapi(data, True)
    return data


def unwrap_key(blob: bytes) -> bytes:
    if sys.platform == "win32":
        return _dpapi(blob, False)
    return blob


# ---- 主密钥 -------------------------------------------------------------------

def _read_private(path: Path) -> bytes:
    return path.read_bytes()


def _write_private(path: Path, data: bytes) -> None:
    from norain_core import atomic
    atomic.write_private(path, data)


def load_or_create_master_key(directory: Path) -> bytes:
    directory.mkdir(parents=True, exist_ok=True)
    windows = sys.platform == "win32"
    path = directory / (KEY_FILE_WINDOWS if windows else KEY_FILE_OTHER)
    if path.is_file():
        try:
            key = unwrap_key(_read_private(path))
        except OSError as e:
            raise KeyStoreError(f"无法解开 {path}：{e}（换过运行账户时 DPAPI 会失效）") from None
        if len(key) != MASTER_KEY_LEN:
            raise KeyStoreError(f"{path} 内容长度不对，无法作为主密钥")
        return key
    key = mcr.random_bytes(MASTER_KEY_LEN)
    _write_private(path, wrap_key(key))
    return key


# ---- 身份 ---------------------------------------------------------------------

def encode_identity(master_key: bytes, private_key: bytes, public_key: bytes, *,
                    created_at: int) -> bytes:
    plain = private_key + public_key + created_at.to_bytes(8, "big")
    nonce = mcr.random_bytes(12)
    header = IDENTITY_HEADER.pack(IDENTITY_MAGIC, IDENTITY_VER, 0, 0, nonce)
    return header + mcr.aes_gcm_encrypt(master_key, nonce, plain, header)


def decode_identity(master_key: bytes, blob: bytes) -> Identity:
    if len(blob) < IDENTITY_HEADER.size + mcr.TAG_LEN:
        raise KeyStoreError("identity.bin 太短")
    magic, version, _, _, nonce = IDENTITY_HEADER.unpack_from(blob, 0)
    if magic != IDENTITY_MAGIC or version != IDENTITY_VER:
        raise KeyStoreError("identity.bin 头不对")
    try:
        plain = mcr.aes_gcm_decrypt(master_key, nonce, blob[IDENTITY_HEADER.size:],
                                    blob[:IDENTITY_HEADER.size])
    except Exception:  # noqa: BLE001
        raise KeyStoreError("identity.bin 认证失败（密钥换了或文件损坏）") from None
    if len(plain) != 72:
        raise KeyStoreError("identity.bin 内容长度不对")
    private_key, public_key, created = plain[:32], plain[32:64], int.from_bytes(plain[64:], "big")
    if mcr.x25519_public(private_key) != public_key:
        raise KeyStoreError("identity.bin 私钥与公钥不匹配")
    return Identity(private_key, public_key, mp.node_id_from_pubkey(public_key), created)


def load_or_create_identity(directory: Path, master_key: bytes) -> Identity:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / IDENTITY_FILE
    if path.is_file():
        try:
            return decode_identity(master_key, path.read_bytes())
        except KeyStoreError:
            # 解不开就重新生成（旧身份丢失 = 新 node_id；服务器按新节点处理）
            pass
    private_key, public_key = mcr.x25519_keypair()
    created = int(__import__("time").time())
    blob = encode_identity(master_key, private_key, public_key, created_at=created)
    _write_private(path, blob)
    return Identity(private_key, public_key, mp.node_id_from_pubkey(public_key), created)
