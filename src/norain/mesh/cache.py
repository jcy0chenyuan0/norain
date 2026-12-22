"""加密的 mesh 对端缓存（设计第 5 节）。

cache.bin 布局（大端）：
  0  4  magic "NMRC" | 4 1 version=1 | 5 1 cipher=1(AES-256-GCM) | 6 2 reserved
  8  8  created_at | 16 8 expires_at | 24 12 nonce | 36 4 ciphertext 长度（含 tag）| 40 … 密文
AAD = 前 40 字节；明文是紧凑 JSON。
"""

from __future__ import annotations

import json
import struct
import time
from pathlib import Path

from norain_core import atomic
from norain_core import mesh_crypto as mcr

CACHE_FILE = "cache.bin"
CACHE_MAGIC = b"NMRC"
CACHE_VERSION = 1
CACHE_CIPHER_AES_GCM = 1
CACHE_HEADER = struct.Struct(">4sBBHQQ12sI")      # 40 字节
CACHE_TTL = 86400
MAX_CLOCK_SKEW = 300
ENDPOINT_TTL = 600


class CacheInvalid(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def encode_cache(master_key: bytes, data: dict, *, created_at: float | None = None,
                 ttl: float = CACHE_TTL) -> bytes:
    created = int(time.time() if created_at is None else created_at)
    expires = created + int(ttl)
    plain = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    nonce = mcr.random_bytes(12)
    header = CACHE_HEADER.pack(CACHE_MAGIC, CACHE_VERSION, CACHE_CIPHER_AES_GCM, 0,
                               created, expires, nonce, len(plain) + mcr.TAG_LEN)
    ciphertext = mcr.aes_gcm_encrypt(master_key, nonce, plain, header)
    return header + ciphertext


def decode_cache(master_key: bytes, blob: bytes, *, now: float | None = None) -> dict:
    current = time.time() if now is None else now
    if len(blob) < CACHE_HEADER.size + mcr.TAG_LEN:
        raise CacheInvalid("too_short")
    (magic, version, cipher, _reserved, _created, expires, nonce,
     ct_len) = CACHE_HEADER.unpack_from(blob, 0)
    if magic != CACHE_MAGIC:
        raise CacheInvalid("magic")
    if version != CACHE_VERSION:
        raise CacheInvalid("version")
    if cipher != CACHE_CIPHER_AES_GCM:
        raise CacheInvalid("cipher")
    if ct_len != len(blob) - CACHE_HEADER.size:
        raise CacheInvalid("length")
    try:
        plain = mcr.aes_gcm_decrypt(master_key, nonce, blob[CACHE_HEADER.size:],
                                    blob[:CACHE_HEADER.size])
    except Exception:  # noqa: BLE001 认证失败一律按无效缓存
        raise CacheInvalid("auth") from None
    if current > expires:
        raise CacheInvalid("expired")
    if _created > current + MAX_CLOCK_SKEW:
        raise CacheInvalid("clock")
    try:
        data = json.loads(plain.decode("utf-8"))
    except Exception:  # noqa: BLE001
        raise CacheInvalid("json") from None
    if not isinstance(data, dict) or data.get("v") != 1:
        raise CacheInvalid("schema")
    return data


def filter_for_scope(data: dict, *, server: str, room_id: str, room_epoch: int,
                     self_node_id: str | None = None, now: float | None = None,
                     endpoint_ttl: float = ENDPOINT_TTL) -> tuple[dict | None, list[str]]:
    """按当前配置/服务器 epoch 过滤缓存。

    返回 (过滤后的缓存 | None=整份不可用, 原因列表)。整份不可用只针对作用域不符；
    peer 层面的问题（公钥变了、虚拟 IP 冲突、端点过期）只删对应条目。
    """
    current = time.time() if now is None else now
    if data.get("server") != server:
        return None, ["server"]
    if data.get("room_id") != room_id:
        return None, ["room"]
    if data.get("room_epoch") != room_epoch:
        return None, ["epoch"]
    self_info = data.get("self") or {}
    if self_node_id is not None and self_info.get("node_id") != self_node_id:
        return None, ["identity"]
    reasons: list[str] = []
    peers: list[dict] = []
    seen_nodes: set[str] = set()
    seen_vips: set[str] = set()
    for peer in data.get("peers") or []:
        if not isinstance(peer, dict):
            continue
        try:
            node_id = str(peer["node_id"])
            virtual_ip = str(peer["virtual_ip"])
            public_key = str(peer["pubkey"])
        except KeyError:
            reasons.append("peer_malformed")
            continue
        if node_id in seen_nodes or virtual_ip in seen_vips:
            reasons.append("peer_conflict")
            continue
        if self_node_id is not None and node_id == self_node_id:
            reasons.append("peer_self")
            continue
        endpoints: list[str] = []
        last_ok = peer.get("last_ok")
        fresh = isinstance(last_ok, (int, float)) and current - float(last_ok) <= endpoint_ttl
        if fresh:
            endpoints = [str(ep) for ep in (peer.get("endpoints") or []) if isinstance(ep, str)]
        elif peer.get("endpoints"):
            reasons.append("endpoint_expired")
        cleaned = dict(peer)
        cleaned["endpoints"] = endpoints
        peers.append(cleaned)
        seen_nodes.add(node_id)
        seen_vips.add(virtual_ip)
    result = dict(data)
    result["peers"] = peers
    return result, reasons


class CacheStore:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.path = directory / CACHE_FILE

    def load(self, master_key: bytes, *, now: float | None = None) -> dict | None:
        try:
            blob = self.path.read_bytes()
        except OSError:
            return None
        try:
            return decode_cache(master_key, blob, now=now)
        except CacheInvalid:
            return None

    def save(self, master_key: bytes, data: dict, *, now: float | None = None,
             ttl: float = CACHE_TTL) -> None:
        blob = encode_cache(master_key, data, created_at=now, ttl=ttl)
        atomic.write_private(self.path, blob)

    def clear(self) -> None:
        self.path.unlink(missing_ok=True)
