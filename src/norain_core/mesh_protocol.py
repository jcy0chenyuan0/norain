"""Mesh LAN 线上协议：帧格式、信令信封、节点/房间 ID、端点编码。

客户端（src/norain/mesh/）与服务端（src/norain_server/mesh*.py）共用，放在 norain_core。
设计见 docs/reference/mesh-lan-design.md 第 3 节。这里只做编解码与鉴权标签，不做 I/O。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import struct
import time
from dataclasses import dataclass

from . import mesh_crypto as mcr

MAGIC = b"NM"
VERSION = 1

# ---- 端到端帧（peer <-> peer）-------------------------------------------------

FRAME_HEADER = struct.Struct(">2sBBQQB3s")   # magic, ver, type, session_id, counter, flags, reserved
HEADER_LEN = FRAME_HEADER.size               # 24
MAX_DATAGRAM = 1500
VIRTUAL_MTU = 1280

PUNCH = 0x01
PUNCH_ACK = 0x02
HELLO = 0x03
HELLO_ACK = 0x04
DATA = 0x05
KEEPALIVE = 0x06
CLOSE = 0x07
FRAME_TYPES = frozenset({PUNCH, PUNCH_ACK, HELLO, HELLO_ACK, DATA, KEEPALIVE, CLOSE})

PROTO_IPV4 = 0x04
PROTO_STREAM = 0x10
PROTOCOLS = frozenset({PROTO_IPV4, PROTO_STREAM})

# ---- 中继包装（客户端 <-> 服务器）：12 字节头 + 原始端到端帧 ---------------------

RELAY_DATA = 0x20
RELAY_HEADER = struct.Struct(">2sBB8s")      # magic, ver, type, token(8)
RELAY_LEN = RELAY_HEADER.size
RELAY_TOKEN_LEN = 8

# ---- 信令（客户端 <-> 服务器）---------------------------------------------------

SIG_HEADER = struct.Struct(">2sBB12s")       # magic, ver, type, nonce(12)
SIG_LEN = SIG_HEADER.size
JOIN = 0x30
JOIN_OK = 0x31
HEARTBEAT = 0x32
HEARTBEAT_OK = 0x33
LOOKUP = 0x34
PUNCH_NOTIFY = 0x35
RELAY_OPEN = 0x36
RELAY_OPEN_OK = 0x37
RELAY_CLOSE = 0x38
ENDPOINT_PROBE = 0x39
ENDPOINT_REPORT = 0x3A
SIG_ERROR = 0x3F
SIGNALING_TYPES = frozenset({JOIN, JOIN_OK, HEARTBEAT, HEARTBEAT_OK, LOOKUP, PUNCH_NOTIFY,
                             RELAY_OPEN, RELAY_OPEN_OK, RELAY_CLOSE, ENDPOINT_PROBE,
                             ENDPOINT_REPORT, SIG_ERROR})
SIGNALING_TTL = 120            # 秒；超过这个时间差的信令消息拒收
MAX_SIGNALING = 8192

NODE_ID_LEN = 12
CHALLENGE_LEN = 8
PUNCH_HMAC_LEN = 16
PUNCH_BODY = struct.Struct(">12s12s8s")
PUNCH_BODY_LEN = PUNCH_BODY.size              # 32


@dataclass(frozen=True)
class Frame:
    type: int
    session_id: int
    counter: int
    flags: int
    payload: bytes


# ---- 端到端帧 -----------------------------------------------------------------

def pack_frame(ftype: int, session_id: int, counter: int, payload: bytes = b"",
               *, flags: int = 0) -> bytes:
    if ftype not in FRAME_TYPES:
        raise ValueError(f"unknown frame type {ftype}")
    if len(payload) + HEADER_LEN > MAX_DATAGRAM:
        raise ValueError("mesh frame exceeds MAX_DATAGRAM")
    return FRAME_HEADER.pack(MAGIC, VERSION, ftype, session_id & 0xFFFFFFFFFFFFFFFF,
                             counter & 0xFFFFFFFFFFFFFFFF, flags, b"\0\0\0") + payload


def unpack_frame(data: bytes) -> Frame | None:
    """不是合法 mesh 帧（魔数/版本/类型不对、太短）时返回 None，不抛异常。"""
    if len(data) < HEADER_LEN:
        return None
    magic, version, ftype, session_id, counter, flags, _ = FRAME_HEADER.unpack_from(data, 0)
    if magic != MAGIC or version != VERSION or ftype not in FRAME_TYPES:
        return None
    return Frame(ftype, session_id, counter, flags, data[HEADER_LEN:])


# ---- 端点 / 节点 / 房间 ID -----------------------------------------------------

def format_endpoint(host: str, port: int) -> str:
    host = host.strip()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{host}:{port}"


def parse_endpoint(text: str) -> tuple[str, int]:
    """'ip:port' 或 '[v6]:port' → (host, port)。只接受 IP 字面量，不做 DNS。"""
    value = text.strip()
    if value.startswith("["):
        host, sep, rest = value[1:].partition("]")
        if not sep or not rest.startswith(":"):
            raise ValueError(f"bad endpoint {text!r}")
        port_text = rest[1:]
    else:
        host, sep, port_text = value.rpartition(":")
        if not sep or not host:
            raise ValueError(f"bad endpoint {text!r}")
    ipaddress.ip_address(host)                 # 不合法直接抛 ValueError
    port = int(port_text)
    if not 0 < port < 65536:
        raise ValueError(f"bad port in endpoint {text!r}")
    return host, port


def node_id_from_pubkey(public_key: bytes) -> str:
    """节点 id = base32(SHA-256(公钥)) 的前 12 个小写字符。"""
    if len(public_key) != 32:
        raise ValueError("public key must be 32 bytes")
    digest = hashlib.sha256(public_key).digest()
    return base64.b32encode(digest).decode("ascii").lower().rstrip("=")[:NODE_ID_LEN]


def room_id_from_name(room_key: bytes, name: str) -> str:
    """从房间名与房间密钥导出 32 位十六进制房间 id（客户端本地算，服务器配置里填它）。"""
    digest = hmac.new(room_key, b"norain-mesh/v1/room:" + name.encode("utf-8"),
                      hashlib.sha256).hexdigest()
    return digest[:32]


# ---- PUNCH / PUNCH_ACK --------------------------------------------------------

def _punch_key(room_key: bytes) -> bytes:
    return mcr.derive_key(room_key, "punch")


def _punch_tag(room_key: bytes, body: bytes, session_id: int, ftype: int) -> bytes:
    data = body + struct.pack(">QB", session_id, ftype)
    return hmac.new(_punch_key(room_key), data, hashlib.sha256).digest()[:PUNCH_HMAC_LEN]


def pack_punch(room_key: bytes, sender_id: str, receiver_id: str, session_id: int,
               challenge: bytes, *, ack: bool = False) -> bytes:
    if len(challenge) != CHALLENGE_LEN:
        raise ValueError("challenge must be 8 bytes")
    ftype = PUNCH_ACK if ack else PUNCH
    body = PUNCH_BODY.pack(sender_id.encode("ascii"), receiver_id.encode("ascii"), challenge)
    return pack_frame(ftype, session_id, 0, body + _punch_tag(room_key, body, session_id, ftype))


def open_punch(room_key: bytes, data: bytes, *, receiver_id: str):
    """校验通过返回 (sender_id, session_id, challenge, is_ack)，否则 None。"""
    frame = unpack_frame(data)
    if frame is None or frame.type not in (PUNCH, PUNCH_ACK):
        return None
    if len(frame.payload) != PUNCH_BODY_LEN + PUNCH_HMAC_LEN:
        return None
    body, tag = frame.payload[:PUNCH_BODY_LEN], frame.payload[PUNCH_BODY_LEN:]
    expected = _punch_tag(room_key, body, frame.session_id, frame.type)
    if not hmac.compare_digest(tag, expected):
        return None
    sender, receiver, challenge = PUNCH_BODY.unpack(body)
    try:
        sender_text = sender.decode("ascii")
        receiver_text = receiver.decode("ascii")
    except UnicodeDecodeError:
        return None
    if receiver_text != receiver_id:
        return None
    return sender_text, frame.session_id, challenge, frame.type == PUNCH_ACK


# ---- 中继包装 -----------------------------------------------------------------

def pack_relay(token: bytes, inner: bytes) -> bytes:
    if len(token) != RELAY_TOKEN_LEN:
        raise ValueError("relay token must be 8 bytes")
    if len(inner) + RELAY_LEN > MAX_DATAGRAM:
        raise ValueError("relay packet too large")
    return RELAY_HEADER.pack(MAGIC, VERSION, RELAY_DATA, token) + inner


def unpack_relay(data: bytes) -> tuple[bytes, bytes] | None:
    """返回 (token, inner_frame)；不是合法中继包装返回 None。"""
    if len(data) < RELAY_LEN:
        return None
    magic, version, rtype, token = RELAY_HEADER.unpack_from(data, 0)
    if magic != MAGIC or version != VERSION or rtype != RELAY_DATA:
        return None
    return token, data[RELAY_LEN:]


# ---- 信令信封 -----------------------------------------------------------------

def signaling_key(room_key: bytes) -> bytes:
    return mcr.derive_key(room_key, "signaling")


def seal_signaling(room_key: bytes, msg_type: int, body: dict, *, now: float | None = None) -> bytes:
    """把一条信令消息用房间密钥 AEAD 包装，附时间戳与随机消息 id（防重放）。"""
    if msg_type not in SIGNALING_TYPES:
        raise ValueError(f"unknown signaling type {msg_type}")
    stamp = time.time() if now is None else now
    message = dict(body)
    message["ts"] = int(stamp)
    message["mid"] = mcr.random_bytes(8).hex()
    plain = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(plain) + mcr.TAG_LEN > MAX_SIGNALING:
        raise ValueError("signaling message too large")
    nonce = mcr.random_bytes(12)
    header = SIG_HEADER.pack(MAGIC, VERSION, msg_type, nonce)
    ciphertext = mcr.aes_gcm_encrypt(signaling_key(room_key), nonce, plain, header)
    return header + ciphertext


def open_signaling(room_key: bytes, data: bytes, *, now: float | None = None,
                   ttl: float = SIGNALING_TTL) -> tuple[int, dict]:
    """解开一条信令消息；格式不对、认证失败、时间戳过期都抛 ValueError。"""
    if len(data) < SIG_LEN + mcr.TAG_LEN + 2 or len(data) > MAX_SIGNALING + SIG_LEN:
        raise ValueError("bad signaling packet length")
    magic, version, msg_type, nonce = SIG_HEADER.unpack_from(data, 0)
    if magic != MAGIC or version != VERSION or msg_type not in SIGNALING_TYPES:
        raise ValueError("bad signaling header")
    try:
        plain = mcr.aes_gcm_decrypt(signaling_key(room_key), nonce, data[SIG_LEN:], data[:SIG_LEN])
        body = json.loads(plain.decode("utf-8"))
    except Exception:  # noqa: BLE001 任何认证/解析失败一律按无效包处理
        raise ValueError("cannot open signaling message") from None
    if not isinstance(body, dict):
        raise ValueError("signaling body must be an object")
    stamp = body.get("ts")
    current = time.time() if now is None else now
    if not isinstance(stamp, (int, float)) or isinstance(stamp, bool) or abs(current - stamp) > ttl:
        raise ValueError("stale signaling message")
    return msg_type, body
