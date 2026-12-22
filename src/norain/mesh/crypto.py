"""Mesh 会话层：X25519 握手、AES-256-GCM 数据帧、重放窗口。

握手（设计 3.3 节）：
  HELLO     : 发送方 node_id(12, 明文) + AEAD(K0, {接收方 node_id(12), ts(8), 发起方 eph_pub(32)})
  HELLO_ACK : 发送方 node_id(12) + AEAD(K0, {发起方 node_id(12), ts(8), 应答方 eph_pub(32),
                                              confirm(32)})
  K0 = HKDF(X25519(static_self, static_peer), salt=session_id, info=".../handshake")
  K  = HKDF(X25519(eph_i, eph_r) || X25519(static_i, static_r), salt=session_id, info=".../session")
  K_i2r / K_r2i = HKDF(K, salt=session_id, info=".../session/i2r" / ".../session/r2i")

数据帧 nonce = dir_tag(4) || counter(8)，dir_tag: 发起方→应答方 = 1，反向 = 2。
"""

from __future__ import annotations

import hmac
import hashlib
import time

from norain_core import mesh_crypto as mcr
from norain_core import mesh_protocol as mp

HANDSHAKE_TTL = 120
MAX_COUNTER = 1 << 32
DIR_I2R = 1
DIR_R2I = 2
HANDSHAKE_INFO = b"norain-mesh/v1/handshake"
SESSION_INFO = b"norain-mesh/v1/session"


class ReplayWindow:
    """1024 位的滑动窗口：拒绝重复与过旧的 counter。"""

    def __init__(self, size: int = 1024) -> None:
        self.size = size
        self.highest = 0
        self.bits = 0

    def check_and_update(self, counter: int) -> bool:
        if counter <= 0:
            return False
        if counter > self.highest:
            shift = counter - self.highest
            if shift >= self.size:
                self.bits = 0
            else:
                self.bits = (self.bits << shift) & ((1 << self.size) - 1)
            self.bits |= 1                      # 当前最高的这一位
            self.highest = counter
            return True
        offset = self.highest - counter
        if offset >= self.size:
            return False
        if self.bits & (1 << offset):
            return False
        self.bits |= 1 << offset
        return True


def _session_id_bytes(session_id: int) -> bytes:
    return session_id.to_bytes(8, "big")


def _k0(static_private: bytes, peer_static_public: bytes, session_id: int) -> bytes:
    shared = mcr.x25519_shared(static_private, peer_static_public)
    return mcr.hkdf_sha256(shared, _session_id_bytes(session_id), HANDSHAKE_INFO)


def _nonce(direction: int, session_id: int) -> bytes:
    return direction.to_bytes(4, "big") + _session_id_bytes(session_id)


def _header(ftype: int, session_id: int, counter: int = 0) -> bytes:
    return mp.FRAME_HEADER.pack(mp.MAGIC, mp.VERSION, ftype, session_id, counter, 0, b"\0\0\0")


def _check_ts(stamp: int, now: float | None) -> bool:
    current = time.time() if now is None else now
    return abs(current - stamp) <= HANDSHAKE_TTL


class Session:
    """一对 peer 之间、已完成握手的加密会话。"""

    def __init__(self, session_id: int, key_i2r: bytes, key_r2i: bytes, *, initiator: bool) -> None:
        self.session_id = session_id
        self.initiator = initiator
        self._send_key = key_i2r if initiator else key_r2i
        self._recv_key = key_r2i if initiator else key_i2r
        self._send_dir = DIR_I2R if initiator else DIR_R2I
        self._recv_dir = DIR_R2I if initiator else DIR_I2R
        self._counter = 0
        self._replay = ReplayWindow()

    @property
    def needs_rekey(self) -> bool:
        return self._counter >= MAX_COUNTER

    def seal(self, ftype: int, payload: bytes = b"", *, flags: int = 0) -> bytes:
        self._counter += 1
        counter = self._counter
        header = mp.FRAME_HEADER.pack(mp.MAGIC, mp.VERSION, ftype, self.session_id, counter,
                                      flags, b"\0\0\0")
        nonce = self._send_dir.to_bytes(4, "big") + counter.to_bytes(8, "big")
        return header + mcr.aes_gcm_encrypt(self._send_key, nonce, payload, header)

    def open(self, data: bytes) -> tuple[int, bytes]:
        """解密一条收到的帧，返回 (type, plaintext)；认证失败/重放/会话不符抛 ValueError。"""
        frame = mp.unpack_frame(data)
        if frame is None or frame.session_id != self.session_id:
            raise ValueError("not a frame of this session")
        if frame.type not in (mp.DATA, mp.KEEPALIVE, mp.CLOSE):
            raise ValueError("unexpected frame type for data session")
        header = data[:mp.HEADER_LEN]
        nonce = self._recv_dir.to_bytes(4, "big") + frame.counter.to_bytes(8, "big")
        try:
            plain = mcr.aes_gcm_decrypt(self._recv_key, nonce, frame.payload, header)
        except Exception:  # noqa: BLE001
            raise ValueError("mesh frame authentication failed") from None
        if not self._replay.check_and_update(frame.counter):
            raise ValueError("replayed mesh frame")
        return frame.type, plain


def _derive_session(static_private: bytes, peer_static_public: bytes, eph_private: bytes,
                    peer_eph_public: bytes, session_id: int) -> tuple[bytes, bytes]:
    eph_shared = mcr.x25519_shared(eph_private, peer_eph_public)
    static_shared = mcr.x25519_shared(static_private, peer_static_public)
    salt = _session_id_bytes(session_id)
    root = mcr.hkdf_sha256(eph_shared + static_shared, salt, SESSION_INFO)
    key_i2r = mcr.hkdf_sha256(root, salt, SESSION_INFO + b"/i2r")
    key_r2i = mcr.hkdf_sha256(root, salt, SESSION_INFO + b"/r2i")
    return key_i2r, key_r2i


def build_hello(static_private: bytes, peer_static_public: bytes, session_id: int, *,
                initiator_id: str, responder_id: str, now: float | None = None,
                eph_private: bytes | None = None) -> tuple[bytes, bytes]:
    """发起方构造 HELLO。返回 (帧字节, 本地临时私钥——后续 handle_hello_ack 要用)。"""
    eph_private = eph_private or mcr.x25519_keypair()[0]
    eph_public = mcr.x25519_public(eph_private)
    stamp = int(time.time() if now is None else now)
    k0 = _k0(static_private, peer_static_public, session_id)
    sender = initiator_id.encode("ascii")
    plain = responder_id.encode("ascii") + stamp.to_bytes(8, "big") + eph_public
    header = _header(mp.HELLO, session_id)
    ciphertext = mcr.aes_gcm_encrypt(k0, _nonce(DIR_I2R, session_id), plain, header + sender)
    return header + sender + ciphertext, eph_private


def parse_hello(data: bytes) -> tuple[str, bytes, int, bytes] | None:
    """拆开 HELLO 的公开部分：(发送方 node_id, 临时公钥密文前的 sender 字节, ts?, ...)。

    只有发送方 id 与密文是明文；返回 (sender_id, ciphertext, header) 供调用方用已知的
    发送方公钥去解密。格式不对返回 None。
    """
    frame = mp.unpack_frame(data)
    if frame is None or frame.type != mp.HELLO or len(frame.payload) < mp.NODE_ID_LEN + 16:
        return None
    sender = frame.payload[:mp.NODE_ID_LEN]
    try:
        sender_id = sender.decode("ascii")
    except UnicodeDecodeError:
        return None
    return sender_id, frame.payload[mp.NODE_ID_LEN:], frame.session_id, data[:mp.HEADER_LEN]


def handle_hello(static_private: bytes, static_public: bytes, initiator_pub: bytes,
                 initiator_id: str, responder_id: str, data: bytes, *,
                 now: float | None = None) -> tuple[bytes, Session] | None:
    """应答方处理 HELLO，返回 (HELLO_ACK 帧, 会话)；无效返回 None。"""
    parsed = parse_hello(data)
    if parsed is None:
        return None
    sender_id, ciphertext, session_id, header = parsed
    if sender_id != initiator_id:
        return None
    k0 = _k0(static_private, initiator_pub, session_id)
    sender = initiator_id.encode("ascii")
    try:
        plain = mcr.aes_gcm_decrypt(k0, _nonce(DIR_I2R, session_id), ciphertext,
                                    header + sender)
    except Exception:  # noqa: BLE001
        return None
    if len(plain) != mp.NODE_ID_LEN + 8 + 32:
        return None
    responder = plain[:mp.NODE_ID_LEN]
    stamp = int.from_bytes(plain[mp.NODE_ID_LEN:mp.NODE_ID_LEN + 8], "big")
    initiator_eph = plain[mp.NODE_ID_LEN + 8:]
    if responder.decode("ascii", "replace") != responder_id or not _check_ts(stamp, now):
        return None

    # 应答方临时密钥从静态私钥 + session_id + 发起方 eph 确定性派生：重发的 HELLO 得到
    # 同一个 ACK（同一会话密钥），重传才能幂等（设计 3.3 的补充）。
    eph_private = mcr.hkdf_sha256(static_private, _session_id_bytes(session_id),
                                  b"norain-mesh/v1/responder-eph" + initiator_eph, 32)
    eph_public = mcr.x25519_public(eph_private)
    key_i2r, key_r2i = _derive_session(static_private, initiator_pub, eph_private,
                                       initiator_eph, session_id)
    confirm = hmac.new(k0, initiator_eph, hashlib.sha256).digest()
    ack_stamp = int(time.time() if now is None else now)
    ack_plain = (initiator_id.encode("ascii") + ack_stamp.to_bytes(8, "big")
                 + eph_public + confirm)
    ack_header = _header(mp.HELLO_ACK, session_id)
    ack_sender = responder_id.encode("ascii")
    ack_ciphertext = mcr.aes_gcm_encrypt(k0, _nonce(DIR_R2I, session_id), ack_plain,
                                         ack_header + ack_sender)
    return ack_header + ack_sender + ack_ciphertext, Session(session_id, key_i2r, key_r2i,
                                                             initiator=False)


def handle_hello_ack(static_private: bytes, peer_static_public: bytes, initiator_id: str,
                     responder_id: str, session_id: int, initiator_eph_private: bytes,
                     data: bytes, *, now: float | None = None) -> Session | None:
    """发起方处理 HELLO_ACK；无效返回 None。"""
    frame = mp.unpack_frame(data)
    if frame is None or frame.type != mp.HELLO_ACK or frame.session_id != session_id:
        return None
    if len(frame.payload) < mp.NODE_ID_LEN + 16:
        return None
    sender = frame.payload[:mp.NODE_ID_LEN]
    if sender.decode("ascii", "replace") != responder_id:
        return None
    k0 = _k0(static_private, peer_static_public, session_id)
    header = data[:mp.HEADER_LEN]
    try:
        plain = mcr.aes_gcm_decrypt(k0, _nonce(DIR_R2I, session_id),
                                    frame.payload[mp.NODE_ID_LEN:], header + sender)
    except Exception:  # noqa: BLE001
        return None
    if len(plain) != mp.NODE_ID_LEN + 8 + 32 + 32:
        return None
    initiator = plain[:mp.NODE_ID_LEN]
    stamp = int.from_bytes(plain[mp.NODE_ID_LEN:mp.NODE_ID_LEN + 8], "big")
    responder_eph = plain[mp.NODE_ID_LEN + 8:mp.NODE_ID_LEN + 8 + 32]
    confirm = plain[mp.NODE_ID_LEN + 8 + 32:]
    initiator_eph_public = mcr.x25519_public(initiator_eph_private)
    if initiator.decode("ascii", "replace") != initiator_id or not _check_ts(stamp, now):
        return None
    if not hmac.compare_digest(confirm, hmac.new(k0, initiator_eph_public, hashlib.sha256).digest()):
        return None
    key_i2r, key_r2i = _derive_session(static_private, peer_static_public,
                                       initiator_eph_private, responder_eph, session_id)
    return Session(session_id, key_i2r, key_r2i, initiator=True)


def pack_data_payload(proto: int, body: bytes) -> bytes:
    if proto not in mp.PROTOCOLS:
        raise ValueError(f"unknown payload protocol {proto}")
    return bytes([proto]) + body


def unpack_data_payload(plain: bytes) -> tuple[int, bytes]:
    if not plain:
        raise ValueError("empty mesh payload")
    if plain[0] not in mp.PROTOCOLS:
        raise ValueError(f"unknown payload protocol {plain[0]}")
    return plain[0], plain[1:]
