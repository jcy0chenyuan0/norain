"""非 TUN（forward）模式的可靠流：在 PROTO_STREAM 载荷上跑一条简化 TCP。

帧格式（STREAM_HEADER，大端）：
  stream_id(4) | seq(4) | ack(4) | flags(1) | window(2)
  flags: SYN=0x01（首帧，发起方载荷是目标端口 u16）、FIN=0x02、RST=0x04
- 每个方向 seq 从 0 开始，每个非纯 ACK 帧（含 SYN/FIN）占一个序号；
- 纯 ACK 帧（flags=0 且无载荷）不占序号、不重传：seq 字段只是"下一个要用的序号"；
- ack = 期望收到的下一个序号（累积确认）；
- 发送方在途帧上限 WINDOW（64），超了等待 ACK；接收方最多缓存 RECV_WINDOW 个乱序帧；
- 超时重传（RTO 从 srtt 估算），重传 10 次放弃并发 RST。

只够《我的世界》Java 联机用：不做拥塞控制、不做选择性确认；性能不是目标。
"""

from __future__ import annotations

import asyncio
import struct
import time
from collections import deque
from dataclasses import dataclass

STREAM_HEADER = struct.Struct(">IIIBH")
STREAM_HEADER_LEN = STREAM_HEADER.size          # 15
MAX_PAYLOAD = 1100
WINDOW = 64
RECV_WINDOW = 128
MAX_RETRIES = 10
IDLE_TIMEOUT = 60.0
CLOSING_TIMEOUT = 30.0
HIGH_WATER = 64 * 1024

FLAG_SYN = 0x01
FLAG_FIN = 0x02
FLAG_RST = 0x04
SYN_PAYLOAD = struct.Struct(">H")


@dataclass(frozen=True)
class StreamFrame:
    stream_id: int
    seq: int
    ack: int
    flags: int
    window: int
    payload: bytes


def pack_stream_frame(stream_id: int, seq: int, ack: int, flags: int, payload: bytes = b"",
                      window: int = WINDOW) -> bytes:
    return STREAM_HEADER.pack(stream_id, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, flags, window) + payload


def unpack_stream_frame(data: bytes) -> StreamFrame | None:
    if len(data) < STREAM_HEADER_LEN:
        return None
    stream_id, seq, ack, flags, window = STREAM_HEADER.unpack_from(data, 0)
    if stream_id == 0:
        return None
    return StreamFrame(stream_id, seq, ack, flags, window, data[STREAM_HEADER_LEN:])


class MeshStream:
    def __init__(self, stream_id: int, peer_id: str, *, initiator: bool,
                 send_cb) -> None:
        self.stream_id = stream_id
        self.peer_id = peer_id
        self.initiator = initiator
        self.send_cb = send_cb
        self.state = "syn_sent" if initiator else "opening"
        self.next_seq = 0
        self.recv_expected = 0
        self.peer_ack = 0
        self.unacked: dict[int, dict] = {}
        self.recv_buf: dict[int, StreamFrame] = {}
        self.pending_data = bytearray()
        self.pending_delivery: list[bytes] = []
        self.want_fin = False
        self.fin_sent = False
        self.fin_received = False
        self.fin_seq: int | None = None
        self.accepted = False
        self.attached = False
        self.on_data = None
        self.on_eof = None
        self.on_finish = None
        self._finish_called = False
        self._last_ack_sent = -1
        self.rto = 0.5
        self.srtt: float | None = None
        self.last_rx = time.monotonic()
        self.closing_since: float | None = None
        self._writable: asyncio.Event | None = None
        self._now = time.monotonic

    # ---- 回调与生命周期 ----------------------------------------------------------

    def attach(self, on_data, on_eof, on_finish) -> None:
        self.on_data = on_data
        self.on_eof = on_eof
        self.on_finish = on_finish
        self.attached = True
        pending, self.pending_delivery = self.pending_delivery, []
        for chunk in pending:
            if self.on_data is not None:
                try:
                    self.on_data(chunk)
                except Exception:  # noqa: BLE001
                    pass
        if self.fin_received and self.on_eof is not None:
            try:
                self.on_eof()
            except Exception:  # noqa: BLE001
                pass

    def start(self, target_port: int) -> None:
        """发起方：发 SYN（载荷为目标端口），进入 syn_sent。"""
        self._emit(FLAG_SYN, SYN_PAYLOAD.pack(target_port))

    def accept(self) -> None:
        """应答方：接受流，回自己的 SYN 帧并进入 open。"""
        if self.accepted or self.state == "closed":
            return
        self.accepted = True
        self.state = "open"
        self._emit(FLAG_SYN, b"")
        self._flush(self._now())

    def reject(self) -> None:
        if self.state == "closed":
            return
        self._send_raw(self.next_seq, self.recv_expected, FLAG_RST, b"")
        self._finish()

    def close(self) -> None:
        """本地读端 EOF：把剩余数据发完再发 FIN。"""
        if self.state == "closed" or self.want_fin:
            return
        self.want_fin = True
        self._flush(self._now())

    def abort(self) -> None:
        if self.state == "closed":
            return
        self._send_raw(self.next_seq, self.recv_expected, FLAG_RST, b"")
        self._finish()

    def _finish(self) -> None:
        self.state = "closed"
        if self._finish_called:
            return
        self._finish_called = True
        if self.attached and self.on_finish is not None:
            try:
                self.on_finish()
            except Exception:  # noqa: BLE001
                pass

    # ---- 发送 --------------------------------------------------------------------

    def _send_raw(self, seq: int, ack: int, flags: int, payload: bytes) -> None:
        frame = STREAM_HEADER.pack(self.stream_id, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                                   flags, WINDOW) + payload
        try:
            self.send_cb(self.peer_id, frame)
        except Exception:  # noqa: BLE001
            pass

    def _emit(self, flags: int, payload: bytes) -> None:
        seq = self.next_seq
        self.next_seq += 1
        self._send_raw(seq, self.recv_expected, flags, payload)
        self.unacked[seq] = {"frame": STREAM_HEADER.pack(
            self.stream_id, seq, self.recv_expected, flags, WINDOW) + payload,
            "sent_at": self._now(), "retries": 0}

    def _send_ack(self, *, force: bool = False) -> None:
        if self.state == "closed":
            return
        if not force and self.recv_expected <= self._last_ack_sent:
            return
        self._last_ack_sent = self.recv_expected
        self._send_raw(self.next_seq, self.recv_expected, 0, b"")

    def _in_flight(self) -> int:
        return len(self.unacked)

    def _can_send(self) -> bool:
        return self._in_flight() < WINDOW

    def _set_writable(self) -> None:
        if self._writable is not None:
            self._writable.set()

    def _flush(self, now: float) -> None:
        if self.state in ("closed", "syn_sent", "opening"):
            return
        while self.pending_data and self._can_send():
            chunk = bytes(self.pending_data[:MAX_PAYLOAD])
            del self.pending_data[:MAX_PAYLOAD]
            self._emit(0, chunk)
        if self.want_fin and not self.fin_sent and not self.pending_data and self._can_send():
            self._emit(FLAG_FIN, b"")
            self.fin_sent = True
            self.fin_seq = self.next_seq - 1
            if self.state != "closed":
                self.state = "closing"
                self.closing_since = now
        if self._in_flight() < WINDOW and len(self.pending_data) < HIGH_WATER:
            self._set_writable()

    def send_data(self, data: bytes) -> bool:
        # syn_sent 阶段允许先缓存：SYN 被接受（收到对方任意帧）后自动补发
        if self.state not in ("open", "syn_sent"):
            return False
        self.pending_data += data
        self._flush(self._now())
        return True

    async def wait_writable(self) -> None:
        if self._writable is None:
            self._writable = asyncio.Event()
        if len(self.pending_data) < HIGH_WATER and (
                self.state == "syn_sent" or self._in_flight() < WINDOW):
            return
        self._writable.clear()
        await self._writable.wait()

    # ---- 接收 --------------------------------------------------------------------

    def _deliver(self, frame: StreamFrame) -> None:
        flags = frame.flags
        if flags & FLAG_SYN:
            return                     # SYN 载荷是元数据（目标端口），不是用户数据
        if frame.payload:
            if self.attached and self.on_data is not None:
                try:
                    self.on_data(frame.payload)
                except Exception:  # noqa: BLE001
                    pass
            else:
                self.pending_delivery.append(frame.payload)
        if flags & FLAG_FIN:
            self.fin_received = True
            if self.attached and self.on_eof is not None:
                try:
                    self.on_eof()
                except Exception:  # noqa: BLE001
                    pass

    def _ack_unacked(self, ack: int, now: float) -> None:
        for seq in [s for s in self.unacked if s < ack]:
            item = self.unacked.pop(seq)
            if item["retries"] == 0:
                rtt = now - item["sent_at"]
                if 0.0 <= rtt < 5.0:
                    self.srtt = rtt if self.srtt is None else 0.8 * self.srtt + 0.2 * rtt
                    self.rto = min(4.0, max(0.2, self.srtt * 2))

    def _check_closing(self, now: float) -> None:
        if self.state == "closed":
            return
        if self.fin_received and self.fin_sent and self.fin_seq is not None \
                and self.peer_ack > self.fin_seq:
            self._finish()
            return
        if self.state == "closing" and self.closing_since is not None \
                and now - self.closing_since > CLOSING_TIMEOUT:
            self._finish()

    def feed(self, frame: StreamFrame, now: float) -> None:
        if self.state == "closed" or frame.stream_id != self.stream_id:
            return
        self.last_rx = now
        if frame.flags & FLAG_RST:
            self._finish()
            return
        if frame.ack > self.peer_ack:
            self.peer_ack = frame.ack
            self._ack_unacked(frame.ack, now)
        if self.initiator and self.state == "syn_sent":
            self.state = "open"      # 对端回了任何合法帧，说明 SYN 被接受
        pure_ack = frame.flags == 0 and not frame.payload
        if pure_ack:
            self._flush(now)
            self._check_closing(now)
            return
        if frame.seq == self.recv_expected:
            self._deliver(frame)
            self.recv_expected += 1
            while self.recv_expected in self.recv_buf:
                buffered = self.recv_buf.pop(self.recv_expected)
                self._deliver(buffered)
                self.recv_expected += 1
            self._send_ack()
        elif frame.seq > self.recv_expected:
            if len(self.recv_buf) < RECV_WINDOW:
                self.recv_buf[frame.seq] = frame
            self._send_ack(force=True)
        else:
            self._send_ack(force=True)      # 重复帧：再确认一次让对端前进
        self._flush(now)
        self._check_closing(now)

    def tick(self, now: float) -> None:
        if self.state == "closed":
            return
        for seq, item in list(self.unacked.items()):
            backoff = self.rto * (2 ** min(item["retries"], 3))
            if now - item["sent_at"] >= backoff:
                if item["retries"] >= MAX_RETRIES:
                    self.abort()
                    return
                item["sent_at"] = now
                item["retries"] += 1
                try:
                    self.send_cb(self.peer_id, item["frame"])
                except Exception:  # noqa: BLE001
                    pass
        if self.state != "opening" and now - self.last_rx > IDLE_TIMEOUT:
            self._finish()
            return
        self._flush(now)
        self._check_closing(now)

    def status(self) -> dict:
        return {"stream_id": self.stream_id, "peer": self.peer_id, "state": self.state,
                "in_flight": len(self.unacked), "queued": len(self.pending_data)}


class StreamManager:
    """每条连接一条 MeshStream；open() 发起，feed() 接收入站数据，tick() 负责重传/清理。"""

    def __init__(self, runtime) -> None:
        self.rt = runtime
        self.log = runtime.log
        self.streams: dict[tuple[str, int], MeshStream] = {}
        self.on_new_stream = None
        self._next_id = (int.from_bytes(__import__("os").urandom(4), "big") | 1) & 0x7FFFFFFF

    def _alloc_id(self, peer_id: str) -> int:
        for _ in range(1000):
            self._next_id = (self._next_id + 1) & 0xFFFFFFFF or 1
            if (peer_id, self._next_id) not in self.streams:
                return self._next_id
        raise RuntimeError("no free stream id")

    def send_frame(self, peer_id: str, frame: bytes) -> None:
        self.rt.send_stream_frame(peer_id, frame)

    def open(self, peer_id: str, target_port: int, *, on_data, on_eof, on_finish) -> MeshStream | None:
        stream = MeshStream(self._alloc_id(peer_id), peer_id, initiator=True,
                            send_cb=self.send_frame)
        stream.attach(on_data, on_eof, on_finish)
        self.streams[(peer_id, stream.stream_id)] = stream
        stream.start(target_port)
        return stream

    def feed(self, peer_id: str, payload: bytes) -> None:
        frame = unpack_stream_frame(payload)
        if frame is None:
            return
        now = time.monotonic()
        key = (peer_id, frame.stream_id)
        stream = self.streams.get(key)
        if stream is None:
            if not (frame.flags & FLAG_SYN):
                return
            stream = MeshStream(frame.stream_id, peer_id, initiator=False,
                                send_cb=self.send_frame)
            self.streams[key] = stream
            stream.feed(frame, now)
            target_port = 0
            if len(frame.payload) >= 2:
                target_port = SYN_PAYLOAD.unpack(frame.payload[:2])[0]
            if target_port and self.on_new_stream is not None:
                try:
                    self.on_new_stream(peer_id, frame.stream_id, target_port, stream)
                except Exception:  # noqa: BLE001
                    stream.reject()
            else:
                stream.reject()
            return
        stream.feed(frame, now)

    def tick(self, now: float) -> None:
        for key, stream in list(self.streams.items()):
            stream.tick(now)
            if stream.state == "closed":
                self.streams.pop(key, None)

    def close_all(self) -> None:
        for stream in list(self.streams.values()):
            stream.abort()
        self.streams.clear()
