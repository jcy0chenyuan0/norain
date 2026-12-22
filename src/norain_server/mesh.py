"""norain-server 的 Mesh LAN 子模块：UDP 信令 + 打洞协调 + 中继（限速）+ HTTPS 回源状态。

设计见 docs/reference/mesh-lan-design.md 第 3.5 / 3.6 / 4 / 7 节、ADR 0020。一个 UDP 端口
（默认 8445）同时处理：

- 中继数据（type 0x20）：12 字节包装 + 原始端到端密文帧；服务器不解密，按令牌转发并限速。
- 信令（type 0x30..0x3F）：房间密钥 AEAD 信封，处理 JOIN / HEARTBEAT / LOOKUP /
  RELAY_OPEN / RELAY_CLOSE / ENDPOINT_PROBE，回 JOIN_OK / HEARTBEAT_OK / RELAY_OPEN_OK /
  PUNCH_NOTIFY / ENDPOINT_REPORT / SIG_ERROR。

HTTPS 回源（3.6）由订阅监听的 HTTP 线程调用 `http_rpc()` / `http_events()`，与 UDP 共用同一份
状态（`threading.Condition` 保护；每 peer 的 events 队列供长轮询用）。服务器是纯 Python +
UDP socket，不依赖平台。
"""

from __future__ import annotations

import base64
import os
import secrets as pysecrets
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass, field

from norain_core import mesh_crypto as mcr
from norain_core import mesh_protocol as mp
from norain_core.errors import BIZ_PORT_IN_USE, EXIT_CONFIG, EXIT_EXTERNAL, NorainError
from norain_core.secrets import resolve as resolve_secret
from norain_core.state import read_json, write_json
from norain_core.supervisor import check_ports_free

from .model import ServerConfig
from .paths import Paths

RELAY_TTL = 600.0
RELAY_MAX_PER_PEER = 8
ENDPOINT_TTL = 120.0
EVENT_QUEUE = 64
EVENT_WAIT_MAX = 25.0
DELETE_RELAY_GRACE = 30.0


class TokenBucket:
    """简单的令牌桶：rate/ burst 单位都是字节。"""

    def __init__(self, rate_bps: float, burst: float, now: float) -> None:
        self.rate = max(float(rate_bps), 0.0)
        self.burst = max(float(burst), 1.0)
        self.tokens = self.burst
        self.updated = now

    def _refill(self, now: float) -> None:
        if now > self.updated:
            self.tokens = min(self.burst, self.tokens + (now - self.updated) * self.rate)
            self.updated = now

    def allow(self, size: int, now: float) -> bool:
        self._refill(now)
        if self.tokens >= size:
            self.tokens -= size
            return True
        return False

    def refund(self, size: int) -> None:
        self.tokens = min(self.burst, self.tokens + size)


@dataclass
class Peer:
    node_id: str
    public_key: bytes
    virtual_ip: str
    last_heartbeat: float
    joined_at: float
    observed: tuple[str, int] | None = None
    observed_at: float = 0.0
    candidates: list[str] = field(default_factory=list)


@dataclass
class Relay:
    token: bytes
    room_id: str
    src: str
    dst: str
    session_id: int
    kbps: int
    bucket: TokenBucket
    expires: float
    last_used: float
    bytes: int = 0


@dataclass
class Room:
    room_id: str
    key: bytes
    epoch: int
    max_peers: int
    relay: bool
    relay_kbps: int
    peers: dict[str, Peer] = field(default_factory=dict)
    version: int = 1
    events: dict[str, deque] = field(default_factory=dict)
    cursors: dict[str, int] = field(default_factory=dict)
    bindings: dict[str, dict] = field(default_factory=dict)


class MeshService:
    def __init__(self, cfg: ServerConfig, paths: Paths, *, logger=None) -> None:
        self.cfg, self.paths, self.log = cfg, paths, logger
        self._cond = threading.Condition()
        self._rooms: dict[str, Room] = {}
        self._relays: dict[bytes, Relay] = {}
        self._room_buckets: dict[str, TokenBucket] = {}
        self._bytes_total = 0
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._state_path = paths.state / "mesh-rooms.json"
        self._status_path = paths.state / "mesh-status.json"
        self._last_snapshot: dict | None = None
        self.port: int | None = None
        self._setup_rooms()

    # ---- 初始化 / 生命周期 ----------------------------------------------------

    def _setup_rooms(self) -> None:
        stored = read_json(self._state_path) or {}
        stored_rooms = stored.get("rooms") if isinstance(stored, dict) else {}
        stored_rooms = stored_rooms if isinstance(stored_rooms, dict) else {}
        for room_cfg in self.cfg.mesh.rooms:
            material = resolve_secret(room_cfg.key_ref, field="mesh.rooms.key_ref").value
            key = mcr.room_key(material.encode("utf-8"), room_cfg.id)
            previous = stored_rooms.get(room_cfg.id) or {}
            previous = previous if isinstance(previous, dict) else {}
            epoch = int(previous.get("epoch") or 0) + 1
            bindings = previous.get("bindings") if isinstance(previous.get("bindings"), dict) else {}
            self._rooms[room_cfg.id] = Room(
                room_id=room_cfg.id, key=key, epoch=epoch, max_peers=room_cfg.max_peers,
                relay=room_cfg.relay, relay_kbps=room_cfg.relay_kbps, bindings=dict(bindings))

    def _save_state(self) -> None:
        data = {"rooms": {rid: {"epoch": room.epoch, "bindings": room.bindings}
                          for rid, room in self._rooms.items()}}
        try:
            write_json(self._state_path, data, durable=False)
        except OSError:
            pass

    def start(self) -> None:
        if not self.cfg.mesh.enabled or self._sock is not None:
            return
        mesh = self.cfg.mesh
        check_ports_free([(mesh.listen, "udp", mesh.port)])
        family = socket.AF_INET6 if ":" in mesh.listen else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        if os.name == "posix":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((mesh.listen, mesh.port))
            sock.settimeout(0.5)
        except OSError as e:
            sock.close()
            raise NorainError(f"无法监听 mesh 端口 {mesh.listen}:{mesh.port}：{e}",
                              exit_code=EXIT_EXTERNAL, business_code=BIZ_PORT_IN_USE,
                              module="mesh") from None
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="norain-mesh", daemon=True)
        self._thread.start()
        self._log("info", "mesh.started", listen=mesh.listen, port=self.port,
                  rooms=len(self._rooms))

    def stop(self) -> None:
        self._stop.set()
        with self._cond:
            self._cond.notify_all()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(3)
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self.log is not None:
            self._log("info", "mesh.stopped")

    def _loop(self) -> None:
        last_tick = 0.0
        while not self._stop.is_set():
            sock = self._sock
            if sock is None:
                break
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                data, addr = None, None
            except OSError:
                break
            now = time.time()
            outbox: list[tuple[bytes, tuple[str, int]]] = []
            with self._cond:
                if data is not None and addr is not None:
                    outbox.extend(self._on_datagram_locked(data, (addr[0], addr[1]), now))
                if now - last_tick >= 1.0 or data is None:
                    last_tick = now
                    outbox.extend(self._tick_locked(now))
            for packet, target in outbox:
                try:
                    sock.sendto(packet, target)
                except OSError:
                    pass

    def _log(self, level: str, event: str, **detail) -> None:
        if self.log is not None:
            getattr(self.log, level)(event, **detail)

    # ---- 信封与辅助 -----------------------------------------------------------

    def _seal(self, room: Room, msg_type: int, body: dict, now: float) -> bytes:
        return mp.seal_signaling(room.key, msg_type, body, now=now)

    def _error(self, room: Room, addr, code: str, now: float) -> tuple[bytes, list]:
        return self._seal(room, mp.SIG_ERROR, {"code": code}, now), []

    def _endpoints(self, peer: Peer, now: float) -> list[str]:
        out: list[str] = []
        if peer.observed and now - peer.observed_at <= ENDPOINT_TTL:
            out.append(mp.format_endpoint(*peer.observed))
        for ep in peer.candidates:
            if ep not in out:
                out.append(ep)
        return out

    def _peer_json(self, room: Room, peer: Peer, now: float) -> dict:
        ep = None
        if peer.observed and now - peer.observed_at <= ENDPOINT_TTL:
            ep = mp.format_endpoint(*peer.observed)
        return {"node": peer.node_id,
                "pk": base64.b64encode(peer.public_key).decode("ascii"),
                "vip": peer.virtual_ip, "ep": ep, "eps": self._endpoints(peer, now),
                "online": True}

    def _peers_json(self, room: Room, now: float, *, exclude: str | None = None) -> list[dict]:
        return [self._peer_json(room, peer, now) for peer in room.peers.values()
                if peer.node_id != exclude]

    def _push_event(self, room: Room, node_id: str, packet: bytes) -> None:
        queue = room.events.setdefault(node_id, deque(maxlen=EVENT_QUEUE))
        queue.append(packet)
        room.cursors[node_id] = room.cursors.get(node_id, 0) + 1
        self._cond.notify_all()

    def _push_peer_list(self, room: Room, now: float, *, exclude: str | None = None) -> dict[str, bytes]:
        """把 peer 列表变化推进各 peer 的 HTTP 事件队列；返回 {node: 可顺带 UDP 发的包}。

        每个 peer 的列表都排除它自己（与 JOIN_OK / HEARTBEAT_OK 的语义一致）。
        """
        packets: dict[str, bytes] = {}
        if not room.peers:
            return packets
        for peer in room.peers.values():
            if peer.node_id == exclude:
                continue
            packet = self._seal(room, mp.HEARTBEAT_OK, {
                "version": room.version,
                "peers": self._peers_json(room, now, exclude=peer.node_id)}, now)
            packets[peer.node_id] = packet
            self._push_event(room, peer.node_id, packet)
        return packets

    def _peer_list_udp_outbox(self, room: Room, packets: dict[str, bytes], now: float,
                              *, exclude: str | None = None) -> list:
        out = []
        for peer in room.peers.values():
            if peer.node_id == exclude or peer.node_id not in packets:
                continue
            if peer.observed and now - peer.observed_at <= ENDPOINT_TTL:
                out.append((packets[peer.node_id], peer.observed))
        return out

    def _send_or_queue(self, room: Room, target: Peer, packet: bytes, outbox: list, now: float) -> None:
        """HTTP 事件队列都推一份；UDP 端点新鲜时也在 UDP 上直接发一份。"""
        self._push_event(room, target.node_id, packet)
        if target.observed and now - target.observed_at <= ENDPOINT_TTL:
            outbox.append((packet, target.observed))

    def _touch(self, room: Room, peer: Peer, addr, now: float, *, candidates=None) -> None:
        peer.last_heartbeat = now
        if addr is not None:
            endpoint = (addr[0], addr[1])
            if peer.observed != endpoint:
                peer.observed = endpoint
                room.version += 1
                self._push_peer_list(room, now, exclude=peer.node_id)
            peer.observed_at = now
        if candidates is not None:
            cleaned: list[str] = []
            for item in candidates if isinstance(candidates, list) else []:
                if not isinstance(item, str) or item in cleaned:
                    continue
                try:
                    mp.parse_endpoint(item)
                except ValueError:
                    continue
                cleaned.append(item)
                if len(cleaned) >= 4:
                    break
            if cleaned != peer.candidates:
                peer.candidates = cleaned
                room.version += 1
                self._push_peer_list(room, now, exclude=peer.node_id)
        for relay in self._relays.values():
            if relay.room_id == room.room_id and peer.node_id in (relay.src, relay.dst):
                relay.expires = max(relay.expires, now + RELAY_TTL)

    def _find_peer(self, room: Room, node_id) -> Peer | None:
        if not isinstance(node_id, str) or len(node_id) != mp.NODE_ID_LEN:
            return None
        return room.peers.get(node_id)

    def _allocate_vip(self, room: Room, requested: str, node_id: str) -> str | None:
        subnet = self.cfg.mesh.virtual_subnet
        import ipaddress
        network = ipaddress.IPv4Network(subnet)
        used = {peer.virtual_ip for peer in room.peers.values()}
        hosts = [str(ip) for ip in network.hosts()]
        for candidate in (requested, (room.bindings.get(node_id) or {}).get("vip")):
            if isinstance(candidate, str) and candidate in hosts and candidate not in used:
                return candidate
        for candidate in hosts:
            if candidate not in used:
                return candidate
        return None

    # ---- UDP 数据报分派 -------------------------------------------------------

    def _on_datagram_locked(self, data: bytes, addr: tuple[str, int],
                            now: float) -> list[tuple[bytes, tuple[str, int]]]:
        relay = mp.unpack_relay(data)
        if relay is not None:
            return self._on_relay_locked(relay[0], relay[1], addr, now)
        # 信令包不是端到端帧（type 0x30+），只能拿各房间密钥去试开；对不上就静默丢。
        for room in self._rooms.values():
            try:
                msg_type, body = mp.open_signaling(room.key, data, now=now)
            except ValueError:
                continue
            reply, outbox = self._on_signaling_locked(room, msg_type, body, addr, now)
            if reply is not None:
                outbox = list(outbox) + [(reply, addr)]
            return outbox
        return []

    def _on_signaling_locked(self, room: Room, msg_type: int, body: dict, addr,
                             now: float, *, source_ip: str | None = None
                             ) -> tuple[bytes | None, list[tuple[bytes, tuple[str, int]]]]:
        outbox: list[tuple[bytes, tuple[str, int]]] = []
        if msg_type == mp.JOIN:
            return self._join_locked(room, body, addr, now, source_ip)
        if msg_type == mp.HEARTBEAT:
            return self._heartbeat_locked(room, body, addr, now, source_ip)
        if msg_type == mp.LOOKUP:
            return self._lookup_locked(room, body, addr, now, outbox, source_ip)
        if msg_type == mp.RELAY_OPEN:
            return self._relay_open_locked(room, body, addr, now, outbox)
        if msg_type == mp.RELAY_CLOSE:
            return self._relay_close_locked(room, body, addr, now)
        if msg_type == mp.ENDPOINT_PROBE:
            return self._endpoint_probe_locked(room, body, addr, now)
        return self._error(room, addr, "bad_request", now)

    @staticmethod
    def _observed_ip(addr, source_ip: str | None) -> str | None:
        if addr is not None:
            return addr[0]
        return source_ip

    # ---- JOIN / HEARTBEAT / LOOKUP --------------------------------------------

    def _join_locked(self, room: Room, body: dict, addr, now: float,
                     source_ip: str | None = None) -> tuple[bytes, list]:
        outbox: list[tuple[bytes, tuple[str, int]]] = []
        node_id = body.get("node")
        if not isinstance(node_id, str) or len(node_id) != mp.NODE_ID_LEN:
            return self._error(room, addr, "bad_node", now)
        try:
            public_key = base64.b64decode(str(body.get("pk")), validate=True)
        except Exception:  # noqa: BLE001
            return self._error(room, addr, "bad_node", now)
        if len(public_key) != 32 or mp.node_id_from_pubkey(public_key) != node_id:
            return self._error(room, addr, "bad_node", now)
        binding = room.bindings.get(node_id)
        pk_text = base64.b64encode(public_key).decode("ascii")
        if binding and binding.get("pk") not in (None, pk_text):
            return self._error(room, addr, "identity_changed", now)
        peer = room.peers.get(node_id)
        if peer is None:
            if len(room.peers) >= min(room.max_peers, self.cfg.mesh.max_peers_per_room):
                return self._error(room, addr, "room_full", now)
            vip = self._allocate_vip(room, str(body.get("vip") or ""), node_id)
            if vip is None:
                return self._error(room, addr, "room_full", now)
            peer = Peer(node_id=node_id, public_key=public_key, virtual_ip=vip,
                        last_heartbeat=now, joined_at=now)
            room.peers[node_id] = peer
            room.bindings[node_id] = {"vip": vip, "pk": pk_text}
            self._save_state()
            self._log("info", "mesh.peer_joined", room=room.room_id[:8], node=node_id, vip=vip)
        room.version += 1
        self._touch(room, peer, addr, now, candidates=body.get("candidates"))
        reply = self._seal(room, mp.JOIN_OK, {
            "epoch": room.epoch,
            "self": {"node": peer.node_id, "vip": peer.virtual_ip},
            "relay": bool(room.relay and self.cfg.mesh.relay_enabled),
            "relay_kbps": room.relay_kbps,
            "subnet": self.cfg.mesh.virtual_subnet,
            "observed_ip": self._observed_ip(addr, source_ip),
            "peers": self._peers_json(room, now, exclude=node_id)}, now)
        packet = self._push_peer_list(room, now, exclude=node_id)
        outbox.extend(self._peer_list_udp_outbox(room, packet, now, exclude=node_id))
        return reply, outbox

    def _heartbeat_locked(self, room: Room, body: dict, addr, now: float,
                          source_ip: str | None = None) -> tuple[bytes, list]:
        peer = self._find_peer(room, body.get("node"))
        if peer is None:
            return self._error(room, addr, "not_joined", now)
        self._touch(room, peer, addr, now, candidates=body.get("candidates"))
        if body.get("epoch") != room.epoch:
            reply = self._seal(room, mp.JOIN_OK, {
                "epoch": room.epoch,
                "self": {"node": peer.node_id, "vip": peer.virtual_ip},
                "relay": bool(room.relay and self.cfg.mesh.relay_enabled),
                "relay_kbps": room.relay_kbps,
                "subnet": self.cfg.mesh.virtual_subnet,
                "observed_ip": self._observed_ip(addr, source_ip),
                "peers": self._peers_json(room, now, exclude=peer.node_id)}, now)
            return reply, []
        if body.get("version") == room.version:
            return self._seal(room, mp.HEARTBEAT_OK, {"version": room.version}, now), []
        return self._seal(room, mp.HEARTBEAT_OK, {
            "version": room.version,
            "peers": self._peers_json(room, now, exclude=peer.node_id)}, now), []

    def _lookup_locked(self, room: Room, body: dict, addr, now: float,
                       outbox: list, source_ip: str | None = None) -> tuple[bytes, list]:
        peer = self._find_peer(room, body.get("node"))
        if peer is None:
            return self._error(room, addr, "not_joined", now)
        self._touch(room, peer, addr, now, candidates=body.get("candidates"))
        reply = self._seal(room, mp.JOIN_OK, {
            "epoch": room.epoch,
            "self": {"node": peer.node_id, "vip": peer.virtual_ip},
            "relay": bool(room.relay and self.cfg.mesh.relay_enabled),
            "relay_kbps": room.relay_kbps,
            "subnet": self.cfg.mesh.virtual_subnet,
            "observed_ip": self._observed_ip(addr, source_ip),
            "peers": self._peers_json(room, now, exclude=peer.node_id)}, now)
        target = self._find_peer(room, body.get("peer"))
        if target is not None and target.node_id != peer.node_id:
            notify = self._seal(room, mp.PUNCH_NOTIFY, {
                "from": peer.node_id, "vip": peer.virtual_ip,
                "pk": base64.b64encode(peer.public_key).decode("ascii"),
                "endpoints": self._endpoints(peer, now)}, now)
            self._send_or_queue(room, target, notify, outbox, now)
        return reply, outbox

    def _endpoint_probe_locked(self, room: Room, body: dict, addr,
                               now: float) -> tuple[bytes, list]:
        peer = self._find_peer(room, body.get("node"))
        if peer is None:
            return self._error(room, addr, "not_joined", now)
        if addr is None:
            return self._error(room, addr, "need_udp", now)
        self._touch(room, peer, addr, now)
        return self._seal(room, mp.ENDPOINT_REPORT,
                          {"ep": mp.format_endpoint(addr[0], addr[1])}, now), []

    # ---- 中继控制 --------------------------------------------------------------

    def _relay_open_locked(self, room: Room, body: dict, addr, now: float,
                           outbox: list) -> tuple[bytes, list]:
        peer = self._find_peer(room, body.get("node"))
        if peer is None:
            return self._error(room, addr, "not_joined", now)
        self._touch(room, peer, addr, now)
        target = self._find_peer(room, body.get("peer"))
        if target is None or target.node_id == peer.node_id:
            return self._error(room, addr, "no_peer", now)
        if not (room.relay and self.cfg.mesh.relay_enabled):
            return self._error(room, addr, "relay_disabled", now)
        session_id = body.get("session")
        if not isinstance(session_id, int) or isinstance(session_id, bool) or not (
                0 < session_id < 1 << 64):
            return self._error(room, addr, "bad_request", now)
        active = sum(1 for relay in self._relays.values()
                     if relay.expires > now and peer.node_id in (relay.src, relay.dst))
        if active >= RELAY_MAX_PER_PEER:
            return self._error(room, addr, "relay_limit", now)
        kbps = room.relay_kbps
        rate = kbps * 1000.0 / 8.0
        # 同一对 peer 已有活动令牌就复用：双方几乎同时 RELAY_OPEN 时不会翻倍建会话
        existing_out = existing_in = None
        for token, relay in list(self._relays.items()):
            if relay.room_id != room.room_id or relay.expires <= now:
                continue
            if relay.src == peer.node_id and relay.dst == target.node_id:
                existing_out = token
            elif relay.src == target.node_id and relay.dst == peer.node_id:
                existing_in = token
        if existing_out is not None and existing_in is not None:
            token_out, token_in = existing_out, existing_in
            for token in (token_out, token_in):
                self._relays[token].expires = now + RELAY_TTL
                self._relays[token].session_id = session_id
        else:
            for stale in (existing_out, existing_in):
                if stale is not None:
                    self._bytes_total += self._relays[stale].bytes
                    self._relays.pop(stale, None)
            token_out, token_in = pysecrets.token_bytes(8), pysecrets.token_bytes(8)
            for token, src, dst in ((token_out, peer.node_id, target.node_id),
                                    (token_in, target.node_id, peer.node_id)):
                self._relays[token] = Relay(token=token, room_id=room.room_id, src=src, dst=dst,
                                            session_id=session_id, kbps=kbps,
                                            bucket=TokenBucket(rate, rate, now),
                                            expires=now + RELAY_TTL, last_used=now)
        room_rate = self.cfg.mesh.relay_kbps_per_room * 1000.0 / 8.0
        self._room_buckets.setdefault(room.room_id, TokenBucket(room_rate, room_rate, now))
        reply = self._seal(room, mp.RELAY_OPEN_OK, {
            "peer": target.node_id, "token": base64.b64encode(token_out).decode("ascii"),
            "session": session_id, "expires": RELAY_TTL, "kbps": kbps}, now)
        notify = self._seal(room, mp.RELAY_OPEN_OK, {
            "peer": peer.node_id, "token": base64.b64encode(token_in).decode("ascii"),
            "session": session_id, "expires": RELAY_TTL, "kbps": kbps}, now)
        self._send_or_queue(room, target, notify, outbox, now)
        return reply, outbox

    def _relay_close_locked(self, room: Room, body: dict, addr, now: float) -> tuple[bytes, list]:
        peer = self._find_peer(room, body.get("node"))
        if peer is None:
            return self._error(room, addr, "not_joined", now)
        target_id = body.get("peer")
        session_id = body.get("session")
        pair = {peer.node_id, target_id} if isinstance(target_id, str) else None
        for token in [t for t, relay in self._relays.items()
                      if relay.room_id == room.room_id
                      and (pair is not None
                           and {relay.src, relay.dst} == pair
                           or relay.session_id == session_id
                           and peer.node_id in (relay.src, relay.dst))]:
            self._bytes_total += self._relays[token].bytes
            del self._relays[token]
        return self._seal(room, mp.RELAY_CLOSE,
                          {"peer": target_id, "session": session_id}, now), []

    # ---- 中继数据 --------------------------------------------------------------

    def _on_relay_locked(self, token: bytes, inner: bytes, addr: tuple[str, int],
                         now: float) -> list[tuple[bytes, tuple[str, int]]]:
        relay = self._relays.get(token)
        if relay is None or relay.expires < now:
            return []
        room = self._rooms.get(relay.room_id)
        if room is None:
            return []
        src, dst = room.peers.get(relay.src), room.peers.get(relay.dst)
        if src is None or dst is None:
            return []
        if src.observed and src.observed[0] != addr[0]:
            return []
        if dst.observed is None or now - dst.observed_at > ENDPOINT_TTL:
            return []
        if mp.unpack_frame(inner) is None:
            return []
        size = len(inner)
        if not relay.bucket.allow(size, now):
            return []
        room_bucket = self._room_buckets.get(room.room_id)
        if room_bucket is not None and not room_bucket.allow(size, now):
            relay.bucket.refund(size)
            return []
        relay.bytes += size
        relay.last_used = now
        relay.expires = now + RELAY_TTL
        return [(inner, dst.observed)]

    def _drop_relays_for(self, room: Room, node_id: str, now: float) -> None:
        for token in [t for t, relay in self._relays.items()
                      if relay.room_id == room.room_id and node_id in (relay.src, relay.dst)]:
            self._bytes_total += self._relays[token].bytes
            del self._relays[token]

    # ---- 定时清理 --------------------------------------------------------------

    def _tick_locked(self, now: float) -> list[tuple[bytes, tuple[str, int]]]:
        outbox: list[tuple[bytes, tuple[str, int]]] = []
        for room in list(self._rooms.values()):
            expired = [node_id for node_id, peer in room.peers.items()
                       if now - peer.last_heartbeat > self.cfg.mesh.heartbeat_timeout_seconds]
            for node_id in expired:
                room.peers.pop(node_id, None)
                self._drop_relays_for(room, node_id, now)
                room.version += 1
                self._log("info", "mesh.peer_left", room=room.room_id[:8], node=node_id)
            if expired:
                packet = self._push_peer_list(room, now)
                outbox.extend(self._peer_list_udp_outbox(room, packet, now))
        for token in [t for t, relay in self._relays.items() if relay.expires < now]:
            self._bytes_total += self._relays[token].bytes
            del self._relays[token]
        snapshot = self.snapshot_locked()
        if snapshot != self._last_snapshot:
            try:
                write_json(self._status_path, snapshot, durable=False)
                self._last_snapshot = snapshot
            except OSError:
                pass
        return outbox

    # ---- HTTPS 回源（由订阅监听调用）--------------------------------------------

    def http_rpc(self, room_id: str, data: bytes, *,
                 source_ip: str | None = None) -> bytes | None:
        """处理一条 /<token>/mesh/<room_id>/rpc 的二进制信令包；成功返回回复包（可能为 None）。"""
        now = time.time()
        with self._cond:
            room = self._rooms.get(room_id)
            if room is None:
                return None
            try:
                msg_type, body = mp.open_signaling(room.key, data, now=now)
            except ValueError:
                return None
            reply, _outbox = self._on_signaling_locked(room, msg_type, body, None, now,
                                                       source_ip=source_ip)
            return reply

    def http_events(self, room_id: str, node_id: str, since: int | None, wait: float) -> dict | None:
        """长轮询：返回 {"cursor": n, "events": [base64…]}；房间/节点未知返回 None。"""
        wait = max(0.0, min(float(wait), EVENT_WAIT_MAX))
        deadline = time.monotonic() + wait
        with self._cond:
            room = self._rooms.get(room_id)
            if room is None:
                return None
            cursor = room.cursors.get(node_id, 0)
            if since is None or since > cursor:
                since = cursor
            while True:
                cursor = room.cursors.get(node_id, 0)
                available = cursor - since
                if available > 0:
                    queue = room.events.get(node_id)
                    items = list(queue) if queue else []
                    if len(items) < available:
                        return {"cursor": cursor, "events": [], "reset": True}
                    items = items[len(items) - available:]
                    return {"cursor": cursor,
                            "events": [base64.b64encode(x).decode("ascii") for x in items]}
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._stop.is_set():
                    return {"cursor": cursor, "events": []}
                self._cond.wait(min(remaining, 1.0))

    # ---- 状态 ------------------------------------------------------------------

    def snapshot_locked(self) -> dict:
        rooms = []
        for room in self._rooms.values():
            rooms.append({
                "id": room.room_id, "epoch": room.epoch,
                "peers": [{"node": peer.node_id, "vip": peer.virtual_ip,
                           "endpoint": self._endpoints(peer, time.time())}
                          for peer in room.peers.values()],
                "relay_sessions": sum(1 for relay in self._relays.values()
                                      if relay.room_id == room.room_id)})
        return {"updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "enabled": bool(self.cfg.mesh.enabled), "listening": self._sock is not None,
                "listen": self.cfg.mesh.listen, "port": self.port or self.cfg.mesh.port,
                "rooms": rooms, "relay_sessions": len(self._relays),
                "relay_bytes_total": self._bytes_total}

    def status(self) -> dict:
        with self._cond:
            return self.snapshot_locked()


def status_file(paths: Paths):
    return paths.state / "mesh-status.json"


def read_live_status(paths: Paths) -> dict | None:
    """守护进程写下的 mesh 实时状态（peer/中继会话）；没有就返回 None。"""
    data = read_json(status_file(paths))
    return data if isinstance(data, dict) else None
