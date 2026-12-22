"""客户端 Mesh LAN 运行时（asyncio，在独立线程里跑）。

职责（设计第 3–6 节）：
- 加密身份/缓存加载（DPAPI 或 0600 主密钥）；
- UDP 信令（JOIN/LOOKUP/HEARTBEAT/RELAY_OPEN/ENDPOINT_PROBE）与 HTTPS 回源切换；
- 每个 peer 的状态机：缓存探测 → 打洞 → X25519 握手 → 直连；失败切中继；中继期间定期
  探测直连并升级回来；
- 数据面：DATA 帧（PROTO_IPV4 / PROTO_STREAM）经 on_payload/on_ipv4 回调交给上层
  （TUN 或转发器）；本文件不碰 TUN/路由（阶段 3 才有）。
- 加密缓存写回（去抖）与状态快照（给状态/CLI 用）。

时间基准：内部一律用 time.monotonic()；缓存里的 last_ok 用 wall clock。
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from norain_core import mesh_crypto as mcr
from norain_core import mesh_protocol as mp
from norain_core.errors import NorainError
from norain_core.secrets import resolve as resolve_secret

from . import cache as cache_mod
from . import crypto
from . import forward as forward_mod
from . import identity as identity_mod
from . import stream as stream_mod
from .http import HttpFallback, HttpFallbackError
from .transport import detect_bind, normalize_addr, open_udp


class SignalingError(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class Timings:
    tick: float = 0.1
    punch_interval: float = 0.2
    punch_round: float = 8.0
    punch_rounds: int = 2
    handshake_timeout: float = 3.0
    hello_retransmit: float = 1.0
    repunch_interval: float = 120.0
    keepalive_interval: float = 20.0
    direct_timeout: float = 45.0
    relay_wait: float = 5.0
    backoff_base: float = 5.0
    backoff_max: float = 60.0
    cache_probe_budget: float = 1.5
    cache_write_min_interval: float = 5.0
    join_retry_max: float = 60.0
    event_wait: float = 25.0
    udp_rpc_timeout: float = 1.0
    udp_rpc_retries: int = 2
    endpoint_probe_interval: float = 60.0


@dataclass
class Peer:
    node_id: str
    public_key: bytes | None = None
    virtual_ip: str | None = None
    endpoints: list[str] = field(default_factory=list)
    state: str = "idle"                # idle / probing / handshaking / connected / relay_pending / backoff
    path: str | None = None            # direct / relay（当前握手或数据路径）
    endpoint: tuple[str, int] | None = None
    session: "crypto.Session | None" = None
    pending_hello: tuple[int, bytes] | None = None     # 当前路径上我们发起的握手 (sid, eph)
    handshake_started: float = 0.0
    last_hello_tx: float = 0.0
    challenge: bytes | None = None
    punch_session: int = 0
    punch_started: float = 0.0
    last_punch: float = 0.0
    punch_rounds: int = 0
    relay_token: bytes | None = None
    relay_session: int = 0
    relay_requested: float = 0.0
    relay_disabled: bool = False
    last_seen: float = 0.0
    last_keepalive: float = 0.0
    last_repunch: float = 0.0
    next_retry: float = 0.0
    backoff: float = 0.0
    last_endpoint_ok: float = 0.0      # monotonic；缓存里换成 wall clock
    rtt_ms: float | None = None
    from_cache: bool = False
    bytes_in: int = 0
    bytes_out: int = 0
    ping_tokens: dict[bytes, float] = field(default_factory=dict)
    direct_pending: tuple[int, bytes] | None = None    # 中继已连接时并行尝试直连升级
    direct_endpoint: tuple[str, int] | None = None
    direct_started: float = 0.0
    direct_last_tx: float = 0.0
    pending_relay_frames: list[tuple[bytes, tuple[str, int]]] = field(default_factory=list)


class MeshRuntime:
    def __init__(self, cfg, paths, *, logger=None, timings: Timings | None = None,
                 on_ipv4: Callable[[str, bytes], None] | None = None,
                 on_payload: Callable[[str, int, bytes], None] | None = None,
                 on_event: Callable[[str, dict], None] | None = None,
                 tun_device_factory: Callable[[str, int], object] | None = None) -> None:
        self.cfg, self.paths, self.log = cfg, paths, logger
        self.on_payload = on_payload
        self.on_event = on_event
        self._tun_device_factory = tun_device_factory   # 测试注入：返回假设备，跳过系统命令
        self.mesh_cfg = cfg.mesh
        self.timings = timings or Timings()
        self.mesh_dir = paths.state / "mesh"
        self.on_ipv4 = on_ipv4
        self.on_payload = on_payload
        self.on_event = on_event
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._start_error: str | None = None
        self._status_lock = threading.Lock()
        self._status: dict = {"state": "stopped", "error": None}
        # 以下只在 loop 线程里访问
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._transport = None
        self._protocol = None
        self._udp_sockname: tuple[str, int] | None = None
        self._bound_interface: str | None = None
        self._rpc_lock: asyncio.Lock | None = None
        self._rpc_waiter: dict | None = None
        self.room_id = ""
        self.server_str = ""
        self.server_addr: tuple[str, int] | None = None
        self.room_key = b""
        self.master_key = b""
        self.identity: identity_mod.Identity | None = None
        self.http: HttpFallback | None = None
        self.cache = cache_mod.CacheStore(self.mesh_dir)
        self.peers: dict[str, Peer] = {}
        self.joined = False
        self.epoch: int | None = None
        self.virtual_ip: str | None = None
        self.relay_allowed = True
        self.signaling_mode = "udp"
        self.streams: stream_mod.StreamManager | None = None
        self.forwarder: forward_mod.TcpForwarder | None = None
        self.effective_mode = "forward"
        self.tun = None
        self._tun_error: str | None = None
        self._tun_name_configured: str | None = None
        self._event_cursor: int | None = None
        self._events_task: asyncio.Task | None = None
        self._background: set[asyncio.Task] = set()
        self._joined_at = 0.0
        self._next_join = 0.0
        self._join_attempts = 0
        self._joining = False
        self._heartbeat_at = 0.0
        self._cache_dirty = False
        self._cache_written_at = 0.0
        self._next_endpoint_probe = 0.0
        self._echoed: dict[bytes, float] = {}
        self._stats = {"payloads_in": 0, "payloads_out": 0, "bytes_in": 0, "bytes_out": 0}
        self._cache_probe_until = 0.0
        self.observed_ip: str | None = None
        self._candidates_sent: list[str] = []
        self.debug_block_direct = False        # 测试钩子：丢弃直连的 peer 帧
        self.debug_stream_drop_every = 0       # 测试钩子：每 N 个流帧丢 1 个
        self._stream_frames_sent = 0
        self._offline_mode = False             # 测试/诊断：完全不发信令

    # ---- 线程与生命周期 --------------------------------------------------------

    def start(self) -> None:
        if not self.mesh_cfg.enabled or self._thread is not None:
            return
        self._start_error = None
        self._ready.clear()
        self._thread = threading.Thread(target=self._thread_main, name="norain-mesh", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=15.0)
        if self._start_error:
            raise NorainError(f"mesh 启动失败：{self._start_error}", module="mesh")

    def stop(self) -> None:
        thread, self._thread = self._thread, None
        if thread is None:
            return
        loop = self._loop
        if loop is not None:
            try:
                loop.call_soon_threadsafe(self._request_stop)
            except RuntimeError:
                pass
        thread.join(8)
        if thread.is_alive():
            loop = self._loop
            if loop is not None:
                try:
                    loop.call_soon_threadsafe(loop.stop)
                except RuntimeError:
                    pass
            thread.join(2)
        self._loop = None
        self._set_status(state="stopped")

    def _request_stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()

    def _thread_main(self) -> None:
        try:
            asyncio.run(self._main())
        except Exception as e:  # noqa: BLE001 线程不能让异常悄悄消失
            if not self._start_error:
                self._start_error = f"{type(e).__name__}: {e}"
            self._set_status(state="failed", error=self._start_error)
            if self.log:
                self.log.error("mesh.failed", error=self._start_error)
        finally:
            self._ready.set()

    async def _main(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._stop_event = asyncio.Event()
        self._rpc_lock = asyncio.Lock()
        try:
            await self._startup()
        except Exception as e:  # noqa: BLE001
            self._start_error = f"{type(e).__name__}: {e}"
            await self._shutdown()
            raise
        self._ready.set()
        try:
            await self._run()
        finally:
            await self._shutdown()

    async def _startup(self) -> None:
        mc = self.mesh_cfg
        requested = mc.mode
        if requested == "tun":
            ok, reason = self._tun_prerequisites()
            if not ok:
                raise RuntimeError(reason)
            self.effective_mode = "tun"
        elif requested == "auto":
            ok, reason = self._tun_prerequisites()
            self.effective_mode = "tun" if ok else "forward"
            if not ok:
                self._log("info", "mesh.tun_unavailable", reason=reason)
        else:
            self.effective_mode = "forward"
        self.room_id = mc.room
        self.mesh_dir.mkdir(parents=True, exist_ok=True)
        material = resolve_secret(mc.room_key_ref, field="mesh.room_key_ref").value
        self.room_key = mcr.room_key(material.encode("utf-8"), self.room_id)
        self.master_key = identity_mod.load_or_create_master_key(self.mesh_dir)
        self.identity = identity_mod.load_or_create_identity(self.mesh_dir, self.master_key)
        host = (mc.server or self.cfg.proxy.server).strip()
        port = mc.port
        self.server_str = f"{host}:{port}"
        infos = await self._loop.getaddrinfo(host, port, family=socket.AF_INET,
                                             type=socket.SOCK_DGRAM)
        if not infos:
            raise RuntimeError(f"无法解析 mesh 服务器地址 {host}")
        self.server_addr = normalize_addr(infos[0][4])
        # 缓存冷启动：先读缓存（拿到上次的本地 UDP 端口，尽量绑定同一个端口，
        # 这样 NAT 映射/缓存端点才可能仍然有效），过 cache_probe_budget 再回源服务器。
        raw = self.cache.load(self.master_key)
        preferred_port = 0
        if raw is not None:
            port_value = raw.get("local_port")
            if isinstance(port_value, int) and 0 < port_value < 65536:
                preferred_port = port_value
        # UDP socket：可选绑定物理网卡；TUN 模式下没指定就自动探测去服务器走的物理网卡
        # （A+：组网 UDP 不能被 sing-box TUN 抓走）
        bind_interface = mc.bind_interface or None
        bind_index = None
        if self.effective_mode == "tun" and not bind_interface:
            spec = detect_bind(self.server_addr)
            if spec is not None:
                if spec[0] == "name":
                    bind_interface = str(spec[1])
                elif spec[0] == "index":
                    bind_index = int(spec[1])
        bound = None
        try:
            transport, protocol, sockname, bound = await open_udp(
                ("0.0.0.0", preferred_port), bind_interface=bind_interface,
                bind_index=bind_index)
        except OSError as e:
            if bind_interface or bind_index:
                self._log("warn", "mesh.bind_failed",
                          interface=str(bind_interface if bind_interface else bind_index),
                          error=str(e))
            transport, protocol, sockname, bound = await open_udp(("0.0.0.0", 0))
        self._transport, self._protocol, self._udp_sockname, self._bound_interface = (
            transport, protocol, sockname, bound)
        protocol.on_datagram = self._on_datagram
        if mc.https_fallback:
            self.http = HttpFallback(mc.https_fallback)
        now = self._now()
        if raw is not None:
            server_str = self.server_str
            filtered, reasons = cache_mod.filter_for_scope(
                raw, server=server_str, room_id=self.room_id,
                room_epoch=raw.get("room_epoch", 0), self_node_id=self.identity.node_id,
                now=time.time(),
                endpoint_ttl=mc.endpoint_ttl_seconds)
            if filtered is not None:
                self.epoch = raw.get("room_epoch")
                vip = (raw.get("self") or {}).get("virtual_ip")
                if vip:
                    self.virtual_ip = vip
                for item in filtered.get("peers", []):
                    try:
                        public_key = base64.b64decode(item.get("pubkey", ""), validate=True)
                    except Exception:  # noqa: BLE001
                        continue
                    if len(public_key) != 32:
                        continue
                    peer = self._ensure_peer(str(item["node_id"]), public_key,
                                             item.get("virtual_ip"), item.get("endpoints") or [],
                                             from_cache=True)
                    if peer.endpoints:
                        self._begin_probe(peer)
                        peer.last_endpoint_ok = now
                self._cache_probe_until = now + self.timings.cache_probe_budget
            elif reasons:
                self._log("info", "mesh.cache_invalid", reasons=",".join(reasons))
        self._next_join = now + (self.timings.cache_probe_budget
                                 if self.peers else 0.0)
        if self.effective_mode == "tun" and self.virtual_ip:
            self._ensure_tun()             # 缓存里已有虚拟 IP：不用等 JOIN 就能起 TUN
        self.streams = stream_mod.StreamManager(self)
        self.forwarder = forward_mod.TcpForwarder(self)
        try:
            await self.forwarder.start()
        except Exception as e:  # noqa: BLE001 转发器起不来不能拦住建连
            self._log("warn", "mesh.forwarder_failed", error=f"{type(e).__name__}: {e}")
        self._log("info", "mesh.started", room=self.room_id[:8], local_port=self._udp_sockname[1],
                  mode=self.effective_mode, cached_peers=len(self.peers))
        self._set_status(state="running", error=None)
        self._publish_status()

    async def _shutdown(self) -> None:
        if self.tun is not None:
            self._close_tun()
        if self.forwarder is not None:
            try:
                await self.forwarder.stop()
            except Exception:  # noqa: BLE001
                pass
            self.forwarder = None
        if self.streams is not None:
            self.streams.close_all()
            self.streams = None
        if self._events_task is not None:
            self._events_task.cancel()
            self._events_task = None
        for task in list(self._background):
            task.cancel()
        self._background.clear()
        if self._rpc_waiter is not None:
            fut = self._rpc_waiter.get("future")
            if fut is not None and not fut.done():
                fut.set_exception(ValueError("mesh stopped"))
            self._rpc_waiter = None
        try:
            if self._cache_dirty and self.identity is not None:
                self._write_cache()
        except Exception:  # noqa: BLE001 退出路径不抛
            pass
        transport, self._transport = self._transport, None
        if transport is not None:
            try:
                transport.close()
            except Exception:  # noqa: BLE001
                pass
        self._set_status(state="stopped", error=None)

    # ---- 时间 / 状态 / 日志 ------------------------------------------------------

    @staticmethod
    def _now() -> float:
        return time.monotonic()

    def status(self) -> dict:
        with self._status_lock:
            data = dict(self._status)
            peers = []
            for item in data.get("peers", []):
                peers.append(dict(item))
            data["peers"] = peers
            return data

    def _set_status(self, **fields) -> None:
        with self._status_lock:
            self._status.update(fields)

    def _publish_status(self) -> None:
        peers = []
        for peer in self.peers.values():
            peers.append({"node": peer.node_id, "virtual_ip": peer.virtual_ip,
                          "state": peer.state, "path": peer.path,
                          "rtt_ms": round(peer.rtt_ms, 1) if peer.rtt_ms is not None else None,
                          "endpoint": (mp.format_endpoint(*peer.endpoint) if peer.endpoint
                                       else None),
                          "bytes_in": peer.bytes_in, "bytes_out": peer.bytes_out})
        self._set_status(state="running", mode=self.effective_mode, signaling=self.signaling_mode,
                         requested_mode=self.mesh_cfg.mode,
                         tun={"name": self.mesh_cfg.tun_name, "mtu": self.mesh_cfg.mtu,
                              "active": self.tun is not None, "error": self._tun_error,
                              "stats": dict(self.tun.stats) if self.tun is not None else None},
                         bound_interface=self._bound_interface,
                         room_id=self.room_id, virtual_ip=self.virtual_ip, epoch=self.epoch,
                         joined=self.joined, local_port=(self._udp_sockname or (None, None))[1],
                         forwards=(self.forwarder.list() if self.forwarder is not None else []),
                         peers=peers, error=None, updated_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                         stats=dict(self._stats))

    def _log(self, level: str, event: str, **detail) -> None:
        if self.log is not None:
            getattr(self.log, level)(event, **detail)
        if self.on_event is not None and level in ("info", "warn", "error"):
            try:
                self.on_event(event, detail)
            except Exception:  # noqa: BLE001
                pass

    def _spawn(self, coro) -> None:
        task = self._loop.create_task(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    # ---- TUN（A+）：独立 TUN 只承载虚拟网段 ----------------------------------------

    def _tun_prerequisites(self) -> tuple[bool, str]:
        if self._tun_device_factory is not None:
            return True, ""
        from . import tun as tun_mod
        return tun_mod.prerequisites(self.mesh_cfg, self.paths)

    def _ensure_tun(self) -> None:
        if self.effective_mode != "tun" or self.tun is not None or not self.virtual_ip:
            return
        mc = self.mesh_cfg
        try:
            from . import tun as tun_mod
            if self._tun_device_factory is not None:
                device = self._tun_device_factory(mc.tun_name, mc.mtu)
            else:
                device = tun_mod.create_device(mc.tun_name, mc.mtu, paths=self.paths)
        except Exception as e:  # noqa: BLE001
            self._tun_failed(f"创建 TUN 设备失败：{e}")
            return
        try:
            if self._tun_device_factory is None:
                tun_mod.configure(mc.tun_name, self.virtual_ip, mc.mtu)
        except Exception as e:  # noqa: BLE001
            try:
                device.close()
            except Exception:  # noqa: BLE001
                pass
            self._tun_failed(f"配置 TUN 地址/路由失败：{e}")
            return
        try:
            session = tun_mod.TunSession(
                device, virtual_ip=self.virtual_ip,
                subnet=ipaddress.IPv4Network(mc.virtual_subnet), mtu=mc.mtu,
                mss_clamp=mc.mss_clamp, loop=self._loop,
                on_packet=self._tun_outbound, log=self.log)
            session.start()
        except Exception as e:  # noqa: BLE001
            try:
                device.close()
            except Exception:  # noqa: BLE001
                pass
            self._tun_failed(f"启动 TUN 会话失败：{e}")
            return
        self.tun = session
        self._tun_name_configured = mc.tun_name
        self._tun_error = None
        self._log("info", "mesh.tun_started", name=mc.tun_name, mtu=mc.mtu,
                  mss_clamp=mc.mss_clamp)

    def _tun_failed(self, message: str) -> None:
        self._tun_error = message
        self._log("error", "mesh.tun_failed", reason=message)
        if self.effective_mode == "tun" and self.mesh_cfg.mode == "auto":
            self.effective_mode = "forward"
            self._log("warn", "mesh.mode_fallback", to="forward", reason=message)

    def _close_tun(self, *, reconfigure: bool = False) -> None:
        session, self.tun = self.tun, None
        if session is None:
            return
        try:
            session.stop()
        except Exception:  # noqa: BLE001
            pass
        if not reconfigure and self._tun_device_factory is None:
            try:
                from . import tun as tun_mod
                tun_mod.cleanup(self._tun_name_configured or self.mesh_cfg.tun_name,
                                session.virtual_ip)
            except Exception:  # noqa: BLE001
                pass
        if not reconfigure:
            self._tun_name_configured = None

    def _tun_outbound(self, packet: bytes, dst_ip: str) -> None:
        """TUN 读线程把包投递到 loop 线程后调用：按目的虚拟 IP 找 peer 发出。"""
        if self.send_ipv4(dst_ip, packet):
            self._stats["tun_out"] = self._stats.get("tun_out", 0) + 1
        else:
            self._stats["tun_out_dropped"] = self._stats.get("tun_out_dropped", 0) + 1

    # ---- 低层发送 / 接收分派 -----------------------------------------------------

    def _send_raw(self, data: bytes, addr) -> None:
        if self._transport is not None:
            try:
                self._transport.sendto(data, addr)
            except Exception:  # noqa: BLE001
                pass

    def _send_to_peer(self, peer: Peer, frame: bytes) -> bool:
        if peer.path == "relay":
            if peer.relay_token is None:
                return False
            self._send_raw(mp.pack_relay(peer.relay_token, frame), self.server_addr)
            return True
        if peer.path == "direct" and peer.endpoint is not None:
            self._send_raw(frame, peer.endpoint)
            return True
        return False

    def _on_datagram(self, data: bytes, addr) -> None:
        addr = normalize_addr(addr)
        relay = mp.unpack_relay(data)
        if relay is not None:
            self._on_peer_frame(relay[1], addr, via_relay=True)
            return
        frame = mp.unpack_frame(data)
        if frame is not None and frame.type in (mp.PUNCH, mp.PUNCH_ACK, mp.HELLO, mp.HELLO_ACK,
                                                mp.DATA, mp.KEEPALIVE, mp.CLOSE):
            # 服务器转发中继数据时只发内层端到端帧（设计 3.4）：从 server_addr 收到的
            # 就是中继路径，其余地址是直连。
            via_relay = self.server_addr is not None and addr == self.server_addr
            self._on_peer_frame(data, addr, via_relay=via_relay)
            return
        if self.server_addr is None or addr != self.server_addr:
            return
        try:
            msg_type, body = mp.open_signaling(self.room_key, data)
        except ValueError:
            return
        self._on_signaling(msg_type, body, addr)

    def _on_signaling(self, msg_type: int, body: dict, addr) -> None:
        waiter = self._rpc_waiter
        if waiter is not None and msg_type in waiter["types"]:
            fut = waiter["future"]
            self._rpc_waiter = None
            if not fut.done():
                fut.set_result((msg_type, body))
            return
        if msg_type == mp.PUNCH_NOTIFY:
            self._handle_punch_notify(body)
        elif msg_type == mp.RELAY_OPEN_OK:
            self._handle_relay_open_ok(body)
        elif msg_type == mp.HEARTBEAT_OK:
            self._apply_heartbeat_ok(body)
        elif msg_type == mp.SIG_ERROR:
            code = body.get("code")
            if waiter is not None:
                fut = waiter["future"]
                self._rpc_waiter = None
                if not fut.done():
                    fut.set_exception(SignalingError(str(code)))
            self._log("warn", "mesh.signaling_error", code=str(code))

    # ---- 信令 RPC（UDP 主通道 + HTTPS 回源）--------------------------------------

    async def _udp_rpc(self, msg_type: int, body: dict, *, expect: tuple[int, ...],
                       timeout: float, retries: int):
        packet = mp.seal_signaling(self.room_key, msg_type, body)
        for _attempt in range(retries + 1):
            fut = self._loop.create_future()
            self._rpc_waiter = {"types": set(expect) | {mp.SIG_ERROR}, "future": fut}
            self._send_raw(packet, self.server_addr)
            try:
                kind, data = await asyncio.wait_for(fut, timeout=timeout)
                if kind == mp.SIG_ERROR:
                    raise SignalingError(str(data.get("code")))
                return kind, data
            except asyncio.TimeoutError:
                if self._rpc_waiter is not None and self._rpc_waiter["future"] is fut:
                    self._rpc_waiter = None
            except SignalingError:
                if self._rpc_waiter is not None and self._rpc_waiter["future"] is fut:
                    self._rpc_waiter = None
                raise
        raise asyncio.TimeoutError()

    async def _http_call(self, msg_type: int, body: dict, *, expect: tuple[int, ...]):
        packet = mp.seal_signaling(self.room_key, msg_type, body)
        blob = await self._loop.run_in_executor(None, self.http.rpc, self.room_id, packet)
        try:
            kind, data = mp.open_signaling(self.room_key, blob)
        except ValueError:
            raise HttpFallbackError("bad signaling reply from https fallback") from None
        if kind == mp.SIG_ERROR:
            raise SignalingError(str(data.get("code")))
        if kind not in expect:
            raise HttpFallbackError(f"unexpected reply type {kind:#x}")
        return kind, data

    async def _call(self, msg_type: int, body: dict, *, expect: tuple[int, ...],
                    timeout: float | None = None, retries: int | None = None):
        if self.signaling_mode == "udp":
            try:
                async with self._rpc_lock:
                    return await self._udp_rpc(
                        msg_type, body, expect=expect,
                        timeout=self.timings.udp_rpc_timeout if timeout is None else timeout,
                        retries=self.timings.udp_rpc_retries if retries is None else retries)
            except asyncio.TimeoutError:
                if self.http is None:
                    raise
                self._switch_to_https()
        async with self._rpc_lock:
            return await self._http_call(msg_type, body, expect=expect)

    def _switch_to_https(self) -> None:
        if self.signaling_mode == "https" or self.http is None:
            return
        self.signaling_mode = "https"
        self._log("warn", "mesh.signaling_switched", to="https")
        self._next_endpoint_probe = self._now() + self.timings.endpoint_probe_interval
        if self._events_task is None or self._events_task.done():
            self._events_task = self._loop.create_task(self._http_events_loop())

    def _switch_to_udp(self) -> None:
        if self.signaling_mode == "udp":
            return
        self.signaling_mode = "udp"
        if self._events_task is not None:
            self._events_task.cancel()
            self._events_task = None
        self._log("info", "mesh.signaling_switched", to="udp")
        self._next_join = self._now()

    async def _http_events_loop(self) -> None:
        while self.signaling_mode == "https" and self._stop_event is not None \
                and not self._stop_event.is_set():
            try:
                result = await self._loop.run_in_executor(
                    None, self.http.events, self.room_id, self.identity.node_id,
                    self._event_cursor, self.timings.event_wait)
            except HttpFallbackError as e:
                self._log("warn", "mesh.http_events_failed", error=str(e))
                await asyncio.sleep(2.0)
                continue
            except asyncio.CancelledError:
                raise
            self._event_cursor = result.get("cursor", self._event_cursor)
            if result.get("reset"):
                self._event_cursor = result.get("cursor", self._event_cursor)
                self._spawn(self._do_lookup(None))
                continue
            for encoded in result.get("events", []):
                try:
                    msg_type, body = mp.open_signaling(self.room_key,
                                                       base64.b64decode(encoded))
                except Exception:  # noqa: BLE001
                    continue
                self._on_signaling(msg_type, body, None)

    # ---- 房间成员管理 -------------------------------------------------------------

    def _ensure_peer(self, node_id: str, public_key: bytes | None = None,
                     virtual_ip: str | None = None, endpoints: list[str] | None = None,
                     *, from_cache: bool = False) -> Peer:
        peer = self.peers.get(node_id)
        if peer is None:
            peer = Peer(node_id=node_id)
            self.peers[node_id] = peer
        if public_key and not peer.public_key:
            peer.public_key = public_key
        if virtual_ip and not peer.virtual_ip:
            peer.virtual_ip = virtual_ip
        if endpoints:
            self._merge_endpoints(peer, endpoints)
        if from_cache:
            peer.from_cache = True
        return peer

    @staticmethod
    def _merge_endpoints(peer: Peer, endpoints: list[str]) -> bool:
        changed = False
        for item in endpoints:
            if not isinstance(item, str) or item in peer.endpoints:
                continue
            try:
                mp.parse_endpoint(item)
            except ValueError:
                continue
            peer.endpoints.append(item)
            changed = True
        return changed

    def _reset_session(self, peer: Peer) -> None:
        peer.session = None
        peer.pending_hello = None
        peer.direct_pending = None
        peer.path = None
        peer.state = "idle" if not peer.endpoints else "probing"
        peer.punch_started = self._now()
        peer.punch_rounds = 0
        peer.last_punch = 0.0
        peer.backoff = 0.0
        peer.next_retry = 0.0

    def _drop_peer(self, node_id: str) -> None:
        peer = self.peers.pop(node_id, None)
        if peer is not None:
            self._log("info", "mesh.peer_left", node=node_id)

    def _apply_join_ok(self, data: dict) -> None:
        self.epoch = data.get("epoch")
        mine = data.get("self") or {}
        if isinstance(mine.get("vip"), str):
            self.virtual_ip = mine["vip"]
        self.relay_allowed = bool(data.get("relay", True))
        self.joined = True
        self._joined_at = self._now()
        self._join_attempts = 0
        self._next_join = 0.0
        self._log("info", "mesh.joined", epoch=self.epoch, vip=self.virtual_ip)
        self._upsert_peers(data.get("peers") or [])
        if self.effective_mode == "tun" and self.virtual_ip:
            if self.tun is not None and self.tun.virtual_ip != self.virtual_ip:
                self._close_tun(reconfigure=True)
            self._ensure_tun()
        observed = data.get("observed_ip")
        if isinstance(observed, str) and observed:
            self.observed_ip = observed
        candidates = self._candidate_list()
        if candidates != self._candidates_sent:
            # HTTPS 回源时服务器看不到我们的 UDP 端口：用「HTTPS 看到的公网 IP + 本地 UDP
            # 端口」组成候选，立刻 LOOKUP 上报（设计 3.6 节 peer-reflexive 的起点）。
            self._candidates_sent = candidates
            if self.joined:
                self._spawn(self._do_lookup(None))
        self._cache_dirty = True

    def _candidate_list(self) -> list[str]:
        if self.observed_ip and self._udp_sockname:
            try:
                mp.parse_endpoint(f"{self.observed_ip}:{self._udp_sockname[1]}")
            except ValueError:
                return []
            return [mp.format_endpoint(self.observed_ip, self._udp_sockname[1])]
        return []

    def _apply_heartbeat_ok(self, data: dict) -> None:
        if "peers" in data:
            self._upsert_peers(data.get("peers") or [])

    def _upsert_peers(self, items: list) -> None:
        now = self._now()
        listed: dict[str, dict] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            node = item.get("node")
            if not isinstance(node, str) or node == self.identity.node_id:
                continue
            listed[node] = item
        if self.joined:
            for node in list(self.peers):
                if node not in listed:
                    self._drop_peer(node)
        for node, item in listed.items():
            peer = self._ensure_peer(node)
            try:
                public_key = base64.b64decode(item.get("pk", ""), validate=True)
            except Exception:  # noqa: BLE001
                public_key = None
            if public_key is not None and len(public_key) == 32:
                if peer.public_key and peer.public_key != public_key:
                    self._log("warn", "mesh.peer_key_changed", node=node)
                    self._reset_session(peer)
                peer.public_key = public_key
            if isinstance(item.get("vip"), str):
                peer.virtual_ip = item["vip"]
            endpoints = [e for e in (item.get("eps") or []) if isinstance(e, str)]
            if isinstance(item.get("ep"), str) and item["ep"] not in endpoints:
                endpoints.insert(0, item["ep"])
            if endpoints:
                self._merge_endpoints(peer, endpoints)
                peer.last_endpoint_ok = now
            peer.from_cache = False
            if peer.state in ("idle", "backoff") and peer.endpoints:
                peer.next_retry = now

    def _begin_probe(self, peer: Peer) -> None:
        now = self._now()
        peer.state = "probing"
        peer.path = None
        peer.punch_started = now
        peer.last_punch = 0.0
        peer.punch_rounds = 0
        peer.challenge = mcr.random_bytes(mp.CHALLENGE_LEN)
        peer.punch_session = int.from_bytes(mcr.random_bytes(8), "big") or 1
        peer.pending_hello = None
        peer.direct_pending = None
        peer.handshake_started = 0.0
        self._log("info", "mesh.peer_probing", node=peer.node_id,
                  endpoints=len(peer.endpoints))

    def _endpoint_addrs(self, peer: Peer) -> list[tuple[str, int]]:
        out = []
        for item in peer.endpoints:
            try:
                out.append(mp.parse_endpoint(item))
            except ValueError:
                continue
        return out

    def _send_punch(self, peer: Peer) -> None:
        now = self._now()
        if peer.challenge is None:
            return
        packet = mp.pack_punch(self.room_key, self.identity.node_id, peer.node_id,
                               peer.punch_session, peer.challenge)
        for addr in self._endpoint_addrs(peer):
            self._send_raw(packet, addr)
        peer.last_punch = now

    def _send_keepalive(self, peer: Peer) -> None:
        if peer.session is None:
            return
        token = mcr.random_bytes(8)
        now = self._now()
        peer.ping_tokens[token] = now
        # 只保留 60 秒内的 ping 记录
        cutoff = now - 60
        peer.ping_tokens = {k: v for k, v in peer.ping_tokens.items() if v >= cutoff}
        frame = peer.session.seal(mp.KEEPALIVE, token)
        if self._send_to_peer(peer, frame):
            peer.last_keepalive = now
            peer.bytes_out += len(frame)

    def _send_hello(self, peer: Peer, *, direct: bool = False) -> None:
        if peer.public_key is None:
            return
        now = self._now()
        session_id = int.from_bytes(mcr.random_bytes(8), "big") or 1
        frame, eph = crypto.build_hello(self.identity.private_key, peer.public_key, session_id,
                                        initiator_id=self.identity.node_id,
                                        responder_id=peer.node_id)
        if direct:
            peer.direct_pending = (session_id, eph)
            peer.direct_started = now
            peer.direct_last_tx = now
            if peer.direct_endpoint is not None:
                self._send_raw(frame, peer.direct_endpoint)
        else:
            peer.pending_hello = (session_id, eph)
            peer.last_hello_tx = now
            self._send_to_peer(peer, frame)

    def _resend_hello(self, peer: Peer, *, direct: bool = False) -> None:
        pending = peer.direct_pending if direct else peer.pending_hello
        if pending is None or peer.public_key is None:
            return
        session_id, eph = pending
        frame, _ = crypto.build_hello(self.identity.private_key, peer.public_key, session_id,
                                      initiator_id=self.identity.node_id,
                                      responder_id=peer.node_id, eph_private=eph)
        now = self._now()
        if direct:
            peer.direct_last_tx = now
            if peer.direct_endpoint is not None:
                self._send_raw(frame, peer.direct_endpoint)
        else:
            peer.last_hello_tx = now
            self._send_to_peer(peer, frame)

    def _start_direct_handshake(self, peer: Peer, addr) -> None:
        """直连路径上开始握手（首次连接或从掉线恢复）。"""
        now = self._now()
        peer.path = "direct"
        peer.endpoint = addr
        peer.state = "handshaking"
        peer.handshake_started = now
        peer.pending_hello = None
        if self.identity.node_id < peer.node_id:
            self._send_hello(peer)

    def _start_direct_upgrade(self, peer: Peer, addr) -> None:
        """已通过中继连接时，并行尝试直连升级（不切当前数据路径）。"""
        if peer.direct_pending is not None:
            return
        now = self._now()
        peer.direct_endpoint = addr
        peer.direct_started = now
        peer.direct_pending = None
        if self.identity.node_id < peer.node_id:
            self._send_hello(peer, direct=True)

    def _install_session(self, peer: Peer, session: crypto.Session, path: str,
                         endpoint=None) -> None:
        old_path = peer.path if peer.state == "connected" else None
        now = self._now()
        peer.session = session
        peer.path = path
        peer.endpoint = endpoint if path == "direct" else peer.endpoint
        peer.state = "connected"
        peer.last_seen = now
        peer.last_keepalive = 0.0
        peer.pending_hello = None
        peer.direct_pending = None
        peer.backoff = 0.0
        peer.next_retry = 0.0
        peer.punch_rounds = 0
        if path == "direct" and endpoint is not None:
            peer.last_endpoint_ok = now
            self._merge_endpoints(peer, [mp.format_endpoint(*endpoint)])
        self._cache_dirty = True
        if old_path == "relay" and path == "direct" and peer.relay_token is not None:
            self._spawn(self._close_relay(peer))
        event = "mesh.path_upgraded" if old_path and old_path != path else "mesh.path_established"
        self._log("info", event, node=peer.node_id, path=path)
        if path == "direct":
            self._send_keepalive(peer)

    async def _close_relay(self, peer: Peer) -> None:
        token, peer.relay_token = peer.relay_token, None
        if token is None:
            return
        try:
            await self._call(mp.RELAY_CLOSE,
                             {"node": self.identity.node_id, "peer": peer.node_id,
                              "session": peer.relay_session},
                             expect=(mp.RELAY_CLOSE,))
        except Exception:  # noqa: BLE001
            pass

    def _enter_relay(self, peer: Peer) -> None:
        now = self._now()
        if peer.state == "connected" and peer.path == "direct":
            return
        if peer.session is not None:
            peer.path = "relay"
            peer.state = "connected"
            peer.last_keepalive = 0.0
            self._log("info", "mesh.path_fallback", node=peer.node_id, path="relay")
            return
        peer.path = "relay"
        peer.state = "handshaking"
        peer.handshake_started = now
        peer.pending_hello = None
        if self.identity.node_id < peer.node_id:
            self._send_hello(peer)

    def _maybe_request_relay(self, peer: Peer) -> None:
        now = self._now()
        if peer.relay_token is not None:
            self._enter_relay(peer)
            return
        if peer.relay_disabled or not self.relay_allowed or self.mesh_cfg.relay == "never":
            return
        if peer.relay_requested and now - peer.relay_requested < 2.0:
            return
        if peer.state in ("probing", "idle", "backoff", "handshaking"):
            peer.state = "relay_pending"
        peer.relay_requested = now
        self._spawn(self._do_relay_open(peer))

    async def _do_relay_open(self, peer: Peer) -> None:
        try:
            self._new_relay_session(peer)
            _kind, data = await self._call(
                mp.RELAY_OPEN, {"node": self.identity.node_id, "peer": peer.node_id,
                                "session": peer.relay_session},
                expect=(mp.RELAY_OPEN_OK,))
        except SignalingError as e:
            self._log("warn", "mesh.relay_open_failed", node=peer.node_id, code=e.code)
            if e.code in ("relay_disabled", "no_peer"):
                if e.code == "relay_disabled":
                    peer.relay_disabled = True
                if peer.state == "relay_pending":
                    self._backoff(peer, self._now())
            elif e.code == "relay_limit" and peer.state == "relay_pending":
                self._backoff(peer, self._now())
            return
        except Exception as e:  # noqa: BLE001
            self._log("warn", "mesh.relay_open_failed", node=peer.node_id, error=type(e).__name__)
            return
        self._handle_relay_open_ok({"peer": peer.node_id, "token": data.get("token"),
                                    "session": data.get("session")})

    def _new_relay_session(self, peer: Peer) -> None:
        peer.relay_session = int.from_bytes(mcr.random_bytes(8), "big") or 1

    def _handle_relay_open_ok(self, body: dict) -> None:
        node = body.get("peer")
        if not isinstance(node, str) or node == self.identity.node_id:
            return
        try:
            token = base64.b64decode(str(body.get("token")), validate=True)
        except Exception:  # noqa: BLE001
            return
        if len(token) != mp.RELAY_TOKEN_LEN:
            return
        peer = self._ensure_peer(node)
        if peer.relay_token != token:
            peer.relay_token = token
        buffered, peer.pending_relay_frames = peer.pending_relay_frames, []
        for data, addr in buffered:
            self._on_peer_frame(data, addr, via_relay=True)
        if peer.state == "connected" and peer.path == "direct":
            return
        if peer.session is not None and peer.path == "relay":
            return
        if peer.state in ("relay_pending", "probing", "idle", "backoff", "handshaking"):
            self._enter_relay(peer)

    def _handle_punch_notify(self, body: dict) -> None:
        node = body.get("from")
        if not isinstance(node, str) or node == self.identity.node_id:
            return
        try:
            public_key = base64.b64decode(str(body.get("pk")), validate=True)
        except Exception:  # noqa: BLE001
            public_key = None
        if public_key is not None and len(public_key) != 32:
            public_key = None
        peer = self._ensure_peer(node, public_key, body.get("vip"))
        endpoints = [e for e in (body.get("endpoints") or []) if isinstance(e, str)]
        if endpoints:
            self._merge_endpoints(peer, endpoints)
            peer.last_endpoint_ok = self._now()
        peer.from_cache = False
        if peer.state in ("idle", "backoff") and peer.endpoints:
            peer.next_retry = self._now()

    def _backoff(self, peer: Peer, now: float) -> None:
        peer.backoff = min(self.timings.backoff_max,
                           (peer.backoff or self.timings.backoff_base) * 2 if peer.backoff
                           else self.timings.backoff_base)
        peer.state = "backoff"
        peer.path = None
        peer.pending_hello = None
        peer.direct_pending = None
        peer.next_retry = now + peer.backoff
        self._log("info", "mesh.peer_backoff", node=peer.node_id, seconds=round(peer.backoff, 1))

    def _probe_failed(self, peer: Peer, now: float) -> None:
        if self._relay_ok(peer):
            peer.state = "relay_pending"
            self._maybe_request_relay(peer)
        else:
            self._backoff(peer, now)

    def _relay_ok(self, peer: Peer) -> bool:
        return (self.relay_allowed and not peer.relay_disabled
                and self.mesh_cfg.relay != "never")

    def _handshake_failed(self, peer: Peer, now: float) -> None:
        if peer.path == "relay":
            self._backoff(peer, now)
            return
        if peer.punch_rounds + 1 < self.timings.punch_rounds:
            peer.punch_rounds += 1
            peer.state = "probing"
            peer.path = None
            peer.pending_hello = None
            peer.punch_started = now
            peer.last_punch = 0.0
            peer.challenge = mcr.random_bytes(mp.CHALLENGE_LEN)
            peer.punch_session = int.from_bytes(mcr.random_bytes(8), "big") or 1
            return
        if peer.path == "direct" and peer.session is not None:
            # 直连掉线但已有会话：保留会话，直接切中继
            pass
        peer.pending_hello = None
        if self._relay_ok(peer):
            peer.state = "relay_pending"
            self._maybe_request_relay(peer)
        else:
            self._backoff(peer, now)

    # ---- 接收到 peer 的帧 ----------------------------------------------------------

    def _peer_for_frame(self, frame: mp.Frame) -> Peer | None:
        if frame.type in (mp.HELLO, mp.HELLO_ACK):
            if len(frame.payload) < mp.NODE_ID_LEN:
                return None
            try:
                node = frame.payload[:mp.NODE_ID_LEN].decode("ascii")
            except UnicodeDecodeError:
                return None
            return self.peers.get(node)
        for peer in self.peers.values():
            if peer.session is not None and peer.session.session_id == frame.session_id:
                return peer
        return None

    def _on_peer_frame(self, data: bytes, addr, *, via_relay: bool) -> None:
        if not via_relay and self.debug_block_direct:
            return
        frame = mp.unpack_frame(data)
        if frame is None:
            return
        now = self._now()
        if frame.type in (mp.PUNCH, mp.PUNCH_ACK):
            if via_relay:
                return
            opened = mp.open_punch(self.room_key, data, receiver_id=self.identity.node_id)
            if opened is None:
                return
            sender_id, session_id, challenge, is_ack = opened
            peer = self._ensure_peer(sender_id)
            if not is_ack:
                self._send_raw(mp.pack_punch(self.room_key, self.identity.node_id, sender_id,
                                             session_id, challenge, ack=True), addr)
            elif peer.challenge is None or challenge != peer.challenge:
                return
            self._merge_endpoints(peer, [mp.format_endpoint(*addr)])
            peer.last_endpoint_ok = now
            peer.from_cache = False
            self._on_valid_endpoint(peer, addr)
            return
        if frame.type in (mp.HELLO, mp.HELLO_ACK):
            peer = self._peer_for_frame(frame)
            if peer is None or peer.public_key is None:
                return
            if via_relay and peer.relay_token is None:
                if len(peer.pending_relay_frames) < 8:
                    peer.pending_relay_frames.append((data, addr))
                self._maybe_request_relay(peer)
                return
            if frame.type == mp.HELLO:
                accepted = crypto.handle_hello(
                    self.identity.private_key, self.identity.public_key, peer.public_key,
                    peer.node_id, self.identity.node_id, data)
                if accepted is None:
                    return
                ack, session = accepted
                if via_relay:
                    if peer.state == "connected" and peer.path == "direct" \
                            and now - peer.last_seen < self.timings.keepalive_interval * 2:
                        return                     # 不吃已建立直连的降级
                    path, endpoint = "relay", None
                else:
                    path, endpoint = "direct", addr
                self._install_session(peer, session, path, endpoint)
                self._send_to_peer(peer, ack)
                return
            # HELLO_ACK：只接受我们自己发起且 session 对得上的
            session_id = frame.session_id
            pending = None
            endpoint = None
            if not via_relay and peer.direct_pending is not None \
                    and peer.direct_pending[0] == session_id:
                pending = peer.direct_pending
                endpoint = peer.direct_endpoint
            elif peer.pending_hello is not None and peer.pending_hello[0] == session_id \
                    and peer.path == ("relay" if via_relay else "direct"):
                pending = peer.pending_hello
                endpoint = addr if not via_relay else None
            if pending is None:
                return
            session = crypto.handle_hello_ack(
                self.identity.private_key, peer.public_key, self.identity.node_id,
                peer.node_id, session_id, pending[1], data)
            if session is None:
                return
            self._install_session(peer, session, "relay" if via_relay else "direct",
                                  endpoint if not via_relay else None)
            return
        # DATA / KEEPALIVE / CLOSE
        peer = self._peer_for_frame(frame)
        if peer is None or peer.session is None:
            if via_relay:
                # 无法识别会话的密文：可能是 peer 还没拿到中继令牌就发来了，尝试靠地址猜不到，
                # 交给对端重发（握手有重传）。
                pass
            return
        try:
            ftype, plain = peer.session.open(data)
        except ValueError:
            return
        path = "relay" if via_relay else "direct"
        if peer.state != "connected" or peer.path != path:
            if path == "direct":
                peer.path = "direct"
                peer.endpoint = addr
                peer.state = "connected"
                peer.pending_hello = None
                peer.direct_pending = None
            elif path == "relay" and (peer.path != "direct" or
                                      now - peer.last_seen > self.timings.keepalive_interval * 2):
                peer.path = "relay"
                peer.state = "connected"
        peer.last_seen = now
        peer.bytes_in += len(data)
        self._stats["bytes_in"] += len(plain)
        if path == "direct":
            self._merge_endpoints(peer, [mp.format_endpoint(*addr)])
            peer.last_endpoint_ok = now
        if ftype == mp.KEEPALIVE:
            if len(plain) == 8:
                sent = peer.ping_tokens.pop(plain, None)
                if sent is not None:
                    peer.rtt_ms = (now - sent) * 1000.0
                else:
                    seen = self._echoed.get(plain)
                    if seen is None or now - seen > 120:
                        self._echoed[plain] = now
                        if len(self._echoed) > 128:
                            self._echoed = {k: v for k, v in self._echoed.items()
                                            if now - v <= 120}
                        frame_out = peer.session.seal(mp.KEEPALIVE, plain)
                        self._send_to_peer(peer, frame_out)
            return
        if ftype == mp.CLOSE:
            self._log("info", "mesh.peer_closed", node=peer.node_id)
            self._backoff(peer, now)
            return
        # DATA
        try:
            proto, body = crypto.unpack_data_payload(plain)
        except ValueError:
            return
        self._stats["payloads_in"] += 1
        self._dispatch_payload(peer, proto, body)

    def _dispatch_payload(self, peer: Peer, proto: int, body: bytes) -> None:
        if proto == mp.PROTO_STREAM and self.streams is not None:
            self.streams.feed(peer.node_id, body)
        if proto == mp.PROTO_IPV4 and self.tun is not None:
            if not self.tun.handle_inbound(peer.virtual_ip, body):
                self._stats["tun_in_dropped"] = self._stats.get("tun_in_dropped", 0) + 1
        if self.on_payload is not None:
            try:
                self.on_payload(peer.node_id, proto, body)
            except Exception as e:  # noqa: BLE001
                self._log("warn", "mesh.payload_handler_failed", error=type(e).__name__)
        if proto == mp.PROTO_IPV4 and self.on_ipv4 is not None:
            try:
                self.on_ipv4(peer.node_id, body)
            except Exception as e:  # noqa: BLE001
                self._log("warn", "mesh.ipv4_handler_failed", error=type(e).__name__)

    def _on_valid_endpoint(self, peer: Peer, addr) -> None:
        now = self._now()
        if peer.state == "connected" and peer.path == "direct":
            peer.endpoint = addr
            return
        if peer.state == "connected" and peer.path == "relay":
            if peer.direct_pending is None:
                self._start_direct_upgrade(peer, addr)
            return
        if peer.state == "handshaking" and peer.path == "direct" \
                and self.identity.node_id < peer.node_id:
            peer.endpoint = addr
            if peer.pending_hello is None:
                self._send_hello(peer)
            return
        if peer.state == "handshaking" and peer.path == "direct":
            peer.endpoint = addr
            return
        self._start_direct_handshake(peer, addr)

    # ---- 对外发送 ------------------------------------------------------------------

    def send_payload(self, node_id: str, proto: int, body: bytes) -> bool:
        """向某个 peer 发送载荷（PROTO_IPV4 / PROTO_STREAM）。只在 loop 线程之外调用时要小心。"""
        frame = self._seal_payload(node_id, proto, body)
        if frame is None:
            return False
        return self._send_to_peer(self.peers[node_id], frame)

    def _seal_payload(self, node_id: str, proto: int, body: bytes) -> bytes | None:
        peer = self.peers.get(node_id)
        if peer is None or peer.session is None or peer.state != "connected":
            return None
        payload = crypto.pack_data_payload(proto, body)
        try:
            frame = peer.session.seal(mp.DATA, payload)
        except Exception:  # noqa: BLE001
            return None
        peer.bytes_out += len(frame)
        self._stats["bytes_out"] += len(frame)
        self._stats["payloads_out"] += 1
        return frame

    def peer_by_vip(self, virtual_ip: str) -> Peer | None:
        for peer in self.peers.values():
            if peer.virtual_ip == virtual_ip:
                return peer
        return None

    def peer_info(self, virtual_ip: str) -> dict | None:
        for item in self.status().get("peers", []):
            if item.get("virtual_ip") == virtual_ip:
                return item
        return None

    def ping(self, virtual_ip: str, timeout: float = 5.0) -> dict | None:
        """等待某个虚拟 IP 的 peer 连上（给 `norain mesh ping` 用）；只在 loop 外调用。"""
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            info = self.peer_info(virtual_ip)
            if info is not None and info["state"] == "connected":
                return info
            if time.monotonic() >= deadline:
                return info
            time.sleep(0.1)

    def send_stream_frame(self, node_id: str, frame: bytes) -> bool:
        """可靠流层用：把一条 PROTO_STREAM 帧发给 peer（未连接返回 False，由流层重传）。"""
        if self.debug_stream_drop_every:
            self._stream_frames_sent += 1
            if self._stream_frames_sent % self.debug_stream_drop_every == 0:
                return True             # 测试钩子：假装发出、实际丢弃，用来验证重传
        return self.send_payload(node_id, mp.PROTO_STREAM, frame)

    def share(self, peer_vip: str, remote_port: int) -> int:
        """`norain mesh share <端口>`：按需加一个 127.0.0.1:<随机端口> 的 TCP 转发。

        线程安全：从命令行/控制线程调用，投递到 mesh 的 asyncio loop 上执行。
        """
        if self._loop is None or self.forwarder is None:
            raise NorainError("mesh 没有在运行", module="mesh")
        future = asyncio.run_coroutine_threadsafe(
            self.forwarder.ensure(peer_vip, remote_port), self._loop)
        return int(future.result(timeout=5.0))

    def send_ipv4(self, virtual_ip: str, packet: bytes) -> bool:
        peer = self.peer_by_vip(virtual_ip)
        if peer is None:
            return False
        return self.send_payload(peer.node_id, mp.PROTO_IPV4, packet)

    # ---- 主循环 --------------------------------------------------------------------

    async def _run(self) -> None:
        stop = self._stop_event
        assert stop is not None
        while not stop.is_set():
            now = self._now()
            try:
                self._tick(now)
                if self.streams is not None:
                    self.streams.tick(now)
                self._tick_cache(now)
                self._publish_status()
                self._maybe_join(now)
                self._maybe_heartbeat(now)
                self._maybe_endpoint_probe(now)
            except Exception as e:  # noqa: BLE001 单次 tick 异常不能打死整条运行
                self._log("error", "mesh.tick_error", error=f"{type(e).__name__}: {e}")
            try:
                await asyncio.wait_for(stop.wait(), timeout=self.timings.tick)
            except asyncio.TimeoutError:
                pass

    def _tick(self, now: float) -> None:
        for peer in list(self.peers.values()):
            state = peer.state
            if state == "idle":
                if peer.endpoints and peer.public_key and now >= peer.next_retry:
                    if self.joined or peer.from_cache:
                        self._begin_probe(peer)
            elif state == "probing":
                if now - peer.punch_started >= self.timings.punch_round * self.timings.punch_rounds:
                    self._probe_failed(peer, now)
                elif now - peer.last_punch >= self.timings.punch_interval:
                    self._send_punch(peer)
            elif state == "handshaking":
                if peer.pending_hello is not None \
                        and now - peer.last_hello_tx >= self.timings.hello_retransmit:
                    self._resend_hello(peer)
                if peer.direct_pending is not None \
                        and now - peer.direct_last_tx >= self.timings.hello_retransmit:
                    self._resend_hello(peer, direct=True)
                if now - (peer.direct_started if peer.direct_pending else peer.handshake_started) \
                        >= self.timings.handshake_timeout:
                    if peer.direct_pending is not None:
                        peer.direct_pending = None
                    else:
                        self._handshake_failed(peer, now)
            elif state == "relay_pending":
                if now - peer.relay_requested >= self.timings.relay_wait:
                    peer.pending_hello = None
                    self._backoff(peer, now)
            elif state == "backoff":
                if now >= peer.next_retry:
                    if peer.endpoints and peer.public_key:
                        self._begin_probe(peer)
                    else:
                        peer.state = "idle"
            elif state == "connected":
                if peer.path == "direct":
                    if now - peer.last_seen > self.timings.direct_timeout:
                        self._log("warn", "mesh.path_degraded", node=peer.node_id, path="direct")
                        peer.state = "probing"
                        peer.path = None
                        peer.pending_hello = None
                        peer.challenge = mcr.random_bytes(mp.CHALLENGE_LEN)
                        peer.punch_session = int.from_bytes(mcr.random_bytes(8), "big") or 1
                        peer.punch_started = now
                        peer.last_punch = 0.0
                        peer.punch_rounds = 0
                    elif now - peer.last_keepalive >= self.timings.keepalive_interval:
                        self._send_keepalive(peer)
                elif peer.path == "relay":
                    if now - peer.last_seen > max(self.timings.keepalive_interval * 3, 30.0):
                        self._log("warn", "mesh.path_degraded", node=peer.node_id, path="relay")
                        peer.state = "idle"
                        peer.path = None
                        peer.pending_hello = None
                    else:
                        if now - peer.last_keepalive >= self.timings.keepalive_interval:
                            self._send_keepalive(peer)
                        if peer.direct_pending is not None:
                            if now - peer.direct_started >= self.timings.handshake_timeout:
                                peer.direct_pending = None
                            elif now - peer.direct_last_tx >= self.timings.hello_retransmit:
                                self._resend_hello(peer, direct=True)
                        elif isinstance(peer.direct_endpoint, tuple) and \
                                peer.direct_started and \
                                now - peer.direct_started >= self.timings.handshake_timeout:
                            peer.direct_endpoint = None
                        if now - peer.last_repunch >= self.timings.repunch_interval \
                                and peer.endpoints:
                            peer.challenge = mcr.random_bytes(mp.CHALLENGE_LEN)
                            peer.punch_session = int.from_bytes(mcr.random_bytes(8), "big") or 1
                            peer.last_repunch = now
                            self._send_punch(peer)

    def _tick_cache(self, now: float) -> None:
        if not self._cache_dirty:
            return
        if now - self._cache_written_at < self.timings.cache_write_min_interval:
            return
        self._write_cache(now)

    def _write_cache(self, now: float | None = None) -> None:
        if self.identity is None:
            return
        wall = time.time()
        peers = []
        for peer in self.peers.values():
            if peer.public_key is None or not peer.virtual_ip:
                continue
            endpoints = []
            if peer.endpoint is not None:
                endpoints.append(mp.format_endpoint(*peer.endpoint))
            for item in peer.endpoints:
                if item not in endpoints:
                    endpoints.append(item)
            if not endpoints:
                continue
            last_ok = 0
            if peer.last_endpoint_ok:
                last_ok = int(wall - (self._now() - peer.last_endpoint_ok))
            peers.append({"node_id": peer.node_id,
                          "pubkey": base64.b64encode(peer.public_key).decode("ascii"),
                          "virtual_ip": peer.virtual_ip, "endpoints": endpoints[:4],
                          "last_ok": last_ok,
                          "rtt_ms": round(peer.rtt_ms, 1) if peer.rtt_ms is not None else None})
        data = {"v": 1, "server": self.server_str, "room_id": self.room_id,
                "room_epoch": self.epoch or 0, "local_port": (self._udp_sockname or (0, 0))[1],
                "self": {"node_id": self.identity.node_id, "virtual_ip": self.virtual_ip},
                "peers": peers, "updated_at": int(wall)}
        try:
            self.cache.save(self.master_key, data, now=wall,
                            ttl=self.mesh_cfg.cache_ttl_seconds)
            self._cache_dirty = False
            self._cache_written_at = self._now() if now is None else now
            self._log("info", "mesh.cache_written", peers=len(peers))
        except OSError as e:
            self._log("warn", "mesh.cache_write_failed", error=str(e))

    def _maybe_join(self, now: float) -> None:
        if self._offline_mode or self._joining or self.joined:
            return
        if now < self._next_join:
            return
        self._joining = True
        self._spawn(self._do_join())

    async def _do_join(self) -> None:
        try:
            _kind, data = await self._call(
                mp.JOIN, {"node": self.identity.node_id,
                          "pk": base64.b64encode(self.identity.public_key).decode("ascii"),
                          "vip": self.mesh_cfg.virtual_ip,
                          "candidates": self._candidate_list()},
                expect=(mp.JOIN_OK,))
            self._apply_join_ok(data)
        except Exception as e:  # noqa: BLE001
            self._join_attempts += 1
            delay = min(self.timings.join_retry_max, 2.0 * (2 ** min(self._join_attempts - 1, 5)))
            self._next_join = self._now() + delay
            self._log("warn", "mesh.join_failed", error=f"{type(e).__name__}: {e}",
                      retry_in=delay)
        finally:
            self._joining = False

    def _maybe_heartbeat(self, now: float) -> None:
        if self._offline_mode or not self.joined or self._joining:
            return
        interval = self.mesh_cfg.heartbeat_seconds
        if now - self._joined_at < interval:
            return
        if self._heartbeat_at and now - self._heartbeat_at < interval:
            return
        self._heartbeat_at = now
        self._spawn(self._do_heartbeat())

    async def _do_heartbeat(self) -> None:
        try:
            _kind, data = await self._call(
                mp.HEARTBEAT, {"node": self.identity.node_id, "epoch": self.epoch,
                               "version": 0, "candidates": self._candidate_list()},
                expect=(mp.HEARTBEAT_OK, mp.JOIN_OK))
        except Exception as e:  # noqa: BLE001
            self._log("warn", "mesh.heartbeat_failed", error=type(e).__name__)
            return
        if _kind == mp.JOIN_OK:
            self._apply_join_ok(data)
        else:
            self._apply_heartbeat_ok(data)

    async def _do_lookup(self, peer_node: str | None) -> None:
        body = {"node": self.identity.node_id, "epoch": self.epoch,
                "candidates": self._candidate_list()}
        if peer_node:
            body["peer"] = peer_node
        try:
            _kind, data = await self._call(mp.LOOKUP, body,
                                           expect=(mp.JOIN_OK,))
        except Exception:  # noqa: BLE001
            return
        self._apply_join_ok(data)

    def _maybe_endpoint_probe(self, now: float) -> None:
        if self._offline_mode or self.signaling_mode != "https":
            return
        if now < self._next_endpoint_probe:
            return
        self._next_endpoint_probe = now + self.timings.endpoint_probe_interval
        self._spawn(self._do_endpoint_probe())

    async def _do_endpoint_probe(self) -> None:
        try:
            _kind, _data = await self._udp_rpc(
                mp.ENDPOINT_PROBE, {"node": self.identity.node_id},
                expect=(mp.ENDPOINT_REPORT,), timeout=2.0, retries=1)
        except Exception:  # noqa: BLE001
            return
        self._switch_to_udp()

    # ---- 测试 / 诊断辅助 -----------------------------------------------------------

    @property
    def node_id(self) -> str:
        return self.identity.node_id
