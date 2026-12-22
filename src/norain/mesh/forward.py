"""非 TUN（forward）模式的本地 TCP 转发器。

`127.0.0.1:local_port` → mesh 可靠流（PROTO_STREAM）→ 对端机器上的 `127.0.0.1:remote_port`。
《我的世界》Java 联机：主机照常「对局域网开放」，访客填 `127.0.0.1:<本地端口>`。
不需要管理员、不建 TUN、不改路由；主机侧代理只连回环，绕开 Windows 防火墙。
"""

from __future__ import annotations

import asyncio

from .stream import MAX_PAYLOAD


class TcpForwarder:
    def __init__(self, runtime) -> None:
        self.rt = runtime
        self.log = runtime.log
        self._servers: list[asyncio.AbstractServer] = []
        self._by_key: dict[tuple[str, int], int] = {}
        self._listeners: dict[int, dict] = {}

    async def start(self) -> None:
        if self.rt.streams is not None:
            self.rt.streams.on_new_stream = self._on_new_stream
        for forward in self.rt.mesh_cfg.forwards:
            if forward.proto != "tcp":
                self.rt._log("warn", "mesh.forward_unsupported", proto=forward.proto,
                             local_port=forward.local_port)
                continue
            try:
                port = await self.add_listener(forward.listen, forward.local_port,
                                               forward.peer, forward.port)
            except OSError as e:
                self.rt._log("warn", "mesh.forward_failed", local_port=forward.local_port,
                             error=str(e))
                continue
            self.rt._log("info", "mesh.forward_listening", listen=forward.listen, port=port,
                         peer=forward.peer, remote_port=forward.port)

    async def add_listener(self, listen: str, local_port: int, peer_vip: str,
                           remote_port: int) -> int:
        server = await asyncio.start_server(
            lambda reader, writer: self._handle(reader, writer, peer_vip, remote_port),
            host=listen, port=local_port)
        port = server.sockets[0].getsockname()[1]
        self._servers.append(server)
        self._by_key[(peer_vip, remote_port)] = port
        self._listeners[port] = {"listen": listen, "peer": peer_vip, "remote_port": remote_port}
        return port

    async def ensure(self, peer_vip: str, remote_port: int, listen: str = "127.0.0.1") -> int:
        """按需给 `norain mesh share <端口>` 加一个临时转发（已存在就复用）。"""
        existing = self._by_key.get((peer_vip, remote_port))
        if existing is not None:
            return existing
        return await self.add_listener(listen, 0, peer_vip, remote_port)

    def list(self) -> list[dict]:
        return [{"listen": item["listen"], "local_port": port, "peer": item["peer"],
                 "remote_port": item["remote_port"]}
                for port, item in sorted(self._listeners.items())]

    async def stop(self) -> None:
        for server in self._servers:
            server.close()
            try:
                await server.wait_closed()
            except Exception:  # noqa: BLE001
                pass
        self._servers.clear()
        self._by_key.clear()
        self._listeners.clear()

    async def _handle(self, reader, writer, peer_vip: str, remote_port: int) -> None:
        peer = self.rt.peer_by_vip(peer_vip)
        if peer is None or peer.state != "connected" or self.rt.streams is None:
            self.rt._log("warn", "mesh.forward_no_peer", peer=peer_vip)
            writer.close()
            return
        out_queue: asyncio.Queue = asyncio.Queue()
        stream = self.rt.streams.open(
            peer.node_id, remote_port,
            on_data=lambda data: out_queue.put_nowait(data),
            on_eof=lambda: out_queue.put_nowait(None),
            on_finish=lambda: out_queue.put_nowait(None))
        if stream is None:
            writer.close()
            return
        await self._pump(stream, reader, writer, out_queue)

    def _on_new_stream(self, peer_id: str, stream_id: int, target_port: int, stream) -> None:
        asyncio.get_running_loop().create_task(self._open_local(target_port, stream))

    async def _open_local(self, target_port: int, stream) -> None:
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", target_port)
        except OSError as e:
            self.rt._log("warn", "mesh.forward_remote_refused", port=target_port,
                         error=str(e))
            stream.reject()
            return
        out_queue: asyncio.Queue = asyncio.Queue()
        stream.attach(on_data=lambda data: out_queue.put_nowait(data),
                      on_eof=lambda: out_queue.put_nowait(None),
                      on_finish=lambda: out_queue.put_nowait(None))
        stream.accept()
        await self._pump(stream, reader, writer, out_queue)

    async def _pump(self, stream, reader, writer, out_queue: asyncio.Queue) -> None:
        async def to_local() -> None:
            while True:
                chunk = await out_queue.get()
                if chunk is None:
                    break
                writer.write(chunk)
                await writer.drain()
            try:
                writer.write_eof()
            except Exception:  # noqa: BLE001
                pass

        async def from_local() -> None:
            while True:
                data = await reader.read(MAX_PAYLOAD)
                if not data:
                    stream.close()
                    break
                if not stream.send_data(data):
                    break
                await stream.wait_writable()

        task_out = asyncio.create_task(to_local())
        task_in = asyncio.create_task(from_local())
        try:
            _done, pending = await asyncio.wait({task_out, task_in},
                                                return_when=asyncio.FIRST_COMPLETED)
            if pending:
                await asyncio.wait(pending, timeout=15.0)
            for task in (task_out, task_in):
                if not task.done():
                    task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):  # noqa: BLE001
                    pass
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass
            if stream.state != "closed":
                stream.abort()
