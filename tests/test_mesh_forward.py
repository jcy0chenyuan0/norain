"""Mesh 阶段 2b：非 TUN 本地 TCP 转发器 + 可靠流（含丢包重传）。"""

import os
import socket
import socketserver
import threading
import time

from norain_core import mesh_protocol as mp

from conftest import free_port
from test_mesh_client import FAST, direct_connected, make_client, make_runtime, wait_for
from test_mesh_server import start_mesh


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data:
                break
            self.request.sendall(data)


class _EchoServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _start_echo():
    server = _EchoServer(("127.0.0.1", 0), _EchoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def _echo_roundtrip(local_port, payload, timeout=25.0):
    sock = socket.create_connection(("127.0.0.1", local_port), timeout=timeout)
    sock.settimeout(timeout)
    received = bytearray()

    def send() -> None:
        try:
            sock.sendall(payload)
        except OSError:
            pass

    sender = threading.Thread(target=send, daemon=True)
    sender.start()
    try:
        while len(received) < len(payload):
            chunk = sock.recv(65536)
            if not chunk:
                break
            received += chunk
    finally:
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        sock.close()
    sender.join(timeout=5.0)
    return bytes(received)


def test_tcp_forwarder_echo_with_stream_retransmit(server, tmp_path):
    svc, cfg, spaths, room_key, port = start_mesh(server, relay_kbps=64)
    echo_server, echo_port = _start_echo()
    local_port = free_port()
    key_file = server.home / "mesh-room.key"
    cfg_a, paths_a = make_client(
        tmp_path, "a", port=port, key_file=key_file, vip="10.66.0.1",
        extra={"forwards": [{"local_port": local_port, "peer": "10.66.0.2",
                             "port": echo_port}]})
    cfg_b, paths_b = make_client(tmp_path, "b", port=port, key_file=key_file)
    rt_a, _ = make_runtime(cfg_a, paths_a)
    rt_b, _ = make_runtime(cfg_b, paths_b)
    try:
        rt_a.start()
        rt_b.start()
        wait_for(lambda: direct_connected(rt_a, rt_b.node_id, rt_b.node_id)
                 and direct_connected(rt_b, rt_a.node_id, rt_a.node_id), what="直连建立")
        wait_for(lambda: rt_a.status().get("forwards"), what="转发监听")
        payload = bytes(range(256)) * 200            # 51,200 字节：需要分多帧 + 窗口
        # 模拟 20% 丢包（每 5 个发出去的流帧丢 1 个），验证重传仍能完整送达
        rt_a.debug_stream_drop_every = 5
        got = _echo_roundtrip(local_port, payload)
        assert got == payload, f"长度 {len(got)} != {len(payload)}"
        rt_a.debug_stream_drop_every = 0
        # 丢包钩子关掉后第二次连接仍正常
        assert _echo_roundtrip(local_port, b"hello-mesh") == b"hello-mesh"
        # 动态转发（mesh share 用）：按需开一个 127.0.0.1:随机端口
        share_port = rt_a.share("10.66.0.2", echo_port)
        assert 0 < share_port < 65536
        assert _echo_roundtrip(share_port, b"shared") == b"shared"
        forwards = rt_a.status()["forwards"]
        assert any(f["local_port"] == local_port for f in forwards)
        assert any(f["local_port"] == share_port for f in forwards)
    finally:
        rt_a.stop()
        rt_b.stop()
        echo_server.shutdown()
        echo_server.server_close()
        svc.stop()
