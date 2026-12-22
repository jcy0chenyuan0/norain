"""Mesh 阶段 1：服务端配置校验、UDP 房间/中继、HTTPS 回源、状态与防火墙端口。"""

import base64
import json
import socket
import urllib.request

import pytest

from norain_core import mesh_crypto as mcr
from norain_core import mesh_protocol as mp
from norain_core.errors import NorainError
from norain_server import mesh, runner, subscription
from norain_server.model import load_config
from norain_server.paths import Paths

from conftest import free_port

ROOM_ID = "a" * 32


def mesh_extra(server, *, port, sub_port=None, relay_kbps=64, max_peers=4, enabled=True):
    key_file = server.home / "mesh-room.key"
    key_file.write_text("mesh-room-secret-material\n", encoding="utf-8")
    key_file.chmod(0o600)
    block = f"""
[mesh]
enabled = {str(enabled).lower()}
listen = "127.0.0.1"
port = {port}
virtual_subnet = "10.66.0.0/24"
heartbeat_timeout_seconds = 30
max_peers_per_room = 8
relay_kbps_per_pair = {relay_kbps}
relay_kbps_per_room = 512
[[mesh.rooms]]
id = "{ROOM_ID}"
key_ref = "file:{key_file.as_posix()}"
max_peers = {max_peers}
relay = true
relay_kbps = {relay_kbps}
"""
    if sub_port is not None:
        block += f'\n[subscription]\nenabled = true\nlisten = "127.0.0.1"\nport = {sub_port}\ntls = false\n'
    return block, key_file


def start_mesh(server, **kw):
    port = free_port(socket.SOCK_DGRAM)
    extra, key_file = mesh_extra(server, port=port, **kw)
    server.write_config(extra=extra)
    cfg = load_config(server.config)
    paths = Paths.from_env(server.env)
    svc = mesh.MeshService(cfg, paths)
    svc.start()
    room_key = mcr.room_key(key_file.read_text(encoding="utf-8").strip().encode("utf-8"), ROOM_ID)
    return svc, cfg, paths, room_key, port


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class Node:
    def __init__(self, room_key: bytes, vip: str = ""):
        self.priv, self.pub = mcr.x25519_keypair()
        self.id = mp.node_id_from_pubkey(self.pub)
        self.room_key = room_key
        self.vip = vip
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.addr = self.sock.getsockname()

    def join_body(self):
        return {"node": self.id, "pk": b64(self.pub), "vip": self.vip, "candidates": []}

    def send(self, addr, msg_type, body):
        self.sock.sendto(mp.seal_signaling(self.room_key, msg_type, body), addr)

    def recv(self, addr=None, timeout=2.0):
        self.sock.settimeout(timeout)
        data, _ = self.sock.recvfrom(4096)
        return mp.open_signaling(self.room_key, data)

    def close(self):
        self.sock.close()


def recv_until(node, wanted, timeout=3.0):
    """收包直到看到 wanted 类型的消息；期间收到别的消息先收着。"""
    seen = []
    import time as _time
    deadline = _time.monotonic() + timeout
    while _time.monotonic() < deadline:
        try:
            msg_type, body = node.recv(timeout=max(0.05, deadline - _time.monotonic()))
        except (socket.timeout, TimeoutError):
            break
        if msg_type == wanted:
            return body
        seen.append(msg_type)
    raise AssertionError(f"没有收到 {wanted:#x}，收到的是 {[hex(x) for x in seen]}")


# ---- 配置校验 -----------------------------------------------------------------

def test_mesh_config_category_errors(server):
    port = free_port(socket.SOCK_DGRAM)
    extra, _ = mesh_extra(server, port=port, enabled=True)
    # 没有房间
    server.write_config(extra=f'[mesh]\nenabled = true\nlisten = "127.0.0.1"\nport = {port}\n')
    with pytest.raises(NorainError) as err:
        load_config(server.config)
    assert any(e.path == "mesh.rooms" for e in err.value.field_errors)
    # 房间 id 格式错
    server.write_config(extra=f'[mesh]\nenabled = true\nlisten = "127.0.0.1"\nport = {port}\n'
                              '[[mesh.rooms]]\nid = "xyz"\nkey_ref = "file:/tmp/k"\n')
    with pytest.raises(NorainError):
        load_config(server.config)
    # key_ref 必须 file:/env:
    server.write_config(extra=f'[mesh]\nenabled = true\nlisten = "127.0.0.1"\nport = {port}\n'
                              f'[[mesh.rooms]]\nid = "{ROOM_ID}"\nkey_ref = "plain-text"\n')
    with pytest.raises(NorainError):
        load_config(server.config)


def test_mesh_config_valid_and_warns_without_subscription(server):
    port = free_port(socket.SOCK_DGRAM)
    extra, _ = mesh_extra(server, port=port)
    server.write_config(extra=extra)
    cfg = load_config(server.config)
    assert cfg.mesh.enabled and len(cfg.mesh.rooms) == 1
    assert cfg.mesh.rooms[0].relay_kbps == 64
    assert any("HTTPS 回源" in w for w in cfg._config_warnings)
    assert ("udp", port, "mesh") in runner.firewall_ports(cfg)
    # 禁用时不放行、不出警告
    extra2, _ = mesh_extra(server, port=port, enabled=False)
    server.write_config(extra=extra2)
    cfg2 = load_config(server.config)
    assert not cfg2.mesh.enabled and ("udp", port, "mesh") not in runner.firewall_ports(cfg2)
    assert not any("HTTPS 回源" in w for w in cfg2._config_warnings)


def test_mesh_port_conflicts_with_hy2(server):
    port = free_port(socket.SOCK_DGRAM)
    extra, _ = mesh_extra(server, port=port)
    text = server.config.read_text(encoding="utf-8").replace(
        f"[protocols.hysteria2]\nenabled = true\nport = {server.hy2_port}",
        f"[protocols.hysteria2]\nenabled = true\nport = {port}")
    server.config.write_text(text, encoding="utf-8")
    server.config.write_text(server.config.read_text(encoding="utf-8") + extra, encoding="utf-8")
    with pytest.raises(NorainError) as err:
        load_config(server.config)
    assert any(e.path == "mesh.port" for e in err.value.field_errors)


# ---- UDP 服务：JOIN / LOOKUP / 状态 ---------------------------------------------

def test_join_lookup_and_punch_notify(server):
    svc, cfg, paths, room_key, port = start_mesh(server)
    addr = ("127.0.0.1", port)
    n1, n2, n3 = Node(room_key, "10.66.0.1"), Node(room_key), Node(room_key)
    try:
        n1.send(addr, mp.JOIN, n1.join_body())
        kind, body = n1.recv(addr)
        assert kind == mp.JOIN_OK and body["self"]["vip"] == "10.66.0.1"
        assert body["epoch"] == 1 and body["relay"] is True
        n2.send(addr, mp.JOIN, n2.join_body())
        kind, body2 = n2.recv(addr)
        assert kind == mp.JOIN_OK and body2["self"]["vip"] == "10.66.0.2"
        peers = {p["node"]: p for p in body2["peers"]}
        assert set(peers) == {n1.id}
        assert peers[n1.id]["vip"] == "10.66.0.1"
        assert mp.format_endpoint(*n1.addr) in peers[n1.id]["eps"]

        # room_full：max_peers = 4，但测试里先手动塞满到 4（更快）——加入 n3 之前只有 2 个
        # 让第 3 个成功，检查分配 .3
        n3.send(addr, mp.JOIN, n3.join_body())
        kind, body3 = n3.recv(addr)
        assert body3["self"]["vip"] == "10.66.0.3"

        # LOOKUP 指定 peer → 目标收到 PUNCH_NOTIFY（UDP 直发，因为已经观察过端点）
        state = svc.status()
        room = state["rooms"][0]
        assert len(room["peers"]) == 3
        n1.send(addr, mp.LOOKUP, {"node": n1.id, "peer": n2.id, "epoch": body["epoch"]})
        lookup = recv_until(n1, mp.JOIN_OK)
        assert len(lookup["peers"]) == 2
        sig = recv_until(n2, mp.PUNCH_NOTIFY)
        assert sig["from"] == n1.id and sig["vip"] == "10.66.0.1"
        assert mp.format_endpoint(*n1.addr) in sig["endpoints"]
        assert sig["pk"] == b64(n1.pub)

        # 端点探测
        n1.send(addr, mp.ENDPOINT_PROBE, {"node": n1.id})
        ep = recv_until(n1, mp.ENDPOINT_REPORT)
        assert ep["ep"] == mp.format_endpoint(*n1.addr)
    finally:
        for node in (n1, n2, n3):
            node.close()
        svc.stop()


def test_room_full_and_auth_failures(server):
    svc, cfg, paths, room_key, port = start_mesh(server, max_peers=2)
    addr = ("127.0.0.1", port)
    nodes = [Node(room_key) for _ in range(3)]
    try:
        for node in nodes[:2]:
            node.send(addr, mp.JOIN, node.join_body())
            assert node.recv(addr)[0] == mp.JOIN_OK
        nodes[2].send(addr, mp.JOIN, nodes[2].join_body())
        kind, body = nodes[2].recv(addr)
        assert kind == mp.SIG_ERROR and body["code"] == "room_full"
        # 密钥不对：静默丢弃（不回任何东西）
        wrong = Node(b"\x00" * 32)
        wrong.send(addr, mp.JOIN, wrong.join_body())
        with pytest.raises((socket.timeout, TimeoutError)):
            wrong.recv(timeout=0.4)
        wrong.close()
        # node_id 与公钥不匹配
        bad = Node(room_key)
        bad.send(addr, mp.JOIN, {"node": "zzzzzzzzzzzz", "pk": b64(bad.pub), "vip": ""})
        kind, body = bad.recv(addr)
        assert kind == mp.SIG_ERROR and body["code"] == "bad_node"
        bad.close()
        # 未 JOIN 直接心跳
        stranger = Node(room_key)
        stranger.send(addr, mp.HEARTBEAT, {"node": stranger.id, "epoch": 1, "version": 0})
        kind, body = stranger.recv(addr)
        assert kind == mp.SIG_ERROR and body["code"] == "not_joined"
        stranger.close()
    finally:
        for node in nodes:
            node.close()
        svc.stop()


def test_heartbeat_delta_and_epoch_resync(server):
    svc, cfg, paths, room_key, port = start_mesh(server)
    addr = ("127.0.0.1", port)
    n1, n2 = Node(room_key), Node(room_key)
    try:
        n1.send(addr, mp.JOIN, n1.join_body())
        joined = recv_until(n1, mp.JOIN_OK)
        n1.send(addr, mp.HEARTBEAT, {"node": n1.id, "epoch": joined["epoch"],
                                     "version": 0})
        hb = recv_until(n1, mp.HEARTBEAT_OK)
        assert "peers" in hb
        version = hb["version"]
        n1.send(addr, mp.HEARTBEAT, {"node": n1.id, "epoch": joined["epoch"], "version": version})
        hb2 = recv_until(n1, mp.HEARTBEAT_OK)
        assert "peers" not in hb2 and hb2["version"] == version
        # 新 peer 加入：服务器主动在 UDP 上推一份新 peer 列表（版本变化）
        n2.send(addr, mp.JOIN, n2.join_body())
        recv_until(n2, mp.JOIN_OK)
        hb3 = recv_until(n1, mp.HEARTBEAT_OK)
        assert "peers" in hb3 and hb3["version"] > version
        assert hb3["peers"][0]["node"] == n2.id
        # epoch 不对 → 回 JOIN_OK 让客户端重新同步
        n1.send(addr, mp.HEARTBEAT, {"node": n1.id, "epoch": 999, "version": 0})
        resync = recv_until(n1, mp.JOIN_OK)
        assert resync["epoch"] == joined["epoch"]
        # 重启服务：epoch + 1
        svc.stop()
        svc2 = mesh.MeshService(cfg, paths)
        assert svc2.status()["rooms"][0]["epoch"] == joined["epoch"] + 1
        svc2.start()
        svc = svc2
    finally:
        n1.close()
        n2.close()
        svc.stop()


# ---- 中继与限速 ---------------------------------------------------------------

def test_relay_open_forward_and_rate_limit(server):
    svc, cfg, paths, room_key, port = start_mesh(server, relay_kbps=64)
    addr = ("127.0.0.1", port)
    n1, n2 = Node(room_key), Node(room_key)
    try:
        n1.send(addr, mp.JOIN, n1.join_body())
        recv_until(n1, mp.JOIN_OK)
        n2.send(addr, mp.JOIN, n2.join_body())
        recv_until(n2, mp.JOIN_OK)
        session = 0x1234
        n1.send(addr, mp.RELAY_OPEN, {"node": n1.id, "peer": n2.id, "session": session})
        opened = recv_until(n1, mp.RELAY_OPEN_OK)
        assert opened["peer"] == n2.id and opened["session"] == session
        assert opened["kbps"] == 64 and opened["expires"] == mesh.RELAY_TTL
        token_1 = base64.b64decode(opened["token"])
        note = recv_until(n2, mp.RELAY_OPEN_OK)
        assert note["peer"] == n1.id
        token_2 = base64.b64decode(note["token"])
        assert token_1 != token_2

        # n1 → 服务器 → n2：服务器原样转发内层端到端帧
        inner = mp.pack_frame(mp.DATA, 0x77, 1, b"encrypted-payload")
        n1.sock.sendto(mp.pack_relay(token_1, inner), addr)
        n2.sock.settimeout(2)
        data, _ = n2.sock.recvfrom(4096)
        assert data == inner
        # 反向
        inner2 = mp.pack_frame(mp.DATA, 0x77, 1, b"reply-payload")
        n2.sock.sendto(mp.pack_relay(token_2, inner2), addr)
        data, _ = n1.sock.recvfrom(4096)
        assert data == inner2

        # 限速：64 kbps = 8000 B/s，burst 8000 字节；连发 12 个 1000 字节载荷的帧
        big = mp.pack_frame(mp.DATA, 0x77, 2, b"x" * 1000)     # 1024 字节
        for index in range(12):
            n1.sock.sendto(mp.pack_relay(token_1, big), addr)
        n2.sock.settimeout(0.4)
        got = 0
        while True:
            try:
                n2.sock.recvfrom(4096)
                got += 1
            except (socket.timeout, TimeoutError):
                break
        assert 4 <= got <= 9, got                                 # 超过桶容量的被丢
        # 伪造令牌/坏内层不转发
        unknown = mp.pack_relay(b"\x01" * 8, inner)
        n1.sock.sendto(unknown, addr)
        bad_inner = mp.pack_relay(token_2, b"not-a-frame")
        n2.sock.sendto(bad_inner, addr)
        n1.sock.settimeout(0.3)
        with pytest.raises((socket.timeout, TimeoutError)):
            n1.sock.recvfrom(4096)
        stat = svc.status()
        assert stat["relay_sessions"] == 2
        n1.send(addr, mp.RELAY_CLOSE, {"node": n1.id, "peer": n2.id, "session": session})
        recv_until(n1, mp.RELAY_CLOSE)
        assert svc.status()["relay_sessions"] == 0
    finally:
        n1.close()
        n2.close()
        svc.stop()


def test_relay_disabled(server):
    port = free_port(socket.SOCK_DGRAM)
    extra, _ = mesh_extra(server, port=port)
    extra = extra.replace("relay = true", "relay = false")
    server.write_config(extra=extra)
    cfg = load_config(server.config)
    paths = Paths.from_env(server.env)
    room_key = mcr.room_key(b"mesh-room-secret-material", ROOM_ID)
    svc = mesh.MeshService(cfg, paths)
    svc.start()
    addr = ("127.0.0.1", port)
    n1, n2 = Node(room_key), Node(room_key)
    try:
        for node in (n1, n2):
            node.send(addr, mp.JOIN, node.join_body())
            recv_until(node, mp.JOIN_OK)
        n1.send(addr, mp.RELAY_OPEN, {"node": n1.id, "peer": n2.id, "session": 1})
        body = recv_until(n1, mp.SIG_ERROR)
        assert body["code"] == "relay_disabled"
    finally:
        n1.close()
        n2.close()
        svc.stop()


# ---- HTTPS 回源 ---------------------------------------------------------------

def test_http_rpc_and_events(server):
    svc, cfg, paths, room_key, port = start_mesh(server, sub_port=None)
    n1 = Node(room_key)
    try:
        # 走 HTTP：没有 UDP 源地址 → 不记录 observed（但仍是房间成员）
        join = mp.seal_signaling(room_key, mp.JOIN, n1.join_body())
        reply_blob = svc.http_rpc(ROOM_ID, join)
        assert reply_blob is not None
        kind, joined = mp.open_signaling(room_key, reply_blob)
        assert kind == mp.JOIN_OK and joined["self"]["vip"] == "10.66.0.1"
        # 事件：先拿当前 cursor（不重放历史）
        ev = svc.http_events(ROOM_ID, n1.id, None, 0)
        assert ev == {"cursor": ev["cursor"], "events": []}
        cursor = ev["cursor"]
        # 另一个 peer 用 UDP JOIN 后 LOOKUP n1 → n1 的事件队列里出现 PUNCH_NOTIFY
        n2 = Node(room_key)
        svc2_addr = ("127.0.0.1", port)
        n2.send(svc2_addr, mp.JOIN, n2.join_body())
        n2.recv(svc2_addr)
        n2.send(svc2_addr, mp.LOOKUP, {"node": n2.id, "peer": n1.id, "epoch": joined["epoch"]})
        n2.recv(svc2_addr)
        ev = svc.http_events(ROOM_ID, n1.id, cursor, 2.0)
        assert ev["cursor"] > cursor and len(ev["events"]) >= 1
        notices = []
        for encoded in ev["events"]:
            kind, body = mp.open_signaling(room_key, base64.b64decode(encoded))
            if kind == mp.PUNCH_NOTIFY:
                notices.append(body)
        assert notices and notices[0]["from"] == n2.id
        # 队列里同时有 peer 列表变化事件（JOIN 引起）也正常
        # 长轮询超时返回空
        ev2 = svc.http_events(ROOM_ID, n1.id, ev["cursor"], 0.2)
        assert ev2["events"] == [] and ev2["cursor"] == ev["cursor"]
        # 未知房间
        assert svc.http_rpc("f" * 32, join) is None
        assert svc.http_events("f" * 32, n1.id, None, 0) is None
        n2.close()
    finally:
        n1.close()
        svc.stop()


def test_subscription_server_exposes_mesh_routes(server):
    sub_port = free_port()
    svc, cfg, paths, room_key, port = start_mesh(server, sub_port=sub_port)
    sub = subscription.Server(paths, cfg, mesh=svc)
    sub.start()
    n1 = Node(room_key)
    try:
        token = subscription.ensure_token(paths)
        base = f"http://127.0.0.1:{sub_port}/{token}/mesh/{ROOM_ID}"
        join = mp.seal_signaling(room_key, mp.JOIN, n1.join_body())
        request = urllib.request.Request(f"{base}/rpc", data=join, method="POST")
        with urllib.request.urlopen(request, timeout=10) as resp:
            assert resp.status == 200 and resp.headers["Content-Type"] == "application/octet-stream"
            reply = mp.open_signaling(room_key, resp.read())
        assert reply[0] == mp.JOIN_OK and reply[1]["self"]["vip"] == "10.66.0.1"
        with urllib.request.urlopen(f"{base}/events?node={n1.id}&wait=0", timeout=10) as resp:
            data = json.loads(resp.read())
        assert data["events"] == [] and "cursor" in data
        # 错 token → 404（不泄露信息）
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(urllib.request.Request(
                f"http://127.0.0.1:{sub_port}/{'0' * 32}/mesh/{ROOM_ID}/rpc", data=join,
                method="POST"), timeout=10)
        assert err.value.code == 404
        err.value.close()
        # 旧订阅路径仍然可用
        sub_file = f"http://127.0.0.1:{sub_port}/{token}/mihomo.yaml"
        with urllib.request.urlopen(sub_file, timeout=10) as resp:
            assert b"proxies:" in resp.read()
    finally:
        sub.stop()
        n1.close()
        svc.stop()


# ---- CLI / 状态 ---------------------------------------------------------------

def test_cli_mesh_status_disabled_and_enabled(server):
    proc = server.cli("mesh", "status", "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["enabled"] is False and data["live"] is None
    port = free_port(socket.SOCK_DGRAM)
    extra, _ = mesh_extra(server, port=port, sub_port=free_port())
    server.write_config(extra=extra)
    proc = server.cli("mesh", "status", "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["enabled"] is True and data["rooms"][0]["id"] == ROOM_ID
    assert data["port"] == port
    st = server.status()
    assert st["mesh"]["enabled"] is True and st["mesh"]["rooms"][0]["id"] == ROOM_ID
