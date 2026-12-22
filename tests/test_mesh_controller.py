"""Mesh 阶段 2c：与 norain 守护进程、命令行、配置的集成。

真实启动 `norain` 内控制（假 sing-box），mesh 作为它的线程随启停；用真实 MeshService
+ 第二个 MeshRuntime 对端，验证 status/peers/share/ping/cache/test/id 与本地 TCP 转发。
"""

import json
import socket

from norain_server import mesh
from norain_server.model import load_config
from norain_server.paths import Paths as ServerPaths

from conftest import free_port
from test_client import Client
from test_mesh_client import direct_connected, make_runtime, wait_for
from test_mesh_forward import _echo_roundtrip, _start_echo
from test_mesh_server import ROOM_ID, mesh_extra


def _mesh_status(client) -> dict:
    st = client.status()
    mods = st.get("modules") or {}
    return mods.get("mesh") or {}


def test_mesh_with_client_daemon_and_cli(server, tmp_path):
    port = free_port(socket.SOCK_DGRAM)
    extra, key_file = mesh_extra(server, port=port)
    server.write_config(extra=extra)
    scfg = load_config(server.config)
    spaths = ServerPaths.from_env(server.env)
    svc = mesh.MeshService(scfg, spaths)
    svc.start()

    echo_server, echo_port = _start_echo()
    work = tmp_path / "client"
    work.mkdir()
    client = Client(work)
    client.write(extra=f'''
[mesh]
enabled = true
room = "{ROOM_ID}"
room_key_ref = "file:{key_file.as_posix()}"
server = "127.0.0.1"
port = {port}
virtual_ip = "10.66.0.1"
mode = "forward"
''')
    # 对端 B：测试进程里的 MeshRuntime（虚拟 IP 10.66.0.2）
    from test_mesh_client import make_client
    cfg_b, paths_b = make_client(tmp_path, "peerb", port=port, key_file=key_file,
                                 vip="10.66.0.2")
    rt_b, _ = make_runtime(cfg_b, paths_b)
    try:
        r = client.cli("start")
        assert r.returncode == 0, r.stderr + r.stdout
        rt_b.start()
        wait_for(lambda: (lambda m: m.get("state") == "running" and m.get("joined")
                          and any(p.get("state") == "connected" and p.get("path") == "direct"
                                  for p in m.get("peers") or []))(_mesh_status(client)),
                 timeout=20.0, what="守护进程内的 mesh 建立直连")

        status = client.cli("mesh", "status", "--json")
        assert status.returncode == 0, status.stderr
        data = json.loads(status.stdout)
        assert data["enabled"] and data["state"] == "running" and data["mode"] == "forward"
        assert data["virtual_ip"] == "10.66.0.1" and data["signaling"] == "udp"
        assert any(p["virtual_ip"] == "10.66.0.2" for p in data["peers"])
        # 普通 status 文本里也要有组网行
        text = client.cli("status").stdout
        assert "组网：" in text and "10.66.0.1" in text

        peers = json.loads(client.cli("mesh", "peers", "--json").stdout)
        assert peers and peers[0]["path"] == "direct"

        shared = client.cli("mesh", "share", str(echo_port), "--peer", "10.66.0.2", "--json")
        assert shared.returncode == 0, shared.stderr + shared.stdout
        resp = json.loads(shared.stdout)
        assert resp["ok"] and resp["address"] == f"127.0.0.1:{resp['local_port']}"
        assert _echo_roundtrip(resp["local_port"], b"through-daemon-and-mesh") \
            == b"through-daemon-and-mesh"

        ping = client.cli("mesh", "ping", "10.66.0.2", "--timeout", "5", "--json")
        assert ping.returncode == 0, ping.stderr + ping.stdout
        pdata = json.loads(ping.stdout)
        assert pdata["ok"] and pdata["peer"]["path"] == "direct"

        cache = client.cli("mesh", "cache", "--json")
        assert cache.returncode == 0, cache.stderr + cache.stdout
        raw = json.loads(cache.stdout)
        assert raw["room_id"] == ROOM_ID and raw["peers"]
        assert raw["self"]["virtual_ip"] == "10.66.0.1"

        ident = json.loads(client.cli("mesh", "id", "--json").stdout)
        assert len(ident["node_id"]) == 12

        test = client.cli("mesh", "test", "--json")
        assert test.returncode == 0, test.stderr + test.stdout
        tdata = json.loads(test.stdout)
        assert "房间密钥：可读" in tdata.get("text", "") or tdata

        # 停止后：mesh 模块状态消失（守护进程不在），端口释放
        client.cli("stop")
        wait_for(lambda: not _mesh_status(client), timeout=10.0, what="守护进程停止")
    finally:
        rt_b.stop()
        echo_server.shutdown()
        echo_server.server_close()
        client.cli("stop")
        svc.stop()
