"""Mesh 阶段 0：协议编解码、握手与会话、加密缓存、身份、配置校验（纯逻辑，无网络）。"""

import os
import struct
import time

import pytest

from norain import model
from norain.mesh import cache, crypto, identity
from norain_core import mesh_crypto as mcr
from norain_core import mesh_protocol as mp
from norain_core.errors import NorainError


def _valid_config(**mesh_over):
    mesh = {
        "enabled": True,
        "room": "0123456789abcdef0123456789abcdef",
        "room_key_ref": "file:/tmp/mesh-room.key",
        "virtual_subnet": "10.66.0.0/24",
    }
    mesh.update(mesh_over)
    return {"schema": 1,
            "proxy": {"server": "example.com", "credential_ref": "file:/tmp/pw"},
            "mesh": mesh}


# ---- 帧 / 端点 / ID -----------------------------------------------------------

def test_frame_roundtrip_and_rejects():
    frame = mp.pack_frame(mp.DATA, 0x1122334455667788, 42, b"hello", flags=1)
    parsed = mp.unpack_frame(frame)
    assert parsed.type == mp.DATA and parsed.session_id == 0x1122334455667788
    assert parsed.counter == 42 and parsed.flags == 1 and parsed.payload == b"hello"
    assert mp.unpack_frame(b"") is None
    bad = bytearray(frame)
    bad[0] = 0
    assert mp.unpack_frame(bytes(bad)) is None
    bad = bytearray(frame)
    bad[3] = 0x77
    assert mp.unpack_frame(bytes(bad)) is None
    with pytest.raises(ValueError):
        mp.pack_frame(mp.DATA, 1, 1, b"x" * (mp.MAX_DATAGRAM - mp.HEADER_LEN + 1))
    with pytest.raises(ValueError):
        mp.pack_frame(0xEE, 1, 1)


def test_endpoint_format_and_parse():
    assert mp.format_endpoint("203.0.113.5", 51820) == "203.0.113.5:51820"
    assert mp.format_endpoint("2001:db8::1", 443) == "[2001:db8::1]:443"
    assert mp.parse_endpoint("203.0.113.5:51820") == ("203.0.113.5", 51820)
    assert mp.parse_endpoint("[2001:db8::1]:443") == ("2001:db8::1", 443)
    for bad in ("example.com:80", "1.2.3.4", "1.2.3.4:0", "1.2.3.4:70000", "[::1]"):
        with pytest.raises(ValueError):
            mp.parse_endpoint(bad)


def test_node_and_room_id_derivation():
    private, public = mcr.x25519_keypair()
    node_id = mp.node_id_from_pubkey(public)
    assert len(node_id) == mp.NODE_ID_LEN and node_id == mp.node_id_from_pubkey(public)
    assert mp.node_id_from_pubkey(mcr.x25519_keypair()[1]) != node_id
    with pytest.raises(ValueError):
        mp.node_id_from_pubkey(b"short")
    room_key = b"\x01" * 32
    assert mp.room_id_from_name(room_key, "mc") == mp.room_id_from_name(room_key, "mc")
    assert len(mp.room_id_from_name(room_key, "mc")) == 32
    assert mp.room_id_from_name(room_key, "mc") != mp.room_id_from_name(b"\x02" * 32, "mc")


# ---- PUNCH / 信令 / 中继 --------------------------------------------------------

def test_punch_pack_open_and_validation():
    room_key = b"\x03" * 32
    a, b = "aaaaaaaaaaaa", "bbbbbbbbbbbb"
    challenge = b"12345678"
    packet = mp.pack_punch(room_key, a, b, 0x55, challenge)
    opened = mp.open_punch(room_key, packet, receiver_id=b)
    assert opened == (a, 0x55, challenge, False)
    ack = mp.pack_punch(room_key, b, a, 0x55, challenge, ack=True)
    assert mp.open_punch(room_key, ack, receiver_id=a) == (b, 0x55, challenge, True)
    # 接收方不匹配 / 房间密钥不对 / 篡改
    assert mp.open_punch(room_key, packet, receiver_id=a) is None
    assert mp.open_punch(b"\x04" * 32, packet, receiver_id=b) is None
    tampered = bytearray(packet)
    tampered[-1] ^= 0xFF
    assert mp.open_punch(room_key, bytes(tampered), receiver_id=b) is None
    assert mp.open_punch(room_key, ack, receiver_id=b) is None


def test_signaling_seal_open_and_expiry():
    room_key = b"\x05" * 32
    now = 1_700_000_000.0
    packet = mp.seal_signaling(room_key, mp.JOIN,
                               {"room": "r" * 32, "node": "n" * 12}, now=now)
    msg_type, body = mp.open_signaling(room_key, packet, now=now + 5)
    assert msg_type == mp.JOIN and body["room"] == "r" * 32 and "mid" in body and "ts" in body
    with pytest.raises(ValueError):
        mp.open_signaling(b"\x06" * 32, packet, now=now + 5)
    with pytest.raises(ValueError):
        mp.open_signaling(room_key, packet, now=now + 2000)
    tampered = bytearray(packet)
    tampered[-1] ^= 1
    with pytest.raises(ValueError):
        mp.open_signaling(room_key, bytes(tampered), now=now + 5)
    with pytest.raises(ValueError):
        mp.open_signaling(room_key, packet[:10], now=now + 5)


def test_relay_wrapper():
    token = b"\x09" * 8
    inner = mp.pack_frame(mp.DATA, 7, 1, b"ciphertext")
    wrapped = mp.pack_relay(token, inner)
    assert mp.unpack_relay(wrapped) == (token, inner)
    assert mp.unpack_relay(b"XX" + wrapped[2:]) is None
    assert mp.unpack_relay(b"NM\x01\x21" + b"\x00" * 8) is None


# ---- 握手与会话 ----------------------------------------------------------------

def _handshake():
    room_key = b"\x07" * 32
    a_priv, a_pub = mcr.x25519_keypair()
    b_priv, b_pub = mcr.x25519_keypair()
    a_id, b_id = mp.node_id_from_pubkey(a_pub), mp.node_id_from_pubkey(b_pub)
    now = 1_700_000_000.0
    hello, a_eph = crypto.build_hello(a_priv, b_pub, 0xABC, initiator_id=a_id,
                                      responder_id=b_id, now=now)
    accepted = crypto.handle_hello(b_priv, b_pub, a_pub, a_id, b_id, hello, now=now)
    assert accepted is not None
    ack, b_session = accepted
    a_session = crypto.handle_hello_ack(a_priv, b_pub, a_id, b_id, 0xABC, a_eph, ack, now=now)
    assert a_session is not None
    return a_session, b_session, (a_priv, a_pub, a_id), (b_priv, b_pub, b_id)


def test_handshake_derives_matching_sessions():
    a_session, b_session, _, _ = _handshake()
    data = crypto.pack_data_payload(mp.PROTO_IPV4, b"\x45" + b"\x00" * 19)
    sealed = a_session.seal(mp.DATA, data)
    ftype, plain = b_session.open(sealed)
    assert ftype == mp.DATA and crypto.unpack_data_payload(plain) == (mp.PROTO_IPV4, data[1:])
    reply = b_session.seal(mp.KEEPALIVE, b"")
    assert a_session.open(reply)[0] == mp.KEEPALIVE


def test_handshake_is_bound_to_identities_and_fresh():
    room_key = b"\x07" * 32
    a_priv, a_pub = mcr.x25519_keypair()
    b_priv, b_pub = mcr.x25519_keypair()
    c_priv, c_pub = mcr.x25519_keypair()
    a_id, b_id = mp.node_id_from_pubkey(a_pub), mp.node_id_from_pubkey(b_pub)
    now = 1_700_000_000.0
    hello, _ = crypto.build_hello(a_priv, b_pub, 1, initiator_id=a_id, responder_id=b_id, now=now)
    # 第三个节点（错公钥）解不开
    assert crypto.handle_hello(c_priv, c_pub, a_pub, a_id, b_id, hello, now=now) is None
    # 时间戳过期
    assert crypto.handle_hello(b_priv, b_pub, a_pub, a_id, b_id, hello, now=now + 1000) is None
    # 发送方 id 不符
    assert crypto.handle_hello(b_priv, b_pub, a_pub, "cccccccccccc", b_id, hello, now=now) is None
    # 篡改
    tampered = bytearray(hello)
    tampered[-1] ^= 1
    assert crypto.handle_hello(b_priv, b_pub, a_pub, a_id, b_id, bytes(tampered), now=now) is None


def test_session_rejects_replay_tamper_and_wrong_session():
    a_session, b_session, _, _ = _handshake()
    first = a_session.seal(mp.DATA, b"one")
    second = a_session.seal(mp.DATA, b"two")
    assert b_session.open(first)[1] == b"one"
    with pytest.raises(ValueError):
        b_session.open(first)                  # 重放
    assert b_session.open(second)[1] == b"two"
    tampered = bytearray(second)
    tampered[-1] ^= 0xFF
    with pytest.raises(ValueError):
        b_session.open(bytes(tampered))
    other = crypto.Session(0xABC, b"\x00" * 32, b"\x00" * 32, initiator=True)
    other._send_key = a_session._send_key
    with pytest.raises(ValueError):
        b_session.open(other.seal(mp.DATA, b"x"))  # counter 从 1 开始但与已见过的重放无关，密钥不同


def test_replay_window():
    window = crypto.ReplayWindow(size=8)
    assert window.check_and_update(1)
    assert not window.check_and_update(1)
    assert window.check_and_update(2)
    assert window.check_and_update(5)                 # 跳号可以
    assert window.check_and_update(4)                 # 窗口内的旧包可以（乱序）
    assert not window.check_and_update(4)
    assert window.check_and_update(13)
    assert not window.check_and_update(5)             # 13-8=5 已出窗口
    assert not window.check_and_update(0)
    assert not window.check_and_update(-1)


def test_payload_protocol_checks():
    assert crypto.unpack_data_payload(crypto.pack_data_payload(mp.PROTO_STREAM, b"abc")) == (mp.PROTO_STREAM, b"abc")
    with pytest.raises(ValueError):
        crypto.pack_data_payload(0x99, b"")
    with pytest.raises(ValueError):
        crypto.unpack_data_payload(b"")
    with pytest.raises(ValueError):
        crypto.unpack_data_payload(b"\x99abc")


# ---- 缓存 ---------------------------------------------------------------------

def _cache_data(now):
    return {"v": 1, "server": "203.0.113.10:8445", "room_id": "r" * 32, "room_epoch": 3,
            "self": {"node_id": "s" * 12, "virtual_ip": "10.66.0.3"},
            "peers": [{"node_id": "p" * 12, "pubkey": "AAAA", "virtual_ip": "10.66.0.1",
                       "endpoints": ["198.51.100.7:51820"], "last_ok": int(now), "rtt_ms": 21}],
            "updated_at": int(now)}


def test_cache_roundtrip_and_auth():
    key = b"\x0a" * 32
    now = 1_700_000_000.0
    blob = cache.encode_cache(key, _cache_data(now), created_at=now)
    assert blob[:4] == b"NMRC"
    decoded = cache.decode_cache(key, blob, now=now + 10)
    assert decoded["room_epoch"] == 3 and decoded["peers"][0]["virtual_ip"] == "10.66.0.1"
    with pytest.raises(cache.CacheInvalid) as err:
        cache.decode_cache(b"\x0b" * 32, blob, now=now + 10)
    assert err.value.reason == "auth"
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(cache.CacheInvalid):
        cache.decode_cache(key, bytes(tampered), now=now + 10)
    tampered = bytearray(blob)
    tampered[8] ^= 1
    with pytest.raises(cache.CacheInvalid):
        cache.decode_cache(key, bytes(tampered), now=now + 10)
    with pytest.raises(cache.CacheInvalid) as err:
        cache.decode_cache(key, blob, now=now + cache.CACHE_TTL + 100)
    assert err.value.reason == "expired"
    with pytest.raises(cache.CacheInvalid) as err:
        cache.decode_cache(key, blob, now=now - 1000)
    assert err.value.reason == "clock"


def test_cache_scope_and_endpoint_ttl():
    now = 1_700_000_000.0
    data = _cache_data(now)
    kwargs = dict(server="203.0.113.10:8445", room_id="r" * 32, room_epoch=3,
                  self_node_id="s" * 12, now=now + 5)
    out, reasons = cache.filter_for_scope(data, **kwargs)
    assert out is not None and reasons == [] and out["peers"][0]["endpoints"]
    for field, reason in (("server", "server"), ("room_id", "room"),
                          ("room_epoch", "epoch"), ("self_node_id", "identity")):
        bad = dict(kwargs)
        bad[field] = "different" if field != "room_epoch" else 99
        out, reasons = cache.filter_for_scope(data, **bad)
        assert out is None and reasons == [reason]
    # 端点过期：peer 保留但端点不再用于缓存探测
    out, reasons = cache.filter_for_scope(data, **{**kwargs, "now": now + 601})
    assert out is not None and "endpoint_expired" in reasons
    assert out["peers"][0]["endpoints"] == []
    # 虚拟 IP 冲突：后者被丢弃
    dup = _cache_data(now)
    dup["peers"].append({**dup["peers"][0], "node_id": "q" * 12})
    out, reasons = cache.filter_for_scope(dup, **kwargs)
    assert len(out["peers"]) == 1 and "peer_conflict" in reasons


def test_cache_store_save_load_clear(tmp_path):
    store = cache.CacheStore(tmp_path)
    key = b"\x0c" * 32
    now = 1_700_000_000.0
    assert store.load(key) is None
    store.save(key, _cache_data(now), now=now)
    assert store.load(key, now=now + 5)["room_epoch"] == 3
    assert store.load(b"\x0d" * 32, now=now + 5) is None       # 换密钥读不出
    if os.name == "posix":
        assert (tmp_path / cache.CACHE_FILE).stat().st_mode & 0o777 == 0o600
    store.clear()
    assert not (tmp_path / cache.CACHE_FILE).exists()


# ---- 身份 ---------------------------------------------------------------------

def test_identity_roundtrip_and_regeneration(tmp_path):
    master = identity.load_or_create_master_key(tmp_path)
    assert len(master) == 32
    assert identity.load_or_create_master_key(tmp_path) == master
    first = identity.load_or_create_identity(tmp_path, master)
    again = identity.load_or_create_identity(tmp_path, master)
    assert again.node_id == first.node_id and again.private_key == first.private_key
    assert mcr.x25519_public(first.private_key) == first.public_key
    assert first.node_id == mp.node_id_from_pubkey(first.public_key)
    if os.name == "posix":
        assert (tmp_path / identity.IDENTITY_FILE).stat().st_mode & 0o777 == 0o600
        assert (tmp_path / identity.KEY_FILE_OTHER).stat().st_mode & 0o777 == 0o600
    # 身份文件被改坏 → 重新生成（新 node_id）
    (tmp_path / identity.IDENTITY_FILE).write_bytes(b"garbage")
    second = identity.load_or_create_identity(tmp_path, master)
    assert second.node_id != first.node_id
    # 换主密钥 → 旧的 identity.bin 解不开 → 新身份
    third = identity.load_or_create_identity(tmp_path, b"\x0e" * 32)
    assert third.node_id != second.node_id


# ---- 客户端配置模型 ------------------------------------------------------------

def test_mesh_disabled_by_default():
    cfg = model.parse({"schema": 1, "proxy": {"server": "example.com", "credential_ref": "file:/tmp/pw"}})
    assert cfg.mesh.enabled is False
    assert cfg.mesh.virtual_subnet == "10.66.0.0/24" and cfg.mesh.mode == "auto"
    assert cfg.mesh.port == 8445 and cfg.mesh.mtu == 1280 and cfg.mesh.relay == "auto"


def test_mesh_config_valid():
    cfg = model.parse(_valid_config(
        virtual_ip="10.66.0.1", https_fallback="https://example.com:2222/tok/mesh/",
        forwards=[{"local_port": 25566, "peer": "10.66.0.1", "port": 54321}]))
    assert cfg.mesh.enabled and cfg.mesh.room == "0123456789abcdef0123456789abcdef"
    assert cfg.mesh.virtual_ip == "10.66.0.1"
    assert cfg.mesh.https_fallback == "https://example.com:2222/tok/mesh"
    assert cfg.mesh.forwards[0].local_port == 25566


@pytest.mark.parametrize("over,field", [
    ({"room": ""}, "mesh.room"),
    ({"room": "xyz"}, "mesh.room"),
    ({"room_key_ref": ""}, "mesh.room_key_ref"),
    ({"virtual_subnet": "10.66.0.0/16"}, "mesh.virtual_subnet"),
    ({"virtual_ip": "10.67.0.5"}, "mesh.virtual_ip"),
    ({"virtual_ip": "10.66.0.255"}, "mesh.virtual_ip"),
    ({"forwards": [{"local_port": 25566, "peer": "10.67.0.1", "port": 1}]}, "mesh.forwards[0].peer"),
    ({"forwards": [{"local_port": 2080, "peer": "10.66.0.1", "port": 1}]}, "mesh.forwards[0].local_port"),
])
def test_mesh_config_rejects_bad_values(over, field):
    with pytest.raises(NorainError) as err:
        model.parse(_valid_config(**over))
    assert any(e.path == field for e in err.value.field_errors), err.value.field_errors


def test_sing_box_tun_excludes_mesh_subnet_only_when_enabled():
    from norain import generate
    base = {"schema": 1, "proxy": {"server": "example.com", "credential_ref": "file:/tmp/pw",
                                   "traffic_mode": "tun"}}
    doc = generate.build(model.parse(base), "pw")
    tun = next(i for i in doc["inbounds"] if i["type"] == "tun")
    assert "route_exclude_address" not in tun
    cfg = model.parse(_valid_config())
    cfg.proxy.traffic_mode = "tun"
    doc = generate.build(cfg, "pw")
    tun = next(i for i in doc["inbounds"] if i["type"] == "tun")
    assert tun["route_exclude_address"] == ["10.66.0.0/24"]


def test_mesh_subnet_conflicts_with_tun_and_fakeip():
    data = _valid_config(virtual_subnet="172.19.0.0/24")
    with pytest.raises(NorainError) as err:
        model.parse(data)
    assert any("tun.address" in e.message for e in err.value.field_errors)
    data = _valid_config(virtual_subnet="198.18.0.0/24")
    data["dns"] = {"fake_ip": True, "mode": "split", "fake_ip_range": "198.18.0.0/15"}
    data["proxy"]["traffic_mode"] = "tun"
    with pytest.raises(NorainError) as err:
        model.parse(data)
    assert any("fake_ip_range" in e.message for e in err.value.field_errors)
