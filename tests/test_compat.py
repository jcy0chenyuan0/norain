"""与其他代理 / 加速器共存（0.2.6）。

三块内容各自验证：
  1. 检测：只读地认出别的 TUN、它的地址冲突、加速器进程、本地端口、系统代理；
  2. 生成：进程直连（只在 tun）、服务器直连（SSH 不回环）、Steam 直连 / 社区代理的
     路由与 DNS 成对出现；
  3. 配置：进程名的清理与校验、detect 开关。

不碰真实系统：psutil / 注册表 / 网络接口全部用替身。
"""

import json

import pytest

from norain import cli, compat, generate, model
from norain.paths import Paths

CFG = """
schema = 1
[proxy]
server = "47.89.152.13"
credential_ref = "env:NORAIN_TEST_PW"
traffic_mode = "tun"
[compat]
direct_processes = ["FlClash.exe", "FlClashCore.exe"]
"""


@pytest.fixture
def cfg(tmp_path):
    path = tmp_path / "cfg.toml"
    path.write_text(CFG, encoding="utf-8")
    return model.load_config(path)


def _patch(monkeypatch, *, interfaces, processes=None, listeners=None, system_proxy=None):
    monkeypatch.setattr(compat, "_interfaces", lambda: interfaces)
    monkeypatch.setattr(compat, "_processes", lambda: processes if processes is not None else {})
    monkeypatch.setattr(compat, "_listeners", lambda: listeners if listeners is not None else [])
    monkeypatch.setattr(compat, "_system_proxy", lambda: system_proxy)


# ---- 1. 检测 ------------------------------------------------------------------

def test_detects_other_tun_with_same_address_and_system_proxy(cfg, monkeypatch):
    _patch(
        monkeypatch,
        interfaces=[
            {"name": "norain0", "description": "sing-tun Tunnel",
             "addresses": ["172.19.0.1", "fdfe:dcba:9876::1"]},
            {"name": "Tidal", "description": "", "addresses": ["fdfe:dcba:9876::1", "192.0.2.40"]},
            {"name": "WLAN", "description": "Realtek Wi-Fi", "addresses": ["10.0.0.2"]},
        ],
        processes={100: "FlClashHelperService.exe", 200: "explorer.exe"},
        listeners=[{"address": "127.0.0.1", "port": 7890, "pid": 100}],
        system_proxy={"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890"},
    )
    detected = compat.detect(cfg)
    assert [item["name"] for item in detected["other_tun"]] == ["Tidal"]
    assert detected["other_tun"][0]["same_address"] == ["fdfe:dcba:9876::1"]
    kinds = {item["kind"] for item in detected["conflicts"]}
    assert kinds == {"tun_address", "system_proxy"}
    assert detected["system_proxy"] == {"enabled": True, "server": "127.0.0.1:7890",
                                        "port": 7890, "is_norain": False}
    assert [item["process"] for item in detected["listeners"]] == ["FlClashHelperService.exe"]
    # helper 服务认识但不在 direct_processes 里：看见它，但不声称已放行
    assert [item["name"] for item in detected["processes"]] == ["FlClashHelperService.exe"]
    assert detected["bypass"]["running"] == []
    text = compat.report_text(detected)
    assert "Tidal" in text and "需要处理" in text and "norain config set tun.address" in text


def test_no_conflict_on_clean_machine(cfg, monkeypatch):
    _patch(monkeypatch,
           interfaces=[{"name": "norain0", "description": "sing-tun Tunnel",
                        "addresses": ["172.19.0.1"]},
                       {"name": "WLAN", "description": "Realtek Wi-Fi", "addresses": ["10.0.0.2"]}],
           processes={1: "explorer.exe", 2: "FlClash.exe"},
           listeners=[{"address": "127.0.0.1", "port": 1082, "pid": 2}])
    detected = compat.detect(cfg)
    assert detected["other_tun"] == [] and detected["conflicts"] == []
    # 配置里写了 FlClash.exe，但当前没有它的监听端口；进程本身被发现并算作放行
    assert [item["name"] for item in detected["bypass"]["running"]] == ["FlClash.exe"]
    assert "没有发现需要处理的冲突" in compat.report_text(detected)


def test_other_tun_without_address_collision_still_warns(cfg, monkeypatch):
    _patch(monkeypatch,
           interfaces=[{"name": "norain0", "description": "sing-tun Tunnel",
                        "addresses": ["172.19.0.1"]},
                       {"name": "Clash", "description": "wintun", "addresses": ["172.20.0.1"]}])
    detected = compat.detect(cfg)
    assert detected["other_tun"][0]["same_address"] == []
    assert [item["kind"] for item in detected["conflicts"]] == ["tun_adapter"]
    assert "两个 auto_route TUN" in detected["conflicts"][0]["message"]


def test_tun_hint_ignores_windows_pseudo_interfaces(cfg, monkeypatch):
    _patch(monkeypatch,
           interfaces=[{"name": "norain0", "description": "sing-tun Tunnel",
                        "addresses": ["172.19.0.1"]},
                       {"name": "Teredo Tunneling Pseudo-Interface", "description": "", "addresses": []},
                       {"name": "WAN Miniport (L2TP)", "description": "", "addresses": []},
                       {"name": "本地连接* 8", "description": "WAN Miniport (Network Monitor)",
                        "addresses": []}])
    assert compat.detect(cfg)["other_tun"] == []


def test_detection_disabled_does_not_probe(cfg, monkeypatch):
    cfg = cfg.model_copy(deep=True)
    cfg.compat.detect = False

    def boom():
        raise AssertionError("关闭检测时不应读任何系统信息")

    monkeypatch.setattr(compat, "_interfaces", boom)
    monkeypatch.setattr(compat, "_processes", boom)
    monkeypatch.setattr(compat, "_listeners", boom)
    monkeypatch.setattr(compat, "_system_proxy", boom)
    detected = compat.detect(cfg)
    assert detected["enabled"] is False and detected["conflicts"] == []
    assert compat.warnings(cfg) == []
    assert "检测已关闭" in compat.report_text(detected)


def test_bypass_note_outside_tun(cfg, monkeypatch):
    cfg = cfg.model_copy(deep=True)
    cfg.proxy.traffic_mode = "mixed"
    _patch(monkeypatch, interfaces=[])
    detected = compat.detect(cfg)
    assert detected["bypass"]["applied"] is False
    assert "只在 tun 模式下放行" in detected["bypass"]["note"]


def test_other_tun_outside_tun_mode_is_only_info(cfg, monkeypatch):
    cfg = cfg.model_copy(deep=True)
    cfg.proxy.traffic_mode = "mixed"
    _patch(monkeypatch,
           interfaces=[{"name": "Tidal", "description": "", "addresses": ["fdfe:dcba:9876::1"]}])
    detected = compat.detect(cfg)
    assert [item["severity"] for item in detected["conflicts"]] == ["info"]
    assert detected["other_tun"][0]["name"] == "Tidal"


def test_fake_ip_overlap_is_noted(cfg, monkeypatch):
    cfg = cfg.model_copy(deep=True)
    cfg.dns.fake_ip = True
    _patch(monkeypatch,
           interfaces=[{"name": "Tidal", "description": "Tidal", "addresses": ["172.20.0.1"]}])
    detected = compat.detect(cfg)
    assert "fake_ip_overlap" in {item["kind"] for item in detected["conflicts"]}


def test_proxy_port_parsing():
    assert compat._proxy_port("127.0.0.1:7890") == 7890
    assert compat._proxy_port("http://127.0.0.1:7890") == 7890
    assert compat._proxy_port("http=127.0.0.1:7890;https=127.0.0.1:7890") == 7890
    assert compat._proxy_port("") is None
    assert compat._proxy_port("not-a-proxy") is None


def test_start_warnings_keep_only_warnings(cfg, monkeypatch):
    monkeypatch.setattr(compat, "detect", lambda c: {
        "enabled": True, "conflicts": [
            {"kind": "tun_adapter", "severity": "warning", "message": "警告一条", "fix": "x"},
            {"kind": "system_proxy", "severity": "info", "message": "提示一条", "fix": "y"},
        ]})
    assert compat.warnings(cfg) == ["警告一条"]


# ---- 2. 生成的规则 -------------------------------------------------------------

def test_server_direct_ip(cfg):
    rules = generate.build(cfg, "pw")["route"]["rules"]
    assert {"ip_cidr": ["47.89.152.13"], "action": "route", "outbound": "direct"} in rules


def test_server_direct_domain_uses_resolved_ips(tmp_path):
    cfg = model.parse({"proxy": {"server": "proxy.example.test", "credential_ref": "env:X",
                                 "traffic_mode": "tun"}})
    rules = generate.build(cfg, "pw", server_ips=["203.0.113.5", "2001:db8::5"])["route"]["rules"]
    rule = next(item for item in rules if item.get("domain") == ["proxy.example.test"])
    assert rule["outbound"] == "direct"
    assert rule["ip_cidr"] == ["2001:db8::5", "203.0.113.5"]   # SSH 连的是 IP，必须写出 ip_cidr


def test_server_direct_can_be_disabled(cfg):
    cfg = cfg.model_copy(deep=True)
    cfg.routing.server_direct = False
    rules = generate.build(cfg, "pw")["route"]["rules"]
    assert not any(item.get("ip_cidr") == ["47.89.152.13"] for item in rules)


def test_process_rule_only_in_tun(cfg):
    tun_rules = generate.build(cfg, "pw")["route"]["rules"]
    process = next(item for item in tun_rules if "process_name" in item)
    assert process == {"process_name": ["FlClash.exe", "FlClashCore.exe"],
                       "action": "route", "outbound": "direct"}

    cfg = cfg.model_copy(deep=True)
    cfg.proxy.traffic_mode = "mixed"
    assert not any("process_name" in item for item in generate.build(cfg, "pw")["route"]["rules"])


def test_steam_routes_and_dns_are_paired(cfg):
    doc = generate.build(cfg, "pw")
    rules = doc["route"]["rules"]
    community = next(item for item in rules
                     if "steamcommunity.com" in item.get("domain_suffix", []))
    direct = next(item for item in rules
                  if "steamcontent.com" in item.get("domain_suffix", []))
    assert community["outbound"] == "proxy" and direct["outbound"] == "direct"
    assert rules.index(community) < rules.index(direct)   # 社区图片在 steamstatic.com 父域下，先命中代理

    dns = doc["dns"]["rules"]
    assert any(item.get("server") == "dns-proxy" and "steamcommunity.com" in item.get("domain_suffix", [])
               for item in dns)
    assert any(item.get("server") == "dns-direct" and "steamcontent.com" in item.get("domain_suffix", [])
               for item in dns)


def test_steam_policy_can_be_disabled(cfg):
    cfg = cfg.model_copy(deep=True)
    cfg.routing.steam_direct = False
    doc = generate.build(cfg, "pw")
    assert not any("steamcontent.com" in item.get("domain_suffix", []) for item in doc["route"]["rules"])
    assert not any("steamcontent.com" in item.get("domain_suffix", []) for item in doc["dns"]["rules"])


def test_cli_compat_json(tmp_path, monkeypatch, capsys):
    config = tmp_path / "cfg.toml"
    config.write_text(CFG, encoding="utf-8")
    paths = Paths(home=tmp_path, config=config, state=tmp_path / "state",
                  log_dir=tmp_path / "log", log_dir_from_env=False, singbox=None, platform="nt")
    monkeypatch.setattr(cli.Paths, "from_env", classmethod(lambda cls, env=None: paths))
    _patch(monkeypatch,
           interfaces=[{"name": "norain0", "description": "sing-tun Tunnel", "addresses": ["172.19.0.1"]},
                       {"name": "Tidal", "description": "Tidal", "addresses": ["fdfe:dcba:9876::1"]}])
    code = cli.main(["compat", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["other_tun"][0]["name"] == "Tidal"
    assert payload["conflicts"][0]["kind"] == "tun_address"


# ---- 3. 配置校验 ---------------------------------------------------------------

def test_process_names_are_trimmed_and_deduplicated():
    cfg = model.parse({"proxy": {"server": "203.0.113.1", "credential_ref": "env:X"},
                       "compat": {"direct_processes": ["  FlClash.exe  ", "FlClash.exe", "clash"]}})
    assert cfg.compat.direct_processes == ["FlClash.exe", "clash"]


def test_process_path_is_rejected():
    from norain_core.errors import EXIT_CONFIG, NorainError

    with pytest.raises(NorainError) as exc:
        model.parse({"proxy": {"server": "203.0.113.1", "credential_ref": "env:X"},
                     "compat": {"direct_processes": ["C:\\Program Files\\x\\a.exe"]}})
    assert exc.value.exit_code == EXIT_CONFIG
    assert "只写进程名" in exc.value.field_errors[0].message


def test_compat_defaults_are_filled(tmp_path):
    cfg = model.parse({"proxy": {"server": "203.0.113.1", "credential_ref": "env:X"}})
    assert "FlClash.exe" in cfg.compat.direct_processes
    assert cfg.compat.detect is True
    assert cfg.routing.server_direct is True and cfg.routing.steam_direct is True
