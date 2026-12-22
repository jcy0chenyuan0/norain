"""VPN（PPTP / L2TP）配置段、渲染、状态。真实系统命令在测试里被 NORAIN_NO_SYSTEM_CHANGES 拦住。"""

import json

import pytest

from norain_core.errors import NorainError
from norain_server import runner, vpn
from norain_server.model import load_config

from conftest import PASSWORD


def cfg_of(env):
    return load_config(env.config)


VPN_BLOCK = """
[vpn]
enabled = true
[vpn.l2tp]
enabled = true
address = "10.90.0.0/24"
psk = "test-psk-12345678"
[vpn.pptp]
enabled = true
address = "10.91.0.0/24"
"""


def test_disabled_by_default(server):
    cfg = cfg_of(server)
    assert cfg.vpn.enabled is False
    assert vpn.firewall_ports(cfg) == []
    assert vpn.status(cfg) == {"enabled": False}


def test_apply_is_a_noop_when_disabled(server):
    """可选功能：没启用时不能碰任何系统状态（不写文件、不配 NAT、不启服务）。"""
    from norain_server.paths import Paths

    cfg = cfg_of(server)
    paths = Paths.from_env(server.env)
    assert vpn.apply(cfg, paths) == {"enabled": False}
    assert not (paths.state / "vpn-state.json").exists()


def test_l2tp_requires_psk(server):
    server.write_config(extra="""
[vpn]
enabled = true
[vpn.l2tp]
enabled = true
[vpn.pptp]
enabled = false
""")
    with pytest.raises(NorainError) as err:
        cfg_of(server)
    assert any(f.path == "vpn.l2tp.psk" for f in err.value.field_errors)


def test_short_psk_rejected(server):
    server.write_config(extra="""
[vpn]
enabled = true
[vpn.l2tp]
psk = "short"
[vpn.pptp]
enabled = false
""")
    with pytest.raises(NorainError):
        cfg_of(server)


def test_pools_must_not_overlap(server):
    server.write_config(extra="""
[vpn]
enabled = true
[vpn.l2tp]
psk = "test-psk-12345678"
[vpn.pptp]
address = "10.90.0.0/24"
""")
    with pytest.raises(NorainError) as err:
        cfg_of(server)
    assert any(f.path == "vpn.pptp.address" for f in err.value.field_errors)


def test_small_pool_rejected(server):
    server.write_config(extra="""
[vpn]
enabled = true
[vpn.l2tp]
address = "10.90.0.0/30"
psk = "test-psk-12345678"
[vpn.pptp]
enabled = false
""")
    with pytest.raises(NorainError):
        cfg_of(server)


def test_users_validation(server):
    server.write_config(extra=VPN_BLOCK + '[[vpn.users]]\nname = "bad name"\npassword = "x"\n')
    with pytest.raises(NorainError):
        cfg_of(server)
    server.write_config(extra=VPN_BLOCK + '[[vpn.users]]\nname = "a"\npassword = "x"\n'
                                           '[[vpn.users]]\nname = "a"\npassword = "y"\n')
    with pytest.raises(NorainError) as err:
        cfg_of(server)
    assert any("用户名重复" in f.message for f in err.value.field_errors)
    server.write_config(extra=VPN_BLOCK + '[[vpn.users]]\nname = "a"\n')
    with pytest.raises(NorainError) as err:
        cfg_of(server)
    assert any(f.path.endswith("password") for f in err.value.field_errors)


def test_render_l2tp_and_pptp(server):
    server.write_config(extra=VPN_BLOCK)
    cfg = cfg_of(server)
    files = vpn.render(cfg, PASSWORD)
    ipsec = files[vpn.IPSEC_CONF]
    assert "ikev2=never" in ipsec and "encapsulation=yes" in ipsec
    assert "ikev1-policy=accept" in ipsec          # libreswan 4.14+ 默认 drop，必须显式 accept
    assert "leftprotoport=17/1701" in ipsec and "conn l2tp-psk" in ipsec
    assert "test-psk-12345678" in files[vpn.IPSEC_SECRETS]
    chap = files[vpn.PPP_CHAP]
    assert f"norain l2tpd {PASSWORD} *" in chap
    assert f"norain pptpd {PASSWORD} *" in chap
    xl2 = files[vpn.XL2TPD_CONF]
    # xl2tpd 的解析器不允许任何节之前出现注释：文件必须以 [global] 开头
    assert xl2.startswith("[global]")
    assert "ip range = 10.90.0.2-10.90.0.254" in xl2 and "local ip = 10.90.0.1" in xl2
    assert "require chap = yes" in xl2
    pptp = files[vpn.PPTpD_CONF]
    assert "localip 10.91.0.1" in pptp and "remoteip 10.91.0.2-254" in pptp
    assert "logwtmp" not in pptp          # 否则 pptpd 会要求不存在的 pptpd-logwtmp.so 插件
    assert "require-mppe-128" in files[vpn.PPP_PPTPD]
    assert "ExecStart=/usr/sbin/pptpd -f" in files[vpn.PPTpD_UNIT]
    assert "net.ipv4.ip_forward=1" in files[vpn.SYSCTL_FILE]


def test_explicit_users_replace_default(server):
    server.write_config(extra=VPN_BLOCK
                        + '[[vpn.users]]\nname = "phone"\npassword = "phone-pass-1"\n'
                          '[[vpn.users]]\nname = "laptop"\npassword_ref = "file:'
                        + server.secret.as_posix() + '"\n')
    cfg = cfg_of(server)
    files = vpn.render(cfg, "server-secret")
    chap = files[vpn.PPP_CHAP]
    assert "phone l2tpd phone-pass-1 *" in chap
    assert f"laptop l2tpd {PASSWORD} *" in chap
    assert "norain l2tpd" not in chap
    entries = vpn.show(cfg, "server-secret")
    names = {(e["protocol"], e["username"]) for e in entries}
    assert names == {("l2tp", "phone"), ("pptp", "phone"), ("l2tp", "laptop"), ("pptp", "laptop")}


def test_show_contains_everything_the_phone_form_needs(server):
    server.write_config(extra=VPN_BLOCK)
    cfg = cfg_of(server)
    entries = vpn.show(cfg, PASSWORD)
    l2tp = [e for e in entries if e["protocol"] == "l2tp"][0]
    pptp = [e for e in entries if e["protocol"] == "pptp"][0]
    assert l2tp["type"] == "L2TP/IPSec PSK"
    assert l2tp["server"] == "example.test" and l2tp["username"] == "norain"
    assert l2tp["password"] == PASSWORD and l2tp["psk"] == "test-psk-12345678"
    assert pptp["type"] == "PPTP" and "psk" not in pptp


def test_only_one_protocol_enabled(server):
    server.write_config(extra="""
[vpn]
enabled = true
[vpn.l2tp]
enabled = true
psk = "test-psk-12345678"
[vpn.pptp]
enabled = false
""")
    cfg = cfg_of(server)
    files = vpn.render(cfg, PASSWORD)
    assert vpn.IPSEC_CONF in files and vpn.XL2TPD_CONF in files
    assert vpn.PPTpD_CONF not in files and vpn.PPTpD_UNIT not in files
    assert all(" pptpd " not in line for line in files[vpn.PPP_CHAP].splitlines())
    assert vpn.services(cfg) == {"l2tp": ["ipsec", "xl2tpd"]}


def test_firewall_ports_and_nat_rules(server):
    server.write_config(extra=VPN_BLOCK)
    cfg = cfg_of(server)
    ports = runner.firewall_ports(cfg)
    for expected in (("udp", 500, "l2tp-ipsec"), ("udp", 4500, "l2tp-ipsec-nat"),
                     ("udp", 1701, "l2tp"), ("tcp", 1723, "pptp")):
        assert expected in ports
    rules = vpn._nat_rules(cfg, "eth0")
    flat = [" ".join(vpn.ipt_add(rule)) for rule in rules]
    assert any("10.90.0.0/24" in r and "MASQUERADE" in r and "eth0" in r for r in flat)
    assert any("10.91.0.0/24" in r and "MASQUERADE" in r for r in flat)
    assert any("-p gre" in r and "INPUT" in r for r in flat)
    assert any("-p gre" in r and "OUTPUT" in r for r in flat)


def test_status_lists_protocols_and_users(server):
    server.write_config(extra=VPN_BLOCK)
    cfg = cfg_of(server)
    st = vpn.status(cfg)
    assert st["enabled"] is True and st["users"] == ["norain"]
    assert set(st["protocols"]) == {"l2tp", "pptp"}
    assert st["protocols"]["l2tp"]["address"] == "10.90.0.0/24"
    assert st["protocols"]["pptp"]["ports"] == ["1723/tcp"]


def test_pool_keeps_server_and_client_range_apart():
    net, server_ip, first, last = vpn.pool("10.90.0.0/29")
    assert str(net) == "10.90.0.0/29"
    assert (server_ip, first, last) == ("10.90.0.1", "10.90.0.2", "10.90.0.6")


def test_cli_vpn_show_json(server):
    server.write_config(extra=VPN_BLOCK)
    proc = server.cli("vpn", "show", "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    entries = data["entries"]
    assert {e["protocol"] for e in entries} == {"l2tp", "pptp"}


def test_cli_vpn_show_refuses_when_disabled(server):
    proc = server.cli("vpn", "show")
    assert proc.returncode != 0 and "没有启用" in proc.stderr


def test_cli_vpn_status_json(server):
    server.write_config(extra=VPN_BLOCK)
    proc = server.cli("vpn", "status", "--json")
    assert proc.returncode == 0, proc.stderr
    vpn_state = json.loads(proc.stdout)["vpn"]
    assert vpn_state["enabled"] is True and "l2tp" in vpn_state["protocols"]


def test_status_includes_vpn(server):
    server.write_config(extra=VPN_BLOCK)
    st = server.status()
    assert st["vpn"]["enabled"] is True
    assert st["vpn"]["users"] == ["norain"]
