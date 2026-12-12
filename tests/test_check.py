"""check 模式：逐步骤链路检查。

全部用替身：不联网、不碰真实 sing-box、不读写系统设置。
重点验证三件事：
  1. 步骤按顺序跑，第一个失败的步骤之后一律「跳过」，不会把后面的结果当结论；
  2. 每个步骤失败时给出的原因指向真正的断点（服务器、出站、出口、DNS…）；
  3. 「直连」探测必须走 probe-direct 入口——TUN 模式下裸连接量到的是代理出口。
"""

import json
import socket

import pytest

from norain import checkup, generate, model
from norain.paths import Paths
from norain_core import daemonctl, singbox
from norain_core.errors import EXIT_DEPENDENCY, NorainError

CFG = """
schema = 1
[proxy]
server = "proxy.example.test"
password = "test-password-only"      # 不走 credential_ref：check 的配置步骤会真的解析密码
[monitor]
domestic_targets = ["https://www.baidu.com"]
foreign_targets = ["https://example.org"]
[local]
port = 2080
probe_port = 2090
"""


@pytest.fixture
def env(tmp_path):
    home, state = tmp_path / "etc", tmp_path / "state"
    home.mkdir()
    state.mkdir()
    cfg_file = home / "cfg.toml"
    cfg_file.write_text(CFG, encoding="utf-8")
    paths = Paths(home=home, config=cfg_file, state=state, log_dir=state / "log",
                  log_dir_from_env=False, singbox=None, platform="nt")
    cfg = model.load_config(cfg_file)
    return paths, cfg


def _wire(monkeypatch, paths, cfg, **over):
    """把整条链路换成替身，默认全部通过；over 里给 key 可以改成失败或自定义。"""
    ok = {"trace": {"ip": "203.0.113.9", "loc": "US", "via": "proxy"},
          "http": True, "tcp": True, "resolve": ["198.51.100.7"], "port_open": True,
          "closed_port": None,
          "home": False, "udp": ("sent", ""), "state": "running", "child_pid": 4242,
          "phase": "running", "sysproxy": {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:2080"},
          "interface": True, "block_active": False}
    ok.update(over)

    doc = {"outbounds": [{"tag": "proxy"}, {"tag": "direct"}],
           "route": {"rules": [{"outbound": "direct"}, {"outbound": "proxy"}]}}
    monkeypatch.setattr(checkup.generate, "render", lambda *a, **k: json.dumps(doc).encode())
    monkeypatch.setattr(checkup.core_apply, "check_only", lambda *a, **k: None)
    monkeypatch.setattr(checkup.runner, "locate_singbox",
                        lambda p: singbox.BinaryInfo(path=paths.state / "sing-box.exe",
                                                     version=singbox.PINNED_VERSION, tags=frozenset()))
    monkeypatch.setattr(checkup.runner, "backend", lambda p: _Backend(ok["state"], ok["child_pid"]))
    monkeypatch.setattr(checkup.control, "read_status", lambda p: {"phase": ok["phase"]})
    monkeypatch.setattr(checkup.probe, "port_open",
                        lambda port, host="127.0.0.1": ok["port_open"] and port != ok["closed_port"])
    monkeypatch.setattr(checkup.probe, "tcp", lambda *a, **k: ok["tcp"])
    monkeypatch.setattr(checkup.probe, "http", lambda *a, **k: _Result(ok["http"]))
    monkeypatch.setattr(checkup.probe, "trace", lambda *a, **k: ok["trace"])
    monkeypatch.setattr(checkup.probe, "system_resolve", lambda name: ok["resolve"])
    monkeypatch.setattr(checkup, "udp_probe", lambda host, port: ok["udp"])
    monkeypatch.setattr(checkup.rules, "Geo", lambda *a, **k: _Geo(ok["home"]))
    monkeypatch.setattr(checkup.sysproxy, "read", lambda: ok["sysproxy"])
    monkeypatch.setattr(checkup, "interface_exists", lambda name: ok["interface"])
    monkeypatch.setattr(checkup.compat, "detect", lambda cfg: {
        "enabled": True, "traffic_mode": cfg.proxy.traffic_mode,
        "tun": {"interface": cfg.tun.interface_name, "addresses": list(cfg.tun.address)},
        "bypass": {"configured": [], "applied": False, "running": []},
        "other_tun": [], "processes": [], "listeners": [], "system_proxy": None,
        "conflicts": [], "errors": []})
    monkeypatch.setattr(checkup.block, "status", lambda p: {
        "active": ok["block_active"], "code": 600 if ok["block_active"] else None,
        "engaged_at": "2026-11-29T12:00:00-0500" if ok["block_active"] else None,
        "repairing": False, "backend": "windows"})
    return ok


class _Backend:
    def __init__(self, state="running", child_pid=4242):
        self.status_obj = daemonctl.ServiceStatus(backend="detached", state=state, pid=1111,
                                                  child_pid=child_pid, restarts=0)

    def status(self):
        return self.status_obj


class _Result:
    def __init__(self, ok):
        self.ok, self.status, self.error = ok, 200 if ok else None, "" if ok else "超时"


class _Geo:
    def __init__(self, home):
        self.home = home

    def any_home(self, ips):
        return self.home if ips else None


def _steps(res):
    return {s["step"]: s for s in res["steps"]}


# ---- 1. 全通 -------------------------------------------------------------------

def test_all_steps_pass(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg)
    res = checkup.run(paths)
    assert res["ok"] is True
    assert res["first_failure"] is None
    assert [s["step"] for s in res["steps"]] == [k for k, _, _ in checkup.STEPS]
    assert all(s["status"] in ("ok", "warn", "skip") for s in res["steps"])
    assert checkup.report_text(res).endswith("链路全部通过")


# ---- 2. 第一个失败之后一律跳过 ---------------------------------------------------

def test_failure_stops_chain_at_process(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg, state="stopped", child_pid=None)
    res = checkup.run(paths)
    steps = _steps(res)
    assert res["ok"] is False
    assert res["first_failure"]["step"] == "process"
    assert steps["process"]["status"] == "fail"
    for later in ("inbound", "server", "egress", "exit", "dns", "routing", "takeover", "compat", "block"):
        assert steps[later]["status"] == "skip"
        assert "前一步" in steps[later]["detail"]


def test_config_error_is_first_failure(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg)
    paths.config.write_text("schema = 1\n[proxy]\ntraffic_mode = 9\n", encoding="utf-8")
    res = checkup.run(paths)
    assert res["first_failure"]["step"] == "config"
    assert _steps(res)["singbox"]["status"] == "skip"


# ---- 3. 各步骤各自指出断点 -------------------------------------------------------

def test_trojan_tcp_failure_points_at_server(env, monkeypatch):
    paths, cfg = env
    d = cfg.model_copy(deep=True)
    d.proxy.protocol = "trojan"
    paths.config.write_text(CFG.replace('[proxy]', '[proxy]\nprotocol = "trojan"'), encoding="utf-8")
    _wire(monkeypatch, paths, cfg, tcp=False)
    res = checkup.run(paths)
    assert res["first_failure"]["step"] == "server"
    assert "/tcp 连不上" in res["first_failure"]["detail"]


def test_udp_refused_means_server_not_listening(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg, udp=("refused", "ICMP 端口不可达"))
    res = checkup.run(paths)
    assert res["first_failure"]["step"] == "server"
    assert "UDP" in res["first_failure"]["detail"]


def test_egress_tls_failure_points_at_egress(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg, http=False)
    res = checkup.run(paths)
    assert res["first_failure"]["step"] == "egress"
    assert "TLS" in res["first_failure"]["detail"]


def test_exit_in_home_country_fails(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg, trace={"ip": "1.2.3.4", "loc": "CN", "via": "proxy"})
    res = checkup.run(paths)
    assert res["first_failure"]["step"] == "exit"
    assert "出口在 CN" in res["first_failure"]["detail"]


def test_dns_resolved_to_home_fails(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg, home=True)
    res = checkup.run(paths)
    assert res["first_failure"]["step"] == "dns"


def test_block_active_is_a_warning_not_a_failure(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg, block_active=True)
    res = checkup.run(paths)
    assert res["ok"] is True
    assert _steps(res)["block"]["status"] == "warn"
    assert "norain block off" in _steps(res)["block"]["detail"]


def test_other_proxy_conflict_is_a_warning_not_a_failure(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg)
    monkeypatch.setattr(checkup.compat, "detect", lambda _cfg: {
        "enabled": True, "conflicts": [{"kind": "tun_adapter", "severity": "warning",
                                        "message": "检测到另一个 TUN：Tidal", "fix": "关掉它"}],
        "other_tun": [{"name": "Tidal", "addresses": [], "same_address": []}],
        "processes": [], "listeners": [], "system_proxy": None, "errors": [],
        "bypass": {"configured": [], "applied": False, "running": []}})
    res = checkup.run(paths)
    assert res["ok"] is True                     # 共存冲突不是链路故障
    assert _steps(res)["compat"]["status"] == "warn"
    assert "Tidal" in _steps(res)["compat"]["detail"]


# ---- 4. TUN 模式下「直连」不能走裸连接 --------------------------------------------

def test_direct_probe_always_used_for_direct_trace(env, monkeypatch):
    """TUN 模式下裸连接会被自己的 TUN 接管，量到的还是代理出口，必须走 probe-direct。"""
    paths, cfg = env
    seen = []
    _wire(monkeypatch, paths, cfg)
    monkeypatch.setattr(checkup.probe, "trace",
                        lambda url, *, proxy=None, timeout=5.0, via="": seen.append(proxy) or
                        {"ip": "203.0.113.9", "loc": "US", "via": via})
    res = checkup.run(paths, only=["exit"])
    assert res["ok"] is True
    assert seen == [(cfg.local.listen, cfg.local.port), (generate.LOOPBACK, 2090)]


def test_direct_probe_falls_back_when_port_closed(env, monkeypatch):
    """probe-direct 端口没在监听时，只能退回裸连接（并在输出里说明）。"""
    _, cfg = env
    monkeypatch.setattr(checkup.probe, "port_open", lambda port, host="127.0.0.1": False)
    assert checkup.direct_probe(cfg) is None
    monkeypatch.setattr(checkup.probe, "port_open", lambda port, host="127.0.0.1": port == 2090)
    assert checkup.direct_probe(cfg) == (generate.LOOPBACK, 2090)


# ---- 5. udp_probe 自身 -----------------------------------------------------------

def test_udp_probe_reports_sent_for_silent_socket():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        state, _ = checkup.udp_probe("127.0.0.1", port, timeout=0.2)
    assert state == "sent"


def test_udp_probe_unresolvable_host_is_error():
    state, why = checkup.udp_probe("no-such-host.invalid", 443, timeout=0.2)
    assert state == "error"
    assert why


# ---- 6. --only 与 CLI 输出 -------------------------------------------------------

def test_only_runs_selected_steps(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg)
    res = checkup.run(paths, only=["config", "block"])
    assert [s["step"] for s in res["steps"]] == ["config", "block"]


def test_cli_check_prints_report_and_exit_code(env, monkeypatch, capsys):
    from norain import cli

    paths, cfg = env
    _wire(monkeypatch, paths, cfg, state="stopped", child_pid=None)
    monkeypatch.setattr(cli.Paths, "from_env", classmethod(lambda cls, env=None: paths))
    code = cli.main(["check"])
    out = capsys.readouterr().out
    assert code != 0
    assert "第一个失败的步骤：process" in out


def test_cli_check_json_has_first_failure(env, monkeypatch, capsys):
    import json

    from norain import cli

    paths, cfg = env
    _wire(monkeypatch, paths, cfg, udp=("refused", "ICMP 端口不可达"))
    monkeypatch.setattr(cli.Paths, "from_env", classmethod(lambda cls, env=None: paths))
    code = cli.main(["check", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code != 0
    assert payload["ok"] is False
    assert payload["first_failure"]["step"] == "server"


# ---- 7. 依赖缺失不影响「只读」定位 -------------------------------------------------

def test_missing_binary_reports_dependency(env, monkeypatch):
    paths, cfg = env
    _wire(monkeypatch, paths, cfg)

    def boom(_p):
        raise NorainError("找不到 sing-box", exit_code=EXIT_DEPENDENCY, module="control",
                          hint="运行 norain install")

    monkeypatch.setattr(checkup.runner, "locate_singbox", boom)
    res = checkup.run(paths)
    assert res["first_failure"]["step"] == "singbox"
    assert "norain install" in res["first_failure"]["detail"]
