"""norain connect 与 norain server（SSH 通道）。

connect 走完整命令行（子进程 + 模拟 sing-box），server 的远端执行用 monkeypatch 替身，
这样测试不依赖任何真实 SSH 服务器。
"""

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from norain import remote, subimport
from norain.cli import cmd_server
from norain.model import load_config
from norain.paths import Paths

from test_client import Client

CLASH_YAML = """# norain 订阅（mihomo / Clash.Meta 内核）。由 norain-server 生成，请勿手改。
proxies:
  - name: 'norain-hysteria2'
    type: 'hysteria2'
    server: 'example.test'
    port: 24443
    password: 's3cr3t'
  - name: 'norain-trojan'
    type: 'trojan'
    server: 'example.test'
    port: 24444
    password: 's3cr3t'
    skip-cert-verify: true
proxy-groups:
  - name: NORAIN
    type: select
    proxies:
      - 'norain-hysteria2'
      - 'norain-trojan'
rules:
  - MATCH,NORAIN
"""


# ---- SSH 命令构造 -------------------------------------------------------------

def test_remote_command_uses_login_shell_and_quoting():
    import shlex

    awkward = "a b'c"
    line = remote.remote_command(["config", "set", "dns.mode", awkward])
    shell, flag, inner = shlex.split(line)
    assert shell == "bash" and flag == "-lc"
    # 远端应当正好看到 norain-server + 原样参数，空格和引号都不能变形
    assert shlex.split(inner) == ["norain-server", "config", "set", "dns.mode", awkward]


def test_remote_build_passes_options():
    command = remote.build("host1", ["status"], user="norain", port=2222, key="/k/id")
    assert command[:3] == ["ssh", "-o", "BatchMode=yes"]
    assert "-l" in command and "norain" in command
    assert "-p" in command and "2222" in command
    assert "-i" in command and "/k/id" in command
    assert command[-2] == "host1" and "status" in command[-1]


def test_remote_command_prefixes_env():
    import shlex

    line = remote.remote_command(["status"], env={"A": "1", "B": "x y"})
    inner = shlex.split(line)[2]
    assert shlex.split(inner) == ["A=1", "B=x y", "norain-server", "status"]


def test_remote_run_without_ssh_binary_raises(monkeypatch):
    import norain.remote as module

    def boom(*a, **k):
        raise FileNotFoundError("ssh")

    monkeypatch.setattr(module.subprocess, "run", boom)
    with pytest.raises(Exception) as err:
        module.run("host1", ["status"])
    assert "ssh" in str(err.value)


# ---- norain connect ----------------------------------------------------------

@pytest.fixture
def client(tmp_path):
    c = Client(tmp_path)
    yield c
    c.cli("stop")


def test_connect_writes_config_and_validates(client):
    r = client.cli("connect", "example.test", "--key", "s3cr3t", "--hy2-port", "24443",
                   "--trojan-port", "24444", "--no-start")
    assert r.returncode == 0, r.stderr
    assert "未启动" in r.stdout
    cfg = load_config(client.config)
    assert cfg.proxy.server == "example.test"
    assert cfg.proxy.hysteria2.port == 24443 and cfg.proxy.trojan.port == 24444
    assert cfg.proxy.password == "s3cr3t"
    r = client.cli("config", "validate")
    assert r.returncode == 0, r.stderr


def test_connect_accepts_credential_ref(client):
    secret = client.home / "key.txt"
    secret.write_text("from-file\n")
    secret.chmod(0o600)
    r = client.cli("connect", "example.test", "--key", f"file:{secret.as_posix()}", "--no-start")
    assert r.returncode == 0, r.stderr
    cfg = load_config(client.config)
    assert cfg.proxy.credential_ref.startswith("file:")
    assert cfg.proxy.password == ""


def test_connect_requires_key(client):
    r = client.cli("connect", "example.test", "--no-start")
    assert r.returncode == 2
    assert "密钥" in r.stderr


def test_connect_rejects_empty_server(client):
    r = client.cli("connect", "  ", "--key", "x", "--no-start")
    assert r.returncode == 2


# ---- norain server（monkeypatch 远端） ---------------------------------------

def _paths(tmp_path, monkeypatch, *, server="example.test") -> Paths:
    home, state = tmp_path / "home", tmp_path / "state"
    home.mkdir(exist_ok=True)
    state.mkdir(exist_ok=True)
    secret = home / "pw"
    secret.write_text("s3cr3t\n")
    secret.chmod(0o600)
    (home / "cfg.toml").write_text(f"""schema = 1
[proxy]
protocol = "hysteria2"
server = "{server}"
credential_ref = "file:{secret.as_posix()}"
[monitor]
enabled = false
[maintain]
watchdog = false
block_on_failure = false
[routing]
learn = false
rule_set = []
[dns]
mode = "local"
""", encoding="utf-8")
    (home / "cfg.toml").chmod(0o600)
    monkeypatch.setenv("NORAIN_HOME", str(home))
    monkeypatch.setenv("NORAIN_STATE", str(state))
    # 这台机器上装着 norain 客户端，全局有 NORAIN_CONFIG/HOME/STATE；
    # 不覆盖的话进程内测试会读到真实配置，测的就不是临时目录了
    monkeypatch.setenv("NORAIN_CONFIG", str(home / "cfg.toml"))
    monkeypatch.setenv("NORAIN_LOG", str(state / "log"))
    monkeypatch.setenv("NORAIN_NO_SYSTEM_CHANGES", "1")
    return Paths.from_env()


def _args(**over):
    base = {"host": None, "ssh_user": "root", "ssh_port": None, "ssh_key": None,
            "remote_bin": "norain-server", "timeout": 30, "remote": ["status"], "json": False}
    base.update(over)
    return SimpleNamespace(**base)


def _fake_run(monkeypatch, *, stdout="", returncode=0, stderr=""):
    calls = []

    def run(host, argv, **kwargs):
        calls.append((host, argv, kwargs))
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(remote, "run", run)
    return calls


def test_server_passes_command_through(tmp_path, monkeypatch, capsys):
    paths = _paths(tmp_path, monkeypatch)
    calls = _fake_run(monkeypatch, stdout="服务端状态\n")
    assert cmd_server(_args(remote=["status"]), paths) == 0
    assert "服务端状态" in capsys.readouterr().out
    assert calls[0][0] == "example.test" and calls[0][1] == ["status"]


def test_server_uses_explicit_host(tmp_path, monkeypatch, capsys):
    paths = _paths(tmp_path, monkeypatch)
    calls = _fake_run(monkeypatch)
    cmd_server(_args(host="other.host", remote=["config", "show"]), paths)
    assert calls[0][0] == "other.host" and calls[0][1] == ["config", "show"]


def test_server_clash_prints_yaml(tmp_path, monkeypatch, capsys):
    paths = _paths(tmp_path, monkeypatch)
    calls = _fake_run(monkeypatch, stdout=CLASH_YAML)
    assert cmd_server(_args(remote=["clash"]), paths) == 0
    out = capsys.readouterr().out
    assert "type: 'hysteria2'" in out
    assert calls[0][1] == ["export", "--format", "mihomo"]


def test_server_clash_legacy_flag(tmp_path, monkeypatch):
    paths = _paths(tmp_path, monkeypatch)
    calls = _fake_run(monkeypatch, stdout=CLASH_YAML)
    cmd_server(_args(remote=["clash", "--legacy"]), paths)
    assert calls[0][1] == ["export", "--format", "clash"]


def test_server_clash_save_creates_private_file(tmp_path, monkeypatch, capsys):
    paths = _paths(tmp_path, monkeypatch)
    _fake_run(monkeypatch, stdout=CLASH_YAML)
    target = tmp_path / "sub.yaml"
    assert cmd_server(_args(remote=["clash", "--save", str(target)]), paths) == 0
    assert "proxies:" in target.read_text(encoding="utf-8")
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert "已保存" in capsys.readouterr().out


def test_server_clash_import_writes_client_config(tmp_path, monkeypatch, capsys):
    paths = _paths(tmp_path, monkeypatch)
    _fake_run(monkeypatch, stdout=CLASH_YAML)
    assert cmd_server(_args(remote=["clash", "--import"]), paths) == 0
    cfg = load_config(paths.config)
    assert cfg.proxy.protocol == "hysteria2"
    assert cfg.proxy.server == "example.test" and cfg.proxy.hysteria2.port == 24443
    assert cfg.proxy.password == "s3cr3t"
    assert "已写入客户端配置" in capsys.readouterr().out


def test_server_clash_rejects_unknown_flag(tmp_path, monkeypatch):
    paths = _paths(tmp_path, monkeypatch)
    _fake_run(monkeypatch, stdout=CLASH_YAML)
    with pytest.raises(Exception) as err:
        cmd_server(_args(remote=["clash", "--wat"]), paths)
    assert "--wat" in str(err.value)


def test_server_reports_ssh_failure(tmp_path, monkeypatch):
    paths = _paths(tmp_path, monkeypatch)
    _fake_run(monkeypatch, returncode=remote.SSH_FAILURE, stderr="Permission denied (publickey).\n")
    with pytest.raises(Exception) as err:
        cmd_server(_args(remote=["status"]), paths)
    assert "连不上" in str(err.value)


def test_server_requires_host_when_unconfigured(tmp_path, monkeypatch):
    paths = _paths(tmp_path, monkeypatch, server="")
    with pytest.raises(Exception) as err:
        cmd_server(_args(remote=["status"]), paths)
    assert "不知道连哪台服务器" in str(err.value)


# ---- 订阅解析（供 clash --import 复用） --------------------------------------

def test_parse_picks_both_nodes():
    nodes = subimport.parse(CLASH_YAML)
    assert [n["type"] for n in nodes] == ["hysteria2", "trojan"]
    assert nodes[1]["insecure"] is True
    assert subimport.pick(nodes)["type"] == "hysteria2"
    assert subimport.pick(nodes, prefer="trojan")["type"] == "trojan"


def test_parse_rejects_unknown_type():
    with pytest.raises(Exception) as err:
        subimport.parse("proxies:\n  - name: 'x'\n    type: 'vmess'\n    server: h\n    port: 1\n    password: p\n")
    assert "vmess" in str(err.value)
