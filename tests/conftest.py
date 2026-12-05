import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
# Windows 不能直接启动带 shebang 的脚本，用 .cmd 转发到同一个假二进制
FAKE = ROOT / "tests" / "fakes" / ("sing-box.cmd" if os.name == "nt" else "sing-box")
PASSWORD = "s3cr3t-Pa55w0rd-for-tests"

# 硬保险：测试进程以及它启动的所有子进程（守护进程、看门狗）都不执行任何会读写系统网络、
# 防火墙、计划任务、服务或注册表的命令（见 norain_core.osutil.NO_SYSTEM_ENV）。
os.environ["NORAIN_NO_SYSTEM_CHANGES"] = "1"

# 硬保险 2：进程内测试也不能碰用户真实的配置和状态。
# 开发机通常已经装了 norain 客户端，全局有 NORAIN_CONFIG / NORAIN_HOME / NORAIN_STATE；
# 只要某个用例忘了覆盖，Paths.from_env() 就会指向真实配置，一次写盘就把用户的配置改掉
# （2026-12-05 真发生过：测试把真实 cfg.toml 写成了 example.test）。这里在会话级先把
# 这四个变量指到临时目录，用例要隔离自己的环境时再显式覆盖。
_TEST_ENV = Path(tempfile.mkdtemp(prefix="norain-test-env-"))
for _key, _value in (("NORAIN_HOME", _TEST_ENV / "home"),
                     ("NORAIN_CONFIG", _TEST_ENV / "home" / "cfg.toml"),
                     ("NORAIN_STATE", _TEST_ENV / "state"),
                     ("NORAIN_LOG", _TEST_ENV / "state" / "log")):
    os.environ[_key] = str(_value)


def free_port(kind=socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Env:
    """一套隔离的服务端环境：临时目录 + 模拟 sing-box + 自签证书。"""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.home, self.state, self.logs = tmp / "etc", tmp / "state", tmp / "log"
        for d in (self.home, self.state, self.logs):
            d.mkdir()
        self.config = self.home / "server.toml"
        self.secret = self.home / "password"
        self.secret.write_text(PASSWORD + "\n")
        self.secret.chmod(0o600)
        self.hy2_port = free_port(socket.SOCK_DGRAM)
        self.trojan_port = free_port()
        self.env = {
            **{k: v for k, v in os.environ.items() if not k.startswith(("NORAIN_", "FAKE_SB_"))},
            "NORAIN_SERVER_HOME": str(self.home), "NORAIN_SERVER_STATE": str(self.state),
            "NORAIN_SERVER_LOG": str(self.logs), "NORAIN_SERVER_SINGBOX": str(FAKE),
            "NORAIN_SERVER_BACKEND": "detached", "NORAIN_NO_SYSTEM_CHANGES": "1",
            "PYTHONPATH": str(ROOT / "src"),
            "PYTHONIOENCODING": "utf-8",
        }
        self.write_config()

    def write_config(self, *, trojan=True, extra="", tls_mode="self-signed", interval=1,
                     limit=3, auth=None):
        # 写进 TOML 基本字符串的路径要用正斜杠：Windows 的 C:\Users\… 里 \U 会被
        # 当成 unicode 转义，tomllib 直接报 Invalid hex value
        auth = auth if auth is not None else f'credential_ref = "file:{self.secret.as_posix()}"'
        self.config.write_text(f"""
schema = 1
[server]
domain = "example.test"
listen = "127.0.0.1"
[protocols.hysteria2]
enabled = true
port = {self.hy2_port}
[protocols.trojan]
enabled = {str(trojan).lower()}
port = {self.trojan_port}
[auth]
{auth}
[tls]
mode = "{tls_mode}"
[service]
check_interval_seconds = {interval}
restart_limit = {limit}
restart_backoff_seconds = 0
{extra}
""", encoding="utf-8")
        self.config.chmod(0o600)

    def cli(self, *args, env=None, timeout=60):
        proc = subprocess.run([sys.executable, "-m", "norain_server", *args],
                              env={**self.env, **(env or {})}, capture_output=True, encoding="utf-8",
                              timeout=timeout)
        return proc

    def status(self, env=None) -> dict:
        return json.loads(self.cli("status", env=env).stdout)


@pytest.fixture
def server(tmp_path, monkeypatch):
    e = Env(tmp_path)
    for k in list(os.environ):
        if k.startswith(("NORAIN_", "FAKE_SB_")):
            monkeypatch.delenv(k)
    for k, v in e.env.items():
        if k.startswith("NORAIN_"):
            monkeypatch.setenv(k, v)
    r = e.cli("cert", "self-signed", "--domain", "example.test")
    assert r.returncode == 0, r.stderr
    yield e
    e.cli("stop")

# ---- 可选进度条：默认关闭（NORAIN_TEST_PROGRESS=1 打开）。每 10% 打一行，不重绘、不闪。 ----

_PROGRESS = {"total": 0, "done": 0, "step": 10, "enabled": False}


def pytest_addoption(parser):
    parser.addoption("--full", action="store_true", default=False,
                     help="跑全量测试，包括要等真实崩溃/重启周期的 slow 用例")


def pytest_configure(config):
    _PROGRESS["enabled"] = os.environ.get("NORAIN_TEST_PROGRESS", "") not in ("", "0")
    # 只替换 pyproject.toml 的内部默认值。显式 -m（包括空表达式）已由 pytest 解析。
    if config.option.markexpr == "__norain_default_mark_filter__":
        config.option.markexpr = "" if config.getoption("--full") else "not slow"


def pytest_collection_modifyitems(session, config, items):
    _PROGRESS["total"] = len(items)


def pytest_runtest_logreport(report):
    if not _PROGRESS["enabled"]:
        return
    if report.when != "call" and not (report.when == "setup" and report.skipped):
        return
    _PROGRESS["done"] += 1
    total = max(_PROGRESS["total"], 1)
    pct = _PROGRESS["done"] * 100 // total
    # 只在跨过 10% 或出错时输出一行，避免刷屏
    if pct < _PROGRESS["step"] and not report.failed:
        return
    _PROGRESS["step"] = (pct // 10 + 1) * 10
    mark = "FAIL" if report.failed else ("skip" if report.skipped else "ok")
    print(f"[{pct:3d}%] {_PROGRESS['done']}/{total}  {mark}  {report.nodeid[-60:]}", flush=True)
