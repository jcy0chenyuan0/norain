"""把客户端的指令送到服务端执行（SSH）。

为什么是 SSH：服务端只开 hy2（UDP）和 trojan（TCP）两个协议端口，协议层上没有
「执行命令」这回事，也没有服务端自己的控制 API。SSH 已经是服务器上唯一带密钥认证
的管理通道，复用它不需要在服务端开新端口，也不需要引入新的信任模型。

`norain server <指令…>` 实际执行的是远端的 `norain-server <指令…>`，输出原样传回。
`norain server clash` 是它的特例：远端跑 `norain-server export --format mihomo`，
把服务端那份 Clash 配置取回来。
"""

from __future__ import annotations

import shlex
import subprocess

from norain_core.errors import EXIT_DEPENDENCY, EXIT_TIMEOUT, NorainError

DEFAULT_USER = "root"
DEFAULT_BIN = "norain-server"
TIMEOUT = 60
SSH_FAILURE = 255        # OpenSSH 用 255 表示「连接/认证层面失败」，不是远端命令的退出码


def remote_command(args: list[str], *, binary: str = DEFAULT_BIN,
                   env: dict[str, str] | None = None) -> str:
    """远端实际执行的字符串。

    用 `bash -lc`：ssh 的非交互 shell 通常不加载 /etc/profile.d，而 `norain-server`
    装在 /usr/local/bin、环境变量在 profile.d 里，直接跑会 command not found。

    env：给远端命令临时加的环境变量（`K=V` 前置，只对这一条命令生效）。
    装在自己目录里的服务端靠它指定 NORAIN_SERVER_HOME 等，不用改远端 shell 配置。
    """
    prefix = "".join(f"{shlex.quote(f'{key}={value}')} " for key, value in (env or {}).items())
    inner = prefix + f"{binary} " + " ".join(shlex.quote(arg) for arg in args)
    return f"bash -lc {shlex.quote(inner)}"


def build(host: str, args: list[str], *, user: str | None = None, port: int | None = None,
          key: str | None = None, binary: str = DEFAULT_BIN,
          env: dict[str, str] | None = None) -> list[str]:
    command = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    if user:
        command += ["-l", user]
    if port:
        command += ["-p", str(port)]
    if key:
        command += ["-i", key]
    command += [host, remote_command(args, binary=binary, env=env)]
    return command


def run(host: str, args: list[str], *, user: str | None = None, port: int | None = None,
        key: str | None = None, binary: str = DEFAULT_BIN, env: dict[str, str] | None = None,
        timeout: float = TIMEOUT) -> subprocess.CompletedProcess:
    """执行远端命令。连接失败（255）也返回结果，由调用方决定怎么报错。"""
    command = build(host, args, user=user, port=port, key=key, binary=binary, env=env)
    try:
        return subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout)
    except FileNotFoundError:
        raise NorainError("找不到 ssh 客户端", exit_code=EXIT_DEPENDENCY, module="server",
                          hint="Windows 10+ 自带 OpenSSH 客户端；Linux 装 openssh-client") from None
    except subprocess.TimeoutExpired:
        raise NorainError(f"远端命令超时（{timeout:.0f} 秒）", exit_code=EXIT_TIMEOUT,
                          module="server", hint="确认服务器可达，或加大 --timeout") from None


def failure_detail(completed: subprocess.CompletedProcess) -> str:
    """把 ssh 的错误压缩成一行，别把整段 banner 甩给用户。"""
    text = (completed.stderr or completed.stdout or "").strip()
    return text.splitlines()[-1] if text else "没有输出"
