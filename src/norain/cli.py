"""norain 命令行（外控制模块）。

配置类  config validate|show|edit|path|set|protocol|mode|server|dns
        list <white|black|blue|monitor|monitor-cn> [show|add|remove] [条目…]
连接    connect <服务器> --key <密钥>            填服务器和密钥，生成配置并启动
        server [--host 主机] <norain-server 指令…>  在服务端执行，结果传回客户端
                                                 （server clash 取回服务端的 Clash 配置，
                                                  --save 存文件 / --import 写进本机配置）
控制类  start | stop | restart | boot | status | logs
        module <模块> <start|stop|restart|status>
        repair <file|builtin|full|reload>     四种修复
        block <status|off|on>                  阻断模式（off = 手动解除）
        once <monitor|select|route|rules-update|rules-rollback|scan> [参数]   一次性执行某个功能
        install | uninstall
诊断类  check                                  逐步骤检查链路，指出第一个失败的步骤（只读）
        compat                                 检测与本机其他代理 / 加速器的冲突（只读）
调试类  任何命令加 -t：执行后显示每个模块的运行情况和最近一次的返回结果

所有指令返回明确的退出码（norain_core.errors）。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from norain_core import apply as core_apply
from norain_core import atomic, cliutil, osutil, singbox, tomlio
from norain_core.errors import (BIZ_BINARY_MISSING, BIZ_OK, BIZ_PROCESS_EXITED, EXIT_CONFLICT,
                                EXIT_DEPENDENCY, EXIT_FAILURE, EXIT_OK, EXIT_PERMISSION,
                                EXIT_TIMEOUT, EXIT_USAGE, NorainError)
from norain_core.log import Logger, RotatingFile, new_op_id
from norain_core.state import RUNNING, STOPPED, get_desired, op_lock, read_json, set_desired

from . import (block, boot, checkup, compat, control, generate, install, maintain, model, monitor, remote,
               repair, rules, runner, subimport)
from .model import load_config, warnings_of
from .paths import Paths

_out, _fail = cliutil.out, cliutil.fail

LISTS = {
    "white": ("routing.proxy_domains", "白名单（强制走代理）"),
    "black": ("routing.direct_domains", "黑名单（强制直连）"),
    "blue": ("routing.isolation_allowlist", "蓝名单（阻断模式下仍允许）"),
    "monitor": ("monitor.foreign_targets", "监控测试名单（国外，走代理）"),
    "monitor-cn": ("monitor.domestic_targets", "监控测试名单（国内，直连）"),
}
_PASSIVE_HINT = {
    "block": "用 norain block status|off|on", "repair": "用 norain repair <级别>",
    "boot": "用 norain boot 或 norain config mode", "control": "用 norain start|stop|restart",
    "cli": "它就是你正在用的命令行",
}


def _logger(paths: Paths, module: str = "cli") -> Logger:
    return Logger(module, sink=RotatingFile(paths.log_file, max_bytes=20 << 20, keep=5), stderr=False)


def _running(paths: Paths) -> bool:
    return bool(runner.backend(paths).status().state == "running")


# ---- 配置类 --------------------------------------------------------------------

def cmd_config_validate(args, paths: Paths) -> int:
    prep = runner.prepare(paths, apply=False)
    data = generate.render(prep.cfg, prep.secret, prep.paths)
    core_apply.check_only(data, prep.paths.run_dir, prep.binary.path)
    warns = warnings_of(prep.cfg)
    _out(args, {"config": str(paths.config), "config_version": generate.version_of(data),
                "singbox_version": prep.binary.version, "warnings": warns},
         "配置有效（已通过 sing-box check）" + "".join(f"\n警告：{w}" for w in warns))
    return EXIT_OK


def cmd_config_show(args, paths: Paths) -> int:
    cfg = load_config(paths.config)
    doc = cfg.model_dump(by_alias=True)
    doc["proxy"]["password"] = "***" if cfg.proxy.password else ""
    try:
        s = generate.resolve_secret(cfg)
        doc["proxy"]["resolved"] = {"source": s.source, "fingerprint": s.fingerprint}
    except NorainError as e:
        doc["proxy"]["resolved"] = {"error": "; ".join(f.message for f in e.field_errors) or e.message}
    if args.json:
        _out(args, {"config": doc}, "")
    else:
        print(json.dumps(doc, ensure_ascii=False, indent=2))
    return EXIT_OK


def cmd_config_path(args, paths: Paths) -> int:
    _out(args, {"config": str(paths.config), "state": str(paths.state), "log": str(paths.log_dir)},
         f"配置：{paths.config}\n状态：{paths.state}\n日志：{paths.log_dir}")
    return EXIT_OK


def _apply_running(paths: Paths) -> str:
    """配置改过之后，通知正在运行的内控制模块重新加载。"""
    if not control.read_status(paths):
        return "代理没有运行，下次启动时生效。"
    resp = control.send(paths, {"op": "reload"}, timeout=90)
    return ("已通知正在运行的代理：" + resp.get("message", "")) if resp.get("ok") else (
        "正在运行的代理没有接受新配置：" + resp.get("message", ""))


def _save_config(paths: Paths, doc: dict) -> tuple[model.ClientConfig, Path | None, bool]:
    """迁移并校验通过才写盘；写之前备份。TOML 注释不会保留。

    写盘写的是迁移后的数据：既然整个文件都要重写，顺手把 ``schema`` 补上，
    否则「缺少顶层 schema」的 warning 每次加载都会再出现一遍。
    """
    migration = model.migrate_doc(doc, source=str(paths.config))
    cfg = model.parse(migration.data, source=str(paths.config))
    saved = atomic.backup(paths.config, paths.backups) if paths.config.exists() else None
    atomic.atomic_write(paths.config, tomlio.dumps(migration.data).encode("utf-8"))
    return cfg, saved, bool(migration.warnings)


def _mutate(args, paths: Paths, changes: dict, text: str) -> int:
    doc = model.read_raw(paths.config)
    for key, value in changes.items():
        try:
            tomlio.set_path(doc, key, value)
        except KeyError:
            raise NorainError(f"{key} 不是可以设置的配置项", exit_code=EXIT_USAGE, module="config") from None
    cfg, saved, added_schema = _save_config(paths, doc)
    notes = [_apply_running(paths)]
    if added_schema:
        notes.append(f"配置里原来没有顶层 schema，已按版本 {model.SCHEMA_VERSION} 写入")
    if any(k.startswith("app.") or k == "proxy.traffic_mode" for k in changes):
        try:
            notes.append(boot.sync(paths, cfg))   # 正常模式 / 安全模式决定是否开机自启动
        except NorainError as e:
            notes.append(f"自启动项没有同步：{e.message}" + (f"（{e.hint}）" if e.hint else ""))
    _out(args, {"changed": changes, "backup": str(saved) if saved else None, "notes": notes},
         text + "\n" + "\n".join(notes))
    return EXIT_OK


def cmd_config_set(args, paths: Paths) -> int:
    value = tomlio.parse_value(args.value)
    return _mutate(args, paths, {args.key: value}, f"已设置 {args.key} = {value!r}")


def cmd_config_protocol(args, paths: Paths) -> int:
    return _mutate(args, paths, {"proxy.protocol": args.protocol},
                   f"协议已设为 {args.protocol}" + ("（按测速和连通性自适应）" if args.protocol == "auto" else ""))


def cmd_config_mode(args, paths: Paths) -> int:
    return _mutate(args, paths, {"app.mode": args.mode},
                   "已设为正常模式（开机自启动）" if args.mode == "normal" else "已设为安全模式（不开机自启动，只手动启动）")


def cmd_config_server(args, paths: Paths) -> int:
    changes: dict = {"proxy.server": args.host}
    if args.hy2_port:
        changes["proxy.hysteria2.port"] = args.hy2_port
    if args.trojan_port:
        changes["proxy.trojan.port"] = args.trojan_port
    if args.credential_ref:
        changes["proxy.credential_ref"] = args.credential_ref
    return _mutate(args, paths, changes, f"代理服务器已设为 {args.host}")


def cmd_config_dns(args, paths: Paths) -> int:
    changes = {f"dns.{k}": v for k, v in (("mode", args.mode), ("domestic", args.domestic),
                                          ("proxy", args.proxy), ("strategy", args.strategy)) if v}
    if not changes:
        cfg = load_config(paths.config)
        _out(args, {"dns": cfg.dns.model_dump()}, json.dumps(cfg.dns.model_dump(), ensure_ascii=False, indent=2))
        return EXIT_OK
    return _mutate(args, paths, changes, "DNS 配置已更新")


def cmd_config_edit(args, paths: Paths) -> int:
    """在编辑器里修改 cfg.toml。保存后先校验，通过才替换原文件。"""
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or (
        "notepad" if osutil.IS_WINDOWS else shutil.which("nano") or shutil.which("vi"))
    if not editor:
        raise NorainError("找不到编辑器", exit_code=EXIT_DEPENDENCY, module="config",
                          hint=f"设置 EDITOR 环境变量，或直接编辑 {paths.config}")
    model.read_raw(paths.config)  # 文件不存在时给出统一的错误
    fd, tmp_name = tempfile.mkstemp(prefix="cfg-", suffix=".toml", dir=str(paths.config.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(paths.config.read_bytes())
        os.chmod(tmp, 0o600)
        before = tmp.read_bytes()
        subprocess.run([*editor.split(), str(tmp)], check=False)
        if tmp.read_bytes() == before:
            _out(args, {"changed": False}, "没有修改")
            return EXIT_OK
        try:
            cfg = load_config(tmp)
        except NorainError as e:
            keep = paths.config.with_name(paths.config.name + ".rejected")
            os.replace(tmp, keep)
            e.hint = f"原配置没有被改动。你的修改保存在 {keep}"
            raise
        saved = atomic.backup(paths.config, paths.backups)
        os.replace(tmp, paths.config)
    finally:
        tmp.unlink(missing_ok=True)
    notes = [_apply_running(paths)]
    try:
        notes.append(boot.sync(paths, cfg))
    except NorainError as e:
        notes.append(f"自启动项没有同步：{e.message}")
    _out(args, {"changed": True, "backup": str(saved) if saved else None, "notes": notes},
         f"配置已保存（旧配置备份在 {saved}）。\n" + "\n".join(notes))
    return EXIT_OK


def cmd_list(args, paths: Paths) -> int:
    key, label = LISTS[args.name]
    doc = model.read_raw(paths.config)
    cfg = model.parse(doc)   # 没写在文件里的名单取默认值
    section, field = key.split(".")
    current = list(getattr(getattr(cfg, section), field))
    if args.action == "show":
        _out(args, {"list": args.name, "field": key, "entries": current},
             f"{label}  [{key}]\n" + ("\n".join(f"  {e}" for e in current) or "  （空）"))
        return EXIT_OK
    if not args.entries:
        raise NorainError("没有给出条目", exit_code=EXIT_USAGE, module="config",
                          hint=f"例如：norain list {args.name} {args.action} example.com")
    if args.action == "add":
        new = current + [e for e in args.entries if e not in current]
    else:
        missing = [e for e in args.entries if e not in current]
        if missing:
            raise NorainError("名单里没有：" + "、".join(missing), exit_code=EXIT_USAGE, module="config")
        new = [e for e in current if e not in args.entries]
    return _mutate(args, paths, {key: new},
                   f"{label}：{'已加入' if args.action == 'add' else '已移除'} {'、'.join(args.entries)}")


# ---- 连接 / 远端 ---------------------------------------------------------------

def _import_changes(node: dict) -> dict:
    """把订阅里的一条节点翻译成 cfg.toml 的改动。密码和 credential_ref 只能留一个。"""
    changes = {
        "proxy.server": node["server"],
        "proxy.protocol": node["type"],
        f"proxy.{node['type']}.port": node["port"],
        "proxy.tls.server_name": node["sni"],
        "proxy.tls.insecure": node["insecure"],
        "proxy.tls.certificate_path": "",
    }
    changes["proxy.password"] = node["password"]
    changes["proxy.credential_ref"] = ""
    return changes


def _save_changes(paths: Paths, changes: dict) -> tuple[model.ClientConfig, Path | None]:
    doc = model.read_raw(paths.config)
    for key, value in changes.items():
        tomlio.set_path(doc, key, value)
    cfg, saved, _ = _save_config(paths, doc)
    return cfg, saved


def cmd_connect(args, paths: Paths) -> int:
    """一行连上：填好服务器和密钥，生成配置并启动（已在运行就重启）。"""
    key = (args.key or "").strip()
    if not key:
        raise NorainError("缺少密钥", exit_code=EXIT_USAGE, module="connect",
                          hint="--key <密码>，或 --key file:<路径> 指向服务端的密码文件")
    if not args.server.strip():
        raise NorainError("服务器地址是空的", exit_code=EXIT_USAGE, module="connect")
    changes = {
        "proxy.server": args.server.strip(),
        "proxy.protocol": args.protocol,
        "proxy.hysteria2.port": args.hy2_port,
        "proxy.trojan.port": args.trojan_port,
        "proxy.tls.server_name": args.server_name or "",
        "proxy.tls.insecure": bool(args.insecure),
        "proxy.tls.certificate_path": "",
    }
    if key.startswith(("file:", "env:")):
        changes["proxy.credential_ref"] = key      # 不在配置里留明文
        changes["proxy.password"] = ""
    else:
        changes["proxy.password"] = key
        changes["proxy.credential_ref"] = ""
    cfg, saved = _save_changes(paths, changes)
    head = (f"已连接 {cfg.proxy.server}（{cfg.proxy.protocol}，hysteria2 {args.hy2_port}/udp、"
            f"trojan {args.trojan_port}/tcp）")
    if args.no_start:
        _out(args, {"connected": False, "server": cfg.proxy.server, "backup": str(saved) if saved else None},
             head + "\n配置已写入，未启动（--no-start）：运行 norain start 让它生效")
        return EXIT_OK
    op_id = new_op_id()
    was_running = _running(paths)
    with op_lock(paths.lock, op="restart" if was_running else "start", op_id=op_id):
        if was_running:
            runner.backend(paths).stop(timeout=40)
            maintain.kill_watchdog(paths)
        prep = _start(paths, op_id)
    _out(args, {"connected": True, "server": cfg.proxy.server, "op_id": op_id,
                "restarted": was_running, "backup": str(saved) if saved else None,
                "local_proxy": {"listen": prep.cfg.local.listen, "port": prep.cfg.local.port}},
         head + ("\n代理原来在运行，已按新配置重启。" if was_running else "")
         + "\n" + _local_proxy_hint(prep.cfg)
         + "\n启动测试（监控）在后台进行，运行 norain status 查看结果。")
    return EXIT_OK


def _ssh_options(args) -> dict:
    env = {}
    for item in getattr(args, "remote_env", []) or []:
        key, sep, value = item.partition("=")
        if not sep or not key:
            raise NorainError(f"--remote-env 要写成 K=V：{item}", exit_code=EXIT_USAGE, module="server")
        env[key] = value
    return {"user": args.ssh_user, "port": args.ssh_port, "key": args.ssh_key,
            "binary": args.remote_bin, "env": env}


def _server_host(args, paths: Paths) -> str:
    if args.host:
        return args.host.strip()
    try:
        cfg = load_config(paths.config)
    except NorainError:
        cfg = None
    if cfg is not None and cfg.proxy.server.strip():
        return cfg.proxy.server.strip()
    raise NorainError("不知道连哪台服务器", exit_code=EXIT_USAGE, module="server",
                      hint="加 --host <主机>，或先运行 norain connect <服务器> <密钥>")


def _remote_or_raise(host: str, argv: list[str], args) -> str:
    proc = remote.run(host, argv, **_ssh_options(args), timeout=args.timeout)
    if proc.returncode == remote.SSH_FAILURE:
        raise NorainError(f"连不上 {host}：{remote.failure_detail(proc)}",
                          exit_code=EXIT_DEPENDENCY, module="server",
                          hint="确认 ssh <主机> 能免密直连（BatchMode 下不会提示输入密码）")
    if proc.returncode != 0:
        raise NorainError(f"服务端执行失败（退出码 {proc.returncode}）：{remote.failure_detail(proc)}",
                          exit_code=EXIT_FAILURE, module="server")
    return proc.stdout


def _server_clash(host: str, rest: list[str], args, paths: Paths) -> int:
    """把服务端的 Clash 配置取回来：打印、保存、或直接写进客户端配置。"""
    fmt, save, do_import = "mihomo", None, False
    index = 0
    while index < len(rest):
        item = rest[index]
        if item == "--legacy":
            fmt = "clash"
        elif item == "--save":
            index += 1
            if index >= len(rest):
                raise NorainError("--save 后面要跟文件路径", exit_code=EXIT_USAGE, module="server")
            save = rest[index]
        elif item == "--import":
            do_import = True
        else:
            raise NorainError(f"clash 不认识的参数：{item}", exit_code=EXIT_USAGE, module="server",
                              hint="可用：--legacy（老 Clash，只含 trojan）、--save <文件>、--import")
        index += 1
    text = _remote_or_raise(host, ["export", "--format", fmt], args)
    saved_path = None
    notes: list[str] = []
    if do_import:
        node = subimport.pick(subimport.parse(text, source=f"{host}:export"), prefer="auto")
        cfg, backup = _save_changes(paths, _import_changes(node))
        notes.append(f"已写入客户端配置：{node['name']}（{node['type']} {node['server']}:{node['port']}）")
        notes.append("运行 norain start 让它生效" + (f"；旧配置备份在 {backup}" if backup else ""))
    if not save and not do_import:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
        return EXIT_OK
    if save:
        path = Path(save).expanduser()
        atomic.write_private(path, text.encode("utf-8"))   # 内容含密码，固定 0600
        saved_path = path
        notes.append(f"已保存到 {path}（权限 0600，内容含明文密码）")
    _out(args, {"format": fmt, "saved": str(saved_path) if saved_path else None,
                "imported": do_import, "notes": notes}, "\n".join(notes))
    return EXIT_OK


def cmd_server(args, paths: Paths) -> int:
    """在服务端执行 norain-server 指令，把输出和退出码传回客户端。"""
    argv = [item for item in (args.remote or []) if item != "--"]
    if not argv:
        raise NorainError("缺少要执行的服务端指令", exit_code=EXIT_USAGE, module="server",
                          hint="例如 norain server status、norain server config show、norain server clash")
    host = _server_host(args, paths)
    if argv[0] == "clash":
        return _server_clash(host, argv[1:], args, paths)
    proc = remote.run(host, argv, **_ssh_options(args), timeout=args.timeout)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    if proc.returncode == remote.SSH_FAILURE:
        raise NorainError(f"连不上 {host}：{remote.failure_detail(proc)}", exit_code=EXIT_DEPENDENCY,
                          module="server",
                          hint="确认 ssh <主机> 能免密直连（BatchMode 下不会提示输入密码）")
    return proc.returncode


# ---- 控制类：生命周期 ----------------------------------------------------------

def _local_proxy_hint(cfg) -> str:
    host = f"[{cfg.local.listen}]" if ":" in cfg.local.listen else cfg.local.listen
    if cfg.proxy.traffic_mode == "tun":
        return f"全局接管（TUN）已启用。本地代理：{host}:{cfg.local.port}（HTTP 和 SOCKS5 共用）。"
    if cfg.proxy.traffic_mode == "system-proxy":
        return f"已设置系统代理。本地代理：{host}:{cfg.local.port}。只有遵守系统代理的程序才走代理。"
    return (f"本地代理：{host}:{cfg.local.port}（HTTP 和 SOCKS5 共用）。\n"
            "只有设置了这个代理的程序才会走代理；系统其他流量不受影响。")


def _preflight(prep) -> None:
    if prep.cfg.proxy.traffic_mode == "tun" and not osutil.is_admin():
        raise NorainError("TUN 模式需要管理员权限", exit_code=EXIT_PERMISSION, module="control",
                          hint="用管理员 / root 运行，或运行 norain config set proxy.traffic_mode mixed")


def _start(paths: Paths, op_id: str):
    prep = runner.prepare(paths, apply=False)   # 先在前台报出配置问题
    _preflight(prep)
    set_desired(paths.desired, RUNNING, op_id=op_id)
    try:
        runner.backend(prep.paths).start(timeout=45)
    except NorainError as e:
        # 只有「启动超时」才回滚期望状态：守护进程已经被停掉，留着 running 会被保活方
        # 反复拉起；其它失败（配置错、进程崩溃）保留 running 让 status 报出原因。
        if e.exit_code == EXIT_TIMEOUT:
            set_desired(paths.desired, STOPPED, op_id=op_id)
        raise
    return prep


def _stop(paths: Paths, op_id: str) -> None:
    set_desired(paths.desired, STOPPED, op_id=op_id)   # 先写期望状态，保证任何保活方都不会再拉起
    runner.backend(paths).stop(timeout=40)
    maintain.kill_watchdog(paths)


def _compat_warnings(cfg: model.ClientConfig) -> list[str]:
    """启动时顺带报告其他代理 / 加速器冲突。检测出错不该让启动失败。"""
    try:
        return compat.warnings(cfg)
    except Exception:  # noqa: BLE001 只读检测的意外不能挡住启动
        return []


def cmd_start(args, paths: Paths) -> int:
    op_id = new_op_id()
    was_blocked = block.is_active(paths)
    with op_lock(paths.lock, op="start", op_id=op_id):
        prep = _start(paths, op_id)
    warns = _compat_warnings(prep.cfg)
    _out(args, {"state": "running", "op_id": op_id, "block_released": was_blocked,
                "local_proxy": {"listen": prep.cfg.local.listen, "port": prep.cfg.local.port},
                "warnings": warns},
         "已启动" + ("（已自动解除阻断模式）" if was_blocked else "") + "\n" + _local_proxy_hint(prep.cfg)
         + "\n启动测试（监控）在后台进行，运行 norain status 查看结果。"
         + "".join(f"\n警告：{w}" for w in warns))
    return EXIT_OK


def cmd_boot(args, paths: Paths) -> int:
    """启动模块的入口：开机自启动项运行的就是 `norain boot --autostart`。"""
    if args.autostart and get_desired(paths.desired) != RUNNING:
        _out(args, {"state": "skipped"}, "期望状态是 stopped（用户手动停止过），不启动")
        return EXIT_OK
    return cmd_start(args, paths)


def cmd_stop(args, paths: Paths) -> int:
    op_id = new_op_id()
    with op_lock(paths.lock, op="stop", op_id=op_id):
        _stop(paths, op_id)
    _out(args, {"state": "stopped", "op_id": op_id}, "已停止")
    return EXIT_OK


def cmd_restart(args, paths: Paths) -> int:
    op_id = new_op_id()
    with op_lock(paths.lock, op="restart", op_id=op_id):
        prep = runner.prepare(paths, apply=False)  # 新配置无效时不动正在运行的代理
        _preflight(prep)
        runner.backend(prep.paths).stop(timeout=40)
        maintain.kill_watchdog(paths)
        prep = _start(paths, op_id)
    warns = _compat_warnings(prep.cfg)
    _out(args, {"state": "running", "op_id": op_id, "warnings": warns},
         "已重启\n" + _local_proxy_hint(prep.cfg) + "".join(f"\n警告：{w}" for w in warns))
    return EXIT_OK


def cmd_run(args, paths: Paths) -> int:
    return runner.run_foreground(paths, autostart=args.autostart)


def cmd_watchdog(args, paths: Paths) -> int:
    return maintain.watchdog_main(paths)


# ---- 控制类：状态 --------------------------------------------------------------

def build_status(paths: Paths) -> dict:
    st: dict = {"updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "desired": get_desired(paths.desired)}
    business = BIZ_OK
    try:
        cfg = load_config(paths.config)
        paths = paths.with_log_dir(cfg.logging.directory)
        st["config"] = {"valid": True}
        st["proxy"] = {"protocol": cfg.proxy.protocol, "server": cfg.proxy.server,
                       "port": cfg.proxy.port, "traffic_mode": cfg.proxy.traffic_mode}
        st["local_proxy"] = {"listen": cfg.local.listen, "port": cfg.local.port}
        st["app"] = {"mode": cfg.app.mode, "auto_start": cfg.app.auto_start}
        st["warnings"] = warnings_of(cfg)
    except NorainError as e:
        business = e.business_code
        st["config"] = {"valid": False, "errors": [f.as_dict() for f in e.field_errors] or e.message}
    try:
        info = runner.locate_singbox(paths)
        st["singbox"] = {"path": str(info.path), "version": info.version,
                         "pinned": singbox.PINNED_VERSION,
                         "version_ok": info.version == singbox.PINNED_VERSION}
    except NorainError as e:
        st["singbox"] = {"error": e.message}
        business = business or BIZ_BINARY_MISSING

    svc = runner.backend(paths).status()
    st["service"] = {"state": svc.state, "pid": svc.pid}
    st["process"] = {"running": bool(svc.child_pid), "pid": svc.child_pid}
    st["restarts"] = svc.restarts
    meta = read_json(paths.meta_json) or {}
    st["config"]["version"] = meta.get("config_version")
    st["config"]["generated_at"] = meta.get("generated_at")
    last = read_json(paths.last_error)
    st["last_error"] = last
    st["block"] = block.status(paths)

    live = control.read_status(paths) or {}
    st["phase"] = live.get("phase")
    st["modules"] = live.get("modules")
    st["monitor"] = live.get("monitor")
    st["rules"] = live.get("rules")
    if live.get("protocol"):
        st.setdefault("proxy", {})["active_protocol"] = live["protocol"]["active"]

    if st["desired"] == RUNNING and svc.state != "running":
        business = (last or {}).get("business_code") or business or BIZ_PROCESS_EXITED
    elif svc.state == "running":
        business = BIZ_OK if st["process"]["running"] else BIZ_PROCESS_EXITED
        # 进程正常时，业务码取监控模块的结论（链路是否真的连通）
        if business == BIZ_OK and st["monitor"]:
            business = st["monitor"]["code"]
    st["business_code"] = business
    st["link_check"] = (st["monitor"] or {}).get("meaning") or (
        "监控还没有结论" if svc.state == "running" else "代理没有运行")
    return st


def cmd_status(args, paths: Paths) -> int:
    st = build_status(paths)
    if args.json:
        print(json.dumps(st, ensure_ascii=False, indent=2))
        return EXIT_OK
    state = {"running": "运行中", "stopped": "已停止", "failed": "失败"}[st["service"]["state"]]
    print(f"状态：{state}（期望：{'运行' if st['desired'] == RUNNING else '停止'}"
          + (f"，阶段：{st['phase']}" if st.get("phase") else "") + "）")
    if st["config"]["valid"]:
        p, local = st["proxy"], st["local_proxy"]
        active = p.get("active_protocol")
        proto = p["protocol"] + (f" → 当前 {active}" if active and p["protocol"] == "auto" else "")
        print(f"服务器：{p['server']}（{proto}），接管方式：{p['traffic_mode']}")
        print(f"本地代理：{local['listen']}:{local['port']}")
        print(f"启动模式：{'正常模式' if st['app']['mode'] == 'normal' else '安全模式'}")
    else:
        print("配置无效，运行 norain config validate 查看详情")
    if st["block"]["active"]:
        print(f"阻断模式：已启用（错误码 {st['block']['code']}，{st['block']['engaged_at']}）。"
              + ("正在修复中，只放行代理服务器。" if st["block"].get("repairing") else "")
              + f"解除：{st['block']['restore_command']}")
    if st.get("monitor"):
        print(f"链路检测：错误码 {st['monitor']['code']}（{st['monitor']['meaning']}）")
    else:
        print(f"链路检测：{st['link_check']}")
    mesh = (st.get("modules") or {}).get("mesh")
    if isinstance(mesh, dict) and mesh.get("enabled"):
        for line in _mesh_lines(mesh):
            print(line.replace("组网（Mesh LAN）：", "组网：", 1))
    print(f"sing-box 重启次数：{st['restarts']}")
    if st["business_code"]:
        print(f"业务码：{st['business_code']}")
    if st["last_error"]:
        print(f"最近错误：{st['last_error']['message']}（{st['last_error']['time']}）")
    for w in st.get("warnings", []):
        print(f"警告：{w}")
    return EXIT_OK


def cmd_check(args, paths: Paths) -> int:
    """逐步骤检查链路。只读；退出码只看有没有失败的步骤，不看警告。"""
    res = checkup.run(paths, only=args.only)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(checkup.report_text(res))
    return EXIT_OK if res["ok"] else EXIT_FAILURE


def cmd_compat(args, paths: Paths) -> int:
    """只读：报告与本机其他代理 / 加速器的冲突和进程放行情况。"""
    cfg = load_config(paths.config)
    detected = compat.detect(cfg)
    _out(args, detected, compat.report_text(detected))
    return EXIT_OK


def cmd_logs(args, paths: Paths) -> int:
    try:
        paths = paths.with_log_dir(load_config(paths.config).logging.directory)
    except NorainError:
        pass
    return cliutil.tail(paths.log_file, lines=args.lines, follow=args.follow)


def _short(value, limit: int = 160) -> str:
    if value in (None, [], {}):
        return "-"
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return text if len(text) <= limit else text[:limit] + "…"


def print_trace(paths: Paths) -> None:
    """-t：每个模块的运行情况和最近一次的返回结果。"""
    live = control.read_status(paths)
    print("\n── 模块运行情况 " + "─" * 40, file=sys.stderr)
    if not live:
        blk = block.status(paths)
        print("内控制模块没有运行，其余模块随之停止。", file=sys.stderr)
        print(f"  block    {'blocking' if blk['active'] else 'idle':<10} {_short(blk if blk['active'] else None)}",
              file=sys.stderr)
        print(f"  watchdog {'running' if maintain.watchdog_alive(paths) else 'stopped'}", file=sys.stderr)
        last = read_json(paths.last_error)
        if last:
            print(f"  最近错误：{_short(last)}", file=sys.stderr)
        return
    print(f"阶段：{live['phase']}   协议：{live['protocol']['active']}   "
          f"监控错误码：{live['monitor']['code']}（{live['monitor']['meaning']}）", file=sys.stderr)
    for name in control.MODULES:
        m = (live.get("modules") or {}).get(name)
        if not m:
            continue
        extra = {k: v for k, v in m.items() if k not in ("state", "last_result")}
        print(f"  {name:<8} {m.get('state', '?'):<10} {_short(extra, 90)}", file=sys.stderr)
        print(f"  {'':<8} 返回结果：{_short(m.get('last_result'), 400)}", file=sys.stderr)


# ---- 控制类：模块 --------------------------------------------------------------

def cmd_module(args, paths: Paths) -> int:
    name = args.name
    if args.action == "status":
        live = control.read_status(paths)
        mod = ((live or {}).get("modules") or {}).get(name)
        if mod is None:
            mod = {"state": "stopped", "note": "内控制模块没有运行"}
            if name == "block":
                mod = {"state": "blocking" if block.is_active(paths) else "idle", "last_result": block.status(paths)}
        _out(args, {"module": name, **mod}, f"{name}：{mod.get('state')}\n"
             + json.dumps({k: v for k, v in mod.items() if k != "state"}, ensure_ascii=False, indent=2))
        return EXIT_OK
    if name in _PASSIVE_HINT:
        raise NorainError(f"{name} 模块不能单独{args.action}", exit_code=EXIT_USAGE, module="control",
                          hint=_PASSIVE_HINT[name])
    resp = control.send(paths, {"op": "module", "name": name, "action": args.action}, timeout=90)
    if not resp.get("ok"):
        raise NorainError(f"{name} {args.action} 没有执行：{resp.get('message')}", exit_code=EXIT_CONFLICT,
                          module="control", retryable=True)
    _out(args, {"module": name, "action": args.action, **resp},
         f"{name}：{resp.get('message')}（当前 {resp.get('module', {}).get('state')}）")
    return EXIT_OK


# ---- 控制类：修复 --------------------------------------------------------------

def cmd_repair(args, paths: Paths) -> int:
    op_id = new_op_id()
    level = args.level
    log = _logger(paths, "repair")
    with op_lock(paths.lock, op=f"repair-{level}", op_id=op_id, timeout=900):
        was_running = get_desired(paths.desired) == RUNNING
        if level == "file":
            rep = repair.repair_files(paths, log)
        elif level == "builtin":
            rep = repair.repair_builtin(paths, log)
            if control.read_status(paths):   # 让正在运行的代理加载复位后的配置
                control.send(paths, {"op": "reload"}, timeout=90)
        else:
            _stop(paths, op_id)              # 这两级会动用户配置和系统配置，必须先停下来
            if level == "full":
                rep = repair.repair_full(paths, log)
                if was_running and rep.ok:
                    _start(paths, op_id)
                    rep.actions.append("已重新启动")
            else:
                rep = repair.repair_reload(paths, start=was_running)
    text = "\n".join(f"· {a}" for a in rep.actions) + "".join(f"\n未修好：{p}" for p in rep.problems)
    _out(args, {**rep.as_dict(), "op_id": op_id}, text)
    return EXIT_OK if rep.ok else EXIT_FAILURE


# ---- 控制类：阻断 --------------------------------------------------------------

def cmd_block(args, paths: Paths) -> int:
    if args.action == "status":
        st = block.status(paths)
        text = "阻断模式：" + ("已启用" if st["active"] else "未启用")
        if st["active"]:
            text += (f"\n错误码：{st['code']}  原因：{st['reason']}\n进入时间：{st['engaged_at']}\n"
                     + "可能原因：\n" + "".join(f"  · {g}\n" for g in st["guesses"])
                     + f"解除：{st['restore_command']}\n不依赖 Norain 的手工恢复：{st['manual_restore']}")
        _out(args, st, text)
        return EXIT_OK
    if args.action == "off":
        res = block.release(paths, log=_logger(paths, "block"), force=bool(getattr(args, "force", False)))
        _out(args, res, ("已解除阻断，防火墙恢复正常放行。" if res["was_active"] else "当前不在阻断模式。")
             + "\n注意：这不代表代理已修复，此时代理不一定在运行；流量会直连。启动代理：norain start")
        return EXIT_OK
    # on：手动进入阻断（同自动触发时一样，结束其他所有模块）
    cfg = load_config(paths.config)
    op_id = new_op_id()
    with op_lock(paths.lock, op="block", op_id=op_id):
        st = block.engage(cfg, paths, code=0, reason="用户手动进入阻断模式", log=_logger(paths, "block"),
                          notify=False)
        _stop(paths, op_id)
    _out(args, {"active": True, "allowed": st["allowed"], "unresolved": st["unresolved"]},
         "已进入阻断模式，其他模块已停止。解除：norain block off"
         + ("\n没能解析（因此没有放行）：" + "、".join(st["unresolved"]) if st["unresolved"] else ""))
    return EXIT_OK


# ---- 控制类：一次性执行某个模块的某个功能 --------------------------------------

def cmd_once(args, paths: Paths) -> int:
    what, live = args.what, control.read_status(paths)
    if what == "monitor":
        if live:
            resp = control.send(paths, {"op": "monitor"}, timeout=120)
            _out(args, resp, resp.get("text", ""))
            return EXIT_OK
        cfg = load_config(paths.config)
        try:
            geo = rules.Geo(runner.locate_singbox(paths).path, paths)
        except NorainError:
            geo = None
        rnd = monitor.run_round(cfg, monitor.Ports(), geo)
        _out(args, {"result": rnd.as_dict(), "standalone": True},
             "（代理没有运行：只检测直连，走代理的项目一律为无返回）\n" + monitor.report_text(rnd))
        return EXIT_OK
    if what == "scan":
        res = repair.scan(paths)
        _out(args, res, f"缺失 {len(res['missing'])} 个，损坏 {len(res['damaged'])} 个，sing-box：{res['singbox']}"
             + "".join(f"\n  缺失 {f}" for f in res["missing"]) + "".join(f"\n  损坏 {f}" for f in res["damaged"])
             + (f"\n不检查程序文件：{res['skipped']}" if res.get("skipped") else "")
             + ("" if res["manifest"] else "\n没有哈希清单（不是通过 norain install 安装的）"))
        return EXIT_OK
    if what == "rules-update":
        if live:
            resp = control.send(paths, {"op": "rules-update"}, timeout=180)
            rep = resp.get("result") or {}
        else:
            rep = rules.update(load_config(paths.config), paths,
                               binary=runner.locate_singbox(paths).path)
        _out(args, rep, f"已更新：{'、'.join(rep.get('updated', [])) or '无'}；未变化："
             f"{'、'.join(rep.get('unchanged', [])) or '无'}"
             + "".join(f"\n失败 {k}：{v}" for k, v in (rep.get("failed") or {}).items()))
        return EXIT_FAILURE if rep.get("failed") else EXIT_OK
    if what == "rules-rollback":
        if not args.arg:
            raise NorainError("需要规则集名称", exit_code=EXIT_USAGE, module="routing",
                              hint="例如：norain once rules-rollback geoip-cn")
        if not rules.rollback(paths, args.arg):
            raise NorainError(f"{args.arg} 没有可回滚的上一版本", exit_code=EXIT_CONFLICT, module="routing")
        note = _apply_running(paths)
        _out(args, {"rolled_back": args.arg}, f"{args.arg} 已回滚到上一版本。\n{note}")
        return EXIT_OK
    # 以下两个功能需要代理在运行（要用它的本地探测入口）
    if not live:
        raise NorainError("这个功能需要代理在运行", exit_code=EXIT_CONFLICT, module="control",
                          hint="先运行 norain start")
    if what == "select":
        resp = control.send(paths, {"op": "select"}, timeout=120)
        if not resp.get("ok"):
            raise NorainError(resp.get("message", "没有执行"), exit_code=EXIT_CONFLICT, module="control")
        _out(args, resp, f"当前协议：{resp['active']}（{'已切换' if resp['switched'] else '未切换'}：{resp['reason']}）\n"
             + json.dumps(resp["result"], ensure_ascii=False, indent=2))
        return EXIT_OK
    if not args.arg:
        raise NorainError("需要域名", exit_code=EXIT_USAGE, module="routing",
                          hint="例如：norain once route example.com")
    resp = control.send(paths, {"op": "route", "domain": args.arg}, timeout=180)
    v = resp.get("result") or {}
    _out(args, resp, f"{v.get('domain')}：{v.get('decision')}"
         + ("（已更新名单，稍后自动重载）" if v.get("changed") else "")
         + "".join(f"\n  {s}" for s in v.get("steps", [])))
    return EXIT_OK


# ---- 控制类：安装与卸载 --------------------------------------------------------

def cmd_install(args, paths: Paths) -> int:
    res = install.install(
        paths, archive=Path(args.singbox_archive) if args.singbox_archive else None,
        sha256=args.singbox_sha256, singbox_path=Path(args.singbox_path) if args.singbox_path else None,
        config_src=Path(args.config) if args.config else None, server=args.server or "",
        traffic_mode=args.traffic_mode, protocol=args.protocol, force=args.force, start=not args.no_start)
    _out(args, res, "\n".join(f"· {s}" for s in res["steps"]) + "".join(f"\n注意：{w}" for w in res["warnings"])
         + f"\n\n配置文件：{res['config']}\n`norain` 命令和环境变量在新开的终端里生效。")
    if not args.no_start and not res.get("started"):
        return EXIT_FAILURE   # 装完没起来不能报成功，否则脚本会把失败当成功
    return EXIT_OK


def cmd_uninstall(args, paths: Paths) -> int:
    if not args.yes:
        if not sys.stdin.isatty():
            raise NorainError("卸载会删除全部配置和数据，需要确认", exit_code=EXIT_USAGE, module="install",
                              hint="加 --yes")
        if input("将删除 Norain 的全部配置、数据、自启动项和环境变量。输入 yes 确认：").strip().lower() != "yes":
            print("已取消")
            return EXIT_OK
    res = install.uninstall(paths)
    _out(args, res, "\n".join(f"· {d}" for d in res["done"]) + "".join(f"\n未完成：{e}" for e in res["errors"])
         + "\n" + res["note"])
    return EXIT_FAILURE if res["errors"] else EXIT_OK


# ---- 组网（Mesh LAN）-----------------------------------------------------------

def _mesh_state(paths: Paths) -> dict:
    """优先用运行中的模块状态；没有运行就读配置判断启用与否。"""
    st = build_status(paths)
    mesh = (st.get("modules") or {}).get("mesh")
    if isinstance(mesh, dict):
        return mesh
    try:
        cfg = load_config(paths.config)
    except NorainError:
        return {"state": "disabled", "enabled": False}
    return {"state": "stopped", "enabled": bool(cfg.mesh.enabled), "configured": True}


def _mesh_lines(mesh: dict) -> list[str]:
    lines: list[str] = []
    if not mesh.get("enabled"):
        lines.append("组网（Mesh LAN）：未启用（cfg.toml 里 [mesh] enabled = true）")
        return lines
    state = mesh.get("state")
    if state == "failed":
        lines.append(f"组网（Mesh LAN）：启动失败：{mesh.get('error')}")
    elif state != "running":
        lines.append(f"组网（Mesh LAN）：已启用，当前 {state}（代理没有运行？）")
    else:
        lines.append(f"组网（Mesh LAN）：运行中（{mesh.get('mode')}），自身虚拟 IP "
                     f"{mesh.get('virtual_ip') or '-'}，房间 {str(mesh.get('room_id') or '')[:8]}，"
                     f"信令 {mesh.get('signaling')}")
        tun_info = mesh.get("tun") or {}
        if tun_info:
            if tun_info.get("active"):
                lines.append(f"  TUN：{tun_info.get('name')}（MTU {tun_info.get('mtu')}，"
                             f"只走 {mesh.get('virtual_ip') or ''}/24 所在虚拟网段）")
            elif tun_info.get("error"):
                lines.append(f"  TUN：未启用（{tun_info.get('error')}）")
        for fwd in mesh.get("forwards") or []:
            lines.append(f"  转发：{fwd['listen']}:{fwd['local_port']} → "
                         f"{fwd['peer']}:{fwd['remote_port']}")
        peers = mesh.get("peers") or []
        if not peers:
            lines.append("  peer：还没有（等对方加入同一房间）")
        for item in peers:
            text = (f"  peer：{item.get('virtual_ip') or '-'}  {item.get('node')}  "
                    f"{item.get('state')}")
            if item.get("path"):
                text += f"/{item['path']}"
            if item.get("rtt_ms") is not None:
                text += f"  RTT {item['rtt_ms']}ms"
            lines.append(text)
    return lines


def cmd_mesh_status(args, paths: Paths) -> int:
    mesh = _mesh_state(paths)
    _out(args, mesh, "\n".join(_mesh_lines(mesh)))
    return EXIT_OK


def cmd_mesh_peers(args, paths: Paths) -> int:
    mesh = _mesh_state(paths)
    peers = mesh.get("peers") or []
    if args.json:
        print(json.dumps(peers, ensure_ascii=False, indent=2))
        return EXIT_OK
    if not mesh.get("enabled") or mesh.get("state") != "running":
        print("\n".join(_mesh_lines(mesh)))
        return EXIT_OK
    if not peers:
        print("还没有 peer")
        return EXIT_OK
    for item in peers:
        text = f"{str(item.get('virtual_ip') or '-'):<12} {item.get('node')}  {item.get('state')}"
        if item.get("path"):
            text += f"/{item['path']}"
        if item.get("rtt_ms") is not None:
            text += f"  RTT {item['rtt_ms']}ms"
        print(text)
    return EXIT_OK


def cmd_mesh_share(args, paths: Paths) -> int:
    request = {"op": "mesh_share", "port": args.port}
    if args.peer:
        request["peer"] = args.peer
    try:
        resp = control.send(paths, request, timeout=30)
    except NorainError as e:
        return _fail(args, e)
    if not resp.get("ok"):
        print(resp.get("message") or "转发失败")
        return EXIT_FAILURE
    if args.json:
        print(json.dumps(resp, ensure_ascii=False))
        return EXIT_OK
    print(f"访客在《我的世界》「多人游戏 → 直接连接」填：{resp['address']}")
    print(f"（经组网转发到 {resp['peer']}:{resp['port']}；主机照常「对局域网开放」）")
    return EXIT_OK


def cmd_mesh_ping(args, paths: Paths) -> int:
    try:
        resp = control.send(paths, {"op": "mesh_ping", "peer": args.peer,
                                    "timeout": args.timeout}, timeout=args.timeout + 15)
    except NorainError as e:
        return _fail(args, e)
    if not resp.get("ok"):
        if args.json:
            print(json.dumps(resp, ensure_ascii=False, indent=2))
        else:
            print(resp.get("message") or "ping 失败")
            peer = resp.get("peer")
            if peer:
                print(f"当前状态：{peer.get('virtual_ip')} {peer.get('state')}"
                      + (f"/{peer.get('path')}" if peer.get("path") else ""))
        return EXIT_FAILURE
    peer = resp["peer"]
    text = f"{peer['virtual_ip']}  {peer['node']}  {peer['path']}"
    if peer.get("rtt_ms") is not None:
        text += f"  RTT {peer['rtt_ms']}ms"
    _out(args, resp, text)
    return EXIT_OK


def cmd_mesh_cache(args, paths: Paths) -> int:
    from .mesh import cache as mesh_cache, identity as mesh_identity
    mesh_dir = paths.state / "mesh"
    store = mesh_cache.CacheStore(mesh_dir)
    if args.action == "clear":
        store.clear()
        print(f"已清除 {mesh_dir / 'cache.bin'}（身份密钥保留）")
        return EXIT_OK
    if not store.path.exists():
        print("没有缓存")
        return EXIT_OK
    try:
        master = mesh_identity.load_or_create_master_key(mesh_dir)
        raw = store.load(master)
    except Exception as e:  # noqa: BLE001
        print(f"缓存读不出：{type(e).__name__}: {e}")
        return EXIT_FAILURE
    if raw is None:
        print("缓存不存在、已过期或无法解密（密钥换了 / 文件损坏）")
        return EXIT_FAILURE
    if args.json:
        print(json.dumps(raw, ensure_ascii=False, indent=2))
        return EXIT_OK
    print(f"缓存：房间 {raw.get('room_id')}，epoch {raw.get('room_epoch')}，"
          f"server {raw.get('server')}，本地端口 {raw.get('local_port')}")
    print(f"自身：{raw.get('self', {}).get('node_id')} / {raw.get('self', {}).get('virtual_ip')}")
    for item in raw.get("peers", []):
        print(f"  {item.get('virtual_ip')}  {item.get('node_id')}  "
              f"{', '.join(item.get('endpoints') or []) or '-'}  last_ok={item.get('last_ok')}")
    return EXIT_OK


def cmd_mesh_id(args, paths: Paths) -> int:
    from .mesh import identity as mesh_identity
    mesh_dir = paths.state / "mesh"
    if not (mesh_dir / mesh_identity.IDENTITY_FILE).exists():
        print("还没有身份（mesh 第一次启动时生成）")
        return EXIT_OK
    try:
        master = mesh_identity.load_or_create_master_key(mesh_dir)
        ident = mesh_identity.load_or_create_identity(mesh_dir, master)
    except Exception as e:  # noqa: BLE001
        print(f"身份读不出：{type(e).__name__}: {e}")
        return EXIT_FAILURE
    import base64
    _out(args, {"node_id": ident.node_id,
                "public_key": base64.b64encode(ident.public_key).decode("ascii")},
         f"节点 ID：{ident.node_id}")
    return EXIT_OK


def cmd_mesh_test(args, paths: Paths) -> int:
    """只读诊断：配置、房间密钥、身份、缓存、运行状态。"""
    from norain_core import mesh_crypto as mcr
    from norain_core.secrets import resolve as resolve_secret
    from .mesh import cache as mesh_cache, identity as mesh_identity
    lines: list[str] = []
    try:
        cfg = load_config(paths.config)
    except NorainError as e:
        return _fail(args, e)
    mesh = cfg.mesh
    if not mesh.enabled:
        print("组网未启用（cfg.toml 里 [mesh] enabled = true）")
        return EXIT_OK
    mesh_dir = paths.state / "mesh"
    try:
        material = resolve_secret(mesh.room_key_ref, field="mesh.room_key_ref").value
        mcr.room_key(material.encode("utf-8"), mesh.room)
        lines.append("房间密钥：可读")
    except Exception as e:  # noqa: BLE001
        lines.append(f"房间密钥：读不出（{e}）")
    try:
        if (mesh_dir / mesh_identity.IDENTITY_FILE).exists():
            master = mesh_identity.load_or_create_master_key(mesh_dir)
            ident = mesh_identity.load_or_create_identity(mesh_dir, master)
            lines.append(f"身份：{ident.node_id}（已存在）")
        else:
            lines.append("身份：还没生成（第一次启动时生成）")
    except Exception as e:  # noqa: BLE001
        lines.append(f"身份：读不出（{type(e).__name__}: {e}）")
    try:
        if (mesh_dir / mesh_cache.CACHE_FILE).exists():
            master = mesh_identity.load_or_create_master_key(mesh_dir)
            raw = mesh_cache.CacheStore(mesh_dir).load(master)
            if raw is None:
                lines.append("缓存：存在但无法解密或已过期")
            else:
                lines.append(f"缓存：{len(raw.get('peers', []))} 个 peer，epoch "
                             f"{raw.get('room_epoch')}，server {raw.get('server')}")
        else:
            lines.append("缓存：无")
    except Exception as e:  # noqa: BLE001
        lines.append(f"缓存：读不出（{type(e).__name__}: {e}）")
    st = _mesh_state(paths)
    lines.extend(_mesh_lines({"enabled": True, **st}))
    _out(args, {"config": mesh.model_dump(mode="json"), "status": st}, "\n".join(lines))
    return EXIT_OK


# ---- 入口 ----------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="以 JSON 输出结果")
    common.add_argument("-t", "--trace", action="store_true",
                        help="调试：执行后显示每个模块的运行情况和返回结果")
    p = argparse.ArgumentParser(prog="norain", description="Norain 客户端")
    sub = p.add_subparsers(dest="command", required=True, metavar="<命令>")

    def add(parent, name, func, help_):
        sp = parent.add_parser(name, parents=[common], help=help_)
        sp.set_defaults(func=func)
        return sp

    # 配置类
    cfg = sub.add_parser("config", help="配置").add_subparsers(dest="sub", required=True)
    add(cfg, "validate", cmd_config_validate, "校验 cfg.toml 并运行 sing-box check")
    add(cfg, "show", cmd_config_show, "显示生效配置（隐藏秘密）")
    add(cfg, "edit", cmd_config_edit, "在编辑器里修改 cfg.toml（保存后校验）")
    add(cfg, "path", cmd_config_path, "显示配置、状态、日志的位置")
    st = add(cfg, "set", cmd_config_set, "设置任意配置项，例如 config set dns.mode split")
    st.add_argument("key")
    st.add_argument("value")
    add(cfg, "protocol", cmd_config_protocol, "协议：自适应 / Hysteria2 / Trojan").add_argument(
        "protocol", choices=["auto", "hysteria2", "trojan"])
    add(cfg, "mode", cmd_config_mode, "启动模式：normal（开机自启动）/ safe（只手动启动）").add_argument(
        "mode", choices=["normal", "safe"])
    sv = add(cfg, "server", cmd_config_server, "代理服务器")
    sv.add_argument("host")
    sv.add_argument("--hy2-port", type=int)
    sv.add_argument("--trojan-port", type=int)
    sv.add_argument("--credential-ref", help="file:<密码文件> 或 env:<变量名>")
    dn = add(cfg, "dns", cmd_config_dns, "DNS（不带参数时显示当前设置）")
    dn.add_argument("--mode", choices=["local", "split", "proxy"])
    dn.add_argument("--domestic", help="国内 DNS 的 IP")
    dn.add_argument("--proxy", help="经代理访问的 DNS，https://… 或 IP")
    dn.add_argument("--strategy", choices=["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"])

    ls = add(sub, "list", cmd_list, "白名单 / 黑名单 / 蓝名单 / 监控测试名单")
    ls.add_argument("name", choices=list(LISTS))
    ls.add_argument("action", nargs="?", default="show", choices=["show", "add", "remove"])
    ls.add_argument("entries", nargs="*")

    # 控制类
    cn = add(sub, "connect", cmd_connect, "一行连上：填服务器和密钥，生成配置并启动")
    cn.add_argument("server", help="代理服务器地址（域名或 IP）")
    cn.add_argument("--key", help="密码；也可以写 file:<路径> 或 env:<变量名>")
    cn.add_argument("--protocol", choices=["auto", "hysteria2", "trojan"], default="auto")
    cn.add_argument("--hy2-port", type=int, default=443, help="hysteria2 端口（UDP，默认 443）")
    cn.add_argument("--trojan-port", type=int, default=443, help="trojan 端口（TCP，默认 443）")
    cn.add_argument("--server-name", help="SNI；留空用服务器地址")
    cn.add_argument("--insecure", action="store_true", help="跳过证书校验（服务端是自签证书时用）")
    cn.add_argument("--no-start", action="store_true", help="只写配置，不启动")
    sv = add(sub, "server", cmd_server, "在服务端执行 norain-server 指令，结果传回客户端")
    sv.add_argument("--host", help="SSH 主机；默认用配置里的服务器地址")
    sv.add_argument("--ssh-user", default=remote.DEFAULT_USER, help="SSH 用户（默认 root）")
    sv.add_argument("--ssh-port", type=int, help="SSH 端口")
    sv.add_argument("--ssh-key", help="SSH 私钥路径")
    sv.add_argument("--remote-bin", default=remote.DEFAULT_BIN,
                    help="服务端 norain-server 的路径/命令名（venv 安装时写全路径）")
    sv.add_argument("--remote-env", action="append", default=[], metavar="K=V",
                    help="给远端命令临时加环境变量，可重复；例如 NORAIN_SERVER_HOME=/opt/norain")
    sv.add_argument("--timeout", type=float, default=remote.TIMEOUT, help="远端执行超时（秒）")
    sv.add_argument("remote", nargs=argparse.REMAINDER,
                    help="norain-server 的指令，例如 status / config show / clash")
    add(sub, "start", cmd_start, "启动代理（处于阻断模式时先自动解除）")
    add(sub, "stop", cmd_stop, "停止代理（之后不会被自动拉起）")
    add(sub, "restart", cmd_restart, "重启代理")
    bt = add(sub, "boot", cmd_boot, "启动模块的入口（开机自启动项调用）")
    bt.add_argument("--autostart", action="store_true", help="用户手动停止过时不启动")
    add(sub, "status", cmd_status, "查看状态")
    ck = add(sub, "check", cmd_check, "逐步骤检查链路，指出第一个失败的步骤（只读）")
    ck.add_argument("--only", nargs="+", metavar="STEP",
                    help="只显示这些步骤（前置步骤仍会运行）："
                         + "、".join(k for k, _, _ in checkup.STEPS))
    add(sub, "compat", cmd_compat, "检测本机其他代理 / 加速器的冲突（只读）")
    ms = sub.add_parser("mesh", help="P2P 虚拟组网（Mesh LAN）")
    msub = ms.add_subparsers(dest="sub", required=True)
    add(msub, "status", cmd_mesh_status, "查看组网状态")
    add(msub, "peers", cmd_mesh_peers, "查看 peer 与路径")
    mg = add(msub, "share", cmd_mesh_share, "按需加本地转发（非 TUN 模式）并打印访客要填的地址")
    mg.add_argument("port", type=int, help="主机在《我的世界》里开放的端口")
    mg.add_argument("--peer", help="主机虚拟 IP；默认虚拟网段 .1")
    mpg = add(msub, "ping", cmd_mesh_ping, "等待 / 查看某个虚拟 IP 的连通")
    mpg.add_argument("peer", help="虚拟 IP，例如 10.66.0.1")
    mpg.add_argument("--timeout", type=float, default=5.0)
    mch = add(msub, "cache", cmd_mesh_cache, "查看 / 清除加密缓存")
    mch.add_argument("action", nargs="?", default="show", choices=["show", "clear"])
    add(msub, "id", cmd_mesh_id, "显示本机节点 ID")
    add(msub, "test", cmd_mesh_test, "只读诊断：配置、密钥、身份、缓存、运行状态")
    rn = add(sub, "run", cmd_run, "前台运行内控制模块")
    rn.add_argument("--autostart", action="store_true", help="期望状态不是 running 时直接退出")
    lg = add(sub, "logs", cmd_logs, "查看日志")
    lg.add_argument("-f", "--follow", action="store_true")
    lg.add_argument("-n", "--lines", type=int, default=50)

    md = add(sub, "module", cmd_module, "启动 / 结束 / 重启 / 查看单个模块")
    md.add_argument("name", choices=list(control.MODULES))
    md.add_argument("action", choices=["start", "stop", "restart", "status"])

    rp = add(sub, "repair", cmd_repair, "修复：file（文件）/ builtin（内置配置）/ full（完全配置）/ reload（重载）")
    rp.add_argument("level", choices=["file", "builtin", "full", "reload"])

    bk = add(sub, "block", cmd_block, "阻断模式：status / off（手动解除）/ on（手动进入）")
    bk.add_argument("action", choices=["status", "off", "on"])
    # 修复还没成功时（repairing），off 需要显式确认：放开后流量会直连
    bk.add_argument("--force", action="store_true", help="代理仍未修复时也强行解除（流量会直连）")

    on = add(sub, "once", cmd_once, "一次性执行某个模块的某个功能")
    on.add_argument("what", choices=["monitor", "select", "route", "rules-update", "rules-rollback", "scan"],
                    help="monitor 立即检测一轮；select 立即测速选协议；route <域名> 判断分流；"
                         "rules-update 更新规则集；rules-rollback <名称> 回滚；scan 扫描程序文件")
    on.add_argument("arg", nargs="?")

    ins = add(sub, "install", cmd_install, "安装：sing-box、默认配置、norain 命令、环境变量、开机自启动")
    ins.add_argument("--singbox-archive", help="本地的 sing-box 压缩包（不联网）")
    ins.add_argument("--singbox-sha256", help="压缩包的 SHA-256（默认用锁定文件里的值）")
    ins.add_argument("--singbox-path", help="直接使用已有的 sing-box 可执行文件")
    ins.add_argument("--config", help="用这份 cfg.toml 作为初始配置")
    ins.add_argument("--server", help="代理服务器域名或 IP（也可以用环境变量 NORAIN_SERVER）")
    ins.add_argument("--traffic-mode", default="system-proxy", choices=["tun", "mixed", "system-proxy"])
    ins.add_argument("--protocol", default="auto", choices=["auto", "hysteria2", "trojan"])
    ins.add_argument("--force", action="store_true", help="覆盖已有的 cfg.toml（先备份）")
    ins.add_argument("--no-start", action="store_true", help="安装后不启动")
    un = add(sub, "uninstall", cmd_uninstall, "完全卸载并清除痕迹")
    un.add_argument("--yes", action="store_true", help="不询问，直接卸载")

    add(sub, "_watchdog", cmd_watchdog, argparse.SUPPRESS)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    paths = Paths.from_env()
    try:
        code = args.func(args, paths)
    except NorainError as e:
        code = _fail(args, e)
    except KeyboardInterrupt:
        return 130
    if getattr(args, "trace", False) and args.command not in ("run", "_watchdog", "uninstall"):
        try:
            print_trace(paths)
        except Exception as e:  # noqa: BLE001 调试输出出错不能改变命令的退出码
            print(f"（无法读取模块状态：{e}）", file=sys.stderr)
    return code


if __name__ == "__main__":  # python -m norain.cli 也要能用；缺了它会静默退出 0
    raise SystemExit(main())
