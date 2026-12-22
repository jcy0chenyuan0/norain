"""PPTP / L2TP 服务端：让手机和电脑的系统 VPN 客户端直接连（不需要 Clash）。

sing-box 不提供 PPTP / L2TP 服务端，这部分由外部系统组件承担：

- **L2TP/IPsec**：xl2tpd + libreswan（IKEv1 + PSK + CHAP/MSCHAPv2）。
  注意不能用 strongSwan 6：它已经移除了 IKEv1，而系统 VPN 客户端的「L2TP/IPSec PSK」走 IKEv1。
- **PPTP**：poptop 的 pptpd + pptpctrl（MSCHAPv2 + MPPE-128）。
  Ubuntu 26.04 源里已经删掉了 pptpd，`vpn prepare` 会从固定地址下载源码、校验 SHA-256 后编译。

norain-server 负责：按 server.toml 生成全部守护配置、备份将被覆盖的原文件、配置 NAT 与转发、
开防火墙、启停 systemd 服务；`vpn show` 打印系统 VPN 客户端要填的字段。

约束（ADR 0019）：只支持 Linux；服务端必须能免密 SSH 管理（root / systemd）；
PPTP 还需要云安全组放行 TCP 1723 和 GRE（IP 协议 47）—— 很多云默认只放 TCP/UDP 端口，GRE 会被丢。
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import secrets as pysecrets
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from norain_core import atomic, osutil
from norain_core.errors import (BIZ_CONFIG, EXIT_CONFIG, EXIT_DEPENDENCY, EXIT_PERMISSION, EXIT_USAGE,
                                NorainError)
from norain_core.secrets import resolve as resolve_secret

from .model import ServerConfig
from .paths import Paths

MARK = "# managed by norain-server (vpn)"
IPSEC_CONF = "/etc/ipsec.conf"
IPSEC_SECRETS = "/etc/ipsec.secrets"
XL2TPD_CONF = "/etc/xl2tpd/xl2tpd.conf"
PPP_XL2TPD = "/etc/ppp/options.xl2tpd"
PPP_CHAP = "/etc/ppp/chap-secrets"
PPTpD_CONF = "/etc/pptpd.conf"
PPP_PPTPD = "/etc/ppp/pptpd-options"
SYSCTL_FILE = "/etc/sysctl.d/99-norain-vpn.conf"
PPTpD_UNIT = "/etc/systemd/system/pptpd.service"

L2TP_PORTS = (("udp", 500, "l2tp-ipsec"), ("udp", 4500, "l2tp-ipsec-nat"),
              ("udp", 1701, "l2tp"))
PPTP_PORTS = (("tcp", 1723, "pptp"),)
DNS_SERVERS = ("1.1.1.1", "8.8.8.8")

PPTpD_URL = ("https://downloads.sourceforge.net/project/poptop/pptpd/pptpd-1.4.0/"
             "pptpd-1.4.0.tar.gz")
PPTpD_SHA256 = "8fcd8b8a42de2af59e9fe8cbaa9f894045c977f4d038bbd6346a8522bb7f06c0"


# ---- 纯函数：从配置算出地址池、用户和文件内容 ---------------------------------

def pool(cidr: str) -> tuple[ipaddress.IPv4Network, str, str, str]:
    """地址池 → (网段, 服务端地址, 第一个客户端地址, 最后一个客户端地址)。

    服务端占网段第一个可用地址；其余全部分给客户端。要求 IPv4 且至少能放 4 个地址
    （/29 及以上），校验层会先挡掉不合法/太小的网段。
    """
    network = ipaddress.IPv4Network(cidr, strict=False)
    hosts = list(network.hosts())
    if len(hosts) < 4:
        raise NorainError(f"VPN 地址池 {cidr} 太小（至少需要 4 个可用地址）",
                          exit_code=EXIT_CONFIG, business_code=BIZ_CONFIG, module="vpn")
    return network, str(hosts[0]), str(hosts[1]), str(hosts[-1])


def resolve_users(cfg: ServerConfig, server_password: str) -> list[tuple[str, str]]:
    """VPN 用户列表。没配 [[vpn.users]] 时用默认用户 norain + 服务端已有的密码。"""
    if not cfg.vpn.users:
        return [("norain", server_password)]
    out: list[tuple[str, str]] = []
    for user in cfg.vpn.users:
        password = user.password
        if not password:
            password = resolve_secret(user.password_ref, field="vpn.users.password_ref").value
        out.append((user.name, password))
    return out


def _chap_value(text: str) -> str:
    if text and all(ch.isalnum() or ch in "._-+@/" for ch in text):
        return text
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _ipsec_secret(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def render(cfg: ServerConfig, server_password: str) -> dict[str, str]:
    """生成全部守护配置文件的内容：{绝对路径: 内容}。不碰磁盘、不执行命令。"""
    users = resolve_users(cfg, server_password)
    files: dict[str, str] = {}
    enabled_l2tp = cfg.vpn.l2tp.enabled
    enabled_pptp = cfg.vpn.pptp.enabled

    if enabled_l2tp:
        _, server_ip, first, last = pool(cfg.vpn.l2tp.address)
        psk = cfg.vpn.l2tp.psk or resolve_secret(cfg.vpn.l2tp.psk_ref,
                                                 field="vpn.l2tp.psk_ref").value
        files[IPSEC_CONF] = "\n".join([
            f"{MARK}；请勿手改",
            "config setup",
            "    protostack=netkey",
            "    uniqueids=no",
            "    plutodebug=none",
            # libreswan 4.14+（含 5.x）默认 ikev1-policy=drop，会把 IKEv1 连接拒之门外；
            # 手机 / 电脑的 L2TP 客户端只用 IKEv1，必须显式 accept 才能加载 conn（2026-12-22 修复）。
            "    ikev1-policy=accept",
            "",
            "conn l2tp-psk",
            "    authby=secret",
            "    pfs=no",
            "    auto=add",
            "    rekey=no",
            "    keyingtries=3",
            "    ikelifetime=8h",
            "    keylife=1h",
            "    type=transport",
            "    left=%defaultroute",
            "    leftprotoport=17/1701",
            "    right=%any",
            "    rightprotoport=17/%any",
            "    rightsubnet=vhost:%priv,%no",
            "    ikev2=never",             # 系统客户端的 L2TP/IPSec PSK 只支持 IKEv1
            "    encapsulation=yes",       # 强制 NAT-T：云上只放开 UDP 时也能过
            "    ike=aes256-sha1;modp2048,aes128-sha1;modp2048",
            "    phase2alg=aes256-sha1,aes128-sha1",
            ""])
        files[IPSEC_SECRETS] = f'{MARK}\n: PSK "{_ipsec_secret(psk)}"\n'
        files[XL2TPD_CONF] = "\n".join([
            "[global]",                     # xl2tpd 不认注释（节前节内都会报错），这里不能写标记
            "ipsec saref = yes",
            "listen-addr = 0.0.0.0",
            "port = 1701",
            "",
            "[lns default]",
            f"ip range = {first}-{last}",
            f"local ip = {server_ip}",
            "require chap = yes",
            "refuse pap = yes",
            "require authentication = yes",
            "name = l2tpd",
            f"pppoptfile = {PPP_XL2TPD}",
            "length bit = yes",
            ""])
        files[PPP_XL2TPD] = "\n".join([
            f"{MARK}；请勿手改",
            "require-mschap-v2",
            *[f"ms-dns {d}" for d in DNS_SERVERS],
            "asyncmap 0",
            "auth",
            "crtscts",
            "lock",
            "hide-password",
            "modem",
            "name l2tpd",
            "proxyarp",
            "lcp-echo-interval 30",
            "lcp-echo-failure 4",
            "noccp",
            "connect-delay 5000",
            "mtu 1400",
            "mru 1400",
            ""])

    if enabled_pptp:
        _, server_ip, first, last = pool(cfg.vpn.pptp.address)
        # pptpd 的 remoteip 只认「同一个 /24 里最后一段的范围」：10.91.0.2-254。
        # 写成 10.91.0.2-10.91.0.254 会被它解析成 10.91.0.2-10。
        # 网段跨 /24（例如 /16）时只把服务器所在的那个 /24 给 PPTP。
        server_q = server_ip.rsplit(".", 1)[0]
        if first.rsplit(".", 1)[0] != server_q:
            first = f"{server_q}.2"
        if last.rsplit(".", 1)[0] != server_q:
            last = f"{server_q}.254"
        pptp_range = f"{first}-{last.rsplit('.', 1)[1]}"
        files[PPTpD_CONF] = "\n".join([
            f"{MARK}；请勿手改",
            f"option {PPP_PPTPD}",
            # 不写 logwtmp：那会让 pptpd 给 pppd 传 plugin pptpd-logwtmp.so，
            # 而这个插件依赖旧 pppd API，源码编译不出来（我们用不到 wtmp 记账）
            f"localip {server_ip}",
            f"remoteip {pptp_range}",
            ""])
        files[PPP_PPTPD] = "\n".join([
            f"{MARK}；请勿手改",
            "name pptpd",
            "refuse-pap",
            "refuse-chap",
            "refuse-mschap",
            "require-mschap-v2",
            "require-mppe-128",
            *[f"ms-dns {d}" for d in DNS_SERVERS],
            "proxyarp",
            "lock",
            "nobsdcomp",
            "novj",
            "novjccomp",
            "nologfd",
            ""])
        files[PPTpD_UNIT] = "\n".join([
            f"{MARK}；请勿手改",
            "[Unit]",
            "Description=PoPToP PPTP Server (norain-server)",
            "After=network.target",
            "",
            "[Service]",
            "Type=simple",
            "ExecStart=/usr/sbin/pptpd -f",
            "Restart=on-failure",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            ""])

    # chap-secrets 一张表给 xl2tpd（l2tpd）和 pptpd（pptpd）共用
    chap: list[str] = [f"{MARK}；请勿手改"]
    for name, password in users:
        if enabled_l2tp:
            chap.append(f"{_chap_value(name)} l2tpd {_chap_value(password)} *")
        if enabled_pptp:
            chap.append(f"{_chap_value(name)} pptpd {_chap_value(password)} *")
    files[PPP_CHAP] = "\n".join(chap) + "\n"

    files[SYSCTL_FILE] = "\n".join([
        f"{MARK}；请勿手改",
        "# VPN 客户端转发 + IPsec/L2TP 需要的内核参数",
        "net.ipv4.ip_forward=1",
        "net.ipv4.conf.all.accept_redirects=0",
        "net.ipv4.conf.default.accept_redirects=0",
        "net.ipv4.conf.all.send_redirects=0",
        "net.ipv4.conf.default.send_redirects=0",
        "net.ipv4.conf.all.rp_filter=0",
        "net.ipv4.conf.default.rp_filter=0",
        ""])
    return files


def services(cfg: ServerConfig) -> dict[str, list[str]]:
    """启用的 VPN 协议 → 对应的 systemd 服务。"""
    out: dict[str, list[str]] = {}
    if cfg.vpn.l2tp.enabled:
        out["l2tp"] = ["ipsec", "xl2tpd"]
    if cfg.vpn.pptp.enabled:
        out["pptp"] = ["pptpd"]
    return out


def firewall_ports(cfg: ServerConfig) -> list[tuple[str, int, str]]:
    """VPN 需要放行的 (协议, 端口, 用途)。GRE 没有端口，由 apply 单独加 iptables 规则。"""
    if not cfg.vpn.enabled:
        return []
    out: list[tuple[str, int, str]] = []
    if cfg.vpn.l2tp.enabled:
        out += list(L2TP_PORTS)
    if cfg.vpn.pptp.enabled:
        out += list(PPTP_PORTS)
    return out


def pools(cfg: ServerConfig) -> list[tuple[str, ipaddress.IPv4Network, str, str]]:
    """所有启用的 (协议, 网段, 服务端地址, 客户端范围) —— NAT 规则按它生成。"""
    out = []
    if cfg.vpn.l2tp.enabled:
        net, server_ip, first, last = pool(cfg.vpn.l2tp.address)
        out.append(("l2tp", net, first, last))
    if cfg.vpn.pptp.enabled:
        net, server_ip, first, last = pool(cfg.vpn.pptp.address)
        out.append(("pptp", net, first, last))
    return out


def show(cfg: ServerConfig, server_password: str) -> list[dict]:
    """系统 VPN 客户端要填的每一项（对应手机「添加 VPN」那个表单）。"""
    users = resolve_users(cfg, server_password)
    server = cfg.server.domain.strip()
    out: list[dict] = []
    for name, password in users:
        if cfg.vpn.l2tp.enabled:
            psk = cfg.vpn.l2tp.psk or resolve_secret(cfg.vpn.l2tp.psk_ref,
                                                     field="vpn.l2tp.psk_ref").value
            out.append({"protocol": "l2tp", "type": "L2TP/IPSec PSK", "server": server,
                        "username": name, "password": password, "psk": psk})
        if cfg.vpn.pptp.enabled:
            out.append({"protocol": "pptp", "type": "PPTP", "server": server,
                        "username": name, "password": password})
    return out


# ---- 系统操作 ----------------------------------------------------------------

def managed_file(paths: Paths) -> Path:
    """norain 接管过的 VPN 配置文件列表（xl2tpd.conf 里不能写注释，只能靠它判断所有权）。"""
    return paths.state / "vpn-managed.json"


def _managed(paths: Paths) -> set[str]:
    import json
    try:
        data = json.loads(managed_file(paths).read_text(encoding="utf-8"))
        return set(data) if isinstance(data, list) else set()
    except (OSError, ValueError):
        return set()


def _backup_once(paths: Paths, target: str, content: str, owned: set[str]) -> str | None:
    """第一次接管一个非 norain 的文件时，把它原样备份到 <state>/vpn-backup/。"""
    current = Path(target)
    if not current.is_file():
        return None
    original = current.read_text(encoding="utf-8", errors="replace")
    if MARK in original or target in owned:
        return None
    dest = paths.state / "vpn-backup" / target.strip("/").replace("/", "_")
    if dest.exists():
        return str(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(original, encoding="utf-8")
    os.chmod(dest, 0o600)
    return str(dest)


def _default_iface() -> str:
    """默认路由的出口网卡（NAT 的 -o）。拿不到就当 eth0。"""
    proc = osutil.run(["ip", "-o", "route", "show", "default"])
    if proc.returncode == 0:
        for line in proc.stdout.splitlines():
            parts = line.split()
            if "dev" in parts:
                index = parts.index("dev")
                if index + 1 < len(parts):
                    return parts[index + 1]
    return "eth0"


NatRule = tuple[str, str, "int | None", list[str]]
"""一条 iptables 规则：(table, chain, 插入位置, 剩余参数)。位置 None = 追加（-A），整数 = -I。"""


def _nat_rules_from(nets: list[str], iface: str, pptp: bool) -> list[NatRule]:
    rules: list[NatRule] = []
    for net in nets:
        rules.append(("nat", "POSTROUTING", None,
                      ["-s", net, "-o", iface, "-j", "MASQUERADE"]))
        rules.append(("filter", "FORWARD", 1, ["-s", net, "-j", "ACCEPT"]))
        rules.append(("filter", "FORWARD", 1, ["-d", net, "-j", "ACCEPT"]))
    if pptp:
        rules.append(("filter", "INPUT", 1, ["-p", "gre", "-j", "ACCEPT"]))
        rules.append(("filter", "OUTPUT", 1, ["-p", "gre", "-j", "ACCEPT"]))
    return rules


def _nat_rules(cfg: ServerConfig, iface: str) -> list[NatRule]:
    """VPN 客户端出网需要的 NAT / 转发 / GRE 规则。"""
    return _nat_rules_from([str(net) for _, net, _, _ in pools(cfg)], iface, cfg.vpn.pptp.enabled)


def _ipt_table(table: str) -> list[str]:
    return ["iptables"] + (["-t", table] if table != "filter" else [])


def ipt_check(rule: NatRule) -> list[str]:
    table, chain, _, rest = rule
    return _ipt_table(table) + ["-C", chain] + rest


def ipt_add(rule: NatRule) -> list[str]:
    table, chain, position, rest = rule
    action = ["-I", chain, str(position)] if position is not None else ["-A", chain]
    return _ipt_table(table) + action + rest


def ipt_del(rule: NatRule) -> list[str]:
    table, chain, _, rest = rule
    return _ipt_table(table) + ["-D", chain] + rest


def _ensure_nat_rule(rule: NatRule) -> bool:
    """不存在就加。返回是否新加。"""
    if osutil.run(ipt_check(rule)).returncode == 0:
        return False
    proc = osutil.run(ipt_add(rule))
    if proc.returncode != 0:
        raise NorainError(f"iptables 规则添加失败：{(proc.stderr or proc.stdout or '').strip()[-300:]}",
                          exit_code=EXIT_PERMISSION, module="vpn")
    return True


def state_file(paths: Paths) -> Path:
    """apply 时记下「我们实际加了哪些规则」，stop 时按它移除（配置改了也删得掉）。"""
    return paths.state / "vpn-state.json"


def _read_state(paths: Paths) -> dict:
    try:
        import json
        data = json.loads(state_file(paths).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _systemctl(action: str, service: str) -> int:
    return osutil.run(["systemctl", action, service], timeout=90).returncode


def _is_active(service: str) -> bool:
    return _systemctl("is-active", service) == 0


def _missing_binaries(cfg: ServerConfig) -> list[str]:
    need: list[str] = []
    if cfg.vpn.l2tp.enabled:
        need += ["ipsec", "xl2tpd"]
    if cfg.vpn.pptp.enabled:
        need += ["pptpd", "pptpctrl"]
    return [name for name in need if shutil.which(name) is None]


def apply(cfg: ServerConfig, paths: Paths, *, open_firewall: bool = True) -> dict:
    """按配置生成文件、配 NAT/转发、开防火墙并（重）启 VPN 服务。"""
    if not cfg.vpn.enabled:
        return {"enabled": False}
    if os.name != "posix":
        raise NorainError("VPN 模块目前只支持 Linux 服务端（Windows 要配 RRAS，未实现）",
                          exit_code=EXIT_DEPENDENCY, module="vpn")
    osutil.require_admin("配置 VPN 服务", module="vpn")
    missing = _missing_binaries(cfg)
    if missing:
        raise NorainError("缺少 VPN 依赖：" + "、".join(missing), exit_code=EXIT_DEPENDENCY,
                          module="vpn", hint="先运行 norain-server vpn prepare")
    if shutil.which("systemctl") is None:
        raise NorainError("VPN 服务由 systemd 托管，但找不到 systemctl", exit_code=EXIT_DEPENDENCY,
                          module="vpn")

    from .generate import resolve_secret as server_secret
    password = server_secret(cfg).value
    files = render(cfg, password)
    owned = _managed(paths)
    backups = [b for target, content in files.items()
               if (b := _backup_once(paths, target, content, owned))]
    for target, content in files.items():
        atomic.atomic_write(Path(target), content.encode("utf-8"))
    import json
    atomic.atomic_write(managed_file(paths),
                        json.dumps(sorted(owned | set(files)), ensure_ascii=False).encode("utf-8"),
                        durable=False)

    sysctl = osutil.run(["sysctl", "-q", "-p", SYSCTL_FILE])
    if sysctl.returncode != 0:
        raise NorainError("应用 VPN 内核参数失败：" + (sysctl.stderr or sysctl.stdout).strip()[-200:],
                          exit_code=EXIT_PERMISSION, module="vpn")

    iface = _default_iface()
    added = [rule for rule in _nat_rules(cfg, iface) if _ensure_nat_rule(rule)]
    import json
    atomic.atomic_write(state_file(paths), json.dumps({
        "pools": [str(net) for _, net, _, _ in pools(cfg)],
        "pptp": cfg.vpn.pptp.enabled, "iface": iface}, ensure_ascii=False).encode("utf-8"),
        durable=False)

    notes: list[str] = []
    if open_firewall:
        from . import firewall          # 延迟导入：firewall 反向依赖 runner，runner 依赖本模块
        if firewall.detect() is not None:
            try:
                firewall.open_ports(cfg, paths)
            except NorainError as e:
                notes.append(f"防火墙放行失败：{e.message}")

    services_state: dict[str, str] = {}
    wanted = services(cfg)
    for service in ("pptpd", "xl2tpd", "ipsec"):
        enabled = any(service in wanted.get(name, []) for name in wanted)
        if enabled:
            if _systemctl("enable", service) != 0 or _systemctl("restart", service) != 0:
                raise NorainError(f"VPN 服务 {service} 启动失败", exit_code=EXIT_DEPENDENCY, module="vpn",
                                  hint=f"查看 journalctl -u {service} -n 50；配置在 /etc 下已生成")
            services_state[service] = "active" if _is_active(service) else "failed"
        else:
            _systemctl("disable", service)
            _systemctl("stop", service)
    if cfg.vpn.pptp.enabled:
        notes.append("PPTP 需要云安全组放行 TCP 1723 和 GRE（IP 协议 47）；多数云默认不放行 GRE")
    return {"enabled": True, "files": sorted(files), "backups": backups, "nat_added": len(added),
            "interface": iface, "services": services_state, "notes": notes}


def stop(cfg: ServerConfig, paths: Paths | None = None) -> dict:
    """停掉 VPN 服务并移除 NAT/转发/GRE 规则。生成的文件保留（下次 apply 会重写）。"""
    stopped: list[str] = []
    for service in ("pptpd", "xl2tpd", "ipsec"):
        if shutil.which("systemctl") is not None and _is_active(service):
            if _systemctl("stop", service) == 0:
                stopped.append(service)
    removed = 0
    if os.name == "posix" and shutil.which("iptables") is not None:
        iface = _default_iface()
        saved = _read_state(paths) if paths is not None else {}
        rules = (_nat_rules_from(saved.get("pools") or [], iface, bool(saved.get("pptp")))
                 if saved else _nat_rules(cfg, iface))
        for rule in rules:
            if osutil.run(ipt_del(rule)).returncode == 0:
                removed += 1
    if paths is not None:
        state_file(paths).unlink(missing_ok=True)
    return {"stopped": stopped, "nat_removed": removed}


def status(cfg: ServerConfig) -> dict:
    """VPN 状态：是否启用、各协议服务是否在跑、用户（只给名字）、端口。"""
    if not cfg.vpn.enabled:
        return {"enabled": False}
    init = shutil.which("systemctl") is not None
    out: dict = {"enabled": True, "platform_ok": os.name == "posix", "users": [
        name for name, _ in resolve_users(cfg, "")]}       # 只取名字；空密码不会被用到
    if cfg.vpn.users:
        out["users"] = [user.name for user in cfg.vpn.users]
    protocols: dict[str, dict] = {}
    if cfg.vpn.l2tp.enabled:
        network, server_ip, first, last = pool(cfg.vpn.l2tp.address)
        protocols["l2tp"] = {
            "service": "active" if init and all(_is_active(s) for s in ("ipsec", "xl2tpd")) else "inactive",
            "services": ["ipsec", "xl2tpd"], "address": str(network),
            "ip_range": f"{first}-{last}",
            "ports": [f"{port}/{proto}" for proto, port, _ in L2TP_PORTS]}
    if cfg.vpn.pptp.enabled:
        network, server_ip, first, last = pool(cfg.vpn.pptp.address)
        protocols["pptp"] = {
            "service": "active" if init and _is_active("pptpd") else "inactive",
            "services": ["pptpd"], "address": str(network), "ip_range": f"{first}-{last}",
            "ports": [f"{port}/{proto}" for proto, port, _ in PPTP_PORTS]}
    out["protocols"] = protocols
    return out


# ---- 依赖安装（vpn prepare） --------------------------------------------------

def _run(cmd: list[str], *, what: str, timeout: float = 900, cwd: str | None = None) -> None:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
                              cwd=cwd)
    except FileNotFoundError:
        raise NorainError(f"{what}：找不到命令 {cmd[0]}", exit_code=EXIT_DEPENDENCY,
                          module="vpn") from None
    except subprocess.TimeoutExpired:
        raise NorainError(f"{what}超时（{timeout:.0f} 秒）", exit_code=EXIT_DEPENDENCY,
                          module="vpn") from None
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-400:]
        raise NorainError(f"{what}失败：{detail}", exit_code=EXIT_DEPENDENCY, module="vpn")


def prepare(cfg: ServerConfig | None = None) -> dict:
    """安装 VPN 依赖：xl2tpd / libreswan / ppp（apt）；pptpd + pptpctrl 缺失时源码编译。

    只支持 Debian/Ubuntu 的 apt。需要网络和 root。可重复执行。
    """
    if os.name != "posix":
        raise NorainError("vpn prepare 只支持 Linux", exit_code=EXIT_DEPENDENCY, module="vpn")
    osutil.require_admin("安装 VPN 依赖", module="vpn")
    if shutil.which("apt-get") is None:
        raise NorainError("vpn prepare 目前只支持 apt（Debian / Ubuntu）", exit_code=EXIT_DEPENDENCY,
                          module="vpn", hint="手动安装 xl2tpd、libreswan、ppp、pptpd 后跳过 prepare")
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    steps: list[str] = []
    want = cfg or ServerConfig()
    need_l2tp = want.vpn.l2tp.enabled
    need_pptp = want.vpn.pptp.enabled
    packages = ["build-essential", "libpopt-dev", "ppp-dev", "ppp"]
    if need_l2tp:
        packages += ["xl2tpd", "libreswan"]
    _run(["apt-get", "update", "-qq"], what="更新软件源", timeout=300)
    _run(["apt-get", "install", "-y", "-q", "--no-install-recommends", *packages],
         what="安装 VPN 依赖（" + " ".join(packages) + "）")
    steps.append("已安装：" + " ".join(packages))

    if need_pptp:
        have = shutil.which("pptpd") and shutil.which("pptpctrl")
        if have:
            steps.append("pptpd / pptpctrl 已存在，跳过源码编译")
        else:
            steps += _build_pptpd(env)
    return {"steps": steps}


def _build_pptpd(env: dict[str, str]) -> list[str]:
    """从固定的 SourceForge 地址下载 pptpd 1.4.0，校验哈希后编译 pptpd + pptpctrl。

    源码是 2013 年的：新版 glibc 去掉了隐式头文件、poptop 还会去编一个依赖旧 pppd API 的
    logwtmp 插件。所以只编两个主程序，并强制带上 string.h / unistd.h。
    """
    work = Path(tempfile.mkdtemp(prefix="norain-pptpd-"))
    archive = work / "pptpd-1.4.0.tar.gz"
    try:
        try:
            with urllib.request.urlopen(PPTpD_URL, timeout=60) as resp:
                archive.write_bytes(resp.read(8 << 20))
        except OSError as e:
            raise NorainError(f"下载 pptpd 源码失败：{e}", exit_code=EXIT_DEPENDENCY, module="vpn",
                              hint="需要能访问 downloads.sourceforge.net；也可以手动装好 pptpd 后重试") from None
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if digest != PPTpD_SHA256:
            raise NorainError(f"pptpd 源码 SHA-256 不符：{digest}", exit_code=EXIT_CONFIG,
                              module="vpn", hint="下载到的文件不是预期的 pptpd-1.4.0")
        _run(["tar", "xzf", str(archive), "-C", str(work), "--no-same-owner"], what="解压 pptpd 源码")
        source = work / "pptpd-1.4.0"
        _run(["./configure", "--prefix=/usr", "--sysconfdir=/etc", "--localstatedir=/var"],
             what="配置 pptpd 构建", cwd=str(source))
        cflags = "-O2 -fno-builtin -Wall -DSBINDIR='\"/usr/sbin\"' -include string.h -include unistd.h"
        _run(["make", "pptpd", "pptpctrl", f"CFLAGS={cflags}"], what="编译 pptpd", cwd=str(source))
        for name in ("pptpd", "pptpctrl"):
            _run(["install", "-m", "755", str(source / name), f"/usr/sbin/{name}"],
                 what=f"安装 /usr/sbin/{name}")
        return ["已编译安装 /usr/sbin/pptpd、/usr/sbin/pptpctrl（源码 pptpd 1.4.0 + 最小补丁）"]
    finally:
        shutil.rmtree(work, ignore_errors=True)
