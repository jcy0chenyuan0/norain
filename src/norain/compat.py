"""与其他代理 / 加速器共存：冲突检测，以及进程放行的依据。

背景（2026-12-12）：本机装了潮汐加速（FlClash 内核，TUN 设备名 ``Tidal``）。它和 norain
都基于 mihomo 一系的默认值：TUN 地址 ``fdfe:dcba:9876::1/126``、fake-ip 段 198.18/16 与
norain 的 ``fdfe:dcba:9876::1/126``、198.18.0.0/15 相同或重叠。两边同时开 TUN 会抢默认
路由、抢 DNS、撞地址；norain 的 TUN 还会把加速器连它自己服务器的那条连接也卷进来，表现为
「加速器连上了但不加速」。

这里只做两件事：

1. **报告冲突**（只读）：TUN 适配器与地址、其他代理进程、它们的本地监听端口、系统代理。
   不自动切换接管方式——那会让「我的流量到底走了哪条路」变得不可预测，静默改路由比不兼容
   更糟。``norain compat``、``norain start`` 和 ``norain check`` 都会显示结论。
2. **说明进程放行**：``[compat] direct_processes`` 里的进程在 tun 模式下直连
   （规则由 generate.py 生成），加速器自己的隧道不被 norain 劫持。

所有探测都是只读的：psutil 列进程 / 端口 / 网卡，sysproxy 读注册表。读不到的数据标成
``errors``，不猜成「没有冲突」。
"""

from __future__ import annotations

import ipaddress
import json
import socket
from urllib.parse import urlsplit

from norain_core import osutil, sysproxy

from . import defaults
from .model import ClientConfig

# 已知的「别的代理 / 加速器」进程名（小写），用于检测时识别；用户可以删改
# compat.direct_processes，但检测仍认得这些名字。
KNOWN_OTHER_PROXY_PROCESSES = {name.lower() for name in defaults.OTHER_PROXY_PROCESSES}

# 适配器名 / 描述里出现这些词，就当作「另一个 TUN」。先排除 Windows 自带的伪接口。
_IGNORE_INTERFACES = (
    "teredo", "isatap", "6to4", "loopback", "wan miniport", "wi-fi direct", "bluetooth",
    "hyper-v", "kernel debug", "virtualbox host-only", "vmware network",
)
_TUN_HINTS = (
    "sing-tun", "singbox", "sing-box", "tidal", "clash", "mihomo", "wintun", "wireguard",
    "openvpn", "tun", "tap", "utun", "vpn", "proxy", "加速",
)


# ---- 只读探测 ------------------------------------------------------------------

def _descriptions() -> dict[str, str]:
    """Windows 的网卡描述（psutil 拿不到）。命令被禁用或失败时返回空。"""
    if not osutil.IS_WINDOWS:
        return {}
    proc = osutil.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                       "Get-NetAdapter | Select-Object -Property Name,InterfaceDescription | "
                       "ConvertTo-Json -Compress"], timeout=10)
    if proc.returncode != 0:
        return {}
    try:
        data = json.loads(proc.stdout or "[]")
    except ValueError:
        return {}
    if isinstance(data, dict):
        data = [data]
    out: dict[str, str] = {}
    for row in data:
        if isinstance(row, dict) and row.get("Name"):
            out[str(row["Name"])] = str(row.get("InterfaceDescription") or "")
    return out


def _interfaces() -> list[dict] | None:
    """启用中的网络接口与地址；读不到时返回 None（调用方标成「信息不全」）。"""
    try:
        import psutil
    except Exception:  # noqa: BLE001
        return None
    try:
        stats = psutil.net_if_stats()
        descriptions = _descriptions()
        out: list[dict] = []
        for name, items in psutil.net_if_addrs().items():
            stat = stats.get(name)
            if stat is not None and not stat.isup:
                continue
            addresses: list[str] = []
            for item in items:
                if item.family in (socket.AF_INET, socket.AF_INET6):
                    address = str(item.address).split("%")[0]
                    if address:
                        addresses.append(address)
            out.append({"name": name, "description": descriptions.get(name, ""),
                        "addresses": sorted(set(addresses))})
        return out
    except Exception:  # noqa: BLE001
        return None


def _processes() -> dict[int, str] | None:
    """进程号 → 进程名。"""
    try:
        import psutil
    except Exception:  # noqa: BLE001
        return None
    try:
        out: dict[int, str] = {}
        for proc in psutil.process_iter(["name"]):
            name = (proc.info or {}).get("name") or ""
            if name:
                out[proc.pid] = name
        return out
    except Exception:  # noqa: BLE001
        return None


def _listeners() -> list[dict] | None:
    """本机 TCP 监听端口。"""
    try:
        import psutil
    except Exception:  # noqa: BLE001
        return None
    try:
        out: list[dict] = []
        for conn in psutil.net_connections(kind="tcp"):
            if conn.status != psutil.CONN_LISTEN or not conn.laddr:
                continue
            out.append({"address": str(conn.laddr.ip), "port": int(conn.laddr.port), "pid": conn.pid})
        return out
    except Exception:  # noqa: BLE001
        return None


def _system_proxy() -> dict | None:
    return sysproxy.read()


# ---- 判断 ----------------------------------------------------------------------

def _tun_networks(cfg: ClientConfig):
    out = []
    for entry in cfg.tun.address:
        try:
            out.append(ipaddress.ip_interface(entry).network)
        except ValueError:   # 配置错误由 model 校验负责，这里只是跳过
            continue
    return out


def _belongs(address: str, network) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.version == network.version and ip in network


def _looks_like_tun(name: str, description: str = "") -> bool:
    text = f"{name} {description}".lower()
    if any(word in text for word in _IGNORE_INTERFACES):
        return False
    return any(word in text for word in _TUN_HINTS)


def _proxy_port(server: str) -> int | None:
    """从系统代理字符串里取出端口，例如 `127.0.0.1:7890` / `http://127.0.0.1:7890`。"""
    value = (server or "").strip()
    if not value:
        return None
    value = value.split(";")[0]
    if "=" in value:                       # http=127.0.0.1:7890;https=...
        value = value.rsplit("=", 1)[-1]
    if "://" not in value:
        value = "http://" + value
    try:
        return urlsplit(value).port
    except ValueError:
        return None


# ---- 主入口 --------------------------------------------------------------------

def detect(cfg: ClientConfig) -> dict:
    """检测本机其他代理 / 加速器的共存情况。只读，失败时把原因放进 errors。"""
    mode = cfg.proxy.traffic_mode
    bypass = list(cfg.compat.direct_processes)
    result: dict = {
        "enabled": bool(cfg.compat.detect),
        "traffic_mode": mode,
        "tun": {"interface": cfg.tun.interface_name, "addresses": list(cfg.tun.address)},
        "bypass": {"configured": bypass, "applied": mode == "tun" and bool(bypass), "running": []},
        "other_tun": [], "processes": [], "listeners": [], "system_proxy": None,
        "conflicts": [], "errors": [],
    }
    if not cfg.compat.detect:
        return result

    errors: list[str] = result["errors"]
    interfaces = _interfaces()
    if interfaces is None:
        errors.append("读不到网络接口")
        interfaces = []
    processes = _processes()
    if processes is None:
        errors.append("读不到进程列表")
        processes = {}
    listeners = _listeners()
    if listeners is None:
        errors.append("读不到本地监听端口")
        listeners = []

    bypass_set = {name.lower() for name in bypass}
    known = KNOWN_OTHER_PROXY_PROCESSES | bypass_set
    ours = cfg.tun.interface_name.strip().lower()
    nets = _tun_networks(cfg)
    conflicts: list[dict] = result["conflicts"]

    for iface in interfaces:
        name = iface["name"]
        if name.strip().lower() == ours:
            continue
        if not _looks_like_tun(name, iface.get("description", "")):
            continue
        same = [(address, net) for address in iface["addresses"] for net in nets
                if _belongs(address, net)]
        result["other_tun"].append({
            "name": name, "description": iface.get("description", ""),
            "addresses": iface["addresses"],
            "same_address": [address for address, _ in same],
        })
        if mode != "tun":
            # norain 自己不是 TUN，另一个 TUN 不会和它抢默认路由；只作为信息列出
            conflicts.append({
                "kind": "other_tun", "severity": "info",
                "message": f"检测到另一个 TUN：{name}；norain 当前是 {mode} 模式，不会和它抢默认路由。",
                "fix": "",
            })
        elif same:
            address, net = same[0]
            conflicts.append({
                "kind": "tun_address", "severity": "warning",
                "message": f"{name} 的 TUN 地址 {address} 落在 norain 的 {net} 里；两个 TUN "
                           "同时开会撞地址、抢路由和 DNS。",
                "fix": "同一时间只保留一个 TUN；或改 norain 的 [tun] address（norain 的默认值"
                       "取自 mihomo，Clash 系内核默认也是它）：norain config set tun.address "
                       "'[\"172.20.0.1/30\", \"fdfe:6e6f:7261:696e::1/126\"]'",
            })
        else:
            conflicts.append({
                "kind": "tun_adapter", "severity": "warning",
                "message": f"检测到另一个 TUN：{name}"
                           + (f"（{iface['description']}）" if iface.get("description") else "")
                           + "；两个 auto_route TUN 会抢默认路由。",
                "fix": "只让一个 TUN 接管默认路由：关掉另一个，或把 norain 改成 system-proxy"
                       "（norain config set proxy.traffic_mode system-proxy）。",
            })

    running: list[dict] = []
    for pid, name in sorted(processes.items()):
        low = name.lower()
        if low in known:
            running.append({"name": name, "pid": pid, "bypassed": low in bypass_set})
    result["processes"] = running
    result["bypass"]["running"] = [proc for proc in running if proc["bypassed"]]

    if result["other_tun"] and cfg.dns.fake_ip:
        conflicts.append({
            "kind": "fake_ip_overlap", "severity": "info",
            "message": f"norain 开着 fake-ip（{cfg.dns.fake_ip_range}）；mihomo 系内核默认用 "
                       "198.18.0.1/16，和 norain 的默认段重叠，两边同时开 TUN 时假 IP 会撞。",
            "fix": "只保留一个 TUN；或把 norain 的 dns.fake_ip_range 改到别的保留段"
                   "（例如 198.19.0.0/16）。",
        })

    endpoints: list[dict] = []
    seen: set[tuple[str, int, int]] = set()
    for item in listeners:
        pid = item.get("pid") or -1
        name = processes.get(pid, "")
        if not name or name.lower() not in known:
            continue
        key = (item["address"], item["port"], pid)
        if key in seen:
            continue
        seen.add(key)
        endpoints.append({**item, "process": name})
    result["listeners"] = endpoints

    proxy = _system_proxy()
    if proxy:
        server = str(proxy.get("ProxyServer") or "") if proxy.get("ProxyEnable") else ""
        port = _proxy_port(server) if server else None
        is_norain = bool(port) and port == cfg.local.port
        result["system_proxy"] = {"enabled": bool(proxy.get("ProxyEnable")), "server": server,
                                  "port": port, "is_norain": is_norain}
        if server and not is_norain:
            if mode == "system-proxy":
                conflicts.append({
                    "kind": "system_proxy", "severity": "warning",
                    "message": f"系统代理指向 {server}，不是 norain 的 {cfg.local.listen}:{cfg.local.port}；"
                               "norain 的 system-proxy 模式没有生效。",
                    "fix": "关掉另一个代理的系统代理开关，或改用 norain 的 tun 模式接管。",
                })
            elif mode == "tun":
                conflicts.append({
                    "kind": "system_proxy", "severity": "info",
                    "message": f"系统代理指向 {server}（其他代理）；TUN 会把它的上游流量也接走，"
                               "实际是两层代理，两边都容易变慢。",
                    "fix": "只保留一层：关掉对方的系统代理，或让 norain 改用 system-proxy 串联到"
                           "对方端口。",
                })

    if bypass and mode != "tun":
        result["bypass"]["note"] = "direct_processes 只在 tun 模式下放行；当前模式不会生成进程规则"
    return result


def warnings(cfg: ClientConfig) -> list[str]:
    """启动时要显示给用户的冲突（只有 warning 级；info 不打扰启动）。"""
    if not cfg.compat.detect:
        return []
    detected = detect(cfg)
    return [item["message"] for item in detected["conflicts"] if item["severity"] == "warning"]


def report_text(detected: dict) -> str:
    """`norain compat` 的人读输出。"""
    if not detected.get("enabled"):
        return "其他代理 / 加速器检测已关闭（compat.detect = false）"
    lines = ["其他代理 / 加速器："]
    tun = detected.get("other_tun") or []
    processes = detected.get("processes") or []
    endpoints = detected.get("listeners") or []
    if not tun and not processes and not endpoints and not detected.get("system_proxy"):
        lines.append("  没有检测到其他代理 / 加速器")
    for item in tun:
        extra = f"；与 norain 的 TUN 地址重叠：{', '.join(item['same_address'])}" if item["same_address"] else ""
        lines.append(f"  TUN   {item['name']}（{', '.join(item['addresses']) or '无地址'}）{extra}")
    for item in processes:
        mark = "已配置放行（tun 直连）" if item["bypassed"] else "未放行"
        lines.append(f"  进程  {item['name']}（PID {item['pid']}）—— {mark}")
    for item in endpoints:
        lines.append(f"  端口  {item['address']}:{item['port']}（{item['process']}）")
    proxy = detected.get("system_proxy")
    if proxy:
        state = "已开启" if proxy["enabled"] else "未开启"
        where = f" → {proxy['server']}" if proxy.get("server") else ""
        lines.append(f"  系统代理：{state}{where}" + ("（norain 自己）" if proxy.get("is_norain") else ""))

    conflicts = detected.get("conflicts") or []
    notes = [item for item in conflicts if item["severity"] == "warning"]
    infos = [item for item in conflicts if item["severity"] != "warning"]
    if notes:
        lines.append("需要处理：")
        for item in notes:
            lines.append(f"  · {item['message']}")
            if item.get("fix"):
                lines.append(f"    修：{item['fix']}")
    if infos:
        lines.append("提示：")
        for item in infos:
            lines.append(f"  · {item['message']}")
    if detected.get("bypass", {}).get("note"):
        lines.append(f"注意：{detected['bypass']['note']}")
    if detected.get("errors"):
        lines.append("检测不完整：" + "、".join(detected["errors"]))
    if notes:
        lines.append("结论：存在冲突，按上面的「修」逐项处理后重跑 norain compat。")
    elif not detected.get("errors"):
        lines.append("结论：没有发现需要处理的冲突。")
    return "\n".join(lines)
