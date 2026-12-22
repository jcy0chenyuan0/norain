"""cfg.toml → sing-box JSON：代理模块和分流模块的数据面配置。

字段依据 sing-box 1.14 官方文档（不使用 1.14 已弃用的字段：DNS 规则的 strategy、
independent_cache、TUN 的 stack 等）；生成的客户端配置已用真实 sing-box 1.14.4 check 验证。

结构：
  入站  mixed-in（本地代理）、tun-in（traffic_mode = tun）、
        probe-direct / probe-<协议>（监控和自适应选协议用的本地探测入口，不受分流规则影响）
  出站  proxy（当前使用的协议）、proxy-alt（auto 时的另一个协议）、direct
  路由  探测入口 → 私有地址直连 → 代理服务器直连 → 加速器/其他代理进程直连 →
        白名单 → 黑名单 → Steam 内置分流 → 学到的名单 → 规则集（国内直连）→ 默认动作
  DNS   白名单和默认动作走代理侧 DNS；黑名单和国内规则集走国内 DNS；代理侧失败不回落国内（防泄漏）
"""

from __future__ import annotations

import ipaddress
import threading
from pathlib import Path
from urllib.parse import urlsplit

from norain_core import apply as core_apply
from norain_core.secrets import Secret, resolve
from norain_core.state import read_json
from norain_core.supervisor import Listener

from . import catalog, probe
from .model import KNOWN_RULE_SETS, PROTOCOLS, SCHEMA_VERSION, ClientConfig, split_entries
from .paths import Paths

dumps, version_of = core_apply.dumps, core_apply.version_of

LOOPBACK = "127.0.0.1"


def resolve_secret(cfg: ClientConfig) -> Secret:
    if cfg.proxy.password:
        return Secret(value=cfg.proxy.password, source="config:proxy.password")
    return resolve(cfg.proxy.credential_ref, field="proxy.credential_ref")


def probe_ports(cfg: ClientConfig) -> dict[str, int]:
    """本地探测入口的端口。direct：直连；<协议>：强制走该协议的出站。"""
    base = cfg.local.probe_port
    ports = {"direct": base}
    for i, proto in enumerate(PROTOCOLS, start=1):
        if proto in cfg.protocols:
            ports[proto] = base + i
    return ports


def needs_probes(cfg: ClientConfig) -> bool:
    """监控、分流学习、自适应选协议都要用本地探测入口。"""
    return cfg.monitor.enabled or cfg.routing.learn or cfg.proxy.protocol == "auto"


def listeners(cfg: ClientConfig) -> list[Listener]:
    out: list[Listener] = [(cfg.local.listen, "tcp", cfg.local.port)]
    if needs_probes(cfg):
        out += [(LOOPBACK, "tcp", port) for port in probe_ports(cfg).values()]
    return out


def active_protocol(cfg: ClientConfig, paths: Paths | None = None) -> str:
    """当前使用的协议。auto 时取内控制模块上次选中的结果，没有记录时用 prefer。"""
    if cfg.proxy.protocol != "auto":
        return cfg.proxy.protocol
    chosen = (read_json(paths.selection) or {}).get("active") if paths else None
    return chosen if chosen in PROTOCOLS else cfg.proxy.selection.prefer


def rule_files(cfg: ClientConfig, paths: Paths | None) -> dict[str, Path]:
    """规则集标签 → 本地 .srs 文件。文件不存在的规则集直接跳过（流量落到默认动作）。"""
    out: dict[str, Path] = {}
    for rs in cfg.routing.rule_set:
        if rs in KNOWN_RULE_SETS:
            f = paths.rules_dir / f"{rs}.srs" if paths else None
        else:
            f = Path(rs).expanduser()
            rs = f.stem
        if f is not None and f.is_file():
            out[rs] = f
    return out


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def resolve_server_ips(cfg: ClientConfig, timeout: float = 2.0) -> list[str]:
    """解析代理服务器的域名，给「服务器直连」规则补上 IP。

    为什么需要：TUN 下 ssh / RDP / 管理页面连的是 IP，SSH 没有 SNI，sing-box 匹配不到
    `domain` 规则；只写域名规则时这些连接仍会绕进隧道（「ssh 回环」）。解析出 IP 后
    写成 `ip_cidr`，就不会回环。

    解析放在线程里并设上限：启动路径不能被一个坏 DNS 卡住。失败时返回空列表——生成的
    配置里仍有 domain 规则兜底，代理本身不会被弄坏（只是域名服务器可能仍然回环）。
    """
    server = cfg.proxy.server.strip()
    if not server:
        return []
    if _is_ip(server):
        return [server]
    found: list[str] = []
    done = threading.Event()

    def work() -> None:
        try:
            found.extend(probe.system_resolve(server))
        except Exception:  # noqa: BLE001 解析失败不是启动失败
            pass
        finally:
            done.set()

    threading.Thread(target=work, name="norain-resolve-server", daemon=True).start()
    done.wait(timeout)
    return sorted({ip for ip in found if _is_ip(ip)})[:8]


def _server_direct_rule(cfg: ClientConfig, server_ips: list[str]) -> dict | None:
    """代理服务器自身的地址直连：SSH / 管理流量不回环，隧道坏了也能连上去修。"""
    if not cfg.routing.server_direct:
        return None
    server = cfg.proxy.server.strip()
    if not server:
        return None
    rule: dict = {"action": "route", "outbound": "direct"}
    if _is_ip(server):
        rule["ip_cidr"] = [server]
        return rule
    rule["domain"] = [server.lower()]
    ips = sorted({ip for ip in server_ips if _is_ip(ip)})
    if ips:
        rule["ip_cidr"] = ips
    return rule


def _process_direct_rule(cfg: ClientConfig) -> dict | None:
    """加速器 / 其他代理进程直连（所有接管方式都生成，见 model.Compat）。"""
    names = [n for n in cfg.compat.direct_processes if n.strip()]
    if not names:
        return None
    return {"process_name": names, "action": "route", "outbound": "direct"}


def _outbound(cfg: ClientConfig, protocol: str, password: str, tag: str) -> dict:
    p = cfg.proxy
    tls: dict = {"enabled": True, "server_name": p.tls.server_name or p.server}
    if protocol == "hysteria2":
        tls["alpn"] = ["h3"]
    if p.tls.certificate_path:
        tls["certificate_path"] = str(Path(p.tls.certificate_path).expanduser())
    if p.tls.insecure:
        tls["insecure"] = True
    out: dict = {"type": protocol, "tag": tag, "server": p.server, "server_port": p.port_of(protocol),
                 "password": password, "tls": tls}
    if protocol == "trojan" and p.trojan.multiplex.enabled:  # 服务端入站开了 multiplex 才可用
        m = p.trojan.multiplex
        out["multiplex"] = {"enabled": True, "protocol": m.protocol, "max_streams": m.max_streams}
    return out


def _dns_server(tag: str, address: str, *, detour: str | None, resolver: str) -> dict:
    """把 `https://host/path` 或裸 IP 转成 1.12+ 的 DNS server 写法。"""
    if _is_ip(address):
        srv: dict = {"type": "udp", "tag": tag, "server": address}
    else:
        u = urlsplit(address)
        srv = {"type": "https", "tag": tag, "server": u.hostname}
        if u.port:
            srv["server_port"] = u.port
        if u.path and u.path != "/dns-query":
            srv["path"] = u.path
        if not _is_ip(u.hostname or ""):
            srv["domain_resolver"] = resolver
    if detour:
        srv["detour"] = detour
    return srv


def _domain_match(entries: list[str]) -> dict:
    """DNS 规则只能按域名匹配，去掉名单里的 IP 条目。"""
    m = split_entries(entries)
    m.pop("ip_cidr", None)
    return m


def _fakeip_servers(cfg: ClientConfig) -> list[dict]:
    """fake-ip 的 server 定义。只包含让哪些查询走假 IP 所需的那一个 server。"""
    srv: dict = {"type": "fakeip", "tag": "dns-fakeip", "inet4_range": cfg.dns.fake_ip_range.strip()}
    if inet6_range := cfg.dns.fake_ip_range_v6.strip():
        srv["inet6_range"] = inet6_range
    return [srv]


def _dns(cfg: ClientConfig, learned: dict, geosite_tags: list[str], strategy: str) -> tuple[dict, str]:
    """返回 (dns 配置, 默认域名解析器的标签)。"""
    if cfg.dns.mode == "local":
        # 只用系统 DNS 解析代理服务器域名和直连目标；走代理的域名交给服务端解析
        return {"servers": [{"type": "local", "tag": "local"}]}, "local"

    servers = [
        {"type": "local", "tag": "local"},
        {"type": "udp", "tag": "dns-direct", "server": cfg.dns.domestic},
        _dns_server("dns-proxy", cfg.dns.proxy, detour="proxy", resolver="dns-direct"),
    ]
    rules: list[dict] = []
    use_fakeip = cfg.dns.fake_ip and cfg.proxy.traffic_mode == "tun"

    def add(entries: list[str], server: str, **conditions) -> None:
        m = _domain_match(entries)
        if m:
            rules.append({**m, **conditions, "action": "route", "server": server})

    hosts = learned.get("hosts") or {}
    hosts_rule = {"domain": sorted(hosts), "query_type": ["A", "AAAA"],
                  "action": "route", "server": "dns-hosts"}
    if hosts:
        servers.append({"type": "hosts", "tag": "dns-hosts", "predefined": dict(sorted(hosts.items()))})
        # dns-hosts 是自动学到的缓存，必须排在代理服务器和所有显式名单之后（见下），
        # 否则用户刚改的名单会被旧缓存盖住，直到缓存过期。
    if not _is_ip(cfg.proxy.server):  # 代理服务器自己的域名必须直连解析，否则死循环
        rules.append({"domain": [cfg.proxy.server.lower()], "action": "route", "server": "dns-direct"})

    # 代理服务器解析优先于名单；显式名单优先于自动学习。
    # 学习得出的真实 IP 缓存只在以上规则没有处理请求时使用。
    learned_proxy = learned.get("proxy") or []
    # 未配置 IPv6 池时，sing-box 的 fakeip 解析器会给 AAAA 返回空应答。
    # 只接管已有地址池的类型，其余记录由常规上游解析。
    fake_query_types = ["A", "AAAA"] if cfg.dns.fake_ip_range_v6.strip() else ["A"]
    if use_fakeip:
        servers.extend(_fakeip_servers(cfg))
        add(cfg.routing.proxy_domains, "dns-fakeip", query_type=fake_query_types)
    add(cfg.routing.proxy_domains, "dns-proxy")     # 白名单：恒用服务器侧解析
    add(cfg.routing.direct_domains, "dns-direct")   # 黑名单：国内 DNS
    if cfg.routing.steam_direct:
        # Steam 的路由与 DNS 必须成对：只改路由会让下载域名拿到国外 CDN 的 IP。
        # 社区组排在直连组之前，community.akamai.steamstatic.com 才能先命中代理。
        if use_fakeip:
            add(catalog.STEAM_PROXY, "dns-fakeip", query_type=fake_query_types)
        add(catalog.STEAM_PROXY, "dns-proxy")
        add(catalog.STEAM_DIRECT, "dns-direct")
    if hosts and not use_fakeip:
        rules.append(hosts_rule)
    if use_fakeip:
        add(learned_proxy, "dns-fakeip", query_type=fake_query_types)
    add(learned_proxy, "dns-proxy")
    if hosts and use_fakeip:
        rules.append(hosts_rule)
    add(learned.get("direct") or [], "dns-direct")
    if cfg.dns.mode == "split":
        if geosite_tags:
            rules.append({"rule_set": geosite_tags, "action": "route", "server": "dns-direct"})
        final = "dns-proxy" if cfg.routing.default_action == "proxy" else "dns-direct"
    else:  # proxy：除黑名单外全部由服务器侧解析
        final = "dns-proxy"
    return {"servers": servers, "rules": rules, "final": final, "strategy": strategy}, "dns-direct"


def build(cfg: ClientConfig, password: str, *, active: str | None = None, learned: dict | None = None,
          rules: dict[str, Path] | None = None, strategy: str | None = None,
          cache_path: str | None = None, server_ips: list[str] | None = None) -> dict:
    """生成 sing-box 配置。

    active     当前协议（auto 时由内控制模块决定）
    learned    分流模块学到的名单：{"proxy": [...], "direct": [...], "hosts": {域名: [IP]}}
    rules      可用的规则集文件：{标签: 路径}
    strategy   DNS 的 IPv4/IPv6 策略覆盖（自维持模块处理 604/606 时使用）
    cache_path fake-ip 映射的缓存文件路径（只在启用 fake-ip 时需要）
    server_ips 代理服务器域名的解析结果（「服务器直连」规则用；调用方没解析时只有域名规则）
    """
    learned = learned or {}
    rules = rules or {}
    server_ips = server_ips or []
    active = active if active in cfg.protocols else active_protocol(cfg)
    tun = cfg.proxy.traffic_mode == "tun"

    # ---- 出站：当前协议叫 proxy，auto 时另一个叫 proxy-alt ----
    tag_of = {active: "proxy"}
    outbounds = [_outbound(cfg, active, password, "proxy")]
    for proto in cfg.protocols:
        if proto != active:
            tag_of[proto] = "proxy-alt"
            outbounds.append(_outbound(cfg, proto, password, "proxy-alt"))
    outbounds.append({"type": "direct", "tag": "direct"})

    # ---- 入站 ----
    mixed: dict = {"type": "mixed", "tag": "mixed-in", "listen": cfg.local.listen,
                   "listen_port": cfg.local.port}
    if cfg.proxy.traffic_mode == "system-proxy":
        mixed["set_system_proxy"] = True
    inbounds = [mixed]
    if tun:
        tun_inbound = {"type": "tun", "tag": "tun-in", "interface_name": cfg.tun.interface_name,
                       "address": list(cfg.tun.address), "mtu": cfg.tun.mtu,
                       "auto_route": True, "strict_route": cfg.tun.strict_route}
        if cfg.mesh.enabled:
            # 组网（Mesh LAN）的虚拟网段不归 sing-box 管：proxy 与组网并行（ADR 0020 / 设计 2.2 A+）。
            # mesh 关闭时生成的配置与原来逐字节一致。
            tun_inbound["route_exclude_address"] = [cfg.mesh.virtual_subnet]
        inbounds.append(tun_inbound)
    route_rules: list[dict] = [{"action": "sniff"}]
    if tun:
        route_rules.append({"protocol": "dns", "action": "hijack-dns"})
    if needs_probes(cfg):
        for name, port in probe_ports(cfg).items():
            inbounds.append({"type": "mixed", "tag": f"probe-{name}", "listen": LOOPBACK, "listen_port": port})
            route_rules.append({"inbound": f"probe-{name}", "action": "route",
                                "outbound": "direct" if name == "direct" else tag_of[name]})

    # ---- 路由：内部保留 → 服务器直连 → 加速器进程直连 → 白名单 → 黑名单 →
    #           Steam → 学到的名单 → 规则集 → 默认动作 ----
    route_rules.append({"ip_is_private": True, "action": "route", "outbound": "direct"})

    # 到代理服务器自身的连接直连：TUN 下 SSH / 管理流量不能绕进 hy2 隧道再回到服务器，
    # 否则隧道一断就再也连不上机器（「ssh 不回环」）。
    if server_rule := _server_direct_rule(cfg, server_ips):
        route_rules.append(server_rule)

    # fake-ip 段的流量必须在「嗅探」之后按域名分流，不能被下面的 ip_cidr 规则当成普通 IP 匹配。
    # 放在 ip_is_private 之后、名单规则之前：此时 sniff 已经拿到域名，按域名走默认动作即可。
    if cfg.dns.fake_ip and tun:
        fake_nets = [cfg.dns.fake_ip_range.strip()]
        if inet6_range := cfg.dns.fake_ip_range_v6.strip():
            fake_nets.append(inet6_range)
        route_rules.append({"ip_cidr": fake_nets, "action": "sniff"})

    # 加速器 / 其他代理的进程直连：无论 norain 用 tun / mixed / system-proxy，它们自己的
    # 控制与隧道连接都不该再走 norain（否则双层代理或隧道被劫持）。
    # 排在显式名单之前：用户的 Steam / 代理白名单不该把加速器自己的连接再拉回 norain。
    if process_rule := _process_direct_rule(cfg):
        route_rules.append(process_rule)

    def add(entries: list[str], outbound: str) -> None:
        m = split_entries(entries)
        if m:
            route_rules.append({**m, "action": "route", "outbound": outbound})

    add(cfg.routing.proxy_domains, "proxy")
    add(cfg.routing.direct_domains, "direct")
    if cfg.routing.steam_direct:
        add(catalog.STEAM_PROXY, "proxy")     # 社区 / 聊天先命中，再走下面的直连组
        add(catalog.STEAM_DIRECT, "direct")   # 商店 / 下载 / CDN
    add(learned.get("proxy") or [], "proxy")
    add(learned.get("direct") or [], "direct")
    if rules:
        route_rules.append({"rule_set": sorted(rules), "action": "route", "outbound": "direct"})

    strategy = strategy or cfg.dns.strategy
    dns, resolver = _dns(cfg, learned, sorted(t for t in rules if t.startswith("geosite")), strategy)
    route: dict = {"rules": route_rules,
                   "final": "proxy" if cfg.routing.default_action == "proxy" else "direct",
                   "default_domain_resolver": resolver}
    if rules:
        route["rule_set"] = [{"type": "local", "tag": tag, "format": "binary", "path": str(path)}
                             for tag, path in sorted(rules.items())]
    if tun:
        route["auto_detect_interface"] = True  # 出站绑定物理网卡，避免被自己的 TUN 接管形成环路

    doc: dict = {
        "log": {"level": cfg.logging.level, "timestamp": True},
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
    }
    # cache_file 让 fake-ip 的「假 IP -> 域名」映射跨进程重启保持稳定。
    # store_fakeip 必须显式打开（默认 false）：只开 cache_file 的话映射仍只存在内存里，
    # 重启后应用拿旧假 IP 直接连接会失败，直到它重新查询 DNS。
    if cfg.dns.fake_ip and tun:
        doc["experimental"] = {
            "cache_file": {"enabled": True, "store_fakeip": True,
                           "path": cache_path or "norain-cache.db"},
        }
    return doc


def context(cfg: ClientConfig, paths: Paths | None) -> dict:
    """从状态目录读出生成器需要的运行时输入。"""
    if paths is None:
        return {}
    from .routing import load_learned
    overrides = read_json(paths.selection) or {}
    ctx: dict = {"active": active_protocol(cfg, paths), "learned": load_learned(paths).for_generator(),
                 "rules": rule_files(cfg, paths), "strategy": overrides.get("dns_strategy")}
    if cfg.routing.server_direct:
        # 域名服务器：把解析到的 IP 一起写进直连规则，SSH 这种没有 SNI 的连接才不会回环
        ctx["server_ips"] = resolve_server_ips(cfg)
    return ctx


def render(cfg: ClientConfig, secret: Secret, paths: Paths | None = None) -> bytes:
    ctx = context(cfg, paths)
    if paths is not None and cfg.dns.fake_ip and cfg.proxy.traffic_mode == "tun":
        ctx["cache_path"] = str(paths.state / "singbox-cache.db")
    return dumps(build(cfg, secret.value, **ctx))


def apply(cfg: ClientConfig, secret: Secret, paths: Paths, binary: Path):
    return core_apply.apply(render(cfg, secret, paths), run_dir=paths.run_dir, current=paths.current_json,
                            backups=paths.backups, meta=paths.meta_json, source=paths.config,
                            schema=SCHEMA_VERSION, binary=binary)
