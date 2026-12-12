"""check 模式：把链路拆成有序步骤逐项检测，指出第一个失败的步骤。

监控模块只给一个结论码（600、301 …），看不到断在哪一步——这正是本模块要补的。
步骤按依赖顺序排列，前一步失败时后面的步骤标记为「跳过」，所以**第一个失败的步骤**就是
链路真正断掉的地方。

只读：不改系统设置、不重启代理、不进阻断、不写名单。唯一的写操作是 `sing-box check`
用的临时配置文件（落在状态目录 run/ 下，与 `config validate` 完全相同）。
"""

from __future__ import annotations

import json
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from norain_core import apply as core_apply
from norain_core import osutil, singbox as singbox_core, sysproxy
from norain_core.errors import NorainError

from . import block, compat, control, generate, model, probe, runner, rules
from .paths import Paths

OK = "ok"        # 通过
FAIL = "fail"    # 失败：链路断在这里
SKIP = "skip"    # 跳过：前一步失败，或这项不适用
WARN = "warn"    # 能通，但有值得处理的问题

STATUS_TEXT = {OK: "通过", FAIL: "失败", SKIP: "跳过", WARN: "注意"}


@dataclass
class Step:
    key: str
    title: str
    status: str = OK
    detail: str = ""
    elapsed_ms: float = 0.0
    data: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"step": self.key, "title": self.title, "status": self.status,
                "status_text": STATUS_TEXT.get(self.status, self.status),
                "detail": self.detail, "elapsed_ms": round(self.elapsed_ms),
                "data": self.data}


class _Ctx:
    """步骤之间传递的中间结果。"""

    def __init__(self, paths: Paths) -> None:
        self.paths = paths
        self.cfg: model.ClientConfig | None = None
        self.cfg_paths = paths
        self.binary: Path | None = None
        self.document: dict | None = None
        self.service = None
        self.live: dict = {}
        self.running = False
        self.geo: rules.Geo | None = None

    @property
    def entry(self) -> probe.Proxy:
        """本地入站入口（mixed-in）：所有「经代理」的探测都走它。"""
        assert self.cfg is not None
        return (self.cfg.local.listen, self.cfg.local.port)


# ---- 各步骤 --------------------------------------------------------------------

def _step_config(c: _Ctx) -> tuple[str, str, dict]:
    cfg = model.load_config(c.paths.config)
    c.cfg = cfg
    c.cfg_paths = c.paths.with_log_dir(cfg.logging.directory)
    warns = model.warnings_of(cfg)
    data = {"config": str(c.paths.config), "warnings": warns}
    detail = str(c.paths.config) + (f"（{len(warns)} 条警告）" if warns else "")
    return (WARN if warns else OK), detail, data


def _step_singbox(c: _Ctx) -> tuple[str, str, dict]:
    assert c.cfg is not None
    info = runner.locate_singbox(c.cfg_paths)
    c.binary = info.path
    secret = generate.resolve_secret(c.cfg)
    data = generate.render(c.cfg, secret, c.cfg_paths)
    c.document = json.loads(data)          # 后面的分流步骤要用生成的配置
    core_apply.check_only(data, c.cfg_paths.run_dir, info.path)
    pinned = singbox_core.PINNED_VERSION
    detail = f"{info.path}（{info.version}，锁定 {pinned}）"
    result = {"path": str(info.path), "version": info.version, "pinned": pinned,
              "version_ok": info.version == pinned}
    return (OK if info.version == pinned else WARN), detail, result


def _step_process(c: _Ctx) -> tuple[str, str, dict]:
    assert c.cfg is not None
    svc = runner.backend(c.cfg_paths).status()
    c.service = svc
    c.live = control.read_status(c.cfg_paths) or {}
    c.running = svc.state == "running" and bool(svc.child_pid)
    data = {"state": svc.state, "pid": svc.pid, "child_pid": svc.child_pid,
            "restarts": svc.restarts, "phase": c.live.get("phase")}
    detail = (f"服务 {svc.state}，sing-box 进程 {svc.child_pid or '无'}，"
              f"阶段 {c.live.get('phase') or '未知'}，重启 {svc.restarts} 次")
    if not c.running:
        return FAIL, detail + "；代理没有在运行，先执行 norain start", data
    return OK, detail, data


def _step_inbound(c: _Ctx) -> tuple[str, str, dict]:
    assert c.cfg is not None
    listeners = generate.listeners(c.cfg)
    missing: list[str] = []
    for host, proto, port in listeners:
        if proto != "tcp":      # generate.listeners 目前只产出 TCP 入站
            continue
        if not probe.port_open(port, host):
            missing.append(f"{host}:{port}")
    detail = "、".join(f"{host}:{port}" for host, _, port in listeners)
    data = {"listeners": [{"listen": h, "proto": p, "port": n} for h, p, n in listeners],
            "missing": missing}
    if missing:
        return FAIL, f"没有在监听：{'、'.join(missing)}（应监听 {detail}）", data
    return OK, "已监听 " + detail, data


def _step_server(c: _Ctx) -> tuple[str, str, dict]:
    assert c.cfg is not None
    cfg = c.cfg
    proto = generate.active_protocol(cfg, c.cfg_paths)
    host, port = cfg.proxy.server, cfg.proxy.port_of(proto)
    data = {"server": host, "port": port, "protocol": proto}
    if not host:
        return FAIL, "配置里没有代理服务器地址（proxy.server）", data
    if proto == "trojan":
        started = time.monotonic()
        ok = probe.tcp(host, port)
        data["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        if ok:
            return OK, f"{host}:{port}/tcp 能建立连接", data
        return FAIL, f"{host}:{port}/tcp 连不上（服务器未启动、端口被封或地址写错）", data
    # hysteria2 走 UDP：没有握手可做，只能确认包发得出去，以及对端是否用 ICMP 拒绝
    state, error = udp_probe(host, port)
    data["udp"] = state
    if state == "refused":
        return FAIL, f"{host}:{port}/udp 对端不可达（ICMP 端口不可达：服务器没有监听 UDP）", data
    if state == "sent":
        return OK, (f"{host}:{port}/udp 探测包已发出（UDP 无握手，只能确认本机路由与防火墙没拦；"
                    "对端是否在线看下一步「经本地代理出站」）"), data
    return FAIL, f"{host}:{port}/udp 发不出去：{error}", data


def _step_egress(c: _Ctx) -> tuple[str, str, dict]:
    assert c.cfg is not None
    cfg, entry = c.cfg, c.entry
    timeout = cfg.monitor.timeout_seconds
    domain = _host_of(cfg.monitor.foreign_targets[0]) if cfg.monitor.foreign_targets else ""
    subs: list[dict] = []

    ips = probe.system_resolve(domain) if domain else []
    subs.append({"name": "DNS", "ok": bool(ips), "detail": f"{domain} → {', '.join(ips[:3]) or '没有解析结果'}"})

    tcp_ok = probe.tcp("1.1.1.1", 443, proxy=entry, timeout=timeout)
    subs.append({"name": "TCP", "ok": tcp_ok,
                 "detail": "经本地代理连 1.1.1.1:443" + ("" if tcp_ok else " 失败")})

    r = probe.http("https://1.1.1.1/", proxy=entry, timeout=timeout, via="proxy", method="HEAD")
    subs.append({"name": "TLS", "ok": r.ok,
                 "detail": f"经本地代理完成 TLS 握手（HTTP {r.status}）" if r.ok else f"失败：{r.error}"})

    bad = [s for s in subs if not s["ok"]]
    detail = "；".join(f"{s['name']}：{s['detail']}" for s in subs)
    data = {"checks": subs, "entry": f"{entry[0]}:{entry[1]}"}
    if bad:
        return FAIL, detail, data
    return OK, detail, data


def _step_exit(c: _Ctx) -> tuple[str, str, dict]:
    assert c.cfg is not None
    cfg = c.cfg
    timeout = cfg.monitor.timeout_seconds
    home = cfg.monitor.home_country.upper()
    via_proxy = probe.trace(cfg.monitor.trace_v4, proxy=c.entry, timeout=timeout, via="proxy")
    # 「直连」必须走 probe-direct 入口：TUN 模式下裸连接也会被自己的 TUN 接管，
    # 量到的其实是代理出口，会把「出口在国内」这种问题掩盖掉。
    direct_entry = direct_probe(cfg)
    direct = probe.trace(cfg.monitor.trace_v4, proxy=direct_entry, timeout=timeout, via="direct")
    data = {"proxy": via_proxy, "direct": direct, "home_country": home,
            "direct_via": "probe-direct" if direct_entry else "裸连接"}
    if via_proxy is None:
        return FAIL, "走代理查不到出口 IP（代理隧道没有把流量带出去）", data
    loc = (via_proxy.get("loc") or "").upper()
    shown = f"{direct['ip']}（{direct['loc']}）" if direct else "未知"
    detail = (f"走代理 {via_proxy['ip']}（{loc or '位置未知'}），"
              f"直连 {shown}" + ("" if direct_entry else "（没有 probe-direct 入口，走的是裸连接）"))
    if loc == home:
        return FAIL, detail + f"；走代理的出口在 {home}（国内），链路或分流配错了", data
    return OK, detail, data


def _step_dns(c: _Ctx) -> tuple[str, str, dict]:
    assert c.cfg is not None
    cfg = c.cfg
    if c.geo is None:
        c.geo = rules.Geo(Path(str(c.binary)), c.cfg_paths)
    verdicts: list[tuple[str, bool | None]] = []
    for name in cfg.monitor.dns_test_domains:
        ips = probe.system_resolve(name)
        verdicts.append((name, c.geo.any_home(ips) if ips else None))
    data = {"domains": [{"domain": n, "home": v} for n, v in verdicts]}
    detail = "；".join(f"{n} {'被解析到国内' if v else ('正常' if v is False else '查不到')}"
                       for n, v in verdicts)
    if any(v is True for _, v in verdicts):
        return FAIL, detail + "：国外域名被解析到国内，DNS 没有经过代理", data
    if not verdicts or all(v is None for _, v in verdicts):
        return WARN, detail + "：没有可用的解析结果，无法判断（规则集缺失或域名解析失败）", data
    return OK, detail, data


def _step_routing(c: _Ctx) -> tuple[str, str, dict]:
    """按生成的配置静态判断分流，不发流量。"""
    assert c.cfg is not None
    doc = c.document or {}
    outbounds = [o.get("tag") for o in doc.get("outbounds", []) if isinstance(o, dict)]
    route = doc.get("route") or {}
    rules_ = route.get("rules") or []
    expected = {"proxy", "direct"} <= set(outbounds)
    data = {"outbounds": outbounds, "rule_count": len(rules_),
            "outbound_ok": expected, "default_action": c.cfg.routing.default_action}
    detail = (f"出站 {len(outbounds)} 个（{'、'.join(str(o) for o in outbounds)}），"
              f"路由规则 {len(rules_)} 条，默认 {c.cfg.routing.default_action}")
    if not expected:
        return FAIL, detail + "；生成的配置里缺少 proxy / direct 出站", data
    if not rules_:
        return WARN, detail + "；没有任何路由规则，所有流量都按默认动作走", data
    return OK, detail + "（静态判断，不发流量）", data


def _step_takeover(c: _Ctx) -> tuple[str, str, dict]:
    assert c.cfg is not None
    cfg = c.cfg
    mode = cfg.proxy.traffic_mode
    if mode == "tun":
        name = cfg.tun.interface_name
        exists = interface_exists(name)
        data = {"traffic_mode": mode, "interface": name, "exists": exists}
        if not exists:
            return FAIL, f"TUN 接口 {name} 不存在（需要管理员权限，或代理没有真正接管流量）", data
        return OK, f"TUN 接口 {name} 存在，由 sing-box 接管默认路由", data
    if mode == "system-proxy":
        cur = sysproxy.read() or {}
        enabled = bool(cur.get("ProxyEnable"))
        server = str(cur.get("ProxyServer") or "")
        want = f"{cfg.local.listen}:{cfg.local.port}"
        data = {"traffic_mode": mode, "proxy_enable": enabled, "proxy_server": server, "expected": want}
        if not enabled:
            return FAIL, f"系统代理没有打开（应指向 {want}）", data
        if str(cfg.local.port) not in server:
            return FAIL, f"系统代理指向 {server or '空'}，不是 {want}", data
        return OK, f"系统代理指向 {server}", data
    data = {"traffic_mode": mode}
    return OK, f"{mode} 模式不做系统级接管：按代理设置走 {cfg.local.listen}:{cfg.local.port}", data


def _step_compat(c: _Ctx) -> tuple[str, str, dict]:
    """本机其他代理 / 加速器：只报告，不判链路失败（见 compat.py）。"""
    assert c.cfg is not None
    if not c.cfg.compat.detect:
        return SKIP, "compat.detect = false，已关闭其他代理 / 加速器检测", {"enabled": False}
    detected = compat.detect(c.cfg)
    warnings_ = [item for item in detected["conflicts"] if item["severity"] == "warning"]
    infos = [item for item in detected["conflicts"] if item["severity"] != "warning"]
    if warnings_:
        return WARN, "；".join(item["message"] for item in warnings_), detected
    if detected["errors"]:
        return WARN, "检测不完整：" + "、".join(detected["errors"]), detected
    parts: list[str] = []
    if detected["bypass"]["running"]:
        parts.append("已放行 " + "、".join(item["name"] for item in detected["bypass"]["running"]))
    if detected["listeners"]:
        parts.append("其他代理端口 " + "、".join(f"{i['address']}:{i['port']}"
                                                for i in detected["listeners"]))
    if infos:
        parts.append("提示：" + "；".join(item["message"] for item in infos))
    return OK, "；".join(parts) or "没有检测到其他代理 / 加速器", detected


def _step_block(c: _Ctx) -> tuple[str, str, dict]:
    st = block.status(c.paths)
    data = {k: st.get(k) for k in ("active", "code", "engaged_at", "repairing", "backend")}
    if not st.get("active"):
        return OK, "未处于阻断模式（正常）", data
    detail = (f"已阻断：错误码 {st.get('code')}，{st.get('engaged_at')}，后端 {st.get('backend')}"
              + ("（正在修复）" if st.get("repairing") else "")
              + "；解除：norain block off")
    return WARN, detail, data


STEPS: list[tuple[str, str, object]] = [
    ("config", "配置校验", _step_config),
    ("singbox", "sing-box 与生成配置", _step_singbox),
    ("process", "内控制与代理进程", _step_process),
    ("inbound", "本地入站端口", _step_inbound),
    ("server", "到代理服务器连通", _step_server),
    ("egress", "经本地代理出站（DNS / TCP / TLS）", _step_egress),
    ("exit", "出口 IP 与归属", _step_exit),
    ("dns", "DNS 解析位置", _step_dns),
    ("routing", "分流规则", _step_routing),
    ("takeover", "接管方式（TUN / 系统代理）", _step_takeover),
    ("compat", "其他代理 / 加速器", _step_compat),
    ("block", "阻断模式", _step_block),
]


# ---- 入口 ----------------------------------------------------------------------

def run(paths: Paths, *, only: list[str] | None = None) -> dict:
    """按顺序跑完所有步骤。返回 {"ok", "first_failure", "steps", …}。

    only：只把这些步骤放进结果里。前置步骤仍然会跑（后面的步骤要用它们的结论），
    只是不输出——排查单个环节时用。
    """
    wanted = set(only) if only else None
    started = time.monotonic()
    ctx = _Ctx(paths)
    steps: list[Step] = []
    failed: Step | None = None
    for key, title, fn in STEPS:
        st = Step(key, title)
        t0 = time.monotonic()
        if failed is not None:
            st.status = SKIP
            st.detail = f"前一步（{failed.key}）失败，跳过"
        else:
            try:
                status, detail, data = fn(ctx)      # type: ignore[operator]
                st.status, st.detail, st.data = status, detail, data
            except NorainError as e:
                st.status, st.detail = FAIL, e.message + (f"（{e.hint}）" if e.hint else "")
            except Exception as e:  # noqa: BLE001 检测本身出错不能把整条链路判成通过
                st.status, st.detail = FAIL, f"检测本身出错：{e}"
            if st.status == FAIL:
                failed = st
        st.elapsed_ms = (time.monotonic() - t0) * 1000
        if wanted is None or key in wanted:
            steps.append(st)
    return {
        "ok": failed is None,
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "first_failure": None if failed is None else {"step": failed.key, "title": failed.title,
                                                      "detail": failed.detail},
        "steps": [s.as_dict() for s in steps],
    }


def report_text(res: dict) -> str:
    """人可以读的输出：每步一行，最后点名第一个失败的步骤。"""
    lines = [f"链路检查：{len(res['steps'])} 步，用时 {res['elapsed_ms']} ms"]
    for i, s in enumerate(res["steps"], start=1):
        lines.append(f"  {i:2d}. {STATUS_TEXT.get(s['status'], s['status'])}  "
                     f"{s['title']}（{s['elapsed_ms']} ms）—— {s['detail']}")
    ff = res.get("first_failure")
    if ff:
        lines.append(f"第一个失败的步骤：{ff['step']}（{ff['title']}）—— {ff['detail']}")
    else:
        lines.append("链路全部通过")
    return "\n".join(lines)


# ---- 小工具 --------------------------------------------------------------------

def udp_probe(host: str, port: int, *, timeout: float = 1.5) -> tuple[str, str]:
    """UDP 探测：返回 ("sent"|"refused"|"error", 说明)。

    hysteria2 是 QUIC over UDP，没有可用的明文握手，所以这里只能确认包发得出去：
    本机路由、防火墙没拦，以及对端会不会回 ICMP 端口不可达。
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        if not infos:
            return "error", "域名解析不到地址"
        family, _, _, _, addr = infos[0]
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(b"\x00" * 1200, addr)     # 近似一个 QUIC Initial 的长度
            try:
                s.recvfrom(1500)
            except socket.timeout:
                return "sent", "没有回应（UDP 正常现象）"
            except ConnectionRefusedError:
                return "refused", "ICMP 端口不可达"
            except OSError as e:
                return "refused", str(e)
        return "sent", ""
    except OSError as e:
        return "error", str(e)


def direct_probe(cfg: model.ClientConfig) -> probe.Proxy:
    """强制直连的本地入口（probe-direct）。没有在监听时返回 None。"""
    port = generate.probe_ports(cfg).get("direct")
    if not port or not probe.port_open(port, generate.LOOPBACK):
        return None
    return (generate.LOOPBACK, port)


def interface_exists(name: str) -> bool:
    """本机是否存在这个网络接口（TUN 接管的前提）。"""
    try:
        if osutil.IS_WINDOWS:
            out = osutil.run(["netsh", "interface", "show", "interface"], timeout=15).stdout or ""
        else:
            out = osutil.run(["ip", "link", "show", name], timeout=15).stdout or ""
    except (OSError, NorainError):
        return False
    return name.lower() in out.lower()


def _host_of(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""
