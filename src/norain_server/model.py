"""server.toml 配置模型和字段级校验。映射规则见 docs/decisions/0004。

加载顺序是「迁移 → 环境变量覆盖 → 字段校验 → 交叉校验」：Schema 版本策略和
逐级迁移在 ``norain_core.migrate``，本模块只取结果；迁移产生的 warning 挂在
配置对象上，由 ``migration_warnings`` 读取（服务端没有额外的取值提醒）。"""

from __future__ import annotations

import difflib
import ipaddress
import os
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, field_validator

from norain_core.errors import BIZ_CONFIG, EXIT_CONFIG, FieldError, NorainError, config_error
from norain_core.migrate import SCHEMA_VERSION, attach_warnings, migrate
from norain_core.redact import REDACTOR
from norain_core.secrets import check_private_file

Port = Field(ge=1, le=65535)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class Server(_Strict):
    domain: str = ""
    listen: str = "::"

    @field_validator("listen")
    @classmethod
    def _listen_is_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError("必须是 IP 地址，例如 :: 或 0.0.0.0") from None
        return v


class Hysteria2(_Strict):
    enabled: bool = True
    port: int = Field(443, ge=1, le=65535)


class Fallback(_Strict):
    host: str = "127.0.0.1"
    port: int = Port


class Trojan(_Strict):
    enabled: bool = False
    port: int = Field(443, ge=1, le=65535)
    fallback: Fallback | None = None


class Protocols(_Strict):
    hysteria2: Hysteria2 = Hysteria2()
    trojan: Trojan = Trojan()


class Subscription(_Strict):
    """Clash / mihomo 订阅服务（ADR 0017）。默认关闭：它会在服务器上多开一个监听端口。

    URL 里的 token 存在状态目录，改密码不影响 URL；订阅内容按请求实时生成，
    所以改密码、改协议端口后客户端刷新订阅就生效；改 listen/port/tls 由 reload 重建监听
    （参数没变则 no-op），证书内容换新才需要 restart。
    """
    enabled: bool = False
    listen: str = "::"
    port: int = Field(8443, ge=1, le=65535)
    tls: bool = True
    certificate: str = ""      # 留空时用 [tls] 的证书；acme 模式必须显式填
    private_key: str = ""
    public_url: str = ""       # 反代后的对外前缀，例如 https://sub.example.com

    @field_validator("listen")
    @classmethod
    def _listen_is_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError("必须是 IP 地址，例如 :: 或 0.0.0.0") from None
        return v

    @field_validator("public_url")
    @classmethod
    def _public_url_is_url(cls, v: str) -> str:
        value = v.strip()
        if value and not value.startswith(("http://", "https://")):
            raise ValueError("必须以 http:// 或 https:// 开头")
        return value


class MeshRoom(_Strict):
    """一个房间：id 是 32 位十六进制随机串（不可枚举），key_ref 指向房间密钥（file:/env:）。"""
    id: str = ""
    key_ref: str = ""
    max_peers: int = Field(8, ge=2, le=64)
    relay: bool = True
    relay_kbps: int = Field(2048, ge=64, le=1000000)

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        text = v.strip().lower()
        if len(text) != 32 or any(ch not in "0123456789abcdef" for ch in text):
            raise ValueError("房间 id 必须是 32 位十六进制（例如用 norain mesh room-id 生成）")
        return text

    @field_validator("key_ref")
    @classmethod
    def _key_ref(cls, v: str) -> str:
        text = v.strip()
        if not text.startswith(("file:", "env:")):
            raise ValueError("房间密钥必须用 file:<路径> 或 env:<变量名> 引用（不要明文写进 TOML）")
        return text


class Mesh(_Strict):
    """P2P 虚拟组网（Mesh LAN）服务端——可选功能，默认关闭。设计见 ADR 0020。

    单个 UDP 端口同时承载信令、打洞协调和中继；HTTPS 回源通道复用 [subscription] 的监听。
    """
    enabled: bool = False
    listen: str = "::"
    port: int = Field(8445, ge=1, le=65535)
    virtual_subnet: str = "10.66.0.0/24"       # 虚拟网段；客户端 [mesh] virtual_subnet 必须与它一致
    heartbeat_timeout_seconds: float = Field(180, ge=30, le=3600)
    max_peers_per_room: int = Field(8, ge=2, le=64)
    relay_enabled: bool = True
    relay_kbps_per_pair: int = Field(2048, ge=64, le=1000000)
    relay_kbps_per_room: int = Field(8192, ge=64, le=1000000)
    rooms: list[MeshRoom] = Field(default_factory=list)

    @field_validator("listen")
    @classmethod
    def _listen_is_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError("必须是 IP 地址，例如 :: 或 0.0.0.0") from None
        return v

    @field_validator("virtual_subnet")
    @classmethod
    def _subnet(cls, v: str) -> str:
        try:
            network = ipaddress.IPv4Network(v.strip(), strict=False)
        except ValueError:
            raise ValueError("必须是 IPv4 网段，例如 10.66.0.0/24") from None
        if network.prefixlen != 24:
            raise ValueError("虚拟网段必须是 /24（房主占 .1，客户端 .2-.254）")
        return str(network)


class Auth(_Strict):
    credential_ref: str = ""
    password: str = ""


def _vpn_pool(value: str) -> str:
    """VPN 地址池：IPv4 网段，至少 /29（服务端占 1 个，其余给客户端）。"""
    text = value.strip()
    try:
        network = ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        raise ValueError("必须是 IPv4 网段，例如 10.90.0.0/24；IPv6 暂不支持") from None
    if network.prefixlen > 29:
        raise ValueError("地址池太小：至少要 /29（服务端 1 个地址 + 5 个客户端地址）")
    return str(network)


class VpnL2tp(_Strict):
    """L2TP/IPsec PSK（xl2tpd + libreswan）。系统 VPN 客户端的「L2TP/IPSec PSK」走 IKEv1。"""
    enabled: bool = True
    address: str = "10.90.0.0/24"
    psk: str = ""             # IPsec 预共享密钥；与 psk_ref 二选一
    psk_ref: str = ""

    @field_validator("address")
    @classmethod
    def _address(cls, v: str) -> str:
        return _vpn_pool(v)

    @field_validator("psk")
    @classmethod
    def _psk_long(cls, v: str) -> str:
        if v and len(v) < 8:
            raise ValueError("预共享密钥至少 8 个字符")
        return v


class VpnPptp(_Strict):
    """PPTP（pptpd + pptpctrl）。需要云安全组放行 TCP 1723 和 GRE（IP 协议 47）。"""
    enabled: bool = True
    address: str = "10.91.0.0/24"

    @field_validator("address")
    @classmethod
    def _address(cls, v: str) -> str:
        return _vpn_pool(v)


class VpnUser(_Strict):
    name: str
    password: str = ""        # 与 password_ref 二选一
    password_ref: str = ""

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        text = v.strip()
        if not text or len(text) > 32 or any(not (ch.isalnum() or ch in "._-@") for ch in text):
            raise ValueError("用户名只能包含字母、数字和 . _ - @，长度 1～32")
        return text


class Vpn(_Strict):
    """系统 VPN 客户端直接连的服务端（ADR 0019）。默认关闭；只支持 Linux 服务端。

    不配 [[vpn.users]] 时默认用用户名 norain + 服务端 auth 的密码，方便单用户直接填手机。
    """
    enabled: bool = False
    l2tp: VpnL2tp = VpnL2tp()
    pptp: VpnPptp = VpnPptp()
    users: list[VpnUser] = Field(default_factory=list)


class Tls(_Strict):
    mode: Literal["acme", "manual", "self-signed"] = "manual"
    certificate: str = ""
    private_key: str = ""
    email: str = ""               # acme：注册邮箱，可留空
    acme_provider: str = ""       # acme：留空为 letsencrypt，可写 zerossl 或 https://… 目录地址


class Service(_Strict):
    check_interval_seconds: float = Field(30, ge=1, le=3600)
    restart_limit: int = Field(3, ge=0, le=100)
    restart_backoff_seconds: float = Field(2, ge=0, le=300)


class Logging(_Strict):
    directory: str = ""
    level: Literal["debug", "info", "warn", "error"] = "info"
    max_size_mb: int = Field(20, ge=1, le=1024)
    retain_files: int = Field(5, ge=1, le=100)


WARP_DOMAINS = ["claude.ai", "claude.com", "anthropic.com", "anthropic.ai",
                "claudeusercontent.com", "cla.st"]


class Warp(_Strict):
    """把指定域名或目标地址从本机 WARP（Cloudflare Zero Trust Client 的 socks5）出去。

    原来的服务端就是这么干的（claude/anthropic 走 WARP，其余直连）；不配就不产生路由规则。

    ip_cidr 用于「服务端只拿到 IP」的场景：客户端 TUN 模式下，sing-box 1.13+ 移除了
    sniff_override_destination，只有嗅探（route action sniff）而无覆盖，转发给服务端的
    目标仍是 IP，domain_suffix 匹配不到。此时按目标 IP 段命中 WARP 才能保住分流。
    """
    address: str = "127.0.0.1:40000"
    domains: list[str] = Field(default_factory=lambda: list(WARP_DOMAINS))
    ip_cidr: list[str] = Field(default_factory=list)   # 目标 IP 段（TUN 场景兜底）


class Routing(_Strict):
    warp: Warp | None = None


class ServerConfig(_Strict):
    _config_warnings: list[str] = PrivateAttr(default_factory=list)
    schema_version: int = Field(SCHEMA_VERSION, alias="schema")
    server: Server = Server()
    protocols: Protocols = Protocols()
    auth: Auth = Auth()
    tls: Tls = Tls()
    subscription: Subscription = Subscription()
    vpn: Vpn = Vpn()
    mesh: Mesh = Mesh()
    routing: Routing = Routing()
    service: Service = Service()
    logging: Logging = Logging()


_ENV_OVERRIDES = {
    "NORAIN_DOMAIN": ("server", "domain", str),
    "NORAIN_HY2_PORT": ("protocols", "hysteria2", "port", int),
    "NORAIN_TROJAN_PORT": ("protocols", "trojan", "port", int),
    "NORAIN_CERT_MODE": ("tls", "mode", str),
    "NORAIN_ACME_EMAIL": ("tls", "email", str),
    # 密码本身不写进模型，改成 credential_ref，避免 status / 日志把环境变量
    # 内容当成配置里的明文密码，同时保证环境变量优先于 TOML 中的旧来源。
    "NORAIN_PASSWORD": ("auth", "credential_ref", str),
}

_TYPE_MESSAGES = {
    "missing": "缺少必填字段",
    "extra_forbidden": "未知字段",
    "int_parsing": "必须是整数",
    "int_type": "必须是整数",
    "bool_type": "必须是 true 或 false",
    "bool_parsing": "必须是 true 或 false",
    "string_type": "必须是字符串",
    "model_type": "必须是一个表（[section]）",
    "model_attributes_type": "必须是一个表（[section]）",
}


def _known_names(model: type[BaseModel], out: set[str]) -> set[str]:
    for name, f in model.model_fields.items():
        out.add(f.alias or name)
        for sub in (f.annotation, *getattr(f.annotation, "__args__", ())):
            if isinstance(sub, type) and issubclass(sub, BaseModel):
                _known_names(sub, out)
    return out


_KNOWN = _known_names(ServerConfig, set())


def _translate(err: dict) -> FieldError:
    path = ".".join(str(p) for p in err["loc"]) or "(顶层)"
    kind = err["type"]
    msg = _TYPE_MESSAGES.get(kind)
    if kind == "extra_forbidden":
        close = difflib.get_close_matches(str(err["loc"][-1]), _KNOWN, n=1)
        if close:
            msg += f"，是不是想写 {close[0]}？"
    elif kind in ("greater_than_equal", "less_than_equal"):
        ctx = err.get("ctx", {})
        bound = ctx.get("ge", ctx.get("le"))
        msg = f"超出范围（{'不能小于' if 'ge' in ctx else '不能大于'} {bound}）"
    elif kind == "literal_error":
        msg = f"取值无效，可选：{err.get('ctx', {}).get('expected', '')}"
    elif kind == "value_error":
        msg = str(err.get("ctx", {}).get("error", err["msg"]))
    return FieldError(path, msg or err["msg"])


def _apply_env(data: dict, env, errors: list[FieldError]) -> list[str]:
    applied = []
    for var, (*keys, leaf, cast) in _ENV_OVERRIDES.items():
        raw = env.get(var)
        if raw is None or raw == "":
            continue
        try:
            value = (f"env:{var}" if var == "NORAIN_PASSWORD" else cast(raw))
        except ValueError:
            errors.append(FieldError(f"环境变量 {var}", "必须是整数"))
            continue
        node = data
        for k in keys:
            nxt = node.setdefault(k, {})
            if not isinstance(nxt, dict):
                break
            node = nxt
        else:
            if var == "NORAIN_PASSWORD":
                # 环境变量优先于 TOML，不能让旧的 auth.password 与新的来源
                # 同时存在，也不能保留一个会被 credential_ref 覆盖的旧文件引用。
                node.pop("password", None)
            node[leaf] = value
            applied.append(var)
    return applied


def _cross_checks(cfg: ServerConfig) -> list[FieldError]:
    errs: list[FieldError] = []
    p = cfg.protocols
    if not (p.hysteria2.enabled or p.trojan.enabled):
        errs.append(FieldError("protocols", "至少要启用 hysteria2 或 trojan 中的一个"))
    if not cfg.server.domain.strip():
        errs.append(FieldError("server.domain", "不能为空（证书的域名或 IP）"))
    if cfg.auth.password and cfg.auth.credential_ref:
        errs.append(FieldError("auth", "password 和 credential_ref 只能设置一个"))
    if cfg.tls.mode == "acme":
        # 最初目标：没有域名时不允许使用 acme
        domain = cfg.server.domain.strip().strip(".")
        try:
            ipaddress.ip_address(domain)
            errs.append(FieldError("tls.mode", "acme 模式需要域名，server.domain 不能是 IP 地址"))
        except ValueError:
            if domain and "." not in domain:
                errs.append(FieldError("tls.mode", "acme 模式需要可公开解析的域名"))
        if cfg.tls.certificate or cfg.tls.private_key:
            errs.append(FieldError("tls", "acme 模式下不要填写 certificate / private_key"))
        if p.trojan.enabled and p.trojan.port == 80:
            errs.append(FieldError("protocols.trojan.port",
                                   "acme 的 HTTP-01 挑战要占用 80/tcp，Trojan 不能用 80 端口"))
    if cfg.tls.mode == "manual":
        for name in ("certificate", "private_key"):
            if not getattr(cfg.tls, name):
                errs.append(FieldError(f"tls.{name}", "manual 模式下必须填写路径"))
    sub = cfg.subscription
    if sub.enabled:
        if p.trojan.enabled and sub.port == p.trojan.port:
            errs.append(FieldError("subscription.port", "与 trojan 端口相同（同为 TCP）"))
        if bool(sub.certificate) != bool(sub.private_key):
            errs.append(FieldError("subscription.certificate",
                                   "certificate 和 private_key 必须同时填写或同时留空"))
        if cfg.tls.mode == "acme":
            if sub.tls and not (sub.certificate and sub.private_key):
                errs.append(FieldError(
                    "subscription.tls",
                    "acme 模式的证书由 sing-box 申请和续期，订阅服务不能直接使用；"
                    "要给订阅上 HTTPS，请把 subscription.certificate / private_key 指向签发出来的文件，"
                    "或设 tls = false 并在前面放 HTTPS 反向代理"))
            if sub.port == 80:
                errs.append(FieldError("subscription.port", "80 端口留给 ACME 的 HTTP-01 挑战"))

    vpn = cfg.vpn
    if vpn.enabled:
        if not (vpn.l2tp.enabled or vpn.pptp.enabled):
            errs.append(FieldError("vpn", "启用 vpn 时 l2tp 和 pptp 至少要启用一个"))
        nets = []
        if vpn.l2tp.enabled:
            nets.append(("vpn.l2tp.address", ipaddress.IPv4Network(vpn.l2tp.address)))
        if vpn.pptp.enabled:
            nets.append(("vpn.pptp.address", ipaddress.IPv4Network(vpn.pptp.address)))
        if len(nets) == 2 and nets[0][1].overlaps(nets[1][1]):
            errs.append(FieldError("vpn.pptp.address", "与 vpn.l2tp.address 的网段重叠"))
        if vpn.l2tp.enabled and bool(vpn.l2tp.psk) == bool(vpn.l2tp.psk_ref):
            errs.append(FieldError("vpn.l2tp.psk",
                                   "psk 和 psk_ref 必须且只能设置一个（IPsec 预共享密钥，至少 8 个字符）"))
        seen: set[str] = set()
        for index, user in enumerate(vpn.users):
            if user.name in seen:
                errs.append(FieldError(f"vpn.users[{index}].name", f"用户名重复：{user.name}"))
            seen.add(user.name)
            if bool(user.password) == bool(user.password_ref):
                errs.append(FieldError(f"vpn.users[{index}].password",
                                       "password 和 password_ref 必须且只能设置一个"))

    mesh = cfg.mesh
    if mesh.enabled:
        if not mesh.rooms:
            errs.append(FieldError("mesh.rooms", "启用 mesh 时至少要配置一个 [[mesh.rooms]] 房间"))
        ids = [room.id for room in mesh.rooms]
        if len(set(ids)) != len(ids):
            errs.append(FieldError("mesh.rooms", "房间 id 不能重复"))
        if p.hysteria2.enabled and mesh.port == p.hysteria2.port:
            errs.append(FieldError("mesh.port", "与 hysteria2 端口相同（同为 UDP）"))
        for index, room in enumerate(mesh.rooms):
            if room.max_peers > mesh.max_peers_per_room:
                errs.append(FieldError(f"mesh.rooms[{index}].max_peers",
                                       f"不能超过 mesh.max_peers_per_room（{mesh.max_peers_per_room}）"))

    warp = cfg.routing.warp
    if warp is not None:
        host, _, port = warp.address.rpartition(":")
        if not host or not port.isascii() or not port.isdecimal() or not 0 < int(port) < 65536:
            errs.append(FieldError("routing.warp.address", "必须是 host:port 形式，例如 127.0.0.1:40000"))
        if not warp.domains and not warp.ip_cidr:
            errs.append(FieldError("routing.warp.domains",
                                   "domains 和 ip_cidr 至少要写一个（TUN 下只有 IP，需要 ip_cidr）"))
        for e in warp.ip_cidr:
            value = e.strip()
            _, separator, prefix = value.partition("/")
            # sing-box 接受单个 IP 或规范数字前缀，Python 还接受点分掩码和前导零。
            try:
                net = ipaddress.ip_network(value, strict=False)
                if "%" in value or (separator and prefix != str(net.prefixlen)):
                    raise ValueError
            except ValueError:
                errs.append(FieldError("routing.warp.ip_cidr",
                                       f"{e!r} 必须是单个 IP 或 CIDR，例如 104.16.0.0/12"))
    return errs


def load_config(path: Path, env=None) -> ServerConfig:
    env = os.environ if env is None else env
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError:
        raise NorainError(f"配置文件不存在：{path}", exit_code=EXIT_CONFIG, business_code=BIZ_CONFIG,
                          module="config", hint="参考 examples/server.toml 创建") from None
    except PermissionError:
        raise NorainError(f"无权读取配置文件：{path}", exit_code=4, business_code=BIZ_CONFIG,
                          module="config") from None
    except tomllib.TOMLDecodeError as e:
        raise config_error([FieldError("(TOML 语法)", str(e))]) from None

    migration = migrate(data, current=SCHEMA_VERSION, source=str(path))
    errors: list[FieldError] = []
    _apply_env(migration.data, env, errors)
    try:
        cfg = ServerConfig.model_validate(migration.data)
    except ValidationError as e:
        raise config_error(errors + [_translate(x) for x in e.errors()]) from None
    attach_warnings(cfg, migration)
    if cfg.subscription.enabled and (
            not cfg.subscription.tls or cfg.subscription.public_url.startswith("http://")):
        cfg._config_warnings.append(  # noqa: SLF001 与 migrate.attach_warnings 同一个字段
            "订阅是明文 HTTP：URL 里的 token 就是访问密码，只在受信网络或 HTTPS 反向代理后使用")
    if cfg.mesh.enabled and not cfg.subscription.enabled:
        cfg._config_warnings.append(  # noqa: SLF001
            "mesh 已启用但 [subscription] 未启用：HTTPS 回源通道（/<token>/mesh/…）不可用，"
            "客户端只能用 UDP 信令")
    if not cfg.auth.password and not cfg.auth.credential_ref and not env.get("NORAIN_PASSWORD"):
        errors.append(FieldError("auth.credential_ref", "不能为空（使用 file:<路径>、env:<变量名> 或 NORAIN_PASSWORD）"))
    errors += _cross_checks(cfg)
    if cfg.auth.password:
        REDACTOR.register(cfg.auth.password)
        try:
            check_private_file(path, field="auth.password")
        except NorainError as e:
            errors += [FieldError(fe.path, fe.message + "（配置里直接写了密码）") for fe in e.field_errors]
    # VPN 的明文秘密也进脱敏器；配置文件里写了 VPN 明文秘密时同样要求 0600 / 0640
    vpn_plain = cfg.vpn.l2tp.psk if (cfg.vpn.enabled and cfg.vpn.l2tp.enabled) else ""
    vpn_passwords = [user.password for user in cfg.vpn.users if user.password]
    for secret_text in ([vpn_plain] if vpn_plain else []) + vpn_passwords:
        REDACTOR.register(secret_text)
    if (vpn_plain or vpn_passwords) and not cfg.auth.password:
        try:
            check_private_file(path, field="vpn")
        except NorainError as e:
            errors += [FieldError(fe.path, fe.message + "（配置里直接写了 VPN 密钥）")
                       for fe in e.field_errors]
    if errors:
        raise config_error(errors)
    return cfg
