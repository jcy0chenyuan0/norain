"""守护模块：`norain-server run` 的前台守护进程。职责边界见 docs/decisions/0012 的修订。"""

from __future__ import annotations

from dataclasses import dataclass

from norain_core import atomic, singbox
from norain_core.errors import EXIT_CONFIG, NorainError
from norain_core.log import Logger, RotatingFile
from norain_core.migrate import migration_warnings
from norain_core.secrets import Secret
from norain_core.state import read_json
from norain_core.supervisor import Listener, Spec, Supervisor, check_ports_free, record_error

from . import cert as certmod
from . import generate, mesh, subscription, vpn
from .model import ServerConfig, load_config
from .paths import Paths


@dataclass
class Prepared:
    cfg: ServerConfig
    paths: Paths
    secret: Secret
    binary: singbox.BinaryInfo
    cert: certmod.CertStatus
    applied: generate.ApplyResult | None

    @property
    def warnings(self) -> list[str]:
        """本次预检要展示给调用方的全部 warning：配置迁移 + 证书检查。"""
        return migration_warnings(self.cfg) + self.cert.warnings


def listeners(cfg: ServerConfig) -> list[Listener]:
    out: list[Listener] = []
    if cfg.protocols.hysteria2.enabled:
        out.append((cfg.server.listen, "udp", cfg.protocols.hysteria2.port))
    if cfg.protocols.trojan.enabled:
        out.append((cfg.server.listen, "tcp", cfg.protocols.trojan.port))
    return out


def runtime_listeners(paths: Paths) -> list[Listener]:
    doc = read_json(paths.current_json)
    if not isinstance(doc, dict):
        raise NorainError("无法读取生效的 sing-box 配置", exit_code=EXIT_CONFIG, module="daemon")
    protocols = {"hysteria2": "udp", "trojan": "tcp"}
    return [(inbound["listen"], protocols[inbound["type"]], inbound["listen_port"])
            for inbound in doc["inbounds"] if inbound["type"] in protocols]


def restore_runtime(paths: Paths, config: bytes | None, meta: bytes | None) -> None:
    for path, data in ((paths.current_json, config), (paths.meta_json, meta)):
        if data is None:
            path.unlink(missing_ok=True)
        else:
            atomic.atomic_write(path, data)
    if config is None:
        paths.recovery_file.unlink(missing_ok=True)
    else:
        atomic.atomic_write(paths.recovery_file, generate.version_of(config).encode("ascii"))


def locate_singbox(paths: Paths) -> singbox.BinaryInfo:
    return singbox.inspect(singbox.locate(paths.singbox, defaults=(str(paths.default_singbox),)))


def need_tags(cfg: ServerConfig) -> set[str]:
    tags = {"with_quic"} if cfg.protocols.hysteria2.enabled else set()
    if cfg.tls.mode == "acme":
        tags.add("with_acme")
    return tags


def tls_alpn01_ready(cfg: ServerConfig) -> bool:
    """TLS-ALPN-01 需要 443/tcp 上的 TLS 监听，目前只有 Trojan 能提供。"""
    return cfg.protocols.trojan.enabled and cfg.protocols.trojan.port == 443


def cert_status(cfg: ServerConfig, paths: Paths, *, tags: frozenset[str] | None = None,
                service_running: bool = False,
                tags_unknown: bool = False) -> certmod.CertStatus:
    """三种证书模式统一的检查入口。"""
    if cfg.tls.mode == "acme":
        return certmod.acme_status(cfg.server.domain, paths.acme_dir, tags=tags,
                                   tags_unknown=tags_unknown,
                                   service_running=service_running,
                                   tls_alpn01=tls_alpn01_ready(cfg))
    cert_path, key_path = generate.cert_paths(cfg, paths)
    return certmod.check(cert_path, key_path, cfg.server.domain)


def firewall_ports(cfg: ServerConfig) -> list[tuple[str, int, str]]:
    """需要放行的 (协议, 端口, 用途)。只包含配置中启用的端口；acme 另需 80/tcp。"""
    out: list[tuple[str, int, str]] = []
    if cfg.protocols.hysteria2.enabled:
        out.append(("udp", cfg.protocols.hysteria2.port, "hysteria2"))
    if cfg.protocols.trojan.enabled:
        out.append(("tcp", cfg.protocols.trojan.port, "trojan"))
    if cfg.subscription.enabled:
        out.append(("tcp", cfg.subscription.port, "subscription"))
    out += vpn.firewall_ports(cfg)                    # L2TP 500/4500/1701 + PPTP 1723
    if cfg.mesh.enabled:
        out.append(("udp", cfg.mesh.port, "mesh"))
    if cfg.tls.mode == "acme" and ("tcp", 80) not in [(a, b) for a, b, _ in out]:
        out.append(("tcp", 80, "acme"))
    return out


def service_running(paths: Paths) -> bool:
    from .service import pick_backend
    try:
        return pick_backend(paths).status().state == "running"
    except Exception:  # noqa: BLE001 查询失败时按未运行处理，只影响一条警告
        return False


def prepare(paths: Paths, *, apply: bool = True) -> Prepared:
    """配置、秘密、证书、二进制的全部预检。apply=True 时生成并替换运行配置。"""
    cfg = load_config(paths.config)
    paths = paths.with_log_dir(cfg.logging.directory)
    secret = generate.resolve_secret(cfg)
    info = locate_singbox(paths)
    singbox.require(info, need_tags=need_tags(cfg))
    status = cert_status(cfg, paths, tags=info.tags, service_running=service_running(paths))
    certmod.raise_for_mode(cfg.tls.mode, status)
    if cfg.tls.mode == "acme":
        paths.acme_dir.mkdir(parents=True, exist_ok=True)
    applied = generate.apply(cfg, secret, paths, info.path) if apply else None
    if applied is not None:
        paths.recovery_file.unlink(missing_ok=True)
    return Prepared(cfg, paths, secret, info, status, applied)


def run_foreground(paths: Paths) -> int:
    try:
        if paths.recovery_file.is_file():
            cfg = load_config(paths.config)
            p = paths.with_log_dir(cfg.logging.directory)
            binary = locate_singbox(paths).path
            version = generate.version_of(p.current_json.read_bytes())
            if p.recovery_file.read_text(encoding="ascii") != version:
                raise NorainError("恢复配置与记录的版本不一致", exit_code=EXIT_CONFIG, module="daemon")
            singbox.check(binary, p.current_json)
        else:
            prep = prepare(paths)
            cfg, p, binary, version = prep.cfg, prep.paths, prep.binary.path, prep.applied.version
        current_listeners = runtime_listeners(p)
        check_ports_free(current_listeners)
    except NorainError as e:
        record_error(paths.last_error, e.business_code, e.message)
        raise
    # 订阅服务和 sing-box 用同一份日志配置：彼此写同一个文件，RotatingFile 内部按路径共享锁
    sink = RotatingFile(p.log_file, max_bytes=cfg.logging.max_size_mb * 1024 * 1024,
                        keep=cfg.logging.retain_files)
    mesh_service = None
    if cfg.mesh.enabled:
        mesh_service = mesh.MeshService(
            cfg, p, logger=Logger("mesh", sink=sink, stderr=False, level=cfg.logging.level))
        try:
            mesh_service.start()          # 先绑 UDP 端口，失败就带着原因退出
        except NorainError as e:
            record_error(paths.last_error, e.business_code, e.message)
            raise
    subscription_server = None
    if cfg.subscription.enabled:
        subscription_server = subscription.Server(
            p, cfg, logger=Logger("subscription", sink=sink, stderr=False,
                                  level=cfg.logging.level), mesh=mesh_service)
        try:
            # 在拉起 sing-box 之前绑定：端口被占或证书有问题时，直接带着原因退出
            subscription_server.start()
        except NorainError as e:
            if mesh_service is not None:
                mesh_service.stop()
            record_error(paths.last_error, e.business_code, e.message)
            raise
    try:
        def refresh_listeners() -> list[Listener]:
            # reload 会走到这里：订阅服务跟着最新 server.toml 重建监听（参数没变则 no-op）
            if subscription_server is not None:
                subscription_server.reconfigure()
            return runtime_listeners(p)

        # VPN 由外部系统组件（xl2tpd / libreswan / pptpd）承担。失败只记日志、不拦 sing-box：
        # 代理是主功能，VPN 配坏了不能把正在用的代理一起拖死。
        if cfg.vpn.enabled:
            try:
                vpn.apply(cfg, p)
                Logger("vpn", sink=sink, stderr=False, level=cfg.logging.level).info(
                    "vpn.started", protocols=sorted(vpn.services(cfg)))
            except NorainError as e:
                Logger("vpn", sink=sink, stderr=False, level=cfg.logging.level).error(
                    "vpn.failed", reason=e.message)

        return Supervisor(Spec(
            binary=binary, config_json=p.current_json, config_version=version,
            listeners=current_listeners, check_interval=cfg.service.check_interval_seconds,
            restart_limit=cfg.service.restart_limit, backoff=cfg.service.restart_backoff_seconds,
            log_file=p.log_file, log_max_bytes=cfg.logging.max_size_mb * 1024 * 1024,
            log_keep=cfg.logging.retain_files, log_level=cfg.logging.level,
            runner_file=p.runner, last_error_file=p.last_error, stop_file=p.stop_file,
            reload_file=p.reload_file,
            resolve_listeners=refresh_listeners,
        )).run()
    finally:
        if subscription_server is not None:
            subscription_server.stop()
        if mesh_service is not None:
            mesh_service.stop()
        if cfg.vpn.enabled:
            try:
                vpn.stop(cfg, p)
            except Exception:  # noqa: BLE001 退出路径不抛，避免盖住真正的原因
                pass
