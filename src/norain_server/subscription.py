"""订阅：把 server.toml 变成 Clash / mihomo 能导入的内容，并在守护进程里提供订阅服务。

设计见 docs/decisions/0017-subscription.md。要点：

- 订阅内容里唯一的秘密是密码，所以订阅 URL 本身就是访问凭据：明文 HTTP 时 URL 即密码。
- token 存在状态目录（`<state>/subscription-token`），不是从密码派生：换密码后客户端刷新
  订阅就自动跟上，不必在每个设备上重新添加。
- 节点只列已启用的协议。老 Clash 内核不认 hysteria2，所以单独的 `/clash.yaml` 只列 trojan。
- 内容按请求实时从 server.toml 生成：改密码、改端口后客户端刷新即生效；监听地址、端口和
  证书在 start 时固定，换这些要 restart（reload 不会重建监听）。
"""

from __future__ import annotations

import base64
import hmac
import http.server
import ipaddress
import json
import re
import secrets
import socket
import ssl
import threading
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote

from norain_core import atomic
from norain_core import mesh_protocol as mp
from norain_core.errors import BIZ_CONFIG, EXIT_CONFIG, EXIT_EXTERNAL, EXIT_USAGE, NorainError
from norain_core.supervisor import check_ports_free

from .generate import cert_paths, resolve_secret
from .model import ServerConfig, load_config
from .paths import Paths

NODE_PREFIX = "norain"
GROUP = "NORAIN"
MIHOMO_FILE = "mihomo.yaml"     # hy2 + trojan，给 mihomo 系内核
LEGACY_FILE = "clash.yaml"      # 只含 trojan，给老 Clash 内核
TOKEN_FILE = "subscription-token"
TOKEN_BYTES = 16
_TOKEN_RE = re.compile(r"[0-9a-f]{32}")
_TOKEN_LOCK = threading.Lock()

# ---- 内容生成 -----------------------------------------------------------------


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip().strip("[]"))
        return True
    except ValueError:
        return False


def _yaml_scalar(text: str) -> str:
    """YAML 标量。单引号足够（密码里不会有换行），有控制字符时退到双引号加转义。"""
    if any(ch in text for ch in "\n\r"):
        escaped = (text.replace("\\", "\\\\").replace('"', '\\"')
                   .replace("\n", "\\n").replace("\r", "\\r"))
        return f'"{escaped}"'
    return "'" + text.replace("'", "''") + "'"


def _host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"


def skip_cert_verify(cfg: ServerConfig) -> bool:
    """自签证书时客户端必须跳过校验，否则节点连着也是握手失败。"""
    return cfg.tls.mode == "self-signed"


def nodes(cfg: ServerConfig, password: str, *, name: str = NODE_PREFIX,
          protocols: tuple[str, ...] = ("hysteria2", "trojan")) -> list[dict]:
    """订阅里的节点。只包含已启用的协议；节点地址用 server.domain。"""
    host = cfg.server.domain.strip()
    sni = None if _is_ip(host) else host
    out: list[dict] = []
    for protocol in protocols:
        enabled, port = ((cfg.protocols.hysteria2.enabled, cfg.protocols.hysteria2.port)
                         if protocol == "hysteria2"
                         else (cfg.protocols.trojan.enabled, cfg.protocols.trojan.port))
        if not enabled:
            continue
        node = {"name": f"{name}-{protocol}", "type": protocol, "server": host, "port": port,
                "password": password}
        if sni:
            node["sni"] = sni
        node["skip-cert-verify"] = skip_cert_verify(cfg)
        out.append(node)
    return out


def _yaml(node_list: list[dict], header: list[str]) -> str:
    lines = [*header, "proxies:"]
    for node in node_list:
        first = True
        for key, value in node.items():
            prefix = "  - " if first else "    "
            first = False
            if isinstance(value, bool):
                rendered = "true" if value else "false"
            elif isinstance(value, int):
                rendered = str(value)
            else:
                rendered = _yaml_scalar(str(value))
            lines.append(f"{prefix}{key}: {rendered}")
    lines += ["proxy-groups:",
              f"  - name: {GROUP}",
              "    type: select",
              "    proxies:"]
    lines += [f"      - {_yaml_scalar(node['name'])}" for node in node_list]
    lines += ["rules:", f"  - MATCH,{GROUP}"]
    return "\n".join(lines) + "\n"


def mihomo_yaml(cfg: ServerConfig, password: str, *, name: str = NODE_PREFIX) -> str:
    """mihomo / Clash.Meta 的订阅内容：hysteria2 和 trojan 各一条。"""
    node_list = nodes(cfg, password, name=name)
    if not node_list:
        raise NorainError("没有启用的协议，无法生成订阅", exit_code=EXIT_CONFIG,
                          business_code=BIZ_CONFIG, module="subscription")
    return _yaml(node_list, [
        "# norain 订阅（mihomo / Clash.Meta 内核）。由 norain-server 生成，请勿手改。",
        "# 节点地址取自 server.domain；改 server.toml 后在客户端刷新订阅即可。"])


def legacy_yaml(cfg: ServerConfig, password: str, *, name: str = NODE_PREFIX) -> str:
    """老 Clash 内核的订阅内容。只含 trojan：它们不认 hysteria2。"""
    if not cfg.protocols.trojan.enabled:
        raise NorainError(
            "服务端没有启用 trojan：老 Clash 内核只支持 trojan，这条订阅没有可用节点。"
            "请启用 [protocols.trojan]，或改用 mihomo 内核的订阅",
            exit_code=EXIT_CONFIG, business_code=BIZ_CONFIG, module="subscription")
    return _yaml(nodes(cfg, password, name=name, protocols=("trojan",)), [
        "# norain 订阅（老 Clash 内核：只含 trojan，不含 hysteria2）。由 norain-server 生成，请勿手改。"])


def uris(cfg: ServerConfig, password: str, *, name: str = NODE_PREFIX) -> list[str]:
    """分享链接。给 v2rayN / 小火箭那类客户端，或手工粘贴用。"""
    host = cfg.server.domain.strip()
    out: list[str] = []
    if cfg.protocols.hysteria2.enabled:
        params = []
        if not _is_ip(host):
            params.append("sni=" + quote(host, safe=""))
        if skip_cert_verify(cfg):
            params.append("insecure=1")
        query = "?" + "&".join(params) if params else ""
        out.append(f"hysteria2://{quote(password, safe='')}@"
                   f"{_host_port(host, cfg.protocols.hysteria2.port)}/{query}"
                   f"#{quote(f'{name}-hysteria2', safe='')}")
    if cfg.protocols.trojan.enabled:
        params = ["security=tls", f"allowInsecure={1 if skip_cert_verify(cfg) else 0}"]
        if not _is_ip(host):
            params.insert(1, "sni=" + quote(host, safe=""))
        out.append(f"trojan://{quote(password, safe='')}@"
                   f"{_host_port(host, cfg.protocols.trojan.port)}?{'&'.join(params)}"
                   f"#{quote(f'{name}-trojan', safe='')}")
    if not out:
        raise NorainError("没有启用的协议，无法生成订阅", exit_code=EXIT_CONFIG,
                          business_code=BIZ_CONFIG, module="subscription")
    return out


def base64_list(cfg: ServerConfig, password: str, *, name: str = NODE_PREFIX) -> str:
    """v2ray 风格的 base64 链接列表（换行分隔后整体编码）。"""
    return base64.b64encode("\n".join(uris(cfg, password, name=name)).encode()).decode()


FORMATS = ("mihomo", "clash", "uri", "base64")


def render(cfg: ServerConfig, password: str, *, fmt: str = "mihomo",
           name: str = NODE_PREFIX) -> str:
    """按格式生成订阅内容（命令行 export 和 HTTP 服务共用，保证两边永远一致）。"""
    if fmt == "mihomo":
        return mihomo_yaml(cfg, password, name=name)
    if fmt == "clash":
        return legacy_yaml(cfg, password, name=name)
    if fmt == "uri":
        return "\n".join(uris(cfg, password, name=name)) + "\n"
    if fmt == "base64":
        return base64_list(cfg, password, name=name) + "\n"
    raise NorainError(f"不支持的订阅格式：{fmt}", exit_code=EXIT_USAGE, module="subscription")


# ---- token -------------------------------------------------------------------


def token_path(paths: Paths) -> Path:
    return paths.state / TOKEN_FILE


def read_token(paths: Paths) -> str | None:
    """已有的 token；不存在或内容不对时返回 None（不创建文件）。"""
    try:
        text = token_path(paths).read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return text if _TOKEN_RE.fullmatch(text) else None


def ensure_token(paths: Paths) -> str:
    """取 token，没有就生成。token 是订阅 URL 的访问凭据，权限 0600。"""
    with _TOKEN_LOCK:
        token = read_token(paths)
        if token:
            return token
        return _write_token(paths)


def rotate_token(paths: Paths) -> str:
    """换一个新 token。旧 URL 立刻失效（守护进程按请求读取，不用重启）。"""
    with _TOKEN_LOCK:
        return _write_token(paths)


def _write_token(paths: Paths) -> str:
    token = secrets.token_hex(TOKEN_BYTES)
    atomic.atomic_write(token_path(paths), (token + "\n").encode("ascii"))
    return token


# ---- 订阅 URL ----------------------------------------------------------------


def urls(cfg: ServerConfig, token: str) -> dict[str, str]:
    """两种订阅的完整 URL。public_url 有值时直接当作对外前缀（反代场景）。"""
    sub = cfg.subscription
    if sub.public_url.strip():
        prefix = sub.public_url.strip().rstrip("/")
    else:
        scheme = "https" if sub.tls else "http"
        wildcard = sub.listen.strip() in ("", "::", "0.0.0.0", "[::]")
        host = cfg.server.domain.strip() if wildcard else sub.listen.strip()
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        default_port = (sub.tls and sub.port == 443) or (not sub.tls and sub.port == 80)
        prefix = f"{scheme}://{host}" + ("" if default_port else f":{sub.port}")
    return {"mihomo": f"{prefix}/{token}/{MIHOMO_FILE}", "clash": f"{prefix}/{token}/{LEGACY_FILE}"}


# ---- TLS ---------------------------------------------------------------------


def tls_context(cfg: ServerConfig, paths: Paths) -> ssl.SSLContext:
    """订阅服务的 TLS 上下文。

    acme 模式的证书由 sing-box 申请和续期，Norain 不去猜它落在哪个文件名上：要么在
    [subscription] 里显式写 certificate / private_key，要么关掉 tls 交给 HTTPS 反代。
    """
    sub = cfg.subscription
    if sub.certificate or sub.private_key:
        cert, key = Path(sub.certificate).expanduser(), Path(sub.private_key).expanduser()
    elif cfg.tls.mode == "acme":
        raise NorainError(
            "acme 模式下证书由 sing-box 管理，订阅服务不能直接用；"
            "要给订阅上 HTTPS，请把 [subscription] certificate / private_key 指向签发出来的文件，"
            "或设 [subscription] tls = false 并在前面放一个 HTTPS 反向代理",
            exit_code=EXIT_CONFIG, business_code=BIZ_CONFIG, module="subscription")
    else:
        cert, key = cert_paths(cfg, paths)
    for path in (cert, key):
        if not Path(path).is_file():
            raise NorainError(f"订阅服务的证书文件不存在：{path}", exit_code=EXIT_CONFIG,
                              business_code=BIZ_CONFIG, module="subscription",
                              hint="先运行 norain-server cert self-signed，或改用 tls = false + 反代")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(str(cert), str(key))
    except (OSError, ssl.SSLError) as e:
        raise NorainError(f"无法加载订阅服务的证书：{e}", exit_code=EXIT_CONFIG,
                          business_code=BIZ_CONFIG, module="subscription") from None
    return context


# ---- HTTP --------------------------------------------------------------------


def route(paths: Paths, target: str) -> tuple[int, str, str]:
    """`/<token>/<文件名>` → (状态码, Content-Type, 正文)。路径不对一律 404，不暴露其他信息。"""
    path = target.split("?", 1)[0].split("#", 1)[0]
    parts = [unquote(part) for part in path.split("/") if part]
    if len(parts) != 2:
        return 404, "text/plain; charset=utf-8", "not found\n"
    given, name = parts
    expected = ensure_token(paths)
    if not hmac.compare_digest(given.encode("utf-8", "replace"), expected.encode("ascii")):
        return 404, "text/plain; charset=utf-8", "not found\n"
    cfg = load_config(paths.config)
    secret = resolve_secret(cfg)
    try:
        if name == MIHOMO_FILE:
            body = mihomo_yaml(cfg, secret.value)
        elif name == LEGACY_FILE:
            body = legacy_yaml(cfg, secret.value)
        else:
            return 404, "text/plain; charset=utf-8", "not found\n"
    except NorainError as e:
        return 409, "text/plain; charset=utf-8", e.message + "\n"
    return 200, "text/yaml; charset=utf-8", body


def _handler(paths: Paths, logger=None, mesh=None):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "norain"
        sys_version = ""

        def log_message(self, fmt, *args):
            """不写 stderr：默认实现会把含 token 的路径打到日志里。"""
            return

        def _respond(self, status: int, content_type: str, data: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def _mesh(self):
            """`/<token>/mesh/<room_id>/<rpc|events>` 的 HTTPS 回源（设计 3.6 节）。"""
            path, _, query = self.path.partition("?")
            parts = [unquote(p) for p in path.split("/") if p]
            if len(parts) != 4 or parts[1] != "mesh":
                return None
            given, room_id, leaf = parts[0], parts[2], parts[3]
            expected = ensure_token(paths)
            if not hmac.compare_digest(given.encode("utf-8", "replace"), expected.encode("ascii")):
                return 404, "text/plain; charset=utf-8", b"not found\n"
            if mesh is None:
                return 503, "text/plain; charset=utf-8", b"mesh disabled\n"
            if leaf == "rpc" and self.command == "POST":
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    length = -1
                if length < 0 or length > mp.MAX_SIGNALING + mp.SIG_LEN:
                    return 413, "text/plain; charset=utf-8", b"bad length\n"
                data = self.rfile.read(length) if length else b""
                reply = mesh.http_rpc(room_id, data, source_ip=self.client_address[0])
                if reply is None:
                    return 400, "text/plain; charset=utf-8", b"bad message\n"
                return 200, "application/octet-stream", reply
            if leaf == "events" and self.command == "GET":
                query_map = parse_qs(query)
                node_id = (query_map.get("node") or [""])[0]
                since_raw = (query_map.get("since") or [None])[0]
                wait_raw = (query_map.get("wait") or ["25"])[0]
                try:
                    since = int(since_raw) if since_raw not in (None, "") else None
                    wait = float(wait_raw)
                except ValueError:
                    return 400, "text/plain; charset=utf-8", b"bad query\n"
                result = mesh.http_events(room_id, node_id, since, wait)
                if result is None:
                    return 404, "text/plain; charset=utf-8", b"no such room\n"
                return (200, "application/json; charset=utf-8",
                        json.dumps(result).encode("utf-8"))
            return 404, "text/plain; charset=utf-8", b"not found\n"

        def do_GET(self):  # noqa: N802 标准库的命名
            handled = self._mesh()
            if handled is not None:
                self._respond(*handled)
                return
            try:
                status, content_type, body = route(paths, self.path)
                data = body.encode("utf-8")
            except NorainError as e:
                # 配置损坏之类：给客户端一句人话，具体原因进日志
                status, content_type, data = (500, "text/plain; charset=utf-8",
                                              (e.message + "\n").encode("utf-8"))
                if logger:
                    logger.error("subscription.failed", reason=e.message)
            except Exception as e:  # noqa: BLE001 请求线程里的异常不能打崩进程
                status, content_type, data = (500, "text/plain; charset=utf-8",
                                              "内部错误\n".encode("utf-8"))
                if logger:
                    logger.error("subscription.error", error=type(e).__name__)
            self._respond(status, content_type, data)

        def do_POST(self):  # noqa: N802 标准库的命名
            try:
                handled = self._mesh()
            except Exception as e:  # noqa: BLE001
                if logger:
                    logger.error("subscription.error", error=type(e).__name__)
                handled = (500, "text/plain; charset=utf-8", "内部错误\n".encode("utf-8"))
            if handled is None:
                handled = (404, "text/plain; charset=utf-8", b"not found\n")
            self._respond(*handled)

    return Handler


class _HTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, family: int) -> None:
        self.address_family = family
        super().__init__(address, handler)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            # Windows 的 IPv6 套接字默认 IPV6_V6ONLY=1：绑 "::" 就只接 IPv6，
            # Clash 客户端按 IPv4 连会直接被拒。显式关掉才能双栈（Linux 默认就是 0）。
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except (AttributeError, OSError):
                pass
        super().server_bind()


class Server:
    """守护进程内的订阅服务。start() 会真正绑定端口，绑定失败直接抛 NorainError。"""

    def __init__(self, paths: Paths, cfg: ServerConfig, *, logger=None, mesh=None) -> None:
        self.paths, self.cfg, self.log = paths, cfg, logger
        self.mesh = mesh
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int | None = None

    @property
    def listening(self) -> bool:
        return self._httpd is not None

    def start(self) -> None:
        sub = self.cfg.subscription
        if not sub.enabled or self._httpd is not None:
            return
        # 先把 token 落盘：status / sub 在守护进程刚起来时就能给出可用 URL
        ensure_token(self.paths)
        # 先按统一规则报端口问题，再真正绑定；两者之间被抢占时由下面的 OSError 兜底
        check_ports_free([(sub.listen, "tcp", sub.port)])
        handler = _handler(self.paths, self.log, self.mesh)
        family = socket.AF_INET6 if ":" in sub.listen else socket.AF_INET
        try:
            httpd = _HTTPServer((sub.listen, sub.port), handler, family=family)
        except OSError as e:
            raise NorainError(f"无法监听订阅端口 {sub.listen}:{sub.port}：{e}",
                              exit_code=EXIT_EXTERNAL, module="subscription") from None
        if sub.tls:
            try:
                httpd.socket = tls_context(self.cfg, self.paths).wrap_socket(
                    httpd.socket, server_side=True)
            except BaseException:
                httpd.server_close()
                raise
        self._httpd = httpd
        self.port = httpd.server_address[1]
        self._thread = threading.Thread(target=httpd.serve_forever,
                                        name="norain-subscription", daemon=True)
        self._thread.start()
        if self.log:
            self.log.info("subscription.started", listen=sub.listen, port=self.port,
                          tls=sub.tls, public_url=sub.public_url or None)

    def stop(self) -> None:
        httpd, self._httpd = self._httpd, None
        if httpd is None:
            return
        try:
            httpd.shutdown()
        except Exception:  # noqa: BLE001 关闭路径不抛异常，避免盖住正在退出的原因
            pass
        httpd.server_close()
        if self._thread is not None:
            self._thread.join(2)
            self._thread = None
        if self.log:
            self.log.info("subscription.stopped")

    def reconfigure(self) -> None:
        """按磁盘上的最新 server.toml 重建监听。参数没变是 no-op；关掉装不上就只记日志。

        由守护进程的重载流程调用：`reload` 本来就是「按磁盘上的最新配置重新计算监听」，
        订阅服务跟着 sing-box 一起走，不会出现 status 显示新端口、实际还在听旧端口。
        """
        try:
            cfg = load_config(self.paths.config)
        except NorainError as e:
            if self.log:
                self.log.warn("subscription.reload_skipped", reason=e.message)
            return
        old, new = self.cfg.subscription, cfg.subscription
        self.cfg = cfg
        if not new.enabled:
            self.stop()
            return
        if (new.listen, new.port, new.tls, new.certificate, new.private_key) == (
                old.listen, old.port, old.tls, old.certificate, old.private_key):
            return
        self.stop()
        try:
            self.start()
        except NorainError as e:
            if self.log:
                self.log.error("subscription.rebind_failed", reason=e.message)


def probe_listening(listen: str, port: int) -> bool:
    """配置声明的订阅端口上是否真的有东西在监听（status 用，只做一次 TCP 连接）。

    通配地址上两种协议族都试一次：只绑了 IPv6（bindv6only）时 127.0.0.1 连不上，
    但对端其实在正常服务，不能因此报「没在监听」。
    """
    listen = listen.strip()
    hosts = ["::1", "127.0.0.1"] if listen in ("", "::", "0.0.0.0", "[::]") else [listen]
    for host in hosts:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            continue
    return False
