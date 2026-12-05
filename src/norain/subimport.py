"""从 norain-server 产出的订阅生成客户端配置。

认三种输入，都指向同一份东西（服务端那两条订阅 / 分享链接）：

- 订阅 URL：`https://abyssrain.top:2222/<token>/mihomo.yaml`
- 本地 YAML 文件：`norain-server export -o sub.yaml` 的产物
- 分享链接：`hysteria2://…` / `trojan://…`

**只解析 norain 自己生成的子集**：`proxies` 里每条节点的
`name / type / server / port / password / sni / skip-cert-verify`。
不是通用 Clash 解析器——`rules`、`proxy-groups`、`proxy-providers`、vmess/vless/ss 一律不看，
遇到认不出的 `type` 直接报错而不是猜。这样「Clash 生态有多复杂」不会渗进客户端。

设计见 docs/reference/clash-subscription-goals.md 的「客户端导入」一节。
"""

from __future__ import annotations

import re
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from norain_core.errors import EXIT_CONFIG, EXIT_DEPENDENCY, EXIT_USAGE, NorainError

PROTOCOLS = ("hysteria2", "trojan")
MAX_BYTES = 1 << 20          # 订阅不该有 1 MiB 以上；防着被塞大文件
TIMEOUT = 20                  # 秒
_KEY = re.compile(r"^(?P<key>[A-Za-z][A-Za-z0-9_-]*):(?:\s*(?P<value>.*))?$")


# ---- 读取 --------------------------------------------------------------------

def load(source: str, *, insecure: bool = False) -> list[dict]:
    """把来源读成节点列表。source 可以是 URL、文件路径或分享链接。"""
    text = source.strip()
    if not text:
        raise NorainError("订阅来源是空的", exit_code=EXIT_USAGE, module="import")
    if _is_uri(text):
        return [parse_uri(text)]
    body = _download(text, insecure=insecure) if _is_url(text) else _read_file(text)
    return parse(body, source=source)


def parse(text: str, *, source: str = "订阅") -> list[dict]:
    """直接解析一份 YAML 文本（`norain server clash` 取回来的内容走这里）。"""
    nodes = [_normalize(raw, source=source) for raw in parse_yaml(text)]
    if not nodes:
        raise NorainError(
            f"{_short(source)} 里没有能用的节点（只认 norain 生成的 proxies 子集）",
            exit_code=EXIT_CONFIG, module="import",
            hint="先用 norain-server export --format mihomo -o sub.yaml 导出一份，再看文件内容")
    return nodes


def _is_url(text: str) -> bool:
    return text.lower().startswith(("http://", "https://"))


def _is_uri(text: str) -> bool:
    return text.lower().startswith(("hysteria2://", "trojan://"))


def _short(source: str, limit: int = 60) -> str:
    return source if len(source) <= limit else source[:limit] + "…"


def _read_file(source: str) -> str:
    path = Path(source).expanduser()
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise NorainError(f"找不到订阅文件：{path}", exit_code=EXIT_CONFIG, module="import",
                          hint="检查路径，或直接给订阅 URL") from None
    except OSError as e:
        raise NorainError(f"读不到订阅文件：{path}（{e}）", exit_code=EXIT_CONFIG,
                          module="import") from None


def _download(url: str, *, insecure: bool = False) -> str:
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    request = urllib.request.Request(url, headers={"User-Agent": "norain"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT, context=context) as resp:
            if resp.status != 200:
                raise NorainError(f"订阅地址返回 HTTP {resp.status}", exit_code=EXIT_DEPENDENCY,
                                  module="import")
            data = resp.read(MAX_BYTES + 1)
    except NorainError:
        raise
    except urllib.error.HTTPError as e:
        raise NorainError(f"订阅地址返回 HTTP {e.code}", exit_code=EXIT_DEPENDENCY,
                          module="import", hint="token 过期就运行 norain-server sub 重新获取") from None
    except (urllib.error.URLError, OSError) as e:
        reason = getattr(e, "reason", e)
        raise NorainError(f"拉不到订阅：{reason}", exit_code=EXIT_DEPENDENCY, module="import",
                          hint="确认地址、端口、防火墙；自签证书的订阅地址加 --insecure") from None
    if len(data) > MAX_BYTES:
        raise NorainError("订阅内容超过 1 MiB，拒绝加载", exit_code=EXIT_CONFIG, module="import")
    return data.decode("utf-8", "replace")


# ---- 解析 --------------------------------------------------------------------

def parse_yaml(text: str) -> list[dict]:
    """只解析 `proxies:` 下的块状列表，每条节点是「键: 值」对。"""
    nodes: list[dict] = []
    current: dict | None = None
    in_proxies = False
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():                      # 顶层键：proxies / proxy-groups / rules …
            in_proxies = line.split(":", 1)[0].strip() == "proxies"
            current = None
            continue
        if not in_proxies:
            continue
        stripped = line.strip()
        if stripped.startswith("{") or stripped.startswith("json:"):
            raise NorainError("不支持行内（flow）写法的 proxies，请用 norain-server export 重新导出",
                              exit_code=EXIT_CONFIG, module="import")
        if stripped == "-":
            current = {}
            nodes.append(current)
            continue
        if stripped.startswith("- "):
            current = {}
            nodes.append(current)
            stripped = stripped[2:].strip()
        if current is None:
            continue
        match = _KEY.match(stripped)
        if match:
            current[match.group("key")] = _scalar(match.group("value") or "")
    return [node for node in nodes if node]


def _scalar(raw: str) -> object:
    text = raw.strip()
    if not text:
        return ""
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= 2 and text[0] == text[-1] == '"':
        body = text[1:-1]
        return (body.replace("\\n", "\n").replace("\\t", "\t")
                .replace('\\"', '"').replace("\\\\", "\\"))
    low = text.lower()
    if low in ("true", "false"):
        return low == "true"
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def parse_uri(uri: str) -> dict:
    """hysteria2:// 或 trojan:// 分享链接。密码在 userinfo 里（可能是 user:pass 形式）。"""
    parts = urlsplit(uri.strip())
    kind = parts.scheme.lower()
    if kind not in PROTOCOLS:
        raise NorainError(f"不支持的链接协议：{kind}", exit_code=EXIT_USAGE, module="import")
    password = unquote(parts.password) if parts.password is not None else unquote(parts.username or "")
    query = parse_qs(parts.query)
    sni = (query.get("sni") or [""])[0]
    flag = (query.get("insecure") or query.get("allowInsecure") or ["0"])[0].lower()
    return _normalize({
        "name": unquote(parts.fragment) or f"norain-{kind}",
        "type": kind,
        "server": parts.hostname or "",
        "port": parts.port or 0,
        "password": password,
        "sni": sni,
        "skip-cert-verify": flag in ("1", "true", "yes"),
    }, source=uri)


def _normalize(raw: dict, *, source: str = "订阅") -> dict:
    """校验并只保留我们用得到的字段；认不出的类型直接拒绝，不猜。"""
    kind = str(raw.get("type", "")).strip().lower()
    if kind not in PROTOCOLS:
        raise NorainError(
            f"{_short(source)} 里的节点类型 {kind or '(缺失)'} 不支持（只认 hysteria2 / trojan）",
            exit_code=EXIT_CONFIG, module="import")
    server = str(raw.get("server", "")).strip()
    if not server:
        raise NorainError(f"{_short(source)} 里有节点缺少 server", exit_code=EXIT_CONFIG,
                          module="import")
    try:
        port = int(str(raw.get("port", "")).strip())
    except ValueError:
        raise NorainError(f"节点 {server} 的端口不是整数：{raw.get('port')!r}",
                          exit_code=EXIT_CONFIG, module="import") from None
    if not 0 < port < 65536:
        raise NorainError(f"节点 {server} 的端口超出范围：{port}", exit_code=EXIT_CONFIG,
                          module="import")
    password = str(raw.get("password", "")).strip()
    if not password:
        raise NorainError(f"节点 {server} 没有密码", exit_code=EXIT_CONFIG, module="import")
    return {"name": str(raw.get("name") or f"norain-{kind}"), "type": kind, "server": server,
            "port": port, "password": password, "sni": str(raw.get("sni") or "").strip(),
            "insecure": bool(raw.get("skip-cert-verify", False))}


# ---- 选择 --------------------------------------------------------------------

def pick(nodes: list[dict], *, name: str | None = None, prefer: str = "auto") -> dict:
    """按名字选，或按协议偏好选（auto：优先 hysteria2，没有再退 trojan）。"""
    if name:
        wanted = name.strip().lower()
        for node in nodes:
            if node["name"].lower() == wanted:
                return node
        raise NorainError(f"订阅里没有叫 {name} 的节点", exit_code=EXIT_USAGE, module="import",
                          hint="可选：" + "、".join(n["name"] for n in nodes))
    wanted = "hysteria2" if prefer == "auto" else prefer
    for node in nodes:
        if node["type"] == wanted:
            return node
    if prefer != "auto":
        raise NorainError(f"订阅里没有 {prefer} 节点", exit_code=EXIT_USAGE, module="import",
                          hint="可选：" + "、".join(f"{n['name']}（{n['type']}）" for n in nodes))
    raise NorainError("订阅里没有可用节点", exit_code=EXIT_CONFIG, module="import")
