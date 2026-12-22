"""HTTPS 回源通道的客户端（设计 3.6 节）。只用标准库 urllib，不引入新依赖。

使用方式（由 MeshRuntime 在 executor 里调用，避免阻塞事件循环）：
  HttpFallback(url).rpc(room_id, sealed_packet) -> 回复的 sealed packet
  HttpFallback(url).events(room_id, node_id, since, wait) -> {"events": [b64…], "cursor":…}
url 形如 https://example.com:2222/<订阅 token>/mesh。
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request


class HttpFallbackError(RuntimeError):
    pass


class HttpFallback:
    def __init__(self, base_url: str, *, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _url(self, room_id: str, leaf: str) -> str:
        return f"{self.base_url}/{room_id}/{leaf}"

    def rpc(self, room_id: str, packet: bytes) -> bytes:
        request = urllib.request.Request(
            self._url(room_id, "rpc"), data=packet, method="POST",
            headers={"Content-Type": "application/octet-stream"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read()
        except Exception as e:  # noqa: BLE001 网络/HTTP 错误统一转
            raise HttpFallbackError(f"rpc: {type(e).__name__}: {e}") from None

    def events(self, room_id: str, node_id: str, since: int | None, wait: float = 25.0) -> dict:
        params: dict[str, object] = {"node": node_id, "wait": wait}
        if since is not None:
            params["since"] = since
        url = self._url(room_id, "events") + "?" + urllib.parse.urlencode(params)
        try:
            with urllib.request.urlopen(url, timeout=self.timeout + wait) as response:
                data = json.loads(response.read().decode("utf-8"))
        except Exception as e:  # noqa: BLE001
            raise HttpFallbackError(f"events: {type(e).__name__}: {e}") from None
        if not isinstance(data, dict):
            raise HttpFallbackError("events: bad payload")
        return data
