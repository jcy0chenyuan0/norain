"""订阅服务：内容生成、token、HTTP(S) 端点、配置校验。

不涉及真实 sing-box：内容生成是纯字符串，HTTP 端点用回环地址真起一个服务。
守护进程里跑订阅服务的整链路由标记 slow 的用例覆盖。
"""

import base64
import json
import os
import socket
import ssl
import stat
import urllib.error
import urllib.request

import pytest

from norain_core.errors import NorainError
from norain_server import generate, runner, subscription
from norain_server.model import load_config
from norain_server.paths import Paths

from conftest import PASSWORD, free_port


def paths_of(env) -> Paths:
    return Paths.from_env(env.env)


def cfg_of(env):
    return load_config(env.config)


def extra_for(env, *, tls: bool, port: int | None = None) -> str:
    """在 [service] 之后追加一个 [subscription] 段（TOML 里合法）。"""
    return (f"[subscription]\nenabled = true\nlisten = \"127.0.0.1\"\n"
            f"port = {port or free_port()}\ntls = {str(tls).lower()}\n")


# ---- token -------------------------------------------------------------------

def test_token_is_created_once_and_rotates(server):
    paths = paths_of(server)
    assert subscription.read_token(paths) is None          # 只读，不创建文件
    first = subscription.ensure_token(paths)
    assert len(first) == 32 and subscription.token_path(paths).is_file()
    assert subscription.ensure_token(paths) == first       # 幂等
    assert subscription.read_token(paths) == first
    second = subscription.rotate_token(paths)
    assert second != first and subscription.read_token(paths) == second
    if os.name == "posix":
        assert stat.S_IMODE(subscription.token_path(paths).stat().st_mode) == 0o600


def test_token_survives_content_changes(server):
    """token 不从密码派生：换密码后 URL 不变，客户端刷新订阅即可。"""
    paths = paths_of(server)
    token = subscription.ensure_token(paths)
    server.write_config()
    assert subscription.ensure_token(paths) == token


# ---- 内容生成 ----------------------------------------------------------------

def test_mihomo_yaml_lists_both_enabled_protocols(server):
    cfg = cfg_of(server)
    text = subscription.mihomo_yaml(cfg, PASSWORD)
    assert "proxies:" in text and "MATCH,NORAIN" in text
    assert "- name: 'norain-hysteria2'" in text and "type: 'hysteria2'" in text
    assert "- name: 'norain-trojan'" in text and "type: 'trojan'" in text
    assert f"password: '{PASSWORD}'" in text
    assert "sni: 'example.test'" in text
    # 自签证书：不跳过校验就连不上
    assert "skip-cert-verify: true" in text


def test_yaml_quotes_awkward_passwords(server):
    cfg = cfg_of(server)
    text = subscription.mihomo_yaml(cfg, "it's a 'quoted' pass")
    assert "password: 'it''s a ''quoted'' pass'" in text


def test_ip_domain_omits_sni(server):
    server.write_config()
    config = server.config.read_text(encoding="utf-8").replace(
        'domain = "example.test"', 'domain = "203.0.113.7"')
    server.config.write_text(config, encoding="utf-8")
    cfg = cfg_of(server)
    text = subscription.mihomo_yaml(cfg, PASSWORD)
    assert "sni:" not in text
    assert "server: '203.0.113.7'" in text


def test_nodes_follow_enabled_protocols(server):
    server.write_config(trojan=False)
    cfg = cfg_of(server)
    text = subscription.mihomo_yaml(cfg, PASSWORD)
    assert "hysteria2" in text and "trojan" not in text
    with pytest.raises(NorainError):
        subscription.legacy_yaml(cfg, PASSWORD)


def test_legacy_yaml_is_trojan_only(server):
    cfg = cfg_of(server)
    text = subscription.legacy_yaml(cfg, PASSWORD)
    assert "type: 'trojan'" in text
    assert "type: 'hysteria2'" not in text
    assert "norain-hysteria2" not in text


def test_uris_and_base64(server):
    cfg = cfg_of(server)
    password = "p@ss:word/with+#"
    lines = subscription.uris(cfg, password)
    assert len(lines) == 2
    assert lines[0].startswith("hysteria2://") and lines[1].startswith("trojan://")
    assert password not in "".join(lines)            # 百分号编码
    assert "sni=example.test" in lines[0] and "insecure=1" in lines[0]
    assert "allowInsecure=1" in lines[1]
    raw = base64.b64decode(subscription.base64_list(cfg, password)).decode()
    assert raw.splitlines() == lines


def test_render_covers_all_formats(server):
    cfg = cfg_of(server)
    for fmt in subscription.FORMATS:
        assert subscription.render(cfg, PASSWORD, fmt=fmt)
    with pytest.raises(NorainError):
        subscription.render(cfg, PASSWORD, fmt="sing-box")


# ---- 配置校验 ----------------------------------------------------------------

def test_subscription_port_conflicts_with_trojan(server):
    server.write_config(extra=extra_for(server, tls=False, port=server.trojan_port))
    with pytest.raises(NorainError) as err:
        cfg_of(server)
    assert any(f.path == "subscription.port" for f in err.value.field_errors)


def test_acme_needs_explicit_certificate(server):
    server.write_config(tls_mode="acme", extra=extra_for(server, tls=True))
    with pytest.raises(NorainError) as err:
        cfg_of(server)
    assert any(f.path == "subscription.tls" for f in err.value.field_errors)


def test_acme_allows_explicit_certificate(server):
    server.write_config(tls_mode="acme", extra=(
        extra_for(server, tls=True)
        + 'certificate = "/etc/certs/fullchain.pem"\nprivate_key = "/etc/certs/privkey.pem"\n'))
    cfg = cfg_of(server)
    assert cfg.subscription.certificate.endswith("fullchain.pem")


def test_certificate_and_key_must_pair(server):
    server.write_config(extra=extra_for(server, tls=True) + 'certificate = "/etc/certs/a.pem"\n')
    with pytest.raises(NorainError) as err:
        cfg_of(server)
    assert any(f.path == "subscription.certificate" for f in err.value.field_errors)


def test_plain_http_raises_a_warning(server):
    server.write_config(extra=extra_for(server, tls=False))
    cfg = cfg_of(server)
    assert any("明文 HTTP" in w for w in cfg._config_warnings)


def test_public_url_must_be_http(server):
    server.write_config(extra=extra_for(server, tls=True) + 'public_url = "ftp://x"\n')
    with pytest.raises(NorainError):
        cfg_of(server)


def test_firewall_includes_subscription_port(server):
    server.write_config(extra=extra_for(server, tls=False))
    cfg = cfg_of(server)
    assert ("tcp", cfg.subscription.port, "subscription") in runner.firewall_ports(cfg)


def test_urls_use_domain_and_hide_default_ports(server):
    cfg = cfg_of(server)
    token = "0" * 32
    urls = subscription.urls(cfg, token)
    # 默认 tls = true、port = 8443，listen 是通配地址时用 server.domain
    assert urls["mihomo"] == f"https://example.test:8443/{token}/mihomo.yaml"
    cfg.subscription.tls = True
    cfg.subscription.port = 443
    cfg.subscription.public_url = "https://sub.example.test/"
    assert subscription.urls(cfg, token)["clash"] == f"https://sub.example.test/{token}/clash.yaml"


# ---- HTTP 端点 ---------------------------------------------------------------

def _serve(env, *, tls: bool):
    env.write_config(extra=extra_for(env, tls=tls))
    cfg = cfg_of(env)
    srv = subscription.Server(paths_of(env), cfg)
    srv.start()
    return srv, cfg.subscription.port


def test_http_serves_content_with_token(server):
    srv, port = _serve(server, tls=False)
    try:
        token = subscription.ensure_token(paths_of(server))
        url = f"http://127.0.0.1:{port}/{token}/mihomo.yaml"
        with urllib.request.urlopen(url, timeout=10) as resp:
            body = resp.read().decode("utf-8")
            assert resp.status == 200
            assert resp.headers["Content-Type"].startswith("text/yaml")
            assert resp.headers["Cache-Control"] == "no-store"
        assert "proxies:" in body and PASSWORD in body
    finally:
        srv.stop()


def test_wrong_token_and_unknown_path_are_404(server):
    srv, port = _serve(server, tls=False)
    try:
        token = subscription.ensure_token(paths_of(server))
        for path in (f"/{'f' * 32}/mihomo.yaml", f"/{token}/nope.yaml",
                     f"/{token}/../mihomo.yaml", "/mihomo.yaml"):
            with pytest.raises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=10)
            assert err.value.code == 404, path
            err.value.close()
    finally:
        srv.stop()


def test_legacy_endpoint_explains_missing_trojan(server):
    server.write_config(trojan=False, extra=extra_for(server, tls=False))
    cfg = cfg_of(server)
    srv = subscription.Server(paths_of(server), cfg)
    srv.start()
    try:
        token = subscription.ensure_token(paths_of(server))
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(
                f"http://127.0.0.1:{cfg.subscription.port}/{token}/clash.yaml", timeout=10)
        assert err.value.code == 409
        assert "trojan" in err.value.read().decode("utf-8")
        err.value.close()
    finally:
        srv.stop()


def test_wildcard_listener_is_dual_stack(server):
    """Windows 的 IPv6 套接字默认只接 IPv6；绑 "::" 必须同时能接 IPv4，否则 IPv4 客户端连不上。"""
    port = free_port()
    server.write_config(extra=f"[subscription]\nenabled = true\nlisten = \"::\"\n"
                              f"port = {port}\ntls = false\n")
    srv = subscription.Server(paths_of(server), cfg_of(server))
    try:
        srv.start()
    except NorainError:
        pytest.skip("这台机器不能监听 IPv6")
    try:
        token = subscription.ensure_token(paths_of(server))
        for url in (f"http://[::1]:{port}/{token}/mihomo.yaml",
                    f"http://127.0.0.1:{port}/{token}/mihomo.yaml"):
            with urllib.request.urlopen(url, timeout=10) as resp:
                assert resp.status == 200, url
    finally:
        srv.stop()


def test_https_serves_with_server_certificate(server):
    srv, port = _serve(server, tls=True)
    try:
        token = subscription.ensure_token(paths_of(server))
        context = ssl._create_unverified_context()
        with urllib.request.urlopen(f"https://127.0.0.1:{port}/{token}/mihomo.yaml",
                                    context=context, timeout=10) as resp:
            assert resp.status == 200
            assert "proxies:" in resp.read().decode("utf-8")
    finally:
        srv.stop()


def test_stop_releases_the_port(server):
    srv, port = _serve(server, tls=False)
    srv.stop()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", port))


def test_reconfigure_rebinds_to_a_new_port(server):
    srv, old_port = _serve(server, tls=False)
    try:
        token = subscription.ensure_token(paths_of(server))
        new_port = free_port()
        server.write_config(extra=extra_for(server, tls=False, port=new_port))
        srv.reconfigure()
        assert srv.port == new_port
        with urllib.request.urlopen(f"http://127.0.0.1:{new_port}/{token}/mihomo.yaml",
                                    timeout=10) as resp:
            assert resp.status == 200
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", old_port), timeout=1).close()
    finally:
        srv.stop()


def test_reconfigure_stops_when_disabled(server):
    srv, port = _serve(server, tls=False)
    server.write_config()                  # 没有 [subscription] 段 = 默认关闭
    srv.reconfigure()
    assert srv.listening is False
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1).close()


# ---- 命令行 ------------------------------------------------------------------

def test_cli_export_to_stdout_and_file(server):
    r = server.cli("export")
    assert r.returncode == 0, r.stderr
    assert "proxies:" in r.stdout and PASSWORD in r.stdout

    r = server.cli("export", "--format", "uri")
    assert r.returncode == 0 and r.stdout.startswith("hysteria2://")

    target = server.tmp / "sub.yaml"
    r = server.cli("export", "-o", str(target))
    assert r.returncode == 0, r.stderr
    assert "proxies:" in target.read_text(encoding="utf-8")
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_cli_export_refuses_legacy_without_trojan(server):
    server.write_config(trojan=False)
    r = server.cli("export", "--format", "clash")
    assert r.returncode != 0 and "trojan" in r.stderr


def test_cli_sub_prints_urls_and_json(server):
    r = server.cli("sub")
    assert r.returncode == 0, r.stderr
    assert "/mihomo.yaml" in r.stdout and "未启用" in r.stdout

    data = json.loads(server.cli("sub", "--json").stdout)
    assert data["enabled"] is False
    assert data["urls"]["mihomo"].endswith("/mihomo.yaml")
    assert data["urls"]["clash"].endswith("/clash.yaml")


def test_cli_sub_rotate_invalidates_old_token(server):
    before = json.loads(server.cli("sub", "--json").stdout)["urls"]["mihomo"]
    after = json.loads(server.cli("sub", "--rotate", "--json").stdout)["urls"]["mihomo"]
    assert before != after


# ---- 守护进程里真的起来 ------------------------------------------------------

@pytest.mark.slow
def test_daemon_serves_subscription_and_keeps_secrets_out_of_logs(server):
    server.write_config(extra=extra_for(server, tls=False))
    r = server.cli("start")
    assert r.returncode == 0, r.stderr
    try:
        st = server.status()
        assert st["subscription"]["enabled"] is True
        assert st["subscription"]["listening"] is True
        assert st["subscription"]["urls"]["mihomo"].endswith("/mihomo.yaml")
        url = st["subscription"]["urls"]["mihomo"]
        with urllib.request.urlopen(url, timeout=10) as resp:
            assert resp.status == 200
            assert "proxies:" in resp.read().decode("utf-8")
        logs = "".join(p.read_text(encoding="utf-8", errors="replace") for p in server.logs.iterdir())
        token = subscription.read_token(paths_of(server))
        assert PASSWORD not in logs and token not in logs
    finally:
        server.cli("stop")


@pytest.mark.slow
def test_reload_moves_subscription_to_the_new_port(server):
    """reload 会按新的 server.toml 重建订阅监听，不会留下「status 说新端口、实际听旧端口」。"""
    server.write_config(extra=extra_for(server, tls=False))
    assert server.cli("start").returncode == 0
    try:
        old_port = server.status()["subscription"]["port"]
        new_port = free_port()
        server.write_config(extra=extra_for(server, tls=False, port=new_port))
        r = server.cli("reload")
        assert r.returncode == 0, r.stderr
        st = server.status()
        assert st["subscription"]["port"] == new_port
        assert st["subscription"]["listening"] is True
        token = subscription.read_token(paths_of(server))
        with urllib.request.urlopen(f"http://127.0.0.1:{new_port}/{token}/mihomo.yaml",
                                    timeout=10) as resp:
            assert resp.status == 200
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", old_port), timeout=1).close()
    finally:
        server.cli("stop")
