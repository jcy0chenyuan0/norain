# Norain

[![PyPI](https://img.shields.io/pypi/v/norain.svg)](https://pypi.org/project/norain/)
[![Python](https://img.shields.io/pypi/pyversions/norain.svg)](https://pypi.org/project/norain/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

基于 sing-box 的 Hysteria2 / Trojan 代理：客户端 `norain` 和服务端 `norain-server`，Python 做控制层，
sing-box 做数据面，兼容 Windows 和 Linux。

## 安装

```bash
pip install norain
```

同一个包提供两个命令：`norain`（客户端）和 `norain-server`（服务端）。

**当前版本为 0.2.9b2（beta）。** 必要档测试 327 项（3 项仅 POSIX 跳过，13 项 slow 用例需 `--full`）；0.2.9b2 只改 VPN 模板并跑了 `tests/test_vpn.py`（18 项通过），未重跑全量。
0.2.8 是**可选功能：系统 VPN**——服务端 `[vpn]` 段（默认关闭）让手机 / 电脑的系统 VPN 客户端
直接连（L2TP/IPSec PSK、PPTP，用户名 + 密码），命令 `norain-server vpn prepare|apply|down|status|show`；
不启用时对系统零改动。设计见 [docs/decisions/0019](docs/decisions/0019-vpn.md)。
0.2.7 把 `[compat] direct_processes` 的进程放行从「只在 tun」改成 tun / mixed / system-proxy
三种接管方式都生效，加速器自己的连接不再被 norain 的系统代理或 TUN 卷进去。
0.2.6 是 **共存版**：`[compat]` 检测并放行本机其他代理 / 加速器（`norain compat`），
Steam 商店 / 下载 / CDN 走国内直连、社区走代理，代理服务器地址直连让 SSH 不回环。
设计见 [docs/decisions/0018](docs/decisions/0018-coexistence.md)。
0.2.5 加的 **Clash / mihomo 兼容**：服务端 `[subscription]` 段生成订阅（`norain-server sub`
打印 URL、`norain-server export` 导出 mihomo / 老 Clash / 链接 / base64），客户端
`norain connect <服务器> <密钥>` 一行连上、`norain server <指令>` 走 SSH 在服务端执行并把结果传回
（`norain server clash --import` 直接把服务端的 Clash 配置写进本机）。设计见
[docs/reference/clash-subscription-goals.md](docs/reference/clash-subscription-goals.md)。
0.2.4 修的「动不动掉代理」抖动窗口（`[maintain] grace_seconds`）和 `norain check` 逐步骤链路检测
（[docs/check.md](docs/check.md)）也在本版里。

已在真实环境验证过的部分包括生成配置通过 `sing-box 1.14.4 check`、本地端到端隧道、TUN 路由接管与还原、
Windows 防火墙阻断与解除、nftables 阻断、系统代理写入与还原、服务端 install/reload/fix/update/uninstall、
systemd 开机自启（真实重启）、真实 ACME 签发。0.2.6 的 `norain compat` 已在本机（潮汐加速在跑）
真机跑通，新规则也过了真实 `sing-box check`。**仍未验证**：客户端与 Linux 的安装流程、TUN 的实际流量、
Steam 实际下载 / 社区分流、TUN 下进程匹配的真实命中、SSH 实际不回环、监控错误码、自维持互拉、
分流学习闭环。逐项见 [docs/pending.md](docs/pending.md)。

优先级：以最初目标 [docs/reference/original-goals.md](docs/reference/original-goals.md) 为准，除非有硬性 bug。

## 客户端（九个模块）

代理、分流、监控、自维持、阻断、修复、启动、内控制、外控制。

```bash
norain install --server example.com     # 部署：sing-box、配置、norain 命令、环境变量、开机自启动
norain connect example.com --key …      # 一行连上：填服务器和密钥，生成配置并启动
norain start | stop | restart | status
norain config protocol auto             # 自适应 / hysteria2 / trojan
norain config mode safe                 # 安全模式：不开机自启动
norain list white add example.com       # 白名单 / black 黑名单 / blue 蓝名单 / monitor 监控名单
norain module monitor restart           # 启动 / 结束 / 重启单个模块
norain repair file|builtin|full|reload  # 四种修复
norain block status|off                 # 阻断模式；off = 手动解除（未修复时需 --force）
norain once monitor                     # 一次性执行某个模块的某个功能
norain check                            # 逐步骤检查链路，指出第一个失败的步骤（--json 供脚本）
norain compat                           # 检测本机其他代理 / 加速器的 TUN、端口、系统代理冲突
norain status -t                        # -t：显示每个模块的运行情况和返回结果
norain mesh status | peers | ping 10.66.0.1   # P2P 虚拟组网（Mesh LAN）：状态 / peer / 连通
norain mesh share 54321                  # 非 TUN 模式：按需开本地转发并打印访客要填的地址
norain uninstall
```

`norain server` 把服务端指令放到服务器上执行、结果原样传回（走 SSH，复用你现有的密钥）：

```bash
norain server status                       # 相当于在服务器上跑 norain-server status
norain server clash                        # 取回服务端那份 Clash 配置（mihomo）
norain server clash --legacy --save sub.yaml   # 老 Clash 内核那份，存成 0600 文件
norain server clash --import               # 直接写进本机配置，再 norain start 生效
```

## 与其他代理 / 加速器共存（0.2.6）

本机同时开着潮汐加速、Clash / mihomo 或 v2ray 时，norain 的 TUN 会把它们的隧道也接进来。
0.2.6 的处理是：检测 + 放行，不自动切换接管方式。

```toml
[compat]
# 所有接管方式下这些进程的流量直连（tun / mixed / system-proxy）；进程名按任务管理器写，Windows 带 .exe
direct_processes = ["FlClash.exe", "FlClashCore.exe", "mihomo.exe", "v2rayN.exe"]
detect = true          # norain start / check / compat 时检测冲突
```

```bash
norain compat          # 列出其他 TUN、地址冲突、对方进程 / 端口、系统代理和修复命令
norain check           # 第 11 步「其他代理 / 加速器」；冲突只标「注意」，不影响链路结论
```

两个 TUN 同时开仍然不能共存：norain 的默认 TUN 地址取自 mihomo，和 Clash 系默认值相同。
`norain compat` 会指出冲突并给出 `norain config set tun.address …` 的修复命令；要么只留一个
TUN，要么把 norain 换成 `system-proxy`。检测只读，不会替你改路由。

Steam 与 SSH 不需要额外配置：`routing.steam_direct = true`（默认）让商店 / 下载 / CDN 直连、
社区走代理；`routing.server_direct = true`（默认）让代理服务器自身的地址直连，SSH 管理和
`norain server` 不会绕进 hy2 隧道。

## 服务端

干净机器上可以直接用引导脚本（系统依赖 → 虚拟环境 → 安装包 → `norain-server install`）：

```bash
sudo bash scripts/bootstrap-server.sh
```

（脚本在仓库里保留了可执行位，`sudo ./scripts/bootstrap-server.sh` 同样可用；
用 `bash` 调用可以避免因 clone/拷贝丢失可执行位而失败。）

已经装好 Python 与 venv 时，照常手动安装：

```bash
NORAIN_DOMAIN=example.com NORAIN_PASSWORD=… norain-server install
norain-server start | stop | restart | reload | status
norain-server config validate|show|edit
norain-server cert check | cert self-signed --domain <域名>
norain-server firewall open|close|status
norain-server sub                                   # 订阅 URL（Clash / mihomo 导入）；--rotate 换 token
norain-server export --format mihomo|clash|uri|base64 [-o 文件]   # 导出订阅内容，离线可用
norain-server fix
norain-server update | uninstall [--purge]
```

## 用 Clash / mihomo 连服务端

服务端生成的是标准的 Hysteria2 / Trojan，mihomo 系内核（Clash Verge Rev、FlClash、
Clash.Meta、OpenClash 换 meta 内核）本来就能连；老 Clash 内核不认 hysteria2，只能连 trojan。
打开订阅服务后把 `norain-server sub` 打印的 URL 粘进客户端即可（设计见
[docs/decisions/0017](docs/decisions/0017-subscription.md)）：

```toml
[subscription]
enabled = true
port = 8443
tls = true            # acme 模式的证书由 sing-box 管，要填 certificate / private_key，或设 false 用 HTTPS 反代
# public_url = "https://sub.example.com"   # 反代后的对外前缀
```

- `/mihomo.yaml`：hy2 + trojan 两条节点，给 mihomo 系内核。
- `/clash.yaml`：只含 trojan，给老 Clash 内核（没启用 trojan 时返回「没有可用节点」）。

订阅内容按请求实时生成：改密码、改协议端口后客户端刷新订阅就生效；改 `listen` / `port` /
`tls` 用 `norain-server reload`（会重建订阅监听，参数没变则不动）。证书内容换新才需要
`norain-server restart`。URL 里的 token 就是访问凭据（存在状态目录，权限 0600），
`norain-server sub --rotate` 换新的、旧 URL 立即失效。不想要订阅服务时用
`norain-server export` 直接生成文件。

## 可选：系统 VPN（PPTP / L2TP）

默认关闭，不随 `norain-server install` 安装任何依赖；不启用时对系统零改动。打开后，手机 / 电脑用
**系统自带的 VPN 客户端**直接连（不需要 Clash 或任何 App）。设计见
[docs/decisions/0019](docs/decisions/0019-vpn.md)：

```toml
[vpn]
enabled = true
[vpn.l2tp]
enabled = true
address = "10.90.0.0/24"
psk = "至少 8 个字符的预共享密钥"      # 与 psk_ref 二选一
[vpn.pptp]
enabled = true
address = "10.91.0.0/24"
# [[vpn.users]]                        # 不写就默认用户名 norain + 服务端 auth 密码
# name = "myphone"
# password_ref = "file:/etc/norain-server/secrets/vpn-myphone"
```

一次性准备依赖（Linux + systemd；apt 系）：`norain-server vpn prepare`——装
`xl2tpd` / `libreswan` / `ppp`；`pptpd` 源里已经没有了，就从固定源码地址校验 SHA-256 后编译
`pptpd` + `pptpctrl`。之后 `norain-server start` 会自动带上 VPN，也可以单独
`norain-server vpn apply` / `down`；`norain-server vpn status` 看服务，`norain-server vpn show`
打印客户端要填的每一项（服务器、类型、用户名、密码、预共享密钥）。

- L2TP/IPSec PSK：UDP 500 / 4500 / 1701；用 libreswan（strongSwan 6 已移除 IKEv1）。
- PPTP：TCP 1723 + **GRE（IP 协议 47）**——云安全组必须放行 GRE，很多云默认不放；iOS 不支持 PPTP。
- 仅 Linux 服务端；Windows 服务端未实现。
- 会生成并接管 `/etc/ipsec.conf`、`/etc/ppp/chap-secrets` 等文件（首次覆盖前备份到
  `<state>/vpn-backup/`）；关闭后 `vpn down` 停服务并撤掉 NAT / 转发规则。

## 可选：P2P 虚拟组网（Mesh LAN，0.2.9）

用于《我的世界》局域网联机：复用现有 `norain-server` 做信令 / 协调 / 中继兜底，直连成功后走
UDP 加密直连（X25519 + AES-256-GCM），服务器只留 60 秒级心跳。虚拟网段 `10.66.0.0/24` 只走
组网，其余流量仍走代理。默认关闭；设计见
[docs/reference/mesh-lan-design.md](docs/reference/mesh-lan-design.md)、
[ADR 0020](docs/decisions/0020-mesh-lan.md)。

服务端（`server.toml`；UDP 端口要放行；HTTPS 回源复用 `[subscription]` 的监听）：

```toml
[mesh]
enabled = true
port = 8445
virtual_subnet = "10.66.0.0/24"
[[mesh.rooms]]
id = "<32 位十六进制房间 id>"                          # openssl rand -hex 16
key_ref = "file:/etc/norain-server/secrets/mesh-mc"    # openssl rand -hex 32 > 该文件
```

客户端（`cfg.toml`）：

```toml
[mesh]
enabled = true
room = "<房间 id>"
room_key_ref = "file:/path/to/mesh-room.key"   # 与服务端 key_ref 同一份内容
virtual_ip = "10.66.0.1"                      # 房主写 .1；访客留空由服务器分配
mode = "auto"                                 # 管理员 + wintun.dll → TUN；否则 forward
```

- **非 TUN（forward）模式**（不需要管理员）：访客运行 `norain mesh share <主机在 MC 里开放的端口>`，
  在《我的世界》「多人游戏 → 直接连接」填它打印的 `127.0.0.1:<本地端口>`；主机照常
  「对局域网开放」。TCP 转发走可靠流（窗口、超时重传、FIN/RST）。
- **TUN 模式（A+）**（管理员；Linux root / Windows 管理员）：虚拟 IP 直接可用，访客填
  `10.66.0.1:<端口>`。Windows 需要 `wintun.dll`（放到 `<state>/mesh/wintun.dll` 或设置
  `NORAIN_WINTUN`）；mesh 的 TUN 只配 `10.66.0.0/24`，sing-box TUN 的
  `route_exclude_address` 自动排除该网段，组网 UDP 自动绑定物理网卡，MTU 1280 + TCP SYN
  MSS 改写为 1240。TUN 与代理并存，关代理时组网照常。
- 常用命令：`norain mesh status` / `peers` / `ping <虚拟IP>` / `share <端口>` /
  `cache [show|clear]` / `id` / `test`；服务端 `norain-server mesh status`。
- 打洞失败自动切服务器中继（令牌桶限速，默认每对 2 Mbit/s）；直连恢复后自动升级回直连。
- 冷启动读加密缓存（Windows DPAPI / Linux 0600 主密钥）先探测 peer，失败回源服务器。
- 未做：MC UDP 广播自动发现（手动填地址）、IPv6 虚拟地址、Bedrock UDP 转发、TCP 中继。
- 实测范围：协议/握手/缓存/服务端/转发器/守护进程集成/假 TUN 设备（pytest）；**真实跨公网
  NAT 联机与真实 Windows Wintun / Linux TUN 设备尚未实测**。

## 文档

- 交接说明和未验证项目：[HANDOFF.md](HANDOFF.md)
- 实现状态清单：[docs/pending.md](docs/pending.md)
- 订阅（Clash / mihomo）目标文档：[docs/reference/clash-subscription-goals.md](docs/reference/clash-subscription-goals.md)
- P2P 虚拟组网（Mesh LAN）设计：[docs/reference/mesh-lan-design.md](docs/reference/mesh-lan-design.md)
- 决策记录：[docs/decisions/](docs/decisions/README.md)
- 配置示例：[examples/server.toml](examples/server.toml)、[examples/cfg.toml](examples/cfg.toml)
- sing-box 锁定版本：[third_party/singbox.lock.toml](third_party/singbox.lock.toml)（1.14.4）

## 开发

需要 Python ≥ 3.11，以及 pydantic、cryptography、psutil。

```bash
pip install -e ".[dev]"
python3 -m pytest -q
```

## 客户端默认不阻断

掉代理时默认**不切断网络**（`[maintain] block_on_failure = false`）：弹提示框说明「未启用阻断模式、
网络未切断、正在修复」，并自动尝试修复；修复最终失败会停止自动重连（期望状态置为 stopped，
修好后 `norain start` 重新启动），网络保持直连。要恢复「掉代理即阻断、只留蓝名单」的老行为，
在 `cfg.toml` 的 `[maintain]` 里设 `block_on_failure = true`（见 [ADR 0011](docs/decisions/0011-isolation.md)）。
