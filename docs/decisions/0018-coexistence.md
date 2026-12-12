# 0018 与其他代理 / 加速器共存、Steam 国内直连、SSH 不回环

- 状态：**已接受**（2026-12-12，用户确认）
- 日期：2026-12-12
- 关联：ADR 0006（DNS）、0007（分流优先级）、0011（阻断放行）、原稿「分流模块」

## 背景

2026-12-12 用户提出下一版（0.2.6）的三项要求：

> 更新下一个版本：加速器（其他代理兼容性），steam走国内，ssh不回环

本机现状（2026-12-12 实查）：

- 装了潮汐加速 3.0.3，它是 FlClash 换皮（`C:\Program Files\com.tidalfast.client`，
  `FlClashCore.exe` / `FlClashHelperService.exe`），TUN 设备名 `Tidal`，配置里
  `inet6-address = fdfe:dcba:9876::1/126`、`fake-ip-range = 198.18.0.1/16`；
- norain 的 `[tun] address` 默认值也是 `172.19.0.1/30` + `fdfe:dcba:9876::1/126`，
  `dns.fake_ip_range` 默认 `198.18.0.0/15`——两边都来自 mihomo 一系的默认值，会撞地址、
  抢默认路由和 DNS；
- norain 正在用 `traffic_mode = "tun"`。加速器自己的隧道（它连自己服务器的那条连接）也会
  进入 norain 的 TUN，被当成普通流量再走一遍 hy2，表现为「加速器连上了但不加速」；
- Steam 装在本机。国内直连 Steam 商店和下载很快（CDN 在国内），社区通常打不开；
- TUN 下 SSH 到代理服务器（`norain server …` 用的那条）会先绕进 hy2 隧道、由服务器再连
  回自己的 22 端口：隧道一断就再也连不上机器，也没法从客户端修。

## 选项

### 加速器 / 其他代理

| 方案 | 结论 |
|---|---|
| A. 检测到冲突就自动把 norain 改成 system-proxy（或自动关对方） | 否决。静默改变「流量到底走哪条路」比不兼容更难排查，而且双方的工具都会改系统设置，容易来回抢。 |
| B. 只检测、不改路由 | 不够。加速器的隧道仍被 TUN 劫持，「连上但不加速」不会好。 |
| C. 检测并说明冲突 + 放行对方的进程 | **采用**。只读检测给出事实和可执行的下一步；`[compat] direct_processes` 里的进程在所有接管方式下直连（0.2.7 修订）。 |

### SSH 不回环

| 方案 | 结论 |
|---|---|
| A. 只把代理服务器域名写成 `domain` 规则 | 不够。TUN 下 ssh 连的是 IP、没有 SNI，sing-box 匹配不到域名。 |
| B. 服务器域名解析出的 IP + 域名都写进直连规则 | **采用**。域名解析在渲染配置时做，线程 + 2 秒上限，失败时保留域名规则兜底。 |
| C. 所有 22 端口直连 | 否决（用户选择「代理服务器地址直连（所有端口）」）。任意 SSH 直连会改变用户对其他主机的预期。 |

### Steam

| 方案 | 结论 |
|---|---|
| A. Steam 全部直连（含社区） | 否决。社区在国内通常不可达。 |
| B. 只下载 / CDN 直连 | 不够。商店首页和购买也会走代理，速度没必要地慢。 |
| C. 商店 + 下载 + CDN 直连，社区 / 聊天走代理 | **采用**（用户确认）。路由和 DNS 必须成对，否则下载域名会拿到国外 CDN 的 IP。 |

## 设计

### 1. `[compat]`：进程放行与冲突检测

```toml
[compat]
direct_processes = ["FlClash.exe", "FlClashCore.exe", ...]   # 默认值见 defaults.py
detect = true
```

- 进程放行在 tun / mixed / system-proxy 三种接管方式下都生成（0.2.7 修订）：加速器自己的
  控制连接和隧道连接无论 norain 用哪种接管方式都不该再经过 norain；system-proxy 下它们本来
  也会被系统代理送进来，形成两层代理。代价是：用户如果确实想让某个进程走 norain，要把它从
  `direct_processes` 里删掉。
- 生成的路由规则：`{"process_name": [...], "action": "route", "outbound": "direct"}`，位于
  私有地址直连之后、显式名单和 Steam 之前。放行的目的是让加速器自己的隧道活下来，不能被
  「代理服务器域名」或用户名单再拉回隧道。
- 检测（`src/norain/compat.py`，只读）：
  - 其他 TUN 适配器（名字/描述含 tun / tap / wintun / clash / mihomo / tidal / wireguard …，
    排除 Teredo、WAN Miniport、Hyper-V 等系统伪接口）；
  - 它的地址是否落在 norain 的 `[tun] address` 网段里（本机的典型冲突：两边都用
    `fdfe:dcba:9876::1/126`）；
  - 已知的其他代理 / 加速器进程、它们的本地监听端口、Windows 系统代理指向；
  - psutil / 注册表读不到时把原因写进 `errors`，不当作「没有冲突」。
- 展示：`norain compat`（人读 / `--json`）、`norain start` 的警告、`norain check` 新增的
  `compat` 步骤。检测结果 **永远不构成链路失败**：两个 TUN 同时开着是用户的选择，check 的
  退出码只反映链路是否真的断了。

### 2. `routing.server_direct`：SSH 不回环

- 默认 `true`。代理服务器是 IP 时写 `ip_cidr`；是域名时写 `domain`，并把渲染时解析到的
  IP 一起写进同一条规则的 `ip_cidr`（同一条规则里 domain 与 ip_cidr 是 OR）。
- DNS 侧原本就有「代理服务器域名用 dns-direct 解析」的规则，不重复。
- 规则位置：私有地址直连之后、fake-ip 嗅探之前。服务器域名本来就不会拿到 fake-ip
  （DNS 规则里服务器域名排在 fake-ip 规则之前）。

### 3. `routing.steam_direct`：Steam 走国内

- 域名组在 `src/norain/catalog.py`（代码决定，用户现有 cfg.toml 不改文件就生效）：
  - 直连：`steampowered.com`、`steamcontent.com`、`steamstatic.com`、`steamgames.com`、
    `steamserver.net`、`valvesoftware.com`、`valve.net`、`steamdeck.com`、`steamchina.com`、
    `s.team`、`steamcdn-a.akamaihd.net`、`steamstatic-a.akamaihd.net`、
    `steamstore-a.akamaihd.net`、`steamvideo-a.akamaihd.net`、`steampipe.akamaized.net`。
  - 代理：`steamcommunity.com`、`steamusercontent.com`、`steam-chat.com`、`steam.tv`、
    两个 `steamcommunity-` / `steamusercontent-` 的 akamai 静态域，以及
    `community.akamai.steamstatic.com`（父域在直连组，必须排在它前面）。
- 路由顺序：显式名单 → Steam 代理组 → Steam 直连组 → 学到的名单 → 规则集。显式名单优先，
  用户仍可把某个 Steam 域名放进自己的白/黑名单覆盖内置策略。
- DNS 规则与路由同序：社区组 `dns-proxy`（fake-ip 开启时先 `dns-fakeip`），直连组
  `dns-direct`。只改路由不改 DNS 会让下载域名拿到国外 CDN 的 IP，这是本项最容易做错的地方。

## 后果

- 现有用户的 cfg.toml 不需要改动：新字段都有默认值，`[compat]` 不写也生效。
- 进程直连依赖 sing-box 的 `process_name` 匹配（Linux / Windows / macOS）。TCP/UDP 连接
  能按进程识别；识别不到进程的连接按原规则走。开启 fake-ip 时，若被放行进程访问的是
  「走代理的域名」，它会拿到假 IP 后直连失败——这是进程放行与 fake-ip 的已知边界，正常
  使用（加速器访问自己的域名）不会碰到。
- 两个 TUN 同时 `auto_route` 仍然不能共存。norain 只报告，不替用户做选择：要么关掉一个，
  要么改 `[tun] address`（norain 的默认值取自 mihomo，和 Clash 系默认值相同），要么改用
  `system-proxy`。
- Steam 的**游戏服务器**（按 UDP / IP 直连）不在这项范围内；这里覆盖的是域名层面的商店、
  下载、CDN、社区。

## 待验证

- 真机上 `norain compat` 的检测结果（本机有潮汐加速 + FlClashHelperService 在跑）；
- 生成的配置过真实 `sing-box 1.14.4 check`（含 `process_name`、Steam 域名、服务器直连）；
- Steam 实际下载 / 社区打开的分流结果（需要 Steam 会话，未逐条实测）；
- 进程匹配在 TUN / system-proxy 下的真实命中（需要加速器运行时观察 sing-box 日志）。
