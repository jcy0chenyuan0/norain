# 实现状态清单

「代码」一栏为「已写」表示实现已经在仓库里；「验证」一栏说明它在真实环境里验证到了什么程度。
2026-11-15 起区分两类验证：**用例**（pytest，模拟 sing-box，只验证控制逻辑）和**实测**
（真实 sing-box 1.14.4 + 真实 Windows 命令 + 真实服务器）。实测范围见文末「2026-11-15 真实环境实测」：
客户端与服务端生成的配置、TUN 路由、防火墙阻断、计划任务、系统代理、真实隧道都已跑通；
Linux 侧、真实 ACME、监控错误码、自维持互拉仍未验证。

## 服务端

| 功能                                                | 最初目标的模块 | 代码  | 验证                                             |
| ------------------------------------------------- | ------- | --- | ---------------------------------------------- |
| server.toml 模型、Hysteria2 / Trojan 入站生成            | 入站、配置   | 已写  | 5 种组合（含 Trojan 443/18443）通过真实 `sing-box check` |
| 证书 manual / self-signed                           | 证书      | 已写  | 自签（openssl 后端）生成 + 配置通过真实 check                |
| 证书 acme（HTTP-01，`certificate_providers`）          | 证书      | 已写  | 生成的配置通过真实 check；真实签发未验证（需公网 80）                |
| 守护、重启上限、手动 stop 不拉起                               | 守护      | 已写  | 早期版本用模拟 sing-box 测过；systemd 未做                 |
| `reload`（只重启 sing-box 子进程）                        | 证书、守护   | 已写  | 未验证                                            |
| 防火墙 open / close / status（ufw、firewalld、netsh）    | 防火墙     | 已写  | 未验证                                            |
| `status` JSON、`log [-f]`、轮转                       | 状态日志    | 已写  | 早期版本测过                                         |
| `config edit`、`fix`                               | 外控制     | 已写  | 未验证                                            |
| install / update / uninstall、systemd 注册、profile.d | 部署更新    | 已写  | 未验证                                            |
| Windows：路径、计划任务自启、setx、netsh                      | 部署更新    | 已写  | 未验证；用户已确认保留（ADR 0001 修订）                       |
| Clash / mihomo 订阅（`[subscription]`、`export`、`sub`）  | 新增（ADR 0017） | 已写 | 2026-12-05 用真实 mihomo v1.19.34 实测：配置检查通过、hy2 与 trojan 各真连一次、HTTPS 用 Let's Encrypt 证书从外网拉取 200；老 Clash Premium 未验证 |
| 系统 VPN（PPTP / L2TP，可选；`[vpn]`、`norain-server vpn prepare/apply/down/status/show`） | 新增（ADR 0019） | 已写 | L2TP/IPsec 实测通（abyssrain ↔ hy 两台服务器互拨，经隧道出口是服务器 IP）；PPTP 本机回环验证通过（MSCHAPv2 + MPPE 128 + IPCP 分配 10.91.0.2），公网端到端未验证（云安全组挡 TCP 1723 + GRE 协议 47）；真实手机客户端未验证；`norain-server vpn prepare/apply/show/status` 与 start/stop 由 norain-server 管理，已实测；**2026-12-22 修复 libreswan 4.14+ 默认 `ikev1-policy=drop` 导致 L2TP 连接不加载**（模板加 `ikev1-policy=accept`；已在 43.111.107.83 与测试服务器热补丁并重 apply，`l2tp-psk` conn 已加载，真实 L2TP 拨号未重测） |
| P2P 虚拟组网服务端（Mesh LAN，可选；`[mesh]`、`[[mesh.rooms]]`、`norain-server mesh status`） | 新增（ADR 0020） | 已写 | 2026-12-22 pytest（`tests/test_mesh_server.py` 11 项）用真实 UDP 服务端验证：房间/鉴权/JOIN/HEARTBEAT/LOOKUP/PUNCH_NOTIFY/RELAY_OPEN/中继转发与令牌桶限速/HTTPS 回源（订阅监听挂载）/状态与防火墙端口；真实公网 NAT 环境与真实客户端未验证 |

## 客户端

| 功能                                          | 最初目标的模块 | 代码  | 验证                                                       |
| ------------------------------------------- | ------- | --- | -------------------------------------------------------- |
| mixed 本地代理、单协议                              | 代理      | 已写  | 真实 sing-box check + 本地端到端隧道实测通过                          |
| TUN 全局接管、system-proxy                       | 代理      | 已写  | 均实测：TUN 建接口/接管默认路由/退出还原；system-proxy 真实写注册表并还原           |
| 白 / 黑名单、规则集、默认动作、split / proxy DNS          | 分流      | 已写  | 生成的 6 种组合通过真实 check（含 .srs）；逐条路由结果未验证                    |
| fake-ip（`dns.fake_ip`）                      | 分流      | 已写  | 生成的 3 种组合通过真实 check；真实 TUN 下「服务端收到域名」未实测                 |
| 规则集下载、校验、自更新、回滚                             | 分流      | 已写  | 未验证（只验证了本地 .srs 的加载）                                     |
| 「试连 → 改判 → 加入名单」的事后学习                       | 分流      | 已写  | 未验证；`_CONN` 对真实日志匹配通过，`_ERR` 在真实 info 日志里未能触发            |
| 错误码 100 / 301 / 400 / 401 / 600 / 604 / 606 | 监控      | 已写  | 未验证                                                      |
| `check` 逐步骤链路检测、`--json`                    | 诊断      | 已写  | 本机真实环境跑通（11 步全通过）；未在故障现场验证                               |
| 模块掉线拉起、修复升级、看门狗互拉                           | 自维持     | 已写  | 未验证                                                      |
| 阻断：防火墙、弹窗、手动解除、启动时自动解除                      | 阻断      | 已写  | 真实 Windows 防火墙实测通过：蓝名单内 200 / 名单外阻断 / 解除后还原              |
| 阻断改为可选功能（lock_on_failure 默认 false）、非阻断提示框、修不好停止自动重连 | 阻断 / 自维持 | 已写 | 2026-12-21 pytest：默认值、非阻断不动防火墙、修不好置 stopped、提示文案与阻断模式区分；真机未验证 |
| 修复四级、独立的卸载命令                                | 修复      | 已写  | 文件修复的安装一致性守卫已测（4 项）；四级修复本身仍未验证                            |
| 开机自启动、正常 / 安全模式                             | 启动      | 已写  | 计划任务创建/查询/删除实测通过；install 的 setx/PATH/开机项未测               |
| 审批、启动测试、自适应选协议（auto）                        | 内控制     | 已写  | 未验证                                                      |
| 配置类 / 控制类 / `-t` 调试                         | 外控制     | 已写  | `config show/validate`、`status`、`start`、`stop` 实测（真实二进制） |
| install / uninstall、环境变量、`norain` 命令        | 部署      | 已写  | 未跑完整 install；用真实二进制 + 真实服务器 `start` 实测通过                 |
| `connect`：填服务器和密钥一步连上 | 外控制 | 已写 | `--no-start` 与配置写入有 pytest；**真实启动未在本机跑**（要求不动本机网络） |
| `server`：SSH 执行服务端指令、`clash` 取回配置 | 外控制 | 已写 | 2026-12-05 对真实服务器 `norain server status` / `norain server clash` 实测通过；老 Clash 未验证 |
| 其他代理 / 加速器共存（`[compat]`、`norain compat`） | 分流（新增，ADR 0018） | 已写 | 检测与生成用例；2026-12-12 在本机（潮汐加速 / FlClashHelperService 在跑）跑通 `norain compat`；TUN 下进程匹配的真实命中待观察 |
| Steam 国内直连（`routing.steam_direct`） | 分流（新增，ADR 0018） | 已写 | 生成的路由 + DNS 有用例并过真实 `sing-box check`；实际下载 / 社区打开未逐条实测 |
| 服务器直连、SSH 不回环（`routing.server_direct`） | 分流（新增，ADR 0018） | 已写 | IP / 域名两种规则有用例；真实 SSH 是否不再经过隧道未实测 |
| P2P 虚拟组网客户端（Mesh LAN；`[mesh]`、`norain mesh`；UDP+HTTPS 信令、打洞、中继兜底、缓存冷启动、非 TUN 转发器） | 新增（ADR 0020） | 已写 | pytest：协议/握手/缓存 27 项、客户端运行时（直连/中继升级/HTTPS 回源/缓存冷启动）3 项、TCP 转发器（51KB + 模拟 20% 丢包重传）1 项、守护进程与 CLI 集成（假 sing-box）1 项；真实跨公网 NAT 联机未验证 |
| 组网 TUN 模式（A+）与代理共存（`[mesh] mode`、`wintun.dll`、`route_exclude_address`、物理网卡绑定、MSS 1240） | 新增（ADR 0020） | 已写 | pytest 6 项：MSS 改写与校验和、平台前提/模式选择（tun 报错、auto 降级 forward）、假 TUN 设备下两端 IPv4 收发与 MSS 改写、入站源/目的校验、物理网卡探测；**真实 Windows Wintun / Linux `/dev/net/tun` 未验证**（需要管理员 + wintun.dll，且会改动本机路由，按约定未在本机跑） |

## 0.2.6（2026-12-12）：加速器兼容、Steam 走国内、SSH 不回环

用户原话：「更新下一个版本：加速器（其他代理兼容性），steam走国内，ssh不回环」。
设计与取舍见 [ADR 0018](decisions/0018-coexistence.md)。

**加速器 / 其他代理兼容**

- 新增 `[compat]` 段：`direct_processes`（默认放行本机潮汐加速 FlClash 系 + 常见 Clash /
  v2ray 进程）、`detect`（默认 true）。这些进程的流量直连（0.2.7 起三种接管方式都放行），
  加速器自己的隧道不再被 norain 的 TUN 卷进去。
- 新增 `norain compat`（只读，`--json`）：报告其他 TUN 适配器、TUN 地址冲突（两边默认值
  都取自 mihomo，`fdfe:dcba:9876::1/126` 会撞）、其他代理进程与监听端口、Windows 系统
  代理指向；每项冲突都带可执行的修复命令。
- `norain start` / `norain restart` 会打印 warning 级冲突；`norain check` 新增第 11 步
  `compat`。**共存冲突不判链路失败**，退出码只反映链路是否真的断了。
- norain **不会**在检测到冲突时自动切换接管方式：静默改路由比不兼容更难排查。

**Steam 走国内**

- 新增 `routing.steam_direct`（默认 true）。内置域名组在 `src/norain/catalog.py`：
  商店 / 下载 / CDN（steampowered、steamcontent、steamstatic、steamserver …）直连；
  社区 / 聊天 / 社区图片 / 直播（steamcommunity、steamusercontent、steam-chat、steam.tv）
  走代理。路由和 DNS 成对生成，下载域名不会拿到国外 CDN 的 IP。
- 显式名单仍优先于内置策略；用户把某个 Steam 域名写进 direct_domains / proxy_domains
  即可覆盖。

**SSH 不回环**

- 新增 `routing.server_direct`（默认 true）。`proxy.server` 是 IP 时写 `ip_cidr`；是域名时
  写 `domain` 并把渲染配置时解析到的 IP 一起写进 `ip_cidr`（SSH 没有 SNI，只写域名会漏）。
  到服务器的 SSH / 管理流量因此直连，hy2 隧道断了也能从客户端连上去修。
- 解析在独立线程里做（2 秒上限），失败时保留域名规则兜底，不会拖住启动。

**验证**

- 新增 `tests/test_compat.py`（检测、进程放行、Steam、服务器直连、配置校验、CLI）。
- 生成的配置（含 `process_name`、Steam 两个域名组、服务器 `ip_cidr`、fake-ip）用真实
  `sing-box 1.14.4 check` 通过。
- 未验证：TUN 下进程匹配的真实命中、Steam 实际下载 / 社区分流、SSH 实际不再回环；
  两个 TUN 同时开仍然不能共存（只报告，不自动处理）。

## 0.2.7（2026-12-12）：进程放行改为所有接管方式都生效

用户要求：「默认放行本机潮汐加速的 FlClash 系进程，兼容性再改一下」。

- 0.2.6 的 `[compat] direct_processes` 只在 `traffic_mode = "tun"` 时生成进程直连规则。
  0.2.7 起 tun / mixed / system-proxy 三种接管方式都生成：加速器自己的控制连接和隧道连接
  无论 norain 用哪种方式都不该再经过 norain；system-proxy 下它们本来也会被系统代理送进来，
  形成两层代理。
- 代价：用户如果确实想让某个进程走 norain，要把它从 `direct_processes` 里删掉。原来
  「配置了但模式不是 tun，不生效」的 warning 一并去掉。
- 测试：`tests/test_compat.py::test_process_rule_in_all_modes`、
  `::test_bypass_applied_outside_tun`；必要档 257 项通过。

## 待办：2026-11-27 用户提出的两项（代码未动，回头做）

### 1. 缺陷：动不动就掉代理，重启一下才好

用户原话：「不知道为什么动不动就掉代理，重启一下就好了」。用本机真实日志核实过
（`%LOCALAPPDATA%\norain\log\norain.log*`，2026-11-18 ~ 11-27）：

- 10 天里 **35 次故障升级**：33 次错误码 600、2 次 301
- 结果 **13 次进阻断模式**（blocked）、9 次自动修复（recovered）、1 次 failed
- 2026-11-27 一天 7 次（11:50、11:54、12:12、13:18、13:20、13:31、13:34），两小时内连发

一次典型现场（2026-11-27 13:35）：

| 时刻       | 现象                                                                     |
| -------- | ---------------------------------------------------------------------- |
| 13:35:03 | 所有 `outbound/hysteria2[proxy]` 同时 `context deadline exceeded`（10～15 秒） |
| 13:35:03 | 监控判 **600**「国内正常、国外失败；走代理查出口无返回，直连出口在 未知位置」                            |
| 13:35:08 | 同一轮的**直连**探测也失败：`dial tcp 1.1.1.1:443: i/o timeout`                    |
| 13:35:27 | 修复只跑 1 轮（重启代理）→ 复核仍是 600 → `phase = blocked`，内控制退出                     |
| 之后       | 只剩代理服务器可达，用户看到「代理掉了」；`start`（重启）后 `block.released` 恢复                  |

初步定位（都还没改）：

1. `[monitor]` 现在是 `failure_threshold = 1`、`interval_seconds = 5`、`timeout_seconds = 3`：
   单轮 3 秒超时就升级，等于没有去抖动——这是「动不动」最直接的原因。
2. `monitor.decide()` 的 600 不区分「代理链路坏」和「本地网络也坏」：本轮 `direct_v4` 也是 `None`
   （直连 1.1.1.1 超时），本该更接近 100（本地没网，不修不阻断），却按 600 走了阻断 + 修复。
3. `[maintain] repair_attempts = 1`，且 600 的轻量修复在固定单协议（hysteria2）下没有可切换的备选，
   于是「一轮重启 + 一次复核」失败就进阻断，没给链路留恢复时间。
4. hysteria2 是 UDP，国内被 QoS 掐一下是常态；把十几秒抖动升级成整机断网，
   惩罚远大于「流量回落直连」的风险。

**已修（0.2.4，2026-11-29）：** 新增 `[maintain] grace_seconds`（默认 60，本机 `cfg.toml` 用 90）。
错误码一经报出，先用 10 秒间隔重测；窗口内链路自行恢复就当作抖动处理——不阻断、不修复，
只把去抖动计数清掉（`maintain.grace_recovered`）。窗口只给一次，耗尽后仍走「阻断先行 → 修复 →
验证」的原有流程，所以不会退化成「一直等、永不阻断」。301 不适用（最初目标要求直接阻断）。
对应测试：`tests/test_block_repair_first.py::test_grace_*`。

本次的真实诱因也一并核实了：2026-11-29 05:57 那次 600 之后约 5 分钟，服务端整机重启
（`last -x reboot`：19:02 CST shutdown、19:03 CST boot，即 06:02/06:03 EST）。客户端在服务端
不可达的那段时间里判定链路失效，走了阻断 + 一轮修复后停下。服务端恢复后，同样的参数
（hysteria2 / 443 / 同一密码与证书）实测可用，出口 IP 47.89.152.13。

`check` 模式（下面第 2 节）已于 2026-11-29 实现，见 [docs/check.md](check.md)。

### 2. 功能：`check` 模式，逐步骤链路检测

**已实现（2026-11-29）：** `norain check`（`src/norain/checkup.py`），12 个有序步骤
（0.2.6 起多了第 11 步 `compat`），只读，`--json` 供脚本用，退出码只看有没有失败步骤。
步骤定义、判定、输出示例见 [docs/check.md](check.md)；测试见 `tests/test_check.py`。

两个实现上的取舍写进了 check.md：TUN 模式下「直连」必须走 `probe-direct` 入口（裸连接量到的
是代理出口）；hysteria2 走 UDP 没有明文握手，第 5 步只能确认包发得出去，对端是否在线由
「经本地代理出站」和「出口 IP」两步给出结论。

以下是最初的需求原文，保留作为对照。

用户原话：「再加一个 check 模式，对链路检测，看看具体是哪一步断了」。需求：

- 一条命令把链路拆成**有序步骤**逐项跑，输出每步结论与耗时，最后明确指出**第一个失败的步骤**；
  只读——不改系统设置、不重启代理、不进阻断。
- 计划覆盖的步骤（按依赖顺序）：配置校验 → sing-box 二进制/版本/`check` 配置 → 内控制与代理进程状态
  → 本地入站端口监听 → 到代理服务器连通（hysteria2 走 UDP、trojan 走 TCP）→ 经本地代理出站
  （DNS / TCP / TLS 分别区分）→ 出口 IP 与归属（走代理 / 直连）→ DNS 解析位置（本地 / 服务器侧 / 是否污染）
  → 分流规则命中 → TUN 接口与路由 / 系统代理 → 阻断模式是否生效。
- 需要 `--json`，供脚本和后续判断复用。
- 缺口：现有 `monitor` 只给出结论码，看不到断在哪一步，这正是本需求要补的。
- 文档：新增 `docs/check.md`（步骤定义、每步判定与退出码、输出示例），并更新 README 命令表、
  HANDOFF 模块表、本文件客户端表格。

## 2026-12-02 事故：文件修复把旧安装包写回，遮住可编辑安装（已修）

现场：12-02 凌晨一次网络故障触发自维持的**文件修复**（`repair_files`）。安装包副本是 11-28
非可编辑安装时存的（`package_root` = `%APPDATA%\Python\Python314\site-packages`），此后改用
`pip install -e .`，程序实际跑在源码树 `src/`。修复把 12 天前的旧文件写回 site-packages，
遮住可编辑安装：命令行退回 0.2.3，`cfg.toml` 里的 `[maintain] grace_seconds`（0.2.4 新字段）
当场被当成未知字段拒绝，`norain` 不可用。

已修（2026-12-02）：新增 `repair.restore_blocker(manifest)`，覆盖前先确认「安装包副本记录的
程序目录 == 当前运行的程序目录」，且当前不是可编辑安装；任一不满足就跳过文件修复并写清原因。

- `scan()` 把原因放进 `skipped`，`norain repair file` 与自维持日志都会显示，不再假装「扫描无损坏」。
- `repair_reload` 同样拒绝，提示重新安装（pip）后再 `norain install`。
- 可编辑安装上文件修复从此是 no-op（有意）：源码树不属于安装包，不该被覆盖；发布版安装不受影响。
- 12-03 08:17 的真实故障里已验证生效：自维持第 2 轮修复记录「跳过文件修复，避免用安装包副本
  覆盖源码或遮住可编辑安装」。

测试：`tests/test_repair_snapshot_guard.py`（4 项：可编辑安装不被覆盖、记录的目录与当前不同、
同一目录仍能恢复损坏文件、reload 拒绝外来快照）。

## 没有实现

| 功能                             | 说明                                               |
| ------------------------------ | ------------------------------------------------ |
| `traffic_mode = "transparent"` | Linux 的 tproxy / redirect。校验时拒绝。全局接管用 TUN        |
| 逐请求的分流判断                       | sing-box 在进程内完成路由，无法逐请求介入；用事后学习代替（见 HANDOFF.md）  |
| ACME 的 DNS-01 挑战               | 只支持 HTTP-01；Trojan 监听 443/tcp 时额外保留 TLS-ALPN-01  |
| 规则集的固定 commit 和预置哈希            | 目前从分支地址下载，首次信任并记录哈希；`rules.lock.toml` 里写了哈希才强制比对 |
| Windows 上的文件权限（ACL）检查          | 密码文件和运行配置的访问权限不检查                                |
| 多用户、配额、流量统计、服务端分流              | 最初目标明确不做                                         |

## 建议的验证顺序

1. Linux 上跑 `python3 -m pytest -q`，修掉回归。
2. ~~两端生成的配置过真实的 `sing-box check`~~ 已于 2026-11-15 完成（客户端 6 种、服务端 5 种）。
3. ~~客户端在 Windows 上真实启动~~ 已于 2026-11-15 完成（真实服务器、真实隧道、出口 IP 校验）。
4. 服务端在一台 Linux VPS 上 `install` → 客户端连它。
5. 客户端监控错误码、自维持互拉、分流学习闭环（真实日志下）。
6. 修复模块，在一次性虚拟机里。

## 2026-11-15 真实环境实测（Windows 11 · sing-box 1.14.4）

环境：真实 sing-box 1.14.4、真实服务器、真实 Windows 防火墙 / 计划任务 / 注册表 / TUN。

**已通过**

| 项目      | 结论                                                                                                          |
| ------- | ----------------------------------------------------------------------------------------------------------- |
| 客户端配置生成 | 6 种组合（mixed / system-proxy / TUN × 单协议 / auto × split / proxy / local DNS）全部通过 `sing-box check`，加载真实 `.srs` |
| 服务端配置生成 | 5 种组合（Hy2 单开、Hy2+Trojan 443/18443、self-signed、ACME 结构）全部通过                                                  |
| 本地端到端隧道 | 真实 sing-box 服务端 + norain 生成配置，经客户端代理取回内容成功（强制走隧道）                                                           |
| 真实服务器启动 | `norain start` 后 google / chatgpt 200，出口 IP 与预期一致，国内直连正常                                                    |
| TUN 接管  | 建出 `norain0`(172.19.0.1)、默认路由被 172.19.0.2 接管、优雅退出后接口与路由完整还原                                                 |
| 防火墙阻断   | 进入阻断后蓝名单内 200、名单外 000；解除后规则归零、网络恢复                                                                          |
| 计划任务    | `schtasks` 创建 / 查询 / 删除往返成功                                                                                 |
| 系统代理    | 运行期写 `ProxyEnable=1`、`ProxyServer=http://127.0.0.1:1082`；`norain stop` 后还原为原值                               |

**实测中发现并已修的两个缺陷**

1. `Geo._match` 调 `rule-set match` 时缺 `-f binary`：真实二进制对 `.srs` 直接 FATAL（exit 1），
   「是否国内」永远为未知。另外命中时输出 `match rules.[0]: …`、未命中时**输出为空且 exit 0**，
   原实现把空输出当「未知」而不是「不命中」。(已修 + 回归测试 `tests/test_sysproxy_geo.py`)
2. `set_system_proxy` 的还原不可靠：sing-box 被硬终止时**什么都不还原**（系统代理留在死端口，整机断网）；
   正常退出也只把 `ProxyEnable` 置 0，不回填原 `ProxyServer`。而客户端停子进程用的就是
   `terminate()`（Windows 上即硬杀）。已在客户端侧加注册表快照/还原（`norain_core/sysproxy.py`），
   快照落盘、强杀后下次启动先还原。(已修 + 回归测试)

**服务端真实部署（2026-11-16）**

- Ubuntu + Python 3.12 venv 安装 `norain-server`，接管 443：Hysteria2（UDP）+ Trojan（TCP）同时服务；
  systemd 单元、防火墙放行、启动测试全部通过
- 原有的 proxy-suite 客户端直接连新服务端：google 200、出口 IP 正确（trojan 与 hysteria2 都验证过）
- 客户端 trojan 多路复用默认关闭：sing-box 1.7+ 要求服务端**入站**开启 multiplex，
  原来那套服务端没开，实测开 mux 时 trojan 立刻失败（000），关闭后正常（200）
- 新增 `[routing.warp]`：指定域名走本机 socks5（Cloudflare WARP），其余直连，
  与旧服务端的 hysteria `acl` 一致（claude.ai / claude.com / anthropic.com / claudeusercontent.com → warp）。
  部署后日志确认 `outbound/socks[warp]: outbound connection to claude.ai:443`，
  浏览器实测 claude.ai 正常打开（已登录）；`api.anthropic.com` 返回 401（可达）
- 注意：用 `curl` 直测 `claude.ai` 会得到 403（Cloudflare 按 UA/TLS 指纹拦命令行客户端），
  这不代表出口被封，判断要按浏览器或 API 的实测结果
- `fix`、`update`、`reload` 均实测：fix 重建配置后服务保持 active；update 备份→复用现有二进制→
  校验→重注册自启动→重启，服务恢复后客户端请求 200、出口 IP 正确
- **真实部署（2026-11-16，独立服务器，域名/IP 已脱敏）**：`norain-server install` 自动下载并校验 sing-box 1.14.4、
  生成配置、注册 systemd、放行 443/udp 与 80/tcp、启动测试通过
- **真实 ACME 签发成功**：Let's Encrypt 为真实域名签发证书（日志 `certificate obtained successfully`），
  客户端用 `insecure = false` 做真实证书校验即可连通（google 200，出口 IP = 服务器 IP）
- **与 nginx 共存**：Hysteria2 用 UDP 443、nginx 继续占 TCP 80/443
- **开机自启动经真实重启验证**：`systemctl reboot` 后 `norain-server` 与 `nginx` 均 active，
  网站 200、代理 google 200 全部恢复
- 验证完成后已用 `norain-server uninstall --purge` 卸载（那台机器是网站服务器，保留 nginx）；
  这一节记录的是验证结论，不代表仍在部署
- 客户端 `NftBackend`（Linux 阻断）在真实 `nft` 上实测通过，见「仍未验证」里的说明

**仍未验证**

- ~~nftables 后端~~：2026-11-16 在服务器的 Linux（Ubuntu 24.04，真实 `nft`）上直接运行客户端的
  `NftBackend` 验证通过——建出 `inet norain_block`（output policy drop）、非白名单目标被阻断
  （1.1.1.1 → 000）、SSH 因白名单放行而保持连接、`release` 后表被删除、网络恢复（301）。
  放行清单含基础段 + 局域网 + 代理服务器 + 国内 DNS + 监控国内目标，属设计内行为
- ~~真实 ACME 签发~~：2026-11-16 在真实域名上验证通过（见上文）；**续期**仍待时间验证
- ACME 的**端口前提**（重要，写进部署文档前要记住）：sing-box 的 ACME 签发/续期要自己监听
  :80（HTTP-01），或监听 :443 做 TLS-ALPN-01——后者只在 trojan 启用且端口为 443 时才保留。
  所以：独占 80/443 的机器可直接用 acme；与网站共存（80 被占、trojan 关）时必须改用
  `tls.mode = "manual"` + 外部续期（如 certbot），否则续期会静默失败
- 部署前置（已改为安装器负责）：`norain-server install` 会检查并补齐 `venv` 模块与 pip
  （有 apt-get 且是 root 时自动 `apt-get install`，其它发行版给出手动命令）；
  Python 本身由 `scripts/bootstrap-server.sh` 负责（系统依赖 → venv → 包 → install），
  该脚本已完成语法检查，尚未在全新机器上端到端执行
- 监控错误码在真实环境下的触发与防抖
- 自维持模块与看门狗互拉、修复四级
- 分流学习「试连 → 改判」闭环：`_CONN` 已对真实日志验证匹配，`_ERR` 尚未在真实日志中出现
- **客户端 `install`**（Windows）：`setx` / PATH / 启动器 / `%APPDATA%\norain\cfg.toml` 生成 /
  开机自启注册（`Norain` 计划任务）整条链路从未执行；服务端的同一套（systemd、环境文件）已在 Linux 上验过
- **客户端 `uninstall`**：依赖 `install`，同样没跑过
- TUN 的**实际流量**：只验证了接口建立、默认路由接管与退出还原，没有验证 DNS 与应用流量真的经 TUN 出去
- 阻断的**弹窗**路径（自检时用了 `notify=False`）与开机时自动解除阻断（`pre_start`）的真实场景
- 服务端 **Windows**（netsh / schtasks / setx）与 systemd 下的**崩溃循环**（restart_limit/backoff 真实触发）
- 服务端 `fix` 只测过正常状态，损坏配置/丢失证书等异常状态未测
- 服务端 trojan 与 nginx 共存（共存部署里只启用了 hysteria2；trojan 在 IP+自签环境验过）
- 客户端 `auto` 双协议：现有环境的 hysteria2 与 trojan **口令不同**，而配置模型只有一个
  `credential_ref`，因此实测只用单协议 hysteria2；双协议需要按协议分别配置口令（待设计）

## 已知：客户端 slow 用例在本机失败（2026-12-05）

`tests/test_client.py::test_port_conflict_and_restart_limit` 在 `--full` 下失败：连续重启达到上限后
`status` 的 `business_code` 是 0 而不是 160。用 `git stash` 把本轮服务端改动移走后同样失败，
**与本轮 Clash 订阅改动无关**；客户端不在本轮范围内，没有修。

```bash
python -m pytest tests/test_client.py::test_port_conflict_and_restart_limit -q -m slow
```

## 2026-12-05 测试污染真实配置（已修）

`tests/test_connect_server.py` 第一版在进程内跑 `clash --import` 时没有覆盖 `NORAIN_CONFIG`，
而开发机上装着 norain 客户端、全局有 `NORAIN_CONFIG/HOME/STATE`，于是把用户真实的
`%APPDATA%\norain\cfg.toml` 写成了测试值（`example.test` / 24443 / 明文测试密码）。

- 影响面：只有磁盘上的配置文件。当时在跑的 sing-box 用的是内存里的旧配置，
  `business_code = 0`，出站仍是真实服务器，**没有换过线路**。
- 恢复：从 `%LOCALAPPDATA%\norain\backups` 的 11/29 备份还原 `[proxy]` 段（保留之后由
  自维持模块写入的 `dns.strategy`），并用真实 `sing-box check` 校验通过。
- 防复发：`tests/conftest.py` 现在在会话级把 `NORAIN_HOME/CONFIG/STATE/LOG` 指到临时目录；
  全量测试跑完真实 `cfg.toml` 的 SHA-256 不变。
