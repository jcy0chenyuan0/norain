# 0020 P2P 虚拟组网（Mesh LAN）—— 架构与 TUN / 非 TUN 路线

- 状态：**已接受**（2026-12-21，见「确认」；详细设计见
  [docs/reference/mesh-lan-design.md](../reference/mesh-lan-design.md)）
- 日期：2026-12-21
- 关联：0001（平台矩阵）、0002（sing-box 版本锁定）、0011（阻断）、0012（服务端监督）、
  0017（订阅）、0018（共存）、0019（VPN）

## 背景

用户要为《我的世界》局域网联机在 norain 客户端加 P2P 虚拟组网（mesh LAN）模块：复用现有
公网 `norain-server` 做信令 / 协调 / 中继兜底，组网成功后 UDP P2P 直连；虚拟网段
`10.66.0.0/24` 只走组网，其余流量继续走代理；Windows 优先；Python asyncio + cryptography；
先接受手动填 `房主虚拟IP:端口`，不做 UDP 广播自动发现。

## 选项

**数据面（TUN）**

| | 做法 | 结论 |
|---|---|---|
| A | 自建独立 TUN，路由表只加 `10.66.0.0/24`，与 sing-box TUN 并存 | 可行但有两个隐患：sing-box `auto_route` 会持续维护路由；组网 UDP 可能被 sing-box TUN 抓走 |
| A+ | A + sing-box TUN 加 `route_exclude_address: ["10.66.0.0/24"]`（1.14.4 已支持）+ 组网 UDP 绑定物理网卡 + mesh TUN 不装默认路由 | **推荐** |
| B | 改 sing-box 路由规则把虚拟网段导给组网进程 | **否决**：sing-box 没有把包交给外部进程的扩展点；fork 内核违反 ADR 0002 的版本锁定 |

**不依赖 TUN**：本地转发器模式（F）——`127.0.0.1:本地端口` 监听 → 加密隧道 → 对端虚拟
IP:端口；不需要管理员、不装驱动、不改路由/防火墙；代价是 MC 填 `127.0.0.1:端口`，v1 只覆盖
被转发的 TCP 端口，并要自己实现一条够用的可靠流。

**信令/中继**：服务端单个 UDP 端口（默认 `8445/udp`）同时承载信令、打洞协调、中继；**另有
HTTPS 回源通道**（v1 就要有）：复用现有 `[subscription]` 的 HTTPS 监听与 token 路径
（`/<token>/mesh/…`），POST 同步 RPC + GET 长轮询事件，消息同样用房间密钥 AEAD 包装；UDP
信令 2 次超时后切 HTTPS，UDP 恢复后切回。数据面与中继仍走 UDP（UDP 完全不通时 v1 不可用）。
房间由 `server.toml` 的 `[[mesh.rooms]]` 白名单 + 房间密钥鉴权。

**加密**：X25519 静态身份 + 临时 ECDH 握手，AES-256-GCM（`cryptography` 自带；XChaCha20
不在该库中，不引入新依赖）。缓存/身份用 DPAPI（Windows 当前用户）/ 0600 本地密钥加 AES-GCM。

## 建议

1. TUN 路线取 **A+**；**B 否决**。
2. **两种实现都做，先做非 TUN 转发器（F），再做 TUN（A+）**；默认 `mode = "auto"`
   （管理员且驱动可用 → TUN，否则转发）。
3. 数据面共用一套协议：IP 封包（TUN）与可靠流帧（F）都在同一加密会话/路径状态机之上；
   打洞失败切中继、周期性尝试升级回直连；服务器直连后只保留 60 秒心跳。
4. 仅 Linux 服务端需要实现 mesh 子模块；Linux 客户端也支持（先验证用），Windows 客户端优先。
5. 作为可选功能，默认关闭；配置、状态、防火墙、自启都沿用现有生命周期挂载点。

## 后果

- 新增：`src/norain_core/mesh_protocol.py`、`src/norain/mesh/*`、`src/norain_server/mesh.py`、
  `[mesh]` 客户端配置与 `[[mesh.rooms]]` 服务端配置、若干 CLI。
- 改动客户端 `generate.py`：仅当 `mesh.enabled` 时给 TUN 入站加 `route_exclude_address`、以及
  （可能）显式默认出口网卡；mesh 关闭时生成的 sing-box 配置逐字节不变。
- 需要管理员才能用 TUN 模式；非管理员走转发器模式。主机/访客的 MC 填法随模式不同。
- Windows 可能需要分发 `wintun.dll`；计划任务运行账户影响 DPAPI 作用域，需确认。

## 待验证

- 双 TUN 在 Windows `strict_route = true/false` 下的实际行为；`auto_detect_interface` 是否选错。
- 物理网卡绑定在 Windows（`IP_UNICAST_IF`）对 socket 出站的实际效果。
- 对称 NAT / 端口随机化下的打洞失败率与进中继耗时（需要真实环境）。
- 非 TUN 可靠流在 MC 联机下的重传/窗口参数是否够用。
- Wintun 许可证与安装包体积；DPAPI 在计划任务账户下的等价性。

## 需要用户确认

1. TUN 方案是否接受 **A+**（改 `generate.py` 加 `route_exclude_address` + 物理网卡绑定）；
   以及是否同意 **B 否决**。——已确认。
2. 是否接受 **先非 TUN、后 TUN** 的顺序与默认 `mode = "auto"`。——已确认。
3. 信令走 UDP 同端口（8445）是否接受；HTTPS 回源通道是否必须放进 v1。——已确认：两条都要，均在 v1。
4. 中继默认限速（每对每方向 2 Mbit/s、每房间 8 Mbit/s）与房间上限（默认 8 人）——待确认。
5. `wintun.dll` 分发方式；服务器房间密钥用 `file:`/`env:` 引用——待确认。

## 确认

- 2026-12-21，用户：TUN 路线 **A+**；实现顺序 **先非 TUN（F）后 TUN（A+）**，默认 `mode = "auto"`；
  信令 **UDP 同端口 + HTTPS 回源，两者都在 v1**。其余数值（中继限速、房间上限、wintun 分发）待定。

## 实现记录（0.2.9）

- 阶段 0–3 已实现：共享协议/密码学（`norain_core/mesh_*`）、客户端运行时与 CLI
  （`norain/mesh/*`、`norain mesh …`）、服务端 mesh 子模块（`norain_server/mesh.py` + 订阅监听
  上的 HTTPS 回源）、A+（独立 TUN 只承载 `10.66.0.0/24`、sing-box `route_exclude_address`、
  物理网卡自动绑定、MTU 1280 + MSS 1240）。
- 实现与设计的细节差异见设计文档第 15 节（HTTPS 路径带房间 id、observed_ip/candidates、
  UDP 主动推 peer 列表、应答方 eph 确定性派生、缓存 `local_port`、中继令牌复用与关闭、TUN
  设备实现细节）。
- 验证：pytest 49 项（协议 27 / 服务端 11 / 客户端运行时 3 / 转发器 1 / 守护进程集成 1 /
  TUN 6），全部通过；真实 Wintun / Linux TUN 设备、真实跨公网 NAT、真实 MC 客户端联机未验证。
