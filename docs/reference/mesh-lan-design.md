# norain mesh —— P2P 虚拟组网（Mesh LAN）设计文档

- 日期：2026-12-21
- 状态：**已确认、0.2.9 实现**（2026-12-21 方案 A+ / 先 F 后 A+ / UDP + HTTPS 回源；
  实现记录见第 15 节；ADR 见 [0020](../decisions/0020-mesh-lan.md)）
- 目标：给 norain 客户端加一个 `mesh` 模块，用于《我的世界》Java 版局域网联机；公网服务器
  （`norain-server`）只做信令 / 协调 / 中继兜底，组网成功后走 UDP P2P 直连。
- 关联：ADR 0001（平台矩阵）、0011（阻断）、0012（服务端监督）、0017（订阅）、0018（共存）、
  0019（VPN）

## 0. 范围与非目标

**做**

- IPv4 三层虚拟组网（overlay）：虚拟网段默认 `10.66.0.0/24`，每个节点一个虚拟 IP，房主默认
  `10.66.0.1`。虚拟 IP 只承载组网流量，**其余流量仍走 norain 现有代理**。
- 房间 / peer 表 / UDP 公网映射记录 / 打洞协调 / 中继兜底与限速 / 回源接口 / 鉴权。
- 两套数据面实现：**TUN 模式**（完整虚拟 IP，MC 直接填 `10.66.0.1:端口`）和**非 TUN 转发器模式**
  （本地端口转发，MC 填 `127.0.0.1:本地端口`，不需要管理员）。
- 加密缓存 + 冷启动：开机自启 → 读缓存 → 探测 peer → 失败回源服务器。
- 服务端 mesh 子模块：默认关闭的可选功能，配置段 + CLI + 状态 + 防火墙端口。
- Windows 优先（客户端），Linux 同样支持（客户端与服务端）。

**不做（v1）**

- Minecraft 的 UDP 广播 / 组播自动发现（`224.0.0.0/4` 等）——按约束手动填 `房主虚拟IP:端口`。
  二层桥接、ARP、广播转发都只在「可选的后续」里出现。
- 虚拟 IPv6；多房间漫游；移动端（norain 本身没有移动端客户端）；通用游戏加速。
- 把信令做成公网开放服务：房间必须由服务器管理员在 `server.toml` 里显式配置白名单。
- 自己实现拥塞控制到 QUIC 水平：非 TUN 模式的可靠流只做到「够 MC 用」的窗口重传。

## 1. 架构

```
每台参加组网的机器（norain 客户端，Windows/Linux）
┌─────────────────────────────────────────────────────────────────────┐
│ control / maintain（现有生命周期）                                    │
│  └─ mesh 模块（独立线程里跑 asyncio loop）                             │
│      ┌───────────┐ ┌──────────────┐ ┌───────────────┐                │
│      │ signaling │ │ path/peer FSM│ │ crypto/session│                │
│      └─────┬─────┘ └──────┬───────┘ └───────┬───────┘                │
│      ┌─────┴─────┐ ┌──────┴───────┐ ┌───────┴───────┐                │
│      │ cache     │ │ overlay 虚拟IP│ │ tun / forward │                │
│      └───────────┘ └──────────────┘ └───────────────┘                │
└───────┬─────────────────────────────────────────┬───────────────────┘
        │ UDP（绑定物理网卡，不被 sing-box TUN 捕获）      │ 10.66.0.0/24（mesh TUN）
        ▼                                         ▼ 或 127.0.0.1:本地端口（转发器）
   peer 公网地址（P2P 直连，加密）              我的世界 / 其他应用
        │
        ▼ 打洞失败时
norain-server 公网（UDP 单端口，默认 8445）
┌──────────────────────────────────────────────────────────────┐
│ mesh 子模块：房间表 / peer 表 / 观察到的公网映射 / 打洞通知 /     │
│ 中继令牌 + 转发 + 令牌桶限速 / 心跳超时 / 回源接口 / 房间密钥鉴权  │
└──────────────────────────────────────────────────────────────┘
```

- **两条信令通道（v1 都要有）**：
  - **UDP 主通道**：和打洞、中继共用服务端一个 UDP 端口（默认 `8445/udp`）。服务器本来就要看到
    客户端的 UDP 源地址才能给出公网映射；客户端只需要一个出站 UDP socket。消息见 3.5。
  - **HTTPS 回源通道**：复用现有 `[subscription]` 的 HTTPS 监听和 token 路径（`/<token>/mesh/…`），
    做 JSON 长轮询，承载同样的逻辑消息（JOIN/LOOKUP/HEARTBEAT/PUNCH_NOTIFY/RELAY_OPEN）。客户端
    `[mesh] https_fallback` 配成 `https://域名:端口/<token>/mesh`；留空表示只用 UDP。消息一律
    用房间密钥 AEAD 包装，token 只做传输层门禁。客户端在 UDP 信令 2 次超时（≈3 秒）后切到
    HTTPS，之后每 60 秒探一次 UDP，通了就切回。**数据面与中继仍走 UDP**——如果客户端到公网
    的 UDP 完全不通（连服务器和 peer 都发不出去），v1 的组网不可用，只能等后续 TCP 中继。
- 房间由服务器配置：`[[mesh.rooms]] id, key_ref, max_peers, relay, relay_kbps`。房间 `id`
  是 128 位随机串（不可枚举），客户端用房间密钥做鉴权。

## 2. TUN 与非 TUN：方案评估与推荐

### 2.1 约束事实（已核对）

| 项 | 现状 |
|---|---|
| norain 客户端 TUN | 由 sing-box 1.14.4 的 `tun` 入站管理：`interface_name=norain0`、`address=["172.19.0.1/30", …]`、`mtu=9000`、`auto_route=true`、`strict_route=true`（默认）、`route.auto_detect_interface=true` |
| sing-box TUN 能力 | 1.14.4 支持 `route_address` / `route_exclude_address`（1.10 起），可以把某个网段排除在代理接管之外；**没有**把包交给外部进程的扩展点 |
| 版本锁定 | sing-box 锁 1.14.4（ADR 0002），不为组网改内核 |
| 已有地址段 | TUN `172.19.0.0/30`、fake-ip `198.18.0.0/15`（默认关闭）、WARP、用户 LAN——组网网段必须不与它们冲突 |

### 2.2 四种做法

| | 做法 | 优点 | 问题 |
|---|---|---|---|
| **A** | 组网自建独立 TUN，路由表只加 `10.66.0.0/24` | 虚拟 IP 真实可用，任何应用/协议都行；不用改 sing-box | 第二个 TUN 与 sing-box TUN 共存：sing-box 的 `auto_route` 会反复维护路由；Windows `strict_route` 的多宿主行为；组网自己的 UDP 可能被 sing-box TUN 抓走；网卡/残留清理 |
| **A+** | A，且（1）sing-box 生成的 TUN 配置加 `route_exclude_address: ["10.66.0.0/24"]`；（2）组网 UDP socket 绑定物理网卡；（3）mesh TUN 永不装默认路由 | 路由归属清晰：10.66.0.0/24 只有 mesh TUN 一条路；代理完全不管这个网段；其余配置逐字节不变（mesh 关时生成的 sing-box 配置与现在一致） | 客户端 `generate.py` 要感知 `[mesh]`；仍需验证 `strict_route=true` 下第二个 TUN 的 Windows 行为 |
| **B** | 改造 sing-box 路由规则，把虚拟网段导给组网进程 | 理论上只有一个 TUN | **sing-box 没有「把包交给外部进程」的出站/动作**：要么 fork sing-box 加自定义协议（违反版本锁定），要么在 Linux 上做策略路由塞进第二个 TUN（绕回 A，且 Windows 没有等价物）。不推荐 |
| **F** | 不建 TUN：本地转发器（`127.0.0.1:端口` → 加密隧道 → 对端虚拟 IP:端口） | 不需要管理员、不装驱动、不改任何路由、不和 TUN/代理冲突；主机侧代理连 `127.0.0.1:MC端口`，绕过 Windows 防火墙 | MC 要填 `127.0.0.1:本地端口` 而不是 `房主虚拟IP:端口`；只覆盖被转发的端口（v1 先 TCP）；需要自己实现一条可靠的流协议 |

### 2.3 推荐

1. **TUN 路线选 A+**（A + `route_exclude_address` + 物理网卡绑定 + mesh TUN 无默认路由）。
   B 否决（理由见上）。A+ 对现有代码的唯一侵入点是 `src/norain/generate.py`：`cfg.mesh.enabled`
   时给 TUN 入站加 `route_exclude_address`，`mesh` 关闭时生成结果与现在完全一致。
2. **总路线：两套都做，先做非 TUN（F），再做 TUN（A+）**。默认 `mode = "auto"`：
   管理员 + TUN 驱动可用 → A+；否则 F。原因：F 没有管理员权限、没有驱动、没有路由/防火墙
   风险，是验证协议、打洞、中继、缓存最快的一条路；TUN 的共存风险单独放到阶段 3 集中验证。
3. **数据面只有一套**：IP 封包（TUN）与可靠流帧（F）放在同一个加密会话/路径状态机之上，
   二者共享外层包格式、握手、打洞、中继、缓存。

### 2.4 TUN 共存的具体风险（阶段 3 逐条验证）

1. **路由互相覆盖**：sing-box `auto_route` 在网络变化时会重加路由；mesh TUN 的 `/24` 虽然
   更长前缀优先，但两个 TUN 仍可能互相影响。A+ 用 `route_exclude_address` 从根上分开，
   并监听路由表，发现 `/24` 被改走就告警/重装。
2. **`strict_route = true`（norain 默认）**：sing-box 文档说 Windows 下会让「不支持的网段不可达」
   并阻止多宿主 DNS 泄漏；可能影响第二个 TUN 的流量。必须测 `strict_route` 开/关两种情况，
   给出建议（必要时在 `[mesh]` 文档里说明需配合调整，但不静默改用户配置）。
3. **`route.auto_detect_interface` 选错网卡**：sing-box 出站自动绑定默认路由网卡；mesh TUN
   不装默认路由，正常不会选它，但要实测；必要时在 mesh 启用时为 sing-box 写
   `route.default_interface` 为物理网卡。
4. **组网 UDP 被代理 TUN 抓走**：mesh 的传输 socket 必须绑定物理网卡（Windows `IP_UNICAST_IF`，
   Linux `SO_BINDTODEVICE`），否则打洞看到的公网映射会变成代理出口，直连失效。绑定失败时
   自动降级为「把 norain 进程加入 `[compat] direct_processes`」并告警。
5. **Windows 防火墙**：入站 UDP（对端直连包）和主机 MC 被入站（TUN 模式）都可能被拦；
   TUN 模式安装时需要为 norain 加 UDP 放行规则；MC 主机侧可能弹出防火墙提示。F 模式主机侧
   只连 `127.0.0.1`，没有这个问题。
6. **MTU / MSS**：sing-box TUN 是 9000，mesh TUN 固定 1280；虚拟网段上 TCP SYN 的 MSS 在
   mesh TUN 出方向改写为 `1280 − 40 = 1240`（IPv4）并重算校验和，防 PMTU 黑洞。
   F 模式在本地终结 TCP，天然没有 MSS 问题。
7. **网段冲突**：`10.66.0.0/24` 与用户 LAN / Docker / 其他 VPN 冲突时拒绝启用并提示改
   `virtual_subnet`；配置校验阶段就检查与 `tun.address`、fake-ip 段、本机网卡网段不重叠。
8. **崩溃残留**：进程被强杀后 mesh TUN 适配器/路由可能残留；启动时幂等清理（按接口名删
   残留路由/适配器），并受自维持/看门狗重启保护。
9. **Wintun**：Windows 的 TUN 需要签名驱动 `wintun.dll`；要决定随安装包分发还是首次下载，
   以及架构匹配（amd64/arm64）；许可证与安装体积待确认（见 ADR 待确认项）。
10. **DPAPI 作用域**：norain 的计划任务若以 SYSTEM 跑，缓存/身份密钥用当前用户 DPAPI 包装就会
    解不开。需要固定运行账户（建议以登录用户运行，和现有计划任务一致），作用域写进文档。

## 3. 数据面与包格式（共享：`src/norain_core/mesh_protocol.py`）

### 3.1 地址与 MTU

- 虚拟网段：默认 `10.66.0.0/24`（可配 `virtual_subnet`）；主机位 `.1` 默认给房主，`.2–.254`
  由服务器在 JOIN 时分配（先到先得，按 `node_id` 绑定，心跳超时释放）。
- 虚拟 MTU：**1280**（IPv4）。外层开销：UDP/IP 28~48 + mesh 头 24 + AEAD tag 16 = 68~88 字节，
  外层最大 1348~1368 字节，小于常见 1492/1500 外层 MTU。
- 协议族：仅 IPv4 虚拟地址；外层传输 IPv4/IPv6 均可（socket 双栈，服务器地址解析后选）。

### 3.2 端到端数据帧（peer ↔ peer，直连或被中继时内容不变）

```
 0   2   magic = 0x4E 0x4D ("NM")
 2   1   version = 1
 3   1   type
 4   8   session_id  (发起方随机，u64)
 12  8   counter     (每个方向从 1 递增，u64)
 20  1   flags
 21  3   reserved = 0
 24  N   ciphertext  (AES-256-GCM，末尾 16 字节 tag；AAD = 头 24 字节)
```

- nonce（12 字节）= `dir_tag(4) || counter(8)`；`dir_tag` 由会话密钥派生时区分方向
  （发起方→应答方 = 1，反向 = 2），保证同一方向 nonce 绝不重复；counter 接近 2^32 或会话
  满 1 小时重新握手（MC 流量远到不了）。
- 类型：`0x01 PUNCH`、`0x02 PUNCH_ACK`、`0x03 HELLO`、`0x04 HELLO_ACK`、`0x05 DATA`、
  `0x06 KEEPALIVE`、`0x07 CLOSE`、`0x10` 起保留；`0x20` 起是「客户端 ↔ 服务器」的中继
  包装与信令（见 3.5）。
- `DATA` 明文载荷：`[proto(1) | body]`：`0x04` = 一个完整 IPv4 包（≤1280 字节）；
  `0x10` = 可靠流帧（仅 F 模式）。
- 抗重放：每会话每方向维护 1024 位滑动窗口；counter 不大于窗口最高值且未见过才接受；重复/过旧丢弃。
- `KEEPALIVE`：加密的空载荷（可带 4 字节 ping 时间戳用于 RTT）；直连路径每 20 秒发一次维持
  NAT 映射，也是路径死亡检测的依据。

### 3.3 握手与密钥

- 身份：每个节点一对 X25519 静态密钥；`node_id = base32(SHA-256(pubkey))[:12]`。服务器在
  JOIN 时校验 `node_id` 与公钥一致，并把公钥分发给房间内 peer。
- `PUNCH` / `PUNCH_ACK`：24 字节头（`session_id` 为发起方随机值、counter=0）+ 8 字节发送方
  node_id + 8 字节接收方 node_id + 8 字节 challenge + 16 字节 HMAC-SHA256（密钥由房间密钥
  派生）。收到 `PUNCH` 回 `PUNCH_ACK`（原 challenge）；双方都收到对方的包即确认该候选端点
  可达。没有房间密钥的扫描者无法触发有效会话。
- `HELLO` / `HELLO_ACK`：
  - 发起方发 `HELLO`：header（session_id, counter=0）+ `eph_pub(32)` + AEAD(K0, {initiator
    node_id, responder node_id, session_id, timestamp})；`K0 = HKDF-SHA256(X25519(static_i,
    static_r), salt=session_id, info="norain-mesh/v1/handshake")`。这证明双方身份（只有这两把
    静态密钥能算出 K0）。
  - 应答方回 `HELLO_ACK`：`eph_pub(32)` + AEAD(K0, {session_id, timestamp, 发起方 eph 的哈希})。
  - 会话密钥：`IKM = X25519(eph_i, eph_r) || X25519(static_i, static_r)`，
    `K = HKDF-SHA256(IKM, salt=session_id, info="norain-mesh/v1/session")`，再派生
    `K_i2r` / `K_r2i` 两把 AES-256-GCM 密钥。临时密钥提供前向保密，静态对提供双向认证。
  - 握手包时间戳 ±120 秒内才接受，防重放；重复 `HELLO` 用同一 session_id 幂等回 ACK。
- **算法选择**：AES-256-GCM（`cryptography` 自带、有硬件加速）。约束里提到的
  XChaCha20-Poly1305 不在 `cryptography` 里（要额外引入 PyNaCl/libsodium），不采用；如果以后
  真的要 XChaCha，作为单独的配置项并引入可选依赖。

### 3.4 中继（peer → server → peer）

- 直连失败后，客户端向服务器发 `RELAY_OPEN`（用信令密钥加密）：请求与某 peer 建中继。
  服务器为这一对分配两个随机 8 字节令牌（A→B、B→A），有效期 600 秒（有数据或心跳续期），
  并通知对端。
- 中继数据包（客户端 ↔ 服务器）：`magic(2) "NM" | ver(1) | type=0x20 | token(8)` = 12 字节
  + **原始端到端帧**（3.2 节那一整块，服务器不解密）。服务器按令牌找到去向，转发给对端最近
  一次合法包的源地址。
- 限速：每方向令牌桶，默认 **256 KB/s（≈2 Mbit/s），突发 128 KB**；每个房间合计 1 MB/s
  （≈8 Mbit/s）；每 peer 同时最多 4 个中继会话；超出丢弃并可回 `RELAY_THROTTLE`。数值可配。
- 服务器只看到：令牌、包大小、时间——看不到明文（端到端密钥只有两个 peer 有）。

### 3.5 信令（客户端 ↔ 服务器，同一 UDP 端口）

帧格式与 3.2 相同的外层头，type 0x30 起，载荷用会话/房间密钥 AEAD 加密（房间密钥派生
`K_sig = HKDF(room_key, info="norain-mesh/v1/signaling")`，随机 96 位 nonce 前缀 + 64 位计数器，
服务器保留最近 256 个 nonce 防重放）：

| 类型 | 方向 | 内容 |
|---|---|---|
| `0x30 JOIN` | C→S | room_id、node_id、pubkey、期望虚拟 IP（可空）、capabilities、nonce、timestamp |
| `0x31 JOIN_OK` | S→C | epoch、分配到的虚拟 IP、房间设置（relay 开关/限速）、peer 列表（node_id、虚拟 IP、公钥、最近观察到的端点、是否在线）、服务器时间 |
| `0x32 HEARTBEAT` | C→S | room_epoch、peer 列表版本 |
| `0x33 HEARTBEAT_OK` | S→C | 无变化为空；有变化带增量（peer 上下线/端点变化） |
| `0x34 LOOKUP` | C→S | 显式回源查最新 peer 表（缓存探测失败时） |
| `0x35 PUNCH_NOTIFY` | S→C | 对端 node_id + 候选端点列表（公网映射、其缓存端点）+ ticket（8 字节、30 秒过期，PUNCH 包带上） |
| `0x36 RELAY_OPEN` | C→S | 对端 node_id、session_id、当前直连尝试次数 |
| `0x37 RELAY_OPEN_OK` | S→C | 本地令牌、对端令牌、有效期、限速值 |
| `0x38 RELAY_CLOSE` | C→S | 令牌 |
| `0x3F ERROR` | S→C | 错误码（房间不存在/密钥错/房间满/限速/过期） |

- 服务器观察源地址：任何通过鉴权的 JOIN/HEARTBEAT 都刷新该 peer 的 `observed_endpoint`
  （源 IP:UDP 端口），记录时间；TTL 90 秒。180 秒无心跳判下线（3 个 60 秒周期）。
- **直连建立后服务器只保留低频心跳**：客户端 60 秒一次 `HEARTBEAT`（带 peer 列表版本，无变化
  时响应为空，约 100 字节）；不做每秒保活、不转发数据。
- 加入/回源失败：指数退避 2 → 4 → 8 → … → 最大 60 秒；服务器不可达不影响已建立的直连路径。
- 信令重传：UDP 上 1 秒未响应重发，最多 3 次（JOIN/LOOKUP/PUNCH_NOTIFY 的响应），仍失败按退避。

### 3.6 HTTPS 回源通道（v1）

挂在服务端现有 `[subscription]` 的 HTTPS 监听上（`tls = false` 时是明文 HTTP；`[subscription]`
没启用时该通道不可用，`vpn`/`mesh` 的 `status` 要明说）。鉴权：路径里的订阅 token 是传输
门禁；消息内容仍用房间密钥派生的 `K_sig` AEAD 包装（与 UDP 信令同一个信封格式），所以
`room_id`、node_id、时间戳、nonce 的校验逻辑完全复用。

| 端点 | 方法 | 用途 |
|---|---|---|
| `/<token>/mesh/rpc` | POST | 同步请求/响应：JOIN、LOOKUP、HEARTBEAT、RELAY_OPEN、RELAY_CLOSE、RELAY_THROTTLE 等。请求/响应体都是 3.5 的 AEAD 信封（base64 或 `application/octet-stream`） |
| `/<token>/mesh/events?since=<cursor>&wait=25` | GET（长轮询） | 服务器推送：`PUNCH_NOTIFY`、peer 上下线、端点变化、`RELAY_OPEN_OK`。无事件时最多挂 25 秒，超时返回空 + 最新 cursor；客户端立即重连 |

- 服务器端：`src/norain_server/mesh_http.py` 提供 `handle(path, method, body, query)`，由
  `subscription.Server` 的 `route()` 把 `/<token>/mesh/...` 分流进去；每个房间一个事件队列
  （每 peer 一个 deque，有上限，满了丢最旧并置「需要全量刷新」）。
- 客户端：`mesh/http_fallback.py`（优先用 `urllib.request`/`http.client`，不新增依赖；长轮询
  放独立线程/asyncio executor，避免阻塞 UDP 事件循环）。
- 切换：UDP 上 JOIN/LOOKUP 两次超时（≈3 秒）→ 若配了 `https_fallback` 则切 HTTPS；HTTPS 失败
  继续按 3.5 退避重试 UDP；HTTPS 期间客户端仍用 UDP 发 `ENDPOINT_PROBE`（type `0x39`，见下），
  每 60 秒一次，成功即回切 UDP 并退出长轮询。
- **公网映射的获取**：UDP 信令不通时服务器看不到客户端的 UDP 映射。此时：
  1. 客户端在 UDP 上每 30 秒发 `ENDPOINT_PROBE`（`0x39`，带 node_id + room、AEAD 包在 K_sig 下），
     服务器回 `ENDPOINT_REPORT`（`0x3A`，告知观察到的公网 ip:port）；只要能到达，映射照常刷新。
  2. 到不了的话，候选端点来自：客户端自报的公网 IP（HTTPS 源地址）+ 本地 UDP 端口、缓存里的
     旧端点、以及「peer 反射」——双方互相向对方候选发 PUNCH，对方用看到的源地址回包，等价于
     ICE 的 peer-reflexive candidate（候选里带 `prflx` 标记，只在收到包后加入）。
  3. 两条都失败 → 走 `RELAY_OPEN`（HTTPS 可发），中继数据包仍走 UDP（到服务器 8445 端口）；
     若 UDP 到服务器完全不通则报 `mesh.unreachable`（v1 不提供 TCP 中继）。
- 同一个 peer 的协议状态机（第 4 节）不区分信令来自 UDP 还是 HTTPS：`signaling.py` 对上层暴露
  `send(msg)` / `events()`，底层自动选当前可用通道并去重（同一 `session_id+nonce` 只处理一次）。

## 4. 打洞与中继状态机（每个 peer 一份）

状态：`IDLE` → `CACHE_PROBE` → `PUNCHING` → `HANDSHAKING` → `DIRECT` ⇄ `PUNCHING`；
失败分支 `PUNCHING → RELAY_PENDING → RELAY`；`RELAY` 后台定期尝试升级回 `DIRECT`；
异常 → `BACKOFF` → `LOOKUP`。

| 状态 | 进入时动作 | 计时器/超时 | 离开条件 |
|---|---|---|---|
| `CACHE_PROBE` | 读取加密缓存中的该 peer 端点，发 PUNCH 探测（并行，最多 2 个端点） | 1.5 秒 | 收到 PUNCH_ACK → `HANDSHAKING`；超时 → `LOOKUP` |
| `LOOKUP` | 确保已 `JOIN`；发 `LOOKUP` 取最新 peer 表；更新缓存 | 1 秒重传 ×3 | 拿到端点 → `PUNCHING`；服务器说 peer 离线 → `IDLE`（保留心跳发现） |
| `PUNCHING` | 向候选端点（服务器观察到的 + 缓存 + 静态配置）每 200 毫秒发 PUNCH；同步发 `HELLO` 尝试；服务器已把双方端点通过 `PUNCH_NOTIFY` 推给对方 | 一轮 8 秒，最多 2 轮 | 收到对端 PUNCH/PUNCH_ACK → `HANDSHAKING`；两轮失败 → `RELAY_PENDING`（`relay="never"` 时 → `BACKOFF`） |
| `HANDSHAKING` | 完成 HELLO/HELLO_ACK，派生会话密钥 | 3 秒 | 成功 → `DIRECT`；失败 → 下一轮 `PUNCHING` |
| `DIRECT` | 直连收发数据；每 20 秒 KEEPALIVE；每 5 秒记 RTT/丢包 | 45 秒无有效包（≈3 次保活丢失） | 超时 → `PUNCHING`（1 轮快速重打，4 秒） |
| `RELAY_PENDING` | 发 `RELAY_OPEN`，等对端与服务器就绪 | 5 秒 | `RELAY_OPEN_OK` → `RELAY`；失败 → `BACKOFF` |
| `RELAY` | 经服务器令牌转发；每 60 秒可续期；后台每 120 秒对直连端点发 1 次 PUNCH 探测 | 重打探测 2 秒 | 探测成功且握手通过 → `DIRECT`（同一会话密钥，仅切换路径；日志 `mesh.path_upgraded`）；relay 令牌失效且续期失败 → `RELAY_PENDING` |
| `BACKOFF` | 退避后回 `LOOKUP`；期间不阻塞其他 peer | 5 → 10 → 20 → 40 → 60 秒 | 到点 → `LOOKUP`；peer 离开房间 → `IDLE` |
| `IDLE` | 等待服务器心跳里的 peer 上线事件或本地主动 `mesh ping/connect` | — | 收到 peer 上线/用户主动 → `LOOKUP` |

- **推荐路径优先级**：`DIRECT > RELAY`；`relay = "never"` 时永远不申请中继（失败就退避重试
  直连），`relay = "always"` 跳过打洞（调试用），默认 `auto`。
- 服务器侧对应的会话表：`(room, peerA, peerB, session_id) → {direct_ok, relay token A/B,
  token_expiry, last_seen}`；即使直连成功，服务器也不知道（不参与数据面），只在 `mesh status`
  里由客户端自报。
- 对称 NAT / 端口随机化：不专门做 NAT 类型探测（v1）；表现为打洞两轮失败 → 中继；后续在阶段 4
  用服务器两个端口回显源端口是否守恒来判断并提前转中继。

## 5. 加密缓存格式与失效逻辑

目录：Windows `%LOCALAPPDATA%\norain\mesh\`；Linux `~/.local/state/norain/mesh/`。

### 5.1 文件

| 文件 | 内容 |
|---|---|
| `identity.bin` | X25519 私钥（32 字节）+ 公钥 + 创建时间；用数据密钥 AES-256-GCM 加密；首次启动生成 |
| `key.dpapi`（Windows） / `key`（Linux 0600） | 32 字节随机数据密钥：Windows 用 `CryptProtectData`（当前用户作用域）；Linux 0600 文件（有 libsecret 则优先） |
| `cache.bin` | 加密的 peer/端点缓存（见下） |
| `vpn` 无关 | 不混用 VPN/订阅的状态文件 |

### 5.2 `cache.bin`

```
 0   4   magic "NMRC"
 4   1   version = 1
 5   1   cipher = 1 (AES-256-GCM)
 6   2   reserved
 8   8   created_at (unix 秒)
 16  8   expires_at (unix 秒)
 24  12  nonce
 36  4   ciphertext 长度
 40  N   ciphertext
 40+N 16 tag
AAD = 前 40 字节
```

明文（紧凑 JSON，UTF-8）：

```json
{
  "v": 1,
  "server": "47.0.0.1:8445",
  "room_id": "9f2c…(32 hex)",
  "room_epoch": 7,
  "self": {"node_id": "k3x…", "virtual_ip": "10.66.0.3"},
  "peers": [
    {"node_id": "ab…", "pubkey": "base64(32B)", "virtual_ip": "10.66.0.1",
     "host": true,
     "endpoints": ["203.0.113.5:51820"], "last_ok": 1766400000, "rtt_ms": 23}
  ],
  "updated_at": 1766400000
}
```

- 写盘：先写临时文件再原子替换，权限 0600；内容不进日志；`cache show` 只解密并列字段，
  不打印密钥。
- 加密密钥都用数据密钥；数据密钥本身由 DPAPI/0600 文件保护，`identity.bin` 与 `cache.bin`
  共用它（不直接相信 DPAPI 的长 blob 语义）。

### 5.3 失效与探测规则

| 情况 | 处理 |
|---|---|
| 文件不存在 | 空缓存（正常首次） |
| magic/version/cipher 不符 | 丢弃并重写；记 warning |
| AEAD 认证失败（被改/密钥换了） | 丢弃并重写；不尝试恢复 |
| `created_at > now + 300` 或 `expires_at < now` | 丢弃 |
| `server` / `room_id` 与当前配置不一致 | 丢弃 peers（保留 identity），重新 JOIN |
| 服务器返回的 `room_epoch` 与缓存不同 | 丢弃 peers（房间重建/服务器重启） |
| 端点条目 `now − last_ok > endpoint_ttl`（默认 600 秒） | 不用于 `CACHE_PROBE`，直接 `LOOKUP` |
| 缓存探测握手失败 | 删该端点；同一 peer 连续 2 次失败 → `LOOKUP` |
| 同一 `node_id` 的公钥变了 / 同一虚拟 IP 换了一把公钥 | 删该 peer；记安全警告；以服务器为准 |
| 服务器分配的虚拟 IP 与缓存不同 | 更新 `self.virtual_ip`，清 peers 的旧路由映射 |
| 用户 `mesh leave` / 换房间 | 删除 `cache.bin`（`identity.bin` 保留） |
| 正常 stop（非崩溃） | 保留缓存，并写入最近成功的端点（下次冷启动快速直连） |
| 虚拟 IP 冲突（两个 peer 声称同 IP） | 丢弃 peers、重新 `JOIN` 让服务器重分 |
| 配置的 `virtual_subnet` 变了 | 整个 `cache.bin` 作废 |

- `expires_at` 默认 = `created_at + 24 小时`（可配 `cache_ttl`，上限 7 天）；`cache.bin` 过期
  但 identity 仍可用，只是冷启动走 `LOOKUP`。
- 缓存写入时机：JOIN/LOOKUP 成功、任一 peer 的直连端点确认或切换、peer 上线/下线、每 5 分钟
  定期重写一次；写入去抖（≤ 1 次/10 秒），原子替换。

## 6. 冷启动（约束 4 的落地顺序）

```
norain boot --autostart / 计划任务启动 norain
  └─ control 启动，mesh.enabled?
       ├─ 否：跳过，零副作用
       └─ 是：
          1. 读 identity（缺则生成）与数据密钥（DPAPI/0600）→ 解 cache.bin（失败按 5.3 处理）
          2. 建 UDP socket 并绑定物理网卡（IP_UNICAST_IF / SO_BINDTODEVICE）
          3. 按 mode 建数据面：F 起本地转发监听；A+ 建 mesh TUN + 只加 10.66.0.0/24 路由
             （失败：记录原因，mode=auto 自动降级到 F；mode=tun 明确报错）
          4. 对缓存里未过期的 peer 并发 CACHE_PROBE（上限 4 个并发，总预算 1.5 秒）
          5. 探测失败的 peer / 无缓存：UDP JOIN → LOOKUP → PUNCHING → HANDSHAKING → DIRECT
          6. 进稳态：peer 直连 KEEPALIVE 20s + 服务器 HEARTBEAT 60s；把结果写回缓存
```

- 启动顺序与代理的关系：mesh 模块在 norain 控制进程启动后并行起；**不等待**代理就绪
  （代理失败/阻断模式下 mesh 也可以独立工作——它不依赖代理）。配置校验阶段检查虚拟网段
  与 TUN/fake-ip/本机网段不冲突。
- 安全模式（`app.mode = safe`）不注册开机自启 → mesh 自然不跟着自启（与代理一致）。
- 开机后服务器不可达：用缓存能连上的 peer 直接通；服务器回源只影响新 peer 发现，按 3.5 退避。

## 7. 服务端 mesh 子模块

配置（`server.toml`，默认关闭，可选功能）：

```toml
[mesh]
enabled = false
listen = "::"
port = 8445                    # UDP；信令、打洞协调、中继共用一个端口
heartbeat_timeout_seconds = 180
max_peers_per_room = 8
relay_enabled = true
relay_kbps_per_pair = 2048     # 每对 peer 每方向
relay_kbps_per_room = 8192
state_file = ""                # 留空 = <state>/mesh-rooms.json（房间 epoch / 虚拟 IP 绑定）

[[mesh.rooms]]
id = "9f2c…"                   # 16 字节随机 hex，不可枚举
key_ref = "file:/etc/norain-server/secrets/mesh-mc"
max_peers = 8
relay = true
```

- 状态文件：房间 epoch、node_id→虚拟 IP 绑定、已知公钥（用于「公钥变了」检测）；掉电/重启后
  epoch+1 让客户端缓存失效重查；peer 在线状态不持久化。
- 数据结构：`rooms[room_id] = {key, epoch, peers{node_id: Peer}, relay_sessions, buckets}`；
  `Peer = {node_id, pubkey, virtual_ip, observed_endpoint, endpoint_seen_at, last_heartbeat,
  candidates, state}`。
- 鉴权：JOIN 用房间密钥派生密钥 AEAD + 常量时间比较；`node_id == base32(SHA256(pubkey))[:12]`；
  每 IP 限制 JOIN 频率（如 5 次/10 秒）与信令包速率（如 100 pps）；房间满/未知返回 `ERROR`。
- 中继：令牌表 `(token → (room, from, to, session, expiry, bucket))`；每包扣令牌桶；过期/超额
  丢弃；`relay_enabled = false` 或房间关闭中继时拒绝 `RELAY_OPEN`。
- 生命周期：随 `norain-server` 守护进程启停（与订阅服务同样的挂载点：`runner.run_foreground`
  启、退出停；`reload` 重建；端口进 `firewall_ports`）；`status` 增加 `mesh` 段（房间数、在线
  peer 数、中继会话数、转发字节）；`norain-server mesh status|rooms|peers|relay` 只读查询。
- 实现形态：`src/norain_server/mesh.py`，独立线程跑 asyncio（`loop.run_forever`），异常不拖垮
  sing-box；`src/norain_server/mesh_http.py` 提供 HTTPS 回源端点，由订阅监听按照 3.6 节分流；
  `src/norain_core/mesh_protocol.py` 放共享帧格式与常量（客户端/服务端共用）。

## 8. 客户端模块划分

```
src/norain/mesh/
  __init__.py
  service.py      MeshService：asyncio 线程的启停、与 control/maintain/status/check 的对接
  identity.py     静态密钥、node_id、数据密钥（DPAPI / 本地 0600）
  crypto.py       X25519、HKDF、AES-GCM、握手、会话密钥、重放窗口
  cache.py        cache.bin 读写、失效规则、去抖写盘
  transport.py    物理网卡绑定的 UDP socket（Windows IP_UNICAST_IF / Linux SO_BINDTODEVICE）、收发循环
  signaling.py    JOIN/LOOKUP/HEARTBEAT/PUNCH_NOTIFY/RELAY_OPEN，重传与退避、UDP↔HTTPS 切换
  http_fallback.py HTTPS 回源：POST rpc + GET 长轮询（复用订阅 token 路径，不新增依赖）
  peer.py         每个 peer 的状态机（第 4 节）、候选端点、RTT/丢包、路径切换
  overlay.py      虚拟 IP ↔ node_id 表、虚拟网段校验、把 DATA 分给 tun 或 forward
  tun.py          Windows：wintun.dll 适配器；Linux：/dev/net/tun；只加 10.66.0.0/24 路由、
                  MTU 1280、TCP SYN MSS 改写（1240）、退出清理、启动幂等清理残留
  forward.py      本地 TCP 监听 → 可靠流帧 → 对端 127.0.0.1:目标端口；UDP 转发留到阶段 4
  stream.py       F 模式的最小可靠流：stream_id、seq/ack、窗口 64 帧、RTO 200ms–2s、重传、FIN/RST
```

- 配置（`cfg.toml`，默认关闭，可选功能）：

```toml
[mesh]
enabled = false
room = "mc"                       # 对应服务器 [[mesh.rooms]] 的 id
room_key_ref = "file:C:/.../mesh-room.key"
server = ""                       # 留空 = proxy.server
port = 8445
node_name = "desktop"
virtual_subnet = "10.66.0.0/24"
virtual_ip = ""                   # 留空由服务器分配；房主写 10.66.0.1
mode = "auto"                     # auto（管理员→tun，否则→forward）/ tun / forward
https_fallback = ""               # 可选：https://域名:端口/<订阅token>/mesh；留空只用 UDP 信令
tun_name = "norain-mesh"
mtu = 1280
mss_clamp = true
relay = "auto"                    # auto / never / always
heartbeat_seconds = 60
keepalive_seconds = 20
cache_ttl_seconds = 86400
endpoint_ttl_seconds = 600
[[mesh.forwards]]                 # F 模式；host 放一个静态端点或运行时 norain mesh share <端口>
local_port = 25566
peer = "10.66.0.1"
port = 54321
proto = "tcp"
```

- CLI：`norain mesh status`（房间、自身虚拟 IP、各 peer：路径 direct/relay、RTT、最近握手/切换
  时间、中继字节）、`norain mesh peers`、`norain mesh ping <虚拟IP>`、`norain mesh share <端口>`
  （打印 `10.66.0.1:<端口>` 与 F 模式的 `127.0.0.1:<本地端口>`；TUN 模式只打印，F 模式按需
  加临时转发）、`norain mesh cache show|clear`、`norain mesh test`（诊断步骤：缓存→绑定→JOIN→
  PUNCH→HANDSHAKE→DIRECT/RELAY）。TUN/forward 两种模式在 `status` 和 `check` 里明确标出。
- `norain status -t` / `norain check` 增加 mesh 模块状态与一步只读检查（启用时）。
- 日志事件：`mesh.started/stopped`、`mesh.cache_loaded/cache_invalid`、`mesh.joined`、
  `mesh.peer_state`（状态迁移）、`mesh.path_direct/relay/upgraded`、`mesh.relay_limited`、
  `mesh.tun_failed`、`mesh.bound_iface`。不记密钥、房间密钥、payload。

## 9. MC 适配

- 主机：游戏里「对局域网开放」或独立服务端；`norain mesh share <端口>` 打印联机地址。
  - TUN（A+）：`10.66.0.1:<端口>`；访客「多人游戏 → 直接连接」填它。
  - F（非 TUN）：访客先 `norain mesh share`→ 本地 `127.0.0.1:<本地端口>`（或配置里
    `[[mesh.forwards]]`），填本地端口；主机侧转发器连 `127.0.0.1:<MC端口>`。
- v1 不做 UDP 广播/组播发现；不转 `224.0.0.0/4`；MC 的局域网列表里不会自动出现主机。
- Java 版联机是 TCP：TUN 模式走内核 TCP；F 模式用 `stream.py` 可靠流（窗口 64 帧、重传、
  RST/FIN 传播）。Bedrock（UDP 19132）留到阶段 4：TUN 模式天然支持；F 模式补 UDP 端口
  映射表（5 元组 → stream/datagram，空闲 120 秒回收）。
- MTU 1280 + MSS 改写（TUN）：出方向 TCP SYN 的 MSS 选项改成 1240（IPv4），校验和重算；
  MC 包小，不改也能通，但防 PTMU 黑洞。
- MC 在线模式（正版验证）走代理到认证服务器，不受 mesh 影响；norain 分流里
  `10.66.0.0/24` 永远不进代理（见第 2 节 A+ 与物理网卡绑定）。

## 10. Windows 服务化与共存

- **服务化形态**：不新增 Windows 服务。沿用 norain 现有启动链：计划任务 `Norain`
  （登录触发，最高权限）→ `norain boot --autostart` → `norain run` 常驻进程 → mesh 作为其中
  一个模块线程；`norain stop` 一并停 mesh；`norain config mode safe` 时不开机自启，mesh 也
  不自启。
- 运行账户：计划任务以登录用户运行（DPAPI 当前用户作用域可用）；若改用 SYSTEM 运行，
  `key.dpapi`/缓存无效 → 需要改作用域（机器作用域）或重新生成身份，文档里明确。
- TUN 需要管理员：norain TUN 本来就要求管理员；`mode=auto` 在非管理员时自动走 F 模式；
  `mode=tun` 在非管理员时报明确错误（同现有 TUN 提示）。
- 安装：`norain install` 在 `mesh.enabled` 时安装/校验 `wintun.dll`（或首次 `mesh start` 时
  下载 + 哈希校验），加防火墙放行规则（norain 可执行文件的 UDP 入站）；卸载时删适配器、
  路由、防火墙规则与状态目录（`--purge`）。
- 其余共存风险见 2.4（逐条在阶段 3 验证并记录结果）。

## 11. 安全与隐私

- 房间密钥 256 位，来自 `key_ref`（file/env）；服务器信令与 PUNCH 用它派生；
  端到端会话密钥与房间密钥无关（X25519 握手），中继只转发密文。
- 服务器能做的是：知道谁和谁在一个房间、什么时候在线、公网端点、流量大小与时间；看不到
  虚拟网段里的明文、密钥、MC 内容。
- 防滥用：房间白名单、每 IP JOIN 限速、信令包速率限制、PONG/心跳超时、中继令牌 600 秒过期、
  令牌桶限速、每 peer 中继会话上限；不为非房间成员中继。
- 客户端：静态私钥与数据密钥都不进 `cfg.toml`、不进日志、不进 `status`；`mesh cache show`
  不打印密钥；身份密钥更换即新 `node_id`（旧绑定留在服务器直到房间清理/管理员清理）。
- 重放：数据面 1024 位窗口；信令最近 256 个 nonce 去重；握手/信令时间戳 ±120 秒。

## 12. 分阶段迭代顺序

| 阶段 | 内容 | 退出标准 | 主要风险 |
|---|---|---|---|
| **0 协议冻结** | `mesh_protocol.py`（帧/类型/常量/编解码）、握手与密钥派生测试向量、`crypto.py`、`cache.py`、配置模型与校验（虚拟网段冲突）、状态机纯逻辑单测（假时钟） | 单测全过（无网络、无 TUN）；协议文档与代码一致 | 包格式/握手设计缺陷 |
| **1 服务端 + 信令/打洞/中继（无数据面）** | 服务端 mesh 子模块（房间、JOIN、peer 表、端点 TTL、PUNCH_NOTIFY、RELAY_OPEN、令牌桶、心跳、状态、防火墙端口）；客户端 signaling/peer FSM/transport，用回显数据面验证 | 两台机器（`abyssrain` + `hy` 或本机 netns 模拟 NAT）：直连后服务器只有 60 秒心跳；阻断直连后自动切中继且限速生效；断开重连能升级回直连；缓存命中冷启动 < 2 秒；日志/缓存里无密钥 | 打洞成功率、NAT 行为、服务器线程与守护进程隔离 |
| **2 非 TUN 转发器（F）+ HTTPS 回源 + MC 联通** | `forward.py` + `stream.py`；`norain mesh share`；`[mesh.forwards]`；`norain mesh status/peers/ping`；接入 control/maintain 生命周期与自启；**HTTPS 回源通道（3.6：mesh_http.py + http_fallback.py，复用订阅监听）**；Windows 抓包验证 | 两台 Windows 机器（NAT 后）MC 局域网联机：直连可玩、拔掉直连后中继可玩；把 UDP 信令端口挡掉后能经 HTTPS 完成 signaling 并直连（UDP 数据可达时）；`norain stop` 后无残留监听；代理开/关两种情况下都正常 | 可靠流实现的边界（重传、窗口、RST/FIN、半关闭）；长期连接与长轮询的开销 |
| **3 TUN（A+）+ 代理共存** | Windows Wintun / Linux tun；路由只加 10.66.0.0/24；sing-box `route_exclude_address`；物理网卡绑定；MTU 1280 + MSS 改写；防火墙规则；启动幂等清理；`status/check` 增加 mesh | 与 sing-box TUN（`strict_route` 开/关）、mixed、system-proxy、组网开/关的矩阵测试：非 10.66 流量仍走代理，10.66 流量只走 mesh TUN 或 F；被杀进程后无残留路由/适配器；重启自启顺序正确 | 双 TUN 路由、strict_route、auto_detect_interface、DPAPI 作用域、Wintun 分发 |
| **4 健壮性与可选扩展** | NAT 类型探测/端口预测、候选端点扩展（多地址、IPv6 外层）、中继升级策略调优、UDP 转发（Bedrock）、可选 LAN 广播桥接、指标与限速配置完善、安全复核 | 对称 NAT 下自动更快进中继；长稳 24 小时无泄漏；文档补实测记录 | 范围膨胀 |

- 每个阶段结束按仓库惯例：更新 `docs/pending.md` 的实现/验证状态、补 ADR 修订或新 ADR、
  必要档测试全绿后再提交发布。
- **v1 = 阶段 0 + 1 + 2 + 3**（F 与 A+ 两套数据面、UDP 与 HTTPS 两条信令通道都在 v1 内）；
  阶段 4 是 v1 之后的可选扩展。

## 13. 验收标准（汇总）

1. 组网成功后，服务器上只能看到 60 秒级心跳与（若失败）中继流量；直连期间无中继字节。
2. 直连被阻断（模拟）→ 10 秒内切中继；中继可用且速率被限制在配置值内；恢复后 120 秒内
   尝试升级回直连。
3. 冷启动：缓存有效时先探测缓存端点，2 秒内直连成功；缓存失效或端点变化时回源服务器并
   重建连接；损坏/过期缓存被安全丢弃。
4. 代理与组网并行：开 TUN 代理时 `10.66.0.0/24` 不进 sing-box，其他流量仍走代理；组网自己的
   UDP 不被 sing-box TUN 捕获；关代理时组网照常。
5. MC Java：主机开 LAN，访客用 `10.66.0.1:port`（TUN）或 `127.0.0.1:port`（F）进入并游玩。
6. 退出/崩溃后无残留 TUN 适配器、路由、监听端口、防火墙规则。
7. 日志、缓存文件、`status` 输出中不出现房间密钥、静态私钥、会话密钥或明文载荷。
8. HTTPS 回源：挡掉 UDP 信令端口、配了 `https_fallback` 时，JOIN/LOOKUP 经 HTTPS 完成；UDP 数据
   可达就能建立直连（或经 UDP 中继）；UDP 信令恢复后 60 秒内切回 UDP。

## 14. 已确认与待确认

**已确认（2026-12-21，用户）**

- TUN 路线：**A+**——独立 TUN + sing-box `route_exclude_address` 排除 `10.66.0.0/24` + 组网 UDP
  绑定物理网卡；B 否决。
- 实现顺序：**先非 TUN 转发器（F），后 TUN（A+）**；默认 `mode = "auto"`。
- 信令：**UDP 同端口 + HTTPS 回源，两条都在 v1**（3.6 节）。

**仍待确认 / 待验证**

- 中继默认限速（每对每方向 2 Mbit/s、每房间 8 Mbit/s）与每房间默认人数（8）是否合适。
- `wintun.dll` 随安装包分发（许可证与架构）还是首次使用时下载。
- 服务器 `[[mesh.rooms]]` 的房间密钥用 `file:`/`env:` 引用（不进 TOML 明文）。
- 真实 NAT 环境（尤其对称 NAT / CGNAT）下的打洞成功率与进中继耗时。

## 15. 实现记录（0.2.9）

代码落地位置：

- 共享：`src/norain_core/mesh_protocol.py`（帧/信令/PUNCH/中继包装/端点/ID）、
  `src/norain_core/mesh_crypto.py`（X25519/HKDF/AES-256-GCM/房间密钥派生）。
- 客户端：`src/norain/mesh/{service, crypto, cache, identity, transport, http, stream, forward, tun}.py`；
  配置 `[mesh]` 在 `src/norain/model.py`；运行时线程随 `control.py` 内控制启停（含 reload 重建）、
  进 `norain status`；CLI `norain mesh status|peers|share|ping|cache|id|test`。
- 服务端：`src/norain_server/mesh.py`（UDP 信令/打洞协调/中继/限速/HTTPS 回源状态）、
  `subscription.py` 增加 `/<token>/mesh/<room_id>/rpc|events` 路由与 `server_ip` 透传、
  `model.py` `[mesh]`/`[[mesh.rooms]]`、`runner.py` 启停与防火墙端口、`cli.py mesh status`。
- 测试：`tests/test_mesh_protocol.py`、`test_mesh_server.py`、`test_mesh_client.py`、
  `test_mesh_forward.py`、`test_mesh_controller.py`、`test_mesh_tun.py`。

与设计稿相比的实现细节 / 调整（均不改变协议安全性质）：

1. **HTTPS 回源路径带房间 id**：`/<token>/mesh/<room_id>/rpc`（POST，请求/响应是同一套
   房间密钥 AEAD 信封的二进制）与 `/<token>/mesh/<room_id>/events?node=&since=&wait=`（GET
   长轮询，JSON，`events` 是 base64 编码的信令包）。`/<token>/mesh/rpc` 这种不带房间 id 的
   形式没有实现（一个 token 下可配多个房间）。
2. **HTTPS 回源时的公网映射**：服务器看不到 UDP 源端口，因此 JOIN_OK / LOOKUP 回复里带
   `observed_ip`（HTTPS 源 IP）；客户端用 `observed_ip:本地UDP端口` 组成 `candidates` 上报
   （LOOKUP），服务器随 peer 列表（`eps`）分发给对端；另外入站 UDP 包本身也会触发对端把
   观察到的地址合并进候选（peer-reflexive 的雏形）。客户端仍每 60 秒用 UDP 发
   `ENDPOINT_PROBE`，通了就切回 UDP 信令。
3. **peer 列表主动推送**：JOIN / 端点或候选变化 / peer 下线时，服务器把一份
   `HEARTBEAT_OK{version, peers}`（每个接收者都排除它自己）通过 UDP 推给各在线 peer，
   同时进 HTTP 事件队列——否则新加入的 peer 最坏要等一个 60 秒心跳才会被对端发现。
4. **握手幂等**：应答方的临时密钥由 `HKDF(static_private, salt=session_id,
   info=".../responder-eph"+发起方eph)` 确定性派生，发起方重传 HELLO 用同一 eph；
   重复 HELLO 得到同一 ACK / 同一会话密钥，不会出现重传后双方密钥不一致。
5. **缓存多了 `local_port`**：冷启动绑定上次的本地 UDP 端口，否则缓存里的公网端点必然失效；
   端口被占时退回随机端口。缓存仍按第 5 节加密、作用域过滤与端点 TTL 规则处理。
6. **中继路径判定**：客户端发给服务器的是 12 字节令牌包装；服务器给对端只发内层端到端帧。
   对端把「从服务器地址收到的合法端到端帧」当成中继路径，其余地址当直连。同一对 peer 的活动
   令牌会被复用（双方几乎同时 RELAY_OPEN 也不翻倍）；RELAY_CLOSE 按 peer 对清理双向令牌。
   直连掉线时若已有会话，切中继复用旧会话（不重新握手）；中继期间后台每 120 秒重打直连，
   成功后升级回直连并 RELAY_CLOSE。
7. **TUN（阶段 3，A+）**：
   - Windows：Wintun（`wintun.dll`，ctypes 调用 WintunCreateAdapter/OpenAdapter、
     StartSession、收到包/发包、读等待事件）。dll 查找顺序：`NORAIN_WINTUN` →
     `<state>/mesh/wintun.dll` → 包目录。用 `netsh interface ipv4 set address … static <vip>
     255.255.255.0` 和 `set subinterface … mtu=1280` 配地址与 MTU，停止时 delete address。
   - Linux：`/dev/net/tun`（TUNSETIFF，IFF_TUN|IFF_NO_PI），`ip link set … mtu 1280 up` +
     `ip addr replace <vip>/24 dev …`，停止时 `ip link del`。
   - 两边都只产生 `10.66.0.0/24` 的直连路由；不装默认路由；sing-box TUN 在 mesh 启用时自动带
     `route_exclude_address: ["10.66.0.0/24"]`（mesh 关闭时生成结果不变）。
   - MTU 1280；出方向 `clamp_tcp_mss` 把 IPv4 TCP SYN 的 MSS 选项压到 ≤1240 并重算 TCP 校验和；
     入方向只接受 `src == 对端虚拟IP && dst == 自己虚拟IP` 的 IPv4 包。
   - TUN 模式下若 `[mesh] bind_interface` 为空，自动探测去服务器的物理网卡并绑定组网 UDP
     （Windows IP_UNICAST_IF 接口索引；Linux SO_BINDTODEVICE 网卡名）；探测/绑定失败会告警并
     退回未绑定（此时可能被代理 TUN 抓走，需要手工配 `bind_interface`）。
   - `mode = "auto"`：前提不满足（非管理员 / 没有 wintun.dll / 没有 /dev/net/tun）时走 forward，
     状态里记录原因；`mode = "tun"` 在启动时直接报出具体原因。

**验证边界（0.2.9）**：pytest 覆盖了协议/握手/缓存、服务端（真实 UDP socket）、客户端运行时
（真实 UDP 环回 + 真实服务端）、非 TUN 转发器（真实 TCP + 模拟 20% 丢包重传）、守护进程与 CLI、
假 TUN 设备下的 IPv4 收发/MSS/入站校验、平台前提与物理网卡探测。**未验证**：真实 Windows
Wintun 设备、真实 Linux TUN 设备、真实跨公网 NAT 打洞成功率、真实《我的世界》客户端联机；
这些需要管理员权限和真实网络，按约定没有在本机执行。
