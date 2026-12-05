# Clash / mihomo 订阅（目标文档）

- 日期：2026-12-05
- 状态：**已确认**（用户 2026-12-05 的答复见文末「确认」；决策记录见
  [ADR 0017](../decisions/0017-subscription.md)）
- 关联：`docs/reference/original-goals.md`（最初目标）、ADR 0004（配置映射）、
  ADR 0012（监督职责边界）、ADR 0014（秘密）、ADR 0015（证书）
- 优先级：这份文档只约束「订阅」这一项功能。与最初目标的其余部分冲突时以最初目标为准；
  与本文冲突时按本文，除非有硬性 bug。

## 概述

服务端（`norain-server`）已经是标准的 Hysteria2 / Trojan：单用户 `norain` + 密码、TLS、
hy2 的 alpn 固定 `h3`。协议层上 Clash 类客户端本来就能连，缺的只是**把参数交出去**的东西。

本功能要解决的就是这一件事：**服务端生成订阅，Clash 客户端导入订阅即用。**

- 服务端多一个可选的订阅服务（默认关闭），把 `server.toml` 实时翻译成 Clash 能吃的 YAML。
- mihomo 系内核（Clash Verge Rev、FlClash、Clash.Meta、OpenClash 换 meta 内核）拿到
  `/mihomo.yaml` 就能同时用 hysteria2 和 trojan。
- 老 Clash 内核（Clash Premium / Clash for Windows 原版）不认 hysteria2，单独给
  `/clash.yaml`，只含 trojan。
- **客户端也能用这份产物**（2026-12-05 追加，见「修订」）：`norain connect <服务器> <密钥>` 一行连上；
  `norain server <指令>` 通过 SSH 在服务器上执行 `norain-server` 并把结果传回；
  `norain server clash [--import]` 把服务端那份 Clash 配置取回来直接写进本机配置。
  客户端仍然不换内核，也**不解析任意 Clash 配置**——只认 norain 自己生成的子集。

一句话验收：运维在服务器上执行 `norain-server sub`，把打印出的 URL 粘进 Clash 客户端，
客户端刷新订阅后能上网；改密码或改协议端口后，客户端再刷新一次就跟上，不需要重新添加节点。

## 术语

| 词 | 含义 |
|---|---|
| 订阅 | 服务端生成、客户端按 URL 拉取并定期刷新的配置内容 |
| 节点 | 订阅里的一条代理（hy2 或 trojan） |
| profile | Clash 客户端里的一个配置档案；本功能的 YAML 可以直接当 profile 用 |
| mihomo | Clash.Meta 内核的现名，Clash Verge Rev / FlClash / OpenClash(meta) 都用它 |
| 老 Clash | Clash Premium 内核（Clash for Windows 原版等），不认 hysteria2 |
| token | 订阅 URL 里的随机串，唯一访问凭据；等价于密码 |
| `[subscription]` | `server.toml` 里的订阅配置段 |

## 范围

**做**：服务端的订阅生成、订阅 HTTP(S) 服务、门户命令行、配置校验、防火墙与 status 的联动、
文档与测试。

**不做**（明确的非目标）：

1. 多用户、多节点、机场式订阅；不做流量统计、到期时间、限额。
2. 通用 Clash 解析器：不认 vmess / vless / ss / tuic，不处理 `rules`、`proxy-groups`、
   `proxy-providers`；只解析 norain 自己生成的 `proxies` 子集，遇到别的 `type` 直接报错。
3. 把内核从 sing-box 换成 mihomo（客户端和服务端都是）。
4. 订阅内容的加密、混淆、防探测；不做「订阅地址被墙下的备用通道」。
5. 订阅的版本历史、回滚、灰度。
6. 对旧版 Clash（不支持 trojan 的极老版本）的兼容。

## 目标（可验收的行为）

| 编号 | 目标 | 验收方式 |
|---|---|---|
| G1 | 一条命令拿到可导入的 URL | `norain-server sub` 打印两条完整 URL |
| G2 | mihomo 系内核导入即可用 | 真实 mihomo 客户端导入 `/mihomo.yaml`，hy2 / trojan 各连通一次（**待验证**） |
| G3 | 老 Clash 内核有降级路径 | 真实老 Clash 导入 `/clash.yaml`，trojan 连通（**待验证**） |
| G4 | 改密码 / 改协议端口后不需要重新添加 | 改 `server.toml` 的密码或端口，客户端刷新订阅后仍可用 |
| G5 | URL 稳定且可撤销 | 换密码不影响 URL（token 持久）；`sub --rotate` 后旧 URL 立即 404 |
| G6 | 秘密不泄漏 | 日志、`status`、`config show`、错误信息里都不出现密码；订阅日志里不出现 token |
| G7 | 安全默认 | 默认关闭；`tls` 默认开；明文 HTTP 必须显式配置并在多处告警 |
| G8 | 与现有生命周期一致 | `start` 带上订阅、`stop` 一起停、`reload` 按新配置重建、端口冲突在启动时报错 |
| G9 | 不引入新依赖 | 只用标准库 + 现有依赖（pydantic / cryptography / psutil） |
| G10 | 离线可测 | 内容生成是纯字符串；HTTP 端点用回环地址真起服务，不需要外网 |

## 用户场景

**场景 A：手机换成 Clash。** 服务器已经跑着 norain-server（acme 证书 + trojan）。运维打开
`[subscription]`，重启，`norain-server sub` 拿到 URL，在手机上（Clash Verge / FlClash）粘贴
订阅地址，拉下来两个节点，选 trojan 上网。

**场景 B：怀疑密码泄漏。** 运维 `norain-server secret generate --force` 换密码，客户端刷新
订阅——YAML 里的 `password` 变了，节点不用重新添加。

**场景 C：订阅地址也泄漏了。** 运维 `norain-server sub --rotate`，旧 URL 立刻失效；把新 URL
重新发给要留的人。密码不变，已配置的客户端只要重新导入新地址即可。

**场景 D：没有可用的 HTTPS 入口。** 运维设 `tls = false`，把订阅服务藏在受信内网 / 或在前面
放一个 Caddy 反向代理，用 `public_url` 把对外地址写对。此时 URL 即密码，属于已知取舍。

## 详细需求

### 1. 配置

`server.toml` 增加一段，未知字段照旧拒绝：

```toml
[subscription]
enabled = false          # 默认关闭：它会在服务器上多开一个监听端口
listen = "::"            # 必须是 IP；"::" / "0.0.0.0" 表示监听所有地址
port = 8443
tls = true               # 默认 HTTPS
certificate = ""         # 留空时用 [tls] 的证书（manual / self-signed）
private_key = ""
public_url = ""          # 反代后的对外前缀，例如 https://sub.example.com
```

校验规则（`config validate` 必须拒绝，不能等到运行时）：

1. `listen` 必须是 IP 地址（与 `server.listen` 同一套错误文案）。
2. `public_url` 非空时必须以 `http://` 或 `https://` 开头。
3. `enabled = true` 时：`port` 不能等于 `protocols.trojan.port`（同为 TCP）。
4. `enabled = true` 时：`certificate` 与 `private_key` 必须同时填写或同时留空。
5. `enabled = true` 且 `tls = true` 且 `tls.mode = "acme"`：必须显式填 `certificate` /
   `private_key`。acme 的证书由 sing-box 申请和续期，Norain 不猜它落在哪个文件名上。
6. `enabled = true` 且 `tls.mode = "acme"`：`port` 不能是 80（留给 HTTP-01）。
7. 警告（不是错误）：`enabled = true` 且（`tls = false` 或 `public_url` 是 `http://`）时，
   提示「URL 里的 token 就是访问密码」。警告出现在 `config validate`、`reload` 与 `status` 的
   warnings 里。

### 2. 内容生成

**`/mihomo.yaml`**（给 mihomo 系内核）：`proxies` + `proxy-groups` + `rules: [MATCH,NORAIN]`。

- 只列**已启用**的协议（两个都开就两条节点，只开一个就一条）；一个都没开时生成失败并报错。
- 节点名 `norain-hysteria2` / `norain-trojan`（`export --name` 可改前缀）。
- `server` 取 `server.domain`；`sni` 取同一个值，**当 domain 是 IP 时省略 `sni`**。
- `password` 用单引号标量（内部单引号翻倍）；有换行时退到双引号转义。
- `skip-cert-verify`：`tls.mode = "self-signed"` 时为 `true`，否则 `false`。自签证书不跳过
  校验会握手失败，这是最容易踩的坑。
- 不写 `obfs`（服务端没开）、不写带宽参数（hy2 可选，服务端不要求）、不写 `alpn`
  （hy2 固定 h3，Clash 侧不需要写）。
- 不写 `mixed-port` / `dns` / `tun`：端口和接管方式属于客户端设置，订阅不该覆盖。

**`/clash.yaml`**（给老 Clash 内核）：结构同上，但只含 trojan。未启用 trojan 时返回 409 并说明
「老 Clash 内核只支持 trojan」。

**`export --format uri`**：每行一条分享链接。

- `hysteria2://<password>@<host>:<port>/?sni=<域名>&insecure=<0|1>#<节点名>`
- `trojan://<password>@<host>:<port>?security=tls&sni=<域名>&allowInsecure=<0|1>#<节点名>`
- 密码与节点名百分号编码；domain 是 IP 时省略 `sni`；IPv6 地址加方括号。

**`export --format base64`**：上述链接换行连接后整体 base64（v2rayN / 小火箭那类客户端）。

### 3. 访问控制

1. token 是 32 位十六进制随机串（`secrets.token_hex(16)`），存在
   `<state>/subscription-token`，权限 0600。
2. **token 不从密码派生**。理由：换密码后客户端刷新订阅就能跟上，不必在每台设备上重新添加；
   这正是订阅相对手抄配置的唯一实际价值。
3. token 在订阅服务 `start` 时确保存在（没有就生成）；`sub` 也会确保存在。
4. 比较用 `hmac.compare_digest`，不对长度和内容做早期返回。
5. 路径形如 `/<token>/mihomo.yaml`；token 不对、路径不对、段数不对一律 404，不区分原因。
6. `norain-server sub --rotate` 换新 token，旧 URL 立即 404（处理逻辑按请求读文件，不用重启）。

### 4. 传输安全

1. `tls = true` 且 `manual` / `self-signed`：用 `[tls]` 的证书和私钥，起 TLS 1.2+。
2. `tls = true` 且 `acme`：必须显式给 `certificate` / `private_key`；否则配置错误。
3. `tls = false`：明文 HTTP，必须在启动日志、`config validate`、`sub`、`status` 里告警。
4. 证书文件缺失或加载失败：启动直接失败并说明原因，**不允许**降级成明文继续跑。
5. 证书续期（acme 换文件、重新签发自签证书）后需要 `restart` 才生效；`reload` 不重载
   证书内容，只重建监听参数。这一条必须写进文档，不能让用户以为 reload 会换证书。

### 5. 生命周期

1. **启动**：守护进程在拉起 sing-box **之前**绑定订阅端口；绑定失败按端口占用/无权限
   分类报错并退出（业务码 130），此时 sing-box 还没启动。
2. **停止**：`stop` 与守护进程退出时关闭订阅监听，释放端口。
3. **重载**：`reload` 按磁盘上最新的 `server.toml` 重建订阅监听（`listen` / `port` / `tls` /
   `certificate` / `private_key` 变了才重建，否则 no-op）；`enabled = false` 则停掉订阅服务。
   重建失败只记日志、不改配置，避免出现「status 显示新端口、实际还在听旧端口」。
4. **重启**：`restart` 走正常停/起流程。
5. **崩溃隔离**：订阅服务跑在守护进程内的独立线程；请求线程里的异常只影响那一个请求，
   不能让监督循环退出，也不能影响 sing-box 的健康检查。
6. **内容实时性**：每个请求重新读 `server.toml` 并解析密码，所以改密码、改协议端口后客户端
   刷新即生效。

### 6. 命令行

```bash
norain-server sub [--rotate] [--json]          # 订阅状态 + 两条 URL；--rotate 换 token
norain-server export --format mihomo|clash|uri|base64 [--name 前缀] [-o 文件]
```

- `export` 不需要守护进程在跑，纯本地生成。
- `-o` 写文件时权限 0600（内容含明文密码），并报告路径与字节数。
- `export --format clash` 在未启用 trojan 时失败，退出码 3，说明原因。
- 两个命令都支持 `--json`；`export` 不带 `-o` 时把内容直接写 stdout（不加任何前后缀，
  方便管道）。

### 7. status

`norain-server status` 的 JSON 增加一段（配置无效时为 `null`）：

```json
"subscription": {
  "enabled": true, "listen": "::", "port": 8443, "tls": true, "public_url": null,
  "listening": true,
  "urls": {"mihomo": "https://example.com:8443/<token>/mihomo.yaml",
           "clash":  "https://example.com:8443/<token>/clash.yaml"}
}
```

- `urls` 在 token 尚未生成时为 `null`（`status` 不创建文件）。
- `listening` 是对配置端口的一次 TCP 探测结果：`true` 表示确实有东西在听，`false` 表示
  配置启用了但没在听。不能只按配置报「已启用」。
- `enabled = false` 时 `listening` 为 `null`。

### 8. 防火墙

`norain-server firewall open` 必须同时放行订阅端口（tcp），`firewall status` 的用途列显示
`subscription`；`firewall close` 与卸载按现有「只移除 Norain 创建的规则」的规则处理。
不打开时用户会遇到「防火墙开了但订阅打不开」。

### 9. 日志

1. 订阅服务的启动/停止/重建/失败写进与服务端同一份日志（同一套轮转参数，同一把文件锁）。
2. 不记录请求路径（里面有 token），也不记录客户端地址；只记录事件与端口、是否 TLS。
3. 密码照旧由现有脱敏器负责；订阅内容不进日志。

### 10. 客户端侧（2026-12-05 追加）

**`norain connect <服务器> --key <密钥>`**：填服务器和密钥，生成 `cfg.toml` 并启动（已在运行就重启）。

- `--key` 接受明文密码，也接受 `file:<路径>` / `env:<变量名>`（后者写成 `credential_ref`，
  配置里不留明文）。
- `--protocol auto|hysteria2|trojan`（默认 auto）、`--hy2-port` / `--trojan-port`（默认 443）、
  `--server-name`（SNI，留空用服务器地址）、`--insecure`（自签证书）。
- `--no-start` 只写配置不启动，用于检查或后续手动 `norain start`。

**`norain server <norain-server 指令…>`**：在客户端执行，实际在服务器上跑，输出与退出码原样传回。

- 通道是 **SSH**（`ssh -o BatchMode=yes`），不在服务端开新端口、不引入新的信任模型；
  用不了免密 SSH 时明确报错，不弹交互输入。
- `--host` 缺省用配置里的服务器地址；`--ssh-user`（默认 root）、`--ssh-port`、`--ssh-key`。
- `--remote-bin` 指定远端命令（venv 安装时写全路径）；`--remote-env K=V` 给远端命令加环境变量
  （例如装在自定义目录时的 `NORAIN_SERVER_HOME`）。
- 远端用 `bash -lc` 执行，让 `/etc/profile.d` 的 PATH 生效；参数逐个 `shlex.quote`，不做字符串拼接。
- `norain server clash`：远端跑 `norain-server export --format mihomo`。`--legacy` 取老 Clash 那份，
  `--save <文件>` 存成 0600，`--import` 直接写进本机 `cfg.toml`（选 hy2 优先），再 `norain start`。
- SSH 返回 255 视为「连不上/认证失败」，与远端命令自己的非零退出码分开报。

## 兼容性矩阵

| 客户端 | 内核 | hy2 | trojan | 拉哪种订阅 |
|---|---|---|---|---|
| Clash Verge Rev | mihomo | 支持 | 支持 | `/mihomo.yaml` |
| FlClash | mihomo | 支持 | 支持 | `/mihomo.yaml` |
| OpenClash（换 meta 内核） | mihomo | 支持 | 支持 | `/mihomo.yaml` |
| Clash for Windows（原版） | Clash Premium | **不支持** | 支持 | `/clash.yaml` |
| v2rayN / 小火箭 | 各自内核 | 支持 | 支持 | `export --format base64` 的链接列表 |

「支持」指协议层面该内核能解析这套参数，不代表本项目已用真实客户端验证过（见「未验证」）。

## 验收标准

功能完成必须同时满足：

1. `python -m pytest -q` 全绿，且新增用例覆盖：YAML 结构、URI 编码、四种导出格式、token
   生成/持久/轮换、配置校验的 7 条规则、明文 HTTP 警告、防火墙端口、status 字段。
2. HTTP 端点在回环地址上验证：正确 token 200 且 Content-Type 为 `text/yaml`、
   `Cache-Control: no-store`；错 token / 错路径 404；未启用 trojan 时 `/clash.yaml` 409。
3. HTTPS 端点用自签证书验证可取到内容。
4. 守护进程集成用例：`start` 后订阅真能取到内容；日志里既没有密码也没有 token；
   `reload` 换端口后 `status` 与新端口一致且真的在监听。
5. `git status` 里 `src/norain/` 没有任何改动。
6. `examples/server.toml` 里有完整注释的 `[subscription]` 段；README 有导入步骤。

## 边界与错误处理

| 情况 | 期望 |
|---|---|
| 订阅端口被别的程序占用 | 启动失败，业务码 130，提示换端口；sing-box 不启动 |
| 订阅端口 <1024 且非 root（Linux） | 启动失败并说明没有权限 |
| 配置在两次请求之间被改成损坏状态 | 该请求返回 500 + 一句人话；守护进程不退出 |
| token 文件被删 | 下一次请求重新生成（旧 URL 失效） |
| token 文件内容不是 32 位 hex | 视为不存在，重新生成 |
| 服务端只启用 hy2 | `/mihomo.yaml` 只有一条节点；`/clash.yaml` 409 |
| `server.domain` 是 IP | 省略 `sni`，`skip-cert-verify` 按证书模式 |
| `listen` 是 IPv6 通配 | URL 里的主机用 `server.domain`；反代时用 `public_url` |
| `listen = "::"`（默认） | 必须双栈：Windows 的 IPv6 套接字默认 `IPV6_V6ONLY=1`，要显式关掉，否则 IPv4 客户端连不上 |
| 密码含引号 / 冒号 / `@` | YAML 正确转义；URI 百分号编码 |
| 同一台机器同时开 Clash 的 TUN 和 norain 客户端的 TUN | 不在本功能范围内，但文档要提醒会抢默认路由 |
| 用户把订阅内容手抄成 sing-box 配置 | 不保证；订阅只承诺给 Clash 类客户端 |

## 未验证（必须如实标注，不能当已实现）

1. 真实 mihomo 客户端导入 `/mihomo.yaml` 并连通 hy2 / trojan。
2. 真实老 Clash 客户端导入 `/clash.yaml` 并连通 trojan。
3. 手机端（Clash Verge Mobile / FlClash / 小火箭）在真实网络下拉订阅、刷新。
4. `public_url` 反代后的 URL、鉴权与刷新路径。
5. Windows 服务端下订阅端口的 netsh 防火墙规则（Linux 的 ufw 分支也未实测）。
6. 真实 acme 证书文件交由订阅服务使用时（`certificate` / `private_key` 指向 sing-box 的
   acme 目录）能否稳定加载与续期。

当前除上述 6 项外的部分由 pytest 覆盖（回环 HTTP/HTTPS、内容生成、配置校验、守护进程集成）。
**「能连」这件事本身还没有真实客户端验证过。**

## 变更影响与回滚

- 新增文件：`src/norain_server/subscription.py`、`tests/test_subscription.py`、
  本文档、ADR 0017。
- 改动文件：`model.py`（新配置段与校验）、`runner.py`（启动/停止/重载挂钩、防火墙端口）、
  `cli.py`（`export` / `sub` 命令、status 字段）、`examples/server.toml`、`README.md`、
  `docs/pending.md`、`docs/decisions/README.md`。
- **`src/norain/`（客户端）不出现任何改动。**
- 回滚：把 `[subscription] enabled` 设为 `false` 并 `restart` 即可；配置段可以整段删除
  （schema 不变，旧版本程序遇到未知字段会拒绝，因此回滚到不支持订阅的旧版本前要先删掉这段）。

## 确认

- 2026-12-05，用户：**服务端生成订阅、Clash 客户端导入订阅使用**；方案取
  **守护进程内置订阅服务**；订阅内容**两个协议都列**（只列启用的）；目标内核
  **mihomo + 兼容老 Clash 两份**；**只改服务端，客户端不该动**。
