# 0017 服务端提供 Clash / mihomo 订阅

- 状态：**已接受**（2026-12-05，见「确认」）
- 日期：2026-12-05
- 关联：0004（配置映射）、0012（监督职责边界）、0014（秘密）、0016（首版范围）
- 详细的目标与验收标准见 [docs/reference/clash-subscription-goals.md](../reference/clash-subscription-goals.md)

## 背景

服务端已经是标准的 Hysteria2 / Trojan：单用户 `norain` + 密码、TLS、hy2 的 alpn 固定 `h3`。
协议层上 mihomo 系内核（Clash Verge Rev、FlClash、Clash.Meta、OpenClash 换 meta 内核）
本来就能连——缺的只是「把参数交出去」的东西：没有分享链接、没有订阅，用户只能手抄
域名、端口和密码。老 Clash 内核（Clash Premium / Clash for Windows 原版）不认 hysteria2，
只能连 trojan。

用户 2026-12-05 的要求：**服务端生成订阅，Clash 客户端导入订阅使用**。同时明确「只改服务端，
客户端不该动」——客户端（`src/norain/`）不引入 Clash 订阅的解析和导入。

## 选项

| | 做法 | 代价 |
|---|---|---|
| A. 守护进程内置订阅服务 | `[subscription]` 段，跟着 `norain-server start/stop` 一起起停；URL 带 token | 安全工具多一个监听端口，必须把「URL 即凭据」写清楚 |
| B. 只生成文件 | `export -o`，用户自己用 nginx / Caddy / 对象存储挂出去 | norain 零暴露；但用户得自己有 HTTPS 入口，且要自己管鉴权 |
| C. 独立 `sub serve` | 单独的常驻进程和 systemd 单元 | 多一套部署、启停、日志、自启要维护 |

## 建议（= 用户确认的方案）

做 A，同时保留 B 的能力（`export` 是纯本地生成，不需要守护进程）：

- **内容**：`/mihomo.yaml` 列 hy2 + trojan 两条节点（只列已启用的协议）；`/clash.yaml` 只列
  trojan，给老 Clash 内核。节点地址取 `server.domain`，自签证书时自动写
  `skip-cert-verify: true`，域名是 IP 时省略 `sni`。
- **token**：存在 `<state>/subscription-token`（0600），**不从密码派生**。理由：换密码后客户端
  刷新订阅就能跟上，不必在每台设备上重新添加；这正是订阅相对手抄配置的唯一实际价值。
  `norain-server sub --rotate` 换新 token，旧 URL 立即失效（处理逻辑按请求读取，不用重启）。
- **内容实时生成**：每个请求重新读 `server.toml` 并解析密码，所以改密码、改协议端口后客户端
  刷新即生效。`reload` 会按新的 `server.toml` 重建订阅监听（参数没变则 no-op），不会出现
  「status 显示新端口、实际还在听旧端口」；重建失败只记日志并保留旧监听。证书**内容**换新
  （重新签发自签证书、acme 续期）才需要 `restart`。
- **TLS**：`manual` / `self-signed` 直接用 `[tls]` 的证书；acme 模式的证书由 sing-box 申请和
  续期，Norain 不去猜它落在哪个文件名上——要么在 `[subscription]` 显式写
  `certificate` / `private_key`，要么关掉 `tls` 交给 HTTPS 反代。校验阶段就拒绝「acme + tls
  且没显式指定证书」，不等到运行时。
- **明文 HTTP 是警告不是错误**：`tls = false` 时 URL 里的 token 就是访问密码。启动日志、
  `config validate`、`status` 的 warnings 都会说清楚；用户常常只能靠反代提供 TLS。
- 订阅端口纳入防火墙：`firewall open` 会同时放行 `subscription.port`（tcp），
  否则「开了防火墙但订阅打不开」。

## 后果

- 客户端一行未改：`src/norain/` 不认识 Clash，也不读订阅。
- 新增 4 个命令行入口：`export`（4 种格式）、`sub`（查看 URL / `--rotate`）。
- `status` 增加 `subscription` 字段，`config validate` 会带上明文 HTTP 的警告。
- 单用户单密码意味着「订阅」只有 1～2 个节点，不是机场那种多节点订阅；内容里没有
  `mixed-port` / `dns` / `tun`，端口和接管方式留给客户端的设置。

## 待验证

- 真实 mihomo 内核导入 `/mihomo.yaml` 并连通 hy2 / trojan（本项目只在回环地址上用
  pytest 验证了生成与 HTTP 端点，见 `tests/test_subscription.py`）。
- 真实老 Clash 内核导入 `/clash.yaml` 并连通 trojan。
- 反代（`public_url`）后 URL 拼接正确、订阅能在手机上正常刷新。
- Windows 服务端下订阅端口的防火墙规则（netsh 分支未实测）。

## 需要用户确认

1. 是否接受「服务端多一个监听端口」——已确认选 A。
2. 订阅里列哪些节点——已确认：两个协议都列（只列启用的）。
3. 目标内核——已确认：mihomo + 兼容老 Clash 两份。

## 确认

- 2026-12-05，用户：**A. 守护进程内置订阅服务**；订阅内容**两个协议都列**；
  目标内核**mihomo + 兼容老 Clash 两份**；**只改服务端，客户端不该动**。

## 修订

- **2026-12-05（用户追加）**：原方案写的是「客户端一行不改」，随后用户明确要求
  「客户端/服务端都可以用 norain clash」，于是补了客户端侧的两条命令：

  - `norain connect <服务器> --key <密钥>`：填服务器和密钥，生成 `cfg.toml` 并启动。
  - `norain server <norain-server 指令…>`：走 SSH 在服务器上执行、结果原样传回；
    `norain server clash [--legacy] [--save] [--import]` 取回服务端那份 Clash 配置
    并可直接写进本机配置。

  边界不变：客户端不换内核，也**不解析任意 Clash 配置**（只认 norain 自己生成的
  `proxies` 子集，遇到其它 `type` 直接报错）；`norain server` 不新增服务端端口，
  复用 SSH 的密钥认证。
