# vnt2 绕过大陆分流（Bypass CN）说明

在 vnt v2.0.13（tag `v2.0.13`，commit `eacf686`，与 main HEAD 一致）源码基础上集成类似 v2rayN「绕过大陆」的路由分流：
全流量模式下，大陆 IP 与私有/保留地址走本地物理网卡直连，
非大陆 IP 经 input 指定的出口节点转发。数据文件使用 v2rayN 内置的
`geoip.dat` / `geosite.dat`（v2fly protobuf 格式，源自
Loyalsoldier/v2ray-rules-dat），程序内手写最小 protobuf 解码器解析，
不依赖 protoc。

**默认关闭。未启用时行为与原版完全一致**（不读数据文件、不改变路由安装、
不改变包路径）。

## 两种分流模式

`bypass_cn_mode` 选择模式，默认 `route`：

| | `route` 系统路由表分流（默认） | `packet` 程序内判断 |
| --- | --- | --- |
| 原理 | 把非大陆前缀集合（约 9500 条）逐条路由进 TUN，大陆 IP 不进 TUN | 默认路由整体进 TUN，逐包查 geoip 决定本地直连还是经出口 |
| 系统路由 | 约 9500 条，装卸需数秒量级 | 只有 input 原有条目（如一条 `0.0.0.0/0`） |
| 大陆流量路径 | 物理网卡真直连，核心包路径零改动 | 先进 TUN，再由本地用户态中继经物理网卡发出 |
| DNS | 按 DNS 服务器 IP 所在段决定直连/经出口 | 53 端口强制经出口节点，不看目的 IP |
| 适用 | 追求大陆流量原生性能、不在意路由条数 | 在意路由表干净、启动快，且希望 DNS 经出口防污染 |

两种模式都不改节点间协议：出口节点 B 可跑原版程序，只有 A 需要改版。

## route 模式工作原理

- 前提：`input` 中有全流量规则 `0.0.0.0/0,<出口节点虚拟IP>`。
- 启用后，不把 `0.0.0.0/0` 整体路由进 TUN，而是计算
  「非大陆前缀集合」= 全 IPv4 空间
  − geoip 大陆前缀（默认代码 `cn`）
  − geoip:private 私有/保留段（与 v2rayN 一致；geoip.dat 无 private
    条目时用内置列表兜底）
  − 虚拟网段、服务端 IP（/32）、其他 input 规则网段，
  经区间合并与 CIDR 聚合后逐条路由进 TUN（网关仍为出口节点虚拟 IP）。
- 大陆 IP 不进 TUN，走物理网卡默认路由真直连，不经过出口节点，
  也不占用服务端中继带宽。
- 其他非默认 input 规则保持原样安装；多条 `0.0.0.0/0` 规则时
  仅第一条参与分流，其余丢弃并打印警告。
- 路由逐条安装，单条失败只记日志不崩溃。
  正常退出（Ctrl+C）时逐条删除本进程安装的路由；进程被强杀时
  由操作系统随 TUN 接口消失而清理（与原版 input 路由相同）。

### route 模式服务端连接防回环

vnt 自身到服务端的连接默认不绑物理网卡（除非设置
`outbound_interface`）。分流额外做了两件事：

1. 装路由前解析服务端域名，把服务端 IPv4 以 /32 从进 TUN 的集合中
   排除，服务端连接始终直连（日志会打印排除的 IP）。
2. `dynamic` 协议或域名解析失败时无法预先确定服务端 IP，
   会打印警告；这种情况请设置 `outbound_interface = "<物理网卡名>"`
   把对外 Socket 绑到物理网卡。即使已排除服务端 IP，
   P2P 打洞对端公网 IP 仍可能落入进 TUN 的前缀，
   对直连质量敏感时同样建议绑物理网卡。

## packet 模式工作原理

- 前提同上：`input` 中有 `0.0.0.0/0,<出口节点虚拟IP>`，且
  `device_mode = "tun"`（TAP 二层模式不支持 packet，启用会警告不生效）。
- 系统路由原样安装：`0.0.0.0/0` 整体进 TUN，不展开、不装约 9500 条。
- TUN 读入的 IPv4 包，若拟经默认规则转发给出口节点，转发前逐包判断
  （geoip 区间二分查找，顺序固定）：
  1. 虚拟网段/对端虚拟 IP → 按原逻辑走对端，不进本地中继；
  2. DNS（目的端口 53，UDP 与 TCP）→ 强制经出口节点 B，不看目的 IP；
  3. 目的 IP ∈ 大陆段 ∪ private/保留段 → 本地直连中继；
  4. 其余 → 经出口节点 B。
- 经更具体的 input 规则（非 /0）转发的包不做上述判断，尊重原规则。
- 本地直连中继复用 vnt 现有 internal_nat 机制：独立的用户态协议栈
  实例终止 TCP/UDP/ICMP 会话，再用真实 socket 经物理网卡发出
  （源地址 NAT 为物理地址），回包按会话表翻译后写回 TUN。
  TCP/UDP 均支持；ICMP echo 尽力支持（需原始套接字权限：
  Linux CAP_NET_RAW / root、Windows 管理员，权限不足时只跳过 ICMP
  中继并打警告，TCP/UDP 不受影响）。
- 分片包：非首片没有传输层端口，只按目的 IP 判断
  （DNS 分片的非首片若目的为大陆 IP 会走本地，实际极少见）；
  中继协议栈按会话转发，分片重组行为与出口侧 internal_nat 一致。

### packet 模式防回环（物理网卡绑定）

默认路由进 TUN 后，本地中继与 vnt 自身连接的 socket 若不绑定，
会被系统路由再送进 TUN 形成回环。因此 packet 模式强制绑定物理网卡：

- 已设置 `outbound_interface`：用指定网卡。
- 未设置：启动时（TUN 路由安装前）自动探测当前物理默认出口网卡
  并绑定，日志会打印探测结果。已有其他 VPN 占用默认路由时，
  探到的会是那个 VPN 的接口，此时请显式设置 `outbound_interface`。
- 探测不到物理网卡：**启动直接报错**并提示设置
  `outbound_interface`，不会静默回环。
- 绑定方式：Linux `SO_BINDTODEVICE`、Windows `IP_UNICAST_IF`、
  macOS `IP_BOUND_IF`。绑定作用于全部对外 socket
  （服务端、P2P、本地中继），等价于自动设置了 `outbound_interface`；
  换网络（换 Wi-Fi/网线）后需重启进程重新探测。
- FreeBSD 无等价绑网卡机制：packet 模式会打印警告，
  中继与服务端连接可能回环，建议改用 route 模式。

注意 DNS：packet 模式下所有 53 端口查询都经 B，包括 vnt 进程自身
解析服务端域名时的查询。服务端连接断开且需要重新解析域名时，
查询会进 TUN 等 B 转发，可能形成等待；服务端地址建议直接写 IP，
或确保系统 DNS 缓存可用。DoH（443）无法识别，按目的 IP 规则走。

## 通用行为

- 启用了但 input 没有 `0.0.0.0/0` 规则：打印警告说明不生效，
  其余行为不变，也不读数据文件。
- 数据文件缺失/解析失败/找不到指定代码条目：**启动报错并指明文件**，
  不静默降级为全流量或全直连，避免误以为分流已生效。
- `bypass_cn_mode` 写了非法值：启动报错，不静默降级。

## 新增配置项

TOML 文件配置与 CLI 参数均可，CLI 优先于文件，开关为两者或。

| 配置项 | CLI 参数 | 默认值 | 含义 |
| --- | --- | --- | --- |
| `bypass_cn` | `--bypass-cn` | `false` | 启用绕过大陆分流 |
| `bypass_cn_mode` | `--bypass-cn-mode` | `route` | 分流模式：`route` 系统路由表 / `packet` 程序内判断 |
| `geoip_path` | `--geoip-path` | `geoip.dat` | geoip 数据文件路径 |
| `geosite_path` | `--geosite-path` | 未设置 | geosite 数据文件路径（可选，本期仅解析校验） |
| `geoip_code` | `--geoip-code` | `cn` | geoip 中代表大陆的 country_code，大小写不敏感 |
| `geosite_code` | `--geosite-code` | `cn` | geosite 中代表大陆域名的类别，大小写不敏感 |

相对路径基准：使用 `--conf` 时相对**配置文件所在目录**；
纯命令行模式相对当前工作目录。绝对路径原样使用。

旧配置文件（无上述字段）原样可读、行为不变。
`--conf-example` 输出的示例中包含上述字段及注释。

## 使用示例（A 经 B 上网 + 绕过大陆）

A、B 同一虚拟网，B 虚拟 IP 为 `10.26.0.6`，B 已配置
`output = ["0.0.0.0/0"]` 允许当出口，B 可跑原版程序。A 的配置：

```toml
network_code = "your_network_code"
server = ["wss://your-server.example.com:443"]
password = "your-strong-password"
ip = "10.26.0.2"                 # 固定虚拟 IP，避免漂移
input = ["0.0.0.0/0,10.26.0.6"]  # 全流量经 B 出口
bypass_cn = true                 # 其中大陆 IP 改走本地直连
bypass_cn_mode = "packet"        # 程序内判断；删掉此行即 route 模式
geoip_path = "geoip.dat"         # 与配置文件同目录
geosite_path = "geosite.dat"      # 可选，本期仅解析校验
# outbound_interface = "Ethernet"  # 可选：packet 模式绑物理网卡，
#                                  # 不设则自动探测默认出口网卡
```

把 v2rayN 目录下的 `geoip.dat`（及可选 `geosite.dat`）拷到
配置文件同目录，启动 A 即可。启动日志应出现
「绕过大陆数据已加载」；route 模式另有
「绕过大陆已生效：N 条非大陆前缀…」，packet 模式另有
「绕过大陆 packet 模式已就绪」与绑定的物理网卡名。

纯命令行等价写法（packet 模式）：

```bash
vnt2_cli -s wss://your-server.example.com:443 -n your_network_code \
  -i "0.0.0.0/0,10.26.0.6" --bypass-cn --bypass-cn-mode packet \
  --geoip-path ./geoip.dat
```

## 数据文件来源与更新

- 来源：直接复用 v2rayN 安装目录中的 `geoip.dat` / `geosite.dat`，
  或从 Loyalsoldier/v2ray-rules-dat 的 Release 下载同名文件
  （v2rayN 内置的即是这一份）。
- 更新：替换文件后重启 vnt2_cli 生效；程序不自动下载、不热更新。
- geoip 条目支持 `inverse_match` 语义（所列网段为不匹配集合时自动换算）。
- IPv6 网段会被跳过并在日志计数（子网出口本身仅支持 IPv4）。

## v2.0.13 适配说明

- 本版基于 tag `v2.0.13`。新增字段均为可选，v2.0.13 原有
  `config.toml` 无需修改即可原样使用；只有启用分流时才需要加
  `bypass_cn` 等字段。原有字段（如 `allow_reverse_proxy`、
  `subscription`、`input`/`output`）语义不变。
- route 模式在核心的系统路由规划层做变换：转发路由表保持原快照，
  仅系统路由把默认规则展开为非大陆前缀集合；packet 模式在 TUN
  出站路径（QUIC 通道之前）逐包判断。两者都不改协议与节点间通信，
  出口节点可跑原版。
- `bypass_cn` 等设置是本地客户端自有配置：订阅信封下发的新配置
  不会下发或覆盖它。修改 bypass 设置需要重建实例（重启进程）才会
  重新加载数据文件；route 模式下服务端地址在快照中变化时会自动
  重规划系统路由，防止新服务端连接进 TUN 回环。
- 若启动时有效配置的 `input` 没有 `0.0.0.0/0`、之后订阅才把它改成
  全流量，分流不会中途激活（数据未加载），需重启进程；反之默认规则
  被移除时分流自动不生效。
- Android/iOS/tvOS 两种模式都不生效（启动时打印警告）：
  route 模式需核心安装系统路由，而移动平台路由由宿主 VPN 接口决定；
  packet 模式的本地中继 socket 需要 `VpnService.protect` 才能绕开
  TUN，本仓库没有 protect 通道，中继流量会再进 TUN 回环，
  故明确禁用而不是假装可用。Android 包只是命令行二进制，
  建 TUN 需要 root，本仓库没有 Android App 工程，产不出 APK。
- vnt-web / vnt-desktop / vnt-jni 未提供开关，保持默认关闭。

## 已知限制

- **仅 IPv4**：与 vnt 子网出口一致。A 本地若有公网 IPv6，
  IPv6 流量不进 TUN、会绕过 B 直出；要真全流量需关物理网卡 IPv6
  或另行处理。
- **域名分流未落地**：geosite 只做解析校验与计数日志。
  vnt 在 TUN 层只看到 IP 包，按域名分流需拦截 DNS 查询嗅探、
  动态下发 /32 主机路由并探测物理网关，侵入包路径，
  本期未实现（核心已提供 geosite 解析与域名匹配函数供后续使用，
  正则规则不参与匹配）。实际分流完全按目的 IP 判定，
  与 v2rayN 仅启用 geoip 规则时一致。
  route 模式注意 DNS 本身：DNS 服务器 IP 若为大陆地址，查询走直连，
  境外域名可能解析到大陆 CDN 节点 IP 而被直连；
  在意时把 A 的 DNS 改为境外 DNS（其 IP 非大陆，查询经 B 出口）。
  packet 模式 DNS 强制经 B，无此问题；但 DoH（443）两种模式都
  无法识别，按目的 IP 走。
- **route 模式路由条数多**：以 2026-12 的 Loyalsoldier 数据实测，
  cn 共 4139 条 IPv4 网段，补集聚合后约 **9499 条**系统路由。
  Windows/Linux 均可承载，但安装/清理需要逐条系统调用，
  启动与退出会比原版慢数秒量级（视系统而定）。
- **packet 模式大陆流量过用户态中继**：多一层协议栈终止与
  socket 转发，延迟/CPU 高于真直连；所有流量先挤进 TUN，
  TUN 吞吐成为上限。换物理网络后需重启重新探测/绑定网卡。
  本地中继只处理 TCP/UDP/ICMP echo，其他 IP 协议
  （如 GRE、ESP）的大陆目的包会被中继协议栈丢弃，
  route 模式则真直连无此问题。
- **网关/网络变化不自动跟随**：系统路由由核心路由对账器随网络状态变化增量对账；
  物理网络切换（换 Wi-Fi、网关变化）后直连部分靠系统默认路由，
  进 TUN 部分不受影响；route 模式服务端地址在配置/订阅快照中变化时会自动重算 /32 排除并重新规划系统路由；
  但同一域名 DDNS 换 IP 而配置字符串不变时，核心不会主动重解析，/32 排除可能失效，
  重启可刷新，或绑 `outbound_interface`。
- 需要管理员/root 权限建 TUN 与安装系统路由，与原版 input 路由相同。

## 验证要点清单

1. **未启用时与原版一致**：不设 `bypass_cn`（或设为 `false`）启动，
   系统路由表应只有 input 规则对应的条目（如一条 `0.0.0.0/0`
   经出口虚拟 IP 走 TUN），日志无绕过大陆相关输出，
   且不要求 geoip.dat 存在。
2. **启用后大陆直连、非大陆经 B**：A 上
   `curl -4 https://ifconfig.me` 类境外服务应显示 B 的出口公网 IP；
   访问大陆 IP 服务（如 `curl https://223.5.5.5` 或大陆测速站）
   应显示 A 本地宽带出口 IP。用 `tracert`/`traceroute` 对比
   大陆 IP（第一跳为物理网关）与境外 IP（第一跳为出口虚拟 IP）。
   packet 模式 traceroute 大陆 IP 第一跳仍显示 TUN 侧，
   以出口 IP 是否为本地宽带为准。
3. **packet 模式无大量路由**：启动后查系统路由表
   （Linux `ip route | wc -l`、Windows `route print`），
   应只有一条 `0.0.0.0/0` 经 TUN（及虚拟网段等原有条目），
   没有约 9500 条非大陆前缀；日志打印绑定的物理网卡名。
4. **packet 模式 DNS 经 B**：A 的 DNS 设为大陆 DNS（如 223.5.5.5）
   时，境外域名解析结果应与在 B 上解析一致（经 B 出口查询）；
   可用 `nslookup` 对比开关 packet 前后的结果。
5. **虚拟网互访不受影响**：A ping B 的虚拟 IP、访问虚拟网内服务正常。
6. **服务端连接不回环**：route 模式日志打印
   「服务端 IP x.x.x.x 直连（不进 TUN）」；packet 模式日志打印
   绑定的物理网卡。长时间运行与断线重连后仍能注册/保持连接；
   `vnt2_ctrl info` 状态正常。
7. **退出清理**：Ctrl+C 退出后系统路由表中无残留的 TUN 路由；
   强杀进程后路由随 TUN 接口消失。
8. **数据文件缺失报错**：启用且有 `0.0.0.0/0` 规则但 geoip.dat
   不存在/损坏时，启动应直接报错并指明文件路径，不进入组网。
9. **无默认规则警告**：启用但 input 无 `0.0.0.0/0` 时，
   日志警告分流不生效，路由安装与原版一致。
