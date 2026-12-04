# Luciola 产品接入手册

面向基于 luciola 构建的产品(剪贴板同步、文件传输、投屏类)的集成指南。
坐标:`io.github.kexuejin:luciola`(KMP)、`@luciola/core`(Node)。

## 1. 端口分配(同机多产品)

UDP **17878 保留给"单引擎设备"**。同机运行第二个 luciola 产品时,自选其他端口
(如 17880),每个产品一个独立 mesh;产品端口块与分配规则见 `docs/PORTS.md`。

端口被占时**不再静默回落到临时端口**:uniffi/KMP 重试 5 秒后经
`onError("bind_failed", ...)` 上报、`isBound()` 随之为 false;Node 直接发
`{type:"error"}`;Rust 侧 `DiscoveryEngine::bind` 返回 `CoreError::BindFailed`。
**UI 必须展示这个错误**,否则用户只会看到"扫描不到设备"。

`bind_failed` **不是终态**:KMP 的 `DiscoveryController` 会自己重试,退避
15s → 30s → 60s(封顶,`ControllerConfig.bindRetryBaseMs/bindRetryMaxMs`),
且**不消耗看门狗的 3 次预算**——端口是别人占着的,随时可能释放(同机另一个产品
默认用同一个知名端口),一次放弃就意味着用户必须重启 App。占端口期间重试不产生
任何网络报文,代价只是一个存活 5 秒的线程。因此宿主在收到 `bind_failed` 时应
**只更新 UI,不要拆掉会话**;端口释放后引擎会在一个退避周期内自行恢复。

> 为什么不再回落:回落后引擎仍按原端口 announce,落败进程的信标会打进胜者
> 的 socket,两个产品于是互相发现、并去拨对方的信道端口——这是 2026-11-02
> 实测的"先到先占、后来者饿死"现象的放大器。确实需要"端口被占也要活着"的宿主,在
> Rust 侧显式打开 `DiscoveryConfig::allow_ephemeral_fallback`,并由宿主展示
> `local_port()`(此时广播发现是降级的)。

Profile 携带 `deviceId`(设备分组)与 `product`(产品标签),对端 UI 应按
deviceId 折叠同一物理设备上的多个产品。

**产品隔离**:不同产品即使共用同一个发现端口,也不应互相出现在 peer 表里
(否则会按对方的 `tcp_port` 去拨、挤占单槽入站)。在 `start()` 之前调用:

- uniffi / KMP / Swift:`DiscoverySession.setProductFilter(listOf("my-product"))`
- Node:`session.setProductFilter(['my-product'])`
- Rust:`DiscoveryConfig { product_filter: Some(vec![...]), .. }`
- 机器级 agent:`luciola-cli agent --product <id>`

不传 / 空列表 = 不过滤(历史开放 mesh)。`restart()` 会沿用同一过滤表。
宿主若选择不过滤,至少必须按 `DiscoveredPeer.product` 自行丢弃其它产品的 peer。


T3 隧道端口分配(公式与配置键自 v2 前移,`tunnel_port` 即刻可用):

| 端口 | 协议/地址 | 归属与公式 |
| :-- | :-- | :-- |
| 17878 | UDP 双栈 | 设备发现(多播);保留给「单引擎设备」,同机第二个产品自选其他端口(见 `docs/PORTS.md`) |
| `secure_port` | TCP | 消息链路:`listen(p)` / `connect(addrs, p, ...)` 每次调用传参 |
| `tunnel_port` | TCP 双栈,仅 Responder | 转发端点 accept;默认 = `secure_port + 1`,`set_tunnel_port(port)` 覆盖(`0` = 恢复推导);**惰性绑定**——`enable_forward_endpoint` 首次启用才占端口,绑定失败经事件报 `forward_bind_failed: ` |
| `listen_port`(TCP) | TCP,绑 `127.0.0.1` | 发起端本地转发 / 响应端 remote forward 监听:`0` = 系统分配(stats 行给实际端口,`stop_*_forward` 接受该值);冲突同步返回 `false` 并报 `forward_bind_failed: ` |
| `listen_port`(UDP) | UDP,绑 `127.0.0.1` | 发起端 UDP 转发监听(T4):同上;每个源地址一条 NAT 式映射,空闲 60s 自动回收(`MuxConfig::udp_idle_timeout`) |

## 2. 生命周期(移动端)

- **Android**:引擎依赖 MulticastLock(库已处理)与前台存活。App 进后台后,
  cached-app freezer 会冻结整个进程——引擎、看门狗全部暂停,回前台自动恢复。
  需要"后台持续可发现/可接收"的产品**必须用前台服务**(Foreground Service +
  `FOREGROUND_SERVICE_CONNECTED_DEVICE`),并把 `AndroidDiscoveryController`
  挂在 service 的生命周期上。
- **iOS**:App 悬挂即暂停;后台发现不可行,只在前台运行。长连接需求考虑
  background task / 推送唤醒,按产品评估。
- 网络变化(VPN 开关、Wi-Fi 切换)时库自动防抖重启引擎(800ms),看门狗在
  网络可用但引擎静默 45s 时重建(最多连续 3 次)。

## 3. 信任与配对(必须做,不可选)

发现是开放的;**数据面默认只对可信设备开放**。

1. 首次启动 `generateDeviceIdentity()`,把 32 字节 seed 存入
   **Keychain(iOS)/ Keystore(Android)/ 系统钥匙串或受限文件(桌面)**——
   不要存明文 SharedPreferences。
2. 配对流程:主机侧 `buildPairingUri(name, product, port, addrs, fingerprint,
   publicKey, pin)`(`publicKey` 传 base64 字符串,可传 `null`)生成二维码
   (渲染用 `renderQrSvg`);手机扫码 `parsePairingUri` 解析,
   **两屏核对 6 位 pin**(不一致=中间人,中止);然后把对端公钥写入
   `TrustStore`。
3. 分级:
   - `Full`(自己的设备):允许无感推送——剪贴板同步的默认形态;
   - `Partial`:可见、每次动作弹确认——文件接收推荐;
   - 未配对:只出现在发现列表,任何数据面动作拒绝。
4. 数据通道一律走 `SecureSession/SecureChannel`:拨号方必须持对端 pinned
   公钥;监听方 TOFU 模式上报对端指纹供 pin 核对后入库。
5. **信标带身份(0.6.0)**:`DiscoverySession::new` 可传 `node_id` /
   `tcp_port` / `public_key`,把信标钉到宿主自己的零信任体系上——对端从
   发现层直接拿到「可拨端口 + 可信公钥」,信标身份 = 信道身份。线格式对
   旧版对端双向兼容(不带 key 的旧信标照常被发现)。

## 4. 安全信道的使用姿势

- `connect(addresses, port, pinnedKey, autoReconnect, listener)`:多地址竞速
  (Happy Eyeballs)后直接在胜出 socket 上握手,无竞速-建连间隙;统一 `dial`
  对 IPv6 链路本地地址自动补 `sin6_scope_id`(显式 `%iface`、`%索引` 或按
  本机网卡归属解析)。
- 断线自动重连(默认 1s→60s 指数退避 + ±20% 抖动,`setRetryPolicy` 可调),状态回调:
  `connecting/connected/retrying/closed/error`。
- 15s 空闲发 keepalive,~30s 判死(`setKeepalive` 可调;Android Doze 下建议调至 45s/90s)。
- `send()` 有界队列(64 帧):返回 false = 未连接或对端卡住,退避重试,
  **不要同步自旋**。
- 监听方 `listen()` 是循环接受:一条连接关闭后自动重新等待。0.6.0 起
  bind/accept 均可被 `disconnect()` 打断——**stop 之后端口立即释放**(老版本
  存在「阻塞在 accept 时 stop 不生效」的僵尸监听;现已由测试钉死)。
- **监听是单槽**:同一时刻只服务一条会话,后来的拨号排在 TCP backlog 里。
  两侧握手都有超时(监听 5s、拨号 10s):连上却不发握手的外来客户端会被丢弃
  并让出槽位,拨号方超时后进入重连,不会永远停在 "connecting"。
- **并发对端不在 FFI 契约内**:`SecureSession::send()` 没有对端参数,一条
  会话只承载一条信道。需要同时服务 N 个对端时,宿主必须为每个对端建独立
  `SecureSession`(各自的监听端口),或走隧道复用;别指望 backlog 排队变成
  并发——2026-11-02 的饿死是握手无超时(已修),并发能力本身仍未提供。
- 监听器是**双栈**单 socket:IPv4 与 IPv6 入站共用一个端口;不可用平台自动
  降级 IPv4-only。

## 5. 事件模型(务必全量实现)

- 发现回调四种事件:`found / updated / lost / error`。
  **`lost` 必须处理**(从 UI 移除节点),否则对端关机后永远"在线"。
- **加密信道 `on_message` 是三参**(0.6.0):`message` + `peerFingerprint`
  (引擎在握手里确权过的发送方指纹,逐帧携带)+ `remoteAddr`(帧的真实
  socket 来源)。宿主用它归属入站帧,**不要再靠会话状态机反查**。
- KMP:`DiscoveryController` 已内置 peer 表维护与老化,宿主只消费
  `onPeersChanged` 快照;`onEngineError` 需要透传到 UI。

### 5.1 结构化错误码(0.10.0)

错误不再只能当人类可读字符串处理。唯一事实来源是
`luciola_proto::ErrorCode`(21 个稳定的 `snake_case` 码),每个 crate 通过
`From<&Err> for ErrorInfo` 映射,三套 FFI 面给出同一套码。

| 面 | 取码方式 |
| :--- | :--- |
| Rust | `ErrorInfo::from(&err)` → `code` / `message` / `retryable()` |
| uniffi(KMP/Swift) | `errorCodes()` 取全集;`classifyError(codeOrDetail, message?)` 归一化回调字符串 → `ErrorInfoDto{code, message, retryable}` |
| Node | `getErrorCodes()` / `classifyError(detail)`;发现 `error` 事件直接带 `code` / `message` / `retryable`;`SecureChannel` 的 `error` / `retrying` 事件额外带 `error` 对象 |

兼容性:

- 既有回调签名不变。`on_error(code, message)` 与
  `on_state("error", detail)` 里的字符串仍是 `"<code>: <message>"`。
- 旧隧道前缀(`forward_bind_failed:` / `tunnel_bind_failed:` /
  `tunnel_link_failed:` / `tunnel_handshake_failed:`)会被归一化成
  `bind_failed` / `io_error` / `handshake_failed`,TUNNEL_SPEC 的线缆字符串
  不变。
- **Node 发现事件是唯一的行为变化**:`message` 不再拼接 code 前缀,改为
  独立的 `code` 字段。宿主应 `switch (event.code)`,而不是解析 `message`。
- 未知码一律降级为 `unknown`,`message` 原样保留;不要因为出现新码就崩溃。
- `retryable` 只是提示:错配的密钥永远不会变对,端口占用通常会自行恢复。

## 6. 已知环境行为(排障表)

| 症状 | 原因 | 处置 |
| :--- | :--- | :--- |
| 引擎"在线"但永远扫不到 | 17878 被同机其他产品占用 | 按产品端口块换端口;`isBound()`/`bind_failed` 会如实上报(不再静默回落) |
| 手机 App 后台"假死" | Android freezer 冻结进程 | 前台服务;回前台自动恢复 |
| 广播全部丢失、单播正常 | TUN 代理(`0.0.0.0/1`)截流受限广播 | 库已走子网定向广播,确认 `subnetBroadcastAddresses()` 非空 |
| macOS UDP 发送报 EPIPE | ICMP 错误粘滞在 socket | Rust 引擎按周期重发自愈;Node 侧裸 dgram 需重建 socket |
| 模拟器 ↔ 宿主机互相不可见 | 模拟器共享宿主网络栈,广播不回环 | 用 manualPeers 单播,或真机验证 |
| iOS 模拟器端口冲突 | 宿主其他应用占用 17878 | 换 DISCOVERY_PORT |

## 7. 协议版本

发现信封带 `v` 字段(当前 1)。旧节点发出的无版本帧按 v=1 解码,双向兼容。
协议破坏性变更会递增 `v` 并在变更日志标注。

## 8. IPv6 发现

引擎是双栈的:v4 socket(子网定向广播)之外,还有一个 IPv6-only socket
(同端口),加入每个物理网卡的 `ff02::1` 链路本地多播组,单播回复按地址族
选择出口 socket。因此:

- IPv4/IPv6 混合网:双路并行,先到先得;
- IPv6-only 环境(国内宽带 GUA 直连场景):多播发现 + GUA 单播均可达;
- `manualPeers` 直接填裸 IPv6 地址(如 `2408:8248::1`)即可。

**实测警告(ff02::1 多播的现实可靠性)**:多播依赖 AP 把组播帧转投给每个无线客户端,
很多家用路由器不转发 STA 间多播(与 mDNS 在廉价路由器上时好时坏同因)。实测中双端
均已正确入组(OS 层确认 en1/wlan0 均在 ff02::1),但一台 AP 始终不投递。因此:
多播是 v6 发现的"零配置路径",**跨网段/不可靠 AP 场景请叠加 manualPeers 单播**(引擎
同时发多播与单播,不冲突)。

## 9. 桌面 agent(同机多产品的推荐形态)

多个桌面产品共存时,不要各自抢 17878——跑一个机器级 agent,由它独占
发现端口并向本机产品分发事件:

```bash
luciola-cli agent            # 默认 unix socket: $TMPDIR/luciola-agent.sock
```

协议(行分隔 JSON):连接即收 `{"type":"hello",...}` + 当前在线节点快照
(每节点一条 `found`);之后实时推送 `found/updated/lost`;发 `ping` 得
`pong`。Node 产品用 `net.connect(sockPath)` 接入即可。

## 10. 链路诊断

`SecureChannel/SecureChannel.stats()`:`framesSent / framesReceived /
connectionsEstablished / reconnectAttempts`——驱动 UI 健康指示与排障。

## 11. 安全备注

安全信道为自研组合(标准原语,SIGMA 式),**未经外部审计**——上线携带
敏感数据前请按 `SECURITY.md` 的流程安排评审;发现帧本身不认证,Profile
字段一律当展示数据处理,信任判断只认 TrustStore + 安全信道。

## 12. 隧道转发控制面(T3/T4)

隧道是**独立于消息链路**的第二条加密链路(`tunnel_port`),数据面(转发字节流)
全程在 Rust/内核内,FFI 只暴露控制面。五个面的 API(uniffi / Node 同名同义):

| 面 | 角色 | uniffi 方法 | Node 方法 |
| :-- | :-- | :-- | :-- |
| 本地 TCP 转发 | Dial | `start_local_forward` / `stop_local_forward` | `startLocalForward` / `stopLocalForward` |
| UDP 转发(T4,NAT 式) | Dial | `start_udp_forward` / `stop_udp_forward` | `startUdpForward` / `stopUdpForward` |
| remote endpoint ACL(T4) | Dial | `enable_remote_endpoint` / `disable_remote_endpoint` | `enableRemoteEndpoint` / `disableRemoteEndpoint` |
| 转发端点 ACL | Listen | `enable_forward_endpoint` / `disable_forward_endpoint` | `enableForwardEndpoint` / `disableForwardEndpoint` |
| remote forward(T4,`-R`) | Listen | `start_remote_forward` / `stop_remote_forward` | `startRemoteForward` / `stopRemoteForward` |

规则与语义(三端一致):

- **ACL 默认拒绝**:端点规则表为空/未启用 = 全拒。规则主机为 IP 字面量或
  主机名;`udp=true` 的规则同时放行 UDP 拨号(TCP 拨号也放行),`udp=false`
  仅 TCP(v1 语义)。拒绝回 `OPEN_ACK(1)`,**永不拨号、永不解析**。
- **主机名目标(T4)**:`start_local_forward` / 规则里的主机名由**对端**解析,
  并按会话钉扎(同一隧道会话内同一主机名只解析一次,防 rebinding)。多地址
  结果优先取 IPv4。
- **remote forward(T4)**:响应端把本机 `127.0.0.1:listen` 的连接经隧道转发到
  **对端机**上的目标——方向与本地转发相反。发起端必须 `enable_remote_endpoint`
  放行目标(默认拒绝);**发起端是旧版本(v1)时不要启用** remote forward
  (对端 mux 会按协议违规终止会话)。
- **`forward_stats()`**:每条注册一行,`kind` ∈ {"local", "udp_local",
  "remote_endpoint", "endpoint", "remote"};断链重建期间 `active=false`,
  计数(含 `dial_denied`——安全模型最该被看见的数字)跨重建折叠累计。
- **隧道 keepalive(T4)**:`set_tunnel_keepalive(intervalMs, deadAfterMs)`
  (默认 15s/45s;`intervalMs=0` 关闭)。对 v2 对端,静默超过
  `deadAfterMs` 即判死重建;**对 v1 对端永不判死**(旧版不回 PONG),避免误杀。
- 转发连接**不跨重连存活**(浏览器/WS 自动重试);懒建立:注册任意转发/
  端点后才占 `tunnel_port`。

## 13. 统一无感连接入口(`LuciolaNode`)

新接入的产品优先直接使用统一门面 `LuciolaNode`(而非手动拼接发现、网卡分类、
信任库、地址簿、叠加 VPN 与 WAN 信令)。其默认策略(`NodeTransportPolicy::seamless()`
/ `defaultSeamlessTransportPolicy()`)开箱即支持三层自动切换:

1. **物理局域网(`LanDirect`)**:双栈广播发现 + Happy Eyeballs 直连;
2. **叠加 VPN(`OverlayDirect`)**:自动识别 ZeroTier / Tailscale / WireGuard 网卡
   (避开代理 fake-IP `198.18.0.0/15`),并在每次加密握手后自动交换叠加单播 IP,
   即使组网不支持广播(如 Tailscale CGNAT 或 iOS `utun`)也能直连;
3. **广域网自动唤醒(`WanHolePunched` / `WanRelay`)**:在存在本地 `Full` 信任设备时,
   后台仅维持 **1 条** `/mailbox` 休眠 WebSocket;离网端发起 `send()` 时自动发送
   Ed25519 签名 + AEAD 加密的 `POST /knock` 唤醒内网主机并建连,零配对时零外网流量,
   未信任方的 knock 在解密前直接丢弃;回到局域网后自动无感升级回 `LanDirect`。

Android 端直接使用 `AndroidLuciolaNode`:自动托管 `MulticastLock`、`AndroidNetworkGuard`
(代理 TUN 自动绕行物理网卡,叠加 VPN 活跃时自动放行不劫持 `tun0`)与 `AndroidNetworkMonitor`。
Rust 端直接调用 `luciola::node::LuciolaNode::start(...)`,iOS/Swift 端直接调用 UniFFI
生成的 `LuciolaNode.start(config:listener:)`。
