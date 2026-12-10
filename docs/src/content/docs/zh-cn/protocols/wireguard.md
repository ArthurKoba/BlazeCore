---
title: "WireGuard"
description: "blazecore wireguard 配置。"
---

**完整示例：** [wireguard_server.yaml](/zh-cn/examples/wireguard_server/)。在部署之前调整地址和机密。

WireGuard 在普通客户端和服务器配置中使用 `protocol: {type: wireguard}`。在 Unix 和 Windows 上，默认启用的 `wireguard` Cargo 特性通过用户态 GotaTun 设备和 smoltcp 协议栈提供标准 WireGuard。添加 `amnezia` 映射会选择独立的 `amneziawg` 特性。如果所选后端未启用，配置验证将返回 `Unsupported`。

在客户端和服务器的 `protocol` 中，可以通过 `backend` 为每个端点指定策略。可选值为 `auto`、
`prefer_userspace`、`require_userspace`、`prefer_native` 和 `require_native`。
默认值 `backend: auto` 为 WireGuard 选择 GotaTun，为 AmneziaWG 3.1 选择 awgtun。
当前构建中的 `prefer_userspace` 和 `require_userspace` 均使用对应的用户态后端。
`prefer_native` 会回退到当前协议配置对应的用户态后端，并在准备配置时记录原因。
普通客户端或服务器的 `protocol` 项使用 `require_native` 会返回 `Unsupported`。
指向同一出站端点的配置必须使用相同的后端策略。

`traffic` 可选 `tcp_udp`（默认使用流代理）或 `raw_ip`（完整 IP 路由）。
在 `tcp_udp` 模式下，默认 TCP 内存预算为 32 MiB。

## 完整 IP 路由

设置 `protocol.traffic: raw_ip` 可在 WG/AWG 对端、LAN 与原始 TUN 之间保留内层地址并转发完整
IPv4/IPv6 数据包，包含 ICMP、任意 IP 协议、IPv4 选项/分片和 IPv6 扩展头。
同一服务器的不同对端可直接互通；反向流量不依赖先前的 TCP/UDP 连接。
参考[双城市 hub 示例](/zh-cn/examples/wireguard_sites/)和[原始 TUN](/zh-cn/config/tun/)。

服务器对端的 `allowed_ips` 声明认证源地址和站点目的前缀。站点/TUN 归属必须明确；出站客户端的
`/0` 仅授权该对端，不会加入反向站点 FIB。服务器规则按目的 IP 首次匹配：`block` 拒绝，`allow` 不指定
链/direct 使用站点 FIB，单个固定原始 WG/AWG 客户端选择出站。域名/端口、选择器、地址重写、
代理链、嗅探、DNS 劫持和流资源限制会被拒绝。同一 key/endpoint 不能同时服务 flow 与 raw 消费者。

支持 UDP 的外层 `peer_client_chain` 可以承载加密数据报，内层 IP 数据包仍按原始路由规则转发。
使用承载链时，每个对端都必须配置固定端点，且同一个端点不得配置本地监听地址或绑定接口。

隧道之间转发仅减少一次 TTL/hop-limit，主机 TUN 接入不添加额外 hop。
IPv4 可按出口 MTU 有界重新分片；DF/IPv6 在有适当本地地址时返回 ICMP PMTU 错误。
Link-local 保持端口作用域。原生 OS-FIB 配置保留独立的平台适配器和所有权契约。

## Linux 预配置 WireGuard 接口

`global_settings.linux_wireguard` 连接到一个已存在的 Linux WireGuard 接口，
仅支持单个固定的标准 WireGuard 对端。运行时要求内核已注册 WireGuard family，
且进程在接口所属网络命名空间中具备 `CAP_NET_ADMIN`。
默认的 `initial_state: down_empty` 要求接口在启动前处于关闭状态，且 WireGuard 配置为空。
名称、别名、地址、MTU 和路由须与预设一致。

```yaml
- global_settings:
    linux_wireguard:
      device_name: "wg-operator"
      device_alias: "operator-managed-wg"
      backend: require_native
      private_key: "<client-private-key>"
      listen_port: 51820
      mtu: 1408
      addresses: ["10.77.0.2/32"]
      routes: ["198.51.100.0/24"]
      underlay_device: "eth0"
      underlay_prefix: "192.0.2.0/30"
      underlay_mark: 0x4262
      underlay_table: 177
      peer:
        public_key: "<peer-public-key>"
        endpoint: "192.0.2.2:51820"
        allowed_ips: ["198.51.100.0/24"]
```

请在 BlazeCore 将要运行的独立网络命名空间中创建 WireGuard 或 AmneziaWG 接口，并将接口
保留在该命名空间。内核将 UDP 套接字绑定到接口创建时的命名空间。RTNetlink 返回的是接口
当前所在的命名空间。

在该命名空间内，为 IPv4 和 IPv6 分别安装匹配完整 `underlay_mark` 掩码的规则。
规则必须在本地查询之前，且是标记流量可匹配的第一条规则。所选表在两个地址族中均须包含
不可达默认路由，并在相应地址族中包含一条经 `underlay_device` 直达 `underlay_prefix` 的路由。
这将认证对端漫游后的外层 UDP 流量限制在指定网段内。`routes` 描述 WireGuard 接口上已经配置的主路由表路由。

对每个受保护的地址族，标记为 0 且未绑定出站接口的流量必须依次进行无条件的
`local` 和 `main` 查询。`main` 表应保留配置中指定的 WireGuard 路由，移除与受保护
前缀同样具体或更具体的竞争路由。`local` 表只允许分配给操作员隧道接口的地址所对应
的内核主机路由与受保护前缀重叠。BlazeCore 会重新检查此范围，发现偏离时清除
自身配置的隧道身份。请使用独立的防火墙，在两次检查之间阻止受保护前缀的明文流量外泄。

在 `down_empty` 模式下，IPv4 直连单播路由应设置 `scope host`，以便在接口关闭时添加，
并在停止后保留在主路由表中。
为 `wg-operator` 分配 `10.77.0.2/32` 后，在独立网络命名空间中添加示例路由。

```sh
ip -4 route add unicast 198.51.100.0/24 dev wg-operator scope host src 10.77.0.2 table main
```

模块注册、接口创建、地址、路由、DNS 和防火墙均由管理员管理。在 `down_empty` 模式下，
BlazeCore 验证范围、写入 WireGuard 配置并启用接口。停止时停用同一接口并清除其配置。
命名空间的私有日志记录归属信息。日志中没有密钥。重载可保留原配置，新增、删除或修改
该配置需重启。`prefer_native` 仍要求相同的预配置接口，原生路径不可用时返回错误。

### 通过 IPv4 底层网络传输受保护的 IPv6 流量

标准 WireGuard 可设置 `initial_state: up_keyless`，使用管理员已启用且未配置私钥和对端的接口。
沿用示例中的 IPv4 底层网络和流量标记规则。将 `addresses` 设为 `["fd77::2/128"]`，
将 `routes` 和 `peer.allowed_ips` 均设为 `["fd77::1/128"]`。

在独立网络命名空间中，为空接口配置与预设完全一致的监听端口和标记，再启用接口并添加
受保护的地址和主路由表中的直连路由。

```sh
ip link set dev wg-operator addrgenmode none
wg set wg-operator listen-port 51820 fwmark 0x4262
ip link set dev wg-operator up
ip -6 addr add fd77::2/128 dev wg-operator nodad noprefixroute
ip -6 route add fd77::1/128 dev wg-operator src fd77::2 table main
```

BlazeCore 只配置自己的私钥和对端。停止时清除自己的私钥并移除其对端，保留接口的启用状态、
UDP 套接字、标记、地址及路由。BlazeCore 核实管理员的原有预设仍然有效，并确认私钥和对端已清除后，
删除第 2 版日志。若接口标识、监听端口、标记或已配置的设备或对端身份与日志不符，恢复过程保留接口和日志。
若仅启动预设发生变化，恢复过程会移除 BlazeCore 所拥有的密钥和对端，保留日志并拒绝启用。
恢复管理员原先配置的接口范围，并使用原预设启动，以完成恢复。

若要使用原生 AmneziaWG，请在此配置中加入 `version: "3.1"` 的 `amnezia` 映射。
需要启用 `amneziawg` 特性，由管理员预先创建 `amneziawg` 接口，并注册支持
[AmneziaWG 3.1 ABI](https://github.com/amnezia-vpn/amneziawg-linux-kernel-module/tree/63ed35de3d3f135b17e8eae0b84949e7700303be)
的 Generic Netlink v3 family。在关闭的接口上预配置整形参数，私钥、对端、监听端口和标记留空。
BlazeCore 在启用前和运行期间核对整形参数，关闭时清除自己应用的配置并保留管理员配置的整形参数。

原生 AmneziaWG 的范围受内核 ABI 位宽限制，`reject_after_time` 只能使用默认值或固定 180 秒。
随机尾部要求 `s1` 至 `s4` 偏移相等。启用且上下限不等的垃圾包长度范围在内核中使用
`jmax - 1` 作为包含上限。原生配置中的 `i1` 至 `i5` 必须留空。
内核返回的是初始包的描述，配置更新失败后，描述可能与实际生成的包不一致。

## Windows 预配置 WireGuardNT 适配器

`global_settings.windows_wireguard` 使用预配置的 WireGuardNT 1.1 适配器和
`BlazeCoreNativeGuard` Windows 服务。启动普通 BlazeCore 进程前，先安装规定版本的官方 SDK
和服务。服务管理适配器的启用和 WFP 策略。适配器处于关闭状态时，在 Windows 中配置密钥、
IP 地址、路由、MTU 和转发。

```yaml
- global_settings:
    windows_wireguard:
      interfaces:
        - role: server
          backend: require_native
          adapter_name: "OperatorWireGuard"
          adapter_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          underlay_guid: "b719f24c-60a3-4f75-b3b8-d6a9cdbef5df"
          underlay_prefix: "192.0.2.0/24"
          mtu: 1408
          addresses: ["10.77.0.1/32", "fd77::1/128"]
          routes: ["10.10.0.0/24", "10.20.0.0/24", "fd10::/64", "fd20::/64"]
          listen_port: 51820
          public_key: "<adapter-public-key>"
          peers:
            - public_key: "<site-a-public-key>"
              endpoint: "192.0.2.2:51820"
              allowed_ips: ["10.10.0.0/24", "fd10::/64"]
            - public_key: "<site-b-public-key>"
              endpoint: "192.0.2.3:51820"
              allowed_ips: ["10.20.0.0/24", "fd20::/64"]
      forwarding:
        - ingress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          source: "10.10.0.0/24"
          egress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          destination: "10.20.0.0/24"
        - ingress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          source: "10.20.0.0/24"
          egress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          destination: "10.10.0.0/24"
        - ingress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          source: "fd10::/64"
          egress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          destination: "fd20::/64"
        - ingress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          source: "fd20::/64"
          egress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          destination: "fd10::/64"
```

请替换示例中的标识和公钥，并在适配器中配置私钥。为每个端点配置一条精确的底层主机路由，
并在各站点路由器上配置 LAN 路由。示例在同一适配器上允许两个站点双向转发。
如需桥接用户态 WireGuard 或 AmneziaWG，请在 `packet_bridge` 中声明预配置的 Wintun
适配器，并添加对应的非托管 `stack: raw_ip` TUN 条目。

原生模式支持标准 WireGuard，端点须使用固定的 IP 地址和端口。安装、启用和恢复的详细说明请参阅
[Windows 原生 WireGuard 约定](https://github.com/KobaProduction/BlazeCore/blob/master/docs/windows-native-wireguard.md)。


## 用户态客户端和服务器

请参阅[服务器](/zh-cn/examples/wireguard_server/)和[客户端](/zh-cn/examples/wireguard_client/)示例。部署前必须更换其演示密钥。使用 `wg genkey` 生成私钥，并使用 `wg pubkey` 导出其公钥。切勿共享私钥。

| 字段 | 含义 |
| --- | --- |
| `private_key` | Base64 编码的 32 字节私钥 |
| `addresses` | 非空本地隧道 CIDR；每个家庭最多一个地址 |
| `peer_client_chain` | 可选的客户端链将加密的 UDP 数据包传送给对等方；接受正常的组、内联和池语法 |
| `mtu` | 内部IP MTU，默认1408；支持范围 1280-1420 |
| `resource_limits` | [与 TUN 相同的字段](/zh-cn/config/tun/#resource-limits-and-device-framing)，具有有限的 WireGuard 默认值 |

WireGuard 默认为 32 MiB TCP 内存预算、256 个 TCP 连接、1,024 个 UDP 会话、4,096 个 UDP 目标、每个会话 64 个目标以及 8 MiB UDP 队列。其 TCP 缓冲区大小仍为 32 KiB。显式值会覆盖这些默认值； TUN 限制约束仍然适用。

这些字段位于 `protocol` 内部。 WireGuard 意味着 UDP； `transport: udp` 是可选的。 TCP/QUIC 传输及其套接字设置被拒绝。

客户端有一个远程对等点。它的普通 `address` 标识该对等点； `public_key`、可选的 `pre_shared_key`、`allowed_ips` 和 `persistent_keepalive` 直接属于 `protocol`，而不是 `peers` 列表：

```yaml
- client_group: vpn
  client_chains:
    - address: "vpn.example:51820"
      protocol:
        type: wireguard
        private_key: "<client-private-key>"
        public_key: "<server-public-key>"
        addresses: ["10.77.0.2/32"]
        allowed_ips: ["0.0.0.0/0"]
        persistent_keepalive: 25
```

省略的客户端`allowed_ips`默认为`["0.0.0.0/0", "::/0"]`；明确的空列表拒绝。 `addresses` 仍然是必需的。没有本地隧道地址的地址族的路由无法关闭。这些设置不会安装主机路由。对于多个上游，配置单独的客户端或组池。

服务器有一个非空的 `protocol.peers` 列表。每个对等点都需要 `public_key` 和显式非空 `allowed_ips`。可选字段为 `pre_shared_key`、`endpoint: "host:port"` 和 `persistent_keepalive`（以秒为单位）（零将禁用它）。对于向直接侦听服务器发起的对等点，省略 `endpoint`：

```yaml
- address: "0.0.0.0:51820"
  protocol:
    type: wireguard
    wireguard_name: gateway
    private_key: "<server-private-key>"
    addresses: ["10.77.0.1/32"]
    peers:
      - public_key: "<client-public-key>"
        allowed_ips: ["10.77.0.2/32"]
  rules:
    - masks: ["192.168.10.0/24"]
      action: allow
```

对等主机名在准备期间解析，并在重新加载时刷新。直接模式选择与绑定套接字兼容的地址。
经过身份验证的 WireGuard 漫游也可以更新活动对等地址。

如果 Android 或 iOS 配置中的对等地址使用主机名，请将
`global_settings.wireguard_bootstrap_dns` 设置为 UDP DNS 服务器的字面量套接字地址，
例如测试网络中的 `192.0.2.53:53`。BlazeCore 通过 VPN 的套接字保护 API 发送查询。
应用报告网络变化后，BlazeCore 重新构建引导解析器。如果新结果不再包含直接对等方
之前使用的配置地址，BlazeCore 会更新该地址。TUN 和路由在更新期间继续运行。

不同对等方的允许前缀不得重叠。密钥须唯一，且对等方不能使用本地密钥。
为每个客户端分配不同的隧道地址。

服务器 `address` 必须是带有非零端口的 UDP 套接字地址字面量，不支持主机名、端口范围或 Unix 套接字路径。`0.0.0.0:51820` 仅监听 IPv4；`[::]:51820` 在支持的情况下使用双栈套接字。直接客户端绑定临时双栈通配地址，IPv6 不可用时回退到 IPv4。外层套接字支持移动平台套接字保护和接口绑定。可选的 `bind_interface` 在客户端配置级别或服务器的 `protocol` 中设置。Linux、Android、Fuchsia 和 Windows 均支持此选项。在 Windows 上，别名用于选择外层 UDP 包的出站接口。WireGuard 在用户态网络栈上运行。

服务器需要显式非空顶级 `rules`，并且可以指定顶级 `dns` 和 `sniff`。缺少、无效或为空的规则拒绝； `rules: block-all` 有效。 `protocol.wireguard_name` 为服务器提供稳定、区分大小写的标识。当省略、为 null 或为空时，服务器的公钥将提供其身份。重复的名称或重复的未命名公钥身份会拒绝配置，即使具有不同的侦听地址。基于名称的身份和基于密钥的身份是分开的。客户端重复数据删除保持不变。重新排序服务器或添加客户端不会更改服务器身份或私有 Fake DNS 所有权。使用显式名称在密钥轮换期间保留所有权；更改有效身份会创建不同的上下文，并且现有状态文件会拒绝新所有者。规则使用正常的目标掩码、覆盖和客户端链。客户端接受对其传出流的回复，而不是未经请求的入站流。目标规则不提供超出加密密钥源验证的对等授权。经过身份验证的对等方可以访问网关的本地服务，除非规则阻止它们。服务器示例阻止环回和链路本地目的地；当对等方不应访问网关的 LAN 时，也会限制专用网络。

使用第一跳的客户端组，或将完整的客户端配置内联：

```yaml
client_chain:
  - vpn
  - address: "10.77.0.10:1080"
    protocol: {type: socks}
```

第二跳是可选的。 WireGuard 不能出现在 TLS/WebSocket 内部或后面的跃点。丢失的路由、地址族、故障端点或不可用的对等点永远不会导致直接回退。

要将代理**置于** WireGuard 之前，请在其协议内配置 `peer_client_chain`：

```yaml
peer_client_chain:
  - address: "relay.example:443"
    protocol:
      type: tls
      protocol:
        type: vless
        user_id: "b85798ef-e9dc-46a4-9a87-8da4499d36d0"
        udp_enabled: true
```

有效路径为 `blazecore -> peer client chain -> WireGuard peer -> optional inner proxy chain -> destination`。路由规则仍在第 0 跳选择 WireGuard。参见[完整的绕行示例](/zh-cn/examples/wireguard_outer_chain/)。

对等链使用正常的内联、命名组和池语法。他们的最后一跳必须支持UDP；较早的跃点可能仅是 TCP。 VLESS、VMess 和兼容的 Shadowsocks/AnyTLS UDP-over-TCP 配置有效。 blazecore'SOCKS出站仅实现了CONNECT，而Trojan出站UDP未实现，因此两者都不能是最终UDP跳。池选择具有 UDP 能力的最终成员。选择在协会的生命周期内保持固定；重新连接可能会选择另一个成员。

一个持久关联由所有内部流共享到每个解析的对等目的地；具有相同解析目的地的对等体共享关联。没有打开本机 WireGuard UDP 监听器。在第一个承载层客户端上配置物理接口绑定，而不是 WireGuard 套接字。代理服务器必须省略其顶级侦听 `address` 并在每个对等方上指定 `endpoint` 和非零 `persistent_keepalive`。它发起握手以建立返回映射，然后其普通 `rules` 处理传入隧道流。它不能通过代理接受任意公共对等点。请参阅[代理服务器示例](/zh-cn/examples/wireguard_proxied_server/)。 `peer_client_chain` 与服务器侦听地址或 WireGuard 套接字接口绑定冲突。当出站内部流需要握手时，没有 keepalive 的客户端会发起握手。

绕行的目的地对于配置生成是固定的。它们的消息流不公开源地址，因此不支持任意对等地址漫游。对等主机名更改需要重新加载。对等和外部代理引导程序使用独立于路由 DNS 和服务器的 `dns` 的本机 DNS。确保主机 DNS 和主机路由本身不需要建立隧道。

外部连接和阻止写入尝试在 10 秒后超时。失败的流会重试，延迟时间从 250 毫秒到 10 秒，永远不会回退到直接 UDP。离线/溢出数据包被丢弃而不是无限期地缓冲； WireGuard 和内部 TCP 执行正常重试。使用 `persistent_keepalive` 维护空闲代理 UDP 映射。没有流错误的静默黑洞仍然是 UDP 损失。队列最多可容纳每个目标 64 个数据包和 64 个聚合接收数据包，外部数据报限制为 2048 字节，高于支持的内部 MTU 加上 WireGuard 开销。关闭等待工人释放他们的协会。

对等链本身可以从另一个 WireGuard 客户端开始。依赖关系首先启动，无论声明顺序如何；自我依赖和间接循环（包括池替代方案）被拒绝。直接 WireGuard-in-WireGuard 承载层需要 `round_up(inner_mtu, 16) + 80 <= carrier_mtu`，保守地考虑 IPv6、UDP 和 WireGuard 开销。例如，内部 MTU 1280 适合承载层 MTU 1408。承载层分段数据包之后的 TCP 代理则相反。外部路径MTU仍然需要承载层调整； UDP-over-TCP 可以引入队头阻塞。

即使在不同组或内联位置之间复制，相同的客户端在每个配置生成中共享一台设备。身份是配置的对等地址、派生的客户端公钥和服务器公钥，而不是已解析或漫游地址。 WireGuard 默认值和等效的密钥/地址/路由编码，加上承载层接口和 TCP 套接字默认值，在比较之前进行标准化。本地地址前缀被规范化为主机前缀；路由前缀保留其含义。其他承载层协议设置按照配置进行比较。相同身份的冲突地址、路由、PSK、MTU、限制、接口或对等链会被拒绝，而不是默默地合并。不同的身份和服务器保持独立。未使用的客户端组不打开任何套接字。未引用的 WireGuard 路由的 DNS 组已验证但未准备；通过服务器或 TUN `dns` 字段选择组会激活其设备。

DNS 保持独立配置。仅定义 WireGuard 客户端不会对应用程序的默认本机 DNS 进行隧道传输。显式 TCP DNS、DoT 和 DoH 客户端链可以使用 WireGuard 和文字上游 IP。在需要时使用 `server_name` 进行 TLS 身份验证。 UDP DNS、HTTP/3 DNS、WireGuard 链上的主机名上游以及 WireGuard 路由的 DNS 组上的引导依赖项被拒绝。端点引导使用在隧道启动前可访问的解析器。

这是 TCP/UDP 代理，而不是任意 IP 路由。远程目标看到网关的传出代理连接，而不是原始客户端的源地址。非 blazecore 网关必须为其后面的目的地提供所需的路由和转发或 NAT。未实现 ICMP 转发、IP 片段重组、点对点 IP 转发、WARP 保留字节和 wg-quick 导入。

在传输解析之前，会丢弃碎片输入和不支持的 IPv6 扩展链。 TCP 通告从 MTU 派生的 MSS。大于 MTU 减去 28 字节 (IPv4) 或 48 字节 (IPv6) 的出站 UDP 写入将被丢弃并计数，而不关闭流；它们永远不会被截断。 UDP 队列预算耗尽也会丢弃单个写入。在 MTU 1408 下，有效负载限制为 1380 和 1360 字节。入站转发中过大的 UDP 响应将被丢弃。大型 DNS 回复应使用基于 TCP 的传输。降低受限底层的 MTU；不提供自动路径 MTU 发现。从高于本地 MTU 的对等方收到的数据包也会被丢弃。配置双方匹配的MTU，包括默认为1420的对等体，而不是blazecore'1408； TCP MSS 协商不保护 UDP 流量。

默认准入限制为 256 个 TCP 连接、32 KiB TCP 缓冲区、32 MiB TCP 缓冲区预算、1024 个 UDP 会话、4096 个 UDP 目的地、每个入站 UDP 会话 64 个目的地以及 8 MiB 排队UDP 有效负载。 UDP 转发和出站关联具有单独的有界池。缺失或空限制字段使用 WireGuard 默认值，而不是无限制的 TUN 默认值。协议栈数据包和命令队列的上限为 64；入站 UDP 会话和目标的上传队列上限为 128，队列满时仍会丢包。入站 UDP 响应会等待有界转发队列中的可用容量；如果响应队列持续 30 秒没有可用空间，则关闭该目标连接。这些预算涵盖建模的 blazecore 拥有的状态，而不是总进程 RSS 或所有 GotaTun 状态。

TCP 缓冲区绑定通告的接收窗口和隧道中的传输数据。 32 KiB 窗口将单个流量限制为大约 5 Mbit/s（50 ms RTT 时）或 2.6 Mbit/s（100 ms RTT），高于其他瓶颈。对于更高带宽、更高延迟的链接，请将 `resource_limits.tcp_buffer_size` 设置为 262144 (256 KiB)。每个流有四个缓冲区预算，因此在该大小下保留 256 个连接还需要 `tcp_memory_bytes: 268435456` (256 MiB)；默认 32 MiB 预算仅允许 32 个连接。根据测量的 RTT、吞吐量和可用内存进行调整，而不是无条件地增加缓冲区。

定期日志报告端点流量/丢弃计数以及每个对等方的公钥、握手期限和字节计数器。私钥和 PSK 已被编辑。

准备失败保留旧配置。重新加载激活会停止现有隧道流并重建端点；会话不会迁移。激活期间绑定失败会触发回滚到之前的配置，但断开的隧道会话不会恢复。如果回滚失败，blazecore 将以状态 1 退出。关闭会等待缓冲的 UDP 任务在重新绑定之前释放其套接字。无需清理主机路由。
