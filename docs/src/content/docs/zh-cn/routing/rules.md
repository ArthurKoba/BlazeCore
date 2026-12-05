---
title: "规则系统"
description: "blazecore 规则系统配置。"
---

规则决定传入连接的路由方式。

<a id="anti-dpi-for-direct-routes"></a>

### Direct 路由的 Anti-DPI 配置

在 `global_settings.anti_dpi_profiles` 中定义命名配置，并在允许规则中用 `anti_dpi` 选用。该规则的每个备选路由都必须只有一跳 Direct。入站监听器使用共享路由流程，在选定规则之前可检查流量开头，识别协议或主机名。选定的 Direct 出站在转发时应用该配置。
设置 `sniff: false` 时，如果根据已知目的地信息即可选定普通 TCP 路由，该路由无需等待其他规则的配置检查流量开头。若 TLS、HTTP 和未分类 TCP 的裁决相同，TCP 协议规则可按已知主机名、IP 地址或端口直接判定匹配或不匹配。前面的规则一旦可以选定，便不等待后面的协议规则。若选路首先需要 DNS 解析，监听器仍可能先检查流量再解析。
如果已知目的地信息足以选定带配置的 Direct 路由，SOCKS CONNECT 会先返回建连结果，再等待配置所需的前缀字节。选路所需的前缀检查仍在选择出站之前进行。
应按目标流量选择配置，并为 UDP 制定明确策略。如果允许规则只匹配与单个配置不相容的传输协议，配置校验会拒绝该规则。如果规则可以匹配两种传输协议，选定后发现传输协议不匹配时，会终止连接尝试。

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-split: {strategy: tls_record_split}
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions:
        all:
          - protocol: tls
          - domain_suffix: [example.org]
      anti_dpi: tls-split
    - conditions: {any_destination: true}
      action: allow
```

要让多条允许规则共享配置，使用 `client_group`、`anti_dpi` 和 `client_chain` 定义命名 Direct 出站。最后一项可以写为 `direct`，也可以写成带套接字设置的单个内联 Direct 客户端。规则只能有一个路由备选项，并且只能把该名称作为其中的唯一一跳。采用此形式时，将 `anti_dpi` 配置在命名出站上。允许规则均可引用这些名称，包括通过 `rule_group` 共享的规则。

命名 Direct 出站可以绑定一个配置名，也可以同时填写 `tcp` 和 `udp`，为两种传输协议分别选择配置。填写单个配置名时，仍遵守该配置的传输协议要求。命名 Direct 出站还可使用 `anti_dpi: {tcp: {tls: tls-split, http: http-host}}`。可填写一个或两个 TCP 协议分支，每个分支可指定 TCP 配置，或设置为 `{action: pass}` 或 `{action: reject}`。至少一个分支必须指定配置。用可选的 `udp` 项添加 UDP 配置。省略时，UDP 会在建连前被拒绝。

使用 TCP 协议映射时，BlazeCore 根据首次解析出的 TLS ClientHello 或 HTTP 请求头部选择一次，即使设置了 `sniff: false` 也一样。显式 `{action: pass}` 会在选定的 Direct 路由上原样转发已识别的协议，即使设置了 `tcp.unmatched: reject`。显式 `{action: reject}` 会在转发任何应用字节之前关闭已识别的流，即使设置了 `tcp.unmatched: pass`。如果没有匹配的分支，`tcp.unmatched: pass`（默认）会原样转发该流，`reject` 则会在转发任何应用字节之前关闭该流。这也适用于检查预算内无法分类的截断前缀或不支持的前缀。此选择只作用于已经选定的 Direct 出站，不会回退到其他路由。对于延迟检查的 SOCKS 流程，客户端发送前缀之前便可能已建立出站 TCP 连接并收到 SOCKS 确认。如果策略随后拒绝该连接，双方连接都会关闭，前缀不会被转发。

如果命名 Direct 出站的 TCP 映射可通过显式拒绝分支或 `unmatched: reject` 拒绝流量，可在该出站上设置 `tcp_reject_before_dial: true`。如果 SOCKS 客户端正等待回复才会发送数据，BlazeCore 会先发送并刷新一条成功回复，再检查前缀。只有允许通过的流才会建立出站 TCP 连接。如果后续建连失败，客户端会看到成功回复后的连接关闭。默认值 `false` 保留 SOCKS 的延迟检查行为，包括在出站建连失败时发送失败回复。两种模式采用相同的选路 DNS 和完整前缀检查规则。启用后，`/rules` 会显示 `tcp_reject_before_dial`。

如果允许规则只能匹配命名 Direct 出站拒绝的协议，配置校验会拒绝该规则。例如，只匹配 `protocol: tls` 的规则不能使用 `tls: {action: reject}`，即使设置了 `unmatched: pass`。

BlazeCore 能提前确定选定路由时，命名 Direct 出站可以限制其配置触发的 TCP 前缀检查。可选项 `tcp_inspection_timeout_ms` 接受 1 至 300 毫秒，默认 300。可选项 `tcp_inspection_max_bytes` 接受 1 至 65,536 字节，默认 65,536。这两项都要求 TCP 绑定需要检查前缀。BlazeCore 只检查限制内的字节。如果策略允许该流，其他已缓冲的字节仍会保留以供转发。延迟检查的 SOCKS 在发送成功回复后开始等待。如果选路本身需要查看前缀，则采用默认选路限制。

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-split: {strategy: tls_record_split}
      quic-repeat: {strategy: quic_initial_repeat}
- client_group: protected-direct
  anti_dpi: {tcp: tls-split, udp: quic-repeat}
  client_chain: direct
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions: {domain_suffix: [one.example]}
      client_chain: protected-direct
    - conditions: {domain_suffix: [two.example]}
      client_chain: protected-direct
    - conditions: {any_destination: true}
      action: allow
```

<a id="automatic-outbound-profile-selection"></a>

### 自动选择出站配置

在只有一跳 Direct 的 TCP 允许规则上设置 `anti_dpi_auto`。按优先顺序列出一至四个现有 TCP 配置，并填写允许目标上的 HTTPS 探测 URL。该 URL 固定主机和端口。端点应由你控制，并返回带响应体的成功响应。私有端点可以通过可选的 `ca_pem` 指定已配置的 CA。

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-small: {strategy: tls_record_split, record_split_offsets: [4]}
      tls-large: {strategy: tls_record_split, record_split_offsets: [12]}
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions: {all: [{network: tcp}, {domain: [owned.example]}]}
      client_chain: direct
      anti_dpi_auto:
        target: https://owned.example/health
        profiles: [tls-small, tls-large]
    - conditions: {any_destination: true}
      action: block
```

BlazeCore 依次用每个候选配置尝试一次有界的 HTTPS 交换，采用第一个确实作用于 ClientHello 且收到经过证书验证的响应的配置。每次尝试连接首个符合条件的解析地址。启用网络观察器时，只要地址和出站网络仍符合条件，已验证的配置可复用最多 300 秒。若一轮探测用尽所有候选，则另有 10 秒重试间隔。在此期间，路由会拒绝连接。如果配置了 `fallback_profile` 且地址仍符合条件，也可使用该备用配置。备用配置沿用同一 Direct 跳点和获准访问的目的地。每条用户连接只发送一次。

Windows 和 Linux 的守护进程会观察操作系统的网络变化，并丢弃旧网络上的探测结果。已建立的流继续使用现有连接。重新加载规则会创建新的选择状态。对于没有网络观察器的运行环境，一轮探测完成后，后续流会重新执行检查。

以域名表示的目标在选路过程中必须仍是带名称的逻辑目的地，客户端可见的 TLS 服务端名称也必须与它一致。解析到多个名称共享的 IP，并不足以授权该域名目标。以 IP 字面量表示目标时，应使用对该 IP 有效的证书。

如要使用 HTTP/3，在 UDP 允许规则中将 `transport: http3` 加入 `anti_dpi_auto` 配置，并引用 `quic_initial_repeat` 或 `quic_initial_reorder` 配置。域名必须同时匹配逻辑目的地和 QUIC ClientHello 中可见的 TLS 服务端名称。带目的地址的 SOCKS 和 PacketFlow 可以在启动预算内从多个数据报中收集此 ClientHello。如果设置 `sniff: false`，该名称只用于判断是否允许使用配置。IP 目标要求证书对该 IP 有效。探测先观察配置对数据报是否产生预期效果，再验证 HTTP/3 响应成功。它与 TCP 独立维护选择状态。

HTTP/3 规则默认使用 QUIC v1。如果调用方和探测端点都使用 QUIC v2，请设置 `quic_version: v2`（位于 `anti_dpi_auto` 下）。探测及调用方的 Initial 都必须使用配置的版本。版本不匹配会在选择配置或手动回退之前失败。

在 Linux 上，命名 Direct 出站可将 `max_segment_size` 设置为 88 至 32767 字节。BlazeCore 会在连接之前对每个 TCP 候选套接字设置 `TCP_MAXSEG`。实际 MSS 由内核根据路径和 TCP 选项决定。该设置只作用于选定的出站套接字，UDP 流量不变。其他平台会在配置校验时拒绝此项。

在 Linux 上，`receive_window_clamp` 接受 4096 至 65535 字节。BlazeCore 在连接之前对每个出站 TCP 候选套接字设置 `TCP_WINDOW_CLAMP`。该设置限制 BlazeCore 通告的接收窗口，内核仍可通告更小的窗口。入站套接字和 UDP 流量保持原有行为。其他平台会在配置校验时拒绝此项。

这两项 TCP 设置可以单独使用、组合使用，也可加上支持 TCP 的 `anti_dpi` 绑定。如果命名出站仅设置套接字选项而不绑定配置，规则可以指定自己的 Anti-DPI 配置。

```yaml
- client_group: direct-small-mss
  client_chain: direct
  max_segment_size: 536
  receive_window_clamp: 8192
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions: {all: [{network: tcp}, {domain: [example.org]}]}
      client_chain: direct-small-mss
    - conditions: {any_destination: true}
      action: block
```

在 Windows 和 Linux 上，`udp_dont_fragment: true` 将命名 Direct 出站的原生 UDP 套接字设为路径 MTU 发现模式并禁止分片。它适用于选定的 IPv4 或 IPv6 目的地，包括 IPv4 映射地址。内核可能拒绝大于已知路径 MTU 的数据报。BlazeCore 在首次发送之前设置此选项，也包括协议准入后才按需打开的套接字。如果内核拒绝此项，套接字设置会失败。它适用于普通 Direct UDP，也适用于由所选 UDP 配置发送的副本。省略或设置为 `false` 时保留系统默认值。其他平台在配置校验时拒绝 `true`。TCP 和入站套接字保持原有行为。

```yaml
- client_group: direct-udp-no-fragments
  client_chain: direct
  udp_dont_fragment: true
```

在 Windows 和 Linux 上，`udp_allow_ipv4_fragmentation: true` 允许内核对命名 Direct 路由上超过出站 MTU 的 UDP 数据报分片。该选项使用路由现有的 UDP 套接字，对原始数据报和 UDP 配置发送的副本均生效。它要求 `ip_family: ipv4_only`，并且与 `udp_dont_fragment: true` 冲突。如何分片与重组由操作系统的 IP 协议栈决定。在其他设置均有效的 Direct 配置中，省略此项或设置为 `false` 会保留套接字默认的 MTU 模式。

```yaml
- client_group: direct-udp-fragmentation
  client_chain: direct
  ip_family: ipv4_only
  udp_allow_ipv4_fragmentation: true
```

在 Windows 和 Linux 上，命名 Direct 出站可以把 `udp_ipv4_option_padding_bytes` 设置为 4 至 40 之间的 4 的倍数。出站要求 `ip_family: ipv4_only`。内核会在该套接字发出的 UDP 报文的 IPv4 头部内添加指定数量的空操作（NOP）选项，包括由 UDP 配置发送的副本。该选项会增加报文大小，从而缩小路径 MTU 内可用的 UDP 有效载荷空间。启用分片时，后续分片包含哪些选项由内核决定。如果套接字提供程序拒绝该选项，套接字设置会失败。

```yaml
- client_group: direct-udp-ipv4-options
  client_chain: direct
  ip_family: ipv4_only
  udp_ipv4_option_padding_bytes: 8
```

在 Windows 和 Linux 上，命名 Direct 出站可将 `udp_hop_limit` 设置为 1 至 255 的整数。BlazeCore 在选定的 UDP 套接字首次发送之前设置 IPv4 TTL 或 IPv6 单播跳数上限，配置生成的副本也适用。IPv4 映射目的地采用 IPv4 TTL。省略此项则保留系统默认值。该设置可单独使用，也可与 `udp_dont_fragment` 和支持 UDP 的 `anti_dpi` 绑定一起使用。它只作用于出站 UDP，并拒绝组播和 IPv4 受限广播目的地。

将 `udp_hop_limit_datagrams` 设置为 1 至 65535 的整数，仅对同一套接字上的前若干次成功发送使用配置的跳数上限。此项要求设置 `udp_hop_limit`。成功发送的配置副本也计入上限。达到次数后，BlazeCore 会在下次发送前恢复套接字打开时读取的跳数上限。省略次数时，配置的上限在套接字整个生命周期内生效。

```yaml
- client_group: direct-udp-hop-limit
  client_chain: direct
  udp_hop_limit: 37
  udp_hop_limit_datagrams: 2
```

在 Windows 和 Linux 上，`tcp_hop_limit` 接受 1 至 255 的整数。BlazeCore 在连接各原生 TCP 候选套接字之前设置 IPv4 TTL 或 IPv6 单播跳数上限。IPv4 映射候选地址使用原生 IPv4 套接字。如果设置套接字选项失败，连接设置也会失败。省略时保留系统默认值。此项可单独使用，也可与支持 TCP 的 `anti_dpi` 绑定及其他 Direct 套接字选项一起使用。UDP 和入站套接字保持原有设置。

```yaml
- client_group: direct-tcp-hop-limit
  client_chain: direct
  tcp_hop_limit: 37
```

在 Linux 上，可将命名 Direct 出站的 `tcp_user_timeout_ms` 设置为不超过 2,147,483,647 的正整数。BlazeCore 会在建连之前对每个原生出站 TCP 套接字设置 `TCP_USER_TIMEOUT`。对于已建立的连接，如果发出的数据迟迟未获确认，或零接收窗口阻止队列中的数据发送，Linux 可以关闭套接字并返回 `ETIMEDOUT`。报错时机由 Linux TCP 定时器决定。应用的建连时限和保活探测间隔仍独立配置。省略此项会保留系统默认值。

```yaml
- client_group: direct-tcp-bounded-stall
  client_chain: direct
  tcp_user_timeout_ms: 1500
```

在 Linux 上，可将命名 Direct 出站的 `tcp_notsent_lowat_bytes` 设置为不超过 4,294,967,295 的正整数。BlazeCore 在原生出站 TCP 套接字上设置 `TCP_NOTSENT_LOWAT`。未发送的数据积累时，Linux 使用该阈值限制何时报告可写。内核可能分批入队，因此队列可以超过该阈值。省略时采用网络命名空间的系统默认值。如果还需要限制停滞的流可以保留排队数据的时间，请单独设置 `tcp_user_timeout_ms`。

```yaml
- client_group: direct-tcp-backpressure
  client_chain: direct
  tcp_notsent_lowat_bytes: 4096
```

命名 Direct 出站可以通过 `ip_family` 将 TCP 和 UDP 限制为 `ipv4_only` 或 `ipv6_only`。该设置在选路之后作用于实际出站目的地。若此阶段需要解析主机名，BlazeCore 只保留指定地址族的候选地址，并保持解析器返回的顺序。UDP 对原生发送使用首个允许的候选地址。如果 SOCKS 回复要求提供 IP 地址，也使用同一个地址。IP 字面量或先前已固定的地址如果与地址族不相容，则直接失败，不重新查找或回退到其他路由。IPv4 映射 IPv6 地址按 IPv4 计算。省略 `ip_family` 时保留普通地址选择行为。

```yaml
- client_group: direct-ipv6
  client_chain: direct
  ip_family: ipv6_only
```

`tls_record_split` 拆分承载首个明文 TLS ClientHello 的第一条记录，保留握手字节和端到端证书验证。使用 `record_split_offsets` 指定一至八个严格递增的偏移量，从记录有效载荷起始处算起，取值范围为 1 至 16383。达到或超过原记录长度的偏移量会被跳过。刷新或关闭时，不完整的前缀将原样转发。选定该配置后会拒绝 UDP。

`sni_split` 接受一个标记或由互不重复的标记组成的列表，例如 `[sni_extension_data_start+1, middle, end-2]`。`start`、`middle` 和 `end` 指向可见的 SNI 主机名。`sni_extension_data_start` 指向服务端名称列表长度的首字节，紧跟在 SNI 扩展的类型和长度字段之后。每个标记都允许附加绝对值为 1 至 65535 的带符号字节偏移量。标记在加入 TLS 记录头之前，按 ClientHello 内的字节计数。每个解析出的位置都切分包含该位置的记录。已有记录边界和 ClientHello 之外的位置将被跳过。标记的数量与绝对偏移量 `record_split_offsets` 的数量之和不得超过八个。绝对偏移量用于第一条记录。主机名不可用时跳过引用 SNI 的标记。未配置拆分选项时，默认采用 `[4]`。即使设置了 `sniff: false`，标记仍可解析，选路则采用已配置的目的地。

`tcp_hostname_split` 中介绍的 DNS 标签标记也适用于 `sni_split`。例如，`dns_label_middle:2` 在已验证 SNI 主机名从右数第二个标签的中点拆分对应 TLS 记录。

也可以将 `client_hello_chunk_bytes` 设为 1 至 16383 的整数。BlazeCore 从完整且已验证的 ClientHello 的起点开始，按该整数的倍数计算握手字节位置并拆分记录。已有记录边界会被跳过，且只在 ClientHello 结束前添加最先遇到的最多八个新边界。ClientHello 不完整时不添加边界。此选项取代 `record_split_offsets` 和 `sni_split`，包括默认偏移量。它可与 `record_version` 一起使用，也可用于流水线。

`tls_client_hello_start` 和 `tls_client_hello_end` 可用于 `sni_split` 及 `tcp_hostname_split.points`，包括流水线内。它们分别标记首个握手字节之前和最后一个 ClientHello 字节之后的边界。附加带符号偏移量时，结果必须在这两个边界以内，可以恰好落在边界上。这些位置要求 ClientHello 完整且已验证，不依赖 SNI。TCP 写入边界可以位于记录头之后、首个握手字节之前。TLS 记录拆分只在记录有效载荷内进行，因此落在已有记录边界的点不会形成空记录。

`tls_cipher_suites_start` 和 `tls_extensions_start` 也适用于 `sni_split` 和 `tcp_hostname_split.points`，包括流水线内。它们分别指向首个密码套件或首个扩展类型的首字节，紧跟在相应字段的两字节长度之后。只要 ClientHello 通过验证，即使没有 SNI 也可使用这两个标记。如果扩展列表不存在或为空，则无法解析 `tls_extensions_start`。带符号偏移量必须落在握手中从第一个字节到 ClientHello 末尾的范围内，包含两端。

`tls_extension_start:<id>` 指向已验证 ClientHello 内指定扩展的两字节类型字段的首字节。使用 0 至 65535 的十进制扩展 ID，可加带符号偏移量，例如 `tls_extension_start:43+1`。标记适用于上述两个字段，也适用于扩展体为空的情况。如果该 ID 不存在或不唯一，则跳过该标记。

在 `record_version: tls10` 或 `record_version: tls12` 中任选一个填写到 `tls_record_split`，可在拆分前设置已验证 ClientHello 第一条原始记录的旧版版本字段。也可在 `tcp_pipeline` 的预处理步骤中使用。本记录的所有片段都继承此版本，后续原始记录的片段各自保留原版本。没有 SNI 或设置 `sniff: false` 时也可使用。如果第一条记录还包含 ClientHello 后面的字节，则保留其原始版本，但仍应用所配置的拆分位置。

`tls_client_hello_record_version` 设置已验证的 TLS ClientHello 首条记录中的旧版版本字段。将 `record_version` 设为 `tls10`（0x0301）或 `tls12`（0x0303）。ClientHello 字节和版本协商保持不变。此配置支持分片的 ClientHello，没有 SNI 或设置 `sniff: false` 时也可使用。后续记录保留原头部。如果首条记录还含有 ClientHello 之后的字节，则整条记录原样转发。[RFC 8446 §5.1](https://www.rfc-editor.org/rfc/rfc8446#section-5.1)

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-legacy-record-version:
        strategy: tls_client_hello_record_version
        record_version: tls12
```

`tls_client_hello_coalesce` 将承载首个已验证 ClientHello 的连续 TLS Handshake 记录合并为一条出站记录。原记录的头部版本必须相同，且最后一条记录必须正好结束在 ClientHello 边界。合并结果保留原记录版本、全部 ClientHello 字节和后续记录。如果 ClientHello 超过 16,384 字节的明文记录限制，或在路由的 TCP 检查预算内无法收集完整，则原样转发。该配置在没有 SNI 或设置 `sniff: false` 时也能工作。

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-coalesce:
        strategy: tls_client_hello_coalesce
```

`tcp_write_split` 在现有 Direct TCP 套接字上，将最初的写入限制在指定的字节边界处，保留字节流和 TLS 记录。将 `first_write_bytes` 设为 1 至 65535 的正整数。若需更多边界，可通过 `additional_write_boundaries` 加上最多七个严格递增且位于首个边界之后的偏移量。所有偏移量都是从流起点算起的绝对字节数。所有备选路由都必须启用 TCP_NODELAY。TCP 分段边界仍由操作系统和网络决定。

三种 TCP 写入策略都接受 0 至 100 的 `inter_write_delay_ms`，包括用作 `tcp_pipeline` 的写入步骤时。每次到达边界后，在下一次非空写入前暂停，包括最后一道边界后的写入。默认值为 0。套接字接受截至该边界的字节后，暂停开始计时。它影响套接字写入，也包括最初缓冲的前缀。最多增加八次暂停。读取及原生刷新、关闭仍依照套接字就绪状态进行。TLS 流水线可能需要通过受延迟控制的写入器排空已接受的记录字节。

要对各个边界分别设置暂停，用 `inter_write_delays_ms` 提供一至八个 0 至 100 的值。例如，`[10, 0, 20]` 表示第一个边界后暂停 10 毫秒，第二个边界后立即继续，第三个边界后暂停 20 毫秒。列表按已预处理的流中解析出的不同边界，从小到大依次应用。无法解析的标记和重复位置不占用列表项。缺少的列表项视为零延迟，多余项无效。写入步骤只能选用这个列表或 `inter_write_delay_ms`。

```yaml
- global_settings:
    anti_dpi_profiles:
      initial-write:
        strategy: tcp_write_split
        first_write_bytes: 32
        additional_write_boundaries: [64, 128]
        inter_write_delay_ms: 10
```

`tcp_hostname_split` 使用一个由不同 `points` 组成的非空列表。`start`、`middle` 和 `end` 指向已验证 HTTP/1.x `Host` 字段或可见 TLS SNI 中的 DNS 名称。如果 TLS 的 SNI 可见，还可使用 `sni_extension_data_start`。标记 `dns_label_start:<n>`、`dns_label_middle:<n>` 和 `dns_label_end:<n>` 用于定位同一主机名中的某个 DNS 标签。标签索引 `n` 的范围为 1 至 127，从右往左计数。在 `www.example.co.uk.` 中，索引 1 选择 `uk`，索引 3 选择 `example`。结尾的根域点会被忽略。索引由配置明确指定，不受公共后缀规则影响。单字节标签的中点就是其末尾。不存在的标签会被跳过。例如，`dns_label_end:3-1` 选择第三个标签结束位置前一个字节的位置。

对于完整且受支持的 HTTP 请求头部，`http_method_end` 是请求方法之后、空格之前的边界。`http_request_target_start` 是已验证请求目标的首字节，紧跟在方法后的空格之后。`http_request_target_end` 是 HTTP 版本前的空格之前的边界。即使没有唯一且有效的 `Host`，这些请求行标记也适用于原始形式请求及 `OPTIONS *`。如果请求头部包含唯一且已验证的 DNS Host 字段，`http_host_header_start` 指向该 `Host` 字段名的首字节。HTTP 标记基于预处理后的请求头部，包括 `http_host_case` 造成的任何变化，并且只用于 TCP 写入步骤。

对绝对形式的 `http://` 或 `https://` 请求目标，仅当其中以 ASCII 表示的 DNS authority 与唯一有效的 `Host` 字段一致时，才提供这些配置位置。比较时忽略 DNS 名称的大小写，未指定端口则采用协议方案的默认端口。显式端口必须非零，两处 authority 的 DNS 名称必须一致地保留或省略结尾的点。目标标记对 URI 的原始字节计数，包括查询字符串。URI 不为路由提供主机名提示。[RFC 9112 §3.2.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2)
任意标记均可附加绝对值为 1 至 65535 的带符号字节偏移量，例如 `start+1` 或 `end-2`。每个相对位置都必须位于首个 HTTP 请求头部或首个 TLS ClientHello 内。TLS 的偏移量先按握手字节计数，再换算为 TCP 流中的位置。可选的 `write_offsets` 是从 TCP 流开头算起、逐项递增的正整数字节数。这些选项合计最多可指定八个边界。缺失或越界的标记会被跳过，有效位置会排序并去重。现有的有界检查即使在 `sniff: false` 下也能定位主机名。配置保留字节流及所有 TLS 记录头。`TCP_NODELAY` 的要求与 `tcp_write_split` 相同。若无法解析任何主机名标记，已配置的 `write_offsets` 仍可触发暂停。

```yaml
- global_settings:
    anti_dpi_profiles:
      by-hostname:
        strategy: tcp_hostname_split
        points: [start-1, start+1, middle, end-2]
        write_offsets: [1, 32]
        inter_write_delay_ms: 10
```

`tcp_client_hello_chunk` 将最初的 TCP 写入限制在 `chunk_bytes` 的倍数处，该项必填，接受 1 至 65535 的整数。它最多设置八个边界，且都严格位于首个已验证 TLS ClientHello 结束位置之前。字节计数包括出站流上的 TLS 记录头。如果流水线预处理了记录，边界基于预处理后的流。没有 SNI 的 TLS 也符合条件，即使使用 `sniff: false`。在该模式下，路由仍按配置的目的地匹配。没有已验证的 ClientHello 时，不添加写入边界或暂停。最后一个边界及该处可能配置的暂停结束后，恢复正常写入。必须启用 TCP_NODELAY。记录预处理及部分写入可能使单次写入更短。TCP 分段大小取决于操作系统和网络。

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-chunks:
        strategy: tcp_client_hello_chunk
        chunk_bytes: 64
        inter_write_delay_ms: 10
```

`http_host_case` 对首个明文 HTTP/1.x 请求的 `Host` 字段设置格式。将 `host_spelling` 设为 `Host` 的一种大小写形式，或用 `mix_domain_case: true` 按 DNS 名称中字节的位置交替使用大小写。设置 `move_host_space_to_user_agent: true`，可将 `Host` 冒号后紧接的一个 ASCII 空格移到同一请求头部唯一且非空的 `User-Agent` 行末，接在该行原有尾随空白之后。单独移动该空格不会改变请求头部的长度。如果 `User-Agent` 字段缺失、为空或重复，或者 `Host` 冒号后紧接制表符或 authority，则跳过移动。移动操作先于可选的点、制表符和字段填充执行，且不能与 `trim_host_ows` 同时使用。

设置 `trim_host_ows: true` 会删除冒号后和换行符前紧邻的空格和制表符。设置 `host_trailing_dot: true` 会在 `Host` 中已验证的 DNS 主机名末尾加点，位于端口或尾随空白之前。原始形式请求及 `OPTIONS *` 均符合条件。已有的结尾点会保留。绝对形式请求会跳过此项，以保持 URI 和 `Host` 一致。HTTP 服务端可能为带点的名称选择不同的虚拟主机。

设置 `host_trailing_tab: true` 会在 `Host` 的行结束符之前添加一个制表符，放在已有尾随空白之后。先修剪空白，再依次处理结尾点、制表符和可选的字段填充。每项添加都不能使请求头部超过 64 KiB。将 `host_padding_bytes` 设为 1 至 2048 的整数，可添加 `X-Padding` 字段，紧接在 `Host` 字段之前。该数值只计算字段值中的 ASCII 字符 0。字段名、分隔符和 CRLF 还会占用 13 字节。填充可单独使用，也可在独立配置或 `tcp_pipeline.prepare` 中与其他设置组合使用。

现有的有界检查必须找到完整的首个请求头部，且其中有一个有效的 DNS `Host` 字段。如果请求是 CONNECT，已包含 `X-Padding`、`Upgrade`、`Transfer-Encoding` 或 `Trailer` 字段，或者 `Connection` 字段列出了 `X-Padding` 或 `Upgrade`，则跳过填充。填充还必须满足最多 128 个字段且请求头部不超过 64 KiB 的限制。这些限制不影响其他 Host 格式设置。请求目标、端口、请求体和之后的请求都保留原始字节。对于绝对形式目标，URI 的 authority 必须与该字段匹配。其他输入原样转发。此配置采用有界 TCP 检查。设置 `sniff: false` 时，Host 值不作为选路提示。

```yaml
- global_settings:
    anti_dpi_profiles:
      http-format:
        strategy: http_host_case
        host_spelling: hOsT
        mix_domain_case: true
        trim_host_ows: true
        host_trailing_dot: true
        host_trailing_tab: true
        host_padding_bytes: 32
```

`tcp_pipeline` 先执行一个 `prepare` 步骤（`tls_record_split`、`tls_client_hello_coalesce`、`tls_client_hello_record_version` 或 `http_host_case`），再执行一个写入步骤，只能从 `tcp_write_split`、`tcp_hostname_split` 或 `tcp_client_hello_chunk` 中选择。绝对写入偏移量从预处理后的流起点计数。主机名标记也使用预处理后的流位置，计入 TLS 记录头和 HTTP Host 字段的变化。如果没有可解析的主机名标记，已配置的绝对偏移量仍然有效。即使没有写入边界，也会运行预处理步骤。所有备选路由都必须启用 TCP_NODELAY。

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-pipeline:
        strategy: tcp_pipeline
        prepare: {strategy: tls_record_split, record_split_offsets: [2, 4, 14], record_version: tls12}
        tcp_write_split:
          first_write_bytes: 5
          additional_write_boundaries: [9, 64]
          inter_write_delay_ms: 10
      tls-hostname-pipeline:
        strategy: tcp_pipeline
        prepare: {strategy: tls_record_split, record_split_offsets: [2, 4]}
        tcp_hostname_split:
          points: [sni_extension_data_start+1, end-2]
          write_offsets: [7]
      tls-chunk-pipeline:
        strategy: tcp_pipeline
        prepare: {strategy: tls_record_split, record_split_offsets: [4]}
        tcp_client_hello_chunk: {chunk_bytes: 64}
      tls-version-pipeline:
        strategy: tcp_pipeline
        prepare: {strategy: tls_client_hello_record_version, record_version: tls12}
        tcp_client_hello_chunk: {chunk_bytes: 64}
```

`quic_initial_repeat` 是用于首个 QUIC ClientHello 的 UDP 配置。每个符合条件的原始数据报发送后，配置可以在同一 Direct 套接字上发送字节完全相同的副本。符合复制条件的数据报包含独立的 QUIC v1 或 v2 Initial，并且报文保护和 ClientHello 字节有效。如果数据报以 Initial 开头，且后面只有带长度字段、连接 ID 和版本均匹配的 0-RTT 或 Handshake 报文，也可用于收集 Initial 的 CRYPTO 字节，包括 Retry 之后的情况。
配置仅转发一次完整的合并数据报，其中后续报文不作解析。如果后续独立的 Initial 包含新的 ClientHello 字节，则仍可能符合复制条件。`max_initial_datagrams` 接受 1 至 4，`repeat_window_ms` 接受 1 至 300。默认限制为 4 个数据报和 300 毫秒，从首个原始发送被套接字接受时开始计时。只有原始发送计入数据报限制。`repeat_copies` 接受 1 或 2，默认为 1。每个可选副本都必须在同一重复发送时间窗口内开始发送。可选的 `max_repeat_payload_bytes` 接受 1 至 32,768 字节，限制该窗口内成功发出的副本的有效载荷总字节数。该预算覆盖符合条件的版本重新协商和 Retry。原始发送不消耗此预算。若副本超过剩余预算，则跳过该副本，剩余字节仍可用于之后较小的副本。省略该设置时，副本仍受数据报数量、时间和副本数量限制。
可将 `repeat_delay_ms` 设为 1 至 100，以控制可选副本的发送间隔。原始数据报立即发送。只有与其原始发送以及上次可选发送尝试之间都达到设定间隔后，才可发送副本。轮询读取会先检查对端，最多尝试一次可选发送。队列最多保留四个数据报，每个最多 4096 字节。副本发送遇忙或失败，会停止为该排队数据报继续尝试发送副本。收到对端回复时清空队列，之后符合条件的原始发送仍可在同一 QUIC 时间窗口和预算内生成副本。省略 `repeat_delay_ms` 时仍会立即尝试复制。

如果 ClientHello 有分片，配置可在收齐四字节握手头部之前保留受限的 CRYPTO 字节范围。较早的数据报仅转发一次。连续的头部字节能确认 ClientHello 后，如果当前符合条件的 Initial 包含新的 CRYPTO 字节，就可以发送副本。后续符合条件的 Initial 也如此处理，直至收齐 ClientHello。
首个 Initial 之后还可跟随一个匹配的 QUIC v1 或 v2 Retry，包括该 Initial 携带服务端不再接受的前一次连接地址验证令牌的情形。配置使用原始目的连接 ID 和该版本公开的完整性参数检查 Retry 完整性标签。
此检查仅验证报文完整性。对端身份验证和协议要求的 Retry 验证依然由 QUIC 端点完成。无效的 Retry 候选不会改变当前的复制状态。配置按版本、连接 ID 和回显的 Retry 令牌匹配客户端的后续报文，然后重新组装 ClientHello。两个报文批次共用配置的数据报数量和时间限制，也包括 Retry 之前报文的迟到重传。

若 ClientHello 尚不完整，配置可记录首个匹配的服务端 Initial 的源连接 ID。它会检查服务端方向 Initial 的报文保护，并且只在短服务端数据报含 ACK 和可选填充时接受它。客户端 Initial 仍须至少为 1200 字节。客户端可自行在后续 Initial 中使用服务端 ID，报文仍使用当前批次原有的 Initial 密钥保护，Retry 后也一样。公开的 Initial 密钥不能验证服务端身份。对于每个尚不完整的批次，配置最多检查四个匹配的服务端 Initial 候选的报文保护。这些观察操作共用现有套接字、截止时间和复制限制。

符合条件且不含令牌的 QUIC v1 或 v2 批次还可以识别选定对端的版本协商回复。回复须以相反顺序回显旧的连接 ID，并通告另一个受支持的版本，且不能包含原始版本。该回复仅作未经身份验证的提示。配置可跟踪一次独立发起且不含令牌的 Initial，要求使用通告的版本及新的目的连接 ID。发送副本仍需满足原有的报文保护与 ClientHello 检查。QUIC 端点负责选择版本并验证任何降级。原套接字和复制限制在重新开始后继续生效，也覆盖随后的 Retry。收到正常回复或通过校验的 Retry 时，当前批次的版本选择结束。
首次尝试发送副本遇忙或失败时，即停止复制该原始数据报。可使用 `protocol: quic` 将规则限定为 QUIC。发送副本遇忙或失败，不影响该路由上已成功接受的原始发送。

```yaml
- global_settings:
    anti_dpi_profiles:
      quic-repeat: {strategy: quic_initial_repeat}
```

`quic_initial_reorder` 是针对客户端首个 QUIC 报文批次和匹配 Retry 后一个后续批次的 UDP 配置。`max_initial_datagrams` 将每个批次限制为 2 至 4 个独立的 Initial 数据报，默认为 2。`hold_ms` 从首个数据报起为整批设定一个截止时间，范围为 1 至 100 毫秒，默认为 20。每个符合条件的数据报不得超过 4096 字节。如果独立通过验证的报文提供了完整且不超过 4096 字节的 ClientHello 的连续片段，BlazeCore 会反转它们的顺序。
这些报文必须具有相同的 QUIC 版本、连接 ID 和完全一致的令牌字节，并且报文编号递增。新连接可以使用上一个连接中保存的地址验证令牌。令牌由 QUIC 服务端验证。

在出站套接字接受第一个 Initial 后的 300 毫秒内，Retry 可以开启一个后续批次。BlazeCore 根据原始目的连接 ID 检查 Retry 的完整性标签。所有后续 Initial 都必须以 Retry 的源连接 ID 为目的连接 ID，并携带其令牌。它们保留相同的客户端连接 ID 和版本，并延续原报文编号。300 毫秒窗口结束时也会停止暂存。

将 `initial_order` 设置为从 1 到 `max_initial_datagrams` 的输入位置排列，位置从 1 编号。当上限为四个数据报时，`[3, 1, 4, 2]` 会按该顺序发送经过验证的四数据报批次。如果一个通过验证的批次只有三个数据报，同一列表在该批次中会按 `[3, 1, 2]` 生效。省略 `initial_order` 则采用默认的逆序。两种顺序都要求报文编号跨度最多为 126。这是采用单字节报文编号的 Initial 的保守上限。跨度更大时，按到达顺序转发，不添加发送间隔。

将 `inter_send_delay_ms` 设为 1 至 50，以控制符合条件的完整批次中原始数据报的发送间隔。立即尝试发送第一个，从上一次原生发送成功起经过设定时间后，再尝试发送下一个。当配置顺序等于到达顺序时也可使用。收集截止时间和 Retry 观察窗口仍按原有上限。未验证的批次立即按先入先出顺序发送。关闭时，已确定发送的数据报会直接排空，不再附加可选延迟。

每个数据报通过选定的套接字按原字节发送一次。超时、收到不符合条件的后续数据报，或达到数据报数量上限但 ClientHello 尚不完整时，暂存数据报会按到达顺序发出。之后的流量按普通方式转发。能放入一个数据报的完整 ClientHello 及合并报文流量均按到达顺序转发。

```yaml
- global_settings:
    anti_dpi_profiles:
      quic-reorder: {strategy: quic_initial_reorder, hold_ms: 20, max_initial_datagrams: 4}
```

`discord_discovery_repeat` 是 Discord 语音 IP Discovery 的 UDP 配置，检查每个 Direct UDP 流中首个被接受发送的数据报。如果该数据报是 74 字节的 IP Discovery 请求，配置按 `repeat_copies`（默认为 1）尝试在同一套接字上发送一或两个字节完全相同的副本。首次尝试发送副本遇忙或失败时，即停止复制。Discovery 响应及之后的 UDP 流量均原样转发。服务端可能分别回复原始数据报和每个副本。语音身份验证及媒体交换仍由 Discord 客户端和服务端负责。

```yaml
- global_settings:
    anti_dpi_profiles:
      voice-discovery: {strategy: discord_discovery_repeat}
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions: {protocol: discord}
      anti_dpi: voice-discovery
    - conditions: {any_destination: true}
      action: block
```

`stun_binding_repeat` 检查 Direct UDP 流中首个被接受发送的数据报。对于标准 STUN Binding Request，在同一套接字上按 `repeat_copies`（默认为 1）尝试发送一或两个字节完全相同的副本。请求须包含 STUN 魔数、有效的属性封装，且总长不超过 1200 字节。支持的属性涵盖基本发现和非提名 ICE 检查，包括 SOFTWARE、USERNAME、MESSAGE-INTEGRITY、完整长度的 MESSAGE-INTEGRITY-SHA256、PRIORITY、ICE-CONTROLLED、ICE-CONTROLLING，以及作为最后一项的 FINGERPRINT。完整性和指纹的值由 STUN 对端验证。如果包含其他属性，例如提名和改变响应去向的请求，则不能复制该数据报。首次发送副本遇忙或失败时就停止尝试。原始数据报的发送以及后续数据报和响应的转发照常进行。对端可能逐个回复副本。

`wireguard_initiation_repeat` 检查 Direct UDP 流中首个被接受发送的数据报。对于标准的 148 字节 WireGuard 握手发起报文，它按 `repeat_copies`（默认为 1）尝试通过同一套接字发送一或两个字节完全相同的副本。身份验证和重试由 WireGuard 端点负责。在这一固定配置下，握手响应、Cookie 回复、传输数据报及所有后续数据报均原样通过。

`dtls_client_hello_repeat` 检查 Direct UDP 流中首个被接受发送的数据报。它按 `repeat_copies`（默认为 1）尝试在同一套接字上发送一或两个字节完全相同的副本。默认情况下，数据报须在单条传统 DTLS 记录中包含一个完整的明文 ClientHello。旧版 Cookie 必须为空，记录中的旧版版本必须为 DTLS 1.0 或 1.2。数据报上限为 4096 字节，包括记录头和握手头。记录 epoch、记录序号和握手消息序号都必须为零。默认只检查这一个数据报。可将 `max_initial_datagrams` 设为 2 至 4，以支持每个批次最多四条传统记录中的分片 ClientHello。一个 UDP 数据报可以携带多条此类记录。配置会立即转发原始数据报，检查完整的 ClientHello 后再按到达顺序尝试发送整个数据报的副本。分片可以任意顺序到达，但须无重叠地覆盖完整消息，且具有相同的握手消息序号、记录版本和 epoch 0。首批必须包含位于偏移量 0、记录序号为 0 的记录。
字节完全相同的重复数据原样通过，不占用配额，也不会生成副本。包含其他消息、相互冲突的记录或重叠片段的数据报原样通过，并结束可选的收集。ClientHello 消息体不得超过 4096 字节，且旧版 Cookie 必须为空。使用统一头部或 CID 头部的数据以及之后的握手均原样通过。DTLS 端点负责验证握手和处理协议重试。

设置 `repeat_after_cookie: true` 后，还可在选定对端发送匹配的 DTLS HelloVerifyRequest 后，对一个后续 ClientHello 进行复制。响应必须回显首个已验证批次的某条记录的序号。下一个 ClientHello 必须原样回显 Cookie，保留相关客户端参数，并使用大于首批最高序号的记录序号。分片 ClientHello 可以在两个批次中采用相同的记录打包方式。收到重复质询不会延长窗口。BlazeCore 不解析 Cookie 的内容，验证由端点完成。两个 ClientHello 批次共用副本字节预算和绝对截止时间。

这些独立配置接受 1 至 100 的 `repeat_delay_ms`。省略时，一旦原始数据报符合条件，就尝试发送可选副本。用 1 至 300 的 `repeat_window_ms` 限制原始发送被接受之后还可以开始尝试发送副本的时长。配置了延迟但未指定窗口时，采用 300 毫秒。DTLS 接受多个数据报或跟踪 HelloVerifyRequest 时，也采用相同的默认时长。窗口从首个原始发送被接受开始，包括收集每个完整 ClientHello 的时间。收到对端新响应会停止收集，除非该响应推进已配置的 Cookie 交换。如果两种计时设置均省略，且仅启用了包含单个数据报的首个批次，则立即发送的尝试无单独的截止时间。

可选的 `max_repeat_payload_bytes` 接受 1 至 32,768，用于限制套接字实际接受发送的副本的有效载荷总字节数，无论是否配置延迟或窗口都生效。原始数据报不消耗该预算。每个符合条件的数据报仍最多尝试发送 `repeat_copies` 个副本。设有发送间隔时，观察到对端回复或关闭时，将丢弃尚未发送的副本。此发送间隔独立于协议客户端自己的重试调度。

在 Linux 和 Windows 上，可将 `repeat_hop_limit` 设为 1 至 255 的整数，为每个可选副本设置 IPv4 TTL 或 IPv6 跳数上限。它适用于所有 UDP 复制策略，包括 QUIC 和 `udp_initial_repeat` 的两个分支，无论是否设置发送间隔。副本与原始数据报使用相同的出站套接字、有效载荷和目的地。原始数据报和后续数据报使用正常的套接字值。如果套接字设置了 `udp_hop_limit_datagrams`，每个成功发送的副本仍计为一次被接受的发送。无法应用覆盖值的副本会被跳过，包括发往组播或 IPv4 受限广播地址的副本。在 Windows 上，如果恢复 IPv4 TTL 失败，则关闭受影响的出站套接字。其他平台的构建会拒绝该设置。

```yaml
- global_settings:
    anti_dpi_profiles:
      stun-repeat: {strategy: stun_binding_repeat}
      wireguard-repeat: {strategy: wireguard_initiation_repeat}
      dtls-repeat: {strategy: dtls_client_hello_repeat, max_initial_datagrams: 3, repeat_after_cookie: true}
```

`udp_initial_repeat` 在一个 Direct 出站上同时提供 QUIC Initial 和 Discord IP Discovery 处理。它根据每个流首个成功发送的数据报，选择 Discord IP Discovery 的一次性复制或受限的 QUIC ClientHello 窗口。首个数据报与两者均不匹配时，后续便不能复制。之后的数据报不能切换已选择的处理方式。`max_initial_datagrams`、`repeat_window_ms` 和 `max_repeat_payload_bytes` 只适用于 QUIC。`repeat_copies` 和 `repeat_delay_ms` 对选中的任一协议均生效。在 Linux 和 Windows 上，`repeat_hop_limit` 也是如此。启用发送间隔时，Discord 分支可在原始发送被接受后的 300 毫秒内发送排队的副本。该配置可在命名 Direct 出站的 `anti_dpi` 映射中作为 UDP 配置。

```yaml
- global_settings:
    anti_dpi_profiles:
      udp-startup: {strategy: udp_initial_repeat}
```

命名 Direct 出站可以通过 `anti_dpi: {udp: {quic: quic-repeat, discord: voice-discovery, stun: stun-repeat, wireguard: wireguard-repeat, dtls: dtls-repeat, unmatched: reject}}` 为 UDP 流选择配置。填写一个或多个协议条目。每个条目指定相应的单协议策略，或设置 `{action: pass}` 或 `{action: reject}`。`quic` 条目可指定 `quic_initial_repeat` 或 `quic_initial_reorder` 配置。重排序配置使用自己的 `hold_ms` 设置。至少一个条目必须指定配置。引用配置的条目保留该配置定义的 `repeat_copies`、`repeat_delay_ms` 以及窗口或有效载荷预算。可选的 `tcp` 条目可以是 TCP 配置名称或 TCP 协议映射。缺少 `tcp` 时会在建连之前拒绝 TCP。QUIC 分支保留其引用配置定义的限制。

UDP 映射检查每个活跃目的地的第一个数据报。QUIC 分支识别受支持版本的 Initial 报文头。Discord 分支识别 IP Discovery 请求。STUN 分支识别标准 STUN 封装，包括符合复制条件的 Binding Request 之外的消息。WireGuard 分支识别标准握手发起、握手响应和 Cookie 回复。它的命名配置只会为符合条件的握手发起报文尝试发送副本。DTLS 分支识别传统记录封装，也包括不满足复制配置 ClientHello 条件的数据报。DTLS 统一头部和 CID 头部不会选中此分支。对识别出的第一个数据报明确配置 `{action: pass}` 时，将原样转发它，并继续正常转发该活跃目的地的后续流量，即使设置了 `unmatched: reject`。明确配置 `{action: reject}` 时，会静默丢弃第一个数据报及该活跃目的地的所有后续数据报，即使设置了 `unmatched: pass`。
选定的复制策略仅在原始数据报被接受发送且满足自身条件后才尝试发送副本。`unmatched: pass`（默认）会原样转发与已配置分支均不匹配的首个数据报，以及该流的后续流量。使用 `reject` 时，BlazeCore 会静默丢弃首个数据报及该目的地活跃流的后续流量。两种拒绝路径都保留已选定的路由，并在打开出站 UDP 套接字之前拒绝。对于带目的地址且缓冲了首个数据报的 UDP，拒绝也先于回复地址的 DNS 查询，且不创建 `/connections` 条目。选规则所需的 DNS 仍在路由阶段执行。如果固定目的地的流首次写入即被拒绝，其 `/connections` 条目会被立即删除。只要目的地仍按通常的空闲策略被视为活跃，拒绝就继续生效。被丢弃的数据报可能刷新空闲计时，同一关联中的其他目的地不受影响。

如果允许规则只能匹配其配置分支排除的已知协议，配置校验会拒绝该规则。例如，只匹配 `protocol: discord` 的规则不能使用 `discord: {action: reject}`，即使设置了 `unmatched: pass`。未分类的 UDP 由运行时策略决定。

带配置的 Direct UDP 流只接受选定目的 IP 地址和端口发来的回复。如果目的地是带作用域的 IPv6 地址，作用域也必须匹配。这同样适用于显式放行分支及通过 `unmatched: pass` 原样转发的数据报。普通 Direct 流保留原有的接收行为。

在受管理的 TUN 服务上，如果选定的目的地尚待解析，Direct UDP 会使用符合出站套接字策略的第一个 DNS 应答。IP 字面量和已固定的目的地只有一个候选地址。如果带目的地址的路由只使用 Direct 路径，且客户端需要 IP 地址，则会固定该对端作为回复地址。该流会继续使用选定的对端。套接字创建出错会终止该流。如果推迟到首次获准写入时才创建套接字，此时出错也会终止该流。

<a id="tcp-protocol-routing"></a>

### TCP 协议路由

`protocol: tls` 匹配能解析的 TLS ClientHello。`protocol: http` 匹配完整的明文 HTTP/1.x 原始形式请求头部、`OPTIONS *`，或通过验证且 `Host` 一致的绝对形式请求。这些规则只在流开始时进行有界读取。服务端先发送数据或未识别的连接在检查后继续按普通规则处理。`sniff: false` 仍然禁用按 SNI 或 Host 选路。显式协议规则可以独立于这些主机名提示识别流量。

<a id="udp-protocol-routing"></a>

### UDP 协议路由

`network` 匹配逻辑传输协议（`tcp` 或 `udp`），与外层代理使用的传输协议无关。`protocol` 根据首个内部 UDP 数据报匹配 `stun`、`dtls`、`quic`、`wireguard` 或 `discord`。QUIC 识别检查版本 1 或 2 的客户端 Initial 结构。WireGuard 识别检查 v1 握手发起、握手响应或 Cookie 回复的公开报文格式。`discord` 匹配 [Discord 语音 IP Discovery 请求](https://docs.discord.com/developers/topics/voice-connections#ip-discovery)。如果流中首次观察到的是 RTP 媒体报文，则按普通规则处理。识别过程保留原始数据报的有效载荷，不验证对端身份。
两者均接受单个值或备选值列表，未知值会导致配置校验失败。它们可通过 `all`、`any` 和 `not` 与其他谓词组合。

如果规则同时使用 `protocol: quic` 和域名谓词，`sniff: true` 会让发往 IP 地址的流通过可见 ClientHello SNI 匹配域名谓词。SOCKS 和 XUDP 使用的共享 UDP 路由器，以及 TUN 和 WireGuard 使用的报文路径，都能从同一 QUIC 连接的前四个数据报中收集最多 4 KiB 的 ClientHello。最多等待 300 毫秒，选定路由后，按到达顺序原样转发保留的数据报。固定目的地 UDP 模式只检查首个数据报。由客户端提供的主机名仍按通常规则优先。没有可用 SNI 时，按原目的地匹配。

```yaml
rules:
  - conditions:
      all:
        - network: udp
        - protocol: [stun, dtls]
    client_chain: calls
  - conditions: {any_destination: true}
    client_chain: main
```

客户端组必须预先定义。完整配置见 [UDP 协议路由示例](/zh-cn/examples/udp_protocol_routing/)。监听器的规则含有 UDP 协议谓词时会进行识别，也包括规则源组中的谓词。识别无需 `sniff: true`、主机名规则、IP 字面量目标或标准 STUN 端口。`sniff` 设置决定能否按上述方式使用可见的 QUIC 主机名。本地 DNS 拦截仍优先于路由规则。

每个 UDP 流或目的地只选路一次，后续 DTLS、媒体和 TURN ChannelData 保持同一路径，不逐包重新选路。适用范围包括 TUN 和 WireGuard、多目的地 UDP 和 XUDP、QUIC 代理关联，以及通过流承载 UDP 的固定目的地模式。
固定目的地模式最多等待 300 毫秒以接收一个完整的数据报（最多 65,535 字节），已收到的不完整封装保留在缓冲区以便转发。协议要求的成功回复会在等待前发送。后续被拦截或设置失败时会关闭流，状态回复只发送一次。报文路径和多目的地路径已经持有首个数据报。符合条件但尚不完整的 QUIC ClientHello 可以按上述方式等待后续数据报。查看过的数据报会原样转发。

未分类的数据报按普通规则顺序处理。等待 SNI 超时时，已识别的 QUIC Initial 保留协议标签。对于未分类流量，`protocol: stun` 不匹配，而 `not: {protocol: stun}` 匹配，包括 TCP。可用 `network: udp` 限制这类否定匹配的范围。读取错误或 EOF 会终止流。协议识别不会改变目的地。网络或协议规则绕过仅按目的地键控的决策缓存，活跃流仍使用已选定的路径。

检测以 sing-box 实现为参考，并加强长度校验：STUN 检查现代 magic cookie、类型位、对齐的完整长度和属性边界；经典 DTLS 检查类型、`FE FF`/`FE FD` 版本及连续记录长度。不单独识别 DTLS CID 和 DTLS 1.3 加密统一头，但其初始明文握手可通过经典格式识别。

这不是完整 WebRTC 识别或防泄漏策略。标签可伪造，TURN-over-TLS、其他对等流和中途捕获的流可能无法识别；不同目的地不会因此共享 NAT 映射或出口。通话建议选用附近的单一原生 UDP 出口，TCP 承载在丢包时可能发生队头阻塞。

连接元数据的 `sniffProtocol` 显示识别结果，不改变原有代理 `type` 字段。启用 UDP 协议检测时，连接记录显示协议标签或 `unknown`；未启用时不记录协议检测结果。

<a id="tls-sni-routing"></a>
<a id="tls-sni-路由"></a>

<a id="tcp-hostname-sniffing"></a>
### TCP 主机名嗅探

在服务器（包括 WireGuard）或 TUN 配置中设置 `sniff: true`，可将可见的 TLS ClientHello SNI，或明文 HTTP/1.0 和 HTTP/1.1 Host 用于主机名规则。默认值为 `false`。对 TCP，该选项作用于逻辑 TCP 流，包括多路复用和由 QUIC 承载的 TCP。UDP 中 QUIC Initial 的检查见上文。此选项不检查 HTTP/2 或 HTTP/3 应用层头部，也不检查外层 TLS 承载的握手。嵌套的 `override_rules` 继承该设置。

当存在主机名规则时，嗅探适用于文字 IP 目标，包括恢复的 Fake DNS 映射。不会嗅探显式提供的主机名。仅对于主机名规则，嗅探到的主机名优先于恢复的 DNS 名称。 IP/CIDR 掩码和出站目的地仍使用原始真实 IP 或恢复的 DNS 主机名，包括通过代理链。 IP 规则在需要时解析恢复的主机名，而不是嗅探的名称。显式规则 `override_address` 仍然可以更改目的地。

捕获是尽力而为的，仅限于 300 毫秒和 64 KiB 的有线数据。未知、格式错误、过大或不完整的 TLS 或 HTTP 使用原始 IP 或恢复的 DNS 主机名回退到普通路由；捕获的字节按原样重播。传输错误仍然会终止连接。服务器优先的应用程序可能会导致完全延迟。当需要更多客户端字节时，响应门控协议在路由/拨号之前发送成功；稍后的故障会关闭或重置流，而不是发送另一个状态。

HTTP 检查可从任何目标端口上的原始形式请求（`GET /path HTTP/1.1`）和 `OPTIONS *` 中提取主机名提示。要提取提示，需要有完整的以 CRLF 分隔的请求头部，且其中有且仅有一个有效的 Host 字段，字段总数不超过 128。主机名匹配不区分大小写，允许结尾的 DNS 点。数字端口会经过验证，但不会改变目的地或用于规则匹配的端口。Host 为 IP 字面量、有重复的 Host 字段、绝对形式请求及 CONNECT 请求均不会产生提示。不会解析或等待请求体。

探针在代理设置后看到应用程序字节：不会嗅探外部 CONNECT 标头。隧道内的明文请求会暴露 Host；内部 HTTPS 连接仍然仅暴露可见的 TLS SNI。正常的 HTTP 转发代理请求在到达探测器之前会被重写为原始格式。

每个逻辑 TCP 流都会发生一次路由。具有不同主机值的后续保持活动或管道请求以及 HTTP 升级后的流量将保留在第一条路由上，而无需再次进行主机名检查。现有的 `sniff: true` 配置现在也使用 HTTP 主机；省略或错误的设置不变。请参阅 [HTTP 主机](/zh-cn/examples/http_host_sniffing/) 和 [TLS SNI](/zh-cn/examples/sni_sniffing/) 示例。

SNI和主机是客户端控制的，不是经过身份验证的身份或域防火墙。将强制 IP 拒绝规则放在主机名允许之前。使用 ECH，只有可见的外部名称可用，而不是加密的内部主机名。对于假 DNS 流，该外部名称优先于主机名规则的恢复主机名。当路由必须遵循恢复的名称时禁用 `sniff`，或者为 ECH 公共名称配置规则。

### 规则配置

以下为示意结构（匹配字段必须且只能选择一个）：

```yaml
rules:
  - conditions: Expression   # Or masks: Expression (mask is also accepted)
    no_resolve: boolean?      # Default false; known IPs still participate
    action: allow | block     # Default allow
    # For action: allow
    override_address: string?  # Optional address override
    client_chain: ClientChain | [ClientChain]  # Proxy chain(s) for routing
```

`conditions` 是通用匹配表达式。顶层 `masks` 及其别名 `mask` 仍完整支持字符串、列表、类型化谓词、规则源和布尔表达式，不产生弃用警告。同一条规则不能同时指定这些字段。平铺的 `path`/`url` 规则源也是受支持的简写，但不能与上述匹配字段组合。省略所有匹配字段会报错，不会自动匹配所有目标；请显式使用 `{any_destination: true}`。

在表达式内，`masks` 是地址叶子，接受单个掩码字符串或非空字符串列表（OR）。它使用与顶层地址掩码相同的 IP/CIDR、主机名和可选端口语法。其他谓词通过显式 `all`（AND）、`any`（OR）和 `not` 组合；同一对象不能包含多个谓词键。

```yaml
rules:
  - masks: [example.com, "192.0.2.0/24"]
    action: allow
  - conditions:
      all:
        - masks: [example.net, "198.51.100.0/24"]
        - destination_port: [443]
    action: allow
  - conditions: {any_destination: true}
    action: block
```

两种顶层形式使用同一匹配引擎，保持首个匹配规则优先、DNS 行为和规则源发现机制不变。`action`、`client_chain`、`override_address` 和 `no_resolve` 仍属于规则级选项，而不是谓词。`network` 和应用层 `protocol` 属于匹配谓词。

配置序列化将纯地址表达式输出为顶层 `masks`，保留标量或列表形式。其他表达式输出为 `conditions`，其中地址叶子显式包装在 `masks` 中。不保留输入字段的拼写，但匹配行为保持不变。现有配置无需迁移。请参阅完整的 [conditions 示例](/zh-cn/examples/rule_conditions/)。

<a id="client-chains"></a>
### 客户端链

客户端链定义流量如何通过上游代理路由。每条链都是一系列“跃点”——流量按顺序通过的代理。

在规则、客户端组和 DNS 服务器选项中，`client_chain` 与 `client_chains` 是完全等价的别名。结构由字段值决定，而不是由字段名的单复数决定：`[a, b]` 和 `{chain: [a, b]}` 都表示顺序跃点。备选路径使用 `[{chain: [a]}, {chain: [b]}]`。嵌套列表（`[[a], [b]]`）也表示备选链；建议使用显式包装以便阅读。

DNS 以前将普通列表解释为备选路径，现在将 `[a, b]` 解释为顺序路径，与路由保持一致，不提供兼容模式或警告。DNS 备选路径必须使用显式链包装或命名组。系统 DNS 仍不接受客户端链；UDP/H3 DNS 仍要求仅含直连的路径。

```yaml
# Single proxy (simplest form)
client_chain: my-proxy-group           # Reference a named group
client_chain:                          # Or inline config
  address: "proxy.example.com:1080"
  protocol:
    type: socks

# Multi-hop chain (traffic goes: client -> hop1 -> hop2 -> target)
client_chain:
  chain:
    - first-proxy-group
    - second-proxy-group

# Multiple chains (round-robin selection)
client_chains:
  - chain: [us-proxy-group]            # Chain 1: single hop
  - chain: [proxy1, proxy2]            # Chain 2: multi-hop

# Load balancing at a hop (pool)
client_chain:
  chain:
    - pool: [us-proxies, eu-proxies]   # Round-robin between pool members
    - final-proxy
```

<a id="legacy-proxy-fields"></a>
### 旧版代理字段

`client_proxy` 和 `client_proxies` 仍可用于规则、客户端组和 ShadowTLS 远程握手，但会产生弃用警告。原有行为保持不变：旧版列表表示备选项，而不是顺序跃点。使用 `RUST_LOG=warn` 或更详细的日志级别可查看这些警告。

单个 `client_proxy: upstream` 可改为 `client_chain: upstream`。对于列表，仅更改字段名会改变行为。以下片段假设组 `a` 和 `b` 已在其他位置定义：

```yaml
# Old rule: client_proxies: [a, b]
# Equivalent rule, retaining one-hop round-robin alternatives:
client_chain:
  chain:
    - pool: [a, b]

# Old group: client_proxies: [a, b]
# Equivalent group, retaining separate policy members:
client_group: outbound
client_chains:
  - chain: [a]
  - chain: [b]
```

对于 ShadowTLS 远程握手，使用 `client_chain: [{pool: [a, b]}]` 替换旧版代理列表。不要同时指定旧版和新版字段。

### 掩码语法
```yaml
# IP/CIDR masks
masks: "0.0.0.0/0"             # Any destination, including hostnames and IPv6
masks: "::/0"                  # Same legacy universal predicate
masks: "192.168.0.0/16"        # Subnet
masks: "10.0.0.1:80"           # Specific IP and port

# Hostname masks
masks: { subdomains: [google.com] } # Descendants, excluding the apex
masks: "example.com"           # Name and all descendants

# Multiple masks
masks:
  - "192.168.0.0/16"
  - "10.0.0.0/8"
  - "internal.com"
```

### 内置规则组
- `allow-all-direct` - 允许所有连接，直接路由
- `block-all` - 阻止所有连接

### 类型化目标谓词

`conditions` 和 `masks` 接受旧字符串、类型化谓词、文件源和无操作组引用。列表使用 OR 将其条目组合起来。谓词对象包含一个运算符：`all`、`any`、`not` 或叶子。相同的形式在 `all`/`any`/`not` 内递归工作；字符串始终保留旧掩码，而不是组名称或路径。类型化叶子内的列表是替代方案。

将混合的旧版掩码和导入的组保留在一个 OR 列表中：将它们拆分为单独的策略可以更改排序的 DNS 评估。

```yaml
rules:
  - conditions:
      all:
        - domain_suffix: [example.com]
        - destination_port: [443]
    action: allow
  - conditions: { any_destination: true }
    action: block
```

叶子：`masks`（地址简写）、`domain`（精确）、`domain_suffix`（顶点和后代）、`subdomains`（仅限后代）、`domain_pattern`（`*` 匹配一个标签）、`domain_keyword`、`domain_regex`、`ip_cidr`、`destination_port`、 `destination_port_range`（包括`"8000:9000"`）、`network`、`protocol` 和 `any_destination: true`。本机域文字和关键字不区分大小写。正则表达式是非锚定的并且区分大小写，除非它们启用大小写折叠；不支持反向引用、环视和非 ASCII 模式。键入的端口为 1-65535。空集不匹配任何内容；空的 `all`/`any` 节点及空的 `masks` 列表将被拒绝。

政策仍采用先匹配的顺序。在一个策略内，已知的 OR 匹配或 AND 未命中可以避免 DNS，无论谓词顺序如何。较早的未解决的策略不能被较晚的域规则绕过。 IP 谓词使用选定的本地 DNS 答案，将其固定以进行直接拨号；查找失败会中止路由。在此固定之后，直接多地址回退将被禁用。主机名转发代理协议仍可能在出口处独立解析。

规则上的 `no_resolve: true` 禁止启动 DNS，但消耗已提供/解析的地址。如果没有地址，IP 谓词仍然未知，包括在 `not` 下；即使其操作是 `block`，不可判定的策略也会失败。没有主机名的域谓词是 false，包括没有嗅探提示的文字 IP 连接。不执行反向DNS。

迁移：旧版 `*.x` 和 `.x` 掩码在启动和重新加载时被拒绝；将它们显式替换为 `subdomains` 或 `domain_pattern`。裸露的掩码仍然包括顶点和后代。旧版 `/0` 掩码在没有 DNS 的情况下仍保持通用，但类型 `ip_cidr: ["::/0"]` 仅限 IPv6，并且需要 IP。其他旧版 IPv6 掩码不再通过数字重叠来匹配 IPv4；仅映射的旧掩码标准化为 IPv4，并带有警告。显式类型化映射 IPv6 谓词必须使用 IPv4 拼写。即使使用全部规则，现在也会拒绝提供的无效主机名（包括非 ASCII、空格、空标签和过长）；使用 A-label/punycode 名称。无效的嗅探提示将被忽略。匹配会去除一个根点并小写 ASCII，而不更改拨号目标。

<a id="local-rule-sources"></a>
### 本地规则源

声明一个包含匹配表达式和文件路径的无操作 `rule_source_group`，或者在 `conditions`/`masks` 下或与 `action` 一起加载内联文件。在重新加载停止现有监听器之前，在验证期间读取和编译源，包括 `--dry-run`。无效来源拒绝该候选人。自动重新加载监视导入的文件和配置。可解析的被拒绝的候选者会监视其源路径，因此创建或修复丢失的文件可以恢复，而无需再次进行配置编辑。活动源将持续受到监视，直至替代源激活。 `--no-reload` 禁用自动完全重新加载； SIGHUP 仍会重新加载，并且实时服务器证书轮换仍保持启用状态。已建立的连接将保留其原始规则，直至耗尽。新的路由缓存属于新的配置；假DNS池单独保存。

```yaml
- rule_source_group: blocked
  rules:
    - lists/domains.srs
    - path: lists/addresses.json
      format: singbox_json
    - domain_suffix: [ads.example, tracking.example]
    - all:
        - domain_suffix: [restricted.example]
        - destination_port: [443]

- address: "0.0.0.0:1080"
  protocol: {type: socks}
  rules:
    - masks: {rule_source_group: blocked}
      action: block
    - masks: {path: lists/extra.srs}
      action: block
    - path: lists/another.srs
      action: block
    - masks:
        - "192.168.0.0/16"
        - "internal.example"
        - path: lists/direct.txt
          behavior: domain
      action: allow
```

源和组也由类型化谓词组成：

```yaml
rules:
  - masks:
      all:
        - rule_source_group: blocked
        - destination_port: [443]
        - not: {path: lists/exceptions.srs}
    action: block
```

源组或它们的条目在一起，包括本机谓词、`all`、`any`、`not`、源组引用和文件源。源是组 `rules` 内的路径字符串，或者是具有 `path` 和可选 `format`、`behavior`、`code` 和 `attributes` 的对象。`conditions`/`masks` 下的内联源需要对象形式；掩码字符串始终是 IP/CIDR/主机名。例如，`masks: blocked` 匹配该主机名，而不是上面的组。任何文件系统或名称存在启发式都不会改变这一点。

操作和路由选项属于引用策略，而不是源。省略`action`仍然表示`allow`；不采取任何行动的团体并不意味着封锁。源对象拒绝操作字段，并且不能与谓词运算符混合。具有相同规范路径和解码选项的源共享一组编译集，包括跨命名组和内联使用。 DAT 代码和属性名称不区分大小写；属性顺序和重复项不影响共享。对于 MRS，省略和显式提供的 `behavior` 值使用单独的缓存条目。每一代最多接受 1,024 个不同的来源。

显式 `format` 覆盖检测。否则，SRS 和 Zstd 签名选择 SRS 和 MRS 解码器，后跟不区分大小写的 `.srs`、`.mrs`、`.json`、`.yaml`/`.yml` 和 `.txt` 后缀。 Zstd 数据仍必须包含有效的 MRS 负载。未知格式需要显式 `format`； DAT 始终需要 `geosite_dat` 或 `geoip_dat`。 YAML/文本仍然需要`behavior`。

源路径与声明配置文件相关，包括嵌套谓词和协议覆盖内的内联源，即使组合了多个配置也是如此。 FFI 字符串配置需要绝对源路径。现有的 PEM `cert`/`key` 路径保持相对于工作目录；绝对路径避免混合这些约定。

SRS 版本 1-5 和单盒源版本 1-5 支持目标域、后缀、关键字、正则表达式、IP、端口、反转和嵌套逻辑规则。不支持的字段、标签和版本无法通过验证，包括内部反向表达式。源地址替代项形成 OR；目标端口限制该 OR。空的顶级集合不匹配任何内容。空的个别规则无效。保留单框文字拼写：大写域/后缀/关键字条目无法匹配规范化的小写查询并产生警告。正则表达式模式保留自己的大小写标志；仅接受有界 ASCII Rust 正则表达式子集。

文件大小限制为 64 MiB，有效负载增加到 256 MiB，编译的保守分配预算为 512 MiB。每个来源仅限 200 万个条目。源之间释放临时解码/构建费用；保留的索引计入生成预算，包括在缓存、下载或本地源解码之前保留的远程索引。刷新候选者排除被替换源的旧索引。该预算不包括旧/新一代重叠，并且不限制处理 RSS。引用扩展谓词访问也有保守的 200 万编译预算，计算重复的组引用和调用者组合。这些是安全上限，而不是移动内存保证。运行时正则表达式缓存对于每个工作进程和生成是独立的；捕获跟踪已禁用，每个惰性 DFA 缓存的上限为 256 KiB。正则表达式组最多接受 512 KiB 的模式文本，并具有与语法成比例的编译保留。不支持 GeoIP `.db` (MMDB) 文件；请改用 sing-geoip 中的国家/地区 SRS 文件。

Mihomo 提供程序使用 `format: mihomo_yaml`（`payload` 字符串列表）、`format: mihomo_text`（每行一个条目、空行和 `#`/`//` 注释被忽略；接受一个前导 UTF-8 BOM）或 `format: mrs`。 YAML/文本需要 `behavior: domain`、`ipcidr` 或 `classical`。 MRS仅支持域/IP；可选配置的行为必须与其标头匹配。 MRS 接受一个 zstd 帧，最多有 8 MiB 窗口。 YAML支持仅包含`payload`的一个映射中的块和流序列；标签、锚点、别名和多个文档都会被拒绝。事件之间的解析器预读限制为 128 KiB，包括注释和空格。

域提供商将裸露的确切名称、`+.example.com`（顶点和所有后代）、`.example.com`（仅后代）和 `*` 区分为一个完整的非空标签。文字标签不区分大小写。经典提供程序接受 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`IP-CIDR`、`IP-CIDR6` 和 `DST-PORT`。条目是替代项，而不是成对的独立列表。 IP 条目可能以 `,no-resolve` 结尾；目标端口接受 `80/443/8000-9000`。其他运算符/选项验证失败。经典关键字和正则表达式不区分大小写，并保留内联正则表达式大小写覆盖。与某些 Mihomo 经典路径不同，blazecore 将传入查询名称规范为小写。

X 射线地理数据使用显式 `format: geosite_dat` 或 `format: geoip_dat`，以及所需的不区分大小写的 `code: CN` 类别选择器。 GeoSite 可以选择接受 `attributes: [ads]`：每个列出的属性必须在域上具有 true 布尔值。与 Xray 的关键存在过滤器不同，假、整数和仅关键属性不满足此过滤器。内联 `@` 选择器和其他选择语法将被拒绝。 GeoIP 支持 `reverse_match` 和单独的 IPv4/IPv6 成员资格。加载器扫描protobuf帧，而不解码未选择的类别体；所选条目拒绝未知字段/枚举和不支持的正则表达式语法。 DAT 与 sing-geoip 版本中的 MMDB `.db` 文件无关。

### 规则示例
```yaml
rules:
  # Direct connection for local networks
  - masks: ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
    action: allow
    client_chain:
      protocol:
        type: direct

  # Block specific domains
  - masks:
      any:
        - subdomains: [ads.example.com]
        - domain_suffix: [tracking.example.com]
    action: block

  # Route through upstream proxy
  - masks: "0.0.0.0/0"
    action: allow
    client_chain:
      address: "proxy.example.com:1080"
      protocol:
        type: socks
```
