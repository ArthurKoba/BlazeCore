---
title: "命令行"
description: "blazecore 命令行配置。"
---

```bash
blazecore [OPTIONS] <config.yaml> [config.yaml...]

OPTIONS:
  -t, --threads NUM    Worker threads (default: CPU count)
  -l, --log-file PATH  Log to a file; repeatable ("-" means stderr)
  -d, --dry-run        Validate config and certificates without starting listeners
  --no-reload          Disable automatic reloads on file changes
  --inherit-tun-fd FD  Transfer an inherited TUN descriptor (Unix, repeatable)
  -V                   Print the short version
  --version            Print version, target, and compiler

COMMANDS:
  check <config.yaml>                            Alias for --dry-run
  version                                        Alias for --version
  outbound-capabilities                          Print outbound support as JSON
  probe-anti-dpi [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <baseline-socks> <strategy-socks> [ca-pem]
  probe-anti-dpi [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <baseline-socks> <strategy-socks>
  probe-anti-dpi --single [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <socks> [ca-pem]
  probe-anti-dpi --single [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <socks>
  probe-anti-dpi --discord-gateway [--timeout-ms <ms>] <wss-url> <baseline-socks> <strategy-socks> [ca-pem]
  probe-anti-dpi --discord-gateway --single [--timeout-ms <ms>] <wss-url> <socks> [ca-pem]
  cleanup-tun                                    Recover managed-TUN state (Linux only)
  generate-reality-keypair                       Generate Reality X25519 keypair
  generate-reality-mldsa65-keypair                Generate optional Reality ML-DSA-65 keys
  generate-shadowsocks-2022-password <cipher>    Generate Shadowsocks 2022 password
  generate-vless-user-id                         Generate a VLESS/VMess UUID v4
  generate-vless-encryption [options]            Generate matched VLESS encryption credentials
  generate-tendns-txt [options]                  Generate an encrypted tendns TXT value
```

`generate-vless-encryption` 接受重复的 `--auth x25519|mlkem768`、`--mode native|xorpub|random`、`--rtt 0rtt|1rtt` 和 `--lifetime 600s|N-Ms|0s`。请参阅[VLESS 加密](/zh-cn/protocols/vless-encryption/)。

在 Unix 上，默认会复制 YAML 中数字形式的 `device_fd`。若要将继承的描述符移交给独立进程，
请在配置文件路径前指定 `--inherit-tun-fd FD`，并在 `device_fd` 中保留相同的编号。
可重复指定该选项，为后续重载预留描述符。启动器必须在执行 BlazeCore 时移交各描述符的独占所有权。
描述符 0 可以使用，描述符 1、2 和重复声明会被拒绝。进程保留每个声明，直到配置成功启用它，
重载遭拒也不会释放它。成功启用后，由当前配置持有描述符。成功重载并移除对应 TUN 时，
进程会关闭描述符，并且在本次运行中不再使用该编号。若数字形式的描述符未通过此选项移交，
请保持它打开，直到 BlazeCore 在启动时完成复制。

即使使用 `--no-reload`，SIGHUP 也会重新加载配置； SIGINT/SIGTERM 停止监听器，无需等待 TCP 重新加载耗尽。

`check` 和 `--dry-run` 退出，状态 0 表示配置有效，状态 1 表示错误。它们不打开监听器、创建文件观察器或执行 DNS 引导程序网络。成功检查后，仍然可能出现运行时故障，例如不可用的绑定地址。

设置 `RUST_LOG=info` 可查看静态数据平面计划，日志默认写入标准错误流。计划会报告原始 IP 模式选择的用户态后端及回退情况；请求原生后端时，启动过程会检查接口、内核模块或驱动是否可用。

<a id="outbound-capabilities"></a>

### 出站能力

`blazecore outbound-capabilities` 向标准输出写入一个 JSON 对象后退出。该命令不接受选项或配置文件路径，
如有额外参数则以状态码 2 退出。可执行文件直接生成报告，无需配置、监听器或网络连接。

- `schema_version` 标识响应架构，当前版本为 `1`。
- `target` 与 `--version` 报告的编译目标一致。
- `anti_dpi.tcp` 和 `anti_dpi.udp` 列出相应传输支持的 `strategy` 值。[Direct 路由的 Anti-DPI](/routing/rules/#anti-dpi-for-direct-routes)
- `anti_dpi.protocol_maps` 列出命名 Direct 出站的协议映射键。TCP 支持 `tls` 和 `http`，
  UDP 支持 `quic`、`discord`、`stun`、`wireguard` 和 `dtls`。显式操作有 `pass` 和 `reject`。
- `anti_dpi.quic_repeat` 报告 `quic_initial_repeat` 及 `udp_initial_repeat` 的 QUIC 分支中
  `max_initial_datagrams`、`repeat_window_ms`、`repeat_copies`、`repeat_delay_ms` 和
  `max_repeat_payload_bytes` 的 `min`、`max` 和 `default`。上下限均包含端点，字节上限默认值为 `null`
  时不额外限制字节数。
- `anti_dpi.repeat_hop_limit` 报告 Linux 和 Windows 构建的支持情况，以及为可选 UDP 副本设置 IPv4 TTL
  或 IPv6 跳数限制的范围，包含端点。默认值为 `null` 时沿用出站套接字的常规值。
- `anti_dpi.quic_reorder` 报告收集范围、是否支持显式 `initial_order`，以及发送间隔的范围。
  发送间隔默认为 `null` 时不额外控制发送节奏。
- `anti_dpi.dtls_repeat` 报告数据报收集范围、默认收集窗口和是否支持 `repeat_after_cookie`。
- `anti_dpi.one_shot_repeat` 报告单次 UDP 重发配置的发送间隔、重发窗口和载荷大小范围。
- `anti_dpi.tcp_inspection` 报告 `tcp_inspection_timeout_ms` 和 `tcp_inspection_max_bytes`
  的 `min`、`max` 和 `default`，上下限均包含端点。`tcp_reject_before_dial` 默认为 `false`。
  前两个范围适用于已选中的命名 Direct 出站中可检查的 TCP 配置的前缀检查。启用
  `tcp_reject_before_dial` 要求命名 Direct 出站的 TCP 协议映射能够拒绝连接。
- `anti_dpi.tcp_write` 报告 TCP 写入边界的最大数量，以及 `inter_write_delay_ms` 的范围和默认值。
  `inter_write_delays_ms` 中的每一项都使用相同范围。
- `anti_dpi.http_host_case` 报告 `host_padding_bytes` 的范围，以及 `host_trailing_dot`、
  `host_trailing_tab` 和 `move_host_space_to_user_agent` 的默认值。
- `anti_dpi.tls_record_split` 报告 TLS 分割边界的最大数量，以及 `client_hello_chunk_bytes` 的范围。
  默认值为 `null` 表示未指定分块选项。
- `anti_dpi.split_markers` 列出固定标记名称，并指出 `tls_record_split.sni_split` 接受哪些标记。
  它还报告有符号偏移量的最大绝对值、TLS 扩展标记的前缀与十进制 ID 范围，以及 DNS 标签标记的前缀与
  从右向左计数的索引范围。这些选项适用于支持的独立策略和流水线阶段。[Direct 路由的 Anti-DPI](/routing/rules/#anti-dpi-for-direct-routes)
- `direct.max_segment_size` 报告 `available`、`min_bytes` 和 `max_bytes`。各构建均报告 Linux 选项的范围，
  包含两端。其他平台的构建返回 `available: false` 和 `reason: "requires_linux_build"`。
- `direct.receive_window_clamp` 为 Linux TCP 接收窗口上限报告相同的字段。配置范围为 4096 至 65535 字节。
  Linux 构建省略 `reason`。
- `direct.tcp_user_timeout_ms` 报告 Linux 构建的支持情况和正整数毫秒范围。默认值为 `null` 时沿用系统套接字超时。
- `direct.tcp_notsent_lowat_bytes` 报告 Linux 构建的支持情况和正整数字节范围。默认值为 `null` 时沿用系统的可写阈值。
- `direct.udp_dont_fragment` 和 `direct.udp_allow_ipv4_fragmentation` 报告 Windows 和 Linux 构建的支持情况，
  默认值为 `false`。启用 `udp_allow_ipv4_fragmentation` 要求 `ip_family: ipv4_only`。
- `direct.udp_ipv4_option_padding_bytes` 报告 Windows 和 Linux 构建的支持情况、IPv4 选项长度的范围和 4 字节步长。
  范围包含端点，默认值 `null` 表示不设置该套接字选项。
- `direct.udp_hop_limit_datagrams` 报告可选的发送次数限制范围，包含端点。支持情况与 `direct.udp_hop_limit` 相同。
- `direct.udp_hop_limit` 和 `direct.tcp_hop_limit` 报告 Windows 和 Linux 构建的支持情况和对应套接字选项的范围，包含端点。
- `direct.ip_family` 列出仅使用 IPv4 和仅使用 IPv6 的选项。
- `manual_probe.transports` 列出 `probe-anti-dpi` 接受的传输方式。
- `manual_probe.http_get_body_prefix` 报告 HTTP/1.1、HTTP/2 和 HTTP/3 的 HTTPS GET 响应体前缀字节数范围，包含端点。
- `manual_probe.http_get_range` 报告 HTTP/1.1、HTTP/2 和 HTTP/3 的 HTTPS GET 范围探测字节数范围，包含端点。
- `manual_probe.modes` 列出 `compare` 和 `single`。
- `manual_probe.c_abi_schema_version` 和 `manual_probe.c_abi_modes` 报告 C 接口可用的版本和模式。未包含此接口的构建
  分别报告 `null` 和空数组。

Rust 调用方可以通过 `blazecore::outbound_capabilities::snapshot()` 读取相同的架构。
Android、iOS 以及启用了 `ffi` 功能的桌面构建通过 C 接口提供 `blazecore_get_outbound_capabilities_json()`。
Android 调用方直接使用该 C 符号。返回值是以 NUL 结尾的只读 UTF-8 字符串，在库加载期间始终有效。
调用方不得修改或释放该字符串。空指针表示序列化失败。两个接口均可在初始化前以及没有活动会话时使用。

在运行中的 Clash 控制器上，经身份验证的 `GET /outbound-capabilities` 返回同一份快照。[Clash 控制器 API](/routing/clash-controller/#api-behavior)

此命令报告构建支持的能力。要验证具体配置，请使用 `check`。

### C 接口的出站探测

当前构建导出探测函数时，`manual_probe.c_abi_schema_version` 为 `1`，`manual_probe.c_abi_modes` 列出
`compare` 和 `single`。否则版本为 `null`，模式列表为空。调用 `blazecore_probe_outbound_json` 无需初始化库，
也无需运行 BlazeCore 会话。请从未进入 Tokio 运行时的工作线程调用它。

传入请求的 UTF-8 字节和长度。长度不包含 C 字符串终止符，且不得超过 128 KiB。每个请求都提供
`schema_version`、`socks` 和 `probe` 对象。`socks` 是使用 IP 字面量的回环 SOCKS5 地址。省略
`baseline_socks` 时执行单路探测。要比较两条路径，请提供另一个使用回环 IP 字面量的 `baseline_socks` 地址。
先探测基线路径，`socks` 对应策略路径。可选整数 `timeout_ms` 为每次尝试设置 1 至 30000 毫秒的时限，默认值为 5000。

单路 HTTP 探测请求示例。

```json
{
  "schema_version": 1,
  "socks": "127.0.0.1:1080",
  "probe": {"kind": "http", "target": "https://localhost/health", "get_body": true}
}
```

- `http` 在 `target` 中接受 HTTPS URL。可选的 `transport` 为 `https`（默认值）、`http2` 或 `http3`。
  将 `get_body` 设为 `true` 以发送 GET，或省略它以发送 HEAD。GET 支持在 `expected_body_prefix` 中指定 UTF-8
  文本和在 `range` 中指定范围对象。对象以整数 `start` 和 `end` 表示首尾字节偏移，两个端点均包含在内。
- `discord_gateway` 在 `target` 中接受 WSS URL，并检查 Gateway Hello。
- `discord_discovery` 在 `target` 中接受 IP 字面量和端口，并要求无符号 32 位 `ssrc`。

HTTP 和 Gateway 都接受内联 PEM 文本 `ca_pem`。省略可选字段时使用默认值。返回状态 `0` 时提供与 CLI 相同的报告，
其中也可能记录某次尝试的网络故障。单路模式的报告包含 `sample`，比较模式的报告包含 `baseline` 和 `strategy`。
返回状态 `1` 表示参数无效，`2` 表示取消，`3` 表示内部故障。发生错误时，传入的输出槽会被设为 `NULL`。

在调用返回之前，请保持请求字节不变，并确保对齐的 `char **out_json` 输出槽可写。两者的存储不得重叠。
成功时，调用方获得以 NUL 结尾的 UTF-8 字符串。请使用同一库的 `blazecore_free_outbound_probe_json`
释放原始指针一次。该释放函数也接受 `NULL`。

将 `NULL` 传给 `cancel` 即不使用取消功能。回调在发起调用的线程上运行，并接收传入的 `context`。网络 I/O
开始前调用一次，等待时大约每 20 毫秒调用一次。返回 `true` 可取消探测。调用检测到取消后会终止当前尝试并返回，
不提供报告。如果基线仍在探测中，则跳过策略路径。回调状态必须在调用返回前保持有效，其存储不得与输出槽重叠。
回调必须及时返回，不得展开栈或重新进入探测 API。

### Anti-DPI 对比探测

启动两个路由行为相同的本地 SOCKS 监听器，并在第二个监听器上启用 Anti-DPI 配置。通过两者探测同一个 HTTPS URL。

```bash
blazecore probe-anti-dpi https://example.org/ 127.0.0.1:1080 127.0.0.1:1081
blazecore probe-anti-dpi --http3 --get https://example.org/ 127.0.0.1:1080 127.0.0.1:1081
```

默认通过每个监听器发送一次 HTTPS HEAD 请求。输出的 JSON 包含各路径的状态、用时（毫秒）和错误（如有）。
证书验证使用内置的公共根证书，也可提供 CA PEM 文件路径以选用测试环境的信任存储。任一路径成功返回 2xx 时退出状态为 0，
两条路径均失败时为 1，输入无效时为 2。

每次尝试有独立的五秒时限。在位置参数前添加 `--timeout-ms <ms>` 可将 HTTPS（HTTP/1.1、HTTP/2 或 HTTP/3）、
Discord IP Discovery 或 Discord Gateway Hello 的时限设为 1 至 30000 毫秒。程序先尝试基线路径。即使基线路径超时，
策略路径也有完整的时限。

在位置参数前添加 `--single` 可探测一个明确指定的回环 SOCKS5 监听器。命令输出 `transport` 和一个 `sample`。
路径成功时退出状态为 0，探测失败时为 1，输入无效时为 2。单路 HTTP 尝试沿用相同的超时和信任选项。
Rust 调用方可以使用 `probe(SingleProbeRequest { ... })` 或 `probe_with_timeout(request, duration)`。

探测期间按 Ctrl+C 会取消当前尝试并跳过后续尝试。命令以状态 130 退出，向标准错误输出 `Anti-DPI probe: interrupted`，
标准输出为空。

发生错误时，`failed_phase` 标明尝试停止的阶段，包括 `socks_connect`、`socks_handshake`、`tls_handshake`、
`quic_handshake`、`http_headers` 和 `http_body`。如果 GET 已收到最终响应头，之后读取响应体失败，报告会同时保留
HTTP 状态和错误。`failure_reason` 将尝试错误归类为 `deadline`、`connection_closed`、`connection_refused`、
`socks_rejected` 或 `failed`。`deadline` 表示探测本身的计时器已到期，`socks_rejected` 表示 SOCKS5 明确拒绝了请求。
已完成的尝试会省略此字段，其中也包括未满足可达判定条件的 HTTP 响应。`error` 字段保留便于阅读的说明。

每个样本的 `socks_traffic` 包含 `tcp_sent_bytes`、`tcp_received_bytes`、`udp_sent_bytes` 和 `udp_received_bytes`。
计数器统计探测端与其 SOCKS 监听器或 UDP 中继之间成功完成的本地套接字 I/O。TCP 计入 SOCKS 协商和加密的 HTTPS 记录，
UDP 计入 SOCKS 数据报头以及 QUIC 或 Discord Discovery 载荷。即使探测随后拒绝响应，已成功读取的字节仍会计入。
未使用的方向为零。发生错误或超时后仍可查看已累计的字节数。这些计数不包含内核添加的 IP、TCP 和 UDP 头部，
也不包含 UDP 中继向外发送的副本。

指定 `--get` 后，命令会请求响应体。默认在收到第一个非空数据块或到达流末尾时停止。`body_bytes` 的报告上限为 4096。
耗时包含等待数据块的时间。路径返回 2xx 且响应体至少有一个字节时，判定为成功。

对于 HTTPS GET，`--expect-body-prefix <text>` 会将响应体开头与指定的 1 至 4096 字节 UTF-8 文本逐字节比较。
比较可以跨越 HTTP 帧，使用移除 HTTP 分帧后的响应体字节，不解码 `Content-Encoding`。完整前缀匹配后探测即停止，
并在 `body_bytes` 中报告验证成功的长度。成功仍要求 2xx 状态。字节不匹配或响应体在完整前缀出现前正常结束时，
报告 `failure_reason: "body_prefix_mismatch"` 和 `failed_phase: "http_body"`。报告保留 HTTP 状态和 SOCKS 流量计数，
省略预期和实际收到的响应体内容。

指定 `--get --range <start>-<end>` 后，探测以从零开始的十进制偏移请求 1 至 4096 字节，含首尾两个端点。
要求返回 HTTP 206 及一个与两个请求偏移完全匹配的 `Content-Range`，即使服务器可以在资源末尾合法返回更短的范围。
总长度可以是 `*`。若响应包含 `Content-Length`，其值必须等于请求的字节数。探测读取至 HTTP 响应体末尾以核实准确的字节数，
不会解码 `Content-Encoding`。同时使用 `--expect-body-prefix` 时，前缀必须完全落在请求范围内。成功时，`body_bytes` 为完整范围的长度。
状态无效、响应头不一致、响应体超出请求长度，或响应体正常结束但长度不足时，均报告 `range_mismatch`。如果 HTTP/1.1 连接在
分帧规定的响应结束前关闭，则报告 `connection_closed`。这两类错误都保留已收到的状态和 SOCKS 流量信息。

指定 `--http2` 后，探测会通过 SOCKS5 CONNECT 在 TLS 上请求 HTTP/2。它只提供 `h2` 这一 ALPN 标识，并且在服务器选中该标识后
才发送 HTTP 请求。报告使用 `transport: "http2"`，ALPN 协商失败时报告 `failed_phase: "tls_handshake"`。
`--http2` 和 `--http3` 最多选用一个。

使用 `--http3` 时，监听器必须支持 SOCKS5 UDP ASSOCIATE。命令在 QUIC 上协商 HTTP/3，验证同一证书主机名，并报告
`transport: "http3"`。它不会改用 TCP 重试请求。请使用支持 QUIC 的源站，并在所选规则中允许 UDP。

探测请求建立客户端端点未知（地址和端口均为零）的 UDP 关联。它使用返回的回环中继地址族，该地址族可与 TCP 监听器的不同。
中继地址为未指定地址时，使用 TCP 监听器的 IP 地址。

如果 SOCKS TCP 控制连接在 HTTP/3 尝试期间关闭或发送意外数据，该尝试会以控制连接错误结束。`failed_phase` 保留当时进行的阶段，
报告也保留已收到的最终 HTTP 状态。UDP 关联的生命周期由 SOCKS TCP 连接决定。[RFC 1928 §6](https://www.rfc-editor.org/rfc/rfc1928#section-6)

嵌入 BlazeCore 的 Rust 应用可以在自己的 Tokio 运行时中调用 `blazecore::anti_dpi_probe::compare(ProbeRequest { ... })`
进行同样的对比。传入两个不同的回环套接字地址和可选的 CA PEM 字节。调用返回类型化的 `Report`，字段与 CLI 输出相同。
使用 `compare_with_timeout(request, duration)` 可为每次尝试指定 1 毫秒至 30 秒的时限。验证 GET 响应体前缀时，用
`compare_with_options` 或 `probe_with_options`，并传入 `HttpProbeOptions { timeout, expected_body_prefix: Some(bytes) }`。
丢弃 future 会取消当前尝试并跳过后续尝试。若要执行有明确范围的 GET 探测，请将 `HttpByteRange::new(start, end)` 与
`compare_with_range` 或 `probe_with_range` 配合使用。

#### Discord IP Discovery

```sh
blazecore probe-anti-dpi --discord-discovery 127.0.0.1:5000 305419896 127.0.0.1:1080 127.0.0.1:1081
blazecore probe-anti-dpi --single --discord-discovery 127.0.0.1:5000 305419896 127.0.0.1:1080
```

使用单播 UDP IP 字面量和端口、十进制无符号 32 位 SSRC，以及支持 UDP ASSOCIATE 的回环 SOCKS5 监听器。比较模式要求两个不同的监听器。
探测先通过基线监听器再通过策略监听器各发送一条 Discovery 请求，并使用相同的单次尝试时限选项。`--single` 模式只通过所选监听器发送一次请求。
探测会确认响应与目标和 SSRC 匹配，用于测量 Discovery 的可达性。语音通话需要另行建立会话。[Discord IP Discovery](https://docs.discord.com/developers/topics/voice-connections#ip-discovery)

JSON 报告使用 `transport: "discord_discovery"`。每个结果包含 `reachable`、`elapsed_ms`、`error` 和 `socks_traffic`，
失败时还包含 `failed_phase` 和 `failure_reason`。报告省略发现的地址、端口和 SSRC。有路径响应时退出状态为 0，所有请求的尝试均失败时为 1，
无效输入或运行时错误导致探测无法启动时为 2。Rust 调用方可使用 `compare_discord_discovery(DiscordDiscoveryProbeRequest { ... })`
或 `probe_discord_discovery(SingleDiscordDiscoveryProbeRequest { ... })`，对应的 `_with_timeout` 函数可指定时限。

#### Discord Gateway Hello

使用 `--discord-gateway` 时，显式提供 WSS URL 和回环 SOCKS5 监听器。比较模式接受两个不同的监听器，先尝试基线路径。
`--single` 接受一个监听器。可选的 CA PEM 文件用于设置信任的根证书。

探测完成受信任的 WebSocket 升级，然后等待第一条应用消息。只有收到 JSON Gateway Hello（`op: 10`）且 `d.heartbeat_interval`
为正整数时才算成功。收到的帧和消息均不得超过 4096 字节。探测不会发送 Discord 应用消息。

报告使用 `transport: "discord_gateway"`，并包含 `reachable`、耗时和 SOCKS 流量。仅在接受 Hello 后才会包含 `heartbeat_interval_ms`。
一旦确认升级成功，即使后续 Hello 验证失败，报告也保留 `status: 101`。服务器明确拒绝 HTTP 升级时记录响应的数字状态码。
失败报告包含出错阶段和原因，省略 URL 查询参数及对端消息内容。Rust 调用方可使用 `compare_discord_gateway` 或
`probe_discord_gateway`，也可使用对应的 `_with_timeout` 变体。

### 构建信息

报告问题时，请附上 `blazecore --version`（或 `blazecore version`）的输出。例如：

```text
BlazeCore 0.3.6+gabc123456789
target: x86_64-unknown-linux-musl
compiler: rustc 1.99.1 (58cf8f9c3 2026-10-13)
```

`blazecore -V` 只输出第一行。官方发行版不包含提交后缀；其他构建包含源代码提交哈希的前
12 位十六进制字符。`.dirty` 表示构建时已跟踪文件存在暂存或未暂存的修改，不统计未跟踪
文件。`+unknown` 表示无法获取提交信息。所有字段均在编译时嵌入，不会读取运行时的当前目录。

目标三元组标识架构、操作系统和 ABI，包括 `linux-musl` 与 `linux-gnu` 的区别，但不表示
运行时 libc 的具体版本。编译器字段显示实际使用的编译器，而不是最低支持的 Rust 版本。
构建元数据的输入方式见[安装](/zh-cn/start/installation/)。

### Tendns TXT 生成

[Tendns](https://github.com/cfal/tendns) 是一个 Rust 库和 DNS 转发器，可通过普通 DNS TXT 记录发布加密的 A、AAAA 和 CNAME 条目。支持 tendns 的解析器使用共享的发现密钥解密这些记录，并解析发布的名称。

`generate-tendns-txt` 可离线生成加密的 TXT 发布内容，无需 BlazeCore 配置文件或访问 DNS 服务商。
请通过 `TENDNS_KEY` 环境变量提供已有的 32 字节发现密钥，使用无填充的 base64url 编码，
不要通过命令行选项传入密钥。

```bash
read -r -s -p 'Tendns key: ' TENDNS_KEY
export TENDNS_KEY
blazecore generate-tendns-txt \
  --name example.com \
  --entry nas:A:192.0.2.10 \
  --entry nas:AAAA:2001:db8::10 \
  --entry web:CNAME:service.example.net \
  --valid-for-secs 86400
unset TENDNS_KEY
```

`--name` 指定公开的 TXT 记录所属域名。每个可重复使用的 `--entry LABEL:TYPE:VALUE`
选项添加一个 A、AAAA 或 CNAME 条目。使用 `@` 表示记录所属域名本身，或使用单个标签，
例如用 `nas` 表示 `nas.example.com`。CNAME 必须是其名称下唯一的条目。
默认有效期为生成后的 86,400 秒，与 DNS TTL 无关。请在过期前重新生成发布内容。

标准输出仅包含加密后的 `td1.` 值。请使用 DNS 服务商将该值发布为指定域名下的 TXT 记录。
超过 255 字节的值必须拆分为**同一条 TXT 记录**内的相邻字符串，不能在数据中插入空格，
也不能为各个片段创建独立记录。

该值代表完整的发布内容，而不是对现有内容的增量更新。更新时应替换或删除旧的 `td1.` 值；
仅在旧值旁添加新值会使两者同时生效。即使同一域名下存在另一个有效值，无效或过期的值
仍会导致查询失败。生成发布内容不会启用 BlazeCore 的 tendns 解析；目前尚未提供运行时启用功能。

### 配置诊断

YAML 和严格 JSON 的文件格式、验证及生成规则见[配置模型](/zh-cn/start/configuration-model/#file-formats)。

启用管理功能的 Unix 套接字支持通过[本地管理 API](/zh-cn/operations/management-api/)请求重新加载。

检查启动时将使用的同一组文件：

```bash
blazecore check groups.yaml listeners.yaml
```

配置解码失败可识别输入文件和条目的从零开始的 `config[N]` 索引。规则组解码还识别 `rules[N]`（或单个对象的 `rules`）。例如，第三个条目的第二个规则源中不支持的字段报告 `config[2]`、`rules[1]` 和未知字段。 YAML 语法和重复键错误保留解析器的原始诊断和行/列信息（如果可用），而不是添加条目前缀。对于 `config[N]` 解码错误，尾随行/列（如果有）标记文件顶级列表的开始，而不是条目 N 或失败字段；使用该上下文的 `config[N]` 和 `rules[N]` 路径。

证书加载和语义验证期间的错误命名输入文件集，而不是推断的单一罪魁祸首：组引用可以跨文件。检查使用本机验证路径，包括图形和传输组合检查。命名的 PEM 条目仅接受 `pem` 并且恰好是 `path` 或 `data` 之一；未知字段会被拒绝而不是被忽略。 TCP 设置同样拒绝未知字段；他们唯一的当前字段是 `no_delay` （默认 `true`）。

诊断不包括完整的 YAML 摘录。它们不是经过编辑的配置导出：用户定义的名称、路径和一些无效值可能会出现在错误中。在共享诊断之前先查看诊断结果。不提供标准化配置输出。

离线回归覆盖对 `src/config/tests.rs` 中列出的精选示例子集运行本机准备检查。其他示例可能需要特定于部署的证书、密钥、文件或平台支持；单独解析示例并不能建立运行时有效性。

编辑器模式生成不属于本参考的一部分。本机解析器和验证器对于接受的配置仍然具有权威性。
