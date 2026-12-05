---
title: "XHTTP / SplitHTTP"
description: "XHTTP 客户端和服务器配置、模式、限制和互操作性。"
---

**完整示例：** [xhttp.yaml](/zh-cn/examples/xhttp/)。在部署之前生成证书并替换演示凭据。

`type: splithttp` 是 `type: xhttp` 的别名。 XHTTP 包装了一个内部代理协议，该协议仍然处理身份验证和目的地。完整的示例涵盖了所有三种模式以及 H1、H2 和 H3。

<a id="server"></a>
## 服务端

将 `type: xhttp` 放置在监听器的 `protocol` 中：对于明文 H1/h2c，直接放在 TCP 上；对于 H3，直接放在 QUIC 上；或者对于 H1/H2，放在 TLS/REALITY 目标内。 `protocol` 是必需的内部服务器协议。 `path`、`host`和`matching_headers`选择接受哪些请求； `mode: auto` 默认接受所有支持的模式。添加 `limits` 以限制公开监听器上的会话、请求和缓冲字节。

<a id="client"></a>
## 客户端

将 `type: xhttp` 放在客户端跃点的 `protocol` 中。内层 `protocol` 必填。将客户端的 `path`、`host` 和 `headers` 与服务端配置的路径、主机和 `matching_headers` 匹配。默认值为 `mode: auto`、`http_version: auto`、`download_idle_timeout_secs: 900` 和 `packet_pipeline_depth: 30`。默认 `xmux` 配置以三个可复用的逻辑客户端为目标。`pool` 默认最多允许 64 条 H1 连接，空闲连接最多保留 300 秒。

在 `packet-up` 或 `stream-up` 模式下，使用 `download_settings` 可以沿已选代理链把下载 GET 发往另一个地址。两个地址必须到达同一个 XHTTP 服务端会话。`address` 包含端口。下载侧可用 `host` 和 `path` 覆盖上传侧的值，并用 `headers` 按名称覆盖各个标头。下载侧默认继承上传侧设置。可在 `download_settings` 中使用 `http_version` 和 `security` 指定不同的 HTTP 版本或单独的 TLS/REALITY 凭据。`security` 设为 `{ type: direct }` 时使用明文 TCP 或 QUIC 自身的 TLS。TCP 上的 TLS 或 REALITY 使用相应的客户端包装协议，并设置 `protocol: { type: noop }`。

在第一个跃点可通过 `transport`、`tcp_settings` 或 `quic_settings` 配置单独的套接字。上传和下载共用会话 ID。下载侧可通过 `session_id_placement`、`session_id_key`、`x_padding_bytes` 和 `padding` 覆盖 ID 的位置、字段名及填充设置。分离上传和下载需要两条承载连接。在 REALITY 下指定下载地址时，`mode: auto` 选择 `stream-up`。

使用 `download_settings` 搭配 `packet-up` 或 `stream-up`，可沿选定的代理链将下载 GET 请求发送到另一个地址。两个地址必须到达同一个 XHTTP 服务端会话。`address` 包含端口。`host` 和 `path` 可以覆盖上传配置中的对应值。`headers` 按名称覆盖单个请求头。下载默认继承上传设置。在 `download_settings` 下使用 `http_version` 和 `security`，可为下载单独指定 HTTP 版本或 TLS/REALITY 凭据。将 `security` 设为 `{ type: direct }` 时，使用明文 TCP 或 QUIC 自带的 TLS。对基于 TCP 的 TLS 或 REALITY，请使用相应的客户端包装协议，并设置 `protocol: { type: noop }`。可通过 `transport`、`tcp_settings` 或 `quic_settings` 为第 0 跳配置独立套接字。上传和下载共用会话 ID，但下载端可通过 `session_id_placement`、`session_id_key`、`x_padding_bytes` 和 `padding` 覆盖其位置、字段名及填充设置。拆分上传与下载需要两个承载连接。在 REALITY 下配置了下载地址时，`mode: auto` 选择 `stream-up`。

## 会话 ID 和数据包序号的位置

两端使用相同的 `session_id_placement` 和 `seq_placement`。两项都支持 `path`、`query`、`header` 或 `cookie`，默认值为 `path`。只有 packet-up 上传请求携带序号。

使用 `session_id_key` 和 `seq_key` 自定义字段名。标头默认使用 `X-Session` 和 `X-Seq`，查询参数和 Cookie 默认使用 `x_session` 和 `x_seq`。路径段不使用字段名。两项均放在路径之外时，使用配置的路径，不会添加斜杠。

BlazeCore 也接受 Xray 字段名 `sessionIDPlacement`、`sessionIDKey`、`seqPlacement` 和 `seqKey`。如果 Xray 对等端使用 `extra`，请将这些字段放在其中。

<a id="uplink-method-data-and-padding"></a>

## 上行请求方法、数据与填充

在客户端设置 `uplink_http_method` 来选择上行 HTTP 方法，默认值为 `POST`。服务端接受对端使用的上行方法，也可以通过显式设置 `uplink_http_method` 加以限制。采用 `GET` 的上行必须使用 `packet-up` 并携带序号。下载请求使用 `GET`，不携带序号。请求没有 CORS 预检所用的方法请求头时，带有效填充的 `OPTIONS` 请求也可以承载上行数据。

`uplink_data_placement` 可选择 `body`、`header`、`cookie` 或 `auto`。客户端在 `auto` 模式下通过请求体发送数据，服务端在 `auto` 模式下可从请求头、Cookie 和请求体接收数据。`header` 和 `cookie` 要求使用 `packet-up`。用请求头或 Cookie 承载数据时，两端的 `uplink_data_key` 必须一致，默认值为 `X-Data`。`uplink_chunk_size` 控制每个编码后的请求头或 Cookie 数据块的大小。BlazeCore 将每个请求用请求头或 Cookie 上传的原始数据限制在 4096 字节，以便在计入常规元数据后仍符合默认请求头容量上限。

`x_padding_obfs_mode: true` 启用 `x_padding_placement`，可选择 `queryInHeader`、`query`、`header` 或 `cookie`。两端都需配置 `x_padding_key` 和 `x_padding_header`。`x_padding_method` 可选择 `repeat-x` 或 `tokenish`。`x_padding_bytes` 指定填充大小或范围。使用 `tokenish` 时，该范围表示 HPACK Huffman 编码后的长度。`session_id_table` 和 `session_id_length` 控制出站会话 ID，默认使用 UUID。BlazeCore 接受这些字段在 Xray 中使用的驼峰命名，并支持 `Base62`、`HEX` 等预定义字符表。入站 HTTP 字段上限也限制入站会话 ID。生成的 ID 不得超过 1 MiB，并且须符合对端的 HTTP 字段上限。packet-up 使用 Cookie 承载数据时，如果设置了 `uplink_data_placement: cookie` 且未指定 `uplink_data_key`，则采用 `x_data`。

<a id="xmux-and-http2"></a>

## XMUX 与 HTTP/2

客户端 `xmux` 可以用 `max_connections` 设定逻辑 HTTP 客户端的目标数量，也可以用 `max_concurrency` 限制每个逻辑客户端的并发会话数。如果底层连接没有空闲流，逻辑客户端可再打开一个 H2 或 H3 连接。用 `c_max_reuse_times`、`h_max_request_times` 和 `h_max_reusable_secs` 限制复用。默认配置以三个可复用的客户端为目标，随机为每个客户端设定 600 至 900 次请求额度及 1800 至 3000 秒的复用时长。轮换时，活跃流继续使用原有承载连接。拆分传输的下载可在 `download_settings` 下配置独立的 `xmux`。显式 `pool.max_connections` 限制上传和下载合计使用的物理连接数，包括仍有活跃流的承载连接。
`h_keep_alive_period` 设置 H2 和 H3 的保活周期，单位为秒。H2 默认 45 秒，H3 默认 10 秒。设置 `-1` 可以关闭健康检查。
H1 的上传和下载使用不同的请求通道。在同一端点上，两者共用逻辑客户端。packet-up 读完最后一个响应后，会将上传连接归还该客户端的连接池。以后使用同一路由的会话可以复用该连接。空闲的上传套接字计入 `pool.max_h1_connections`，也可被逐出以容纳新连接。

服务端 `h2_params` 接受 Xray `h2Params` 的字段名，用于设置流数量上限、HPACK 编码器和解码器表、帧大小及接收窗口。BlazeCore 会对窗口和请求容量应用自身的资源限制。`SendPingTimeout`、`PingTimeout` 和 `WriteByteTimeout` 使用整数纳秒。`SendPingTimeout` 为非正值时会禁用空闲探测。启用探测时，`PingTimeout` 为非正值则使用 15 秒。`PermitProhibitedCipherSuites` 可允许监听器已启用的旧版 TLS 1.2 密码套件。`StrictMaxConcurrentRequests` 仅适用于 Go 的出站 HTTP 传输。在 JSON 中，Go 的 `CountError` 回调仅支持 `null`。

对 H3，可在客户端、服务端或 `download_settings` 中使用 `quic_params`。该配置块接受 Xray 的 `quicParams` 字段名称，可设置拥塞控制（`bbr`、`reno` 或 `force-brutal`）、接收窗口、`maxIncomingStreams`、`maxIdleTimeout`、`keepAlivePeriod`、`disablePathMTUDiscovery` 和 `disableGSO`。空闲时限和客户端保活周期以秒为单位。Quinn 使用固定接收窗口，受已配置的初始值和最大值以及 BlazeCore 的全局 QUIC 限制约束。显式设置的 QUIC 保活优先于 XMUX 保活。服务端启用 `disableStatelessReset: true` 时不发送 QUIC 无状态重置响应。监听器仍会在握手中发放重置令牌。

HTTP/3 默认使用 `standard` 档的 BBR。两端均可用 `bbrProfile` 选择 `conservative`、`standard` 或 `aggressive`。这些配置设定 QUIC 握手后的启动时长、拥塞窗口增益、基于速率的发送节奏和 ACK 聚合策略。

对于 `force-brutal`，可用 `brutalUp` 指定发送速率，例如 `"2 mbps"`。XHTTP 连接两端都用此字段设置各自的发送速率，最低为每秒 65536 字节。使用 `brutalDisableLossCompensation` 可在丢包时保持设定的发送速率。

设置 `quic_params.debug: true` 可在该传输上启用 BBR 或 Brutal 诊断。将日志目标 `blazecore::xhttp::quic_congestion` 的级别设为 `info`，可记录启动、阶段切换、MTU 变化，以及 Brutal 的滚动 ACK 和丢包统计。设为 `trace` 时还会逐次记录 BBR 反馈事件，包括拥塞窗口、发送速率、估算带宽和最小 RTT。

HTTP/3 客户端默认使用 Chrome QUIC 配置。设置 `quic_params.disableChromeParrot: true` 可采用原生 QUIC 设置。Chrome 配置为每个连接使用专用 UDP 套接字、1250 字节的 Initial 和 Chrome 使用的连接 ID 长度。它通告 30 秒空闲超时，流数量和接收窗口受 BlazeCore 的资源限制约束。即使应用流上限为一条，客户端也始终允许 HTTP/3 控制和 QPACK 所需的三条流。
该配置使用 Xray 的 QUIC 传输参数布局，默认接收窗口受 BlazeCore 资源上限约束。要与参考窗口大小一致，将 `global_settings.quic_receive_window` 设为 15728640，将 `global_settings.quic_stream_window` 设为 6291456。默认密钥交换组采用相应的 QUIC ClientHello 格式。显式配置 `quic_settings.key_exchange_groups` 会保留原生 TLS ClientHello 并遵循允许列表。该配置的 Initial 报文编号及布局也与参考实现一致。客户端先确认服务端的 Handshake 报文批次，再通过单独的数据报发送 Finished。

<a id="browser-dialer"></a>

## 浏览器拨号器

启动 CLI 前设置 `BLAZECORE_XHTTP_BROWSER_DIALER=127.0.0.1:8080`，然后在浏览器打开 `http://127.0.0.1:8080/` 并保持该标签页开启。CLI 也识别 `xray.browser.dialer` 和 `XRAY_BROWSER_DIALER`。浏览器处理分包上传及对应的流式下载。在第一跳出站使用 `packet-up` 或 `auto`。浏览器必须能解析 HTTP authority 中的主机名，使用 HTTPS 时还需提供浏览器信任的证书。浏览器遵循自身的来源、证书及 Cookie 策略。REALITY 继续使用原生承载连接。如果上传或下载使用浏览器，`check`、启动和重载均会拒绝不兼容的模式或将其置于后续跳点的配置。`check` 仅验证拨号器地址，无需打开监听器。拨号器页面和工作进程的 WebSocket 监听环回地址，并验证工作进程页面的来源及令牌。

## 模式与传输

- `http_version: auto`：H1为明文TCP，H2为TLS/REALITY，H3为QUIC。 `http/1.1` 的显式 TLS ALPN 选择 H1。显式明文H2使用h2c先验知识，而不是HTTP升级。
- 客户端 `mode: auto` 通常选择 packet-up。在 REALITY 下，上传和下载使用同一端点时选择 stream-one，配置 `download_settings` 时选择 stream-up。服务端默认接受所有模式。Stream-one 使用一个请求，stream-up 分别使用流式上传和下载请求，packet-up 使用有界的 POST 请求。
- Packet-up 无法传输上传 EOF。当目标必须在响应之前接收 EOF 时，请使用流模式。上传关闭和数据包确认后，客户端 `download_idle_timeout_secs` 绑定仅下载尾部（默认为 900 秒或 15 分钟；必须为正值）。下载转发和成功的本地读取会重置此计时器。 到期时报告超时，而不是成功的 EOF。对等 EOF 或删除流会立即将其关闭。空闲超时不能证明排队上传已交付；应考虑目标端可能预期的暂停。流媒体需要无缓冲代理。 H1 Stream-one 在其响应结束时关闭整个 HTTP 连接；使用 H2/H3 或流式传输进行远程优先半关闭。在流式传输/自动服务器模式下，正常下载 EOF 允许在 30 秒内附加无人认领的流式上传；之后回收仍未附加的上传。数据包上传不会享受此宽限期。
- H1/H2 保留选定的上游代理链。 H3 必须是第一个代理跃点；它重用现有的 QUIC/H3 依赖项，而不是 Hysteria2 框架。
- 服务器 `matching_headers` 需要每个请求上的每个配置标头，包括选项，因此没有它们的浏览器预检将被拒绝。名称不区分大小写；值必须完全匹配并且仅出现一次，空值需要存在一个空标头。检查失败的请求在每个 HTTP 版本上都会得到一个简单的 404，没有会话许可或正文读取；共享 H2/H3 连接的其他请求不受影响。将客户端的`headers`配置为相同的值，例如服务器上的`matching_headers: { X-Tunnel-Key: "replace-me" }`和客户端上的`headers: { X-Tunnel-Key: "replace-me" }`。设置`extra`的Xray客户端必须将`headers`放在`extra`内；当 `extra` 存在时，Xray 会忽略顶级 `headers`。值也可以是一个列表，例如 `X-Tunnel-Key: [old, new]`，以在轮换机密时接受其中任何一个。使用`host`，而不是`matching_headers`，来匹配Host/`:authority`。
- XHTTP 错误响应很简单：状态代码和空正文，没有填充、缓存或 CORS 标头。
- `host` 独立于 TLS SNI 覆盖 HTTP authority。默认 Referer 填充、路径及查询处理、数据包大小和发送节奏，以及 stream-up 保活均遵循现代 Xray。`limits` 可限制会话数、缓冲字节和请求数。设置和请求头的截止时间及数据包空闲时间默认也有上限。内层 TLS 客户端未显式配置 `sni_hostname` 时，握手不发送 SNI，但仍以代理跳点的地址验证证书。`pool` 配置连接数和空闲连接的保留限制。同一路由中的上传和下载可使用不同的承载连接。H2/H3 按对端流容量接纳请求。显式 `pool.max_connections` 也统计正在排空的承载连接，达到上限后拒绝新会话。拆分模式需要至少两个有效请求通道。H1 需要两个连接，H2/H3 需要满足 `pool.max_connections * effective_requests_per_connection >= 2`。如果配置了全局流数上限，单连接的有效限制取 `limits.max_requests_per_connection` 和 `global_settings.max_streams_per_connection` 两者中较小的值。对端流数限制还可能进一步降低实际容量。Stream-one 只需要一个通道，包括 REALITY 的自动模式。
- 服务器 `x_padding_bytes` 是一个接受范围，与 `server_max_header_bytes` 无关（默认为 8192）。广泛的范围可以接受使用较小填充的客户，而无需提高标头上限。要使用更大的 Referer 填充，请提高上限以适合填充加上 URL、其他标头和 HTTP 版本帧开销。当请求超出该上限时，该范围内的填充仍会被拒绝。
- `packet_timeout_secs` 默认为 300 秒并测量不活动状态，而不是 POST 的总生命周期。在服务器上，每个 POST 的正文必须不断接收非空字节。当内部流消耗上传字节或丢失的下一个数据包的原始接收者接收字节时，准入等待保持活动状态。重复的正文、空数据包、下载流量和资源唤醒不计为进度。在客户端，计时器仅涵盖主体传输：H2/H3 传输接受，或切换到 Hyper 的有界 H1 写入缓冲区。发送正文后，ACK 没有数据包或响应标头截止时间。 HTTP 200 确认接受服务器的有界数据包队列（如 Xray 中），而不是传送到目的地。排队的字节保留其预算许可，直到被消耗。承载层就绪和请求标头保留 `response_header_timeout_secs`；其他请求类型也保留它作为响应标头。 `setup_timeout_secs` 不变。从不确认的实时对等点可以保留有限的客户端资源，直到流被丢弃或传输失败。
- XHTTP 客户端和服务器准入上限是可选的：`limits.max_sessions`、`max_pending_sessions`、`max_requests`、`max_requests_per_session`、`max_buffered_bytes` 和 `max_session_buffered_bytes` 默认为无限制。省略或 `null` 上限是无限的，但设置聚合字节或请求上限还可以在省略相应会话上限或 `null`：`min(max_buffered_bytes, 4194304)`字节或 128 个请求时提供每个会话的保护。当较低时，总上限仍然适用。这保留了有序数据包的净空并限制了一个会话的准入服务员。显式会话上限会覆盖这些回退。值必须为正（`max_requests_per_session` 必须至少为 2）。 `limits.max_requests_per_connection` 默认为 250。显式全局限制仍然适用。数据包大小、重新排序窗口、超时和传输流控制窗口仍然受到限制。如果没有准入或字节上限，过载会消耗更多内存；当需要资源隔离时配置显式上限。
- H2/H3 分组遵循 Xray 的定速、写门控管道：下一个 POST 可能会在前一个正文传输后开始，而无需等待其 ACK。客户端 `packet_pipeline_depth` 默认为 30（最小 1），与参考节点的默认重新排序深度匹配。该窗口仅通过连续的 ACK 前进，因此后面的 ACK 无法在停滞的对等方处积累无限的序列间隙。较大的深度需要相应较大的对等重新排序队列。显式服务器请求限制必须适应有效的客户端 POST 深度加上服务器 `limits.max_requests_per_session` 中的一个预留头槽（默认 H2/H3 客户端深度为 31）。使用较小的服务器上限时降低客户端深度； blazecore 不会重放拒绝的 POST。池、字节和客户端请求限制可能会减少有效深度。每个 H2/H3 打包会话最多可容纳有效 POST 深度加上共享池中的 1 个下载槽（默认深度为 31 个槽）。延迟的 ACK 保留这些时隙；几个停滞或高延迟的会话可能会填满池并拒绝新的会话，包括前往健康目的地的会话。有效客户端 `limits.max_requests_per_session` 是一个额外的上限：一个插槽用于下载部分。 `limits.max_requests` 配置后，会跨客户端实例限制未完成的 POST。到达任一客户端绑定都会给本地写入器带来背压。池限制可能会进一步限制并发性。 H1 在可重用的上传连接以及下载连接上保留一个 ACK​​ 门控 POST；它不会打开机会性上传连接或使用原始 HTTP/1 管道。没有应用层字节上限时，H1 会在等待 ACK 期间收集一个有界的后续 POST。显式全局或会话字节上限保留原有的 ACK 门控收集，避免预收集数据占用 ACK 前下载所需的内存。需要分包流水线时使用 H2/H3。未发送的字节仍受任何配置的字节预算的影响；在等待 ACK 时，不会保留成功传输的正文。当配置或派生会话字节上限时，未完成的 POST 有效负载大小也会计入单独的逻辑信用限制，从而限制对等端积压，而不保留发送的分配或消耗下载的内存限额。微小写入会合并为最多 16 KiB 的分配，同时传输现有字节许可，避免每次写入元数据和小数据帧放大，而不会限制数据报大小的写入。在服务器上，有效的 `limits.max_requests_per_session` 绑定跨承载层的实时数据包请求，包括空体、重复项和准入等待者。为丢失的头数据包保留一个时隙。显式 `limits.max_requests` 还绑定了服务中所有活动的 HTTP 请求处理程序，包括等待者和流请求，并且对于分割服务器模式必须至少为 2。身体泵仅在数据包字节/重新排序接纳后启动；等待数据包不会每个都占用额外的四槽应用程序管道。 H2 使用 `REFUSED_STREAM` 拒绝从未承认的多余 POST，从而保留现有会话。固定的 Xray 传输可以通过有限的退避重放这些请求； HTTP 503 无法提供该恢复。拒绝不是无限拖延保证或通用重试机制：blazecore不重播提交的POST，Mihomo不提供Xray的可重播主体。 H1/H3 每会话溢出仍会终止会话。硬限制和不活动到期仍然是后盾，而不是任意过载下无损操作的承诺。附加会话等待超出默认 30 个数据包重新排序窗口的较晚前置会话，具体取决于数据包不活动状态以及任何配置或派生的请求上限。未连接的会话仍然拒绝窗口外的数据包。为所需的带宽延迟乘积和数据包队列预算 `max_session_buffered_bytes`，而不是固定的 POST 并发乘数。服务器下载管道具有相同大小的独立容差，因此完整的数据包队列无法在本地阻止先写后读握手。所有管道仍然共享全局字节预算。较小的预算仍然有效，但并行机构可以在前任机构完成之前耗尽共享交通信贷。字节上限不提供每个会话的传输隔离：停滞的消费者或全局字节预算耗尽也可能阻止同一承载层上的其他会话。服务器数据包不活动超时仍然会导致等待停止。进展缓慢的会话可以无限期地保留全局字节预算容量和共享承载层流量控制信用，因此其他会话可能会超时。
- H2 接收窗口默认为每条流 4 MiB、客户端每个连接 64 MiB、服务端每个连接 8 MiB，通过 `limits.h2_stream_window_bytes` 和 `limits.h2_connection_window_bytes` 配置。流窗口受有效的会话字节上限（显式配置或派生）和实际配置的全局字节上限约束。显式设置的全局字节上限也会限制连接窗口，同时遵守 HTTP/2 要求的 65535 字节最小值。客户端还将流窗口限制在连接窗口以内。较大的默认连接窗口可缓解共享流控额度耗尽导致的停滞，但如果任意多的读取方暂停读取，其他流仍可能无法推进。
- 客户端可以显式启用 `pool.h2_receive_admission: true`，使每个承载连接最多接纳 `floor(connection_window / stream_window)` 个下载。即使其他读取方暂停，也会为每个已接纳的下载保留接收额度。在默认窗口下，每个承载连接最多接纳 16 个下载。空的分包确认及持续读取的上传响应不占用下载名额。连接满时会使用同一路由的其他承载连接。显式 `pool.max_connections` 同样限制这种扩展。如果显式设置 8 MiB 连接窗口和 4 MiB 流窗口，每个承载连接只接纳两个下载。应用全局字节预算耗尽仍会使无关会话受到背压。下载准入不会在会话间公平分配这一预算。字节预算限制窗口时，准入数量也会减少。例如，全局字节上限为 1 MiB 且未显式设置会话上限时，每个承载连接最多接纳一个下载。packet-up 的仅下载阶段继续占用名额，直到对端 EOF、会话取消或 `download_idle_timeout_secs` 到期。只有本地上传 EOF 时仍保留名额。该选项默认为 `false`。如果常规 packet-up 连接频繁周转，并访问启用保活或回显的目的地，长时间停留在仅下载阶段的会话可能耗尽池内名额。启用此策略时，建议使用流式模式。要适应更高的带宽时延积，可增大窗口和有效字节上限。如果设置了全局字节上限，流窗口超过 4 MiB 时，还必须显式将 `limits.max_session_buffered_bytes` 设为超过 4 MiB。传输缓冲区不计入应用层字节预算。窗口限制按承载连接计算，总 RSS 还包含其他内存开销。对外开放的服务端还需设置连接数限制。
- 服务器将初始 TCP HTTP 标头/前言限制为传输设置后的四秒（或更短的配置设置超时）。 H1 保持活动空闲期和后续部分标头没有截止时间。对于暴露的监听器，设置 `global_settings.max_connections` 和 `global_settings.max_connections_per_ip`。
- 当 Go GC 丢弃具有未读响应的池连接时，Xray 的 H1 packet-up 上传程序（在 26.10.10 版本中观察到）可能会丢失管道请求。因此，尽管服务器背压有限，向慢速目标持续上传仍可能失败。对此类客户端，应优先使用 H2/H3 或流式模式；禁用 GC 不是生产环境中的修复方案。
- BlazeCore 池化实际的承载连接，并使用自己的 HTTP、会话和内存预算。Xray 池化的是 Go HTTP 客户端，每个客户端均可建立多个底层连接。旧版 Vision 要求直接使用 TLS 或 REALITY。公共 CDN 的兼容性需在实际部署的 HTTP 路径上验证。
- REALITY XHTTP 通过 H2 与 Xray 26.10.29 双向互操作，包括所有三种模式和 `auto`。根据掩护目标，REALITY 优先使用 X25519MLKEM768，并以 X25519 作为后备。可选的 `mldsa65_seed` 和 `mldsa65_verify` 适用于外层 REALITY 配置，与 XHTTP 独立；参见 [REALITY 客户端配置](/zh-cn/protocols/reality/)。
