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

## 会话 ID 和数据包序号的位置

两端使用相同的 `session_id_placement` 和 `seq_placement`。两项都支持 `path`、`query`、`header` 或 `cookie`，默认值为 `path`。只有 packet-up 上传请求携带序号。

使用 `session_id_key` 和 `seq_key` 自定义字段名。标头默认使用 `X-Session` 和 `X-Seq`，查询参数和 Cookie 默认使用 `x_session` 和 `x_seq`。路径段不使用字段名。两项均放在路径之外时，使用配置的路径，不会添加斜杠。

BlazeCore 也接受 Xray 字段名 `sessionIDPlacement`、`sessionIDKey`、`seqPlacement` 和 `seqKey`。如果 Xray 对等端使用 `extra`，请将这些字段放在其中。

<a id="uplink-method-data-and-padding"></a>
## 上传方法、数据位置与填充

客户端使用 `uplink_http_method` 指定 HTTP 上传方法，默认为 `POST`。服务端接受对等端使用的上传方法，也可以使用 `uplink_http_method` 显式限制。`GET` 上传仅适用于 `packet-up`，并携带序号。下载请求使用不带序号的 `GET`。如果请求缺少表示 CORS 预检方法的标头，带有效填充的 `OPTIONS` 也可以承载上传数据。

`uplink_data_placement` 可设为 `body`、`header`、`cookie` 或 `auto`。客户端在 `auto` 模式下将数据放入请求正文，服务端在 `auto` 模式下接受标头、Cookie 和正文。`header` 和 `cookie` 仅适用于 `packet-up`。通过标头或 Cookie 传输数据时，两端的 `uplink_data_key` 必须一致，默认为 `X-Data`。`uplink_chunk_size` 控制每个编码后的标头或 Cookie 分块大小。BlazeCore 将每个请求经标头或 Cookie 上传的原始数据限制为 4096 字节，以便在默认标头预算内保留常规元数据的空间。

设置 `x_padding_obfs_mode: true` 后，可用 `x_padding_placement` 选择 `queryInHeader`、`query`、`header` 或 `cookie`。两端都应配置 `x_padding_key` 和 `x_padding_header`。`x_padding_method` 支持 `repeat-x` 和 `tokenish`。`x_padding_bytes` 设置长度或范围。对 `tokenish`，该范围指 HPACK Huffman 编码后的长度。`session_id_table` 和 `session_id_length` 控制出站会话 ID，默认使用 UUID。BlazeCore 支持这些字段在 Xray 中使用的 camelCase 名称和 `Base62`、`HEX` 等预设字符表。入站会话 ID 受 HTTP 字段上限约束。生成的 ID 最大为 1 MiB，并且须满足对等端的 HTTP 字段上限。使用 `uplink_data_placement: cookie` 的 packet-up 请求省略 `uplink_data_key` 时，使用 `x_data`。

<a id="xmux-and-http2"></a>
## XMUX 和 HTTP/2

客户端通过 `xmux` 中的 `max_connections` 设置逻辑 HTTP 客户端的目标数量，或通过 `max_concurrency` 限制每个逻辑客户端的并发会话数。逻辑客户端可在现有传输连接没有可用流时打开新的 H2 或 H3 连接。`c_max_reuse_times`、`h_max_request_times` 和 `h_max_reusable_secs` 控制复用。默认配置以三个可复用的客户端为目标，为每个客户端在 600–900 个 HTTP 请求和 1800–3000 秒的范围内取值。轮换时活跃流保留其承载连接。分离下载可在 `download_settings` 中指定独立的 `xmux` 配置。显式设置的 `pool.max_connections` 限制上传和下载两侧的物理连接总数，包括仍有活跃流的连接。

`h_keep_alive_period` 设置 H2 和 H3 的保活间隔，单位为秒。H2 默认 45 秒，H3 默认 10 秒。设为 `-1` 可禁用探测。H1 为上传和下载保留独立的请求通道。在访问同一端点时，两条通道属于同一个逻辑客户端。Packet-up 读取完最后一个响应后会把上传连接归还给该客户端的连接池，供同一路由上的后续会话复用。空闲上传连接计入 `pool.max_h1_connections`，可被回收以接纳新连接。

服务端 `h2_params` 接受 Xray `h2Params` 的字段名，用于设置流数上限、HPACK 编解码表、帧大小及接收窗口。窗口和请求容量还受 BlazeCore 的资源限制约束。`SendPingTimeout`、`PingTimeout` 和 `WriteByteTimeout` 使用整数纳秒。`SendPingTimeout` 非正值会禁用空闲探测。启用探测后，`PingTimeout` 为非正值时使用 15 秒。`PermitProhibitedCipherSuites` 可允许监听器已启用的旧版 TLS 1.2 套件。`StrictMaxConcurrentRequests` 仅适用于 Go 的出站 HTTP 传输，Go 的 `CountError` 回调在 JSON 中只接受 `null`。

在客户端、服务端或 `download_settings` 中使用 `quic_params` 配置 H3。该配置块接受 Xray `quicParams` 使用的字段名，包括拥塞控制算法（`bbr`、`reno` 或 `force-brutal`）、接收窗口、`maxIncomingStreams`、`maxIdleTimeout`、`keepAlivePeriod`、`disablePathMTUDiscovery` 和 `disableGSO`。空闲时限及客户端保活间隔以秒为单位。Quinn 使用固定接收窗口，受初始值、最大值及 BlazeCore 全局 QUIC 限制约束。显式配置的 QUIC 保活间隔优先于 XMUX 设置。服务端的 `disableStatelessReset: true` 禁止发送 QUIC 无状态重置响应。监听器仍会在握手中下发重置令牌。

HTTP/3 默认使用 BBR 的 `standard` 配置档。两端均可用 `bbrProfile` 选择 `conservative`、`standard` 或 `aggressive`。配置档决定 QUIC 握手后的启动时长、拥塞窗口增益、基于速率的发包节奏和 ACK 聚合策略。

使用 `force-brutal` 时，用 `brutalUp` 设置发送速率，例如 `"2 mbps"`。XHTTP 连接两侧均可通过此字段设置各自的发送速率。其值须达到每秒 65536 字节。使用 `brutalDisableLossCompensation` 可以在发生丢包时保持配置的发送速率。

设置 `quic_params.debug: true` 可启用该传输的 BBR 或 Brutal 诊断。将日志目标 `blazecore::xhttp::quic_congestion` 设为 `info` 可记录启动、阶段及 MTU 变化，以及 Brutal 的滚动 ACK 和丢包统计。设为 `trace` 可记录每次 BBR 反馈的拥塞窗口、发送速率、估算带宽和最小 RTT。

HTTP/3 客户端默认使用 Chrome QUIC 配置档。将 `quic_params.disableChromeParrot: true` 可改用原生 QUIC 设置。Chrome 配置档为每条连接使用专用 UDP 套接字、1250 字节的 Initial 数据包和与 Chrome 一致的连接 ID 长度。它声明 30 秒空闲超时，流数量和接收窗口受 BlazeCore 资源上限约束。客户端始终允许三条 HTTP/3 控制和 QPACK 流，即使应用流上限为一条。

该配置档使用 Xray 的 QUIC 传输参数布局，默认接收窗口遵循 BlazeCore 的资源上限。如需匹配参考窗口大小，将 `global_settings.quic_receive_window` 设为 15728640，并将 `global_settings.quic_stream_window` 设为 6291456。默认密钥交换组采用对应的 QUIC ClientHello 格式。显式配置 `quic_settings.key_exchange_groups` 会保留原生 TLS ClientHello 并遵循组允许列表。该配置档也采用参考实现的 Initial 包编号和布局。客户端先确认服务端的 Handshake 消息，再在单独的 UDP 数据报中发送 Finished。

<a id="browser-dialer"></a>
## 浏览器拨号器

启动 CLI 前设置 `BLAZECORE_XHTTP_BROWSER_DIALER=127.0.0.1:8080`，随后在浏览器中打开 `http://127.0.0.1:8080/` 并保持标签页开启。CLI 也识别 `xray.browser.dialer` 和 `XRAY_BROWSER_DIALER`。浏览器负责分包上传及对应的流式下载。

在首跳出站使用 `packet-up` 或 `auto`，并配置浏览器可解析的 HTTP 主机名。使用 HTTPS 时，证书须受浏览器信任。浏览器按其常规规则处理来源、证书与 Cookie。REALITY 继续使用原生承载。上传或下载依赖浏览器时，`check`、启动和重载都会拒绝不兼容的模式或将该出站放在后续跃点。`check` 会校验拨号器地址，且不打开监听器。拨号器页面和工作进程的 WebSocket 监听回环地址，并验证页面来源和令牌。

## 模式与传输

- `http_version: auto`：H1为明文TCP，H2为TLS/REALITY，H3为QUIC。 `http/1.1` 的显式 TLS ALPN 选择 H1。显式明文H2使用h2c先验知识，而不是HTTP升级。
- 客户端使用 `mode: auto` 时通常选择 packet-up。REALITY 共用端点时选择 stream-one，使用 `download_settings` 时选择 stream-up。服务端默认接受所有模式。Stream-one 使用一个请求，stream-up 分别使用流式上传和下载请求，packet-up 使用有界的 POST 请求。
- Packet-up 无法传输上传 EOF。当目标必须在响应之前接收 EOF 时，请使用流模式。上传关闭和数据包确认后，客户端 `download_idle_timeout_secs` 绑定仅下载尾部（默认为 900 秒或 15 分钟；必须为正值）。下载转发和成功的本地读取会重置此计时器。 到期时报告超时，而不是成功的 EOF。对等 EOF 或删除流会立即将其关闭。空闲超时不能证明排队上传已交付；应考虑目标端可能预期的暂停。流媒体需要无缓冲代理。 H1 Stream-one 在其响应结束时关闭整个 HTTP 连接；使用 H2/H3 或流式传输进行远程优先半关闭。在流式传输/自动服务器模式下，正常下载 EOF 允许在 30 秒内附加无人认领的流式上传；之后回收仍未附加的上传。数据包上传不会享受此宽限期。
- H1/H2 保留选定的上游代理链。 H3 必须是第一个代理跃点；它重用现有的 QUIC/H3 依赖项，而不是 Hysteria2 框架。
- 服务器 `matching_headers` 需要每个请求上的每个配置标头，包括选项，因此没有它们的浏览器预检将被拒绝。名称不区分大小写；值必须完全匹配并且仅出现一次，空值需要存在一个空标头。检查失败的请求在每个 HTTP 版本上都会得到一个简单的 404，没有会话许可或正文读取；共享 H2/H3 连接的其他请求不受影响。将客户端的`headers`配置为相同的值，例如服务器上的`matching_headers: { X-Tunnel-Key: "replace-me" }`和客户端上的`headers: { X-Tunnel-Key: "replace-me" }`。设置`extra`的Xray客户端必须将`headers`放在`extra`内；当 `extra` 存在时，Xray 会忽略顶级 `headers`。值也可以是一个列表，例如 `X-Tunnel-Key: [old, new]`，以在轮换机密时接受其中任何一个。使用`host`，而不是`matching_headers`，来匹配Host/`:authority`。
- XHTTP 错误响应很简单：状态代码和空正文，没有填充、缓存或 CORS 标头。
- `host` 可独立于 TLS SNI 覆盖 HTTP 的主机信息。默认的 Referer 填充、路径和查询处理、包大小及发送节奏，以及 stream-up 保活行为均遵循现代 Xray。`limits` 可限制会话数、缓冲字节数和请求数。连接建立、标头处理及数据包空闲均有默认时限。内层 TLS 客户端省略 `sni_hostname` 时不会发送 SNI，但仍会根据代理跃点地址验证证书。`pool` 控制连接数和空闲连接的保留条件。上传和下载可沿同一选定路由使用不同的承载连接。H2/H3 的准入受对等端流容量约束。显式配置 `pool.max_connections` 时，正在排空的承载连接也计入上限，连接池满后会拒绝新会话。分离上传和下载时至少需要两个有效请求通道，H1 需要两条连接，H2/H3 则需满足 `pool.max_connections * effective_requests_per_connection >= 2`。配置了 `global_settings.max_streams_per_connection` 时，单个连接的有效上限取 `limits.max_requests_per_connection` 和 `global_settings.max_streams_per_connection` 中的较小值。对等端的流限制还可能进一步降低实际容量。Stream-one 只需要一个通道，REALITY 自动选择 stream-one 时也一样。
- 服务器 `x_padding_bytes` 是一个接受范围，与 `server_max_header_bytes` 无关（默认为 8192）。广泛的范围可以接受使用较小填充的客户，而无需提高标头上限。要使用更大的 Referer 填充，请提高上限以适合填充加上 URL、其他标头和 HTTP 版本帧开销。当请求超出该上限时，该范围内的填充仍会被拒绝。
- `packet_timeout_secs` 默认为 300 秒并测量不活动状态，而不是 POST 的总生命周期。在服务器上，每个 POST 的正文必须不断接收非空字节。当内部流消耗上传字节或丢失的下一个数据包的原始接收者接收字节时，准入等待保持活动状态。重复的正文、空数据包、下载流量和资源唤醒不计为进度。在客户端，计时器仅涵盖主体传输：H2/H3 传输接受，或切换到 Hyper 的有界 H1 写入缓冲区。发送正文后，ACK 没有数据包或响应标头截止时间。 HTTP 200 确认接受服务器的有界数据包队列（如 Xray 中），而不是传送到目的地。排队的字节保留其预算许可，直到被消耗。承载层就绪和请求标头保留 `response_header_timeout_secs`；其他请求类型也保留它作为响应标头。 `setup_timeout_secs` 不变。从不确认的实时对等点可以保留有限的客户端资源，直到流被丢弃或传输失败。
- XHTTP 客户端和服务器准入上限是可选的：`limits.max_sessions`、`max_pending_sessions`、`max_requests`、`max_requests_per_session`、`max_buffered_bytes` 和 `max_session_buffered_bytes` 默认为无限制。省略或 `null` 上限是无限的，但设置聚合字节或请求上限还可以在省略相应会话上限或 `null`：`min(max_buffered_bytes, 4194304)`字节或 128 个请求时提供每个会话的保护。当较低时，总上限仍然适用。这保留了有序数据包的净空并限制了一个会话的准入服务员。显式会话上限会覆盖这些回退。值必须为正（`max_requests_per_session` 必须至少为 2）。 `limits.max_requests_per_connection` 默认为 250。显式全局限制仍然适用。数据包大小、重新排序窗口、超时和传输流控制窗口仍然受到限制。如果没有准入或字节上限，过载会消耗更多内存；当需要资源隔离时配置显式上限。
- H2/H3 分组遵循 Xray 的定速、写门控管道：下一个 POST 可能会在前一个正文传输后开始，而无需等待其 ACK。客户端 `packet_pipeline_depth` 默认为 30（最小 1），与参考节点的默认重新排序深度匹配。该窗口仅通过连续的 ACK 前进，因此后面的 ACK 无法在停滞的对等方处积累无限的序列间隙。较大的深度需要相应较大的对等重新排序队列。显式服务器请求限制必须适应有效的客户端 POST 深度加上服务器 `limits.max_requests_per_session` 中的一个预留头槽（默认 H2/H3 客户端深度为 31）。使用较小的服务器上限时降低客户端深度； blazecore 不会重放拒绝的 POST。池、字节和客户端请求限制可能会减少有效深度。每个 H2/H3 打包会话最多可容纳有效 POST 深度加上共享池中的 1 个下载槽（默认深度为 31 个槽）。延迟的 ACK 保留这些时隙；几个停滞或高延迟的会话可能会填满池并拒绝新的会话，包括前往健康目的地的会话。有效客户端 `limits.max_requests_per_session` 是一个额外的上限：一个插槽用于下载部分。 `limits.max_requests` 配置后，会跨客户端实例限制未完成的 POST。到达任一客户端绑定都会给本地写入器带来背压。池限制可能会进一步限制并发性。 H1 在可重用的上传连接以及下载连接上保留一个 ACK​​ 门控 POST；它不会打开机会性上传连接或使用原始 HTTP/1 管道。没有应用层字节上限时，H1 会在等待 ACK 期间收集一个有界的后续 POST。显式全局或会话字节上限保留原有的 ACK 门控收集，避免预收集数据占用 ACK 前下载所需的内存。需要分包流水线时使用 H2/H3。未发送的字节仍受任何配置的字节预算的影响；在等待 ACK 时，不会保留成功传输的正文。当配置或派生会话字节上限时，未完成的 POST 有效负载大小也会计入单独的逻辑信用限制，从而限制对等端积压，而不保留发送的分配或消耗下载的内存限额。微小写入会合并为最多 16 KiB 的分配，同时传输现有字节许可，避免每次写入元数据和小数据帧放大，而不会限制数据报大小的写入。在服务器上，有效的 `limits.max_requests_per_session` 绑定跨承载层的实时数据包请求，包括空体、重复项和准入等待者。为丢失的头数据包保留一个时隙。显式 `limits.max_requests` 还绑定了服务中所有活动的 HTTP 请求处理程序，包括等待者和流请求，并且对于分割服务器模式必须至少为 2。身体泵仅在数据包字节/重新排序接纳后启动；等待数据包不会每个都占用额外的四槽应用程序管道。 H2 使用 `REFUSED_STREAM` 拒绝从未承认的多余 POST，从而保留现有会话。固定的 Xray 传输可以通过有限的退避重放这些请求； HTTP 503 无法提供该恢复。拒绝不是无限拖延保证或通用重试机制：blazecore不重播提交的POST，Mihomo不提供Xray的可重播主体。 H1/H3 每会话溢出仍会终止会话。硬限制和不活动到期仍然是后盾，而不是任意过载下无损操作的承诺。附加会话等待超出默认 30 个数据包重新排序窗口的较晚前置会话，具体取决于数据包不活动状态以及任何配置或派生的请求上限。未连接的会话仍然拒绝窗口外的数据包。为所需的带宽延迟乘积和数据包队列预算 `max_session_buffered_bytes`，而不是固定的 POST 并发乘数。服务器下载管道具有相同大小的独立容差，因此完整的数据包队列无法在本地阻止先写后读握手。所有管道仍然共享全局字节预算。较小的预算仍然有效，但并行机构可以在前任机构完成之前耗尽共享交通信贷。字节上限不提供每个会话的传输隔离：停滞的消费者或全局字节预算耗尽也可能阻止同一承载层上的其他会话。服务器数据包不活动超时仍然会导致等待停止。进展缓慢的会话可以无限期地保留全局字节预算容量和共享承载层流量控制信用，因此其他会话可能会超时。
- H2 接收窗口默认为每条流 4 MiB、客户端每条连接 64 MiB、服务端每条连接 8 MiB，通过 `limits.h2_stream_window_bytes` 和 `limits.h2_connection_window_bytes` 配置。流窗口受有效会话字节上限及全局字节上限约束。连接窗口受显式全局字节上限约束，同时遵守 HTTP/2 规定的 65535 字节下限。客户端还会将流窗口限制在连接窗口以内。较大的默认连接窗口有助于缓解共享额度耗尽，仍然可能受到并发读取者暂停的影响。
- 启用客户端的 `pool.h2_receive_admission: true` 后，每条承载连接最多准入 `floor(connection_window / stream_window)` 个下载。即使其他会话暂停读取，每个已准入的下载也有预留接收额度。默认窗口下每条连接最多准入 16 个下载。空的分包确认和持续读取的上传响应不占用下载名额。连接已满时使用同一路由上的其他承载连接，且仍受显式 `pool.max_connections` 上限约束。连接窗口为 8 MiB、流窗口为 4 MiB 时，每条连接准入两个下载。应用层全局字节预算耗尽仍可能令其他会话遇到背压。字节预算压缩窗口时也会减少准入名额，例如全局上限为 1 MiB 且未显式设置会话上限时，每条连接只准入一个下载。

  Packet-up 会话结束本地上传后，仅下载阶段会继续占用名额，直到收到对等端 EOF、取消或 `download_idle_timeout_secs` 到期。该选项默认为 `false`，因为 packet-up 频繁连接采用长连接或回显的目标时，滞留的下载可能占满连接池。启用时宜使用流式模式。链路带宽时延积更高时，可增大窗口及有效字节上限。设置全局字节上限后，如需大于 4 MiB 的流窗口，还须显式设置大于 4 MiB 的 `limits.max_session_buffered_bytes`。传输缓冲区在应用层统计的字节之外另行占用内存。窗口上限按承载连接计算。暴露在网络上的服务端还应配置连接上限。
- 服务器将初始 TCP HTTP 标头/前言限制为传输设置后的四秒（或更短的配置设置超时）。 H1 保持活动空闲期和后续部分标头没有截止时间。对于暴露的监听器，设置 `global_settings.max_connections` 和 `global_settings.max_connections_per_ip`。
- 当 Go GC 丢弃具有未读响应的池连接时，Xray 的 H1 packet-up 上传程序（在 26.10.10 版本中观察到）可能会丢失管道请求。因此，尽管服务器背压有限，向慢速目标持续上传仍可能失败。对此类客户端，应优先使用 H2/H3 或流式模式；禁用 GC 不是生产环境中的修复方案。
- BlazeCore 的连接池按物理承载连接计数，并应用自身的 HTTP、会话和内存预算。Xray 的连接池按 Go HTTP 客户端计数，每个客户端可创建多条底层连接。旧版 Vision 需要直接使用 TLS 或 REALITY。公共 CDN 兼容性需要在实际部署的 HTTP 路径上验证。
- REALITY XHTTP 通过 H2 与 Xray 26.10.29 双向互操作，包括所有三种模式和 `auto`。根据掩护目标，REALITY 优先使用 X25519MLKEM768，并以 X25519 作为后备。可选的 `mldsa65_seed` 和 `mldsa65_verify` 适用于外层 REALITY 配置，与 XHTTP 独立；参见 [REALITY 客户端配置](/zh-cn/protocols/reality/)。
