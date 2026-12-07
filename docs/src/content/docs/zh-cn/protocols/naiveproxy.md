---
title: "NaiveProxy"
description: "blazecore naiveproxy 配置。"
---

**完整示例：** [naiveproxy.yaml](/zh-cn/examples/naiveproxy/)。在部署之前调整地址和机密。

下面的字段草图包含占位符，而不是可运行的值。配置部署时使用完整的示例。

<a id="server"></a>
## 服务端

```yaml
protocol:
  type: naiveproxy             # Aliases: naive
  users:                       # One or more users
    - name: string?            # Optional display name
      username: string         # Basic Auth username
      password: string         # Basic Auth password
  padding: true                # Default: true (enables padding protocol)
  udp_enabled: true            # Default: true (enables UDP over TCP)
  fallback: string?            # Optional path to serve static files for probe resistance
```

NaiveProxy 实现 HTTP/2 CONNECT，并带有填充以抵抗审查。应在 TLS 内与 `alpn_protocols: ["h2"]` 一起使用。

如需[实时管理访问权限](/zh-cn/operations/management-api/)，请用 `managed_users: true` 替代 `users`。每条 CONNECT 隧道使用各自的 Basic 凭据进行授权。撤销会关闭该主体的隧道，其他主体仍可使用同一 HTTP/2 连接。可选的 `fallback` 提供只读 HTTP 请求服务。

HTTP/2 服务端默认每条连接最多允许 1024 个并发流。可通过
`global_settings.max_streams_per_connection` 设置其他上限。HTTP/2 握手须在 60 秒内完成。

将 `fallback` 设置为目录。GET 和 HEAD 提供该目录下的普通文件，包括目录中的
`index.html`，并支持目标仍在根目录内的符号链接。请由管理员控制配置的根目录及其父目录。

HTTP/2 文件响应等待可用发送窗口达到 60 秒时会被重置。每次成功写入后，
下一次等待重新计时。同一连接的其他流可以继续传输。

Linux 需要内核支持以指定目录为根打开文件，较旧内核则需要能够访问
`/proc/self/fd`。Android 需要 `/proc/self/fd`。Windows 和 Apple 平台需要文件系统
支持查询已打开文件的解析路径。缺少受支持的验证机制的平台无法提供静态文件。

<a id="client"></a>
## 客户端

```yaml
protocol:
  type: naiveproxy             # Aliases: naive
  username: string             # Basic Auth username
  password: string             # Basic Auth password
  padding: true                # Default: true (enables padding protocol)
```

NaiveProxy 保留其自己的 HTTP/2 客户端传输策略，独立于标准 HTTP 代理上的 `http_version: h2`：256 KiB 流和连接接收窗口、H2 库的 16 MiB 响应标头解码限制，并且无定期 HTTP/2 PING 看门狗。对等流限制和超时仍然适用。特别是，Caddy v2.11.7 默认设置一分钟的 request-body 空闲超时，这可以结束安静的 CONNECT 隧道；连接级 PING 不会重置该超时。

会话复用以选定的前置代理路径为范围。每个 NaiveProxy 处理器最多保留 16 个可复用会话，每条选定的前置路径对应一个。插入会话时先清除已关闭的会话；如果缓存仍满，再淘汰最久未使用的条目。淘汰不会关闭活动隧道。在已缓存的前置路径之间切换会复用各自的会话；这是缓存容量限制，不是活动连接数限制。并发冷连接仍可能建立各自的会话。
