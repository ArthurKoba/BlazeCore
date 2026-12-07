---
title: "NaiveProxy"
description: blazecore naiveproxy configuration.
---

**Complete example:** [naiveproxy.yaml](/examples/naiveproxy/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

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

NaiveProxy implements HTTP/2 CONNECT with padding for censorship resistance. Should be used within TLS with `alpn_protocols: ["h2"]`.

For [live access management](/operations/management-api/), set `managed_users: true`
in place of `users`. Each CONNECT tunnel is authorized by its Basic credentials.
Revocation closes the subject's tunnels while other subjects can continue using
the same HTTP/2 connection. The optional `fallback` serves read-only HTTP requests.

The HTTP/2 server allows 1024 concurrent streams per connection by default.
Set `global_settings.max_streams_per_connection` to choose another limit.
The HTTP/2 handshake must finish within 60 seconds.

Set `fallback` to a directory. GET and HEAD serve regular files beneath that
directory, including `index.html` for directories and symbolic links whose
targets stay within the fallback root. Keep the configured root and its parent
directories under administrator control.

An HTTP/2 file response that waits 60 seconds for send capacity is reset.
Each successful write starts a fresh window for the next wait. Other streams on
the connection can continue independently.

On Linux, fallback requires kernel support for rooted file opening or access
to `/proc/self/fd` for older kernels. Android requires `/proc/self/fd`. Windows
and Apple platforms require filesystem support for querying an opened file's
resolved path. Platforms without a supported verification mechanism cannot
serve static files.

## Client

```yaml
protocol:
  type: naiveproxy             # Aliases: naive
  username: string             # Basic Auth username
  password: string             # Basic Auth password
  padding: true                # Default: true (enables padding protocol)
```

NaiveProxy retains its own HTTP/2 client transport policies, independent of
`http_version: h2` on standard HTTP proxies: 256 KiB stream and connection
receive windows, the H2 library's 16 MiB response-header decoding limit, and no periodic
HTTP/2 PING watchdog. Peer stream limits and timeouts still apply. In particular,
Caddy v2.11.7 defaults to a one-minute request-body idle timeout, which can end a
quiet CONNECT tunnel; connection-level PINGs do not reset that timeout.

Session reuse is scoped to the selected proxy prefix. Each NaiveProxy handler
retains up to 16 reusable sessions, one per selected prefix. Inserting a session
prunes closed sessions first, then evicts the least-recently-used entry if the
cache is still full. Eviction does not close active tunnels. Alternating cached
prefixes reuses their sessions; this is a cache bound, not a limit on active
connections. Concurrent cold connections may still establish separate sessions.
