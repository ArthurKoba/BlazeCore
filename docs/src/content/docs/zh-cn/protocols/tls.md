---
title: "TLS"
description: "TLS 监听器、客户端包装器和基于 SNI 的目标。"
---

**完整示例：** [https.yaml](/zh-cn/examples/https/)。在部署之前调整地址和机密。

REALITY 和 ShadowTLS 服务器目标在此 TLS 监听器内配置；它们的出站设置位于 [REALITY](/zh-cn/protocols/reality/) 和 [ShadowTLS](/zh-cn/protocols/shadowtls/) 页面。请参阅 [TLS 密钥交换](/zh-cn/security/tls-key-exchange/) 了解受支持的组。

下面的字段草图包含占位符，而不是可运行的值。配置部署时使用完整的示例。

<a id="server"></a>
## 服务端

```yaml
protocol:
  type: tls

  # Standard TLS targets (by SNI)
  tls_targets:                 # Aliases: sni_targets, targets
    "example.com":
      cert: string             # Certificate (path or named PEM)
      key: string              # Private key (path or named PEM)
      alpn_protocols: [string] # Optional ALPN
      client_ca_certs: [string] # Optional client CA certs
      client_fingerprints: [string] # Optional client cert fingerprints
      vision: false            # Enable Vision (requires VLESS inner protocol)
      key_exchange_groups: [X25519MLKEM768] # Optional; see TLS key exchange
      protocol: ServerProxyConfig
      override_rules: [RuleConfig] # Optional rule override

  # Default TLS target (for unmatched/no SNI)
  default_tls_target:          # Aliases: default_target
    cert: string
    key: string
    # ... same fields as tls_targets

  # Reality targets (by SNI)
  reality_targets:
    "www.cloudflare.com":
      private_key: string      # X25519 private key (base64url)
      mldsa65_seed: string?     # Optional 32-byte ML-DSA-65 seed (unpadded base64url)
      short_ids: [string]      # Valid client IDs (hex, 0-16 chars)
      dest: string             # Fallback destination (e.g., "example.com:443")
      dest_client_chain: ClientChain?  # Optional proxy chain for reaching dest
      max_time_diff: 60000     # Max timestamp diff in ms (default: 60000)
      min_client_version: [1, 8, 0]  # Optional [major, minor, patch]
      max_client_version: [2, 0, 0]  # Optional [major, minor, patch]
      cipher_suites: [string]  # Optional TLS 1.3 cipher suites
      vision: false            # Enable Vision (requires VLESS inner protocol)
      protocol: ServerProxyConfig
      override_rules: [RuleConfig]

  # ShadowTLS v3 targets (by SNI)
  shadowtls_targets:
    "example.com":
      password: string
      handshake:
        # Local handshake (with own certificate):
        cert: string
        key: string
        alpn_protocols: [string]
        client_ca_certs: [string]
        client_fingerprints: [string]
        # OR Remote handshake (proxy to real server):
        address: string        # e.g., "google.com:443"
        client_chain: ClientChain? # Optional proxy chain for handshake
      protocol: ServerProxyConfig
      override_rules: [RuleConfig]

  # Buffer size for TLS (optional, min 16384)
  tls_buffer_size: int
```


<a id="client"></a>
## 客户端

```yaml
protocol:
  type: tls
  verify: true                 # Default: true
  fingerprint: firefox         # Optional outbound ClientHello profile
  server_fingerprints: [string]
  sni_hostname: string
  alpn_protocols: [string]
  tls_buffer_size: int
  cert: string                 # Client certificate for mTLS
  key: string                  # Client key for mTLS
  vision: false                # Enable Vision (requires VLESS inner protocol)
  key_exchange_groups: [X25519MLKEM768] # Optional; see TLS key exchange
  protocol: ClientProxyConfig
```

<a id="clienthello-profiles-over-tcp"></a>
### TCP 上的 ClientHello 配置

`fingerprint: chrome` 选择 Xray v26.11.9 默认使用的 Chrome 155 配置。要固定到该版本，可用 `hellochrome_155` 或 `chrome-155`。预设列表还包含多个版本的 Firefox、Safari、iOS、Android、Edge、360 和 QQ。`firefox` 选择 `hellofirefox_148`，`firefox-120` 选择 `hellofirefox_120`。`random` 在每个进程中随机选择一次现代预设。`randomized` 和 `randomizednoalpn` 分别生成带 ALPN 和不带 ALPN 的 TLS 1.3 ClientHello 格式，每个进程只生成一次。`hellorandomized*` 系列预设为每条连接生成新的格式。将指纹显式设为空字符串会选择 Xray 的默认配置。省略该字段时使用 Rustls 的原生设置。

这些配置采用从 Xray 抓取的 ClientHello 布局，并为当前连接实际生成密钥份额、随机值和 GREASE 值。协商仍需要 Rustls 加密提供者实现相应算法，即使旧版 ClientHello 声明支持某个旧选项。证书按现有的 TLS 设置验证。四种 Chrome PSK 预设需要缓存的 TLS 1.3 会话票据。没有缓存票据的首次连接会报告 PSK 为空的错误，与 Xray v26.11.9 的行为一致。这些配置会禁用早期数据。如果预设包含 ALPN，显式设置的 ALPN 会覆盖其默认值。[TCP 上的 REALITY](/zh-cn/protocols/reality/#client) 要求所选配置在第一次 ClientHello 中提供可用的、基于 X25519 的 TLS 1.3 密钥份额。

`fingerprint: 360` 为该出站启用旧版 ECDHE AES-CBC 密码套件。对于 TCP TLS 入站，可在 TLS 目标中设置 `allow_legacy_tls12_cbc: true` 以接受这些套件。入站默认使用现代密码套件。此选项需要 TLS 1.2，且与 Vision 或仅限混合密钥交换的配置互斥。
