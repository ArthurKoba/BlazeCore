---
title: "Configuration model"
description: How BlazeCore organizes YAML and JSON configuration entries.
---

The field-shape snippets in the reference use placeholders such as `string` and
`...`; they are not complete runnable configurations. Use [complete
examples](/start/examples/) for files to copy and adapt.

A configuration file contains a top-level array of entries. Use YAML for direct editing or JSON for generated configurations. Each entry can be:

- [Server](/config/server/): a proxy listener and its protocol stack.
- [TUN](/config/tun/): an IP packet device for transparent proxying.
- [Client group](/routing/groups/#client-group): reusable whole-path upstream choices.
- [Rule group](/routing/groups/#rule-group): reusable routing rules.
- [Rule source group](/routing/groups/#rule-source-group): reusable action-free matching expressions and local or remote sources.
- [DNS group](/dns/configuration/): a named DNS configuration shared by consumers.
- [Named PEM](/security/named-pems/): reusable certificate or key data.
- [Certificate source](/security/certificates/): file-backed or managed certificates.
- [Global settings](/config/global-settings/): process-wide admission, remote-rule cache, and QUIC buffer settings.
- [Clash controller](/routing/clash-controller/): controller listener settings.
- [Cache file](/routing/clash-controller/#persistence): persistent controller state.

Entries are identified by their configuration keys, not a common top-level
`type`. The `type` inside `protocol` selects a protocol. Multiple files are
loaded together, so named groups can be referenced across files.

```yaml
# Server configs have 'address' or 'path', except proxied WireGuard servers
- address: "0.0.0.0:8080"
  protocol: ...

# TUN configs have 'device_name' or 'device_fd'
- device_name: "tun0"
  address: "10.0.0.1"
  ...

# Client config groups have 'client_group'
- client_group: my-upstream
  client_chains: ...

# Rule config groups have 'rule_group'
- rule_group: my-rules
  rules: ...

# Action-free source groups have 'rule_source_group'
- rule_source_group: my-sources
  rules: ...

# Named PEMs have 'pem'
- pem: my-cert
  path: /path/to/cert.pem
```

## File formats

Files with a `.json` extension use strict JSON. Other configuration files use
YAML. Both formats decode into the same typed configuration and go through the
same validation. Both reject duplicate mapping keys. The selected entry or
protocol type determines how unknown fields are handled. For example, the
VLESS, VMess, Trojan, AnyTLS, NaiveProxy, Hysteria2, and TUIC server protocols
reject unknown fields.

Each configuration file may contain up to 8 MiB of UTF-8 input. A single
startup, check, or reload may read up to 32 MiB across all configuration
files. A YAML configuration string supplied through the native API may contain
up to 8 MiB. External certificate, key, and CA files referenced as PEM inputs
must be regular files and may contain up to 1 MiB each.

Each YAML source contains one document. Across all YAML sources in a load,
including a native configuration string, BlazeCore allows up to 200,000 nodes
and 64 MiB of decoded scalar bytes. Mapping keys and each expansion of a YAML
alias count toward these limits. Anchor names must be unique within a source,
and YAML collections may nest up to 128 levels. During each parser read,
BlazeCore allows up to 131,072 YAML delimiter characters of look-ahead. This
includes delimiter characters inside quoted or block scalars. Other scalar
characters and whitespace are subject to the source file byte limit.

Named PEM declarations may hold up to 32 MiB of data in total, including
inline and file-backed entries. Each preparation or compilation stage may
copy up to 64 MiB when resolving named PEMs, including copies made by
reusing client groups during compilation.

Expanded named client groups may contain up to 65,536 nodes in total,
including repeated group references and nested carrier chains. An individual
plan allows up to 16,384 nodes, 64 levels and 64 hops.

DNS group expansion allows up to 65,536 entries and 64 MiB of accounted data
across named and inline groups. The entry count includes groups, upstream
occurrences and static host candidates, including inherited hosts shadowed by
earlier entries. The data budget charges each upstream's encoded settings and
fixed record size, plus group names, hostnames and stored IP address data.
DNS upstream client chains also share a limit of 65,536 expanded nodes,
including repeated group references and nested carrier chains.

The file schema follows the installed BlazeCore release and has no separate
version field. Pin the release used by your generator. Use field names from
that release's YAML examples and run `blazecore check` with the same binary and
files you plan to activate. Preserve array and file order, which can affect
routing and other behavior. For repeatable output, sort JSON object keys and
use a consistent encoding and whitespace policy. Store generated files with
credentials, API tokens, or private keys in an owner-only location.
