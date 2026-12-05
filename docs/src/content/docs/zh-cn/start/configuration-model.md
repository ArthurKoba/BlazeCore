---
title: "配置模型"
description: "BlazeCore 如何组织 YAML 和 JSON 配置条目。"
---

参考页面中的字段示意片段会使用 `string` 和 `...` 等占位符，不是完整的可运行配置。请从[完整示例](/zh-cn/start/examples/)复制文件并按需修改。

配置文件使用配置项组成的顶层数组。手动编辑时可使用 YAML，生成配置时可使用 JSON。配置项可以是：

- [服务端](/zh-cn/config/server/)：代理监听器及其协议栈。
- [TUN](/zh-cn/config/tun/)：用于透明代理的 IP 数据包设备。
- [客户端组](/zh-cn/routing/groups/#client-group)：可重用的完整上游路径选项。
- [规则组](/zh-cn/routing/groups/#rule-group)：可重用的路由规则。
- [规则源组](/zh-cn/routing/groups/#rule-source-group)：可重用的无操作匹配表达式和本地或远程源。
- [DNS 组](/zh-cn/dns/configuration/)：供多个配置项引用的命名 DNS 配置。
- [命名 PEM](/zh-cn/security/named-pems/)：可复用的证书或密钥数据。
- [证书来源](/zh-cn/security/certificates/)：文件支持或托管证书。
- [全局设置](/zh-cn/config/global-settings/)：进程范围准入、远程规则缓存和 QUIC 缓冲区设置。
- [Clash 控制器](/zh-cn/routing/clash-controller/)：控制器监听器设置。
- [缓存文件](/zh-cn/routing/clash-controller/#persistence)：持久控制器状态。

配置项由各自的顶级配置键识别，而不是使用统一的顶级 `type`。`protocol` 内的 `type` 用来选择协议。多个配置文件会一起加载，因此命名组可以跨文件引用。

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

<a id="file-formats"></a>
## 文件格式

扩展名为 `.json` 的文件按严格 JSON 语法解析。其他配置文件使用 YAML。两种格式均解码为同一有类型的配置，并经过相同的验证。两种格式均拒绝重复的映射键。未知字段如何处理取决于所选的配置项或协议类型。例如，VLESS、VMess、Trojan、AnyTLS、NaiveProxy、Hysteria2 和 TUIC 的服务端配置均拒绝未知字段。

配置文件的模式随已安装的 BlazeCore 发布版本更新，文件没有独立的版本字段。配置生成器应固定所用的发布版本，并采用该版本 YAML 示例中的字段名。启用前，用计划部署的二进制和同一组配置文件运行 `blazecore check`。数组与文件的顺序可能影响路由等行为，生成时应保持顺序。要得到可重复的输出，请对 JSON 对象键排序，并统一编码和空白格式。含有凭据、API 令牌或私钥的生成文件应存放在仅所有者可访问的位置。
