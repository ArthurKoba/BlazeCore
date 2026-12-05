---
title: "本地管理 API"
description: 管理入站访问权限和运行中的 BlazeCore 配置。
---

独立进程可以在专用 Unix 套接字上启用此版本化 API。BlazeCore 负责访问控制、撤销和流量统计。
调用方确定哪些主体有权访问，并提供对应的授权。更换协议凭据时，主体标识和累计流量保持不变。

```yaml
- clash_api_path: /run/blazecore/admin.sock
  secret: replace-with-a-long-random-secret
  management_api: true

- name: managed-vless
  address: "127.0.0.1:8443"
  protocol:
    type: vless
    managed_users: true
```

套接字目录必须仅允许所有者访问，套接字权限为 `0600`。每个请求都使用
`Authorization: Bearer <secret>`。管理接口只对启用了 `management_api: true` 且未配置 CORS 来源的
Unix 监听器开放。套接字设置和请求限制见 [Clash 控制器](/zh-cn/routing/clash-controller/)。
同一实例的受管 VLESS、VMess、Trojan、AnyTLS、NaiveProxy、Hysteria2 和 TUIC 入站共用一份授权目录。VLESS 和 VMess 入站应选择
`managed_users: true` 或 `user_id`，Trojan 和 Hysteria2 入站应选择 `managed_users: true` 或 `password`。
AnyTLS 和 NaiveProxy 入站应选择 `managed_users: true` 或 `users`。受管 VLESS 和 AnyTLS 禁用协议身份验证失败后的回退。
TUIC 入站应选择 `managed_users: true` 或一组静态的 `uuid` 和 `password`。

OCI 镜像使用 UID 和 GID `65532` 运行。若将套接字放在卷中，请在容器内将套接字目录的所有权授予该 UID，并将权限设为 `0700`。共享套接字的控制器需要对应的用户身份，并且必须提供 bearer 令牌。使用 rootless Docker 时，请在容器内检查所有权，因为宿主机会将这些 ID 映射为其他值。

访问授权由内层代理协议决定。TLS、REALITY 和 XHTTP 承载已认证的会话。基于 QUIC 的 XHTTP 与基于 TCP 的 XHTTP 使用同一授权目录。[WireGuard 和 AmneziaWG](/zh-cn/protocols/wireguard/) 验证配置中的对等端公钥，并限制允许的 IP 范围。在服务端配置中添加、移除或轮换公钥，通过 `/v1/runtime/reload` 应用配置。激活时会重建隧道端点，现有对等端需要重连。主体快照统计受管代理会话。WireGuard 诊断单独报告对等端握手时间及隧道计数。

<a id="inbound-grants-and-traffic-totals"></a>
## 入站授权和累计流量

`GET /v1/inbound-access` 返回进程 `epoch`、授权 `revision` 和 `subjects` 数组。每个主体包含
`subject`、`expires_at`、`active_sessions`、`upload` 和 `download`。
字节计数累计当前及已关闭的流量，采用与 Clash 控制器相同的统计位置。计数达到无符号 64 位上限后停止增加，
以十进制字符串表示，便于精确解析。快照省略协议凭据。`subjects` 数组按主体 UUID 排序。对于 H2Mux、AnyTLS、Hysteria2 和 TUIC，已认证的承载连接计为一个会话，其子流量计入累计字节。NaiveProxy 独立验证每个 HTTP/2 CONNECT，会话数表示已准入的 CONNECT 隧道数。撤销会影响该主体的隧道，即使其他主体共用该 HTTP/2 连接。生成快照时，刚被取消的转发仍可能正在收尾。

需要持久统计时，从此接口读取累计值，并按进程代保留最近一次采集的数值。活跃流视图仅包含当前连接。

`POST /v1/inbound-access` 按给定的进程代和修订号应用一次原子变更：

```json
{
  "epoch": "dbb1e58a-38f7-4e29-bcf9-b81a206c7e9e",
  "revision": 0,
  "change": {
    "op": "upsert",
    "grant": {
      "subject": "5b9726bc-f1b4-411f-b5ab-be64d13e599f",
      "credentials": [
        {"protocol": "vless", "uuid": "b7ffbaab-0f38-47c7-bbe3-3be37facbf1b"}
      ],
      "expires_at": 1800000000
    }
  }
}
```

主体、VLESS、VMess 和 TUIC 凭据需要各自生成不同的随机 UUIDv4。`credentials` 数组包含一至四项。
VLESS 和 VMess 凭据使用 `protocol: vless` 或 `protocol: vmess`，以及 `uuid`。Trojan、AnyTLS 和 Hysteria2 凭据使用 `protocol: trojan`、`protocol: anytls` 或 `protocol: hysteria2`，以及 `password`。TUIC 凭据使用 `protocol: tuic`、`uuid` 和 `password`。每个 TUIC 凭据 UUID 在目录内必须唯一。轮换密码会撤销由旧授权验证的会话。TUIC 需要使用密码作为当前会话 TLS 导出器的输入。目录将密码保存在进程内存中，并在释放凭据时清除存储的副本。NaiveProxy 凭据使用 `protocol: naiveproxy`、`username` 和 `password`。用户名接受 1 至 32 个无填充的 base64url 字符，密码接受 1 至 128 个该字符集中的字符。为协议生成随机凭据，并将每个凭据分配给单个主体。
`expires_at` 是以秒表示的绝对 Unix 时间戳，
最多可超过服务器当前时间 3600 秒。发送请求时，请将示例时间戳替换为实际到期时间。

| `op` | 字段 | 效果 |
| --- | --- | --- |
| `upsert` | `grant` | 新增或替换一条授权。使用新的凭据会撤销旧凭据。 |
| `revoke` | `subject` | 按主体 UUID 删除授权。 |
| `replace` | `grants` | 验证并原子替换全部授权。空数组将撤销全部访问权限。 |

替换操作拒绝重复的主体或凭据。撤销、改变主体的凭据集合或到期会取消相应会话。
原授权仍有效且凭据集合不变时，续期会保留现有会话。
服务器将接受的到期时间转换为单调时钟上的截止时间，用于检查新连接和现有会话。
系统时钟的校正不会改变该截止时间。

写入成功后返回 `epoch`、已应用的 `revision` 和 `replay`。对最近 64 次成功写入原样重试时，
会返回原修订号及 `replay: true`。其他过时请求返回 HTTP 409。同步之前请先获取当前快照。
入站授权写入接受最多 4 MiB 的请求体，可使用紧凑 JSON 一次替换 4096 个主体。
每个进程代最多追踪 4096 个主体，每个主体最多同时打开 64 个已认证会话。
VMess 在身份验证时会用候选密钥检查 Auth ID，因此每个实例最多同时接受 256 个 VMess 凭据。
过期的 VMess 凭据仍占用目录条目，直到撤销或替换请求将其删除。

重新加载配置会保留授权和累计流量。重启会创建新的进程代及空目录。在调用方恢复有效授权之前，
受管入站拒绝访问。调用方不可用时，现有授权仍会到期。撤销或过期的主体在重启前仍可查询。
需要持久保存累计流量的调用方须采集快照并检测进程代变化。进程崩溃可能丢失上次采集后的统计记录。

协议凭据以主体的身份认证会话。注册设备需要另外证明设备持有自己的密钥。为每台设备分配独立的凭据可以分别轮换，但复制的凭据仍可用同等权限打开另一个会话。

<a id="configuration-and-readiness"></a>
## 配置和就绪状态

`GET /v1/runtime` 返回进程代 `epoch`，以及包含已发布配置代 `generation` 和就绪状态 `ready` 的一致快照。运行时在启动、激活配置或停止期间会返回 HTTP 503。首次发布配置前，配置代为 `null`。就绪表示运行时的服务图已经激活。路由健康状态需单独观测。

`POST /v1/runtime/reload` 接受 JSON 格式的 `epoch` 和 `generation`。请由调用方先写入候选文件。
进程使用与文件触发的重新加载相同的验证、激活和回滚流程，重新读取已配置的文件。
使用 `--no-reload` 时仍可调用该接口。启用文件监视时，文件变更可能在请求到达之前已生效。
配置代检查可识别这种并发情况。

成功时返回已应用的 `epoch` 和 `generation`。过时请求返回 HTTP 409。
无效候选配置或已回滚的配置返回 HTTP 422。若请求超时或响应中断，请调用 `GET /v1/runtime` 确认当前配置代。
修改管理监听器需要重启。
