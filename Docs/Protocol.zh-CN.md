# Veil 连接契约 v1

## 边界

- 手机使用 iroh，以宿主完整端点 ID 拨号，直连候选和中继地址均可选。中继地址为 `https://域名[:端口]/`；不要手写 WebSocket 帧。中继令牌使用 iroh 的 `auth_token`。不允许手机代宿主调用管理接口。
- 同一设备在配对和连接时使用同一 iroh 密钥。首次配对用 `veil/pair/1`，正式连接用 `veil/vp/1`。每条连接仅取一条双向流，设备先写入。中继协议最低 v2，可协商 v3 的地址绑定签名；原设计中的 iroh-ffi 1.2.0 缺少 v3 支持，因此保留 v2。手机若使用 Expo，需要在原生模块中接入 iroh；JavaScript 客户端不能直接拨普通 WebSocket 替代。
- 配对密钥由 veild 生成、校验和一次性消费，**不得**与中继票据或共享令牌复用。中继能看到临时票据，不能看到端到端加密内的配对密钥。veild 应显示短指纹并要求本机确认；配对窗口和票据都不能代替用户授权。设备别名、权限范围、VP 版本协商、8 MiB 帧限制均由 veild 和手机负责。

## veild ↔ veil-link

[link.proto](../crates/veil-link-proto/link.proto) 是唯一消息定义。用 SwiftProtobuf 等从同一文件生成，标准输入写 `Command`，标准输出读 `Event`。两者及每条数据流的 `StreamHeader` 都使用 **4 字节无符号大端长度 + Protobuf 正文**，长度为 1–65536 字节。不是 Protobuf 的 varint delimited 格式。每条命令的 id 必须非零且由上层保证在途唯一，响应原样携带；异步事件为 0。上层必须持续读取输出，积压时侧车可关闭，以免内存无界增长。

1. veild 在自己的 0700 运行目录中创建名为 `run/veild-link.sock` 的独立 Unix 套接字。每次 accept 必须核对派生的侧车 PID 和 UID。主套接字 `veild.sock` 不得接入。侧车还会反向核对目录和套接字归属、实际连接的 UID。
2. 由 veild 前台启动子进程，不传密钥参数、环境变量或文件。第一条命令必须是 `Configure`：Keychain 中的 32 字节 Ed25519 种子、完整 64 字符小写十六进制设备 ID 列表、绝对套接字路径和中继列表。列表为空即禁用中继及公共发现，局域网拨号使用静态地址。中继的 quic_port 为 0 时禁用该中继的 UDP 地址发现。配置不可热替换，换密钥或中继须重新启动。关闭远程访问时关闭 stdin 并停止启动侧车。
3. `Ready` 和后续地址更新提供宿主端点 ID、绑定地址与当前候选。绑定地址可能是通配地址，不应直接展示给手机。配对二维码和 Bonjour 由宿主筛选真正可用的局域网地址。状态请求会逐个报告中继与在线连接，最后返回带对应 id 的 Ready。
4. 登记模式下用 `Manage.register` 提交接入码与名称。使用 `Window` 打开配对，TTL 为 1–300 秒，最多 5 次握手；填写 ticket_relay 时先请求该已配置中继签发一次票据，成功返回 Ticket 才打开窗口。局域网或共享令牌模式应留空，返回 WindowOpen。TTL 为 0 时立即关闭当前配对连接，并使未完成的窗口请求失效。窗口重开会替换旧窗口。
5. 连接握手后只有窗口内的配对或已授权设备的 VP 可到达 veild。每设备最多 2 条、最多 8 个设备。侧车为每条流建立一条本机连接，先发送 StreamHeader，然后原样双向拷贝其余字节。本机头只发给 veild，不发给手机。连接事件含本次进程内的连接 ID、端点 ID、ALPN 及 direct/relay/unknown。配对成功时先更新宿主持久登记，再分别发送 Allow 和 Manage.add_device；发送配对结果并确认读完后关闭窗口。侧车不在磁盘保存登记。
6. 撤销时先从宿主持久登记移除并发送 Revoke，使已建立的直连和中继连接关闭，再向各中继发送 Manage.remove_device 清理资格。管理操作按 FIFO 处理，不阻塞本地撤销。收到 management_failed 不能假定远端未写入，应核对状态后重试；远端失败时不应回滚本地撤销。关闭窗口不等于撤销已经签发的短时中继资格，后者会在过期后自动失效。

保存登记码时，宿主立即发起登记，成功后清除登记码。登记不打开配对窗口。宿主从异步 RelayState 事件读取实际连接状态，不能用登记成功或进程存活推断中继在线。

连接组件只在发送 HTTP 请求之前遇到连接中断时退避重试，最多重试 5 次。无法建立连接返回 `management_unreachable`，HTTP 403 返回 `management_denied`，其他管理请求异常返回 `management_failed`。不得自动重发可能已经送达的请求。

## 宿主 → 中继 HTTPS

所有操作只接受 POST、无 query、Content-Type 为 `application/json`。请求体最大 4096 字节，UTF-8 JSON，操作名和路径必须匹配。管理不跟随重定向。接入码为 `veil1.<base64url(规范中继地址)>.<base64url(32 字节随机值)>`，编码不带填充。客户端应在本机展示完整中继主机并校对预配置地址，不能仅凭陌生接入码访问任意来源。

| 路径 | JSON 请求体 |
| --- | --- |
| `/v1/hosts/register` | `{"operation":"register","invite":"...","name":"办公室 Mac"}` |
| `/v1/tickets` | `{"operation":"ticket","ttl_seconds":300}` |
| `/v1/devices/register` | `{"operation":"add","device":"<完整设备 ID>"}` |
| `/v1/devices/remove` | `{"operation":"remove","device":"<完整设备 ID>"}` |
| `/v1/hosts/unregister` | `{"operation":"unregister"}` |

头部 `x-veil-host` 为宿主端点 ID，`x-veil-timestamp` 为 Unix 秒，`x-veil-nonce` 为密码学随机 16 字节的小写十六进制编码，`x-veil-signature` 为对以下精确 UTF-8 字符串的 Ed25519 签名（64 字节小写十六进制编码）。每行之间为单个 LF，最后一行无换行。规范地址使用 https、小写域名、无末尾 DNS 点、默认 443 不写端口、路径始终为 /。

```text
veil-relay-v1
https://relay.example.com/
<宿主端点 ID>
POST
<固定路径>
<时间戳>
<随机数>
<实际请求体的 SHA-256 小写十六进制>
```

限时 ±60 秒，每个宿主在时间窗内不可重用 nonce，重启后仍生效。成功返回 200 和 `{}`；票据请求返回 `{"ticket":"...","expires_at":<Unix秒>}`。拒绝返回 403，正文过大 413，限流 429。票据绑定首次出示它的端点；同一宿主签发新票据会撤销旧票据。已登记设备重连无需票据。中继准入仅限使用转发资源，不代表对某台宿主的授权。
