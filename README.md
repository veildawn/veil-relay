# Veil Relay

供 Veil 自托管的 iroh 中继和 Mac 侧车。原始设计见 [RelayDesign.zh-CN.md](Docs/RelayDesign.zh-CN.md)，当前接口以 [集成协议](Docs/Protocol.zh-CN.md) 和 [link.proto](crates/veil-link-proto/link.proto) 为准。

| 组件 | 负责 | 不负责 |
| --- | --- | --- |
| `veil-relay` | HTTPS 中继、QUIC 地址发现、接入登记、限速、指标和本机管理 | 不解析 VP，不存储载荷，不代替宿主授权 |
| `veil-link` | 经 iroh 验证端点 ID，限制 ALPN、连接数和配对窗口，将字节流送到专用本机套接字 | 不提供通用转发目标或命令执行，不写入密钥和设备清单 |
| `veil-link-proto` | 生成控制消息、数据通道头和签名请求 | 不定义手机和 veild 之间的 VP 和配对消息 |

这是独立的 Rust 工程，不会修改、启动或发布同级的 Mac 和手机项目。安装中继并不会自动打开 Mac 的远程访问。

## 本地构建和验证

需要 Rust 1.96、C 工具链、`protoc` 和 Unix 环境。已固定 iroh 系列 1.7.0，附带 Cargo.lock。SQLite 通过 bundled 模式编译。开发构建关闭调试信息和增量缓存，减少磁盘占用。

```sh
make build
make test
make check  # 额外运行 rustfmt 和 Clippy
```

不需要公网域名、真实账号、Keychain 或生产服务。测试使用临时证书、随机端口、临时数据库和模拟的 veild；只在回环地址发起测试连接。若机器资源有限，可设 `CARGO_BUILD_JOBS=2`。

Apple Silicon 上还可选用 [scripts/build-fast.sh](scripts/build-fast.sh)（`--help` 查看命令）。仅显式 `setup` 会联网下载带摘要校验的工具；`check` 走 Blaze，`verify`、`build`、`test` 走 MBX 和冻结的 Cargo 依赖。运行需至少 4 GiB 空闲，首次安装 MBX 需 4 GiB 加 64 MiB，首次安装 Blaze 需 5 GiB。普通 Cargo 和发布流程不依赖它。`scripts/test-build-fast.sh` 只测试脚本的命令分派，不能替代实际编译和网络回归。

目前不建议默认启用这两个工具。Blaze 的固定版本在本次 M4 Pro 实测机上无法启动；MBX 对频繁新建工作副本的提速最明显，但会保留额外缓存。见[本地编译性能实测和选择建议](Docs/BuildPerformance.zh-CN.md)。

## 启动中继

复制 [配置示例](deploy/relay.example.toml)，替换域名、数据目录和证书配置。配置文件建议 0600，运行用户必须拥有独立的 0700 数据目录。证书模式二选一：

- `manual`：配置证书链和私钥路径，允许非标准 HTTPS 端口。证书更换后重启服务。
- `acme`：配置域名，注册邮箱可选，公网 TCP 443 须直达该进程，使用 TLS-ALPN-01 而非原草案的 HTTP-01。示例默认启用测试目录，签发的证书不受公共设备信任；正式运行前改为 `staging = false`。ACME 账户和证书缓存在数据目录内。

```sh
cargo build --locked --release -p veil-relay
target/release/veil-relay --config /etc/veil-relay/relay.toml serve
```

在另一个终端以同一服务身份管理正在运行的进程：

```sh
relay() { /usr/local/bin/veil-relay --config /etc/veil-relay/relay.toml "$@"; }
relay invite --name '办公室 Mac'
relay hosts
relay status
relay remove '<宿主的完整端点 ID>'
```

管理命令使用私有的 `admin.sock`，不开放公网管理员页面。接入码仅输出一次，含中继地址及 256 位随机秘密，15 分钟内有效。不要把它放进日志、截图或工单。登记模式下，每台 Mac 凭接入码登记自己的端点，手机通过该 Mac 的配对流程获得独立票据。设备可以登记到多台宿主；删除某一关系会断开当前中继连接，其他有效关系仍可重连。**撤销时还必须从宿主放行名单移除设备**，否则已有直连不会受中继影响。

共享令牌兼容模式把 `[access].mode` 改为 `"shared_token"`，并在同一节设置 `shared_token`，建议用随机生成的 32 字节以上密钥做可打印编码。所有客户端使用同一令牌，不能单独撤销，轮换令牌须更新所有端并重启服务。本模式无登记或邀请功能。

登记模式支持[手机批量订阅 Mac 状态](Docs/Protocol.zh-CN.md#手机订阅已配对-mac-的中继状态)。手机使用自己的端点密钥签名，每批最多 48 台，只有已登记到这台手机的 Mac 才会出现在推送中。撤销配对时立即移除该 Mac。共享令牌模式不提供此接口。

### 端口和运行状态

| 端口 | 内容 |
| --- | --- |
| TCP 443 | iroh HTTPS 升级 `/relay`，延迟探测 `/ping`，`/healthz`，签名宿主管理和手机状态订阅 `/v1/*` |
| UDP 7842 | 可选 QUIC 地址发现；不配置时不启动 |
| TCP 80 | 可选联网探测 `/generate_204`；不接受管理请求或明文中继 |
| 127.0.0.1:9090 | 可选 `/metrics`；只允许回环监听 |

默认每个中继连接接收侧限速 2,000,000 B/s，突发 4,000,000 B/s。管理请求全局最多 32 次/秒，正文最多 4096 字节。HTTPS 初始握手和请求限时 10 秒，不限制已建立的中继连接时长。在线端点、转发/接收/限速字节、拒绝原因和证书剩余秒数由 `status` 与 Prometheus 提供；ACME 证书在首次被选择前剩余时间为 -1。统计为进程级，重启归零。上游未公开按通信对或端点的字节明细，目前未提供这些指标。日志为结构化事件，不记录 IP、连接载荷和令牌。

### 本地打包

[deploy/package.sh](deploy/package.sh) 在对应系统上离线构建单一目标并生成 SHA-256 摘要，输出至 dist/。先安装目标工具链、链接器和依赖缓存。Linux 需 musl 与 file 工具；Mac 需对应 SDK。例如在 ARM Mac 运行 `deploy/package.sh aarch64-apple-darwin`，在 x86 Linux 运行 `deploy/package.sh x86_64-unknown-linux-musl`。另外支持 Intel Mac 和 ARM Linux。脚本不会签名、公证或上传；如后续签名改变二进制内容，必须对最终产物重新计算摘要。

### 部署模板

- [systemd](deploy/veil-relay.service)：以独立用户 `veil-relay` 运行，二进制安装到 `/usr/local/bin/`，配置安装到 `/etc/veil-relay/`。仅保留监听低端口的权限。
- [Dockerfile](deploy/Dockerfile) 和 [Compose](deploy/compose.yaml)：从工程根目录构建。将真实配置放入 `deploy/relay.toml` 并让容器 UID 11001 有权读取；手动证书还需额外只读挂载。数据库保存在命名卷中，不暴露指标端口。使用前可先执行 `docker compose -f deploy/compose.yaml config` 检查配置。本工程不自动部署。
- 备份前先停止服务或使用 SQLite 在线备份；保留数据库、证书及 ACME 缓存、配置和私钥。不要用未加密的共享目录备份。升级后先检查 `status` 与 `/healthz`，再用测试设备复查登记、收发和撤销。

## 范围与验收边界

当前 Mac arm64 本机 16 项回归已通过：8 项单元测试，另 8 项进程及网络集成测试覆盖真实 HTTPS / iroh 中继收发（关闭直连）、UDP 地址发现、签名防重放、票据绑定和到期、撤销断连、私有套接字和侧车身份验证等。测试使用临时证书与模拟 veild，不等于公网或产品验收。尚须配合其他仓库：veild 新建专用套接字、校验侧车 PID/UID、持有密钥并完成扫码确认；Mac 实现设置、权限、Bonjour 和签名打包；手机实现设备持钥、配对消息及 VP。实际跨运营商 NAT、TUN、移动网络切换、ACME 公网签发、Linux 两种架构的镜像/二进制、Intel Mac 和 iOS 真机需单独验证。未启用 APNs、商用服务、远程命令执行或公网发布。
