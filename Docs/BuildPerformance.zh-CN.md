# Veil Relay：本地编译性能

单工作副本默认继续用 Cargo；频繁创建干净工作副本时，可以单独试用 MBX。Blaze 与 MBX 的缓存不会叠加命中，且不参与 CI 签名或发布。

## 测量方式

- Apple M4 Pro，macOS 27.2.1，Rust/Cargo 1.96.1，MBX 2.2.0。以独立临时目录复制真实工作区源码和锁文件，不复用项目的 `target/`。Cargo.lock SHA-256：`c2cc62b426281358dcb9db899010738cd1457a3bfc0f120460dc641b0f38dc79`。
- 使用冻结且离线的全工作区 `check`，4 个并发作业。两种主要路径交替测量：热目录不改源码；修改 `veil-link-proto` 的一个函数（`management::now`，保持语义，触发三个本地包检查）；再在源文件相同、没有 `target/` 的第二个目录验证。每项热检查取 7 次中位数。首次和第二目录各只有一次，不应当作稳定基准；系统上还有其他工作，不能用空闲量变化反推精确物理占用。原生增量作为独立补充对照，并未与主对照交错。

| 模式 | 首次（空目录） | 热、无改动 | 热、单函数修改 | 第二目录 | 单工作副本占用 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cargo 默认开发配置 | 39.89 s | 343.2 ms | 905.5 ms | 37.28 s | 417 MiB |
| Cargo + MBX 本地缓存 | 44.04 s | 389.1 ms | 774.1 ms | 4.77 s | 857 MiB |
| Cargo 原生 dev 增量 | 34.98 s | 448.5 ms | 707.0 ms | 未测 | 468 MiB |

MBX 启用后的第二目录命中 455 项，上传/下载均为 0 B；470 个输出报告为 APFS reflink，约 368 MiB。MBX 的 857 MiB 包括约 398 MiB 的 `target/`、445 MiB 的缓存（其中约 52 MiB 为增量状态）和 13 MiB 的工具。数据为 `du` 口径（排除公共 Cargo 注册表；同一硬链接不重复计数），不能当作 APFS 去除克隆共享块后的物理净占用。固定 Blaze 包解开后约 703 MiB（包含工具链，未产生有效编译缓存），与 MBX 同时保留的总占用约 1.52 GiB，不能视作节省空间。

## 如何选择

- 日常只编辑一个工作副本：优先用 `cargo check --frozen`，只保留一个 `target/`。确实需要加快重复小改动时，可单次运行 `CARGO_PROFILE_DEV_INCREMENTAL=true cargo check --frozen`；本轮减少约 22% 耗时，比 MBX 占用少，但比默认 Cargo 多约 51 MiB。
- 经常新建工作副本：`./scripts/build-fast.sh setup mbx`，然后用 `./scripts/build-fast.sh verify`。首轮用于填充缓存，第二个副本的 7.8 倍提速依赖缓存未被回收。用 `./scripts/build-fast.sh size` 查看占用。512 MiB 是 MBX 缓存软预算，不能约束普通 Cargo 的构建产物。
- [Blaze 0.20261203.1](https://github.com/indexable-inc/blaze/releases/tag/v0.20261203.1) 的官方 ARM64 发行包通过 SHA-256 校验，但在上述机器上因缺少 FEAT_CSSC，在启动时执行 `UMIN` 触发 `SIGILL`，没有有效的性能数据。脚本会在检测到这类 CPU 时先停下，不下载该包，也不将 Cargo 结果冒充 Blaze。后续版本请先核实是否发布兼容的 macOS 产物，仍用稳定版 Rust 验证和发布。
- 回测 [Blaze 0.20261202.1](https://github.com/indexable-inc/blaze/releases/tag/v0.20261202.1)：校验过的官方 macOS ARM64 包能启动，但对同一工作区运行离线 `check` 退出码为 1，有 146 项未能完成检查。发行包不含原生构建脚本要求的 [固定 Clang 工具链](https://github.com/indexable-inc/blaze/blob/v0.20261202.1/pins/clang.json)，该 macOS ARM64 下载约 1.46 GiB（压缩后，尚未解包）。因此没有改用旧版，也不把失败耗时计为性能成绩。
