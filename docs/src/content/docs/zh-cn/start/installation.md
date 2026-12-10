---
title: "安装"
description: "安装 blazecore，并确认文档与配置所对应的版本。"
---

## 从源代码构建

当前源代码需要 Rust 1.99.1 或更高版本。切换到要运行的修订版本，并使用仓库提交的依赖锁文件构建：

```sh
git clone https://github.com/KobaProduction/BlazeCore.git blazecore
cd blazecore
# Select the release tag or source commit you intend to run before building.
cargo build --release --locked
./target/release/blazecore --version
```

在内存受限的机器上设置 `CARGO_BUILD_JOBS=1`。生成的二进制文件位于 `target/release/blazecore`。Unix 平台上的 WireGuard 构建包含受 MPL-2.0 许可约束的 GotaTun 代码；分发者必须保留仓库中的依赖声明和相应的源代码信息。

将构建好的可执行文件放入 `PATH`。如果从仓库根目录运行，也可以在后续指南中使用 `./target/release/blazecore` 代替 `blazecore`。

### Linux 运行时兼容性

Linux 的 `linux-gnu` 发布归档在 Ubuntu 24.04 上构建，并使用宿主机的 glibc。在较旧的发行版上部署前，请用 `readelf --version-info ./blazecore` 检查二进制所需的符号版本。[Stable v0.1 兼容性报告](https://github.com/KobaProduction/BlazeCore/issues/16)记录了由于需要较新版本的 glibc 符号，二进制无法在 Debian 12 上直接启动的情况。较旧系统可在宿主机上构建，或在 Stable OCI 镜像可用后运行该镜像。镜像自带 Debian 12 用户空间。

请使用 Stable OCI 发布任务记录的摘要固定部署版本，并使用部署时的身份验证镜像来源证明和拉取权限。GitHub 仓库和 GHCR 软件包的可见性分别设置。

### 构建元数据

即使使用 `--release` 或从发布标签构建，本地构建仍包含提交哈希。官方 Stable 和 Nightly 流程会设置 `BLAZECORE_DISTRIBUTION_VERSION`、对应的 `BLAZECORE_RELEASE_TAG`（`stable-<version>` 或 `nightly-<version>`）及源代码修订号。标签不匹配或官方构建的工作区有修改时，构建会失败。验证产物的证明可确认其来源。

没有 Git 元数据的构建（包括 Docker 构建上下文和源代码归档）可以通过
`BLAZECORE_BUILD_REVISION` 提供 12-64 位十六进制 Git 修订哈希，并可附加 `.dirty`。
若 Git 和显式修订信息均不可用，非发行版构建将显示 `+unknown`。这些变量会在构建时读取。Docker 构建通过同名的 `--build-arg` 参数接收这些值。

在已有源代码目录中添加或删除 Git 元数据，或不通过 Git 恢复已删除的跟踪文件后，
请先运行 `cargo clean -p blazecore` 再重新构建。
如果二进制文件构建时存在已跟踪文件的修改，本地冒烟检查所指定的修订信息必须包含
`.dirty`；不指定修订信息时，检查允许本地开发构建的两种形式。

继续阅读[首次配置](/zh-cn/start/first-config/)。
