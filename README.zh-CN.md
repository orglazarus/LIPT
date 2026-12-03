# LIPT/H2

[Русский](README.md) · [English](README.en.md) · [العربية](README.ar.md) · 简体中文

LIPT/H2 通过 TCP 上的 TLS 1.3 和 HTTP/2 传输 IP 数据包。macOS 和 Android 原生客户端共用 Rust 核心。Linux 网关在同一 TCP 端口上接受多台设备的连接，每台设备使用独立的访问密钥。

两个客户端均提供俄语、英语、阿拉伯语和简体中文界面。在 macOS 或 Android 13 及以上版本中，可在系统的单个应用语言设置中选择 LIPT 的语言。在 Android 11 和 12 上，LIPT 跟随系统语言。

**0.7.0-rc2** 为测试版本。本版限制发送队列大小、修复客户端重连问题，并更新了网关的转发库。[发行说明与限制](RELEASE-NOTES.zh-CN.md)

## 隧道如何工作

1. **选择网关。** 客户端使用 ML-DSA-65 验证路由配置签名，再读取网关地址、端口和 DNS 名称。建立 TLS 连接时，客户端会校验网关证书和服务器名称。
2. **密钥协商。** 客户端与网关通过 X25519MLKEM768 组合使用 X25519 和 ML-KEM-768。TLS 使用 AES-256-GCM 加密会话数据。每次重连都会协商新密钥。
3. **打开隧道。** 客户端在 TLS ALPN 中提供 `h2`，并发起持久的 `POST /` 请求。客户端在请求体中发送 `OPEN` 帧，网关以 `ACCEPT` 帧回应。双方使用设备密钥校验绑定到当前 TLS 连接的 HMAC-SHA-384 证明。密钥保留在端点。
4. **转发数据包。** 操作系统将 IP 包路由到客户端的虚拟接口。核心将其封装为 LIPT 帧并写入请求体，网关解封后转发至目的地。返回的数据包通过同一 HTTP/2 流的响应体传输，两个方向可同时工作。

在客户端与网关之间可观察到网关 IP 和端口、SNI 服务器名称、ALPN 提供的 `h2`，以及 TLS 记录大小、传输时间和方向。HTTP/2 标头、LIPT 帧和内层 IP 包均在加密连接内传输。

每个会话关联一条设备注册记录。撤销密钥会关闭该设备的会话，并拒绝使用同一密钥的后续连接。其他设备可以继续通信。

## 安装

1. 从同一个 GitHub Release 下载平台安装包、服务器压缩包、安装脚本、运维工具包和 `SHA256SUMS`。在包含清单所有文件的目录中运行 `shasum -a 256 -c SHA256SUMS`。如果只下载部分文件，请逐个比对 SHA-256。预期校验值须来自可信来源。
2. 在运行 macOS 15 及以上版本的 Apple Silicon 设备上使用 `LIPT-0.7.0-rc2-macos-arm64.pkg`。更新前断开 VPN。安装包包含应用和系统服务，本测试版使用临时签名，未经 Apple 公证。在 Android 11 及以上的 arm64 设备上使用测试签名的 `LIPT-0.7.0-rc2-android-arm64-prerelease.apk`。首次连接时需批准系统 VPN 请求。
3. Linux x86_64 需要支持加密凭据的 systemd、Python 3.9 或更高版本、TUN/TAP、iproute2、nftables、glibc ≥ 2.38、GLib ≥ 2.76 和 libseccomp ≥ 2.3。将 Linux 压缩包和 `install-server.py` 复制到 VPS。以下命令可在启用服务前检查压缩包。
4. 在运维人员的笔记本上创建池，通过 SSH 将服务器描述文件交给安装程序，然后为每台设备单独注册。每个池有 1–16 个名额。替换已撤销的注册需要空闲名额。[命令、导入和撤销步骤](lipt-pool/README.zh-CN.md)

```sh
python3 install-server.py --check \
  --archive LIPT-0.7.0-rc2-linux-amd64.tar.gz --sha256 "$SERVER_SHA256"
```

## 吞吐量与延迟

LIPT/H2 RC1、RC2 和 AmneziaWG 3.1 均通过同一路径连接同一台 VPS。先由笔记本通过 Wi-Fi 单独传输，再由笔记本和手机同时传输。每种配置重复三次，测量端点位于 VPS 内。

![笔记本单机与笔记本加手机的下载和上传速率中位数，单位 Mbit/s](docs/throughput.zh-CN.png)

两台设备同时工作时，RC1、RC2 和 AmneziaWG 的总下载速率中位数依次为 10.1、11.0 和 15.9 Mbit/s，总上传速率中位数依次为 16.6、12.3 和 33.7 Mbit/s。

![同时下载或上传时的往返延迟，单位毫秒](docs/loaded-rtt.zh-CN.png)

同时上传时，笔记本的延迟中位数从 RC1 的 400.8 ms 降至 RC2 的 40.5 ms，手机则从 496.2 ms 降至 44.6 ms。同等条件下 AmneziaWG 分别为 29.6 和 31.8 ms。[方法与完整表格](docs/BENCHMARK.zh-CN.md) · [原始测量数据](docs/field.json)

## 开发

[构建与测试](docs/BUILD.zh-CN.md) · [安全审查及范围](SECURITY.zh-CN.md) · [协议规范与 Python 参考实现](lipt/SPEC.zh-CN.md) · [Rust 依赖清单](third-party/cargo.cdx.json)

## 许可证

LIPT 自有代码和文档采用 [MPL-2.0](LICENSE)。第三方依赖、字体和数据沿用各自的许可条款。[服务器发行包对应的 slirp4netns 源码](third-party/slirp4netns/SOURCE)。
