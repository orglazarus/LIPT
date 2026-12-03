# LIPT Pool 服务器安全审查

[Русский](SERVER-AUDIT.md) · [English](SERVER-AUDIT.en.md) · [العربية](SERVER-AUDIT.ar.md) · 简体中文

2026 年 12 月 3 日。对候选版本进行内部源代码审查和功能测试，范围包括密钥签发与撤销、凭据加载、出口网关上的设备隔离、安装归档及本地服务就绪检查。

| 发现 | 修复与验证 |
|---|---|
| 在普通 exec 后 Linux 会重置 dumpable 标志。父 Python 进程清除了它，而持有全部设备密钥的最终 Rust 进程仍依赖本机 ptrace 限制。 | multi-gateway 模式在从 stdin 读取密钥之前设置 `PR_SET_DUMPABLE=0`。失败即终止启动。控制逻辑位于最终的可执行文件内。 |
| VPS 的所有本地用户原先都能从状态目录读取注册设备名称和公开指纹。 | 安装器以 `0710` 模式和非特权内核进程的组创建目录。重装或更改访问权限时，已有目录也应用该权限。加密描述文件保持 `0600`。 |
| 设备名与密钥允许列表不一致时，管理命令可能重复分配已发出的密钥。 | 操作前检查绑定唯一性、允许和撤销列表的一致性，以及密钥是否属于本池。回归测试确认拒绝操作且保留原状态。首次安装时拒绝解码后重复的密钥。 |
| Rust 监听器启动前，`systemctl enable --now` 就可能成功返回。 | 安装器等待本地 TLS 1.3 握手，核验完整 DER 证书、ALPN h2 和首个 SETTINGS，再检查 active 和 enabled 状态。实际 Rust 网关测试接受正确证书并拒绝无关证书。 |
| 旧说明由操作员以 root 身份自行解压。 | 安装器先验证可信版本的 SHA-256，使用自己的归档副本，并限制路径、文件类型和总大小。它从临时目录原子移动发行文件。相同内容重复安装会保留已安装的目录树，来源或内容不匹配的目录树会被拒绝。 |

测试覆盖池管理、重装后 ACL 保持不变、容量耗尽和永久撤销。分别核验了两个测试归档（上一候选版及新 Linux 构建）的 SHA 摘要，同时检查了重复解压、校验和不匹配时的拒绝处理及对已安装目录树的保护。同一项环回集成测试在两版 Rust 内核上均通过。两个真实客户端验证了 IPv4/IPv6 双向传输、使用相同内部地址、撤销活动客户端并拒绝其新会话、另一会话持续运行，以及密钥列表丢失时拒绝访问。

## 出口依赖更新

原 libslirp 4.9.1-1ubuntu1.1 软件包匹配五份安全公告。RC2 改用 Debian libslirp0 4.9.7-1 amd64。Debian 记录表明 4.9.5-1 修复了 CVE-2026-95507 和 CVE-2026-95508，4.9.7-1 修复了 CVE-2026-115449、CVE-2026-120830 和 CVE-2026-120831。以上状态仅适用于所列五份公告。[CVE-2026-95507](https://security-tracker.debian.org/tracker/CVE-2026-95507) · [CVE-2026-95508](https://security-tracker.debian.org/tracker/CVE-2026-95508) · [CVE-2026-115449](https://security-tracker.debian.org/tracker/CVE-2026-115449) · [CVE-2026-120830](https://security-tracker.debian.org/tracker/CVE-2026-120830) · [CVE-2026-120831](https://security-tracker.debian.org/tracker/CVE-2026-120831)

使用指纹为 `04B54C3CDCA79751B16BC6B5225629DF75B188BD` 的 Debian 13 密钥验证了 2026 年 12 月 3 日 14:18 UTC 的 Debian sid InRelease 签名。根据签名的 SHA-256 验证 Packages.xz 索引，再按照索引验证 libslirp0 和 slirp4netns 软件包。构建保留两者的版权声明和许可证。`vendor.py` 可从固定的 .deb 输入重现该组合，服务器打包器还会核对每个网络组件 ELF 的 SHA-256。[Debian 密钥](https://ftp-master.debian.org/keys.html)

| 组件 | 官方 .deb 的 SHA-256 |
|---|---|
| libslirp0 4.9.7-1 amd64 | `0f681317e59fb84aa69bc0246a5b4e5cd4c83ef685657c7a0ce93dc850cfb79e` |
| slirp4netns 1.3.3-1 amd64 | `504eb3d7bb2daac90418f2f5fe38712404a693c388ecaf813bfe87bef06b056b` |

激活前安装器使用随附库运行 `slirp4netns --version`。要求 glibc 2.38、GLib 2.76、libseccomp 2.3 或以上版本。宿主操作系统的完整组成由管理员决定。

## 审查边界

- 在本地测试了安装归档和就绪检查。自动安装测试使用 `systemctl` 和 `systemd-creds` 的测试替身。本项检查未包含 VPS 重启或全新 Linux 主机上的 systemd 包激活。
- VPS 的 root 管理员可以访问 systemd 主机密钥和运行中的网关密钥。恢复旧快照可能回滚撤销记录，需要保留最新的访问列表备份。
- 出口进程以 `nobody` 运行。关闭 dumpable 限制了通过 ptrace 的常规内存访问。同 UID 的其他进程仍可发送信号。多用户 Linux 主机需要系统用户隔离。实测配置以专用 VPS 为前提。
- 使用可信渠道获得的摘要验证 SHA-256。发布签名和发布者密钥的保管需单独验证。此审查范围不包括正式认证、侧信道测试、宿主网络依赖的完整审计或 root/SSH 访问审查。
