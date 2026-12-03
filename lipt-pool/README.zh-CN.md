# LIPT Pool

[Русский](README.md) · [English](README.en.md) · [العربية](README.ar.md) · 简体中文

一个 TCP 端口通过 LIPT/H2 服务多台设备。每台设备拥有独立的 256 位密钥、会话和 Linux 网络命名空间。两个客户端可使用相同的内部 IP。撤销会终止该设备的会话并拒绝重连。签发和撤销均可在网关运行时完成。

## 安装

服务器需要 Linux x86_64、glibc ≥ 2.38、GLib ≥ 2.76、libseccomp ≥ 2.3、支持 `systemd-creds` 的 systemd、Python ≥ 3.9、iproute2、nftables、TUN/TAP、网络命名空间和可访问的入站 TCP 端口。运维端需要支持钥匙串的 arm64 笔记本、Python 和 `cryptography==50.0.2`。服务器包包含 Rust 核心及 slirp 依赖。运维 ZIP 包含签发工具、钥匙串辅助程序及其 Swift 源码。

1. 用可信的 `SHA256SUMS` 运行 `shasum -a 256 -c SHA256SUMS` 校验文件。在笔记本上解压运维包，将已核验的 `install-server.py` 和服务器包复制到 VPS 管理员登录目录。在笔记本上将 `SERVER_ARCHIVE` 设为发行包文件名，将 `SERVER_SHA256` 设为可信摘要。从解压目录执行命令。SSH 别名 `vpn-admin` 应指向具备 root 权限的管理员，使用已验证的主机密钥和 SSH 代理。填入自己的 VPS 地址及可控 DNS 名称。

以下命令要求通过 SSH 别名 `vpn-admin` 以 UID 0 运行安装程序和 `admin.py`。如果使用 sudo 账户，应先为所需命令配置非交互式提权。安装程序从标准输入读取描述文件。

2. 池只需创建一次。示例生成八个独立密钥。通过 SSH 传输服务器描述文件。配置签发私钥保存在运维人员的钥匙串中。

```sh
python3 lipt-pool/poolctl.py create office "$VPS_IPV4" 24674 "$VPN_DNS_NAME" --capacity 8
python3 lipt-pool/poolctl.py server office |
  ssh -T -o StrictHostKeyChecking=yes vpn-admin python3 ./install-server.py \
    --archive "$SERVER_ARCHIVE" --sha256 "$SERVER_SHA256" --pool office --port 24674
ssh vpn-admin 'systemctl is-active lipt-pool-office && systemctl is-enabled lipt-pool-office'
```

安装程序校验 SHA-256，解压到新目录，检查 Linux 依赖，启用开机启动，并在本机验证固定 TLS 证书及 HTTP/2 响应。重复使用同一压缩包和描述文件会保留注册。可用 `--check` 预检压缩包。

3. 为各设备授权。每个命令返回一个公开的 `key_id`。在下一步使用对应的标识符。

```sh
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py grant office --device phone'
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py grant office --device laptop'
```

4. 在手机上从客户端导出注册公钥。核实归属后签发注册文件，将其传输到手机，并在 LIPT 中导入。

```sh
python3 lipt-pool/poolctl.py client office "$PHONE_KEY_ID" \
  --android-key phone.der --out phone.liptmobile
```

在已装 LIPT 的运维笔记本上首次注册时运行 `python3 lipt-pool/poolctl.py client office "$LAPTOP_KEY_ID" --mac-keychain`。macOS 会弹窗请求钥匙串访问权限。如果已有个人注册，则拒绝创建。在另一台新笔记本上，通过已认证的通道将描述文件直接传入其辅助程序。示例假定 ZIP 解压在 SSH 用户登录目录且钥匙串可访问。

```sh
python3 lipt-pool/poolctl.py client office "$LAPTOP_KEY_ID" |
  ssh -T -o StrictHostKeyChecking=yes enrolled-laptop './lipt-laptop/dist/operator/lipt-device-vault create client'
```

## 撤销与运维

```sh
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py revoke office --device phone'
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py status office'
```

手机状态变为 `retired`。重复执行该命令是安全的。替换设备时使用空闲名额和新名称。网关每 100 ms 重读准入列表；读取或解析出错时关闭整个池的访问。使用 `admin.py` 串行化并发操作并原子更新状态。

建池时选择 1–16 个名额。每个名额都预留一个接口及转发进程，即使空闲也会占用。撤销后该名额在此池内永久耗尽。初始签名配置有效 90 天，固定 TLS 证书有效 95 天。请在到期或名额耗尽前创建新池。池自动轮换和笔记本既有注册的迁移尚待实现。

开机时 systemd 使用主机密钥加密的 `startup.cred` 启动已启用的服务。VPS 管理员可以访问服务器密钥。还原备份后须先恢复最新撤销列表，再开放端口。旧快照可能重新授权已撤销的密钥。公开分发应使用发布者签名，供用户独立验证完整性。

## 与其他协议的比较

| 模式 | 传输 | 设备管理 |
|---|---|---|
| LIPT Pool RC2 | TCP 上的 TLS 1.3 和 HTTP/2 | 每台设备使用独立密钥和绑定到 TLS 会话的证明。撤销即终止会话并拒绝重连。 |
| WireGuard | UDP | 公钥标识对等节点，AllowedIPs 将密钥绑定到 IP 前缀。可从运行中的接口删除节点。[wg 手册](https://git.zx2c4.com/wireguard-tools/tree/src/man/wg.8) |
| AmneziaWG | UDP | 沿用 WireGuard 的节点模型并增加调整流量形态的参数，适用于支持 UDP 的网络。[AmneziaWG 文档](https://docs.amnezia.org/documentation/amnezia-wg/) |
| 使用 TLS 证书的 OpenVPN | UDP 或 TCP | 每台设备持有独立证书。校验证书时使用 CRL，可通过管理命令 `kill` 终止当前连接。[手册](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual.html) · [管理接口](https://openvpn.net/community-docs/management-interface/) |

已使用两台设备测试单独撤销。[RC1 实地测试](FIELD.zh-CN.md)。GitHub 发行文档包含 RC2 的吞吐量与延迟图表。
