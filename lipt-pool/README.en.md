# LIPT Pool

[Русский](README.md) · English · [العربية](README.ar.md) · [简体中文](README.zh-CN.md)

One TCP port serves multiple devices over LIPT/H2. Each has a separate 256-bit key, session and Linux network namespace. Two clients may use the same inner IP. Revocation terminates that device’s session and denies reconnection. Issuance and revocation work while the gateway runs.

## Installation

Server requirements are Linux x86_64, glibc ≥ 2.38, GLib ≥ 2.76, libseccomp ≥ 2.3, systemd with `systemd-creds`, Python ≥ 3.9, iproute2, nftables, TUN/TAP, network namespace support and a reachable inbound TCP port. The operator needs an arm64 laptop with Keychain and Python with `cryptography==50.0.2`. The server archive includes the Rust core and slirp dependencies. The operator ZIP contains the issuance tool, Keychain helper and its Swift source.

1. Verify the files against a trusted `SHA256SUMS` with `shasum -a 256 -c SHA256SUMS`. Extract the operator ZIP on the laptop. Copy the verified `install-server.py` and server archive to the VPS administrator’s login directory. Set `SERVER_ARCHIVE` to the release archive name and `SERVER_SHA256` to its trusted digest on the laptop. Run the commands from the extracted ZIP directory. Configure `vpn-admin` as an SSH alias for a root-capable administrator with a verified host key and SSH agent. Supply your VPS address and a DNS name you control.

In the commands below, the SSH session behind `vpn-admin` must run the installer and `admin.py` as UID 0. For a sudo account, configure command-specific non-interactive elevation first. The installer reads the descriptor from standard input.

2. Create the pool once. This example creates eight independent keys. Send the server descriptor through SSH. The profile issuer’s private key remains in the operator’s Keychain.

```sh
python3 lipt-pool/poolctl.py create office "$VPS_IPV4" 24674 "$VPN_DNS_NAME" --capacity 8
python3 lipt-pool/poolctl.py server office |
  ssh -T -o StrictHostKeyChecking=yes vpn-admin python3 ./install-server.py \
    --archive "$SERVER_ARCHIVE" --sha256 "$SERVER_SHA256" --pool office --port 24674
ssh vpn-admin 'systemctl is-active lipt-pool-office && systemctl is-enabled lipt-pool-office'
```

The installer checks SHA-256, extracts the release to a new directory, validates Linux dependencies, enables the service at boot and checks the pinned TLS certificate and HTTP/2 response on localhost. Reusing the same archive and descriptor preserves registrations. Use `--check` for a preliminary archive check.

3. Grant access to each device. Each command returns a public `key_id`. Use the corresponding ID in the next step.

```sh
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py grant office --device phone'
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py grant office --device laptop'
```

4. On the phone, export the enrollment public key from the client. Verify its ownership, issue the file, transfer it to the phone and import it into LIPT.

```sh
python3 lipt-pool/poolctl.py client office "$PHONE_KEY_ID" \
  --android-key phone.der --out phone.liptmobile
```

For initial registration on the operator laptop with LIPT installed, run `python3 lipt-pool/poolctl.py client office "$LAPTOP_KEY_ID" --mac-keychain`. macOS prompts for Keychain access. Creation is rejected if a personal registration already exists. On another new laptop, pipe the descriptor over an authenticated channel directly into its helper. The example assumes the ZIP is extracted in the SSH user’s login directory and their Keychain is accessible.

```sh
python3 lipt-pool/poolctl.py client office "$LAPTOP_KEY_ID" |
  ssh -T -o StrictHostKeyChecking=yes enrolled-laptop './lipt-laptop/dist/operator/lipt-device-vault create client'
```

## Revocation and operations

```sh
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py revoke office --device phone'
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py status office'
```

The phone becomes `retired`. Repeating the command is safe. Use a free slot and a new name to replace a device. The gateway rereads its access list every 100 ms. A read or parse error closes access to the entire pool. Use `admin.py` to serialize concurrent operations and atomically replace state.

Choose 1–16 slots at creation. Each slot, including unused ones, reserves an interface and forwarding processes. A revoked slot is permanently consumed in this pool. The initial signed profile lasts 90 days and the pinned TLS certificate 95 days. Create a new pool before expiry or exhaustion. Automatic pool rotation and migration of an existing laptop registration remain future work.

For autonomous boot, systemd starts the enabled service using `startup.cred` encrypted with the host key. The VPS administrator has access to server keys. After restoring a backup, restore the current revocation list before opening the port. An old disk snapshot can reauthorize a revoked key. Public distributions should use a publisher signature so recipients can independently verify integrity.

## Comparison with other protocols

| Mode | Transport | Device access |
|---|---|---|
| LIPT Pool RC2 | TLS 1.3 and HTTP/2 over TCP | Per-device secret and proof bound to the TLS session. Revocation ends the session and prevents reconnection. |
| WireGuard | UDP | A public key identifies the peer. AllowedIPs binds it to IP prefixes. Remove the peer from the running interface to revoke it. [wg manual](https://git.zx2c4.com/wireguard-tools/tree/src/man/wg.8) |
| AmneziaWG | UDP | Retains the WireGuard peer model and adds traffic-shaping parameters for networks that carry UDP. [AmneziaWG documentation](https://docs.amnezia.org/documentation/amnezia-wg/) |
| OpenVPN with TLS certificates | UDP or TCP | Each device gets a certificate. Certificate verification uses a CRL. The management command `kill` terminates a current connection. [Manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual.html) · [Management interface](https://openvpn.net/community-docs/management-interface/) |

Selective revocation was tested on two devices. [RC1 field test](FIELD.en.md). The GitHub release documentation includes RC2 throughput and latency charts.
