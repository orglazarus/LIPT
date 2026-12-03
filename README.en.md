# LIPT/H2

[Русский](README.md) · English · [العربية](README.ar.md) · [简体中文](README.zh-CN.md)

LIPT/H2 carries IP packets over HTTP/2, TLS 1.3 and TCP. The native macOS and Android clients share a Rust core. A Linux gateway serves multiple devices on one TCP port. Each device has its own access key.

Both clients support Russian, English, Arabic and Simplified Chinese. Use the per-app language setting in macOS or Android 13 and later to choose the language for LIPT. On Android 11 and 12, LIPT follows the system language.

**0.7.0-rc2** is a test release. It bounds send queues, fixes client reconnection bugs and updates the gateway’s forwarding library. [Release notes and limitations](RELEASE-NOTES.en.md)

## How the tunnel works

1. **Gateway selection.** The client verifies the routing profile’s ML-DSA-65 signature, then reads the gateway address, port and DNS name. During the TLS handshake it checks the gateway certificate and server name.
2. **Key agreement.** Client and gateway negotiate X25519MLKEM768, combining X25519 with ML-KEM-768. TLS encrypts session data using AES-256-GCM. Reconnecting establishes fresh keys.
3. **Opening the tunnel.** The client offers `h2` in TLS ALPN and opens a long-lived `POST /` request. It sends an `OPEN` frame in the request body and receives `ACCEPT` from the gateway. Both sides verify HMAC-SHA-384 proofs bound to this TLS connection using the device key. The key stays with the endpoints.
4. **Forwarding packets.** The OS routes an IP packet to the client’s virtual interface. The core wraps it in a LIPT frame and writes it to the request body. The gateway extracts the packet and forwards it to its destination. Return packets travel in the response body of the same HTTP/2 stream. Both directions operate concurrently.

An observer between the client and the gateway can see the gateway IP and port, the SNI server name, the ALPN offer `h2`, TLS record sizes, timing and direction. HTTP/2 headers, LIPT frames and inner IP packets are encrypted.

Each session is tied to a device registration. Revoking a key closes that device’s session and rejects subsequent connections using the key. Other devices keep their sessions.

## Installation

1. From the same GitHub Release, download the platform package, server archive, installer script, operator kit and `SHA256SUMS`. Run `shasum -a 256 -c SHA256SUMS` in the directory containing all listed files. For a partial download, compare the SHA-256 of each selected file. Obtain the expected checksums from a trusted source.
2. For Apple Silicon on macOS 15+, use `LIPT-0.7.0-rc2-macos-arm64.pkg`. Disconnect the VPN before updating. The package installs the app and system service. This test build uses ad hoc signing and has no Apple notarization. On Android 11+ arm64, use the test-signed `LIPT-0.7.0-rc2-android-arm64-prerelease.apk`. Approve the system VPN prompt on first connection.
3. Linux x86_64 requires systemd with encrypted credentials, Python 3.9+, TUN/TAP, iproute2, nftables, glibc ≥ 2.38, GLib ≥ 2.76 and libseccomp ≥ 2.3. Copy the Linux archive and `install-server.py` to the VPS. The command below checks the archive before activation.
4. On the operator’s laptop, create a pool, pass its server descriptor to the installer over SSH and issue a separate registration to each device. Pools have 1–16 slots. Replacing a revoked registration requires a free slot. [Commands, import and revocation](lipt-pool/README.en.md)

```sh
python3 install-server.py --check \
  --archive LIPT-0.7.0-rc2-linux-amd64.tar.gz --sha256 "$SERVER_SHA256"
```

## Throughput and latency

LIPT/H2 RC1, RC2 and AmneziaWG 3.1 were tested over the same route to one VPS. A laptop used Wi-Fi first, then the laptop and phone transferred data concurrently. Each configuration ran three times. The benchmark endpoint ran on the VPS.

![Median download and upload throughput, laptop alone and laptop + phone, Mbit/s](docs/throughput.en.png)

With both devices active, median aggregate download rates were 10.1 Mbit/s for RC1, 11.0 for RC2 and 15.9 for AmneziaWG. Upload rates in the same order were 16.6, 12.3 and 33.7 Mbit/s.

![Round-trip latency under concurrent downloads and uploads, milliseconds](docs/loaded-rtt.en.png)

During concurrent uploads, median laptop latency fell from 400.8 ms in RC1 to 40.5 ms in RC2. On the phone it fell from 496.2 to 44.6 ms. AmneziaWG measured 29.6 and 31.8 ms respectively. [Method and tables](docs/BENCHMARK.en.md) · [Raw measurements](docs/field.json)

## Development

[Build and test](docs/BUILD.en.md) · [Security review and scope](SECURITY.en.md) · [Specification and Python reference](lipt/SPEC.en.md) · [Rust dependency inventory](third-party/cargo.cdx.json)

## License

LIPT’s own code and documentation are available under [MPL-2.0](LICENSE). Third-party dependencies, fonts and data retain their respective terms. [Corresponding slirp4netns source for the Linux release](third-party/slirp4netns/SOURCE).
