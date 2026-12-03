# LIPT 0.7.0-rc2

[Русский](RELEASE-NOTES.md) · English · [العربية](RELEASE-NOTES.ar.md) · [简体中文](RELEASE-NOTES.zh-CN.md)

**Pre-release · 3 December 2026**

### Transport

RC1’s H2 client advertised a window of up to 1 MiB. The library buffered up to 400 KiB per stream and the IP producer waited for queue space. Interactive traffic and downloads shared an outer TCP connection. Returning H2 capacity indicated progress through H2 while data could still be pending in TCP. New bytes joined the backlog on slow paths.

RC2 caps the H2 send buffer at 16 KiB, limits the client window to 96 KiB and requests a 48 KiB socket send buffer via SO_SNDBUF. Linux and Android also use a 16 KiB TCP_NOTSENT_LOWAT. The OS determines the effective socket buffer. The H2 receive queue holds 32 frames. The outbound IP queue holds 24 packets with four slots reserved for short packets. Persistent overload drops new packets at enqueue so inner TCP can slow down. Accepted packets retain their order.

Across three concurrent downloads, the largest observed unsent backlog was 63 KiB in RC2 and 826 KiB in RC1. All three repeats finished on both builds. This confirms queue growth and the effect of the limits. The cause of the earlier individual RC1 timeout remains unknown. [Charts, throughput, RTT and method](docs/BENCHMARK.en.md)

### Server and clients

- The Linux gateway previously could report ready before TLS/H2 was confirmed. The installer now checks the certificate, ALPN, H2 response and systemd state. Reinstallation preserves device registrations. This release updates libslirp, restricts local state permissions and protects process memory during key loading.
- Android checks which session owns an outer socket and uses the selected route for egress verification. An older reconnection attempt should no longer bind a new session’s socket.
- macOS handles errors reading pfctl results. The client and system components ship in one PKG.
- The queue changes preserve frame and profile formats. Both old/new Rust combinations and 28 Rust ↔ Python interoperability scenarios passed.

### Distribution status

The Apple Silicon package is ad hoc signed, without Developer ID or notarization. The arm64 APK uses the previous field release’s test key. Registered devices require a trusted profile distribution channel. [Audit and known limitations](SECURITY.en.md)
