# RC2 security review

[Русский](SECURITY.md) · English · [العربية](SECURITY.ar.md) · [简体中文](SECURITY.zh-CN.md)

An internal review of the clients, server, installer and dependencies took place on 3 December 2026. Field checks supplemented source review. No independent certification was performed.

| Area | Checks |
|---|---|
| Core | 13 Cargo tests covered queue overflow and control-frame priority, among other cases. Both combinations of old and new cores transferred data in both directions. The Rust ↔ Python matrix passed 28/28. |
| Device access | A separate IPv4/IPv6 test covered isolation of identical addresses, revoking one device while preserving the other session, restart, unknown keys and an unavailable access list. |
| Server kit | The final archive was installed on a Linux VPS. Reinstallation retained registration. Checks covered systemd active/enabled, pinned TLS/H2, libslirp 4.9.7 and HTTPS from the installed pool’s namespace to an external endpoint with the expected public egress IP. Revocation yielded `retired`. |
| Dependencies | OSV found zero matches for the names and versions of 114 packages in Cargo.lock. Five advisories applied to the previous libslirp. Debian’s signed index verified the update to 4.9.7-1. Distribution notices are included in the server archive. |
| Clients | Package structure, native libraries, APK signature and signatures of laptop components were checked. Field benchmarks used the native cores with test packet interfaces. Installing the final graphical clients over working profiles was outside that test run. |

Stable public distribution still requires macOS signing and notarization, a long-term Android signing channel and a signed release manifest. A VPS administrator can access running keys. Restoring an old snapshot can roll back revocations. On the test VPS, systemd reported its host key was stored on an unencrypted disk.

[Server review](docs/SERVER-AUDIT.en.md) · [Client review](docs/CLIENT-AUDIT.en.md) · [Cargo.lock inventory](third-party/cargo.cdx.json)
