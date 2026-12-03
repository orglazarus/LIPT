# LIPT Pool server security review

[Русский](SERVER-AUDIT.md) · English · [العربية](SERVER-AUDIT.ar.md) · [简体中文](SERVER-AUDIT.zh-CN.md)

3 December 2026. This internal source review and functional test of the release candidate covered key issuance and revocation, credential loading, device isolation on the exit gateway, the installation archive and the local service readiness check.

| Finding | Fix and verification |
|---|---|
| On ordinary exec, Linux resets the dumpable flag. The parent Python process cleared the flag, but protection of the final Rust process holding every device key still depended on local ptrace restrictions. | Multi-gateway mode sets `PR_SET_DUMPABLE=0` before reading keys from stdin. Failure aborts startup. The final executable enforces the control. |
| All local VPS users could read registered device names and public fingerprints from the state directory. | The installer creates this directory with mode `0710` and the unprivileged core's group. Reinstalling or changing access also applies these permissions to existing directories. The encrypted descriptor retains mode `0600`. |
| When device names and the allowlist disagreed, the administration command could assign an issued key again. | Before acting, it checks that bindings are unique, allowed and revoked key lists are consistent, and keys belong to this pool. A regression test verifies rejection with state preserved. Initial installation rejects duplicate decoded keys. |
| `systemctl enable --now` could report success before the Rust listener started. | The installer waits for local TLS 1.3, verifies the exact DER certificate, h2 ALPN and initial SETTINGS, then checks active and enabled. A test against a real Rust gateway accepted the correct certificate and rejected an unrelated one. |
| The previous instructions left root-level archive extraction to the operator. | The installer verifies the trusted release's SHA-256 first, uses its own archive copy and restricts paths, file types and total size. It atomically moves the release out of a temporary directory. Repeating installation with identical contents preserves the installed tree. An unrelated or different tree is rejected. |

Tests covered pool administration, preserved ACLs after reinstall, capacity exhaustion and permanent revocation. Both test archives (the previous RC and a fresh Linux build) had their SHA digests checked. Additional tests covered repeated extraction, rejection on checksum mismatch and protection of the installed tree. The same loopback integration test passed on both Rust core versions with two real clients. It checked bidirectional IPv4/IPv6, shared internal addresses, revocation of an active client, rejection of its next session, continuity of the other session and denial of access if the key list disappeared.

## Exit dependency update

The original libslirp 4.9.1-1ubuntu1.1 package matched five advisories. RC2 ships Debian libslirp0 4.9.7-1 amd64. Debian lists fixes for CVE-2026-95507 and CVE-2026-95508 in 4.9.5-1, and for CVE-2026-115449, CVE-2026-120830 and CVE-2026-120831 in 4.9.7-1. These statuses cover the five listed advisories. [CVE-2026-95507](https://security-tracker.debian.org/tracker/CVE-2026-95507) · [CVE-2026-95508](https://security-tracker.debian.org/tracker/CVE-2026-95508) · [CVE-2026-115449](https://security-tracker.debian.org/tracker/CVE-2026-115449) · [CVE-2026-120830](https://security-tracker.debian.org/tracker/CVE-2026-120830) · [CVE-2026-120831](https://security-tracker.debian.org/tracker/CVE-2026-120831)

The Debian sid InRelease signature dated 3 December 2026 at 14:18 UTC was verified with the Debian 13 key whose fingerprint is `04B54C3CDCA79751B16BC6B5225629DF75B188BD`. The signed SHA-256 was used to verify Packages.xz, then the index was used to verify the libslirp0 and slirp4netns packages. The build includes both packages' copyright notices and licenses. `vendor.py` reproduces the bundle from pinned .deb inputs, and the server packager checks each networking ELF's SHA-256 as well. [Debian keys](https://ftp-master.debian.org/keys.html)

| Component | Official .deb SHA-256 |
|---|---|
| libslirp0 4.9.7-1 amd64 | `0f681317e59fb84aa69bc0246a5b4e5cd4c83ef685657c7a0ce93dc850cfb79e` |
| slirp4netns 1.3.3-1 amd64 | `504eb3d7bb2daac90418f2f5fe38712404a693c388ecaf813bfe87bef06b056b` |

Before activation, the installer runs `slirp4netns --version` with the bundled library. Requirements are glibc 2.38 or later, GLib 2.76 or later and libseccomp 2.3 or later. The host administrator chooses the rest of the OS components.

## Scope and limitations

- The archive and readiness check were tested locally. Automated installation tests used doubles for `systemctl` and `systemd-creds`. Rebooting the VPS and activating the new systemd package on a clean Linux host were outside this check.
- The VPS root administrator can access the systemd host key and the running gateway's keys. Restoring an old snapshot can roll back revocations. Keep a current backup of the access list.
- Exit processes run as `nobody`. Clearing dumpability restricts ordinary memory access through ptrace. Another process with the same UID can still send signals. A multi-user Linux host needs system user isolation. The field configuration assumes a dedicated VPS.
- SHA-256 is checked against a digest received through a trusted channel. Release signing and custody of the publisher key need separate verification. The review did not cover formal certification, side-channel testing, a full audit of host networking dependencies or root/SSH access review.
