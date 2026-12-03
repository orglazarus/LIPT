# RC1 field test, 3 December 2026

[Русский](FIELD.md) · English · [العربية](FIELD.ar.md) · [简体中文](FIELD.zh-CN.md)

The test used one Linux VPS, one temporary TCP port and two independently issued keys. The laptop used the Rust core from the installed app, a real utun interface and a dedicated route to the HTTPS test endpoint. The phone used a separate installation of the Android client with its own registration over Wi-Fi. Only the test route on the laptop used the tunnel.

| Check | Observation |
|---|---|
| Concurrent use | Before revocation, the server saw two established TCP connections on the same port. HTTPS checks on both clients returned the expected exit IP address. |
| Revoking the phone | The gateway logged the device disconnect and the phone left the ready state. During the 19 seconds after a fresh connection attempt, the log recorded three errors and zero ready events. The traffic counters stayed at zero. |
| Laptop isolation | The laptop reported one ready event and zero reconnects throughout the run. Of 315 HTTPS requests, 314 returned the expected IP address. One timed out 31 seconds before revocation began. All 47 requests following completion of the revocation command succeeded. The service kept the same PID and ran continuously. |
| Restoring the environment | The laptop route was restored. The test installation was removed from the phone and the primary app returned to Connected. The temporary service was removed and its port closed. Both original services continued listening on their own ports. |
| Regression tests | All 12 Cargo tests and all 28 Rust ↔ Python interoperability scenarios passed. A regular HTTP/2 test and a pool integration test also passed. The latter covered bidirectional IPv4/IPv6 traffic, overlapping device addresses, an unknown key, revocation, restart and loss of the access file. |

The pool configuration supports up to 16 devices. The field test used two. External auditing, load testing with 16 physical clients and concurrent speed measurements of competing protocols were outside its scope.
