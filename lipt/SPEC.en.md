# LIPT/2 IP tunnel protocol

[Русский](SPEC.md) · English · [العربية](SPEC.ar.md) · [简体中文](SPEC.zh-CN.md)

**Revision 2 · 29 November 2026.** LIPT/2 connects two packet interfaces. It defines framing, authorization, reachability checks and gateway selection on top of standard cryptography. Revision 2 is incompatible with LIPT/1 frames. It adds HTTP/2 and HTTP/3 transports, changes pre-authorization behavior and separates connectivity testing from the delivery of large IP packets.

## 1. Threat model and scope

The protocol protects the contents and integrity of IP packets between the client and the gateway, route authenticity, the binding between a device and its current session, and the confidentiality of traffic recorded today against future quantum cryptanalysis. Before use, the laptop needs a trusted profile issuer, the gateway certificate and a device secret K consisting of 32 random bytes. The gateway knows K and holds its TLS private key. The lab generates credentials for the duration of a run. The design assumes trusted initial provisioning and protected endpoints.

An observer sees the outer IP address, port, direction, volume and timing. The prototype does not implement ECH. The ClientHello name and offered ALPN are visible in TLS over TCP and can be recovered from QUIC Initial. The HTTP transports implement standard HTTP sessions and semantics. A long-lived bidirectional POST, offered groups, TLS/QUIC stack characteristics and service behavior can still provide classification signals. A generic pre-authorization rejection removes one distinctive response. The protocol does not guarantee availability when all addresses are blocked or statistical indistinguishability. [TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html) · [QUIC Initial](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2)

## 2. Required cryptography

| Purpose | Requirement |
|---|---|
| Key exchange | Full TLS 1.3 handshake with X25519MLKEM768 as the only group, 0x11EC (4588). The same requirement applies to path changes and profile retrieval. |
| Payload protection | TLS_AES_256_GCM_SHA384 for TLS and QUIC 1-RTT keys. |
| Gateway identity in TLS | Verify the trusted ECDSA P-256 certificate, its validity period and the DNS name in the signed profile, even when dialing a numeric address. |
| Device and gateway identity in LIPT | HMAC-SHA-384 with K and the TLS exporter unique to this connection. |
| Profile trust | A separate ML-DSA-65 public key. The signed profile contains public parameters. |
| Reconnection | Fresh exchange and proofs. 0-RTT, session resumption and fallback to classical X25519 are forbidden. |

The X25519MLKEM768 client share is 1216 bytes (1184 + 32) and the server share is 1120 bytes (1088 + 32). The TLS library processes the shares and feeds the result into its key schedule. ML-KEM protects key agreement, and AES-256-GCM encrypts the data stream. The profile uses a post-quantum signature. The TLS chain uses classical signatures and K provides additional peer authentication inside the channel. Exposure of a shared K affects every gateway where the device uses that secret. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html#section-4) · [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## 3. Frame format

The first four octets are the version (u8, value 2), type (u8) and payload length N (u16, big-endian). Exactly N octets follow. Numeric and address fields use network byte order. An unpadded OPEN header is `02 01 00 30`. An unknown type, invalid length or a frame invalid for its state or carrier terminates the connection.

| Type | Code | N, bytes | Payload |
|---|---:|---:|---|
| OPEN | 1 | 48–112 | C (48 bytes), followed by padding P |
| ACCEPT | 2 | 90–154 | Settings S (42 bytes), G (48 bytes), then P |
| IP | 3 | 20–1280 | One complete inner IPv4 or IPv6 packet |
| PING | 4 | 8–1280 in the frame format | Random challenge. Native QUIC limits datagram payloads to 1024 bytes. |
| PONG | 5 | Same as PING | Byte-for-byte copy of the challenge |
| REFRESH | 7 | 48–112 | R (48 bytes), followed by P. Requests only the signed profile. |
| PROFILE | 8 | 1–32768 | Public signed document |
| ACK | 9 | 0 | Acknowledges PROFILE and allows closing after delivery. |

Type 6 (formerly ERROR) was removed. S consists of a u16 MTU (1280), the client and gateway IPv4 addresses (4 bytes each) and their IPv6 addresses (16 bytes each), in that order. This revision fixes the address pairs at `192.0.2.1 ↔ 192.0.2.2` and `fd3a::1 ↔ fd3a::2`. The receiver verifies the IP version and length, both addresses and the IPv4 header checksum. Oversize inner IP packets are rejected. The inner and outer address families are independent.

## 4. Proofs and initial message processing

B is the 32-byte TLS exporter output with the ASCII label `EXPORTER-Channel-Binding`, without a terminating zero, and an empty context. D is ASCII `LIPT/2` followed by one zero octet. Each OPEN, ACCEPT or REFRESH sender independently chooses the length of P uniformly from 0 to 64 and fills P with cryptographically random bytes. Each corresponding HMAC covers the padding. The double bar denotes concatenation. [RFC 9266](https://www.rfc-editor.org/rfc/rfc9266.html#section-2)

~~~text
C = HMAC-SHA384(K, D || ASCII("C") || B || P)
G = HMAC-SHA384(K, D || ASCII("S") || B || S || P)
R = HMAC-SHA384(K, D || ASCII("R") || B || P)
~~~

1. After the full handshake the client sends `OPEN(C || P)`. The gateway verifies C with a constant-time comparison and checks current device authorization.
2. The gateway replies with `ACCEPT(S || G || P)`. The client checks S and the gateway proof. The device secret is never transmitted. B changes with every connection, so an old OPEN is invalid on a new one.
3. Before it verifies the first proof, the gateway sends no LIPT application error frame. Native TCP closes the socket. Native QUIC uses an application close with generic code zero and an empty reason. Unrecognized HTTP requests may receive standard HTTP responses such as 404. HTTP, QUIC and TLS stack errors retain their own semantics. The lab forwards no traffic to third-party web servers.
4. If only EOF or a timeout is received before ACCEPT, the client may try the next signed route. A bad secret and a failed transport can therefore look the same externally. An explicit certificate trust or gateway-proof failure ends the client session. Every new attempt requires the full cryptographic profile.
5. On REFRESH with a valid R, an authorized gateway returns PROFILE. The client sends ACK. This path does not assign addresses, claim the packet interface or forward IP. The client verifies the signature and decides whether to install the document.

## 5. Transport selected by signed ALPN

| Outer transport | ALPN | Control and IP |
|---|---|---|
| QUIC v1 over UDP | `lipt/2` | OPEN, ACCEPT and profile refresh use client bidirectional stream 0. PING/PONG and IP up to 1024 bytes use one frame per QUIC DATAGRAM. IP from 1025 to 1280 bytes uses reliable unidirectional streams, ID 2 from the client and ID 3 from the gateway. |
| TLS 1.3 over TCP | `lipt/2` | Sequence of frames with four-byte headers. The receiver reconstructs frame boundaries independently of TLS records and TCP segments. |
| TLS 1.3 over TCP | `h2` | HTTP/2 preface, SETTINGS, HEADERS, DATA, flow-control windows and WINDOW_UPDATE. The client sends an open-ended POST on stream 1. The gateway sends reverse traffic in the response body. |
| QUIC v1 over UDP | `h3` | HTTP/3 control streams, SETTINGS and QPACK. The POST and response use request stream 0. All LIPT frames on this carrier use reliable HTTP DATA. |

The client opens a single POST to `/` with the https scheme, authority from the profile and `content-type: application/octet-stream`. After validating the first proof the gateway sends `:status` 200 with the same content type and ACCEPT or PROFILE. Both directions operate concurrently. An intermediary HTTP proxy that buffers the request or the response can disrupt this mode. Only the ALPN/transport pairs in the table are allowed. A syntactically valid ALPN alone does not make an arbitrary stream HTTP-compatible. [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html) · [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html) · [QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221.html)

**MTU.** Both QUIC carriers limit outgoing UDP datagrams to 1200 bytes of UDP payload, excluding outer IP/UDP headers. Native QUIC segments its long reliable stream, so a 1280-byte inner IPv6 packet can traverse an outer datagram limit of 1232. Losing part of a large packet delays later large packets on that stream. Small native datagrams can be lost or reordered. A path unable to carry QUIC's required minimum may need another transport. This revision uses a conservative fixed limit. It does not implement automatic MTU increases or process outer ICMP Packet Too Big messages. [RFC 9000 §14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14)

### Public H2 extension in the Rust candidate

An ordinary HTTP/2 client can connect to the public exit with common TLS 1.3 parameters. Before handing the stream to the VPN session for a tunnel or profile request, the gateway additionally checks that X25519MLKEM768 and TLS_AES_256_GCM_SHA384 were actually negotiated. A `POST /` without a valid proof gets the web service's ordinary response for that method. The gateway waits up to three seconds for the initial body.

The client offers the extension using the HTTP/2 header `lipt-padding: 1` inside TLS. A response with the same header after authentication confirms support. The client uses the original frame format until confirmation. On a negotiated stream, the receiver skips version 2 frames of type 10 and length 0–96 bytes. The body is zero-filled and encrypted by TLS. In either direction, the sender may append one such frame after a group of IP frames. Its length including the header must fit both one eighth of the already assembled group length and the space remaining up to 16 KiB. No IP traffic means the extension generates no transmissions. Incoming IP packets retain their original length and validation rules.

The Rust candidate's first liveness PING contains 32–96 random bytes. The earlier implementation uses 64 bytes. Both fit the permitted PING/PONG range.

On single-hop public H2, the Rust client defers its probe when IP counters have not changed since the last confirmation. It chooses the next check at 70–100% of the smaller of six nominal intervals and `idle_probe_max_ms`. The default upper bound is 30,000 ms. A value of 0 in the core descriptor selects the previous behavior. The first incoming or outgoing IP packet after entering idle immediately triggers a check. Two timeouts release the path. Explicit TLS closure is handled on receipt. For a completely silent failure, add two timeout periods to the maximum wait.

## 6. State machine, priority and interface ownership

The client moves through five stages: signed profile validation, transport handshake, OPEN/ACCEPT, connectivity check and packet-interface reads. After ACCEPT, the reference client sends a 64-byte PING. The Rust candidate chooses 32–96 bytes. Until a matching PONG arrives, the client repeats the same challenge every min(200 ms, timeout / 3), subject to one overall deadline. A short response allows data transfer to begin. Large IP packets have a delivery path independent of the success of a large probe.

During idle periods the PING contains 8–32 random bytes, and the next interval after a probe is chosen uniformly between 0.8 and 1.2 times the nominal interval. Recent valid inbound IP traffic defers an ordinary probe. After three nominal intervals without a confirmed round trip, the next tick requires a fresh PONG even with continuous inbound traffic. This bounds the time a live inbound direction can mask a failed outbound direction. After two consecutive control timeouts the client releases the old path and tries the next list entry. The timer covers both sending the frame and receiving the response. Defaults are a 1 s timeout and 5 s nominal interval. The lab uses 0.35 s and 0.15 s respectively.

TCP uses a bounded application priority queue. Already queued control frames are written before the next IP frame. Order within each class is preserved. An in-progress write, the kernel queue, the HTTP/2 window and retransmission of lost TCP segments can still add delay. Saturation of the bounded queue produces an explicit path error.

Each attempt owns its socket, B, event queue, PING challenge and tasks. When changing paths the client cancels and joins the old tasks. The gateway assigns every valid OPEN a monotonically increasing local generation. Under a lock, the first PING on a new connection activates that generation, and the gateway cancels the previous interface owner. A delayed PING from an older connection with a lower generation cannot reclaim ownership. Retries cover loss of the first PING or PONG. Neighboring gateways keep separate generation counters. The protocol does not guarantee seamless continuity for inner application connections after a route change.

## 7. Signed profiles, clocks and recovery

The outer ASCII JSON object contains a `body` string and a `sig` string holding the Base64 signature. The issuer signs the exact ASCII bytes of `LIPT/2 profile` followed by 0x00 and the ASCII bytes of the body with ML-DSA-65. The verifier uses the body string as received without reserializing it. The issuer encodes the JSON with sorted keys and no separator whitespace. The entire document is limited to 32768 bytes.

The body contains integers `version=2`, `generation≥1`, `expires` in Unix UTC seconds and an ordered `routes` list of 1–16 entries. Each route contains numeric `ip`, `port`, TLS `name`, `mode` and `alpn`. One local gateway entry is `{"alpn":"h3","ip":"127.0.0.1","mode":"udp","name":"gateway.test","port":8443}`. The name is used for SNI and certificate verification even when connecting to a cached IP.

| Local time t | Permitted behavior |
|---|---|
| t ≤ expires + 300 s | Normal operation with a correctly signed profile. |
| expires + 300 s < t ≤ expires + 86400 s | REFRESH only, via saved routes. Resuming IP requires a validly signed document with a strictly higher generation and a future expires value. |
| t > expires + 86400 s | Reject the cache. Obtain a fresh trusted profile through a separate channel. |

Recovery has a 10 s overall deadline and up to 2 s per route. The clock allowance does not apply to TLS certificates. A cache update checks the signature, permitted field values, rollback and conflicting content within the same generation. It writes and fsyncs a temporary file before atomic replacement. The model assumes a single writer, reasonably accurate clocks and preservation of the latest cache. Expiration is checked on load. An established tunnel is not automatically torn down at expires. Device revocation is checked on a new OPEN or REFRESH.

## 8. Test vectors and implementation status

Public values for independent verification are K of 32 zero bytes, B with consecutive bytes from 0x00 to 0x1F, and an empty P. Settings and proofs below are hexadecimal. The HMACs were checked separately with the OpenSSL command-line tool.

~~~text
S = 0500c0000201c0000202fd3a0000000000000000000000000001fd3a0000000000000000000000000002
C = 365de82e3c4ee1175a732dbbd46fb52edee4ce32196d3bc302cc0d77be883c98e8054e43a60f66e0b5881c6d96b4f129
G = 1bc8c66b8889af13269e064be793b4515b4eb0e624492b60516d20a0b841441dae15864273a459e03c6570affe7fc985
~~~

The crypto adapter pins the aioquic version, allowed group and point of exporter extraction after the server Finished message. TCP uses the OpenSSL exporter. Profile signature validation is isolated in the profile module. The code uses private aioquic and pyOpenSSL APIs. Library upgrades require rechecking the adapter and rerunning negative tests. The Rust port should first match the encoding, HMAC and state transitions for these vectors, then test cross-language transfer in both directions and measure latency under packet loss. Verify that the chosen TLS library version provides the standard group and exporter before deciding to implement a custom CryptoProvider.

The prototype described in this revision handles one logical IP pair per gateway. Its scope excludes public NAT, system routes, a system kill switch, ECH, and issuance and long-term storage of client credentials. At the time of this revision, field measurements in Russia, independent auditing and interoperability tests with a second implementation had not yet been performed.

[Build and run tests](../docs/BUILD.en.md) · [RC2 benchmark results](../docs/BENCHMARK.en.md)
