# H2 field comparison

[Русский](BENCHMARK.md) · English · [العربية](BENCHMARK.ar.md) · [简体中文](BENCHMARK.zh-CN.md)

3 December 2026. A single x86_64 VPS had one logical CPU available. A physical arm64 laptop and a phone used Wi-Fi. USB was used to control the phone. The old and new LIPT builds and AmneziaWG 3.1 took turns on the same route.

![Useful throughput](throughput.en.png)

Bars are medians. Dots show individual runs. The combined rate is the total number of confirmed bytes divided by the shared transfer duration.

| Configuration | Transport | Download, Mbit/s | Upload, Mbit/s | Completed runs |
|---|---|---:|---:|---:|
| laptop | LIPT RC1 | 6,5 | 10,3 | 3/3 |
| laptop | LIPT RC2 | 7,0 | 9,5 | 3/3 |
| laptop | AmneziaWG 3.1 | 11,3 | 14,8 | 3/3 |
| laptop + phone | LIPT RC1 | 10,1 | 16,6 | 3/3 |
| laptop + phone | LIPT RC2 | 11,0 | 12,3 | 3/3 |
| laptop + phone | AmneziaWG 3.1 | 15,9 | 33,7 | 3/3 |

![Round-trip latency under load](loaded-rtt.en.png)

| Protocol | Device in pair | Idle, ms | Downloading, ms | Uploading, ms |
|---|---|---:|---:|---:|
| LIPT RC1 | laptop | 28,0 | 109,3 | 400,8 |
| LIPT RC1 | phone | 34,7 | 98,6 | 496,2 |
| LIPT RC2 | laptop | 28,0 | 88,0 | 40,5 |
| LIPT RC2 | phone | 35,3 | 87,7 | 44,6 |
| AmneziaWG 3.1 | laptop | 27,9 | 28,8 | 29,6 |
| AmneziaWG 3.1 | phone | 32,0 | 32,0 | 31,8 |

For each device, take the median of its replies within each run, then the median across runs. This weights fast runs and runs with fewer replies equally. Each dot is a run median. The JSON contains all measured RTTs and errors.

## Queue measurements and scope

Every 250 ms, `ss` read TCP_INFO on the VPS. The lists show the largest unsent backlog across the two sockets for each concurrent download, in run order, in KiB.

- LIPT RC1 — 826, 126, 531.
- LIPT RC2 — 63, 61, 61.

All paths used gVisor TCP, MTU 1280 and one transfer connection per device per direction. Each run sent blocks for 8 s and verified delivery. Echo probes used a second connection inside the same tunnel. LIPT used its native core with a test packet interface. The measurement endpoint was inside the VPS. Browser, OS tunnel interface, external websites and public NAT throughput were outside the measured path.

An earlier RC1 concurrent download timed out after 35 s. The phone returned only two RTTs, 2.73 and 8.02 s, in that separate run. Socket state was not recorded at the failure, so its exact cause is unknown.

[Anonymized measurements](field.json)

Two further concurrent runs lasted 20 s per direction. The laptop core came from the final PKG and the server used the final binary. Independent laptop and phone transfers finished in both directions in both runs. A separate HTTPS check traversed the installed server’s NAT.

With Matplotlib installed, run `python docs/plot.py` to regenerate both charts. Arabic labels require Matplotlib 3.11 or later. Chinese labels require a system CJK font. Use `--language` to select a chart language.
