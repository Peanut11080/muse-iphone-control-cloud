<div align="center">

# Muse iPhone Control Cloud

**Give your AI agent a real iPhone. No always-on computer required.**

Cloud-hosted · No jailbreak · MCP integration

![Rust](https://img.shields.io/badge/Rust-000000?logo=rust) ![MCP](https://img.shields.io/badge/Protocol-MCP-blue) ![Tailscale](https://img.shields.io/badge/Network-Tailscale-242424) ![MIT](https://img.shields.io/badge/License-MIT-green)

[中文](README.md) · [Deployment](docs/DEPLOYMENT.md) · [Security](SECURITY.md)

</div>

## Why this project?

Adapted from the open-source [iphone-control](https://github.com/Derrors/iphone-control) (0.5.3): the control daemon runs on an always-on VPS, reaches the iPhone over a Tailscale private network, and Muse calls it via MCP. No always-on personal computer, no extra hardware, no developer-signing renewal.

## Features

- Always-on cloud service after initial pairing.
- Real-device interaction: screenshots, UI elements, taps, swipes and app launching.
- HEVC screenshots with automatic PNG fallback.
- Lightweight: verified on a 1-core, 1 GB VPS.

## Architecture

```mermaid
flowchart LR
    A[Muse AI] -->|SSH / MCP stdio| B[Cloud VPS]
    B --> C[iphone-control daemon]
    C -->|Tailscale / Pair-Verify| D[Real iPhone]
```

## Quick start

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

```bash
git clone https://github.com/Peanut11080/muse-iphone-control-cloud.git
cd muse-iphone-control-cloud
./install.sh
```

## Core differences

| | This project | Traditional local/WDA setups |
|---|---|---|
| Control service | Always-on cloud VPS | Local computer left running |
| Network | Tailscale private network | LAN/USB |
| Authentication | Strict LTPK Pair-Verify | Varies |
| Screenshots | HEVC keyframes, ~2.5–3 s | PNG, 10+ s |

## First pairing vs daily use

- **First pairing**: connect the iPhone by cable to a computer once, generate the pairing file, migrate it to the VPS (see deployment doc).
- **Daily use**: phone on Wi-Fi is enough; computer can be off. **Cellular (5G) does not work**: a control connection cannot be established over 5G, and switching from Wi-Fi to 5G kills the tunnel.

## Verified environment

- iPhone 15 Pro, iOS 27.3
- Ubuntu 24.04 VPS, 1 core / 1 GB (Los Angeles)
- Phone and VPS on the same Tailscale network, phone on Wi-Fi

Anything beyond this is unverified.

## Performance (measured, not guaranteed)

| Metric | Value | Notes |
|---|---|---|
| HEVC screenshot | ~2.5–3 s, ~58 KB image | repeated production measurements on a stable link; isolated tests 2.09–3.16 s |
| Original PNG screenshot | 10+ s | full-screen PNG 4.24–7.18 MB |
| list_elements | 10.75 s | single production measurement, still slow |
| tap | 5.35 s | single production measurement incl. tunnel RTT |
| FFmpeg zombie processes | 0 | offline decode, no resident ffmpeg |

Tunnel reconnects add significant latency. Small sample; no general performance guarantee. HEVC failures fall back to PNG automatically.

## Security model (stated plainly)

1. **Device layer**: strict LTPK Pair-Verify (no TOFU trust learning, half-pinned identities rejected early, rotation only on explicit PairVerifyFailed). If `ICTL_EXPECTED_UDID` is unset it only logs, not fail-closed.
2. **Network layer**: Tailscale ACLs decide who can reach the VPS and phone. See `examples/`.
3. **MCP layer**: **no independent MCP endpoint authentication**. Muse SSHes into the VPS and runs `iphone-control mcp --local` (stdio); the daemon uses a local socket. MCP-layer security equals SSH + tailnet security.

Human confirmation for sensitive actions (send/pay/delete) is a Muse-side conversational convention, **not enforced by daemon code**. The daemon currently runs as root; least-privilege isolation is not done. Never expose the control interface publicly; never commit pairing files, keys, real IPs, or UDIDs.

## Cost

A low-spec VPS suffices (verified: 1 core / 1 GB), roughly RMB 100+ per year; Tailscale free tier works; no extra hardware. Actual prices vary by provider and region.

## Known limitations

- Wi-Fi required; cellular unsupported.
- Accessibility operations (list_elements) are still slow.
- First-hop port fixed at 49152; dynamic port rotation unsolved.
- Runs as root; lock-screen duration untested; no lock-screen/Face ID bypass.

## Attribution

Upstream iphone-control (MIT), base commit `300074b`. Changes listed in [docs/UPSTREAM.md](docs/UPSTREAM.md). Vendored components keep their own licenses.

## Roadmap

- Improve cold-start and accessibility latency.
- Continue validating reconnection and real-device reliability.
- Explore least-privilege operation and broader compatibility.

[Issues](../../issues) are welcome; never include keys or device identifiers.
