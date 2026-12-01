# Self-Hosted Rust Signaling & Relay Server (`luciola-signaling`)

A lightweight, single-binary, zero-external-service alternative to
`deploy/cloudflare-signaling` — ideal for custom domains, domestic cellular
networks where `*.workers.dev` is unreachable, or private/on-prem deployments.

## Wire compatibility

`luciola-signaling` implements the exact same contract as the Cloudflare Worker:

- `GET /health` → JSON liveness + `x-luciola-epoch`
- `GET /ws?room=...&peer=...&nonce=...&epoch=...&sig=...` → Ed25519 signature
  verification, `epoch ± 1`, nonce replay guard, 20 joins/min rate limit, 2-peer
  cap, 32-frame pre-join buffer, 32 KiB frame cap, 256 msg/s per peer, blind
  forwarding of both v1 JSON and v2 compact binary frames.

## Quick start (Docker)

```bash
docker build -f deploy/rust-signaling/Dockerfile -t luciola-signaling .
docker run -d --name luciola-signaling -p 127.0.0.1:8787:8787 luciola-signaling
```

Terminate TLS in front of `127.0.0.1:8787` with Caddy or Nginx on your custom
domain (e.g. `wss://signal.example.com/ws`), then verify with:

```bash
luciola-cli doctor --skip-stun --signaling wss://signal.example.com/ws
```

## Quick start (Cargo)

```bash
cargo run --release -p luciola-signaling -- --bind 0.0.0.0:8787
```
