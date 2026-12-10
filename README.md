# Base Agent Guard x402 (`base-agent-guard-x402`)

Zero-dependency Node 20+ **x402 v2 Pay-Per-Call Micro-API** accepting **USDC on Base Mainnet (`eip155:8453`)** via `https://facilitator.payai.network`.

## Paid Routes (`$0.005 USDC` per call)
- `POST /v1/x402-audit` — SSRF-safe pre-payment x402 v1/v2 endpoint verifier (validates HTTP `402`, `PAYMENT-REQUIRED` header, Base USDC `asset`, `payTo`, and discovery manifest).
- `POST /v1/prompt-guard` — Deterministic prompt-injection, hidden Unicode/Bidi override, and `payTo` wallet-address spoofing scanner for autonomous agents.
- `POST /v1/base-wallet-check` — Live Base Mainnet (`8453`) ETH + USDC balance, nonce, and EOA/contract bytecode check via `https://mainnet.base.org`.

## Free Discovery Endpoints
- `GET /health`
- `GET /.well-known/x402`
- `GET /openapi.json`

## Local Run & Test
```bash
npm test
npm start
```

## Deploy to Render (Free Tier)
Configured via [`render.yaml`](./render.yaml) with `PAY_TO_ADDRESS=0x04C47BACa7ffb1678ac27a5D1D1f21277851eAf0` and `FACILITATOR_URL=https://facilitator.payai.network`.
