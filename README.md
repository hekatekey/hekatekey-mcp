<p align="center">
  <a href="https://hekatekey.dev/">
    <img src="https://raw.githubusercontent.com/hekatekey/hekatekey/main/assets/banner.png" alt="HekateKey MCP Server" width="100%" />
  </a>
</p>

<h1 align="center">HekateKey MCP Server (<code>hekatekey-mcp</code>)</h1>

<p align="center">
  <strong>Official Model Context Protocol (MCP) server for HekateKey.</strong><br/>
  Inspect AI agent RFC 8693 <code>act</code> chains &amp; post-quantum <code>ML-DSA-65/87</code> tokens offline, compute RFC 7638 <code>AKP</code> thumbprints, audit MCP OAuth 2.1 discovery, manage sponsor-bound agents, and trigger the instant kill switch from Claude, Cursor, or any MCP client.
</p>

<p align="center">
  <a href="https://hekatekey.dev/"><img src="https://img.shields.io/badge/site-hekatekey.dev-1f3f8f?style=flat-square" alt="Website" /></a>
  <a href="https://github.com/hekatekey/hekatekey-mcp/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-111111?style=flat-square" alt="Apache-2.0" /></a>
  <a href="https://github.com/hekatekey/hekatekey-mcp/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/hekatekey/hekatekey-mcp/ci.yml?branch=main&style=flat-square&color=155e38&label=CI" alt="CI" /></a>
  <a href="https://glama.ai/mcp/servers"><img src="https://img.shields.io/badge/MCP-Glama%20Ready-d9a74e?style=flat-square" alt="Glama Ready" /></a>
</p>

---

## Tools

| Tool | Mode | Purpose |
|---|---|---|
| `inspect_token` | **Offline** | Decode RFC 9068 JWT / DPoP proof, extract human `sub` + nested RFC 8693 `act` chain, verify DPoP/mTLS sender constraint, detect `ML-DSA-65/87` PQC signing, and surface least-privilege warnings. |
| `compute_jwk_thumbprint` | **Offline** | Compute RFC 7638 SHA-256 `kid` for `EC`, `RSA`, `OKP`, and post-quantum `AKP` (`ML-DSA-65`/`87`) JWKs. Strictly rejects any private key member (`d`, `priv`, `k`, etc.). |
| `check_discovery` | Live HTTP | Audit `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, or RFC 9728 `/.well-known/oauth-protected-resource` endpoints. |
| `check_health` | Live HTTP | Check `/healthz` and `/readyz` on a HekateKey server. |
| `list_agents` | Live API | List sponsor-bound AI agents in the current organization (`GET /organizations/current/agents`). |
| `register_agent` | Live API | Register an AI agent with public keys only (`private_key_jwt` + DPoP), hard scope & MCP resource ceilings, and an accountable `sponsor_user_id`. |
| `disable_agent` | Live API | Trigger the irreversible one-way **Kill Switch** (`POST /organizations/current/agents/{id}/disable`, `200 OK` + CAEP `session-revoked` & RISC `account-disabled`). |

Zero third-party npm dependencies — runs purely on Node 20+ WebCrypto & Fetch APIs.

## Quickstart (Claude Desktop / Cursor / Antigravity)

### Via Docker (GHCR — recommended)

```json
{
  "mcpServers": {
    "hekatekey": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "-e", "HEKATEKEY_URL=https://auth.example.com",
        "-e", "HEKATEKEY_SESSION=",
        "ghcr.io/hekatekey/hekatekey-mcp:latest"
      ]
    }
  }
}
```

### Local Node 20+

```sh
git clone https://github.com/hekatekey/hekatekey-mcp.git
cd hekatekey-mcp
npm test
node src/index.mjs
```

Offline tools (`inspect_token` and `compute_jwk_thumbprint`) work immediately with **zero environment variables**. Live org management tools use `HEKATEKEY_URL` and `HEKATEKEY_SESSION`.

### Environment Variables & URL Rules

- **`HEKATEKEY_URL`**: Base URL of your HekateKey instance. Authenticated tools (`list_agents`, `register_agent`, `disable_agent`) only send `HEKATEKEY_SESSION` to this configured origin (and require `https://` outside loopback). The configured origin may live on an internal/private network (RFC 1918, ULA, or loopback).
- **`HEKATEKEY_SESSION`**: Session cookie value for authenticated agent management tools.
- **`HEKATEKEY_MCP_ALLOW_LOOPBACK`**: Set to `1` to allow unauthenticated `check_health` and `check_discovery` calls against loopback `base_url` targets (such as `http://localhost:8080`) when `HEKATEKEY_URL` is not configured for that origin. Without `HEKATEKEY_URL` or `HEKATEKEY_MCP_ALLOW_LOOPBACK=1`, loopback and private-network `base_url` targets are refused.

## License & Brand

- **Source code:** [Apache License, Version 2.0](https://github.com/hekatekey/hekatekey-mcp/blob/main/LICENSE).
- **Brand & trademarks:** The **HekateKey** name, `hekatekey.dev`, and logos are proprietary trademarks — All Rights Reserved. See [TRADEMARK.md](https://github.com/hekatekey/hekatekey-mcp/blob/main/TRADEMARK.md) and [hekatekey.dev/brand.html](https://hekatekey.dev/brand.html).
