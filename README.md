# JWT Decoder — Fluent Search Plugin

Decode and inspect JWT tokens directly from the Fluent Search bar. Paste any JWT (with or without `Bearer` prefix) and instantly see every header field, payload claim, expiration status, and signature — with one-click copy for each value.

## Features

- **Instant decode** — paste a JWT and see all claims in real time
- **Expiration at a glance** — ✓ Valid / ✗ Expired with human-readable relative time
- **Friendly claim labels** — `sub` → Subject, `iss` → Issuer, `aud` → Audience, etc.
- **Smart date formatting** — Unix timestamps shown as `yyyy-MM-dd HH:mm:ss UTC (in 2h 30m)`
- **Array & object values** — roles, scopes, and nested objects formatted for readability
- **Copy any value** — select a result and press Enter to copy the claim value, full JSON, or signature
- **Full decoded JSON** — header and payload available as pretty-printed JSON
- **Bearer prefix support** — automatically strips `Bearer ` prefix
- **Error feedback** — clear message when input is not a valid JWT

## Usage

1. Open Fluent Search
2. Type `jwt` then paste your token: `jwt eyJhbGci...`
3. Browse decoded claims, copy what you need

## Search tag

| Tag | Description |
|-----|-------------|
| `jwt` | Decode and inspect JWT tokens |

## Results

| Result | Copy value |
|--------|------------|
| Token Overview | Full raw token |
| Individual claims | Claim value (formatted) |
| Full Payload (JSON) | Pretty-printed payload JSON |
| Full Header (JSON) | Pretty-printed header JSON |
| Signature | Base64URL signature string |

## Local commands

```bash
dotnet build JwtDecode.Fluent.Plugin.sln -c Debug
dotnet test  JwtDecode.Fluent.Plugin.sln -c Debug
```
