# Architecture

```
┌──────────────┐  /api (Vite proxy)  ┌────────────────────────────┐      ┌─────────────────┐
│ apps/web     │ ──────────────────▶ │ apps/api (Fastify)         │ ───▶ │ Horizon (REST)  │
│ React/Vite   │   signed session    │  http/   routes, validation│ ───▶ │ Soroban RPC     │
│ TanStack Qry │   cookie            │  security/ scanners+rules  │ ───▶ │ issuer          │
│ Freighter    │                     │  services/ threats,reports │      │ stellar.toml    │
│ (read-only)  │                     │  stellar/ gateway          │      └─────────────────┘
└──────────────┘                     └─────────────┬──────────────┘
                                                   │ Prisma (pg adapter)
                                            ┌──────▼──────┐
                                            │ PostgreSQL  │
                                            └─────────────┘
```

## Packages

- **`packages/shared`**: domain types (`Finding`, `RiskAssessment`, `ScanReport`, …), Zod request schemas and score bands. The API and the web app both import it, so validation and types never drift apart.
- **`apps/api`**: a Fastify 5 REST API.
  - `stellar/gateway.ts`: the only module that talks to the network (Horizon via `fetch`, Soroban RPC and `stellar.toml` via `@stellar/stellar-sdk`). It sits behind a `StellarGateway` interface, which tests replace with a `FakeGateway`. Upstream failures become `UpstreamError` → HTTP 503 or an inconclusive result. It never fabricates data.
  - `security/`: one folder per scanner (`transaction`, `wallet`, `asset`, `contract`, `threats`). Each rule is a pure function from gathered context to findings. `scoring.ts` turns findings into a score ([docs/scoring.md](scoring.md)). `report.ts` assembles the `ScanReport`.
  - `security/contract`: parses Rust with **tree-sitter** (WASM grammar, no native build) and builds a semantic model of `#[contractimpl]` functions: auth calls, storage writes, helper calls (with auth and writes propagated through helpers to a fixed point), arithmetic, casts, loops and cross-contract calls. Rules run on that model, not on regexes.
  - `services/`: `ThreatService` handles lookup, community reports and moderation. `ReportStore` persists scans and findings, scoped per anonymous user. The `dashboard` service aggregates them.
  - `http/`: routes, Zod `parseInput`, StrKey checksum validation, error mapping, an anonymous signed-cookie session, and rate limits.
- **`apps/web`**: React 19 + Tailwind 4. Pages are lazy-loaded. Server state lives in TanStack Query. A shared `ReportView` renders every scan type. Freighter is used only to read the public key and network.

## Data model

Defined in `apps/api/prisma/schema.prisma`:

| Model                                                  | Purpose                                                                                                                  |
| ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------ |
| `User`                                                 | Anonymous session user (no PII)                                                                                          |
| `Scan` / `SecurityFinding`                             | Persisted reports with score, versions, details JSON and findings                                                        |
| `ThreatRecord`                                         | Published intelligence, unique per `(network, identifier)`, status `verified` or `community_reported`, `isDemoData` flag |
| `ThreatReport`                                         | Community submissions awaiting moderation, one per reporter per identifier                                               |
| `UserPreferences`, `MonitoredAddress`, `SecurityAlert` | Schema only, for the "coming soon" monitoring and alerts features                                                        |

## Security principles in the code

- There is no input field or endpoint for secret keys, mnemonics or signing. Transactions are only decoded.
- All input is validated with Zod and StrKey checksums. Bodies are limited to 512 KiB, and XDR and source size are capped.
- Rate limits are 120 requests/min globally, 30/min for scans, 20/min for contract analysis and 5/hour for threat reports.
- Reports are only visible to the session that created them (any other session gets 404). Moderation needs a bearer `ADMIN_API_TOKEN`, compared in constant time, and the admin endpoints don't exist when the token is unset.
- Helmet headers are set, CORS uses an allow-list, and the session cookie is signed, httpOnly and SameSite=Lax.
