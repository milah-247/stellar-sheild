# Stellar Shield

**Detect Threats. Understand Risks. Protect Assets.**

Stellar Shield is a security intelligence platform for the Stellar network and Soroban smart contracts. It explains, with evidence, what a transaction will do before you sign it. It also checks wallets, asset issuers and contract source code for risk indicators. It is not a block explorer and it never claims something is "safe".

| Scanner            | Input                              | What it checks                                                                                                                                                                                                                            |
| ------------------ | ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Transaction**    | Envelope XDR or tx hash            | Decodes every operation locally, matches every address against threat intelligence, and flags account-takeover patterns, account merges, lookalike assets, Soroban allowances and authorizations, missing expiry and unknown destinations |
| **Wallet**         | Public `G…` address                | Balances, signers, recent activity, interactions with verified or reported threats, lookalike trustlines, signer changes and phishing memos                                                                                               |
| **Token & issuer** | Asset code + issuer                | Exact on-chain identity, issuer flags, whether `stellar.toml` lists the asset, impersonation of well-known assets, threat records                                                                                                         |
| **Contract**       | Soroban Rust source and/or `C…` ID | 11 tested static rules (authorization, access control, re-initialization, input validation, arithmetic, casts, DoS, external calls, TTL), plus on-chain WASM metadata                                                                     |
| **Threat intel**   | `G…`/`C…` address                  | Verified Threat, Community Report, or No Known Threat Record; moderated community reports                                                                                                                                                 |

Every result includes findings with evidence, severity, confidence and kind (confirmed, potential or informational), plus recommendations, data sources, limitations and a deterministic, versioned score. When the needed data couldn't be retrieved, the result is an explicit **inconclusive** instead of a score.

> Stellar Shield never asks for secret keys or recovery phrases and never signs, submits or broadcasts transactions. Wallet connection (Freighter) is optional and read-only.

## Quick start

Requirements: Node 20+, pnpm 10+, Docker (for PostgreSQL).

```bash
pnpm install                 # also generates the Prisma client
cp .env.example .env         # defaults work for local Testnet development
pnpm db:up                   # start PostgreSQL 16 in Docker
pnpm db:migrate              # apply migrations
pnpm db:seed                 # load clearly labelled [DEMO] threat records (Testnet only)
pnpm dev                     # API on :4000, web on :5173
```

Open <http://localhost:5173>. The header shows **Stellar Testnet** with a green dot when Horizon, RPC and the database are reachable (`GET /api/v1/health`).

### Demo data on Testnet

```bash
pnpm --filter @stellar-shield/api demo:setup
```

This funds deterministic demo accounts with Friendbot. It then creates real Testnet activity: a lookalike "USDC", a phishing-style memo, and payments to the demo "threat" accounts. Finally it prints the wallet address and transaction XDRs to paste into the UI. See [docs/demo.md](docs/demo.md) for the walkthrough.

## Scripts

| Command                                        | What it does                                                                                                       |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `pnpm dev`                                     | API (tsx watch) and web (Vite) together                                                                            |
| `pnpm test`                                    | API unit + integration tests (needs Postgres; a `_test` database is created automatically) and web component tests |
| `pnpm typecheck` / `pnpm lint` / `pnpm format` | TypeScript, ESLint, Prettier                                                                                       |
| `pnpm build`                                   | Production builds (`apps/api/dist`, `apps/web/dist`)                                                               |
| `pnpm db:migrate` / `pnpm db:seed`             | Prisma migrations / demo seed                                                                                      |

## Repository layout

```
apps/api        Fastify REST API, security engine, Prisma schema/migrations/seed, tests
apps/web        React + Vite + Tailwind dashboard
packages/shared Types, Zod request schemas and score bands shared by both apps
docs/           Architecture, scoring methodology, API, rules, demo guide
```

## Documentation

- [Architecture](docs/architecture.md)
- [Scoring methodology](docs/scoring.md)
- [Detection rules](docs/rules.md)
- [API reference](docs/api.md)
- [Demo walkthrough](docs/demo.md)

## Configuration

See [.env.example](.env.example). Key settings:

- `STELLAR_NETWORK`: `testnet` (default) or `mainnet`. The UI shows which one is active.
- `STELLAR_RPC_URL`: required for contract-ID lookups on mainnet. SDF does not host a public mainnet RPC, so pick a provider.
- `SESSION_SECRET`: signs the anonymous session cookie that keeps each browser's reports private.
- `ADMIN_API_TOKEN`: enables the moderation endpoints. Leave it empty to disable them.

## Status and limitations

This is a hackathon MVP. Address monitoring, alerts and the AI explanation assistant are marked **Coming soon** in the UI; their database models exist but they are not active. The contract analyzer is a preliminary static analysis, not an audit. Threat intelligence starts empty apart from the labelled demo records.
