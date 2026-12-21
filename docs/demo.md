# Demo walkthrough (Testnet, ~5 minutes)

All demo threat data is **test data**: records are prefixed `[DEMO]`, flagged `isDemoData`, and only point at deterministic accounts generated for this demo. They never point at real third parties.

## Setup

```bash
pnpm db:up && pnpm db:migrate && pnpm db:seed
pnpm --filter @stellar-shield/api demo:setup   # funds accounts via Friendbot, creates on-chain history, prints inputs
pnpm dev
```

`demo:setup` prints a victim wallet, the two demo "threat" addresses, a lookalike USDC issuer, and three transaction XDRs. The account addresses are deterministic: victim `GC3QQZGV…DCWL7`, verified demo threat `GATJQTYJ…HR4X6R`, community-reported demo `GC2NEKZ2…TPMLID`, and lookalike issuer `GCPHCFQY…RMU6QMFH`. The XDRs embed a time bound, so run the script again for fresh ones.

## Script

1. **Dashboard**: the network badge reads _Stellar Testnet_ and health is green.
2. **Transaction Scanner**: paste the _benign payment_ XDR. It shows low observed risk, the decoded operation and the destination recognized as the testnet USDC issuer. Point out that a high score is "no indicators found", not "safe".
3. Paste the _payment to verified threat_ XDR. The destination matches a **Verified Threat** (demo), which is a confirmed critical finding, so the score is capped at 39. Open the score breakdown.
4. Paste the _account takeover_ XDR. It adds a signer and disables the master key, giving a score of 0 with a clear recommendation not to sign.
5. **Wallet Scanner**: scan the victim. It shows interactions with verified and community-reported addresses (the latter worded as "reported", not "scam"), the lookalike USDC trustline and the phishing memo.
6. **Token Verification**: USDC + the lookalike issuer shows impersonation of a reference asset. Then USDC + `GBBD47IF…LLFLA5` shows an exact match with the reference list.
7. **Contract Analyzer**: paste `apps/api/test/fixtures/contracts/vulnerable.rs` to get an unprotected upgrade, missing auth, re-initialization and more, each with line numbers. Stress that this is preliminary analysis, not an audit. Optionally enter a `C…` ID to show on-chain WASM metadata.
8. **Threat Intelligence**: look up an address, then submit a community report (pending moderation, never auto-published).
9. **Reports**: open any report and export it as Markdown.
