# Detection rules

Each finding has a stable `ruleId`, a severity, a confidence, a kind (_confirmed_, _potential_ or _informational_), evidence and a recommendation. Rule source lives in `apps/api/src/security/<scanner>/rules.ts` and every rule is covered by unit tests.

## Threat intelligence (all scanners)

`<PREFIX>_VERIFIED_THREAT`: a confirmed critical finding (caps the score at 39). `<PREFIX>_COMMUNITY_REPORT`: a potential, medium-severity, low-confidence finding that is never worded as a confirmed scam. The prefix names the role, for example a destination, signer or counterparty.

## Transaction (`TX_*`)

| Rule                                                          | What it flags                                                                              |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `ADDS_SIGNER` / `REMOVES_SIGNER`                              | `setOptions` signer changes                                                                |
| `DISABLES_MASTER_KEY` / `CHANGES_THRESHOLDS`                  | Master weight 0 or threshold changes                                                       |
| `ACCOUNT_TAKEOVER_PATTERN`                                    | Adds a signer **and** disables the master key or raises thresholds in the same transaction |
| `ACCOUNT_MERGE`                                               | Account merge (moves all XLM and deletes the account)                                      |
| `CHANGES_ACCOUNT_FLAGS` / `CHANGES_HOME_DOMAIN`               | Issuer flag and home-domain changes                                                        |
| `OPERATION_ON_OTHER_ACCOUNT`                                  | An operation with a different source account than the transaction                          |
| `CLAWBACK` / `TRUSTLINE_AUTHORIZATION_CHANGE`                 | Issuer powers being exercised                                                              |
| `LOOKALIKE_ASSET`                                             | An asset whose code mimics a well-known asset but whose issuer differs                     |
| `SOROBAN_TOKEN_ALLOWANCE`                                     | `approve` / `increase_allowance` calls (amount and spender shown)                          |
| `SOROBAN_PRIVILEGED_CALL`                                     | `upgrade`, `set_admin`, `mint`, `clawback`, …                                              |
| `SOROBAN_AUTHORIZATION`                                       | Authorization entries the signer will grant                                                |
| `NO_EXPIRY` / `EXPIRED`                                       | No upper time bound, or an already-expired one                                             |
| `HIGH_FEE`                                                    | Fee well above normal                                                                      |
| `DESTINATION_NOT_FOUND`                                       | Payment to an account that doesn't exist                                                   |
| `MANY_DESTINATIONS` / `UNUSUAL_COMBINATION` / `BUMP_SEQUENCE` | Structural oddities that often show up in drainer payloads                                 |

## Wallet (`WALLET_*`)

Interactions with verified or reported addresses, additional signers, a recently added signer, a disabled master key or locked account, lookalike trustlines, link-bearing spam memos, and issuer control flags.

## Asset (`ASSET_*`)

Issuer existence and flags (`AUTH_REVOCABLE`, `CLAWBACK_ENABLED`, `ISSUER_LOCKED`), home domain and `stellar.toml` (`TOML_CONFIRMED`, `TOML_DOES_NOT_LIST_ASSET`, `TOML_UNAVAILABLE`), impersonation (`CODE_IMPERSONATION`, `SIMILAR_CODE`, `IMITATES_NATIVE_XLM`), `NO_TRUSTLINES`, and `MATCHES_REFERENCE_LIST` (exact match with a curated, Horizon-verified issuer).

## Contract (`SOROBAN_*`): preliminary static analysis

| Rule                                                                                                      | Severity            |
| --------------------------------------------------------------------------------------------------------- | ------------------- |
| `UNPROTECTED_UPGRADE`: `update_current_contract_wasm` reachable without `require_auth`                    | critical, confirmed |
| `UNPROTECTED_PRIVILEGED_FUNCTION`: an admin-like function that writes storage or moves value without auth | critical/high       |
| `MISSING_AUTH`: takes an `Address`, moves value or writes storage, never authenticates                    | high                |
| `AUTH_WRONG_ADDRESS`: authenticates a different address than the one whose value moves                    | high                |
| `REINITIALIZATION`: `initialize` without an already-initialized check                                     | high                |
| `UNVALIDATED_AMOUNT`: a signed amount is used without validation                                          | medium              |
| `UNBOUNDED_ITERATION`: loops over storage collections                                                     | medium              |
| `UNCHECKED_ARITHMETIC` / `LOSSY_CAST` / `CALLER_SUPPLIED_CONTRACT` / `NO_TTL_EXTENSION`                   | low                 |
| `UNWRAP_PANIC`                                                                                            | informational       |

Auth and storage writes are followed through local helper functions. Macros, traits and code in other crates are not analysed, which the report lists as limitations. `CONTRACT_IS_STELLAR_ASSET_CONTRACT` is reported when a `C…` ID is a built-in Stellar Asset Contract.
