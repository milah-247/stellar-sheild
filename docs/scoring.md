# Scoring methodology (`scoring-v1`)

Implemented in [`apps/api/src/security/scoring.ts`](../apps/api/src/security/scoring.ts). Every report records the `scoringVersion` and `scannerVersion` used to produce it, so a score can always be traced back to the exact rules that made it.

## What the score means

The score (0–100) measures **observed risk indicators** that a scanner found in the data it could see. It is deterministic: the same input and the same intelligence data always give the same score. Each point deducted comes from a listed finding, and the report shows that breakdown.

**A high score never means "safe".** It means no rule found a risk indicator. Unknown scams, new contracts and off-chain behaviour are outside what the scanner can observe.

## Formula

```
deduction(finding) = round(SEVERITY_WEIGHT[severity] × CONFIDENCE_FACTOR[confidence])
score              = clamp(100 − Σ deduction, 0, 100)
```

| Severity      | Weight |     | Confidence | Factor |
| ------------- | -----: | --- | ---------- | -----: |
| critical      |     45 |     | high       |    1.0 |
| high          |     25 |     | medium     |    0.6 |
| medium        |     12 |     | low        |    0.3 |
| low           |      4 |     |            |        |
| informational |      0 |     |            |        |

### Caps

These caps are applied after the sum, so serious confirmed problems can't be offset:

- Any **confirmed** critical finding caps the score at **39**.
- Otherwise, any **confirmed** high finding caps the score at **59**.

Findings with kind _potential_ (heuristic) and _informational_ never trigger a cap.

## Bands

| Score  | Classification         |
| ------ | ---------------------- |
| 80–100 | Low observed risk      |
| 60–79  | Moderate observed risk |
| 40–59  | Elevated observed risk |
| 0–39   | High observed risk     |

## Inconclusive

When a scanner can't get the data its score depends on (for example: the account doesn't exist, the issuer can't be found, Horizon or RPC is unreachable, or the contract source can't be parsed), the result is `status: "inconclusive"` with a `reason`. No number is given. The UI shows this as a separate grey state, never as 0 or 100.

## Threat intelligence and scores

- A **Verified Threat** match is a _confirmed critical_ finding (confidence comes from the record), so the score is capped at 39.
- A **Community Report** match is a _potential, medium, low-confidence_ finding (−4). It is worded as "reported by the community", never as a confirmed scam.

## Changing the methodology

Change the weights, factors or caps only together with a bump of `SCORING_VERSION` and an update to this document. Older reports keep the version they were scored with.
