import type { Finding, StellarNetwork } from '@stellar-shield/shared';
import { findLookalikes } from '../asset/lookalike.js';
import { threatMatchFinding } from '../threats/findings.js';
import type { ThreatMatch } from '../threats/types.js';
import { formatAssetLabel, type DecodedTransaction } from './decode.js';

export interface TransactionRuleContext {
  decoded: DecodedTransaction;
  network: StellarNetwork;
  threats: Map<string, ThreatMatch>;
  /** Existence of payment destinations, when it could be checked. undefined = not checked. */
  destinationExists: Map<string, boolean>;
  /** Unix seconds. Injected so rules are deterministic in tests. */
  now: number;
}

const TX = 'Transaction XDR';
const STROOPS_PER_XLM = 10_000_000n;

/** Contract function names that grant another party the ability to move or control funds. */
const ALLOWANCE_FUNCTIONS = new Set(['approve', 'increase_allowance', 'set_allowance']);
const PRIVILEGED_FUNCTIONS = new Set([
  'set_admin',
  'upgrade',
  'transfer_ownership',
  'set_owner',
  'set_authorized',
]);

export function evaluateTransactionRules(ctx: TransactionRuleContext): Finding[] {
  const { decoded, threats } = ctx;
  const d = decoded.details;
  const findings: Finding[] = [];
  const ops = d.operations;

  /* ---------- Threat intelligence matches ---------- */
  const roles = new Map<string, string>();
  for (const op of ops) {
    if (op.type === 'setOptions' && op.fields.signerKey)
      roles.set(op.fields.signerKey, 'New signer');
    for (const dest of op.destinations) roles.set(dest, roles.get(dest) ?? 'Destination account');
    for (const a of op.assets) {
      const issuer = a.split(':')[1];
      if (issuer) roles.set(issuer, roles.get(issuer) ?? 'Asset issuer');
    }
  }
  for (const call of decoded.contractCalls) {
    roles.set(call.contractId, roles.get(call.contractId) ?? 'Invoked contract');
    for (const arg of call.args)
      if (typeof arg === 'string' && !roles.has(arg)) roles.set(arg, 'Contract call argument');
  }
  roles.set(d.sourceAccount, roles.get(d.sourceAccount) ?? 'Transaction source account');

  for (const [identifier, match] of threats) {
    const role = roles.get(identifier) ?? 'Involved address';
    const relatedOps = ops.filter(
      (o) =>
        o.destinations.includes(identifier) || o.assets.some((a) => a.endsWith(`:${identifier}`)),
    );
    findings.push(
      threatMatchFinding(match, {
        ruleIdPrefix: 'TX',
        role,
        extraEvidence: relatedOps.map((o) => ({
          label: `Operation #${o.index}`,
          value: o.summary,
          source: TX,
        })),
        recommendation:
          match.status === 'verified_threat'
            ? 'Do not sign this transaction. If you were asked to sign it by a website or person, stop communicating with them.'
            : undefined,
      }),
    );
  }

  /* ---------- Account control changes (setOptions) ---------- */
  let addsSigner = false;
  let disablesMaster = false;
  for (const op of ops.filter((o) => o.type === 'setOptions')) {
    const f = op.fields;
    if (f.signerKey && Number(f.signerWeight) > 0) {
      addsSigner = true;
      findings.push({
        ruleId: 'TX_ADDS_SIGNER',
        title: 'Adds a new signer to the account',
        severity: 'high',
        confidence: 'high',
        kind: 'potential',
        category: 'account_control',
        description: `Operation #${op.index} adds signer ${f.signerKey} with weight ${f.signerWeight} to account ${op.sourceAccount}. A signer with enough weight can authorize transactions — including payments — for this account.`,
        evidence: [
          { label: `Operation #${op.index}`, value: op.summary, source: TX },
          { label: 'Affected account', value: op.sourceAccount, source: TX },
        ],
        impact:
          'If the signer is not controlled by you, it may be able to move your funds or lock you out.',
        recommendation:
          'Only sign if you set up this signer yourself (e.g. a multisig or recovery service you trust).',
      });
    }
    if (f.signerKey && Number(f.signerWeight) === 0) {
      findings.push({
        ruleId: 'TX_REMOVES_SIGNER',
        title: 'Removes a signer from the account',
        severity: 'low',
        confidence: 'high',
        kind: 'informational',
        category: 'account_control',
        description: `Operation #${op.index} removes signer ${f.signerKey} from ${op.sourceAccount}.`,
        evidence: [{ label: `Operation #${op.index}`, value: op.summary, source: TX }],
        recommendation:
          'Confirm that removing this signer will not lock you out of a multisig setup.',
      });
    }
    if (f.masterWeight === '0') {
      disablesMaster = true;
      findings.push({
        ruleId: 'TX_DISABLES_MASTER_KEY',
        title: "Disables the account's master key",
        severity: 'high',
        confidence: 'high',
        kind: 'potential',
        category: 'account_control',
        description: `Operation #${op.index} sets the master key weight of ${op.sourceAccount} to 0. After this, the account's own secret key can no longer sign for it.`,
        evidence: [{ label: `Operation #${op.index}`, value: op.summary, source: TX }],
        impact:
          'Control of the account passes entirely to the remaining signers. If none exist, the account is permanently locked.',
        recommendation:
          'Only sign if you are deliberately locking an issuer account or moving to multisig you control.',
      });
    }
    if (f.lowThreshold || f.medThreshold || f.highThreshold) {
      findings.push({
        ruleId: 'TX_CHANGES_THRESHOLDS',
        title: 'Changes signing thresholds',
        severity: 'medium',
        confidence: 'high',
        kind: 'potential',
        category: 'account_control',
        description: `Operation #${op.index} changes the signature weight thresholds of ${op.sourceAccount} (low=${f.lowThreshold ?? 'unchanged'}, medium=${f.medThreshold ?? 'unchanged'}, high=${f.highThreshold ?? 'unchanged'}).`,
        evidence: [{ label: `Operation #${op.index}`, value: op.summary, source: TX }],
        impact: 'Threshold changes alter which keys can authorize payments and account changes.',
        recommendation: 'Make sure the resulting thresholds can still be met by keys you control.',
      });
    }
    if (f.setFlags || f.clearFlags) {
      findings.push({
        ruleId: 'TX_CHANGES_ACCOUNT_FLAGS',
        title: 'Changes issuer authorization flags',
        severity: 'low',
        confidence: 'high',
        kind: 'informational',
        category: 'asset_authorization',
        description: `Operation #${op.index} changes account flags (set=${f.setFlags ?? '-'}, clear=${f.clearFlags ?? '-'}). These flags control how assets issued by ${op.sourceAccount} can be held, frozen or clawed back.`,
        evidence: [{ label: `Operation #${op.index}`, value: op.summary, source: TX }],
      });
    }
    if (f.homeDomain !== undefined) {
      findings.push({
        ruleId: 'TX_CHANGES_HOME_DOMAIN',
        title: 'Changes the account home domain',
        severity: 'low',
        confidence: 'high',
        kind: 'informational',
        category: 'account_control',
        description: `Operation #${op.index} sets the home domain of ${op.sourceAccount} to "${f.homeDomain}". Wallets use the home domain to display asset and organisation information.`,
        evidence: [{ label: `Operation #${op.index}`, value: op.summary, source: TX }],
      });
    }
  }
  if (addsSigner && disablesMaster) {
    findings.push({
      ruleId: 'TX_ACCOUNT_TAKEOVER_PATTERN',
      title: 'Adds a signer and disables the master key in one transaction',
      severity: 'critical',
      confidence: 'medium',
      kind: 'potential',
      category: 'account_control',
      description:
        'This transaction both adds a new signer and removes the master key. This combination hands full control of the account to the new signer and is a common pattern in account-takeover scams.',
      evidence: ops
        .filter((o) => o.type === 'setOptions')
        .map((o) => ({ label: `Operation #${o.index}`, value: o.summary, source: TX })),
      impact: 'You may permanently lose control of the account and all its funds.',
      recommendation:
        'Do not sign unless you are intentionally migrating the account to a key you control.',
    });
  }

  /* ---------- Account merge ---------- */
  for (const op of ops.filter((o) => o.type === 'accountMerge')) {
    findings.push({
      ruleId: 'TX_ACCOUNT_MERGE',
      title: 'Deletes an account and sends its entire XLM balance away',
      severity: 'high',
      confidence: 'high',
      kind: 'potential',
      category: 'fund_movement',
      description: `Operation #${op.index} merges ${op.sourceAccount} into ${op.fields.destination}. The source account will be removed from the ledger and all of its XLM sent to the destination.`,
      evidence: [{ label: `Operation #${op.index}`, value: op.summary, source: TX }],
      impact: 'This cannot be undone. All XLM in the account is transferred.',
      recommendation:
        'Only sign if you intend to close this account and you control the destination.',
    });
  }

  /* ---------- Operations acting on another account ---------- */
  const foreign = ops.filter((o) => o.hasExplicitSource && o.sourceAccount !== d.sourceAccount);
  if (foreign.length > 0) {
    const affected = [...new Set(foreign.map((o) => o.sourceAccount))];
    findings.push({
      ruleId: 'TX_OPERATION_ON_OTHER_ACCOUNT',
      title: 'Some operations act on a different account',
      severity: 'medium',
      confidence: 'medium',
      kind: 'potential',
      category: 'transaction_structure',
      description: `${foreign.length} operation(s) run as ${affected.join(', ')} instead of the transaction source ${d.sourceAccount}. Signing with that account's key authorizes those operations too.`,
      evidence: foreign.map((o) => ({
        label: `Operation #${o.index} (source ${o.sourceAccount})`,
        value: o.summary,
        source: TX,
      })),
      impact: 'You may be authorizing actions on an account you did not expect.',
      recommendation: 'Check that every account listed is one you intend to act on.',
    });
  }

  /* ---------- Trust/authorization changes on other holders ---------- */
  for (const op of ops.filter((o) =>
    ['clawback', 'setTrustLineFlags', 'allowTrust'].includes(o.type),
  )) {
    findings.push({
      ruleId: op.type === 'clawback' ? 'TX_CLAWBACK' : 'TX_TRUSTLINE_AUTHORIZATION_CHANGE',
      title:
        op.type === 'clawback'
          ? 'Claws back an asset from a holder'
          : 'Changes a holder’s trustline authorization',
      severity: 'medium',
      confidence: 'high',
      kind: 'informational',
      category: 'asset_authorization',
      description: `Operation #${op.index}: ${op.summary}. Only the asset issuer can perform this.`,
      evidence: [{ label: `Operation #${op.index}`, value: op.summary, source: TX }],
      impact: 'The affected holder may lose or be unable to move their balance of this asset.',
    });
  }

  /* ---------- Lookalike assets ---------- */
  const seenAssets = new Set<string>();
  for (const op of ops) {
    for (const asset of op.assets) {
      const [code, issuer] = asset.split(':');
      if (!code || !issuer || seenAssets.has(asset)) continue;
      seenAssets.add(asset);
      for (const m of findLookalikes(code, issuer, ctx.network)) {
        findings.push({
          ruleId: 'TX_LOOKALIKE_ASSET',
          title: `Asset ${code} may imitate ${m.name}`,
          severity: m.type === 'similar' ? 'medium' : 'high',
          confidence: m.type === 'similar' ? 'medium' : 'high',
          kind: 'potential',
          category: 'impersonation',
          description: `Operation #${op.index} uses ${formatAssetLabel(asset)}. ${m.reason}`,
          evidence: [
            { label: 'Asset in transaction', value: asset, source: TX },
            {
              label: 'Well-known asset',
              value: `${m.code}:${m.issuer}`,
              source: 'Stellar Shield reference list',
            },
          ],
          impact:
            'Lookalike assets are used to trick users into accepting or trading worthless tokens.',
          recommendation:
            'Compare the full issuer address with the one published by the official organisation.',
        });
      }
    }
  }

  /* ---------- Soroban calls ---------- */
  for (const call of decoded.contractCalls) {
    if (ALLOWANCE_FUNCTIONS.has(call.functionName)) {
      const spender = typeof call.args[1] === 'string' ? call.args[1] : 'unknown';
      const amount = call.args[2] !== undefined ? String(call.args[2]) : 'unknown';
      findings.push({
        ruleId: 'TX_SOROBAN_TOKEN_ALLOWANCE',
        title: 'Grants a token allowance to another address',
        severity: 'medium',
        confidence: 'medium',
        kind: 'potential',
        category: 'fund_movement',
        description: `Operation #${call.operationIndex} calls "${call.functionName}" on ${call.contractId}, allowing ${spender} to spend up to ${amount} units on the signer's behalf.`,
        evidence: [
          { label: 'Contract', value: call.contractId, source: TX },
          { label: 'Spender', value: spender, source: TX },
          { label: 'Amount (raw units)', value: amount, source: TX },
        ],
        impact:
          'An allowance lets the spender move your tokens later without asking again. Unlimited or large allowances are a common drainer technique.',
        recommendation: 'Only approve the amount you need, and only for contracts you trust.',
      });
    }
    if (PRIVILEGED_FUNCTIONS.has(call.functionName)) {
      findings.push({
        ruleId: 'TX_SOROBAN_PRIVILEGED_CALL',
        title: `Calls privileged contract function "${call.functionName}"`,
        severity: 'medium',
        confidence: 'medium',
        kind: 'potential',
        category: 'contract_control',
        description: `Operation #${call.operationIndex} calls "${call.functionName}" on ${call.contractId}. Functions with this name usually change who controls the contract or what code it runs.`,
        evidence: [
          {
            label: 'Contract call',
            value: `${call.contractId}.${call.functionName}(…)`,
            source: TX,
          },
        ],
        recommendation: 'Confirm that you intend to change control of this contract.',
      });
    }
  }
  if (decoded.sourceAccountAuthCount > 0 || decoded.contractCalls.some((c) => c.via === 'auth')) {
    const authCalls = decoded.contractCalls.filter((c) => c.via === 'auth');
    findings.push({
      ruleId: 'TX_SOROBAN_AUTHORIZATION',
      title: 'Authorizes Soroban contract calls on your behalf',
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'soroban_authorization',
      description: `This transaction carries ${authCalls.length} authorized contract call(s). Signing it lets those contracts act as the authorizing address for exactly the calls listed.`,
      evidence: authCalls.slice(0, 10).map((c) => ({
        label: `Authorized by ${c.authorizer ?? 'transaction source'}`,
        value: `${c.contractId}.${c.functionName}(${c.args.length} args)`,
        source: TX,
      })),
      recommendation:
        'Review each authorized call. Soroban authorization is scoped to these calls, so unexpected entries are a warning sign.',
    });
  }

  /* ---------- Structure / validity ---------- */
  const tb = d.timeBounds;
  if (!tb || tb.maxTime === '0') {
    findings.push({
      ruleId: 'TX_NO_EXPIRY',
      title: 'Transaction never expires',
      severity: 'low',
      confidence: 'high',
      kind: 'potential',
      category: 'transaction_structure',
      description:
        'The transaction has no upper time bound. Once signed, anyone holding it can submit it at any time until the account sequence number moves past it.',
      evidence: [
        {
          label: 'Time bounds',
          value: tb ? `min ${tb.minTime}, max 0 (none)` : 'none',
          source: TX,
        },
      ],
      recommendation:
        'Prefer transactions with a short validity window, and do not share signed transactions you do not intend to submit.',
    });
  } else if (BigInt(tb.maxTime) < BigInt(ctx.now)) {
    findings.push({
      ruleId: 'TX_EXPIRED',
      title: 'Transaction has already expired',
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'transaction_structure',
      description: `The transaction was valid until ${new Date(Number(tb.maxTime) * 1000).toISOString()}. The network will reject it.`,
      evidence: [{ label: 'Max time', value: tb.maxTime, source: TX }],
    });
  }

  const opCount = BigInt(Math.max(ops.length, 1));
  const inclusionPerOp = BigInt(d.feeStroops) / opCount;
  const isSoroban = ops.some((o) => o.type === 'invokeHostFunction');
  const feeThreshold = isSoroban ? 50n * STROOPS_PER_XLM : STROOPS_PER_XLM;
  if (BigInt(d.feeStroops) > feeThreshold) {
    findings.push({
      ruleId: 'TX_HIGH_FEE',
      title: 'Unusually high maximum fee',
      severity: 'low',
      confidence: 'medium',
      kind: 'potential',
      category: 'transaction_structure',
      description: `The transaction allows a fee of up to ${(Number(d.feeStroops) / 1e7).toFixed(7)} XLM (${inclusionPerOp} stroops per operation). The fee actually charged may be lower, but this is far above typical values.`,
      evidence: [{ label: 'Max fee (stroops)', value: d.feeStroops, source: TX }],
      recommendation: 'Check that the fee was set intentionally.',
    });
  }

  for (const [dest, exists] of ctx.destinationExists) {
    if (exists) continue;
    const op = ops.find((o) => o.destinations.includes(dest) && o.type !== 'createAccount');
    if (
      !op ||
      !['payment', 'pathPaymentStrictReceive', 'pathPaymentStrictSend', 'accountMerge'].includes(
        op.type,
      )
    )
      continue;
    findings.push({
      ruleId: 'TX_DESTINATION_NOT_FOUND',
      title: 'Destination account does not exist',
      severity: 'low',
      confidence: 'high',
      kind: 'informational',
      category: 'transaction_validity',
      description: `Operation #${op.index} sends to ${dest}, which does not exist on ${ctx.network}. The operation will fail unless the account is created first.`,
      evidence: [{ label: 'Destination', value: dest, source: 'Horizon' }],
      recommendation:
        'Double-check the address. A typo or an address from another network is the usual cause.',
    });
  }

  const paymentDests = new Set(
    ops
      .filter((o) =>
        ['payment', 'pathPaymentStrictReceive', 'pathPaymentStrictSend'].includes(o.type),
      )
      .flatMap((o) => o.destinations),
  );
  if (paymentDests.size >= 5) {
    findings.push({
      ruleId: 'TX_MANY_DESTINATIONS',
      title: 'Sends funds to many different accounts',
      severity: 'low',
      confidence: 'medium',
      kind: 'potential',
      category: 'fund_movement',
      description: `The transaction pays ${paymentDests.size} distinct destinations. This is normal for payroll or airdrops, but unexpected in a simple transfer.`,
      evidence: [...paymentDests]
        .slice(0, 10)
        .map((p) => ({ label: 'Destination', value: p, source: TX })),
    });
  }
  const sendsFunds = ops.some((o) =>
    [
      'payment',
      'pathPaymentStrictReceive',
      'pathPaymentStrictSend',
      'accountMerge',
      'createClaimableBalance',
    ].includes(o.type),
  );
  if (sendsFunds && (addsSigner || disablesMaster)) {
    findings.push({
      ruleId: 'TX_UNUSUAL_COMBINATION',
      title: 'Moves funds and changes account control together',
      severity: 'high',
      confidence: 'medium',
      kind: 'potential',
      category: 'transaction_structure',
      description:
        'The transaction both transfers funds and changes who can sign for the account. Legitimate wallets rarely combine these in one transaction.',
      evidence: ops.map((o) => ({ label: `Operation #${o.index}`, value: o.summary, source: TX })),
      recommendation:
        'Split account-security changes from payments, and verify why they are combined.',
    });
  }
  if (ops.some((o) => o.type === 'bumpSequence')) {
    findings.push({
      ruleId: 'TX_BUMP_SEQUENCE',
      title: 'Bumps the account sequence number',
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'transaction_structure',
      description:
        'Bumping the sequence number invalidates any other pre-signed transactions for this account with lower sequence numbers.',
      evidence: ops
        .filter((o) => o.type === 'bumpSequence')
        .map((o) => ({ label: `Operation #${o.index}`, value: o.summary, source: TX })),
    });
  }

  return findings;
}
