import type { Finding, FlaggedCounterparty, StellarNetwork } from '@stellar-shield/shared';
import type { HorizonAccount, HorizonOperation, HorizonPayment } from '../../stellar/gateway.js';
import { findLookalikes } from '../asset/lookalike.js';
import { threatMatchFinding } from '../threats/findings.js';
import type { ThreatMatch } from '../threats/types.js';

const HZ = 'Horizon';

export interface Interaction {
  counterparty: string;
  direction: 'sent' | 'received' | 'other';
  operationId: string;
  txHash: string;
  type: string;
  createdAt: string;
}

/** Extracts counterparties of `self` from Horizon operation records. */
export function extractInteractions(self: string, ops: HorizonOperation[]): Interaction[] {
  const out: Interaction[] = [];
  const push = (cp: unknown, direction: Interaction['direction'], op: HorizonOperation) => {
    if (typeof cp !== 'string' || cp === self || !/^[GC][A-Z2-7]{55}$/.test(cp)) return;
    out.push({
      counterparty: cp,
      direction,
      operationId: op.id,
      txHash: op.transaction_hash,
      type: op.type,
      createdAt: op.created_at,
    });
  };
  for (const op of ops) {
    switch (op.type) {
      case 'payment':
      case 'path_payment_strict_receive':
      case 'path_payment_strict_send':
        if (op.from === self) push(op.to, 'sent', op);
        else push(op.from, 'received', op);
        break;
      case 'create_account':
        if (op.funder === self) push(op.account, 'sent', op);
        else push(op.funder, 'received', op);
        break;
      case 'account_merge':
        if (op.account === self) push(op.into, 'sent', op);
        else push(op.account, 'received', op);
        break;
      case 'set_options':
        if (typeof op.signer_key === 'string') push(op.signer_key, 'other', op);
        break;
      case 'change_trust':
        push(op.asset_issuer, 'other', op);
        break;
      case 'invoke_host_function': {
        const changes =
          (op.asset_balance_changes as Array<{ from?: string; to?: string }> | undefined) ?? [];
        for (const c of changes) {
          if (c.from === self) push(c.to, 'sent', op);
          else if (c.to === self) push(c.from, 'received', op);
        }
        break;
      }
      default:
        if (op.source_account !== self) push(op.source_account, 'other', op);
    }
  }
  return out;
}

const URL_IN_MEMO =
  /(https?:\/\/|www\.|\b[a-z0-9-]{2,}\.(com|io|net|org|xyz|app|site|online|top|live|link|fi|finance|pro|cc|me)\b)/i;

export interface WalletRuleContext {
  address: string;
  network: StellarNetwork;
  account: HorizonAccount;
  operations: HorizonOperation[];
  payments: HorizonPayment[];
  interactions: Interaction[];
  threats: Map<string, ThreatMatch>;
}

export function flaggedCounterparties(
  ctx: Pick<WalletRuleContext, 'interactions' | 'threats'>,
): FlaggedCounterparty[] {
  const counts = new Map<string, number>();
  for (const i of ctx.interactions)
    counts.set(i.counterparty, (counts.get(i.counterparty) ?? 0) + 1);
  const out: FlaggedCounterparty[] = [];
  for (const [address, n] of counts) {
    const m = ctx.threats.get(address);
    if (m) out.push({ address, status: m.status, interactions: n, category: m.record.category });
  }
  return out.sort((a, b) => b.interactions - a.interactions);
}

export function evaluateWalletRules(ctx: WalletRuleContext): Finding[] {
  const findings: Finding[] = [];
  const { account, address } = ctx;

  // 1. The account itself.
  const self = ctx.threats.get(address);
  if (self) {
    findings.push(
      threatMatchFinding(self, { ruleIdPrefix: 'WALLET_SUBJECT', role: 'Scanned account' }),
    );
  }

  // 2. Interactions with flagged counterparties.
  for (const fc of flaggedCounterparties(ctx)) {
    const examples = ctx.interactions.filter((i) => i.counterparty === fc.address).slice(0, 5);
    const verified = fc.status === 'verified_threat';
    const repeated = fc.interactions >= 3;
    const sent = examples.some((e) => e.direction === 'sent');
    findings.push({
      ruleId: verified
        ? 'WALLET_INTERACTED_WITH_VERIFIED_THREAT'
        : 'WALLET_INTERACTED_WITH_REPORTED_ADDRESS',
      title: verified
        ? `${repeated ? 'Repeated interactions' : 'Interaction'} with verified threat ${fc.address.slice(0, 4)}…${fc.address.slice(-4)}`
        : `${repeated ? 'Repeated interactions' : 'Interaction'} with community-reported ${fc.address.slice(0, 4)}…${fc.address.slice(-4)}`,
      severity: verified ? (repeated || sent ? 'high' : 'medium') : 'low',
      confidence: verified ? 'high' : 'low',
      kind: verified ? 'confirmed' : 'potential',
      category: 'threat_intelligence',
      description: `${fc.interactions} recent operation(s) involve ${fc.address}, which is ${
        verified ? 'a verified threat' : 'the subject of an unverified community report'
      } (category: ${fc.category}). ${sent ? 'This account has sent value to it.' : 'This account has not sent value to it in the analyzed window.'}`,
      evidence: [
        {
          label: 'Flagged counterparty',
          value: fc.address,
          source: 'Stellar Shield threat intelligence',
        },
        ...examples.map((e) => ({
          label: `${e.type} (${e.direction}) at ${e.createdAt}`,
          value: e.txHash,
          source: HZ,
        })),
      ],
      impact: verified
        ? 'The account may have been targeted by, or been in contact with, a known malicious actor.'
        : 'If the report is accurate, the account may have interacted with a malicious actor. The report has not been verified.',
      recommendation:
        'Avoid further interaction with this counterparty. If you sent funds unintentionally, review your account signers and keys.',
    });
  }

  // 3. Trustlines.
  for (const b of account.balances) {
    if (!b.asset_code || !b.asset_issuer) continue;
    const issuerThreat = ctx.threats.get(b.asset_issuer);
    if (issuerThreat) {
      findings.push(
        threatMatchFinding(issuerThreat, {
          ruleIdPrefix: 'WALLET_TRUSTLINE_ISSUER',
          role: `Issuer of held asset ${b.asset_code}`,
          extraEvidence: [
            { label: 'Trustline balance', value: `${b.balance} ${b.asset_code}`, source: HZ },
          ],
          recommendation:
            'Consider removing the trustline. Do not follow links or instructions associated with this asset.',
        }),
      );
    }
    for (const m of findLookalikes(b.asset_code, b.asset_issuer, ctx.network)) {
      findings.push({
        ruleId: 'WALLET_HOLDS_LOOKALIKE_ASSET',
        title: `Holds ${b.asset_code}, which may imitate ${m.name}`,
        severity: m.type === 'similar' ? 'low' : 'medium',
        confidence: 'medium',
        kind: 'potential',
        category: 'impersonation',
        description: `The account has a trustline to ${b.asset_code} issued by ${b.asset_issuer}. ${m.reason}`,
        evidence: [
          { label: 'Held asset', value: `${b.asset_code}:${b.asset_issuer}`, source: HZ },
          {
            label: 'Well-known asset',
            value: `${m.code}:${m.issuer}`,
            source: 'Stellar Shield reference list',
          },
        ],
        impact:
          'Lookalike assets are often airdropped to lure holders to phishing sites or worthless trades.',
        recommendation:
          'Do not trade or follow instructions related to this asset unless you verified its issuer.',
      });
    }
  }

  // 4. Signers / control.
  const masterWeight = account.signers.find((s) => s.key === address)?.weight ?? 0;
  const otherSigners = account.signers.filter((s) => s.key !== address && s.weight > 0);
  if (otherSigners.length > 0) {
    findings.push({
      ruleId: 'WALLET_ADDITIONAL_SIGNERS',
      title: `${otherSigners.length} additional signer(s) can authorize this account`,
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'account_control',
      description: `Besides the master key (weight ${masterWeight}), ${otherSigners.length} other key(s) have signing weight. This is normal for multisig and custody setups, but every signer should be known to the owner.`,
      evidence: otherSigners.map((s) => ({
        label: `Signer (${s.type}, weight ${s.weight})`,
        value: s.key,
        source: HZ,
      })),
      recommendation: 'Confirm you recognise every signer listed.',
    });
  }
  if (masterWeight === 0) {
    findings.push({
      ruleId: otherSigners.length > 0 ? 'WALLET_MASTER_KEY_DISABLED' : 'WALLET_ACCOUNT_LOCKED',
      title:
        otherSigners.length > 0
          ? 'Master key is disabled'
          : 'Account is locked (no usable signers)',
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'account_control',
      description:
        otherSigners.length > 0
          ? "The account's own key has weight 0; only the other signers can authorize transactions."
          : 'No key can sign for this account. This is deliberate for locked asset issuers (fixed supply), but means funds sent here cannot be moved.',
      evidence: [{ label: 'Master key weight', value: '0', source: HZ }],
    });
  }

  const recentSignerChanges = ctx.operations.filter(
    (op) =>
      op.type === 'set_options' &&
      op.source_account === address &&
      typeof op.signer_key === 'string' &&
      Number(op.signer_weight) > 0,
  );
  if (recentSignerChanges.length > 0) {
    findings.push({
      ruleId: 'WALLET_RECENT_SIGNER_ADDED',
      title: 'A signer was added recently',
      severity: 'medium',
      confidence: 'medium',
      kind: 'potential',
      category: 'account_control',
      description: `In the analyzed history, ${recentSignerChanges.length} operation(s) added a signer to this account. Unexpected signer additions are a sign of account compromise.`,
      evidence: recentSignerChanges.slice(0, 5).map((op) => ({
        label: `Signer ${String(op.signer_key)} added at ${op.created_at}`,
        value: op.transaction_hash,
        source: HZ,
      })),
      impact: 'If you did not add this signer, someone else may be able to move your funds.',
      recommendation:
        'If you do not recognise this change, move funds to a new account created with a fresh key.',
    });
  }

  // 5. Issuer configuration.
  if (account.flags.auth_clawback_enabled || account.flags.auth_revocable) {
    findings.push({
      ruleId: 'WALLET_ISSUER_CONTROL_FLAGS',
      title: 'Account has issuer control flags enabled',
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'asset_authorization',
      description: `Assets issued by this account can be ${[
        account.flags.auth_revocable && 'frozen (authorization revocable)',
        account.flags.auth_clawback_enabled && 'clawed back',
      ]
        .filter(Boolean)
        .join(' and ')}. This is common for regulated assets.`,
      evidence: [{ label: 'Flags', value: JSON.stringify(account.flags), source: HZ }],
    });
  }

  // 6. Phishing spam received.
  const spam = ctx.payments.filter(
    (p) =>
      p.to === address &&
      p.transaction?.memo_type === 'text' &&
      typeof p.transaction.memo === 'string' &&
      URL_IN_MEMO.test(p.transaction.memo),
  );
  if (spam.length > 0) {
    findings.push({
      ruleId: 'WALLET_RECEIVED_LINK_MEMOS',
      title: 'Received payments with links in the memo',
      severity: 'low',
      confidence: 'medium',
      kind: 'informational',
      category: 'phishing',
      description: `${spam.length} incoming payment(s) carry a memo containing a link or domain. Small payments with links are a common phishing technique on Stellar. This says nothing bad about the scanned account; it is a target.`,
      evidence: spam.slice(0, 5).map((p) => ({
        label: `Memo from ${String(p.from)}`,
        value: String(p.transaction?.memo),
        source: HZ,
      })),
      recommendation: 'Do not visit links received in transaction memos.',
    });
  }

  return findings;
}
