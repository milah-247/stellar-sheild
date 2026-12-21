import { describe, expect, it } from 'vitest';
import type { ThreatRecordDto } from '@stellar-shield/shared';
import { evaluateWalletRules, extractInteractions } from '../../src/security/wallet/rules.js';
import type { ThreatMatch } from '../../src/security/threats/types.js';
import type {
  HorizonAccount,
  HorizonOperation,
  HorizonPayment,
} from '../../src/stellar/gateway.js';
import { ALICE, BOB, MALLORY } from '../fixtures/tx.js';

const A = ALICE.publicKey();
const B = BOB.publicKey();
const M = MALLORY.publicKey();

const account = (over: Partial<HorizonAccount> = {}): HorizonAccount => ({
  account_id: A,
  sequence: '1',
  subentry_count: 0,
  thresholds: { low_threshold: 0, med_threshold: 0, high_threshold: 0 },
  flags: {
    auth_required: false,
    auth_revocable: false,
    auth_immutable: false,
    auth_clawback_enabled: false,
  },
  balances: [{ asset_type: 'native', balance: '100' }],
  signers: [{ key: A, weight: 1, type: 'ed25519_public_key' }],
  ...over,
});

let n = 0;
const op = (o: Partial<HorizonOperation>): HorizonOperation => ({
  id: String(++n),
  type: 'payment',
  created_at: '2026-12-01T00:00:00Z',
  transaction_hash: 'a'.repeat(64),
  transaction_successful: true,
  source_account: A,
  ...o,
});

const match = (id: string, verified: boolean): ThreatMatch => ({
  identifier: id,
  status: verified ? 'verified_threat' : 'community_report',
  record: {
    id: 'x',
    identifier: id,
    entityType: 'account',
    category: 'scam',
    description: 'test',
    evidence: [],
    confidence: 'high',
    verificationStatus: verified ? 'verified' : 'community_reported',
    source: 't',
    network: 'testnet',
    isDemoData: true,
    createdAt: '',
    lastReviewedAt: null,
  } satisfies ThreatRecordDto,
});

function run(opts: {
  ops?: HorizonOperation[];
  payments?: HorizonPayment[];
  threats?: ThreatMatch[];
  acct?: HorizonAccount;
}) {
  const ops = opts.ops ?? [];
  return evaluateWalletRules({
    address: A,
    network: 'testnet',
    account: opts.acct ?? account(),
    operations: ops,
    payments: opts.payments ?? [],
    interactions: extractInteractions(A, ops),
    threats: new Map((opts.threats ?? []).map((t) => [t.identifier, t])),
  });
}
const ids = (fs: { ruleId: string }[]) => fs.map((f) => f.ruleId);

describe('wallet rules', () => {
  it('a new, quiet wallet produces no findings (low activity is not suspicious)', () => {
    expect(run({})).toEqual([]);
  });

  it('extracts counterparties in both directions', () => {
    const i = extractInteractions(A, [
      op({ from: A, to: B }),
      op({ from: M, to: A }),
      op({ type: 'create_account', funder: B, account: A }),
    ]);
    expect(i.map((x) => [x.counterparty, x.direction])).toEqual([
      [B, 'sent'],
      [M, 'received'],
      [B, 'received'],
    ]);
  });

  it('flags sending to a verified threat as high/confirmed', () => {
    const fs = run({ ops: [op({ from: A, to: M })], threats: [match(M, true)] });
    const f = fs.find((x) => x.ruleId === 'WALLET_INTERACTED_WITH_VERIFIED_THREAT');
    expect(f).toMatchObject({ severity: 'high', kind: 'confirmed' });
  });

  it('community-reported counterparties are low severity and potential', () => {
    const fs = run({ ops: [op({ from: M, to: A })], threats: [match(M, false)] });
    expect(fs.find((x) => x.ruleId === 'WALLET_INTERACTED_WITH_REPORTED_ADDRESS')).toMatchObject({
      severity: 'low',
      kind: 'potential',
    });
  });

  it('ignores interactions with unflagged counterparties', () => {
    expect(run({ ops: [op({ from: A, to: B }), op({ from: A, to: M })] })).toEqual([]);
  });

  it('detects a recently added signer', () => {
    const fs = run({ ops: [op({ type: 'set_options', signer_key: M, signer_weight: 1 })] });
    expect(ids(fs)).toContain('WALLET_RECENT_SIGNER_ADDED');
  });

  it('describes extra signers and disabled master key as informational', () => {
    const fs = run({
      acct: account({
        signers: [
          { key: A, weight: 0, type: 'ed25519_public_key' },
          { key: B, weight: 1, type: 'ed25519_public_key' },
        ],
      }),
    });
    expect(ids(fs)).toEqual(
      expect.arrayContaining(['WALLET_ADDITIONAL_SIGNERS', 'WALLET_MASTER_KEY_DISABLED']),
    );
    expect(fs.every((f) => f.severity === 'informational')).toBe(true);
  });

  it('detects link-spam memos in incoming payments', () => {
    const p = {
      ...op({ from: M, to: A }),
      transaction: { memo: 'Claim your airdrop at free-xlm.xyz', memo_type: 'text' },
    } as HorizonPayment;
    expect(ids(run({ payments: [p] }))).toContain('WALLET_RECEIVED_LINK_MEMOS');
    const benign = {
      ...op({ from: M, to: A }),
      transaction: { memo: 'invoice 42', memo_type: 'text' },
    } as HorizonPayment;
    expect(ids(run({ payments: [benign] }))).not.toContain('WALLET_RECEIVED_LINK_MEMOS');
  });

  it('flags trustlines to lookalike assets', () => {
    const fs = run({
      acct: account({
        balances: [
          { asset_type: 'credit_alphanum4', asset_code: 'USDC', asset_issuer: M, balance: '5' },
        ],
      }),
    });
    expect(ids(fs)).toContain('WALLET_HOLDS_LOOKALIKE_ASSET');
  });
});
