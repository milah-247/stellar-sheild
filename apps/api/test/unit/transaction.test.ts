import { describe, expect, it } from 'vitest';
import type { ThreatRecordDto } from '@stellar-shield/shared';
import { decodeTransaction, XdrInputError } from '../../src/security/transaction/decode.js';
import { evaluateTransactionRules } from '../../src/security/transaction/rules.js';
import { StaticThreatLookup } from '../../src/security/threats/types.js';
import {
  ALICE,
  Asset,
  BOB,
  ISSUER,
  MALLORY,
  Operation,
  PASSPHRASE,
  buildTx,
  pay,
} from '../fixtures/tx.js';

const NOW = 1_800_000_000;

function threat(identifier: string, verified: boolean): ThreatRecordDto {
  return {
    id: 't1',
    identifier,
    entityType: 'account',
    category: 'scam',
    description: 'Test record',
    evidence: ['test evidence'],
    confidence: 'high',
    verificationStatus: verified ? 'verified' : 'community_reported',
    source: 'unit-test',
    network: 'testnet',
    isDemoData: true,
    createdAt: new Date(0).toISOString(),
    lastReviewedAt: null,
  };
}

async function run(
  xdrStr: string,
  records: ThreatRecordDto[] = [],
  destinationExists = new Map<string, boolean>(),
) {
  const decoded = decodeTransaction(xdrStr, PASSPHRASE);
  const threats = await new StaticThreatLookup(records).lookupMany(
    [...decoded.accounts, ...decoded.contracts],
    'testnet',
  );
  return {
    decoded,
    findings: evaluateTransactionRules({
      decoded,
      network: 'testnet',
      threats,
      destinationExists,
      now: NOW,
    }),
  };
}
const ids = (fs: { ruleId: string }[]) => fs.map((f) => f.ruleId);

describe('XDR validation', () => {
  it('rejects non-base64 input', () => {
    expect(() => decodeTransaction('not xdr!!', PASSPHRASE)).toThrow(XdrInputError);
  });
  it('rejects base64 that is not a transaction envelope', () => {
    try {
      decodeTransaction('AAAAAQAAAAE=', PASSPHRASE);
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(XdrInputError);
      expect((e as XdrInputError).code).toBe('MALFORMED_XDR');
    }
  });
  it('rejects a truncated envelope', () => {
    const x = buildTx([pay(BOB.publicKey())]);
    expect(() => decodeTransaction(x.slice(0, 40), PASSPHRASE)).toThrow(XdrInputError);
  });
});

describe('decoding', () => {
  it('decodes a simple payment accurately', async () => {
    const { decoded } = await run(
      buildTx([pay(BOB.publicKey(), '12.5')], { timeout: NOW + 300, sign: true }),
    );
    const d = decoded.details;
    expect(d.sourceAccount).toBe(ALICE.publicKey());
    expect(d.envelopeType).toBe('transaction');
    expect(d.sequence).toBe('101');
    expect(d.feeStroops).toBe('100');
    expect(d.signatureCount).toBe(1);
    expect(d.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(d.operations).toHaveLength(1);
    expect(d.operations[0]).toMatchObject({
      type: 'payment',
      sourceAccount: ALICE.publicKey(),
      destinations: [BOB.publicKey()],
      assets: ['native'],
      fields: { amount: '12.5000000', asset: 'native' },
    });
  });

  it('decodes fee-bump envelopes', async () => {
    const inner = (await import('@stellar/stellar-sdk')).TransactionBuilder.fromXDR(
      buildTx([pay(BOB.publicKey())], { timeout: NOW + 60, sign: true }),
      PASSPHRASE,
    );
    const { TransactionBuilder } = await import('@stellar/stellar-sdk');
    const fb = TransactionBuilder.buildFeeBumpTransaction(BOB, '1000', inner as never, PASSPHRASE);
    const { decoded } = await run(fb.toXDR());
    expect(decoded.details.envelopeType).toBe('fee_bump');
    expect(decoded.details.feeBump?.feeSource).toBe(BOB.publicKey());
    expect(decoded.details.operations[0]?.type).toBe('payment');
  });
});

describe('transaction rules', () => {
  it('benign payment with expiry produces no risk findings', async () => {
    const { findings } = await run(buildTx([pay(BOB.publicKey())], { timeout: NOW + 300 }));
    expect(findings).toEqual([]);
  });

  it('flags a verified threat destination as confirmed critical', async () => {
    const { findings } = await run(buildTx([pay(MALLORY.publicKey())], { timeout: NOW + 300 }), [
      threat(MALLORY.publicKey(), true),
    ]);
    const f = findings.find((x) => x.ruleId === 'TX_VERIFIED_THREAT');
    expect(f).toMatchObject({ severity: 'critical', kind: 'confirmed' });
    expect(f?.evidence.some((e) => e.value === MALLORY.publicKey())).toBe(true);
  });

  it('labels community reports as unverified, low-confidence potential findings', async () => {
    const { findings } = await run(buildTx([pay(MALLORY.publicKey())], { timeout: NOW + 300 }), [
      threat(MALLORY.publicKey(), false),
    ]);
    const f = findings.find((x) => x.ruleId === 'TX_COMMUNITY_REPORT');
    expect(f).toMatchObject({ kind: 'potential', confidence: 'low' });
    expect(f?.description).toMatch(/not been verified/);
  });

  it('detects the account takeover pattern (add signer + disable master)', async () => {
    const x = buildTx(
      [
        Operation.setOptions({ signer: { ed25519PublicKey: MALLORY.publicKey(), weight: 10 } }),
        Operation.setOptions({ masterWeight: 0 }),
      ],
      { timeout: NOW + 300 },
    );
    const { findings } = await run(x);
    expect(ids(findings)).toEqual(
      expect.arrayContaining([
        'TX_ADDS_SIGNER',
        'TX_DISABLES_MASTER_KEY',
        'TX_ACCOUNT_TAKEOVER_PATTERN',
      ]),
    );
  });

  it('flags account merge', async () => {
    const { findings } = await run(
      buildTx([Operation.accountMerge({ destination: BOB.publicKey() })], { timeout: NOW + 300 }),
    );
    expect(ids(findings)).toContain('TX_ACCOUNT_MERGE');
  });

  it('flags operations that act on another account', async () => {
    const x = buildTx(
      [
        Operation.payment({
          destination: MALLORY.publicKey(),
          asset: Asset.native(),
          amount: '1',
          source: BOB.publicKey(),
        }),
      ],
      { timeout: NOW + 300 },
    );
    const { findings } = await run(x);
    expect(ids(findings)).toContain('TX_OPERATION_ON_OTHER_ACCOUNT');
  });

  it('flags transactions with no expiry, and expired ones separately', async () => {
    expect(ids((await run(buildTx([pay(BOB.publicKey())]))).findings)).toContain('TX_NO_EXPIRY');
    expect(
      ids((await run(buildTx([pay(BOB.publicKey())], { timeout: NOW - 10 }))).findings),
    ).toContain('TX_EXPIRED');
  });

  it('flags a trustline to a lookalike USDC', async () => {
    const fake = new Asset('USDC', ISSUER.publicKey());
    const { findings } = await run(
      buildTx([Operation.changeTrust({ asset: fake })], { timeout: NOW + 300 }),
    );
    const f = findings.find((x) => x.ruleId === 'TX_LOOKALIKE_ASSET');
    expect(f?.severity).toBe('high');
  });

  it('does not flag the genuine testnet USDC', async () => {
    const real = new Asset('USDC', 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5');
    const { findings } = await run(
      buildTx([Operation.changeTrust({ asset: real })], { timeout: NOW + 300 }),
    );
    expect(ids(findings)).not.toContain('TX_LOOKALIKE_ASSET');
  });

  it('reports payments to non-existent accounts only when Horizon says so', async () => {
    const x = buildTx([pay(BOB.publicKey())], { timeout: NOW + 300 });
    expect(ids((await run(x, [], new Map([[BOB.publicKey(), false]]))).findings)).toContain(
      'TX_DESTINATION_NOT_FOUND',
    );
    expect(ids((await run(x, [], new Map([[BOB.publicKey(), true]]))).findings)).not.toContain(
      'TX_DESTINATION_NOT_FOUND',
    );
  });

  it('flags very high fees', async () => {
    const { findings } = await run(
      buildTx([pay(BOB.publicKey())], { timeout: NOW + 300, fee: '50000000' }),
    );
    expect(ids(findings)).toContain('TX_HIGH_FEE');
  });

  it('flags funds movement combined with control changes', async () => {
    const x = buildTx(
      [
        pay(MALLORY.publicKey()),
        Operation.setOptions({ signer: { ed25519PublicKey: MALLORY.publicKey(), weight: 1 } }),
      ],
      { timeout: NOW + 300 },
    );
    expect(ids((await run(x)).findings)).toContain('TX_UNUSUAL_COMBINATION');
  });
});
