import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { Keypair } from '@stellar/stellar-sdk';
import { ADMIN_TOKEN, createTestApp } from './helpers.js';
import { ALICE, BOB, MALLORY, buildTx, pay } from '../fixtures/tx.js';
import { readFileSync } from 'node:fs';

let t: Awaited<ReturnType<typeof createTestApp>>;
beforeAll(async () => {
  t = await createTestApp();
});
afterAll(async () => t.close());
beforeEach(async () => {
  await t.reset();
  t.gateway.fail = false;
  t.gateway.accounts.clear();
  t.gateway.transactions.clear();
});

const FUTURE = Math.floor(Date.now() / 1000) + 3600;

const report = (identifier = MALLORY.publicKey()) => ({
  identifier,
  entityType: 'account',
  category: 'phishing',
  reason: 'Sent me a phishing link in a memo pretending to be support.',
  evidence: ['memo text: visit claim-xlm.xyz'],
});

async function seedThreat(
  identifier: string,
  verificationStatus: 'verified' | 'community_reported',
) {
  await t.db.threatRecord.create({
    data: {
      identifier,
      network: 'testnet',
      entityType: 'account',
      category: 'scam',
      description: 'test',
      evidence: ['e'],
      confidence: 'high',
      verificationStatus,
      source: 'test',
      isDemoData: true,
    },
  });
}

describe('health', () => {
  it('reports ok with network', async () => {
    const r = await t.agent().get('/api/v1/health');
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({
      status: 'ok',
      network: 'testnet',
      services: { database: { ok: true } },
    });
  });
  it('reports degraded (503) when Horizon is down', async () => {
    t.gateway.fail = true;
    const r = await t.agent().get('/api/v1/health');
    expect(r.status).toBe(503);
    expect(r.body.status).toBe('degraded');
  });
});

describe('POST /api/v1/transactions/scan', () => {
  it('validates input', async () => {
    expect((await t.agent().post('/api/v1/transactions/scan').send({})).status).toBe(400);
    const bad = await t.agent().post('/api/v1/transactions/scan').send({ xdr: 'not-xdr' });
    expect(bad.status).toBe(422);
    expect(bad.body.error.code).toBe('MALFORMED_XDR');
  });

  it('scans, stores and returns a report with a session cookie', async () => {
    t.gateway.accounts.set(BOB.publicKey(), {} as never);
    const a = t.agent();
    const r = await a
      .post('/api/v1/transactions/scan')
      .send({ xdr: buildTx([pay(BOB.publicKey())], { timeout: FUTURE }) });
    expect(r.status).toBe(200);
    expect(r.headers['set-cookie']?.[0]).toMatch(/ss_session=.*HttpOnly/);
    expect(r.body).toMatchObject({
      scanType: 'transaction',
      network: 'testnet',
      details: { status: 'unsubmitted' },
    });
    expect(r.body.id).toMatch(/^[0-9a-f-]{36}$/);
    expect(r.body.risk).toMatchObject({ status: 'scored', score: 100 });
  });

  it('flags a verified threat destination', async () => {
    await seedThreat(MALLORY.publicKey(), 'verified');
    const r = await t
      .agent()
      .post('/api/v1/transactions/scan')
      .send({ xdr: buildTx([pay(MALLORY.publicKey())], { timeout: FUTURE }) });
    expect(r.body.risk.score).toBeLessThanOrEqual(39);
    expect(r.body.findings[0]).toMatchObject({ ruleId: 'TX_VERIFIED_THREAT', kind: 'confirmed' });
  });

  it('still returns decoded results when Horizon is unavailable, and records the failed source', async () => {
    t.gateway.fail = true;
    const r = await t
      .agent()
      .post('/api/v1/transactions/scan')
      .send({ xdr: buildTx([pay(BOB.publicKey())], { timeout: FUTURE }) });
    expect(r.status).toBe(200);
    expect(r.body.dataSources.some((d: { ok: boolean }) => !d.ok)).toBe(true);
    expect(r.body.limitations.join(' ')).toMatch(/Horizon was unavailable/);
  });
});

describe('GET /api/v1/transactions/:hash', () => {
  it('404s for unknown hashes and 400s for invalid ones', async () => {
    expect((await t.agent().get(`/api/v1/transactions/${'a'.repeat(64)}`)).status).toBe(404);
    expect((await t.agent().get('/api/v1/transactions/xyz')).status).toBe(400);
  });
  it('503s (no fake success) when Horizon fails', async () => {
    t.gateway.fail = true;
    const r = await t.agent().get(`/api/v1/transactions/${'a'.repeat(64)}`);
    expect(r.status).toBe(503);
    expect(r.body.error.code).toBe('UPSTREAM_UNAVAILABLE');
  });
  it('scans an on-chain transaction and marks its status', async () => {
    const xdr = buildTx([pay(BOB.publicKey())], { sign: true });
    const hash = 'b'.repeat(64);
    t.gateway.transactions.set(hash, {
      hash,
      successful: true,
      ledger: 42,
      created_at: '2026-12-01T00:00:00Z',
      envelope_xdr: xdr,
    });
    const r = await t.agent().get(`/api/v1/transactions/${hash}`);
    expect(r.body.details).toMatchObject({
      status: 'on_chain',
      onChain: { successful: true, ledger: 42 },
    });
    // Expiry warnings do not apply to transactions already in the ledger.
    expect(r.body.findings.map((f: { ruleId: string }) => f.ruleId)).not.toContain('TX_NO_EXPIRY');
  });
});

describe('wallet scan', () => {
  it('rejects bad checksums', async () => {
    const addr = ALICE.publicKey();
    const broken = addr.slice(0, -1) + (addr.endsWith('A') ? 'B' : 'A');
    const r = await t.agent().get(`/api/v1/wallets/${broken}/scan`);
    expect(r.status).toBe(400);
  });
  it('is inconclusive for a non-existent account', async () => {
    const r = await t.agent().get(`/api/v1/wallets/${Keypair.random().publicKey()}/scan`);
    expect(r.status).toBe(200);
    expect(r.body.risk.status).toBe('inconclusive');
  });
  it('is inconclusive (not "safe") when Horizon fails', async () => {
    t.gateway.fail = true;
    const r = await t.agent().get(`/api/v1/wallets/${ALICE.publicKey()}/scan`);
    expect(r.body.risk.status).toBe('inconclusive');
    expect(r.body.dataSources[0].ok).toBe(false);
  });
  it('handles incomplete account data (no history)', async () => {
    t.gateway.accounts.set(ALICE.publicKey(), {
      account_id: ALICE.publicKey(),
      sequence: '1',
      subentry_count: 0,
      thresholds: { low_threshold: 0, med_threshold: 0, high_threshold: 0 },
      flags: {
        auth_required: false,
        auth_revocable: false,
        auth_immutable: false,
        auth_clawback_enabled: false,
      },
      balances: [],
      signers: [{ key: ALICE.publicKey(), weight: 1, type: 'ed25519_public_key' }],
    });
    const r = await t.agent().get(`/api/v1/wallets/${ALICE.publicKey()}/scan`);
    expect(r.body.risk).toMatchObject({ status: 'scored', score: 100 });
    expect(r.body.details.activity.operationsAnalyzed).toBe(0);
  });
});

describe('contract analysis', () => {
  it('rejects unsupported source with 422', async () => {
    const r = await t.agent().post('/api/v1/contracts/analyze').send({ source: 'def x(): pass' });
    expect(r.status).toBe(422);
    expect(r.body.error.code).toBe('UNSUPPORTED_SOURCE');
  });
  it('requires source or contract id', async () => {
    expect((await t.agent().post('/api/v1/contracts/analyze').send({})).status).toBe(400);
  });
  it('analyzes a vulnerable contract', async () => {
    const source = readFileSync(
      new URL('../fixtures/contracts/vulnerable.rs', import.meta.url),
      'utf8',
    );
    const r = await t.agent().post('/api/v1/contracts/analyze').send({ source });
    expect(r.status).toBe(200);
    expect(
      r.body.findings.some((f: { ruleId: string }) => f.ruleId === 'SOROBAN_UNPROTECTED_UPGRADE'),
    ).toBe(true);
  });
});

describe('reports & access control', () => {
  it("never exposes one user's report to another", async () => {
    const alice = t.agent();
    const mallory = t.agent();
    const r = await alice
      .post('/api/v1/transactions/scan')
      .send({ xdr: buildTx([pay(BOB.publicKey())], { timeout: FUTURE }) });
    expect((await alice.get(`/api/v1/reports/${r.body.id}`)).status).toBe(200);
    await mallory.get('/api/v1/dashboard/summary'); // give mallory a session
    expect((await mallory.get(`/api/v1/reports/${r.body.id}`)).status).toBe(404);
    expect((await mallory.get(`/api/v1/reports/${r.body.id}/export?format=md`)).status).toBe(404);
    expect((await mallory.get('/api/v1/reports')).body.total).toBe(0);
    expect((await alice.get('/api/v1/reports')).body.total).toBe(1);
  });

  it('filters by type and exports markdown', async () => {
    const a = t.agent();
    const tx = await a
      .post('/api/v1/transactions/scan')
      .send({ xdr: buildTx([pay(BOB.publicKey())], { timeout: FUTURE }) });
    await a.get(`/api/v1/wallets/${Keypair.random().publicKey()}/scan`);
    expect((await a.get('/api/v1/reports?scanType=wallet')).body.total).toBe(1);
    expect((await a.get('/api/v1/reports?classification=inconclusive')).body.total).toBe(1);
    const md = await a.get(`/api/v1/reports/${tx.body.id}/export?format=md`);
    expect(md.headers['content-type']).toMatch(/markdown/);
    expect(md.text).toContain('# Stellar Shield transaction report');
  });

  it('dashboard shows an empty state for a new user', async () => {
    const r = await t.agent().get('/api/v1/dashboard/summary');
    expect(r.body.totals.scans).toBe(0);
    expect(r.body.recentScans).toEqual([]);
  });

  it('dashboard aggregates stored scans', async () => {
    t.gateway.accounts.set(BOB.publicKey(), {} as never);
    const a = t.agent();
    await a.post('/api/v1/transactions/scan').send({ xdr: buildTx([pay(BOB.publicKey())]) });
    const r = await a.get('/api/v1/dashboard/summary');
    expect(r.body.totals).toMatchObject({ scans: 1, transactions: 1 });
    expect(r.body.findingsBySeverity.low).toBe(1); // TX_NO_EXPIRY
  });
});

describe('threat intelligence', () => {
  it('distinguishes the three classifications', async () => {
    await seedThreat(MALLORY.publicKey(), 'verified');
    await seedThreat(BOB.publicKey(), 'community_reported');
    const a = t.agent();
    expect((await a.get(`/api/v1/threats/${MALLORY.publicKey()}`)).body.status).toBe(
      'verified_threat',
    );
    expect((await a.get(`/api/v1/threats/${BOB.publicKey()}`)).body.status).toBe(
      'community_report',
    );
    const none = await a.get(`/api/v1/threats/${ALICE.publicKey()}`);
    expect(none.body.status).toBe('no_known_record');
    expect(none.body.disclaimer).toMatch(/not that the address is safe/);
  });

  it('accepts reports as pending, rejects duplicates and invalid input', async () => {
    const a = t.agent();
    const r1 = await a.post('/api/v1/threats/report').send(report());
    expect(r1.status).toBe(201);
    expect(r1.body.status).toBe('pending');
    expect((await a.post('/api/v1/threats/report').send(report())).status).toBe(409);
    expect(
      (await a.post('/api/v1/threats/report').send({ ...report(), reason: 'short' })).status,
    ).toBe(400);
    // Pending reports are not published as threat records.
    const lookup = await a.get(`/api/v1/threats/${MALLORY.publicKey()}`);
    expect(lookup.body).toMatchObject({ status: 'no_known_record', pendingReportCount: 1 });
  });

  it('moderation requires the admin token and publishes approved reports as community reports', async () => {
    await t.agent().post('/api/v1/threats/report').send(report());
    expect((await t.agent().get('/api/v1/admin/threat-reports')).status).toBe(401);
    const list = await t
      .agent()
      .get('/api/v1/admin/threat-reports')
      .set('authorization', `Bearer ${ADMIN_TOKEN}`);
    expect(list.body.items).toHaveLength(1);
    expect(list.body.items[0].reporterId).toBeUndefined();
    const id = list.body.items[0].id;
    const mod = await t
      .agent()
      .post(`/api/v1/admin/threat-reports/${id}/moderate`)
      .set('authorization', `Bearer ${ADMIN_TOKEN}`)
      .send({ decision: 'approve' });
    expect(mod.body.status).toBe('approved');
    expect((await t.agent().get(`/api/v1/threats/${MALLORY.publicKey()}`)).body.status).toBe(
      'community_report',
    );
  });
});

describe('rate limiting', () => {
  it('limits threat reports per client', async () => {
    const limited = await createTestApp({ rateLimit: true });
    try {
      const a = limited.agent();
      const codes: number[] = [];
      for (let i = 0; i < 6; i++) {
        const id = Keypair.random().publicKey();
        codes.push((await a.post('/api/v1/threats/report').send(report(id))).status);
      }
      expect(codes.slice(0, 5).every((c) => c === 201)).toBe(true);
      expect(codes[5]).toBe(429);
    } finally {
      await limited.close();
    }
  });
});
