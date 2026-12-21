import supertest from 'supertest';
import { createPrisma } from '../../src/db/prisma.js';
import { buildApp } from '../../src/http/app.js';
import { ReportStore } from '../../src/services/report-store.js';
import { ThreatService } from '../../src/services/threat-service.js';
import {
  UpstreamError,
  type ContractOnChainInfo,
  type HorizonAccount,
  type HorizonAsset,
  type HorizonOperation,
  type HorizonPayment,
  type HorizonTransaction,
  type PingResult,
  type StellarGateway,
} from '../../src/stellar/gateway.js';
import { resolveNetworkConfig } from '../../src/stellar/network.js';

/** A controllable stand-in for Horizon/RPC. `fail` makes every call throw like an outage. */
export class FakeGateway implements StellarGateway {
  config = resolveNetworkConfig('testnet');
  accounts = new Map<string, HorizonAccount>();
  operations = new Map<string, HorizonOperation[]>();
  transactions = new Map<string, HorizonTransaction>();
  fail = false;

  private check() {
    if (this.fail) throw new UpstreamError('horizon', 'Horizon timed out.');
  }
  async getAccount(id: string) {
    this.check();
    return this.accounts.get(id) ?? null;
  }
  async getRecentOperations(id: string) {
    this.check();
    return this.operations.get(id) ?? [];
  }
  async getRecentPayments(): Promise<HorizonPayment[]> {
    this.check();
    return [];
  }
  async getTransaction(hash: string) {
    this.check();
    return this.transactions.get(hash) ?? null;
  }
  async getAsset(): Promise<HorizonAsset | null> {
    this.check();
    return null;
  }
  async resolveToml(): Promise<Record<string, unknown>> {
    this.check();
    return {};
  }
  async getContractInfo(): Promise<ContractOnChainInfo | null> {
    this.check();
    return null;
  }
  async pingHorizon(): Promise<PingResult> {
    return this.fail ? { ok: false, error: 'down' } : { ok: true, latestLedger: 1 };
  }
  async pingRpc(): Promise<PingResult> {
    return { ok: true, latestLedger: 1 };
  }
}

import { config } from 'dotenv';

export function testDatabaseUrl(): string {
  config({ path: '../../.env', quiet: true });
  if (process.env.TEST_DATABASE_URL) return process.env.TEST_DATABASE_URL;
  const u = new URL(process.env.DATABASE_URL!);
  u.pathname = `${u.pathname.replace(/^\//, '')}_test`;
  return u.toString();
}

export const ADMIN_TOKEN = 'test-admin-token-0123456789';

export async function createTestApp(opts: { rateLimit?: boolean } = {}) {
  const db = createPrisma(testDatabaseUrl());
  const gateway = new FakeGateway();
  const threatService = new ThreatService(db);
  const app = await buildApp(
    {
      db,
      gateway,
      threatService,
      threats: threatService,
      reports: new ReportStore(db),
      secureCookies: false,
      adminToken: ADMIN_TOKEN,
    },
    {
      corsOrigins: ['http://localhost:5173'],
      sessionSecret: 'x'.repeat(40),
      disableRateLimit: !opts.rateLimit,
    },
  );
  await app.ready();
  const reset = async () => {
    await db.$executeRawUnsafe(
      'TRUNCATE "SecurityFinding","Scan","ThreatReport","ThreatRecord","SecurityAlert","MonitoredAddress","UserPreferences","User" CASCADE',
    );
  };
  return {
    app,
    db,
    gateway,
    reset,
    /** A cookie-keeping client: one agent = one anonymous user. */
    agent: () => supertest.agent(app.server),
    close: async () => {
      await app.close();
      await db.$disconnect();
    },
  };
}
