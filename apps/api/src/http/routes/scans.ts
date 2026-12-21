import type { FastifyInstance } from 'fastify';
import {
  analyzeContractBodySchema,
  scanTransactionBodySchema,
  txHashSchema,
  verifyAssetBodySchema,
} from '@stellar-shield/shared';
import { analyzeContract } from '../../security/contract/analyzer.js';
import { scanAsset } from '../../security/asset/scanner.js';
import { scanTransactionHash, scanTransactionXdr } from '../../security/transaction/scanner.js';
import { scanWallet } from '../../security/wallet/scanner.js';
import type { AppContext } from '../context.js';
import { parseInput } from '../errors.js';
import { getOrCreateUserId } from '../session.js';
import { validAccountId, validContractId } from '../validate.js';

export async function scanRoutes(app: FastifyInstance, ctx: AppContext) {
  const deps = { gateway: ctx.gateway, threats: ctx.threats, now: ctx.now };
  const scanLimit = { config: { rateLimit: { max: 30, timeWindow: '1 minute' } } };

  app.post('/api/v1/transactions/scan', scanLimit, async (req, reply) => {
    const { xdr } = parseInput(scanTransactionBodySchema, req.body);
    const userId = await getOrCreateUserId(ctx.db, req, reply, ctx.secureCookies);
    return ctx.reports.save(userId, await scanTransactionXdr(xdr, deps));
  });

  app.get<{ Params: { hash: string } }>(
    '/api/v1/transactions/:hash',
    scanLimit,
    async (req, reply) => {
      const hash = parseInput(txHashSchema, req.params.hash);
      const userId = await getOrCreateUserId(ctx.db, req, reply, ctx.secureCookies);
      return ctx.reports.save(userId, await scanTransactionHash(hash, deps));
    },
  );

  app.get<{ Params: { address: string } }>(
    '/api/v1/wallets/:address/scan',
    scanLimit,
    async (req, reply) => {
      const address = validAccountId(req.params.address);
      const userId = await getOrCreateUserId(ctx.db, req, reply, ctx.secureCookies);
      return ctx.reports.save(userId, await scanWallet(address, deps));
    },
  );

  /** Raw public account data, without analysis (not stored). */
  app.get<{ Params: { address: string } }>('/api/v1/wallets/:address', async (req, reply) => {
    const address = validAccountId(req.params.address);
    const account = await ctx.gateway.getAccount(address);
    if (!account)
      return reply.code(404).send({
        error: {
          code: 'ACCOUNT_NOT_FOUND',
          message: `Account does not exist on ${ctx.gateway.config.network}.`,
        },
      });
    return {
      address,
      network: ctx.gateway.config.network,
      sequence: account.sequence,
      homeDomain: account.home_domain ?? null,
      balances: account.balances,
      signers: account.signers,
      thresholds: account.thresholds,
      flags: account.flags,
      fetchedAt: new Date().toISOString(),
    };
  });

  app.post('/api/v1/assets/verify', scanLimit, async (req, reply) => {
    const body = parseInput(verifyAssetBodySchema, req.body);
    const issuer = validAccountId(body.issuer, 'issuer');
    const userId = await getOrCreateUserId(ctx.db, req, reply, ctx.secureCookies);
    return ctx.reports.save(userId, await scanAsset(body.code, issuer, deps));
  });

  app.post(
    '/api/v1/contracts/analyze',
    { config: { rateLimit: { max: 20, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const body = parseInput(analyzeContractBodySchema, req.body);
      const contractId = body.contractId ? validContractId(body.contractId) : undefined;
      const userId = await getOrCreateUserId(ctx.db, req, reply, ctx.secureCookies);
      return ctx.reports.save(
        userId,
        await analyzeContract({ source: body.source, contractId }, deps),
      );
    },
  );
}
