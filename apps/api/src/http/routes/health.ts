import type { FastifyInstance } from 'fastify';
import type { HealthStatus } from '@stellar-shield/shared';
import { APP_VERSION } from '../../version.js';
import type { AppContext } from '../context.js';

export async function healthRoutes(app: FastifyInstance, ctx: AppContext) {
  app.get('/api/v1/health', async (_req, reply) => {
    const dbStart = Date.now();
    const database = await ctx.db.$queryRaw`SELECT 1`
      .then(() => ({ ok: true, latencyMs: Date.now() - dbStart }))
      .catch(() => ({ ok: false, error: 'Database unreachable' }));
    const [horizon, rpc] = await Promise.all([ctx.gateway.pingHorizon(), ctx.gateway.pingRpc()]);
    const cfg = ctx.gateway.config;
    const body: HealthStatus = {
      status: database.ok && horizon.ok ? 'ok' : 'degraded',
      version: APP_VERSION,
      network: cfg.network,
      checkedAt: new Date().toISOString(),
      services: {
        database,
        horizon: { ...horizon, url: cfg.horizonUrl },
        rpc: { ...rpc, url: cfg.rpcUrl ?? '(not configured)' },
      },
    };
    return reply.code(body.status === 'ok' ? 200 : 503).send(body);
  });
}
