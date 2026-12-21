import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyServerOptions } from 'fastify';
import type { AppContext } from './context.js';
import { registerErrorHandling } from './errors.js';
import { healthRoutes } from './routes/health.js';
import { reportRoutes } from './routes/reports.js';
import { scanRoutes } from './routes/scans.js';
import { threatRoutes } from './routes/threats.js';

export interface AppOptions {
  corsOrigins: string[];
  sessionSecret: string;
  logger?: FastifyServerOptions['logger'];
  /** Disable rate limiting (tests only). */
  disableRateLimit?: boolean;
  trustProxy?: boolean;
}

/** 512 KiB: comfortably above the largest allowed input (200k chars of contract source). */
export const BODY_LIMIT = 512 * 1024;

export async function buildApp(ctx: AppContext, opts: AppOptions) {
  const app = Fastify({
    logger: opts.logger ?? false,
    bodyLimit: BODY_LIMIT,
    trustProxy: opts.trustProxy ?? false,
  });

  registerErrorHandling(app);
  await app.register(helmet, { contentSecurityPolicy: false });
  await app.register(cors, {
    origin: opts.corsOrigins,
    credentials: true,
    methods: ['GET', 'POST'],
  });
  await app.register(cookie, { secret: opts.sessionSecret });
  if (!opts.disableRateLimit) {
    await app.register(rateLimit, { global: true, max: 120, timeWindow: '1 minute' });
  }

  await app.register(async (scope) => {
    await healthRoutes(scope, ctx);
    await scanRoutes(scope, ctx);
    await threatRoutes(scope, ctx);
    await reportRoutes(scope, ctx);
  });

  return app;
}
