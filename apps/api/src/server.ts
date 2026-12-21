import { loadEnv } from './config/env.js';
import { createPrisma } from './db/prisma.js';
import { buildApp } from './http/app.js';
import { ReportStore } from './services/report-store.js';
import { ThreatService } from './services/threat-service.js';
import { LiveStellarGateway } from './stellar/gateway.js';
import { resolveNetworkConfig } from './stellar/network.js';

const env = loadEnv();
const db = createPrisma(env.DATABASE_URL);
const gateway = new LiveStellarGateway(
  resolveNetworkConfig(env.STELLAR_NETWORK, {
    horizonUrl: env.HORIZON_URL,
    rpcUrl: env.STELLAR_RPC_URL,
  }),
  env.UPSTREAM_TIMEOUT_MS,
);
const threatService = new ThreatService(db);

const app = await buildApp(
  {
    db,
    gateway,
    threatService,
    threats: threatService,
    reports: new ReportStore(db),
    secureCookies: env.NODE_ENV === 'production',
    adminToken: env.ADMIN_API_TOKEN,
  },
  {
    corsOrigins: env.CORS_ORIGINS,
    sessionSecret: env.SESSION_SECRET,
    logger: { level: env.LOG_LEVEL, redact: ['req.headers.authorization', 'req.headers.cookie'] },
    trustProxy: env.NODE_ENV === 'production',
  },
);

const shutdown = async () => {
  await app.close();
  await db.$disconnect();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

await app.listen({ port: env.API_PORT, host: env.API_HOST });
app.log.info(
  `Stellar Shield API on ${env.STELLAR_NETWORK} — http://localhost:${env.API_PORT}/api/v1/health`,
);
