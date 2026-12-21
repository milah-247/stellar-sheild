import type { FastifyInstance, FastifyRequest } from 'fastify';
import { timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { moderateReportBodySchema, threatReportBodySchema } from '@stellar-shield/shared';
import type { AppContext } from '../context.js';
import { ApiError, parseInput } from '../errors.js';
import { getOrCreateUserId } from '../session.js';
import { validIdentifier } from '../validate.js';

function requireAdmin(ctx: AppContext, req: FastifyRequest) {
  if (!ctx.adminToken) throw new ApiError(404, 'NOT_FOUND', 'Route not found.');
  const header = req.headers.authorization ?? '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const a = Buffer.from(token);
  const b = Buffer.from(ctx.adminToken);
  if (a.length !== b.length || !timingSafeEqual(a, b))
    throw new ApiError(401, 'UNAUTHORIZED', 'Moderator token required.');
}

export async function threatRoutes(app: FastifyInstance, ctx: AppContext) {
  const network = ctx.gateway.config.network;

  app.get('/api/v1/threats', async (req) => {
    const q = parseInput(
      z.object({
        page: z.coerce.number().int().min(1).default(1),
        pageSize: z.coerce.number().int().min(1).max(100).default(20),
        status: z.enum(['verified', 'community_reported']).optional(),
      }),
      req.query,
    );
    return ctx.threatService.listRecords(network, q);
  });

  app.get<{ Params: { address: string } }>('/api/v1/threats/:address', async (req) => {
    return ctx.threatService.lookup(validIdentifier(req.params.address), network);
  });

  // Strict limits: reports are an abuse vector.
  app.post(
    '/api/v1/threats/report',
    { config: { rateLimit: { max: 5, timeWindow: '1 hour' } } },
    async (req, reply) => {
      const body = parseInput(threatReportBodySchema, req.body);
      body.identifier = validIdentifier(body.identifier);
      const userId = await getOrCreateUserId(ctx.db, req, reply, ctx.secureCookies);
      const created = await ctx.threatService.submitReport(userId, network, body);
      return reply.code(201).send({
        ...created,
        message:
          'Thank you. Your report is pending review and will not be shown publicly until a moderator approves it.',
      });
    },
  );

  app.get('/api/v1/admin/threat-reports', async (req) => {
    requireAdmin(ctx, req);
    return { items: await ctx.threatService.listPendingReports(network) };
  });

  app.post<{ Params: { id: string } }>('/api/v1/admin/threat-reports/:id/moderate', async (req) => {
    requireAdmin(ctx, req);
    const id = parseInput(z.uuid(), req.params.id);
    return ctx.threatService.moderate(id, parseInput(moderateReportBodySchema, req.body));
  });
}
