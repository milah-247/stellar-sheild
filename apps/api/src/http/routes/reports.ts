import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { reportListQuerySchema } from '@stellar-shield/shared';
import { dashboardSummary } from '../../services/dashboard.js';
import { reportToMarkdown } from '../../services/report-store.js';
import type { AppContext } from '../context.js';
import { ApiError, parseInput } from '../errors.js';
import { getOrCreateUserId, peekUserId } from '../session.js';

export async function reportRoutes(app: FastifyInstance, ctx: AppContext) {
  app.get('/api/v1/reports', async (req, reply) => {
    const q = parseInput(reportListQuerySchema, req.query);
    const userId = await getOrCreateUserId(ctx.db, req, reply, ctx.secureCookies);
    return ctx.reports.list(userId, q);
  });

  app.get<{ Params: { id: string } }>('/api/v1/reports/:id', async (req) => {
    const id = parseInput(z.uuid('Invalid report id.'), req.params.id);
    const userId = peekUserId(req);
    const report = userId ? await ctx.reports.get(userId, id) : null;
    if (!report) throw new ApiError(404, 'REPORT_NOT_FOUND', 'Report not found.');
    return report;
  });

  app.get<{ Params: { id: string } }>('/api/v1/reports/:id/export', async (req, reply) => {
    const id = parseInput(z.uuid('Invalid report id.'), req.params.id);
    const { format } = parseInput(
      z.object({ format: z.enum(['json', 'md']).default('json') }),
      req.query,
    );
    const userId = peekUserId(req);
    const report = userId ? await ctx.reports.get(userId, id) : null;
    if (!report) throw new ApiError(404, 'REPORT_NOT_FOUND', 'Report not found.');
    const name = `stellar-shield-${report.scanType}-${id.slice(0, 8)}`;
    if (format === 'md') {
      return reply
        .header('content-type', 'text/markdown; charset=utf-8')
        .header('content-disposition', `attachment; filename="${name}.md"`)
        .send(reportToMarkdown(report));
    }
    return reply.header('content-disposition', `attachment; filename="${name}.json"`).send(report);
  });

  app.get('/api/v1/dashboard/summary', async (req, reply) => {
    const userId = await getOrCreateUserId(ctx.db, req, reply, ctx.secureCookies);
    return dashboardSummary(ctx.db, ctx.reports, userId, ctx.gateway.config.network);
  });
}
