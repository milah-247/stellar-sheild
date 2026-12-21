import type { FastifyError, FastifyInstance } from 'fastify';
import { ZodError, type z } from 'zod';
import type { ApiErrorBody } from '@stellar-shield/shared';
import { UnsupportedSourceError } from '../security/contract/analyzer.js';
import { XdrInputError } from '../security/transaction/decode.js';
import { TransactionNotFoundError } from '../security/transaction/scanner.js';
import { DuplicateReportError, NotFoundError } from '../services/threat-service.js';
import { UpstreamError } from '../stellar/gateway.js';

export class ApiError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
  }
}

/** Parses input with a Zod schema; failures become a 400 with field-level details. */
export function parseInput<S extends z.ZodType>(schema: S, data: unknown): z.infer<S> {
  const r = schema.safeParse(data);
  if (!r.success) {
    throw new ApiError(
      400,
      'VALIDATION_ERROR',
      r.error.issues[0]?.message ?? 'Invalid input.',
      r.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    );
  }
  return r.data;
}

const body = (code: string, message: string, details?: unknown): ApiErrorBody => ({
  error: { code, message, ...(details !== undefined ? { details } : {}) },
});

export function registerErrorHandling(app: FastifyInstance) {
  app.setNotFoundHandler((_req, reply) =>
    reply.code(404).send(body('NOT_FOUND', 'Route not found.')),
  );

  app.setErrorHandler((err: FastifyError | Error, req, reply) => {
    if (err instanceof ApiError)
      return reply.code(err.statusCode).send(body(err.code, err.message, err.details));
    if (err instanceof ZodError)
      return reply.code(400).send(body('VALIDATION_ERROR', 'Invalid input.'));
    if (err instanceof XdrInputError) return reply.code(422).send(body(err.code, err.message));
    if (err instanceof UnsupportedSourceError)
      return reply.code(422).send(body('UNSUPPORTED_SOURCE', err.message));
    if (err instanceof TransactionNotFoundError)
      return reply.code(404).send(body('TRANSACTION_NOT_FOUND', err.message));
    if (err instanceof DuplicateReportError)
      return reply.code(409).send(body('DUPLICATE_REPORT', err.message));
    if (err instanceof NotFoundError) return reply.code(404).send(body('NOT_FOUND', err.message));
    if (err instanceof UpstreamError) {
      req.log.warn({ service: err.service, msg: err.message }, 'upstream failure');
      return reply
        .code(503)
        .send(
          body(
            'UPSTREAM_UNAVAILABLE',
            `A Stellar data source is unavailable (${err.service}). No result was produced; please retry.`,
          ),
        );
    }
    const fe = err as FastifyError;
    if (fe.statusCode === 429)
      return reply.code(429).send(body('RATE_LIMITED', 'Too many requests. Please slow down.'));
    if (fe.statusCode === 413 || fe.code === 'FST_ERR_CTP_BODY_TOO_LARGE')
      return reply.code(413).send(body('PAYLOAD_TOO_LARGE', 'Request body is too large.'));
    if (fe.statusCode && fe.statusCode >= 400 && fe.statusCode < 500) {
      return reply
        .code(fe.statusCode)
        .send(body('BAD_REQUEST', 'The request could not be processed.'));
    }
    req.log.error({ err }, 'unhandled error');
    return reply.code(500).send(body('INTERNAL_ERROR', 'An unexpected error occurred.'));
  });
}
