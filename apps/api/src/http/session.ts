import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Db } from '../db/prisma.js';

export const SESSION_COOKIE = 'ss_session';
const ONE_YEAR = 60 * 60 * 24 * 365;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Anonymous sessions: a signed, httpOnly cookie holding a random user id.
 * No personal data is collected. Scans and reports are scoped to this id, so
 * one browser cannot read another's reports.
 */
export async function getOrCreateUserId(
  db: Db,
  req: FastifyRequest,
  reply: FastifyReply,
  secure: boolean,
): Promise<string> {
  const raw = req.cookies[SESSION_COOKIE];
  if (raw) {
    const un = req.unsignCookie(raw);
    if (un.valid && un.value && UUID.test(un.value)) {
      const user = await db.user.findUnique({ where: { id: un.value }, select: { id: true } });
      if (user) return user.id;
    }
  }
  const user = await db.user.create({ data: {} });
  reply.setCookie(SESSION_COOKIE, user.id, {
    signed: true,
    httpOnly: true,
    sameSite: 'lax',
    secure,
    path: '/',
    maxAge: ONE_YEAR,
  });
  return user.id;
}

/** Reads the user id without creating one (for read-only endpoints). */
export function peekUserId(req: FastifyRequest): string | null {
  const raw = req.cookies[SESSION_COOKIE];
  if (!raw) return null;
  const un = req.unsignCookie(raw);
  return un.valid && un.value && UUID.test(un.value) ? un.value : null;
}
