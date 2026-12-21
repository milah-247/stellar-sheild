import type {
  ModerateReportBody,
  StellarNetwork,
  ThreatLookupResult,
  ThreatRecordDto,
  ThreatReportBody,
} from '@stellar-shield/shared';
import type { Db } from '../db/prisma.js';
import type { ThreatRecord } from '../generated/prisma/client.js';
import { Prisma } from '../generated/prisma/client.js';
import type { ThreatLookup, ThreatMatch } from '../security/threats/types.js';

export const THREAT_DISCLAIMER =
  'Community reports are unverified and are not proof of malicious activity. "No Known Threat Record" means only that Stellar Shield has no record — not that the address is safe.';

export function toThreatDto(r: ThreatRecord): ThreatRecordDto {
  return {
    id: r.id,
    identifier: r.identifier,
    entityType: r.entityType,
    category: r.category,
    description: r.description,
    evidence: r.evidence,
    confidence: r.confidence,
    verificationStatus: r.verificationStatus,
    source: r.source,
    network: r.network,
    isDemoData: r.isDemoData,
    createdAt: r.createdAt.toISOString(),
    lastReviewedAt: r.lastReviewedAt?.toISOString() ?? null,
  };
}

export class DuplicateReportError extends Error {}
export class NotFoundError extends Error {}

export class ThreatService implements ThreatLookup {
  constructor(private readonly db: Db) {}

  async lookupMany(
    identifiers: string[],
    network: StellarNetwork,
  ): Promise<Map<string, ThreatMatch>> {
    const out = new Map<string, ThreatMatch>();
    if (identifiers.length === 0) return out;
    const records = await this.db.threatRecord.findMany({
      where: { network, identifier: { in: [...new Set(identifiers)] } },
    });
    for (const r of records) {
      out.set(r.identifier, {
        identifier: r.identifier,
        status: r.verificationStatus === 'verified' ? 'verified_threat' : 'community_report',
        record: toThreatDto(r),
      });
    }
    return out;
  }

  async lookup(identifier: string, network: StellarNetwork): Promise<ThreatLookupResult> {
    const [records, pendingReportCount] = await Promise.all([
      this.db.threatRecord.findMany({ where: { network, identifier } }),
      this.db.threatReport.count({ where: { network, identifier, status: 'pending' } }),
    ]);
    const status = records.some((r) => r.verificationStatus === 'verified')
      ? 'verified_threat'
      : records.length > 0
        ? 'community_report'
        : 'no_known_record';
    return {
      identifier,
      network,
      status,
      records: records.map(toThreatDto),
      pendingReportCount,
      checkedAt: new Date().toISOString(),
      disclaimer: THREAT_DISCLAIMER,
    };
  }

  async listRecords(
    network: StellarNetwork,
    opts: { page: number; pageSize: number; status?: 'verified' | 'community_reported' },
  ) {
    const where = { network, ...(opts.status ? { verificationStatus: opts.status } : {}) };
    const [items, total] = await Promise.all([
      this.db.threatRecord.findMany({
        where,
        orderBy: { updatedAt: 'desc' },
        skip: (opts.page - 1) * opts.pageSize,
        take: opts.pageSize,
      }),
      this.db.threatRecord.count({ where }),
    ]);
    return { items: items.map(toThreatDto), page: opts.page, pageSize: opts.pageSize, total };
  }

  /** Stores a community report as pending. One report per reporter per address (duplicate protection). */
  async submitReport(reporterId: string, network: StellarNetwork, body: ThreatReportBody) {
    try {
      const r = await this.db.threatReport.create({
        data: {
          reporterId,
          network,
          identifier: body.identifier,
          entityType: body.entityType,
          category: body.category,
          reason: body.reason,
          evidence: body.evidence,
        },
      });
      return { id: r.id, status: r.status, createdAt: r.createdAt.toISOString() };
    } catch (err) {
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') {
        throw new DuplicateReportError(
          'You have already reported this address. Your earlier report is being reviewed.',
        );
      }
      throw err;
    }
  }

  /** Moderation queue. Reporter identity is not included. */
  async listPendingReports(network: StellarNetwork) {
    const reports = await this.db.threatReport.findMany({
      where: { network, status: 'pending' },
      orderBy: { createdAt: 'asc' },
      take: 100,
    });
    return reports.map(({ reporterId: _omit, ...r }) => ({
      ...r,
      createdAt: r.createdAt.toISOString(),
      reviewedAt: r.reviewedAt?.toISOString() ?? null,
    }));
  }

  async moderate(reportId: string, body: ModerateReportBody) {
    const report = await this.db.threatReport.findUnique({ where: { id: reportId } });
    if (!report) throw new NotFoundError('Report not found.');
    const now = new Date();
    if (body.decision === 'reject') {
      await this.db.threatReport.update({
        where: { id: reportId },
        data: { status: 'rejected', reviewedAt: now, moderationNote: body.note },
      });
      return { status: 'rejected' as const, threatRecordId: null };
    }
    const record = await this.db.$transaction(async (tx) => {
      const existing = await tx.threatRecord.findUnique({
        where: { network_identifier: { network: report.network, identifier: report.identifier } },
      });
      const evidence = [...new Set([...(existing?.evidence ?? []), ...report.evidence])].slice(
        0,
        50,
      );
      const rec = existing
        ? await tx.threatRecord.update({
            where: { id: existing.id },
            data: {
              evidence,
              confidence: body.confidence,
              // Never downgrade a verified record through a community report.
              verificationStatus:
                existing.verificationStatus === 'verified' ? 'verified' : body.verificationStatus,
              lastReviewedAt: now,
            },
          })
        : await tx.threatRecord.create({
            data: {
              identifier: report.identifier,
              network: report.network,
              entityType: report.entityType,
              category: report.category,
              description: report.reason,
              evidence,
              confidence: body.confidence,
              verificationStatus: body.verificationStatus,
              source:
                body.verificationStatus === 'verified'
                  ? 'Stellar Shield moderation'
                  : 'Community report (moderated)',
              lastReviewedAt: now,
            },
          });
      await tx.threatReport.update({
        where: { id: reportId },
        data: {
          status: 'approved',
          reviewedAt: now,
          moderationNote: body.note,
          threatRecordId: rec.id,
        },
      });
      return rec;
    });
    return { status: 'approved' as const, threatRecordId: record.id };
  }
}
