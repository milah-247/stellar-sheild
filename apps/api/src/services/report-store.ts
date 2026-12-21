import type {
  Finding,
  Paginated,
  ReportListQuery,
  ReportSummary,
  RiskClassification,
  ScanReport,
  StellarNetwork,
} from '@stellar-shield/shared';
import { RISK_CLASSIFICATION_LABELS } from '@stellar-shield/shared';
import type { Db } from '../db/prisma.js';
import type { Prisma, Scan } from '../generated/prisma/client.js';
import { highestSeverity } from '../security/scoring.js';

function summaryOf(s: Scan): ReportSummary {
  return {
    id: s.id,
    scanType: s.scanType,
    subject: s.subject,
    network: s.network,
    createdAt: s.createdAt.toISOString(),
    riskStatus: s.riskStatus,
    score: s.score,
    classification: (s.classification as RiskClassification | null) ?? null,
    findingCount: s.findingCount,
    highestSeverity: s.highestSeverity,
  };
}

export class ReportStore {
  constructor(private readonly db: Db) {}

  /** Persists a report for the given user and returns it with its id. */
  async save<T>(userId: string, report: ScanReport<T>): Promise<ScanReport<T>> {
    const risk = report.risk;
    const scan = await this.db.scan.create({
      data: {
        userId,
        scanType: report.scanType,
        subject: report.subject,
        network: report.network,
        riskStatus: risk.status,
        score: risk.status === 'scored' ? risk.score : null,
        classification: risk.status === 'scored' ? risk.classification : null,
        highestSeverity: highestSeverity(report.findings),
        findingCount: report.findings.length,
        scannerVersion: report.scannerVersion,
        scoringVersion: risk.scoringVersion,
        report: {} as Prisma.InputJsonValue,
        findings: {
          create: report.findings.map((f: Finding) => ({
            ruleId: f.ruleId,
            title: f.title,
            severity: f.severity,
            confidence: f.confidence,
            kind: f.kind,
            category: f.category,
          })),
        },
      },
    });
    const saved = { ...report, id: scan.id, createdAt: scan.createdAt.toISOString() };
    await this.db.scan.update({
      where: { id: scan.id },
      data: { report: saved as unknown as Prisma.InputJsonValue },
    });
    return saved;
  }

  async list(userId: string, q: ReportListQuery): Promise<Paginated<ReportSummary>> {
    const where: Prisma.ScanWhereInput = {
      userId,
      ...(q.scanType ? { scanType: q.scanType } : {}),
      ...(q.classification === 'inconclusive'
        ? { riskStatus: 'inconclusive' }
        : q.classification
          ? { classification: q.classification }
          : {}),
    };
    const [items, total] = await Promise.all([
      this.db.scan.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        skip: (q.page - 1) * q.pageSize,
        take: q.pageSize,
      }),
      this.db.scan.count({ where }),
    ]);
    return { items: items.map(summaryOf), page: q.page, pageSize: q.pageSize, total };
  }

  /** Returns the report only if it belongs to the user; otherwise null (callers answer 404, not 403, to avoid leaking existence). */
  async get(userId: string, id: string): Promise<ScanReport | null> {
    const scan = await this.db.scan.findFirst({ where: { id, userId } });
    return scan ? (scan.report as unknown as ScanReport) : null;
  }

  async recent(userId: string, take: number) {
    return (
      await this.db.scan.findMany({ where: { userId }, orderBy: { createdAt: 'desc' }, take })
    ).map(summaryOf);
  }

  async aggregate(userId: string, network: StellarNetwork) {
    const [byType, byClass, inconclusive, bySeverity] = await Promise.all([
      this.db.scan.groupBy({
        by: ['scanType'],
        where: { userId, network },
        _count: { _all: true },
      }),
      this.db.scan.groupBy({
        by: ['classification'],
        where: { userId, network, riskStatus: 'scored' },
        _count: { _all: true },
      }),
      this.db.scan.count({ where: { userId, network, riskStatus: 'inconclusive' } }),
      this.db.securityFinding.groupBy({
        by: ['severity'],
        where: { scan: { userId, network } },
        _count: { _all: true },
      }),
    ]);
    return { byType, byClass, inconclusive, bySeverity };
  }
}

/** Markdown export of a stored report. */
export function reportToMarkdown(r: ScanReport): string {
  const lines: string[] = [];
  lines.push(`# Stellar Shield ${r.scanType} report`, '');
  lines.push(`- **Subject:** \`${r.subject}\``);
  lines.push(`- **Network:** ${r.network}`);
  lines.push(`- **Generated:** ${r.createdAt}`);
  lines.push(`- **Scanner:** ${r.scannerVersion} · **Scoring:** ${r.risk.scoringVersion}`);
  if (r.risk.status === 'scored') {
    lines.push(
      `- **Score:** ${r.risk.score}/100 — ${RISK_CLASSIFICATION_LABELS[r.risk.classification]}`,
    );
    lines.push('', `> ${r.risk.explanation}`);
  } else {
    lines.push(`- **Result:** Inconclusive — ${r.risk.reason}`);
  }
  lines.push('', `## Findings (${r.findings.length})`, '');
  if (r.findings.length === 0) lines.push('No findings from the implemented rules.');
  for (const f of r.findings) {
    lines.push(`### [${f.severity.toUpperCase()}] ${f.title}`, '');
    lines.push(`*${f.kind}, ${f.confidence} confidence · rule \`${f.ruleId}\`*`, '');
    lines.push(f.description, '');
    if (f.location)
      lines.push(`Location: \`${f.location.functionName ?? ''}\` line ${f.location.line}`, '');
    if (f.snippet) lines.push('```rust', f.snippet, '```', '');
    for (const e of f.evidence)
      lines.push(`- ${e.label}: \`${e.value}\`${e.source ? ` (${e.source})` : ''}`);
    if (f.impact) lines.push('', `**Impact:** ${f.impact}`);
    if (f.recommendation) lines.push('', `**Recommendation:** ${f.recommendation}`);
    lines.push('');
  }
  if (r.recommendations.length) {
    lines.push('## Recommendations', '', ...r.recommendations.map((x) => `- ${x}`), '');
  }
  lines.push(
    '## Data sources',
    '',
    ...r.dataSources.map(
      (d) =>
        `- ${d.name}: ${d.ok ? 'ok' : 'FAILED'}${d.note ? ` — ${d.note}` : ''} (${d.fetchedAt})`,
    ),
    '',
  );
  lines.push('## Limitations', '', ...r.limitations.map((x) => `- ${x}`), '');
  lines.push(
    '---',
    'This report reflects observed indicators only and is not a guarantee of safety or a formal audit.',
  );
  return lines.join('\n');
}
