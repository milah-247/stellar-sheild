import {
  RISK_CLASSIFICATIONS,
  SEVERITIES,
  type DashboardSummary,
  type StellarNetwork,
} from '@stellar-shield/shared';
import type { Db } from '../db/prisma.js';
import type { ReportStore } from './report-store.js';

export async function dashboardSummary(
  db: Db,
  store: ReportStore,
  userId: string,
  network: StellarNetwork,
): Promise<DashboardSummary> {
  const [agg, recentScans, verifiedRecords, communityRecords, pendingReports] = await Promise.all([
    store.aggregate(userId, network),
    store.recent(userId, 8),
    db.threatRecord.count({ where: { network, verificationStatus: 'verified' } }),
    db.threatRecord.count({ where: { network, verificationStatus: 'community_reported' } }),
    db.threatReport.count({ where: { network, status: 'pending' } }),
  ]);
  const typeCount = (t: string) => agg.byType.find((x) => x.scanType === t)?._count._all ?? 0;
  const findingsBySeverity = Object.fromEntries(
    SEVERITIES.map((s) => [s, agg.bySeverity.find((x) => x.severity === s)?._count._all ?? 0]),
  ) as DashboardSummary['findingsBySeverity'];
  const riskDistribution = {
    ...Object.fromEntries(
      RISK_CLASSIFICATIONS.map((c) => [
        c,
        agg.byClass.find((x) => x.classification === c)?._count._all ?? 0,
      ]),
    ),
    inconclusive: agg.inconclusive,
  } as DashboardSummary['riskDistribution'];

  return {
    network,
    totals: {
      scans: agg.byType.reduce((n, x) => n + x._count._all, 0),
      transactions: typeCount('transaction'),
      wallets: typeCount('wallet'),
      assets: typeCount('asset'),
      contracts: typeCount('contract'),
      findings: Object.values(findingsBySeverity).reduce((a, b) => a + b, 0),
    },
    findingsBySeverity,
    riskDistribution,
    recentScans,
    threatIntel: { verifiedRecords, communityRecords, pendingReports },
  };
}
