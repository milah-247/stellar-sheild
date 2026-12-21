import type {
  DataSource,
  Finding,
  ScanReport,
  ScanType,
  StellarNetwork,
} from '@stellar-shield/shared';
import { SCANNER_VERSION } from '../version.js';
import { assessRisk, sortFindings } from './scoring.js';

export interface BuildReportInput<T> {
  scanType: ScanType;
  subject: string;
  network: StellarNetwork;
  findings: Finding[];
  details: T;
  dataSources: DataSource[];
  limitations: string[];
  baseRecommendations?: string[];
  insufficientData?: string | null;
  now?: Date;
}

/** Assembles a ScanReport: sorts findings, scores them, and de-duplicates recommendations. */
export function buildReport<T>(input: BuildReportInput<T>): ScanReport<T> {
  const findings = sortFindings(input.findings);
  const recs = new Set<string>();
  for (const f of findings)
    if (f.recommendation && f.severity !== 'informational') recs.add(f.recommendation);
  for (const r of input.baseRecommendations ?? []) recs.add(r);

  return {
    id: null,
    scanType: input.scanType,
    subject: input.subject,
    network: input.network,
    createdAt: (input.now ?? new Date()).toISOString(),
    scannerVersion: SCANNER_VERSION,
    risk: assessRisk({ findings, insufficientData: input.insufficientData }),
    findings,
    recommendations: [...recs],
    dataSources: input.dataSources,
    limitations: input.limitations,
    details: input.details,
  };
}

export function source(name: string, ok: boolean, extra: Partial<DataSource> = {}): DataSource {
  return { name, ok, fetchedAt: new Date().toISOString(), ...extra };
}
