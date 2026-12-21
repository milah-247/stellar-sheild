/**
 * Core domain types shared by the API and the web app.
 *
 * Everything the security engine produces is expressed with these types so the
 * UI can render evidence, confidence and limitations consistently.
 */

export const NETWORKS = ['testnet', 'mainnet'] as const;
export type StellarNetwork = (typeof NETWORKS)[number];

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CONFIDENCES = ['high', 'medium', 'low'] as const;
export type Confidence = (typeof CONFIDENCES)[number];

/**
 * confirmed     – the evidence directly shows the issue (e.g. a verified threat record match).
 * potential     – a weakness or risk pattern that may or may not be exploitable / malicious.
 * informational – context the user should know; not a risk on its own.
 */
export const FINDING_KINDS = ['confirmed', 'potential', 'informational'] as const;
export type FindingKind = (typeof FINDING_KINDS)[number];

export const SCAN_TYPES = ['transaction', 'wallet', 'asset', 'contract'] as const;
export type ScanType = (typeof SCAN_TYPES)[number];

export interface Evidence {
  /** Short label, e.g. "Destination account" */
  label: string;
  /** The observed value, e.g. an address, operation index, or code snippet */
  value: string;
  /** Where the evidence came from, e.g. "Transaction XDR", "Horizon", "Threat intelligence" */
  source?: string;
  /** Optional link to independently verify the evidence */
  url?: string;
}

export interface CodeLocation {
  functionName?: string;
  line: number;
  column?: number;
  endLine?: number;
}

export interface Finding {
  /** Stable rule identifier, e.g. "TX_VERIFIED_THREAT_DESTINATION" */
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  kind: FindingKind;
  category: string;
  /** Plain-language explanation of what was observed */
  description: string;
  evidence: Evidence[];
  impact?: string;
  recommendation?: string;
  location?: CodeLocation;
  /** Source excerpt for contract findings */
  snippet?: string;
}

export const RISK_CLASSIFICATIONS = [
  'low_observed_risk',
  'moderate_observed_risk',
  'elevated_observed_risk',
  'high_observed_risk',
] as const;
export type RiskClassification = (typeof RISK_CLASSIFICATIONS)[number];

export const RISK_CLASSIFICATION_LABELS: Record<RiskClassification, string> = {
  low_observed_risk: 'Low observed risk',
  moderate_observed_risk: 'Moderate observed risk',
  elevated_observed_risk: 'Elevated observed risk',
  high_observed_risk: 'High observed risk',
};

export interface ScoreContribution {
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  deduction: number;
}

export type RiskAssessment =
  | {
      status: 'scored';
      score: number;
      classification: RiskClassification;
      scoringVersion: string;
      contributions: ScoreContribution[];
      /** Why the score is what it is, in one or two sentences */
      explanation: string;
      /** Applied caps, e.g. "A verified threat match caps the score at 39" */
      caps: string[];
    }
  | {
      status: 'inconclusive';
      scoringVersion: string;
      reason: string;
    };

export interface DataSource {
  name: string;
  url?: string;
  fetchedAt: string;
  ok: boolean;
  note?: string;
}

export interface ScanReport<TDetails = unknown> {
  id: string | null;
  scanType: ScanType;
  subject: string;
  network: StellarNetwork;
  createdAt: string;
  scannerVersion: string;
  risk: RiskAssessment;
  findings: Finding[];
  recommendations: string[];
  dataSources: DataSource[];
  limitations: string[];
  details: TDetails;
}

/* ---------------- Threat intelligence ---------------- */

export const THREAT_ENTITY_TYPES = ['account', 'asset_issuer', 'contract', 'domain'] as const;
export type ThreatEntityType = (typeof THREAT_ENTITY_TYPES)[number];

export const THREAT_CATEGORIES = [
  'scam',
  'phishing',
  'impersonation',
  'malicious_contract',
  'drainer',
  'spam',
  'other',
] as const;
export type ThreatCategory = (typeof THREAT_CATEGORIES)[number];

export const VERIFICATION_STATUSES = ['verified', 'community_reported'] as const;
export type VerificationStatus = (typeof VERIFICATION_STATUSES)[number];

/** The three user-facing classifications required by the PRD. */
export type ThreatLookupStatus = 'verified_threat' | 'community_report' | 'no_known_record';

export const THREAT_LOOKUP_LABELS: Record<ThreatLookupStatus, string> = {
  verified_threat: 'Verified Threat',
  community_report: 'Community Report',
  no_known_record: 'No Known Threat Record',
};

export interface ThreatRecordDto {
  id: string;
  identifier: string;
  entityType: ThreatEntityType;
  category: ThreatCategory;
  description: string;
  evidence: string[];
  confidence: Confidence;
  verificationStatus: VerificationStatus;
  source: string;
  network: StellarNetwork;
  isDemoData: boolean;
  createdAt: string;
  lastReviewedAt: string | null;
}

export interface ThreatLookupResult {
  identifier: string;
  network: StellarNetwork;
  status: ThreatLookupStatus;
  records: ThreatRecordDto[];
  /** Count of community reports still awaiting moderation (details are not exposed). */
  pendingReportCount: number;
  checkedAt: string;
  disclaimer: string;
}

export const REPORT_MODERATION_STATUSES = ['pending', 'approved', 'rejected'] as const;
export type ReportModerationStatus = (typeof REPORT_MODERATION_STATUSES)[number];

/* ---------------- API envelopes ---------------- */

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}

export interface Paginated<T> {
  items: T[];
  page: number;
  pageSize: number;
  total: number;
}

export interface ReportSummary {
  id: string;
  scanType: ScanType;
  subject: string;
  network: StellarNetwork;
  createdAt: string;
  riskStatus: 'scored' | 'inconclusive';
  score: number | null;
  classification: RiskClassification | null;
  findingCount: number;
  highestSeverity: Severity | null;
}

export interface DashboardSummary {
  network: StellarNetwork;
  totals: {
    scans: number;
    transactions: number;
    wallets: number;
    assets: number;
    contracts: number;
    findings: number;
  };
  findingsBySeverity: Record<Severity, number>;
  riskDistribution: Record<RiskClassification | 'inconclusive', number>;
  recentScans: ReportSummary[];
  threatIntel: { verifiedRecords: number; communityRecords: number; pendingReports: number };
}

export interface HealthStatus {
  status: 'ok' | 'degraded';
  version: string;
  network: StellarNetwork;
  checkedAt: string;
  services: {
    database: { ok: boolean; latencyMs?: number; error?: string };
    horizon: {
      ok: boolean;
      url: string;
      latencyMs?: number;
      latestLedger?: number;
      error?: string;
    };
    rpc: { ok: boolean; url: string; latencyMs?: number; latestLedger?: number; error?: string };
  };
}
