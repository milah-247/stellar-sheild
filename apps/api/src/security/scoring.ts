import {
  RISK_CLASSIFICATION_LABELS,
  classifyScore,
  type Confidence,
  type Finding,
  type RiskAssessment,
  type ScoreContribution,
  type Severity,
} from '@stellar-shield/shared';

/**
 * Stellar Shield scoring methodology v1 (documented in docs/scoring.md).
 *
 *   deduction(finding) = round(SEVERITY_WEIGHT[severity] × CONFIDENCE_FACTOR[confidence])
 *   score              = clamp(100 − Σ deductions, 0, 100)
 *
 * Caps (applied after the sum):
 *   - any CONFIRMED critical finding caps the score at 39 (High observed risk)
 *   - any CONFIRMED high finding caps the score at 59 (Elevated observed risk)
 *
 * If the scanner could not gather the data a score depends on, the result is
 * "inconclusive" with a reason — never a number.
 *
 * The score measures observed indicators only. 100 does not mean "safe".
 */
export const SCORING_VERSION = 'scoring-v1';

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 45,
  high: 25,
  medium: 12,
  low: 4,
  informational: 0,
};

export const CONFIDENCE_FACTOR: Record<Confidence, number> = {
  high: 1,
  medium: 0.6,
  low: 0.3,
};

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'informational'];

export function deductionFor(f: Pick<Finding, 'severity' | 'confidence'>): number {
  return Math.round(SEVERITY_WEIGHT[f.severity] * CONFIDENCE_FACTOR[f.confidence]);
}

export interface ScoreInput {
  findings: Finding[];
  /** Set when required data could not be obtained. Produces an inconclusive result. */
  insufficientData?: string | null;
}

export function assessRisk({ findings, insufficientData }: ScoreInput): RiskAssessment {
  if (insufficientData) {
    return { status: 'inconclusive', scoringVersion: SCORING_VERSION, reason: insufficientData };
  }

  const contributions: ScoreContribution[] = findings
    .map((f) => ({
      ruleId: f.ruleId,
      title: f.title,
      severity: f.severity,
      confidence: f.confidence,
      deduction: deductionFor(f),
    }))
    .filter((c) => c.deduction > 0)
    .sort((a, b) => b.deduction - a.deduction);

  const total = contributions.reduce((sum, c) => sum + c.deduction, 0);
  let score = Math.max(0, Math.min(100, 100 - total));
  const caps: string[] = [];

  if (findings.some((f) => f.kind === 'confirmed' && f.severity === 'critical') && score > 39) {
    score = 39;
    caps.push('A confirmed critical finding caps the score at 39.');
  } else if (findings.some((f) => f.kind === 'confirmed' && f.severity === 'high') && score > 59) {
    score = 59;
    caps.push('A confirmed high-severity finding caps the score at 59.');
  }

  const classification = classifyScore(score);
  const explanation =
    contributions.length === 0
      ? 'No risk indicators supported by the implemented rules were observed. This is not a guarantee of safety: Stellar Shield can only detect the patterns it checks for.'
      : `${contributions.length} finding${contributions.length === 1 ? '' : 's'} reduced the score by ${total} point${total === 1 ? '' : 's'} in total. ${RISK_CLASSIFICATION_LABELS[classification]} reflects observed indicators only, not a guarantee.`;

  return {
    status: 'scored',
    score,
    classification,
    scoringVersion: SCORING_VERSION,
    contributions,
    explanation,
    caps,
  };
}

export function highestSeverity(findings: Finding[]): Severity | null {
  for (const s of SEVERITY_ORDER) if (findings.some((f) => f.severity === s)) return s;
  return null;
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      deductionFor(b) - deductionFor(a),
  );
}
