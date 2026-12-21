import type { Evidence, Finding } from '@stellar-shield/shared';
import type { ThreatMatch } from './types.js';

/**
 * Converts a threat-intelligence match into a finding. Verified records are
 * "confirmed"; community reports are explicitly "potential" with low
 * confidence, and their wording never asserts that the entity is a scam.
 */
export function threatMatchFinding(
  match: ThreatMatch,
  opts: { ruleIdPrefix: string; role: string; extraEvidence?: Evidence[]; recommendation?: string },
): Finding {
  const r = match.record;
  const demo = r.isDemoData ? ' [DEMO TEST DATA]' : '';
  const evidence: Evidence[] = [
    { label: opts.role, value: match.identifier, source: 'Request input' },
    {
      label: 'Threat record',
      value: `${r.category} — ${r.description}${demo}`,
      source: `Stellar Shield threat intelligence (${r.source})`,
    },
    ...r.evidence
      .slice(0, 3)
      .map((e) => ({ label: 'Record evidence', value: e, source: r.source })),
    ...(opts.extraEvidence ?? []),
  ];

  if (match.status === 'verified_threat') {
    return {
      ruleId: `${opts.ruleIdPrefix}_VERIFIED_THREAT`,
      title: `${opts.role} is a verified threat${demo}`,
      severity: 'critical',
      confidence: r.confidence,
      kind: 'confirmed',
      category: 'threat_intelligence',
      description: `${opts.role} ${match.identifier} matches a verified threat record (category: ${r.category}).`,
      evidence,
      impact: 'Interacting with this entity may result in loss of funds or account compromise.',
      recommendation:
        opts.recommendation ??
        'Do not proceed. Verify the counterparty through an independent, trusted channel.',
    };
  }
  return {
    ruleId: `${opts.ruleIdPrefix}_COMMUNITY_REPORT`,
    title: `${opts.role} has an unverified community report${demo}`,
    severity: 'medium',
    confidence: 'low',
    kind: 'potential',
    category: 'threat_intelligence',
    description: `${opts.role} ${match.identifier} has been reported by the community (category: ${r.category}). This report has not been verified and is not proof of malicious activity.`,
    evidence,
    impact: 'If the report is accurate, interacting with this entity could be risky.',
    recommendation:
      opts.recommendation ??
      'Treat with caution. Confirm the counterparty independently before sending funds.',
  };
}
