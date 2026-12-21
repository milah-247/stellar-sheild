import { describe, expect, it } from 'vitest';
import type { Finding } from '@stellar-shield/shared';
import { classifyScore } from '@stellar-shield/shared';
import { assessRisk, deductionFor, SCORING_VERSION } from '../../src/security/scoring.js';

const f = (
  severity: Finding['severity'],
  confidence: Finding['confidence'],
  kind: Finding['kind'] = 'potential',
): Finding => ({
  ruleId: `R_${severity}_${confidence}`,
  title: 't',
  severity,
  confidence,
  kind,
  category: 'c',
  description: 'd',
  evidence: [],
});

describe('score bands (PRD §8.6)', () => {
  it.each([
    [100, 'low_observed_risk'],
    [80, 'low_observed_risk'],
    [79, 'moderate_observed_risk'],
    [60, 'moderate_observed_risk'],
    [59, 'elevated_observed_risk'],
    [40, 'elevated_observed_risk'],
    [39, 'high_observed_risk'],
    [0, 'high_observed_risk'],
  ])('%i → %s', (score, cls) => expect(classifyScore(score)).toBe(cls));
});

describe('assessRisk', () => {
  it('is deterministic', () => {
    const findings = [f('high', 'medium'), f('low', 'high')];
    expect(assessRisk({ findings })).toEqual(assessRisk({ findings }));
  });

  it('returns inconclusive (no number) when data is insufficient', () => {
    const r = assessRisk({
      findings: [f('high', 'high')],
      insufficientData: 'Horizon unavailable',
    });
    expect(r).toEqual({
      status: 'inconclusive',
      scoringVersion: SCORING_VERSION,
      reason: 'Horizon unavailable',
    });
  });

  it('scores 100 with no findings and says it is not a guarantee', () => {
    const r = assessRisk({ findings: [] });
    expect(r.status === 'scored' && r.score).toBe(100);
    expect(r.status === 'scored' && r.explanation).toMatch(/not a guarantee/);
  });

  it('informational findings do not change the score', () => {
    const r = assessRisk({ findings: [f('informational', 'high', 'informational')] });
    expect(r.status === 'scored' && r.score).toBe(100);
  });

  it('applies weights × confidence', () => {
    expect(deductionFor(f('critical', 'high'))).toBe(45);
    expect(deductionFor(f('high', 'medium'))).toBe(15);
    expect(deductionFor(f('medium', 'low'))).toBe(4);
    const r = assessRisk({ findings: [f('high', 'medium'), f('medium', 'low')] });
    expect(r.status === 'scored' && r.score).toBe(81);
  });

  it('caps the score at 39 for a confirmed critical finding', () => {
    const r = assessRisk({ findings: [f('critical', 'low', 'confirmed')] });
    expect(r.status === 'scored' && r.score).toBe(39);
    expect(r.status === 'scored' && r.caps.length).toBe(1);
  });

  it('caps at 59 for a confirmed high finding', () => {
    const r = assessRisk({ findings: [f('high', 'low', 'confirmed')] });
    expect(r.status === 'scored' && r.score).toBe(59);
  });

  it('never goes below 0', () => {
    const r = assessRisk({ findings: Array.from({ length: 5 }, () => f('critical', 'high')) });
    expect(r.status === 'scored' && r.score).toBe(0);
  });

  it('lists contributions sorted by deduction', () => {
    const r = assessRisk({ findings: [f('low', 'high'), f('critical', 'high')] });
    expect(r.status === 'scored' && r.contributions.map((c) => c.deduction)).toEqual([45, 4]);
  });
});
