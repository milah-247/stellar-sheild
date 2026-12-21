import type { RiskClassification } from './domain.js';

/** PRD §8.6 bands. Kept in shared so the UI can render the legend from the same source. */
export const SCORE_BANDS: Array<{ min: number; max: number; classification: RiskClassification }> =
  [
    { min: 80, max: 100, classification: 'low_observed_risk' },
    { min: 60, max: 79, classification: 'moderate_observed_risk' },
    { min: 40, max: 59, classification: 'elevated_observed_risk' },
    { min: 0, max: 39, classification: 'high_observed_risk' },
  ];

export function classifyScore(score: number): RiskClassification {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const band = SCORE_BANDS.find((b) => clamped >= b.min && clamped <= b.max);
  // SCORE_BANDS covers 0–100 completely, so band is always defined.
  return band!.classification;
}
