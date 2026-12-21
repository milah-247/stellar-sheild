import { HelpCircle } from 'lucide-react';
import {
  RISK_CLASSIFICATION_LABELS,
  SCORE_BANDS,
  type RiskAssessment,
  type RiskClassification,
  type Severity,
} from '@stellar-shield/shared';
import { SEVERITY_STYLES } from '../utils/format';
import { Pill, cx } from './ui';

export const CLASS_COLORS: Record<RiskClassification | 'inconclusive', string> = {
  low_observed_risk: '#34d399',
  moderate_observed_risk: '#fcd34d',
  elevated_observed_risk: '#fb923c',
  high_observed_risk: '#f87171',
  inconclusive: '#7d8db0',
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY_STYLES[severity];
  return (
    <Pill className={s.chip}>
      <span className={cx('size-1.5 rounded-full', s.dot)} aria-hidden />
      {s.label}
    </Pill>
  );
}

export function ClassificationBadge({
  risk,
}: {
  risk: { status: 'scored' | 'inconclusive'; classification?: RiskClassification | null };
}) {
  if (risk.status === 'inconclusive' || !risk.classification) {
    return <Pill className="bg-slate-500/10 text-slate-300 ring-slate-500/40">Inconclusive</Pill>;
  }
  const color = CLASS_COLORS[risk.classification];
  return (
    <Pill className="ring-current/40">
      <span style={{ color }}>{RISK_CLASSIFICATION_LABELS[risk.classification]}</span>
    </Pill>
  );
}

/** Semicircular score gauge. Renders an explicit inconclusive state instead of a number when data was insufficient. */
export function RiskGauge({ risk }: { risk: RiskAssessment }) {
  if (risk.status === 'inconclusive') {
    return (
      <div className="flex flex-col items-center text-center" aria-label="Inconclusive result">
        <div className="flex size-28 items-center justify-center rounded-full border-4 border-dashed border-ink-600">
          <HelpCircle className="size-10 text-ink-400" aria-hidden />
        </div>
        <p className="mt-3 text-sm font-semibold text-ink-100">Inconclusive</p>
        <p className="mt-1 max-w-xs text-xs text-ink-400">{risk.reason}</p>
      </div>
    );
  }
  const color = CLASS_COLORS[risk.classification];
  const r = 52;
  const circumference = Math.PI * r;
  const filled = (risk.score / 100) * circumference;
  return (
    <div
      className="flex flex-col items-center"
      role="img"
      aria-label={`Score ${risk.score} out of 100, ${RISK_CLASSIFICATION_LABELS[risk.classification]}`}
    >
      <svg viewBox="0 0 128 72" className="w-44">
        <path
          d="M 12 64 A 52 52 0 0 1 116 64"
          fill="none"
          stroke="var(--color-ink-700)"
          strokeWidth="10"
          strokeLinecap="round"
        />
        <path
          d="M 12 64 A 52 52 0 0 1 116 64"
          fill="none"
          stroke={color}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={`${filled} ${circumference}`}
        />
        <text
          x="64"
          y="58"
          textAnchor="middle"
          className="fill-ink-100"
          style={{ fontSize: 26, fontWeight: 700 }}
        >
          {risk.score}
        </text>
      </svg>
      <p className="mt-1 text-sm font-semibold" style={{ color }}>
        {RISK_CLASSIFICATION_LABELS[risk.classification]}
      </p>
      <p className="mt-0.5 text-[11px] text-ink-400">
        Observed indicators only · not a safety guarantee
      </p>
    </div>
  );
}

export function ScoreLegend() {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-ink-400">
      {SCORE_BANDS.map((b) => (
        <li key={b.classification} className="flex items-center gap-1.5">
          <span
            className="size-2 rounded-full"
            style={{ background: CLASS_COLORS[b.classification] }}
            aria-hidden
          />
          {b.min}–{b.max} {RISK_CLASSIFICATION_LABELS[b.classification]}
        </li>
      ))}
    </ul>
  );
}
