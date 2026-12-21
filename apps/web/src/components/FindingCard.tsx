import { ChevronDown, ExternalLink } from 'lucide-react';
import { useState } from 'react';
import type { Finding } from '@stellar-shield/shared';
import { SeverityBadge } from './risk';
import { Pill, RichText, cx } from './ui';

const KIND_LABEL: Record<Finding['kind'], { label: string; cls: string; title: string }> = {
  confirmed: {
    label: 'Confirmed',
    cls: 'bg-red-500/10 text-red-200 ring-red-500/30',
    title: 'The evidence directly shows this issue.',
  },
  potential: {
    label: 'Potential',
    cls: 'bg-amber-500/10 text-amber-100 ring-amber-500/30',
    title: 'A risk pattern that may or may not be malicious or exploitable in context.',
  },
  informational: {
    label: 'Informational',
    cls: 'bg-slate-500/10 text-slate-300 ring-slate-500/30',
    title: 'Context to be aware of; not a risk on its own.',
  },
};

export function FindingCard({
  finding,
  defaultOpen = false,
}: {
  finding: Finding;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const kind = KIND_LABEL[finding.kind];
  const id = `finding-${finding.ruleId}-${finding.location?.line ?? ''}-${finding.title.length}`;
  return (
    <article className="rounded-lg border border-ink-700/70 bg-ink-850/60">
      <button
        type="button"
        className="flex w-full items-start gap-3 px-4 py-3 text-left"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
      >
        <div className="flex min-w-0 flex-1 flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <Pill className={kind.cls}>
              <span title={kind.title}>{kind.label}</span>
            </Pill>
            <span className="text-[11px] text-ink-400">{finding.confidence} confidence</span>
          </div>
          <h3 className="break-anywhere text-sm font-medium text-ink-100">{finding.title}</h3>
        </div>
        <ChevronDown
          className={cx(
            'mt-1 size-4 shrink-0 text-ink-400 transition-transform',
            open && 'rotate-180',
          )}
          aria-hidden
        />
      </button>
      {open && (
        <div id={id} className="space-y-3 border-t border-ink-700/60 px-4 py-3 text-sm">
          <p className="break-anywhere text-ink-300">
            <RichText text={finding.description} />
          </p>
          {finding.location && (
            <p className="text-xs text-ink-400">
              Location:{' '}
              <span className="mono text-ink-200">{finding.location.functionName ?? '—'}</span>,
              line {finding.location.line}
            </p>
          )}
          {finding.snippet && (
            <pre className="mono overflow-x-auto rounded-md bg-ink-950 p-3 text-xs leading-relaxed text-ink-200">
              {finding.snippet}
            </pre>
          )}
          {finding.evidence.length > 0 && (
            <div>
              <p className="mb-1.5 text-xs font-medium tracking-wide text-ink-400 uppercase">
                Evidence
              </p>
              <ul className="space-y-1.5">
                {finding.evidence.map((e, i) => (
                  <li key={i} className="rounded-md bg-ink-950/60 px-3 py-2">
                    <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs text-ink-400">
                      <span>{e.label}</span>
                      {e.source && <span className="text-[11px]">{e.source}</span>}
                    </div>
                    <div className="mt-0.5 flex items-start gap-2">
                      <span className="mono break-anywhere text-xs text-ink-100">{e.value}</span>
                      {e.url && (
                        <a
                          href={e.url}
                          target="_blank"
                          rel="noreferrer noopener"
                          className="shrink-0 text-accent hover:underline"
                          aria-label="Verify independently"
                        >
                          <ExternalLink className="size-3.5" aria-hidden />
                        </a>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {finding.impact && (
            <p className="text-ink-300">
              <span className="font-medium text-ink-100">Potential impact: </span>
              <RichText text={finding.impact} />
            </p>
          )}
          {finding.recommendation && (
            <p className="rounded-md border border-accent/20 bg-accent/5 px-3 py-2 text-ink-200">
              <span className="font-medium text-accent">Recommendation: </span>
              <RichText text={finding.recommendation} />
            </p>
          )}
          <p className="mono text-[11px] text-ink-400">rule {finding.ruleId}</p>
        </div>
      )}
    </article>
  );
}
