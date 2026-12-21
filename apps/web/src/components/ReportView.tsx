import { CheckCircle2, Download, ExternalLink, Info, XCircle } from 'lucide-react';
import { Link } from 'react-router';
import type {
  AssetDetails,
  ContractDetails,
  ScanReport,
  TransactionDetails,
  WalletDetails,
} from '@stellar-shield/shared';
import { api } from '../services/api';
import { formatDate, SCAN_TYPE_LABELS } from '../utils/format';
import {
  AssetDetailsView,
  ContractDetailsView,
  TransactionDetailsView,
  WalletDetailsView,
} from './details';
import { FindingCard } from './FindingCard';
import { RiskGauge, ScoreLegend } from './risk';
import { Card, CopyText, EmptyState, RichText } from './ui';

export function ReportView({ report }: { report: ScanReport }) {
  const risk = report.risk;
  const actionable = report.findings.filter((f) => f.severity !== 'informational');
  const informational = report.findings.filter((f) => f.severity === 'informational');

  return (
    <div className="space-y-5">
      <Card>
        <div className="grid gap-6 md:grid-cols-[auto_1fr]">
          <RiskGauge risk={risk} />
          <div className="min-w-0 space-y-3">
            <div className="flex flex-wrap items-center gap-2 text-xs text-ink-400">
              <span className="rounded bg-ink-800 px-2 py-0.5 font-medium text-ink-200">
                {SCAN_TYPE_LABELS[report.scanType]} report
              </span>
              <span>{report.network}</span>·<span>{formatDate(report.createdAt)}</span>
            </div>
            <CopyText value={report.subject} className="text-ink-100" />
            {risk.status === 'scored' ? (
              <>
                <p className="text-sm text-ink-300">{risk.explanation}</p>
                {risk.caps.map((c) => (
                  <p key={c} className="text-xs text-amber-200/80">
                    {c}
                  </p>
                ))}
                {risk.contributions.length > 0 && (
                  <details className="text-xs text-ink-400">
                    <summary className="cursor-pointer text-ink-300 hover:text-ink-100">
                      How this score was calculated
                    </summary>
                    <table className="mt-2 w-full text-left">
                      <tbody>
                        {risk.contributions.map((c, i) => (
                          <tr key={i} className="border-t border-ink-800">
                            <td className="py-1 pr-2">{c.title}</td>
                            <td className="py-1 pr-2 whitespace-nowrap">
                              {c.severity} · {c.confidence}
                            </td>
                            <td className="py-1 text-right font-medium whitespace-nowrap text-ink-200">
                              −{c.deduction}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    <p className="mt-2">
                      Methodology {risk.scoringVersion}. See{' '}
                      <span className="mono">docs/scoring.md</span>.
                    </p>
                  </details>
                )}
              </>
            ) : (
              <p className="text-sm text-ink-300">
                No score was produced because the evidence needed for one was not available. This is
                not a safe or unsafe verdict.
              </p>
            )}
            <ScoreLegend />
            {report.id && (
              <div className="flex flex-wrap gap-3 pt-1 text-xs">
                <Link to={`/reports/${report.id}`} className="text-accent hover:underline">
                  Permalink
                </Link>
                <a
                  href={api.exportUrl(report.id, 'md')}
                  className="inline-flex items-center gap-1 text-accent hover:underline"
                >
                  <Download className="size-3.5" aria-hidden /> Markdown
                </a>
                <a
                  href={api.exportUrl(report.id, 'json')}
                  className="inline-flex items-center gap-1 text-accent hover:underline"
                >
                  <Download className="size-3.5" aria-hidden /> JSON
                </a>
              </div>
            )}
          </div>
        </div>
      </Card>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,22rem)]">
        <div className="min-w-0 space-y-5">
          <Card
            title={`Findings (${actionable.length})`}
            subtitle="Sorted by severity. Expand a finding to see its evidence."
          >
            {actionable.length === 0 ? (
              <EmptyState
                title="No risk indicators found by the implemented rules"
                icon={<CheckCircle2 className="size-8 text-emerald-400" />}
              >
                This does not mean the {report.scanType} is safe — only that none of Stellar
                Shield’s checks matched.
              </EmptyState>
            ) : (
              <div className="space-y-2.5">
                {actionable.map((f, i) => (
                  <FindingCard key={`${f.ruleId}-${i}`} finding={f} defaultOpen={i === 0} />
                ))}
              </div>
            )}
          </Card>
          {informational.length > 0 && (
            <Card
              title={`Informational (${informational.length})`}
              subtitle="Context that does not affect the score."
            >
              <div className="space-y-2.5">
                {informational.map((f, i) => (
                  <FindingCard key={`${f.ruleId}-${i}`} finding={f} />
                ))}
              </div>
            </Card>
          )}
          <DetailsFor report={report} />
        </div>

        <div className="min-w-0 space-y-5">
          {report.recommendations.length > 0 && (
            <Card title="Recommended precautions">
              <ul className="list-disc space-y-1.5 pl-4 text-sm text-ink-300">
                {report.recommendations.map((r) => (
                  <li key={r}>
                    <RichText text={r} />
                  </li>
                ))}
              </ul>
            </Card>
          )}
          <Card title="Data sources">
            <ul className="space-y-2 text-xs">
              {report.dataSources.map((d, i) => (
                <li key={i} className="flex items-start gap-2">
                  {d.ok ? (
                    <CheckCircle2
                      className="mt-0.5 size-3.5 shrink-0 text-emerald-400"
                      aria-label="ok"
                    />
                  ) : (
                    <XCircle
                      className="mt-0.5 size-3.5 shrink-0 text-red-400"
                      aria-label="failed"
                    />
                  )}
                  <div className="min-w-0">
                    <span className="text-ink-200">{d.name}</span>
                    {d.url && (
                      <a
                        href={d.url}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="ml-1 inline-flex text-accent"
                        aria-label="Open source"
                      >
                        <ExternalLink className="size-3" aria-hidden />
                      </a>
                    )}
                    {d.note && <p className="break-anywhere text-ink-400">{d.note}</p>}
                  </div>
                </li>
              ))}
            </ul>
          </Card>
          <Card title="Limitations">
            <ul className="space-y-1.5 text-xs text-ink-400">
              {report.limitations.map((l) => (
                <li key={l} className="flex gap-2">
                  <Info className="mt-0.5 size-3.5 shrink-0" aria-hidden />
                  {l}
                </li>
              ))}
            </ul>
            <p className="mt-3 text-[11px] text-ink-400">
              {report.scannerVersion} · {report.risk.scoringVersion}
            </p>
          </Card>
        </div>
      </div>
    </div>
  );
}

function DetailsFor({ report }: { report: ScanReport }) {
  switch (report.scanType) {
    case 'transaction':
      return (
        <TransactionDetailsView d={report.details as TransactionDetails} network={report.network} />
      );
    case 'wallet':
      return <WalletDetailsView d={report.details as WalletDetails} />;
    case 'asset':
      return <AssetDetailsView d={report.details as AssetDetails} />;
    case 'contract':
      return <ContractDetailsView d={report.details as ContractDetails} />;
  }
}
