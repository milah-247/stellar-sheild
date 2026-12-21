import { Link } from 'react-router';
import type { ReportSummary } from '@stellar-shield/shared';
import { formatDate, SCAN_TYPE_LABELS, shortAddr } from '../utils/format';
import { ClassificationBadge, SeverityBadge } from './risk';

export function ReportsTable({
  items,
  compact = false,
}: {
  items: ReportSummary[];
  compact?: boolean;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs text-ink-400">
          <tr>
            <th className="py-2 pr-4 font-normal">Type</th>
            <th className="py-2 pr-4 font-normal">Subject</th>
            <th className="py-2 pr-4 font-normal">Result</th>
            {!compact && <th className="py-2 pr-4 font-normal">Highest severity</th>}
            {!compact && <th className="py-2 pr-4 font-normal">Findings</th>}
            <th className="py-2 font-normal">Date</th>
          </tr>
        </thead>
        <tbody>
          {items.map((r) => (
            <tr key={r.id} className="border-t border-ink-800 hover:bg-ink-850/50">
              <td className="py-2 pr-4 text-ink-300">{SCAN_TYPE_LABELS[r.scanType]}</td>
              <td className="py-2 pr-4">
                <Link to={`/reports/${r.id}`} className="mono text-xs text-accent hover:underline">
                  {shortAddr(r.subject, 8)}
                </Link>
              </td>
              <td className="py-2 pr-4 whitespace-nowrap">
                {r.score !== null && (
                  <span className="mr-2 tabular-nums text-ink-100">{r.score}</span>
                )}
                <ClassificationBadge
                  risk={{ status: r.riskStatus, classification: r.classification }}
                />
              </td>
              {!compact && (
                <td className="py-2 pr-4">
                  {r.highestSeverity ? (
                    <SeverityBadge severity={r.highestSeverity} />
                  ) : (
                    <span className="text-ink-400">—</span>
                  )}
                </td>
              )}
              {!compact && (
                <td className="py-2 pr-4 tabular-nums text-ink-300">{r.findingCount}</td>
              )}
              <td className="py-2 text-xs whitespace-nowrap text-ink-400">
                {formatDate(r.createdAt)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
