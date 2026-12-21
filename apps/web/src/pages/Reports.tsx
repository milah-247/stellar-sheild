import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { FileText } from 'lucide-react';
import { useSearchParams } from 'react-router';
import {
  RISK_CLASSIFICATIONS,
  RISK_CLASSIFICATION_LABELS,
  SCAN_TYPES,
} from '@stellar-shield/shared';
import { ReportsTable } from '../components/ReportsTable';
import {
  Button,
  Card,
  EmptyState,
  ErrorState,
  PageHeader,
  Spinner,
  inputClass,
  cx,
} from '../components/ui';
import { api } from '../services/api';
import { SCAN_TYPE_LABELS } from '../utils/format';

const PAGE_SIZE = 20;

export function Reports() {
  const [params, setParams] = useSearchParams();
  const scanType = params.get('scanType') ?? '';
  const classification = params.get('classification') ?? '';
  const page = Math.max(1, Number(params.get('page') ?? 1));
  const q = useQuery({
    queryKey: ['reports', scanType, classification, page],
    queryFn: () =>
      api.reports({
        scanType: (scanType || undefined) as never,
        classification: (classification || undefined) as never,
        page,
        pageSize: PAGE_SIZE,
      }),
    placeholderData: keepPreviousData,
  });
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    if (k !== 'page') next.delete('page');
    setParams(next);
  };
  const totalPages = q.data ? Math.max(1, Math.ceil(q.data.total / PAGE_SIZE)) : 1;

  return (
    <>
      <PageHeader
        icon={<FileText className="size-5" />}
        title="Security Reports"
        description="Every scan you run is stored as a report you can reopen and export. Reports are private to this browser session."
      />
      <Card
        title={q.data ? `${q.data.total} report${q.data.total === 1 ? '' : 's'}` : 'Reports'}
        actions={
          <div className="flex flex-wrap gap-2">
            <label className="sr-only" htmlFor="f-type">
              Filter by type
            </label>
            <select
              id="f-type"
              value={scanType}
              onChange={(e) => set('scanType', e.target.value)}
              className={cx(inputClass, 'w-auto py-1.5 text-xs')}
            >
              <option value="">All types</option>
              {SCAN_TYPES.map((t) => (
                <option key={t} value={t}>
                  {SCAN_TYPE_LABELS[t]}
                </option>
              ))}
            </select>
            <label className="sr-only" htmlFor="f-risk">
              Filter by risk
            </label>
            <select
              id="f-risk"
              value={classification}
              onChange={(e) => set('classification', e.target.value)}
              className={cx(inputClass, 'w-auto py-1.5 text-xs')}
            >
              <option value="">All results</option>
              {RISK_CLASSIFICATIONS.map((c) => (
                <option key={c} value={c}>
                  {RISK_CLASSIFICATION_LABELS[c]}
                </option>
              ))}
              <option value="inconclusive">Inconclusive</option>
            </select>
          </div>
        }
      >
        {q.isPending ? (
          <Spinner />
        ) : q.isError ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        ) : q.data.items.length === 0 ? (
          <EmptyState
            title={scanType || classification ? 'No reports match these filters' : 'No reports yet'}
          >
            {scanType || classification
              ? 'Try clearing the filters.'
              : 'Run a scan from any scanner page and it will appear here.'}
          </EmptyState>
        ) : (
          <>
            <ReportsTable items={q.data.items} />
            {totalPages > 1 && (
              <div className="mt-4 flex items-center justify-end gap-2 text-xs text-ink-400">
                <Button
                  variant="ghost"
                  disabled={page <= 1}
                  onClick={() => set('page', String(page - 1))}
                >
                  Previous
                </Button>
                Page {page} of {totalPages}
                <Button
                  variant="ghost"
                  disabled={page >= totalPages}
                  onClick={() => set('page', String(page + 1))}
                >
                  Next
                </Button>
              </div>
            )}
          </>
        )}
      </Card>
    </>
  );
}
