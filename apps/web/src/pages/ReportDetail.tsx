import { useQuery } from '@tanstack/react-query';
import { ArrowLeft } from 'lucide-react';
import { Link, useParams } from 'react-router';
import { ReportView } from '../components/ReportView';
import { EmptyState, ErrorState, Spinner } from '../components/ui';
import { ApiRequestError, api } from '../services/api';

export function ReportDetail() {
  const { id = '' } = useParams();
  const q = useQuery({
    queryKey: ['report', id],
    queryFn: () => api.report(id),
    retry: (n, e) => !(e instanceof ApiRequestError && e.status === 404) && n < 2,
  });
  return (
    <>
      <Link
        to="/reports"
        className="mb-4 inline-flex items-center gap-1.5 text-sm text-ink-400 hover:text-ink-100"
      >
        <ArrowLeft className="size-4" aria-hidden /> All reports
      </Link>
      {q.isPending ? (
        <Spinner label="Loading report…" />
      ) : q.isError ? (
        q.error instanceof ApiRequestError && q.error.status === 404 ? (
          <EmptyState title="Report not found">
            It may belong to another browser session, or the link is wrong.
          </EmptyState>
        ) : (
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        )
      ) : (
        <ReportView report={q.data} />
      )}
    </>
  );
}
