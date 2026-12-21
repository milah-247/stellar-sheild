import type { UseMutationResult } from '@tanstack/react-query';
import type { ScanReport } from '@stellar-shield/shared';
import { ReportView } from './ReportView';
import { ErrorState, Spinner } from './ui';

/** Renders the four states of a scan: idle, loading, error, result. */
export function ScanResult<V>({
  mutation,
  loadingLabel,
}: {
  mutation: UseMutationResult<ScanReport, Error, V>;
  loadingLabel: string;
}) {
  if (mutation.isPending) return <Spinner label={loadingLabel} />;
  if (mutation.isError)
    return (
      <ErrorState
        error={mutation.error}
        onRetry={() => mutation.variables !== undefined && mutation.mutate(mutation.variables)}
      />
    );
  if (mutation.data) return <ReportView report={mutation.data} />;
  return null;
}
