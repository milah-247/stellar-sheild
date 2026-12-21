import { useMutation, useQueryClient } from '@tanstack/react-query';
import type { ScanReport } from '@stellar-shield/shared';

/** A scan mutation that refreshes dashboard and report lists when a new report is stored. */
export function useScan<V>(fn: (v: V) => Promise<ScanReport>) {
  const qc = useQueryClient();
  return useMutation<ScanReport, Error, V>({
    mutationFn: fn,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['dashboard'] });
      void qc.invalidateQueries({ queryKey: ['reports'] });
    },
  });
}
