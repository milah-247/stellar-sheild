import type { Severity } from '@stellar-shield/shared';

export const shortAddr = (a: string, n = 6) =>
  a.length > n * 2 + 1 ? `${a.slice(0, n)}…${a.slice(-n)}` : a;

export const formatDate = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

export const assetLabel = (a: string) => {
  if (a === 'native') return 'XLM';
  if (a.startsWith('liquidity_pool:')) return `LP ${shortAddr(a.split(':')[1] ?? '', 4)}`;
  const [code, issuer] = a.split(':');
  return issuer ? `${code} · ${shortAddr(issuer, 4)}` : a;
};

export const SEVERITY_STYLES: Record<
  Severity,
  { label: string; chip: string; dot: string; bar: string }
> = {
  critical: {
    label: 'Critical',
    chip: 'bg-red-500/15 text-red-300 ring-red-500/40',
    dot: 'bg-red-400',
    bar: '#f87171',
  },
  high: {
    label: 'High',
    chip: 'bg-orange-500/15 text-orange-300 ring-orange-500/40',
    dot: 'bg-orange-400',
    bar: '#fb923c',
  },
  medium: {
    label: 'Medium',
    chip: 'bg-amber-500/15 text-amber-200 ring-amber-500/40',
    dot: 'bg-amber-300',
    bar: '#fcd34d',
  },
  low: {
    label: 'Low',
    chip: 'bg-sky-500/15 text-sky-300 ring-sky-500/40',
    dot: 'bg-sky-400',
    bar: '#38bdf8',
  },
  informational: {
    label: 'Info',
    chip: 'bg-slate-500/15 text-slate-300 ring-slate-500/40',
    dot: 'bg-slate-400',
    bar: '#94a3b8',
  },
};

export const SCAN_TYPE_LABELS = {
  transaction: 'Transaction',
  wallet: 'Wallet',
  asset: 'Asset',
  contract: 'Contract',
} as const;
