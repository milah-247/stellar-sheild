import {
  Activity,
  Coins,
  FileCode2,
  FileText,
  LayoutDashboard,
  Menu,
  Radar,
  Settings,
  ShieldCheck,
  Wallet,
  X,
} from 'lucide-react';
import { useState } from 'react';
import { NavLink, Outlet } from 'react-router';
import { cx } from '../components/ui';
import { useHealth } from '../hooks/queries';
import { useWallet } from '../hooks/useWallet';
import { shortAddr } from '../utils/format';

export const NAV = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/transactions', label: 'Transaction Scanner', icon: Activity },
  { to: '/wallets', label: 'Wallet Scanner', icon: Wallet },
  { to: '/tokens', label: 'Token Verification', icon: Coins },
  { to: '/contracts', label: 'Contract Analyzer', icon: FileCode2 },
  { to: '/threats', label: 'Threat Intelligence', icon: Radar },
  { to: '/reports', label: 'Security Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

function NetworkBadge() {
  const { data, isError, isLoading } = useHealth();
  if (isLoading) return <span className="text-xs text-ink-400">Checking network…</span>;
  if (isError || !data) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-red-500/10 px-2.5 py-1 text-xs text-red-300 ring-1 ring-red-500/30">
        <span className="size-1.5 rounded-full bg-red-400" /> API offline
      </span>
    );
  }
  const ok = data.status === 'ok';
  const mainnet = data.network === 'mainnet';
  return (
    <span
      title={
        ok
          ? `Horizon ledger ${data.services.horizon.latestLedger ?? '?'}`
          : 'One or more data sources are unavailable'
      }
      className={cx(
        'inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium ring-1',
        mainnet
          ? 'bg-violet-500/10 text-violet-200 ring-violet-500/30'
          : 'bg-accent/10 text-accent ring-accent/30',
      )}
    >
      <span className={cx('size-1.5 rounded-full', ok ? 'bg-emerald-400' : 'bg-amber-400')} />
      Stellar {mainnet ? 'Mainnet' : 'Testnet'}
      {!ok && <span className="text-amber-200">· degraded</span>}
    </span>
  );
}

function WalletButton() {
  const w = useWallet();
  if (w.address) {
    return (
      <span
        className="hidden items-center gap-2 rounded-full bg-ink-800 px-3 py-1 text-xs text-ink-200 ring-1 ring-ink-600 sm:inline-flex"
        title={w.address}
      >
        <Wallet className="size-3.5 text-accent" aria-hidden />
        {shortAddr(w.address, 4)}
        <span className="text-ink-400">read-only</span>
      </span>
    );
  }
  return null;
}

function NavItems({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <ul className="space-y-0.5">
      {NAV.map(({ to, label, icon: Icon, end }) => (
        <li key={to}>
          <NavLink
            to={to}
            end={end}
            onClick={onNavigate}
            className={({ isActive }) =>
              cx(
                'flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors',
                isActive
                  ? 'bg-accent/10 text-accent ring-1 ring-accent/20'
                  : 'text-ink-300 hover:bg-ink-800 hover:text-ink-100',
              )
            }
          >
            <Icon className="size-4" aria-hidden />
            {label}
          </NavLink>
        </li>
      ))}
    </ul>
  );
}

function Brand() {
  return (
    <div className="flex items-center gap-2.5">
      <div className="rounded-lg bg-accent/15 p-1.5 ring-1 ring-accent/30">
        <ShieldCheck className="size-5 text-accent" aria-hidden />
      </div>
      <div>
        <p className="text-sm font-semibold tracking-tight">Stellar Shield</p>
        <p className="text-[10px] text-ink-400">Detect · Understand · Protect</p>
      </div>
    </div>
  );
}

export function AppLayout() {
  const [open, setOpen] = useState(false);
  return (
    <div className="flex min-h-full">
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col border-r border-ink-800 bg-ink-900/70 px-4 py-5 lg:flex">
        <Brand />
        <nav aria-label="Main" className="mt-8 flex-1">
          <NavItems />
        </nav>
        <p className="text-[11px] leading-relaxed text-ink-400">
          Stellar Shield never asks for secret keys or recovery phrases and never signs
          transactions.
        </p>
      </aside>

      {open && (
        <div
          className="fixed inset-0 z-40 lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation"
        >
          <div className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
          <div className="absolute inset-y-0 left-0 w-72 border-r border-ink-800 bg-ink-900 px-4 py-5">
            <div className="flex items-center justify-between">
              <Brand />
              <button
                type="button"
                onClick={() => setOpen(false)}
                className="rounded p-1 text-ink-300"
                aria-label="Close menu"
              >
                <X className="size-5" />
              </button>
            </div>
            <nav aria-label="Main" className="mt-6">
              <NavItems onNavigate={() => setOpen(false)} />
            </nav>
          </div>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-ink-800 bg-ink-950/80 px-4 py-3 backdrop-blur sm:px-6">
          <button
            type="button"
            onClick={() => setOpen(true)}
            className="rounded p-1 text-ink-300 lg:hidden"
            aria-label="Open menu"
          >
            <Menu className="size-5" />
          </button>
          <div className="lg:hidden">
            <ShieldCheck className="size-5 text-accent" aria-hidden />
          </div>
          <div className="ml-auto flex items-center gap-2">
            <WalletButton />
            <NetworkBadge />
          </div>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
