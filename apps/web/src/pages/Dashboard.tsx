import { useQuery } from '@tanstack/react-query';
import { Activity, Bell, Coins, FileCode2, LayoutDashboard, Radar, Wallet } from 'lucide-react';
import { Link } from 'react-router';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import {
  RISK_CLASSIFICATION_LABELS,
  SEVERITIES,
  type DashboardSummary,
} from '@stellar-shield/shared';
import { ReportsTable } from '../components/ReportsTable';
import { CLASS_COLORS } from '../components/risk';
import { Card, EmptyState, ErrorState, PageHeader, Spinner } from '../components/ui';
import { useHealth } from '../hooks/queries';
import { useWallet } from '../hooks/useWallet';
import { api } from '../services/api';
import { SEVERITY_STYLES, shortAddr } from '../utils/format';

const QUICK = [
  { to: '/transactions', label: 'Scan a transaction', icon: Activity },
  { to: '/wallets', label: 'Scan a wallet', icon: Wallet },
  { to: '/tokens', label: 'Verify an asset', icon: Coins },
  { to: '/contracts', label: 'Analyze a contract', icon: FileCode2 },
];

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-xl border border-ink-700/70 bg-ink-900/80 px-4 py-3">
      <p className="text-xs text-ink-400">{label}</p>
      <p className="mt-1 text-2xl font-semibold tabular-nums text-ink-100">
        {value.toLocaleString()}
      </p>
    </div>
  );
}

function RiskDistribution({ data }: { data: DashboardSummary['riskDistribution'] }) {
  const rows = (Object.keys(data) as Array<keyof typeof data>).map((k) => ({
    key: k,
    name:
      k === 'inconclusive'
        ? 'Inconclusive'
        : RISK_CLASSIFICATION_LABELS[k].replace(' observed risk', ''),
    value: data[k],
  }));
  return (
    <div
      className="h-56"
      role="img"
      aria-label={`Risk distribution: ${rows.map((r) => `${r.name} ${r.value}`).join(', ')}`}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={rows} margin={{ left: -20, right: 8, top: 8 }}>
          <XAxis
            dataKey="name"
            interval={0}
            tick={{ fill: '#a3b1cf', fontSize: 10 }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis
            allowDecimals={false}
            tick={{ fill: '#7d8db0', fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            cursor={{ fill: 'rgb(255 255 255 / 0.04)' }}
            contentStyle={{
              background: '#0e1830',
              border: '1px solid #2a3c63',
              borderRadius: 8,
              fontSize: 12,
            }}
          />
          <Bar dataKey="value" name="Scans" radius={[4, 4, 0, 0]}>
            {rows.map((r) => (
              <Cell key={r.key} fill={CLASS_COLORS[r.key]} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function Dashboard() {
  const q = useQuery({ queryKey: ['dashboard'], queryFn: api.dashboard });
  const health = useHealth();
  const wallet = useWallet();

  return (
    <>
      <PageHeader
        icon={<LayoutDashboard className="size-5" />}
        title="Security overview"
        description="Your scan history and findings in this browser session, and the status of Stellar Shield’s data sources."
      />

      <div className="mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {QUICK.map(({ to, label, icon: Icon }) => (
          <Link
            key={to}
            to={to}
            className="group flex items-center gap-3 rounded-xl border border-ink-700/70 bg-ink-900/80 px-4 py-3 text-sm text-ink-200 transition-colors hover:border-accent/40 hover:text-ink-100"
          >
            <Icon className="size-4 text-accent" aria-hidden />
            {label}
          </Link>
        ))}
      </div>

      {q.isPending ? (
        <Spinner />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <Stat label="Transactions scanned" value={q.data.totals.transactions} />
            <Stat label="Wallets analyzed" value={q.data.totals.wallets} />
            <Stat label="Assets verified" value={q.data.totals.assets} />
            <Stat label="Contracts analyzed" value={q.data.totals.contracts} />
            <Stat label="Security findings" value={q.data.totals.findings} />
          </div>

          <div className="grid gap-6 lg:grid-cols-3">
            <Card
              title="Risk distribution"
              subtitle="Scored and inconclusive results"
              className="lg:col-span-2"
            >
              {q.data.totals.scans === 0 ? (
                <EmptyState title="No scans yet">
                  Run a scan to see how your results are distributed. Nothing here is simulated.
                </EmptyState>
              ) : (
                <RiskDistribution data={q.data.riskDistribution} />
              )}
            </Card>
            <div className="space-y-6">
              <Card title="Findings by severity">
                {q.data.totals.findings === 0 ? (
                  <p className="text-sm text-ink-400">No findings recorded yet.</p>
                ) : (
                  <ul className="space-y-2">
                    {SEVERITIES.map((s) => {
                      const n = q.data.findingsBySeverity[s];
                      const pct = (n / Math.max(1, q.data.totals.findings)) * 100;
                      return (
                        <li key={s} className="text-xs">
                          <div className="flex justify-between text-ink-300">
                            <span>{SEVERITY_STYLES[s].label}</span>
                            <span className="tabular-nums">{n}</span>
                          </div>
                          <div className="mt-1 h-1.5 rounded-full bg-ink-800">
                            <div
                              className="h-1.5 rounded-full"
                              style={{ width: `${pct}%`, background: SEVERITY_STYLES[s].bar }}
                            />
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </Card>
              <Card title="Connections">
                <ul className="space-y-2 text-xs">
                  <li className="flex justify-between gap-2">
                    <span className="text-ink-400">Network</span>
                    <span className="text-ink-100">
                      {health.data
                        ? `Stellar ${health.data.network === 'mainnet' ? 'Mainnet' : 'Testnet'}`
                        : '—'}
                    </span>
                  </li>
                  {health.data &&
                    (['horizon', 'rpc', 'database'] as const).map((k) => (
                      <li key={k} className="flex justify-between gap-2">
                        <span className="text-ink-400">
                          {k === 'rpc' ? 'Stellar RPC' : k[0]!.toUpperCase() + k.slice(1)}
                        </span>
                        <span
                          className={
                            health.data.services[k].ok ? 'text-emerald-300' : 'text-red-300'
                          }
                        >
                          {health.data.services[k].ok ? 'Connected' : 'Unavailable'}
                        </span>
                      </li>
                    ))}
                  <li className="flex justify-between gap-2">
                    <span className="text-ink-400">Wallet</span>
                    <span className="text-ink-100">
                      {wallet.address ? (
                        shortAddr(wallet.address, 4)
                      ) : (
                        <Link to="/settings" className="text-accent">
                          Not connected
                        </Link>
                      )}
                    </span>
                  </li>
                </ul>
              </Card>
            </div>
          </div>

          <div className="grid gap-6 lg:grid-cols-3">
            <Card
              title="Recent scans"
              className="lg:col-span-2"
              actions={
                <Link to="/reports" className="text-xs text-accent hover:underline">
                  All reports
                </Link>
              }
            >
              {q.data.recentScans.length === 0 ? (
                <EmptyState title="No scan history">Your reports will appear here.</EmptyState>
              ) : (
                <ReportsTable items={q.data.recentScans} compact />
              )}
            </Card>
            <div className="space-y-6">
              <Card title="Threat intelligence" actions={<Radar className="size-4 text-ink-400" />}>
                <ul className="space-y-2 text-sm">
                  <li className="flex justify-between">
                    <span className="text-ink-400">Verified threats</span>
                    <span className="tabular-nums">{q.data.threatIntel.verifiedRecords}</span>
                  </li>
                  <li className="flex justify-between">
                    <span className="text-ink-400">Community reports</span>
                    <span className="tabular-nums">{q.data.threatIntel.communityRecords}</span>
                  </li>
                  <li className="flex justify-between">
                    <span className="text-ink-400">Awaiting review</span>
                    <span className="tabular-nums">{q.data.threatIntel.pendingReports}</span>
                  </li>
                </ul>
              </Card>
              <Card title="Recent alerts" actions={<Bell className="size-4 text-ink-400" />}>
                <EmptyState title="Address monitoring is coming soon">
                  Alerts for monitored addresses are planned after the core scanners. No alerts are
                  generated yet.
                </EmptyState>
              </Card>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
