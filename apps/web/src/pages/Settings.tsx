import { ExternalLink, Settings as SettingsIcon, Wallet } from 'lucide-react';
import {
  Button,
  Card,
  CopyText,
  ErrorState,
  KeyValue,
  PageHeader,
  Spinner,
} from '../components/ui';
import { useHealth } from '../hooks/queries';
import { useWallet } from '../hooks/useWallet';

export function Settings() {
  const health = useHealth();
  const w = useWallet();
  const walletMismatch =
    w.walletNetwork &&
    health.data &&
    !w.walletNetwork.toLowerCase().includes(health.data.network === 'mainnet' ? 'public' : 'test');

  return (
    <>
      <PageHeader
        icon={<SettingsIcon className="size-5" />}
        title="Settings"
        description="Network, data sources and optional wallet connection."
      />
      <div className="grid gap-6 lg:grid-cols-2">
        <Card
          title="Network & data sources"
          subtitle="The network is configured on the server (STELLAR_NETWORK)."
        >
          {health.isPending ? (
            <Spinner />
          ) : health.isError ? (
            <ErrorState error={health.error} onRetry={() => health.refetch()} />
          ) : (
            <KeyValue
              items={[
                [
                  'Network',
                  health.data.network === 'mainnet' ? 'Stellar Mainnet' : 'Stellar Testnet',
                ],
                [
                  'Status',
                  health.data.status === 'ok' ? 'All core services reachable' : 'Degraded',
                ],
                [
                  'Horizon',
                  <span key="h" className="mono break-anywhere text-xs">
                    {health.data.services.horizon.url}{' '}
                    {health.data.services.horizon.ok
                      ? `(ledger ${health.data.services.horizon.latestLedger})`
                      : '— unavailable'}
                  </span>,
                ],
                [
                  'Stellar RPC',
                  <span key="r" className="mono break-anywhere text-xs">
                    {health.data.services.rpc.url}{' '}
                    {health.data.services.rpc.ok
                      ? `(ledger ${health.data.services.rpc.latestLedger})`
                      : '— unavailable'}
                  </span>,
                ],
                ['Database', health.data.services.database.ok ? 'Connected' : 'Unavailable'],
                ['API version', health.data.version],
              ]}
            />
          )}
        </Card>

        <Card
          title="Wallet connection (optional)"
          subtitle="Read-only. Used only to fill in your public address. Never needed for scanning."
        >
          {w.address ? (
            <div className="space-y-4">
              <KeyValue
                items={[
                  [
                    'Status',
                    <span key="s" className="text-emerald-300">
                      Connected (read-only)
                    </span>,
                  ],
                  ['Public address', <CopyText key="a" value={w.address} />],
                  ['Wallet network', w.walletNetwork ?? 'Unknown'],
                ]}
              />
              {walletMismatch && (
                <p className="text-xs text-amber-200">
                  Your wallet is on a different network than Stellar Shield ({health.data?.network}
                  ).
                </p>
              )}
              <Button variant="secondary" onClick={w.disconnect}>
                Disconnect
              </Button>
            </div>
          ) : w.available === false ? (
            <p className="text-sm text-ink-300">
              Freighter was not detected in this browser.{' '}
              <a
                href="https://www.freighter.app/"
                target="_blank"
                rel="noreferrer noopener"
                className="inline-flex items-center gap-1 text-accent hover:underline"
              >
                Get Freighter <ExternalLink className="size-3" aria-hidden />
              </a>
            </p>
          ) : (
            <div className="space-y-3">
              <Button onClick={w.connect} loading={w.connecting}>
                <Wallet className="size-4" aria-hidden /> Connect Freighter
              </Button>
              {w.error && <p className="text-xs text-red-300">{w.error}</p>}
            </div>
          )}
          <p className="mt-5 text-xs text-ink-400">
            Stellar Shield never asks for secret keys or recovery phrases, never requests signatures
            and never submits transactions.
          </p>
        </Card>

        <Card title="AI Security Assistant">
          <p className="text-sm text-ink-300">
            Coming soon. A plain-language assistant that explains existing findings will be added
            once the core engine is proven. It will not create findings or scores of its own.
          </p>
        </Card>
        <Card title="Address monitoring & alerts">
          <p className="text-sm text-ink-300">
            Coming soon. Continuous monitoring of public addresses is planned as a follow-on
            capability.
          </p>
        </Card>
      </div>
    </>
  );
}
