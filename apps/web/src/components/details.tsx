import type {
  AssetDetails,
  ContractDetails,
  StellarNetwork,
  TransactionDetails,
  WalletDetails,
} from '@stellar-shield/shared';
import { assetLabel, formatDate, shortAddr } from '../utils/format';
import { ThreatStatusBadge } from './threat';
import { Card, CopyText, KeyValue, Pill } from './ui';

const yesNo = (b: boolean | undefined | null) => (b ? 'Yes' : 'No');

export function TransactionDetailsView({ d }: { d: TransactionDetails; network: StellarNetwork }) {
  return (
    <Card
      title="Transaction details"
      subtitle={
        d.status === 'on_chain' ? 'Recorded on the ledger' : 'Not submitted — decoded from XDR only'
      }
    >
      <div className="mb-4 flex flex-wrap gap-2">
        {d.status === 'on_chain' ? (
          <Pill
            className={
              d.onChain?.successful
                ? 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/30'
                : 'bg-red-500/10 text-red-300 ring-red-500/30'
            }
          >
            On-chain · {d.onChain?.successful ? 'successful' : 'failed'} · ledger{' '}
            {d.onChain?.ledger}
          </Pill>
        ) : (
          <Pill className="bg-sky-500/10 text-sky-200 ring-sky-500/30">
            Unsigned / unsubmitted check
          </Pill>
        )}
        <Pill className="bg-ink-800 text-ink-300 ring-ink-600">
          {d.signatureCount} signature(s)
        </Pill>
        <Pill className="bg-ink-800 text-ink-300 ring-ink-600">
          {d.envelopeType.replace('_', ' ')}
        </Pill>
      </div>
      <KeyValue
        items={[
          ['Hash', <CopyText key="h" value={d.hash} />],
          ['Source account', <CopyText key="s" value={d.sourceAccount} />],
          ['Max fee', `${d.feeStroops} stroops (${(Number(d.feeStroops) / 1e7).toFixed(7)} XLM)`],
          [
            'Sequence',
            <span key="q" className="mono text-xs">
              {d.sequence}
            </span>,
          ],
          ['Memo', d.memo.value ? `${d.memo.type}: ${d.memo.value}` : 'none'],
          [
            'Valid until',
            d.timeBounds && d.timeBounds.maxTime !== '0'
              ? formatDate(new Date(Number(d.timeBounds.maxTime) * 1000).toISOString())
              : 'No expiry',
          ],
          ...(d.feeBump
            ? ([['Fee-bump payer', <CopyText key="f" value={d.feeBump.feeSource} />]] as Array<
                [string, React.ReactNode]
              >)
            : []),
          ...(d.onChain
            ? ([['Ledger time', formatDate(d.onChain.createdAt)]] as Array<
                [string, React.ReactNode]
              >)
            : []),
        ]}
      />
      <h3 className="mt-6 mb-2 text-xs font-medium tracking-wide text-ink-400 uppercase">
        Operations ({d.operations.length})
      </h3>
      <ol className="space-y-2">
        {d.operations.map((op) => (
          <li key={op.index} className="rounded-md bg-ink-950/60 px-3 py-2">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="mono text-ink-400">#{op.index}</span>
              <span className="rounded bg-ink-800 px-1.5 py-0.5 font-medium text-ink-200">
                {op.type}
              </span>
              {op.hasExplicitSource && (
                <span className="text-amber-200/80">acts as {shortAddr(op.sourceAccount)}</span>
              )}
            </div>
            <p className="break-anywhere mt-1 text-sm text-ink-200">{op.summary}</p>
            {Object.keys(op.fields).length > 0 && (
              <details className="mt-1">
                <summary className="cursor-pointer text-xs text-ink-400">Fields</summary>
                <dl className="mt-1 grid gap-1 text-xs">
                  {Object.entries(op.fields).map(([k, v]) => (
                    <div key={k} className="flex gap-2">
                      <dt className="text-ink-400">{k}</dt>
                      <dd className="mono break-anywhere text-ink-200">{v}</dd>
                    </div>
                  ))}
                </dl>
              </details>
            )}
          </li>
        ))}
      </ol>
      {d.assets.length > 0 && (
        <p className="mt-4 text-xs text-ink-400">
          Assets involved:{' '}
          {d.assets.map((a) => (
            <span key={a} className="mono mr-2 text-ink-200">
              {assetLabel(a)}
            </span>
          ))}
        </p>
      )}
    </Card>
  );
}

export function WalletDetailsView({ d }: { d: WalletDetails }) {
  if (!d.exists) {
    return (
      <Card title="Account">
        <p className="text-sm text-ink-300">
          This account does not exist on the selected network. It may be unfunded, merged into
          another account, or on a different network.
        </p>
      </Card>
    );
  }
  return (
    <Card title="Account details">
      <KeyValue
        items={[
          ['Address', <CopyText key="a" value={d.address} />],
          ['Threat record', <ThreatStatusBadge key="t" status={d.selfThreatStatus} />],
          ['Home domain', d.homeDomain ?? '—'],
          [
            'Sequence',
            <span key="s" className="mono text-xs">
              {d.sequence}
            </span>,
          ],
          [
            'Thresholds (low/med/high)',
            d.thresholds
              ? `${d.thresholds.low} / ${d.thresholds.medium} / ${d.thresholds.high}`
              : '—',
          ],
          [
            'Activity analyzed',
            `${d.activity.operationsAnalyzed} operations, ${d.activity.paymentsAnalyzed} payments, ${d.activity.distinctCounterparties} counterparties`,
          ],
          [
            'Analysis window',
            d.activity.oldestAnalyzedAt
              ? `${formatDate(d.activity.oldestAnalyzedAt)} → ${formatDate(d.activity.newestAnalyzedAt!)}`
              : 'No activity',
          ],
          [
            'Issuer flags',
            d.flags
              ? Object.entries(d.flags)
                  .filter(([, v]) => v)
                  .map(([k]) => k)
                  .join(', ') || 'none'
              : '—',
          ],
        ]}
      />
      <h3 className="mt-6 mb-2 text-xs font-medium tracking-wide text-ink-400 uppercase">
        Balances ({d.balances.length})
      </h3>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-ink-400">
            <tr>
              <th className="py-1 pr-4 font-normal">Asset</th>
              <th className="py-1 pr-4 font-normal">Balance</th>
              <th className="py-1 font-normal">Authorized</th>
            </tr>
          </thead>
          <tbody>
            {d.balances.map((b) => (
              <tr key={b.asset} className="border-t border-ink-800">
                <td className="mono py-1.5 pr-4 text-xs">{assetLabel(b.asset)}</td>
                <td className="py-1.5 pr-4 tabular-nums">{b.balance}</td>
                <td className="py-1.5 text-ink-400">
                  {b.isAuthorized === undefined ? '—' : yesNo(b.isAuthorized)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <h3 className="mt-6 mb-2 text-xs font-medium tracking-wide text-ink-400 uppercase">
        Signers ({d.signers.length})
      </h3>
      <ul className="space-y-1">
        {d.signers.map((s) => (
          <li key={s.key} className="flex flex-wrap items-center gap-2 text-xs">
            <CopyText value={s.key} display={shortAddr(s.key, 8)} />
            <span className="text-ink-400">weight {s.weight}</span>
            {s.key === d.address && <span className="text-ink-400">(master key)</span>}
          </li>
        ))}
      </ul>
      {d.flaggedCounterparties.length > 0 && (
        <>
          <h3 className="mt-6 mb-2 text-xs font-medium tracking-wide text-ink-400 uppercase">
            Flagged counterparties
          </h3>
          <ul className="space-y-1.5">
            {d.flaggedCounterparties.map((c) => (
              <li key={c.address} className="flex flex-wrap items-center gap-2 text-xs">
                <ThreatStatusBadge status={c.status} />
                <CopyText value={c.address} display={shortAddr(c.address, 8)} />
                <span className="text-ink-400">
                  {c.interactions} interaction(s) · {c.category}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
    </Card>
  );
}

export function AssetDetailsView({ d }: { d: AssetDetails }) {
  return (
    <Card
      title="Asset identity"
      subtitle="On-chain identity is the code + issuer pair. Brand names and logos are off-chain claims."
    >
      <KeyValue
        items={[
          [
            'Asset code',
            <span key="c" className="mono">
              {d.code}
            </span>,
          ],
          ['Issuer', <CopyText key="i" value={d.issuer} />],
          ['Threat record (issuer)', <ThreatStatusBadge key="t" status={d.threatStatus} />],
          [
            'Holders (trustlines)',
            d.stats?.holders?.toLocaleString() ?? (d.exists ? '—' : 'No asset record'),
          ],
          ['Amount issued (authorized)', d.stats?.amount ?? '—'],
          ['Liquidity pools', d.stats?.liquidityPools?.toString() ?? '—'],
          ['Issuer home domain', d.issuerAccount.homeDomain ?? '—'],
          ['Issuer master weight', d.issuerAccount.masterWeight?.toString() ?? '—'],
          [
            'Issuer flags',
            d.issuerAccount.flags
              ? Object.entries(d.issuerAccount.flags)
                  .filter(([, v]) => v)
                  .map(([k]) => k)
                  .join(', ') || 'none'
              : '—',
          ],
        ]}
      />
      {d.toml && (
        <div className="mt-5 rounded-md bg-ink-950/60 p-3 text-sm">
          <p className="text-xs font-medium tracking-wide text-ink-400 uppercase">
            stellar.toml ({d.toml.domain})
          </p>
          {!d.toml.fetched ? (
            <p className="mt-1 text-ink-300">Could not be loaded: {d.toml.error}</p>
          ) : d.toml.listsThisAsset ? (
            <div className="mt-1 text-ink-300">
              Lists this asset{d.toml.currency?.name ? ` as “${d.toml.currency.name}”` : ''}
              {d.toml.organizationName && ` · organisation: ${d.toml.organizationName}`}
              {d.toml.currency?.description && (
                <p className="mt-1 text-xs text-ink-400">{d.toml.currency.description}</p>
              )}
            </div>
          ) : (
            <p className="mt-1 text-ink-300">Loaded, but does not list this code + issuer.</p>
          )}
        </div>
      )}
      {d.lookalikes.length > 0 && (
        <div className="mt-5">
          <p className="mb-2 text-xs font-medium tracking-wide text-ink-400 uppercase">
            Resembles well-known assets
          </p>
          <ul className="space-y-1.5 text-sm">
            {d.lookalikes.map((l) => (
              <li key={l.code + l.issuer} className="rounded-md bg-ink-950/60 px-3 py-2">
                <span className="font-medium text-ink-100">{l.name}</span>
                <p className="text-xs text-ink-400">{l.reason}</p>
                {l.issuer !== 'native' && (
                  <CopyText value={l.issuer} className="mt-1 text-ink-300" />
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}

export function ContractDetailsView({ d }: { d: ContractDetails }) {
  return (
    <Card title="Contract analysis details">
      <KeyValue
        items={[
          ['Input', d.input === 'source' ? 'Rust source' : 'Contract ID only'],
          ['Contract ID', d.contractId ? <CopyText key="c" value={d.contractId} /> : '—'],
          ['Lines analyzed', d.linesAnalyzed.toString()],
          ['Parse errors', d.parseErrorCount.toString()],
          ...(d.onChain
            ? ([
                [
                  'On-chain',
                  d.onChain.error
                    ? `Lookup failed: ${d.onChain.error}`
                    : !d.onChain.found
                      ? 'Not found'
                      : d.onChain.executable === 'stellar_asset'
                        ? 'Stellar Asset Contract (built-in)'
                        : `WASM ${d.onChain.wasmSizeBytes?.toLocaleString()} bytes`,
                ],
                [
                  'WASM hash',
                  d.onChain.wasmHash ? <CopyText key="w" value={d.onChain.wasmHash} /> : '—',
                ],
              ] as Array<[string, React.ReactNode]>)
            : []),
        ]}
      />
      {d.onChain?.exportedFunctions && d.onChain.exportedFunctions.length > 0 && (
        <div className="mt-5">
          <p className="mb-2 text-xs font-medium tracking-wide text-ink-400 uppercase">
            Exported functions (from on-chain spec)
          </p>
          <div className="flex flex-wrap gap-1.5">
            {d.onChain.exportedFunctions.map((f) => (
              <span key={f} className="mono rounded bg-ink-800 px-1.5 py-0.5 text-xs text-ink-200">
                {f}
              </span>
            ))}
          </div>
        </div>
      )}
      {d.functions.length > 0 && (
        <div className="mt-5 overflow-x-auto">
          <p className="mb-2 text-xs font-medium tracking-wide text-ink-400 uppercase">
            Entry points in source
          </p>
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-ink-400">
              <tr>
                <th className="py-1 pr-4 font-normal">Function</th>
                <th className="py-1 pr-4 font-normal">Line</th>
                <th className="py-1 pr-4 font-normal">require_auth</th>
                <th className="py-1 font-normal">Writes storage</th>
              </tr>
            </thead>
            <tbody>
              {d.functions.map((f) => (
                <tr key={f.name + f.line} className="border-t border-ink-800">
                  <td className="mono py-1.5 pr-4 text-xs">{f.name}</td>
                  <td className="py-1.5 pr-4 text-ink-400">{f.line}</td>
                  <td
                    className={`py-1.5 pr-4 ${f.requiresAuth ? 'text-emerald-300' : 'text-ink-400'}`}
                  >
                    {yesNo(f.requiresAuth)}
                  </td>
                  <td className="py-1.5 text-ink-400">{yesNo(f.writesStorage)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {d.rulesApplied.length > 0 && (
        <details className="mt-5 text-xs text-ink-400">
          <summary className="cursor-pointer">Rules applied ({d.rulesApplied.length})</summary>
          <ul className="mt-2 space-y-0.5">
            {d.rulesApplied.map((r) => (
              <li key={r.id}>
                <span className="mono text-ink-300">{r.id}</span> — {r.title}
              </li>
            ))}
          </ul>
        </details>
      )}
    </Card>
  );
}
