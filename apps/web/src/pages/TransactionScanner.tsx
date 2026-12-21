import { Activity, ShieldAlert } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { MAX_XDR_LENGTH, TX_HASH_PATTERN } from '@stellar-shield/shared';
import { ScanResult } from '../components/ScanResult';
import { Button, Card, Field, PageHeader, cx, inputClass } from '../components/ui';
import { useScan } from '../hooks/useScan';
import { api } from '../services/api';

type Mode = 'xdr' | 'hash';

export function TransactionScanner() {
  const [mode, setMode] = useState<Mode>('xdr');
  const [value, setValue] = useState('');
  const [error, setError] = useState<string | null>(null);
  const scan = useScan((v: { mode: Mode; value: string }) =>
    v.mode === 'xdr' ? api.scanTransaction(v.value) : api.scanTransactionHash(v.value),
  );

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const v = value.trim();
    if (!v)
      return setError(
        mode === 'xdr' ? 'Paste a transaction envelope XDR.' : 'Enter a transaction hash.',
      );
    if (mode === 'hash' && !TX_HASH_PATTERN.test(v))
      return setError('A transaction hash is 64 hexadecimal characters.');
    if (mode === 'xdr' && v.length > MAX_XDR_LENGTH) return setError('That XDR is too long.');
    setError(null);
    scan.mutate({ mode, value: v });
  };

  return (
    <>
      <PageHeader
        icon={<Activity className="size-5" />}
        title="Transaction Risk Scanner"
        description="Inspect a transaction before you sign it. Stellar Shield decodes the XDR locally, checks every address against threat intelligence and explains what each operation does. It never signs, submits or broadcasts anything."
      />
      <Card className="mb-6">
        <form onSubmit={submit} className="space-y-4">
          <div
            role="tablist"
            aria-label="Input type"
            className="inline-flex rounded-lg bg-ink-950/70 p-1 ring-1 ring-ink-700"
          >
            {(['xdr', 'hash'] as Mode[]).map((m) => (
              <button
                key={m}
                type="button"
                role="tab"
                aria-selected={mode === m}
                onClick={() => {
                  setMode(m);
                  setError(null);
                }}
                className={cx(
                  'rounded-md px-3 py-1.5 text-xs font-medium',
                  mode === m ? 'bg-ink-700 text-ink-100' : 'text-ink-400 hover:text-ink-200',
                )}
              >
                {m === 'xdr' ? 'Unsigned / signed XDR' : 'On-chain transaction hash'}
              </button>
            ))}
          </div>
          {mode === 'xdr' ? (
            <Field
              htmlFor="xdr"
              label="Transaction envelope XDR (base64)"
              error={error}
              hint="Most wallets and SDKs can show the XDR of a transaction before signing."
            >
              <textarea
                id="xdr"
                rows={5}
                value={value}
                onChange={(e) => setValue(e.target.value)}
                className={cx(inputClass, 'mono text-xs')}
                placeholder="AAAAAgAAAAC…"
                spellCheck={false}
              />
            </Field>
          ) : (
            <Field
              htmlFor="hash"
              label="Transaction hash"
              error={error}
              hint="Looks up an already-submitted transaction on the configured network."
            >
              <input
                id="hash"
                value={value}
                onChange={(e) => setValue(e.target.value)}
                className={cx(inputClass, 'mono text-xs')}
                placeholder="64 hex characters"
                spellCheck={false}
              />
            </Field>
          )}
          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" loading={scan.isPending}>
              Scan transaction
            </Button>
            <p className="flex items-center gap-1.5 text-xs text-ink-400">
              <ShieldAlert className="size-3.5" aria-hidden /> Never paste a secret key (S…) or
              recovery phrase.
            </p>
          </div>
        </form>
      </Card>
      <ScanResult
        mutation={scan}
        loadingLabel="Decoding transaction and checking threat intelligence…"
      />
    </>
  );
}
