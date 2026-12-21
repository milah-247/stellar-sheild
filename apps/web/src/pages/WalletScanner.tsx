import { Wallet } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { ACCOUNT_ID_PATTERN } from '@stellar-shield/shared';
import { ScanResult } from '../components/ScanResult';
import { Button, Card, Field, PageHeader, cx, inputClass } from '../components/ui';
import { useScan } from '../hooks/useScan';
import { useWallet } from '../hooks/useWallet';
import { api } from '../services/api';

export function WalletScanner() {
  const wallet = useWallet();
  const [address, setAddress] = useState('');
  const [error, setError] = useState<string | null>(null);
  const scan = useScan((a: string) => api.scanWallet(a));

  const run = (a: string) => {
    const v = a.trim();
    if (v.startsWith('S'))
      return setError(
        'That looks like a SECRET key. Never share it. Enter the public address (starts with G).',
      );
    if (!ACCOUNT_ID_PATTERN.test(v))
      return setError('Enter a public Stellar address: 56 characters starting with G.');
    setError(null);
    setAddress(v);
    scan.mutate(v);
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(address);
  };

  return (
    <>
      <PageHeader
        icon={<Wallet className="size-5" />}
        title="Wallet Security Scanner"
        description="Analyze any public Stellar account: balances, signers, recent activity and interactions with known or reported threats. New or quiet accounts are not treated as suspicious."
      />
      <Card className="mb-6">
        <form onSubmit={submit} className="space-y-4">
          <Field htmlFor="address" label="Public account address" error={error}>
            <input
              id="address"
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              className={cx(inputClass, 'mono text-xs')}
              placeholder="G…"
              spellCheck={false}
              autoComplete="off"
            />
          </Field>
          <div className="flex flex-wrap gap-3">
            <Button type="submit" loading={scan.isPending}>
              Scan wallet
            </Button>
            {wallet.address && (
              <Button
                type="button"
                variant="secondary"
                onClick={() => run(wallet.address!)}
                disabled={scan.isPending}
              >
                Scan my connected wallet
              </Button>
            )}
          </div>
        </form>
      </Card>
      <ScanResult
        mutation={scan}
        loadingLabel="Fetching account data and recent activity from Horizon…"
      />
    </>
  );
}
