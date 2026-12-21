import { Coins } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { ACCOUNT_ID_PATTERN, ASSET_CODE_PATTERN } from '@stellar-shield/shared';
import { ScanResult } from '../components/ScanResult';
import { Button, Card, Field, PageHeader, cx, inputClass } from '../components/ui';
import { useScan } from '../hooks/useScan';
import { api } from '../services/api';

export function TokenVerification() {
  const [code, setCode] = useState('');
  const [issuer, setIssuer] = useState('');
  const [errors, setErrors] = useState<{ code?: string; issuer?: string }>({});
  const scan = useScan((v: { code: string; issuer: string }) => api.verifyAsset(v));

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const c = code.trim();
    const i = issuer.trim();
    const next: typeof errors = {};
    if (!ASSET_CODE_PATTERN.test(c)) next.code = 'Asset codes are 1–12 letters or digits.';
    if (!ACCOUNT_ID_PATTERN.test(i))
      next.issuer = 'Enter the issuer’s public address (G…, 56 characters).';
    setErrors(next);
    if (Object.keys(next).length === 0) scan.mutate({ code: c, issuer: i });
  };

  return (
    <>
      <PageHeader
        icon={<Coins className="size-5" />}
        title="Token & Issuer Verification"
        description="On Stellar, an asset is identified by its code AND issuer. Anyone can issue an asset called “USDC”. Check the exact issuer, its published stellar.toml, threat records and lookalike indicators."
      />
      <Card className="mb-6">
        <form onSubmit={submit} className="grid gap-4 sm:grid-cols-[10rem_1fr_auto] sm:items-start">
          <Field htmlFor="code" label="Asset code" error={errors.code}>
            <input
              id="code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              className={cx(inputClass, 'mono')}
              placeholder="USDC"
              autoComplete="off"
            />
          </Field>
          <Field htmlFor="issuer" label="Issuer address" error={errors.issuer}>
            <input
              id="issuer"
              value={issuer}
              onChange={(e) => setIssuer(e.target.value)}
              className={cx(inputClass, 'mono text-xs')}
              placeholder="G…"
              spellCheck={false}
              autoComplete="off"
            />
          </Field>
          <Button type="submit" loading={scan.isPending} className="sm:mt-6">
            Verify asset
          </Button>
        </form>
      </Card>
      <ScanResult
        mutation={scan}
        loadingLabel="Checking issuer, stellar.toml and threat records…"
      />
    </>
  );
}
