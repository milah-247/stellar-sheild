import { FileCode2, Upload } from 'lucide-react';
import { useState, type ChangeEvent, type FormEvent } from 'react';
import { CONTRACT_ID_PATTERN, MAX_CONTRACT_SOURCE_LENGTH } from '@stellar-shield/shared';
import { ScanResult } from '../components/ScanResult';
import { Button, Card, Field, PageHeader, cx, inputClass } from '../components/ui';
import { useScan } from '../hooks/useScan';
import { api } from '../services/api';

export function ContractAnalyzer() {
  const [source, setSource] = useState('');
  const [contractId, setContractId] = useState('');
  const [error, setError] = useState<string | null>(null);
  const scan = useScan((v: { source?: string; contractId?: string }) => api.analyzeContract(v));

  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_CONTRACT_SOURCE_LENGTH) return setError('File is too large (max 200 KB).');
    setSource(await file.text());
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const id = contractId.trim();
    if (!source.trim() && !id)
      return setError('Paste Soroban Rust source, enter a contract ID, or both.');
    if (id && !CONTRACT_ID_PATTERN.test(id))
      return setError('Contract IDs start with C and are 56 characters long.');
    if (source.length > MAX_CONTRACT_SOURCE_LENGTH)
      return setError('Source is too long (max 200,000 characters).');
    setError(null);
    scan.mutate({ source: source.trim() ? source : undefined, contractId: id || undefined });
  };

  return (
    <>
      <PageHeader
        icon={<FileCode2 className="size-5" />}
        title="Soroban Contract Analyzer"
        description="Preliminary static analysis of Soroban Rust source for authorization, access-control, input-validation, arithmetic, external-call and denial-of-service weaknesses. It is not a formal audit."
      />
      <Card className="mb-6">
        <form onSubmit={submit} className="space-y-4">
          <Field
            htmlFor="source"
            label="Contract source (lib.rs)"
            hint="Paste the file that contains #[contractimpl]. Helpers in other files are not seen, which can hide authorization done elsewhere."
          >
            <textarea
              id="source"
              rows={12}
              value={source}
              onChange={(e) => setSource(e.target.value)}
              className={cx(inputClass, 'mono text-xs leading-relaxed')}
              placeholder={
                '#![no_std]\nuse soroban_sdk::{contract, contractimpl, Address, Env};\n…'
              }
              spellCheck={false}
            />
          </Field>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-ink-600 px-3 py-1.5 text-ink-300 hover:bg-ink-800">
              <Upload className="size-3.5" aria-hidden /> Load .rs file
              <input type="file" accept=".rs,text/plain" className="sr-only" onChange={onFile} />
            </label>
            <span className="text-ink-400">{source.length.toLocaleString()} characters</span>
          </div>
          <Field
            htmlFor="cid"
            label="Contract ID (optional)"
            hint="Fetches on-chain WASM metadata. Source cannot be retrieved from the chain, so the source above is what gets analyzed."
          >
            <input
              id="cid"
              value={contractId}
              onChange={(e) => setContractId(e.target.value)}
              className={cx(inputClass, 'mono text-xs')}
              placeholder="C…"
              spellCheck={false}
            />
          </Field>
          {error && <p className="text-xs text-red-300">{error}</p>}
          <Button type="submit" loading={scan.isPending}>
            Analyze contract
          </Button>
        </form>
      </Card>
      <ScanResult mutation={scan} loadingLabel="Parsing source and running rules…" />
    </>
  );
}
