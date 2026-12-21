import { useMutation, useQuery } from '@tanstack/react-query';
import { Plus, Radar, Search, Trash2 } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { THREAT_CATEGORIES, type ThreatReportBody } from '@stellar-shield/shared';
import { ThreatStatusBadge } from '../components/threat';
import {
  Button,
  Card,
  CopyText,
  EmptyState,
  ErrorState,
  Field,
  PageHeader,
  Pill,
  Spinner,
  cx,
  inputClass,
} from '../components/ui';
import { ApiRequestError, api } from '../services/api';
import { formatDate, shortAddr } from '../utils/format';

const ID_PATTERN = /^[GC][A-Z2-7]{55}$/;

function Lookup() {
  const [id, setId] = useState('');
  const [error, setError] = useState<string | null>(null);
  const lookup = useMutation({ mutationFn: api.threatLookup });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const v = id.trim();
    if (!ID_PATTERN.test(v))
      return setError('Enter a Stellar account (G…) or contract (C…) address.');
    setError(null);
    lookup.mutate(v);
  };
  const r = lookup.data;
  return (
    <Card title="Look up an address">
      <form onSubmit={submit} className="flex flex-col gap-3 sm:flex-row sm:items-start">
        <div className="flex-1">
          <Field htmlFor="lookup" label="Address" error={error}>
            <input
              id="lookup"
              value={id}
              onChange={(e) => setId(e.target.value)}
              className={cx(inputClass, 'mono text-xs')}
              placeholder="G… or C…"
              spellCheck={false}
            />
          </Field>
        </div>
        <Button type="submit" loading={lookup.isPending} className="sm:mt-6">
          <Search className="size-4" aria-hidden /> Check
        </Button>
      </form>
      <div className="mt-4">
        {lookup.isError && <ErrorState error={lookup.error} />}
        {r && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-3">
              <ThreatStatusBadge status={r.status} />
              <CopyText value={r.identifier} />
            </div>
            {r.records.map((rec) => (
              <div key={rec.id} className="rounded-md bg-ink-950/60 p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2 text-xs text-ink-400">
                  <span className="font-medium text-ink-200">{rec.category}</span>· {rec.confidence}{' '}
                  confidence · source: {rec.source}
                  {rec.isDemoData && (
                    <Pill className="bg-violet-500/15 text-violet-200 ring-violet-500/40">
                      Demo test data
                    </Pill>
                  )}
                </div>
                <p className="mt-1 text-ink-300">{rec.description}</p>
                {rec.evidence.length > 0 && (
                  <ul className="mt-2 list-disc pl-4 text-xs text-ink-400">
                    {rec.evidence.map((e) => (
                      <li key={e} className="break-anywhere">
                        {e}
                      </li>
                    ))}
                  </ul>
                )}
                <p className="mt-2 text-[11px] text-ink-400">
                  Added {formatDate(rec.createdAt)}
                  {rec.lastReviewedAt && ` · reviewed ${formatDate(rec.lastReviewedAt)}`}
                </p>
              </div>
            ))}
            {r.pendingReportCount > 0 && (
              <p className="text-xs text-ink-400">
                {r.pendingReportCount} community report(s) awaiting moderation. Pending reports are
                not treated as evidence.
              </p>
            )}
            <p className="text-xs text-ink-400">{r.disclaimer}</p>
          </div>
        )}
      </div>
    </Card>
  );
}

function ReportForm() {
  const [form, setForm] = useState({
    identifier: '',
    entityType: 'account' as ThreatReportBody['entityType'],
    category: 'scam' as ThreatReportBody['category'],
    reason: '',
  });
  const [evidence, setEvidence] = useState<string[]>(['']);
  const [localError, setLocalError] = useState<string | null>(null);
  const submitReport = useMutation({ mutationFn: api.reportThreat });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const ev = evidence.map((x) => x.trim()).filter(Boolean);
    if (!ID_PATTERN.test(form.identifier.trim()))
      return setLocalError('Enter a valid G… or C… address.');
    if (form.reason.trim().length < 20)
      return setLocalError('Please describe what happened (at least 20 characters).');
    if (ev.length === 0)
      return setLocalError(
        'Add at least one piece of evidence, such as a transaction hash or link.',
      );
    setLocalError(null);
    submitReport.mutate({
      ...form,
      identifier: form.identifier.trim(),
      reason: form.reason.trim(),
      evidence: ev,
    });
  };

  if (submitReport.isSuccess) {
    return (
      <Card title="Report an address">
        <p className="text-sm text-emerald-300">{submitReport.data.message}</p>
        <Button
          variant="secondary"
          className="mt-4"
          onClick={() => {
            submitReport.reset();
            setForm({ ...form, identifier: '', reason: '' });
            setEvidence(['']);
          }}
        >
          Submit another report
        </Button>
      </Card>
    );
  }

  const apiError = submitReport.error instanceof ApiRequestError ? submitReport.error : null;
  return (
    <Card
      title="Report an address"
      subtitle="Reports are reviewed by moderators before publication and are always labelled as community reports, never as confirmed scams."
    >
      <form onSubmit={submit} className="space-y-4">
        <Field htmlFor="r-id" label="Address">
          <input
            id="r-id"
            value={form.identifier}
            onChange={(e) => setForm({ ...form, identifier: e.target.value })}
            className={cx(inputClass, 'mono text-xs')}
            placeholder="G… or C…"
            spellCheck={false}
          />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field htmlFor="r-type" label="Entity type">
            <select
              id="r-type"
              value={form.entityType}
              onChange={(e) => setForm({ ...form, entityType: e.target.value as never })}
              className={inputClass}
            >
              <option value="account">Account</option>
              <option value="asset_issuer">Asset issuer</option>
              <option value="contract">Contract</option>
            </select>
          </Field>
          <Field htmlFor="r-cat" label="Category">
            <select
              id="r-cat"
              value={form.category}
              onChange={(e) => setForm({ ...form, category: e.target.value as never })}
              className={inputClass}
            >
              {THREAT_CATEGORIES.map((c) => (
                <option key={c} value={c}>
                  {c.replace('_', ' ')}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <Field
          htmlFor="r-reason"
          label="What happened?"
          hint="Describe facts you observed. Avoid personal information about yourself or others."
        >
          <textarea
            id="r-reason"
            rows={4}
            value={form.reason}
            onChange={(e) => setForm({ ...form, reason: e.target.value })}
            className={inputClass}
            maxLength={2000}
          />
        </Field>
        <fieldset className="space-y-2">
          <legend className="text-xs font-medium tracking-wide text-ink-300 uppercase">
            Evidence
          </legend>
          {evidence.map((ev, i) => (
            <div key={i} className="flex gap-2">
              <input
                aria-label={`Evidence ${i + 1}`}
                value={ev}
                onChange={(e) =>
                  setEvidence(evidence.map((x, j) => (j === i ? e.target.value : x)))
                }
                className={cx(inputClass, 'text-xs')}
                placeholder="Transaction hash, link or description"
                maxLength={1000}
              />
              {evidence.length > 1 && (
                <button
                  type="button"
                  onClick={() => setEvidence(evidence.filter((_, j) => j !== i))}
                  className="rounded p-2 text-ink-400 hover:text-red-300"
                  aria-label="Remove evidence"
                >
                  <Trash2 className="size-4" />
                </button>
              )}
            </div>
          ))}
          {evidence.length < 10 && (
            <Button
              type="button"
              variant="ghost"
              onClick={() => setEvidence([...evidence, ''])}
              className="px-2 py-1 text-xs"
            >
              <Plus className="size-3.5" aria-hidden /> Add evidence
            </Button>
          )}
        </fieldset>
        {(localError || submitReport.error) && (
          <p className="text-xs text-red-300" role="alert">
            {localError ??
              (apiError?.code === 'RATE_LIMITED'
                ? 'You have submitted several reports recently. Please try again later.'
                : submitReport.error?.message)}
          </p>
        )}
        <Button type="submit" loading={submitReport.isPending}>
          Submit report for review
        </Button>
      </form>
    </Card>
  );
}

function RecordList() {
  const [status, setStatus] = useState('');
  const q = useQuery({
    queryKey: ['threats', status],
    queryFn: () => api.threatRecords({ status: status || undefined }),
  });
  return (
    <Card
      title="Published records"
      actions={
        <select
          aria-label="Filter records"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className={cx(inputClass, 'w-auto py-1.5 text-xs')}
        >
          <option value="">All</option>
          <option value="verified">Verified threats</option>
          <option value="community_reported">Community reports</option>
        </select>
      }
    >
      {q.isPending ? (
        <Spinner />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : q.data.items.length === 0 ? (
        <EmptyState title="No published records" />
      ) : (
        <ul className="divide-y divide-ink-800">
          {q.data.items.map((r) => (
            <li key={r.id} className="flex flex-wrap items-center gap-2 py-2.5 text-xs">
              <ThreatStatusBadge
                status={
                  r.verificationStatus === 'verified' ? 'verified_threat' : 'community_report'
                }
              />
              <CopyText value={r.identifier} display={shortAddr(r.identifier, 8)} />
              <span className="text-ink-400">{r.category}</span>
              {r.isDemoData && (
                <Pill className="bg-violet-500/15 text-violet-200 ring-violet-500/40">Demo</Pill>
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

export function ThreatIntelligence() {
  return (
    <>
      <PageHeader
        icon={<Radar className="size-5" />}
        title="Threat Intelligence"
        description="Three distinct states: Verified Threat (reviewed with evidence), Community Report (unverified, published after moderation) and No Known Threat Record (which never means “safe”)."
      />
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-6">
          <Lookup />
          <RecordList />
        </div>
        <ReportForm />
      </div>
    </>
  );
}
