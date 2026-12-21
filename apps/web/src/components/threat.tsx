import { ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import { THREAT_LOOKUP_LABELS, type ThreatLookupStatus } from '@stellar-shield/shared';
import { Pill } from './ui';

const STYLE: Record<ThreatLookupStatus, { cls: string; icon: typeof ShieldAlert }> = {
  verified_threat: { cls: 'bg-red-500/15 text-red-300 ring-red-500/40', icon: ShieldAlert },
  community_report: {
    cls: 'bg-amber-500/15 text-amber-200 ring-amber-500/40',
    icon: ShieldQuestion,
  },
  no_known_record: { cls: 'bg-slate-500/10 text-slate-300 ring-slate-500/30', icon: ShieldCheck },
};

export function ThreatStatusBadge({ status }: { status: ThreatLookupStatus }) {
  const { cls, icon: Icon } = STYLE[status];
  return (
    <Pill className={cls}>
      <Icon className="size-3.5" aria-hidden />
      {THREAT_LOOKUP_LABELS[status]}
    </Pill>
  );
}
