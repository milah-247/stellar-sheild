import type { StellarNetwork, ThreatRecordDto } from '@stellar-shield/shared';

export type ThreatMatchStatus = 'verified_threat' | 'community_report';

export interface ThreatMatch {
  identifier: string;
  status: ThreatMatchStatus;
  record: ThreatRecordDto;
}

/** Looks up threat intelligence for many identifiers at once. */
export interface ThreatLookup {
  lookupMany(identifiers: string[], network: StellarNetwork): Promise<Map<string, ThreatMatch>>;
}

/** Simple in-memory implementation used by unit tests and as a fallback. */
export class StaticThreatLookup implements ThreatLookup {
  constructor(private readonly records: ThreatRecordDto[]) {}
  async lookupMany(identifiers: string[], network: StellarNetwork) {
    const wanted = new Set(identifiers);
    const out = new Map<string, ThreatMatch>();
    for (const r of this.records) {
      if (r.network !== network || !wanted.has(r.identifier)) continue;
      out.set(r.identifier, {
        identifier: r.identifier,
        status: r.verificationStatus === 'verified' ? 'verified_threat' : 'community_report',
        record: r,
      });
    }
    return out;
  }
}
