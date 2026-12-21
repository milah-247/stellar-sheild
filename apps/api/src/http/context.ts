import type { Db } from '../db/prisma.js';
import type { ThreatService } from '../services/threat-service.js';
import type { ReportStore } from '../services/report-store.js';
import type { StellarGateway } from '../stellar/gateway.js';
import type { ThreatLookup } from '../security/threats/types.js';

export interface AppContext {
  db: Db;
  gateway: StellarGateway;
  threatService: ThreatService;
  /** Lookup used by scanners; defaults to threatService. */
  threats: ThreatLookup;
  reports: ReportStore;
  secureCookies: boolean;
  adminToken?: string;
  now?: () => Date;
}
