import type { DataSource, ScanReport, WalletDetails } from '@stellar-shield/shared';
import { UpstreamError, type StellarGateway } from '../../stellar/gateway.js';
import { explorerLinks } from '../../stellar/network.js';
import { buildReport, source } from '../report.js';
import { threatMatchFinding } from '../threats/findings.js';
import type { ThreatLookup } from '../threats/types.js';
import { evaluateWalletRules, extractInteractions, flaggedCounterparties } from './rules.js';

export interface WalletScanDeps {
  gateway: StellarGateway;
  threats: ThreatLookup;
  now?: () => Date;
}

const HISTORY_LIMIT = 200;

const LIMITATIONS = [
  `Only the most recent ${HISTORY_LIMIT} operations and ${HISTORY_LIMIT} payments are analyzed.`,
  'A new account, low activity or unfamiliar counterparties are not treated as suspicious.',
  'The score measures observed on-chain indicators only. It says nothing about whether the secret key is stored safely or about future activity.',
  'Threat intelligence only covers addresses that have been reported or verified.',
];

function emptyDetails(address: string): WalletDetails {
  return {
    address,
    exists: false,
    sequence: null,
    subentryCount: null,
    homeDomain: null,
    balances: [],
    signers: [],
    thresholds: null,
    flags: null,
    activity: {
      operationsAnalyzed: 0,
      paymentsAnalyzed: 0,
      oldestAnalyzedAt: null,
      newestAnalyzedAt: null,
      distinctCounterparties: 0,
    },
    flaggedCounterparties: [],
    selfThreatStatus: 'no_known_record',
  };
}

export async function scanWallet(
  address: string,
  deps: WalletScanDeps,
): Promise<ScanReport<WalletDetails>> {
  const { gateway, threats } = deps;
  const now = deps.now?.() ?? new Date();
  const network = gateway.config.network;
  const links = explorerLinks(gateway.config);
  const dataSources: DataSource[] = [];

  let account;
  try {
    account = await gateway.getAccount(address);
    dataSources.push(source('Horizon (account)', true, { url: links.account(address) }));
  } catch (err) {
    const msg = err instanceof UpstreamError ? err.message : 'request failed';
    dataSources.push(
      source('Horizon (account)', false, { url: gateway.config.horizonUrl, note: msg }),
    );
    return buildReport({
      scanType: 'wallet',
      subject: address,
      network,
      findings: [],
      details: emptyDetails(address),
      dataSources,
      limitations: LIMITATIONS,
      insufficientData: `Account data could not be retrieved (${msg}). No assessment was made.`,
      now,
    });
  }

  const selfMatch = (await threats.lookupMany([address], network)).get(address);

  if (!account) {
    // A missing account can still match a threat record (e.g. a merged scam account).
    const findings = selfMatch
      ? [threatMatchFinding(selfMatch, { ruleIdPrefix: 'WALLET_SUBJECT', role: 'Scanned account' })]
      : [];
    return buildReport({
      scanType: 'wallet',
      subject: address,
      network,
      findings,
      details: {
        ...emptyDetails(address),
        selfThreatStatus: selfMatch?.status ?? 'no_known_record',
      },
      dataSources: [...dataSources, source('Stellar Shield threat intelligence', true)],
      limitations: LIMITATIONS,
      insufficientData: `The account does not exist on ${network}. It may be unfunded, merged, or on another network.`,
      now,
    });
  }

  let operations: Awaited<ReturnType<StellarGateway['getRecentOperations']>> = [];
  let payments: Awaited<ReturnType<StellarGateway['getRecentPayments']>> = [];
  const limitations = [...LIMITATIONS];
  let historyFailed: string | null = null;
  try {
    [operations, payments] = await Promise.all([
      gateway.getRecentOperations(address, HISTORY_LIMIT),
      gateway.getRecentPayments(address, HISTORY_LIMIT),
    ]);
    dataSources.push(
      source('Horizon (operations & payments)', true, { url: gateway.config.horizonUrl }),
    );
  } catch (err) {
    historyFailed = err instanceof UpstreamError ? err.message : 'request failed';
    dataSources.push(
      source('Horizon (operations & payments)', false, {
        url: gateway.config.horizonUrl,
        note: historyFailed,
      }),
    );
  }

  const interactions = extractInteractions(address, operations);
  const issuers = account.balances.flatMap((b) => (b.asset_issuer ? [b.asset_issuer] : []));
  const lookupIds = [...new Set([address, ...interactions.map((i) => i.counterparty), ...issuers])];
  const threatMatches = await threats.lookupMany(lookupIds, network);
  dataSources.push(
    source('Stellar Shield threat intelligence', true, {
      note: `${lookupIds.length} address(es) checked`,
    }),
  );

  const findings = evaluateWalletRules({
    address,
    network,
    account,
    operations,
    payments,
    interactions,
    threats: threatMatches,
  });
  for (const f of findings) {
    for (const e of f.evidence) {
      if (!e.url && /^G[A-Z2-7]{55}$/.test(e.value)) e.url = links.account(e.value);
      if (!e.url && /^[0-9a-f]{64}$/.test(e.value)) e.url = links.tx(e.value);
    }
  }

  const times = operations.map((o) => o.created_at).sort();
  const details: WalletDetails = {
    address,
    exists: true,
    sequence: account.sequence,
    subentryCount: account.subentry_count,
    homeDomain: account.home_domain ?? null,
    balances: account.balances.map((b) => ({
      asset:
        b.asset_type === 'native'
          ? 'native'
          : b.liquidity_pool_id
            ? `liquidity_pool:${b.liquidity_pool_id}`
            : `${b.asset_code}:${b.asset_issuer}`,
      balance: b.balance,
      limit: b.limit,
      isAuthorized: b.is_authorized,
    })),
    signers: account.signers,
    thresholds: {
      low: account.thresholds.low_threshold,
      medium: account.thresholds.med_threshold,
      high: account.thresholds.high_threshold,
    },
    flags: {
      authRequired: account.flags.auth_required,
      authRevocable: account.flags.auth_revocable,
      authImmutable: account.flags.auth_immutable,
      authClawbackEnabled: account.flags.auth_clawback_enabled,
    },
    activity: {
      operationsAnalyzed: operations.length,
      paymentsAnalyzed: payments.length,
      oldestAnalyzedAt: times[0] ?? null,
      newestAnalyzedAt: times[times.length - 1] ?? null,
      distinctCounterparties: new Set(interactions.map((i) => i.counterparty)).size,
    },
    flaggedCounterparties: flaggedCounterparties({ interactions, threats: threatMatches }),
    selfThreatStatus: selfMatch?.status ?? 'no_known_record',
  };

  if (historyFailed) {
    limitations.push(
      'Transaction history could not be retrieved, so counterparty and activity checks were not performed.',
    );
  }

  return buildReport({
    scanType: 'wallet',
    subject: address,
    network,
    findings,
    details,
    dataSources,
    limitations,
    // Without history, a "clean" result would overstate what was checked.
    insufficientData:
      historyFailed && findings.length === 0
        ? `Transaction history could not be retrieved (${historyFailed}).`
        : null,
    baseRecommendations: [
      'Review your account signers regularly and remove any you do not recognise.',
    ],
    now,
  });
}
