import type { DataSource, ScanReport, TransactionDetails } from '@stellar-shield/shared';
import { UpstreamError, type StellarGateway } from '../../stellar/gateway.js';
import { explorerLinks } from '../../stellar/network.js';
import { buildReport, source } from '../report.js';
import type { ThreatLookup } from '../threats/types.js';
import { decodeTransaction } from './decode.js';
import { evaluateTransactionRules } from './rules.js';

export interface TransactionScanDeps {
  gateway: StellarGateway;
  threats: ThreatLookup;
  now?: () => Date;
}

const MAX_DESTINATION_LOOKUPS = 10;

const LIMITATIONS = [
  'Stellar Shield decodes the transaction and applies its implemented rules. It does not simulate execution or predict the exact outcome.',
  'Asset amounts are shown as written in the transaction and are not converted to market value.',
  'Threat intelligence only covers addresses that have been reported or verified. "No known threat record" is not proof that an address is safe.',
  'Stellar Shield never signs, submits or broadcasts the transaction you scan.',
];

const BASE_RECOMMENDATIONS = [
  'Verify the destination address through a trusted channel before signing.',
  'Never share your secret key or recovery phrase. Stellar Shield will never ask for it.',
];

export class TransactionNotFoundError extends Error {
  constructor(hash: string) {
    super(`Transaction ${hash} was not found on this network.`);
    this.name = 'TransactionNotFoundError';
  }
}

async function scan(
  xdr: string,
  deps: TransactionScanDeps,
  meta: { input: 'xdr' | 'hash'; onChain: TransactionDetails['onChain'] },
  extraSources: DataSource[],
): Promise<ScanReport<TransactionDetails>> {
  const { gateway, threats } = deps;
  const now = deps.now?.() ?? new Date();
  const network = gateway.config.network;
  const decoded = decodeTransaction(xdr, gateway.config.passphrase);
  const dataSources: DataSource[] = [
    ...extraSources,
    source('Transaction XDR (decoded locally with the Stellar SDK)', true),
  ];
  const limitations = [...LIMITATIONS];

  const identifiers = [...decoded.accounts, ...decoded.contracts];
  const threatMatches = await threats.lookupMany(identifiers, network);
  dataSources.push(
    source('Stellar Shield threat intelligence', true, {
      note: `${identifiers.length} address(es) checked`,
    }),
  );

  // Check that payment destinations exist (only meaningful before submission).
  const destinationExists = new Map<string, boolean>();
  if (meta.onChain === null) {
    const dests = [
      ...new Set(
        decoded.details.operations
          .filter((o) =>
            [
              'payment',
              'pathPaymentStrictReceive',
              'pathPaymentStrictSend',
              'accountMerge',
            ].includes(o.type),
          )
          .flatMap((o) => o.destinations),
      ),
    ];
    const toCheck = dests.slice(0, MAX_DESTINATION_LOOKUPS);
    try {
      const results = await Promise.all(toCheck.map((a) => gateway.getAccount(a)));
      toCheck.forEach((a, i) => destinationExists.set(a, results[i] !== null));
      if (toCheck.length > 0) {
        dataSources.push(
          source('Horizon (destination accounts)', true, { url: gateway.config.horizonUrl }),
        );
      }
      if (dests.length > toCheck.length) {
        limitations.push(
          `Only the first ${MAX_DESTINATION_LOOKUPS} destination accounts were checked for existence.`,
        );
      }
    } catch (err) {
      const msg = err instanceof UpstreamError ? err.message : 'request failed';
      dataSources.push(
        source('Horizon (destination accounts)', false, {
          url: gateway.config.horizonUrl,
          note: msg,
        }),
      );
      limitations.push(
        'Destination accounts could not be checked because Horizon was unavailable.',
      );
    }
  }

  let findings = evaluateTransactionRules({
    decoded,
    network,
    threats: threatMatches,
    destinationExists,
    now: Math.floor(now.getTime() / 1000),
  });
  if (meta.onChain) {
    // Expiry and submission-time checks are irrelevant once a transaction is in the ledger.
    findings = findings.filter(
      (f) => !['TX_NO_EXPIRY', 'TX_EXPIRED', 'TX_DESTINATION_NOT_FOUND'].includes(f.ruleId),
    );
  }

  const links = explorerLinks(gateway.config);
  for (const f of findings) {
    for (const e of f.evidence) {
      if (!e.url && /^G[A-Z2-7]{55}$/.test(e.value)) e.url = links.account(e.value);
      if (!e.url && /^C[A-Z2-7]{55}$/.test(e.value)) e.url = links.contract(e.value);
    }
  }

  return buildReport<TransactionDetails>({
    scanType: 'transaction',
    subject: decoded.details.hash,
    network,
    findings,
    details: {
      ...decoded.details,
      input: meta.input,
      status: meta.onChain ? 'on_chain' : 'unsubmitted',
      onChain: meta.onChain,
    },
    dataSources,
    limitations,
    baseRecommendations: meta.onChain ? [] : BASE_RECOMMENDATIONS,
    now,
  });
}

export function scanTransactionXdr(xdr: string, deps: TransactionScanDeps) {
  return scan(xdr, deps, { input: 'xdr', onChain: null }, []);
}

export async function scanTransactionHash(hash: string, deps: TransactionScanDeps) {
  const tx = await deps.gateway.getTransaction(hash.toLowerCase());
  if (!tx) throw new TransactionNotFoundError(hash);
  return scan(
    tx.envelope_xdr,
    deps,
    {
      input: 'hash',
      onChain: { successful: tx.successful, ledger: tx.ledger, createdAt: tx.created_at },
    },
    [
      source('Horizon (transaction lookup)', true, {
        url: explorerLinks(deps.gateway.config).tx(tx.hash),
      }),
    ],
  );
}
