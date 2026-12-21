import type {
  AssetDetails,
  AssetTomlInfo,
  DataSource,
  Finding,
  ScanReport,
} from '@stellar-shield/shared';
import {
  UpstreamError,
  type HorizonAccount,
  type HorizonAsset,
  type StellarGateway,
} from '../../stellar/gateway.js';
import { explorerLinks } from '../../stellar/network.js';
import { buildReport, source } from '../report.js';
import { threatMatchFinding } from '../threats/findings.js';
import type { ThreatLookup, ThreatMatch } from '../threats/types.js';
import { KNOWN_ASSETS } from './known-assets.js';
import { findLookalikes, type LookalikeMatch } from './lookalike.js';
import type { StellarNetwork } from '@stellar-shield/shared';

export interface AssetScanDeps {
  gateway: StellarGateway;
  threats: ThreatLookup;
  now?: () => Date;
}

const LIMITATIONS = [
  'An asset existing on-chain does not make it legitimate, and limited metadata does not make it malicious.',
  'A stellar.toml proves who controls the issuer’s home domain, not that the organisation behind the domain is the brand the asset name suggests.',
  'Lookalike detection compares against a small curated list of well-known assets.',
];

interface TomlCurrency {
  code?: string;
  issuer?: string;
  name?: string;
  desc?: string;
  image?: string;
  anchor_asset_type?: string;
}

export function tomlInfo(
  domain: string,
  toml: Record<string, unknown> | null,
  error: string | null,
  code: string,
  issuer: string,
): AssetTomlInfo {
  if (!toml)
    return {
      domain,
      fetched: false,
      error,
      listsThisAsset: false,
      currency: null,
      organizationName: null,
    };
  const currencies = Array.isArray(toml.CURRENCIES) ? (toml.CURRENCIES as TomlCurrency[]) : [];
  const listed = currencies.find((c) => c.code === code && c.issuer === issuer);
  const doc = (toml.DOCUMENTATION ?? {}) as { ORG_NAME?: string };
  return {
    domain,
    fetched: true,
    error: null,
    listsThisAsset: Boolean(listed),
    currency: listed
      ? {
          name: listed.name,
          description: listed.desc,
          image: listed.image,
          anchorAssetType: listed.anchor_asset_type,
        }
      : null,
    organizationName: typeof doc.ORG_NAME === 'string' ? doc.ORG_NAME : null,
  };
}

export interface AssetRuleContext {
  network: StellarNetwork;
  code: string;
  issuer: string;
  asset: HorizonAsset | null;
  issuerAccount: HorizonAccount | null;
  toml: AssetTomlInfo | null;
  lookalikes: LookalikeMatch[];
  issuerThreat: ThreatMatch | undefined;
}

export function evaluateAssetRules(ctx: AssetRuleContext): Finding[] {
  const findings: Finding[] = [];
  const id = `${ctx.code}:${ctx.issuer}`;
  const HZ = 'Horizon';

  if (ctx.issuerThreat) {
    findings.push(
      threatMatchFinding(ctx.issuerThreat, {
        ruleIdPrefix: 'ASSET_ISSUER',
        role: 'Asset issuer',
        recommendation: 'Do not acquire or trade this asset.',
      }),
    );
  }

  for (const m of ctx.lookalikes) {
    const strong = m.type !== 'similar';
    findings.push({
      ruleId:
        m.type === 'native'
          ? 'ASSET_IMITATES_NATIVE_XLM'
          : m.type === 'exact_code'
            ? 'ASSET_CODE_IMPERSONATION'
            : 'ASSET_SIMILAR_CODE',
      title:
        m.type === 'native' ? 'Issued asset uses the name of native XLM' : `May imitate ${m.name}`,
      severity: strong ? 'high' : 'medium',
      confidence: strong ? 'high' : 'medium',
      kind: 'potential',
      category: 'impersonation',
      description: m.reason,
      evidence: [
        { label: 'Scanned asset', value: id, source: 'Request input' },
        {
          label: 'Well-known asset',
          value: m.issuer === 'native' ? 'XLM (native, no issuer)' : `${m.code}:${m.issuer}`,
          source: 'Stellar Shield reference list',
        },
      ],
      impact:
        'Impersonating assets are used to sell worthless tokens or lure holders to phishing sites.',
      recommendation: 'Only use the asset whose issuer is published by the official organisation.',
    });
  }

  const known = KNOWN_ASSETS[ctx.network].find(
    (k) => k.code === ctx.code && k.issuer === ctx.issuer,
  );
  if (known) {
    findings.push({
      ruleId: 'ASSET_MATCHES_REFERENCE_LIST',
      title: `Matches the well-known ${known.name}`,
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'identity',
      description: `This code and issuer exactly match Stellar Shield's reference entry for ${known.name} (${known.domain}). The reference list exists to detect imitations; it is not an endorsement.`,
      evidence: [
        {
          label: 'Reference entry',
          value: `${known.code}:${known.issuer}`,
          source: 'Stellar Shield reference list',
        },
      ],
    });
  }

  if (!ctx.issuerAccount) return findings;
  const homeDomain = ctx.issuerAccount.home_domain;

  if (!homeDomain) {
    findings.push({
      ruleId: 'ASSET_NO_HOME_DOMAIN',
      title: 'Issuer has no home domain',
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'metadata',
      description:
        'The issuer account does not publish a home domain, so no stellar.toml metadata can be checked. This is common for test and community assets and is not evidence of wrongdoing.',
      evidence: [{ label: 'home_domain', value: '(not set)', source: HZ }],
    });
  } else if (ctx.toml && !ctx.toml.fetched) {
    findings.push({
      ruleId: 'ASSET_TOML_UNAVAILABLE',
      title: 'Issuer’s stellar.toml could not be loaded',
      severity: 'low',
      confidence: 'medium',
      kind: 'informational',
      category: 'metadata',
      description: `The issuer points to ${homeDomain}, but its stellar.toml could not be retrieved, so the domain’s claim over this asset cannot be confirmed.`,
      evidence: [{ label: 'Error', value: ctx.toml.error ?? 'unknown', source: 'stellar.toml' }],
    });
  } else if (ctx.toml && !ctx.toml.listsThisAsset) {
    // On testnet, organisations frequently publish only their mainnet assets, so this is weak evidence there.
    const testnet = ctx.network === 'testnet' && ctx.lookalikes.length === 0;
    findings.push({
      ruleId: 'ASSET_TOML_DOES_NOT_LIST_ASSET',
      title: 'Home domain does not list this asset',
      severity: testnet ? 'informational' : ctx.lookalikes.length > 0 ? 'high' : 'medium',
      confidence: testnet ? 'low' : 'medium',
      kind: testnet ? 'informational' : 'potential',
      category: 'metadata',
      description: `The issuer claims ${homeDomain} as its home domain, but that domain’s stellar.toml does not list ${id}. Anyone can set any home domain, so an unconfirmed link should not be trusted.${
        testnet
          ? ' On Testnet this is common: many organisations publish only their mainnet assets in stellar.toml.'
          : ''
      }`,
      evidence: [
        {
          label: 'Home domain',
          value: homeDomain,
          source: HZ,
          url: `https://${homeDomain}/.well-known/stellar.toml`,
        },
      ],
      impact:
        'The asset may be presenting itself as associated with an organisation that does not recognise it.',
      recommendation: 'Treat the domain association as unverified.',
    });
  } else if (ctx.toml?.listsThisAsset) {
    findings.push({
      ruleId: 'ASSET_TOML_CONFIRMED',
      title: `${homeDomain} lists this asset`,
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'metadata',
      description: `The stellar.toml at ${homeDomain} lists ${id}${ctx.toml.currency?.name ? ` as "${ctx.toml.currency.name}"` : ''}. This confirms control of the domain, not the reputation of the organisation behind it.`,
      evidence: [
        {
          label: 'stellar.toml',
          value: `https://${homeDomain}/.well-known/stellar.toml`,
          source: 'stellar.toml',
          url: `https://${homeDomain}/.well-known/stellar.toml`,
        },
      ],
    });
  }

  const flags = ctx.issuerAccount.flags;
  if (flags.auth_clawback_enabled) {
    findings.push({
      ruleId: 'ASSET_CLAWBACK_ENABLED',
      title: 'Issuer can claw back balances',
      severity: 'low',
      confidence: 'high',
      kind: 'informational',
      category: 'asset_authorization',
      description:
        'The issuer has clawback enabled: it can remove this asset from holders’ accounts. This is normal for some regulated assets but means holders do not have final control.',
      evidence: [{ label: 'auth_clawback_enabled', value: 'true', source: HZ }],
    });
  }
  if (flags.auth_revocable) {
    findings.push({
      ruleId: 'ASSET_AUTH_REVOCABLE',
      title: 'Issuer can freeze holders',
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'asset_authorization',
      description:
        'The issuer can revoke a holder’s authorization, freezing their balance. Common for regulated stablecoins.',
      evidence: [{ label: 'auth_revocable', value: 'true', source: HZ }],
    });
  }
  const masterWeight = ctx.issuerAccount.signers.find((s) => s.key === ctx.issuer)?.weight ?? 0;
  if (masterWeight === 0 && ctx.issuerAccount.signers.every((s) => s.weight === 0)) {
    findings.push({
      ruleId: 'ASSET_ISSUER_LOCKED',
      title: 'Issuer account is locked (fixed supply)',
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'supply',
      description: 'No key can sign for the issuer, so no more of this asset can ever be issued.',
      evidence: [{ label: 'Signers with weight > 0', value: '0', source: HZ }],
    });
  }

  if (!ctx.asset) {
    findings.push({
      ruleId: 'ASSET_NO_TRUSTLINES',
      title: 'No holders found for this asset',
      severity: 'informational',
      confidence: 'high',
      kind: 'informational',
      category: 'market',
      description: `Horizon has no asset record for ${id}, meaning no account currently holds a trustline to it.`,
      evidence: [{ label: 'Horizon /assets', value: 'no record', source: HZ }],
    });
  }

  return findings;
}

export async function scanAsset(
  code: string,
  issuer: string,
  deps: AssetScanDeps,
): Promise<ScanReport<AssetDetails>> {
  const { gateway, threats } = deps;
  const now = deps.now?.() ?? new Date();
  const network = gateway.config.network;
  const links = explorerLinks(gateway.config);
  const dataSources: DataSource[] = [];
  const subject = `${code}:${issuer}`;
  const lookalikes = findLookalikes(code, issuer, network);
  const issuerThreat = (await threats.lookupMany([issuer], network)).get(issuer);
  const threatStatus = issuerThreat?.status ?? 'no_known_record';

  let asset: HorizonAsset | null;
  let issuerAccount: HorizonAccount | null;
  try {
    [asset, issuerAccount] = await Promise.all([
      gateway.getAsset(code, issuer),
      gateway.getAccount(issuer),
    ]);
    dataSources.push(source('Horizon (asset & issuer)', true, { url: links.asset(code, issuer) }));
  } catch (err) {
    const msg = err instanceof UpstreamError ? err.message : 'request failed';
    dataSources.push(
      source('Horizon (asset & issuer)', false, { url: gateway.config.horizonUrl, note: msg }),
    );
    const findings = evaluateAssetRules({
      network,
      code,
      issuer,
      asset: null,
      issuerAccount: null,
      toml: null,
      lookalikes,
      issuerThreat,
    });
    return buildReport({
      scanType: 'asset',
      subject,
      network,
      findings,
      details: {
        code,
        issuer,
        exists: false,
        stats: null,
        issuerAccount: {
          exists: false,
          homeDomain: null,
          masterWeight: null,
          signerCount: null,
          flags: null,
        },
        toml: null,
        lookalikes,
        threatStatus,
      },
      dataSources,
      limitations: LIMITATIONS,
      // Offline checks (lookalikes, threat records) still run, but the asset itself was not inspected.
      insufficientData: findings.length > 0 ? null : `Asset data could not be retrieved (${msg}).`,
      now,
    });
  }

  let toml: AssetTomlInfo | null = null;
  if (issuerAccount?.home_domain) {
    const domain = issuerAccount.home_domain;
    try {
      const raw = await gateway.resolveToml(domain);
      toml = tomlInfo(domain, raw, null, code, issuer);
      dataSources.push(
        source('stellar.toml', true, { url: `https://${domain}/.well-known/stellar.toml` }),
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'request failed';
      toml = tomlInfo(domain, null, msg, code, issuer);
      dataSources.push(
        source('stellar.toml', false, {
          url: `https://${domain}/.well-known/stellar.toml`,
          note: msg,
        }),
      );
    }
  }
  dataSources.push(source('Stellar Shield threat intelligence', true));

  const findings = evaluateAssetRules({
    network,
    code,
    issuer,
    asset,
    issuerAccount,
    toml,
    lookalikes,
    issuerThreat,
  });
  const holders = asset?.accounts
    ? asset.accounts.authorized +
      asset.accounts.authorized_to_maintain_liabilities +
      asset.accounts.unauthorized
    : null;

  return buildReport({
    scanType: 'asset',
    subject,
    network,
    findings,
    details: {
      code,
      issuer,
      exists: Boolean(asset),
      stats: asset
        ? {
            holders,
            amount: asset.balances?.authorized ?? null,
            claimableBalances: asset.num_claimable_balances ?? null,
            liquidityPools: asset.num_liquidity_pools ?? null,
          }
        : null,
      issuerAccount: issuerAccount
        ? {
            exists: true,
            homeDomain: issuerAccount.home_domain ?? null,
            masterWeight: issuerAccount.signers.find((s) => s.key === issuer)?.weight ?? 0,
            signerCount: issuerAccount.signers.length,
            flags: {
              authRequired: issuerAccount.flags.auth_required,
              authRevocable: issuerAccount.flags.auth_revocable,
              authImmutable: issuerAccount.flags.auth_immutable,
              authClawbackEnabled: issuerAccount.flags.auth_clawback_enabled,
            },
          }
        : { exists: false, homeDomain: null, masterWeight: null, signerCount: null, flags: null },
      toml,
      lookalikes,
      threatStatus,
    },
    dataSources,
    limitations: LIMITATIONS,
    insufficientData:
      !issuerAccount && findings.length === 0
        ? `The issuer account does not exist on ${network}, so the asset cannot be inspected.`
        : null,
    baseRecommendations: [
      'Before adding a trustline, compare the full issuer address with the one the official organisation publishes.',
    ],
    now,
  });
}
