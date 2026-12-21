import { describe, expect, it } from 'vitest';
import { findLookalikes, levenshtein, normalizeCode } from '../../src/security/asset/lookalike.js';
import { evaluateAssetRules, tomlInfo } from '../../src/security/asset/scanner.js';
import type { HorizonAccount } from '../../src/stellar/gateway.js';
import { ISSUER } from '../fixtures/tx.js';

const REAL_USDC = 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5';
const FAKE = ISSUER.publicKey();

const issuerAccount = (over: Partial<HorizonAccount> = {}): HorizonAccount => ({
  account_id: FAKE,
  sequence: '1',
  subentry_count: 0,
  thresholds: { low_threshold: 0, med_threshold: 0, high_threshold: 0 },
  flags: {
    auth_required: false,
    auth_revocable: false,
    auth_immutable: false,
    auth_clawback_enabled: false,
  },
  balances: [],
  signers: [{ key: FAKE, weight: 1, type: 'ed25519_public_key' }],
  ...over,
});

describe('lookalike detection', () => {
  it('helpers', () => {
    expect(normalizeCode('USDC0')).toBe('USDCO');
    expect(levenshtein('USDC', 'USDT')).toBe(1);
  });
  it('genuine asset is not a lookalike', () =>
    expect(findLookalikes('USDC', REAL_USDC, 'testnet')).toEqual([]));
  it('same code, other issuer', () =>
    expect(findLookalikes('USDC', FAKE, 'testnet')[0]?.type).toBe('exact_code'));
  it('confusable characters', () =>
    expect(findLookalikes('U5DC', FAKE, 'testnet')[0]?.type).toBe('similar'));
  it('one-character difference', () =>
    expect(findLookalikes('USDD', FAKE, 'testnet')[0]?.type).toBe('similar'));
  it('issued XLM imitates the native asset', () =>
    expect(findLookalikes('XLM', FAKE, 'testnet')[0]?.type).toBe('native'));
  it('unrelated codes are not flagged', () =>
    expect(findLookalikes('MYTOKEN', FAKE, 'testnet')).toEqual([]));
  it('is network-specific', () => {
    expect(findLookalikes('USDC', REAL_USDC, 'mainnet')[0]?.type).toBe('exact_code');
  });
});

describe('asset rules', () => {
  const base = {
    network: 'testnet' as const,
    code: 'MYTOKEN',
    issuer: FAKE,
    asset: null,
    toml: null,
    lookalikes: [],
    issuerThreat: undefined,
  };

  it('missing metadata alone is informational, not risk', () => {
    const fs = evaluateAssetRules({ ...base, issuerAccount: issuerAccount() });
    expect(fs.every((f) => f.severity === 'informational')).toBe(true);
    expect(fs.map((f) => f.ruleId)).toContain('ASSET_NO_HOME_DOMAIN');
  });

  it('confirms a toml listing', () => {
    const toml = tomlInfo(
      'example.com',
      { CURRENCIES: [{ code: 'MYTOKEN', issuer: FAKE, name: 'My Token' }] },
      null,
      'MYTOKEN',
      FAKE,
    );
    const fs = evaluateAssetRules({
      ...base,
      issuerAccount: issuerAccount({ home_domain: 'example.com' }),
      toml,
    });
    expect(fs.map((f) => f.ruleId)).toContain('ASSET_TOML_CONFIRMED');
  });

  it('flags an unlisted asset on mainnet as potential risk, informational on testnet', () => {
    const toml = tomlInfo('example.com', { CURRENCIES: [] }, null, 'MYTOKEN', FAKE);
    const acct = issuerAccount({ home_domain: 'example.com' });
    const main = evaluateAssetRules({
      ...base,
      network: 'mainnet',
      issuerAccount: acct,
      toml,
    }).find((f) => f.ruleId === 'ASSET_TOML_DOES_NOT_LIST_ASSET');
    const test = evaluateAssetRules({ ...base, issuerAccount: acct, toml }).find(
      (f) => f.ruleId === 'ASSET_TOML_DOES_NOT_LIST_ASSET',
    );
    expect(main?.severity).toBe('medium');
    expect(test?.severity).toBe('informational');
  });

  it('reports clawback and locked issuers', () => {
    const fs = evaluateAssetRules({
      ...base,
      issuerAccount: issuerAccount({
        flags: {
          auth_required: false,
          auth_revocable: true,
          auth_immutable: false,
          auth_clawback_enabled: true,
        },
        signers: [{ key: FAKE, weight: 0, type: 'ed25519_public_key' }],
      }),
    });
    expect(fs.map((f) => f.ruleId)).toEqual(
      expect.arrayContaining([
        'ASSET_CLAWBACK_ENABLED',
        'ASSET_AUTH_REVOCABLE',
        'ASSET_ISSUER_LOCKED',
      ]),
    );
  });

  it('impersonation of a well-known code is high severity', () => {
    const fs = evaluateAssetRules({
      ...base,
      code: 'USDC',
      lookalikes: findLookalikes('USDC', FAKE, 'testnet'),
      issuerAccount: issuerAccount(),
    });
    expect(fs.find((f) => f.ruleId === 'ASSET_CODE_IMPERSONATION')?.severity).toBe('high');
  });
});
