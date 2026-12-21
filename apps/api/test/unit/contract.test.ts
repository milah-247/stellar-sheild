import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { analyzeSource, UnsupportedSourceError } from '../../src/security/contract/analyzer.js';

const fixture = (n: string) =>
  readFileSync(new URL(`../fixtures/contracts/${n}`, import.meta.url), 'utf8');
const vulnerable = fixture('vulnerable.rs');
const safe = fixture('safe.rs');

async function rules(src: string) {
  const r = await analyzeSource(src);
  return r.findings;
}
const has = (fs: Awaited<ReturnType<typeof rules>>, id: string, fn?: string) =>
  fs.some((f) => f.ruleId === id && (!fn || f.location?.functionName === fn));

describe('contract analyzer input handling', () => {
  it('rejects non-Soroban source', async () => {
    await expect(analyzeSource('fn main() { println!("hi"); }')).rejects.toBeInstanceOf(
      UnsupportedSourceError,
    );
  });
  it('rejects Soroban source with no contractimpl', async () => {
    await expect(analyzeSource('use soroban_sdk::Env; pub fn x() {}')).rejects.toBeInstanceOf(
      UnsupportedSourceError,
    );
  });
  it('analyzes source with syntax errors and reports them', async () => {
    const r = await analyzeSource(vulnerable.replace('let _ = m;', 'let _ = ;'));
    expect(r.parseErrorCount).toBeGreaterThan(0);
  });
  it('every finding carries location, evidence and a snippet or evidence value', async () => {
    for (const f of await rules(vulnerable)) {
      expect(f.location?.line).toBeGreaterThan(0);
      expect(f.evidence.length).toBeGreaterThan(0);
      expect(f.recommendation).toBeTruthy();
    }
  });
});

describe('contract rules: positive (vulnerable.rs) and negative (safe.rs)', () => {
  const cases: Array<[string, string | undefined]> = [
    ['SOROBAN_UNPROTECTED_UPGRADE', 'upgrade'],
    ['SOROBAN_UNPROTECTED_PRIVILEGED_FUNCTION', 'set_admin'],
    ['SOROBAN_MISSING_AUTH', 'deposit'],
    ['SOROBAN_AUTH_WRONG_ADDRESS', 'withdraw_to'],
    ['SOROBAN_REINITIALIZATION', 'initialize'],
    ['SOROBAN_UNVALIDATED_AMOUNT', 'deposit'],
    ['SOROBAN_UNCHECKED_ARITHMETIC', 'deposit'],
    ['SOROBAN_LOSSY_CAST', 'payout_all'],
    ['SOROBAN_UNBOUNDED_ITERATION', 'payout_all'],
    ['SOROBAN_CALLER_SUPPLIED_CONTRACT', 'withdraw_to'],
    ['SOROBAN_NO_TTL_EXTENSION', undefined],
    ['SOROBAN_UNWRAP_PANIC', undefined],
  ];

  it.each(cases)('%s fires on the vulnerable contract', async (id, fn) => {
    expect(has(await rules(vulnerable), id, fn)).toBe(true);
  });

  it.each(cases.filter(([id]) => id !== 'SOROBAN_UNWRAP_PANIC'))(
    '%s does not fire on the safe contract',
    async (id) => {
      expect(has(await rules(safe), id)).toBe(false);
    },
  );

  it('recognises authorization performed in a helper function', async () => {
    const fs = await rules(safe);
    expect(fs.filter((f) => f.severity === 'critical' || f.severity === 'high')).toEqual([]);
  });

  it('does not flag amount validated via a check_* helper', async () => {
    expect(has(await rules(safe), 'SOROBAN_UNVALIDATED_AMOUNT', 'deposit')).toBe(false);
  });

  it('marks the unprotected upgrade as a confirmed critical finding', async () => {
    const f = (await rules(vulnerable)).find((x) => x.ruleId === 'SOROBAN_UNPROTECTED_UPGRADE');
    expect(f).toMatchObject({ severity: 'critical', kind: 'confirmed' });
    expect(f?.snippet).toContain('update_current_contract_wasm');
  });

  it('does not treat external calls as re-entrancy', async () => {
    const fs = await rules(vulnerable);
    expect(fs.some((f) => /reentran/i.test(f.title))).toBe(false);
  });
});
