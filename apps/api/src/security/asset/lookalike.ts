import type { StellarNetwork } from '@stellar-shield/shared';
import { KNOWN_ASSETS, NATIVE_ASSET_ALIASES } from './known-assets.js';

export interface LookalikeMatch {
  code: string;
  issuer: string;
  name: string;
  reason: string;
  /** exact_code = same code, different issuer; native = imitates XLM; similar = visually confusable code */
  type: 'exact_code' | 'native' | 'similar';
}

/** Characters commonly substituted to imitate another code. */
const CONFUSABLE: Record<string, string> = {
  '0': 'O',
  '1': 'I',
  L: 'I',
  '5': 'S',
  '8': 'B',
  '2': 'Z',
  '6': 'G',
  '9': 'G',
  '4': 'A',
  '3': 'E',
  '7': 'T',
};

export function normalizeCode(code: string): string {
  return code
    .toUpperCase()
    .split('')
    .map((c) => CONFUSABLE[c] ?? c)
    .join('');
}

export function levenshtein(a: string, b: string): number {
  const dp = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = dp[0]!;
    dp[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = dp[j]!;
      dp[j] = Math.min(dp[j]! + 1, dp[j - 1]! + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return dp[b.length]!;
}

/**
 * Finds well-known assets that the given (code, issuer) may be imitating.
 * Returns nothing for the genuine asset itself.
 */
export function findLookalikes(
  code: string,
  issuer: string,
  network: StellarNetwork,
): LookalikeMatch[] {
  const matches: LookalikeMatch[] = [];
  const upper = code.toUpperCase();

  if (NATIVE_ASSET_ALIASES.includes(upper)) {
    matches.push({
      code: 'XLM',
      issuer: 'native',
      name: 'Stellar Lumens (native asset)',
      type: 'native',
      reason: `"${code}" is an issued asset, but genuine XLM is the native asset and has no issuer.`,
    });
  }

  for (const known of KNOWN_ASSETS[network]) {
    if (known.issuer === issuer) {
      if (known.code === code) return []; // the genuine asset
      continue; // same issuer, different asset
    }
    const knownUpper = known.code.toUpperCase();
    if (upper === knownUpper) {
      matches.push({
        ...known,
        type: 'exact_code',
        reason: `Uses the code "${known.code}" of ${known.name}, but the issuer differs from the well-known issuer (${known.domain}).`,
      });
      continue;
    }
    const normalized = normalizeCode(code);
    const knownNormalized = normalizeCode(known.code);
    if (normalized === knownNormalized) {
      matches.push({
        ...known,
        type: 'similar',
        reason: `"${code}" looks like "${known.code}" after substituting confusable characters (e.g. 0→O, 1→I).`,
      });
    } else if (knownUpper.length >= 4 && levenshtein(upper, knownUpper) === 1) {
      matches.push({
        ...known,
        type: 'similar',
        reason: `"${code}" differs from "${known.code}" by a single character.`,
      });
    } else if (
      knownUpper.length >= 4 &&
      upper.length > knownUpper.length &&
      upper.startsWith(knownUpper)
    ) {
      matches.push({
        ...known,
        type: 'similar',
        reason: `"${code}" starts with the well-known code "${known.code}".`,
      });
    }
  }
  return matches;
}
