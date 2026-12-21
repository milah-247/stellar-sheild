import { createHash } from 'node:crypto';
import { Keypair } from '@stellar/stellar-sdk';

/**
 * DEMO / TEST DATA ONLY.
 *
 * Deterministic Testnet keypairs derived from public seed strings, so the demo
 * is reproducible. Their secret keys are effectively public: never use them
 * outside Testnet, and never put real value in them. These are the ONLY
 * addresses the seed script labels as threats.
 */
const derive = (label: string) =>
  Keypair.fromRawEd25519Seed(createHash('sha256').update(`stellar-shield-demo:${label}`).digest());

export const DEMO = {
  /** Labeled as a VERIFIED threat (demo). */
  verifiedThreat: derive('verified-threat'),
  /** Labeled as a COMMUNITY REPORT (demo). */
  communityReport: derive('community-report'),
  /** A demo "victim" wallet that interacts with both of the above. */
  victim: derive('victim'),
  /** A demo issuer that issues a lookalike "USDC". */
  fakeIssuer: derive('fake-usdc-issuer'),
};
