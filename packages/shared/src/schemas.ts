import { z } from 'zod';
import {
  RISK_CLASSIFICATIONS,
  SCAN_TYPES,
  THREAT_CATEGORIES,
  THREAT_ENTITY_TYPES,
} from './domain.js';

/**
 * Shape-level validation only. The API additionally verifies StrKey checksums
 * with the Stellar SDK before using any address.
 */
export const ACCOUNT_ID_PATTERN = /^G[A-Z2-7]{55}$/;
export const CONTRACT_ID_PATTERN = /^C[A-Z2-7]{55}$/;
export const ASSET_CODE_PATTERN = /^[A-Za-z0-9]{1,12}$/;
export const TX_HASH_PATTERN = /^[0-9a-fA-F]{64}$/;

export const accountIdSchema = z
  .string()
  .trim()
  .regex(
    ACCOUNT_ID_PATTERN,
    'Expected a public Stellar account address starting with "G" (56 characters).',
  );

export const contractIdSchema = z
  .string()
  .trim()
  .regex(CONTRACT_ID_PATTERN, 'Expected a Soroban contract ID starting with "C" (56 characters).');

export const txHashSchema = z
  .string()
  .trim()
  .regex(TX_HASH_PATTERN, 'Expected a 64-character hexadecimal transaction hash.');

export const MAX_XDR_LENGTH = 100_000;
export const MAX_CONTRACT_SOURCE_LENGTH = 200_000;

export const scanTransactionBodySchema = z.object({
  xdr: z
    .string()
    .trim()
    .min(1, 'Transaction XDR is required.')
    .max(MAX_XDR_LENGTH, `Transaction XDR must be at most ${MAX_XDR_LENGTH} characters.`),
});
export type ScanTransactionBody = z.infer<typeof scanTransactionBodySchema>;

export const verifyAssetBodySchema = z.object({
  code: z.string().trim().regex(ASSET_CODE_PATTERN, 'Asset code must be 1–12 letters or digits.'),
  issuer: accountIdSchema,
});
export type VerifyAssetBody = z.infer<typeof verifyAssetBodySchema>;

export const analyzeContractBodySchema = z
  .object({
    source: z
      .string()
      .max(
        MAX_CONTRACT_SOURCE_LENGTH,
        `Source must be at most ${MAX_CONTRACT_SOURCE_LENGTH} characters.`,
      )
      .optional(),
    contractId: contractIdSchema.optional(),
  })
  .refine((v) => (v.source && v.source.trim().length > 0) || v.contractId, {
    message: 'Provide Soroban Rust source code, a contract ID, or both.',
  });
export type AnalyzeContractBody = z.infer<typeof analyzeContractBodySchema>;

export const threatReportBodySchema = z.object({
  identifier: z
    .string()
    .trim()
    .regex(
      /^[GC][A-Z2-7]{55}$/,
      'Identifier must be a Stellar account (G…) or contract (C…) address.',
    ),
  entityType: z.enum(THREAT_ENTITY_TYPES).exclude(['domain']),
  category: z.enum(THREAT_CATEGORIES),
  reason: z
    .string()
    .trim()
    .min(20, 'Please describe what happened in at least 20 characters.')
    .max(2000),
  evidence: z
    .array(z.string().trim().min(1).max(1000))
    .min(1, 'At least one piece of evidence (transaction hash, link, or description) is required.')
    .max(10),
});
export type ThreatReportBody = z.infer<typeof threatReportBodySchema>;

export const reportListQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(20),
  scanType: z.enum(SCAN_TYPES).optional(),
  classification: z.enum([...RISK_CLASSIFICATIONS, 'inconclusive']).optional(),
});
export type ReportListQuery = z.infer<typeof reportListQuerySchema>;

export const moderateReportBodySchema = z.object({
  decision: z.enum(['approve', 'reject']),
  /** When approving: publish as a verified threat or as a community report. */
  verificationStatus: z.enum(['verified', 'community_reported']).default('community_reported'),
  confidence: z.enum(['high', 'medium', 'low']).default('medium'),
  note: z.string().trim().max(1000).optional(),
});
export type ModerateReportBody = z.infer<typeof moderateReportBodySchema>;
