import { StrKey } from '@stellar/stellar-sdk';
import { accountIdSchema, contractIdSchema } from '@stellar-shield/shared';
import { ApiError, parseInput } from './errors.js';

/** Shape check (shared schema) plus StrKey checksum verification with the Stellar SDK. */
export function validAccountId(value: unknown, field = 'address'): string {
  const v = parseInput(accountIdSchema, value);
  if (!StrKey.isValidEd25519PublicKey(v)) {
    throw new ApiError(
      400,
      'VALIDATION_ERROR',
      `The ${field} has the right format but an invalid checksum. Check for a typo.`,
    );
  }
  return v;
}

export function validContractId(value: unknown): string {
  const v = parseInput(contractIdSchema, value);
  if (!StrKey.isValidContract(v)) {
    throw new ApiError(
      400,
      'VALIDATION_ERROR',
      'The contract ID has the right format but an invalid checksum.',
    );
  }
  return v;
}

export function validIdentifier(value: unknown): string {
  if (typeof value === 'string' && value.trim().startsWith('C')) return validContractId(value);
  return validAccountId(value, 'identifier');
}
