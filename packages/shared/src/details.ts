/** Scanner-specific payloads carried in ScanReport.details */

export interface DecodedOperation {
  index: number;
  type: string;
  /** The account this operation acts on (operation source or transaction source). */
  sourceAccount: string;
  /** True when the operation explicitly sets a source different from the transaction source. */
  hasExplicitSource: boolean;
  summary: string;
  fields: Record<string, string>;
  /** Accounts / contracts that receive value or control as a result of this operation. */
  destinations: string[];
  /** Assets touched, canonical form "native" or "CODE:ISSUER". */
  assets: string[];
}

export interface TransactionDetails {
  input: 'xdr' | 'hash';
  status: 'unsubmitted' | 'on_chain';
  onChain: { successful: boolean; ledger: number; createdAt: string } | null;
  envelopeType: 'transaction_v0' | 'transaction' | 'fee_bump';
  hash: string;
  sourceAccount: string;
  feeStroops: string;
  feeBump: { feeSource: string; feeStroops: string } | null;
  sequence: string;
  memo: { type: string; value: string | null };
  timeBounds: { minTime: string; maxTime: string } | null;
  signatureCount: number;
  operations: DecodedOperation[];
  involvedAccounts: string[];
  assets: string[];
}

export interface WalletBalance {
  asset: string;
  balance: string;
  limit?: string;
  isAuthorized?: boolean;
}

export interface WalletSigner {
  key: string;
  weight: number;
  type: string;
}

export interface FlaggedCounterparty {
  address: string;
  status: 'verified_threat' | 'community_report';
  interactions: number;
  category: string;
}

export interface WalletDetails {
  address: string;
  exists: boolean;
  sequence: string | null;
  subentryCount: number | null;
  homeDomain: string | null;
  balances: WalletBalance[];
  signers: WalletSigner[];
  thresholds: { low: number; medium: number; high: number } | null;
  flags: {
    authRequired: boolean;
    authRevocable: boolean;
    authImmutable: boolean;
    authClawbackEnabled: boolean;
  } | null;
  activity: {
    operationsAnalyzed: number;
    paymentsAnalyzed: number;
    oldestAnalyzedAt: string | null;
    newestAnalyzedAt: string | null;
    distinctCounterparties: number;
  };
  flaggedCounterparties: FlaggedCounterparty[];
  selfThreatStatus: 'verified_threat' | 'community_report' | 'no_known_record';
}

export interface AssetTomlInfo {
  domain: string;
  fetched: boolean;
  error: string | null;
  listsThisAsset: boolean;
  currency: {
    name?: string;
    description?: string;
    image?: string;
    anchorAssetType?: string;
  } | null;
  organizationName: string | null;
}

export interface AssetDetails {
  code: string;
  issuer: string;
  exists: boolean;
  stats: {
    holders: number | null;
    amount: string | null;
    claimableBalances: number | null;
    liquidityPools: number | null;
  } | null;
  issuerAccount: {
    exists: boolean;
    homeDomain: string | null;
    masterWeight: number | null;
    signerCount: number | null;
    flags: {
      authRequired: boolean;
      authRevocable: boolean;
      authImmutable: boolean;
      authClawbackEnabled: boolean;
    } | null;
  };
  toml: AssetTomlInfo | null;
  lookalikes: Array<{ code: string; issuer: string; name: string; reason: string }>;
  threatStatus: 'verified_threat' | 'community_report' | 'no_known_record';
}

export interface ContractFunctionInfo {
  name: string;
  line: number;
  isPublic: boolean;
  requiresAuth: boolean;
  writesStorage: boolean;
}

export interface ContractDetails {
  input: 'source' | 'contract_id';
  contractId: string | null;
  onChain: {
    found: boolean;
    /** wasm = custom contract; stellar_asset = built-in Stellar Asset Contract (no WASM, audited host code). */
    executable: 'wasm' | 'stellar_asset' | null;
    wasmHash: string | null;
    wasmSizeBytes: number | null;
    exportedFunctions: string[];
    error: string | null;
  } | null;
  sourceAnalyzed: boolean;
  linesAnalyzed: number;
  functions: ContractFunctionInfo[];
  rulesApplied: Array<{ id: string; title: string }>;
  parseErrorCount: number;
}
