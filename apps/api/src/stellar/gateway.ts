import { createHash } from 'node:crypto';
import { StellarToml, contract, rpc } from '@stellar/stellar-sdk';
import type { NetworkConfig } from './network.js';

/**
 * Every call Stellar Shield makes to the network goes through this gateway, so
 * scanners stay pure (input → findings) and tests can substitute a fake.
 *
 * Errors: "not found" is a normal result (null). Anything else — timeouts,
 * 5xx, malformed responses — throws UpstreamError so callers can report an
 * inconclusive result instead of pretending the scan succeeded.
 */

export class UpstreamError extends Error {
  constructor(
    public readonly service: 'horizon' | 'rpc' | 'stellar.toml',
    message: string,
    public readonly status?: number,
  ) {
    super(message);
    this.name = 'UpstreamError';
  }
}

/* ---- Horizon response shapes (only the fields Stellar Shield reads) ---- */

export interface HorizonFlags {
  auth_required: boolean;
  auth_revocable: boolean;
  auth_immutable: boolean;
  auth_clawback_enabled: boolean;
}

export interface HorizonBalance {
  asset_type: string;
  asset_code?: string;
  asset_issuer?: string;
  liquidity_pool_id?: string;
  balance: string;
  limit?: string;
  is_authorized?: boolean;
}

export interface HorizonAccount {
  account_id: string;
  sequence: string;
  subentry_count: number;
  home_domain?: string;
  last_modified_time?: string;
  thresholds: { low_threshold: number; med_threshold: number; high_threshold: number };
  flags: HorizonFlags;
  balances: HorizonBalance[];
  signers: Array<{ key: string; weight: number; type: string }>;
}

export interface HorizonOperation {
  id: string;
  type: string;
  created_at: string;
  transaction_hash: string;
  transaction_successful: boolean;
  source_account: string;
  // Fields vary by operation type; read defensively.
  [key: string]: unknown;
}

export interface HorizonPayment extends HorizonOperation {
  transaction?: { memo?: string; memo_type?: string; successful?: boolean };
}

export interface HorizonTransaction {
  hash: string;
  successful: boolean;
  ledger: number;
  created_at: string;
  envelope_xdr: string;
}

export interface HorizonAsset {
  asset_code: string;
  asset_issuer: string;
  num_claimable_balances?: number;
  num_liquidity_pools?: number;
  accounts?: {
    authorized: number;
    authorized_to_maintain_liabilities: number;
    unauthorized: number;
  };
  balances?: {
    authorized: string;
    authorized_to_maintain_liabilities: string;
    unauthorized: string;
  };
  flags?: HorizonFlags;
  _links?: { toml?: { href?: string } };
}

export interface ContractOnChainInfo {
  executable: 'wasm' | 'stellar_asset';
  wasmHash: string | null;
  wasmSizeBytes: number | null;
  exportedFunctions: string[];
}

export interface PingResult {
  ok: boolean;
  latencyMs?: number;
  latestLedger?: number;
  error?: string;
}

export interface StellarGateway {
  readonly config: NetworkConfig;
  getAccount(accountId: string): Promise<HorizonAccount | null>;
  getRecentOperations(accountId: string, limit: number): Promise<HorizonOperation[]>;
  getRecentPayments(accountId: string, limit: number): Promise<HorizonPayment[]>;
  getTransaction(hash: string): Promise<HorizonTransaction | null>;
  getAsset(code: string, issuer: string): Promise<HorizonAsset | null>;
  resolveToml(domain: string): Promise<Record<string, unknown>>;
  /** Null when the contract does not exist or has no WASM (e.g. a Stellar Asset Contract). */
  getContractInfo(contractId: string): Promise<ContractOnChainInfo | null>;
  pingHorizon(): Promise<PingResult>;
  pingRpc(): Promise<PingResult>;
}

export class LiveStellarGateway implements StellarGateway {
  private readonly rpcServer: rpc.Server | null;

  constructor(
    public readonly config: NetworkConfig,
    private readonly timeoutMs: number,
  ) {
    this.rpcServer = config.rpcUrl
      ? new rpc.Server(config.rpcUrl, {
          timeout: timeoutMs,
          allowHttp: config.rpcUrl.startsWith('http://'),
        })
      : null;
  }

  private async horizon<T>(path: string): Promise<T | null> {
    const url = new URL(path, this.config.horizonUrl);
    let res: Response;
    try {
      res = await fetch(url, {
        headers: { accept: 'application/json' },
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      const reason =
        err instanceof Error && err.name === 'TimeoutError' ? 'timed out' : 'is unreachable';
      throw new UpstreamError('horizon', `Horizon ${reason}.`);
    }
    if (res.status === 404) return null;
    if (!res.ok) {
      throw new UpstreamError('horizon', `Horizon returned HTTP ${res.status}.`, res.status);
    }
    try {
      return (await res.json()) as T;
    } catch {
      throw new UpstreamError('horizon', 'Horizon returned a malformed response.');
    }
  }

  getAccount(accountId: string) {
    return this.horizon<HorizonAccount>(`/accounts/${encodeURIComponent(accountId)}`);
  }

  async getRecentOperations(accountId: string, limit: number) {
    const page = await this.horizon<{ _embedded: { records: HorizonOperation[] } }>(
      `/accounts/${encodeURIComponent(accountId)}/operations?order=desc&limit=${limit}`,
    );
    return page?._embedded.records ?? [];
  }

  async getRecentPayments(accountId: string, limit: number) {
    const page = await this.horizon<{ _embedded: { records: HorizonPayment[] } }>(
      `/accounts/${encodeURIComponent(accountId)}/payments?order=desc&limit=${limit}&join=transactions`,
    );
    return page?._embedded.records ?? [];
  }

  getTransaction(hash: string) {
    return this.horizon<HorizonTransaction>(`/transactions/${encodeURIComponent(hash)}`);
  }

  async getAsset(code: string, issuer: string) {
    const page = await this.horizon<{ _embedded: { records: HorizonAsset[] } }>(
      `/assets?asset_code=${encodeURIComponent(code)}&asset_issuer=${encodeURIComponent(issuer)}&limit=1`,
    );
    return page?._embedded.records[0] ?? null;
  }

  async resolveToml(domain: string) {
    try {
      return (await StellarToml.Resolver.resolve(domain, { timeout: this.timeoutMs })) as Record<
        string,
        unknown
      >;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new UpstreamError('stellar.toml', `Could not load stellar.toml from ${domain}: ${msg}`);
    }
  }

  async getContractInfo(contractId: string): Promise<ContractOnChainInfo | null> {
    if (!this.rpcServer) {
      throw new UpstreamError('rpc', 'No Stellar RPC endpoint is configured for this network.');
    }
    let wasm: Uint8Array;
    try {
      wasm = await this.rpcServer.getContractWasmByContractId(contractId);
    } catch (err) {
      const e = err as { code?: unknown; message?: unknown } | null;
      if (e && e.code === 404) return null;
      if (
        e &&
        e.code === 400 &&
        typeof e.message === 'string' &&
        /Stellar Asset Contract/i.test(e.message)
      ) {
        return {
          executable: 'stellar_asset',
          wasmHash: null,
          wasmSizeBytes: null,
          exportedFunctions: [],
        };
      }
      const msg = e && typeof e.message === 'string' ? e.message : 'request failed';
      throw new UpstreamError('rpc', `Stellar RPC error: ${msg}`);
    }
    let exportedFunctions: string[] = [];
    try {
      exportedFunctions = contract.Spec.fromWasm(wasm)
        .funcs()
        .map((f) => f.name.toString());
    } catch {
      // Contract has no readable spec section; function list stays empty.
    }
    return {
      executable: 'wasm',
      wasmHash: createHash('sha256').update(wasm).digest('hex'),
      wasmSizeBytes: wasm.byteLength,
      exportedFunctions,
    };
  }

  async pingHorizon(): Promise<PingResult> {
    const started = Date.now();
    try {
      const root = await this.horizon<{ history_latest_ledger: number }>('/');
      return {
        ok: true,
        latencyMs: Date.now() - started,
        latestLedger: root?.history_latest_ledger,
      };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'unknown error' };
    }
  }

  async pingRpc(): Promise<PingResult> {
    if (!this.rpcServer) return { ok: false, error: 'No RPC endpoint configured.' };
    const started = Date.now();
    try {
      const latest = await this.rpcServer.getLatestLedger();
      return { ok: true, latencyMs: Date.now() - started, latestLedger: latest.sequence };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'RPC unreachable' };
    }
  }
}
