import { Networks } from '@stellar/stellar-sdk';
import type { StellarNetwork } from '@stellar-shield/shared';

export interface NetworkConfig {
  network: StellarNetwork;
  passphrase: string;
  horizonUrl: string;
  /** Null when no RPC endpoint is configured (SDF does not host a public mainnet RPC). */
  rpcUrl: string | null;
  /** Base URL used to build "verify independently" links in evidence. */
  explorerBaseUrl: string;
}

const DEFAULTS: Record<StellarNetwork, Omit<NetworkConfig, 'network'>> = {
  testnet: {
    passphrase: Networks.TESTNET,
    horizonUrl: 'https://horizon-testnet.stellar.org',
    rpcUrl: 'https://soroban-testnet.stellar.org',
    explorerBaseUrl: 'https://stellar.expert/explorer/testnet',
  },
  mainnet: {
    passphrase: Networks.PUBLIC,
    horizonUrl: 'https://horizon.stellar.org',
    // No default: choose an RPC provider and set STELLAR_RPC_URL.
    rpcUrl: null,
    explorerBaseUrl: 'https://stellar.expert/explorer/public',
  },
};

export function resolveNetworkConfig(
  network: StellarNetwork,
  overrides: { horizonUrl?: string; rpcUrl?: string } = {},
): NetworkConfig {
  const d = DEFAULTS[network];
  return {
    network,
    passphrase: d.passphrase,
    horizonUrl: overrides.horizonUrl ?? d.horizonUrl,
    rpcUrl: overrides.rpcUrl ?? d.rpcUrl,
    explorerBaseUrl: d.explorerBaseUrl,
  };
}

export const explorerLinks = (cfg: NetworkConfig) => ({
  account: (id: string) => `${cfg.explorerBaseUrl}/account/${id}`,
  tx: (hash: string) => `${cfg.explorerBaseUrl}/tx/${hash}`,
  asset: (code: string, issuer: string) => `${cfg.explorerBaseUrl}/asset/${code}-${issuer}`,
  contract: (id: string) => `${cfg.explorerBaseUrl}/contract/${id}`,
});
