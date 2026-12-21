import { getAddress, getNetwork, isConnected, requestAccess } from '@stellar/freighter-api';
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';

/**
 * Optional, read-only wallet connection via Freighter.
 * Stellar Shield only reads the public address and network. It never asks the
 * wallet to sign anything and never handles secret keys.
 */
interface WalletState {
  available: boolean | null;
  address: string | null;
  walletNetwork: string | null;
  connecting: boolean;
  error: string | null;
  connect: () => Promise<void>;
  disconnect: () => void;
}

const WalletContext = createContext<WalletState | null>(null);
const STORAGE_KEY = 'stellar-shield:wallet-connected';

export function WalletProvider({ children }: { children: ReactNode }) {
  const [available, setAvailable] = useState<boolean | null>(null);
  const [address, setAddress] = useState<string | null>(null);
  const [walletNetwork, setWalletNetwork] = useState<string | null>(null);
  const [connecting, setConnecting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refreshNetwork = useCallback(async () => {
    const n = await getNetwork();
    if (!n.error) setWalletNetwork(n.network);
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const c = await isConnected();
        if (cancelled) return;
        setAvailable(Boolean(c.isConnected) && !c.error);
        // Restore a previous read-only connection without prompting.
        if (c.isConnected && localStorage.getItem(STORAGE_KEY) === '1') {
          const a = await getAddress();
          if (!cancelled && a.address && !a.error) {
            setAddress(a.address);
            await refreshNetwork();
          }
        }
      } catch {
        if (!cancelled) setAvailable(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [refreshNetwork]);

  const connect = useCallback(async () => {
    setConnecting(true);
    setError(null);
    try {
      const r = await requestAccess();
      if (r.error || !r.address) throw new Error(r.error?.message ?? 'Access was not granted.');
      setAddress(r.address);
      localStorage.setItem(STORAGE_KEY, '1');
      await refreshNetwork();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not connect to Freighter.');
    } finally {
      setConnecting(false);
    }
  }, [refreshNetwork]);

  const disconnect = useCallback(() => {
    setAddress(null);
    setWalletNetwork(null);
    localStorage.removeItem(STORAGE_KEY);
  }, []);

  return (
    <WalletContext.Provider
      value={{ available, address, walletNetwork, connecting, error, connect, disconnect }}
    >
      {children}
    </WalletContext.Provider>
  );
}

export function useWallet(): WalletState {
  const ctx = useContext(WalletContext);
  if (!ctx) throw new Error('useWallet must be used within WalletProvider');
  return ctx;
}
