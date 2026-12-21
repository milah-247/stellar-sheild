import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';

// Freighter is a browser extension; in tests it is simply not installed.
vi.mock('@stellar/freighter-api', () => ({
  isConnected: async () => ({ isConnected: false }),
  getAddress: async () => ({ address: '' }),
  getNetwork: async () => ({ network: '', networkPassphrase: '' }),
  requestAccess: async () => ({ address: '', error: { message: 'not installed' } }),
}));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
