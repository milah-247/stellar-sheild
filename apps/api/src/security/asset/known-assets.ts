import type { StellarNetwork } from '@stellar-shield/shared';

/**
 * A small, curated reference list used ONLY to detect lookalikes of
 * well-known assets. Each entry was checked against Horizon on 2026-12-21:
 * the issuer's home_domain matches the organisation, and it is the asset with
 * by far the most authorized holders for that code.
 *
 * Being on this list is not an endorsement, and NOT being on it says nothing
 * about an asset's legitimacy.
 */
export interface KnownAsset {
  code: string;
  issuer: string;
  name: string;
  domain: string;
}

export const KNOWN_ASSETS: Record<StellarNetwork, KnownAsset[]> = {
  mainnet: [
    {
      code: 'USDC',
      issuer: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
      name: 'USD Coin (Circle)',
      domain: 'circle.com',
    },
    {
      code: 'EURC',
      issuer: 'GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2',
      name: 'Euro Coin (Circle)',
      domain: 'circle.com',
    },
    {
      code: 'AQUA',
      issuer: 'GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA',
      name: 'Aquarius',
      domain: 'aqua.network',
    },
    {
      code: 'yXLM',
      issuer: 'GARDNV3Q7YGT4AKSDF25LT32YSCCW4EV22Y2TV3I2PU2MMXJTEDL5T55',
      name: 'Ultra Stellar yXLM',
      domain: 'ultracapital.xyz',
    },
    {
      code: 'yUSDC',
      issuer: 'GDGTVWSM4MGS4T7Z6W4RPWOCHE2I6RDFCIFZGS3DOA63LWQTRNZNTTFF',
      name: 'Ultra Stellar yUSDC',
      domain: 'ultracapital.xyz',
    },
  ],
  testnet: [
    {
      code: 'USDC',
      issuer: 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5',
      name: 'USD Coin (Circle, testnet)',
      domain: 'centre.io',
    },
    {
      code: 'EURC',
      issuer: 'GB3Q6QDZYTHWT7E5PVS3W7FUT5GVAFC5KSZFFLPU25GO7VTC3NM2ZTVO',
      name: 'Euro Coin (Circle, testnet)',
      domain: 'circle.com',
    },
  ],
};

/** Codes that refer to the native asset. Any issued asset using them imitates XLM. */
export const NATIVE_ASSET_ALIASES = ['XLM', 'LUMEN', 'LUMENS', 'STELLAR'];
