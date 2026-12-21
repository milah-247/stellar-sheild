import {
  Account,
  Asset,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  type xdr,
} from '@stellar/stellar-sdk';

/** Deterministic keypairs so fixtures are reproducible. */
export const kp = (n: number) => Keypair.fromRawEd25519Seed(Buffer.alloc(32, n));

export const ALICE = kp(1);
export const BOB = kp(2);
export const MALLORY = kp(3);
export const ISSUER = kp(4);

export const PASSPHRASE = Networks.TESTNET;

export function buildTx(
  ops: xdr.Operation[],
  opts: { source?: Keypair; fee?: string; timeout?: number; sign?: boolean } = {},
): string {
  const source = opts.source ?? ALICE;
  const builder = new TransactionBuilder(new Account(source.publicKey(), '100'), {
    fee: opts.fee ?? '100',
    networkPassphrase: PASSPHRASE,
  });
  for (const op of ops) builder.addOperation(op);
  if (opts.timeout === undefined) builder.setTimeout(0);
  else builder.setTimebounds(0, opts.timeout);
  const tx = builder.build();
  if (opts.sign) tx.sign(source);
  return tx.toXDR();
}

export const pay = (dest: string, amount = '10', asset = Asset.native()) =>
  Operation.payment({ destination: dest, asset, amount });

export { Asset, Operation };
