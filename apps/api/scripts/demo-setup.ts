/**
 * Creates REAL Testnet activity for the demo (Testnet only):
 *   1. Funds the demo accounts with Friendbot.
 *   2. The demo issuer issues a lookalike "USDC"; the victim adds a trustline and receives some.
 *   3. The victim pays the demo "verified threat" and the demo "community report" accounts.
 * Then prints XDRs and addresses to paste into the UI.
 *
 * Usage: pnpm --filter @stellar-shield/api demo:setup
 */
import {
  Asset,
  Horizon,
  Memo,
  Networks,
  Operation,
  TransactionBuilder,
  type xdr,
} from '@stellar/stellar-sdk';
import { DEMO } from '../src/demo/demo-accounts.js';

const HORIZON = 'https://horizon-testnet.stellar.org';
const server = new Horizon.Server(HORIZON);
const fakeUsdc = new Asset('USDC', DEMO.fakeIssuer.publicKey());

async function fund(pub: string) {
  const existing = await fetch(`${HORIZON}/accounts/${pub}`);
  if (existing.ok) return console.log(`  already funded ${pub}`);
  const res = await fetch(`https://friendbot.stellar.org/?addr=${pub}`);
  if (!res.ok) throw new Error(`Friendbot failed for ${pub}: HTTP ${res.status}`);
  console.log(`  funded ${pub}`);
}

async function submit(signer: typeof DEMO.victim, ops: xdr.Operation[], memo?: string) {
  const account = await server.loadAccount(signer.publicKey());
  const b = new TransactionBuilder(account, {
    fee: '1000',
    networkPassphrase: Networks.TESTNET,
  }).setTimeout(60);
  ops.forEach((o) => b.addOperation(o));
  if (memo) b.addMemo(Memo.text(memo));
  const tx = b.build();
  tx.sign(signer);
  const r = await server.submitTransaction(tx);
  console.log(`  tx ${r.hash}`);
  return r.hash;
}

console.log('Funding demo accounts on Testnet…');
for (const k of Object.values(DEMO)) await fund(k.publicKey());

console.log('Victim adds a trustline to lookalike USDC and receives some…');
await submit(DEMO.victim, [Operation.changeTrust({ asset: fakeUsdc })]);
await submit(
  DEMO.fakeIssuer,
  [Operation.payment({ destination: DEMO.victim.publicKey(), asset: fakeUsdc, amount: '1000' })],
  'claim at usdc-bonus.xyz',
);

console.log('Victim interacts with demo threat accounts…');
await submit(DEMO.victim, [
  Operation.payment({
    destination: DEMO.verifiedThreat.publicKey(),
    asset: Asset.native(),
    amount: '5',
  }),
  Operation.payment({
    destination: DEMO.communityReport.publicKey(),
    asset: Asset.native(),
    amount: '1',
  }),
]);

// Unsigned, unsubmitted transactions to paste into the Transaction Scanner.
const victimAcct = await server.loadAccount(DEMO.victim.publicKey());
const build = (ops: xdr.Operation[], timeout = 3600) => {
  const b = new TransactionBuilder(victimAcct, { fee: '100', networkPassphrase: Networks.TESTNET });
  ops.forEach((o) => b.addOperation(o));
  return (timeout ? b.setTimeout(timeout) : b.setTimeout(0)).build().toXDR();
};

console.log('\n=== Demo inputs (Testnet) ===');
console.log('Wallet to scan (victim):        ', DEMO.victim.publicKey());
console.log('Verified threat (demo):         ', DEMO.verifiedThreat.publicKey());
console.log('Community-reported (demo):      ', DEMO.communityReport.publicKey());
console.log('Lookalike asset to verify:       USDC issued by', DEMO.fakeIssuer.publicKey());
console.log(
  'Genuine testnet USDC issuer:     GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5',
);
console.log(
  '\nXDR — payment to verified threat:\n' +
    build([
      Operation.payment({
        destination: DEMO.verifiedThreat.publicKey(),
        asset: Asset.native(),
        amount: '250',
      }),
    ]),
);
console.log(
  '\nXDR — account takeover pattern:\n' +
    build(
      [
        Operation.setOptions({
          signer: { ed25519PublicKey: DEMO.verifiedThreat.publicKey(), weight: 10 },
        }),
        Operation.setOptions({ masterWeight: 0 }),
      ],
      0,
    ),
);
// Benign: a small payment to the well-known testnet USDC issuer account (an ordinary, legitimate destination).
console.log(
  '\nXDR — benign payment (expires in 1h):\n' +
    build([
      Operation.payment({
        destination: 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5',
        asset: Asset.native(),
        amount: '1',
      }),
    ]),
);
