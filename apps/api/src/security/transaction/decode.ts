import {
  FeeBumpTransaction,
  MuxedAccount,
  StrKey,
  TransactionBuilder,
  buildInvocationTree,
  inspectTransaction,
  type Transaction,
} from '@stellar/stellar-sdk';
import type { DecodedOperation, TransactionDetails } from '@stellar-shield/shared';

type InspectedTx = ReturnType<typeof inspectTransaction>;
type TxSummary = Exclude<InspectedTx, { inner: unknown }>;
export type OperationSummary = TxSummary['operations'][number];

export class XdrInputError extends Error {
  constructor(
    public readonly code: 'MALFORMED_XDR' | 'UNSUPPORTED_XDR',
    message: string,
  ) {
    super(message);
    this.name = 'XdrInputError';
  }
}

/** Soroban contract call extracted from an invokeHostFunction operation or its auth entries. */
export interface ContractCall {
  operationIndex: number;
  contractId: string;
  functionName: string;
  args: unknown[];
  /** "invocation" = the top-level call; "auth" = a call the signer authorizes via an auth entry. */
  via: 'invocation' | 'auth';
  authorizer: string | null;
}

export interface DecodedTransaction {
  details: Omit<TransactionDetails, 'input' | 'status' | 'onChain'>;
  operations: OperationSummary[];
  contractCalls: ContractCall[];
  /** Auth entries that use source-account credentials (covered by the envelope signature). */
  sourceAccountAuthCount: number;
  /** Auth entries naming an address that still needs to sign. */
  unsignedAuthAddresses: string[];
  /** Base (G…) accounts named anywhere in the transaction. */
  accounts: string[];
  contracts: string[];
}

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

/** Converts a muxed (M…) address to its underlying G… account; returns other values unchanged. */
export function baseAccountOf(address: string): string {
  if (address.startsWith('M') && StrKey.isValidMed25519PublicKey(address)) {
    return MuxedAccount.fromAddress(address, '0').baseAccount().accountId();
  }
  return address;
}

export function assetToString(asset: unknown): string {
  if (!asset || typeof asset !== 'object') return 'unknown';
  const a = asset as {
    isNative?: () => boolean;
    getCode?: () => string;
    getIssuer?: () => string;
    getLiquidityPoolId?: () => string;
    liquidityPoolId?: string;
  };
  if (typeof a.isNative === 'function' && a.isNative()) return 'native';
  if (typeof a.getCode === 'function' && typeof a.getIssuer === 'function') {
    return `${a.getCode()}:${a.getIssuer()}`;
  }
  if (typeof a.getLiquidityPoolId === 'function') return `liquidity_pool:${a.getLiquidityPoolId()}`;
  if (typeof a.liquidityPoolId === 'string') return `liquidity_pool:${a.liquidityPoolId}`;
  return 'unknown';
}

export function formatAssetLabel(asset: string): string {
  if (asset === 'native') return 'XLM (native)';
  const [code, issuer] = asset.split(':');
  return issuer ? `${code} (issuer ${issuer.slice(0, 6)}…${issuer.slice(-4)})` : asset;
}

function stringifyArg(v: unknown): string {
  if (typeof v === 'bigint') return v.toString();
  if (v instanceof Uint8Array) return Buffer.from(v).toString('hex');
  if (v === null || v === undefined) return String(v);
  if (typeof v === 'object') {
    try {
      return JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? x.toString() : x));
    } catch {
      return '[unrenderable]';
    }
  }
  return String(v);
}

/** Parses base64 XDR into a Transaction / FeeBumpTransaction, with clear errors. */
export function parseEnvelope(
  xdr: string,
  networkPassphrase: string,
): Transaction | FeeBumpTransaction {
  const compact = xdr.replace(/\s+/g, '');
  if (!BASE64.test(compact) || compact.length % 4 !== 0) {
    throw new XdrInputError(
      'MALFORMED_XDR',
      'The input is not valid base64. Paste the transaction envelope XDR exactly as your wallet or SDK produced it.',
    );
  }
  try {
    return TransactionBuilder.fromXDR(compact, networkPassphrase);
  } catch {
    throw new XdrInputError(
      'MALFORMED_XDR',
      'The input is base64 but could not be decoded as a Stellar transaction envelope. It may be truncated, or it may be a different XDR type (e.g. a transaction result or ledger entry).',
    );
  }
}

function describeOperation(
  op: OperationSummary,
): Pick<DecodedOperation, 'summary' | 'fields' | 'destinations' | 'assets'> {
  const d = op.details as unknown as Record<string, unknown>;
  const fields: Record<string, string> = {};
  const destinations: string[] = [];
  const assets: string[] = [];
  const addAsset = (a: unknown) => {
    const s = assetToString(a);
    assets.push(s);
    return s;
  };

  switch (op.type) {
    case 'createAccount': {
      destinations.push(String(d.destination));
      fields.destination = String(d.destination);
      fields.startingBalance = `${d.startingBalance} XLM`;
      return {
        summary: `Create account ${d.destination} with ${d.startingBalance} XLM`,
        fields,
        destinations,
        assets: ['native'],
      };
    }
    case 'payment': {
      const asset = addAsset(d.asset);
      destinations.push(String(d.destination));
      Object.assign(fields, {
        destination: String(d.destination),
        asset,
        amount: String(d.amount),
      });
      return {
        summary: `Send ${d.amount} ${formatAssetLabel(asset)} to ${d.destination}`,
        fields,
        destinations,
        assets,
      };
    }
    case 'pathPaymentStrictReceive':
    case 'pathPaymentStrictSend': {
      const send = addAsset(d.sendAsset);
      const dest = addAsset(d.destAsset);
      destinations.push(String(d.destination));
      fields.destination = String(d.destination);
      fields.sendAsset = send;
      fields.destAsset = dest;
      if (op.type === 'pathPaymentStrictReceive') {
        fields.sendMax = String(d.sendMax);
        fields.destAmount = String(d.destAmount);
      } else {
        fields.sendAmount = String(d.sendAmount);
        fields.destMin = String(d.destMin);
      }
      return {
        summary: `Path payment to ${d.destination}: ${formatAssetLabel(send)} → ${formatAssetLabel(dest)}`,
        fields,
        destinations,
        assets,
      };
    }
    case 'manageSellOffer':
    case 'manageBuyOffer':
    case 'createPassiveSellOffer': {
      const selling = addAsset(d.selling);
      const buying = addAsset(d.buying);
      Object.assign(fields, { selling, buying, price: String(d.price) });
      fields.amount = String(d.amount ?? d.buyAmount);
      if (d.offerId !== undefined) fields.offerId = String(d.offerId);
      return {
        summary: `DEX offer: sell ${formatAssetLabel(selling)} for ${formatAssetLabel(buying)}`,
        fields,
        destinations,
        assets,
      };
    }
    case 'setOptions': {
      const parts: string[] = [];
      for (const k of [
        'masterWeight',
        'lowThreshold',
        'medThreshold',
        'highThreshold',
        'homeDomain',
        'setFlags',
        'clearFlags',
        'inflationDest',
      ] as const) {
        if (d[k] !== undefined) {
          fields[k] = String(d[k]);
          parts.push(`${k}=${d[k]}`);
        }
      }
      const signer = d.signer as Record<string, unknown> | undefined;
      if (signer) {
        const key =
          (signer.ed25519PublicKey as string | undefined) ??
          (signer.ed25519SignedPayload as string | undefined) ??
          (signer.preAuthTx ? `preAuthTx:${stringifyArg(signer.preAuthTx)}` : undefined) ??
          (signer.sha256Hash ? `sha256Hash:${stringifyArg(signer.sha256Hash)}` : 'unknown');
        fields.signerKey = String(key);
        fields.signerWeight = String(signer.weight ?? 0);
        parts.push(`signer ${key} weight ${signer.weight ?? 0}`);
        if (typeof key === 'string' && key.startsWith('G')) destinations.push(key);
      }
      if (d.inflationDest) destinations.push(String(d.inflationDest));
      return {
        summary: `Change account options: ${parts.join(', ') || 'no changes'}`,
        fields,
        destinations,
        assets,
      };
    }
    case 'changeTrust': {
      const line = addAsset(d.line);
      Object.assign(fields, { asset: line, limit: String(d.limit) });
      const removing = String(d.limit) === '0' || String(d.limit) === '0.0000000';
      return {
        summary: removing
          ? `Remove trustline for ${formatAssetLabel(line)}`
          : `Add/update trustline for ${formatAssetLabel(line)} (limit ${d.limit})`,
        fields,
        destinations,
        assets,
      };
    }
    case 'allowTrust': {
      Object.assign(fields, {
        trustor: String(d.trustor),
        assetCode: String(d.assetCode),
        authorize: String(d.authorize),
      });
      return {
        summary: `Set authorization of ${d.assetCode} trustline for ${d.trustor}`,
        fields,
        destinations,
        assets,
      };
    }
    case 'setTrustLineFlags': {
      const asset = addAsset(d.asset);
      Object.assign(fields, { trustor: String(d.trustor), asset, flags: stringifyArg(d.flags) });
      return {
        summary: `Change trustline flags of ${formatAssetLabel(asset)} for ${d.trustor}`,
        fields,
        destinations,
        assets,
      };
    }
    case 'accountMerge': {
      destinations.push(String(d.destination));
      fields.destination = String(d.destination);
      return {
        summary: `Merge account ${op.source} into ${d.destination} (deletes the source account and sends its entire XLM balance)`,
        fields,
        destinations,
        assets: ['native'],
      };
    }
    case 'manageData': {
      fields.name = String(d.name);
      fields.value = d.value ? Buffer.from(d.value as Uint8Array).toString('utf8') : '(delete)';
      return { summary: `Set data entry "${d.name}"`, fields, destinations, assets };
    }
    case 'bumpSequence': {
      fields.bumpTo = String(d.bumpTo);
      return { summary: `Bump sequence number to ${d.bumpTo}`, fields, destinations, assets };
    }
    case 'createClaimableBalance': {
      const asset = addAsset(d.asset);
      const claimants = (d.claimants as Array<{ destination: string }> | undefined) ?? [];
      for (const c of claimants) destinations.push(c.destination);
      Object.assign(fields, {
        asset,
        amount: String(d.amount),
        claimants: claimants.map((c) => c.destination).join(', '),
      });
      return {
        summary: `Create claimable balance of ${d.amount} ${formatAssetLabel(asset)} for ${claimants.length} claimant(s)`,
        fields,
        destinations,
        assets,
      };
    }
    case 'claimClaimableBalance':
    case 'clawbackClaimableBalance':
      fields.balanceId = String(d.balanceId);
      return {
        summary: `${op.type === 'claimClaimableBalance' ? 'Claim' : 'Claw back'} claimable balance ${String(d.balanceId).slice(0, 16)}…`,
        fields,
        destinations,
        assets,
      };
    case 'clawback': {
      const asset = addAsset(d.asset);
      Object.assign(fields, { from: String(d.from), asset, amount: String(d.amount) });
      return {
        summary: `Claw back ${d.amount} ${formatAssetLabel(asset)} from ${d.from}`,
        fields,
        destinations,
        assets,
      };
    }
    case 'beginSponsoringFutureReserves':
      fields.sponsoredId = String(d.sponsoredId);
      return {
        summary: `Begin sponsoring reserves for ${d.sponsoredId}`,
        fields,
        destinations,
        assets,
      };
    case 'endSponsoringFutureReserves':
      return { summary: 'End sponsoring future reserves', fields, destinations, assets };
    case 'liquidityPoolDeposit':
    case 'liquidityPoolWithdraw':
      fields.liquidityPoolId = String(d.liquidityPoolId);
      return {
        summary: `${op.type === 'liquidityPoolDeposit' ? 'Deposit to' : 'Withdraw from'} liquidity pool ${String(d.liquidityPoolId).slice(0, 12)}…`,
        fields,
        destinations,
        assets,
      };
    case 'invokeHostFunction': {
      const inv = op.invocation;
      if (inv && 'args' in inv && inv.type === 'execute') {
        const a = inv.args as { source: string; function: string; args: unknown[] };
        fields.contract = a.source;
        fields.function = a.function;
        fields.args = a.args.map(stringifyArg).join(', ');
        return {
          summary: `Call contract ${a.source} function "${a.function}"`,
          fields,
          destinations,
          assets,
        };
      }
      if (inv && 'args' in inv && inv.type === 'create') {
        fields.create = stringifyArg(inv.args);
        return { summary: 'Deploy a Soroban contract', fields, destinations, assets };
      }
      if (inv && inv.type === 'unreadable') {
        fields.invocation = `unreadable: ${inv.reason}`;
        return {
          summary: 'Soroban host function (invocation could not be decoded)',
          fields,
          destinations,
          assets,
        };
      }
      return { summary: 'Upload Soroban contract WASM', fields, destinations, assets };
    }
    case 'extendFootprintTtl':
      return { summary: 'Extend Soroban storage TTL', fields, destinations, assets };
    case 'restoreFootprint':
      return { summary: 'Restore archived Soroban storage', fields, destinations, assets };
    case 'inflation':
      return { summary: 'Run inflation (deprecated operation)', fields, destinations, assets };
    default:
      if (String(op.type).startsWith('revoke')) {
        return { summary: `Revoke sponsorship (${op.type})`, fields, destinations, assets };
      }
      return { summary: `Operation ${op.type}`, fields, destinations, assets };
  }
}

function collectCalls(
  node: { type: string; args: unknown; invocations?: unknown[] },
  opIndex: number,
  via: ContractCall['via'],
  authorizer: string | null,
  out: ContractCall[],
) {
  if (node.type === 'execute') {
    const a = node.args as { source: string; function: string; args: unknown[] };
    out.push({
      operationIndex: opIndex,
      contractId: a.source,
      functionName: a.function,
      args: a.args,
      via,
      authorizer,
    });
  }
  for (const child of (node.invocations ?? []) as Array<typeof node>) {
    collectCalls(child, opIndex, via, authorizer, out);
  }
}

/** Reads the XDR EnvelopeType discriminant (first 4 bytes): 0 = v0, 2 = v1, 5 = fee bump. */
function envelopeTypeOf(xdr: string): TransactionDetails['envelopeType'] {
  const head = Buffer.from(xdr.replace(/\s+/g, '').slice(0, 8), 'base64');
  const discriminant = head.readUInt32BE(0);
  if (discriminant === 5) return 'fee_bump';
  if (discriminant === 0) return 'transaction_v0';
  return 'transaction';
}

export function decodeTransaction(xdr: string, networkPassphrase: string): DecodedTransaction {
  const envelope = parseEnvelope(xdr, networkPassphrase);
  let inspected: InspectedTx;
  try {
    inspected = inspectTransaction(envelope);
  } catch (err) {
    throw new XdrInputError(
      'UNSUPPORTED_XDR',
      `The transaction could not be inspected: ${err instanceof Error ? err.message : 'unknown error'}`,
    );
  }

  const body: TxSummary = 'inner' in inspected ? inspected.inner : inspected;

  const accounts = new Set<string>();
  const contracts = new Set<string>();
  const allAssets = new Set<string>();
  const addAddress = (addr: string | null | undefined) => {
    if (!addr) return;
    const base = baseAccountOf(addr);
    if (StrKey.isValidEd25519PublicKey(base)) accounts.add(base);
    else if (StrKey.isValidContract(base)) contracts.add(base);
  };

  addAddress(body.source);
  if ('inner' in inspected) addAddress(inspected.feeSource);

  const contractCalls: ContractCall[] = [];
  let sourceAccountAuthCount = 0;
  const unsignedAuthAddresses: string[] = [];

  const operations: DecodedOperation[] = body.operations.map((op) => {
    const described = describeOperation(op);
    const opSource = baseAccountOf(op.source);
    addAddress(opSource);
    described.destinations = described.destinations.map(baseAccountOf);
    described.destinations.forEach(addAddress);
    described.assets.forEach((a) => {
      allAssets.add(a);
      const issuer = a.split(':')[1];
      if (issuer) addAddress(issuer);
    });

    if (op.invocation && op.invocation.type !== 'unreadable') {
      collectCalls(op.invocation as never, op.index, 'invocation', null, contractCalls);
    }
    for (const entry of op.authEntries) {
      if (entry.type !== 'entry') continue;
      if (entry.info.address === null) sourceAccountAuthCount++;
      else {
        addAddress(entry.info.address);
        if (!entry.info.signed) unsignedAuthAddresses.push(entry.info.address);
      }
      try {
        const tree = buildInvocationTree(entry.info.invocation);
        collectCalls(
          tree as never,
          op.index,
          'auth',
          entry.info.address ?? baseAccountOf(op.source),
          contractCalls,
        );
      } catch {
        // An undecodable auth invocation is reported through the operation summary.
      }
    }

    return {
      index: op.index,
      type: op.type,
      sourceAccount: opSource,
      hasExplicitSource: Boolean((op.details as { source?: string }).source),
      ...described,
    };
  });

  for (const call of contractCalls) {
    addAddress(call.contractId);
    for (const arg of call.args) if (typeof arg === 'string') addAddress(arg);
  }

  const pre = body.preconditions;
  return {
    details: {
      envelopeType: envelopeTypeOf(xdr),
      hash: Buffer.from(envelope.hash()).toString('hex'),
      sourceAccount: baseAccountOf(body.source),
      feeStroops: body.fees.max,
      feeBump:
        'inner' in inspected
          ? { feeSource: baseAccountOf(inspected.feeSource), feeStroops: inspected.maxFee }
          : null,
      sequence: body.sequence,
      memo: { type: String(body.memo.type), value: body.memo.value },
      timeBounds: pre?.timeBounds ?? null,
      signatureCount: envelope.signatures.length,
      operations,
      involvedAccounts: [...accounts],
      assets: [...allAssets],
    },
    operations: body.operations,
    contractCalls,
    sourceAccountAuthCount,
    unsignedAuthAddresses: [...new Set(unsignedAuthAddresses)],
    accounts: [...accounts],
    contracts: [...contracts],
  };
}
