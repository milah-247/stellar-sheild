import type { ContractDetails, DataSource, Finding, ScanReport } from '@stellar-shield/shared';
import { UpstreamError, type StellarGateway } from '../../stellar/gateway.js';
import { explorerLinks } from '../../stellar/network.js';
import { buildReport, source as dataSource } from '../report.js';
import type { ThreatLookup } from '../threats/types.js';
import { threatMatchFinding } from '../threats/findings.js';
import { buildContractModel } from './model.js';
import { countErrors, parseRust } from './parser.js';
import { CONTRACT_RULES } from './rules.js';

export class UnsupportedSourceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsupportedSourceError';
  }
}

export interface ContractAnalysisDeps {
  gateway: StellarGateway;
  threats: ThreatLookup;
  now?: () => Date;
}

const LIMITATIONS = [
  'This is a preliminary automated static analysis, not a formal audit. It can miss issues and can report issues that are not exploitable in context.',
  'Only the supplied source is analyzed. Code in other crates or modules that was not pasted is not seen, which can hide authorization done elsewhere.',
  'Soroban forbids contract re-entrancy at the host level, so re-entrancy is not reported merely because a contract calls another contract.',
  'On-chain contracts store compiled WASM only. Source code cannot be retrieved from a contract ID; paste it to analyze it.',
];

/** Pure source analysis, exported for tests. */
export async function analyzeSource(source: string) {
  if (!/soroban_sdk/.test(source) && !/#\s*\[\s*contract(impl)?\s*\]/.test(source)) {
    throw new UnsupportedSourceError(
      'This does not look like Soroban contract source. Supported input is Rust code using soroban_sdk with #[contract]/#[contractimpl].',
    );
  }
  const tree = await parseRust(source);
  try {
    const model = buildContractModel(source, tree.rootNode);
    if (model.entryPoints.length === 0) {
      throw new UnsupportedSourceError(
        'No #[contractimpl] functions were found, so there is nothing to analyze.',
      );
    }
    const findings: Finding[] = CONTRACT_RULES.flatMap((r) => r.run(model));
    return {
      findings,
      parseErrorCount: countErrors(tree.rootNode),
      linesAnalyzed: model.lines.length,
      functions: model.functions
        .filter((f) => f.isEntryPoint)
        .map((f) => ({
          name: f.name,
          line: f.line,
          isPublic: true,
          requiresAuth: f.requiresAuth,
          writesStorage: f.writesStorage,
        })),
    };
  } finally {
    tree.delete();
  }
}

export async function analyzeContract(
  input: { source?: string; contractId?: string },
  deps: ContractAnalysisDeps,
): Promise<ScanReport<ContractDetails>> {
  const now = deps.now?.() ?? new Date();
  const { gateway } = deps;
  const network = gateway.config.network;
  const dataSources: DataSource[] = [];
  const findings: Finding[] = [];
  const limitations = [...LIMITATIONS];
  const source = input.source?.trim() ? input.source : undefined;

  let onChain: ContractDetails['onChain'] = null;
  if (input.contractId) {
    const id = input.contractId;
    try {
      const info = await gateway.getContractInfo(id);
      onChain = info
        ? {
            found: true,
            executable: info.executable,
            wasmHash: info.wasmHash,
            wasmSizeBytes: info.wasmSizeBytes,
            exportedFunctions: info.exportedFunctions,
            error: null,
          }
        : {
            found: false,
            executable: null,
            wasmHash: null,
            wasmSizeBytes: null,
            exportedFunctions: [],
            error: null,
          };
      if (info?.executable === 'stellar_asset') {
        findings.push({
          ruleId: 'CONTRACT_IS_STELLAR_ASSET_CONTRACT',
          title: 'Built-in Stellar Asset Contract',
          severity: 'informational',
          confidence: 'high',
          kind: 'informational',
          category: 'identity',
          description:
            'This contract ID belongs to a Stellar Asset Contract (SAC): the protocol-provided token interface for a classic Stellar asset. It runs built-in host code, not custom WASM, so there is no contract source to analyze. Assess the underlying asset and its issuer with Token Verification instead.',
          evidence: [{ label: 'Contract', value: id, source: 'Stellar RPC' }],
        });
      }
      dataSources.push(
        dataSource('Stellar RPC (contract WASM)', true, {
          url: explorerLinks(gateway.config).contract(id),
        }),
      );
    } catch (err) {
      const msg = err instanceof UpstreamError ? err.message : 'request failed';
      onChain = {
        found: false,
        executable: null,
        wasmHash: null,
        wasmSizeBytes: null,
        exportedFunctions: [],
        error: msg,
      };
      dataSources.push(dataSource('Stellar RPC (contract WASM)', false, { note: msg }));
    }
    const match = (await deps.threats.lookupMany([id], network)).get(id);
    dataSources.push(dataSource('Stellar Shield threat intelligence', true));
    if (match)
      findings.push(threatMatchFinding(match, { ruleIdPrefix: 'CONTRACT', role: 'Contract' }));
  }

  let analysis: Awaited<ReturnType<typeof analyzeSource>> | null = null;
  if (source) {
    analysis = await analyzeSource(source);
    findings.push(...analysis.findings);
    dataSources.push(dataSource('Supplied Rust source (parsed with tree-sitter)', true));
    if (analysis.parseErrorCount > 0) {
      limitations.push(
        `The parser reported ${analysis.parseErrorCount} syntax error(s). Code near those errors may not have been analyzed.`,
      );
    }
    if (input.contractId) {
      limitations.push(
        'Stellar Shield cannot prove that the pasted source is the code deployed at the contract ID.',
      );
    }
  }

  let insufficientData: string | null = null;
  if (!source) {
    insufficientData = onChain?.error
      ? `Contract information could not be retrieved (${onChain.error}), and no source was supplied.`
      : onChain?.executable === 'stellar_asset'
        ? 'This is a built-in Stellar Asset Contract; there is no custom contract code to analyze.'
        : onChain?.found
          ? 'Only on-chain metadata was retrieved. Paste the contract source to run the static analysis.'
          : 'The contract was not found (or is a built-in Stellar Asset Contract), and no source was supplied.';
    if (findings.some((f) => f.severity !== 'informational')) insufficientData = null;
  }

  return buildReport<ContractDetails>({
    scanType: 'contract',
    subject: input.contractId ?? `source:${analysis?.linesAnalyzed ?? 0} lines`,
    network,
    findings,
    details: {
      input: source ? 'source' : 'contract_id',
      contractId: input.contractId ?? null,
      onChain,
      sourceAnalyzed: Boolean(source),
      linesAnalyzed: analysis?.linesAnalyzed ?? 0,
      functions: analysis?.functions ?? [],
      rulesApplied: source ? CONTRACT_RULES.map((r) => ({ id: r.id, title: r.title })) : [],
      parseErrorCount: analysis?.parseErrorCount ?? 0,
    },
    dataSources,
    limitations,
    insufficientData,
    baseRecommendations: source
      ? ['Have the contract professionally audited before it holds significant value.']
      : [],
    now,
  });
}
