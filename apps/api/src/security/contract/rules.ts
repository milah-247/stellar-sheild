import type { Finding } from '@stellar-shield/shared';
import {
  calledFunctionName,
  methodName,
  methodReceiver,
  snippet,
  type ContractModel,
  type FnModel,
} from './model.js';
import { descendants, type SyntaxNode } from './parser.js';

export interface ContractRule {
  id: string;
  title: string;
  run(model: ContractModel): Finding[];
}

const SRC = 'Contract source';

function loc(fn: FnModel, node?: SyntaxNode) {
  const n = node ?? fn.node;
  return {
    functionName: fn.name,
    line: n.startPosition.row + 1,
    column: n.startPosition.column + 1,
    endLine: n.endPosition.row + 1,
  };
}

/** Header line of a function, e.g. "pub fn mint(env: Env, to: Address, amount: i128)". */
function signature(fn: FnModel): string {
  const header = fn.node.text.split('{')[0] ?? fn.node.text;
  return header.replace(/\s+/g, ' ').trim();
}

const PRIVILEGED_NAME =
  /^(set_admin|change_admin|transfer_ownership|set_owner|upgrade|mint|burn_from|clawback|pause|unpause|withdraw|withdraw_all|emergency_withdraw|set_fee|set_config|set_.*|update_.*|initialize|init)$/;
const VALUE_MOVING_CALL = /\.(transfer|transfer_from|mint|burn|withdraw)\s*\(/;
const OWNER_PARAM = /^(from|owner|sender|spender|user|account|payer|caller)$/;

/* --------------------------------------------------------------------- */

const upgradeWithoutAuth: ContractRule = {
  id: 'SOROBAN_UNPROTECTED_UPGRADE',
  title: 'Contract upgrade without authorization',
  run(model) {
    const out: Finding[] = [];
    for (const fn of model.entryPoints) {
      const upgrades = fn.body
        ? descendants(fn.body, 'call_expression').filter(
            (c) => methodName(c) === 'update_current_contract_wasm',
          )
        : [];
      if (upgrades.length === 0 || fn.requiresAuth) continue;
      out.push({
        ruleId: this.id,
        title: `"${fn.name}" can replace the contract code without authorization`,
        severity: 'critical',
        confidence: 'high',
        kind: 'confirmed',
        category: 'access_control',
        description: `The public function "${fn.name}" calls update_current_contract_wasm, and neither it nor any local helper it calls invokes require_auth. Any caller can replace the contract's code.`,
        evidence: [{ label: 'Upgrade call', value: upgrades[0]!.text, source: SRC }],
        location: loc(fn, upgrades[0]),
        snippet: snippet(model, upgrades[0]!),
        impact:
          'An attacker can upgrade the contract to arbitrary code and take every asset it controls.',
        recommendation:
          'Load the stored admin address and call admin.require_auth() before upgrading.',
      });
    }
    return out;
  },
};

const privilegedWithoutAuth: ContractRule = {
  id: 'SOROBAN_UNPROTECTED_PRIVILEGED_FUNCTION',
  title: 'Privileged function without authorization',
  run(model) {
    const out: Finding[] = [];
    for (const fn of model.entryPoints) {
      if (!PRIVILEGED_NAME.test(fn.name) || fn.requiresAuth) continue;
      if (fn.name === 'initialize' || fn.name === 'init') continue; // handled by the re-initialization rule
      const movesValue = fn.body ? VALUE_MOVING_CALL.test(fn.body.text) : false;
      if (!fn.writesStorage && !movesValue) continue;
      if (
        fn.body &&
        descendants(fn.body, 'call_expression').some(
          (c) => methodName(c) === 'update_current_contract_wasm',
        )
      )
        continue;
      out.push({
        ruleId: this.id,
        title: `Privileged function "${fn.name}" has no authorization check`,
        severity: movesValue || /admin|owner|mint/.test(fn.name) ? 'critical' : 'high',
        confidence: 'medium',
        kind: 'potential',
        category: 'access_control',
        description: `"${fn.name}" looks like an administrative function and ${movesValue ? 'moves value' : 'modifies contract storage'}, but no require_auth call was found in it or in the local helpers it calls.`,
        evidence: [{ label: 'Function', value: signature(fn), source: SRC }],
        location: loc(fn),
        snippet: snippet(model, fn.node),
        impact:
          'Any account may be able to call this function and change privileged state or move funds.',
        recommendation:
          'Read the admin address from storage and call admin.require_auth() at the start of the function.',
      });
    }
    return out;
  },
};

const missingAuthOnAddressParam: ContractRule = {
  id: 'SOROBAN_MISSING_AUTH',
  title: 'State change on behalf of an address without its authorization',
  run(model) {
    const out: Finding[] = [];
    for (const fn of model.entryPoints) {
      if (PRIVILEGED_NAME.test(fn.name)) continue; // covered above
      const addressParams = fn.params.filter((p) => /\bAddress\b/.test(p.type));
      if (addressParams.length === 0) continue;
      const movesValue = fn.body ? VALUE_MOVING_CALL.test(fn.body.text) : false;
      if (!fn.writesStorage && !movesValue) continue;

      if (!fn.requiresAuth) {
        out.push({
          ruleId: this.id,
          title: `"${fn.name}" acts for an address without requiring its authorization`,
          severity: 'high',
          confidence: 'medium',
          kind: 'potential',
          category: 'authorization',
          description: `"${fn.name}" takes ${addressParams.map((p) => `"${p.name}"`).join(', ')} and ${movesValue ? 'moves value' : 'writes storage'}, but never calls require_auth. In Soroban, a function must call address.require_auth() for the host to verify that address approved the call.`,
          evidence: [{ label: 'Function', value: signature(fn), source: SRC }],
          location: loc(fn),
          snippet: snippet(model, fn.node),
          impact:
            'Anyone could call this function and change state or move funds on behalf of another address.',
          recommendation: `Call ${addressParams[0]!.name}.require_auth() (or require_auth_for_args) before changing state for that address.`,
        });
        continue;
      }

      // Auth exists, but an owner-like parameter is not the one being authorized.
      const ownerParams = addressParams.filter((p) => OWNER_PARAM.test(p.name));
      const authedDirectly = fn.authTargets.map((t) => t.replace(/^&/, ''));
      for (const p of ownerParams) {
        if (authedDirectly.length === 0) break; // auth happens in a helper; we cannot tell which address
        if (authedDirectly.some((t) => t === p.name || t.endsWith(`.${p.name}`))) continue;
        if (!movesValue) continue;
        out.push({
          ruleId: 'SOROBAN_AUTH_WRONG_ADDRESS',
          title: `"${fn.name}" moves value for "${p.name}" but authorizes a different address`,
          severity: 'high',
          confidence: 'medium',
          kind: 'potential',
          category: 'authorization',
          description: `"${fn.name}" calls require_auth on ${authedDirectly.join(', ')}, but not on "${p.name}", whose value it appears to move.`,
          evidence: [
            { label: 'Function', value: signature(fn), source: SRC },
            { label: 'Authorized', value: authedDirectly.join(', '), source: SRC },
          ],
          location: loc(fn),
          snippet: snippet(model, fn.node),
          impact: `A caller may be able to move funds belonging to "${p.name}" without that address approving.`,
          recommendation: `Call ${p.name}.require_auth() — the address whose funds or state change must authorize it.`,
        });
      }
    }
    return out;
  },
};

const reinitialization: ContractRule = {
  id: 'SOROBAN_REINITIALIZATION',
  title: 'Initializer can be called again',
  run(model) {
    const out: Finding[] = [];
    for (const fn of model.entryPoints) {
      if (!/^(init|initialize)$/.test(fn.name) || !fn.body || !fn.writesStorage) continue;
      const text = fn.body.text;
      const guarded =
        /\.has\s*\(/.test(text) ||
        /already\s*_?initiali[sz]ed/i.test(text) ||
        /AlreadyInitiali[sz]ed/.test(text);
      if (guarded) continue;
      out.push({
        ruleId: this.id,
        title: `"${fn.name}" can be called more than once`,
        severity: 'high',
        confidence: 'medium',
        kind: 'potential',
        category: 'access_control',
        description: `"${fn.name}" writes storage (typically the admin) but does not check whether the contract was already initialized.`,
        evidence: [{ label: 'Function', value: signature(fn), source: SRC }],
        location: loc(fn),
        snippet: snippet(model, fn.node),
        impact:
          'An attacker could call it again to replace the admin and take control of the contract.',
        recommendation:
          'Use a `__constructor` (runs exactly once at deployment), or check `storage().instance().has(&DataKey::Admin)` and fail if set.',
      });
    }
    return out;
  },
};

const unvalidatedAmount: ContractRule = {
  id: 'SOROBAN_UNVALIDATED_AMOUNT',
  title: 'Signed amount not validated',
  run(model) {
    const out: Finding[] = [];
    for (const fn of model.entryPoints) {
      if (!fn.body) continue;
      for (const p of fn.params.filter(
        (x) => /^(i128|i64|i32)$/.test(x.type) && /amount|value|qty|quantity/i.test(x.name),
      )) {
        const n = p.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const text = fn.body.text;
        const compared = new RegExp(
          `\\b${n}\\s*(<=?|>=?)|(<=?|>=?)\\s*${n}\\b|\\b${n}\\.(is_negative|is_positive|signum)\\b`,
        ).test(text);
        const checkedByHelper = descendants(fn.body, 'call_expression').some((c) => {
          const name = calledFunctionName(c) ?? '';
          return (
            /check|validate|require|ensure|assert/i.test(name) &&
            new RegExp(`\\b${n}\\b`).test(c.childForFieldName('arguments')?.text ?? '')
          );
        });
        const asserted = new RegExp(`(assert|require|ensure)\\w*!\\s*\\([^)]*\\b${n}\\b`).test(
          text,
        );
        if (compared || checkedByHelper || asserted) continue;
        if (!new RegExp(`\\b${n}\\b`).test(text)) continue;
        out.push({
          ruleId: this.id,
          title: `"${p.name}" in "${fn.name}" is not checked for negative values`,
          severity: 'medium',
          confidence: 'medium',
          kind: 'potential',
          category: 'input_validation',
          description: `"${fn.name}" takes the signed integer "${p.name}: ${p.type}" and uses it without any comparison or validation call. Soroban token amounts are i128, so negative values are representable.`,
          evidence: [{ label: 'Parameter', value: `${p.name}: ${p.type}`, source: SRC }],
          location: loc(fn),
          snippet: snippet(model, fn.node, 3),
          impact:
            'A negative amount can invert the intended direction of a transfer or balance update.',
          recommendation: `Reject invalid values early, e.g. \`if ${p.name} <= 0 { panic_with_error!(&env, Error::InvalidAmount) }\`.`,
        });
      }
    }
    return out;
  },
};

const NARROW_TYPES = /^(u8|u16|u32|u64|i8|i16|i32|i64|usize|isize)$/;
const uncheckedCast: ContractRule = {
  id: 'SOROBAN_LOSSY_CAST',
  title: 'Potentially lossy numeric cast',
  run(model) {
    const out: Finding[] = [];
    for (const fn of model.entryPoints) {
      if (!fn.body) continue;
      const casts = descendants(fn.body, 'type_cast_expression').filter((c) =>
        NARROW_TYPES.test(c.childForFieldName('type')?.text ?? ''),
      );
      if (casts.length === 0) continue;
      out.push({
        ruleId: this.id,
        title: `"${fn.name}" uses \`as\` to convert to a narrower integer type`,
        severity: 'low',
        confidence: 'medium',
        kind: 'potential',
        category: 'arithmetic',
        description: `\`as\` casts silently truncate or change sign when the value does not fit. Found ${casts.length} cast(s) to a narrower type.`,
        evidence: casts
          .slice(0, 3)
          .map((c) => ({ label: `Line ${c.startPosition.row + 1}`, value: c.text, source: SRC })),
        location: loc(fn, casts[0]),
        snippet: snippet(model, casts[0]!, 2),
        impact:
          'Large values may wrap to small or negative numbers, corrupting balances or limits.',
        recommendation: 'Use `TryFrom`/`try_into()` and handle the error instead of `as`.',
      });
    }
    return out;
  },
};

const uncheckedArithmetic: ContractRule = {
  id: 'SOROBAN_UNCHECKED_ARITHMETIC',
  title: 'Unchecked arithmetic on stored values',
  run(model) {
    const out: Finding[] = [];
    for (const fn of model.entryPoints) {
      if (!fn.body || !fn.writesStorage) continue;
      const ops = [
        ...descendants(fn.body, 'binary_expression').filter((b) =>
          /^[+\-*]$/.test(b.childForFieldName('operator')?.text ?? ''),
        ),
        ...descendants(fn.body, 'compound_assignment_expr').filter((b) =>
          /^[+\-*]=$/.test(b.childForFieldName('operator')?.text ?? ''),
        ),
      ].filter((n) => {
        const l = n.childForFieldName('left');
        const r = n.childForFieldName('right');
        return !(l?.type === 'integer_literal' && r?.type === 'integer_literal');
      });
      if (ops.length === 0) continue;
      out.push({
        ruleId: this.id,
        title: `"${fn.name}" updates stored state with unchecked arithmetic`,
        severity: 'low',
        confidence: 'low',
        kind: 'potential',
        category: 'arithmetic',
        description: `"${fn.name}" writes storage and uses +, - or * (${ops.length} occurrence(s)) instead of checked_* methods. If the contract is built with \`overflow-checks = true\` (the Soroban template default for release), overflow panics and the call fails; otherwise values silently wrap.`,
        evidence: ops
          .slice(0, 3)
          .map((o) => ({ label: `Line ${o.startPosition.row + 1}`, value: o.text, source: SRC })),
        location: loc(fn, ops[0]),
        snippet: snippet(model, ops[0]!, 2),
        impact:
          'Wrapping arithmetic can corrupt balances; panicking arithmetic can block operations for some inputs.',
        recommendation:
          'Use checked_add/checked_sub/checked_mul with explicit errors, and keep `overflow-checks = true` in your release profile.',
      });
    }
    return out;
  },
};

const unboundedIteration: ContractRule = {
  id: 'SOROBAN_UNBOUNDED_ITERATION',
  title: 'Iteration over a stored collection',
  run(model) {
    const out: Finding[] = [];
    for (const fn of model.entryPoints) {
      if (!fn.body) continue;
      // Variables bound from storage reads: `let x = env.storage()....get(...)`.
      const storedVars = new Set<string>();
      for (const letDecl of descendants(fn.body, 'let_declaration')) {
        const value = letDecl.childForFieldName('value');
        if (value && /storage\s*\(\s*\)/.test(value.text) && /\.get\s*\(/.test(value.text)) {
          const pat = letDecl.childForFieldName('pattern')?.text.replace(/^mut\s+/, '');
          if (pat) storedVars.add(pat);
        }
      }
      const loops = descendants(fn.body, 'for_expression').filter((loop) => {
        const v = loop.childForFieldName('value')?.text ?? '';
        if (/storage\s*\(\s*\)/.test(v)) return true;
        return [...storedVars].some((s) => new RegExp(`^&?(mut\\s+)?${s}\\b`).test(v));
      });
      if (loops.length === 0) continue;
      out.push({
        ruleId: this.id,
        title: `"${fn.name}" loops over a collection loaded from storage`,
        severity: 'medium',
        confidence: 'medium',
        kind: 'potential',
        category: 'denial_of_service',
        description: `"${fn.name}" iterates over a collection read from contract storage. Soroban transactions have fixed CPU, memory and ledger-read limits; if the collection can grow (e.g. through public calls), this function will eventually exceed them and fail for everyone.`,
        evidence: loops.slice(0, 2).map((l) => ({
          label: `Line ${l.startPosition.row + 1}`,
          value: (l.text.split('{')[0] ?? '').trim(),
          source: SRC,
        })),
        location: loc(fn, loops[0]),
        snippet: snippet(model, loops[0]!, 3),
        impact: 'The function — and anything depending on it — can become permanently unusable.',
        recommendation:
          'Bound the collection size, paginate, or store entries under individual keys instead of one growing Vec/Map.',
      });
    }
    return out;
  },
};

const callerSuppliedContract: ContractRule = {
  id: 'SOROBAN_CALLER_SUPPLIED_CONTRACT',
  title: 'Calls a contract address supplied by the caller',
  run(model) {
    const out: Finding[] = [];
    for (const fn of model.entryPoints) {
      if (!fn.body) continue;
      const addrParams = fn.params.filter((p) => /\bAddress\b/.test(p.type)).map((p) => p.name);
      if (addrParams.length === 0) continue;
      const hits = descendants(fn.body, 'call_expression').filter((c) => {
        const f = c.childForFieldName('function')?.text ?? '';
        const args = c.childForFieldName('arguments')?.text ?? '';
        const usesParam = (argIdx: number) => {
          const arg = c
            .childForFieldName('arguments')
            ?.namedChildren[argIdx]?.text.replace(/^&/, '');
          return arg !== undefined && addrParams.includes(arg);
        };
        if (/Client::new$/.test(f)) return usesParam(1);
        if (methodName(c) === 'invoke_contract')
          return addrParams.some((p) => new RegExp(`\\(\\s*&?${p}\\b`).test(args));
        return false;
      });
      if (hits.length === 0) continue;
      out.push({
        ruleId: this.id,
        title: `"${fn.name}" calls a contract chosen by the caller`,
        severity: 'low',
        confidence: 'medium',
        kind: 'potential',
        category: 'external_calls',
        description: `"${fn.name}" builds a client for (or invokes) a contract address taken from its parameters. The called contract may be anything, including a malicious token that lies about balances. Note: Soroban forbids re-entrant calls, so this is not a re-entrancy issue; the risk is trusting the callee's behaviour and return values.`,
        evidence: hits
          .slice(0, 3)
          .map((h) => ({ label: `Line ${h.startPosition.row + 1}`, value: h.text, source: SRC })),
        location: loc(fn, hits[0]),
        snippet: snippet(model, hits[0]!, 2),
        impact:
          'Logic that relies on the callee (e.g. a token transfer succeeding) may be subverted.',
        recommendation:
          'Restrict callees to an allow-list stored by the admin, or verify results (e.g. compare balances before and after).',
      });
    }
    return out;
  },
};

const missingTtlExtension: ContractRule = {
  id: 'SOROBAN_NO_TTL_EXTENSION',
  title: 'Persistent storage written without extending TTL',
  run(model) {
    const writesPersistent = model.functions.some((f) =>
      f.storageWriteNodes.some((n) => /persistent\s*\(\s*\)/.test(methodReceiver(n)?.text ?? '')),
    );
    if (!writesPersistent || /extend_ttl\s*\(/.test(model.source)) return [];
    const first = model.functions
      .flatMap((f) => f.storageWriteNodes.map((n) => ({ f, n })))
      .find(({ n }) => /persistent/.test(methodReceiver(n)?.text ?? ''))!;
    return [
      {
        ruleId: this.id,
        title: 'Persistent entries are never TTL-extended',
        severity: 'low',
        confidence: 'medium',
        kind: 'informational',
        category: 'state_archival',
        description:
          'The contract writes persistent storage but never calls extend_ttl. Under Soroban state archival, entries whose TTL expires are archived and must be restored (at a cost) before use.',
        evidence: [
          { label: `Line ${first.n.startPosition.row + 1}`, value: first.n.text, source: SRC },
        ],
        location: loc(first.f, first.n),
        snippet: snippet(model, first.n, 2),
        impact: 'Users may find their data temporarily unavailable until someone restores it.',
        recommendation:
          'Call `env.storage().persistent().extend_ttl(&key, threshold, extend_to)` when reading or writing important entries.',
      },
    ];
  },
};

const panicsWithoutErrors: ContractRule = {
  id: 'SOROBAN_UNWRAP_PANIC',
  title: 'unwrap/expect/panic! in entry points',
  run(model) {
    const hits: Array<{ fn: FnModel; node: SyntaxNode }> = [];
    for (const fn of model.entryPoints) {
      if (!fn.body) continue;
      for (const c of descendants(fn.body, 'call_expression')) {
        const m = methodName(c);
        if (m === 'unwrap' || m === 'expect') hits.push({ fn, node: c });
      }
      for (const mac of descendants(fn.body, 'macro_invocation')) {
        if (/^panic!/.test(mac.text)) hits.push({ fn, node: mac });
      }
    }
    if (hits.length === 0) return [];
    return [
      {
        ruleId: this.id,
        title: `${hits.length} unwrap/expect/panic! call(s) in public functions`,
        severity: 'informational',
        confidence: 'high',
        kind: 'informational',
        category: 'error_handling',
        description:
          'These abort the call with a generic error. That is safe (state is rolled back), but callers cannot tell what went wrong. Soroban supports typed contract errors.',
        evidence: hits.slice(0, 5).map((h) => ({
          label: `${h.fn.name}, line ${h.node.startPosition.row + 1}`,
          value: h.node.text.slice(0, 120),
          source: SRC,
        })),
        location: loc(hits[0]!.fn, hits[0]!.node),
        recommendation:
          'Define a #[contracterror] enum and use panic_with_error! or return Result<_, Error>.',
      },
    ];
  },
};

export const CONTRACT_RULES: ContractRule[] = [
  upgradeWithoutAuth,
  privilegedWithoutAuth,
  missingAuthOnAddressParam,
  reinitialization,
  unvalidatedAmount,
  uncheckedArithmetic,
  uncheckedCast,
  unboundedIteration,
  callerSuppliedContract,
  missingTtlExtension,
  panicsWithoutErrors,
];
