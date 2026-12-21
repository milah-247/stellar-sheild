import { descendants, type SyntaxNode } from './parser.js';

/**
 * A lightweight semantic model of a Soroban contract built from the syntax
 * tree. Rules read these facts instead of re-walking the tree, which keeps each
 * rule small and testable.
 */

export interface Param {
  name: string;
  type: string;
}

export interface FnModel {
  name: string;
  node: SyntaxNode;
  body: SyntaxNode | null;
  line: number;
  /** Exported contract entry point (pub fn in #[contractimpl], or any fn in a #[contractimpl] trait impl). */
  isEntryPoint: boolean;
  params: Param[];
  /** Identifiers/expressions on which require_auth / require_auth_for_args is called directly. */
  authTargets: string[];
  /** True if the function, or a helper it calls (transitively), calls require_auth*. */
  requiresAuth: boolean;
  /** True if the function, or a helper it calls, writes contract storage (set/remove). */
  writesStorage: boolean;
  /** Direct storage writes in this function's body. */
  storageWriteNodes: SyntaxNode[];
  readsStorage: boolean;
  /** Names of local functions called from this function. */
  calls: string[];
}

export interface ContractModel {
  source: string;
  lines: string[];
  root: SyntaxNode;
  functions: FnModel[];
  entryPoints: FnModel[];
  hasContractAttribute: boolean;
}

const AUTH_METHODS = new Set(['require_auth', 'require_auth_for_args']);
const STORAGE_WRITE_METHODS = new Set(['set', 'remove']);

function attributesBefore(node: SyntaxNode): string[] {
  const attrs: string[] = [];
  let prev = node.previousNamedSibling;
  while (
    prev &&
    (prev.type === 'attribute_item' ||
      prev.type === 'line_comment' ||
      prev.type === 'block_comment')
  ) {
    if (prev.type === 'attribute_item') attrs.push(prev.text);
    prev = prev.previousNamedSibling;
  }
  return attrs;
}

/** Name of the method in `recv.method(...)`, or null. */
export function methodName(call: SyntaxNode): string | null {
  const fn = call.childForFieldName('function');
  if (fn?.type === 'field_expression') return fn.childForFieldName('field')?.text ?? null;
  return null;
}

export function methodReceiver(call: SyntaxNode): SyntaxNode | null {
  const fn = call.childForFieldName('function');
  return fn?.type === 'field_expression' ? fn.childForFieldName('value') : null;
}

/** Name of a plain function call `f(...)` / `Self::f(...)` / `module::f(...)`. */
export function calledFunctionName(call: SyntaxNode): string | null {
  const fn = call.childForFieldName('function');
  if (!fn) return null;
  if (fn.type === 'identifier') return fn.text;
  if (fn.type === 'scoped_identifier') return fn.childForFieldName('name')?.text ?? null;
  return null;
}

function isStorageReceiver(node: SyntaxNode | null): boolean {
  return Boolean(node && /\bstorage\s*\(\s*\)/.test(node.text));
}

function paramsOf(fn: SyntaxNode): Param[] {
  const params = fn.childForFieldName('parameters');
  if (!params) return [];
  return params.namedChildren
    .filter((p): p is SyntaxNode => p !== null && p.type === 'parameter')
    .map((p) => ({
      name: p.childForFieldName('pattern')?.text.replace(/^mut\s+/, '') ?? '',
      type: (p.childForFieldName('type')?.text ?? '').replace(/^&\s*/, ''),
    }));
}

export function buildContractModel(source: string, root: SyntaxNode): ContractModel {
  const functions: FnModel[] = [];

  for (const fnNode of descendants(root, 'function_item')) {
    // Find enclosing impl (if any) and whether it is a #[contractimpl].
    let parent = fnNode.parent;
    while (parent && parent.type !== 'impl_item' && parent.type !== 'source_file')
      parent = parent.parent;
    const impl = parent?.type === 'impl_item' ? parent : null;
    const isContractImpl = impl
      ? attributesBefore(impl).some((a) => /contractimpl/.test(a))
      : false;
    const isTraitImpl = Boolean(impl?.childForFieldName('trait'));
    const isPub = fnNode.namedChildren.some((c) => c?.type === 'visibility_modifier');
    const name = fnNode.childForFieldName('name')?.text ?? '<anonymous>';
    const body = fnNode.childForFieldName('body');

    const callNodes = body ? descendants(body, 'call_expression') : [];
    const authTargets: string[] = [];
    const storageWriteNodes: SyntaxNode[] = [];
    let readsStorage = false;
    const calls: string[] = [];
    for (const c of callNodes) {
      const m = methodName(c);
      if (m && AUTH_METHODS.has(m)) authTargets.push(methodReceiver(c)?.text ?? '');
      if (m && STORAGE_WRITE_METHODS.has(m) && isStorageReceiver(methodReceiver(c)))
        storageWriteNodes.push(c);
      if (m && (m === 'get' || m === 'has') && isStorageReceiver(methodReceiver(c)))
        readsStorage = true;
      const f = calledFunctionName(c);
      if (f) calls.push(f);
    }

    functions.push({
      name,
      node: fnNode,
      body,
      line: fnNode.startPosition.row + 1,
      isEntryPoint: isContractImpl && (isPub || isTraitImpl) && !name.startsWith('__check'),
      params: paramsOf(fnNode),
      authTargets,
      requiresAuth: authTargets.length > 0,
      writesStorage: storageWriteNodes.length > 0,
      storageWriteNodes,
      readsStorage,
      calls,
    });
  }

  // Propagate auth / storage writes through local helper calls (fixed point).
  const byName = new Map<string, FnModel[]>();
  for (const f of functions) byName.set(f.name, [...(byName.get(f.name) ?? []), f]);
  let changed = true;
  for (let i = 0; changed && i < 10; i++) {
    changed = false;
    for (const f of functions) {
      for (const callee of f.calls.flatMap((n) => byName.get(n) ?? [])) {
        if (callee === f) continue;
        if (callee.requiresAuth && !f.requiresAuth) {
          f.requiresAuth = true;
          changed = true;
        }
        if (callee.writesStorage && !f.writesStorage) {
          f.writesStorage = true;
          changed = true;
        }
        if (callee.readsStorage && !f.readsStorage) {
          f.readsStorage = true;
          changed = true;
        }
      }
    }
  }

  return {
    source,
    lines: source.split('\n'),
    root,
    functions,
    entryPoints: functions.filter((f) => f.isEntryPoint),
    hasContractAttribute: /#\s*\[\s*contract(impl)?\s*\]/.test(source),
  };
}

/** Source excerpt around a node, max `maxLines` lines, with line numbers. */
export function snippet(model: ContractModel, node: SyntaxNode, maxLines = 4): string {
  const start = node.startPosition.row;
  const end = Math.min(node.endPosition.row, start + maxLines - 1);
  return model.lines
    .slice(start, end + 1)
    .map((l, i) => `${String(start + i + 1).padStart(4)} | ${l}`)
    .join('\n');
}
