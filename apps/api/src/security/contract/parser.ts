import { createRequire } from 'node:module';
import { Language, Parser, type Node, type Tree } from 'web-tree-sitter';

export type SyntaxNode = Node;
export type SyntaxTree = Tree;

const require = createRequire(import.meta.url);
let parserPromise: Promise<Parser> | null = null;

/** Lazily initialises a shared tree-sitter parser with the Rust grammar (WASM, no native build). */
export function getRustParser(): Promise<Parser> {
  parserPromise ??= (async () => {
    await Parser.init();
    const language = await Language.load(require.resolve('tree-sitter-rust/tree-sitter-rust.wasm'));
    const parser = new Parser();
    parser.setLanguage(language);
    return parser;
  })();
  return parserPromise;
}

export async function parseRust(source: string): Promise<SyntaxTree> {
  const parser = await getRustParser();
  const tree = parser.parse(source);
  if (!tree) throw new Error('Rust parser returned no tree.');
  return tree;
}

/** Depth-first list of descendants of the given types (excluding nulls from the binding). */
export function descendants(node: SyntaxNode, types: string | string[]): SyntaxNode[] {
  return node.descendantsOfType(types).filter((n): n is SyntaxNode => n !== null);
}

export function countErrors(node: SyntaxNode): number {
  return descendants(node, 'ERROR').length + descendants(node, 'MISSING').length;
}
