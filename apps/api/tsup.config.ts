import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/server.ts'],
  format: ['esm'],
  platform: 'node',
  target: 'node20',
  outDir: 'dist',
  sourcemap: true,
  clean: true,
  // Bundle the workspace package (it ships TypeScript sources); keep real deps external.
  noExternal: ['@stellar-shield/shared'],
});
