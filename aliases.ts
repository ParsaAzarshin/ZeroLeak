import type { AliasOptions } from 'vite';

function resolveFromRoot(relativePath: string): string {
  return decodeURIComponent(new URL(relativePath, import.meta.url).pathname);
}

/**
 * Shared module path aliases resolved identically by Vite, CRXJS, and Vitest.
 * Must stay synchronized with `compilerOptions.paths` in tsconfig.json.
 */
export const PROJECT_ALIASES: AliasOptions = [
  { find: '@core', replacement: resolveFromRoot('./src/core') },
  { find: '@detectors', replacement: resolveFromRoot('./src/detectors') },
  { find: '@payloads', replacement: resolveFromRoot('./src/payloads') },
  { find: '@ui', replacement: resolveFromRoot('./src/ui') },
  { find: '@content', replacement: resolveFromRoot('./src/content') },
  { find: '@background', replacement: resolveFromRoot('./src/background') },
  { find: '@', replacement: resolveFromRoot('./src') },
];
