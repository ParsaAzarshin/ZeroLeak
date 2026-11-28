import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import { PROJECT_ALIASES } from './aliases.ts';

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: PROJECT_ALIASES,
  },
  test: {
    environment: 'jsdom',
    exclude: ['tests/e2e/**', 'node_modules/**', 'dist/**'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'lcov'],
      include: ['src/**/*.ts', 'src/**/*.tsx'],
      exclude: ['src/**/main.tsx', 'src/**/types.ts'],
      thresholds: {
        lines: 80,
        functions: 80,
        branches: 70,
        statements: 80,
      },
    },
  },
});
