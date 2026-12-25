import { fileURLToPath } from 'node:url';

import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';

import { bundledPackages } from './bundled-packages';

/**
 * Keeps the committed placeholder `dist/.gitkeep` after `emptyOutDir` wiped the
 * directory. The Go package `web` embeds `dist/` with `go:embed`, which fails to
 * compile on an empty or missing directory; the placeholder lets backend-only
 * builds (`go build`, `go test`) work without a Node.js toolchain.
 */
function keepDistPlaceholder(): Plugin {
  return {
    name: 'triagex:keep-dist-placeholder',
    apply: 'build',
    generateBundle() {
      this.emitFile({ type: 'asset', fileName: '.gitkeep', source: '' });
    },
  };
}

// The production build must satisfy the server's strict Content-Security-Policy
// (internal/httpapi/middleware/security.go): no inline scripts or styles and no
// data: URIs other than images.
export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    keepDistPlaceholder(),
    // Input of the third-party license notices (scripts/licenses). Tailwind
    // generates CSS (its preflight is part of the bundle), not a JavaScript module.
    bundledPackages(fileURLToPath(new URL('./build/bundled-packages.json', import.meta.url)), [
      'tailwindcss',
    ]),
  ],
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    // Never inline assets as data: URIs (fonts would violate font-src).
    assetsInlineLimit: 0,
    // All supported browsers implement modulepreload natively.
    modulePreload: { polyfill: false },
  },
  server: {
    port: 5173,
    strictPort: true,
    // `task run` serves the API on :8080; the dev server proxies to it.
    proxy: { '/api': 'http://127.0.0.1:8080' },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    restoreMocks: true,
  },
});
