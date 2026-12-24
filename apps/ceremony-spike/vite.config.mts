import path from 'node:path';
import { fileURLToPath } from 'node:url';

import tailwindcss from '@tailwindcss/vite';
import { tanstackStart } from '@tanstack/react-start/plugin/vite';
import react from '@vitejs/plugin-react';
import { defineConfig, type PluginOption } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.join(__dirname, '../../dist/apps/ceremony-spike');

/**
 * The ceremony app stack spike (#471). The build mirrors the developer
 * portal's (no Nitro, a small srvx server as the SSR entry), with one change
 * the ceremony app needs: it is served on the realm origin under `/ui/`
 * (ADR-019 Decision 5), so `base` is `/ui/`. TanStack Start derives the
 * router's basepath and the server-function path from it, and the client
 * build names every file `assets/[name]-[hash][extname]`, so assets are served
 * at `/ui/assets/…`: the prefix the proxy may cache (ADR-019 Decision 5,
 * "What may be cached"). No React Compiler: the fixture stays as it was
 * measured (libs/ui/README.md, "React Compiler").
 */
export default defineConfig(({ command }) => ({
  base: '/ui/',
  cacheDir: '../../node_modules/.vite/apps/ceremony-spike',
  root: __dirname,
  build: {
    // Vite inlines an imported file under 4 KiB as a `data:` URL, the page's
    // small scripts included (`?url`): `<script src="data:…">`, which
    // `script-src 'self'` refuses. Every file stays a file.
    assetsInlineLimit: 0,
  },
  environments: {
    client: {
      build: { outDir: path.join(outDir, 'public'), emptyOutDir: true },
    },
    ssr: {
      ...(command === 'build' && { resolve: { noExternal: true } }),
      build: {
        outDir: path.join(outDir, 'server'),
        emptyOutDir: true,
        rolldownOptions: {
          input: { index: path.join(__dirname, 'src/node-entry.ts') },
          output: {
            entryFileNames: '[name].mjs',
            chunkFileNames: '_chunks/[name]-[hash].mjs',
          },
        },
      },
    },
  },
  plugins: [
    ...(tailwindcss() as PluginOption[]),
    tanstackStart({
      router: {
        routeFileIgnorePattern: '\\.(test|spec)\\.[jt]sx?$',
      },
    }),
    react(),
  ],
}));
