import path from 'node:path';
import { fileURLToPath } from 'node:url';

import tailwindcss from '@tailwindcss/vite';
import { tanstackStart } from '@tanstack/react-start/plugin/vite';
import react from '@vitejs/plugin-react';
import { defineConfig, type PluginOption } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// `server/index.mjs` (the Node server) and `public/` (the client build's
// files): the layout the Dockerfile copies.
const outDir = path.join(__dirname, '../../dist/apps/ceremony-app');

/**
 * The reference ceremony app (#571), on the stack the spike chose (ADR-020 §6,
 * "Spike result"): TanStack Start's Vite plugin alone, no Nitro, a small srvx
 * server as the SSR entry, as the developer portal builds.
 *
 * - `base: '/ui/'`: the app is served on the realm origin under `/ui/`
 *   (ADR-019 Decision 5). Start derives the router's base path from it, and
 *   the client build names every file `assets/[name]-[hash][extname]`, so the
 *   files are served at `/ui/assets/…`, the one prefix the proxy may let
 *   browsers keep ("What may be cached"). There is no `public/` directory:
 *   everything under `/ui/assets/` is named by its content.
 * - `assetsInlineLimit: 0`: Vite would inline an imported file under 4 KiB
 *   as a `data:` URL, a script among them, which `script-src 'self'` refuses.
 *   Every file stays a file.
 * - `noExternal: true` (build only): every runtime dependency, srvx included,
 *   is bundled into `server/`, so the image needs no node_modules. In
 *   `vite dev` it would push CommonJS dependencies through Vite's module
 *   runner, and every request would fail.
 * - `.mjs` names, because nothing marks the copied output `"type": "module"`.
 * - No React Compiler, which the consoles and the portal have (#1558): the
 *   pages never hydrate, so no React code runs in a browser and nothing
 *   renders a second time (libs/ui/README.md, "React Compiler").
 */
export default defineConfig(({ command }) => ({
  base: '/ui/',
  cacheDir: '../../node_modules/.vite/apps/ceremony-app',
  root: __dirname,
  publicDir: false,
  build: {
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
        // Tests sit beside the routes; the route generator skips them.
        routeFileIgnorePattern: '\\.(test|spec)\\.[jt]sx?$',
      },
    }),
    react(),
  ],
}));
