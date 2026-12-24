import path from 'node:path';
import { fileURLToPath } from 'node:url';

import babel from '@rolldown/plugin-babel';
import tailwindcss from '@tailwindcss/vite';
import { tanstackStart } from '@tanstack/react-start/plugin/vite';
import react, { reactCompilerPreset } from '@vitejs/plugin-react';
import { defineConfig, type PluginOption } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// `server/index.mjs` (the Node server) and `public/` (the client build's
// files): the layout the Dockerfile copies.
const outDir = path.join(__dirname, '../../dist/apps/account-console');

/**
 * The account console (#573, ADR-020 §1 and §6): TanStack Start's Vite plugin
 * alone, no Nitro, with a small srvx server as the SSR entry, as the developer
 * portal and the ceremony app build. Its pages hydrate: the server sends each
 * answer its own script nonce (src/server/headers.ts), which Start writes on
 * every inline script it renders.
 *
 * - The client build names every file `assets/[name]-[hash][extname]`, so
 *   everything under `/assets/` is named by its content and kept for good.
 *   There is no `public/` directory.
 * - `assetsInlineLimit: 0`: Vite would inline an imported file under 4 KiB
 *   as a `data:` URL, a script among them, which the policy refuses. Every
 *   file stays a file.
 * - `noExternal: true` (build only): every runtime dependency, srvx included,
 *   is bundled into `server/`, so the image needs no node_modules. In
 *   `vite dev` it would push CommonJS dependencies through Vite's module
 *   runner, and every request would fail.
 * - `.mjs` names, because nothing marks the copied output `"type": "module"`.
 * - React Compiler memoizes the client build's components and hooks, those of
 *   `libs/ui` included; the preset skips the server build, which renders each
 *   page once (libs/ui/README.md, "React Compiler").
 */
export default defineConfig(({ command }) => ({
  cacheDir: '../../node_modules/.vite/apps/account-console',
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
    babel({ presets: [reactCompilerPreset()] }),
  ],
}));
