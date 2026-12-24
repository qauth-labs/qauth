import path from 'node:path';
import { fileURLToPath } from 'node:url';

import babel from '@rolldown/plugin-babel';
import tailwindcss from '@tailwindcss/vite';
import react, { reactCompilerPreset } from '@vitejs/plugin-react';
import { defineConfig, type PluginOption } from 'vite';

const root = path.dirname(fileURLToPath(import.meta.url));

/**
 * The component gallery (#556): a dev and test page that is never built or shipped. Run it with
 * `pnpm nx run ui:gallery`; pass `--host` and `--port` through for another address. Each route
 * (`/<id>`) is served by index.html, Vite's single-page fallback.
 */
export default defineConfig({
  root,
  cacheDir: path.join(root, '../../../node_modules/.vite/libs/ui/gallery'),
  plugins: [
    ...(tailwindcss() as PluginOption[]),
    react(),
    babel({ presets: [reactCompilerPreset()] }),
  ],
  server: {
    port: 4400,
  },
});
