/**
 * Writes `qauth-plugin.json`, the manifest the package ships beside its code:
 * the last step of `npm run build`. A QAuth process that serves the admin API
 * reads it and never imports the package.
 */
import { writeFileSync } from 'node:fs';

import {
  AUTH_METHOD_PLUGIN_MANIFEST_FILE,
  authMethodPluginManifest,
} from '@qauth-labs/plugin-sdk';

import * as plugin from './index.js';

writeFileSync(
  AUTH_METHOD_PLUGIN_MANIFEST_FILE,
  `${JSON.stringify(authMethodPluginManifest(plugin), null, 2)}\n`
);
