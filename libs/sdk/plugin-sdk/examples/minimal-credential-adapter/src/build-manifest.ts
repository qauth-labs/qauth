/**
 * Writes `qauth-plugin.json`, the manifest the package ships beside its code:
 * the last step of `npm run build`. QAuth reads it before it runs any code of
 * the package.
 */
import { writeFileSync } from 'node:fs';

import {
  CREDENTIAL_ADAPTER_MANIFEST_FILE,
  credentialAdapterManifest,
} from '@qauth-labs/plugin-sdk/credential-adapter';

import * as plugin from './index.ts';

writeFileSync(
  CREDENTIAL_ADAPTER_MANIFEST_FILE,
  `${JSON.stringify(credentialAdapterManifest(plugin), null, 2)}\n`
);
