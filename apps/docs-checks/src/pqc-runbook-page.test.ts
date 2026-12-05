import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { CONFIG_KEY_REGISTRY } from '@qauth-labs/server-config';
import { EVENT_TYPES } from '@qauth-labs/shared-events';
import { describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * The PQC operator runbook (`operate/pqc-runbook.md`, #1202) against the code.
 *
 * The page tells an operator which settings to set, which events and log
 * lines to watch, and which codes a refusal carries. Each of them must exist
 * on the branch the page ships with:
 *
 * - every `UPPER_SNAKE_CASE` name on the page is a key of the configuration
 *   registry, or a name listed below with the file that defines it;
 * - every event type the page names is a type of the event registry;
 * - every `snake_case` name in inline code (a header member, a key purpose, a
 *   log event, an event reason, an error code) is listed below with the file
 *   that defines it;
 * - every log line and refusal the page quotes is in the file listed for it.
 *
 * A name the code drops or renames fails here until the page follows.
 */

const PAGE_PATH = 'apps/docs-site/src/content/docs/operate/pqc-runbook.md';

/**
 * Names on the page that are not configuration keys, each with a file that
 * defines it. Codes, header members, key purposes, log events, reasons.
 */
const NAMED_IN_CODE: Readonly<Record<string, string>> = {
  // Refusal codes.
  HYBRID_PAIR_INCOMPLETE: 'libs/server/keys/src/lib/key-creation-errors.ts',
  HYBRID_SIGNING_DISABLED: 'libs/server/keys/src/lib/in-process-signer.ts',
  SPLIT_HYBRID_PAIR: 'libs/server/keys/src/lib/key-rotation-plan.ts',
  // The hybrid token's protected-header members.
  pqc_ver: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  pqc_alg: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  pqc_kid: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  // Key purposes and the key store.
  token_signing: 'libs/server/keys/src/lib/key-purposes.ts',
  event_signing: 'libs/server/keys/src/lib/key-purposes.ts',
  cookie_hmac: 'libs/server/keys/src/lib/key-purposes.ts',
  data_at_rest: 'libs/server/keys/src/lib/key-purposes.ts',
  pair_id: 'libs/infra/db/src/lib/schema/keys.ts',
  // Introspection: its member, its failure reasons.
  pqc_signature: 'apps/auth-server/src/app/routes/oauth/introspect.ts',
  pqc_signature_unavailable: 'apps/auth-server/src/app/routes/oauth/introspect.ts',
  token_invalid: 'apps/auth-server/src/app/routes/oauth/introspect.ts',
  // The signature store outage's log event.
  pqc_signature_store_unavailable: 'apps/auth-server/src/app/helpers/pqc-signature-store.ts',
  // Error codes on the wire.
  server_error: 'apps/auth-server/src/app/plugins/error-handler.ts',
  invalid_token: 'libs/sdk/resource-guard/src/lib/errors.ts',
  error_description: 'libs/sdk/resource-guard/src/lib/errors.ts',
  // Metrics.
  qauth_client_secret_checks_shed_total: 'apps/auth-server/src/app/plugins/metrics.ts',
};

/**
 * Upper-case names of the page's examples that are shell or process
 * variables of the operator's own, not settings of the server.
 */
const EXAMPLE_VARIABLES: ReadonlySet<string> = new Set([
  'CLIENT_ID',
  'CLIENT_SECRET',
  'RS_CLIENT_ID',
  'RS_CLIENT_SECRET',
  'INTROSPECT_CLIENT_ID',
  'INTROSPECT_CLIENT_SECRET',
]);

/**
 * Log lines and refusals the page quotes, each with the file that writes it:
 * `code` when the file builds the text from parts, the quoted text otherwise.
 */
const QUOTED: readonly { readonly text: string; readonly file: string; readonly code?: string }[] =
  [
    { text: 'realm keys ready', file: 'libs/fastify/plugins/signer/src/lib/realm-keys.ts' },
    {
      text: 'holds an active EdDSA key without its ML-DSA-65 key',
      file: 'libs/fastify/plugins/signer/src/lib/realm-keys.ts',
    },
    { text: 'no complete hybrid pair', file: 'libs/server/keys/src/lib/in-process-signer.ts' },
    { text: 'Error occurred', file: 'apps/auth-server/src/app/plugins/error-handler.ts' },
    {
      text: 'the ML-DSA-65 signature store cannot be read: tokens of this server are refused until it answers',
      file: 'apps/auth-server/src/app/helpers/hybrid-token.ts',
    },
    {
      text: 'token carries no post-quantum signature, which this resource requires',
      file: 'libs/sdk/resource-guard/src/lib/pqc.ts',
    },
    {
      text: 'post-quantum signature unavailable',
      file: 'libs/sdk/resource-guard/src/lib/pqc.ts',
    },
    { text: 'no matching post-quantum key', file: 'libs/sdk/resource-guard/src/lib/pqc.ts' },
    {
      text: 'post-quantum signature verification failed',
      file: 'libs/sdk/resource-guard/src/lib/pqc.ts',
    },
    {
      text: 'ML-DSA-65 backend: native',
      file: 'libs/fastify/plugins/signer/src/lib/ml-dsa-backend.ts',
    },
    {
      text: 'ML-DSA-65 backend: typescript',
      file: 'libs/fastify/plugins/signer/src/lib/ml-dsa-backend.ts',
    },
    {
      text: 'MlDsaBackendBootError',
      file: 'libs/fastify/plugins/signer/src/lib/ml-dsa-backend.ts',
    },
    {
      text: 'TLS key exchange: hybrid post-quantum X25519MLKEM768',
      file: 'apps/auth-server/src/app/tls-key-exchange.ts',
      code: 'TLS key exchange: hybrid post-quantum ${HYBRID_TLS_GROUP}',
    },
  ];

const page = readFileSync(join(REPO_ROOT, PAGE_PATH), 'utf8');
/** The page's prose, fenced blocks left out and lines joined, as it renders. */
const prose = page.replace(/^```[\s\S]*?^```/gm, ' ').replace(/\s+/g, ' ');
/** The page's inline code spans. */
const inlineCode = [...prose.matchAll(/`([^`]+)`/g)].map((match) => match[1]);

function source(path: string): string {
  return readFileSync(join(REPO_ROOT, path), 'utf8');
}

function unique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort();
}

describe('the PQC operator runbook names only what exists', () => {
  it('names configuration keys of the registry, or codes defined in the code', () => {
    const keys = new Set(CONFIG_KEY_REGISTRY.map((key) => key.name));
    const names = unique(page.match(/\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b/g) ?? []);
    expect(names).toContain('HYBRID_SIGNING_ENABLED');
    expect(names).toContain('SIGNING_ALGORITHM_MODE');

    const unknown = names.filter(
      (name) => !keys.has(name) && !(name in NAMED_IN_CODE) && !EXAMPLE_VARIABLES.has(name)
    );
    expect(unknown, 'neither a configuration key nor listed in NAMED_IN_CODE').toEqual([]);
    // An example variable must never shadow a setting.
    expect([...EXAMPLE_VARIABLES].filter((name) => keys.has(name))).toEqual([]);
  });

  it('names event types of the registry', () => {
    const registered = new Set<string>(EVENT_TYPES.map((definition) => definition.type));
    const named = unique(page.match(/urn:qauth:event:[a-z0-9_.]+:v\d+-rc\.\d+/g) ?? []);
    expect(named.length).toBeGreaterThan(0);
    expect(named.filter((type) => !registered.has(type))).toEqual([]);
  });

  it('names in inline code only snake_case names defined in the code', () => {
    const named = unique(inlineCode.filter((span) => /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/.test(span)));
    expect(named.filter((name) => !(name in NAMED_IN_CODE))).toEqual([]);
  });

  it('finds each listed name in the file listed for it', () => {
    const missing = Object.entries(NAMED_IN_CODE).filter(
      ([name, file]) => !new RegExp(`\\b${name}\\b`).test(source(file))
    );
    expect(missing).toEqual([]);
  });

  it('quotes log lines and refusals as the code writes them', () => {
    const notOnPage = QUOTED.filter(({ text }) => !prose.includes(text)).map(({ text }) => text);
    expect(notOnPage, 'listed but no longer quoted by the page').toEqual([]);
    const notInCode = QUOTED.filter(({ text, file, code }) => !source(file).includes(code ?? text));
    expect(notInCode).toEqual([]);
  });
});
