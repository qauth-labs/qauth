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
 * - every identifier in inline code, `snake_case` (a header member, a key
 *   purpose, a log event, an event reason, an error code) or camelCase (a
 *   guard option, a log field), is listed below with the file that defines it;
 * - every `pqc` mode of the guard the page names is one the guard takes;
 * - the log lines and refusals listed below are on the page, and in the file
 *   listed for each.
 *
 * A name the code drops or renames fails here until the page follows. Prose,
 * numbers and fenced examples are not checked: the sizes come from the size
 * bench, and the page says when it was measured.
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
  // The signer's refusal of a hybrid signature for a key with no set (#1195).
  NO_HYBRID_SET: 'libs/server/keys/src/lib/signer-errors.ts',
  // The hybrid token's protected-header members.
  pqc_ver: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  pqc_alg: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  pqc_kid: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  pqc_hbs_alg: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  pqc_hbs_kid: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  // The answers' hash-based member (#1248).
  pqc_hbs_signature: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  // The signing pool's refusal: its log event and its error code (#1248).
  pqc_hbs_signing_queue_full:
    'libs/fastify/plugins/signer/src/lib/fastify-plugin-signer.ts',
  temporarily_unavailable:
    'libs/shared/errors/src/lib/common/temporarily-unavailable.error.ts',
  // Key purposes and the key store.
  token_signing: 'libs/server/keys/src/lib/key-purposes.ts',
  event_signing: 'libs/server/keys/src/lib/key-purposes.ts',
  cookie_hmac: 'libs/server/keys/src/lib/key-purposes.ts',
  data_at_rest: 'libs/server/keys/src/lib/key-purposes.ts',
  pair_id: 'libs/infra/db/src/lib/schema/keys.ts',
  // The JWKS member that names a classical token key's set (#1195).
  pqc_algs: 'libs/core/crypto/src/lib/issuer-pqc.ts',
  // The guard's introspection cache option and a client's own introspection
  // budget in the admin API (#750).
  introspectionCacheTtlMs: 'libs/sdk/resource-guard/src/types.ts',
  introspectionRateLimit:
    'apps/auth-server/src/app/admin/clients/representation.ts',
  // The body members beside a hybrid ID token and logout token (#1235).
  id_token_pqc_signature: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  logout_token_pqc_signature:
    'libs/server/backchannel-logout/src/lib/constants.ts',
  realm_keys: 'libs/infra/db/src/lib/schema/keys.ts',
  // Introspection: its member (a carrier name since #1199), its failure reasons.
  pqc_signature: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  // The reference endpoint's discovery member (ADR-022 §2).
  pqc_signature_endpoint: 'apps/auth-server/src/app/helpers/discovery.ts',
  // The discovery member that lists the carrier's versions (#1199, #1248).
  pqc_ver_values_supported: 'libs/core/crypto/src/lib/hybrid-constants.ts',
  pqc_signature_unavailable:
    'apps/auth-server/src/app/routes/oauth/introspect.ts',
  token_invalid: 'apps/auth-server/src/app/routes/oauth/introspect.ts',
  // The signature store outage's log event.
  pqc_signature_store_unavailable:
    'apps/auth-server/src/app/helpers/pqc-signature-store.ts',
  // Error codes on the wire.
  server_error: 'apps/auth-server/src/app/plugins/error-handler.ts',
  invalid_token: 'libs/sdk/resource-guard/src/lib/errors.ts',
  error_description: 'libs/sdk/resource-guard/src/lib/errors.ts',
  // Metrics.
  qauth_client_secret_checks_shed_total:
    'apps/auth-server/src/app/plugins/metrics.ts',
  qauth_ml_dsa_backend_info: 'apps/auth-server/src/app/plugins/metrics.ts',
  qauth_ml_dsa_signatures_total: 'apps/auth-server/src/app/plugins/metrics.ts',
  // The guard's option and request member, and the backend's log field.
  introspectionClient: 'libs/sdk/resource-guard/src/lib/core.ts',
  tokenClaims: 'libs/sdk/resource-guard/src/lib/fastify-plugin.ts',
  pqcVerified: 'libs/sdk/resource-guard/src/lib/core.ts',
  mlDsaBackend: 'libs/fastify/plugins/signer/src/lib/ml-dsa-backend.ts',
  jwksCacheTtlMs: 'libs/sdk/resource-guard/src/lib/core.ts',
  allowedAlgorithms: 'libs/sdk/resource-guard/src/lib/core.ts',
};

/** The file whose `PQC_MODES` lists the guard's `pqc` modes. */
const GUARD_PQC_FILE = 'libs/sdk/resource-guard/src/lib/pqc.ts';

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
  'RS_URL',
]);

/**
 * Log lines and refusals the page quotes, each with the file that writes it:
 * `code` when the file builds the text from parts, the quoted text otherwise.
 */
const QUOTED: readonly {
  readonly text: string;
  readonly file: string;
  readonly code?: string;
}[] = [
  {
    text: 'realm keys ready',
    file: 'libs/fastify/plugins/signer/src/lib/realm-keys.ts',
  },
  // The signature store's key prefix.
  {
    text: 'pqc-signature:',
    file: 'apps/auth-server/src/app/helpers/pqc-signature-store.ts',
  },
  {
    text: 'holds an active post-quantum token key without the classical (EdDSA or ES384) key of its set',
    file: 'libs/fastify/plugins/signer/src/lib/realm-keys.ts',
  },
  // The move to the mode's key set (#1195): planned, held, refused.
  {
    text: 'the new keys are published now and sign from',
    file: 'libs/fastify/plugins/signer/src/lib/realm-keys.ts',
  },
  {
    text: 'so the realm keeps it',
    file: 'libs/fastify/plugins/signer/src/lib/realm-keys.ts',
  },
  {
    text: 'has no ML-DSA partner, and hybrid signing is on',
    file: 'libs/server/keys/src/lib/realm-key-boot.ts',
  },
  {
    text: 'no complete hybrid pair',
    file: 'libs/server/keys/src/lib/in-process-signer.ts',
  },
  {
    text: 'already holds a next',
    file: 'libs/server/keys/src/lib/key-creation-errors.ts',
  },
  {
    text: 'Error occurred',
    file: 'apps/auth-server/src/app/plugins/error-handler.ts',
  },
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
  {
    text: 'no matching post-quantum key',
    file: 'libs/sdk/resource-guard/src/lib/pqc.ts',
  },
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
const inlineCode = [...prose.matchAll(/`([^`]+)`/g)].map(
  (match) => match[1] ?? ''
);

function source(path: string): string {
  return readFileSync(join(REPO_ROOT, path), 'utf8');
}

function unique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort();
}

/**
 * The identifiers an inline code span names: a `snake_case` name, or the
 * camelCase segments of a dotted path (`tokenClaims.pqcVerified`), the field of
 * a `field: value` log member included (`mlDsaBackend: native`). Settings,
 * words, paths and values name none.
 */
function identifiersOf(span: string): string[] {
  const name = span.replace(/^([A-Za-z_][\w.]*): .+$/, '$1');
  if (/^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/.test(name)) return [name];
  const segments = name.split('.');
  if (segments.every((segment) => /^[a-z][A-Za-z0-9]*$/.test(segment))) {
    return segments.filter((segment) => /[A-Z]/.test(segment));
  }
  return [];
}

describe('the PQC operator runbook names only what exists', () => {
  it('names configuration keys of the registry, or codes defined in the code', () => {
    const keys = new Set(CONFIG_KEY_REGISTRY.map((key) => key.name));
    const names = unique(
      page.match(/\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b/g) ?? []
    );
    expect(names).toContain('HYBRID_SIGNING_ENABLED');
    expect(names).toContain('SIGNING_ALGORITHM_MODE');

    const unknown = names.filter(
      (name) =>
        !keys.has(name) &&
        !(name in NAMED_IN_CODE) &&
        !EXAMPLE_VARIABLES.has(name)
    );
    expect(
      unknown,
      'neither a configuration key nor listed in NAMED_IN_CODE'
    ).toEqual([]);
    // An example variable must never shadow a setting.
    expect([...EXAMPLE_VARIABLES].filter((name) => keys.has(name))).toEqual([]);
  });

  it('names event types of the registry', () => {
    const registered = new Set<string>(
      EVENT_TYPES.map((definition) => definition.type)
    );
    // The whole URN, up to the end of its code span or word: a version without
    // its rc suffix, or one with trailing characters, is not a registered type.
    const named = unique(
      (page.match(/urn:qauth:event:[^\s`)\]'",]+/g) ?? []).map((urn) =>
        urn.replace(/\.$/, '')
      )
    );
    expect(named.length).toBeGreaterThan(0);
    expect(named.filter((type) => !registered.has(type))).toEqual([]);
  });

  it('names in inline code only identifiers defined in the code', () => {
    const named = unique(inlineCode.flatMap(identifiersOf));
    expect(named).toContain('pqc_alg');
    expect(named).toContain('introspectionClient');
    expect(named.filter((name) => !(name in NAMED_IN_CODE))).toEqual([]);
  });

  it("names only the guard's own pqc modes", () => {
    const declared = /const PQC_MODES[^=]*=\s*\[([^\]]*)\]/.exec(
      source(GUARD_PQC_FILE)
    );
    expect(declared, `PQC_MODES in ${GUARD_PQC_FILE}`).not.toBeNull();
    const modes = new Set(
      [...(declared?.[1] ?? '').matchAll(/'([a-z]+)'/g)].map((m) => m[1])
    );
    const named = unique(
      inlineCode.flatMap(
        (span) => /^(?:pqc: )?'([a-z]+)'$/.exec(span)?.[1] ?? []
      )
    );
    expect(named).toEqual(['accept', 'off', 'required']);
    expect(named.filter((mode) => !modes.has(mode))).toEqual([]);
  });

  it('finds each listed name in the file listed for it', () => {
    const missing = Object.entries(NAMED_IN_CODE).filter(
      ([name, file]) => !new RegExp(`\\b${name}\\b`).test(source(file))
    );
    expect(missing).toEqual([]);
  });

  it('quotes log lines and refusals as the code writes them', () => {
    const notOnPage = QUOTED.filter(({ text }) => !prose.includes(text)).map(
      ({ text }) => text
    );
    expect(notOnPage, 'listed but no longer quoted by the page').toEqual([]);
    const notInCode = QUOTED.filter(
      ({ text, file, code }) => !source(file).includes(code ?? text)
    );
    expect(notInCode).toEqual([]);
  });
});
