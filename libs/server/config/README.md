# Configuration Library

Composable Zod schemas for environment variable validation. This library provides type-safe, reusable configuration schemas that apps can compose based on their needs.

## Overview

The `@qauth-labs/server-config` library provides:

- **Composable schemas** - Mix and match only the configuration you need
- **Type-safe validation** - Full TypeScript support with Zod validation
- **Environment variable parsing** - Automatic `.env` file loading and validation
- **Reusable patterns** - Common configuration patterns for database, cache, auth, etc.

## Installation

This library is part of the QAuth monorepo and is automatically available to other projects within the workspace.

```typescript
import { baseEnvSchema, databaseEnvSchema, parseEnv } from '@qauth-labs/server-config';
```

## Usage

### Basic Usage

```typescript
import { z } from 'zod';
import { baseEnvSchema, databaseEnvSchema, parseEnv } from '@qauth-labs/server-config';

// Compose only the schemas you need using spread syntax
const envSchema = z.object({
  ...baseEnvSchema.shape,
  ...databaseEnvSchema.shape,
});

// Parse and validate environment variables
const env = parseEnv(envSchema);

// env is fully typed
console.log(env.PORT); // number
console.log(env.DATABASE_URL); // string
```

### Full Composition Example

```typescript
import { z } from 'zod';
import {
  authEnvSchema,
  baseEnvSchema,
  CONFIG_KEY_REGISTRY,
  databaseEnvSchema,
  passwordEnvSchema,
  rateLimitEnvSchema,
  readConfiguredEnv,
  redisEnvSchema,
} from '@qauth-labs/server-config';

// Compose all schemas with app-specific extensions using spread syntax
const envSchema = z.object({
  ...baseEnvSchema.shape,
  ...databaseEnvSchema.shape,
  ...redisEnvSchema.shape,
  ...passwordEnvSchema.shape,
  ...authEnvSchema.shape,
  ...rateLimitEnvSchema.shape,
  // App-specific env vars
  CORS_ORIGIN: z.string().optional(),
});

// Read through the key registry, not parseEnv: authEnvSchema has a renamed key
// (REQUIRE_EMAIL_VERIFIED), and only readConfiguredEnv applies its alias.
const configured = readConfiguredEnv(CONFIG_KEY_REGISTRY);
export const env = configured.parse(envSchema);
// Log configured.deprecations and configured.experimental once the logger exists.
```

## Available Schemas

### baseEnvSchema

Common server configuration.

| Variable             | Type   | Default       | Description                                 |
| -------------------- | ------ | ------------- | ------------------------------------------- |
| `NODE_ENV`           | enum   | `development` | Node environment                            |
| `HOST`               | string | `0.0.0.0`     | Server host address                         |
| `PORT`               | number | `3000`        | Server port                                 |
| `LOG_LEVEL`          | enum   | `info`        | Logging level                               |
| `REQUEST_TIMEOUT_MS` | number | `60000`       | Deadline for receiving a whole request (ms) |

`REQUEST_TIMEOUT_MS` bounds how long a client may take to send one complete
request, headers and body. A request still incomplete at the deadline is
answered `408` and its connection closed, which releases whatever of its body
was buffered. It must be at least 1000; there is no "no deadline" value
(Fastify's own default of 0 held an unfinished request for ever). Node checks it
on a 30 s sweep, so a request can outlive it by up to that much. It does not
limit how long a handler takes to answer. Raise it if legitimate clients upload
large bodies over slow links. The auth-server also keeps Node's headers deadline
no longer than this value.

### databaseEnvSchema

PostgreSQL database configuration.

| Variable                                 | Type   | Default             | Description                                          |
| ---------------------------------------- | ------ | ------------------- | ---------------------------------------------------- |
| `DATABASE_URL`                           | url    | -                   | PostgreSQL connection URL                            |
| `DB_POOL_MAX`                            | number | `20`                | Max connections in pool                              |
| `DB_POOL_MIN`                            | number | `2`                 | Min connections in pool                              |
| `DB_POOL_IDLE_TIMEOUT`                   | number | `10000`             | Idle timeout (ms)                                    |
| `DB_POOL_CONNECTION_TIMEOUT`             | number | `2000`              | Connection timeout (ms)                              |
| `DB_STATEMENT_TIMEOUT`                   | number | `30000`             | Limit on one statement (ms), `0` for none            |
| `DB_LOCK_TIMEOUT`                        | number | `10000`             | Limit on one wait for a lock (ms), `0` for none      |
| `DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT` | number | `60000`             | Limit on an idle open transaction (ms), `0` for none |
| `DB_APPLICATION_NAME`                    | string | `qauth-auth-server` | The connections' name in `pg_stat_activity`          |

### redisEnvSchema

Redis cache configuration.

| Variable                   | Type   | Default | Description             |
| -------------------------- | ------ | ------- | ----------------------- |
| `REDIS_URL`                | url    | -       | Redis connection URL    |
| `REDIS_HOST`               | string | -       | Redis host (if no URL)  |
| `REDIS_PORT`               | number | -       | Redis port (if no URL)  |
| `REDIS_PASSWORD`           | string | -       | Redis password          |
| `REDIS_DB`                 | number | -       | Redis database number   |
| `REDIS_MAX_RETRIES`        | number | `3`     | Max retries per request |
| `REDIS_CONNECTION_TIMEOUT` | number | `10000` | Connection timeout (ms) |
| `REDIS_COMMAND_TIMEOUT`    | number | `5000`  | Command timeout (ms)    |

### passwordEnvSchema

Password hashing and validation configuration.

| Variable                      | Type   | Default | Description                                                                                   |
| ----------------------------- | ------ | ------- | --------------------------------------------------------------------------------------------- |
| `PASSWORD_MIN_LENGTH`         | number | `15`    | Min length (8-64), the seed of a new realm's `password.minLength`                             |
| `PASSWORD_MIN_SCORE`          | number | `2`     | Min strength score (0-4), the seed of a new realm's `password.minScore`                       |
| `PASSWORD_BREACH_LIST_SOURCE` | enum   | `off`   | `off`, `local` or `k_anonymity`, the seed of a new realm's `password.breachListSource` (#635) |
| `BREACHED_PASSWORD_LIST_PATH` | string | -       | The operator's local breach list (SHA-1 per line); loaded at boot, reloaded when it changes   |
| `BREACHED_PASSWORD_RANGE_URL` | string | -       | The k-anonymity range lookup's https URL; the five-character SHA-1 prefix is appended         |
| `PASSWORD_MEMORY_COST`        | number | `65536` | Argon2 memory cost (KB). A sign-in replaces a stored hash below any of the three (#1342)      |
| `PASSWORD_TIME_COST`          | number | `3`     | Argon2 iterations                                                                             |
| `PASSWORD_PARALLELISM`        | number | `4`     | Argon2 parallelism                                                                            |

### authEnvSchema

Authentication-specific configuration.

| Variable                    | Type    | Default  | Description                                                                                                 |
| --------------------------- | ------- | -------- | ----------------------------------------------------------------------------------------------------------- |
| `DEFAULT_REALM_NAME`        | string  | `master` | Default realm name                                                                                          |
| `REQUIRE_VERIFIED_ACCOUNT`  | boolean | `true`   | Verify an account before its sign-in completes, the seed of a new realm's `accounts.requireVerifiedAccount` |
| `REGISTRATION_RATE_LIMIT`   | number  | `3`      | Max registrations/window                                                                                    |
| `REGISTRATION_RATE_WINDOW`  | number  | `3600`   | Registration window (sec)                                                                                   |
| `MAX_CLIENTS_PER_DEVELOPER` | number  | `100`    | Most OAuth clients one developer may own                                                                    |

`MAX_CLIENTS_PER_DEVELOPER` counts the clients a developer created through
`POST /api/clients` and the ones it registered through `POST /oauth/register`
with its access token; an anonymous dynamic registration is not counted. At the
limit both routes answer `403`. `GET /api/clients` returns every client of the
caller in one response, so this is what bounds that response. It must be at
least 1. An account already above a lowered limit keeps its clients but cannot
create more.

`REQUIRE_EMAIL_VERIFIED` is the deprecated name of `REQUIRE_VERIFIED_ACCOUNT`.
It is an alias in the configuration key registry (below), not a schema field:
`readConfiguredEnv()` moves its value onto the current name, with a boot
warning, before the schema sees the environment, and refuses the two names set
to different values. A blank value of either name reads as unset.

The gate defaults to `true` since 2026-10-19 (ANT-2026-SPEMY9GU). A sign-in by
an unverified account mails it a code after the password and completes once the
code is given back; where no mail can reach the account, it is refused with the
same answer as a wrong password. Turn it off only knowingly, for example on a
local stack whose mail provider delivers nothing.

### rateLimitEnvSchema

Global rate limiting configuration.

| Variable            | Type   | Default | Description             |
| ------------------- | ------ | ------- | ----------------------- |
| `RATE_LIMIT_MAX`    | number | `100`   | Max requests/window     |
| `RATE_LIMIT_WINDOW` | number | `3600`  | Rate limit window (sec) |

### jwtEnvSchema

The default realm's issuer, the key variables the key boot step imports into
the realm's key store (`JWT_PRIVATE_KEY`, `JWT_PUBLIC_KEY`, the RS256 keys, all
optional: tokens are signed with the stored keys) and token lifetimes
(`JWT_ISSUER`, access/refresh lifespans).

### emailEnvSchema

Email provider selection and credentials (`EMAIL_PROVIDER` — `mock`, `resend` or
`smtp` — plus the provider-specific settings).

### observabilityEnvSchema

Log presentation, request-id propagation, the Prometheus `/metrics` surface, and
failed-login throttling: `LOG_PRETTY`, `REQUEST_ID_HEADER`, `METRICS_ENABLED`,
`FAILED_LOGIN_TRACKING_ENABLED`, `FAILED_LOGIN_MAX_ATTEMPTS`,
`FAILED_LOGIN_WINDOW`, `FAILED_LOGIN_LOCKOUT_DURATION`. (`LOG_LEVEL` itself lives
in `baseEnvSchema`.) The four `FAILED_LOGIN_*` keys, `PASSWORD_MIN_LENGTH`,
`PASSWORD_MIN_SCORE`, `PASSWORD_BREACH_LIST_SOURCE`,
`REQUIRE_VERIFIED_ACCOUNT` and `ALLOW_SIGN_UP` are `realm-seed` keys: they seed a new realm's
`bruteForce`, `password` and `accounts` policies, and the auth server reads a
realm's own policies from the realm row (#528).

### cryptoEnvSchema

Post-quantum hybrid signing ([ADR-005](../../../docs/adr/005-pqc-hybrid-signing.md),
[ADR-022](../../../docs/adr/022-pqc-signature-delivery.md)). **On by default**
since 0.2.11 (#1195): `HYBRID_SIGNING_ENABLED` is `true`, and
`SIGNING_ALGORITHM_MODE`, unset, follows it.

| Variable                 | Type    | Default                                                                   | Description                                                                                                                                         |
| ------------------------ | ------- | ------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SIGNING_ALGORITHM_MODE` | enum    | `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` with hybrid on, `ecdsa-p384` off | The algorithms a realm's new keys take. `ed25519` and `ed25519+ml-dsa-65` are read as `ecdsa-p384` and the default hybrid mode, with a boot warning |
| `HYBRID_SIGNING_ENABLED` | boolean | `true`                                                                    | Live hybrid issuance. With it on, a mode that names no ML-DSA set stops the boot                                                                    |
| `JWT_MLDSA_PRIVATE_KEY`  | string  | —                                                                         | Optional base64url 32-byte ML-DSA-65 seed to import (or `_PATH`)                                                                                    |
| `JWT_MLDSA_KID`          | string  | —                                                                         | `kid` for the ML-DSA key published in JWKS                                                                                                          |
| `ML_DSA_BACKEND`         | enum    | `native`                                                                  | `native`, or `typescript` to let a signer start without the native binding                                                                          |

`PQC_TOKEN_DELIVERY` (removed in 0.2.11) and `PQC_SELF_CONTAINED_ACK` (removed
in 0.2.4) are removed keys: set, they stop the boot (`registry/removed.ts`).

### federationEnvSchema

Wallet federation over OID4VP ([ADR-004](../../../docs/adr/004-wallet-agnostic-federation.md)).
**Off by default** — with `WALLET_FEDERATION_ENABLED` unset the wallet routes are
never registered. Covers `OID4VP_VERIFIER_PROFILE`, `OID4VP_REQUESTED_VCT`,
`OID4VP_SUBJECT_RESOLUTION` and the subject-binding, status-list and
wallet-invocation settings. See the
[configuration page](https://docs.qauth.dev/operate/configuration/) for the full table.

### trustRegistryEnvSchema

The per-realm issuer allowlist (`OID4VP_TRUSTED_ISSUERS`). An issuer absent here
is refused before any claim is read.

### issuerKeysEnvSchema

The keys each trusted issuer signs with (`OID4VP_ISSUER_JWKS`).

### assuranceEnvSchema

Per-issuer eIDAS level of assurance (`OID4VP_ISSUER_ASSURANCE`), mapped to the
OIDC `acr` claim ([ADR-010](../../../docs/adr/010-acr-assurance-mapping.md)).
Listing an issuer here does **not** make it trusted — that is
`trustRegistryEnvSchema`'s job, and an issuer must appear in both.

## Configuration key registry

`src/lib/registry/` holds one entry for every environment key QAuth reads:
the keys of the schemas above, the auth server's own keys and the developer
portal's. It is the contract ADR-018 §5 describes. Each entry states:

| Field                | Meaning                                                                                 |
| -------------------- | --------------------------------------------------------------------------------------- |
| `name`               | The environment variable.                                                               |
| `tier`               | `stable` (deprecation policy), `advanced` (may change in a minor) or `experimental`.    |
| `role`               | `deployment` (the environment owns it) or `realm-seed` (it seeds a new realm's policy). |
| `seeds`              | For a `realm-seed` key, the realm policy path it seeds.                                 |
| `secret`             | The value is a credential; the docs and the boot log never show it.                     |
| `default`            | The value when unset, `null` for none, `{ required: true }` or `{ computed: '...' }`.   |
| `since`              | The first release that reads the key.                                                   |
| `aliases`            | Old names that still work, with the release that deprecated each.                       |
| `docs`               | One sentence for the configuration page.                                                |
| `owner`              | The area whose pull requests own the key.                                               |
| `experimentalValues` | Values of a non-experimental key that are experimental, such as `oid4vp-1.0-base`.      |
| `developmentOnly`    | The key exists for test and development stacks only.                                    |

The docs site's [configuration page](https://docs.qauth.dev/operate/configuration/)
is generated from the registry.

`readConfiguredEnv(CONFIG_KEY_REGISTRY)` reads `process.env` the way the
registry says. It loads `.env`, applies `applyKeyAliases()`, collects the boot
warnings for deprecated names and experimental settings, and returns a `parse`
whose errors name the old name when a value came from one:

```typescript
import { CONFIG_KEY_REGISTRY, readConfiguredEnv } from '@qauth-labs/server-config';

const configured = readConfiguredEnv(CONFIG_KEY_REGISTRY);
const env = configured.parse(envSchema);
// Log configured.deprecations and configured.experimental once the logger exists.
```

`applyKeyAliases()` is the one alias mechanism. With only the old name set, the
old value is used and a warning is returned. With both set to the same value, a
warning is returned. With both set to different values, it throws
`KeyAliasConflictError`, naming both.

### Adding, renaming or removing a key

Every area follows the same rule: **a key registers in the same pull request
that adds it.** That pull request:

1. adds the schema field (in a schema here, in `apps/auth-server/src/config/env-schema.ts`,
   or a `process.env` read in `apps/developer-portal/src`);
2. adds its entry to the area's file in `src/lib/registry/keys/`, with
   `since` set to the next release and the tier the pull request proposes for
   review;
3. adds a stable key to `.env.example`;
4. regenerates the page with `pnpm nx test docs-checks -- -u`.

To rename a key, change `name`, rename the schema field, and add the old name to
`aliases` with the release that deprecates it. A stable key's old name stays for
at least 12 months and goes only in a new major release. The registry tests
fail on an unregistered key, an entry without a key, a default that differs from
the schema's, a stale page and a stable key missing from `.env.example`.

## API

### parseEnv(schema)

Parses and validates environment variables against a Zod schema.

- Loads `.env` file using dotenv
- Validates `process.env` against the schema
- Returns a fully typed configuration object
- Throws `ZodError` if validation fails

```typescript
import { baseEnvSchema, parseEnv } from '@qauth-labs/server-config';

const env = parseEnv(baseEnvSchema);
```

## Type Exports

Each schema exports its corresponding TypeScript type:

```typescript
import type {
  AuthEnv,
  BaseEnv,
  DatabaseEnv,
  PasswordEnv,
  RateLimitEnv,
  RedisEnv,
} from '@qauth-labs/server-config';
```

## Error Handling

If required environment variables are missing or invalid, `parseEnv` throws a `ZodError` with detailed validation messages:

```typescript
import { ZodError } from 'zod';

try {
  const env = parseEnv(databaseEnvSchema);
} catch (error) {
  if (error instanceof ZodError) {
    console.error('Invalid environment configuration:', error.format());
    process.exit(1);
  }
}
```

## Best Practices

1. **Compose Only What You Need** - Only include schemas your app actually uses to avoid unnecessary validation overhead.

2. **Validate Early** - Call `parseEnv` at application startup to catch configuration errors immediately.

3. **Type Safety** - Use the exported types (`BaseEnv`, `DatabaseEnv`, etc.) for function parameters and return types.

4. **Environment-Specific Configs** - Create different schema compositions for different environments (development, production, test).

5. **Default Values** - Leverage Zod's `.default()` for optional configuration values with sensible defaults.

## Development

### Running Tests

```bash
nx test server-config
```

### Linting

```bash
nx lint server-config
```

## Dependencies

- `zod`: Schema validation and type inference
- `dotenv`: Environment variable loading

## Related Libraries

- [`@qauth-labs/server-password`](../password/README.md): Password hashing (uses `passwordEnvSchema`)
- [`@qauth-labs/server-jwt`](../jwt/README.md): JWT service (uses `jwtEnvSchema`)
- [`@qauth-labs/shared-validation`](../../shared/validation/README.md): Password validation (uses `passwordEnvSchema`)
- [`@qauth-labs/fastify-plugin-db`](../../fastify/plugins/db/README.md): Database plugin (uses `databaseEnvSchema`)
- [`@qauth-labs/fastify-plugin-cache`](../../fastify/plugins/cache/README.md): Cache plugin (uses `redisEnvSchema`)

## License

Apache-2.0
