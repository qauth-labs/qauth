# Fastify Password Plugin

Fastify plugin for password hashing and validation in QAuth. This plugin provides dependency injection for password services using the factory pattern, eliminating direct `process.env` access.

## Overview

The `@qauth-labs/fastify-plugin-password` plugin integrates password hashing and validation into your Fastify application by:

- Decorating the Fastify instance with `passwordHasher` and `passwordValidators` properties
- Building the one password policy's validator (#634) per realm policy, cached by its minimum length and lowest score, so each realm can set its own (`password.minLength` and `password.minScore` of its policies)
- Using factory pattern for configuration (no direct `process.env` access)
- Providing type-safe password operations
- Enabling different password configurations per Fastify instance

## Installation

This library is part of the QAuth monorepo and is automatically available to other projects within the workspace.

```typescript
import { passwordPlugin } from '@qauth-labs/fastify-plugin-password';
```

## Usage

### Basic Registration

```typescript
import Fastify from 'fastify';
import { passwordPlugin } from '@qauth-labs/fastify-plugin-password';

const fastify = Fastify();

// Register the password plugin with default configuration (all configs optional)
await fastify.register(passwordPlugin);

// Or with partial configuration
await fastify.register(passwordPlugin, {
  hashConfig: {
    memoryCost: 65536, // Only override memoryCost, others use defaults
  },
});

// Start the server
await fastify.listen({ port: 3000 });
```

### With Environment Configuration

```typescript
import Fastify from 'fastify';
import { passwordPlugin } from '@qauth-labs/fastify-plugin-password';

// The host app's parsed environment (in QAuth: apps/auth-server/src/config/env.ts)
import { env } from './config/env';

const fastify = Fastify();

// Register with environment-based configuration
await fastify.register(passwordPlugin, {
  hashConfig: {
    memoryCost: env.PASSWORD_MEMORY_COST,
    timeCost: env.PASSWORD_TIME_COST,
    parallelism: env.PASSWORD_PARALLELISM,
    queueLimit: env.PASSWORD_HASH_QUEUE_LIMIT,
  },
});

await fastify.listen({ port: 3000 });
```

### Using Password Services in Routes

Once registered, both password hasher and validator are available on the Fastify instance:

> `createUser` / `findUserByEmail` below stand in for your own persistence layer.
> If you are storing through QAuth's repositories, note that since ADR-002 (#230)
> the hash lives in `user_credentials.credential_data.password_hash`, not on the
> user row — see the [full integration example](#example-complete-integration) at the end.

```typescript
import { randomBytes } from 'node:crypto';

import { passwordForVerification } from '@qauth-labs/shared-validation';

// A decoy Argon2id hash of a random secret nobody holds, made by the
// configured hasher so it costs what a stored hash costs (as the password
// verifier of `@qauth-labs/fastify-plugin-sign-in-engine` does). Made before the server
// takes requests, so the first miss only verifies, as every hit does.
let decoyHash: Promise<string> | undefined;
const makeDecoyHash = () =>
  fastify.passwordHasher.hashPassword(randomBytes(32).toString('hex'));
fastify.addHook('onReady', async () => {
  decoyHash = makeDecoyHash();
  await decoyHash;
});

/** Spend one Argon2id verification on a login that found no hash to check. Never throws. */
async function verifyAgainstDecoyHash(password: string): Promise<void> {
  try {
    decoyHash ??= makeDecoyHash(); // only after a failed decoy
    await fastify.passwordHasher.verifyPassword(await decoyHash, password);
  } catch (err) {
    decoyHash = undefined; // a failed decoy must not turn a miss into a 500
    fastify.log.error({ err }, 'decoy password verification failed');
  }
}

fastify.post('/register', async (request, reply) => {
  const { email, password } = request.body as {
    email: string;
    password: string;
  };

  // Check the password against your realm's password policy
  // (QAuth reads its realm's `password.minLength` and `password.minScore`).
  const checked = fastify.passwordValidators
    .forPolicy({ minLength: 15, minScore: 2 })
    .check(password, { email });
  if (!checked.valid) {
    return reply.code(422).send({
      error: 'Weak password',
      reasons: checked.reasons,
      feedback: checked.feedback,
    });
  }

  // Hash the password in the form the check returns (NFC), and store the
  // normalisation marker with it, so login presents the password the same way
  const passwordHash = await fastify.passwordHasher.hashPassword(
    checked.password
  );

  // Create user with hashed password
  const user = await createUser({
    email,
    passwordHash,
    passwordNormalization: checked.normalization,
  });

  // Remove passwordHash from response
  const { passwordHash: _, ...safeUser } = user;
  return { user: safeUser };
});

fastify.post('/login', async (request, reply) => {
  const { email, password } = request.body as {
    email: string;
    password: string;
  };

  const user = await findUserByEmail(email);
  if (!user) {
    // Same Argon2id work and same 401 as a wrong password, so neither the answer
    // nor its timing tells a caller which accounts exist.
    await verifyAgainstDecoyHash(password);
    return reply.code(401).send({ error: 'Invalid credentials' });
  }

  // Verify the password in the form it was hashed: NFC when the stored marker
  // says so, as typed for a hash stored without one
  const isValid = await fastify.passwordHasher.verifyPassword(
    user.passwordHash,
    passwordForVerification(password, user.passwordNormalization)
  );

  if (!isValid) {
    return reply.code(401).send({ error: 'Invalid credentials' });
  }

  // Remove passwordHash from response
  const { passwordHash: _, ...safeUser } = user;
  return { user: safeUser };
});
```

## API

### Plugin Registration

```typescript
await fastify.register(passwordPlugin, options);
```

**Options**:

```typescript
interface PasswordPluginOptions {
  /**
   * Configuration for password hashing (Argon2)
   * All fields are optional - missing values will use defaults
   */
  hashConfig?: {
    memoryCost?: number; // Memory cost in KB (default: 65536 = 64MB)
    timeCost?: number; // Time cost / iterations (default: 3)
    parallelism?: number; // Parallelism / threads (default: 4)
    queueLimit?: number; // Waiting client-secret checks before one is refused (default: 32)
    signInQueueLimit?: number; // Waiting sign-in checks before one is refused (default: 64)
  };
}
```

**Note**: `hashConfig` is optional. If not provided, defaults will be used. Individual fields are also optional.

No password policy is set at registration: each realm sets its own minimum length and lowest score (`password.minLength` and `password.minScore` of its policies, #528, #634), which the caller passes to `passwordValidators.forPolicy` where a password is chosen.

### Fastify Instance Decorators

The plugin decorates the Fastify instance with two properties:

#### `fastify.passwordHasher`

Type: `PasswordHasher`

The password hasher instance with methods:

- `hashPassword(password: string): Promise<string>` - Hash a password using Argon2id
- `verifyPassword(hashedPassword: string, plainPassword: string): Promise<boolean>` - Verify a password against a hash: Argon2id, or a PBKDF2 one an import took over
- `needsRehash(storedHash: string): boolean` - Whether a stored hash is weaker than what `hashPassword` writes now, so the caller replaces it while it holds the password
- `unmatchableHash(): string` - A hash of this configuration's cost that no password matches

**Example**:

```typescript
// Hash a password
const hashed = await fastify.passwordHasher.hashPassword('mySecurePassword123');

// Verify a password
const isValid = await fastify.passwordHasher.verifyPassword(
  hashed,
  'mySecurePassword123'
);
```

#### `fastify.passwordValidators`

Type: `PasswordValidators` (from `@qauth-labs/shared-validation`)

The password policy validators, one per realm policy:

- `forPolicy(policy: { minLength: number; minScore: number }): PasswordPolicyValidator` - The validator of the one password policy (#634) with that minimum length (8-64 characters) and lowest score (0-4). Built on first use and cached by the pair, so every realm with one policy shares one validator. Throws a `ZodError` for a policy out of those bounds.

A `PasswordPolicyValidator` has one method:

- `check(password: string, context?: PasswordContext): PasswordPolicyCheck` - Check a new password: its length (at most 256 UTF-16 code units, as typed and after NFC normalisation, and at least `minLength` code points after it), a blocklist of common passwords and of the context words (the address, the service, realm and client names), and a zxcvbn score of at least `minScore`. A refusal carries every reason found (`too_long`, `too_short`, `blocklisted`, `too_weak`) and feedback; an accepted password carries its NFC form to hash and the normalisation marker to record on the credential.

**Example**:

```typescript
// Check a new password against the realm's policy
const checked = fastify.passwordValidators
  .forPolicy({ minLength: realmMinLength, minScore: realmMinScore })
  .check(password, { email, serviceName, realmName });

if (!checked.valid) {
  console.log('Password refused:', checked.reasons, checked.feedback);
} else {
  const hash = await fastify.passwordHasher.hashPassword(checked.password);
  // record checked.normalization ('nfc') beside the hash
}
```

## TypeScript Support

The plugin includes TypeScript type definitions. Both `fastify.passwordHasher` and `fastify.passwordValidators` are automatically typed:

```typescript
import { FastifyInstance } from 'fastify';

async function myRoute(fastify: FastifyInstance) {
  // TypeScript knows about fastify.passwordHasher and fastify.passwordValidators
  const hashed = await fastify.passwordHasher.hashPassword('password');
  const checked = fastify.passwordValidators
    .forPolicy({ minLength: 15, minScore: 2 })
    .check('password');
}
```

## Configuration

### Environment Variables

The plugin accepts configuration through options. For environment-based configuration, use `@qauth-labs/server-config`:

```typescript
// The host app's parsed environment (in QAuth: apps/auth-server/src/config/env.ts)
import { env } from './config/env';

await fastify.register(passwordPlugin, {
  hashConfig: {
    memoryCost: env.PASSWORD_MEMORY_COST,
    timeCost: env.PASSWORD_TIME_COST,
    parallelism: env.PASSWORD_PARALLELISM,
    queueLimit: env.PASSWORD_HASH_QUEUE_LIMIT,
  },
});
```

Environment variables (validated by `@qauth-labs/server-config`):

```bash
# Password hashing configuration (Argon2)
PASSWORD_MEMORY_COST=65536  # Memory cost in KB (default: 65536 = 64MB)
PASSWORD_TIME_COST=3        # Time cost / iterations (default: 3)
PASSWORD_PARALLELISM=4      # Parallelism / threads (default: 4)
PASSWORD_HASH_QUEUE_LIMIT=32 # Waiting client-secret checks before one is refused with 503 (default: 32; 0 = whenever every thread is busy)
PASSWORD_SIGN_IN_QUEUE_LIMIT=64 # Waiting sign-in checks before one is refused with 503 (default: 64, at least 1)

# Password policy: seeds a new realm's password.minLength and password.minScore;
# the plugin reads neither
PASSWORD_MIN_LENGTH=15      # Minimum length 8-64 (default: 15; below 15 logs a warning at boot)
PASSWORD_MIN_SCORE=2        # Minimum strength score 0-4 (default: 2 = Fair)
```

### Password Strength Scores

- **0**: Very weak
- **1**: Weak
- **2**: Fair (default minimum of a realm seeded without `PASSWORD_MIN_SCORE`)
- **3**: Good
- **4**: Strong

## Factory Pattern

This plugin uses the factory pattern from `@qauth-labs/server-password` and `@qauth-labs/shared-validation`:

- **No direct `process.env` access** - Configuration is passed explicitly
- **Testable** - Easy to inject mock configurations in tests
- **Flexible** - Different Fastify instances can use different configurations

```typescript
// Different configurations for different instances
const productionApp = Fastify();
await productionApp.register(passwordPlugin, {
  hashConfig: { memoryCost: 65536, timeCost: 3, parallelism: 4 },
});

const testApp = Fastify();
await testApp.register(passwordPlugin, {
  hashConfig: { memoryCost: 32768, timeCost: 2, parallelism: 2 }, // Faster for tests
});

// The policy is per call, so one instance serves realms with different policies
productionApp.passwordValidators.forPolicy({ minLength: 20, minScore: 3 }); // a strict realm
productionApp.passwordValidators.forPolicy({ minLength: 8, minScore: 1 }); // a lenient one
```

## Integration with Other Plugins

Register the password plugin after database and cache plugins:

```typescript
import { databasePlugin } from '@qauth-labs/fastify-plugin-db';
import { cachePlugin } from '@qauth-labs/fastify-plugin-cache';
import { passwordPlugin } from '@qauth-labs/fastify-plugin-password';

// The host app's parsed environment (in QAuth: apps/auth-server/src/config/env.ts)
import { env } from './config/env';

await fastify.register(databasePlugin, {
  config: {
    connectionString: env.DATABASE_URL,
    pool: {
      max: env.DB_POOL_MAX,
      min: env.DB_POOL_MIN,
      idleTimeoutMillis: env.DB_POOL_IDLE_TIMEOUT,
      connectionTimeoutMillis: env.DB_POOL_CONNECTION_TIMEOUT,
    },
  },
});
await fastify.register(cachePlugin, {
  config: {
    url: env.REDIS_URL,
    host: env.REDIS_HOST,
    port: env.REDIS_PORT,
    password: env.REDIS_PASSWORD,
    db: env.REDIS_DB,
    maxRetriesPerRequest: env.REDIS_MAX_RETRIES,
    connectTimeout: env.REDIS_CONNECTION_TIMEOUT,
    commandTimeout: env.REDIS_COMMAND_TIMEOUT,
    lazyConnect: true,
  },
});
await fastify.register(passwordPlugin, {
  hashConfig: {
    memoryCost: env.PASSWORD_MEMORY_COST,
    timeCost: env.PASSWORD_TIME_COST,
    parallelism: env.PASSWORD_PARALLELISM,
    queueLimit: env.PASSWORD_HASH_QUEUE_LIMIT,
  },
});
```

## Error Handling

Password operations can throw errors:

```typescript
fastify.post('/register', async (request, reply) => {
  try {
    const passwordHash = await fastify.passwordHasher.hashPassword(password);
    // ...
  } catch (error) {
    fastify.log.error(error, 'Password hashing failed');
    reply.code(500).send({ error: 'Registration failed' });
  }
});
```

## Best Practices

1. **Register After Database/Cache**: Register the password plugin after database and cache plugins if you need them in your routes.

2. **Use Environment Configuration**: Use `@qauth-labs/server-config` for environment-based configuration to ensure validation.

3. **Error Handling**: Always wrap password operations in try-catch blocks in production code.

4. **Never Return Password Hashes**: Always remove `passwordHash` from API responses. Use a helper function like `sanitizeUser()` to exclude sensitive fields.

5. **Password Policy**: Pass the `minLength` and `minScore` of the realm the password is chosen in to `passwordValidators.forPolicy` (15 characters and 2 = Fair are the defaults), and hash the password the check returns.

6. **Argon2 Configuration**: Adjust `memoryCost`, `timeCost`, and `parallelism` based on your server capabilities and security requirements.

7. **Testing**: Use lower-cost configurations in tests for faster execution.

## Example: Complete Integration

```typescript
import { randomBytes } from 'node:crypto';

import Fastify from 'fastify';
import { databasePlugin } from '@qauth-labs/fastify-plugin-db';
import { cachePlugin } from '@qauth-labs/fastify-plugin-cache';
import { passwordPlugin } from '@qauth-labs/fastify-plugin-password';
import {
  buildPasswordCredentialData,
  passwordCredentialDataSchema,
  presentedPasswordFor,
} from '@qauth-labs/server-federation';
import { normalizeEmail } from '@qauth-labs/shared-validation';

// The host app's parsed environment (in QAuth: apps/auth-server/src/config/env.ts)
import { env } from './config/env';

const fastify = Fastify();

// The realm the accounts belong to (a `realms.id`). QAuth's auth server takes
// it from the host each request names.
const realmId = '<your realm id>';

// Register plugins
await fastify.register(databasePlugin, {
  config: {
    connectionString: env.DATABASE_URL,
    pool: {
      max: env.DB_POOL_MAX,
      min: env.DB_POOL_MIN,
      idleTimeoutMillis: env.DB_POOL_IDLE_TIMEOUT,
      connectionTimeoutMillis: env.DB_POOL_CONNECTION_TIMEOUT,
    },
  },
});
await fastify.register(cachePlugin, {
  config: {
    url: env.REDIS_URL,
    host: env.REDIS_HOST,
    port: env.REDIS_PORT,
    password: env.REDIS_PASSWORD,
    db: env.REDIS_DB,
    maxRetriesPerRequest: env.REDIS_MAX_RETRIES,
    connectTimeout: env.REDIS_CONNECTION_TIMEOUT,
    commandTimeout: env.REDIS_COMMAND_TIMEOUT,
    lazyConnect: true,
  },
});
await fastify.register(passwordPlugin, {
  hashConfig: {
    memoryCost: env.PASSWORD_MEMORY_COST,
    timeCost: env.PASSWORD_TIME_COST,
    parallelism: env.PASSWORD_PARALLELISM,
    queueLimit: env.PASSWORD_HASH_QUEUE_LIMIT,
  },
});

// Since ADR-002 (#230) the `users` row holds no password hash — the secret
// lives in `user_credentials.credential_data.password_hash`. `users.create`
// returns the new account with its primary credential, whose
// `credentialData` holds that hash, so the credential is dropped here; the
// rest of the row is safe to return.
function sanitizeUser<T extends Record<string, unknown>>(
  user: T
): Omit<T, 'primaryCredential'> {
  const { primaryCredential: _primaryCredential, ...account } = user;
  return account;
}

// A decoy Argon2id hash of a random secret nobody holds, made by the
// configured hasher so it costs what a stored hash costs (as the password
// verifier of `@qauth-labs/fastify-plugin-sign-in-engine` does). Made before the server
// takes requests, so the first miss only verifies, as every hit does.
let decoyHash: Promise<string> | undefined;
const makeDecoyHash = () =>
  fastify.passwordHasher.hashPassword(randomBytes(32).toString('hex'));
fastify.addHook('onReady', async () => {
  decoyHash = makeDecoyHash();
  await decoyHash;
});

/** Spend one Argon2id verification on a login that found no hash to check. Never throws. */
async function verifyAgainstDecoyHash(password: string): Promise<void> {
  try {
    decoyHash ??= makeDecoyHash(); // only after a failed decoy
    await fastify.passwordHasher.verifyPassword(await decoyHash, password);
  } catch (err) {
    decoyHash = undefined; // a failed decoy must not turn a miss into a 500
    fastify.log.error({ err }, 'decoy password verification failed');
  }
}

// Registration route
fastify.post('/accounts', async (request, reply) => {
  const { email, password } = request.body as {
    email: string;
    password: string;
  };

  // Check the password against the realm's password policy
  // (QAuth reads `password.minLength` and `password.minScore` from the realm's policies)
  const checked = fastify.passwordValidators
    .forPolicy({ minLength: 15, minScore: 2 })
    .check(password, { email });
  if (!checked.valid) {
    return reply.code(422).send({
      error: 'Password does not meet the password policy',
      reasons: checked.reasons,
      feedback: checked.feedback,
    });
  }

  // Hash the NFC form the check returns
  const passwordHash = await fastify.passwordHasher.hashPassword(
    checked.password
  );

  // Create the identity anchor with its primary credential, in one
  // transaction. Since ADR-002 (#230) `users` carries no email or
  // password_hash; the unique index on (realm_id, provider_type, external_sub)
  // is the duplicate-registration guard.
  const user = await fastify.repositories.users.create(
    { realmId },
    {
      providerType: 'password',
      externalSub: normalizeEmail(email),
      credentialData: buildPasswordCredentialData(
        passwordHash,
        false,
        checked.normalization
      ),
    }
  );

  // Remove passwordHash from response
  return reply.code(201).send({ user: sanitizeUser(user) });
});

// Login route
fastify.post('/sign-in', async (request, reply) => {
  const { email, password } = request.body as {
    email: string;
    password: string;
  };

  // `users.findByEmail()` no longer exists (ADR-002 / #230) — look the account
  // up through its credential instead.
  const credential =
    await fastify.repositories.userCredentials.findByRealmProviderSub(
      realmId,
      'password',
      normalizeEmail(email)
    );

  // The hash lives in the credential's snake_case JSONB blob, not on the user;
  // `credentialData` is typed `Record<string, unknown>`, so parse it.
  const parsed = credential
    ? passwordCredentialDataSchema.safeParse(credential.credentialData)
    : undefined;
  if (!credential || !parsed?.success) {
    // Same Argon2id work and same 401 as a wrong password, so neither the answer
    // nor its timing tells a caller which accounts exist.
    await verifyAgainstDecoyHash(password);
    return reply.code(401).send({ error: 'Invalid credentials' });
  }

  // The credential's marker says how its hash was made: in NFC for a password
  // set under the password policy, as typed for one set before it
  const isValid = await fastify.passwordHasher.verifyPassword(
    parsed.data.password_hash,
    presentedPasswordFor(parsed.data, password)
  );

  if (!isValid) {
    return reply.code(401).send({ error: 'Invalid credentials' });
  }

  const user = await fastify.repositories.users.findByIdOrThrow(
    credential.userId
  );
  return { user: sanitizeUser(user) };
});

await fastify.listen({ port: 3000 });
```

## Development

### Running Tests

```bash
nx test fastify-plugin-password
```

### Linting

```bash
nx lint fastify-plugin-password
```

## Dependencies

- `@qauth-labs/server-password`: Password hashing with factory pattern
- `@qauth-labs/shared-validation`: Password validation with factory pattern
- `fastify-plugin`: Fastify plugin wrapper

## Related Libraries

- [`@qauth-labs/server-password`](../../../server/password/README.md): Password hashing library with factory pattern
- [`@qauth-labs/shared-validation`](../../../shared/validation/README.md): Password and email validation library
- [`@qauth-labs/fastify-plugin-db`](../db/README.md): Database plugin for Fastify
- [`@qauth-labs/fastify-plugin-cache`](../cache/README.md): Cache plugin for Fastify

## License

Apache-2.0
