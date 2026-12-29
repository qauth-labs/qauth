# Password Hashing Library

Password hashing library using Argon2id with factory pattern for dependency injection. This library provides secure password hashing without direct `process.env` access.

## Overview

The `@qauth-labs/server-password` library provides:

- **Argon2id password hashing** - Industry-standard password hashing algorithm, and the only one it writes
- **Verification of imported PBKDF2 hashes** - So an account from another identity provider, such as Keycloak, signs in with the password it has
- **A rehash check** - Which stored hashes the next successful sign-in should replace
- **Factory pattern** - Configuration-based instantiation (no `process.env` access)
- **Type-safe API** - Full TypeScript support
- **Testable** - Easy to inject mock configurations

## Installation

This library is part of the QAuth monorepo and is automatically available to other projects within the workspace.

```typescript
import {
  createPasswordHasher,
  DEFAULT_PASSWORD_CONFIG,
} from '@qauth-labs/server-password';
```

## Usage

### Basic Usage with Factory Pattern

```typescript
import { createPasswordHasher } from '@qauth-labs/server-password';

// Create hasher with default configuration (config is optional)
const hasher = createPasswordHasher();

// Hash a password
const hashed = await hasher.hashPassword('mySecurePassword123');

// Verify a password
const isValid = await hasher.verifyPassword(hashed, 'mySecurePassword123');
```

### Custom Configuration

```typescript
import { createPasswordHasher } from '@qauth-labs/server-password';

// Create hasher with custom configuration
const hasher = createPasswordHasher({
  memoryCost: 32768, // 32MB (lower for faster hashing)
  timeCost: 2, // 2 iterations
  parallelism: 2, // 2 threads
});

const hashed = await hasher.hashPassword('password');
```

### With Environment Configuration

```typescript
import { createPasswordHasher } from '@qauth-labs/server-password';
import { parseEnv, passwordEnvSchema } from '@qauth-labs/server-config';

// Use validated environment variables
const env = parseEnv(passwordEnvSchema);
const hasher = createPasswordHasher({
  memoryCost: env.PASSWORD_MEMORY_COST,
  timeCost: env.PASSWORD_TIME_COST,
  parallelism: env.PASSWORD_PARALLELISM,
  queueLimit: env.PASSWORD_HASH_QUEUE_LIMIT,
});
```

## API

### `createPasswordHasher(config?: Partial<PasswordHashConfig>): PasswordHasher`

Creates a password hasher instance with the given configuration. Configuration is optional and partial - missing values will use defaults.

**Parameters**:

```typescript
interface PasswordHashConfig {
  memoryCost?: number; // Memory cost in KB (default: 65536 = 64MB)
  timeCost?: number; // Time cost / iterations (default: 3)
  parallelism?: number; // Parallelism / threads (default: 4)
  queueLimit?: number; // Waiting client-secret checks before one is refused (default: 32)
  signInQueueLimit?: number; // Waiting sign-in checks before one is refused (default: 64)
}
```

**Returns**: `PasswordHasher` instance

**Throws**: `ZodError` if the configuration is invalid

### `PasswordHasher` Interface

```typescript
interface PasswordHasher {
  /**
   * Hash a password using Argon2id, the only format it writes
   * @param password - Plain text password to hash
   * @returns Hashed password string
   * @throws Error if hashing fails
   */
  hashPassword(password: string): Promise<string>;

  /**
   * Verify a password against a hash, an Argon2id one or an imported PBKDF2 one
   * @param hashedPassword - Previously hashed password string
   * @param plainPassword - Plain text password to verify
   * @param options - `{ queue }` names a bounded queue: refuses instead of queueing when it is full
   * @returns True if password matches, false otherwise (including invalid hash format)
   * @throws Argon2QueueFullError only with `queue`, when that queue is full
   */
  verifyPassword(
    hashedPassword: string,
    plainPassword: string,
    options?: { queue?: 'sign_in' | 'client_secret' }
  ): Promise<boolean>;

  /**
   * Whether the next successful verification should replace the hash: every
   * PBKDF2 hash, and an Argon2id hash whose memory, time or parallelism is
   * below this hasher's
   */
  needsRehash(storedHash: string): boolean;

  /**
   * An Argon2id string at this hasher's parameters that no password matches
   */
  unmatchableHash(): string;
}
```

### Stored formats

`hashPassword` writes one format, and `verifyPassword` reads two:

| Format   | Stored form                                             | Where it comes from                |
| -------- | ------------------------------------------------------- | ---------------------------------- |
| Argon2id | `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`          | `hashPassword`, or an import       |
| PBKDF2   | `$pbkdf2-sha256$i=<iterations>[,pad=<n>]$<salt>$<hash>` | An import only (`db:import-users`) |

Both follow the [PHC string format](https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md):
the salt and the hash are base64 without padding. Of a PBKDF2 hash:

- The digest is `pbkdf2-sha1`, `pbkdf2-sha256` or `pbkdf2-sha512`.
- The key length is the length of the hash. Of a key longer than the digest only
  the first block is derived and compared: each further one would cost all the
  iterations again and prove nothing more.
- `pad` says that a shorter password was padded with U+0000 to that many
  characters before it was hashed, as a provider in FIPS mode does (e.g.
  Keycloak's `max-padding-length`). Leave it out when nothing was padded.
- The password is hashed as it was typed, in UTF-8. It is not normalised, since
  the provider that wrote the hash did not.
- A password that ends in U+0000 never matches: HMAC fills a short key with
  zeros, so it would verify as the password without them.

`passwordHashFormat(storedHash)` names the format (`argon2id`, `pbkdf2-sha1`,
`pbkdf2-sha256` or `pbkdf2-sha512`), or answers `undefined` for a hash the
hasher does not read. `readPbkdf2Hash(storedHash)` reads the parts of a PBKDF2
one.

### Replacing a weaker hash

QAuth keeps only hashes, so it can write a stronger one only while it holds the
password: right after a successful verification.

```typescript
if (await hasher.verifyPassword(stored, typed)) {
  if (hasher.needsRehash(stored)) {
    // Hash the normalised (NFC) form and store it with its marker, only if
    // `stored` is still the stored hash: another sign-in may have replaced it.
    await replaceHash({
      from: stored,
      to: await hasher.hashPassword(normalizePassword(typed)),
    });
  }
}
```

The check reads this hasher's own parameters. Raising `memoryCost`, `timeCost`
or `parallelism` therefore also replaces the older Argon2id hashes, each at its
account's next sign-in. Lowering them replaces nothing.

### Concurrency and the queue

Argon2 jobs run on Node's libuv thread pool, which WebCrypto (every JWT
signature and verification) and the database driver's SCRAM handshake share.
At most half of `UV_THREADPOOL_SIZE` (4 unless set, so 2) jobs run at once,
process-wide; the rest wait in FIFO queues. The verification of a PBKDF2 hash
(`pbkdf2` of `node:crypto`) runs on the same pool, so it takes the same slots
and waits in the same queues.

There are three queues, and a free slot goes to each in turn, so a burst in one
never holds up another. A verification that passes `{ queue: 'client_secret' }`
or `{ queue: 'sign_in' }` waits in a bounded one: it is refused with
`Argon2QueueFullError` when every slot is busy and that queue already holds its
limit (`queueLimit`, `signInQueueLimit`). No hash is computed, and the error
carries `queued` and `queueLimit`. The auth server checks client secrets and
the passwords of sign-ins this way and answers a refusal with
`503 Service Unavailable` and `Retry-After`. Verifications without the option,
and every `hashPassword`, wait in the third queue, which has no limit.

```typescript
import { Argon2QueueFullError } from '@qauth-labs/server-password';

try {
  const valid = await hasher.verifyPassword(hash, secret, {
    queue: 'client_secret',
  });
} catch (error) {
  if (error instanceof Argon2QueueFullError) {
    // Busy: refuse now, ask the caller to retry.
  }
  throw error;
}
```

### Constants

#### `DEFAULT_PASSWORD_CONFIG`

Default password hashing configuration:

```typescript
{
  memoryCost: 65536, // 64MB
  timeCost: 3,
  parallelism: 4,
  queueLimit: 32,
  signInQueueLimit: 64,
}
```

## Configuration

### Argon2 Parameters

- **memoryCost**: Memory cost in KB. Higher values increase security but require more memory.
  - Default: `65536` (64MB)
  - Minimum: `1` KB
  - Recommended: At least `8192` KB (8MB) for security

- **timeCost**: Number of iterations. Higher values increase security but take more time.
  - Default: `3`
  - Minimum: `1`
  - Maximum: `10` (higher values may cause performance issues)

- **parallelism**: Number of threads. Higher values can improve performance on multi-core systems.
  - Default: `4`
  - Minimum: `1`
  - Maximum: `255` (Argon2 specification limit)

### Environment Variables

When using with `@qauth-labs/server-config`, these environment variables are validated:

```bash
PASSWORD_MEMORY_COST=65536  # Memory cost in KB
PASSWORD_TIME_COST=3        # Time cost / iterations
PASSWORD_PARALLELISM=4      # Parallelism / threads
PASSWORD_HASH_QUEUE_LIMIT=32 # Waiting client-secret checks before one is refused
PASSWORD_SIGN_IN_QUEUE_LIMIT=64 # Waiting sign-in checks before one is refused
```

## Examples

### Registration Flow

```typescript
import { createPasswordHasher } from '@qauth-labs/server-password';

const hasher = createPasswordHasher(); // Uses defaults

async function registerUser(email: string, password: string) {
  // Hash password before storing
  const passwordHash = await hasher.hashPassword(password);

  // Store user with hashed password
  await createUser({ email, passwordHash });
}
```

### Login Flow

```typescript
import { randomBytes } from 'node:crypto';

import { createPasswordHasher } from '@qauth-labs/server-password';

const hasher = createPasswordHasher(); // Uses defaults

// A decoy hash of a random secret nobody holds, made by the same hasher so it
// costs what a stored hash costs.
let decoyHash: Promise<string> | undefined;

async function loginUser(email: string, password: string) {
  // Your own lookup. Since ADR-002 (#230) the hash lives in the password
  // credential (`credential_data.password_hash`), not on the user row.
  const credential = await findPasswordCredential(email); // { userId, passwordHash } | undefined

  // Verify even when no credential exists: an unknown email then costs the same
  // Argon2id work and throws the same error as a wrong password, so neither
  // tells a caller which accounts exist.
  decoyHash ??= hasher
    .hashPassword(randomBytes(32).toString('hex'))
    .catch((err: unknown) => {
      decoyHash = undefined; // a failed decoy is not cached: the next miss makes a new one
      throw err;
    });
  const isValid = await hasher.verifyPassword(
    credential?.passwordHash ?? (await decoyHash),
    password
  );
  if (!credential || !isValid) {
    throw new Error('Invalid credentials');
  }

  return credential.userId;
}
```

### Testing with Custom Configuration

```typescript
import { createPasswordHasher } from '@qauth-labs/server-password';

// Use lower-cost configuration for faster tests
const testHasher = createPasswordHasher({
  memoryCost: 16384, // 16MB (faster for tests)
  timeCost: 2, // 2 iterations
  parallelism: 2, // 2 threads
});

describe('Password hashing', () => {
  it('should hash and verify passwords', async () => {
    const password = 'testPassword123';
    const hashed = await testHasher.hashPassword(password);
    const isValid = await testHasher.verifyPassword(hashed, password);
    expect(isValid).toBe(true);
  });
});
```

## Security Considerations

1. **Never store plain text passwords** - Always hash passwords before storing
2. **Never return password hashes in API responses** - Always remove `passwordHash` from user objects before sending to clients
3. **Use appropriate configuration** - Higher `memoryCost` and `timeCost` values provide better security but may impact performance
4. **Handle errors** - Password hashing can fail; always wrap in try-catch blocks
5. **Invalid hash handling** - `verifyPassword` returns `false` for invalid hash formats (does not throw)

## Migration from Direct Function Calls

If you're migrating from the old direct function calls:

**Before**:

```typescript
import { hashPassword, verifyPassword } from '@qauth-labs/server-password';

const hashed = await hashPassword(password);
const isValid = await verifyPassword(hashed, password);
```

**After**:

```typescript
import { createPasswordHasher } from '@qauth-labs/server-password';

const hasher = createPasswordHasher(); // Config is optional
const hashed = await hasher.hashPassword(password);
const isValid = await hasher.verifyPassword(hashed, password);
```

## Development

### Running Tests

```bash
nx test server-password
```

### Linting

```bash
nx lint server-password
```

## Dependencies

- `@node-rs/argon2`: Fast Argon2 implementation in Rust (Node.js bindings)
- `node:crypto`: PBKDF2, for imported hashes
- `zod`: Schema validation for configuration

## Related Libraries

- [`@qauth-labs/shared-validation`](../../shared/validation/README.md): Password strength validation
- [`@qauth-labs/server-config`](../config/README.md): Environment configuration and validation
- [`@qauth-labs/fastify-plugin-password`](../../fastify/plugins/password/README.md): Fastify plugin for password services

## License

Apache-2.0
