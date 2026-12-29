# Fastify Database Plugin

Fastify plugin for PostgreSQL database connection management in QAuth. This plugin wraps the `@qauth-labs/infra-db` library and provides database connection lifecycle management within Fastify applications.

## Overview

The `@qauth-labs/fastify-plugin-db` plugin integrates PostgreSQL into your Fastify application by:

- Decorating the Fastify instance with `db` (Drizzle ORM), `dbPool` (PostgreSQL connection pool) and `repositories` (all repository factories, pre-bound)
- Managing database connection lifecycle (connection, verification, graceful shutdown)
- Providing automatic connection testing on server ready
- Handling graceful shutdown on server close

## Installation

This library is part of the QAuth monorepo and is automatically available to other projects within the workspace.

```typescript
import { databasePlugin } from '@qauth-labs/fastify-plugin-db';
```

## Usage

### Basic Registration

```typescript
import Fastify from 'fastify';
import { databasePlugin } from '@qauth-labs/fastify-plugin-db';

// The host app's parsed environment (in QAuth: apps/auth-server/src/config/env.ts)
import { env } from './config/env';

const fastify = Fastify();

// Register the database plugin
await fastify.register(databasePlugin, {
  config: {
    connectionString: env.DATABASE_URL,
    pool: {
      max: env.DB_POOL_MAX,
      min: env.DB_POOL_MIN,
      idleTimeoutMillis: env.DB_POOL_IDLE_TIMEOUT,
      connectionTimeoutMillis: env.DB_POOL_CONNECTION_TIMEOUT,
      statementTimeoutMillis: env.DB_STATEMENT_TIMEOUT,
      lockTimeoutMillis: env.DB_LOCK_TIMEOUT,
      idleInTransactionSessionTimeoutMillis:
        env.DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT,
      applicationName: env.DB_APPLICATION_NAME,
    },
  },
});

// Start the server
await fastify.listen({ port: 3000 });
```

### With Other Plugins

```typescript
import Fastify from 'fastify';
import { databasePlugin } from '@qauth-labs/fastify-plugin-db';
import { cachePlugin } from '@qauth-labs/fastify-plugin-cache';

// The host app's parsed environment (in QAuth: apps/auth-server/src/config/env.ts)
import { env } from './config/env';

const fastify = Fastify();

// Register plugins in order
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

await fastify.listen({ port: 3000 });
```

### Using Database in Routes

Once registered, both Drizzle ORM and the connection pool are available on the Fastify instance:

```typescript
// Using Drizzle ORM
import { schema } from '@qauth-labs/infra-db';
const { users, realms, oauthClients } = schema;

fastify.get('/users', async (request, reply) => {
  // Access Drizzle ORM via fastify.db
  const allUsers = await fastify.db.select().from(users);
  return { users: allUsers };
});

// Using connection pool directly
fastify.get('/health', async (request, reply) => {
  const client = await fastify.dbPool.connect();
  try {
    const result = await client.query('SELECT NOW()');
    return { timestamp: result.rows[0].now };
  } finally {
    client.release();
  }
});
```

### Using Repositories

For type-safe database operations with proper error handling, use the repository pattern:

```typescript
// The plugin decorates `fastify.repositories` — there are no singleton
// repository exports on @qauth-labs/infra-db. Available keys: users, realms,
// userCredentials, userAttributes, emailVerificationTokens, oauthClients,
// oauthConsents, refreshTokens, authorizationCodes, auditLogs, apiKeys,
// userRequiredActions, realmUpstreamProviders.
import {
  NotFoundError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';

// Get user by ID
fastify.get('/users/:id', async (request, reply) => {
  const { id } = request.params as { id: string };

  try {
    const user = await fastify.repositories.users.findByIdOrThrow(id);
    return { user };
  } catch (error) {
    if (error instanceof NotFoundError) {
      // Use the statusCode property from the error class
      reply.code(error.statusCode).send({ error: error.message });
      return;
    }
    throw error;
  }
});

// Create user
fastify.post('/users', async (request, reply) => {
  const { email } = request.body as { email: string };

  try {
    // An account is created with its primary credential, in one transaction
    // (ADR-015 question 13): the credential that creates it is its primary
    // identity.
    const user = await fastify.repositories.users.create(
      { realmId: request.realm.id },
      { providerType: 'password', externalSub: email }
    );
    reply.code(201).send({ user });
  } catch (error) {
    if (error instanceof UniqueConstraintError) {
      // Use the statusCode property from the error class (409 Conflict)
      reply.code(error.statusCode).send({
        error: 'User already exists',
        constraint: error.constraint,
      });
      return;
    }
    throw error;
  }
});

// Update user
fastify.put('/users/:id', async (request, reply) => {
  const { id } = request.params as { id: string };
  const updateData = request.body as UpdateUser;

  try {
    const user = await fastify.repositories.users.update(id, updateData);
    return { user };
  } catch (error) {
    if (error instanceof NotFoundError) {
      // Use the statusCode property from the error class
      reply.code(error.statusCode).send({ error: error.message });
      return;
    }
    throw error;
  }
});
```

### Using Repositories with Transactions

Repositories support transactions for atomic operations:

```typescript
import { buildPasswordCredentialData } from '@qauth-labs/server-federation';

fastify.post('/setup', async (request, reply) => {
  const { realmName, adminEmail } = request.body;

  // Drive the transaction through the decorated Drizzle client.
  const result = await fastify.db.transaction(async (tx) => {
    // Create realm
    const realm = await fastify.repositories.realms.create(
      { name: realmName },
      tx
    );

    // Create the admin identity anchor with its primary credential. Since
    // ADR-002 (#230) `users` carries no email or password — those live on the
    // credential row, which users.create writes in the same transaction.
    const admin = await fastify.repositories.users.create(
      { realmId: realm.id },
      {
        providerType: 'password',
        externalSub: adminEmail,
        credentialData: buildPasswordCredentialData(
          await hashPassword('admin123'),
          true
        ),
      },
      tx
    );

    return { realm, admin };
  });

  return result;
});
```

## API

### Plugin Registration

```typescript
await fastify.register(databasePlugin, options?);
```

**Options**:

```typescript
interface DatabasePluginOptions {
  /**
   * Database configuration with connection string and pool settings
   */
  config: DatabaseConfig;
}
```

The plugin requires a `config` object with database connection settings. Configuration is passed explicitly (factory pattern), not read directly from environment variables.

### Fastify Instance Decorators

The plugin decorates the Fastify instance with three properties — `db`, `dbPool`
and `repositories`:

#### `fastify.db`

Type: `DbClient` (Drizzle ORM instance)

The Drizzle ORM instance the plugin built via `createDatabase()`. `@qauth-labs/infra-db`
exports a **factory, not a singleton**, so this decorator is the only handle on it.

**Example**:

```typescript
// Using Drizzle ORM
import { schema } from '@qauth-labs/infra-db';
const { users, realms, oauthClients } = schema;

fastify.get('/users', async (request, reply) => {
  const allUsers = await fastify.db.select().from(users);
  return { users: allUsers };
});

// Query with relations
fastify.get('/users/:id', async (request, reply) => {
  const { id } = request.params as { id: string };
  const user = await fastify.db.query.users.findFirst({
    where: (users, { eq }) => eq(users.id, id),
    with: {
      realm: true,
    },
  });
  return { user };
});
```

#### `fastify.dbPool`

Type: `Pool` (from `pg`)

The PostgreSQL connection pool. This is the same pool instance exported from `@qauth-labs/infra-db`.

**Example**:

```typescript
// Using connection pool directly
fastify.get('/query', async (request, reply) => {
  const client = await fastify.dbPool.connect();
  try {
    const result = await client.query('SELECT * FROM users WHERE id = $1', [
      userId,
    ]);
    return { user: result.rows[0] };
  } finally {
    client.release();
  }
});

// Or using pool.query (auto-releases connection)
fastify.get('/simple-query', async (request, reply) => {
  const result = await fastify.dbPool.query('SELECT NOW()');
  return { timestamp: result.rows[0].now };
});
```

## TypeScript Support

The plugin includes TypeScript type definitions. Both `fastify.db` and `fastify.dbPool` are automatically typed:

```typescript
import { FastifyInstance } from 'fastify';

async function myRoute(fastify: FastifyInstance) {
  // TypeScript knows about fastify.db and fastify.dbPool
  const result = await fastify.dbPool.query('SELECT * FROM users');
  const users = result.rows;
}
```

## Configuration

The plugin uses the same environment variables as `@qauth-labs/infra-db`. Configure database connection in your `.env` file:

```bash
# Database URL (recommended)
DATABASE_URL=postgresql://username:password@host:port/database

# Connection Pool Settings
DB_POOL_MAX=20
DB_POOL_MIN=2
DB_POOL_IDLE_TIMEOUT=10000
DB_POOL_CONNECTION_TIMEOUT=2000
DB_STATEMENT_TIMEOUT=30000
DB_LOCK_TIMEOUT=10000
DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT=60000
DB_APPLICATION_NAME=qauth-auth-server
```

For detailed configuration options, see the [`@qauth-labs/infra-db` README](../../../infra/db/README.md).

## Lifecycle Hooks

The plugin automatically manages database connection lifecycle:

### `onReady` Hook

When the Fastify server becomes ready, the plugin:

1. Tests the database connection
2. Logs a warning if the connection test fails
3. Logs an info message if the connection is verified

```typescript
// This happens automatically
fastify.addHook('onReady', async () => {
  const isConnected = await testConnection();
  if (!isConnected) {
    fastify.log.warn('Database connection test failed on ready');
  } else {
    fastify.log.info('Database connection verified');
  }
});
```

### `onClose` Hook

When the Fastify server is closing, the plugin:

1. Logs that it's closing the database connection
2. Calls `pool.end()` to gracefully close all connections
3. Logs confirmation that the connection is closed

```typescript
// This happens automatically
fastify.addHook('onClose', async () => {
  fastify.log.info('Closing database connection...');
  await pool.end();
  fastify.log.info('Database connection closed');
});
```

## Integration with @qauth-labs/infra-db

This plugin wraps the `@qauth-labs/infra-db` library. The underlying database connection is managed by `@qauth-labs/infra-db`, and this plugin provides Fastify-specific lifecycle management.

`@qauth-labs/infra-db` exports a **factory**, not `db` / `pool` / `testConnection`
singletons — so inside a Fastify app, reach for the decorators the plugin
installed rather than importing a connection:

```typescript
// The plugin already built and verified the connection on ready, and decorates
// exactly three properties: `db`, `dbPool` and `repositories`.
const result = await fastify.dbPool.query('SELECT NOW()');
```

Only call `createDatabase()` yourself outside a Fastify process (scripts,
migrations) — doing it inside one opens a second, unmanaged pool.

## Error Handling

The plugin handles errors gracefully:

- **Connection failures**: Logged as warnings, but don't prevent server startup
- **Shutdown errors**: Logged but don't prevent graceful shutdown
- **Database operations**: Should be wrapped in try-catch blocks in your route handlers

```typescript
fastify.get('/safe-query', async (request, reply) => {
  try {
    const result = await fastify.dbPool.query('SELECT * FROM users');
    return { users: result.rows };
  } catch (error) {
    fastify.log.error(error, 'Database operation failed');
    reply.code(500).send({ error: 'Database unavailable' });
  }
});
```

## Best Practices

1. **Register Early**: Register the database plugin early in your plugin registration order, especially if other plugins depend on the database.

2. **Connection Pooling**: Always use the connection pool (`fastify.dbPool`) rather than creating new connections. The pool manages connections efficiently.

3. **Release Connections**: When using `pool.connect()`, always release the connection in a `finally` block to prevent connection leaks.

4. **Error Handling**: Always wrap database operations in try-catch blocks in production code.

5. **Connection Testing**: The plugin automatically tests connections on ready, but you can also test manually using utilities from `@qauth-labs/infra-db`.

6. **Graceful Shutdown**: The plugin handles graceful shutdown automatically. Ensure your Fastify server properly handles SIGTERM and SIGINT signals.

7. **Use Drizzle ORM**: For type-safe database operations, prefer using Drizzle ORM (`fastify.db`) over raw SQL queries when possible.

## Example: Complete Integration

```typescript
import Fastify from 'fastify';
import { databasePlugin } from '@qauth-labs/fastify-plugin-db';

// The host app's parsed environment (in QAuth: apps/auth-server/src/config/env.ts)
import { env } from './config/env';

const fastify = Fastify();

// Register database plugin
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

// Health check using connection pool
fastify.get('/health', async (request, reply) => {
  try {
    const result = await fastify.dbPool.query('SELECT NOW()');
    return {
      status: 'healthy',
      timestamp: result.rows[0].now,
    };
  } catch (error) {
    fastify.log.error(error, 'Health check failed');
    reply.code(503).send({ status: 'unhealthy' });
  }
});

// Example route with proper connection management
fastify.get('/users/:id', async (request, reply) => {
  const { id } = request.params as { id: string };

  const client = await fastify.dbPool.connect();
  try {
    const result = await client.query('SELECT * FROM users WHERE id = $1', [
      id,
    ]);

    if (result.rows.length === 0) {
      reply.code(404).send({ error: 'User not found' });
      return;
    }

    return { user: result.rows[0] };
  } catch (error) {
    fastify.log.error(error, 'Failed to fetch user');
    reply.code(500).send({ error: 'Internal server error' });
  } finally {
    client.release();
  }
});

await fastify.listen({ port: 3000 });
```

## Migrations

Database migrations are managed through the `@qauth-labs/infra-db` library. See the [`@qauth-labs/infra-db` README](../../../infra/db/README.md) for migration commands.

## Development

### Running Tests

```bash
nx test fastify-plugin-db
```

### Linting

```bash
nx lint fastify-plugin-db
```

## Dependencies

- `@qauth-labs/infra-db`: Core database connection and Drizzle ORM
- `fastify-plugin`: Fastify plugin wrapper
- `pg`: PostgreSQL client (via `@qauth-labs/infra-db`)
- `drizzle-orm`: TypeScript ORM (via `@qauth-labs/infra-db`)

## Related Libraries

- [`@qauth-labs/infra-db`](../../../infra/db/README.md): Core database utilities, Drizzle ORM, and repository pattern
- [`@qauth-labs/shared-errors`](../../../shared/errors/README.md): Error classes used by repositories
- [`@qauth-labs/fastify-plugin-cache`](../cache/README.md): Cache plugin for Fastify

## License

Apache-2.0
